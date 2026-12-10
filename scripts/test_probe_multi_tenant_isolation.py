#!/usr/bin/env python3
"""Fail-closed cleanup tests for the multi-tenant isolation probe."""

import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe_multi_tenant_isolation as isolation  # noqa: E402


def completed(returncode=0, stderr="", stdout=""):
    return subprocess.CompletedProcess(["docker"], returncode, stdout, stderr)


def owned(kind, run_id="run-1"):
    labels = {
        "go-edge-runtime.probe": "multi-tenant-isolation",
        "go-edge-runtime.run-id": run_id,
    }
    value = {"Config": {"Labels": labels}} if kind == "container" else {"Labels": labels}
    return completed(stdout=json.dumps([value]))


def candidate_inspect(include_net_admin=True):
    contract = isolation.candidate_security_contract(include_net_admin=include_net_admin)
    return {
        "Config": {
            "User": contract["user"],
            "Env": ["PATH=/usr/local/bin:/usr/bin", *contract["required_env_entries"]],
        },
        "HostConfig": {
            "ReadonlyRootfs": contract["readonly_rootfs"],
            "CapDrop": list(reversed(contract["cap_drop"])),
            "CapAdd": list(reversed(contract["cap_add"])),
            "Privileged": contract["privileged"],
            "SecurityOpt": list(reversed(contract["security_opt"])),
            "Tmpfs": copy.deepcopy(contract["tmpfs"]),
        },
    }


class IsolationSecurityContractTests(unittest.TestCase):
    def test_positive_and_no_net_admin_contracts_match_exact_inspect(self):
        positive = isolation.candidate_security_evidence(
            candidate_inspect(), include_net_admin=True,
        )
        negative = isolation.candidate_security_evidence(
            candidate_inspect(False), include_net_admin=False,
        )
        self.assertTrue(positive["pass"])
        self.assertEqual(positive["mismatches"], [])
        self.assertTrue(negative["pass"])
        self.assertEqual(negative["mismatches"], [])
        self.assertIn("NET_ADMIN", positive["observed"]["cap_add"])
        self.assertNotIn("NET_ADMIN", negative["observed"]["cap_add"])
        expected_difference = set(positive["expected"]["cap_add"]) - set(negative["expected"]["cap_add"])
        self.assertEqual(expected_difference, {"NET_ADMIN"})

    def test_launch_arguments_are_the_exact_hardened_contract(self):
        common_prefix = [
            "--user", "0:0",
            "--read-only",
            "--cap-drop", "ALL",
            "--cap-add", "CHOWN",
            "--cap-add", "DAC_OVERRIDE",
            "--cap-add", "KILL",
        ]
        common_suffix = [
            "--cap-add", "SETGID",
            "--cap-add", "SETUID",
            "--security-opt", "no-new-privileges=true",
            "--tmpfs", "/run:rw,nosuid,nodev,noexec,mode=0755,size=16m",
            "--tmpfs", "/tmp:rw,nosuid,nodev,exec,mode=1777,size=512m",
            "-e", "EXT_AI_CACHE_DIR=/tmp/go-edge-ai-cache",
        ]
        self.assertEqual(
            isolation.candidate_security_docker_args(include_net_admin=True),
            [*common_prefix, "--cap-add", "NET_ADMIN", *common_suffix],
        )
        self.assertEqual(
            isolation.candidate_security_docker_args(include_net_admin=False),
            [*common_prefix, *common_suffix],
        )

    def test_missing_changed_and_extra_security_values_are_rejected(self):
        mutations = {}

        value = candidate_inspect()
        del value["Config"]["User"]
        mutations["missing-user"] = value
        value = candidate_inspect()
        value["Config"]["User"] = "root"
        mutations["changed-user"] = value
        value = candidate_inspect()
        value["HostConfig"]["ReadonlyRootfs"] = False
        mutations["writable-rootfs"] = value
        value = candidate_inspect()
        value["HostConfig"]["CapDrop"] = []
        mutations["missing-cap-drop"] = value
        value = candidate_inspect()
        value["HostConfig"]["CapDrop"].append("NET_RAW")
        mutations["extra-cap-drop"] = value
        value = candidate_inspect()
        value["HostConfig"]["CapAdd"].remove("SETUID")
        mutations["missing-cap-add"] = value
        value = candidate_inspect()
        value["HostConfig"]["CapAdd"].append("NET_RAW")
        mutations["extra-cap-add"] = value
        value = candidate_inspect()
        value["HostConfig"]["Privileged"] = True
        mutations["privileged"] = value
        value = candidate_inspect()
        value["HostConfig"]["SecurityOpt"] = []
        mutations["missing-security-opt"] = value
        value = candidate_inspect()
        value["HostConfig"]["SecurityOpt"].append("seccomp=unconfined")
        mutations["extra-security-opt"] = value
        value = candidate_inspect()
        del value["HostConfig"]["Tmpfs"]["/run"]
        mutations["missing-tmpfs"] = value
        value = candidate_inspect()
        value["HostConfig"]["Tmpfs"]["/tmp"] = "rw,size=1g"
        mutations["changed-tmpfs"] = value
        value = candidate_inspect()
        value["HostConfig"]["Tmpfs"]["/cache"] = "rw,size=1m"
        mutations["extra-tmpfs"] = value
        value = candidate_inspect()
        value["Config"]["Env"] = ["PATH=/usr/bin"]
        mutations["missing-ai-cache"] = value
        value = candidate_inspect()
        value["Config"]["Env"].append("EXT_AI_CACHE_DIR=/tmp/other")
        mutations["duplicate-ai-cache"] = value

        for name, inspect in mutations.items():
            with self.subTest(name=name):
                evidence = isolation.candidate_security_evidence(inspect, include_net_admin=True)
                self.assertFalse(evidence["pass"])
                self.assertTrue(evidence["mismatches"])

    def test_no_net_admin_control_rejects_any_other_capability_drift(self):
        inspect = candidate_inspect(False)
        inspect["HostConfig"]["CapAdd"].append("NET_ADMIN")
        evidence = isolation.candidate_security_evidence(inspect, include_net_admin=False)
        self.assertFalse(evidence["pass"])
        self.assertEqual(evidence["mismatches"], ["cap_add"])

    def test_probe_only_resolver_and_function_binds_are_read_only(self):
        resolver = Path("/tmp/go-edge-isolation-resolver-0123456789.conf")
        inspect = {
            "Mounts": [
                {
                    "Type": "bind", "Source": str(isolation.FUNCTIONS.resolve()),
                    "Destination": "/app/functions", "Mode": "ro", "RW": False,
                    "Propagation": "rprivate",
                },
                {
                    "Type": "bind", "Source": str(resolver),
                    "Destination": "/etc/resolv.conf", "Mode": "ro", "RW": False,
                    "Propagation": "rprivate",
                },
            ],
        }
        evidence = isolation.candidate_mount_evidence(inspect, resolver)
        self.assertTrue(evidence["probe_only_dns_fixture"])
        self.assertTrue(evidence["pass"])
        self.assertEqual(evidence["mismatches"], [])
        self.assertFalse(any(row["rw"] for row in evidence["observed"]))

        for name, mutation in (
            ("resolver-writable", {**inspect["Mounts"][1], "Mode": "rw", "RW": True}),
            ("wrong-source", {**inspect["Mounts"][1], "Source": "/tmp/other.conf"}),
            ("wrong-target", {**inspect["Mounts"][1], "Destination": "/etc/hosts"}),
        ):
            changed = copy.deepcopy(inspect)
            changed["Mounts"][1] = mutation
            with self.subTest(name=name):
                self.assertFalse(isolation.candidate_mount_evidence(changed, resolver)["pass"])

        changed = copy.deepcopy(inspect)
        changed["Mounts"].append({
            "Type": "bind", "Source": "/tmp/extra", "Destination": "/writable",
            "Mode": "rw", "RW": True, "Propagation": "rprivate",
        })
        self.assertFalse(isolation.candidate_mount_evidence(changed, resolver)["pass"])


class IsolationCleanupTests(unittest.TestCase):
    def test_run_scoped_resolver_file_is_removed_with_exact_evidence(self):
        run_id = "f00baa1234"
        path = Path("/tmp") / f"go-edge-isolation-resolver-{run_id}.conf"
        self.assertFalse(path.exists() or path.is_symlink())
        path.write_text(isolation.DNS_RESOLVER_CONTENT, encoding="utf-8")
        path.chmod(0o644)
        cleanup = isolation.cleanup_isolation_resources(
            [], [], None, None, run_id, [path],
        )
        self.assertTrue(cleanup["pass"])
        self.assertEqual(cleanup["resource_count"], 1)
        row = cleanup["inventory"][0]
        self.assertEqual(row["kind"], "host_file")
        self.assertEqual(row["host_path"], str(path))
        self.assertEqual(row["container_path"], "/etc/resolv.conf")
        self.assertEqual(row["mode_before_cleanup"], "0644")
        self.assertRegex(row["sha256_before_cleanup"], r"^[0-9a-f]{64}$")
        self.assertEqual(row["removal_returncode"], 0)
        self.assertTrue(row["post_remove_absent"])
        self.assertFalse(path.exists() or path.is_symlink())

    def test_resolver_mode_or_content_drift_fails_cleanup_after_removal(self):
        cases = (
            ("badmode001", isolation.DNS_RESOLVER_CONTENT, 0o666),
            ("badbody002", "nameserver 127.0.0.1\n", 0o644),
        )
        for run_id, content, mode in cases:
            path = Path("/tmp") / f"go-edge-isolation-resolver-{run_id}.conf"
            self.assertFalse(path.exists() or path.is_symlink())
            path.write_text(content, encoding="utf-8")
            path.chmod(mode)
            with self.subTest(run_id=run_id):
                cleanup = isolation.cleanup_isolation_resources(
                    [], [], None, None, run_id, [path],
                )
                self.assertFalse(cleanup["pass"])
                self.assertEqual(cleanup["inventory"][0]["removal_returncode"], 0)
                self.assertTrue(cleanup["inventory"][0]["post_remove_absent"])
                self.assertFalse(path.exists() or path.is_symlink())

    def test_created_container_and_network_require_zero_remove_and_explicit_absence(self):
        results = [
            owned("container"), completed(), completed(
                1,
                "Error response from daemon: No such container: runtime\n",
                "[]\n",
            ),
            owned("network"), completed(), completed(
                1,
                "Error response from daemon: network network not found\n",
                "[]\n",
            ),
        ]
        with mock.patch.object(isolation, "_cleanup_docker", side_effect=results):
            cleanup = isolation.cleanup_isolation_resources(
                ["runtime"], ["network"], None, None, "run-1",
            )
        self.assertEqual(cleanup["status"], "passed")
        self.assertTrue(cleanup["pass"])
        self.assertEqual(cleanup["resource_count"], 2)
        self.assertTrue(all(row["removal_returncode"] == 0 for row in cleanup["inventory"]))
        self.assertTrue(all(row["post_remove_absent"] is True for row in cleanup["inventory"]))
        self.assertEqual(
            {row["post_remove_absence_reason"] for row in cleanup["inventory"]},
            {"no_such_container", "network_not_found"},
        )
        self.assertTrue(all(row["post_remove_inspect_stdout"] == "[]" for row in cleanup["inventory"]))

    def test_remove_failure_is_not_hidden_by_later_absence(self):
        results = [
            owned("container"), completed(1, "busy"), completed(
                1,
                "Error response from daemon: No such container: runtime\n",
                "[]\n",
            ),
        ]
        with mock.patch.object(isolation, "_cleanup_docker", side_effect=results):
            cleanup = isolation.cleanup_isolation_resources(
                ["runtime"], [], None, None, "run-1",
            )
        self.assertFalse(cleanup["pass"])
        self.assertEqual(cleanup["status"], "failed")
        self.assertEqual(cleanup["inventory"][0]["removal_returncode"], 1)

    def test_daemon_error_is_not_accepted_as_post_remove_absence(self):
        results = [owned("container"), completed(), completed(125, "daemon unavailable")]
        with mock.patch.object(isolation, "_cleanup_docker", side_effect=results):
            cleanup = isolation.cleanup_isolation_resources(
                ["runtime"], [], None, None, "run-1",
            )
        self.assertFalse(cleanup["pass"])
        self.assertFalse(cleanup["inventory"][0]["post_remove_absent"])

    def test_unrelated_not_found_errors_are_not_absence_evidence(self):
        cases = (
            ("container", "authorization plugin not found"),
            ("network", "registry server not found"),
            ("container", "Error response from daemon: No such container: another-name"),
            ("network", "Error response from daemon: network another-name not found"),
        )
        for kind, stderr in cases:
            with self.subTest(kind=kind, stderr=stderr):
                evidence = isolation._docker_absence_evidence(
                    completed(1, stderr + "\n", "[]\n"), kind, "runtime",
                )
                self.assertFalse(evidence["post_remove_absent"])
                self.assertEqual(evidence["post_remove_absence_reason"], "unconfirmed")

    def test_absence_requires_typed_inspect_empty_array_stdout(self):
        for stdout in ("", "{}\n", "unexpected\n"):
            with self.subTest(stdout=stdout):
                evidence = isolation._docker_absence_evidence(
                    completed(
                        1,
                        "Error response from daemon: No such container: runtime\n",
                        stdout,
                    ),
                    "container", "runtime",
                )
                self.assertFalse(evidence["post_remove_absent"])

    def test_foreign_run_label_is_never_removed(self):
        with mock.patch.object(
            isolation, "_cleanup_docker",
            side_effect=[owned("container", "other-run"), owned("container", "other-run")],
        ) as command:
            cleanup = isolation.cleanup_isolation_resources(
                ["runtime"], [], None, None, "run-1",
            )
        row = cleanup["inventory"][0]
        self.assertFalse(cleanup["pass"])
        self.assertFalse(row["ownership_verified"])
        self.assertIsNone(row["removal_returncode"])
        self.assertEqual(command.call_count, 2)

    def test_host_server_shutdown_and_thread_absence_are_inventory_evidence(self):
        class Socket:
            def fileno(self):
                return -1

        class Server:
            socket = Socket()

            def shutdown(self):
                return None

            def server_close(self):
                return None

        class Thread:
            def join(self, timeout):
                self.timeout = timeout

            def is_alive(self):
                return False

        cleanup = isolation.cleanup_isolation_resources(
            [], [], Server(), Thread(), "run-1",
        )
        self.assertTrue(cleanup["pass"])
        self.assertEqual(cleanup["inventory"][0]["kind"], "host_http_server")
        self.assertTrue(cleanup["inventory"][0]["post_remove_absent"])

    def test_cleanup_mutations_prevent_final_pass(self):
        valid = {"status": "passed", "pass": True, "inventory": []}
        self.assertEqual(isolation.isolation_final_status(True, valid), "passed")
        for mutation in (
            {"status": "failed", "pass": False, "inventory": []},
            {"status": "passed", "inventory": []},
            {"status": "passed", "pass": 1, "inventory": []},
        ):
            self.assertEqual(isolation.isolation_final_status(True, mutation), "failed")
        self.assertEqual(isolation.isolation_final_status(False, valid), "failed")


if __name__ == "__main__":
    unittest.main()

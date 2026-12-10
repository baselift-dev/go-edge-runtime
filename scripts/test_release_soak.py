#!/usr/bin/env python3
"""Credential-free tests for release_soak protocol and process evidence."""

import copy
import hashlib
import json
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import ast
from datetime import datetime, timezone
from unittest import mock
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_soak as soak


def assert_no_sentinel_recursive(testcase, value, *sentinels):
    """Assert that no nested key, value, or rendered exception leaks a sentinel."""
    pending = [value]
    rendered = []
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, (list, tuple, set)):
            pending.extend(item)
        else:
            rendered.append(str(item))
    archived = "\n".join(rendered)
    for sentinel in sentinels:
        testcase.assertNotIn(sentinel, archived)


def server_frame(opcode, payload=b""):
    payload = bytes(payload)
    if len(payload) < 126:
        size = bytes([len(payload)])
    elif len(payload) < 1 << 16:
        size = bytes([126]) + struct.pack("!H", len(payload))
    else:
        size = bytes([127]) + struct.pack("!Q", len(payload))
    return bytes([0x80 | opcode]) + size + payload


def zombie(pid, start):
    return {
        "identity": f"{pid}:{start}", "host_pid": pid, "start_time_ticks": start,
        "ppid": 1, "uid": 65532, "stat": "Z", "comm": "deno",
    }


def sample(elapsed, *processes):
    return {
        "elapsed_seconds": elapsed,
        "observation_started_elapsed_seconds": elapsed,
        "observation_finished_elapsed_seconds": elapsed,
        "processes": {"zombie_processes": list(processes)},
    }


def soak_args(**changes):
    values = {
        "output": "reports/unit-soak.json",
        "overwrite": False,
        "duration": 1.0,
        "run_id": "unit-soak",
        "s3_bucket": "edge-soak-unit-test",
        "image": "candidate:local",
        "roll_interval": .25,
        "sample_interval": .1,
        "process_sample_interval": .1,
        "diagnostics_interval": "5s",
        "drain_delay": 0.0,
        "drain_timeout": 90.0,
        "websocket_idle": 65.0,
        "minimum_scenario_successes": 1,
        "network": "network-ref",
        "s3_container": "s3-ref",
        "s3_access_key": "access",
        "s3_secret_key": "secret",
        "rate_scale": 1.0,
        "cpus": "1",
        "memory": "4g",
        "memory_swap": "4g",
        "pids_limit": 32,
        "keep_containers": False,
    }
    values.update(changes)
    return SimpleNamespace(**values)


class SourceSnapshotTests(unittest.TestCase):
    def test_inventory_is_exact_and_stable_document_drift_changes_snapshot(self):
        stable_documents = (
            "docs/PRODUCTION_RELEASE_GATE.md",
            "docs/COMPATIBILITY.md",
            "docs/MULTI_TENANT_ISOLATION.md",
            "docs/S3_AWS_MATRIX.md",
        )
        self.assertEqual(soak.REQUIRED_STABLE_DOCUMENTS, stable_documents)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base_files = (
                "go.mod", "go.sum", "Dockerfile", ".dockerignore",
                "compose.yaml",
            )
            for name in (*base_files, *stable_documents):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(name + "\n")
            source_files = (
                "cmd/edge-runtime/main.go",
                "internal/runtime/runtime.go",
                "engine/package.py",
                "integration/functions/main/index.ts",
                "scripts/probe.py",
            )
            for name in source_files:
                source = root / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text(name + "\n")
            ignored = root / "docs" / "generated-draft.md"
            ignored.write_text("not a release input\n")

            before = soak.source_snapshot(root)
            expected = {
                *base_files, *stable_documents,
                *source_files,
            }
            self.assertEqual(set(before), expected)
            self.assertNotIn("docs/generated-draft.md", before)

            stable = root / stable_documents[0]
            stable.write_text("changed release contract\n")
            after = soak.source_snapshot(root)
            self.assertEqual(set(after), expected)
            self.assertNotEqual(before, after)
            self.assertNotEqual(
                before[stable_documents[0]],
                after[stable_documents[0]],
            )


class DockerCommandRedactionTests(unittest.TestCase):
    STDOUT = "DOCKER_STDOUT_SENTINEL"
    STDERR = "DOCKER_STDERR_SENTINEL"
    ARGV = "DOCKER_ARGV_SENTINEL"

    def test_nonzero_result_is_hashed_before_exception_crosses_boundary(self):
        result = SimpleNamespace(
            returncode=17, stdout=self.STDOUT, stderr=self.STDERR,
        )
        with (
            mock.patch.object(soak, "run", return_value=result),
            self.assertRaises(RuntimeError) as caught,
        ):
            soak.docker("stats", self.ARGV)
        assert_no_sentinel_recursive(
            self, caught.exception, self.STDOUT, self.STDERR, self.ARGV,
        )
        message = str(caught.exception)
        self.assertIn(hashlib.sha256(self.STDOUT.encode()).hexdigest(), message)
        self.assertIn(hashlib.sha256(self.STDERR.encode()).hexdigest(), message)

    def test_timeout_argv_and_partial_streams_are_hashed_or_omitted(self):
        timeout = subprocess.TimeoutExpired(
            ["docker", "stats", self.ARGV], 20,
            output=self.STDOUT, stderr=self.STDERR,
        )
        with (
            mock.patch.object(soak, "run", side_effect=timeout),
            self.assertRaises(RuntimeError) as caught,
        ):
            soak.docker("stats", self.ARGV)
        assert_no_sentinel_recursive(
            self, caught.exception, self.STDOUT, self.STDERR, self.ARGV,
        )
        message = str(caught.exception)
        self.assertIn(hashlib.sha256(self.STDOUT.encode()).hexdigest(), message)
        self.assertIn(hashlib.sha256(self.STDERR.encode()).hexdigest(), message)

    def test_invalid_docker_top_output_is_hashed_before_persistence(self):
        result = SimpleNamespace(
            returncode=0,
            stdout="PID PPID UID STAT COMMAND\n" + self.STDOUT + "\n",
            stderr=self.STDERR,
        )
        with (
            mock.patch.object(soak, "docker", return_value=result),
            self.assertRaises(RuntimeError) as caught,
        ):
            soak.Soak.process_snapshot({"name": "candidate"})
        assert_no_sentinel_recursive(
            self, caught.exception, self.STDOUT, self.STDERR,
        )


class SupportContainerEvidenceTests(unittest.TestCase):
    CONTAINER_ID = "1" * 64
    IMAGE_ID = "sha256:" + "2" * 64
    NETWORK_ID = "3" * 64
    ENDPOINT_ID = "4" * 64
    IMAGE_REF = "quay.io/minio/minio:release@sha256:" + "5" * 64
    REPO_DIGEST = "quay.io/minio/minio@sha256:" + "5" * 64

    def inspect_values(self):
        container = {
            "Id": self.CONTAINER_ID,
            "Name": "/s3-service",
            "State": {"Running": True, "StartedAt": "2026-10-08T12:00:00.123456789Z"},
            "RestartCount": 0,
            "Image": self.IMAGE_ID,
            "Config": {
                "Image": self.IMAGE_REF,
                "Cmd": ["server", "/data", "--console-address", ":9001"],
                "Entrypoint": ["/usr/bin/docker-entrypoint.sh"],
                "WorkingDir": "/",
                "User": "",
                "Env": [
                    "MINIO_ROOT_USER=access",
                    "MINIO_ROOT_PASSWORD=secret",
                    "MINIO_BROWSER=on",
                ],
            },
            "HostConfig": {
                "Init": True,
                "NanoCpus": 1_000_000_000,
                "Memory": 512 * 1024 ** 2,
                "PidsLimit": 128,
                "NetworkMode": "network-ref",
                "PortBindings": {
                    "9000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "19082"}],
                },
            },
            "NetworkSettings": {"Networks": {
                "soak-network": {
                    "NetworkID": self.NETWORK_ID,
                    "EndpointID": self.ENDPOINT_ID,
                },
            }},
        }
        image = {
            "Id": self.IMAGE_ID,
            "RepoDigests": [self.REPO_DIGEST],
            "Config": {
                "Entrypoint": ["/usr/bin/docker-entrypoint.sh"],
                "WorkingDir": "/",
                "User": "",
                "Env": ["MINIO_BROWSER=on"],
            },
        }
        network = {
            "Id": self.NETWORK_ID,
            "Name": "soak-network",
            "Containers": {
                self.CONTAINER_ID: {
                    "Name": "s3-service", "EndpointID": self.ENDPOINT_ID,
                },
            },
        }
        return container, image, network

    def inspect(self, container, image, network):
        payloads = {
            ("inspect", "s3-ref"): container,
            ("image", "inspect", self.IMAGE_REF): image,
            ("network", "inspect", "network-ref"): network,
        }

        def invoke(*arguments, **_kwargs):
            return SimpleNamespace(stdout=json.dumps([payloads[arguments]]), returncode=0)

        with mock.patch.object(soak, "docker", side_effect=invoke):
            return soak.inspect_support_container(
                "s3-ref", "network-ref", "access", "secret",
            )

    def test_inspection_records_immutable_container_image_and_network(self):
        container, image, network = self.inspect_values()
        evidence = self.inspect(container, image, network)
        self.assertEqual(evidence["container"]["id"], self.CONTAINER_ID)
        self.assertEqual(evidence["image"]["repo_digests"], [self.REPO_DIGEST])
        self.assertEqual(evidence["network"]["id"], self.NETWORK_ID)
        contract = evidence["launch_contract"]
        self.assertTrue(contract["consistent"])
        self.assertEqual(contract["init"]["actual"], True)
        self.assertEqual(contract["command"]["actual"], soak.MINIO_SUPPORT_COMMAND)
        self.assertEqual(contract["limits"]["actual"], soak.MINIO_SUPPORT_LIMITS)
        self.assertEqual(
            contract["entrypoint"]["actual"], ["/usr/bin/docker-entrypoint.sh"],
        )
        self.assertEqual(contract["working_dir"]["actual"], "/")
        self.assertEqual(contract["user"]["actual"], "")
        self.assertEqual(
            contract["environment_sha256"]["actual"],
            {
                "MINIO_ROOT_USER": soak.hashlib.sha256(b"access").hexdigest(),
                "MINIO_ROOT_PASSWORD": soak.hashlib.sha256(b"secret").hexdigest(),
            },
        )
        complete_environment = contract["complete_environment_sha256"]
        self.assertEqual(
            complete_environment["canonicalization"],
            soak.MINIO_ENVIRONMENT_CANONICALIZATION,
        )
        self.assertEqual(
            complete_environment["expected"], complete_environment["actual"],
        )
        self.assertEqual(complete_environment["image_default_count"], 1)
        self.assertEqual(complete_environment["expected_count"], 3)
        self.assertEqual(complete_environment["actual_count"], 3)
        self.assertEqual(
            complete_environment["override_names"], list(soak.MINIO_CREDENTIAL_ENV),
        )
        serialized = json.dumps(evidence)
        self.assertNotIn("access", serialized)
        self.assertNotIn("secret", serialized)

    def test_rfc3339_nano_accepts_one_to_nine_digits_and_rejects_ten(self):
        for width in range(1, 10):
            timestamp = "2026-10-08T12:00:00." + ("1" * width) + "Z"
            with self.subTest(parser="UTC report timestamp", width=width):
                self.assertTrue(soak.valid_utc_timestamp(timestamp))
                parsed = soak._utc_timestamp_value(timestamp)
                self.assertEqual(parsed.tzinfo, soak.timezone.utc)
                self.assertEqual(parsed.microsecond, int(("1" * width + "000000")[:6]))
            with self.subTest(parser="Docker started-at", width=width):
                container, image, network = self.inspect_values()
                container["State"]["StartedAt"] = timestamp
                evidence = self.inspect(container, image, network)
                self.assertEqual(evidence["container"]["started_at"], timestamp)

        invalid = "2026-10-08T12:00:00.1234567890Z"
        self.assertFalse(soak.valid_utc_timestamp(invalid))
        self.assertTrue(
            soak.valid_utc_timestamp("2026-10-08T12:00:00.123456789+00:00"),
        )
        self.assertFalse(
            soak.valid_utc_timestamp("2026-10-08T12:00:00.123456789+01:00"),
        )
        container, image, network = self.inspect_values()
        container["State"]["StartedAt"] = invalid
        with self.assertRaisesRegex(RuntimeError, "invalid start time"):
            self.inspect(container, image, network)

    def test_complete_environment_hash_is_order_independent(self):
        container, image, network = self.inspect_values()
        baseline = self.inspect(container, image, network)
        container["Config"]["Env"].reverse()
        image["Config"]["Env"].reverse()
        reordered = self.inspect(container, image, network)
        self.assertEqual(
            reordered["launch_contract"]["complete_environment_sha256"],
            baseline["launch_contract"]["complete_environment_sha256"],
        )

    def test_inspection_fails_closed_for_image_network_and_state_mutations(self):
        for label, mutate, message in (
            (
                "wrong image",
                lambda container, image, _network: image.update(Id="sha256:" + "9" * 64),
                "differs from its configured image reference",
            ),
            (
                "wrong network",
                lambda container, _image, _network: container["NetworkSettings"]["Networks"]
                ["soak-network"].update(NetworkID="8" * 64),
                "not attached to the requested Docker network",
            ),
            (
                "not running",
                lambda container, _image, _network: container["State"].update(Running=False),
                "is not running",
            ),
            (
                "restarted",
                lambda container, _image, _network: container.update(RestartCount=1),
                "has restarted",
            ),
            (
                "no init",
                lambda container, _image, _network: container["HostConfig"].update(Init=False),
                "not using Docker init",
            ),
            (
                "wrong command",
                lambda container, _image, _network: container["Config"].update(Cmd=["server"]),
                "command differs",
            ),
            (
                "wrong limits",
                lambda container, _image, _network: container["HostConfig"].update(Memory=1),
                "limits differ",
            ),
            (
                "wrong entrypoint",
                lambda container, _image, _network: container["Config"].update(
                    Entrypoint=["/bin/sh"],
                ),
                "entrypoint differs",
            ),
            (
                "wrong working directory",
                lambda container, _image, _network: container["Config"].update(
                    WorkingDir="/tmp",
                ),
                "working directory differs",
            ),
            (
                "wrong user",
                lambda container, _image, _network: container["Config"].update(User="1000"),
                "user differs",
            ),
            (
                "extra environment",
                lambda container, _image, _network: container["Config"]["Env"].append(
                    "MINIO_DOMAIN=example.invalid",
                ),
                "environment differs",
            ),
            (
                "image environment drift",
                lambda _container, image, _network: image["Config"]["Env"].append(
                    "MINIO_BROWSER_REDIRECT_URL=http://example.invalid",
                ),
                "environment differs",
            ),
            (
                "credential inherited from image",
                lambda _container, image, _network: image["Config"]["Env"].append(
                    "MINIO_ROOT_USER=image-default",
                ),
                "default environment defines MinIO root credentials",
            ),
            (
                "duplicate container environment",
                lambda container, _image, _network: container["Config"]["Env"].append(
                    "MINIO_BROWSER=off",
                ),
                "duplicate name",
            ),
            (
                "wrong credential",
                lambda container, _image, _network: container["Config"].update(
                    Env=["MINIO_ROOT_USER=wrong", "MINIO_ROOT_PASSWORD=secret"],
                ),
                "credential hashes differ",
            ),
        ):
            with self.subTest(label=label):
                container, image, network = self.inspect_values()
                mutate(container, image, network)
                with self.assertRaisesRegex(RuntimeError, message):
                    self.inspect(container, image, network)

    def test_inspection_rejects_malformed_docker_output(self):
        with (
            mock.patch.object(
                soak, "docker", return_value=SimpleNamespace(stdout="{}", returncode=0),
            ),
            self.assertRaisesRegex(RuntimeError, "exactly one object"),
        ):
            soak.inspect_support_container(
                "s3-ref", "network-ref", "access", "secret",
            )

    def test_soak_initialization_persists_support_evidence(self):
        container, image, network = self.inspect_values()
        evidence = self.inspect(container, image, network)
        args = soak_args(
            run_id="support-evidence-test", s3_bucket="edge-soak-support-test",
        )

        def docker_command(*arguments, **_kwargs):
            if arguments[:2] == ("image", "inspect"):
                return SimpleNamespace(
                    stdout=f"{self.IMAGE_ID} {json.dumps([self.REPO_DIGEST])}\n",
                    returncode=0,
                )
            if arguments[:1] == ("version",):
                return SimpleNamespace(stdout="28.0.0\n", returncode=0)
            raise AssertionError(arguments)

        with tempfile.TemporaryDirectory() as directory:
            with (
                mock.patch.object(soak, "ROOT", Path(directory)),
                mock.patch.object(soak, "source_snapshot", return_value={"source": "digest"}),
                mock.patch.object(soak, "inspect_support_container", return_value=evidence),
                mock.patch.object(soak, "docker", side_effect=docker_command),
            ):
                runner = soak.Soak(args)
        self.assertEqual(runner.state["environment"]["support_container"], evidence)
        self.assertEqual(runner.state["requested_config"], {
            "image": "candidate:local",
            "duration_seconds": 1.0,
            "roll_interval_seconds": .25,
            "sample_interval_seconds": .1,
            "process_sample_interval_seconds": .1,
            "diagnostics_interval": "5s",
            "drain_delay_seconds": 0.0,
            "drain_timeout_seconds": 90.0,
            "websocket_idle_seconds": 65.0,
            "rate_scale": 1.0,
            "minimum_scenario_successes": 1,
            "network": "network-ref",
            "s3_bucket": "edge-soak-support-test",
            "s3_container": "s3-ref",
            "cpus": "1",
            "memory": "4g",
            "memory_swap": "4g",
            "pids_limit": 32,
            "output": "reports/unit-soak.json",
            "run_id": "support-evidence-test",
            "keep_containers": False,
            "overwrite": False,
            "s3_access_key_sha256": soak.hashlib.sha256(b"access").hexdigest(),
            "s3_secret_key_sha256": soak.hashlib.sha256(b"secret").hexdigest(),
        })
        self.assertEqual(runner.state["config"]["docker_limits"], {
            "nano_cpus": 1_000_000_000,
            "memory_bytes": 4 * 1024 ** 3,
            "memory_swap_bytes": 4 * 1024 ** 3,
            "pids_limit": 32,
        })

    def test_production_qualification_records_and_rejects_keep_containers(self):
        _, _, _ = self.inspect_values()
        evidence = {
            "network": {
                "requested_ref": "network-ref", "id": self.NETWORK_ID,
                "name": "soak-network", "attached": True,
                "endpoint_id": self.ENDPOINT_ID,
            },
        }
        args = soak_args(
            duration=24 * 3600, roll_interval=6 * 3600,
            sample_interval=30, process_sample_interval=5,
            minimum_scenario_successes=100, keep_containers=True,
            run_id="keep-production-test", s3_bucket="edge-soak-keep-production",
        )

        def docker_command(*arguments, **_kwargs):
            if arguments[:2] == ("image", "inspect"):
                return SimpleNamespace(
                    stdout=f"{self.IMAGE_ID} {json.dumps([self.REPO_DIGEST])}\n",
                    returncode=0,
                )
            if arguments[:1] == ("version",):
                return SimpleNamespace(stdout="28.0.0\n", returncode=0)
            raise AssertionError(arguments)

        with tempfile.TemporaryDirectory() as directory:
            with (
                mock.patch.object(soak, "ROOT", Path(directory)),
                mock.patch.object(soak, "source_snapshot", return_value={"source": "digest"}),
                mock.patch.object(soak, "inspect_support_container", return_value=evidence),
                mock.patch.object(soak, "docker", side_effect=docker_command),
            ):
                runner = soak.Soak(args)
        self.assertTrue(runner.qualification)
        self.assertTrue(runner.state["production_qualification"])
        self.assertTrue(runner.state["requested_config"]["keep_containers"])
        self.assertEqual(
            [row["scenario"] for row in runner.state["errors"]],
            ["keep-containers"],
        )


class CandidateContainerEvidenceTests(unittest.TestCase):
    IMAGE_ID = "sha256:" + "a" * 64
    NETWORK_ID = "b" * 64
    ENDPOINT_ID = "c" * 64
    CONTAINER_ID = "d" * 64
    VOLUME = "go-edge-release-soak-state-candidate-run-1"
    OWNERSHIP = "1" * 32

    def runtime(self, functions_source="/workspace/functions", diagnostics_source="/workspace/diagnostics"):
        mountpoint = f"/var/lib/docker/volumes/{self.VOLUME}/_data"
        return soak.candidate_runtime_expectations(
            "edge-soak-candidate", "5s", functions_source, diagnostics_source,
            self.VOLUME, hashlib.sha256(mountpoint.encode()).hexdigest(),
        )

    def detail(self, runtime=None):
        runtime = runtime or self.runtime()
        return {
            "Id": self.CONTAINER_ID,
            "Name": "/candidate-1",
            "Image": self.IMAGE_ID,
            "RestartCount": 0,
            "State": {
                "Running": True, "StartedAt": "2026-10-08T20:00:00Z",
                "Pid": 12345,
            },
            "Config": {
                "Image": self.IMAGE_ID,
                "Labels": {
                    soak.RELEASE_SOAK_RUN_LABEL: "candidate-run",
                    soak.RELEASE_SOAK_GENERATION_LABEL: "1",
                    soak.RELEASE_SOAK_KIND_LABEL: soak.CANDIDATE_CONTAINER_KIND,
                    soak.RELEASE_SOAK_OWNERSHIP_LABEL: self.OWNERSHIP,
                },
                "Entrypoint": list(runtime["entrypoint"]),
                "Cmd": list(runtime["command"]),
                "WorkingDir": runtime["working_dir"],
                "User": runtime["user"],
                "Env": [
                    *(f"{name}={value}" for name, value in runtime["required_environment"].items()),
                    "PATH=/usr/local/bin:/usr/bin:/bin",
                ],
            },
            "HostConfig": {
                "NanoCpus": 2_000_000_000,
                "Memory": 1024 ** 3,
                "MemorySwap": 1024 ** 3,
                "PidsLimit": 256,
                "NetworkMode": "network-ref",
                "Init": True,
                "ReadonlyRootfs": runtime["readonly_rootfs"],
                "CapDrop": list(runtime["cap_drop"]),
                "CapAdd": list(runtime["cap_add"]),
                "Privileged": runtime["privileged"],
                "SecurityOpt": list(runtime["security_opt"]),
                "Tmpfs": dict(runtime["tmpfs"]),
                "PortBindings": {
                    "9000/tcp": [{"HostIp": "127.0.0.1", "HostPort": ""}],
                },
                "Mounts": [{
                    "Type": "volume", "Source": self.VOLUME,
                    "Target": soak.CANDIDATE_STATE_DIR,
                    "VolumeOptions": {"DriverConfig": {}, "NoCopy": True},
                }],
            },
            "NetworkSettings": {"Networks": {
                "soak-network": {
                    "NetworkID": self.NETWORK_ID,
                    "EndpointID": self.ENDPOINT_ID,
                },
            }, "Ports": {
                "9000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "49152"}],
            }},
            "Mounts": [({
                "Type": "bind", "Source": row["source"],
                "Destination": row["destination"], "Mode": row["mode"],
                "RW": row["rw"], "Propagation": row["propagation"],
            } if row["type"] == "bind" else {
                "Type": "volume", "Name": row["name"], "Driver": row["driver"],
                "Source": f"/var/lib/docker/volumes/{row['name']}/_data",
                "Destination": row["destination"], "Mode": row["mode"],
                "RW": row["rw"], "Propagation": row["propagation"],
            }) for row in runtime["mounts"]],
        }

    def evidence(self, detail=None, runtime=None):
        runtime = runtime or self.runtime()
        return soak.candidate_container_evidence(
            detail or self.detail(runtime), "candidate-1", 1, "candidate-run",
            self.OWNERSHIP, self.IMAGE_ID,
            {
                "requested_ref": "network-ref", "name": "soak-network",
                "id": self.NETWORK_ID,
            },
            {
                "nano_cpus": 2_000_000_000,
                "memory_bytes": 1024 ** 3,
                "memory_swap_bytes": 1024 ** 3,
                "pids_limit": 256,
            },
            runtime,
        )

    def test_candidate_inspect_binds_image_network_and_actual_limits(self):
        evidence = self.evidence()
        self.assertEqual(evidence["id"], self.CONTAINER_ID)
        self.assertTrue(evidence["image"]["consistent"])
        self.assertEqual(evidence["network"]["id"], self.NETWORK_ID)
        self.assertEqual(evidence["limits"]["actual"], {
            "nano_cpus": 2_000_000_000,
            "memory_bytes": 1024 ** 3,
            "memory_swap_bytes": 1024 ** 3,
            "pids_limit": 256,
        })
        self.assertTrue(evidence["runtime"]["consistent"])
        self.assertEqual(
            evidence["runtime"]["cap_add"]["actual"], soak.CANDIDATE_CAP_ADD,
        )
        self.assertEqual(evidence["runtime"]["user"]["actual"], "0:0")
        self.assertTrue(evidence["runtime"]["readonly_rootfs"]["actual"])
        self.assertEqual(evidence["runtime"]["cap_drop"]["actual"], ["ALL"])
        self.assertFalse(evidence["runtime"]["privileged"]["actual"])
        self.assertEqual(
            evidence["runtime"]["security_opt"]["actual"],
            ["no-new-privileges=true"],
        )
        self.assertEqual(evidence["runtime"]["tmpfs"]["actual"], soak.CANDIDATE_TMPFS)
        self.assertEqual(
            evidence["runtime"]["required_environment"]["actual"],
            self.runtime()["required_environment"],
        )
        self.assertEqual(evidence["runtime"]["port_binding"]["actual_host_port"], "49152")

    def test_candidate_inspect_fails_closed_on_contract_drift(self):
        cases = (
            (
                "image",
                lambda row: row.update(Image="sha256:" + "e" * 64),
                "image differs",
            ),
            (
                "cpu",
                lambda row: row["HostConfig"].update(NanoCpus=1_000_000_000),
                "limits differ",
            ),
            (
                "memory swap",
                lambda row: row["HostConfig"].update(MemorySwap=2 * 1024 ** 3),
                "limits differ",
            ),
            (
                "network",
                lambda row: row["NetworkSettings"]["Networks"]["soak-network"].update(
                    NetworkID="f" * 64,
                ),
                "resolved soak network",
            ),
            (
                "label",
                lambda row: row["Config"].update(Labels={}),
                "ownership labels",
            ),
            (
                "restart",
                lambda row: row.update(RestartCount=1),
                "restarted",
            ),
            (
                "init",
                lambda row: row["HostConfig"].update(Init=False),
                "Docker init differs",
            ),
            (
                "entrypoint",
                lambda row: row["Config"].update(Entrypoint=["/bin/sh"]),
                "entrypoint differs",
            ),
            (
                "command",
                lambda row: row["Config"].update(Cmd=["start"]),
                "command differs",
            ),
            (
                "required environment",
                lambda row: row["Config"].update(Env=["PATH=/usr/bin"]),
                "required environment",
            ),
            (
                "container user",
                lambda row: row["Config"].update(User=""),
                "container user differs",
            ),
            (
                "writable rootfs",
                lambda row: row["HostConfig"].update(ReadonlyRootfs=False),
                "read-only root filesystem differs",
            ),
            (
                "missing cap drop",
                lambda row: row["HostConfig"].update(CapDrop=[]),
                "dropped capabilities differ",
            ),
            (
                "extra cap drop",
                lambda row: row["HostConfig"].update(CapDrop=["ALL", "NET_RAW"]),
                "dropped capabilities differ",
            ),
            (
                "missing capability",
                lambda row: row["HostConfig"].update(CapAdd=soak.CANDIDATE_CAP_ADD[:-1]),
                "capabilities differ",
            ),
            (
                "extra capability",
                lambda row: row["HostConfig"].update(
                    CapAdd=[*soak.CANDIDATE_CAP_ADD, "SYS_ADMIN"],
                ),
                "capabilities differ",
            ),
            (
                "privileged",
                lambda row: row["HostConfig"].update(Privileged=True),
                "privileged mode differs",
            ),
            (
                "missing no-new-privileges",
                lambda row: row["HostConfig"].update(SecurityOpt=[]),
                "security options differ",
            ),
            (
                "extra security option",
                lambda row: row["HostConfig"].update(
                    SecurityOpt=["no-new-privileges=true", "label=disable"],
                ),
                "security options differ",
            ),
            (
                "missing tmpfs",
                lambda row: row["HostConfig"].update(Tmpfs={"/tmp": soak.CANDIDATE_TMPFS["/tmp"]}),
                "tmpfs mounts differ",
            ),
            (
                "changed tmpfs",
                lambda row: row["HostConfig"]["Tmpfs"].update(
                    {"/tmp": "rw,nosuid,nodev,noexec,mode=1777,size=512m"},
                ),
                "tmpfs mounts differ",
            ),
            (
                "extra tmpfs",
                lambda row: row["HostConfig"]["Tmpfs"].update({"/var/tmp": "rw,size=1m"}),
                "tmpfs mounts differ",
            ),
            (
                "public port",
                lambda row: row["NetworkSettings"]["Ports"]["9000/tcp"][0].update(
                    HostIp="0.0.0.0",
                ),
                "dynamic loopback port",
            ),
            (
                "mount",
                lambda row: row["Mounts"][0].update(RW=not row["Mounts"][0]["RW"]),
                "mounts differ",
            ),
            (
                "volume nocopy",
                lambda row: row["HostConfig"]["Mounts"][0]["VolumeOptions"].update(
                    NoCopy=False,
                ),
                "volume-nocopy",
            ),
            (
                "volume driver config",
                lambda row: row["HostConfig"]["Mounts"][0]["VolumeOptions"].update(
                    DriverConfig={"Name": "other", "Options": {}},
                ),
                "volume-nocopy",
            ),
            (
                "extra volume mount field",
                lambda row: row["HostConfig"]["Mounts"][0].update(ReadOnly=False),
                "volume-nocopy",
            ),
            (
                "extra resolved mount field",
                lambda row: row["Mounts"][2].update(Unexpected=False),
                "mounts differ",
            ),
            (
                "volume host source relationship",
                lambda row: next(
                    mount for mount in row["Mounts"] if mount["Type"] == "volume"
                ).update(Source="/var/lib/docker/volumes/wrong/_data"),
                "state volume source",
            ),
            (
                "ownership nonce",
                lambda row: row["Config"]["Labels"].update({
                    soak.RELEASE_SOAK_OWNERSHIP_LABEL: "f" * 32,
                }),
                "ownership labels",
            ),
        )
        for label, mutate, message in cases:
            with self.subTest(label=label):
                detail = self.detail()
                mutate(detail)
                with self.assertRaisesRegex(RuntimeError, message):
                    self.evidence(detail)

    def test_pre_stop_contract_revalidates_launch_identity_and_persists_raw_fields(self):
        runner = object.__new__(soak.Soak)
        runner.run_id = "candidate-run"
        runner.observation_started = time.monotonic() - 1
        runner.image_id = self.IMAGE_ID
        runner.support_container = {"network": {
            "requested_ref": "network-ref", "name": "soak-network",
            "id": self.NETWORK_ID,
        }}
        runner.requested_limits = {
            "nano_cpus": 2_000_000_000,
            "memory_bytes": 1024 ** 3,
            "memory_swap_bytes": 1024 ** 3,
            "pids_limit": 256,
        }
        with tempfile.TemporaryDirectory() as directory:
            runtime = self.runtime(
                Path(directory) / "functions", Path(directory) / "generation-1",
            )
            launch = self.evidence(self.detail(runtime), runtime)
            launch["status"] = "passed"
            diagnostic = Path(directory) / "generation-1" / "host.json"
            target = {
                "name": "candidate-1", "generation": 1,
                "diagnostic_file": str(diagnostic), "launch_evidence": launch,
                "runtime_expected": runtime, "ownership_nonce": self.OWNERSHIP,
            }
            result = SimpleNamespace(
                stdout=json.dumps([self.detail(runtime)]), returncode=0, stderr="",
            )
            with (
                mock.patch.object(soak, "ROOT", Path(directory)),
                mock.patch.object(soak, "docker", return_value=result),
            ):
                contract = runner.inspect_candidate_final_contract(target)
                artifact = Path(directory) / contract["inspect_artifact"]["path"]
                self.assertEqual(contract["inspect_artifact"]["sha256"], soak.digest(artifact))
                raw = json.loads(artifact.read_text())
        self.assertEqual(contract["status"], "passed")
        self.assertTrue(contract["launch_contract_consistent"])
        self.assertEqual(raw["Id"], self.CONTAINER_ID)
        self.assertEqual(raw["HostConfig"]["NanoCpus"], 2_000_000_000)
        self.assertEqual(raw["Config"]["Cmd"], soak.CANDIDATE_COMMAND)
        self.assertNotIn("Env", raw["Config"])
        self.assertEqual(raw["Config"]["User"], "0:0")
        self.assertEqual(set(raw["EnvironmentProof"]), {
            "canonical_sha256", "entry_count", "names", "required_value_sha256",
        })
        self.assertEqual(
            raw["EnvironmentProof"]["canonical_sha256"],
            contract["runtime"]["complete_environment_sha256"]["actual"],
        )
        self.assertEqual(
            raw["EnvironmentProof"]["names"],
            contract["runtime"]["environment_names"]["actual"],
        )
        self.assertNotIn("PATH=/", json.dumps(raw))
        self.assertEqual(raw["HostConfig"]["Init"], True)
        self.assertTrue(raw["HostConfig"]["ReadonlyRootfs"])
        self.assertEqual(raw["HostConfig"]["CapDrop"], ["ALL"])
        self.assertEqual(raw["HostConfig"]["CapAdd"], soak.CANDIDATE_CAP_ADD)
        self.assertFalse(raw["HostConfig"]["Privileged"])
        self.assertEqual(raw["HostConfig"]["SecurityOpt"], ["no-new-privileges=true"])
        self.assertEqual(raw["HostConfig"]["Tmpfs"], soak.CANDIDATE_TMPFS)
        self.assertEqual(raw["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostIp"], "127.0.0.1")
        self.assertEqual(len(raw["Mounts"]), 3)
        self.assertEqual(raw["HostConfig"]["Mounts"], [runtime["volume_nocopy"]])
        self.assertNotIn("/var/lib/docker/volumes", json.dumps(raw))

    def test_pre_stop_contract_rejects_a_replaced_container_id(self):
        launch = self.evidence()
        launch["status"] = "passed"
        detail = self.detail()
        detail["Id"] = "e" * 64
        with self.assertRaisesRegex(RuntimeError, "launch contract: id"):
            soak.candidate_final_contract_evidence(
                detail, launch, "candidate-1", 1, "candidate-run", self.OWNERSHIP,
                self.IMAGE_ID,
                {
                    "requested_ref": "network-ref", "name": "soak-network",
                    "id": self.NETWORK_ID,
                },
                {
                    "nano_cpus": 2_000_000_000,
                    "memory_bytes": 1024 ** 3,
                    "memory_swap_bytes": 1024 ** 3,
                    "pids_limit": 256,
                },
                self.runtime(),
            )

    def test_pre_stop_contract_rejects_complete_environment_drift(self):
        runtime = self.runtime()
        launch = self.evidence(self.detail(runtime), runtime)
        launch["status"] = "passed"
        detail = self.detail(runtime)
        detail["Config"]["Env"].append("UNEXPECTED_AT_PRE_STOP=drift")
        with self.assertRaisesRegex(RuntimeError, "launch contract: runtime"):
            soak.candidate_final_contract_evidence(
                detail, launch, "candidate-1", 1, "candidate-run", self.OWNERSHIP,
                self.IMAGE_ID,
                {
                    "requested_ref": "network-ref", "name": "soak-network",
                    "id": self.NETWORK_ID,
                },
                {
                    "nano_cpus": 2_000_000_000,
                    "memory_bytes": 1024 ** 3,
                    "memory_swap_bytes": 1024 ** 3,
                    "pids_limit": 256,
                },
                runtime,
            )

    def test_invalid_pre_stop_contract_never_persists_environment_artifact(self):
        runner = object.__new__(soak.Soak)
        runner.run_id = "candidate-run"
        runner.observation_started = time.monotonic() - 1
        runner.image_id = self.IMAGE_ID
        runner.support_container = {"network": {
            "requested_ref": "network-ref", "name": "soak-network",
            "id": self.NETWORK_ID,
        }}
        runner.requested_limits = {
            "nano_cpus": 2_000_000_000,
            "memory_bytes": 1024 ** 3,
            "memory_swap_bytes": 1024 ** 3,
            "pids_limit": 256,
        }
        with tempfile.TemporaryDirectory() as directory:
            runtime = self.runtime(
                Path(directory) / "functions", Path(directory) / "generation-1",
            )
            launch = self.evidence(self.detail(runtime), runtime)
            launch["status"] = "passed"
            detail = self.detail(runtime)
            detail["Config"]["Env"].append("SENSITIVE_TEST_VALUE=must-not-be-written")
            diagnostic = Path(directory) / "generation-1" / "host.json"
            target = {
                "name": "candidate-1", "generation": 1,
                "diagnostic_file": str(diagnostic), "launch_evidence": launch,
                "runtime_expected": runtime, "ownership_nonce": self.OWNERSHIP,
            }
            result = SimpleNamespace(stdout=json.dumps([detail]), returncode=0, stderr="")
            with (
                mock.patch.object(soak, "ROOT", Path(directory)),
                mock.patch.object(soak, "docker", return_value=result),
            ):
                contract = runner.inspect_candidate_final_contract(target)
            self.assertEqual(contract["status"], "failed")
            self.assertNotIn("inspect_artifact", contract)
            self.assertFalse(
                (Path(directory) / "generation-1" / "pre-stop-inspect.json").exists(),
            )

    def test_docker_limit_parsers_are_exact(self):
        self.assertEqual(soak.requested_nano_cpus("2.5"), 2_500_000_000)
        self.assertEqual(soak.requested_memory_bytes("1g"), 1024 ** 3)
        self.assertEqual(soak.requested_memory_bytes("512MiB"), 512 * 1024 ** 2)
        for function, value in (
            (soak.requested_nano_cpus, "0"),
            (soak.requested_nano_cpus, "0.0000000001"),
            (soak.requested_memory_bytes, "broken"),
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                function(value)


class ContainerCleanupEvidenceTests(unittest.TestCase):
    OWNERSHIP = "2" * 32

    def runner(self):
        runner = object.__new__(soak.Soak)
        runner.lock = threading.RLock()
        runner.qualification = True
        runner.args = SimpleNamespace(keep_containers=False)
        runner.run_id = "cleanup-test"
        volume = soak.state_volume_name(runner.run_id, 1)
        runner.state = {
            "errors": [],
            "container_removals": [],
            "launches": [{"generation": 1, "name": "candidate", "status": "passed"}],
            "containers": [{"generation": 1, "name": "candidate"}],
            "state_volume_creations": [{
                "generation": 1,
                "volume": volume,
                "ownership_nonce": self.OWNERSHIP,
                "status": "passed", "ownership_verified": True,
                "pre_create_inspect": {
                    "returncode": 1, "stdout": "[]\n",
                    "stderr": (
                        f"Error response from daemon: get {volume}: no such volume\n"
                    ),
                    "not_found": True,
                },
                "create": {
                    "returncode": 0, "stdout": volume + "\n", "stderr": "",
                },
            }],
            "state_volume_removals": [],
        }
        return runner

    def volume_detail(self, runner, generation=1):
        volume = soak.state_volume_name(runner.run_id, generation)
        return {
            "CreatedAt": "2026-10-09T00:00:00Z", "Driver": "local",
            "Labels": {
                soak.RELEASE_SOAK_RUN_LABEL: runner.run_id,
                soak.RELEASE_SOAK_GENERATION_LABEL: str(generation),
                soak.RELEASE_SOAK_KIND_LABEL: soak.CANDIDATE_STATE_VOLUME_KIND,
                soak.RELEASE_SOAK_OWNERSHIP_LABEL: self.OWNERSHIP,
            },
            "Mountpoint": f"/var/lib/docker/volumes/{volume}/_data",
            "Name": volume, "Options": dict(soak.STATE_VOLUME_DRIVER_OPTIONS), "Scope": "local",
        }

    def test_remove_records_return_code_and_inspect_not_found(self):
        runner = self.runner()

        def command(*arguments, **_kwargs):
            if arguments == ("inspect", "candidate") and not getattr(command, "removed", False):
                return SimpleNamespace(returncode=0, stdout=json.dumps([{
                    "Id": "a" * 64, "Name": "/candidate",
                    "Config": {"Labels": {
                        soak.RELEASE_SOAK_RUN_LABEL: runner.run_id,
                        soak.RELEASE_SOAK_GENERATION_LABEL: "1",
                        soak.RELEASE_SOAK_KIND_LABEL: soak.CANDIDATE_CONTAINER_KIND,
                        soak.RELEASE_SOAK_OWNERSHIP_LABEL: self.OWNERSHIP,
                    }},
                }]), stderr="")
            if arguments == ("rm", "candidate"):
                command.removed = True
                return SimpleNamespace(returncode=0, stdout="candidate\n", stderr="")
            if arguments == ("inspect", "candidate"):
                return SimpleNamespace(
                    returncode=1, stdout="[]\n", stderr="Error: No such object: candidate\n",
                )
            raise AssertionError(arguments)

        with mock.patch.object(soak, "docker", side_effect=command):
            evidence = runner.remove_container("candidate", 1)
        self.assertEqual(evidence["returncode"], 0)
        self.assertTrue(evidence["post_remove_inspect_not_found"])
        self.assertEqual(runner.state["errors"], [])

    def test_failed_container_absence_never_persists_raw_environment(self):
        runner = self.runner()
        secret = "SENSITIVE_CONTAINER_ENV=must-not-be-archived"
        detail = {
            "Id": "a" * 64, "Name": "/candidate",
            "Config": {
                "Env": [secret],
                "Labels": {
                    soak.RELEASE_SOAK_RUN_LABEL: runner.run_id,
                    soak.RELEASE_SOAK_GENERATION_LABEL: "1",
                    soak.RELEASE_SOAK_KIND_LABEL: soak.CANDIDATE_CONTAINER_KIND,
                    soak.RELEASE_SOAK_OWNERSHIP_LABEL: self.OWNERSHIP,
                },
            },
        }
        inspections = 0

        def command(*arguments, **_kwargs):
            nonlocal inspections
            if arguments == ("inspect", "candidate"):
                inspections += 1
                return SimpleNamespace(
                    returncode=0, stdout=json.dumps([detail]) + "\n", stderr="",
                )
            if arguments == ("rm", "candidate"):
                return SimpleNamespace(
                    returncode=0, stdout="candidate\n", stderr="",
                )
            raise AssertionError(arguments)

        with mock.patch.object(soak, "docker", side_effect=command):
            evidence = runner.remove_container("candidate", 1)
        archived = json.dumps({"evidence": evidence, "state": runner.state})
        self.assertEqual(inspections, 2)
        self.assertEqual(evidence["status"], "failed")
        self.assertNotIn("post_remove_inspect_stdout", evidence)
        self.assertIn("post_remove_inspect_stdout_sha256", evidence)
        self.assertNotIn(secret, archived)

    def test_container_remove_failure_hashes_all_streams_recursively(self):
        runner = self.runner()
        stdout_sentinel = "CONTAINER_RM_STDOUT_SENTINEL"
        stderr_sentinel = "CONTAINER_RM_STDERR_SENTINEL"
        detail = {
            "Id": "a" * 64, "Name": "/candidate",
            "Config": {"Labels": {
                soak.RELEASE_SOAK_RUN_LABEL: runner.run_id,
                soak.RELEASE_SOAK_GENERATION_LABEL: "1",
                soak.RELEASE_SOAK_KIND_LABEL: soak.CANDIDATE_CONTAINER_KIND,
                soak.RELEASE_SOAK_OWNERSHIP_LABEL: self.OWNERSHIP,
            }},
        }
        inspections = 0

        def command(*arguments, **_kwargs):
            nonlocal inspections
            if arguments == ("inspect", "candidate"):
                inspections += 1
                if inspections == 1:
                    return SimpleNamespace(
                        returncode=0, stdout=json.dumps([detail]) + "\n",
                        stderr="",
                    )
                return SimpleNamespace(
                    returncode=1, stdout="[]\n",
                    stderr="Error: No such object: candidate\n",
                )
            if arguments == ("rm", "candidate"):
                return SimpleNamespace(
                    returncode=1, stdout=stdout_sentinel,
                    stderr=stderr_sentinel,
                )
            raise AssertionError(arguments)

        with mock.patch.object(soak, "docker", side_effect=command):
            removal = runner.remove_container("candidate", 1)
        self.assertEqual(removal["status"], "failed")
        self.assertIn("stdout_sha256", removal)
        self.assertNotIn("stdout", removal)
        assert_no_sentinel_recursive(
            self, {"removal": removal, "state": runner.state},
            stdout_sentinel, stderr_sentinel,
        )

    def test_residual_volume_failure_never_persists_host_mountpoint(self):
        runner = self.runner()
        volume = soak.state_volume_name(runner.run_id, 1)
        mountpoint = f"/var/lib/docker/volumes/{volume}/_data"
        detail = {
            "CreatedAt": "2026-10-09T00:00:00Z", "Driver": "local",
            "Labels": {
                soak.RELEASE_SOAK_RUN_LABEL: runner.run_id,
                soak.RELEASE_SOAK_GENERATION_LABEL: "1",
                soak.RELEASE_SOAK_KIND_LABEL: soak.CANDIDATE_STATE_VOLUME_KIND,
                soak.RELEASE_SOAK_OWNERSHIP_LABEL: self.OWNERSHIP,
            },
            "Mountpoint": mountpoint, "Name": volume,
            "Options": dict(soak.STATE_VOLUME_DRIVER_OPTIONS), "Scope": "local",
        }

        def command(*arguments, **_kwargs):
            if arguments[:2] == ("volume", "ls"):
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if arguments == ("volume", "inspect", volume):
                return SimpleNamespace(
                    returncode=0, stdout=json.dumps([detail]) + "\n", stderr="",
                )
            raise AssertionError(arguments)

        with mock.patch.object(soak, "docker", side_effect=command):
            inventory = runner.residual_state_volume_inventory()
        archived = json.dumps(inventory)
        self.assertFalse(inventory["zero"])
        self.assertNotIn("stdout", inventory["expected_absence"][0])
        self.assertIn("stdout_sha256", inventory["expected_absence"][0])
        self.assertNotIn(mountpoint, archived)

    def test_residual_volume_exact_absence_keeps_gate_schema(self):
        runner = self.runner()
        volume = soak.state_volume_name(runner.run_id, 1)

        def command(*arguments, **_kwargs):
            if arguments[:2] == ("volume", "ls"):
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if arguments == ("volume", "inspect", volume):
                return SimpleNamespace(
                    returncode=1, stdout="[]\n",
                    stderr=(
                        f"Error response from daemon: get {volume}: no such volume\n"
                    ),
                )
            raise AssertionError(arguments)

        with mock.patch.object(soak, "docker", side_effect=command):
            inventory = runner.residual_state_volume_inventory()
        self.assertEqual(set(inventory), {
            "label", "command_returncode", "command_stderr", "volumes",
            "expected_absence", "count", "zero", "observed_at",
        })
        self.assertEqual(inventory["command_stderr"], "")
        self.assertEqual(inventory["volumes"], [])
        self.assertEqual(inventory["count"], 0)
        self.assertTrue(inventory["zero"])
        self.assertEqual(inventory["expected_absence"], [{
            "generation": 1, "volume": volume, "returncode": 1,
            "stdout": "[]\n",
            "stderr": (
                f"Error response from daemon: get {volume}: no such volume\n"
            ),
            "not_found": True,
        }])

    def test_cleanup_acceptance_fails_on_residue_or_keep_request(self):
        runner = self.runner()
        runner.state["container_removals"] = [{
            "generation": 1, "container": "candidate", "attempted": True,
            "returncode": 0, "stdout": "candidate\n", "stderr": "",
            "post_remove_inspect_returncode": 1,
            "post_remove_inspect_stdout": "[]\n",
            "post_remove_inspect_stderr": "Error: No such object: candidate\n",
            "post_remove_inspect_not_found": True, "retained_by_request": False,
            "status": "passed", "ownership_verified": True,
        }]
        volume = soak.state_volume_name(runner.run_id, 1)
        runner.state["state_volume_removals"] = [{
            "generation": 1, "volume": volume, "status": "passed",
            "attempted": True, "returncode": 0, "stdout": volume + "\n",
            "stderr": "", "ownership_verified": True,
            "attachment_inventory": {
                "returncode": 0, "stdout": "", "stderr": "",
                "container_ids": [], "empty": True,
                "observed_at": "2026-10-09T00:00:00Z",
            },
            "post_remove_inspect_returncode": 1,
            "post_remove_inspect_stdout": "[]\n",
            "post_remove_inspect_stderr": (
                f"Error response from daemon: get {volume}: no such volume\n"
            ),
            "post_remove_inspect_not_found": True, "retained_by_request": False,
        }]
        clean = {"command_returncode": 0, "count": 0, "zero": True}
        clean_volumes = {
            "command_returncode": 0, "command_stderr": "", "count": 0,
            "zero": True,
            "expected_absence": [{
                "volume": volume, "returncode": 1, "stdout": "[]\n",
                "stderr": (
                    f"Error response from daemon: get {volume}: no such volume\n"
                ),
                "not_found": True,
            }],
        }
        self.assertTrue(all(runner.container_cleanup_checks(clean, clean_volumes).values()))
        residue = {"command_returncode": 0, "count": 1, "zero": False}
        self.assertFalse(runner.container_cleanup_checks(
            residue, clean_volumes,
        )["residual_containers_zero"])
        runner.args.keep_containers = True
        self.assertFalse(
            runner.container_cleanup_checks(
                clean, clean_volumes,
            )["production_keep_containers_disabled"],
        )

    def test_residual_container_listing_only_exposes_exact_absence(self):
        runner = self.runner()
        with mock.patch.object(
            soak, "docker",
            return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
        ):
            inventory = runner.residual_container_inventory()
        self.assertEqual(set(inventory), {
            "label", "command_returncode", "command_stderr", "containers",
            "count", "zero", "observed_at",
        })
        self.assertEqual(inventory["command_stderr"], "")
        self.assertEqual(inventory["containers"], [])
        self.assertEqual(inventory["count"], 0)
        self.assertTrue(inventory["zero"])

    def test_residual_container_listing_hashes_unexpected_streams_recursively(self):
        stdout_sentinel = "RESIDUAL_CONTAINER_STDOUT_SENTINEL"
        stderr_sentinel = "RESIDUAL_CONTAINER_STDERR_SENTINEL"
        for label, injected in (
            (
                "returned output",
                SimpleNamespace(
                    returncode=0, stdout=stdout_sentinel + "\n",
                    stderr=stderr_sentinel,
                ),
            ),
            (
                "command exception",
                subprocess.TimeoutExpired(
                    ["docker", "ps", stdout_sentinel], 30,
                    output=stdout_sentinel, stderr=stderr_sentinel,
                ),
            ),
        ):
            runner = self.runner()
            effect = injected if isinstance(injected, BaseException) else None
            with self.subTest(label=label), mock.patch.object(
                soak, "docker", side_effect=effect,
                return_value=None if effect is not None else injected,
            ):
                inventory = runner.residual_container_inventory()
            assert_no_sentinel_recursive(
                self, {"inventory": inventory, "state": runner.state},
                stdout_sentinel, stderr_sentinel,
            )
            self.assertFalse(inventory["zero"])

    def test_not_found_classifiers_require_exact_type_name_and_streams(self):
        container = SimpleNamespace(
            returncode=1, stdout="[]\n",
            stderr="Error: No such object: candidate\n",
        )
        volume = SimpleNamespace(
            returncode=1, stdout="[]\n",
            stderr=(
                "Error response from daemon: get state: no such volume\n"
            ),
        )
        self.assertTrue(soak.docker_inspect_not_found(container, "candidate"))
        self.assertTrue(soak.docker_volume_inspect_not_found(volume, "state"))
        for mutation in (
            SimpleNamespace(returncode=1, stdout="", stderr=container.stderr),
            SimpleNamespace(returncode=2, stdout="[]\n", stderr=container.stderr),
            SimpleNamespace(
                returncode=1, stdout="[]\n", stderr="no such object\n",
            ),
            SimpleNamespace(
                returncode=1, stdout="[]\n",
                stderr="Error: No such object: other\n",
            ),
        ):
            self.assertFalse(soak.docker_inspect_not_found(mutation, "candidate"))
        self.assertFalse(soak.docker_volume_inspect_not_found(
            SimpleNamespace(
                returncode=1, stdout="[]\n",
                stderr="Error response from daemon: get other: no such volume\n",
            ),
            "state",
        ))

    def test_inspect_failure_exception_hashes_unexpected_streams(self):
        secret = "SENSITIVE_INSPECT_STDERR=must-not-be-archived"
        result = SimpleNamespace(returncode=1, stdout="unexpected", stderr=secret)
        with (
            mock.patch.object(soak, "docker", return_value=result) as docker,
            self.assertRaises(RuntimeError) as caught,
        ):
            soak.docker_inspect_one(("inspect", "candidate"), "candidate")
        docker.assert_called_once_with("inspect", "candidate", check=False)
        message = str(caught.exception)
        self.assertNotIn(secret, message)
        self.assertNotIn("unexpected", message)
        self.assertIn(hashlib.sha256(secret.encode()).hexdigest(), message)

    def test_volume_create_failure_hashes_all_unexpected_streams_recursively(self):
        runner = self.runner()
        runner.state["state_volume_creations"] = []
        runner.checkpoint = mock.Mock()
        volume = soak.state_volume_name(runner.run_id, 1)
        stdout_sentinel = "CREATE_STDOUT_SENTINEL"
        stderr_sentinel = "CREATE_STDERR_SENTINEL"

        def command(*arguments, **_kwargs):
            if arguments == ("volume", "inspect", volume):
                return SimpleNamespace(
                    returncode=1, stdout="[]\n",
                    stderr=(
                        f"Error response from daemon: get {volume}: no such volume\n"
                    ),
                )
            if arguments[:2] == ("volume", "create"):
                return SimpleNamespace(
                    returncode=1, stdout=stdout_sentinel,
                    stderr=stderr_sentinel,
                )
            raise AssertionError(arguments)

        with (
            mock.patch.object(soak, "docker", side_effect=command),
            self.assertRaises(RuntimeError) as caught,
        ):
            runner.create_state_volume(1, self.OWNERSHIP)
        runner.add_error("volume-create-test", caught.exception, 1)
        creation = runner.state["state_volume_creations"][0]
        self.assertEqual(creation["create"]["stdout_bytes"], len(stdout_sentinel))
        self.assertEqual(
            creation["create"]["stderr_sha256"],
            hashlib.sha256(stderr_sentinel.encode()).hexdigest(),
        )
        assert_no_sentinel_recursive(
            self, {"exception": caught.exception, "state": runner.state},
            stdout_sentinel, stderr_sentinel,
        )

    def test_volume_attachment_failure_hashes_all_streams_recursively(self):
        runner = self.runner()
        volume = soak.state_volume_name(runner.run_id, 1)
        stdout_sentinel = "ATTACHMENT_STDOUT_SENTINEL"
        stderr_sentinel = "ATTACHMENT_STDERR_SENTINEL"

        def command(*arguments, **_kwargs):
            if arguments == ("volume", "inspect", volume):
                return SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps([self.volume_detail(runner)]) + "\n",
                    stderr="",
                )
            if arguments[:2] == ("ps", "-a"):
                return SimpleNamespace(
                    returncode=1, stdout=stdout_sentinel,
                    stderr=stderr_sentinel,
                )
            raise AssertionError(arguments)

        with mock.patch.object(soak, "docker", side_effect=command):
            removal = runner.remove_state_volume(volume, 1)
        attachment = removal["attachment_inventory"]
        self.assertIn("stdout_sha256", attachment)
        self.assertNotIn("stdout", attachment)
        self.assertNotIn("container_ids", attachment)
        assert_no_sentinel_recursive(
            self, {"removal": removal, "state": runner.state},
            stdout_sentinel, stderr_sentinel,
        )

    def test_volume_rm_failure_hashes_all_streams_recursively(self):
        runner = self.runner()
        volume = soak.state_volume_name(runner.run_id, 1)
        stdout_sentinel = "VOLUME_RM_STDOUT_SENTINEL"
        stderr_sentinel = "VOLUME_RM_STDERR_SENTINEL"

        def command(*arguments, **_kwargs):
            if arguments == ("volume", "inspect", volume):
                return SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps([self.volume_detail(runner)]) + "\n",
                    stderr="",
                )
            if arguments[:2] == ("ps", "-a"):
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if arguments == ("volume", "rm", volume):
                return SimpleNamespace(
                    returncode=1, stdout=stdout_sentinel,
                    stderr=stderr_sentinel,
                )
            raise AssertionError(arguments)

        with mock.patch.object(soak, "docker", side_effect=command):
            removal = runner.remove_state_volume(volume, 1)
        self.assertEqual(removal["status"], "failed")
        self.assertIn("stdout_sha256", removal)
        self.assertNotIn("stdout", removal)
        assert_no_sentinel_recursive(
            self, {"removal": removal, "state": runner.state},
            stdout_sentinel, stderr_sentinel,
        )

    def test_residual_volume_listing_never_persists_unexpected_streams(self):
        stdout_sentinel = "RESIDUAL_VOLUME_STDOUT_SENTINEL"
        stderr_sentinel = "RESIDUAL_VOLUME_STDERR_SENTINEL"
        for label, injected in (
            (
                "returned output",
                SimpleNamespace(
                    returncode=0, stdout=stdout_sentinel + "\n",
                    stderr=stderr_sentinel,
                ),
            ),
            (
                "command exception",
                subprocess.TimeoutExpired(
                    ["docker", "volume", "ls", stdout_sentinel], 30,
                    output=stdout_sentinel, stderr=stderr_sentinel,
                ),
            ),
        ):
            runner = self.runner()
            effect = (
                injected if isinstance(injected, BaseException)
                else None
            )
            with self.subTest(label=label), mock.patch.object(
                soak, "docker",
                side_effect=effect,
                return_value=None if effect is not None else injected,
            ):
                inventory = runner.residual_state_volume_inventory()
            assert_no_sentinel_recursive(
                self, {"inventory": inventory, "state": runner.state},
                stdout_sentinel, stderr_sentinel,
            )
            self.assertFalse(inventory["zero"])

    def test_state_volume_lifecycle_records_owned_exact_cleanup(self):
        runner = self.runner()
        runner.state["state_volume_creations"] = []
        runner.state["state_volume_removals"] = []
        runner.checkpoint = mock.Mock()
        volume = soak.state_volume_name(runner.run_id, 1)
        nonce = self.OWNERSHIP
        labels = {
            soak.RELEASE_SOAK_RUN_LABEL: runner.run_id,
            soak.RELEASE_SOAK_GENERATION_LABEL: "1",
            soak.RELEASE_SOAK_KIND_LABEL: soak.CANDIDATE_STATE_VOLUME_KIND,
            soak.RELEASE_SOAK_OWNERSHIP_LABEL: nonce,
        }
        detail = {
            "CreatedAt": "2026-10-09T00:00:00Z", "Driver": "local",
            "Labels": labels,
            "Mountpoint": f"/var/lib/docker/volumes/{volume}/_data",
            "Name": volume, "Options": dict(soak.STATE_VOLUME_DRIVER_OPTIONS), "Scope": "local",
        }
        inspect_calls = 0

        def command(*arguments, **_kwargs):
            nonlocal inspect_calls
            if arguments == ("volume", "inspect", volume):
                inspect_calls += 1
                if inspect_calls in (1, 4):
                    return SimpleNamespace(
                        returncode=1, stdout="[]\n",
                        stderr=(
                            f"Error response from daemon: get {volume}: "
                            "no such volume\n"
                        ),
                    )
                return SimpleNamespace(
                    returncode=0, stdout=json.dumps([detail]), stderr="",
                )
            if arguments[:2] == ("volume", "create"):
                return SimpleNamespace(returncode=0, stdout=volume + "\n", stderr="")
            if arguments[:2] == ("ps", "-a"):
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if arguments == ("volume", "rm", volume):
                return SimpleNamespace(returncode=0, stdout=volume + "\n", stderr="")
            raise AssertionError(arguments)

        with mock.patch.object(
            soak, "docker", side_effect=command,
        ) as docker_mock:
            creation = runner.create_state_volume(1, nonce)
            removal = runner.remove_state_volume(volume, 1)
        self.assertEqual(creation["status"], "passed")
        self.assertEqual(creation["create"], {
            "returncode": 0, "stdout": volume + "\n", "stderr": "",
        })
        create_call = next(
            call for call in docker_mock.call_args_list
            if call.args[:2] == ("volume", "create")
        )
        self.assertEqual(create_call.args[:10], (
            "volume", "create", "--driver", "local",
            "--opt", "type=tmpfs", "--opt", "device=tmpfs",
            "--opt",
            "o=size=2147483648,nr_inodes=100000",
        ))
        self.assertNotIn("Mountpoint", json.dumps(creation))
        wrong_mountpoint = copy.deepcopy(detail)
        wrong_mountpoint["Mountpoint"] = (
            "/var/lib/docker/volumes/other-volume/_data"
        )
        with self.assertRaisesRegex(RuntimeError, "local-driver contract"):
            soak.state_volume_inspect_evidence(
                wrong_mountpoint, volume, runner.run_id, 1, nonce,
            )
        self.assertEqual(
            set(removal["attachment_inventory"]),
            {"returncode", "stdout", "stderr", "container_ids", "empty", "observed_at"},
        )
        self.assertEqual(removal["attachment_inventory"]["container_ids"], [])
        self.assertIn("observed_at", removal["attachment_inventory"])
        self.assertEqual(removal["status"], "passed")
        self.assertEqual(removal["returncode"], 0)
        self.assertEqual(removal["stdout"], volume + "\n")
        self.assertEqual(removal["stderr"], "")
        self.assertTrue(removal["post_remove_inspect_not_found"])

    def test_ledger_cleanup_retries_all_generations_and_timed_out_volume(self):
        runner = self.runner()
        runner.args.keep_containers = False
        creations = []
        for generation in (1, 2, 3):
            volume = soak.state_volume_name(runner.run_id, generation)
            row = {
                "generation": generation, "volume": volume,
                "ownership_nonce": str(generation) * 32,
                "status": "passed" if generation < 3 else "failed",
            }
            if generation < 3:
                row["create"] = {"returncode": 0}
            creations.append(row)
        runner.state["state_volume_creations"] = creations
        runner.state["container_removals"] = [{
            "container": "go-edge-release-soak-cleanup-test-1",
            "status": "passed",
        }]
        runner.state["state_volume_removals"] = [
            {"volume": creations[0]["volume"], "status": "passed"},
            {"volume": creations[1]["volume"], "status": "failed"},
        ]
        runner.remove_container = mock.Mock(return_value={"status": "passed"})
        runner.remove_state_volume = mock.Mock()
        runner.add_error = mock.Mock()

        def volume_detail(generation):
            volume = creations[generation - 1]["volume"]
            nonce = creations[generation - 1]["ownership_nonce"]
            return {
                "CreatedAt": "2026-10-09T00:00:00Z", "Driver": "local",
                "Labels": {
                    soak.RELEASE_SOAK_RUN_LABEL: runner.run_id,
                    soak.RELEASE_SOAK_GENERATION_LABEL: str(generation),
                    soak.RELEASE_SOAK_KIND_LABEL: soak.CANDIDATE_STATE_VOLUME_KIND,
                    soak.RELEASE_SOAK_OWNERSHIP_LABEL: nonce,
                },
                "Mountpoint": f"/var/lib/docker/volumes/{volume}/_data",
                "Name": volume, "Options": dict(soak.STATE_VOLUME_DRIVER_OPTIONS), "Scope": "local",
            }

        def command(*arguments, **_kwargs):
            if arguments == ("inspect", "go-edge-release-soak-cleanup-test-2"):
                return SimpleNamespace(returncode=0, stdout="[{}]\n", stderr="")
            if arguments == ("inspect", "go-edge-release-soak-cleanup-test-3"):
                return SimpleNamespace(
                    returncode=1, stdout="[]\n",
                    stderr=(
                        "Error: No such object: "
                        "go-edge-release-soak-cleanup-test-3\n"
                    ),
                )
            if arguments[:2] == ("volume", "inspect"):
                generation = 2 if arguments[2] == creations[1]["volume"] else 3
                return SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps([volume_detail(generation)]) + "\n",
                    stderr="",
                )
            raise AssertionError(arguments)

        with mock.patch.object(soak, "docker", side_effect=command):
            runner.cleanup_owned_resource_ledger()
        runner.remove_container.assert_called_once_with(
            "go-edge-release-soak-cleanup-test-2", 2, force=True,
            retain=False, reason="finalization-ledger-cleanup",
        )
        self.assertEqual(runner.remove_state_volume.call_count, 2)
        self.assertEqual(
            {call.args[:2] for call in runner.remove_state_volume.call_args_list},
            {(creations[1]["volume"], 2), (creations[2]["volume"], 3)},
        )
        runner.add_error.assert_not_called()

    def test_ledger_cleanup_timeout_does_not_block_later_generation(self):
        runner = self.runner()
        runner.args.keep_containers = False
        creations = []
        for generation in (1, 2):
            volume = soak.state_volume_name(runner.run_id, generation)
            creations.append({
                "generation": generation,
                "volume": volume,
                "ownership_nonce": str(generation) * 32,
                "status": "passed", "create": {"returncode": 0},
            })
        runner.state["state_volume_creations"] = creations
        runner.state["container_removals"] = []
        runner.state["state_volume_removals"] = []
        runner.remove_container = mock.Mock()
        runner.remove_state_volume = mock.Mock(return_value={"status": "passed"})
        runner.add_error = mock.Mock()

        second_volume = creations[1]["volume"]
        second_detail = {
            "CreatedAt": "2026-10-09T00:00:00Z", "Driver": "local",
            "Labels": {
                soak.RELEASE_SOAK_RUN_LABEL: runner.run_id,
                soak.RELEASE_SOAK_GENERATION_LABEL: "2",
                soak.RELEASE_SOAK_KIND_LABEL: soak.CANDIDATE_STATE_VOLUME_KIND,
                soak.RELEASE_SOAK_OWNERSHIP_LABEL: "2" * 32,
            },
            "Mountpoint": f"/var/lib/docker/volumes/{second_volume}/_data",
            "Name": second_volume, "Options": dict(soak.STATE_VOLUME_DRIVER_OPTIONS), "Scope": "local",
        }

        def command(*arguments, **_kwargs):
            if arguments == ("inspect", "go-edge-release-soak-cleanup-test-1"):
                raise TimeoutError("first container inspect timed out")
            if arguments == ("inspect", "go-edge-release-soak-cleanup-test-2"):
                return SimpleNamespace(
                    returncode=1, stdout="[]\n",
                    stderr=(
                        "Error: No such object: "
                        "go-edge-release-soak-cleanup-test-2\n"
                    ),
                )
            if arguments == ("volume", "inspect", second_volume):
                return SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps([second_detail]) + "\n", stderr="",
                )
            raise AssertionError(arguments)

        with mock.patch.object(soak, "docker", side_effect=command):
            runner.cleanup_owned_resource_ledger()
        runner.remove_state_volume.assert_called_once_with(
            second_volume, 2, retain=False,
            reason="finalization-orphan-cleanup",
        )
        self.assertTrue(any(
            call.args[-1] == 1 for call in runner.add_error.call_args_list
            if call.args
        ))

    def test_ledger_cleanup_retry_is_bounded_and_stops_after_success(self):
        runner = self.runner()
        runner.cleanup_owned_resource_ledger = mock.Mock(
            side_effect=(False, True),
        )
        self.assertTrue(runner.cleanup_owned_resource_ledger_with_retry())
        self.assertEqual(runner.cleanup_owned_resource_ledger.call_count, 2)

        runner.cleanup_owned_resource_ledger = mock.Mock(return_value=True)
        self.assertTrue(runner.cleanup_owned_resource_ledger_with_retry())
        runner.cleanup_owned_resource_ledger.assert_called_once_with()

        runner.cleanup_owned_resource_ledger = mock.Mock(return_value=False)
        self.assertFalse(runner.cleanup_owned_resource_ledger_with_retry())
        self.assertEqual(runner.cleanup_owned_resource_ledger.call_count, 2)


class StorageCleanupEvidenceTests(unittest.TestCase):
    BUCKET = "edge-soak-cleanup-test"
    ACCESS_KEY = "ACCESS_KEY_SENTINEL"
    SECRET_KEY = "SECRET_KEY_SENTINEL"

    @staticmethod
    def result(returncode=0, stdout="", stderr=""):
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)

    @classmethod
    def support_container(cls):
        return {"launch_contract": {
            "consistent": True,
            "port_binding": {
                "container_port": "9000/tcp",
                "host_ip": "127.0.0.1",
                "host_port": "19082",
                "loopback_only": True,
            },
        }}

    @classmethod
    def error_xml(cls, code="NoSuchBucket", bucket=None, resource=None):
        bucket = cls.BUCKET if bucket is None else bucket
        resource = "/" + cls.BUCKET if resource is None else resource
        return (
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            "<Error>"
            f"<Code>{code}</Code>"
            "<Message>The specified bucket does not exist</Message>"
            f"<BucketName>{bucket}</BucketName>"
            f"<Resource>{resource}</Resource>"
            "<RequestId>18A123EXAMPLE</RequestId>"
            "<HostId>host-id-example</HostId>"
            "</Error>"
        ).encode()

    def signed_probe(self, *, body=None, status=404, bucket=None):
        observed = {}
        bucket = bucket or self.BUCKET
        response_body = (
            self.error_xml(bucket=bucket, resource="/" + bucket)
            if body is None else body
        )

        class Response:
            def __init__(self):
                self.status = status

            def read(self, limit):
                observed["read_limit"] = limit
                return response_body

        class Connection:
            def __init__(self, host, port, timeout):
                observed["connection"] = (host, port, timeout)

            def request(self, method, path, headers):
                observed["request"] = (method, path, dict(headers))

            def getresponse(self):
                return Response()

            def close(self):
                observed["closed"] = True

        evidence = soak.s3_bucket_absence_probe(
            self.support_container(), bucket,
            self.ACCESS_KEY, self.SECRET_KEY,
            now=datetime(2026, 10, 8, 12, 34, 56, tzinfo=timezone.utc),
            connection_factory=Connection,
        )
        return evidence, observed

    def runner(self, final_stat, cleanup_returncodes=(0, 0, 0)):
        runner = object.__new__(soak.Soak)
        runner.s3_bucket = self.BUCKET
        runner.run_id = "cleanup-test-run"
        runner.args = SimpleNamespace(
            s3_access_key=self.ACCESS_KEY, s3_secret_key=self.SECRET_KEY,
            s3_bucket=self.BUCKET,
        )
        runner.support_container = self.support_container()
        signed, _ = self.signed_probe()
        target = "release-soak/" + self.BUCKET
        post_stdout = json.dumps({
            "status": "success", "name": self.BUCKET + "/",
            "Usage": {"objectsCount": 0},
        }, separators=(",", ":")) + "\n"
        post = soak.minio_json_command_evidence(
            self.result(stdout=post_stdout), "StatBucket", target,
        )
        runner.state = {"storage": {
            "status": "running", "bucket": runner.s3_bucket,
            "alias": "release-soak", "target": target,
            "bucket_derivation": "explicit", "created_by_run": True,
            "pre_create_absence_probe": {
                "observed_at": "2026-10-08T12:34:55Z", "probe": signed,
            },
            "post_create_stat": post,
        }}
        runner.add_error = mock.Mock()
        object_record = {
            "status": "success", "type": "file",
            "lastModified": "2026-10-08T12:34:56Z", "size": 3,
            "key": "contract/one", "etag": "a" * 32,
            "url": f"http://127.0.0.1:9000/{self.BUCKET}/",
            "versionOrdinal": 1, "storageClass": "STANDARD",
        }
        responses = [
            self.result(stdout=json.dumps(object_record) + "\n"),
            self.result(stdout=""),
            *(self.result(returncode=value) for value in cleanup_returncodes),
            final_stat,
        ]
        runner.minio = mock.Mock(side_effect=responses)
        return runner

    def test_prepare_storage_does_not_put_credentials_in_command_errors(self):
        runner = object.__new__(soak.Soak)
        runner.args = SimpleNamespace(s3_access_key="access", s3_secret_key="secret")
        runner.s3_bucket = "edge-soak-cleanup-test"
        runner.minio = mock.Mock(return_value=self.result(
            returncode=1, stderr="failed for access and secret",
        ))
        with self.assertRaises(RuntimeError) as caught:
            runner.prepare_storage()
        self.assertNotIn("access", str(caught.exception))
        self.assertNotIn("secret", str(caught.exception))
        runner.minio.assert_called_once_with(
            "alias", "set", "release-soak", "http://127.0.0.1:9000",
            "access", "secret", check=False,
        )

    def test_prepare_storage_archives_typed_creation_and_empty_inventories(self):
        runner = object.__new__(soak.Soak)
        runner.args = SimpleNamespace(
            s3_access_key=self.ACCESS_KEY,
            s3_secret_key=self.SECRET_KEY,
            s3_bucket=self.BUCKET,
        )
        runner.s3_bucket = self.BUCKET
        runner.run_id = "cleanup-test-run"
        runner.support_container = self.support_container()
        runner.state = {}
        runner.checkpoint = mock.Mock()
        target = "release-soak/" + self.BUCKET
        create = json.dumps({
            "status": "success", "bucket": target, "region": "",
        }, separators=(",", ":")) + "\n"
        post = json.dumps({
            "status": "success", "name": self.BUCKET + "/",
            "Usage": {"objectsCount": 0},
        }, separators=(",", ":")) + "\n"
        runner.minio = mock.Mock(side_effect=[
            self.result(),
            self.result(returncode=1),
            self.result(stdout=create),
            self.result(stdout=post),
            self.result(),
            self.result(),
        ])
        signed, _ = self.signed_probe()
        with mock.patch.object(
            soak, "s3_bucket_absence_probe", return_value=signed,
        ) as absence:
            runner.prepare_storage()
        storage = runner.state["storage"]
        self.assertEqual(storage["status"], "running")
        self.assertEqual(storage["target"], target)
        self.assertEqual(storage["bucket_derivation"], "explicit")
        self.assertEqual(storage["initial_objects"], 0)
        self.assertEqual(storage["initial_multipart"], 0)
        self.assertEqual(storage["create"]["json_records"], [
            {"status": "success", "bucket": target, "region": ""},
        ])
        self.assertEqual(storage["post_create_stat"]["record_count"], 1)
        self.assertEqual(storage["initial_objects_inventory"]["record_count"], 0)
        self.assertEqual(storage["initial_multipart_inventory"]["record_count"], 0)
        self.assertEqual(runner.checkpoint.call_count, 3)
        absence.assert_called_once_with(
            runner.support_container, runner.s3_bucket,
            self.ACCESS_KEY, self.SECRET_KEY,
        )
        serialized = json.dumps(storage, sort_keys=True)
        self.assertNotIn(self.ACCESS_KEY, serialized)
        self.assertNotIn(self.SECRET_KEY, serialized)

    def test_ambiguous_create_is_owned_only_after_empty_stat_and_then_cleaned(self):
        runner = object.__new__(soak.Soak)
        runner.run_id = "ambiguous-create"
        runner.s3_bucket = "edge-soak-ambiguouscreate"
        runner.args = SimpleNamespace(
            s3_access_key=self.ACCESS_KEY, s3_secret_key=self.SECRET_KEY,
            s3_bucket=None,
        )
        runner.support_container = self.support_container()
        runner.state = {}
        runner.checkpoint = mock.Mock()
        runner.add_error = mock.Mock()
        target = "release-soak/" + runner.s3_bucket
        post = json.dumps({
            "status": "success", "name": runner.s3_bucket + "/",
            "Usage": {"objectsCount": 0},
        }, separators=(",", ":")) + "\n"
        signed, _ = self.signed_probe(bucket=runner.s3_bucket)
        runner.minio = mock.Mock(side_effect=[
            self.result(), self.result(returncode=1),
            RuntimeError("sanitized create timeout"),
            self.result(stdout=post),
        ])
        with (
            mock.patch.object(
                soak, "s3_bucket_absence_probe", return_value=signed,
            ),
            self.assertRaisesRegex(RuntimeError, "creation raised RuntimeError"),
        ):
            runner.prepare_storage()
        self.assertTrue(runner.state["storage"]["created_by_run"])
        self.assertEqual(runner.state["storage"]["target"], target)
        self.assertEqual(runner.checkpoint.call_count, 2)

        record = {
            "status": "success", "type": "file",
            "lastModified": "2026-10-08T12:34:56Z", "size": 3,
            "key": "contract/one", "etag": "a" * 32,
            "url": f"http://127.0.0.1:9000/{runner.s3_bucket}/",
            "versionOrdinal": 1, "storageClass": "STANDARD",
        }
        runner.minio = mock.Mock(side_effect=[
            self.result(stdout=json.dumps(record) + "\n"),
            self.result(), self.result(), self.result(), self.result(),
            self.result(returncode=1),
        ])
        with mock.patch.object(
            soak, "s3_bucket_absence_probe", return_value=signed,
        ):
            runner.cleanup_storage()
        self.assertEqual(runner.state["storage"]["status"], "passed")
        self.assertTrue(runner.state["storage"]["bucket_absent"])

    def test_ambiguous_explicit_create_is_not_claimed_or_deleted(self):
        runner = object.__new__(soak.Soak)
        runner.run_id = "explicit-create"
        runner.s3_bucket = self.BUCKET
        runner.args = SimpleNamespace(
            s3_access_key=self.ACCESS_KEY, s3_secret_key=self.SECRET_KEY,
            s3_bucket=self.BUCKET,
        )
        runner.support_container = self.support_container()
        runner.state = {}
        runner.checkpoint = mock.Mock()
        target = "release-soak/" + self.BUCKET
        post = json.dumps({
            "status": "success", "name": self.BUCKET + "/",
            "Usage": {"objectsCount": 0},
        }, separators=(",", ":")) + "\n"
        signed, _ = self.signed_probe()
        runner.minio = mock.Mock(side_effect=[
            self.result(), self.result(returncode=1),
            RuntimeError("sanitized create timeout"),
            self.result(stdout=post),
        ])
        with (
            mock.patch.object(
                soak, "s3_bucket_absence_probe", return_value=signed,
            ),
            self.assertRaisesRegex(RuntimeError, "creation raised RuntimeError"),
        ):
            runner.prepare_storage()
        self.assertFalse(runner.state["storage"]["created_by_run"])
        calls_before_cleanup = runner.minio.call_count
        with self.assertRaisesRegex(RuntimeError, "explicit bucket creation"):
            runner.cleanup_storage()
        self.assertEqual(runner.minio.call_count, calls_before_cleanup)

    def test_minio_command_exceptions_never_persist_credential_argv(self):
        for label, error in (
            (
                "timeout",
                subprocess.TimeoutExpired(
                    [
                        "docker", "exec", "s3-ref", "mc", "alias", "set",
                        "release-soak", "http://127.0.0.1:9000",
                        self.ACCESS_KEY, self.SECRET_KEY,
                    ],
                    60,
                    output=self.ACCESS_KEY,
                    stderr=self.SECRET_KEY,
                ),
            ),
            (
                "generic exception",
                RuntimeError(
                    f"failed argv {self.ACCESS_KEY} {self.SECRET_KEY}"
                ),
            ),
        ):
            runner = object.__new__(soak.Soak)
            runner.lock = threading.RLock()
            runner.args = SimpleNamespace(
                s3_container="s3-ref",
                s3_access_key=self.ACCESS_KEY,
                s3_secret_key=self.SECRET_KEY,
            )
            runner.s3_bucket = self.BUCKET
            runner.state = {"errors": [], "storage": {"status": "not-started"}}
            with (
                self.subTest(label=label),
                mock.patch.object(soak, "docker", side_effect=error),
                self.assertRaises(RuntimeError) as caught,
            ):
                runner.prepare_storage()
            runner.add_error("execute", caught.exception)
            assert_no_sentinel_recursive(
                self, {"exception": caught.exception, "state": runner.state},
                self.ACCESS_KEY, self.SECRET_KEY,
            )
            self.assertEqual(len(runner.state["errors"]), 1)

    def test_sigv4_list_objects_probe_has_exact_schema_and_signed_request(self):
        evidence, observed = self.signed_probe()
        self.assertEqual(observed["connection"], ("127.0.0.1", 19082, 30))
        method, path, headers = observed["request"]
        self.assertEqual(method, "GET")
        self.assertEqual(
            path, f"/{self.BUCKET}?list-type=2&max-keys=1",
        )
        self.assertEqual(headers["Host"], "127.0.0.1:19082")
        self.assertEqual(headers["x-amz-date"], "20261008T123456Z")
        self.assertEqual(
            headers["x-amz-content-sha256"], soak.hashlib.sha256(b"").hexdigest(),
        )
        self.assertEqual(
            headers["Authorization"],
            "AWS4-HMAC-SHA256 Credential=ACCESS_KEY_SENTINEL/"
            "20261008/us-east-1/s3/aws4_request, "
            "SignedHeaders=host;x-amz-content-sha256;x-amz-date, "
            "Signature=14629961e52b4c95a22d69b5ba28b621"
            "21933d63ac6cfc6628286cd6386a0d72",
        )
        self.assertTrue(observed["closed"])
        self.assertEqual(set(evidence), {
            "operation", "endpoint", "request", "response", "classification",
            "explicit_no_such_bucket", "bucket_absent",
        })
        self.assertEqual(evidence["operation"], "ListObjectsV2")
        self.assertEqual(evidence["endpoint"], {
            "scheme": "http", "host": "127.0.0.1", "port": 19082,
            "loopback_only": True,
        })
        self.assertEqual(evidence["request"]["canonical_uri"], "/" + self.BUCKET)
        self.assertEqual(
            evidence["request"]["canonical_query"], "list-type=2&max-keys=1",
        )
        self.assertEqual(evidence["request"]["x_amz_date"], "20261008T123456Z")
        self.assertEqual(
            evidence["request"]["signed_at"], "2026-10-08T12:34:56.000000Z",
        )
        self.assertEqual(evidence["response"]["http_status"], 404)
        self.assertEqual(
            evidence["response"]["body_sha256"],
            soak.hashlib.sha256(self.error_xml()).hexdigest(),
        )
        self.assertEqual(evidence["response"]["body_bytes"], len(self.error_xml()))
        self.assertEqual(evidence["classification"], {
            "code": "NoSuchBucket",
            "bucket_name": self.BUCKET,
            "resource": "/" + self.BUCKET,
            "request_id": "18A123EXAMPLE",
            "host_id": "host-id-example",
            "conclusive": True,
        })
        self.assertTrue(evidence["explicit_no_such_bucket"])
        self.assertTrue(evidence["bucket_absent"])
        serialized = json.dumps(evidence, sort_keys=True)
        self.assertNotIn(self.ACCESS_KEY, serialized)
        self.assertNotIn(self.SECRET_KEY, serialized)
        self.assertNotIn("Authorization", serialized)
        self.assertEqual(
            evidence["request"]["credential_sha256"],
            {
                "access_key": soak.hashlib.sha256(self.ACCESS_KEY.encode()).hexdigest(),
                "secret_key": soak.hashlib.sha256(self.SECRET_KEY.encode()).hexdigest(),
            },
        )

    def test_absence_probe_fails_closed_for_wrong_code_bucket_or_status(self):
        valid = self.error_xml()
        cases = (
            ("code", self.error_xml(code="AccessDenied"), 404),
            ("bucket", self.error_xml(bucket="another-bucket"), 404),
            ("status", valid, 403),
            ("extra tag", valid.replace(b"</Error>", b"<Extra>x</Extra></Error>"), 404),
            (
                "duplicate tag",
                valid.replace(b"<Code>NoSuchBucket</Code>", b"<Code>NoSuchBucket</Code>" * 2),
                404,
            ),
            (
                "DTD",
                valid.replace(
                    b"<Error>",
                    b'<!DOCTYPE Error [<!ENTITY code "NoSuchBucket">]><Error>',
                ),
                404,
            ),
        )
        for label, body, status in cases:
            with self.subTest(label=label):
                evidence, _ = self.signed_probe(body=body, status=status)
                self.assertFalse(evidence["classification"]["conclusive"])
                self.assertFalse(evidence["explicit_no_such_bucket"])
                self.assertFalse(evidence["bucket_absent"])

    def test_absence_probe_refuses_to_record_plaintext_credentials(self):
        body = self.error_xml() + self.SECRET_KEY.encode()
        with self.assertRaisesRegex(RuntimeError, "sensitive material") as caught:
            self.signed_probe(body=body)
        self.assertNotIn(self.ACCESS_KEY, str(caught.exception))
        self.assertNotIn(self.SECRET_KEY, str(caught.exception))

    def test_cleanup_accepts_current_codeless_mc_stat_with_signed_absence(self):
        target = "release-soak/edge-soak-cleanup-test"
        records = (
            {
                "status": "error",
                "error": {
                    "message": "Unable to list folder.", "type": "error",
                    "cause": {
                        "message": "Bucket `edge-soak-cleanup-test` does not exist.",
                        "error": {"Bucket": "edge-soak-cleanup-test"},
                    },
                },
            },
            {
                "status": "error",
                "error": {
                    "message": f"Unable to stat `{target}`.", "type": "fatal",
                    "cause": {"message": "Object does not exist", "error": {}},
                },
            },
        )
        stdout = "".join(json.dumps(record) + "\n" for record in records)
        final = self.result(returncode=1, stdout=stdout)
        runner = self.runner(final)
        signed, _ = self.signed_probe()
        with mock.patch.object(
            soak, "s3_bucket_absence_probe", return_value=signed,
        ) as absence:
            runner.cleanup_storage()
        storage = runner.state["storage"]
        self.assertEqual(storage["status"], "passed")
        self.assertTrue(storage["bucket_absent"])
        self.assertEqual(storage["final_stat"]["returncode"], 1)
        self.assertEqual(storage["final_stat"]["stdout"], final.stdout)
        self.assertEqual(storage["final_stat"]["stderr"], "")
        self.assertEqual(storage["final_stat"]["error_codes"], [])
        self.assertIsNone(storage["final_stat"]["classification"]["code"])
        self.assertFalse(storage["final_stat"]["classification"]["conclusive"])
        self.assertEqual(storage["final_stat"]["classification"], {
            "code": None,
            "basis": None,
            "bucket": self.BUCKET,
            "target": target,
            "bucket_error_records": [],
            "fatal_absence_records": [1],
            "unrecognized_records": [0],
            "conclusive": False,
        })
        self.assertFalse(storage["final_stat"]["explicit_no_such_bucket"])
        self.assertFalse(storage["final_stat"]["bucket_absent"])
        self.assertEqual(storage["final_absence_probe"]["probe"], signed)
        self.assertTrue(soak.valid_utc_timestamp(
            storage["final_absence_probe"]["observed_at"],
        ))
        runner.minio.assert_called_with(
            "stat", "--json", "release-soak/edge-soak-cleanup-test", check=False,
        )
        absence.assert_called_once_with(
            runner.support_container, runner.s3_bucket,
            self.ACCESS_KEY, self.SECRET_KEY,
        )
        runner.add_error.assert_not_called()

    def test_cleanup_depends_only_on_cleanup_rcs_and_signed_absence(self):
        signed, _ = self.signed_probe()
        inconclusive = json.loads(json.dumps(signed))
        inconclusive["classification"]["conclusive"] = False
        inconclusive["explicit_no_such_bucket"] = False
        inconclusive["bucket_absent"] = False
        cases = (
            ("signed probe failed", (0, 0, 0), inconclusive, False),
            ("cleanup command failed", (0, 1, 0), signed, True),
        )
        diagnostic = self.result(
            returncode=1,
            stderr=json.dumps({"error": {"Code": "AccessDenied"}}) + "\n",
        )
        for label, returncodes, probe, absent in cases:
            with self.subTest(label=label):
                runner = self.runner(diagnostic, returncodes)
                with mock.patch.object(
                    soak, "s3_bucket_absence_probe", return_value=probe,
                ):
                    runner.cleanup_storage()
                self.assertEqual(runner.state["storage"]["status"], "failed")
                self.assertIs(runner.state["storage"]["bucket_absent"], absent)
                runner.add_error.assert_called_once()

    def test_cleanup_command_exception_does_not_block_later_cleanup_or_retry(self):
        signed, _ = self.signed_probe()
        final = self.result(returncode=1)
        runner = self.runner(final)
        record = {
            "status": "success", "type": "file",
            "lastModified": "2026-10-08T12:34:56Z", "size": 3,
            "key": "contract/one", "etag": "a" * 32,
            "url": f"http://127.0.0.1:9000/{self.BUCKET}/",
            "versionOrdinal": 1, "storageClass": "STANDARD",
        }
        runner.minio = mock.Mock(side_effect=[
            self.result(stdout=json.dumps(record) + "\n"), self.result(),
            RuntimeError("sanitized rm timeout"), self.result(), self.result(),
            final,
            self.result(), self.result(), self.result(), final,
        ])
        with mock.patch.object(
            soak, "s3_bucket_absence_probe", return_value=signed,
        ) as absence:
            runner.cleanup_storage()
        storage = runner.state["storage"]
        self.assertEqual(storage["cleanup_returncodes"], [None, 0, 0])
        self.assertEqual(storage["cleanup_retry_returncodes"], [0, 0, 0])
        self.assertTrue(storage["bucket_absent"])
        self.assertEqual(storage["status"], "failed")
        self.assertEqual(absence.call_count, 2)
        self.assertTrue(any(
            call.args[:2] == ("rb", "release-soak/" + self.BUCKET)
            for call in runner.minio.call_args_list
        ))

    def test_cleanup_inventory_exception_still_removes_and_proves_absence(self):
        signed, _ = self.signed_probe()
        final = self.result(returncode=1)
        runner = self.runner(final)
        runner.minio = mock.Mock(side_effect=[
            RuntimeError("sanitized inventory timeout"), self.result(),
            self.result(), self.result(), self.result(), final,
        ])
        with mock.patch.object(
            soak, "s3_bucket_absence_probe", return_value=signed,
        ):
            runner.cleanup_storage()
        storage = runner.state["storage"]
        self.assertEqual(storage["cleanup_returncodes"], [0, 0, 0])
        self.assertTrue(storage["final_absence_probe"]["probe"]["bucket_absent"])
        self.assertTrue(storage["bucket_absent"])
        self.assertEqual(storage["status"], "failed")
        self.assertEqual(runner.minio.call_args_list[4].args[0], "rb")


class TrafficAdmissionCutoffTests(unittest.TestCase):
    @staticmethod
    def runner(duration=10.0):
        runner = object.__new__(soak.Soak)
        runner.lock = threading.RLock()
        runner.drained = threading.Condition(runner.lock)
        runner.stop = threading.Event()
        runner.args = SimpleNamespace(rate_scale=1.0)
        runner.observation_started = time.monotonic()
        runner.started = runner.observation_started
        runner.workload_started_wall = time.time()
        runner.deadline = runner.started + duration
        runner.target = {
            "generation": 1, "name": "candidate-1", "inflight": 0,
            "retiring": False,
        }
        runner.state = {"scenario_activity": {}}
        runner.mark_generation_active(
            runner.target, runner.workload_started_wall, 0.0,
        )
        return runner

    def test_slow_and_websocket_finish_after_atomic_admission_cutoff(self):
        runner = self.runner()
        entered = {name: threading.Event() for name in ("slow-upload", "websocket")}
        release = threading.Event()
        observations = []
        observation_lock = threading.Lock()

        def callback(name):
            entered[name].set()
            self.assertTrue(release.wait(2))

        def record(name, _latency, success, *args, **evidence):
            with observation_lock:
                observations.append({"name": name, "success": success, **evidence})

        runner.observation = record
        threads = [
            threading.Thread(
                target=runner.scenario,
                args=(name, .01, lambda _target, name=name: callback(name)),
            )
            for name in entered
        ]
        for thread in threads:
            thread.start()
        for event in entered.values():
            self.assertTrue(event.wait(1))

        runner.stop_admissions()
        activity = runner.state["scenario_activity"]["1"]
        cutoff_at = activity["active_finished_at"]
        cutoff_elapsed = activity["active_finished_elapsed_seconds"]
        self.assertIsNotNone(cutoff_at)
        self.assertTrue(runner.stop.is_set())
        self.assertTrue(runner.target["retiring"])
        self.assertEqual(runner.target["inflight"], 2)

        time.sleep(.02)
        self.assertEqual(activity["active_finished_at"], cutoff_at)
        self.assertEqual(activity["active_finished_elapsed_seconds"], cutoff_elapsed)
        release.set()
        for thread in threads:
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())

        self.assertEqual(runner.target["inflight"], 0)
        self.assertEqual({row["name"] for row in observations}, set(entered))
        self.assertTrue(all(row["success"] for row in observations))
        self.assertTrue(all(
            row["admitted_elapsed"] <= cutoff_elapsed for row in observations
        ))
        self.assertTrue(all(
            row["finished_elapsed"] > cutoff_elapsed for row in observations
        ))
        runner.mark_generation_retired(runner.target)
        self.assertEqual(activity["active_finished_at"], cutoff_at)
        self.assertEqual(activity["active_finished_elapsed_seconds"], cutoff_elapsed)

    def test_recorded_error_wakes_executor_and_stops_new_admission(self):
        runner = self.runner()
        runner.sample_wakeup = threading.Event()
        runner.state["errors"] = []

        runner.add_error("s3", RuntimeError("compile user worker: signal: killed"), 1)

        self.assertTrue(runner.stop.is_set())
        self.assertTrue(runner.sample_wakeup.is_set())
        self.assertIsNone(runner.acquire_target(with_evidence=True))
        self.assertEqual(runner.target["inflight"], 0)
        self.assertEqual(runner.state["errors"], [{
            "timestamp": runner.state["errors"][0]["timestamp"],
            "scenario": "s3", "generation": 1,
            "error": "compile user worker: signal: killed",
        }])

    def test_error_recording_supports_persistence_only_partial_runner(self):
        runner = object.__new__(soak.Soak)
        runner.lock = threading.RLock()
        runner.state = {"errors": []}

        runner.add_error("execute", RuntimeError("sanitized failure"))

        self.assertEqual(len(runner.state["errors"]), 1)
        self.assertEqual(runner.state["errors"][0]["scenario"], "execute")
        self.assertEqual(runner.state["errors"][0]["error"], "sanitized failure")

    def test_acquire_rechecks_stop_and_deadline_inside_admission_lock(self):
        runner = self.runner()
        result = []
        attempted = threading.Event()

        def acquire():
            attempted.set()
            result.append(runner.acquire_target(with_evidence=True))

        with runner.drained:
            thread = threading.Thread(target=acquire)
            thread.start()
            self.assertTrue(attempted.wait(1))
            runner.stop_admissions()
        thread.join(timeout=1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result, [None])
        self.assertEqual(runner.target["inflight"], 0)

        deadline_runner = self.runner()
        deadline_runner.deadline = time.monotonic() - .001
        self.assertIsNone(deadline_runner.acquire_target(with_evidence=True))
        self.assertFalse(deadline_runner.stop.is_set())
        self.assertEqual(deadline_runner.target["inflight"], 0)

    def test_natural_deadline_records_the_scheduled_workload_cutoff(self):
        runner = self.runner(duration=60.0)
        runner.observation_started = runner.started - 5.0
        expected_elapsed = runner.deadline - runner.observation_started
        expected_wall = runner.workload_started_wall + 60.0
        with (
            mock.patch.object(soak.time, "monotonic", return_value=runner.deadline + 2.0),
            mock.patch.object(soak.time, "time", return_value=expected_wall + 2.0),
        ):
            runner.stop_admissions()
        activity = runner.state["scenario_activity"]["1"]
        self.assertEqual(activity["active_finished_elapsed_seconds"], expected_elapsed)
        self.assertEqual(activity["active_finished_at"], soak.utc(expected_wall))

    def test_roll_launched_before_stop_cannot_switch_after_cutoff_or_leak(self):
        runner = self.runner(duration=10.0)
        runner.args = SimpleNamespace(
            rate_scale=1.0, roll_interval=.01, keep_containers=False,
        )
        runner.state["rollouts"] = []
        old = runner.target
        launched = threading.Event()
        allow_launch_return = threading.Event()
        new = {
            "generation": 2, "name": "candidate-2", "inflight": 0,
            "retiring": False, "ready_ms": 12.0,
            "state_volume": "candidate-state-2",
        }

        def launch():
            launched.set()
            self.assertTrue(allow_launch_return.wait(2))
            return new

        runner.launch = mock.Mock(side_effect=launch)
        runner.record_memory_sample = mock.Mock(return_value={"sample_id": "1-roll"})
        runner.unregister_process_target = mock.Mock()
        runner.remove_container = mock.Mock(return_value={
            "container": new["name"], "returncode": 0,
            "post_remove_inspect_not_found": True,
        })
        runner.remove_state_volume = mock.Mock(return_value={
            "volume": new["state_volume"], "returncode": 0,
            "post_remove_inspect_not_found": True,
        })
        runner.checkpoint = mock.Mock()
        runner.add_error = mock.Mock()
        thread = threading.Thread(target=runner.roll)
        thread.start()
        self.assertTrue(launched.wait(1))
        runner.stop_admissions()
        cutoff = runner.state["scenario_activity"]["1"][
            "active_finished_elapsed_seconds"
        ]
        allow_launch_return.set()
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())

        self.assertIs(runner.target, old)
        self.assertEqual(runner.target["generation"], 1)
        self.assertNotIn("2", runner.state["scenario_activity"])
        self.assertEqual(
            runner.state["scenario_activity"]["1"]["active_finished_elapsed_seconds"],
            cutoff,
        )
        self.assertTrue(new["retiring"])
        runner.unregister_process_target.assert_called_once_with(new)
        runner.remove_container.assert_called_once_with(
            "candidate-2", 2, force=True, retain=False,
            reason="rollout-aborted-before-switch",
        )
        runner.remove_state_volume.assert_called_once_with(
            "candidate-state-2", 2, retain=False,
            reason="rollout-aborted-before-switch",
        )
        self.assertEqual(len(runner.state["rollouts"]), 1)
        self.assertTrue(runner.state["rollouts"][0]["aborted_before_switch"])
        self.assertFalse(runner.state["rollouts"][0]["pass"])


class ScenarioContinuityEvidenceTests(unittest.TestCase):
    @staticmethod
    def runner():
        runner = object.__new__(soak.Soak)
        runner.lock = threading.RLock()
        runner.observation_started = 0.0
        runner.args = SimpleNamespace(rate_scale=1.0, websocket_idle=65.0)
        runner.qualification = False
        admissions = [11.0, 21.0, 31.0, 41.0, 51.0, 61.0, 71.0, 81.0, 91.0, 99.0]
        attempts = [
            {
                "admitted_elapsed_seconds": admitted,
                "finished_elapsed_seconds": admitted + 1.0,
                "success": True,
                "latency_ms": 1000.0,
            }
            for admitted in admissions
        ]
        attempt_summary = soak.attempt_journal_evidence(attempts)
        scenarios = {
            name: {
                "attempts": 10, "successes": 10, "failures": 0,
                "admission_elapsed_seconds": list(admissions),
                "attempt_journal": copy.deepcopy(attempts),
                "first_admitted_at": "first", "first_admitted_elapsed_seconds": 11.0,
                "last_admitted_at": "last", "last_admitted_elapsed_seconds": 99.0,
                "last_finished_at": "finish", "last_finished_elapsed_seconds": 100.0,
                "max_admission_gap_seconds": 10.0,
            }
            for name in soak.SCENARIO_NAMES
        }
        runner.state = {
            "errors": [],
            "scenarios": {
                name: {
                    "attempts": 10, "successes": 10, "failures": 0,
                    "first_admitted_at": "first",
                    "first_admitted_elapsed_seconds": 11.0,
                    "last_admitted_at": "last",
                    "last_admitted_elapsed_seconds": 99.0,
                    "last_finished_at": "finish",
                    "last_finished_elapsed_seconds": 100.0,
                    "latency_ms": copy.deepcopy(attempt_summary["latency_ms"]),
                }
                for name in soak.SCENARIO_NAMES
            },
            "scenario_activity": {
                "1": {
                    "generation": 1, "container": "candidate-1",
                    "active_started_at": "start",
                    "active_started_elapsed_seconds": 10.0,
                    "active_finished_at": "end",
                    "active_finished_elapsed_seconds": 100.0,
                    "scenarios": scenarios,
                },
            },
            "containers": [{
                "generation": 1, "name": "candidate-1",
                "traffic_started_at": "start", "traffic_started_elapsed_seconds": 10.0,
                "traffic_finished_at": "end", "traffic_finished_elapsed_seconds": 100.0,
                "shutdown_started_elapsed_seconds": 101.0,
            }],
            "rollouts": [],
        }
        return runner

    def test_every_scenario_has_bounded_activity_in_each_generation(self):
        runner = self.runner()
        analysis = runner.analyze_scenario_continuity()
        self.assertEqual(len(analysis), 1)
        self.assertTrue(analysis[0]["pass"])
        self.assertTrue(runner.scenario_totals_consistent())

    def test_missing_or_silent_scenario_fails_continuity(self):
        runner = self.runner()
        del runner.state["scenario_activity"]["1"]["scenarios"]["s3"]
        self.assertFalse(runner.analyze_scenario_continuity()[0]["pass"])
        self.assertFalse(runner.scenario_totals_consistent())

        runner = self.runner()
        runner.state["scenario_activity"]["1"]["scenarios"]["http1"][
            "max_admission_gap_seconds"
        ] = 1000.0
        row = runner.analyze_scenario_continuity()[0]["scenarios"]["http1"]
        self.assertFalse(row["gaps_bounded"])
        self.assertFalse(row["pass"])

    def test_rollout_switch_is_exactly_attributable_to_both_generations(self):
        runner = self.runner()
        runner.state["scenario_activity"]["2"] = {
            "generation": 2, "container": "candidate-2",
            "active_started_at": "end", "active_started_elapsed_seconds": 100.0,
            "active_finished_at": "later", "active_finished_elapsed_seconds": 200.0,
            "scenarios": {},
        }
        runner.state["rollouts"] = [{
            "from_generation": 1, "to_generation": 2,
            "traffic_switch_at": "end", "traffic_switch_elapsed_seconds": 100.0,
            "pass": True,
        }]
        self.assertTrue(runner.analyze_rollout_boundaries()[0]["pass"])
        runner.state["rollouts"][0]["traffic_switch_elapsed_seconds"] = 100.1
        self.assertFalse(runner.analyze_rollout_boundaries()[0]["pass"])

    def test_parallel_scenario_accounting_is_thread_safe(self):
        runner = self.runner()
        runner.state["scenarios"] = {}
        runner.state["scenario_activity"]["1"]["scenarios"] = {}

        def record(name):
            for index in range(100):
                elapsed = 10.0 + index / 10
                runner.observation(
                    name, 1.0, True, generation=1,
                    admitted_wall=1000 + elapsed, admitted_elapsed=elapsed,
                    finished_wall=1000 + elapsed + .001,
                    finished_elapsed=elapsed + .001,
                )

        threads = [threading.Thread(target=record, args=(name,)) for name in soak.SCENARIO_NAMES]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
        for name in soak.SCENARIO_NAMES:
            self.assertEqual(runner.state["scenarios"][name]["attempts"], 100)
            generation = runner.state["scenario_activity"]["1"]["scenarios"][name]
            self.assertEqual(generation["successes"], 100)
            self.assertEqual(
                generation["admission_elapsed_seconds"],
                [10.0 + index / 10 for index in range(100)],
            )
            self.assertEqual(len(generation["attempt_journal"]), 100)
            self.assertTrue(all(row["success"] for row in generation["attempt_journal"]))

    def test_admission_journal_recomputes_counts_boundaries_and_max_gap(self):
        runner = self.runner()
        row = runner.analyze_scenario_continuity()[0]["scenarios"]["http1"]
        self.assertEqual(row["admission_journal_count"], 10)
        self.assertTrue(row["admission_journal_valid"])
        self.assertTrue(row["summary_matches_journal"])
        self.assertEqual(row["first_admitted_elapsed_seconds"], 11.0)
        self.assertEqual(row["last_admitted_elapsed_seconds"], 99.0)
        self.assertEqual(row["max_admission_gap_seconds"], 10.0)
        self.assertEqual(row["attempt_journal_count"], 10)
        self.assertTrue(row["attempt_journal_valid"])
        self.assertTrue(row["summary_matches_attempt_journal"])
        self.assertEqual(row["latency_ms"]["count"], 10)

        generation = runner.state["scenario_activity"]["1"]["scenarios"]["http1"]
        generation["max_admission_gap_seconds"] = 9.0
        forged = runner.analyze_scenario_continuity()[0]["scenarios"]["http1"]
        self.assertFalse(forged["summary_matches_journal"])
        self.assertFalse(forged["pass"])

        runner = self.runner()
        attempt = runner.state["scenario_activity"]["1"]["scenarios"]["http1"][
            "attempt_journal"
        ][0]
        attempt["success"] = False
        forged = runner.analyze_scenario_continuity()[0]["scenarios"]["http1"]
        self.assertTrue(forged["attempt_journal_valid"])
        self.assertFalse(forged["summary_matches_attempt_journal"])
        self.assertFalse(runner.scenario_totals_consistent())

    def test_attempt_journal_rejects_latency_drift_and_overlap(self):
        journal = [
            {
                "admitted_elapsed_seconds": 1.0,
                "finished_elapsed_seconds": 2.0,
                "success": True,
                "latency_ms": 1000.0,
            },
            {
                "admitted_elapsed_seconds": 3.0,
                "finished_elapsed_seconds": 4.0,
                "success": True,
                "latency_ms": 1000.0,
            },
        ]
        self.assertIsNotNone(soak.attempt_journal_evidence(journal, 2.0))

        latency_drift = copy.deepcopy(journal)
        latency_drift[0]["latency_ms"] = 0.0
        self.assertIsNone(soak.attempt_journal_evidence(latency_drift, 2.0))

        overlap = copy.deepcopy(journal)
        overlap[1]["admitted_elapsed_seconds"] = 1.5
        overlap[1]["finished_elapsed_seconds"] = 2.5
        self.assertIsNone(soak.attempt_journal_evidence(overlap, 2.0))

        over_limit = copy.deepcopy(journal)
        over_limit[0]["finished_elapsed_seconds"] = 3.5
        over_limit[0]["latency_ms"] = 2500.0
        self.assertIsNone(soak.attempt_journal_evidence(over_limit, 2.0))

    def test_last_attempt_must_finish_before_shutdown(self):
        runner = self.runner()
        runner.state["containers"][0]["shutdown_started_elapsed_seconds"] = 99.5
        row = runner.analyze_scenario_continuity()[0]["scenarios"]["http1"]
        self.assertFalse(row["finished_before_shutdown"])
        self.assertFalse(row["pass"])

    def test_generation_requires_minimum_scenario_volume(self):
        runner = self.runner()
        activity = runner.state["scenario_activity"]["1"]
        activity["active_finished_elapsed_seconds"] = 1000.0
        runner.state["containers"][0].update({
            "traffic_finished_elapsed_seconds": 1000.0,
            "shutdown_started_elapsed_seconds": 1001.0,
        })
        row = runner.analyze_scenario_continuity()[0]["scenarios"]["http1"]
        self.assertGreater(row["minimum_attempts"], row["attempts"])
        self.assertFalse(row["volume_sufficient"])
        self.assertFalse(row["pass"])


class WebSocketTests(unittest.TestCase):
    def test_ping_is_answered_before_binary_echo(self):
        client, server = socket.socketpair()
        try:
            payload = bytes(range(128))
            server.sendall(server_frame(9, b"probe") + server_frame(2, payload))
            frame = soak.websocket_data_frame(client, 2, payload, timeout=1)
            self.assertEqual(frame["payload"], payload)
            pong = soak.websocket_frame(server)
            self.assertEqual((pong["opcode"], pong["payload"], pong["masked"]), (10, b"probe", True))
        finally:
            client.close()
            server.close()

    def test_idle_loop_services_ping(self):
        client, server = socket.socketpair()
        observed = []

        def peer():
            time.sleep(.02)
            server.sendall(server_frame(9, b"keepalive"))
            observed.append(soak.websocket_frame(server))

        thread = threading.Thread(target=peer)
        thread.start()
        try:
            soak.websocket_idle(client, .08)
            thread.join(timeout=1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(
                (observed[0]["opcode"], observed[0]["payload"], observed[0]["masked"]),
                (10, b"keepalive", True),
            )
        finally:
            client.close()
            server.close()

    def test_close_reports_code_and_reason(self):
        client, server = socket.socketpair()
        try:
            server.sendall(server_frame(8, struct.pack("!H", 1008) + b"policy"))
            with self.assertRaisesRegex(RuntimeError, "code=1008.*policy"):
                soak.websocket_data_frame(client, 1, b"unused", timeout=1)
        finally:
            client.close()
            server.close()

    def test_normal_close_handshake_is_completed(self):
        client, server = socket.socketpair()

        def peer():
            frame = soak.websocket_frame(server)
            self.assertEqual((frame["opcode"], frame["payload"]), (8, struct.pack("!H", 1000)))
            server.sendall(server_frame(8, struct.pack("!H", 1000)))

        thread = threading.Thread(target=peer)
        thread.start()
        try:
            soak.websocket_close(client, timeout=1)
            thread.join(timeout=1)
            self.assertFalse(thread.is_alive())
        finally:
            client.close()
            server.close()

    def test_idle_finishes_a_frame_that_started_at_deadline(self):
        client, server = socket.socketpair()
        observed = []

        def peer():
            time.sleep(.03)
            server.sendall(b"\x89")
            time.sleep(.04)
            server.sendall(b"\x01x")
            observed.append(soak.websocket_frame(server))

        thread = threading.Thread(target=peer)
        thread.start()
        try:
            soak.websocket_idle(client, .05, frame_timeout=.2)
            thread.join(timeout=1)
            self.assertEqual((observed[0]["opcode"], observed[0]["payload"]), (10, b"x"))
        finally:
            client.close()
            server.close()

    def test_invalid_control_frames_are_rejected(self):
        for raw, message in (
            (b"\xc9\x00", "RSV"),
            (b"\x89\x7e\x00\x7e" + b"x" * 126, "fragmented or oversized"),
        ):
            with self.subTest(message=message):
                client, server = socket.socketpair()
                try:
                    server.sendall(raw)
                    with self.assertRaisesRegex(RuntimeError, message):
                        soak.websocket_frame(client)
                finally:
                    client.close()
                    server.close()

    def test_probes_do_not_depend_on_optimized_away_asserts(self):
        tree = ast.parse(Path(soak.__file__).read_text())
        self.assertFalse([node for node in ast.walk(tree) if isinstance(node, ast.Assert)])


class WorkerRetryEvidenceTests(unittest.TestCase):
    @staticmethod
    def analyze(samples, final, qualification=True):
        runner = object.__new__(soak.Soak)
        runner.qualification = qualification
        runner.state = {
            "containers": [{"generation": 1, "worker_retries": final}],
            "resource_samples": samples,
        }
        return runner.analyze_worker_retries()[0]

    def test_metric_endpoint_rejects_bool_and_impossible_counts(self):
        for label, payload in (
            ("bool", b'{"attempted":true,"recovered":1,"failed":0}'),
            (
                "recovered plus failed exceeds attempted",
                b'{"attempted":1,"recovered":1,"failed":1}',
            ),
        ):
            with self.subTest(label=label), mock.patch.object(
                soak, "request", return_value=(200, [], payload),
            ):
                with self.assertRaisesRegex(RuntimeError, "worker retry metrics are invalid"):
                    soak.worker_retry_metrics("http://runtime")

    def test_analysis_fails_closed_for_retry_evidence_mutations(self):
        def metric(attempted, recovered, failed=0):
            return {"attempted": attempted, "recovered": recovered, "failed": failed}

        cases = (
            (
                "counter rollback",
                [
                    {"generation": 1, "worker_retries": metric(2, 2)},
                    {"generation": 1, "worker_retries": metric(1, 1)},
                ],
                metric(2, 2),
                "monotonic",
            ),
            (
                "final below sample",
                [
                    {"generation": 1, "worker_retries": metric(1, 1)},
                    {"generation": 1, "worker_retries": metric(2, 2)},
                ],
                metric(1, 1),
                "final_covers_samples",
            ),
            (
                "failed retry",
                [{"generation": 1, "worker_retries": metric(1, 1)}],
                metric(2, 1, 1),
                "all_recovered",
            ),
            (
                "missing generation",
                [{"worker_retries": metric(1, 1)}],
                metric(1, 1),
                "monotonic",
            ),
        )
        for label, samples, final, failed_check in cases:
            with self.subTest(label=label):
                analysis = self.analyze(samples, final)
                self.assertFalse(analysis[failed_check])
                self.assertFalse(analysis["pass"])


class RequestReplayEvidenceTests(unittest.TestCase):
    @staticmethod
    def state(**changes):
        value = {
            "reservedBytes": 0,
            "activeReplayBodies": 0,
            "peakReservedBytes": 1024,
            "recordedBytesTotal": 2048,
            "prefixLimitRejects": 0,
            "aggregateLimitRejects": 0,
            "perRequestLimitBytes": 8 * 1024 * 1024,
            "aggregateLimitBytes": 16 * 1024 * 1024,
        }
        value.update(changes)
        return value

    def analyze(self, samples, final, qualification=True):
        runner = object.__new__(soak.Soak)
        runner.qualification = qualification
        runner.state = {
            "containers": [{"generation": 1, "request_replay": final}],
            "resource_samples": samples,
        }
        return runner.analyze_request_replay()[0]

    def test_state_endpoint_rejects_bool_and_impossible_bounds(self):
        for label, payload in (
            ("bool", self.state(reservedBytes=False)),
            ("reserved over aggregate", self.state(reservedBytes=16 * 1024 * 1024 + 1)),
            ("peak over aggregate", self.state(peakReservedBytes=16 * 1024 * 1024 + 1)),
        ):
            with self.subTest(label=label), mock.patch.object(
                soak, "request", return_value=(200, [], json.dumps(payload).encode()),
            ):
                with self.assertRaisesRegex(RuntimeError, "request replay state is invalid"):
                    soak.request_replay_state("http://runtime")

    def test_wait_for_clean_accepts_busy_global_state_then_clean(self):
        busy = self.state(reservedBytes=4096, activeReplayBodies=3)
        clean = self.state(recordedBytesTotal=4096)
        with (
            mock.patch.object(soak, "request_replay_state", side_effect=(busy, clean)) as state,
            mock.patch.object(soak.time, "monotonic", side_effect=(100.0, 100.1)),
            mock.patch.object(soak.time, "sleep") as sleep,
        ):
            result = soak.wait_request_replay_clean(
                "http://runtime", timeout=1.0, interval=.05,
            )
        self.assertEqual(result, clean)
        self.assertEqual(state.call_args_list, [
            mock.call("http://runtime"), mock.call("http://runtime"),
        ])
        sleep.assert_called_once_with(.05)

    def test_wait_for_clean_fails_with_last_busy_state_at_deadline(self):
        first = self.state(reservedBytes=111, activeReplayBodies=1)
        last = self.state(
            reservedBytes=222, activeReplayBodies=2, recordedBytesTotal=999,
        )
        with (
            mock.patch.object(soak, "request_replay_state", side_effect=(first, last)),
            mock.patch.object(soak.time, "monotonic", side_effect=(50.0, 50.05, 50.1)),
            mock.patch.object(soak.time, "sleep"),
            self.assertRaises(RuntimeError) as caught,
        ):
            soak.wait_request_replay_clean(
                "http://runtime", timeout=.1, interval=.05,
            )
        self.assertIn("request replay resources did not become idle", str(caught.exception))
        self.assertIn(repr(last), str(caught.exception))

    def test_analysis_fails_closed_for_replay_mutations(self):
        cases = (
            (
                "counter rollback",
                [
                    {"generation": 1, "request_replay": self.state(recordedBytesTotal=3)},
                    {"generation": 1, "request_replay": self.state(recordedBytesTotal=2)},
                ],
                self.state(recordedBytesTotal=3),
                "monotonic",
            ),
            (
                "final below sample",
                [{"generation": 1, "request_replay": self.state(recordedBytesTotal=3)}],
                self.state(recordedBytesTotal=2),
                "final_covers_samples",
            ),
            (
                "retained bytes",
                [{"generation": 1, "request_replay": self.state()}],
                self.state(reservedBytes=1, activeReplayBodies=1),
                "clean",
            ),
            (
                "budget rejection",
                [{"generation": 1, "request_replay": self.state()}],
                self.state(aggregateLimitRejects=1),
                "no_rejections",
            ),
            (
                "missing generation",
                [{"request_replay": self.state()}],
                self.state(),
                "monotonic",
            ),
        )
        for label, samples, final, failed_check in cases:
            with self.subTest(label=label):
                analysis = self.analyze(samples, final)
                self.assertFalse(analysis[failed_check])
                self.assertFalse(analysis["pass"])


class WorkerChurnResponseTests(unittest.TestCase):
    @staticmethod
    def runner():
        runner = object.__new__(soak.Soak)
        runner.lock = threading.RLock()
        runner.churn_iterations = 0
        return runner

    def test_churn_accepts_only_a_raw_nonnegative_json_integer(self):
        runner = self.runner()
        with mock.patch.object(soak, "request", side_effect=[
            (200, [], b"Hello, World!"),
            (200, [], b"0"),
        ]):
            runner.churn({"base": "http://127.0.0.1:9000"})
        self.assertEqual(runner.churn_iterations, 1)

        for label, payload, message in (
            ("bool true", b"true", "worker cleanup mismatch"),
            ("bool false", b"false", "worker cleanup mismatch"),
            ("string", b'"1"', "worker cleanup mismatch"),
            ("float", b"1.9", "worker cleanup mismatch"),
            ("negative", b"-1", "worker cleanup mismatch"),
            ("null", b"null", "worker cleanup mismatch"),
            ("invalid JSON", b"not-json", "response is not JSON"),
        ):
            with self.subTest(label=label):
                runner = self.runner()
                with (
                    mock.patch.object(soak, "request", side_effect=[
                        (200, [], b"Hello, World!"),
                        (200, [], payload),
                    ]),
                    self.assertRaisesRegex(RuntimeError, message),
                ):
                    runner.churn({"base": "http://127.0.0.1:9000"})
                self.assertEqual(runner.churn_iterations, 0)


class HostDiagnosticsSnapshotTests(unittest.TestCase):
    @staticmethod
    def stat(identity, modified):
        return SimpleNamespace(
            st_dev=1, st_ino=identity, st_size=100,
            st_mtime_ns=int(modified * 1_000_000_000), st_mtime=modified,
        )

    def test_atomic_replacement_is_retried_and_timing_uses_stable_snapshot(self):
        path = mock.Mock()
        path.stat.side_effect = [
            self.stat(1, 90.0), self.stat(2, 95.0),
            self.stat(2, 95.0), self.stat(2, 95.0),
        ]
        path.read_text.side_effect = [
            '{"timestamp":"old"}', '{"timestamp":"new"}',
        ]
        with (
            mock.patch.object(soak, "Path", return_value=path),
            mock.patch.object(soak.time, "time", return_value=100.0),
            mock.patch.object(soak.time, "monotonic", return_value=50.0),
        ):
            snapshot = soak.stable_host_diagnostics("host.json", 40.0)
        self.assertEqual(snapshot, {
            "host": {"timestamp": "new"},
            "timestamp": "1970-01-01T00:01:40.000Z",
            "elapsed_seconds": 10.0,
            "host_diagnostics_age_seconds": 5.0,
        })
        self.assertEqual(path.read_text.call_count, 2)

    def test_repeated_atomic_replacement_fails_closed(self):
        path = mock.Mock()
        path.stat.side_effect = [
            self.stat(identity, 90.0 + identity)
            for identity in range(1, 7)
        ]
        path.read_text.return_value = '{}'
        with (
            mock.patch.object(soak, "Path", return_value=path),
            self.assertRaisesRegex(RuntimeError, "changed during 3 snapshot attempts"),
        ):
            soak.stable_host_diagnostics("host.json", 0.0)
        self.assertEqual(path.read_text.call_count, 3)

    def test_unstable_snapshot_is_archived_as_an_explicit_sample_error(self):
        runner = object.__new__(soak.Soak)
        runner.stop = threading.Event()
        runner.deadline = time.monotonic() + 10
        runner.observation_started = time.monotonic()
        runner.args = SimpleNamespace(sample_interval=.001)
        runner.sample_wakeup = threading.Event()
        runner.lock = threading.RLock()
        runner.state = {"resource_samples": []}
        runner.add_error = mock.Mock()
        runner.checkpoint = mock.Mock()
        runner.release_target = mock.Mock()
        target = {
            "generation": 1, "name": "candidate-1",
            "diagnostic_file": "/diagnostics/host.json",
        }

        def acquire():
            runner.stop.set()
            return target

        runner.acquire_target = acquire
        with mock.patch.object(
            soak, "stable_host_diagnostics",
            side_effect=RuntimeError(
                "host diagnostics changed during 3 snapshot attempts"
            ),
        ):
            runner.sample_resources()
        self.assertEqual(len(runner.state["resource_samples"]), 1)
        archived = runner.state["resource_samples"][0]
        self.assertEqual(
            archived["error"],
            "host diagnostics changed during 3 snapshot attempts",
        )
        self.assertNotIn("timestamp", archived)
        runner.add_error.assert_called_once()
        runner.release_target.assert_called_once_with(target)


class ResourceGrowthEvidenceTests(unittest.TestCase):
    @staticmethod
    def samples():
        return [{
            "generation": 1, "elapsed_seconds": index * 30,
            "host": {
                "goroutines": 80, "open_fds": 60, "os_threads": 14,
                "heap_alloc_bytes": 4 * 1024 ** 2,
                "sys_bytes": 20 * 1024 ** 2,
            },
            "processes": {
                "rss_bytes": 600 * 1024 ** 2, "count": 9,
                "worker_uid_65532": 5,
            },
            "runtime": {
                "activeUserWorkersCount": 5,
                "retiredUserWorkersCount": index * 8,
                "receivedRequestsCount": index * 100 + 100,
                "handledRequestsCount": index * 100 + 99,
            },
        } for index in range(25)]

    @staticmethod
    def analyze(samples):
        runner = object.__new__(soak.Soak)
        runner.state = {"resource_samples": samples}
        return runner.analyze_resources()[0]

    def test_normal_series_passes_with_high_water_and_window_evidence(self):
        analysis = self.analyze(self.samples())
        self.assertTrue(analysis["pass"])
        self.assertEqual(
            analysis["values"]["processes_rss_bytes"]["high_water"],
            600 * 1024 ** 2,
        )
        self.assertEqual(
            len(analysis["values"]["open_fds"]["window_medians"]),
            soak.RESOURCE_WINDOW_COUNT,
        )

    def test_middle_peak_and_active_worker_growth_fail_closed(self):
        for label, mutate, check in (
            (
                "RSS peak",
                lambda row: row["processes"].__setitem__(
                    "rss_bytes", soak.PROCESS_RESOURCE_HIGH_WATER_LIMITS["rss_bytes"] + 1,
                ),
                "processes_rss_bytes",
            ),
            (
                "FD peak",
                lambda row: row["host"].__setitem__(
                    "open_fds", soak.HOST_RESOURCE_HIGH_WATER_LIMITS["open_fds"] + 1,
                ),
                "open_fds",
            ),
            (
                "active worker growth",
                lambda row: row["runtime"].__setitem__(
                    "activeUserWorkersCount",
                    soak.ACTIVE_USER_WORKER_HIGH_WATER_LIMIT + 1,
                ),
                "runtime_active_user_workers",
            ),
        ):
            with self.subTest(label=label):
                samples = self.samples()
                mutate(samples[len(samples) // 2])
                analysis = self.analyze(samples)
                self.assertFalse(analysis["checks"][check])
                self.assertFalse(analysis["pass"])

    def test_retired_worker_counter_is_monotonic_and_rate_bounded(self):
        samples = self.samples()
        for index, sample in enumerate(samples):
            sample["runtime"]["retiredUserWorkersCount"] = index * 150
        self.assertTrue(
            self.analyze(samples)["checks"]["runtime_retired_user_workers"],
        )
        samples = self.samples()
        samples[12]["runtime"]["retiredUserWorkersCount"] = 0
        self.assertFalse(
            self.analyze(samples)["checks"]["runtime_retired_user_workers"],
        )

    def test_every_ready_process_sample_enforces_high_water(self):
        self.assertEqual(soak.PROCESS_RSS_HIGH_WATER_BYTES, 896 * 1024 ** 2)
        runner = object.__new__(soak.Soak)
        normal = {
            "count": 8, "worker_uid_65532": 4,
            "rss_bytes": 512 * soak.MIB,
        }
        runner.state = {
            "containers": [{
                "generation": 1,
                "ready_at": "2026-01-01T00:00:10Z",
                "shutdown_started_at": "2026-01-01T00:00:20Z",
            }],
            "process_samples": [{
                "generation": 1,
                "observation_finished_at": "2026-01-01T00:00:09Z",
                "processes": {
                    **normal,
                    "rss_bytes": soak.PROCESS_RSS_HIGH_WATER_BYTES + 1,
                },
            }, {
                "generation": 1,
                "observation_finished_at": "2026-01-01T00:00:15Z",
                "processes": dict(normal),
            }],
        }
        self.assertTrue(runner.process_runtime_high_water_passes())
        runner.state["process_samples"][1]["processes"]["rss_bytes"] = 1_232_920_576
        self.assertFalse(runner.process_runtime_high_water_passes())
        runner.state["process_samples"][1]["processes"] = dict(normal, count=193)
        self.assertFalse(runner.process_runtime_high_water_passes())
        runner.state["process_samples"][1]["processes"] = dict(
            normal, worker_uid_65532=65,
        )
        self.assertFalse(runner.process_runtime_high_water_passes())
        samples = self.samples()
        for index, sample in enumerate(samples):
            sample["runtime"]["retiredUserWorkersCount"] = index * 151
        self.assertFalse(
            self.analyze(samples)["checks"]["runtime_retired_user_workers"],
        )


class StateVolumeUsageAnalysisTests(unittest.TestCase):
    RUN_ID = "volume-analysis-test"

    def volume(self):
        return soak.state_volume_name(self.RUN_ID, 1)

    def test_live_statfs_and_mountinfo_are_bound_without_archiving_host_path(self):
        runner = object.__new__(soak.Soak)
        target = {
            "generation": 1, "name": "candidate-1",
            "state_volume": self.volume(),
        }
        stdout = (
            "4096 7\n"
            "tmpfs 4096 524288 100000\n"
            "1 tmpfs tmpfs\n"
            + "a" * 64 + "\n"
        )
        with mock.patch.object(
            soak, "docker",
            return_value=SimpleNamespace(returncode=0, stdout=stdout, stderr=""),
        ) as command:
            evidence = runner.state_volume_usage(target)
        self.assertEqual(evidence["filesystem_type"], "tmpfs")
        self.assertEqual(evidence["capacity_bytes"], soak.STATE_VOLUME_MAX_BYTES)
        self.assertEqual(evidence["total_inodes"], soak.STATE_VOLUME_MAX_INODES)
        self.assertTrue(evidence["quota_verified"])
        self.assertTrue(evidence["within_limits"])
        self.assertEqual(evidence["generation"], 1)
        self.assertEqual(evidence["container"], "candidate-1")
        self.assertNotIn("/var/lib/docker/volumes", json.dumps(evidence))
        self.assertIn("/proc/self/mountinfo", command.call_args.args[-1])

    def usage(self, *, byte_count=0, inode_count=0, observed_at=None, **changes):
        value = {
            "volume": self.volume(),
            "generation": 1,
            "container": "candidate-1",
            "mount_destination": soak.CANDIDATE_STATE_DIR,
            "filesystem_type": "tmpfs",
            "block_size_bytes": 4096,
            "total_blocks": soak.STATE_VOLUME_MAX_BYTES // 4096,
            "capacity_bytes": soak.STATE_VOLUME_MAX_BYTES,
            "total_inodes": soak.STATE_VOLUME_MAX_INODES,
            "mountinfo_matches": 1,
            "mountinfo_filesystem_type": "tmpfs",
            "mountinfo_source": "tmpfs",
            "mountinfo_sha256": "a" * 64,
            "quota_verified": True,
            "bytes": byte_count,
            "inodes": inode_count,
            "max_bytes": soak.STATE_VOLUME_MAX_BYTES,
            "max_inodes": soak.STATE_VOLUME_MAX_INODES,
            "within_limits": True,
            "observed_at": observed_at or "2026-10-09T00:00:00.000Z",
        }
        value.update(changes)
        return value

    def analyze(self, samples, final, *, container_volume=None):
        runner = object.__new__(soak.Soak)
        runner.run_id = self.RUN_ID
        container = {
            "generation": 1,
            "name": "candidate-1",
            "state_volume": self.volume() if container_volume is None else container_volume,
        }
        if final is not None:
            container["state_volume_usage_final"] = final
        runner.state = {
            "containers": [container],
            "resource_samples": [
                {"generation": 1, "state_volume_usage": value}
                if value is not None else {"generation": 1}
                for value in samples
            ],
        }
        return runner.analyze_state_volume_usage()[0]

    def test_exact_capacity_and_growth_boundaries_pass(self):
        sample = self.usage(
            byte_count=(
                soak.STATE_VOLUME_MAX_BYTES
                - soak.STATE_VOLUME_MAX_STEADY_GROWTH_BYTES
            ),
            inode_count=(
                soak.STATE_VOLUME_MAX_INODES
                - soak.STATE_VOLUME_MAX_STEADY_GROWTH_INODES
            ),
        )
        final = self.usage(
            byte_count=soak.STATE_VOLUME_MAX_BYTES,
            inode_count=soak.STATE_VOLUME_MAX_INODES,
            observed_at="2026-10-09T00:01:00+00:00",
        )
        analysis = self.analyze([sample], final)
        self.assertTrue(analysis["pass"])
        self.assertEqual(analysis["peak_bytes"], soak.STATE_VOLUME_MAX_BYTES)
        self.assertEqual(analysis["peak_inodes"], soak.STATE_VOLUME_MAX_INODES)
        self.assertEqual(
            analysis["steady_growth_bytes"],
            soak.STATE_VOLUME_MAX_STEADY_GROWTH_BYTES,
        )
        self.assertEqual(
            analysis["steady_growth_inodes"],
            soak.STATE_VOLUME_MAX_STEADY_GROWTH_INODES,
        )

    def test_wrong_volume_fields_and_container_identity_fail(self):
        wrong_volume = "go-edge-release-soak-state-wrong-1"
        for label, samples, final, container_volume in (
            (
                "sample volume", [self.usage(volume=wrong_volume)],
                self.usage(), None,
            ),
            (
                "final volume", [self.usage()],
                self.usage(volume=wrong_volume), None,
            ),
            (
                "container volume", [self.usage()], self.usage(),
                wrong_volume,
            ),
            (
                "live filesystem", [self.usage(filesystem_type="xfs")],
                self.usage(), None,
            ),
            (
                "capacity", [self.usage(
                    capacity_bytes=soak.STATE_VOLUME_MAX_BYTES - 1,
                )], self.usage(), None,
            ),
            (
                "mount destination", [self.usage(mount_destination="/tmp")],
                self.usage(), None,
            ),
            (
                "container binding", [self.usage(container="candidate-2")],
                self.usage(), None,
            ),
        ):
            with self.subTest(label=label):
                analysis = self.analyze(
                    samples, final, container_volume=container_volume,
                )
                self.assertFalse(analysis["pass"])

    def test_field_set_time_and_type_mutations_fail_closed(self):
        mutations = []
        missing = self.usage()
        del missing["bytes"]
        mutations.append(("missing field", missing))
        mutations.append(("extra field", self.usage(unexpected="value")))
        mutations.extend((label, self.usage(observed_at=value)) for label, value in (
            ("malformed time", "not-a-time"),
            ("impossible time", "2026-02-30T00:00:00Z"),
            ("naive time", "2026-10-09T00:00:00"),
            ("non-UTC time", "2026-10-09T08:00:00+08:00"),
        ))
        mutations.extend((label, self.usage(**change)) for label, change in (
            ("bool bytes", {"byte_count": True}),
            ("bool inodes", {"inode_count": False}),
            ("float bytes", {"byte_count": 1.0}),
            ("negative bytes", {"byte_count": -1}),
            ("negative inodes", {"inode_count": -1}),
            ("bool max bytes", {"max_bytes": True}),
            ("bool max inodes", {"max_inodes": True}),
            ("non-bool within limits", {"within_limits": 1}),
            ("false within limits", {"within_limits": False}),
        ))
        for label, invalid in mutations:
            with self.subTest(label=label):
                analysis = self.analyze([invalid], self.usage())
                self.assertFalse(analysis["pass"])
                self.assertIsNone(analysis["peak_bytes"])

    def test_missing_or_non_mapping_sample_and_missing_final_fail(self):
        for label, samples, final in (
            ("missing final", [self.usage()], None),
            ("missing sample usage", [None], self.usage()),
            ("non-mapping sample usage", ["invalid"], self.usage()),
            ("no samples", [], self.usage()),
        ):
            with self.subTest(label=label):
                analysis = self.analyze(samples, final)
                self.assertFalse(analysis["pass"])
                self.assertEqual(analysis["sample_count"], len(samples))
                self.assertEqual(analysis["final_observed"], final is not None)

    def test_capacity_and_growth_overages_by_one_fail(self):
        cases = (
            (
                "bytes capacity",
                self.usage(byte_count=soak.STATE_VOLUME_MAX_BYTES),
                self.usage(byte_count=soak.STATE_VOLUME_MAX_BYTES + 1),
            ),
            (
                "inode capacity",
                self.usage(inode_count=soak.STATE_VOLUME_MAX_INODES),
                self.usage(inode_count=soak.STATE_VOLUME_MAX_INODES + 1),
            ),
            (
                "byte growth",
                self.usage(byte_count=0),
                self.usage(
                    byte_count=(
                        soak.STATE_VOLUME_MAX_STEADY_GROWTH_BYTES + 1
                    ),
                ),
            ),
            (
                "inode growth",
                self.usage(inode_count=0),
                self.usage(
                    inode_count=(
                        soak.STATE_VOLUME_MAX_STEADY_GROWTH_INODES + 1
                    ),
                ),
            ),
        )
        for label, sample, final in cases:
            with self.subTest(label=label):
                self.assertFalse(self.analyze([sample], final)["pass"])


class MemoryAdmissionContractTests(unittest.TestCase):
    TIMESTAMP = "2026-10-09T00:00:00Z"

    @staticmethod
    def event_text(**changes):
        values = {
            "low": 0, "high": 0, "max": 0, "oom": 0,
            "oom_kill": 0, "oom_group_kill": 0,
        }
        values.update(changes)
        return "".join(f"{name} {value}\n" for name, value in values.items())

    def cgroup_tree(self, directory, cgroup_line="0::/docker/test.scope\n"):
        root = Path(directory)
        proc = root / "proc"
        cgroups = root / "cgroup"
        (proc / "123").mkdir(parents=True)
        (proc / "123" / "cgroup").write_text(cgroup_line)
        target = cgroups / "docker" / "test.scope"
        target.mkdir(parents=True)
        files = {
            "memory.current": "1048576\n",
            "memory.peak": "2097152\n",
            "memory.max": str(soak.CANDIDATE_MEMORY_BYTES) + "\n",
            "memory.swap.current": "0\n",
            "memory.swap.max": "0\n",
            "memory.events": self.event_text(),
            "memory.events.local": self.event_text(),
            "memory.stat": "anon 1\nfile 2\nshmem 3\nkernel 4\n",
        }
        for name, value in files.items():
            (target / name).write_text(value)
        return proc, cgroups, target

    def test_static_budget_is_exact_and_rejects_smaller_or_swap_drift(self):
        evidence = soak.static_memory_budget_evidence(
            soak.CANDIDATE_MEMORY_BYTES, soak.CANDIDATE_MEMORY_SWAP_BYTES,
        )
        self.assertEqual(evidence["total_bytes"], 3984 * soak.MIB)
        self.assertEqual(evidence["headroom_bytes"], 112 * soak.MIB)
        self.assertTrue(evidence["pass"])
        self.assertFalse(soak.static_memory_budget_evidence(
            soak.CANDIDATE_MEMORY_BYTES - 1,
            soak.CANDIDATE_MEMORY_SWAP_BYTES - 1,
        )["pass"])
        self.assertFalse(soak.static_memory_budget_evidence(
            soak.CANDIDATE_MEMORY_BYTES,
            soak.CANDIDATE_MEMORY_SWAP_BYTES + 1,
        )["pass"])
        for invalid in (True, 0, -1, 1.5):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                soak.static_memory_budget_evidence(invalid, soak.CANDIDATE_MEMORY_SWAP_BYTES)

    def test_cgroup_reader_binds_v2_path_and_projects_strict_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            proc, cgroups, _ = self.cgroup_tree(directory)
            value = soak.read_cgroup_memory(
                123, proc_root=proc, cgroup_root=cgroups,
            )
        self.assertEqual(value["version"], 2)
        self.assertEqual(value["path_relative"], "docker/test.scope")
        self.assertEqual(value["max_bytes"], soak.CANDIDATE_MEMORY_BYTES)
        self.assertEqual(value["memory_stat"], {"anon": 1, "file": 2, "shmem": 3})
        self.assertTrue(soak.valid_cgroup_memory_evidence(value))

    def test_cgroup_path_escape_and_directory_symlink_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            proc, cgroups, _ = self.cgroup_tree(
                directory, "0::/../escape\n",
            )
            with self.assertRaisesRegex(RuntimeError, "path is invalid"):
                soak.locate_cgroup_v2(123, proc, cgroups)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proc = root / "proc"
            cgroups = root / "cgroup"
            (proc / "123").mkdir(parents=True)
            (proc / "123" / "cgroup").write_text("0::/linked\n")
            real = root / "real"
            real.mkdir()
            cgroups.mkdir()
            (cgroups / "linked").symlink_to(real, target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError, "real directory"):
                soak.locate_cgroup_v2(123, proc, cgroups)

    def test_cgroup_symlink_missing_event_field_and_unlimited_max_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            proc, cgroups, target = self.cgroup_tree(directory)
            (target / "memory.current").unlink()
            (target / "memory.current").symlink_to(target / "memory.peak")
            with self.assertRaisesRegex(RuntimeError, "safely open"):
                soak.read_cgroup_memory(123, proc_root=proc, cgroup_root=cgroups)
        with tempfile.TemporaryDirectory() as directory:
            proc, cgroups, target = self.cgroup_tree(directory)
            (target / "memory.events").write_text("low 0\n")
            with self.assertRaisesRegex(RuntimeError, "incomplete"):
                soak.read_cgroup_memory(123, proc_root=proc, cgroup_root=cgroups)
        with tempfile.TemporaryDirectory() as directory:
            proc, cgroups, target = self.cgroup_tree(directory)
            (target / "memory.max").write_text("max\n")
            with self.assertRaisesRegex(RuntimeError, "nonnegative integer"):
                soak.read_cgroup_memory(123, proc_root=proc, cgroup_root=cgroups)

    def test_parent_events_and_child_absence_are_nofollow_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent = root / soak.CGROUP_PARENT_RELATIVE
            child = parent / "docker-test.scope"
            child.mkdir(parents=True)
            (parent / "memory.events").write_text(self.event_text(max=7))
            value = soak.read_parent_cgroup_events(
                "system.slice/docker-test.scope", cgroup_root=root,
            )
            self.assertTrue(soak.valid_parent_cgroup_events(value))
            self.assertEqual(value["events"]["max"], 7)
            present = soak.cgroup_child_absence_evidence(
                "system.slice/docker-test.scope", cgroup_root=root,
            )
            self.assertFalse(present["absent"])
            child.rmdir()
            absent = soak.cgroup_child_absence_evidence(
                "system.slice/docker-test.scope", cgroup_root=root,
            )
            self.assertTrue(absent["absent"])
            self.assertTrue(soak.valid_cgroup_child_absence(
                absent, "system.slice/docker-test.scope",
            ))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real"
            real.mkdir()
            (root / soak.CGROUP_PARENT_RELATIVE).symlink_to(
                real, target_is_directory=True,
            )
            with self.assertRaisesRegex(RuntimeError, "real directory"):
                soak.read_parent_cgroup_events(
                    "system.slice/docker-test.scope", cgroup_root=root,
                )

    def test_parent_path_must_match_the_dedicated_systemd_contract(self):
        for invalid in (
            "docker-test.scope", "../system.slice/docker-test.scope",
            "other.slice/docker-test.scope", "/system.slice/docker-test.scope",
            "system.slice//docker-test.scope",
            "system.slice/./docker-test.scope",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(RuntimeError):
                soak.read_parent_cgroup_events(invalid, cgroup_root=Path("/missing"))

    def test_cgroup_persisted_types_reject_bool_max_and_missing_fields(self):
        value = {
            "version": 2, "path_relative": "docker/test.scope",
            "path_sha256": hashlib.sha256(b"docker/test.scope").hexdigest(),
            "current_bytes": 1, "peak_bytes": 2,
            "max_bytes": soak.CANDIDATE_MEMORY_BYTES,
            "swap_current_bytes": 0, "swap_max_bytes": 0,
            "events": {name: 0 for name in soak.CGROUP_EVENT_FIELDS},
            "events_local": {name: 0 for name in soak.CGROUP_EVENT_FIELDS},
            "memory_stat": {name: 0 for name in soak.CGROUP_STAT_FIELDS},
        }
        self.assertTrue(soak.valid_cgroup_memory_evidence(value))
        for label, mutate in (
            ("bool max", lambda row: row.update(max_bytes=True)),
            ("string max", lambda row: row.update(max_bytes="max")),
            ("missing event", lambda row: row["events"].pop("oom")),
            ("bool event", lambda row: row["events"].update(oom=True)),
            ("path escape", lambda row: row.update(path_relative="../escape")),
        ):
            with self.subTest(label=label):
                invalid = copy.deepcopy(value)
                mutate(invalid)
                self.assertFalse(soak.valid_cgroup_memory_evidence(invalid))

    def test_host_meminfo_and_admission_reject_low_available_or_swap(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "meminfo"
            path.write_text(
                "MemTotal:       8388608 kB\n"
                "MemAvailable:   5242880 kB\n"
                "SwapTotal:            0 kB\n"
                "SwapFree:             0 kB\n"
                "Cached:          100000 kB\n"
            )
            host = soak.read_host_meminfo(path)
        self.assertTrue(all(soak.Soak._host_checks(
            host, soak.HOST_LAUNCH_AVAILABLE_MIN_BYTES,
        ).values()))
        low = dict(host, mem_available_bytes=soak.HOST_LAUNCH_AVAILABLE_MIN_BYTES - 1)
        self.assertFalse(soak.Soak._host_checks(
            low, soak.HOST_LAUNCH_AVAILABLE_MIN_BYTES,
        )["available_at_least_minimum"])
        swapped = dict(host, swap_total_bytes=1, swap_free_bytes=1)
        self.assertFalse(soak.Soak._host_checks(
            swapped, soak.HOST_LAUNCH_AVAILABLE_MIN_BYTES,
        )["host_swap_disabled"])

    def test_stored_failed_host_checks_cannot_pass_raw_recomputation(self):
        runner = object.__new__(soak.Soak)
        runner.requested_limits = {
            "memory_bytes": soak.CANDIDATE_MEMORY_BYTES,
            "memory_swap_bytes": soak.CANDIDATE_MEMORY_SWAP_BYTES,
        }
        low_available = soak.HOST_LAUNCH_AVAILABLE_MIN_BYTES - 1
        host_checks = {
            "available_at_least_minimum": False,
            "host_swap_disabled": True,
        }
        admission = {
            "generation": 1, "container": "candidate",
            "phase": "launch-admission",
            "mem_total_bytes": 8 * soak.GIB,
            "mem_available_bytes": low_available,
            "swap_total_bytes": 0, "swap_free_bytes": 0,
            "observed_at": self.TIMESTAMP,
            "minimum_available_bytes": soak.HOST_LAUNCH_AVAILABLE_MIN_BYTES,
            "checks": host_checks, "pass": False,
        }
        runner.state = {
            "launches": [{
                "generation": 1, "name": "candidate", "status": "passed",
            }],
            "host_admission_samples": [admission],
        }
        self.assertFalse(runner.analyze_host_admission()[0]["pass"])

        budget = soak.static_memory_budget_evidence(
            soak.CANDIDATE_MEMORY_BYTES, soak.CANDIDATE_MEMORY_SWAP_BYTES,
        )
        host = {
            key: admission[key] for key in (
                "mem_total_bytes", "mem_available_bytes", "swap_total_bytes",
                "swap_free_bytes", "observed_at", "minimum_available_bytes",
                "checks", "pass",
            )
        }
        inventory = {
            "running_container_count": 0, "unlimited_count": 0,
            "unlimited": [], "informational_only": True,
            "observed_at": self.TIMESTAMP,
        }
        runner.state["preflight"] = {
            "status": "passed", "observed_at": self.TIMESTAMP,
            "static_budget": budget, "host": host,
            "unlimited_container_inventory": inventory,
            "checks": {
                "static_budget": True, "host": False,
                "inventory_recorded": True,
            },
            "pass": False, "finished_at": self.TIMESTAMP,
        }
        self.assertFalse(runner.preflight_passes_from_raw())

    def test_launch_argv_has_equal_hard_limits_and_parallelism_eight(self):
        command = soak.candidate_launch_command(
            name="candidate", run_id="unit", generation=1,
            ownership_nonce="a" * 32, network="network", cpus="2",
            memory="4g", memory_swap="4g", pids_limit=256,
            diagnostics_dir=Path("/tmp/diagnostics"), diagnostics_interval="5s",
            volume_name="state", s3_bucket="bucket",
            image_id="sha256:" + "b" * 64,
        )
        self.assertEqual(command[command.index("--memory") + 1], "4g")
        self.assertEqual(command[command.index("--memory-swap") + 1], "4g")
        self.assertEqual(command.count("--memory"), 1)
        self.assertEqual(command.count("--memory-swap"), 1)
        parallel = command.index("--max-parallelism")
        self.assertEqual(command[parallel + 1], "8")

    @staticmethod
    def cache(**changes):
        value = {
            "entries": soak.WARMUP_UNIQUE_SERVICE_COUNT,
            "pending": 0, "bytes": 1024,
            "maxBytes": soak.COMPILED_CACHE_MAX_BYTES,
            "hits": soak.WARMUP_DUPLICATE_PROBE_COUNT,
            "builds": soak.WARMUP_UNIQUE_SERVICE_COUNT,
            "activeCompiles": 0,
            "maxActiveCompiles": 1,
        }
        value.update(changes)
        return value

    @staticmethod
    def runtime(cache, *, active, retired, received=10, handled=9):
        heap = {
            "doesZapGarbage": 0, "externalMemory": 0,
            "heapSizeLimit": 1024, "mallocedMemory": 0,
            "numberOfDetachedContexts": 0, "numberOfNativeContexts": 1,
            "peakMallocedMemory": 0, "totalAvailableSize": 512,
            "totalGlobalHandlesSize": 0, "totalHeapSize": 512,
            "totalHeapSizeExecutable": 0, "totalPhysicalSize": 512,
            "usedGlobalHandlesSize": 0, "usedHeapSize": 256,
        }
        return {
            "activeUserWorkersCount": active,
            "retiredUserWorkersCount": retired,
            "handledRequestsCount": handled,
            "receivedRequestsCount": received,
            "eventWorkerHeapStats": copy.deepcopy(heap),
            "mainWorkerHeapStats": copy.deepcopy(heap),
            "compiledCache": copy.deepcopy(cache),
        }

    def warmup(self, first=None, second=None, state_bytes=1024, compiler_count=0):
        first = first or self.cache()
        second = second or self.cache(
            hits=soak.WARMUP_DUPLICATE_PROBE_COUNT + soak.WARMUP_PROBE_COUNT,
        )
        probes = [
            {
                "name": row[0], "service": row[1], "path": row[2],
                "status": 200, "latency_ms": 1.0,
            }
            for row in soak.WARMUP_PROBES
        ]
        return {
            "contract": soak.warmup_contract_evidence(),
            "rounds": [
                {"round": 1, "probes": copy.deepcopy(probes), "compiled_cache": first},
                {"round": 2, "probes": copy.deepcopy(probes), "compiled_cache": second},
            ],
            "cleanup": {
                "path": soak.WARMUP_CLEANUP_PATH,
                "expected_retired_workers": (
                    soak.WARMUP_EXPECTED_RETIRED_WORKERS
                ),
                "status": 200,
                "retired_workers": soak.WARMUP_EXPECTED_RETIRED_WORKERS,
                "started_at": self.TIMESTAMP,
                "finished_at": self.TIMESTAMP,
                "started_elapsed_seconds": 1.0,
                "finished_elapsed_seconds": 1.0,
                "latency_ms": 0.0,
                "runtime_before": self.runtime(
                    second, active=soak.WARMUP_EXPECTED_RETIRED_WORKERS,
                    retired=0,
                ),
                "runtime_after": self.runtime(
                    second, active=0,
                    retired=soak.WARMUP_EXPECTED_RETIRED_WORKERS,
                ),
                "processes_after": {
                    "count": 4, "worker_uid_65532": 0,
                    "rss_bytes": 1024, "zombies": 0,
                    "zombie_processes": [], "reaped_during_sample_pids": [],
                },
                "processes_observed_at": self.TIMESTAMP,
                "process_memory_sample_id": "1-1",
            },
            "compiler_processes": {
                "count": compiler_count,
                "processes": [] if compiler_count == 0 else [{"pid": 9}],
                "observed_at": self.TIMESTAMP,
            },
            "state_volume_usage": {
                "quota_verified": True, "bytes": state_bytes,
                "max_bytes": soak.STATE_VOLUME_MAX_BYTES,
            },
        }

    def test_warmup_recompute_accepts_cache_only_second_round(self):
        checks = soak.warmup_evidence_checks(self.warmup())
        self.assertTrue(all(checks.values()))

    def test_warmup_recompute_rejects_new_build_pending_or_active(self):
        cases = (
            (
                "build", self.cache(builds=6, hits=11),
                "round_two_builds_exact",
            ),
            ("single aggregate hit", self.cache(hits=4), "round_two_hits_exact"),
            ("entry", self.cache(entries=4, hits=11), "round_two_entries_exact"),
            ("pending", self.cache(pending=1, hits=11), "round_two_pending_zero"),
            ("active", self.cache(activeCompiles=1, hits=11), "round_two_active_zero"),
            (
                "max active", self.cache(maxActiveCompiles=2, hits=11),
                "round_two_max_active_bounded",
            ),
        )
        for label, second, field in cases:
            with self.subTest(label=label):
                checks = soak.warmup_evidence_checks(self.warmup(second=second))
                self.assertFalse(checks[field])
                if label == "single aggregate hit":
                    self.assertFalse(checks["second_round_hit_delta_exact"])

    def test_warmup_contract_uses_real_service_identity_and_exact_hit_delta(self):
        value = self.warmup()
        self.assertEqual(value["contract"]["probe_count"], 8)
        self.assertEqual(value["contract"]["unique_service_count"], 5)
        self.assertEqual(value["contract"]["duplicate_probe_count"], 3)
        self.assertEqual(
            value["contract"]["service_identities"],
            ["hello", "conformance", "conformance", "conformance", "s3fs",
             "lifecycle-background", "onnx", "hello"],
        )
        self.assertTrue(all(
            re.search(r"(?:\?|&)force=1(?:&|$)", row[2]) is not None
            for row in soak.WARMUP_PROBES
        ))
        self.assertEqual(
            soak.WARMUP_PROBES[3][2],
            "/conformance/backpressure?chunks=1&force=1",
        )
        forged = copy.deepcopy(value)
        forged["rounds"][0]["probes"][2]["service"] = "slow-upload-service"
        self.assertFalse(
            soak.warmup_evidence_checks(forged)["two_serial_rounds"]
        )
        forged = copy.deepcopy(value)
        forged["contract"]["unique_service_count"] = 7
        self.assertFalse(
            soak.warmup_evidence_checks(forged)["probe_contract_exact"]
        )
        for field, check in (
            ("builds", "round_one_builds_exact"),
            ("entries", "round_one_entries_exact"),
            ("hits", "round_one_hits_exact"),
            ("pending", "round_one_pending_zero"),
            ("activeCompiles", "round_one_active_zero"),
            ("maxActiveCompiles", "round_one_max_active_bounded"),
        ):
            invalid = {
                "builds": 4, "entries": 4, "hits": 1, "pending": 1,
                "activeCompiles": 1, "maxActiveCompiles": 2,
            }[field]
            forged = self.warmup(first=self.cache(**{field: invalid}))
            self.assertFalse(soak.warmup_evidence_checks(forged)[check])

    def test_warmup_recompute_rejects_compiler_and_state_headroom(self):
        compiler = soak.warmup_evidence_checks(self.warmup(compiler_count=1))
        self.assertFalse(compiler["compiler_processes_zero"])
        state = soak.warmup_evidence_checks(self.warmup(
            state_bytes=soak.WARMUP_STATE_MAX_BYTES + 1,
        ))
        self.assertFalse(state["state_usage_bounded"])
        no_reserve = soak.warmup_evidence_checks(self.warmup(
            state_bytes=(
                soak.STATE_VOLUME_MAX_BYTES
                - soak.WARMUP_STATE_MIN_REMAINING_BYTES + 1
            ),
        ))
        self.assertFalse(no_reserve["state_quota_remaining"])

    def test_warmup_cleanup_contract_fails_closed_for_resource_and_schema_drift(self):
        cases = (
            (
                "path",
                lambda value: value["cleanup"].__setitem__("path", "/wrong"),
                "cleanup_contract_exact",
            ),
            (
                "status",
                lambda value: value["cleanup"].__setitem__("status", 500),
                "cleanup_contract_exact",
            ),
            (
                "retired",
                lambda value: value["cleanup"].__setitem__("retired_workers", 15),
                "cleanup_retired_exact",
            ),
            (
                "bool retired",
                lambda value: value["cleanup"].__setitem__("retired_workers", True),
                "cleanup_contract_exact",
            ),
            (
                "active before",
                lambda value: value["cleanup"]["runtime_before"].__setitem__(
                    "activeUserWorkersCount", 15,
                ),
                "cleanup_active_before_exact",
            ),
            (
                "active after",
                lambda value: value["cleanup"]["runtime_after"].__setitem__(
                    "activeUserWorkersCount", 1,
                ),
                "cleanup_active_after_zero",
            ),
            (
                "retired delta",
                lambda value: value["cleanup"]["runtime_after"].__setitem__(
                    "retiredUserWorkersCount", 15,
                ),
                "cleanup_retired_delta_exact",
            ),
            (
                "cache",
                lambda value: value["cleanup"]["runtime_after"][
                    "compiledCache"
                ].__setitem__("hits", 12),
                "cleanup_cache_unchanged",
            ),
            (
                "cache before",
                lambda value: value["cleanup"]["runtime_before"][
                    "compiledCache"
                ].__setitem__("hits", 12),
                "cleanup_cache_unchanged",
            ),
            (
                "counter rollback",
                lambda value: value["cleanup"]["runtime_after"].__setitem__(
                    "receivedRequestsCount", 9,
                ),
                "cleanup_request_counters_monotonic",
            ),
            (
                "worker uid",
                lambda value: value["cleanup"]["processes_after"].__setitem__(
                    "worker_uid_65532", 1,
                ),
                "cleanup_processes_reaped",
            ),
            (
                "reaped",
                lambda value: value["cleanup"]["processes_after"].__setitem__(
                    "reaped_during_sample_pids", [9],
                ),
                "cleanup_processes_reaped",
            ),
            (
                "zombie",
                lambda value: value["cleanup"]["processes_after"].update(
                    zombies=1,
                    zombie_processes=[{
                        "identity": "9:1", "host_pid": 9,
                        "start_time_ticks": 1, "ppid": 1, "uid": 65532,
                        "stat": "Z", "comm": "deno",
                    }],
                ),
                "cleanup_processes_reaped",
            ),
            (
                "rss",
                lambda value: value["cleanup"]["processes_after"].__setitem__(
                    "rss_bytes", soak.PROCESS_RSS_HIGH_WATER_BYTES + 1,
                ),
                "cleanup_rss_bounded",
            ),
            (
                "deadline",
                lambda value: value["cleanup"].update(
                    finished_at="2026-10-09T00:00:26Z",
                    finished_elapsed_seconds=27.0,
                    latency_ms=26000.0,
                ),
                "cleanup_contract_exact",
            ),
            (
                "extra field",
                lambda value: value["cleanup"].__setitem__("extra", True),
                "cleanup_contract_exact",
            ),
            (
                "missing field",
                lambda value: value["cleanup"].pop("status"),
                "cleanup_contract_exact",
            ),
        )
        for label, mutate, check in cases:
            with self.subTest(label=label):
                value = self.warmup()
                mutate(value)
                self.assertFalse(soak.warmup_evidence_checks(value)[check])

    def test_warmup_cleanup_response_is_exact_native_integer(self):
        expected = soak.WARMUP_EXPECTED_RETIRED_WORKERS
        self.assertEqual(
            soak.parse_warmup_cleanup_response(200, str(expected)), expected,
        )
        cases = (
            (500, str(expected), "HTTP 500"),
            (200, "not-json", "not JSON"),
            (200, "true", "exact retired count"),
            (200, json.dumps(str(expected)), "exact retired count"),
            (200, f"{expected}.0", "exact retired count"),
            (200, str(expected - 1), "exact retired count"),
            (200, str(expected + 1), "exact retired count"),
        )
        for status, body, message in cases:
            with self.subTest(status=status, body=body):
                with self.assertRaisesRegex(RuntimeError, message):
                    soak.parse_warmup_cleanup_response(status, body)

    def test_warmup_cleanup_waits_for_retired_counter_convergence(self):
        before = {
            "activeUserWorkersCount": soak.WARMUP_EXPECTED_RETIRED_WORKERS,
            "retiredUserWorkersCount": 7,
        }
        processes = {
            "worker_uid_65532": 0,
            "zombies": 0,
            "zombie_processes": [],
            "reaped_during_sample_pids": [],
        }

        expected_retired = soak.WARMUP_EXPECTED_RETIRED_WORKERS
        for delta, expected in (
            (-1, "invalid"),
            (0, "pending"),
            (expected_retired - 1, "pending"),
            (expected_retired, "complete"),
            (expected_retired + 1, "invalid"),
        ):
            after = {
                "activeUserWorkersCount": 0,
                "retiredUserWorkersCount": before["retiredUserWorkersCount"] + delta,
            }
            self.assertEqual(
                soak.warmup_cleanup_observation_state(before, after, processes),
                expected,
                f"retired delta {delta}",
            )

        converged = {
            "activeUserWorkersCount": 0,
            "retiredUserWorkersCount": (
                before["retiredUserWorkersCount"]
                + soak.WARMUP_EXPECTED_RETIRED_WORKERS
            ),
        }
        pending_processes = (
            {**processes, "worker_uid_65532": 1},
            {**processes, "zombies": 1},
            {**processes, "zombie_processes": [{"pid": 1}]},
            {**processes, "reaped_during_sample_pids": [1]},
        )
        self.assertEqual(soak.warmup_cleanup_observation_state(
            before, {**converged, "activeUserWorkersCount": 1}, processes,
        ), "pending")
        for value in pending_processes:
            self.assertEqual(soak.warmup_cleanup_observation_state(
                before, converged, value,
            ), "pending")
        self.assertEqual(soak.warmup_cleanup_observation_state(
            before, {}, processes,
        ), "invalid")

    def test_analyze_warmups_binds_cleanup_and_rejects_worker_reappearance(self):
        self.assertEqual(soak.PROCESS_RSS_HIGH_WATER_BYTES, 896 * 1024 ** 2)
        self.assertEqual(soak.PROCESS_RESOURCE_HIGH_WATER_LIMITS, {
            "rss_bytes": 896 * 1024 ** 2,
            "count": 192,
            "worker_uid_65532": 64,
        })
        warmup = self.warmup()
        warmup["cleanup"].update({
            "started_at": "2026-10-09T00:00:01Z",
            "finished_at": "2026-10-09T00:00:01Z",
            "processes_observed_at": "2026-10-09T00:00:01Z",
            "process_memory_sample_id": "1-3",
        })
        warmup.update({
            "status": "passed",
            "pass": True,
            "checks": soak.warmup_evidence_checks(warmup),
            "finished_at": "2026-10-09T00:00:02Z",
            "memory_sample_ids": {"before": "1-1", "after": "1-2"},
        })
        warmup["compiler_processes"]["observed_at"] = "2026-10-09T00:00:02Z"
        warmup["state_volume_usage"]["observed_at"] = "2026-10-09T00:00:02Z"
        before = {
            "sample_id": "1-1", "phase": "warmup-before", "generation": 1,
            "timestamp": "2026-10-09T00:00:00Z", "elapsed_seconds": 0,
        }
        cleanup_memory = {
            "sample_id": "1-3", "phase": "process-warmup-cleanup",
            "generation": 1, "timestamp": "2026-10-09T00:00:01Z",
            "elapsed_seconds": 1,
        }
        after = {
            "sample_id": "1-2", "phase": "warmup-after", "generation": 1,
            "timestamp": "2026-10-09T00:00:03Z", "elapsed_seconds": 3,
        }
        cleanup_process = {
            "timestamp": "2026-10-09T00:00:01Z",
            "elapsed_seconds": 1,
            "observation_started_at": "2026-10-09T00:00:01Z",
            "observation_started_elapsed_seconds": 1,
            "observation_finished_at": "2026-10-09T00:00:01Z",
            "observation_finished_elapsed_seconds": 1,
            "generation": 1, "container": "candidate-1",
            "kind": "warmup-cleanup",
            "processes": copy.deepcopy(warmup["cleanup"]["processes_after"]),
            "memory": cleanup_memory,
        }
        container = {
            "generation": 1, "name": "candidate-1",
            "started_at": "2026-10-08T23:59:59Z",
            "ready_at": "2026-10-09T00:00:04Z",
            "warmup": warmup,
        }
        base_state = {
            "observation_started_at": "2026-10-09T00:00:00Z",
            "memory_samples": [before, cleanup_memory, after],
            "process_samples": [cleanup_process],
            "containers": [container],
        }
        runner = object.__new__(soak.Soak)
        runner.state = copy.deepcopy(base_state)
        result = runner.analyze_warmups()
        self.assertTrue(result[0]["pass"])

        runner.state = copy.deepcopy(base_state)
        runner.state["containers"][0]["warmup"]["cleanup"][
            "process_memory_sample_id"
        ] = "1-999"
        result = runner.analyze_warmups()
        self.assertFalse(result[0]["checks"]["cleanup_process_sample_bound"])
        self.assertFalse(result[0]["pass"])

        runner.state = copy.deepcopy(base_state)
        reappearance_memory = {
            "sample_id": "1-4", "phase": "process-watch", "generation": 1,
            "timestamp": "2026-10-09T00:00:02.500000Z",
            "elapsed_seconds": 2.5,
        }
        reappearance_processes = copy.deepcopy(
            warmup["cleanup"]["processes_after"],
        )
        reappearance_processes["worker_uid_65532"] = 1
        runner.state["memory_samples"].append(reappearance_memory)
        runner.state["process_samples"].append({
            "timestamp": "2026-10-09T00:00:02.500000Z",
            "elapsed_seconds": 2.5,
            "observation_started_at": "2026-10-09T00:00:02.500000Z",
            "observation_started_elapsed_seconds": 2.5,
            "observation_finished_at": "2026-10-09T00:00:02.500000Z",
            "observation_finished_elapsed_seconds": 2.5,
            "generation": 1, "container": "candidate-1", "kind": "watch",
            "processes": reappearance_processes,
            "memory": reappearance_memory,
        })
        result = runner.analyze_warmups()
        self.assertTrue(result[0]["checks"]["cleanup_process_sample_bound"])
        self.assertFalse(result[0]["checks"]["cleanup_pre_ready_quiescent"])
        self.assertFalse(result[0]["pass"])


class MemorySampleAnalysisTests(unittest.TestCase):
    CONTAINER_ID = "d" * 64

    @staticmethod
    def cgroup(*, peak=2 * soak.MIB, current=soak.MIB, swap=0, event_max=0):
        relative = f"system.slice/docker-{MemorySampleAnalysisTests.CONTAINER_ID}.scope"
        events = {name: 0 for name in soak.CGROUP_EVENT_FIELDS}
        events["max"] = event_max
        return {
            "version": 2, "path_relative": relative,
            "path_sha256": hashlib.sha256(relative.encode()).hexdigest(),
            "current_bytes": current, "peak_bytes": peak,
            "max_bytes": soak.CANDIDATE_MEMORY_BYTES,
            "swap_current_bytes": swap, "swap_max_bytes": 0,
            "events": dict(events), "events_local": dict(events),
            "memory_stat": {name: 0 for name in soak.CGROUP_STAT_FIELDS},
        }

    @staticmethod
    def host():
        return {
            "mem_total_bytes": 8 * soak.GIB,
            "mem_available_bytes": 6 * soak.GIB,
            "swap_total_bytes": 0, "swap_free_bytes": 0,
            "observed_at": "2026-10-09T00:00:00Z",
        }

    @staticmethod
    def parent_events(**changes):
        events = {name: 0 for name in soak.CGROUP_EVENT_FIELDS}
        events.update(changes)
        relative = soak.CGROUP_PARENT_RELATIVE
        return {
            "version": 2,
            "path_relative": relative,
            "path_sha256": hashlib.sha256(relative.encode()).hexdigest(),
            "events": events,
            "observed_at": "2026-10-09T00:00:00Z",
        }

    def runner_and_samples(self):
        runner = object.__new__(soak.Soak)
        runner.lock = threading.RLock()
        runner.observation_started = time.monotonic() - 1
        runner.requested_limits = {
            "nano_cpus": 2_000_000_000,
            "memory_bytes": soak.CANDIDATE_MEMORY_BYTES,
            "memory_swap_bytes": soak.CANDIDATE_MEMORY_SWAP_BYTES,
            "pids_limit": 256,
        }
        runner.qualification = False
        launch = {
            "generation": 1, "name": "candidate", "id": self.CONTAINER_ID,
            "init_pid": 123, "status": "passed",
        }
        runner.state = {
            "memory_samples": [], "process_samples": [], "launches": [launch],
            "rollouts": [], "containers": [],
        }
        target = {
            "generation": 1, "name": "candidate", "init_pid": 123,
            "launch_evidence": launch,
        }
        cgroups = [self.cgroup() for _ in range(6)]
        parent = self.parent_events()
        cgroup_reader = mock.Mock(side_effect=cgroups)
        with (
            mock.patch.object(soak, "read_cgroup_memory", cgroup_reader),
            mock.patch.object(
                soak, "read_parent_cgroup_events", return_value=parent,
            ),
            mock.patch.object(
                soak, "read_host_meminfo",
                side_effect=[self.host() for _ in range(6)],
            ),
        ):
            baseline = runner.memory_snapshot(target, "launch-baseline")
            target["_memory_baseline"] = baseline
            target["_memory_previous"] = baseline
            rows = [baseline]
            for phase in (
                "warmup-before", "process-warmup-cleanup", "warmup-after",
                "stop-pre", "shutdown-signal",
            ):
                rows.append(runner.memory_snapshot(target, phase))
        expected_relative = (
            f"system.slice/docker-{self.CONTAINER_ID}.scope"
        )
        self.assertEqual(cgroup_reader.call_count, 6)
        self.assertTrue(all(
            call.kwargs.get("expected_relative") == expected_relative
            for call in cgroup_reader.call_args_list
        ))
        shutdown = rows[-1]
        shutdown_elapsed = max(
            rows[0]["elapsed_seconds"], shutdown["elapsed_seconds"] - .001,
        )
        container = {
            "generation": 1, "name": "candidate",
            "shutdown_started_at": "2026-10-09T00:00:00.500Z",
            "shutdown_started_elapsed_seconds": shutdown_elapsed,
            "shutdown_memory_sample_id": shutdown["sample_id"],
        }
        child_relative = baseline["cgroup"]["path_relative"]
        absence = {
            "path_relative": child_relative,
            "path_sha256": hashlib.sha256(child_relative.encode()).hexdigest(),
            "absent": True,
            "observed_at": "2026-10-09T00:00:01Z",
        }
        closure = {
            "generation": 1, "container": "candidate",
            "container_id": self.CONTAINER_ID, "init_pid": 123,
            "parent_events_baseline": parent,
            "child_cgroup_absence": absence,
            "parent_events_final": {
                **copy.deepcopy(parent),
                "observed_at": "2026-10-09T00:00:01Z",
            },
            "event_deltas": {name: 0 for name in soak.CGROUP_EVENT_FIELDS},
            "checks": {}, "pass": False,
            "observed_at": "2026-10-09T00:00:01Z",
            "observed_elapsed_seconds": shutdown["elapsed_seconds"] + .1,
        }
        closure_checks = soak.memory_lifecycle_closure_checks(
            closure, baseline, container,
        )
        closure["checks"] = closure_checks
        closure["pass"] = all(closure_checks.values())
        container["memory_lifecycle_closure"] = closure
        runner.state["memory_samples"] = rows
        runner.state["containers"] = [container]
        return runner, rows

    def test_raw_samples_recompute_to_a_pass(self):
        runner, rows = self.runner_and_samples()
        for row in rows:
            self.assertTrue(row["checks"]["events_critical_absolute_zero"])
            self.assertTrue(row["checks"]["events_local_critical_absolute_zero"])
        analysis = runner.analyze_memory_contract()[0]
        self.assertTrue(analysis["pass"])
        self.assertEqual(analysis["event_deltas"]["max"], 0)

    def test_event_increment_peak_swap_and_identity_drift_each_fail(self):
        mutations = (
            ("event", lambda row: (
                row["cgroup"]["events"].update(max=1),
                row["cgroup"]["events_local"].update(max=1),
            )),
            ("peak", lambda row: row["cgroup"].update(
                peak_bytes=soak.CGROUP_MEMORY_PEAK_LIMIT_BYTES + 1,
            )),
            ("swap", lambda row: row["cgroup"].update(swap_current_bytes=1)),
            ("swap max", lambda row: row["cgroup"].update(swap_max_bytes=1)),
            ("pid", lambda row: row.update(init_pid=124)),
            ("cgroup identity", lambda row: row["cgroup"].update(
                path_relative="system.slice/other.scope",
                path_sha256=hashlib.sha256(
                    b"system.slice/other.scope",
                ).hexdigest(),
            )),
            ("host critical", lambda row: row["host"].update(
                mem_available_bytes=soak.HOST_CONTINUOUS_AVAILABLE_MIN_BYTES - 1,
            )),
            ("bool max", lambda row: row["cgroup"].update(max_bytes=True)),
        )
        for label, mutate in mutations:
            with self.subTest(label=label):
                runner, rows = self.runner_and_samples()
                mutate(rows[-1])
                self.assertFalse(runner.analyze_memory_contract()[0]["pass"])

    def test_entire_generation_cgroup_path_cannot_be_laundered(self):
        runner, rows = self.runner_and_samples()
        forged = "system.slice/docker-" + "e" * 64 + ".scope"
        for row in rows:
            row["cgroup"]["path_relative"] = forged
            row["cgroup"]["path_sha256"] = hashlib.sha256(
                forged.encode()
            ).hexdigest()
        closure = runner.state["containers"][0]["memory_lifecycle_closure"]
        closure["child_cgroup_absence"].update({
            "path_relative": forged,
            "path_sha256": hashlib.sha256(forged.encode()).hexdigest(),
        })
        analysis = runner.analyze_memory_contract()[0]
        self.assertFalse(analysis["checks"]["identity_stable"])
        self.assertFalse(analysis["checks"]["parent_lifecycle_closed"])
        self.assertFalse(analysis["pass"])

    def test_nonzero_baseline_critical_events_never_become_a_clean_baseline(self):
        for section in ("events", "events_local"):
            for field in soak.CGROUP_ZERO_DELTA_EVENT_FIELDS:
                with self.subTest(section=section, field=field):
                    runner, rows = self.runner_and_samples()
                    # A fresh candidate cgroup must start clean. Keeping the
                    # counter at one in every later sample proves this case is
                    # not rejected merely by monotonicity or baseline deltas.
                    for row in rows:
                        row["cgroup"][section][field] = 1
                    analysis = runner.analyze_memory_contract()[0]
                    check = section + "_critical_absolute_zero"
                    self.assertFalse(analysis["checks"][check])
                    self.assertFalse(analysis["pass"])

    def test_parent_lifecycle_delta_absence_and_shutdown_evidence_fail_closed(self):
        for field in soak.CGROUP_ZERO_DELTA_EVENT_FIELDS:
            with self.subTest(parent_delta=field):
                runner, _ = self.runner_and_samples()
                closure = runner.state["containers"][0][
                    "memory_lifecycle_closure"
                ]
                closure["parent_events_final"]["events"][field] += 1
                closure["event_deltas"][field] += 1
                analysis = runner.analyze_memory_contract()[0]
                self.assertFalse(analysis["checks"]["parent_lifecycle_closed"])
                self.assertFalse(analysis["pass"])

        runner, rows = self.runner_and_samples()
        closure = runner.state["containers"][0]["memory_lifecycle_closure"]
        rows[0]["parent_events_baseline"]["events"]["low"] = 1
        closure["parent_events_baseline"]["events"]["low"] = 1
        closure["event_deltas"]["low"] = -1
        checks = soak.memory_lifecycle_closure_checks(
            closure, rows[0], runner.state["containers"][0],
        )
        self.assertFalse(checks["events_monotonic"])
        self.assertFalse(runner.analyze_memory_contract()[0]["pass"])

        runner, _ = self.runner_and_samples()
        runner.state["containers"][0]["memory_lifecycle_closure"][
            "child_cgroup_absence"
        ]["absent"] = False
        self.assertFalse(runner.analyze_memory_contract()[0]["pass"])

        runner, _ = self.runner_and_samples()
        runner.state["containers"][0]["memory_lifecycle_closure"] = None
        self.assertFalse(runner.analyze_memory_contract()[0]["pass"])

        runner, rows = self.runner_and_samples()
        runner.state["memory_samples"] = [
            row for row in rows if row["phase"] != "shutdown-signal"
        ]
        analysis = runner.analyze_memory_contract()[0]
        self.assertFalse(analysis["checks"]["required_phases"])
        self.assertFalse(analysis["checks"]["shutdown_signal_after_term"])

    def test_shutdown_signal_must_follow_the_recorded_term_boundary(self):
        runner, rows = self.runner_and_samples()
        shutdown = next(row for row in rows if row["phase"] == "shutdown-signal")
        runner.state["containers"][0]["shutdown_started_elapsed_seconds"] = (
            shutdown["elapsed_seconds"] + 1
        )
        analysis = runner.analyze_memory_contract()[0]
        self.assertFalse(analysis["checks"]["shutdown_signal_after_term"])
        self.assertFalse(analysis["checks"]["parent_lifecycle_closed"])

    def test_lifecycle_closure_rejects_wall_and_elapsed_time_reordering(self):
        def baseline_after_shutdown(runner, rows):
            value = "2026-10-09T00:00:00.750Z"
            rows[0]["parent_events_baseline"]["observed_at"] = value
            runner.state["containers"][0]["memory_lifecycle_closure"][
                "parent_events_baseline"
            ]["observed_at"] = value

        def shutdown_after_absence(runner, _rows):
            runner.state["containers"][0]["shutdown_started_at"] = (
                "2026-10-09T00:00:02Z"
            )

        def absence_after_parent_final(runner, _rows):
            runner.state["containers"][0]["memory_lifecycle_closure"][
                "child_cgroup_absence"
            ]["observed_at"] = "2026-10-09T00:00:02Z"

        def parent_final_after_closure(runner, _rows):
            runner.state["containers"][0]["memory_lifecycle_closure"][
                "parent_events_final"
            ]["observed_at"] = "2026-10-09T00:00:02Z"

        def shutdown_elapsed_before_baseline(runner, rows):
            runner.state["containers"][0]["shutdown_started_elapsed_seconds"] = (
                rows[0]["elapsed_seconds"] - .001
            )

        def closure_elapsed_before_shutdown(runner, _rows):
            container = runner.state["containers"][0]
            container["memory_lifecycle_closure"][
                "observed_elapsed_seconds"
            ] = container["shutdown_started_elapsed_seconds"] - .001

        mutations = (
            ("baseline after TERM", baseline_after_shutdown),
            ("TERM after absence", shutdown_after_absence),
            ("absence after parent final", absence_after_parent_final),
            ("parent final after closure", parent_final_after_closure),
            ("TERM elapsed before baseline", shutdown_elapsed_before_baseline),
            ("closure elapsed before TERM", closure_elapsed_before_shutdown),
        )
        for label, mutate in mutations:
            with self.subTest(label=label):
                runner, rows = self.runner_and_samples()
                mutate(runner, rows)
                container = runner.state["containers"][0]
                closure = container["memory_lifecycle_closure"]
                checks = soak.memory_lifecycle_closure_checks(
                    closure, rows[0], container,
                )
                self.assertFalse(checks["observed_after_shutdown"])
                analysis = runner.analyze_memory_contract()[0]
                self.assertFalse(analysis["checks"]["parent_lifecycle_closed"])
                self.assertFalse(analysis["pass"])

    def test_shutdown_process_samples_carry_cgroup_memory(self):
        runner = object.__new__(soak.Soak)
        runner.observation_started = time.monotonic() - 1
        runner.process_snapshot = mock.Mock(return_value={"count": 1})
        runner.memory_snapshot = mock.Mock(return_value={"sample_id": "shutdown"})
        sample = runner.process_sample(
            {"generation": 1, "name": "candidate"}, "shutdown",
        )
        self.assertEqual(sample["memory"], {"sample_id": "shutdown"})
        runner.memory_snapshot.assert_called_once_with(
            {"generation": 1, "name": "candidate"}, "process-shutdown",
        )

    def test_malformed_baseline_fails_closed_without_aborting_analysis(self):
        runner, rows = self.runner_and_samples()
        del rows[0]["cgroup"]["events"]
        analysis = runner.analyze_memory_contract()[0]
        self.assertFalse(analysis["pass"])
        self.assertFalse(analysis["checks"]["sample_schema"])

    def test_malformed_memory_rows_and_closure_types_fail_without_raising(self):
        runner, rows = self.runner_and_samples()
        rows[-1]["elapsed_seconds"] = "invalid"
        analysis = runner.analyze_memory_contract()
        self.assertFalse(analysis[0]["checks"]["sample_schema"])
        self.assertFalse(analysis[0]["checks"]["shutdown_signal_after_term"])
        self.assertFalse(analysis[0]["pass"])

        runner, _ = self.runner_and_samples()
        runner.state["memory_samples"].append("invalid")
        analysis = runner.analyze_memory_contract()
        malformed = next(row for row in analysis if row["generation"] is None)
        self.assertEqual(malformed["samples"], 1)
        self.assertFalse(malformed["pass"])

        runner, rows = self.runner_and_samples()
        container = runner.state["containers"][0]
        container["memory_lifecycle_closure"]["generation"] = True
        checks = soak.memory_lifecycle_closure_checks(
            container["memory_lifecycle_closure"], rows[0], container,
        )
        self.assertFalse(checks["schema_and_identity"])
        self.assertFalse(runner.analyze_memory_contract()[0]["pass"])

    def test_consistently_stored_failed_sample_cannot_make_analysis_pass(self):
        runner, rows = self.runner_and_samples()
        rows[-1]["cgroup"]["peak_bytes"] = 0
        rows[-1]["checks"]["peak_monotonic"] = False
        rows[-1]["pass"] = False
        analysis = runner.analyze_memory_contract()[0]
        self.assertFalse(analysis["checks"]["sample_schema"])
        self.assertFalse(analysis["pass"])

        runner, rows = self.runner_and_samples()
        rows[1]["parent_events_baseline"] = self.parent_events()
        rows[1]["checks"]["parent_events_baseline_valid"] = False
        rows[1]["pass"] = False
        analysis = runner.analyze_memory_contract()[0]
        self.assertFalse(analysis["checks"]["sample_schema"])
        self.assertFalse(analysis["pass"])

    def test_explicit_memory_samples_share_process_lock_without_deadlock(self):
        runner = object.__new__(soak.Soak)
        runner.lock = threading.RLock()
        runner.state = {"memory_samples": []}
        target = {"_process_lock": threading.Lock()}
        active = 0
        maximum = 0
        counter_lock = threading.Lock()
        entered = threading.Barrier(3)

        # Put the barrier before record_memory_sample so both callers contend
        # on the real target lock rather than blocking inside the mock.
        def record(phase):
            entered.wait(timeout=2)
            runner.record_memory_sample(target, phase)

        def serialized_snapshot(_target, phase):
            nonlocal active, maximum
            with counter_lock:
                active += 1
                maximum = max(maximum, active)
            time.sleep(.02)
            with counter_lock:
                active -= 1
            return {"sample_id": phase}

        runner.memory_snapshot = mock.Mock(side_effect=serialized_snapshot)
        threads = [
            threading.Thread(target=record, args=(phase,))
            for phase in ("warmup-before", "process-watch")
        ]
        for thread in threads:
            thread.start()
        entered.wait(timeout=2)
        for thread in threads:
            thread.join(timeout=2)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(maximum, 1)
        self.assertEqual(
            {row["sample_id"] for row in runner.state["memory_samples"]},
            {"warmup-before", "process-watch"},
        )

    def test_launch_baseline_without_process_lock_still_records(self):
        runner = object.__new__(soak.Soak)
        runner.lock = threading.RLock()
        runner.state = {"memory_samples": []}
        runner.memory_snapshot = mock.Mock(return_value={"sample_id": "baseline"})
        result = runner.record_memory_sample({}, "launch-baseline")
        self.assertEqual(result, {"sample_id": "baseline"})
        self.assertEqual(runner.state["memory_samples"], [result])


class FinalReportEvidenceTests(unittest.TestCase):
    def test_persisted_throughput_uses_persisted_elapsed_seconds(self):
        runner = object.__new__(soak.Soak)
        runner.lock = threading.RLock()
        runner._finalize_condition = threading.Condition(threading.Lock())
        runner._finalize_state = "pending"
        runner._finalize_result = None
        runner._finalize_error = None
        runner.target = None
        runner.interrupted = False
        runner.qualification = False
        runner.started = 100.0
        runner.sources = {}
        runner.support_container = {"identity": "stable"}
        runner.run_id = "final-report-test"
        runner.args = SimpleNamespace(
            duration=1.0, minimum_scenario_successes=1,
            process_sample_interval=1.0, s3_container="s3", network="network",
            keep_containers=False, rate_scale=1.0, websocket_idle=65.0,
            s3_access_key="access", s3_secret_key="secret",
        )
        scenario_names = (
            "http1", "http2", "websocket", "slow-upload", "backpressure",
            "s3", "wait-until", "onnx", "worker-churn",
        )
        runner.state = {
            "errors": [], "containers": [], "resource_samples": [],
            "process_samples": [], "rollouts": [],
            "scenario_activity": {}, "launches": [], "container_removals": [],
            "storage": {"status": "not-started"},
            "finalization": {"state": "pending", "attempts": 0},
            "environment": {"support_container": runner.support_container},
            "scenarios": {
                name: {
                    "attempts": index + 2, "successes": index + 1,
                    "failures": 1,
                    "latency_ms": {"sum": float((index + 2) * 10), "count": index + 2},
                }
                for index, name in enumerate(scenario_names)
            },
        }
        runner.cleanup_storage = lambda: runner.state["storage"].update(status="passed")

        with tempfile.TemporaryDirectory() as directory:
            runner.output = Path(directory) / "release-soak.json"
            with (
                mock.patch.object(soak, "source_snapshot", return_value={}),
                mock.patch.object(
                    soak, "inspect_support_container",
                    return_value=runner.support_container,
                ),
                mock.patch.object(
                    runner, "residual_container_inventory",
                    return_value={"command_returncode": 0, "count": 0, "zero": True},
                ),
                mock.patch.object(soak.time, "monotonic", side_effect=(110.0, 120.0)),
            ):
                runner.finalize()
            report = json.loads(runner.output.read_text())

        self.assertEqual(
            report["environment"]["support_container_final"],
            runner.support_container,
        )
        self.assertTrue(report["acceptance"]["support_container_unchanged"])
        elapsed = report["elapsed_seconds"]
        for name, scenario in report["scenarios"].items():
            with self.subTest(scenario=name):
                throughput = report["throughput"][name]
                self.assertEqual(
                    throughput["attempts_per_second"],
                    scenario["attempts"] / elapsed,
                )
                self.assertEqual(
                    throughput["successes_per_second"],
                    scenario["successes"] / elapsed,
                )


class FinalizationStateMachineTests(unittest.TestCase):
    @staticmethod
    def runner():
        runner = object.__new__(soak.Soak)
        runner.lock = threading.RLock()
        runner._finalize_condition = threading.Condition(threading.Lock())
        runner._finalize_state = "pending"
        runner._finalize_result = None
        runner._finalize_error = None
        runner.started = time.monotonic()
        runner.interrupted = False
        runner.state = {
            "status": "running", "errors": [],
            "finalization": {"state": "pending", "attempts": 0},
        }
        runner.checkpoint = mock.Mock()
        return runner

    def test_concurrent_and_repeated_finalize_runs_cleanup_once(self):
        runner = self.runner()
        entered = threading.Event()
        release = threading.Event()

        def finish_once():
            entered.set()
            self.assertTrue(release.wait(1))
            return True

        runner._finalize_once = mock.Mock(side_effect=finish_once)
        results = []
        threads = [threading.Thread(target=lambda: results.append(runner.finalize())) for _ in range(2)]
        threads[0].start()
        self.assertTrue(entered.wait(.5))
        threads[1].start()
        release.set()
        for thread in threads:
            thread.join(timeout=1)
            self.assertFalse(thread.is_alive())
        self.assertEqual(results, [True, True])
        self.assertTrue(runner.finalize())
        runner._finalize_once.assert_called_once_with()
        self.assertEqual(runner.state["finalization"]["attempts"], 1)
        self.assertEqual(runner.state["finalization"]["state"], "completed")
        self.assertEqual(runner.checkpoint.call_count, 3)

    def test_failed_finalize_is_not_retried(self):
        runner = self.runner()
        failure = RuntimeError("final cleanup failed")
        runner._finalize_once = mock.Mock(side_effect=failure)
        for _ in range(2):
            with self.assertRaisesRegex(RuntimeError, "final cleanup failed"):
                runner.finalize()
        runner._finalize_once.assert_called_once_with()
        self.assertEqual(runner.state["finalization"]["state"], "failed")
        self.assertEqual(runner.state["finalization"]["attempts"], 1)
        self.assertEqual(runner.checkpoint.call_count, 2)

    def test_failed_finalize_atomically_persists_error_without_masking_it(self):
        runner = self.runner()
        original = RuntimeError("original final cleanup failed")
        runner._finalize_once = mock.Mock(side_effect=original)
        runner.checkpoint = mock.Mock(side_effect=OSError("checkpoint wrapper failed"))
        with tempfile.TemporaryDirectory() as directory:
            runner.output = Path(directory) / "release-soak.json"
            with self.assertRaisesRegex(RuntimeError, "original final cleanup failed"):
                runner.finalize()
            report = json.loads(runner.output.read_text())

        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["finalization"]["state"], "failed")
        self.assertEqual(
            report["finalization"]["error"], "original final cleanup failed",
        )
        self.assertEqual(
            [row["scenario"] for row in report["errors"]],
            ["finalization", "terminal-checkpoint"],
        )

    def test_cached_completed_finalize_checkpoints_late_terminal_state(self):
        runner = self.runner()
        runner._finalize_once = mock.Mock(return_value=True)
        with tempfile.TemporaryDirectory() as directory:
            runner.output = Path(directory) / "release-soak.json"
            runner.checkpoint = lambda refresh_elapsed=True: soak.Soak.checkpoint(
                runner, refresh_elapsed,
            )
            self.assertTrue(runner.finalize())
            runner.mark_terminal_error(
                "orchestrator", RuntimeError("late orchestrator failure"),
            )
            self.assertTrue(runner.finalize())
            report = json.loads(runner.output.read_text())

        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["finalization"]["state"], "completed")
        self.assertTrue(report["finalization"]["result"])
        self.assertEqual(report["errors"][-1]["scenario"], "orchestrator")

    def test_execute_exception_persists_completed_finalization_and_original_error(self):
        runner = object.__new__(soak.Soak)
        runner.stop = threading.Event()
        runner.process_stop = threading.Event()
        runner.sample_wakeup = threading.Event()
        runner.lock = threading.RLock()
        runner.drained = threading.Condition(runner.lock)
        runner._finalize_condition = threading.Condition(threading.Lock())
        runner._finalize_state = "pending"
        runner._finalize_result = None
        runner._finalize_error = None
        runner.args = SimpleNamespace(network="network", duration=.2)
        runner.started = time.monotonic()
        runner.deadline = runner.started + runner.args.duration
        runner.interrupted = False
        runner.target = None
        runner.state = {
            "status": "running", "errors": [],
            "finalization": {"state": "pending", "attempts": 0},
        }
        runner.sample_processes = lambda: runner.process_stop.wait(1)

        def finalize_once():
            runner.state["status"] = "failed"
            runner.state["finished_at"] = soak.utc()
            runner.state["elapsed_seconds"] = time.monotonic() - runner.started
            return False

        runner._finalize_once = mock.Mock(side_effect=finalize_once)
        with tempfile.TemporaryDirectory() as directory:
            runner.output = Path(directory) / "release-soak.json"
            with (
                mock.patch.object(
                    soak, "docker", side_effect=RuntimeError("network inspect failed"),
                ),
                self.assertRaisesRegex(RuntimeError, "network inspect failed"),
            ):
                runner.execute()
            report = json.loads(runner.output.read_text())

        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["finalization"]["state"], "completed")
        self.assertFalse(report["finalization"]["result"])
        self.assertEqual(report["errors"][0]["scenario"], "execute")
        self.assertIn("network inspect failed", report["errors"][0]["error"])

    def test_execute_finally_stops_and_joins_threads_then_finalizes_once(self):
        runner = object.__new__(soak.Soak)
        runner.stop = threading.Event()
        runner.process_stop = threading.Event()
        runner.sample_wakeup = threading.Event()
        runner.lock = threading.RLock()
        runner.drained = threading.Condition(runner.lock)
        runner.args = SimpleNamespace(network="network", duration=.2)
        runner.started = time.monotonic()
        runner.observation_started = runner.started
        runner.deadline = runner.started + runner.args.duration
        runner.state = {"scenario_activity": {}}
        runner.target = None
        process_running_during_finalize = []

        runner.sample_processes = lambda: runner.process_stop.wait(1)
        runner.prepare_storage = mock.Mock()
        runner.run_memory_preflight = mock.Mock()
        runner.launch = mock.Mock(return_value={
            "generation": 1, "name": "candidate", "inflight": 0,
            "retiring": False,
        })
        runner.checkpoint = mock.Mock(side_effect=RuntimeError("checkpoint failure"))
        runner.add_error = mock.Mock()
        runner.scenario = lambda *_args: runner.stop.wait(1)
        runner.sample_resources = lambda: runner.stop.wait(1)
        runner.roll = lambda: runner.stop.wait(1)
        for name in soak.SCENARIO_NAMES:
            setattr(runner, name.replace("-", "_"), lambda: None)
        runner.churn = lambda: None

        def finalize():
            live = {thread.name for thread in threading.enumerate()}
            process_running_during_finalize.append("soak-processes" in live)
            self.assertFalse(any(name.startswith("soak-") and name != "soak-processes" for name in live))
            return False

        runner.finalize = mock.Mock(side_effect=finalize)
        with (
            mock.patch.object(soak, "docker", return_value=SimpleNamespace(returncode=0)),
            self.assertRaisesRegex(RuntimeError, "checkpoint failure"),
        ):
            runner.execute()
        runner.finalize.assert_called_once_with()
        self.assertEqual(process_running_during_finalize, [True])
        live = {thread.name for thread in threading.enumerate()}
        self.assertNotIn("soak-processes", live)
        self.assertFalse(any(name.startswith("soak-") for name in live))


class ZombieEvidenceTests(unittest.TestCase):
    def test_single_reap_window_passes(self):
        result = soak.zombie_evidence([
            sample(0), sample(5, zombie(10, 100)), sample(10), sample(15),
        ], 5)
        self.assertTrue(result["pass"])
        self.assertEqual(result["events"][0]["resolution"], "reaped")
        self.assertFalse(result["events"][0]["persistent"])

    def test_identity_spanning_ten_seconds_fails(self):
        process = zombie(10, 100)
        result = soak.zombie_evidence([
            sample(0, process), sample(10, process), sample(15),
        ], 5)
        self.assertFalse(result["pass"])
        self.assertEqual(result["persistent_count"], 1)
        self.assertEqual(result["unresolved_count"], 0)

    def test_pid_reuse_is_a_distinct_identity(self):
        result = soak.zombie_evidence([
            sample(0, zombie(10, 100)), sample(5, zombie(10, 200)), sample(10),
        ], 5)
        self.assertTrue(result["pass"])
        self.assertEqual(len(result["events"]), 2)

    def test_same_identity_cannot_disappear_and_reappear(self):
        process = zombie(10, 100)
        result = soak.zombie_evidence([
            sample(0, process), sample(5), sample(10, process), sample(15),
        ], 5)
        self.assertFalse(result["pass"])
        self.assertFalse(result["identity_continuity_pass"])
        self.assertEqual(result["identity_reappearances"], ["10:100"])

    def test_slow_process_observation_fails_coverage(self):
        first, second = sample(6), sample(10)
        first["observation_started_elapsed_seconds"] = 0
        result = soak.zombie_evidence([first, second], 5)
        self.assertFalse(result["coverage_pass"])

    def test_unresolved_final_zombie_fails(self):
        result = soak.zombie_evidence([
            sample(0), sample(5, zombie(10, 100)),
        ], 5)
        self.assertFalse(result["pass"])
        self.assertEqual(result["unresolved_count"], 1)

    def test_watcher_gap_fails_closed(self):
        result = soak.zombie_evidence([sample(0), sample(20)], 5)
        self.assertFalse(result["coverage_pass"])

    def test_periodic_watch_cadence_rejects_oversampling(self):
        regular = [sample(0), sample(5), sample(10)]
        for row in regular:
            row["kind"] = "watch"
        self.assertTrue(soak.zombie_evidence(regular, 5)["periodic_cadence_pass"])

        dense = [sample(0), sample(1), sample(5)]
        for row in dense:
            row["kind"] = "watch"
        result = soak.zombie_evidence(dense, 5)
        self.assertFalse(result["periodic_cadence_pass"])
        self.assertFalse(result["coverage_pass"])

    def test_process_watcher_outlives_workload_stop(self):
        runner = object.__new__(soak.Soak)
        runner.stop = threading.Event()
        runner.stop.set()
        runner.process_stop = threading.Event()
        runner.process_watch_lock = threading.Lock()
        runner.lock = threading.RLock()
        runner.args = SimpleNamespace(process_sample_interval=.01)
        runner.state = {"process_samples": [], "errors": []}
        runner.started = time.monotonic()
        target = {
            "generation": 1, "name": "candidate",
            "_process_lock": threading.Lock(), "_process_monitoring": True,
        }
        runner.monitored_targets = {1: target}
        sampled = threading.Event()

        def process_sample(_target, kind):
            sampled.set()
            return {
                "timestamp": soak.utc(), "elapsed_seconds": 0,
                "generation": 1, "container": "candidate", "kind": kind,
                "processes": {"zombies": 0, "zombie_processes": []},
            }

        runner.process_sample = process_sample
        thread = threading.Thread(target=runner.sample_processes)
        thread.start()
        try:
            self.assertTrue(sampled.wait(.5))
            self.assertTrue(thread.is_alive())
        finally:
            runner.process_stop.set()
            thread.join(timeout=1)
        self.assertFalse(thread.is_alive())

    def test_unregister_waits_for_sample_persistence(self):
        runner = object.__new__(soak.Soak)
        runner.process_stop = threading.Event()
        runner.process_watch_lock = threading.Lock()
        runner.lock = threading.RLock()
        runner.args = SimpleNamespace(process_sample_interval=.01)
        target = {
            "generation": 1, "name": "candidate",
            "_process_lock": threading.Lock(), "_process_monitoring": True,
            "pre_stop_started": False, "shutdown_started": False,
            "shutdown_process_samples": 0,
        }
        runner.monitored_targets = {1: target}
        entered = threading.Event()
        release = threading.Event()
        unregistered = threading.Event()

        runner.process_sample = lambda _target, kind: {"kind": kind}

        def append(_sample):
            entered.set()
            release.wait(1)
            runner.process_stop.set()

        runner.append_process_sample = append
        runner.add_error = lambda *_args: None
        watcher = threading.Thread(target=runner.sample_processes)
        watcher.start()
        self.assertTrue(entered.wait(.5))
        remover = threading.Thread(
            target=lambda: (runner.unregister_process_target(target), unregistered.set())
        )
        remover.start()
        self.assertFalse(unregistered.wait(.05))
        release.set()
        watcher.join(timeout=1)
        remover.join(timeout=1)
        self.assertTrue(unregistered.is_set())

    def test_shutdown_phase_waits_for_inflight_process_observation(self):
        runner = object.__new__(soak.Soak)
        runner.observation_started = time.monotonic() - 1
        runner.lock = threading.RLock()
        runner.state = {"memory_samples": [], "errors": []}
        runner.stop = threading.Event()
        runner.sample_wakeup = threading.Event()
        target = {
            "generation": 1, "name": "candidate",
            "_process_lock": threading.Lock(),
            "shutdown_started": False,
        }
        signalled = threading.Event()
        sampled = threading.Event()
        result = []

        def memory_snapshot(_target, phase):
            self.assertTrue(signalled.is_set())
            self.assertEqual(phase, "shutdown-signal")
            self.assertFalse(target["_process_lock"].acquire(blocking=False))
            sampled.set()
            return {"sample_id": "1-shutdown"}

        target["_process_lock"].acquire()
        with (
            mock.patch.object(
                soak, "docker",
                side_effect=lambda *_args, **_kwargs: (
                    signalled.set() or SimpleNamespace(returncode=0)
                ),
            ),
            mock.patch.object(runner, "memory_snapshot", side_effect=memory_snapshot),
        ):
            thread = threading.Thread(
                target=lambda: result.append(runner.signal_shutdown(target)),
            )
            thread.start()
            self.assertFalse(signalled.wait(.05))
            self.assertFalse(target["shutdown_started"])
            target["_process_lock"].release()
            thread.join(timeout=1)
        self.assertTrue(signalled.is_set())
        self.assertTrue(sampled.is_set())
        self.assertTrue(target["shutdown_started"])
        self.assertTrue(soak.valid_utc_timestamp(target["shutdown_started_at"]))
        self.assertEqual(result[0][3], {"sample_id": "1-shutdown"})
        self.assertEqual(runner.state["memory_samples"], [{"sample_id": "1-shutdown"}])


if __name__ == "__main__":
    unittest.main()

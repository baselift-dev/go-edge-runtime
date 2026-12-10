import base64
import copy
import datetime as dt
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts import finalize_production_release as finalizer
from scripts import release_cleanup_sidecar as cleanup
from scripts import release_consumer_test_helpers as consumer_fixture
from scripts import publish_release_worm as release_worm
from scripts import release_worm_bundle


RUN_ID = "20261010T120000Z-abcdef123456"
ACCOUNT = "123456789012"
PREFIX = f"arn:aws:sts::{ACCOUNT}:assumed-role/release/"
CONTAINER_IDS = {"go": "1" * 64, "native": "2" * 64, "s3": "3" * 64}
EXTRA_ID = "9" * 64
NETWORK_ID = "4" * 64
VOLUME_NAME = "5" * 64
IMAGE_IDS = {
    "go": "sha256:" + "a" * 64,
    "native": "sha256:" + "b" * 64,
    "s3": "sha256:" + "c" * 64,
}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_bytes(value) -> bytes:
    return json.dumps(value, indent=2, sort_keys=True).encode() + b"\n"


def buildx_plugin_identity():
    path = "/usr/libexec/docker/cli-plugins/docker-buildx"
    selector = {
        "path": path, "type": "regular", "uid": 0, "gid": 0,
        "mode": "0755", "device": 11, "inode": 12,
    }
    return {
        "path": path, "resolved_path": path,
        "selector": selector,
        "target": {**selector, "sha256": "9" * 64},
    }


def buildx_inspect_record(run_id, config_path, executable):
    version_stdout = "github.com/docker/buildx v0.20.1 deadbeef\n"
    stdout = (
        "Name: default\nDriver: docker\n\nNodes:\n"
        "Name: default\nEndpoint: default\nStatus: running\n"
        "BuildKit version: v0.16.0\nPlatforms: linux/amd64, linux/arm64\n"
    )
    return {
        "schema": finalizer.BUILDX_INSPECT_SCHEMA,
        "status": "passed", "started_at": "2026-10-10T12:00:00Z",
        "observed_at": "2026-10-10T12:00:00Z",
        "finished_at": "2026-10-10T12:00:01Z", "run_id": run_id,
        "requested": {
            "builder": "default", "config_path": str(config_path),
            "docker_host": "unix:///var/run/docker.sock",
            "docker_config": "/usr/share/empty",
        },
        "commands": {
            "version": [
                "/usr/bin/docker", "--host", "unix:///var/run/docker.sock",
                "--config", "/usr/share/empty", "buildx", "version",
            ],
            "inspect": [
                "/usr/bin/docker", "--host", "unix:///var/run/docker.sock",
                "--config", "/usr/share/empty", "buildx", "inspect",
                "default",
            ],
        },
        "exit_codes": {"version": 0, "inspect": 0},
        "plugin": {
            "version": "v0.20.1", "commit": "deadbeef",
            "raw": version_stdout,
            "raw_sha256": digest(version_stdout.encode()),
            "version_stdout": version_stdout, "version_stderr": "",
            "version_stdout_sha256": digest(version_stdout.encode()),
            "version_stderr_sha256": digest(b""),
            "executable": copy.deepcopy(executable),
            "executable_size_bytes": 123456,
        },
        "stdout": stdout, "stderr": "",
        "stdout_sha256": digest(stdout.encode()),
        "stderr_sha256": digest(b""),
        "parsed": finalizer.parse_buildx_inspect_output(stdout),
    }


def buildx_state(root, run_id):
    path = finalizer.buildx_config_path(root, run_id)
    entries = {
        ".lock": {
            "kind": "regular", "uid": os.geteuid(), "gid": os.getegid(),
            "mode": "0600", "device": 1, "inode": 3,
            "size_bytes": 0, "sha256": digest(b""),
        },
        "activity": {
            "kind": "directory", "uid": os.geteuid(), "gid": os.getegid(),
            "mode": "0700", "device": 1, "inode": 4,
        },
        "activity/default": {
            "kind": "regular", "uid": os.geteuid(), "gid": os.getegid(),
            "mode": "0600", "device": 1, "inode": 5,
            "size_bytes": len(b"builder"), "sha256": digest(b"builder"),
        },
        "defaults": {
            "kind": "directory", "uid": os.geteuid(), "gid": os.getegid(),
            "mode": "0700", "device": 1, "inode": 6,
        },
        "instances": {
            "kind": "directory", "uid": os.geteuid(), "gid": os.getegid(),
            "mode": "0700", "device": 1, "inode": 7,
        },
    }
    empty = {
        "schema": finalizer.BUILDX_INVENTORY_SCHEMA,
        "entry_count": 0, "total_file_bytes": 0, "entries": {},
        "sha256": digest(finalizer.canonical({}).encode()),
    }
    populated = {
        "schema": finalizer.BUILDX_INVENTORY_SCHEMA,
        "entry_count": len(entries), "total_file_bytes": len(b"builder"),
        "entries": entries,
        "sha256": digest(finalizer.canonical(entries).encode()),
    }
    return {
        "schema": finalizer.BUILDX_STATE_SCHEMA,
        "run_id": run_id, "name": path.name, "path": str(path),
        "builder": "default",
        "parent": {
            "path": str(path.parent), "type": "directory",
            "uid": os.geteuid(), "gid": os.getegid(), "mode": "0755",
            "device": 1, "inode": 1,
        },
        "directory": {
            "path": str(path), "type": "directory",
            "uid": os.geteuid(), "gid": os.getegid(), "mode": "0700",
            "device": 1, "inode": 2,
        },
        "initial_inventory": empty, "final_inventory": populated,
        "limits": {
            "max_entries": finalizer.BUILDX_MAX_ENTRIES,
            "max_file_bytes": finalizer.BUILDX_MAX_FILE_BYTES,
        },
        "disposition": "preserved_for_independent_verification",
    }


def buildx_check(state, observed_at):
    return {
        "schema": finalizer.BUILDX_CHECK_SCHEMA,
        "status": "passed", "run_id": state["run_id"],
        "path": state["path"], "observed_at": observed_at,
        "run_state_sha256": digest(finalizer.canonical(state).encode()),
        "directory": copy.deepcopy(state["directory"]),
        "inventory": copy.deepcopy(state["final_inventory"]),
    }


def row(argv, *, stdout="", stderr="", exit_code=0, timed_out=False):
    def stream(value):
        raw = value.encode()
        return {
            "encoding": "utf-8", "text": value, "bytes": len(raw),
            "sha256": digest(raw),
        }

    return {
        "argv": list(argv), "started_at": "2026-10-10T12:00:00Z",
        "started_at_ns": 1, "finished_at": "2026-10-10T12:00:00Z",
        "finished_at_ns": 2, "duration_ns": 1,
        "exit_code": exit_code, "timed_out": timed_out,
        "stdout": stream(stdout), "stderr": stream(stderr),
        "combined_nul_sha256": digest(stdout.encode() + b"\0" + stderr.encode()),
        "environment_overrides": {},
        "environment_removed": [],
    }


class FakeExecutor:
    def __init__(self, root: Path, receipt: dict, mode: str = "pass"):
        self.root = root
        self.receipt = receipt
        self.mode = mode
        self.present = set(CONTAINER_IDS.values())
        self.running = set(CONTAINER_IDS.values())
        self.network_present = True
        self.volume_present = True
        self.project_inventory_calls = 0
        self.inspect_calls = {value: 0 for value in CONTAINER_IDS.values()}
        self.head_calls = 0
        self.daemon_info_calls = 0
        self.mutations = []
        self.unknown_deleted = False
        self.raw_argvs = []

    def command(self, argv, timeout):
        self.raw_argvs.append(tuple(argv))
        actual_argv = list(argv)
        if argv[0] == cleanup.AWS_CLI:
            result = self.aws(argv, timeout)
        elif argv[0] == cleanup.DOCKER_CLI:
            if argv[:5] != [
                cleanup.DOCKER_CLI, "--config", cleanup.DOCKER_CONFIG,
                "--host", cleanup.LIVE_DOCKER_HOST,
            ]:
                result = row(argv, stderr="unsafe Docker selector\n", exit_code=2)
            else:
                argv = ["docker", *argv[5:]]
                result = self.docker(argv, timeout)
        elif argv[0] == cleanup.DOCKER_COMPOSE_PLUGIN:
            argv = ["docker", "compose", *argv[1:]]
            result = self.docker(argv, timeout)
        else:
            result = self.docker(argv, timeout)
        policy = cleanup.environment_policy_snapshot()
        environment_class = cleanup.command_environment_class(actual_argv)
        result["environment_overrides"] = copy.deepcopy(
            policy["classes"][environment_class]
        )
        result["environment_removed"] = list(
            policy["removed_by_class"][environment_class]
        )
        return result

    def aws(self, argv, _timeout):
        operation = argv[-1] if argv[-2:] == ["sts", "get-caller-identity"] else None
        if "get-caller-identity" in argv:
            value = {"Account": ACCOUNT, "Arn": PREFIX + "verifier", "UserId": "u"}
        elif "head-bucket" in argv:
            value = {}
        elif "get-bucket-location" in argv:
            value = {"LocationConstraint": None}
        elif "get-bucket-versioning" in argv:
            value = {"Status": "Enabled"}
        elif "get-object-lock-configuration" in argv:
            value = {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}}
        elif "head-object" in argv:
            self.head_calls += 1
            value = {
                "VersionId": self.receipt["version_id"],
                "ContentLength": self.receipt["object_size_bytes"],
                "ChecksumSHA256": base64.b64encode(
                    bytes.fromhex(self.receipt["object_sha256"])
                ).decode(),
                "ChecksumType": "FULL_OBJECT",
                "Metadata": copy.deepcopy(self.receipt["metadata"]),
                "ObjectLockMode": "COMPLIANCE",
                "ObjectLockRetainUntilDate": self.receipt["retention_until"],
            }
            if self.mode == "aws-bool-size":
                value["ContentLength"] = True
            if self.mode == "aws-bool-missing-meta":
                value["MissingMeta"] = False
            if self.mode == "aws-numeric-delete-marker":
                value["DeleteMarker"] = 0
            if self.mode == "aws-drift" and self.head_calls >= 2:
                value["Metadata"]["run-id"] = "drift"
        elif "get-object-retention" in argv:
            value = {"Retention": {
                "Mode": "COMPLIANCE",
                "RetainUntilDate": self.receipt["retention_until"],
            }}
        else:
            return row(argv, stderr="unknown AWS command\n", exit_code=2)
        if self.mode == "aws-timeout" and "head-object" in argv:
            return row(argv, timed_out=True, exit_code=None)
        return row(argv, stdout=json.dumps(value, sort_keys=True) + "\n")

    def labels(self, service):
        labels = {
            "com.docker.compose.project": cleanup.PROJECT,
            "com.docker.compose.project.working_dir": str(self.root),
            "com.docker.compose.project.config_files": str(self.root / "compose.yaml"),
            "com.docker.compose.project.environment_file": "/dev/null",
            "com.docker.compose.service": service,
            "com.docker.compose.oneoff": "False",
            "com.docker.compose.container-number": "1",
            "com.docker.compose.config-hash": {
                "go": "d" * 64, "native": "e" * 64, "s3": "f" * 64,
            }.get(service, "0" * 64),
            "com.docker.compose.image": IMAGE_IDS.get(service, IMAGE_IDS["go"]),
        }
        if self.mode == "unknown-ownership" and service == "go":
            labels["com.docker.compose.project.working_dir"] = "/unknown"
        return labels

    def container_value(self, container_id):
        service = next(
            (name for name, value in CONTAINER_IDS.items() if value == container_id),
            "rogue",
        )
        self.inspect_calls.setdefault(container_id, 0)
        self.inspect_calls[container_id] += 1
        labels = self.labels(service)
        if self.mode == "snapshot-drift" and service == "go" and self.inspect_calls[container_id] >= 2:
            labels["com.docker.compose.config-hash"] = "8" * 64
        running = container_id in self.running
        restart = True if self.mode == "bool-as-int" and service == "go" else 0
        mounts = []
        if service == "s3":
            mounts = [{"Type": "volume", "Name": VOLUME_NAME}]
        return {
            "Id": container_id,
            "Name": f"/{cleanup.PROJECT}-{service}-1",
            "Image": IMAGE_IDS.get(service, IMAGE_IDS["go"]),
            "Config": {"Labels": labels},
            "State": {
                "Running": running, "Paused": False, "Restarting": False,
                "OOMKilled": False, "Dead": False,
                "ExitCode": 0 if running else 0,
            },
            "RestartCount": restart,
            "NetworkSettings": {"Networks": {
                f"{cleanup.PROJECT}_default": {
                    "NetworkID": NETWORK_ID,
                    "EndpointID": ("6" if service == "go" else "7" if service == "native" else "8") * 64,
                },
            }},
            "Mounts": mounts,
        }

    def network_value(self):
        members = {}
        for service, container_id in CONTAINER_IDS.items():
            if container_id in self.present:
                members[container_id] = {
                    "Name": f"{cleanup.PROJECT}-{service}-1",
                    "EndpointID": ("6" if service == "go" else "7" if service == "native" else "8") * 64,
                }
        return {
            "Id": NETWORK_ID, "Name": f"{cleanup.PROJECT}_default",
            "Labels": {
                "com.docker.compose.project": cleanup.PROJECT,
                "com.docker.compose.network": "default",
            },
            "Containers": members,
        }

    def absent(self, argv, kind, reference):
        if kind == "container":
            message = f"Error response from daemon: No such container: {reference}\n"
        elif kind == "network":
            message = f"Error response from daemon: network {reference} not found\n"
        else:
            message = f"Error response from daemon: get {reference}: no such volume\n"
        stdout = "" if self.mode == "noncanonical-absence" else "[]\n"
        return row(argv, stdout=stdout, stderr=message, exit_code=1)

    def docker(self, argv, _timeout):
        if argv == ["docker", "version", "--format", cleanup.DOCKER_VERSION_FORMAT]:
            return row(argv, stdout=json.dumps({
                "ClientVersion": "25.0.8", "ClientAPIVersion": "1.44",
                "ServerVersion": "25.0.8", "ServerAPIVersion": "1.44",
                "ServerMinAPIVersion": "1.24",
            }, sort_keys=True) + "\n")
        if argv == ["docker", "info", "--format", cleanup.DOCKER_INFO_FORMAT]:
            self.daemon_info_calls += 1
            return row(argv, stdout=json.dumps({
                "ID": "FAKE-DAEMON-ID",
                "Name": (
                    "drifted-daemon" if self.mode == "daemon-drift"
                    and self.daemon_info_calls >= 2 else "fake-daemon"
                ),
                "ServerVersion": "25.0.8", "OSType": "linux",
                "Architecture": "x86_64", "DockerRootDir": "/var/lib/docker",
            }, sort_keys=True) + "\n")
        if argv == ["docker", "compose", "version", "--short"]:
            return row(argv, stdout="5.3.1\n")
        if argv[:4] == ["docker", "container", "ls", "--all"]:
            if any(value.startswith("volume=") for value in argv):
                values = [CONTAINER_IDS["s3"]] if (
                    self.volume_present and CONTAINER_IDS["s3"] in self.present
                ) else []
                return row(argv, stdout="".join(value + "\n" for value in values))
            self.project_inventory_calls += 1
            values = sorted(self.present)
            if self.mode == "late-extra" and self.project_inventory_calls >= 3:
                values.append(EXTRA_ID)
            if self.mode == "extra-after-first" and len(self.present) < 3:
                values.append(EXTRA_ID)
            return row(argv, stdout="".join(value + "\n" for value in sorted(values)))
        if argv[:3] == ["docker", "network", "ls"]:
            return row(argv, stdout=(NETWORK_ID + "\n") if self.network_present else "")
        if argv[:3] == ["docker", "volume", "ls"]:
            return row(argv, stdout="")
        if argv[0:2] == ["docker", "compose"]:
            rows = []
            for service, container_id in CONTAINER_IDS.items():
                if container_id in self.present:
                    rows.append({
                        "ID": container_id,
                        "Name": f"{cleanup.PROJECT}-{service}-1",
                        "Service": service, "Project": cleanup.PROJECT,
                    })
            if self.mode in {"late-extra", "extra-after-first"} and (
                (self.mode == "late-extra" and self.project_inventory_calls >= 3)
                or (self.mode == "extra-after-first" and len(self.present) < 3)
            ):
                rows.append({
                    "ID": EXTRA_ID, "Name": f"{cleanup.PROJECT}-rogue-1",
                    "Service": "rogue", "Project": cleanup.PROJECT,
                })
            return row(argv, stdout=json.dumps(rows, sort_keys=True) + "\n")
        if argv[:3] == ["docker", "container", "inspect"]:
            reference = argv[3]
            container_id = reference
            if reference.startswith(cleanup.PROJECT + "-"):
                service = reference.removeprefix(cleanup.PROJECT + "-").removesuffix("-1")
                container_id = CONTAINER_IDS.get(service, EXTRA_ID)
            if container_id == EXTRA_ID and (
                self.mode in {"late-extra", "extra-after-first"}
            ):
                return row(argv, stdout=json.dumps([self.container_value(EXTRA_ID)]) + "\n")
            if container_id not in self.present:
                return self.absent(argv, "container", reference)
            return row(argv, stdout=json.dumps([self.container_value(container_id)], sort_keys=True) + "\n")
        if argv[:3] == ["docker", "network", "inspect"]:
            reference = argv[3]
            if not self.network_present:
                return self.absent(argv, "network", reference)
            return row(argv, stdout=json.dumps([self.network_value()], sort_keys=True) + "\n")
        if argv[:3] == ["docker", "volume", "inspect"]:
            reference = argv[3]
            if not self.volume_present:
                return self.absent(argv, "volume", reference)
            return row(argv, stdout=json.dumps([{
                "Name": VOLUME_NAME, "Driver": "local", "Labels": None,
            }], sort_keys=True) + "\n")
        if argv[:3] == ["docker", "container", "stop"]:
            container_id = argv[-1]
            self.mutations.append(tuple(argv))
            if self.mode == "signal-hup":
                os.kill(os.getpid(), signal.SIGHUP)
            if self.mode == "signal-quit":
                os.kill(os.getpid(), signal.SIGQUIT)
            if self.mode == "timeout":
                return row(argv, timed_out=True, exit_code=None)
            self.running.discard(container_id)
            return row(argv, stdout=container_id + "\n")
        if argv[:3] == ["docker", "container", "rm"]:
            container_id = argv[-1]
            self.mutations.append(tuple(argv))
            if not (self.mode == "partial-residue" and container_id == CONTAINER_IDS["s3"]):
                self.present.discard(container_id)
            return row(argv, stdout=container_id + "\n")
        if argv[:3] == ["docker", "network", "rm"]:
            network_id = argv[-1]
            self.mutations.append(tuple(argv))
            self.network_present = False
            return row(argv, stdout=network_id + "\n")
        if argv[:3] == ["docker", "volume", "rm"]:
            name = argv[-1]
            self.mutations.append(tuple(argv))
            self.volume_present = False
            return row(argv, stdout=name + "\n")
        return row(argv, stderr="unknown Docker command\n", exit_code=2)


class ProductionReleaseRunbookTests(unittest.TestCase):
    def test_runbook_supplies_every_required_sidecar_argument(self):
        root = Path(__file__).resolve().parents[1]
        runbook = (root / "docs" / "PRODUCTION_RELEASE_GATE.md").read_text()
        marker = '"$PROJECT_ROOT/scripts/release_cleanup_sidecar.py"'
        start = runbook.index(marker)
        finish = runbook.index("\n\n", start)
        command = runbook[start:finish]
        required = {
            option
            for action in cleanup.parser()._actions
            if action.required
            for option in action.option_strings
            if option.startswith("--")
        }
        for option in sorted(required):
            with self.subTest(option=option):
                self.assertIn(option, command)


class ReleaseCleanupSidecarTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "reports" / "release-cleanup").mkdir(parents=True)
        (self.root / "reports").mkdir(exist_ok=True)
        (self.root / "reports").chmod(0o755)
        (self.root / "reports" / "release-cleanup").chmod(0o755)
        (self.root / "compose.yaml").write_text("name: go-edge-parity\nservices: {}\n")
        self.release_root = self.root / "release"
        (self.release_root / "manifests").mkdir(parents=True)
        (self.release_root / "evidence" / "reports").mkdir(parents=True)
        self.soak_path = self.root / "reports" / "final-soak.json"
        self.offline_path = self.root / "reports" / "offline.json"
        self.trust_path = self.root / "reports" / "trust.json"
        self.output = self.root / "reports" / "release-cleanup" / RUN_ID

        source = {"compose.yaml": digest((self.root / "compose.yaml").read_bytes())}
        repository_root = Path(cleanup.__file__).resolve().parents[1]
        bound_sources = tuple(dict.fromkeys(
            cleanup.CLOSURE_SOURCE_RELATIVES
            + cleanup.RELEASE_CHECK_SOURCE_RELATIVES
            + ("scripts/verify.sh",)
        ))
        source.update({
            relative: digest((repository_root / relative).read_bytes())
            for relative in bound_sources
        })
        source_inventory = {
            ".": {
                "kind": "directory",
                "mode": stat.S_IMODE(self.root.stat().st_mode),
            },
            "scripts": {
                "kind": "directory",
                "mode": stat.S_IMODE((repository_root / "scripts").stat().st_mode),
            },
            "compose.yaml": {
                "kind": "regular",
                "mode": stat.S_IMODE((self.root / "compose.yaml").stat().st_mode),
                "sha256": source["compose.yaml"],
            },
        }
        source_inventory.update({
            relative: cleanup.capture_regular_source_record(
                repository_root / relative, f"test source {relative}",
            )
            for relative in bound_sources
        })
        snapshot = cleanup.source_snapshot_digest(source_inventory)
        support = {
            "container": {
                "id": CONTAINER_IDS["s3"],
                "requested_ref": f"{cleanup.PROJECT}-s3-1",
                "name": f"{cleanup.PROJECT}-s3-1", "running": True,
                "restart_count": 0,
            },
            "image": {"id": IMAGE_IDS["s3"]},
            "network": {
                "id": NETWORK_ID, "requested_ref": f"{cleanup.PROJECT}_default",
                "name": f"{cleanup.PROJECT}_default", "endpoint_id": "8" * 64,
            },
        }
        soak = {
            "schema_version": 5, "status": "passed",
            "production_qualification": True, "run_id": RUN_ID, "errors": [],
            "image": {"id": IMAGE_IDS["go"]},
            "requested_config": {
                "run_id": RUN_ID, "keep_containers": False,
                "duration_seconds": 86400,
                "network": f"{cleanup.PROJECT}_default",
                "s3_container": f"{cleanup.PROJECT}-s3-1",
            },
            "environment": {
                "network": f"{cleanup.PROJECT}_default",
                "s3_container": f"{cleanup.PROJECT}-s3-1",
                "support_container": support,
                "support_container_final": copy.deepcopy(support),
            },
            "acceptance": {"support_container_unchanged": True},
        }
        soak_raw = json_bytes(soak)
        self.soak_path.write_bytes(soak_raw)
        soak_sha = digest(soak_raw)
        (self.release_root / "evidence" / "reports" / "final-soak.json").write_bytes(soak_raw)

        self.run_path = self.root / "reports" / "run.json"
        self.check_path = self.root / "reports" / "check.json"
        state = buildx_state(self.root, RUN_ID)
        executable = buildx_plugin_identity()
        host_runtime = consumer_fixture.portable_host_runtime(
            self.root, source, executable,
        )
        buildx_value = buildx_inspect_record(
            RUN_ID, state["path"], executable,
        )
        buildx_raw = json_bytes(buildx_value)
        buildx_archive_path = (
            self.release_root / "evidence" / "reports" / "buildx-inspect.json"
        )
        buildx_archive_path.write_bytes(buildx_raw)
        self.buildx_path = buildx_archive_path
        self.buildx_sha256 = digest(buildx_raw)
        buildx_artifact = {
            "stage": "setup", "path": "reports/buildx-inspect.json",
            "sha256": self.buildx_sha256, "size_bytes": len(buildx_raw),
            "mtime": "2026-10-10T12:00:01Z", "mtime_ns": 1,
        }
        self.run = {
            "schema": finalizer.RELEASE_SCHEMA,
            "status": "passed", "admission": "approved", "mode": "run",
            "run_id": RUN_ID,
            "started_at": "2026-10-10T12:00:00Z",
            "finished_at": "2026-10-10T12:00:01Z",
            "source_sha256": source,
            "source_inventory": source_inventory,
            "source_snapshot_sha256": snapshot,
            "candidate": {
                "go_image_id": IMAGE_IDS["go"],
                "images": {name: {"id": value} for name, value in IMAGE_IDS.items()},
            },
            "inputs": {"soak": {
                "path": "reports/final-soak.json", "sha256": soak_sha,
            }},
            "expected_aws_identity": {
                "region": "us-east-1", "account_id": ACCOUNT,
                "principal_prefix": PREFIX, "principal_regex": None,
            },
            "aws_profile": "default",
            "related_outputs": {
                "run_journal": "reports/run.json",
                "check_result": "reports/check.json",
            },
            "commands": [consumer_fixture.core_command(
                self.root, state, snapshot, source, host_runtime,
                started_at="2026-10-10T12:00:00Z",
                finished_at="2026-10-10T12:00:01Z",
            )],
            "artifacts": {"core": [buildx_artifact]},
            "validations": [{"name": "strict-sentinel", "status": "passed"}],
            "errors": [], "admission_scope": {}, "preconditions": {},
            "known_scope_limits": [], "reproduction_commands": [],
            "host_runtime": host_runtime,
        }
        run_raw = json_bytes(self.run)
        self.run_path.write_bytes(run_raw)
        self.check = copy.deepcopy(self.run)
        self.check.update({
            "mode": "check",
            "started_at": "2026-10-10T12:00:02Z",
            "finished_at": "2026-10-10T12:00:03Z",
            "commands": [],
            "run_manifest_sha256": digest(run_raw),
            "run_manifest_path": "reports/run.json",
            "buildx_state_verification": buildx_check(
                state, "2026-10-10T12:00:02Z",
            ),
        })
        check_raw = json_bytes(self.check)
        self.check_path.write_bytes(check_raw)
        (self.release_root / "manifests" / "production-release-run.json").write_bytes(run_raw)
        (self.release_root / "manifests" / "production-release-check.json").write_bytes(check_raw)
        pair = {
            "schema": cleanup.RELEASE_PAIR_SCHEMA, "run_id": RUN_ID,
            "run_started_at": "2026-10-10T12:00:00Z",
            "run_finished_at": "2026-10-10T12:00:01Z",
            "check_started_at": "2026-10-10T12:00:02Z",
            "check_finished_at": "2026-10-10T12:00:03Z",
            "run_manifest_path": "reports/run.json",
            "check_manifest_path": "reports/check.json",
            "run_manifest_sha256": digest(run_raw),
            "check_manifest_sha256": digest(check_raw),
            "source_snapshot_sha256": snapshot,
            "candidate_image_id": IMAGE_IDS["go"],
        }
        pair["pair_sha256"] = digest(cleanup.canonical(pair))
        archive = {
            "schema": cleanup.ARCHIVE_SCHEMA, "run_id": RUN_ID,
            "candidate_image_id": IMAGE_IDS["go"],
            "source_snapshot_sha256": snapshot,
            "run_manifest_sha256": digest(run_raw),
            "check_manifest_sha256": digest(check_raw),
            "release_pair": pair,
            "evidence": [{
                "source_path": "reports/final-soak.json",
                "archive_path": "evidence/reports/final-soak.json",
                "sha256": soak_sha, "size_bytes": len(soak_raw),
            }, {
                "source_path": "reports/buildx-inspect.json",
                "archive_path": "evidence/reports/buildx-inspect.json",
                "sha256": self.buildx_sha256,
                "size_bytes": len(buildx_raw),
            }],
        }
        archive_raw = json_bytes(archive)
        (self.release_root / "archive-manifest.json").write_bytes(archive_raw)
        rows = []
        for path in sorted(self.release_root.rglob("*")):
            if path.is_file():
                rows.append((digest(path.read_bytes()), path.relative_to(self.release_root).as_posix()))
        checksum_raw = "".join(
            f"{value}  {name}\n" for value, name in rows
        ).encode()
        (self.release_root / "SHA256SUMS").write_bytes(checksum_raw)

        offline = {
            "schema": cleanup.OFFLINE_SCHEMA, "status": "passed", "pass": True,
            "started_at_ns": 1, "finished_at_ns": 2,
            "signals": [], "errors": [],
            "inputs": {
                "expected_sha256sums_sha256": digest(checksum_raw),
                "expected_docker_host": "unix:///isolated/docker.sock",
            },
            "release": {
                "run_id": RUN_ID, "candidate_image_id": IMAGE_IDS["go"],
                "source_snapshot_sha256": snapshot,
                "sha256sums_sha256": digest(checksum_raw),
                "archive_manifest_sha256": digest(archive_raw),
                "check_manifest_sha256": digest(check_raw),
                "buildx_state_verification_sha256": digest(
                    cleanup.canonical(self.check["buildx_state_verification"])
                ),
                "buildx_inspect_sha256": self.buildx_sha256,
            },
            "checks": {"strict": True},
            "container": {
                "cleanup": {"proof": "strict"},
                "id_absence": {"pass": True},
                "name_absence": {"pass": True},
                "label_absence": {"pass": True},
            },
            "daemon": {"final_inventory": {"container_ids": []}},
            "fixture": {"removed_after_run": True},
        }
        offline_raw = json_bytes(offline)
        self.offline_path.write_bytes(offline_raw)
        bundle = release_worm_bundle.build_bundle(
            self.release_root, self.offline_path, output=None,
        )
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        retained = now + dt.timedelta(days=366)
        runtime = cleanup.validate_aws_runtime()
        intent = {
            "schema": release_worm.INTENT_SCHEMA, "status": "prepared",
            "created_at": now.isoformat().replace("+00:00", "Z"),
            "publish_attempt_id": "1" * 64,
            "run_id": RUN_ID, "release_pair_sha256": pair["pair_sha256"],
            "sha256sums_sha256": digest(checksum_raw),
            "archive_manifest_sha256": digest(archive_raw),
            "candidate_image_id": IMAGE_IDS["go"],
            "offline_smoke_sha256": digest(offline_raw),
            "buildx_inspect_sha256": self.buildx_sha256,
            "publisher_source_sha256": "2" * 64,
            "aws_cli_sha256": runtime["aws_cli"]["sha256"],
            "aws_ca_sha256": runtime["ca_bundle"]["sha256"],
            "aws_region": "us-east-1", "aws_profile": "default",
            "account_id": ACCOUNT, "principal_prefix": PREFIX,
            "bucket": "release-worm", "key": "releases/example.tar",
            "object_sha256": bundle["sha256"],
            "object_size_bytes": bundle["size_bytes"],
            "retention_until": retained.isoformat().replace("+00:00", "Z"),
            "retention_days": 366, "cleanup_max_seconds": 1800,
            "audit_retention_days": 365,
            "uploader_principal_arn": PREFIX + "publisher",
        }
        intent_raw = json_bytes(intent)
        self.receipt = {
            "schema": cleanup.TRUST_SCHEMA, "status": "passed",
            "run_id": RUN_ID, "release_pair_sha256": pair["pair_sha256"],
            "sha256sums_sha256": digest(checksum_raw),
            "archive_manifest_sha256": digest(archive_raw),
            "candidate_image_id": IMAGE_IDS["go"],
            "offline_smoke_sha256": digest(offline_raw),
            "buildx_inspect_sha256": self.buildx_sha256,
            "aws_region": "us-east-1", "aws_profile": "default",
            "account_id": ACCOUNT, "principal_arn": PREFIX + "publisher",
            "storage_uri": "s3://release-worm/releases/example.tar",
            "bucket": "release-worm", "key": "releases/example.tar",
            "version_id": "version-1", "object_sha256": bundle["sha256"],
            "object_size_bytes": bundle["size_bytes"], "metadata": {},
            "retention_mode": "COMPLIANCE",
            "retention_until": retained.isoformat().replace("+00:00", "Z"),
            "recorded_at": now.isoformat().replace("+00:00", "Z"),
            "publish_attempt_id": intent["publish_attempt_id"],
            "publish_intent_sha256": digest(intent_raw),
            "publisher_source_sha256": intent["publisher_source_sha256"],
            "aws_cli_sha256": intent["aws_cli_sha256"],
            "aws_ca_sha256": intent["aws_ca_sha256"],
            "retention_days": 366, "cleanup_max_seconds": 1800,
            "audit_retention_days": 365,
        }
        self.receipt["metadata"] = release_worm.expected_metadata(self.receipt)
        self.trust_path.write_bytes(json_bytes(self.receipt))
        self.trust_intent_path = self.trust_path.with_name(
            self.trust_path.name + ".intent.json",
        )
        self.trust_intent_path.write_bytes(intent_raw)
        self.trust_bucket_path = self.trust_path.with_name(
            self.trust_path.name + ".bucket-create.json",
        )
        self.trust_bucket_path.write_bytes(json_bytes({
            "schema": release_worm.BUCKET_CREATE_SCHEMA,
            "status": "authorized-after-absence",
            "created_at": now.isoformat().replace("+00:00", "Z"),
            "publish_attempt_id": intent["publish_attempt_id"],
            "publish_intent_sha256": digest(intent_raw),
            "bucket": self.receipt["bucket"], "region": "us-east-1",
            "account_id": ACCOUNT,
        }))
        for path in (self.trust_path, self.trust_intent_path, self.trust_bucket_path):
            path.chmod(0o444)

    def strict_release(self, run, check, *_args):
        if run.get("validations") != [{"name": "strict-sentinel", "status": "passed"}]:
            raise cleanup.CleanupError("strict run validation mutation")
        return {
            "images": {name: {"id": value} for name, value in IMAGE_IDS.items()},
            "pair_identity": {"run_id": RUN_ID},
            "fresh_semantic_sha256": "7" * 64,
        }

    def strict_offline(self, path, **_kwargs):
        value = json.loads(Path(path).read_text())
        if value.get("container", {}).get("cleanup") != {"proof": "strict"}:
            raise cleanup.CleanupError("strict offline nested proof mutation")
        return value

    def rewrite_release_check(self, mutate):
        check = json.loads(self.check_path.read_text())
        mutate(check)
        check_raw = json_bytes(check)
        self.check_path.write_bytes(check_raw)
        archived_check = (
            self.release_root / "manifests" / "production-release-check.json"
        )
        archived_check.write_bytes(check_raw)
        check_sha = digest(check_raw)

        archive_path = self.release_root / "archive-manifest.json"
        archive = json.loads(archive_path.read_text())
        pair = archive["release_pair"]
        pair["check_manifest_sha256"] = check_sha
        pair_without_hash = dict(pair)
        pair_without_hash.pop("pair_sha256", None)
        pair["pair_sha256"] = digest(cleanup.canonical(pair_without_hash))
        archive["check_manifest_sha256"] = check_sha
        archive_path.write_bytes(json_bytes(archive))

        rows = []
        for path in sorted(self.release_root.rglob("*")):
            if path.is_file() and path.name != "SHA256SUMS":
                rows.append((
                    digest(path.read_bytes()),
                    path.relative_to(self.release_root).as_posix(),
                ))
        (self.release_root / "SHA256SUMS").write_text("".join(
            f"{value}  {name}\n" for value, name in rows
        ))

    def rewrite_buildx_inspect_and_rebind(self, mutate=None, *, remove=False):
        run = json.loads(self.run_path.read_text())
        archive_path = self.release_root / "archive-manifest.json"
        archive = json.loads(archive_path.read_text())
        if remove:
            self.buildx_path.unlink()
            run["artifacts"]["core"] = [
                row for row in run["artifacts"]["core"]
                if row.get("path") != "reports/buildx-inspect.json"
            ]
            archive["evidence"] = [
                row for row in archive["evidence"]
                if row.get("source_path") != "reports/buildx-inspect.json"
            ]
            buildx_hash = "0" * 64
        else:
            value = json.loads(self.buildx_path.read_text())
            mutate(value)
            buildx_raw = json_bytes(value)
            self.buildx_path.write_bytes(buildx_raw)
            buildx_hash = digest(buildx_raw)
            artifacts = [
                row for row in run["artifacts"].get("core", [])
                if row.get("path") == "reports/buildx-inspect.json"
            ]
            if artifacts:
                artifacts[0].update({
                    "sha256": buildx_hash, "size_bytes": len(buildx_raw),
                })
            archived_rows = [
                row for row in archive["evidence"]
                if row.get("source_path") == "reports/buildx-inspect.json"
            ]
            if archived_rows:
                archived_rows[0].update({
                    "sha256": buildx_hash, "size_bytes": len(buildx_raw),
                })
        run_raw = json_bytes(run)
        self.run_path.write_bytes(run_raw)
        (self.release_root / "manifests" / "production-release-run.json").write_bytes(
            run_raw,
        )
        check = json.loads(self.check_path.read_text())
        check["run_manifest_sha256"] = digest(run_raw)
        check["artifacts"] = copy.deepcopy(run["artifacts"])
        check_raw = json_bytes(check)
        self.check_path.write_bytes(check_raw)
        (self.release_root / "manifests" / "production-release-check.json").write_bytes(
            check_raw,
        )
        pair = archive["release_pair"]
        pair["run_manifest_sha256"] = digest(run_raw)
        pair["check_manifest_sha256"] = digest(check_raw)
        pair_without_hash = dict(pair)
        pair_without_hash.pop("pair_sha256", None)
        pair["pair_sha256"] = digest(cleanup.canonical(pair_without_hash))
        archive["run_manifest_sha256"] = digest(run_raw)
        archive["check_manifest_sha256"] = digest(check_raw)
        archive_raw = json_bytes(archive)
        archive_path.write_bytes(archive_raw)
        rows = []
        for path in sorted(self.release_root.rglob("*")):
            if path.is_file() and path.name != "SHA256SUMS":
                rows.append((
                    digest(path.read_bytes()),
                    path.relative_to(self.release_root).as_posix(),
                ))
        checksum_raw = "".join(
            f"{value}  {name}\n" for value, name in rows
        ).encode()
        (self.release_root / "SHA256SUMS").write_bytes(checksum_raw)

        offline = json.loads(self.offline_path.read_text())
        offline["inputs"]["expected_sha256sums_sha256"] = digest(checksum_raw)
        offline["release"]["sha256sums_sha256"] = digest(checksum_raw)
        offline["release"]["archive_manifest_sha256"] = digest(archive_raw)
        offline["release"]["check_manifest_sha256"] = digest(check_raw)
        offline["release"]["buildx_inspect_sha256"] = buildx_hash
        offline_raw = json_bytes(offline)
        self.offline_path.write_bytes(offline_raw)
        bundle = release_worm_bundle.build_bundle(
            self.release_root, self.offline_path, output=None,
        )
        intent = json.loads(self.trust_intent_path.read_text())
        intent.update({
            "release_pair_sha256": pair["pair_sha256"],
            "sha256sums_sha256": digest(checksum_raw),
            "archive_manifest_sha256": digest(archive_raw),
            "offline_smoke_sha256": digest(offline_raw),
            "buildx_inspect_sha256": buildx_hash,
            "object_sha256": bundle["sha256"],
            "object_size_bytes": bundle["size_bytes"],
        })
        intent_raw = json_bytes(intent)
        receipt = json.loads(self.trust_path.read_text())
        receipt.update({
            "release_pair_sha256": pair["pair_sha256"],
            "sha256sums_sha256": digest(checksum_raw),
            "archive_manifest_sha256": digest(archive_raw),
            "offline_smoke_sha256": digest(offline_raw),
            "buildx_inspect_sha256": buildx_hash,
            "object_sha256": bundle["sha256"],
            "object_size_bytes": bundle["size_bytes"],
            "publish_intent_sha256": digest(intent_raw),
        })
        receipt["metadata"] = release_worm.expected_metadata(receipt)
        bucket = json.loads(self.trust_bucket_path.read_text())
        bucket["publish_intent_sha256"] = digest(intent_raw)
        for path, raw in (
            (self.trust_intent_path, intent_raw),
            (self.trust_path, json_bytes(receipt)),
            (self.trust_bucket_path, json_bytes(bucket)),
        ):
            path.chmod(0o644)
            path.write_bytes(raw)
            path.chmod(0o444)
        self.run, self.check, self.receipt = run, check, receipt
        self.buildx_sha256 = buildx_hash

    def rewrite_trust_chain(self, *, intent_change=None, receipt_change=None,
                            bucket_change=None):
        intent = json.loads(self.trust_intent_path.read_text())
        if intent_change is not None:
            intent_change(intent)
        intent_raw = json_bytes(intent)
        receipt = json.loads(self.trust_path.read_text())
        receipt["publish_intent_sha256"] = digest(intent_raw)
        if receipt_change is not None:
            receipt_change(receipt)
        receipt["metadata"] = release_worm.expected_metadata(receipt)
        bucket = json.loads(self.trust_bucket_path.read_text())
        bucket["publish_intent_sha256"] = digest(intent_raw)
        if bucket_change is not None:
            bucket_change(bucket)
        for path, raw in (
            (self.trust_intent_path, intent_raw),
            (self.trust_path, json_bytes(receipt)),
            (self.trust_bucket_path, json_bytes(bucket)),
        ):
            path.chmod(0o644)
            path.write_bytes(raw)
            path.chmod(0o444)
        self.receipt = receipt

    def run_case(self, mode="pass", **cleanup_kwargs):
        cleanup_kwargs.setdefault("deadline_seconds", 1800)
        cleanup_kwargs.setdefault("audit_retention_seconds", 365 * 86400)
        executor = FakeExecutor(self.root, self.receipt, mode)
        report = cleanup.run_cleanup(
            self.release_root, self.offline_path, self.trust_path,
            self.soak_path, self.root, self.output,
            "unix:///isolated/docker.sock",
            execute=executor.command,
            strict_release_validator=self.strict_release,
            offline_report_validator=self.strict_offline,
            **cleanup_kwargs,
        )
        return report, executor

    def mutate_persisted_output(self, callback):
        self.output.chmod(0o755)
        report_path = self.output / "cleanup-report.json"
        transaction_path = self.output / "transaction.json"
        report_path.chmod(0o644)
        transaction_path.chmod(0o644)
        report = json.loads(report_path.read_text())
        transaction = json.loads(transaction_path.read_text())
        callback(report, transaction)
        report_path.write_bytes(json_bytes(report))
        transaction_path.write_bytes(json_bytes(transaction))
        checksum = self.output / "SHA256SUMS"
        checksum.chmod(0o644)
        checksum.unlink()
        cleanup.write_checksums(self.output)
        for item in self.output.rglob("*"):
            item.chmod(0o555 if item.is_dir() else 0o444)
        self.output.chmod(0o555)

    def test_pass_uses_only_exact_captured_resource_commands(self):
        report, executor = self.run_case()
        self.assertTrue(report["pass"])
        self.assertTrue(report["cleanup"]["operations"]["pass"])
        self.assertFalse(report["project"]["broad_project_teardown"])
        self.assertNotIn("compose", [part for command in executor.mutations for part in command])
        self.assertEqual(len([c for c in executor.mutations if c[1:3] == ("container", "stop")]), 3)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o555)
        self.assertEqual((self.output / "cleanup-report.json").stat().st_mode & 0o777, 0o444)
        cleanup.validate_output_tree(self.output, report, modes=True)
        cleanup.validate_persisted_cleanup_output(self.output)
        archived_check = (
            self.release_root / "manifests" / "production-release-check.json"
        ).read_bytes()
        persisted_check = (
            self.output / "evidence" / "production-release-check.json"
        ).read_bytes()
        self.assertEqual(persisted_check, archived_check)
        self.assertEqual(
            report["release"]["check_manifest_sha256"], digest(archived_check),
        )
        self.assertEqual(
            report["release"]["buildx_state_verification_sha256"],
            digest(cleanup.canonical(self.check["buildx_state_verification"])),
        )
        persisted_buildx = self.output / "evidence" / "buildx-inspect.json"
        self.assertEqual(persisted_buildx.read_bytes(), self.buildx_path.read_bytes())
        self.assertEqual(
            report["release"]["buildx_inspect_sha256"],
            digest(persisted_buildx.read_bytes()),
        )
        self.assertEqual(
            report["evidence"]["buildx-inspect.json"]["sha256"],
            report["release"]["buildx_inspect_sha256"],
        )
        runtime = report["project"]["docker_runtime"]
        self.assertEqual(runtime["host"], cleanup.LIVE_DOCKER_HOST)
        self.assertEqual(runtime["config_directory"]["path"], cleanup.DOCKER_CONFIG)
        self.assertEqual(
            runtime["daemon_initial"]["identity"],
            runtime["daemon_final"]["identity"],
        )
        self.assertEqual(runtime["daemon_initial"]["identity"]["compose_version"], "5.3.1")
        for argv in executor.raw_argvs:
            if argv[0] == cleanup.DOCKER_CLI:
                self.assertEqual(argv[:5], (
                    cleanup.DOCKER_CLI, "--config", cleanup.DOCKER_CONFIG,
                    "--host", cleanup.LIVE_DOCKER_HOST,
                ))
            elif argv[0] != cleanup.AWS_CLI:
                self.assertEqual(argv[0], cleanup.DOCKER_COMPOSE_PLUGIN)
        self.assertTrue((self.output.parent / f".{RUN_ID}.lock").exists())
        self.assertFalse((self.output.parent / f".{RUN_ID}.in-progress").exists())
        for phase in ("initial", "pre_mutation"):
            trust = report["external_trust"][phase]
            self.assertEqual(trust["runtime"]["aws_cli"]["path"], cleanup.AWS_CLI)
            self.assertEqual(
                trust["runtime"]["ca_bundle"]["path"], cleanup.AWS_CA_BUNDLE,
            )
            self.assertEqual(trust["runtime"]["aws_cli"]["uid"], 0)
            self.assertEqual(trust["runtime"]["ca_bundle"]["uid"], 0)
            self.assertTrue(all(
                command["argv"][0] == cleanup.AWS_CLI
                for command in trust["commands"].values()
            ))

    def test_source_inventory_binds_kind_mode_and_rejects_bool_mode(self):
        inventory = copy.deepcopy(self.run["source_inventory"])
        inventory["."]["mode"] = True
        with self.assertRaisesRegex(cleanup.CleanupError, "mode is invalid"):
            cleanup.validate_source_inventory(inventory)

        relative = "scripts/release_cleanup_sidecar.py"
        inventory = copy.deepcopy(self.run["source_inventory"])
        inventory[relative]["mode"] ^= 0o100
        hashes = cleanup.source_content_hashes(inventory)
        with self.assertRaisesRegex(
            cleanup.CleanupError, "differs from archived release",
        ):
            cleanup.validate_closure_source_inventory(inventory, hashes)

        inventory = copy.deepcopy(self.run["source_inventory"])
        original = inventory[relative]
        inventory[relative] = {
            "kind": "symlink", "mode": original["mode"],
            "sha256": digest(b"symlink\0release_cleanup_sidecar.py"),
            "target_sha256": digest(b"release_cleanup_sidecar.py"),
        }
        hashes = cleanup.source_content_hashes(inventory)
        with self.assertRaisesRegex(
            cleanup.CleanupError, "missing cleanup closure module",
        ):
            cleanup.validate_closure_source_inventory(inventory, hashes)

        helper = "scripts/offline_release_smoke.py"
        inventory = copy.deepcopy(self.run["source_inventory"])
        inventory[helper]["mode"] ^= 0o100
        hashes = cleanup.source_content_hashes(inventory)
        with self.assertRaisesRegex(
            cleanup.CleanupError, "release-check helper differs",
        ):
            cleanup.validate_release_check_source_inventory(inventory, hashes)

    def test_release_consumer_rejects_rebound_missing_buildx_check(self):
        self.rewrite_release_check(
            lambda value: value.pop("buildx_state_verification"),
        )
        with self.assertRaisesRegex(
            cleanup.CleanupError, "check manifest fields differ",
        ):
            cleanup.validate_release(
                self.release_root, self.root, self.soak_path,
                strict_validator=self.strict_release,
            )

    def test_release_consumer_rejects_rebound_tampered_buildx_check(self):
        self.rewrite_release_check(
            lambda value: value["buildx_state_verification"].__setitem__(
                "run_state_sha256", "0" * 64,
            ),
        )
        with self.assertRaisesRegex(
            cleanup.CleanupError, "Buildx state verification differs",
        ):
            cleanup.validate_release(
                self.release_root, self.root, self.soak_path,
                strict_validator=self.strict_release,
            )

    def test_cleanup_rejects_rebound_deleted_buildx_inspect_before_mutation(self):
        self.rewrite_buildx_inspect_and_rebind(remove=True)
        report, executor = self.run_case()
        self.assertFalse(report["pass"])
        self.assertTrue(any(
            "cannot open archived Buildx inspection" in error
            for error in report["errors"]
        ))
        self.assertEqual(executor.mutations, [])

    def test_cleanup_rejects_rebound_tampered_buildx_inspect_before_mutation(self):
        self.rewrite_buildx_inspect_and_rebind(
            lambda value: value["plugin"].update({
                "version_stderr": "forged\n",
                "version_stderr_sha256": digest(b"forged\n"),
            }),
        )
        report, executor = self.run_case()
        self.assertFalse(report["pass"])
        self.assertTrue(any(
            "plugin differs from the host runtime" in error
            for error in report["errors"]
        ))
        self.assertEqual(executor.mutations, [])

    def test_cleanup_rejects_rebound_inner_contract_attacks_before_mutation(self):
        def tamper_environment(run, _check):
            record = run["commands"][0]["environment"]
            record["effective"]["PATH"] = "/attacker/bin"
            record["effective_sha256"] = cleanup.release_host_runtime.digest_json(
                record["effective"]
            )

        def remove_check_artifact(run, _check):
            run["artifacts"]["core"] = []

        def tamper_host_runtime(run, check):
            for manifest in (run, check):
                manifest["host_runtime"]["docker"]["buildx_plugin"]["target"][
                    "sha256"
                ] = "8" * 64

        cases = (
            ("environment", tamper_environment, "core command environment differs"),
            (
                "check-artifact", remove_check_artifact,
                "run has no unique Buildx inspection artifact",
            ),
            ("host-runtime", tamper_host_runtime, "host runtime contract hash differs"),
        )
        for index, (label, mutate, message) in enumerate(cases):
            with self.subTest(label=label):
                if index:
                    self.temporary.cleanup()
                    self.setUp()
                run = json.loads(self.run_path.read_text())
                check = json.loads(self.check_path.read_text())
                mutate(run, check)
                self.run_path.write_bytes(json_bytes(run))
                self.check_path.write_bytes(json_bytes(check))
                # This helper rewrites every enclosing pair, checksum, offline,
                # bundle, intent, receipt, and receipt metadata binding.
                self.rewrite_buildx_inspect_and_rebind(lambda _value: None)
                report, executor = self.run_case()
                self.assertFalse(report["pass"])
                self.assertTrue(any(message in error for error in report["errors"]))
                self.assertEqual(executor.mutations, [])

    def test_persisted_validator_rechecks_release_check_contract(self):
        self.run_case()
        with mock.patch.object(
            cleanup, "validate_release_check_contract",
            side_effect=cleanup.CleanupError("persisted Buildx sentinel"),
        ) as validator, self.assertRaisesRegex(
            cleanup.CleanupError, "persisted Buildx sentinel",
        ):
            cleanup.validate_persisted_cleanup_output(self.output)
        validator.assert_called_once()

    def test_aws_subprocess_environment_removes_endpoint_and_ca_overrides(self):
        script = (
            "import json,os; print(json.dumps({"
            "'endpoint':os.environ.get('AWS_ENDPOINT_URL'),"
            "'s3_endpoint':os.environ.get('AWS_ENDPOINT_URL_S3'),"
            "'ca':os.environ.get('AWS_CA_BUNDLE'),"
            "'ssl_file':os.environ.get('SSL_CERT_FILE'),"
            "'ssl_dir':os.environ.get('SSL_CERT_DIR'),"
            "'docker_host':os.environ.get('DOCKER_HOST'),"
            "'docker_context':os.environ.get('DOCKER_CONTEXT'),"
            "'compose_file':os.environ.get('COMPOSE_FILE'),"
            "'loader':os.environ.get('LD_LIBRARY_PATH'),"
            "'pythonpath':os.environ.get('PYTHONPATH'),"
            "'proxy':os.environ.get('HTTPS_PROXY')}))"
        )
        hostile = {
            "AWS_ENDPOINT_URL": "http://127.0.0.1:1",
            "AWS_ENDPOINT_URL_S3": "http://127.0.0.1:2",
            "AWS_CA_BUNDLE": "/tmp/untrusted-ca",
            "SSL_CERT_FILE": "/tmp/untrusted-cert",
            "SSL_CERT_DIR": "/tmp/untrusted-dir",
            "DOCKER_HOST": "tcp://attacker.invalid:2375",
            "DOCKER_CONTEXT": "attacker",
            "DOCKER_CONFIG": "/tmp/attacker-docker",
            "DOCKER_CLI_PLUGIN_EXTRA_DIRS": "/tmp/plugins",
            "COMPOSE_FILE": "/tmp/compose.yaml",
            "LD_LIBRARY_PATH": "/tmp/loader",
            "PYTHONPATH": "/tmp/python",
            "HTTPS_PROXY": "http://attacker.invalid:8080",
        }
        with mock.patch.object(cleanup, "AWS_CLI", sys.executable), mock.patch.dict(
            os.environ, hostile, clear=False,
        ):
            result = cleanup.run_command([sys.executable, "-c", script], 5.0)
        observed = json.loads(cleanup.successful(result, "AWS environment probe"))
        self.assertIsNone(observed["endpoint"])
        self.assertIsNone(observed["s3_endpoint"])
        self.assertIsNone(observed["ssl_file"])
        self.assertIsNone(observed["ssl_dir"])
        self.assertIsNone(observed["docker_host"])
        self.assertIsNone(observed["docker_context"])
        self.assertIsNone(observed["compose_file"])
        self.assertIsNone(observed["loader"])
        self.assertIsNone(observed["pythonpath"])
        self.assertIsNone(observed["proxy"])
        self.assertEqual(observed["ca"], cleanup.AWS_CA_BUNDLE)
        overridden = set(result["environment_overrides"])
        self.assertTrue(
            (set(hostile) - overridden).issubset(result["environment_removed"])
        )
        self.assertEqual(
            result["environment_overrides"]["AWS_CA_BUNDLE"],
            cleanup.AWS_CA_BUNDLE,
        )
        self.assertIn("DOCKER_CONFIG", result["environment_removed"])
        self.assertNotIn("DOCKER_CONFIG", result["environment_overrides"])

    def test_bare_docker_and_hostile_persisted_environment_are_rejected(self):
        with self.assertRaisesRegex(cleanup.CleanupError, "bare Docker"):
            cleanup.run_command(["docker", "info"], 1.0)
        report, _executor = self.run_case()
        path = self.output / "cleanup-report.json"
        self.output.chmod(0o755)
        path.chmod(0o644)
        persisted = json.loads(path.read_text())
        command = persisted["ownership"]["initial"]["containers"][
            CONTAINER_IDS["go"]
        ]["command"]
        command["environment_overrides"]["LD_PRELOAD"] = "/tmp/evil.so"
        command["environment_overrides"]["DOCKER_HOST"] = (
            "tcp://attacker.invalid:2375"
        )
        path.write_bytes(json_bytes(persisted))
        (self.output / "SHA256SUMS").chmod(0o644)
        (self.output / "SHA256SUMS").unlink()
        cleanup.write_checksums(self.output)
        for item in self.output.rglob("*"):
            item.chmod(0o555 if item.is_dir() else 0o444)
        self.output.chmod(0o555)
        with self.assertRaisesRegex(
            cleanup.CleanupError, "fixed child environment proof differs",
        ):
            cleanup.validate_persisted_cleanup_output(self.output)

    def test_persisted_support_binding_tamper_is_rejected(self):
        self.run_case()

        def mutate(report, transaction):
            for phase in ("initial", "pre_mutation"):
                report["ownership"][phase]["support"]["container_name"] = (
                    "go-edge-parity-forged-1"
                )
                report["ownership"][phase]["support"]["service_images"]["s3"] = (
                    IMAGE_IDS["go"]
                )
            transaction["ownership"] = copy.deepcopy(
                report["ownership"]["pre_mutation"]
            )
            transaction["ownership_signature_sha256"] = digest(
                cleanup.canonical(cleanup.ownership_signature(
                    transaction["ownership"],
                ))
            )

        self.mutate_persisted_output(mutate)
        with self.assertRaisesRegex(cleanup.CleanupError, "support binding differs"):
            cleanup.validate_persisted_cleanup_output(self.output)

    def test_persisted_aws_environment_tamper_is_rejected(self):
        self.run_case()

        def mutate(report, transaction):
            command = report["external_trust"]["initial"]["commands"][
                "sts_get_caller_identity"
            ]
            command["environment_overrides"]["AWS_ENDPOINT_URL"] = (
                "http://attacker.invalid"
            )
            transaction["worm"] = copy.deepcopy(
                report["external_trust"]["pre_mutation"]
            )

        self.mutate_persisted_output(mutate)
        with self.assertRaisesRegex(
            cleanup.CleanupError, "fixed child environment proof differs",
        ):
            cleanup.validate_persisted_cleanup_output(self.output)

    def test_persisted_stopped_state_tamper_is_rejected(self):
        self.run_case()
        container_id = CONTAINER_IDS["go"]

        def mutate(report, transaction):
            record = report["cleanup"]["operations"]["containers"][container_id]
            command = record["stopped_inspect"]
            raw = json.loads(command["stdout"]["text"])
            raw[0]["State"]["Paused"] = True
            stdout = json.dumps(raw, sort_keys=True) + "\n"
            command["stdout"] = {
                "encoding": "utf-8", "text": stdout,
                "bytes": len(stdout.encode()), "sha256": digest(stdout.encode()),
            }
            stderr = command["stderr"]["text"].encode()
            command["combined_nul_sha256"] = digest(
                stdout.encode() + b"\0" + stderr
            )
            record["stopped_projection"]["state"]["Paused"] = True
            transaction["cleanup_result"] = copy.deepcopy(report["cleanup"])

        self.mutate_persisted_output(mutate)
        with self.assertRaisesRegex(
            cleanup.CleanupError, "stopped container differs",
        ):
            cleanup.validate_persisted_cleanup_output(self.output)

    def test_bool_as_int_fails_before_mutation(self):
        report, executor = self.run_case("bool-as-int")
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any("restart count" in value for value in report["errors"]))

    def test_unknown_ownership_fails_before_mutation(self):
        report, executor = self.run_case("unknown-ownership")
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any("working-dir ownership" in value for value in report["errors"]))

    def test_second_full_snapshot_drift_fails_before_mutation(self):
        report, executor = self.run_case("snapshot-drift")
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any("snapshot drifted" in value for value in report["errors"]))

    def test_daemon_identity_drift_fails_closed_after_exact_cleanup(self):
        report, executor = self.run_case("daemon-drift")
        self.assertFalse(report["pass"])
        self.assertTrue(executor.mutations)
        self.assertTrue(any(
            "Docker daemon or Compose plugin identity drifted" in value
            for value in report["errors"]
        ))

    def test_late_extra_container_is_never_deleted(self):
        report, executor = self.run_case("extra-after-first")
        self.assertFalse(report["pass"])
        self.assertNotIn(("docker", "container", "rm", EXTRA_ID), executor.mutations)
        self.assertTrue(any("inventory drifted" in value for value in report["errors"]))

    def test_aws_network_failure_prevents_mutation(self):
        report, executor = self.run_case("aws-timeout")
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any("timed out" in value for value in report["errors"]))

    def test_bool_content_length_is_rejected(self):
        report, executor = self.run_case("aws-bool-size")
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])

    def test_bool_missing_meta_is_rejected(self):
        report, executor = self.run_case("aws-bool-missing-meta")
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])

    def test_numeric_delete_marker_is_rejected(self):
        report, executor = self.run_case("aws-numeric-delete-marker")
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])

    def test_worm_drift_on_second_online_check_prevents_mutation(self):
        report, executor = self.run_case("aws-drift")
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])

    def test_noncanonical_absence_stdout_fails(self):
        report, executor = self.run_case("noncanonical-absence")
        self.assertFalse(report["pass"])
        self.assertTrue(executor.mutations)
        self.assertTrue(any("canonical Docker inspect absence" in value for value in report["errors"]))

    def test_partial_residue_is_permanent_failure(self):
        report, executor = self.run_case("partial-residue")
        self.assertFalse(report["pass"])
        self.assertIn(CONTAINER_IDS["s3"], executor.present)
        self.assertTrue(any("post-cleanup verification" in value for value in report["errors"]))
        post = report["cleanup"]["post_cleanup"]
        self.assertEqual(set(post["containers"]), set(CONTAINER_IDS.values()))
        self.assertEqual(set(post["networks"]), {NETWORK_ID})
        self.assertEqual(set(post["volumes"]), {VOLUME_NAME})
        self.assertIsNotNone(post["final_inventory"])

    def test_timeout_is_recorded_and_preserves_failed_output(self):
        report, executor = self.run_case("timeout")
        self.assertFalse(report["pass"])
        self.assertTrue(any("timed out" in value for value in report["errors"]))
        self.assertTrue((self.output / "transaction.json").is_file())

    @unittest.skipUnless(hasattr(signal, "SIGHUP"), "SIGHUP unavailable")
    def test_sighup_during_cleanup_is_recorded_and_fails_closed(self):
        report, _executor = self.run_case("signal-hup")
        self.assertFalse(report["pass"])
        self.assertIn("SIGHUP", report["signals"])
        transaction = json.loads((self.output / "transaction.json").read_text())
        self.assertEqual(transaction["prospective_status"], "failed")
        self.assertIn("SIGHUP", transaction["signals"])

    @unittest.skipUnless(hasattr(signal, "SIGQUIT"), "SIGQUIT unavailable")
    def test_sigquit_during_cleanup_is_recorded_and_fails_closed(self):
        report, _executor = self.run_case("signal-quit")
        self.assertFalse(report["pass"])
        self.assertIn("SIGQUIT", report["signals"])
        transaction = json.loads((self.output / "transaction.json").read_text())
        self.assertEqual(transaction["prospective_status"], "failed")
        self.assertIn("SIGQUIT", transaction["signals"])

    def test_signal_at_publication_mask_boundary_cannot_publish_pass(self):
        original = signal.pthread_sigmask
        state = {"sent": False}

        def racing_mask(operation, signals):
            if operation == signal.SIG_BLOCK and not state["sent"]:
                state["sent"] = True
                os.kill(os.getpid(), signal.SIGTERM)
            return original(operation, signals)

        with mock.patch.object(
            cleanup.signal, "pthread_sigmask", side_effect=racing_mask,
        ):
            report, _executor = self.run_case()
        self.assertTrue(state["sent"])
        self.assertFalse(report["pass"])
        self.assertIn("SIGTERM", report["signals"])
        transaction = json.loads((self.output / "transaction.json").read_text())
        self.assertEqual(transaction["prospective_status"], "failed")

    def test_offline_nested_pass_object_cannot_bypass_shared_validator(self):
        value = json.loads(self.offline_path.read_text())
        value["container"]["cleanup"] = {"pass": True}
        self.offline_path.write_bytes(json_bytes(value))
        report, executor = self.run_case()
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any("nested proof mutation" in error for error in report["errors"]))

    def test_file_uri_receipt_is_rejected(self):
        self.trust_path.chmod(0o644)
        value = json.loads(self.trust_path.read_text())
        value["storage_uri"] = "file:///tmp/self-asserted"
        self.trust_path.write_bytes(json_bytes(value))
        self.trust_path.chmod(0o444)
        report, executor = self.run_case()
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])

    def test_primary_publish_intent_tamper_fails_before_mutation(self):
        # Exact byte tampering is rejected before Docker ownership inspection.
        self.trust_intent_path.chmod(0o644)
        self.trust_intent_path.write_bytes(self.trust_intent_path.read_bytes() + b" ")
        self.trust_intent_path.chmod(0o444)
        report, executor = self.run_case()
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any("intent" in error for error in report["errors"]))

    def test_bucket_create_intent_binding_tamper_fails_before_mutation(self):
        self.trust_bucket_path.chmod(0o644)
        value = json.loads(self.trust_bucket_path.read_text())
        value["bucket"] = "different-release-bucket"
        self.trust_bucket_path.write_bytes(json_bytes(value))
        self.trust_bucket_path.chmod(0o444)
        report, executor = self.run_case()
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any("bucket create intent" in error for error in report["errors"]))

    def test_receipt_aws_runtime_hash_is_checked_against_fixed_tools(self):
        self.rewrite_trust_chain(
            intent_change=lambda value: value.__setitem__("aws_cli_sha256", "8" * 64),
            receipt_change=lambda value: value.__setitem__("aws_cli_sha256", "8" * 64),
        )
        report, executor = self.run_case()
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any("runtime hashes" in error for error in report["errors"]))

    def test_cleanup_invocation_budget_must_match_primary_receipt(self):
        report, executor = self.run_case(
            deadline_seconds=1800,
            audit_retention_seconds=364 * 86400,
        )
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any("budgets differ" in error for error in report["errors"]))

    def test_atomic_publish_refuses_existing_destination(self):
        source = self.root / "source-dir"
        target = self.root / "target-dir"
        source.mkdir()
        target.mkdir()
        marker = target / "marker"
        marker.write_text("preserve")
        with self.assertRaisesRegex(cleanup.CleanupError, "appeared during publish"):
            cleanup.rename_noreplace(source, target)
        self.assertEqual(marker.read_text(), "preserve")
        self.assertTrue(source.is_dir())

    def test_run_command_kills_term_ignoring_process_group_with_hard_deadline(self):
        started = time.monotonic()
        result = cleanup.run_command([
            "python3", "-c",
            "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
        ], 0.05)
        self.assertTrue(result["timed_out"])
        self.assertLess(time.monotonic() - started, 5.0)

    def test_run_command_rejects_lingering_descendant_after_parent_success(self):
        with self.assertRaisesRegex(cleanup.CleanupError, "child process group"):
            cleanup.run_command([
                sys.executable, "-c",
                "import subprocess,sys; subprocess.Popen([sys.executable,'-c',"
                "'import time; time.sleep(60)'], stdout=subprocess.DEVNULL, "
                "stderr=subprocess.DEVNULL)",
            ], 2.0)

    def test_hup_and_quit_interrupt_kill_the_entire_process_group(self):
        for signum in (signal.SIGHUP, signal.SIGQUIT):
            with self.subTest(signal=signal.Signals(signum).name):
                pid_path = self.root / f"child-{signum}.pid"
                old_handler = signal.getsignal(signum)

                def handler(received, _frame):
                    raise cleanup.CleanupInterrupted(
                        f"received {signal.Signals(received).name}",
                    )

                signal.signal(signum, handler)

                def interrupt():
                    deadline = time.monotonic() + 3
                    while not pid_path.exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    os.kill(os.getpid(), signum)

                thread = threading.Thread(target=interrupt, daemon=True)
                thread.start()
                try:
                    with self.assertRaises(cleanup.CleanupInterrupted):
                        cleanup.run_command([
                            sys.executable, "-c",
                            "import os,signal,sys,time; "
                            "open(sys.argv[1],'w').write(str(os.getpid())); "
                            "signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                            "time.sleep(60)",
                            str(pid_path),
                        ], 10.0)
                finally:
                    signal.signal(signum, old_handler)
                    thread.join(timeout=3)
                child_pid = int(pid_path.read_text())
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)

    def test_lifecycle_lock_blocks_second_process_and_stale_file_is_reused(self):
        code = (
            "import sys,time; from pathlib import Path; "
            "from scripts import release_cleanup_sidecar as c; "
            "lock=c.acquire_lifecycle_lock(Path(sys.argv[1]),run_id=sys.argv[2],"
            "mode='test-holder'); print('LOCKED',flush=True); time.sleep(60)"
        )
        child = subprocess.Popen(
            [sys.executable, "-c", code, str(self.root), RUN_ID],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True,
        )
        def stop_child():
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            if child.stdout is not None:
                child.stdout.close()
            if child.stderr is not None:
                child.stderr.close()

        self.addCleanup(stop_child)
        self.assertEqual(child.stdout.readline().strip(), "LOCKED")
        executor = FakeExecutor(self.root, self.receipt)
        with self.assertRaisesRegex(cleanup.CleanupError, "lifecycle lock is held"):
            cleanup.run_cleanup(
                self.release_root, self.offline_path, self.trust_path,
                self.soak_path, self.root, self.output,
                "unix:///isolated/docker.sock", execute=executor.command,
                strict_release_validator=self.strict_release,
                offline_report_validator=self.strict_offline,
            )
        self.assertEqual(executor.mutations, [])
        child.terminate()
        child.wait(timeout=5)
        stop_child()
        reused = cleanup.acquire_lifecycle_lock(
            self.root, run_id=RUN_ID, mode="test-reuse",
        )
        cleanup.release_lifecycle_lock(reused)

    def test_lifecycle_lock_parent_swap_cannot_bypass_existing_flock(self):
        first = cleanup.acquire_lifecycle_lock(
            self.root, run_id=RUN_ID, mode="first-holder",
        )
        reports = self.root / "reports"
        held_reports = self.root / "reports-held-by-attacker"
        try:
            reports.rename(held_reports)
            reports.mkdir(mode=0o755)
            with self.assertRaisesRegex(
                cleanup.CleanupError, "held by another",
            ):
                cleanup.acquire_lifecycle_lock(
                    self.root, run_id=RUN_ID, mode="swap-attempt",
                )
            self.assertFalse(
                (reports / cleanup.LIFECYCLE_LOCK_RELATIVE.name).exists(),
            )
            self.assertTrue(
                (held_reports / cleanup.LIFECYCLE_LOCK_RELATIVE.name).exists(),
            )
        finally:
            if reports.exists() and held_reports.exists():
                reports.rmdir()
                held_reports.rename(reports)
            cleanup.release_lifecycle_lock(first)

    def test_lifecycle_lock_protocol_matches_gate_in_both_swap_directions(self):
        scripts_path = str(Path(cleanup.__file__).resolve().parent)
        sys.path.insert(0, scripts_path)
        self.addCleanup(sys.path.remove, scripts_path)
        from scripts import production_release_gate as gate

        reports = self.root / "reports"
        displaced = self.root / "reports-held-cross-protocol"
        replacement = self.root / "reports-cross-protocol-replacement"

        with mock.patch.object(gate, "REPORTS", reports):
            gate_lock = gate.acquire_lifecycle_lock("run", RUN_ID)
            try:
                reports.rename(displaced)
                reports.mkdir(mode=0o755)
                with self.assertRaisesRegex(
                    cleanup.CleanupError, "held by another",
                ):
                    cleanup.acquire_lifecycle_lock(
                        self.root, run_id=RUN_ID, mode="cleanup",
                    )
                self.assertFalse(
                    (reports / cleanup.LIFECYCLE_LOCK_RELATIVE.name).exists(),
                )
                reports.rename(replacement)
                displaced.rename(reports)
            finally:
                gate.release_lifecycle_lock(gate_lock)

            sidecar_lock = cleanup.acquire_lifecycle_lock(
                self.root, run_id=RUN_ID, mode="cleanup",
            )
            try:
                reports.rename(displaced)
                replacement.rename(reports)
                with self.assertRaises(gate.LifecycleLockHeld):
                    gate.acquire_lifecycle_lock("check", RUN_ID)
                self.assertFalse(
                    (reports / cleanup.LIFECYCLE_LOCK_RELATIVE.name).exists(),
                )
                reports.rename(replacement)
                displaced.rename(reports)
            finally:
                cleanup.release_lifecycle_lock(sidecar_lock)

    def test_lifecycle_lock_rejects_writable_reports_directory(self):
        reports = self.root / "reports"
        reports.chmod(0o777)
        self.addCleanup(reports.chmod, 0o755)
        with self.assertRaisesRegex(
            cleanup.CleanupError, "lock directory is unsafe",
        ):
            cleanup.acquire_lifecycle_lock(
                self.root, run_id=RUN_ID, mode="unsafe-reports",
            )

    def test_cleanup_entrypoints_require_isolated_launcher_and_ignore_bash_env(self):
        repository_root = Path(cleanup.__file__).resolve().parents[1]
        launcher = repository_root / "scripts" / "release_python.sh"
        scripts = (
            repository_root / "scripts" / "release_cleanup_sidecar.py",
            repository_root / "scripts" / "publish_cleanup_worm.py",
        )
        bash_env = self.root / "hostile-bash-env"
        sentinel = self.root / "bash-env-ran"
        bash_env.write_text(f"touch {sentinel}\nexit 99\n")
        hostile = os.environ.copy()
        hostile.update({
            "BASH_ENV": str(bash_env), "PYTHONPATH": str(self.root),
            "DOCKER_HOST": "tcp://attacker.invalid:2375",
            "DOCKER_CONFIG": str(self.root),
            "COMPOSE_FILE": str(self.root / "evil.yaml"),
            "LD_PRELOAD": str(self.root / "evil.so"),
        })
        for script in scripts:
            with self.subTest(script=script.name):
                direct = subprocess.run(
                    [sys.executable, str(script), "--help"],
                    cwd=repository_root, text=True, capture_output=True,
                )
                self.assertNotEqual(direct.returncode, 0)
                self.assertIn("release_python.sh", direct.stderr)
                launched = subprocess.run(
                    [str(launcher), str(script), "--help"],
                    cwd=repository_root, env=hostile, text=True,
                    capture_output=True,
                )
                self.assertEqual(launched.returncode, 0, launched.stderr)
                self.assertFalse(sentinel.exists())

        attacker = self.root / "attacker-pythonpath"
        attacker_package = attacker / "scripts"
        attacker_package.mkdir(parents=True)
        import_sentinel = self.root / "attacker-package-imported"
        attacker_package.joinpath("__init__.py").write_text(
            "from pathlib import Path\n"
            f"Path({str(import_sentinel)!r}).write_text('imported')\n"
            "raise SystemExit(73)\n"
        )
        account = subprocess.check_output(
            ["/usr/bin/id", "-un"], text=True,
        ).strip()
        forged_environment = {
            "PATH": "/usr/bin:/usr/local/bin:/bin:/usr/sbin:/usr/local/sbin",
            "HOME": "/usr/share/empty", "USER": account, "LOGNAME": account,
            "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
            "DOCKER_HOST": "unix:///var/run/docker.sock",
            "DOCKER_CONFIG": "/usr/share/empty", "AWS_PAGER": "",
            "AWS_CA_BUNDLE": "/etc/pki/tls/cert.pem",
            "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
            "AWS_CLI_AUTO_PROMPT": "off", "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPYCACHEPREFIX": "/dev/null", "PYTHONNOUSERSITE": "1",
            "GO_EDGE_RELEASE_PYTHON_POLICY": "go-edge-release-python-v1",
            "GO_EDGE_RELEASE_PYTHON_LAUNCHER": str(launcher),
            "GO_EDGE_RELEASE_PYTHON_LAUNCHER_SHA256": digest(
                launcher.read_bytes(),
            ),
            "GO_EDGE_RELEASE_PARENT_ENVIRONMENT_NAMES": "",
            "GO_EDGE_RELEASE_DOCKER_HOST_MODE": "default",
            "PYTHONPATH": str(attacker),
            "LD_LIBRARY_PATH": str(self.root / "attacker-libraries"),
            "AWS_ENDPOINT_URL": "https://attacker.invalid",
        }
        for script in scripts:
            with self.subTest(forged_environment=script.name):
                forged = subprocess.run(
                    [
                        "/usr/bin/python3", "-S", "-B", "-s", "-X",
                        "pycache_prefix=/dev/null", str(script), "--help",
                    ],
                    cwd=repository_root, env=forged_environment,
                    text=True, capture_output=True,
                )
                self.assertNotEqual(forged.returncode, 0)
                self.assertIn("release_python.sh", forged.stderr)
                self.assertFalse(import_sentinel.exists())

    def test_formal_sidecar_main_revalidates_current_python_runtime(self):
        args = SimpleNamespace(
            release_root=str(self.release_root),
            offline_smoke_report=str(self.offline_path),
            trust_receipt=str(self.trust_path), soak_report=str(self.soak_path),
            project_root=str(self.root), output=str(self.output),
            expected_offline_docker_host="unix:///isolated/docker.sock",
            expected_live_docker_host=cleanup.LIVE_DOCKER_HOST,
            deadline_seconds=1800.0,
            audit_retention_seconds=365 * 86400.0,
        )
        parsed = SimpleNamespace(parse_args=lambda _argv: args)
        passed = {
            "schema": cleanup.SCHEMA, "status": "passed", "pass": True,
            "release": {
                "run_id": RUN_ID, "candidate_image_id": IMAGE_IDS["go"],
            },
        }
        with mock.patch.object(cleanup, "parser", return_value=parsed), \
             mock.patch.object(
                 cleanup.release_host_runtime, "validate_current_python",
                 return_value=True,
             ) as validate, \
             mock.patch.object(cleanup, "run_cleanup", return_value=passed), \
             mock.patch("builtins.print"):
            self.assertEqual(cleanup.main(), 0)
        validate.assert_called_once_with(
            Path(cleanup.__file__).resolve().parents[1],
            expected_docker_host=cleanup.LIVE_DOCKER_HOST,
        )

    def test_total_deadline_exhaustion_prevents_mutation(self):
        report, executor = self.run_case(deadline_seconds=0.01)
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any(
            "deadline" in error or "budget" in error for error in report["errors"]
        ))

    def test_retention_must_cover_cleanup_and_audit_budgets(self):
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        self.trust_path.chmod(0o644)
        value = json.loads(self.trust_path.read_text())
        value["recorded_at"] = now.isoformat().replace("+00:00", "Z")
        value["retention_until"] = (
            now + dt.timedelta(hours=1)
        ).isoformat().replace("+00:00", "Z")
        self.trust_path.write_bytes(json_bytes(value))
        self.trust_path.chmod(0o444)
        self.receipt = value
        report, executor = self.run_case(
            deadline_seconds=1800, audit_retention_seconds=365 * 86400,
        )
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any("retention" in error for error in report["errors"]))

    def test_near_expiry_primary_retention_prevents_any_docker_mutation(self):
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        retained = now + dt.timedelta(days=365, seconds=1799)
        created = retained - dt.timedelta(days=366)
        self.rewrite_trust_chain(
            intent_change=lambda intent: intent.update({
                "created_at": created.isoformat().replace("+00:00", "Z"),
                "retention_until": retained.isoformat().replace("+00:00", "Z"),
            }),
            receipt_change=lambda receipt: receipt.update({
                "recorded_at": created.isoformat().replace("+00:00", "Z"),
                "retention_until": retained.isoformat().replace("+00:00", "Z"),
            }),
        )
        report, executor = self.run_case(
            deadline_seconds=1800, audit_retention_seconds=365 * 86400,
        )
        self.assertFalse(report["pass"])
        self.assertEqual(executor.mutations, [])
        self.assertTrue(any("retention" in error for error in report["errors"]))

    def test_reserve_failure_preserves_same_uid_lock_replacement(self):
        parent = self.root / "reports" / "release-cleanup"
        parent.mkdir(parents=True, exist_ok=True)
        output = parent / "replacement-attack"
        lock_path = parent / f".{output.name}.lock"
        staging = parent / f".{output.name}.in-progress"
        replacement = b"unknown same-uid replacement\n"
        original_mkdir = os.mkdir

        def attacked_mkdir(path, *args, **kwargs):
            if (path == staging.name and kwargs.get("dir_fd") is not None):
                lock_path.unlink()
                lock_path.write_bytes(replacement)
                raise OSError("injected staging creation failure")
            return original_mkdir(path, *args, **kwargs)

        with mock.patch.object(cleanup.os, "mkdir", side_effect=attacked_mkdir), \
                self.assertRaisesRegex(OSError, "injected staging"):
            cleanup.reserve_output(output)
        self.assertEqual(lock_path.read_bytes(), replacement)

    def test_reserve_output_parent_split_fails_without_redirecting_publish(self):
        parent = self.root / "reports" / "release-cleanup"
        output = parent / "parent-split-attack"
        displaced = self.root / "release-cleanup-held-by-attacker"
        original_mkdir = os.mkdir
        swapped = False

        def split_before_staging(path, *args, **kwargs):
            nonlocal swapped
            if (path == f".{output.name}.in-progress"
                    and kwargs.get("dir_fd") is not None and not swapped):
                parent.rename(displaced)
                parent.mkdir(mode=0o755)
                swapped = True
            return original_mkdir(path, *args, **kwargs)

        try:
            with mock.patch.object(
                cleanup.os, "mkdir", side_effect=split_before_staging,
            ), self.assertRaisesRegex(
                cleanup.CleanupError, "parent changed during reservation",
            ):
                cleanup.reserve_output(output)
            self.assertTrue(swapped)
            self.assertEqual(list(parent.iterdir()), [])
            self.assertTrue((displaced / f".{output.name}.lock").exists())
            self.assertTrue(
                (displaced / f".{output.name}.in-progress").is_dir(),
            )
            self.assertFalse(output.exists())
        finally:
            if parent.exists() and displaced.exists():
                parent.rmdir()
                displaced.rename(parent)

    def test_reserve_output_rejects_group_or_world_writable_parent(self):
        parent = self.root / "reports" / "release-cleanup"
        output = parent / "unsafe-parent"
        parent.chmod(0o777)
        self.addCleanup(parent.chmod, 0o755)
        with self.assertRaisesRegex(
            cleanup.CleanupError, "parent ownership or mode is unsafe",
        ):
            cleanup.reserve_output(output)
        self.assertFalse((parent / f".{output.name}.lock").exists())

    def test_atomic_file_failure_preserves_same_uid_temporary_replacement(self):
        parent = self.root / "atomic-file-attack"
        parent.mkdir()
        target = parent / "journal.json"
        replacement = b"unknown same-uid temporary replacement\n"
        attacked = False

        def attacked_write(_descriptor, _data):
            nonlocal attacked
            candidates = list(parent.glob(".journal.json.*.tmp"))
            self.assertEqual(len(candidates), 1)
            temporary = candidates[0]
            temporary.unlink()
            temporary.write_bytes(replacement)
            attacked = True
            raise OSError("injected temporary write failure")

        with mock.patch.object(cleanup.os, "write", side_effect=attacked_write), \
                self.assertRaisesRegex(OSError, "injected temporary"):
            cleanup.atomic_file(target, b'{"phase":"test"}\n')
        self.assertTrue(attacked)
        residues = list(parent.glob(".journal.json.*.tmp"))
        self.assertEqual(len(residues), 1)
        self.assertEqual(residues[0].read_bytes(), replacement)

    def test_atomic_file_rename_attack_preserves_unknown_replacement(self):
        parent = self.root / "atomic-rename-attack"
        parent.mkdir()
        target = parent / "evidence.json"
        replacement = b"unknown replacement at rename\n"
        original_rename = cleanup.rename_noreplace_at

        def attacked_rename(
            source_dir_fd, source, destination_dir_fd, destination, *,
            destination_label,
        ):
            os.unlink(source, dir_fd=source_dir_fd)
            replacement_descriptor = os.open(
                source, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600, dir_fd=source_dir_fd,
            )
            try:
                os.write(replacement_descriptor, replacement)
                os.fsync(replacement_descriptor)
            finally:
                os.close(replacement_descriptor)
            return original_rename(
                source_dir_fd, source, destination_dir_fd, destination,
                destination_label=destination_label,
            )

        with mock.patch.object(
            cleanup, "rename_noreplace_at", side_effect=attacked_rename,
        ), self.assertRaisesRegex(cleanup.CleanupError, "identity differs"):
            cleanup.atomic_file(target, b'{"trusted":true}\n')
        self.assertEqual(target.read_bytes(), replacement)

    def test_report_and_checksum_collisions_are_preserved_and_fail_closed(self):
        for collision_name in ("cleanup-report.json", "SHA256SUMS"):
            with self.subTest(name=collision_name):
                output = self.root / "reports" / "release-cleanup" / (
                    "collision-" + collision_name.replace(".", "-")
                )
                transaction = cleanup.reserve_output(output)
                self.addCleanup(cleanup.close_transaction, transaction)
                cleanup.write_transaction(transaction, {"phase": "initial"})
                report = {
                    "schema": cleanup.SCHEMA, "status": "failed", "pass": False,
                    "signals": [], "errors": ["test collision"], "evidence": {},
                }
                replacement = (
                    f"unknown replacement for {collision_name}\n".encode()
                )
                original_atomic = cleanup.atomic_file
                injected = False

                def collide(path, data, mode=0o600, **kwargs):
                    nonlocal injected
                    if path.name == collision_name and not injected:
                        path.write_bytes(replacement)
                        injected = True
                    return original_atomic(path, data, mode, **kwargs)

                with mock.patch.object(
                    cleanup, "atomic_file", side_effect=collide,
                ), self.assertRaises(cleanup.CleanupError):
                    cleanup.write_output(output, report, {}, transaction)
                collision = transaction["staging"] / collision_name
                self.assertTrue(injected)
                self.assertEqual(collision.read_bytes(), replacement)
                self.assertFalse(output.exists())

    def test_evidence_parent_symlink_replacement_never_redirects_writes(self):
        output = self.root / "reports" / "release-cleanup" / "evidence-race"
        transaction = cleanup.reserve_output(output)
        self.addCleanup(cleanup.close_transaction, transaction)
        cleanup.write_transaction(transaction, {"phase": "initial"})
        report = {
            "schema": cleanup.SCHEMA, "status": "failed", "pass": False,
            "signals": [], "errors": ["test evidence race"], "evidence": {},
        }
        outside = self.root / "attacker-evidence-target"
        outside.mkdir()
        original_atomic = cleanup.atomic_file
        injected = False

        def replace_parent(path, data, mode=0o600, **kwargs):
            nonlocal injected
            if path.parent.name == "evidence" and not injected:
                staging_descriptor = transaction["staging_descriptor"]
                os.rename(
                    "evidence", "evidence-held",
                    src_dir_fd=staging_descriptor,
                    dst_dir_fd=staging_descriptor,
                )
                os.symlink(
                    str(outside), "evidence", dir_fd=staging_descriptor,
                )
                injected = True
            return original_atomic(path, data, mode, **kwargs)

        with mock.patch.object(
            cleanup, "atomic_file", side_effect=replace_parent,
        ), self.assertRaises(cleanup.CleanupError):
            cleanup.write_output(
                output, report, {"archive-manifest.json": b"trusted\n"},
                transaction,
            )
        self.assertTrue(injected)
        self.assertTrue((transaction["staging"] / "evidence").is_symlink())
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse(
            (transaction["staging"] / "evidence-held"
             / "archive-manifest.json").exists(),
        )

    def test_transaction_change_is_rechecksummed_before_atomic_publish(self):
        output = self.root / "direct-output"
        transaction = cleanup.reserve_output(output)
        cleanup.write_transaction(transaction, {"phase": "initial"})
        report = {
            "schema": cleanup.SCHEMA, "status": "passed", "pass": True,
            "signals": [], "errors": [], "evidence": {},
        }
        calls = {"count": 0}

        def before_publish():
            calls["count"] += 1
            if calls["count"] == 2:
                report["status"] = "failed"
                report["pass"] = False
                report["signals"].append("SIGTERM")
                report["errors"].append("received signal SIGTERM")
                cleanup.write_transaction(transaction, {
                    "phase": "finalizing", "prospective_status": "failed",
                    "signals": ["SIGTERM"],
                })

        cleanup.write_output(
            output, report, {}, transaction, before_publish=before_publish,
        )
        cleanup.close_transaction(transaction)
        self.assertTrue(transaction["lock_path"].exists())
        cleanup.validate_output_tree(output, report, modes=True)
        persisted = json.loads((output / "transaction.json").read_text())
        self.assertEqual(persisted["prospective_status"], "failed")
        self.assertGreaterEqual(calls["count"], 4)


if __name__ == "__main__":
    unittest.main()

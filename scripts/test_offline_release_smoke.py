import contextlib
import copy
import hashlib
import io
import json
import os
import shutil
import signal
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts import finalize_production_release as finalizer
from scripts import offline_release_smoke as smoke
from scripts import release_consumer_test_helpers as consumer_fixture


def digest(value):
    if isinstance(value, Path):
        value = value.read_bytes()
    return hashlib.sha256(value).hexdigest()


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
        "status": "passed", "started_at": "2026-10-10T00:00:02Z",
        "observed_at": "2026-10-10T00:00:03Z",
        "finished_at": "2026-10-10T00:00:04Z", "run_id": run_id,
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
            "raw": version_stdout, "raw_sha256": digest(version_stdout.encode()),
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


class FakeClock:
    def __init__(self):
        self.value = 0

    def monotonic_ns(self):
        return self.value

    def sleep(self, seconds):
        self.value += int(seconds * 1_000_000_000)


class FakeDocker:
    def __init__(
        self, candidate, *, dirty_container=False, dirty_image=False,
        run_timeout=False, late_create_after=None, foreign_after_timeout=False,
        stop_timeout=False, stop_exception=False, oom_after_hello=False,
        log_stdout="runtime ready\n", log_stderr="", daemon_switch=False,
        load_stdout=None, signal_on_hello=False, health_invalid_once=False,
    ):
        self.candidate = candidate
        self.dirty_container = dirty_container
        self.dirty_image = dirty_image
        self.run_timeout = run_timeout
        self.late_create_after = late_create_after
        self.foreign_after_timeout = foreign_after_timeout
        self.stop_timeout = stop_timeout
        self.stop_exception = stop_exception
        self.oom_after_hello = oom_after_hello
        self.log_stdout = log_stdout
        self.log_stderr = log_stderr
        self.daemon_switch = daemon_switch
        self.load_stdout = load_stdout
        self.signal_on_hello = signal_on_hello
        self.health_invalid_once = health_invalid_once
        self.image_loaded = False
        self.container_id = "b" * 64
        self.dirty_container_id = "c" * 64
        self.container_name = None
        self.fixture_root = None
        self.run_id = None
        self.owner_token = None
        self.actual_owner_token = None
        self.present = False
        self.pending_create = False
        self.post_run_observations = 0
        self.running = False
        self.exit_code = 0
        self.oom_killed = False
        self.removed = False
        self.foreign_remove_attempted = False
        self.logs_called_after_stop = False
        self.commands = []
        self.info_calls = 0
        self.loaded_bytes = b""

    @staticmethod
    def row(argv, stdout="", stderr="", code=0, timed_out=False, stdin_fd=None):
        if argv and argv[0] == "docker":
            argv = smoke.docker_argv(
                "unix:///tmp/go-edge-offline-test.sock", list(argv),
            )
        stdout_bytes = stdout.encode() if isinstance(stdout, str) else stdout
        stderr_bytes = stderr.encode() if isinstance(stderr, str) else stderr
        return {
            "argv": list(argv),
            "started_at": "2026-10-10T00:00:00Z",
            "started_at_ns": 1,
            "finished_at": "2026-10-10T00:00:01Z",
            "finished_at_ns": 2,
            "duration_ns": 1,
            "exit_code": None if timed_out else code,
            "timed_out": timed_out,
            "stdin": "verified-image-archive-fd" if stdin_fd is not None else "none",
            "stdout": smoke.stream_record(stdout_bytes),
            "stderr": smoke.stream_record(stderr_bytes),
            "combined_nul_sha256": digest(stdout_bytes + b"\0" + stderr_bytes),
        }

    def absence(self, argv, reference):
        return self.row(
            argv, "[]\n",
            f"Error response from daemon: No such container: {reference}\n",
            code=1,
        )

    def _capture_run_contract(self, argv):
        self.container_name = argv[argv.index("--name") + 1]
        mount = argv[argv.index("--mount") + 1]
        self.fixture_root = next(
            item.removeprefix("src=") for item in mount.split(",")
            if item.startswith("src=")
        )
        labels = [argv[index + 1] for index, item in enumerate(argv) if item == "--label"]
        self.run_id = next(
            item.split("=", 1)[1] for item in labels
            if item.startswith(smoke.RUN_LABEL_NAME + "=")
        )
        self.owner_token = next(
            item.split("=", 1)[1] for item in labels
            if item.startswith(smoke.OWNER_LABEL_NAME + "=")
        )
        self.actual_owner_token = "f" * 32 if self.foreign_after_timeout else self.owner_token

    def _maybe_create_late(self):
        if not self.pending_create or self.late_create_after is None:
            return
        self.post_run_observations += 1
        if self.post_run_observations >= self.late_create_after:
            self.pending_create = False
            self.present = True
            self.running = True

    def inspect_value(self):
        return {
            "Id": self.container_id,
            "Name": "/" + self.container_name,
            "Image": self.candidate,
            "RestartCount": 0,
            "State": {
                "Status": "running" if self.running else "exited",
                "Running": self.running,
                "Paused": False,
                "Restarting": False,
                "OOMKilled": self.oom_killed,
                "Dead": False,
                "Pid": 2468 if self.running else 0,
                "ExitCode": 0 if self.running else self.exit_code,
                "Error": "",
                "StartedAt": "2026-10-10T00:00:00.123456789Z",
                "FinishedAt": (
                    "0001-01-01T00:00:00Z" if self.running
                    else "2026-10-10T00:00:05.123456789Z"
                ),
            },
            "Config": {
                "Image": self.candidate,
                "Cmd": list(smoke.CONTAINER_COMMAND),
                "Labels": {
                    "go-edge-runtime.probe": "offline-release-smoke-v1",
                    smoke.RUN_LABEL_NAME: self.run_id,
                    smoke.OWNER_LABEL_NAME: self.actual_owner_token,
                },
                "Env": ["PATH=/usr/bin", "EDGE_RUNTIME_LOOPBACK_POLICY=required"],
            },
            "HostConfig": {
                "Init": True, "NetworkMode": "none",
                "NanoCpus": 2_000_000_000, "Memory": 1024 ** 3,
                "PidsLimit": 256, "AutoRemove": False,
                "PortBindings": {}, "CapAdd": ["NET_ADMIN"],
            },
            "Mounts": [{
                "Type": "bind", "Source": self.fixture_root,
                "Destination": "/app/functions", "RW": False,
            }],
            "NetworkSettings": {"Networks": {"none": {}}},
        }

    def __call__(self, argv, _timeout, *, stdin_fd=None):
        self.commands.append(list(argv))
        if (
            len(argv) >= 6 and argv[0] == smoke.DOCKER_CLI
            and argv[1] == "--host"
            and argv[3:5] == ["--config", smoke.DOCKER_CONFIG]
        ):
            argv = ["docker", *argv[5:]]
        if argv[:3] == ["docker", "info", "--format"]:
            self.info_calls += 1
            daemon_id = "daemon-b" if self.daemon_switch and self.info_calls > 1 else "daemon-a"
            return self.row(argv, json.dumps({
                "id": daemon_id, "name": daemon_id,
                "root": "/var/lib/" + daemon_id,
                "server_version": "29.0.0",
            }, separators=(",", ":")) + "\n")
        if argv == ["docker", "context", "show"]:
            return self.row(argv, "default\n")
        if argv[:5] == ["docker", "container", "ls", "--all", "--no-trunc"]:
            self._maybe_create_late()
            label_query = "--filter" in argv
            ids = []
            if not label_query and self.dirty_container:
                ids.append(self.dirty_container_id)
            if self.present and (
                not label_query or self.actual_owner_token == self.owner_token
            ):
                ids.append(self.container_id)
            return self.row(argv, "".join(value + "\n" for value in sorted(ids)))
        if argv[:5] == ["docker", "image", "ls", "--all", "--no-trunc"]:
            ids = []
            if self.dirty_image:
                ids.append("sha256:" + "d" * 64)
            if self.image_loaded:
                ids.append(self.candidate)
            return self.row(argv, "".join(value + "\n" for value in sorted(ids)))
        if argv == ["docker", "image", "load"]:
            if stdin_fd is None:
                raise AssertionError("image load did not receive an archive descriptor")
            chunks = []
            while True:
                block = os.read(stdin_fd, 4096)
                if not block:
                    break
                chunks.append(block)
            self.loaded_bytes = b"".join(chunks)
            self.image_loaded = True
            stdout = self.load_stdout or f"Loaded image ID: {self.candidate}\n"
            return self.row(argv, stdout, stdin_fd=stdin_fd)
        if argv[:3] == ["docker", "image", "inspect"]:
            return self.row(argv, json.dumps([{
                "Id": self.candidate, "RepoDigests": [], "RepoTags": [],
            }], separators=(",", ":")) + "\n")
        if argv[:3] == ["docker", "container", "inspect"]:
            self._maybe_create_late()
            reference = argv[3]
            if not self.present or reference not in {self.container_id, self.container_name}:
                return self.absence(argv, reference)
            return self.row(
                argv, json.dumps([self.inspect_value()], separators=(",", ":")) + "\n",
            )
        if argv[:2] == ["docker", "run"]:
            self._capture_run_contract(argv)
            if self.run_timeout:
                if self.foreign_after_timeout:
                    self.present = True
                    self.running = True
                else:
                    self.pending_create = self.late_create_after is not None
                return self.row(argv, timed_out=True)
            self.present = True
            self.running = True
            return self.row(argv, self.container_id + "\n")
        if argv[:2] == ["docker", "exec"]:
            if "/_internal/health" in argv[-1]:
                if self.health_invalid_once:
                    self.health_invalid_once = False
                    return self.row(argv, "not-json\n")
                value = {"status": 200, "body": '{"message":"ok"}'}
            else:
                if self.signal_on_hello:
                    signum = (
                        signal.SIGTERM if self.signal_on_hello is True
                        else self.signal_on_hello
                    )
                    self.signal_on_hello = False
                    signal.raise_signal(signum)
                value = {"status": 200, "body": "Hello, World!"}
                if self.oom_after_hello:
                    self.running = False
                    self.exit_code = 137
                    self.oom_killed = True
            return self.row(argv, json.dumps(value, separators=(",", ":")) + "\n")
        if argv[:3] == ["docker", "stop", "--time"]:
            if self.stop_exception:
                raise RuntimeError("simulated stop transport failure")
            if self.stop_timeout:
                return self.row(argv, timed_out=True)
            self.running = False
            self.exit_code = 15
            return self.row(argv, self.container_id + "\n")
        if argv[:2] == ["docker", "logs"]:
            self.logs_called_after_stop = not self.running
            return self.row(argv, self.log_stdout, self.log_stderr)
        if argv[:4] == ["docker", "container", "rm", "--force"]:
            if self.actual_owner_token != self.owner_token:
                self.foreign_remove_attempted = True
                raise AssertionError("attempted to remove a foreign container")
            self.present = False
            self.running = False
            self.removed = True
            return self.row(argv, self.container_id + "\n")
        raise AssertionError(f"unexpected fake Docker command: {argv}")


class ProductionReleaseRunbookTests(unittest.TestCase):
    def test_runbook_extracts_every_running_verifier_source(self):
        root = Path(__file__).resolve().parents[1]
        runbook = (root / "docs" / "PRODUCTION_RELEASE_GATE.md").read_text()
        marker = 'tar -xf "$RELEASE_ROOT/source/source.tar"'
        start = runbook.index(marker)
        finish = runbook.index("OFFLINE_REPORT=", start)
        extraction = runbook[start:finish]
        for relative in sorted(smoke.RUNNING_VERIFIER_SOURCES):
            with self.subTest(relative=relative):
                self.assertIn(f"source/{relative}", extraction)


class OfflineReleaseSmokeTests(unittest.TestCase):
    docker_host = "unix:///tmp/go-edge-offline-test.sock"

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.release = self.root / "release"
        self.release.mkdir()
        self.output = self.root / "offline-smoke.json"
        self.candidate = "sha256:" + "a" * 64
        self.run_id = "20261010T000000Z-123456789abc"
        self.image_bytes = b"fake-docker-archive"
        self.build_release()

    def tearDown(self):
        self.temporary.cleanup()

    def build_release(self):
        sources = {
            "integration/functions/main/index.ts": b'Deno.serve(()=>new Response("main"));\n',
            "integration/functions/hello/index.ts": b'Deno.serve(()=>new Response("Hello, World!"));\n',
            smoke.SCRIPT_SOURCE_PATH: Path(smoke.__file__).read_bytes(),
            "scripts/finalize_production_release.py": Path(
                finalizer.__file__
            ).read_bytes(),
            "scripts/engine_image_attestation.py": Path(
                finalizer.engine_image_attestation.__file__
            ).read_bytes(),
            "scripts/release_host_runtime.py": Path(
                smoke.release_host_runtime.__file__
            ).read_bytes(),
            "scripts/release_python.sh": (
                Path(smoke.__file__).with_name("release_python.sh").read_bytes()
            ),
            "scripts/release_python_launcher.go": (
                Path(smoke.__file__).with_name(
                    "release_python_launcher.go"
                ).read_bytes()
            ),
            "scripts/verify.sh": (
                Path(smoke.__file__).with_name("verify.sh").read_bytes()
            ),
        }
        source_hashes = {name: digest(data) for name, data in sources.items()}
        source_inventory = {".": {"kind": "directory", "mode": 0o755}}
        for name, value in source_hashes.items():
            parent = Path(name).parent
            while parent != Path("."):
                source_inventory.setdefault(
                    parent.as_posix(), {"kind": "directory", "mode": 0o755},
                )
                parent = parent.parent
            source_inventory[name] = {
                "kind": "regular",
                "mode": 0o755 if name == "scripts/release_python.sh" else 0o644,
                "sha256": value,
            }
        source_snapshot = digest(smoke.canonical(source_inventory))
        source_path = self.release / "source" / "source.tar"
        source_path.parent.mkdir()
        with tarfile.open(source_path, "w", format=tarfile.PAX_FORMAT) as archive:
            for name, record in sorted(source_inventory.items()):
                info = tarfile.TarInfo(
                    "source" if name == "." else "source/" + name
                )
                info.uid = info.gid = info.mtime = 0
                info.uname = info.gname = ""
                info.mode = record["mode"]
                if record["kind"] == "directory":
                    info.type = tarfile.DIRTYPE
                    info.size = 0
                    archive.addfile(info)
                else:
                    data = sources[name]
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))

        images = self.release / "images"
        images.mkdir()
        (images / "go.image.tar.gz").write_bytes(self.image_bytes)
        (images / "go.inspect.json").write_text(json.dumps({"Id": self.candidate}) + "\n")
        manifests = self.release / "manifests"
        manifests.mkdir()
        # The producer workspace is deliberately unrelated to both the archive
        # location and this verifier checkout.
        buildx_path = finalizer.buildx_config_path(
            Path("/srv/original-go-edge-workspace"), self.run_id,
        )
        buildx_entries = {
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
                "size_bytes": 7, "sha256": digest(b"builder"),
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
        empty_inventory = {
            "schema": finalizer.BUILDX_INVENTORY_SCHEMA,
            "entry_count": 0, "total_file_bytes": 0, "entries": {},
            "sha256": digest(finalizer.canonical({}).encode()),
        }
        final_inventory = {
            "schema": finalizer.BUILDX_INVENTORY_SCHEMA,
            "entry_count": 5, "total_file_bytes": 7,
            "entries": buildx_entries,
            "sha256": digest(finalizer.canonical(buildx_entries).encode()),
        }
        buildx_state = {
            "schema": finalizer.BUILDX_STATE_SCHEMA,
            "run_id": self.run_id, "name": buildx_path.name,
            "path": str(buildx_path), "builder": "default",
            "parent": {
                "path": str(buildx_path.parent), "type": "directory",
                "uid": os.geteuid(), "gid": os.getegid(), "mode": "0755",
                "device": 1, "inode": 1,
            },
            "directory": {
                "path": str(buildx_path), "type": "directory",
                "uid": os.geteuid(), "gid": os.getegid(), "mode": "0700",
                "device": 1, "inode": 2,
            },
            "initial_inventory": empty_inventory,
            "final_inventory": final_inventory,
            "limits": {
                "max_entries": finalizer.BUILDX_MAX_ENTRIES,
                "max_file_bytes": finalizer.BUILDX_MAX_FILE_BYTES,
            },
            "disposition": "preserved_for_independent_verification",
        }
        executable = buildx_plugin_identity()
        producer_root = Path("/srv/original-go-edge-workspace")
        host_runtime = consumer_fixture.portable_host_runtime(
            producer_root, source_hashes, executable,
        )
        buildx_inspect = buildx_inspect_record(
            self.run_id, buildx_path, executable,
        )
        buildx_inspect_raw = (
            json.dumps(buildx_inspect, sort_keys=True).encode() + b"\n"
        )
        buildx_archive_path = (
            self.release / "evidence" / "reports" / "buildx-inspect.json"
        )
        buildx_archive_path.parent.mkdir(parents=True)
        buildx_archive_path.write_bytes(buildx_inspect_raw)
        buildx_artifact = {
            "stage": "setup", "path": "reports/buildx-inspect.json",
            "sha256": digest(buildx_inspect_raw),
            "size_bytes": len(buildx_inspect_raw),
            "mtime": "2026-10-10T00:00:04Z", "mtime_ns": 1,
        }
        run = {field: None for field in finalizer.RUN_MANIFEST_FIELDS}
        run.update({
            "schema": finalizer.RELEASE_SCHEMA, "status": "passed",
            "admission": "approved", "mode": "run", "run_id": self.run_id,
            "started_at": "2026-10-10T00:00:00Z",
            "finished_at": "2026-10-10T00:00:10Z", "errors": [],
            "source_snapshot_sha256": source_snapshot,
            "source_sha256": source_hashes,
            "source_inventory": source_inventory,
            "expected_aws_identity": {
                "region": "us-east-1", "account_id": "123456789012",
                "principal_prefix": "arn:aws:sts::123456789012:assumed-role/test/",
                "principal_regex": None,
            },
            "aws_profile": "default", "inputs": {},
            "commands": [consumer_fixture.core_command(
                producer_root, buildx_state, source_snapshot, source_hashes,
                host_runtime, started_at="2026-10-10T00:00:01Z",
                finished_at="2026-10-10T00:00:09Z",
            )],
            "artifacts": {"core": [buildx_artifact]},
            "host_runtime": host_runtime,
        })
        self.run_path = manifests / "production-release-run.json"
        self.run_path.write_text(json.dumps(run) + "\n")
        check = {
            field: copy.deepcopy(run.get(field))
            for field in finalizer.CHECK_MANIFEST_FIELDS
        }
        check.update({
            "mode": "check", "started_at": "2026-10-10T00:00:11Z",
            "finished_at": "2026-10-10T00:00:13Z", "commands": [],
            "run_manifest_sha256": digest(self.run_path),
            "run_manifest_path": "reports/production-release.json",
            "buildx_state_verification": {
                "schema": finalizer.BUILDX_CHECK_SCHEMA, "status": "passed",
                "run_id": self.run_id, "path": buildx_state["path"],
                "observed_at": "2026-10-10T00:00:12Z",
                "run_state_sha256": digest(
                    finalizer.canonical(buildx_state).encode()
                ),
                "directory": copy.deepcopy(buildx_state["directory"]),
                "inventory": copy.deepcopy(buildx_state["final_inventory"]),
            },
        })
        self.check_path = manifests / "production-release-check.json"
        self.check_path.write_text(json.dumps(check) + "\n")
        manifest = {
            "schema": smoke.ARCHIVE_SCHEMA,
            "run_id": self.run_id,
            "candidate_image_id": self.candidate,
            "source_snapshot_sha256": source_snapshot,
            "run_manifest_sha256": digest(self.run_path),
            "check_manifest_sha256": digest(self.check_path),
            "verification": "sha256sum -c SHA256SUMS",
            "images": {"go": {
                "id": self.candidate,
                "archive": "images/go.image.tar.gz",
                "inspect": "images/go.inspect.json",
                "archive_sha256": digest(images / "go.image.tar.gz"),
            }},
            "source": {
                "path": "source/source.tar", "sha256": digest(source_path),
                "files": len(source_hashes),
            },
            "evidence": [{
                "source_path": "reports/buildx-inspect.json",
                "archive_path": "evidence/reports/buildx-inspect.json",
                "sha256": digest(buildx_inspect_raw),
                "size_bytes": len(buildx_inspect_raw),
            }],
        }
        self.archive_manifest_path = self.release / "archive-manifest.json"
        self.archive_manifest_path.write_text(json.dumps(manifest) + "\n")
        self.rebind_outer_hashes()

    def rebind_outer_hashes(self):
        manifest = json.loads(self.archive_manifest_path.read_text())
        manifest["run_manifest_sha256"] = digest(self.run_path)
        manifest["check_manifest_sha256"] = digest(self.check_path)
        self.archive_manifest_path.write_text(json.dumps(manifest) + "\n")
        rows = []
        for path in sorted(self.release.rglob("*")):
            if path.is_file() and path.name != "SHA256SUMS":
                rows.append(f"{digest(path)}  {path.relative_to(self.release).as_posix()}\n")
        checksum_path = self.release / "SHA256SUMS"
        checksum_path.write_text("".join(rows))
        self.expected_digest = digest(checksum_path)

    def rewrite_buildx_inspect_and_rebind(self, mutate=None, *, remove=False):
        path = self.release / "evidence" / "reports" / "buildx-inspect.json"
        run = json.loads(self.run_path.read_text())
        manifest = json.loads(self.archive_manifest_path.read_text())
        if remove:
            path.unlink()
            run["artifacts"]["core"] = [
                row for row in run["artifacts"]["core"]
                if row.get("path") != "reports/buildx-inspect.json"
            ]
            manifest["evidence"] = [
                row for row in manifest["evidence"]
                if row.get("source_path") != "reports/buildx-inspect.json"
            ]
        else:
            value = json.loads(path.read_text())
            mutate(value)
            raw = json.dumps(value, sort_keys=True).encode() + b"\n"
            path.write_bytes(raw)
            artifact = next(
                row for row in run["artifacts"]["core"]
                if row.get("path") == "reports/buildx-inspect.json"
            )
            artifact.update({"sha256": digest(raw), "size_bytes": len(raw)})
            archived = next(
                row for row in manifest["evidence"]
                if row.get("source_path") == "reports/buildx-inspect.json"
            )
            archived.update({"sha256": digest(raw), "size_bytes": len(raw)})
        self.run_path.write_text(json.dumps(run) + "\n")
        check = json.loads(self.check_path.read_text())
        check["run_manifest_sha256"] = digest(self.run_path)
        check["artifacts"] = copy.deepcopy(run["artifacts"])
        self.check_path.write_text(json.dumps(check) + "\n")
        self.archive_manifest_path.write_text(json.dumps(manifest) + "\n")
        self.rebind_outer_hashes()

    def rewrite_run_and_rebind(self, mutate):
        run = json.loads(self.run_path.read_text())
        mutate(run)
        self.run_path.write_text(json.dumps(run) + "\n")
        check = json.loads(self.check_path.read_text())
        check["run_manifest_sha256"] = digest(self.run_path)
        self.check_path.write_text(json.dumps(check) + "\n")
        self.rebind_outer_hashes()

    def rewrite_run_check_and_rebind(self, mutate):
        run = json.loads(self.run_path.read_text())
        check = json.loads(self.check_path.read_text())
        mutate(run, check)
        self.run_path.write_text(json.dumps(run) + "\n")
        check["run_manifest_sha256"] = digest(self.run_path)
        self.check_path.write_text(json.dumps(check) + "\n")
        self.rebind_outer_hashes()

    @contextlib.contextmanager
    def isolated_environment(self):
        with mock.patch.dict(os.environ, {"DOCKER_HOST": self.docker_host}, clear=False):
            os.environ.pop("DOCKER_CONTEXT", None)
            os.environ.pop("DOCKER_TLS_VERIFY", None)
            yield

    def run_smoke(self, docker, *, digest_value=None, output=None):
        clock = FakeClock()
        with self.isolated_environment():
            return smoke.run_smoke(
                self.release, output or self.output,
                expected_sha256sums_sha256=(
                    self.expected_digest if digest_value is None else digest_value
                ),
                expected_docker_host=self.docker_host,
                execute=docker, sleep=clock.sleep,
                monotonic_ns=clock.monotonic_ns,
            )

    def validate(self, path, *, release_root=None, require_read_only=False):
        with self.isolated_environment():
            return smoke.validate_report_file(
                path, release_root=release_root or self.release,
                expected_sha256sums_sha256=self.expected_digest,
                expected_docker_host=self.docker_host,
                require_read_only=require_read_only,
            )

    def assert_no_owned_residue(self, docker):
        self.assertFalse(docker.present)
        self.assertTrue(docker.removed)
        self.assertFalse(docker.foreign_remove_attempted)

    def test_full_mocked_smoke_is_hash_bound_and_cleans_container(self):
        docker = FakeDocker(self.candidate)
        report = self.run_smoke(docker)
        self.assertTrue(report["pass"], report["errors"])
        self.assertEqual(
            report["release"]["check_manifest_sha256"],
            digest(self.check_path),
        )
        check = json.loads(self.check_path.read_text())
        self.assertEqual(
            report["release"]["buildx_state_verification_sha256"],
            digest(smoke.canonical(check["buildx_state_verification"])),
        )
        self.assertEqual(
            report["release"]["buildx_inspect_sha256"],
            digest(self.release / "evidence" / "reports" / "buildx-inspect.json"),
        )
        self.assertEqual(report["container"]["final_state"]["exit_code"], 15)
        self.assertTrue(docker.logs_called_after_stop)
        self.assertEqual(docker.loaded_bytes, self.image_bytes)
        self.assert_no_owned_residue(docker)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o444)
        self.assertTrue(self.validate(self.output, require_read_only=True)["pass"])

    def test_buildx_evidence_is_portable_across_verifier_uid(self):
        run = json.loads(self.run_path.read_text())
        state = run["commands"][0]["buildx_state"]
        producer_uid = os.geteuid() + 12345
        state["parent"]["uid"] = producer_uid
        state["directory"]["uid"] = producer_uid
        for node in state["initial_inventory"]["entries"].values():
            node["uid"] = producer_uid
        for node in state["final_inventory"]["entries"].values():
            node["uid"] = producer_uid
        state["initial_inventory"]["sha256"] = digest(
            finalizer.canonical(state["initial_inventory"]["entries"]).encode()
        )
        state["final_inventory"]["sha256"] = digest(
            finalizer.canonical(state["final_inventory"]["entries"]).encode()
        )
        self.run_path.write_text(json.dumps(run) + "\n")

        check = json.loads(self.check_path.read_text())
        check["run_manifest_sha256"] = digest(self.run_path)
        verification = check["buildx_state_verification"]
        verification["run_state_sha256"] = digest(
            finalizer.canonical(state).encode()
        )
        verification["directory"] = copy.deepcopy(state["directory"])
        verification["inventory"] = copy.deepcopy(state["final_inventory"])
        self.check_path.write_text(json.dumps(check) + "\n")
        self.rebind_outer_hashes()

        docker = FakeDocker(self.candidate)
        report = self.run_smoke(docker)
        self.assertTrue(report["pass"], report["errors"])
        self.assertNotEqual(producer_uid, os.geteuid())

    def test_missing_buildx_check_is_rejected_after_outer_hash_rebind(self):
        previous_digest = self.expected_digest
        check = json.loads(self.check_path.read_text())
        check.pop("buildx_state_verification")
        self.check_path.write_text(json.dumps(check) + "\n")
        self.rebind_outer_hashes()
        self.assertNotEqual(self.expected_digest, previous_digest)
        checksums, checksum_record = smoke.parse_checksums(self.release)
        self.assertEqual(checksum_record["sha256"], self.expected_digest)
        self.assertEqual(
            checksums["manifests/production-release-check.json"],
            digest(self.check_path),
        )

        docker = FakeDocker(self.candidate)
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assertTrue(any(
            "check manifest fields differ" in error
            for error in report["errors"]
        ))
        self.assertEqual(docker.commands, [])

    def test_buildx_tamper_is_rejected_after_outer_hash_rebind(self):
        original = json.loads(self.check_path.read_text())
        cases = (
            (
                "run-state-hash", "independent Buildx state verification differs",
                lambda check: check["buildx_state_verification"].__setitem__(
                    "run_state_sha256", "0" * 64,
                ),
            ),
            (
                "observation-window", "outside the check window",
                lambda check: check["buildx_state_verification"].__setitem__(
                    "observed_at", "2026-10-10T00:00:14Z",
                ),
            ),
        )
        for label, message, mutate in cases:
            with self.subTest(label=label):
                check = copy.deepcopy(original)
                mutate(check)
                self.check_path.write_text(json.dumps(check) + "\n")
                previous_digest = self.expected_digest
                self.rebind_outer_hashes()
                self.assertNotEqual(self.expected_digest, previous_digest)
                checksums, checksum_record = smoke.parse_checksums(self.release)
                self.assertEqual(checksum_record["sha256"], self.expected_digest)
                self.assertEqual(
                    checksums["manifests/production-release-check.json"],
                    digest(self.check_path),
                )

                docker = FakeDocker(self.candidate)
                output = self.root / f"offline-{label}.json"
                report = self.run_smoke(docker, output=output)
                self.assertFalse(report["pass"])
                self.assertTrue(any(message in error for error in report["errors"]))
                self.assertEqual(docker.commands, [])

    def test_buildx_inspect_delete_or_tamper_is_rejected_after_outer_rebind(self):
        cases = (
            ("deleted", True, None, "cannot open archived Buildx inspection"),
            (
                "tampered", False,
                lambda value: value["plugin"].update({
                    "version_stderr": "forged\n",
                    "version_stderr_sha256": digest(b"forged\n"),
                }),
                "plugin differs from the host runtime",
            ),
        )
        for index, (label, remove, mutate, message) in enumerate(cases):
            with self.subTest(label=label):
                if index:
                    shutil.rmtree(self.release)
                    self.release.mkdir()
                    self.build_release()
                self.rewrite_buildx_inspect_and_rebind(
                    mutate, remove=remove,
                )
                docker = FakeDocker(self.candidate)
                report = self.run_smoke(
                    docker, output=self.root / f"inspect-{label}.json",
                )
                self.assertFalse(report["pass"])
                self.assertTrue(any(message in error for error in report["errors"]))
                self.assertEqual(docker.commands, [])

    def test_buildx_inspect_archive_paths_are_exact_after_outer_rebind(self):
        cases = (
            ("source", "source_path", "reports/rebound-buildx-inspect.json"),
            ("archive", "archive_path", "evidence/reports/rebound-buildx-inspect.json"),
        )
        for index, (label, field, replacement) in enumerate(cases):
            with self.subTest(label=label):
                if index:
                    shutil.rmtree(self.release)
                    self.release.mkdir()
                    self.build_release()
                manifest = json.loads(self.archive_manifest_path.read_text())
                row = next(
                    value for value in manifest["evidence"]
                    if value.get("source_path") == "reports/buildx-inspect.json"
                )
                row[field] = replacement
                self.archive_manifest_path.write_text(json.dumps(manifest) + "\n")
                self.rebind_outer_hashes()

                docker = FakeDocker(self.candidate)
                report = self.run_smoke(
                    docker, output=self.root / f"inspect-path-{label}.json",
                )
                self.assertFalse(report["pass"])
                self.assertTrue(any(
                    "archived Buildx inspection binding differs" in error
                    for error in report["errors"]
                ))
                self.assertEqual(docker.commands, [])

    def test_core_buildx_parent_and_environment_are_exactly_bound(self):
        cases = (
            (
                "cwd", "state parent is not bound",
                lambda run: run["commands"][0].__setitem__(
                    "cwd", "/srv/rebound-workspace",
                ),
            ),
            (
                "environment", "environment binding differs",
                lambda run: run["commands"][0]["environment_overrides"].update({
                    "BUILDX_BUILDER": "rebound",
                }),
            ),
        )
        for index, (label, message, mutate) in enumerate(cases):
            with self.subTest(label=label):
                if index:
                    shutil.rmtree(self.release)
                    self.release.mkdir()
                    self.build_release()
                self.rewrite_run_and_rebind(mutate)
                docker = FakeDocker(self.candidate)
                report = self.run_smoke(
                    docker, output=self.root / f"core-binding-{label}.json",
                )
                self.assertFalse(report["pass"])
                self.assertTrue(any(message in error for error in report["errors"]))
                self.assertEqual(docker.commands, [])

    def test_rebound_inner_release_contract_attacks_are_rejected(self):
        def tamper_environment(run, _check):
            record = run["commands"][0]["environment"]
            record["effective"]["PATH"] = "/attacker/bin"
            record["effective_sha256"] = smoke.release_host_runtime.digest_json(
                record["effective"]
            )

        def remove_check_artifact(_run, check):
            check["artifacts"]["core"] = []

        def tamper_host_runtime(run, check):
            for manifest in (run, check):
                manifest["host_runtime"]["docker"]["buildx_plugin"]["target"][
                    "sha256"
                ] = "8" * 64

        cases = (
            ("environment", tamper_environment, "core command environment differs"),
            (
                "check-artifact", remove_check_artifact,
                "independent check differs from the bound run: artifacts",
            ),
            ("host-runtime", tamper_host_runtime, "host runtime contract hash differs"),
        )
        for index, (label, mutate, message) in enumerate(cases):
            with self.subTest(label=label):
                if index:
                    shutil.rmtree(self.release)
                    self.release.mkdir()
                    self.build_release()
                previous_digest = self.expected_digest
                self.rewrite_run_check_and_rebind(mutate)
                self.assertNotEqual(previous_digest, self.expected_digest)
                docker = FakeDocker(self.candidate)
                report = self.run_smoke(
                    docker, output=self.root / f"inner-contract-{label}.json",
                )
                self.assertFalse(report["pass"])
                self.assertTrue(any(message in error for error in report["errors"]))
                self.assertEqual(docker.commands, [])

    def test_transient_malformed_readiness_evidence_round_trips(self):
        docker = FakeDocker(self.candidate, health_invalid_once=True)
        report = self.run_smoke(docker)
        self.assertTrue(report["pass"], report["errors"])
        self.assertEqual(len(report["container"]["readiness"]), 2)
        self.assertIn("parse_error", report["container"]["readiness"][0])
        self.assertTrue(self.validate(self.output)["pass"])

    def test_independent_digest_mismatch_never_calls_docker(self):
        docker = FakeDocker(self.candidate)
        report = self.run_smoke(docker, digest_value="0" * 64)
        self.assertFalse(report["pass"])
        self.assertTrue(any("independently supplied" in item for item in report["errors"]))
        self.assertEqual(docker.commands, [])

    def test_checksum_tamper_fails_before_docker(self):
        source = self.release / "source" / "source.tar"
        source.write_bytes(source.read_bytes() + b"tamper")
        docker = FakeDocker(self.candidate)
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assertTrue(any("release checksum differs" in item for item in report["errors"]))
        self.assertEqual(docker.commands, [])

    def test_unlisted_archive_file_is_rejected(self):
        (self.release / "unexpected").write_text("not checksummed")
        with self.assertRaisesRegex(smoke.SmokeError, "file inventory differs"):
            smoke.parse_checksums(self.release)

    def test_output_inside_release_is_rejected(self):
        with self.assertRaisesRegex(smoke.SmokeError, "must be outside"):
            smoke.run_smoke(
                self.release, self.release / "late.json",
                expected_sha256sums_sha256=self.expected_digest,
                expected_docker_host=self.docker_host,
                execute=FakeDocker(self.candidate),
            )

    def test_dirty_daemon_is_fail_closed(self):
        for option, message in (
            ({"dirty_container": True}, "already has containers"),
            ({"dirty_image": True}, "already has images"),
        ):
            with self.subTest(message=message):
                output = self.root / ("dirty-" + message.rsplit(" ", 1)[-1] + ".json")
                docker = FakeDocker(self.candidate, **option)
                report = self.run_smoke(docker, output=output)
                self.assertFalse(report["pass"])
                self.assertTrue(any(message in item for item in report["errors"]))
                self.assertFalse(docker.image_loaded)

    def test_late_creation_is_found_and_removed(self):
        docker = FakeDocker(self.candidate, run_timeout=True, late_create_after=3)
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assert_no_owned_residue(docker)
        self.assertEqual(report["container"]["cleanup"]["removed_ids"], [docker.container_id])

    def test_oom_137_fails_and_is_removed(self):
        docker = FakeDocker(self.candidate, oom_after_hello=True)
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assert_no_owned_residue(docker)
        self.assertEqual(report["container"]["final_state"]["exit_code"], 137)
        self.assertTrue(report["container"]["final_state"]["oom_killed"])

    def test_stop_timeout_recovers_with_force_remove(self):
        docker = FakeDocker(self.candidate, stop_timeout=True)
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assert_no_owned_residue(docker)
        self.assertTrue(any("stop:" in item for item in report["errors"]))

    def test_stop_exception_still_force_removes(self):
        docker = FakeDocker(self.candidate, stop_exception=True)
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assert_no_owned_residue(docker)
        self.assertTrue(any("transport failure" in item for item in report["errors"]))

    def test_foreign_same_name_is_never_deleted(self):
        docker = FakeDocker(self.candidate, run_timeout=True, foreign_after_timeout=True)
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assertTrue(docker.present)
        self.assertFalse(docker.removed)
        self.assertFalse(docker.foreign_remove_attempted)
        self.assertTrue(any("refusing to delete unowned" in item for item in report["errors"]))

    def test_post_stop_panic_is_detected(self):
        docker = FakeDocker(self.candidate, log_stdout="panic: after stop\n")
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assert_no_owned_residue(docker)
        self.assertTrue(docker.logs_called_after_stop)
        self.assertTrue(report["container"]["logs"]["unexpected_lines"])

    def test_cross_stream_panic_is_detected(self):
        docker = FakeDocker(self.candidate, log_stdout="pan", log_stderr="ic: split\n")
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assert_no_owned_residue(docker)
        self.assertTrue(any(
            item.startswith("stdout+stderr:")
            for item in report["container"]["logs"]["unexpected_lines"]
        ))

    def test_daemon_switch_fails_closed(self):
        docker = FakeDocker(self.candidate, daemon_switch=True)
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assert_no_owned_residue(docker)
        self.assertTrue(any("identity or context changed" in item for item in report["errors"]))

    def test_signal_interrupts_work_then_cleans_and_restores_handler(self):
        docker = FakeDocker(self.candidate, signal_on_hello=True)
        previous = signal.getsignal(signal.SIGTERM)
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assertEqual(report["signals"], ["SIGTERM"])
        self.assert_no_owned_residue(docker)
        self.assertIs(signal.getsignal(signal.SIGTERM), previous)

    def test_all_terminal_signals_publish_failure_and_remove_container(self):
        for signum in smoke.HANDLED_SIGNALS:
            with self.subTest(signal=signal.Signals(signum).name):
                output = self.root / f"offline-{signal.Signals(signum).name}.json"
                docker = FakeDocker(self.candidate, signal_on_hello=signum)
                report = self.run_smoke(docker, output=output)
                self.assertFalse(report["pass"])
                self.assertEqual(
                    report["signals"], [signal.Signals(signum).name],
                )
                self.assertTrue(output.is_file())
                self.assert_no_owned_residue(docker)
                self.assertFalse(self.validate(output)["pass"])

    def test_run_command_kills_descendants_for_all_terminal_signals(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake_docker = root / "docker"
            fake_docker.write_text(
                "#!/usr/bin/python3\n"
                "import os, pathlib, subprocess, sys, time\n"
                "child = subprocess.Popen(['/bin/sleep', '300'])\n"
                "pathlib.Path(sys.argv[-2]).write_text(str(child.pid))\n"
                "pathlib.Path(sys.argv[-1]).write_text(str(os.getpid()))\n"
                "while True: time.sleep(1)\n"
            )
            fake_docker.chmod(0o755)
            for signum in smoke.HANDLED_SIGNALS:
                with self.subTest(signal=signal.Signals(signum).name):
                    child_path = root / f"child-{signum}"
                    parent_path = root / f"parent-{signum}"
                    old_handler = signal.getsignal(signum)

                    def interrupted(received, _frame):
                        raise smoke.SmokeInterrupted(
                            f"received {signal.Signals(received).name}"
                        )

                    signal.signal(signum, interrupted)

                    def send_signal():
                        deadline = time.monotonic() + 5
                        while not parent_path.exists() and time.monotonic() < deadline:
                            time.sleep(0.01)
                        os.kill(os.getpid(), signum)

                    sender = threading.Thread(target=send_signal)
                    sender.start()
                    try:
                        with mock.patch.object(smoke, "DOCKER_CLI", str(fake_docker)):
                            with self.assertRaises(smoke.SmokeInterrupted):
                                smoke.run_command([
                                    str(fake_docker), "--host", self.docker_host,
                                    "--config", smoke.DOCKER_CONFIG,
                                    "wait", str(child_path), str(parent_path),
                                ], 30)
                    finally:
                        signal.signal(signum, old_handler)
                        sender.join(timeout=5)
                    self.assertFalse(sender.is_alive())
                    pids = [
                        int(path.read_text())
                        for path in (parent_path, child_path) if path.exists()
                    ]
                    deadline = time.monotonic() + 3
                    while pids and time.monotonic() < deadline:
                        live = []
                        for pid in pids:
                            try:
                                os.kill(pid, 0)
                            except ProcessLookupError:
                                continue
                            live.append(pid)
                        pids = live
                        if pids:
                            time.sleep(0.02)
                    self.assertEqual(
                        pids, [], "offline Docker child survived signal",
                    )

    def test_strict_load_stdout_rejects_extra_output(self):
        docker = FakeDocker(
            self.candidate,
            load_stdout=f"Loaded image ID: {self.candidate}\nextra\n",
        )
        report = self.run_smoke(docker)
        self.assertFalse(report["pass"])
        self.assertTrue(any("load stdout differs" in item for item in report["errors"]))

    def test_validator_rejects_command_stream_mutation(self):
        report = self.run_smoke(FakeDocker(self.candidate))
        self.assertTrue(report["pass"], report["errors"])
        mutated = json.loads(self.output.read_text())
        mutated["image_load"]["command"]["stdout"]["text"] += "tamper"
        path = self.root / "mutated.json"
        path.write_text(json.dumps(mutated) + "\n")
        with self.assertRaisesRegex(smoke.SmokeError, "byte evidence|stream hash"):
            self.validate(path)
        command_hash = json.loads(self.output.read_text())
        command_hash["image_load"]["command"]["combined_nul_sha256"] = "0" * 64
        hash_path = self.root / "command-hash.json"
        hash_path.write_text(json.dumps(command_hash) + "\n")
        with self.assertRaisesRegex(smoke.SmokeError, "combined stream hash"):
            self.validate(hash_path)

    def test_validator_rejects_bool_as_int(self):
        report = self.run_smoke(FakeDocker(self.candidate))
        self.assertTrue(report["pass"], report["errors"])
        mutated = json.loads(self.output.read_text())
        mutated["checks"]["archive_unchanged"] = 1
        path = self.root / "bool-int.json"
        path.write_text(json.dumps(mutated) + "\n")
        with self.assertRaisesRegex(smoke.SmokeError, "checks differ"):
            self.validate(path)

    def test_validator_rejects_semantic_evidence_mutations(self):
        report = self.run_smoke(FakeDocker(self.candidate))
        self.assertTrue(report["pass"], report["errors"])
        original = json.loads(self.output.read_text())
        mutations = {
            "daemon-identity": lambda value: value["daemon"]["before"][
                "identity"
            ].__setitem__("id", "forged-daemon"),
            "inventory-projection": lambda value: value["daemon"][
                "initial_inventory"
            ]["image_ids"].append(self.candidate),
            "launch-network": lambda value: value["container"]["launch"][
                "argv"
            ].__setitem__(value["container"]["launch"]["argv"].index("none"), "bridge"),
            "cleanup-quiet-bool": lambda value: value["container"]["cleanup"].__setitem__(
                "quiet_observations", True,
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                value = json.loads(json.dumps(original))
                mutate(value)
                path = self.root / f"semantic-{name}.json"
                path.write_text(json.dumps(value) + "\n")
                with self.assertRaises(smoke.SmokeError):
                    self.validate(path)

    def test_cross_host_root_and_workspace_drift_validate_exact_bytes(self):
        report = self.run_smoke(FakeDocker(self.candidate))
        self.assertTrue(report["pass"], report["errors"])
        copied_release = self.root / "remote-finalized-release"
        shutil.copytree(self.release, copied_release)
        copied_report = self.root / "returned-report.json"
        copied_report.write_bytes(self.output.read_bytes())
        copied_report.chmod(0o600)
        drift_script = self.root / "new-workspace-verifier.py"
        drift_script.write_text("# different workspace revision\n")
        with mock.patch.object(smoke, "__file__", str(drift_script)):
            value = self.validate(copied_report, release_root=copied_release)
        self.assertTrue(value["pass"])
        self.assertNotEqual(value["release"]["root"], str(copied_release))

    def test_atomic_no_replace_preserves_racing_writer(self):
        destination = self.root / "race.json"
        called = False

        def race():
            nonlocal called
            if not called:
                destination.write_bytes(b"foreign\n")
                called = True

        with self.assertRaisesRegex(smoke.SmokeError, "appeared during write"):
            smoke.write_report(destination, {"value": 1}, before_publish=race)
        self.assertEqual(destination.read_bytes(), b"foreign\n")
        residues = list(self.root.glob(".race.json.*.tmp"))
        self.assertEqual(len(residues), 1)
        self.assertEqual(
            json.loads(residues[0].read_text()), {"value": 1},
        )

    def test_post_publish_validation_failure_preserves_report(self):
        docker = FakeDocker(self.candidate)
        with mock.patch.object(
            smoke, "validate_report_file",
            side_effect=smoke.SmokeError("simulated persisted validation failure"),
        ), self.assertRaisesRegex(smoke.SmokeError, "simulated persisted"):
            self.run_smoke(docker)
        self.assertTrue(self.output.is_file())
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o444)
        self.assert_no_owned_residue(docker)

    def test_report_parent_swap_fails_closed_and_retains_staging(self):
        parent = self.root / "report-parent"
        parent.mkdir()
        displaced = self.root / "report-parent-displaced"
        destination = parent / "result.json"
        swapped = False

        def race():
            nonlocal swapped
            if not swapped:
                parent.rename(displaced)
                parent.mkdir()
                (parent / "foreign.txt").write_text("foreign\n")
                swapped = True

        with self.assertRaisesRegex(smoke.SmokeError, "parent identity changed"):
            smoke.write_report(destination, {"value": 1}, before_publish=race)
        self.assertEqual((parent / "foreign.txt").read_text(), "foreign\n")
        residues = list(displaced.glob(".result.json.*.tmp"))
        self.assertEqual(len(residues), 1)
        self.assertEqual(json.loads(residues[0].read_text()), {"value": 1})

    def test_report_post_publish_replacement_is_not_removed(self):
        destination = self.root / "post-replace.json"
        preserved = self.root / "owned-report-preserved.json"
        original = smoke._renameat2_noreplace

        def replace_after_publish(
            source_directory, source, target_directory, target,
        ):
            original(source_directory, source, target_directory, target)
            os.rename(
                target, preserved.name,
                src_dir_fd=target_directory, dst_dir_fd=target_directory,
            )
            replacement = Path(f"/proc/self/fd/{target_directory}") / target
            replacement.write_text("foreign replacement\n")

        with mock.patch.object(
            smoke, "_renameat2_noreplace", side_effect=replace_after_publish,
        ), self.assertRaisesRegex(smoke.SmokeError, "published report"):
            smoke.write_report(destination, {"value": 1})
        self.assertEqual(destination.read_text(), "foreign replacement\n")
        self.assertEqual(json.loads(preserved.read_text()), {"value": 1})

    def test_bool_exit_code_and_absence_are_rejected(self):
        value = {
            "Id": "b" * 64, "RestartCount": 0,
            "State": {
                "Running": False, "Paused": False, "Restarting": False,
                "OOMKilled": False, "Dead": False, "Pid": 0,
                "ExitCode": False, "Error": "",
                "StartedAt": "2026-10-10T00:00:00Z",
                "FinishedAt": "2026-10-10T00:00:01Z",
            },
        }
        with self.assertRaisesRegex(smoke.SmokeError, "final state"):
            smoke.final_state(value, "b" * 64)
        row = FakeDocker.row(
            ["docker", "container", "inspect", "gone"], "[]\n",
            "Error response from daemon: No such container: gone\n", code=False,
        )
        with self.assertRaisesRegex(smoke.SmokeError, "exit code type differs"):
            smoke.exact_absence(row, "gone", "test")

    def test_fixture_cleanup_uses_exact_lstat_absence(self):
        report = self.run_smoke(FakeDocker(self.candidate))
        self.assertTrue(report["pass"], report["errors"])
        fixture_parent = Path(report["fixture"]["mount_source"]).parent
        with self.assertRaises(FileNotFoundError):
            os.stat(fixture_parent, follow_symlinks=False)
        broken = self.root / "broken"
        broken.symlink_to(self.root / "missing")
        with self.assertRaisesRegex(smoke.SmokeError, "remains"):
            smoke.require_path_absent(broken, "broken fixture")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Credential-free contract tests for production_release_gate.py."""

import copy
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import production_release_gate as gate


CANDIDATE = "sha256:" + "a" * 64
AFTER = datetime(2026, 1, 1, tzinfo=timezone.utc)


def structured_source(files=None):
    if files is None:
        files = {"source": "1" * 64}
    inventory = {".": {"kind": "directory", "mode": 0o755}}
    for name, value in files.items():
        parent = Path(name).parent
        while parent != Path("."):
            inventory.setdefault(
                parent.as_posix(), {"kind": "directory", "mode": 0o755},
            )
            parent = parent.parent
        inventory[name] = {
            "kind": "regular", "mode": 0o644, "sha256": value,
        }
    return inventory


class ProductionReleaseGateTests(unittest.TestCase):
    def setUp(self):
        previous_umask = os.umask(0o022)
        self.addCleanup(os.umask, previous_umask)

    @staticmethod
    def buildx_state_fixture(root, run_id):
        path = gate.release_host_runtime.buildx_config_path(root, run_id)
        entries = {
            ".lock": {
                "kind": "regular", "uid": os.geteuid(), "gid": os.getegid(),
                "mode": "0600", "device": 1, "inode": 3,
                "size_bytes": 0, "sha256": hashlib.sha256(b"").hexdigest(),
            },
            "activity": {
                "kind": "directory", "uid": os.geteuid(), "gid": os.getegid(),
                "mode": "0700", "device": 1, "inode": 4,
            },
            "activity/default": {
                "kind": "regular", "uid": os.geteuid(), "gid": os.getegid(),
                "mode": "0600", "device": 1, "inode": 5,
                "size_bytes": 20,
                "sha256": hashlib.sha256(b"2026-01-01T00:00:00Z").hexdigest(),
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
            "schema": gate.BUILDX_INVENTORY_SCHEMA,
            "entry_count": 0, "total_file_bytes": 0, "entries": {},
            "sha256": gate.snapshot_digest({}),
        }
        final = {
            "schema": gate.BUILDX_INVENTORY_SCHEMA,
            "entry_count": len(entries), "total_file_bytes": 20,
            "entries": entries, "sha256": gate.snapshot_digest(entries),
        }
        return {
            "schema": gate.BUILDX_STATE_SCHEMA, "run_id": run_id,
            "name": path.name, "path": str(path), "builder": "default",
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
            "initial_inventory": empty, "final_inventory": final,
            "limits": {
                "max_entries": gate.BUILDX_MAX_ENTRIES,
                "max_file_bytes": gate.BUILDX_MAX_FILE_BYTES,
            },
            "disposition": "preserved_for_independent_verification",
        }

    @staticmethod
    def buildx_check_fixture(state, observed_at="2026-10-09T01:19:00Z"):
        return {
            "schema": gate.BUILDX_CHECK_SCHEMA,
            "status": "passed",
            "run_id": state["run_id"],
            "path": state["path"],
            "observed_at": observed_at,
            "run_state_sha256": gate.snapshot_digest(state),
            "directory": copy.deepcopy(state["directory"]),
            "inventory": copy.deepcopy(state["final_inventory"]),
        }

    @staticmethod
    def capacity_service_state(service, running):
        return {
            "id": hashlib.sha256((service + ":container").encode()).hexdigest(),
            "name": gate.CAPACITY_PREP_SERVICES[service],
            "image_id": "sha256:" + hashlib.sha256(
                (service + ":image").encode(),
            ).hexdigest(),
            "running": running,
            "status": "running" if running else "exited",
            "restart_count": 0,
            "compose_project": "go-edge-parity",
            "compose_service": service,
        }

    @staticmethod
    def memory_lifecycle_fixture(baseline, container, observed_at, elapsed):
        parent_final = copy.deepcopy(baseline["parent_events_baseline"])
        parent_final["observed_at"] = observed_at
        absence_at = gate.parse_time(observed_at, "closure observed") - timedelta(
            milliseconds=2,
        )
        parent_final_at = gate.parse_time(observed_at, "closure observed") - timedelta(
            milliseconds=1,
        )
        parent_final["observed_at"] = parent_final_at.isoformat().replace(
            "+00:00", "Z",
        )
        child_path = baseline["cgroup"]["path_relative"]
        value = {
            "generation": container["generation"],
            "container": container["name"],
            "container_id": baseline["container_id"],
            "init_pid": baseline["init_pid"],
            "parent_events_baseline": copy.deepcopy(
                baseline["parent_events_baseline"],
            ),
            "child_cgroup_absence": {
                "path_relative": child_path,
                "path_sha256": hashlib.sha256(child_path.encode()).hexdigest(),
                "absent": True,
                "observed_at": absence_at.isoformat().replace("+00:00", "Z"),
            },
            "parent_events_final": parent_final,
            "event_deltas": {
                field: 0 for field in gate.SOAK_CGROUP_EVENT_FIELDS
            },
            "checks": {}, "pass": False,
            "observed_at": observed_at,
            "observed_elapsed_seconds": elapsed,
        }
        value["checks"] = gate._memory_lifecycle_expected_checks(
            value, baseline, container,
        )
        value["pass"] = all(value["checks"].values())
        return value

    @staticmethod
    def support_environment():
        image_id = "sha256:" + "b" * 64
        image_ref = "quay.io/minio/minio:release@sha256:" + "c" * 64
        repo_digest = "quay.io/minio/minio@sha256:" + "c" * 64
        support = {
            "container": {
                "requested_ref": "s3-ref", "id": "d" * 64,
                "name": "s3-service", "running": True,
                "started_at": "2025-12-31T23:00:00.123456789Z",
                "restart_count": 0,
            },
            "image": {
                # Formal Compose is launched with the immutable image ID;
                # image_ref is retained in core_s3 as registry provenance.
                "configured_ref": image_id, "id": image_id,
                "repo_digests": [repo_digest],
            },
            "network": {
                "requested_ref": "network-ref", "id": "e" * 64,
                "name": "soak-network", "network_mode": "soak-network",
                "attached": True,
                "endpoint_id": "f" * 64,
            },
            "launch_contract": {
                "init": {"expected": True, "actual": True, "consistent": True},
                "command": {
                    "expected": copy.deepcopy(gate.MINIO_SUPPORT_COMMAND),
                    "actual": copy.deepcopy(gate.MINIO_SUPPORT_COMMAND),
                    "consistent": True,
                },
                "limits": {
                    "expected": copy.deepcopy(gate.MINIO_SUPPORT_LIMITS),
                    "actual": copy.deepcopy(gate.MINIO_SUPPORT_LIMITS),
                    "consistent": True,
                },
                "entrypoint": {
                    "expected": ["/usr/bin/docker-entrypoint.sh"],
                    "actual": ["/usr/bin/docker-entrypoint.sh"],
                    "consistent": True,
                },
                "working_dir": {
                    "expected": "/", "actual": "/", "consistent": True,
                },
                "user": {"expected": "", "actual": "", "consistent": True},
                "environment_sha256": {
                    "expected": copy.deepcopy(gate.MINIO_SUPPORT_CREDENTIAL_HASHES),
                    "actual": copy.deepcopy(gate.MINIO_SUPPORT_CREDENTIAL_HASHES),
                    "consistent": True,
                },
                "complete_environment_sha256": {
                    "canonicalization": gate.MINIO_ENVIRONMENT_CANONICALIZATION,
                    "expected": "1" * 64, "actual": "1" * 64,
                    "image_default_count": 8,
                    "expected_count": 10, "actual_count": 10,
                    "override_names": ["MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD"],
                    "consistent": True,
                },
                "port_binding": {
                    "container_port": "9000/tcp", "host_ip": "127.0.0.1",
                    "host_port": "19000", "loopback_only": True,
                },
                "consistent": True,
            },
        }
        environment = {
            "platform": "Linux-test", "cpu_count": 8, "docker_server": "28.0.0",
            "network": "network-ref", "s3_bucket": "edge-soak-test",
            "s3_container": "s3-ref", "support_container": copy.deepcopy(support),
            "support_container_final": copy.deepcopy(support),
        }
        core_s3 = {
            "ref": image_ref, "id": image_id, "repo_digests": [repo_digest],
            "size_bytes": 123,
        }
        return environment, core_s3, support

    @staticmethod
    def final_absence_probe(
        bucket, environment, signed_at="2026-01-03T00:20:00.500000Z",
    ):
        request_id = "request-" + hashlib.sha256(
            signed_at.encode(),
        ).hexdigest()[:12]
        body = (
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            "<Error><Code>NoSuchBucket</Code>"
            "<Message>The specified bucket does not exist</Message>"
            f"<BucketName>{bucket}</BucketName><Resource>/{bucket}</Resource>"
            f"<RequestId>{request_id}</RequestId>"
            "<HostId>host-456</HostId></Error>"
        )
        credential_hashes = environment["support_container"]["launch_contract"][
            "environment_sha256"
        ]["expected"]
        return {
            "operation": "ListObjectsV2",
            "endpoint": {
                "scheme": "http", "host": "127.0.0.1",
                "port": int(environment["support_container"]["launch_contract"][
                    "port_binding"
                ]["host_port"]),
                "loopback_only": True,
            },
            "request": {
                "method": "GET", "bucket": bucket, "region": "us-east-1",
                "service": "s3", "canonical_uri": "/" + bucket,
                "canonical_query": "list-type=2&max-keys=1",
                "signature_algorithm": "AWS4-HMAC-SHA256",
                "x_amz_date": gate.parse_time(
                    signed_at, "test signed_at",
                ).strftime("%Y%m%dT%H%M%SZ"),
                "signed_at": signed_at,
                "credential_sha256": {
                    "access_key": credential_hashes["MINIO_ROOT_USER"],
                    "secret_key": credential_hashes["MINIO_ROOT_PASSWORD"],
                },
            },
            "response": {
                "http_status": 404, "body": body,
                "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
                "body_bytes": len(body.encode()),
            },
            "classification": {
                "code": "NoSuchBucket", "bucket_name": bucket,
                "resource": "/" + bucket, "request_id": request_id,
                "host_id": "host-456", "conclusive": True,
            },
            "explicit_no_such_bucket": True,
            "bucket_absent": True,
        }

    @staticmethod
    def run_args(reports):
        return SimpleNamespace(
            command="run",
            aws_region="us-east-1",
            aws_profile="default",
            expected_account_id="123456789012",
            expected_principal_regex=None,
            expected_principal_prefix=(
                "arn:aws:sts::123456789012:assumed-role/release/"
            ),
            core_report=str(reports / "verification.json"),
            isolation_report=str(reports / "isolation.json"),
            isolation_environment_report=str(reports / "isolation-environment.json"),
            aws_report=str(reports / "aws.json"),
            soak_report=str(reports / "soak.json"),
            output=str(reports / "production.json"),
            check_output=str(reports / "production-check.json"),
            soak_network="test",
            soak_s3_container="s3",
            soak_s3_bucket=None,
        )

    def test_lifecycle_lock_reuses_stale_regular_file_and_records_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            lock_path = reports / gate.LIFECYCLE_LOCK_NAME
            lock_path.write_text("stale owner record\n")
            inode = lock_path.stat().st_ino
            with mock.patch.object(gate, "REPORTS", reports):
                descriptor = gate.acquire_lifecycle_lock("run", "test-run-one")
                try:
                    record = json.loads(lock_path.read_text())
                    self.assertEqual(record, {
                        "schema": gate.LIFECYCLE_LOCK_SCHEMA,
                        "mode": "run",
                        "run_id": "test-run-one",
                        "pid": os.getpid(),
                        "acquired_at": record["acquired_at"],
                    })
                    self.assertEqual(lock_path.stat().st_ino, inode)
                finally:
                    gate.release_lifecycle_lock(descriptor)

                descriptor = gate.acquire_lifecycle_lock("run", "test-run-two")
                gate.release_lifecycle_lock(descriptor)
            self.assertEqual(json.loads(lock_path.read_text())["run_id"], "test-run-two")

    def test_buildx_state_is_unique_empty_inode_bound_and_audited(self):
        run_id = "20260101T000000Z-012345abcdef"
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            with mock.patch.object(gate, "REPORTS", reports), mock.patch.object(
                gate, "ROOT", reports.parent,
            ):
                lock = gate.acquire_lifecycle_lock("run", run_id)
                state = None
                try:
                    state = gate.create_buildx_state(lock, run_id)
                    self.assertEqual(state.path.parent, reports)
                    self.assertEqual(state.path.stat().st_mode & 0o7777, 0o700)
                    self.assertEqual(list(state.path.iterdir()), [])
                    (state.path / ".lock").write_bytes(b"")
                    (state.path / "activity").mkdir(mode=0o700)
                    (state.path / "activity/default").write_bytes(
                        b"2026-01-01T00:00:00Z"
                    )
                    (state.path / "defaults").mkdir(mode=0o700)
                    (state.path / "instances").mkdir(mode=0o700)
                    record = gate.finish_buildx_state(state, lock)
                    gate.validate_buildx_state_record(
                        record, run_id, reports.parent,
                    )
                    observation = gate.verify_preserved_buildx_state(
                        lock, record, run_id,
                    )
                    gate.validate_buildx_check_record(
                        observation, record, run_id, reports.parent,
                    )
                    self.assertEqual(record["final_inventory"]["entry_count"], 5)
                    self.assertTrue(state.path.exists())
                finally:
                    gate.close_buildx_state(state)
                    gate.release_lifecycle_lock(lock)

    def test_independent_buildx_check_rejects_delete_replace_and_content_drift(self):
        run_id = "20260101T000000Z-012345abcdef"
        for mutation in ("delete", "replace", "content"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                reports = Path(directory) / "reports"
                reports.mkdir()
                with mock.patch.object(gate, "REPORTS", reports), mock.patch.object(
                    gate, "ROOT", reports.parent,
                ):
                    lock = gate.acquire_lifecycle_lock("run", run_id)
                    state = gate.create_buildx_state(lock, run_id)
                    (state.path / ".lock").write_bytes(b"")
                    (state.path / "activity").mkdir(mode=0o700)
                    (state.path / "activity/default").write_bytes(b"active")
                    (state.path / "defaults").mkdir(mode=0o700)
                    (state.path / "instances").mkdir(mode=0o700)
                    record = gate.finish_buildx_state(state, lock)
                    path = state.path
                    gate.close_buildx_state(state)
                    try:
                        if mutation == "delete":
                            shutil.rmtree(path)
                        elif mutation == "replace":
                            path.rename(path.with_name(path.name + ".old"))
                            path.mkdir(mode=0o700)
                            (path / ".lock").write_bytes(b"")
                            (path / "activity").mkdir(mode=0o700)
                            (path / "activity/default").write_bytes(b"active")
                            (path / "defaults").mkdir(mode=0o700)
                            (path / "instances").mkdir(mode=0o700)
                        else:
                            (path / "activity/default").write_bytes(b"attacker")
                        with self.assertRaisesRegex(
                            gate.GateFailure,
                            "could not be reopened|identity drifted|inventory drifted",
                        ):
                            gate.verify_preserved_buildx_state(
                                lock, record, run_id,
                            )
                    finally:
                        gate.release_lifecycle_lock(lock)

    def test_buildx_state_never_adopts_or_removes_a_preexisting_path(self):
        run_id = "20260101T000000Z-012345abcdef"
        for kind in ("file", "directory", "symlink", "fifo"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                reports = Path(directory) / "reports"
                reports.mkdir()
                path = gate.release_host_runtime.buildx_config_path(
                    reports.parent, run_id,
                )
                target = Path(directory) / "sentinel"
                target.write_text("preserve\n")
                if kind == "file":
                    path.write_text("preserve\n")
                elif kind == "directory":
                    path.mkdir(mode=0o777)
                    (path / "sentinel").write_text("preserve\n")
                elif kind == "symlink":
                    path.symlink_to(target)
                else:
                    os.mkfifo(path, mode=0o600)
                with mock.patch.object(gate, "REPORTS", reports):
                    lock = gate.acquire_lifecycle_lock("run", run_id)
                    try:
                        with self.assertRaisesRegex(
                            gate.GateFailure, "already exists",
                        ):
                            gate.create_buildx_state(lock, run_id)
                    finally:
                        gate.release_lifecycle_lock(lock)
                self.assertTrue(path.exists() or path.is_symlink())
                if kind == "directory":
                    self.assertEqual((path / "sentinel").read_text(), "preserve\n")
                elif kind == "symlink":
                    self.assertEqual(target.read_text(), "preserve\n")

    def test_buildx_state_rejects_path_replacement_and_unsafe_final_nodes(self):
        run_id = "20260101T000000Z-012345abcdef"
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            with mock.patch.object(gate, "REPORTS", reports):
                lock = gate.acquire_lifecycle_lock("run", run_id)
                state = gate.create_buildx_state(lock, run_id)
                moved = state.path.with_name(state.path.name + ".moved")
                state.path.rename(moved)
                state.path.mkdir(mode=0o700)
                (state.path / "replacement").write_text("preserve\n")
                try:
                    with self.assertRaisesRegex(
                        gate.GateFailure, "path changed|unsafe",
                    ):
                        gate.finish_buildx_state(state, lock)
                    self.assertEqual(
                        (state.path / "replacement").read_text(), "preserve\n",
                    )
                finally:
                    gate.close_buildx_state(state)
                    gate.release_lifecycle_lock(lock)

        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            with mock.patch.object(gate, "REPORTS", reports):
                lock = gate.acquire_lifecycle_lock("run", run_id)
                state = gate.create_buildx_state(lock, run_id)
                try:
                    (state.path / ".lock").write_bytes(b"")
                    (state.path / "activity").mkdir(mode=0o700)
                    (state.path / "activity/default").write_bytes(b"active")
                    (state.path / "defaults").mkdir(mode=0o700)
                    (state.path / "instances").mkdir(mode=0o700)
                    (state.path / "escape").symlink_to("/tmp")
                    with self.assertRaisesRegex(
                        gate.GateFailure, "unsafe ownership or mode|unsupported node",
                    ):
                        gate.finish_buildx_state(state, lock)
                finally:
                    gate.close_buildx_state(state)
                    gate.release_lifecycle_lock(lock)

    def test_run_step_binds_and_records_actual_buildx_state(self):
        run_id = "20260101T000000Z-012345abcdef"
        baseline = structured_source()
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            with mock.patch.object(gate, "REPORTS", reports):
                lock = gate.acquire_lifecycle_lock("run", run_id)
                state = gate.create_buildx_state(lock, run_id)
                journal = []
                code = (
                    "import os,pathlib;"
                    "p=pathlib.Path(os.environ['BUILDX_CONFIG']);"
                    "(p/'.lock').write_bytes(b'');"
                    "(p/'activity').mkdir();"
                    "(p/'activity'/'default').write_bytes(b'active');"
                    "(p/'defaults').mkdir();"
                    "(p/'instances').mkdir()"
                )
                try:
                    with mock.patch.object(
                        gate, "source_snapshot", return_value=baseline,
                    ):
                        gate.run_step(
                            "core", [sys.executable, "-c", code], journal,
                            baseline,
                            gate.release_host_runtime.core_step_overrides(
                                reports.parent, run_id,
                            ),
                            buildx_state=state, lifecycle_lock=lock,
                        )
                    self.assertEqual(len(journal), 1)
                    gate.validate_buildx_state_record(
                        journal[0]["buildx_state"], run_id, reports.parent,
                    )
                finally:
                    gate.close_buildx_state(state)
                    gate.release_lifecycle_lock(lock)

    def test_buildx_state_record_rejects_identity_inventory_and_path_tamper(self):
        run_id = "20260101T000000Z-012345abcdef"
        value = self.buildx_state_fixture(gate.ROOT, run_id)
        gate.validate_buildx_state_record(value, run_id)
        mutations = (
            lambda row: row["directory"].__setitem__("inode", 0),
            lambda row: row["directory"].__setitem__("mode", "0777"),
            lambda row: row.__setitem__("path", "/tmp/attacker"),
            lambda row: row["final_inventory"].__setitem__("sha256", "f" * 64),
            lambda row: row["final_inventory"]["entries"]["activity/default"].__setitem__(
                "size_bytes", 0,
            ),
            lambda row: row.__setitem__("extra", True),
        )
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                invalid = copy.deepcopy(value)
                mutate(invalid)
                with self.assertRaises(gate.GateFailure):
                    gate.validate_buildx_state_record(invalid, run_id)

    def test_lifecycle_lock_rejects_symlink_without_touching_target(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            target = Path(directory) / "target"
            target.write_text("must remain unchanged\n")
            (reports / gate.LIFECYCLE_LOCK_NAME).symlink_to(target)
            with (
                mock.patch.object(gate, "REPORTS", reports),
                self.assertRaisesRegex(gate.GateFailure, "opened safely"),
            ):
                gate.acquire_lifecycle_lock("run", "test-run")
            self.assertEqual(target.read_text(), "must remain unchanged\n")

    def test_lifecycle_lock_rejects_a_second_process(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            ready = Path(directory) / "ready"
            stop = Path(directory) / "stop"
            child_code = """
import sys
import time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import production_release_gate as gate
gate.REPORTS = Path(sys.argv[2])
descriptor = gate.acquire_lifecycle_lock("run", "child-run")
try:
    Path(sys.argv[3]).write_text("ready")
    while not Path(sys.argv[4]).exists():
        time.sleep(0.01)
finally:
    gate.release_lifecycle_lock(descriptor)
"""
            process = subprocess.Popen(
                [
                    sys.executable, "-c", child_code,
                    str(Path(gate.__file__).resolve().parent),
                    str(reports), str(ready), str(stop),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and process.poll() is None:
                    if time.monotonic() >= deadline:
                        self.fail("child did not acquire the lifecycle lock")
                    time.sleep(0.01)
                if process.poll() is not None:
                    _stdout, stderr = process.communicate()
                    self.fail(f"child failed before holding lifecycle lock: {stderr}")
                with (
                    mock.patch.object(gate, "REPORTS", reports),
                    self.assertRaisesRegex(
                        gate.LifecycleLockHeld, "already held",
                    ),
                ):
                    gate.acquire_lifecycle_lock("run", "parent-run")
            finally:
                stop.touch()
                try:
                    _stdout, stderr = process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    _stdout, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 0, stderr)

    def test_lifecycle_lock_parent_swap_cannot_create_a_second_lock_domain(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            reports = parent / "reports"
            reports.mkdir()
            displaced = parent / "reports-held"
            replacement = parent / "reports-replacement"
            with mock.patch.object(gate, "REPORTS", reports):
                lock = gate.acquire_lifecycle_lock("run", "first-run")
                try:
                    reports.rename(displaced)
                    reports.mkdir()
                    with self.assertRaisesRegex(
                        gate.LifecycleLockHeld, "already held",
                    ):
                        gate.acquire_lifecycle_lock("check", "second-run")
                    reports.rename(replacement)
                    displaced.rename(reports)
                finally:
                    gate.release_lifecycle_lock(lock)
            self.assertFalse(
                (replacement / gate.LIFECYCLE_LOCK_NAME).exists(),
            )

    def test_lifecycle_lock_rejects_writable_reports_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            reports.chmod(0o777)
            with (
                mock.patch.object(gate, "REPORTS", reports),
                self.assertRaisesRegex(gate.GateFailure, "directory is unsafe"),
            ):
                gate.acquire_lifecycle_lock("run", "unsafe-reports")

    def test_run_and_check_lock_contention_do_not_clobber_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            common = [
                "--core-report", str(reports / "verification.json"),
                "--isolation-report", str(reports / "isolation.json"),
                "--isolation-environment-report", str(reports / "isolation-env.json"),
                "--aws-report", str(reports / "aws.json"),
                "--soak-report", str(reports / "soak.json"),
            ]
            cases = (
                (
                    "run", reports / "production.json",
                    ["--check-output", str(reports / "check.json")],
                ),
                (
                    "check", reports / "check.json",
                    ["--run-manifest", str(reports / "production.json")],
                ),
            )
            with mock.patch.object(gate, "REPORTS", reports):
                descriptor = gate.acquire_lifecycle_lock("run", "active-owner")
                try:
                    for mode, output, counterpart in cases:
                        with self.subTest(mode=mode):
                            original = f"active owner output for {mode}\n"
                            output.write_text(original)
                            argv = [
                                mode, *common, "--output", str(output), *counterpart,
                            ]
                            with (
                                mock.patch.object(
                                    gate, "source_snapshot", return_value=structured_source(),
                                ),
                                mock.patch("builtins.print"),
                            ):
                                self.assertEqual(gate.main(argv), 1)
                            self.assertEqual(output.read_text(), original)
                finally:
                    gate.release_lifecycle_lock(descriptor)

    def test_source_snapshot_binds_only_the_four_stable_release_documents(self):
        stable_documents = (
            "docs/PRODUCTION_RELEASE_GATE.md",
            "docs/COMPATIBILITY.md",
            "docs/MULTI_TENANT_ISOLATION.md",
            "docs/S3_AWS_MATRIX.md",
        )
        self.assertEqual(gate.STABLE_RELEASE_DOCUMENTS, stable_documents)
        self.assertEqual(gate.SOAK_PROCESS_HIGH_WATER_LIMITS, {
            "rss_bytes": 896 * 1024 ** 2,
            "count": 192,
            "worker_uid_65532": 64,
        })
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in (
                "go.mod", "go.sum", "Dockerfile", ".dockerignore",
                "compose.yaml", *stable_documents,
            ):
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
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(name + "\n")
            unrelated = root / "docs" / "generated-draft.md"
            unrelated.write_text("must not enter the canonical snapshot\n")
            snapshot = gate.source_snapshot(root)
            expected_files = {
                "go.mod", "go.sum", "Dockerfile", ".dockerignore", "compose.yaml",
                *stable_documents, *source_files,
            }
            expected_directories = {"."}
            for name in expected_files:
                parent = Path(name).parent
                while parent != Path("."):
                    expected_directories.add(parent.as_posix())
                    parent = parent.parent
            self.assertEqual(set(snapshot), expected_files | expected_directories)
            self.assertNotIn("docs/generated-draft.md", snapshot)
            self.assertEqual(snapshot["."], {
                "kind": "directory", "mode": root.stat().st_mode & 0o7777,
            })
            self.assertEqual(snapshot["scripts/probe.py"]["kind"], "regular")
            self.assertEqual(
                gate.source_content_hashes(snapshot)["scripts/probe.py"],
                gate.digest(root / "scripts/probe.py"),
            )

            baseline = gate.snapshot_digest(snapshot)
            probe = root / "scripts/probe.py"
            original_probe_mode = probe.stat().st_mode & 0o7777
            probe.chmod(0o755 if original_probe_mode != 0o755 else 0o644)
            self.assertNotEqual(gate.snapshot_digest(gate.source_snapshot(root)), baseline)
            probe.chmod(original_probe_mode)

            scripts = root / "scripts"
            original_directory_mode = scripts.stat().st_mode & 0o7777
            scripts.chmod(0o700 if original_directory_mode != 0o700 else 0o755)
            self.assertNotEqual(gate.snapshot_digest(gate.source_snapshot(root)), baseline)
            scripts.chmod(original_directory_mode)

            probe.unlink()
            probe.symlink_to("probe-target.py")
            swapped = gate.source_snapshot(root)
            self.assertEqual(swapped["scripts/probe.py"]["kind"], "symlink")
            self.assertIn("target_sha256", swapped["scripts/probe.py"])
            self.assertNotEqual(gate.snapshot_digest(swapped), baseline)

    def test_resource_sample_freshness_uses_fixed_diagnostics_limit(self):
        heap = {field: 0 for field in gate.SOAK_HEAP_STATS_FIELDS}
        heap.update(heapSizeLimit=1024, totalHeapSize=512)
        sample = {
            "timestamp": "2026-01-01T00:00:00Z",
            "elapsed_seconds": 0, "generation": 1,
            "container": "candidate-1", "resource_sample_id": "sample-1",
            "host_diagnostics_age_seconds": (
                gate.SOAK_HOST_DIAGNOSTICS_FRESHNESS_LIMIT_SECONDS
            ),
            "host": {
                "generation": 1, "timestamp": "2026-01-01T00:00:00Z",
                "uptime_ms": 1, "pid": 7, "goroutines": 1, "cgo_calls": 0,
                "heap_alloc_bytes": 0, "heap_sys_bytes": 0,
                "stack_inuse_bytes": 0, "sys_bytes": 0, "gc_count": 0,
                "open_fds": 1, "os_threads": 1,
            },
            "docker": {
                "BlockIO": "0B / 0B", "CPUPerc": "0%",
                "Container": "candidate-1", "ID": "a" * 12,
                "MemPerc": "0%", "MemUsage": "0B / 4GiB",
                "Name": "candidate-1", "NetIO": "0B / 0B", "PIDs": "1",
            },
            "processes": {
                "rss_bytes": 0, "count": 1, "worker_uid_65532": 0,
                "zombies": 0, "zombie_processes": [],
                "reaped_during_sample_pids": [],
            },
            "state": {
                "running": True, "oom_killed": False,
                "restart_count": 0, "pid": 7,
            },
            "runtime": {
                "activeUserWorkersCount": 0, "retiredUserWorkersCount": 0,
                "handledRequestsCount": 0, "receivedRequestsCount": 0,
                "eventWorkerHeapStats": copy.deepcopy(heap),
                "mainWorkerHeapStats": copy.deepcopy(heap),
                "compiledCache": {
                    "entries": 0, "pending": 0, "bytes": 0,
                    "maxBytes": gate.SOAK_COMPILED_CACHE_MAX_BYTES,
                    "hits": 0, "builds": 0, "activeCompiles": 0,
                    "maxActiveCompiles": 0,
                },
            },
            "worker_retries": {}, "request_replay": {},
            "state_volume_usage": {},
        }
        memory = self.memory_sample_fixture(1, 1, "process-resource", 0)
        memory["checks"] = gate._memory_sample_expected_checks(
            memory, None, memory,
        )
        memory["pass"] = True
        sample["memory"] = memory
        gate.validate_soak_resource_sample_fields(sample, "resource sample")
        sample["host_diagnostics_age_seconds"] += .001
        with self.assertRaisesRegex(gate.GateFailure, "host diagnostics age"):
            gate.validate_soak_resource_sample_fields(sample, "resource sample")

    def test_soak_environment_binds_core_and_live_support_container(self):
        environment, core_s3, support = self.support_environment()
        result = gate.validate_soak_environment(
            environment, core_s3, lambda container, network: copy.deepcopy(support),
        )
        self.assertIs(result, environment)

    def test_soak_environment_rejects_image_network_state_and_restart_mutations(self):
        mutations = (
            (
                "wrong core image",
                lambda environment, _live: (
                    environment["support_container"]["image"].update(
                        id="sha256:" + "9" * 64,
                    ),
                    environment["support_container_final"]["image"].update(
                        id="sha256:" + "9" * 64,
                    ),
                ),
                "differs from the core S3 image",
            ),
            (
                "registry ref is not the formal configured image",
                lambda environment, live: (
                    environment["support_container"]["image"].update(
                        configured_ref="quay.io/minio/minio:release@sha256:" + "c" * 64,
                    ),
                    environment["support_container_final"]["image"].update(
                        configured_ref="quay.io/minio/minio:release@sha256:" + "c" * 64,
                    ),
                    live["image"].update(
                        configured_ref="quay.io/minio/minio:release@sha256:" + "c" * 64,
                    ),
                ),
                "differs from the core S3 image",
            ),
            (
                "mutable ref is not the formal configured image",
                lambda environment, live: (
                    environment["support_container"]["image"].update(
                        configured_ref="quay.io/minio/minio:latest",
                    ),
                    environment["support_container_final"]["image"].update(
                        configured_ref="quay.io/minio/minio:latest",
                    ),
                    live["image"].update(
                        configured_ref="quay.io/minio/minio:latest",
                    ),
                ),
                "differs from the core S3 image",
            ),
            (
                "wrong live network",
                lambda _environment, live: live["network"].update(id="8" * 64),
                "drifted from recorded evidence",
            ),
            (
                "not running",
                lambda _environment, live: live["container"].update(running=False),
                "running state is invalid",
            ),
            (
                "restarted",
                lambda _environment, live: live["container"].update(restart_count=1),
                "running state is invalid",
            ),
            (
                "Docker init disabled",
                lambda _environment, live: live["launch_contract"]["init"].update(
                    actual=False, consistent=False,
                ),
                "launch contract is invalid",
            ),
            (
                "support command drift",
                lambda _environment, live: live["launch_contract"]["command"].update(
                    actual=["server", "/tmp"], consistent=False,
                ),
                "launch contract is invalid",
            ),
            (
                "credential hash drift",
                lambda _environment, live: live["launch_contract"][
                    "environment_sha256"
                ]["actual"].__setitem__("MINIO_ROOT_PASSWORD", "0" * 64),
                "launch contract is invalid",
            ),
            (
                "public support port",
                lambda _environment, live: live["launch_contract"]["port_binding"].update(
                    host_ip="0.0.0.0", loopback_only=False,
                ),
                "launch contract is invalid",
            ),
        )
        for label, mutate, message in mutations:
            with self.subTest(label=label):
                environment, core_s3, support = self.support_environment()
                mutate(environment, support)
                with self.assertRaisesRegex(gate.GateFailure, message):
                    gate.validate_soak_environment(
                        environment, core_s3,
                        lambda container, network: copy.deepcopy(support),
                    )

    def test_soak_environment_rejects_end_snapshot_drift(self):
        environment, core_s3, support = self.support_environment()
        environment["support_container_final"]["container"]["started_at"] = (
            "2026-01-02T01:00:00Z"
        )
        with self.assertRaisesRegex(gate.GateFailure, "changed before final evidence"):
            gate.validate_soak_environment(
                environment, core_s3, lambda container, network: copy.deepcopy(support),
            )

    def test_soak_storage_requires_bucket_bound_structured_absence(self):
        bucket = "edge-soak-test"
        environment, _, _ = self.support_environment()

        target = f"release-soak/{bucket}"

        def stat_evidence(code):
            detail = {"Bucket": bucket}
            if code is not None:
                detail["Code"] = code
            records = [
                {
                    "status": "error",
                    "error": {"type": "error", "cause": {
                        "message": f"Bucket `{bucket}` does not exist.",
                        "error": detail,
                    }},
                },
                {
                    "status": "error",
                    "error": {
                        "type": "fatal",
                        "message": f"Unable to stat `{target}`.",
                        "cause": {"message": "Object does not exist"},
                    },
                },
            ]
            stdout = "\n".join(json.dumps(row) for row in records) + "\n"
            codes = [] if code is None else [code]
            conclusive = code == "NoSuchBucket"
            return {
                "returncode": 1, "stdout": stdout, "stderr": "",
                "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
                "stderr_sha256": hashlib.sha256(b"").hexdigest(),
                "output_redacted": False, "json_records": records,
                "json_parse_errors": [], "structured": True,
                "error_codes": codes,
                "classification": {
                    "code": "NoSuchBucket" if conclusive else None,
                    "basis": "mc-json-bucket-and-fatal" if conclusive else None,
                    "bucket": bucket, "target": target,
                    "bucket_error_records": [0] if conclusive else [],
                    "fatal_absence_records": [1],
                    "unrecognized_records": [] if conclusive else [0],
                    "conclusive": conclusive,
                },
                "explicit_no_such_bucket": conclusive,
                "bucket_absent": conclusive,
            }

        def command_evidence(operation, records, observed_at):
            stdout = "".join(
                json.dumps(row, separators=(",", ":")) + "\n"
                for row in records
            )
            return {
                "operation": operation, "target": target,
                "returncode": 0, "stdout": stdout, "stderr": "",
                "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
                "stderr_sha256": hashlib.sha256(b"").hexdigest(),
                "json_records": copy.deepcopy(records),
                "json_parse_errors": [], "record_count": len(records),
                "observed_at": observed_at,
            }

        def storage_with_code(code):
            return {
                "status": "passed", "bucket": bucket, "alias": "release-soak",
                "target": target, "bucket_derivation": "explicit",
                "created_by_run": True,
                "pre_create_absence_probe": {
                    "observed_at": "2026-01-02T00:20:01Z",
                    "probe": self.final_absence_probe(
                        bucket, environment, "2026-01-02T00:20:01Z",
                    ),
                },
                "create": command_evidence("MakeBucket", [{
                    "status": "success", "bucket": target, "region": "",
                }], "2026-01-02T00:20:02Z"),
                "post_create_stat": command_evidence("StatBucket", [{
                    "status": "success", "name": bucket + "/",
                    "Usage": {"objectsCount": 0},
                }], "2026-01-02T00:20:03Z"),
                "initial_objects_inventory": command_evidence(
                    "ListObjects", [], "2026-01-02T00:20:04Z",
                ),
                "initial_multipart_inventory": command_evidence(
                    "ListIncompleteUploads", [], "2026-01-02T00:20:05Z",
                ),
                "initial_objects": 0, "initial_multipart": 0,
                "prepared_at": "2026-01-02T00:20:06Z",
                "objects_before_cleanup_inventory": command_evidence(
                    "ListObjectsBeforeCleanup", [{
                        "status": "success", "type": "file",
                        "lastModified": "2026-01-03T00:19:59Z",
                        "size": 12, "key": "contract/stream",
                        "etag": "a" * 32,
                        "url": f"http://127.0.0.1:9000/{bucket}/",
                        "versionOrdinal": 1, "storageClass": "STANDARD",
                    }], "2026-01-03T00:20:00Z",
                ),
                "multipart_before_cleanup_inventory": command_evidence(
                    "ListIncompleteUploadsBeforeCleanup", [],
                    "2026-01-03T00:20:00.100Z",
                ),
                "objects_before_cleanup": 1, "multipart_before_cleanup": 0,
                "cleanup_returncodes": [0, 0, 0],
                "final_stat": stat_evidence(code),
                "final_absence_probe": {
                    "observed_at": "2026-01-03T00:20:00.600000Z",
                    "probe": self.final_absence_probe(
                        bucket, environment, "2026-01-03T00:20:00.500000Z",
                    ),
                },
                "bucket_absent": True,
            }

        for code in ("NoSuchBucket", None):
            with self.subTest(code=code):
                gate.validate_soak_storage(
                    storage_with_code(code), bucket, environment,
                    "direct-run", bucket, "2026-01-03T00:21:00Z",
                )
        with self.assertRaisesRegex(gate.GateFailure, "ownership or inventory"):
            gate.validate_soak_storage(
                storage_with_code(None), bucket, environment,
                "direct-run", None, "2026-01-03T00:21:00Z",
            )
        for code in ("AccessDenied", "NoSuchKey"):
            with self.subTest(code=code), self.assertRaisesRegex(
                gate.GateFailure, "expected bucket-bound diagnostic",
            ):
                gate.validate_soak_storage(
                    storage_with_code(code), bucket, environment,
                    "direct-run", bucket, "2026-01-03T00:21:00Z",
                )

        def mutate_activity(value, **changes):
            evidence = value["objects_before_cleanup_inventory"]
            record = copy.deepcopy(evidence["json_records"][0])
            record.update(changes)
            raw = json.dumps(record, separators=(",", ":")) + "\n"
            evidence.update(
                stdout=raw,
                stdout_sha256=hashlib.sha256(raw.encode()).hexdigest(),
                json_records=[record],
                record_count=1,
            )

        ownership_mutations = (
            (
                "missing typed pre-create absence",
                lambda value: value.pop("pre_create_absence_probe"),
                "ownership or inventory",
            ),
            (
                "creation target drift",
                lambda value: value["create"].__setitem__(
                    "target", "release-soak/other-bucket",
                ),
                "command-bound evidence differs",
            ),
            (
                "creation command failed",
                lambda value: value["create"].__setitem__("returncode", 1),
                "command-bound evidence differs",
            ),
            (
                "initial object inventory nonempty",
                lambda value: value["initial_objects_inventory"].update(
                    record_count=1,
                ),
                "malformed or command-bound evidence differs",
            ),
            (
                "no observed S3 objects",
                lambda value: value.update(objects_before_cleanup=0),
                "ownership or inventory",
            ),
            (
                "arbitrary JSON is not object activity",
                lambda value: mutate_activity(value, status="error"),
                "object semantics",
            ),
            (
                "object outside contract is not workload activity",
                lambda value: mutate_activity(value, key="unrelated/file"),
                "contract object activity",
            ),
            (
                "object URL is not bucket bound",
                lambda value: mutate_activity(
                    value, url="http://127.0.0.1:9000/other-bucket/",
                ),
                "object semantics",
            ),
            (
                "pre-create signed probe inconclusive",
                lambda value: value["pre_create_absence_probe"]["probe"][
                    "classification"
                ].__setitem__("conclusive", False),
                "classification does not match raw XML",
            ),
        )
        for label, mutate, message in ownership_mutations:
            with self.subTest(label=label):
                value = storage_with_code(None)
                mutate(value)
                with self.assertRaisesRegex(gate.GateFailure, message):
                    gate.validate_soak_storage(
                        value, bucket, environment, "direct-run", bucket,
                        "2026-01-03T00:21:00Z",
                    )

        mutations = (
            (
                "missing signed probe",
                lambda value: value.pop("final_absence_probe"),
                "ownership or inventory",
            ),
            (
                "wrong HTTP status",
                lambda value: value["final_absence_probe"]["probe"]["response"].__setitem__(
                    "http_status", 403
                ),
                "response is invalid",
            ),
            (
                "wrong endpoint port",
                lambda value: value["final_absence_probe"]["probe"]["endpoint"].__setitem__(
                    "port", 19001
                ),
                "bound loopback",
            ),
            (
                "wrong credential hash",
                lambda value: value["final_absence_probe"]["probe"]["request"][
                    "credential_sha256"
                ].__setitem__("access_key", "0" * 64),
                "support contract",
            ),
            (
                "wrong response hash",
                lambda value: value["final_absence_probe"]["probe"]["response"].__setitem__(
                    "body_sha256", "0" * 64
                ),
                "body hash or size",
            ),
            (
                "copied pre-create probe with forged final wrapper time",
                lambda value: value["final_absence_probe"].__setitem__(
                    "probe", copy.deepcopy(
                        value["pre_create_absence_probe"]["probe"],
                    ),
                ),
                "cleanup timeline",
            ),
            (
                "final wrapper too far from signing time",
                lambda value: value["final_absence_probe"].__setitem__(
                    "observed_at", "2026-01-03T00:22:00Z",
                ),
                "cleanup timeline",
            ),
            (
                "x-amz-date differs from signed_at",
                lambda value: value["final_absence_probe"]["probe"][
                    "request"
                ].__setitem__("x_amz_date", "20260103T002001Z"),
                "x-amz-date differs",
            ),
        )
        for label, mutate, message in mutations:
            with self.subTest(label=label):
                value = storage_with_code(None)
                mutate(value)
                with self.assertRaisesRegex(gate.GateFailure, message):
                    gate.validate_soak_storage(
                        value, bucket, environment, "direct-run", bucket,
                        "2026-01-03T00:21:00Z",
                    )

        for tag, replacement in (
            ("Code", "AccessDenied"),
            ("Code", "NoSuchKey"),
            ("BucketName", "another-bucket"),
            ("Resource", "/another-bucket"),
        ):
            with self.subTest(xml_field=tag, value=replacement):
                value = storage_with_code(None)
                response = value["final_absence_probe"]["probe"]["response"]
                response["body"] = re.sub(
                    rf"<{tag}>.*?</{tag}>",
                    f"<{tag}>{replacement}</{tag}>",
                    response["body"],
                )
                response["body_sha256"] = hashlib.sha256(
                    response["body"].encode()
                ).hexdigest()
                response["body_bytes"] = len(response["body"].encode())
                with self.assertRaisesRegex(gate.GateFailure, "does not prove"):
                    gate.validate_soak_storage(
                        value, bucket, environment, "direct-run", bucket,
                        "2026-01-03T00:21:00Z",
                    )

    def test_parse_time_accepts_all_docker_rfc3339_nano_fractional_widths(self):
        for width in range(1, 10):
            fraction = "1" * width
            with self.subTest(width=width):
                parsed = gate.parse_time(
                    f"2026-10-08T10:54:09.{fraction}Z", "docker",
                )
                expected = (fraction + "000000")[:6]
                self.assertEqual(
                    parsed.isoformat(),
                    f"2026-10-08T10:54:09.{expected}+00:00",
                )
        with self.assertRaisesRegex(gate.GateFailure, "timestamp is invalid"):
            gate.parse_time("2026-10-08T10:54:09.1234567890Z", "docker")
        self.assertEqual(
            gate.parse_time(
                "2026-10-08T10:54:09.123456789+01:00", "offset",
            ).isoformat(),
            "2026-10-08T09:54:09.123456+00:00",
        )

    def test_strict_json_rejects_non_finite_numbers_at_any_depth(self):
        for token in ("NaN", "Infinity", "-Infinity", "1e9999", "-1e9999"):
            with self.subTest(token=token):
                with self.assertRaises(gate.GateFailure):
                    gate.strict_json_loads('{"nested": [{"value": ' + token + '}]}', "probe")

    def test_strict_json_rejects_duplicate_keys_at_any_depth(self):
        for label, value in (
            ("top level", '{"stage":"passed","stage":"failed"}'),
            ("nested", '{"outer":{"status":"passed","status":"blocked"}}'),
            ("escaped equivalent", '{"outer":{"status":1,"st\\u0061tus":2}}'),
        ):
            with self.subTest(label=label):
                with self.assertRaisesRegex(gate.GateFailure, "duplicate key"):
                    gate.strict_json_loads(value, "probe")

    def test_resource_recomputation_orders_by_elapsed_time(self):
        samples = []
        for elapsed in range(10):
            value = 10 if elapsed < 5 else 1000
            samples.append({
                "generation": 1, "elapsed_seconds": elapsed,
                "host": {
                    "goroutines": value, "open_fds": 12, "os_threads": 4,
                    "heap_alloc_bytes": 1024, "sys_bytes": 2048,
                },
                "processes": {"rss_bytes": 4096, "count": 8, "worker_uid_65532": 3},
                "runtime": {
                    "activeUserWorkersCount": 3,
                    "retiredUserWorkersCount": elapsed,
                    "receivedRequestsCount": elapsed + 1,
                    "handledRequestsCount": elapsed,
                },
            })
        chronological = gate.recompute_soak_resources(samples)
        reversed_input = gate.recompute_soak_resources(list(reversed(samples)))
        self.assertEqual(chronological, reversed_input)
        self.assertFalse(chronological[0]["checks"]["goroutines"])

    def test_resource_recomputation_rejects_middle_peaks_and_worker_growth(self):
        samples = []
        for index in range(25):
            samples.append({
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
            })
        self.assertTrue(gate.recompute_soak_resources(samples)[0]["pass"])
        for label, mutate, failed_check in (
            (
                "RSS middle peak",
                lambda row: row["processes"].__setitem__(
                    "rss_bytes", gate.SOAK_PROCESS_HIGH_WATER_LIMITS["rss_bytes"] + 1,
                ),
                "processes_rss_bytes",
            ),
            (
                "FD middle peak",
                lambda row: row["host"].__setitem__(
                    "open_fds", gate.SOAK_HOST_HIGH_WATER_LIMITS["open_fds"] + 1,
                ),
                "open_fds",
            ),
            (
                "active worker growth",
                lambda row: row["runtime"].__setitem__(
                    "activeUserWorkersCount",
                    gate.SOAK_ACTIVE_USER_WORKER_HIGH_WATER_LIMIT + 1,
                ),
                "runtime_active_user_workers",
            ),
        ):
            with self.subTest(label=label):
                mutated = copy.deepcopy(samples)
                mutate(mutated[len(mutated) // 2])
                analysis = gate.recompute_soak_resources(mutated)[0]
                self.assertFalse(analysis["checks"][failed_check])
                self.assertFalse(analysis["pass"])

    def test_retired_worker_counter_uses_monotonic_rate_not_absolute_total(self):
        def rows(values):
            return [{
                "generation": 1, "elapsed_seconds": index * 30,
                "host": {
                    "goroutines": 10, "open_fds": 12, "os_threads": 4,
                    "heap_alloc_bytes": 1024, "sys_bytes": 2048,
                },
                "processes": {"rss_bytes": 4096, "count": 8, "worker_uid_65532": 3},
                "runtime": {
                    "activeUserWorkersCount": 3,
                    "retiredUserWorkersCount": value,
                    "receivedRequestsCount": index + 1,
                    "handledRequestsCount": index,
                },
            } for index, value in enumerate(values)]

        large_but_bounded = gate.recompute_soak_resources(
            rows([100_000, 100_150, 100_300]),
        )[0]
        self.assertTrue(large_but_bounded["checks"]["runtime_retired_user_workers"])
        for values in ([3, 2, 4], [0, 151, 302]):
            analysis = gate.recompute_soak_resources(rows(values))[0]
            self.assertFalse(analysis["checks"]["runtime_retired_user_workers"])
            self.assertFalse(analysis["pass"])

    def test_forbidden_statuses_are_recursive(self):
        with self.assertRaisesRegex(gate.GateFailure, "diagnostic_passed"):
            gate.ensure_no_forbidden_status(
                {"status": "passed", "child": {"status": "diagnostic_passed"}}, "probe"
            )
        with self.assertRaisesRegex(gate.GateFailure, "blocked"):
            gate.ensure_no_forbidden_status({"rows": [{"status": "blocked"}]}, "probe")

    def test_core_requires_exact_52_stage_contract(self):
        report = {
            "schema_version": 2,
            "status": "passed",
            "stage": "complete",
            "started_at": "2026-01-02T00:00:00Z",
            "finished_at": "2026-01-02T01:00:00Z",
            "required_stages": list(gate.CORE_STAGES[:-1]),
            "completed": {},
        }
        with self.assertRaisesRegex(gate.GateFailure, "exactly 52"):
            gate.validate_core(report, {}, Path("/tmp"), lambda ref: {})

    def test_core_validation_normalizes_malformed_input(self):
        with self.assertRaisesRegex(gate.GateFailure, "core report is malformed"):
            gate.validate_core([], {}, Path("/tmp"), lambda ref: {})

    def test_run_gate_validates_full_core_before_long_running_steps(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            core_report = reports / "verification.json"
            core_report.write_text("{}")
            args = SimpleNamespace(
                aws_region="us-east-1", aws_profile="default",
                expected_account_id="123456789012",
                expected_principal_regex=None,
                expected_principal_prefix=(
                    "arn:aws:sts::123456789012:assumed-role/release/"
                ),
                core_report=str(core_report),
                isolation_report=str(reports / "isolation.json"),
                isolation_environment_report=str(reports / "isolation-environment.json"),
                aws_report=str(reports / "aws.json"),
                soak_report=str(reports / "soak.json"),
                output=str(reports / "production.json"),
                check_output=str(reports / "production-check.json"),
                soak_network="test", soak_s3_container="s3", soak_s3_bucket=None,
            )
            failed_manifest = {
                "status": "failed", "admission": "rejected", "errors": [],
            }
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", return_value=structured_source()),
                mock.patch.object(gate, "run_step") as run_step,
                mock.patch.object(
                    gate, "validate_core", side_effect=gate.GateFailure("semantic core failure"),
                ) as validate_core,
                mock.patch.object(gate, "evaluate", return_value=failed_manifest),
                mock.patch.object(gate, "write_and_print", return_value=1) as write_and_print,
            ):
                self.assertEqual(gate.run_gate(args), 1)

            self.assertEqual([call.args[0] for call in run_step.call_args_list], ["core"])
            validate_core.assert_called_once()
            self.assertEqual(validate_core.call_args.args[1], structured_source())
            self.assertEqual(validate_core.call_args.args[2], reports)
            written = write_and_print.call_args.args[1]
            self.assertEqual(written["errors"][0], "semantic core failure")

    def test_run_atomically_invalidates_stale_approved_output_before_core(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            args = self.run_args(reports)
            Path(args.core_report).write_text("{}")
            output = Path(args.output)
            output.write_text(json.dumps({
                "status": "passed", "admission": "approved", "run_id": "stale-run",
            }))
            check_output = Path(args.check_output)
            check_output.write_text(json.dumps({
                "status": "passed", "admission": "approved", "run_id": "stale-run",
            }))
            observed = {}
            observed_check = {}

            def inspect_then_fail(name, *_args, **_kwargs):
                self.assertEqual(name, "core")
                observed.update(json.loads(output.read_text()))
                observed_check.update(json.loads(check_output.read_text()))
                raise gate.GateFailure("stop after observing initial journal")

            failed = {"status": "failed", "admission": "rejected", "errors": []}
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", return_value=structured_source()),
                mock.patch.object(gate, "run_step", side_effect=inspect_then_fail),
                mock.patch.object(gate, "evaluate", return_value=failed),
                mock.patch("builtins.print"),
            ):
                self.assertEqual(gate.run_gate(args), 1)

            self.assertEqual(observed["status"], "running")
            self.assertEqual(observed["admission"], "rejected")
            self.assertNotEqual(observed["run_id"], "stale-run")
            self.assertEqual(observed_check["status"], "pending")
            self.assertEqual(observed_check["admission"], "rejected")
            self.assertEqual(observed_check["run_id"], observed["run_id"])
            self.assertEqual(observed["source_snapshot_sha256"], gate.snapshot_digest(structured_source()))
            final = json.loads(output.read_text())
            self.assertEqual(final["status"], "failed")
            self.assertEqual(final["admission"], "rejected")

    def test_run_invalidates_stale_approval_even_when_source_snapshot_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            output = reports / "production.json"
            output.write_text(json.dumps({
                "status": "passed", "admission": "approved", "run_id": "stale-run",
            }))
            argv = [
                "run", "--core-report", str(reports / "verification.json"),
                "--isolation-report", str(reports / "isolation.json"),
                "--isolation-environment-report", str(reports / "isolation-env.json"),
                "--aws-report", str(reports / "aws.json"),
                "--soak-report", str(reports / "soak.json"),
                "--output", str(output),
                "--check-output", str(reports / "check.json"),
            ]
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(
                    gate, "source_snapshot", side_effect=gate.GateFailure("snapshot failed"),
                ),
                mock.patch("builtins.print"),
            ):
                self.assertEqual(gate.main(argv), 1)
            failed = json.loads(output.read_text())
            self.assertEqual(failed["status"], "failed")
            self.assertEqual(failed["admission"], "rejected")
            self.assertNotEqual(failed.get("run_id"), "stale-run")

    def test_run_rejects_source_drift_after_final_evaluation(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            args = self.run_args(reports)
            Path(args.core_report).write_text("{}")
            baseline = structured_source({"scripts/release.py": "1" * 64})
            changed = copy.deepcopy(baseline)
            changed["scripts/changed.py"] = {
                "kind": "regular", "mode": 0o644, "sha256": "2" * 64,
            }
            approved = {
                "schema": gate.SCHEMA, "status": "passed", "admission": "approved",
                "mode": "run", "errors": [], "commands": [],
            }
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", side_effect=[baseline, changed]),
                mock.patch.object(gate, "run_step"),
                mock.patch.object(gate, "run_contract_preflight"),
                mock.patch.object(gate, "validate_run_core", return_value={
                    "go_id": CANDIDATE, "finished": AFTER,
                    "images": {"s3": {}},
                }),
                mock.patch.object(gate, "validate_core_buildx_binding"),
                mock.patch.object(gate, "load_report", return_value={}),
                mock.patch.object(gate, "validate_isolation", return_value={"finished": AFTER}),
                mock.patch.object(gate, "validate_aws"),
                mock.patch.object(gate, "run_capacity_prep"),
                mock.patch.object(gate, "evaluate", return_value=approved),
                mock.patch("builtins.print"),
            ):
                self.assertEqual(gate.run_gate(args), 1)
            failed = json.loads(Path(args.output).read_text())
            self.assertEqual(failed["status"], "failed")
            self.assertEqual(failed["admission"], "rejected")
            self.assertIn("source changed after final run validation", failed["errors"][0])

    def test_run_refuses_preexisting_evidence_without_unlinking_it(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            args = self.run_args(reports)
            args._host_runtime = {"fixture": True}
            protected = Path(args.isolation_report)
            protected.write_text("same-uid replacement must survive\n")
            failed = {"status": "failed", "admission": "rejected", "errors": []}
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(
                    gate, "source_snapshot", return_value=structured_source(),
                ),
                mock.patch.object(gate, "run_step") as run_step,
                mock.patch.object(gate, "evaluate", return_value=failed),
                mock.patch.object(gate, "write_and_print", return_value=1),
            ):
                self.assertEqual(gate.run_gate(args), 1)
            run_step.assert_not_called()
            self.assertEqual(
                protected.read_text(), "same-uid replacement must survive\n",
            )

    def test_keyboard_interrupt_finalizes_rejected_run_journal(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            args = self.run_args(reports)
            Path(args.core_report).write_text("{}")
            failed = {"status": "failed", "admission": "rejected", "errors": []}
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", return_value=structured_source()),
                mock.patch.object(gate, "run_step", side_effect=KeyboardInterrupt),
                mock.patch.object(gate, "evaluate", return_value=failed),
                mock.patch("builtins.print"),
            ):
                self.assertEqual(gate.run_gate(args), 1)
            report = json.loads(Path(args.output).read_text())
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["admission"], "rejected")
            self.assertIn("SIGINT", report["errors"][0])

    def test_sigterm_finalizes_rejected_run_journal(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            args = self.run_args(reports)
            Path(args.core_report).write_text("{}")
            installed = {}

            def install(signum, handler):
                installed[signum] = handler

            def terminate_during_core(*_args, **_kwargs):
                installed[gate.signal.SIGTERM](gate.signal.SIGTERM, None)

            failed = {"status": "failed", "admission": "rejected", "errors": []}
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", return_value=structured_source()),
                mock.patch.object(gate.signal, "signal", side_effect=install),
                mock.patch.object(gate, "run_step", side_effect=terminate_during_core),
                mock.patch.object(gate, "evaluate", return_value=failed),
                mock.patch("builtins.print"),
            ):
                self.assertEqual(gate.run_gate(args), 1)
            report = json.loads(Path(args.output).read_text())
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["admission"], "rejected")
            self.assertIn("SIGTERM", report["errors"][0])

    def test_hup_and_quit_finalize_rejected_run_journal(self):
        for signum in (gate.signal.SIGHUP, gate.signal.SIGQUIT):
            with self.subTest(signal=gate.signal.Signals(signum).name):
                with tempfile.TemporaryDirectory() as directory:
                    reports = Path(directory) / "reports"
                    reports.mkdir()
                    args = self.run_args(reports)
                    Path(args.core_report).write_text("{}")
                    installed = {}

                    def install(value, handler):
                        installed[value] = handler

                    def terminate_during_core(*_args, **_kwargs):
                        installed[signum](signum, None)

                    failed = {
                        "status": "failed", "admission": "rejected",
                        "errors": [],
                    }
                    with (
                        mock.patch.object(gate, "REPORTS", reports),
                        mock.patch.object(
                            gate, "source_snapshot",
                            return_value=structured_source(),
                        ),
                        mock.patch.object(
                            gate.signal, "signal", side_effect=install,
                        ),
                        mock.patch.object(
                            gate, "run_step", side_effect=terminate_during_core,
                        ),
                        mock.patch.object(gate, "evaluate", return_value=failed),
                        mock.patch("builtins.print"),
                    ):
                        self.assertEqual(gate.run_gate(args), 1)
                    report = json.loads(Path(args.output).read_text())
                    self.assertEqual(report["status"], "failed")
                    self.assertEqual(report["admission"], "rejected")
                    self.assertIn(
                        gate.signal.Signals(signum).name,
                        report["errors"][0],
                    )

    def test_evaluate_docker_helper_reaps_descendants_for_terminal_signals(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake_docker = root / "docker"
            fake_docker.write_text(
                "#!/usr/bin/python3\n"
                "import os,pathlib,subprocess,sys,time\n"
                "child=subprocess.Popen(['/bin/sleep','300'])\n"
                "pathlib.Path(sys.argv[-2]).write_text(str(child.pid))\n"
                "pathlib.Path(sys.argv[-1]).write_text(str(os.getpid()))\n"
                "while True: time.sleep(1)\n"
            )
            fake_docker.chmod(0o755)
            docker_command = [
                str(fake_docker), "--host", "unix:///tmp/fake.sock",
                "--config", "/usr/share/empty",
            ]
            for signum in gate.TERMINAL_SIGNALS:
                with self.subTest(signal=gate.signal.Signals(signum).name):
                    child_path = root / f"child-{signum}"
                    parent_path = root / f"parent-{signum}"
                    previous = gate.signal.getsignal(signum)

                    def terminate(received, _frame):
                        raise gate.GateTermination(
                            f"gate terminated by {gate.signal.Signals(received).name}"
                        )

                    gate.signal.signal(signum, terminate)

                    def send_signal():
                        deadline = time.monotonic() + 5
                        while not parent_path.exists() and time.monotonic() < deadline:
                            time.sleep(0.01)
                        os.kill(os.getpid(), signum)

                    sender = threading.Thread(target=send_signal)
                    sender.start()
                    try:
                        with mock.patch.object(
                            gate, "DOCKER_COMMAND", docker_command,
                        ):
                            with self.assertRaises(gate.GateTermination):
                                gate._signal_safe_docker_run([
                                    "wait", str(child_path), str(parent_path),
                                ], timeout=30)
                    finally:
                        gate.signal.signal(signum, previous)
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
                        pids, [], "evaluate Docker child survived signal",
                    )

    def test_run_step_journals_an_interrupted_command(self):
        baseline = {"source": "hash"}
        journal = []
        with tempfile.TemporaryDirectory() as directory:
            ready = Path(directory) / "ready"
            received = Path(directory) / "received"
            child = (
                "import pathlib,signal,time\n"
                f"ready=pathlib.Path({str(ready)!r})\n"
                f"received=pathlib.Path({str(received)!r})\n"
                "def stop(signum, _frame):\n"
                " received.write_text(str(signum))\n"
                " raise SystemExit(73)\n"
                "signal.signal(signal.SIGINT, stop)\n"
                "ready.write_text('ready')\n"
                "while True: time.sleep(.05)\n"
            )

            def interrupt_parent():
                deadline = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                os.kill(os.getpid(), gate.signal.SIGINT)

            sender = threading.Thread(target=interrupt_parent)
            sender.start()
            try:
                with mock.patch.object(gate, "source_snapshot", return_value=baseline):
                    with self.assertRaises(KeyboardInterrupt):
                        gate.run_step(
                            "core", [sys.executable, "-c", child], journal, baseline,
                        )
            finally:
                sender.join(timeout=5)

            self.assertFalse(sender.is_alive())
            self.assertEqual(received.read_text(), str(int(gate.signal.SIGINT)))
        self.assertEqual(len(journal), 1)
        self.assertEqual(journal[0]["name"], "core")
        self.assertEqual(journal[0]["exit_code"], 73)
        self.assertTrue(journal[0]["interrupted"])
        self.assertEqual(journal[0]["exception_type"], "KeyboardInterrupt")
        termination = journal[0]["child_process_termination"]
        self.assertEqual(termination["soft_signal"], "SIGINT")
        self.assertTrue(termination["soft_signal_sent"])
        self.assertFalse(termination["cleanup_timed_out"])
        self.assertFalse(termination["sigkill_sent"])
        self.assertTrue(termination["child_reaped"])
        self.assertTrue(termination["process_group_absent"])
        self.assertEqual(termination["exit_code"], 73)

    def test_run_step_sigterm_timeout_escalates_process_group_and_reraises(self):
        baseline = {"source": "hash"}
        journal = []
        process = mock.Mock()
        process.pid = 424242
        process.returncode = None
        trigger = gate.GateTermination("run terminated by SIGTERM")

        def wait(timeout=None):
            if timeout is None:
                raise trigger
            if process.returncode is None:
                raise gate.subprocess.TimeoutExpired(["child"], timeout)
            return process.returncode

        sent = []

        def killpg(pid, signum):
            self.assertEqual(pid, process.pid)
            if signum == 0:
                if process.returncode is not None:
                    raise ProcessLookupError
                return
            sent.append(signum)
            if signum == gate.signal.SIGKILL:
                process.returncode = -gate.signal.SIGKILL

        process.wait.side_effect = wait
        process.poll.side_effect = lambda: process.returncode
        with (
            mock.patch.object(gate, "source_snapshot", return_value=baseline),
            mock.patch.object(gate.subprocess, "Popen", return_value=process) as popen,
            mock.patch.object(gate.os, "killpg", side_effect=killpg),
            mock.patch.object(gate, "STEP_CHILD_CLEANUP_TIMEOUT_SECONDS", .02),
            mock.patch.object(gate, "STEP_CHILD_KILL_WAIT_SECONDS", .02),
        ):
            with self.assertRaises(gate.GateTermination) as raised:
                gate.run_step("soak", ["python3", "soak.py"], journal, baseline)
        self.assertIs(raised.exception, trigger)
        popen.assert_called_once()
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        self.assertEqual(sent, [gate.signal.SIGTERM, gate.signal.SIGKILL])
        self.assertEqual(journal[0]["exit_code"], -gate.signal.SIGKILL)
        termination = journal[0]["child_process_termination"]
        self.assertEqual(termination["soft_signal"], "SIGTERM")
        self.assertTrue(termination["soft_signal_sent"])
        self.assertTrue(termination["cleanup_timed_out"])
        self.assertTrue(termination["sigkill_sent"])
        self.assertTrue(termination["child_reaped"])
        self.assertTrue(termination["process_group_absent"])
        self.assertEqual(termination["exit_code"], -gate.signal.SIGKILL)

    def test_run_step_other_exception_terminates_and_reaps_child_group(self):
        baseline = {"source": "hash"}
        journal = []
        process = mock.Mock()
        process.pid = 434343
        process.returncode = None
        trigger = RuntimeError("wait failed")

        def wait(timeout=None):
            if timeout is None:
                raise trigger
            return process.returncode

        sent = []

        def killpg(pid, signum):
            self.assertEqual(pid, process.pid)
            if signum == 0:
                if process.returncode is not None:
                    raise ProcessLookupError
                return
            sent.append(signum)
            process.returncode = -signum

        process.wait.side_effect = wait
        process.poll.side_effect = lambda: process.returncode
        with (
            mock.patch.object(gate, "source_snapshot", return_value=baseline),
            mock.patch.object(gate.subprocess, "Popen", return_value=process),
            mock.patch.object(gate.os, "killpg", side_effect=killpg),
        ):
            with self.assertRaises(RuntimeError) as raised:
                gate.run_step("core", ["bash", "scripts/verify.sh"], journal, baseline)
        self.assertIs(raised.exception, trigger)
        self.assertEqual(sent, [gate.signal.SIGTERM])
        termination = journal[0]["child_process_termination"]
        self.assertFalse(termination["cleanup_timed_out"])
        self.assertEqual(termination["exit_code"], -gate.signal.SIGTERM)
        self.assertTrue(termination["child_reaped"])
        self.assertTrue(termination["process_group_absent"])

    def test_run_step_rejects_and_terminates_descendants_left_by_exited_child(self):
        baseline = {"source": "hash"}
        journal = []
        process = mock.Mock()
        process.pid = 444444
        process.returncode = None
        group_alive = True

        def wait(timeout=None):
            process.returncode = 0
            return 0

        sent = []

        def killpg(pid, signum):
            nonlocal group_alive
            self.assertEqual(pid, process.pid)
            if signum == 0:
                if not group_alive:
                    raise ProcessLookupError
                return
            sent.append(signum)
            group_alive = False

        process.wait.side_effect = wait
        process.poll.side_effect = lambda: process.returncode
        with (
            mock.patch.object(gate, "source_snapshot", return_value=baseline),
            mock.patch.object(gate.subprocess, "Popen", return_value=process),
            mock.patch.object(gate.os, "killpg", side_effect=killpg),
        ):
            with self.assertRaisesRegex(
                gate.GateFailure, "descendants remained",
            ):
                gate.run_step("core", ["bash", "scripts/verify.sh"], journal, baseline)
        self.assertEqual(sent, [gate.signal.SIGTERM])
        termination = journal[0]["child_process_termination"]
        self.assertEqual(termination["trigger_exception_type"], "GateFailure")
        self.assertEqual(termination["exit_code"], 0)
        self.assertTrue(termination["child_reaped"])
        self.assertTrue(termination["process_group_absent"])

    def test_contract_preflight_is_after_fresh_core_and_fails_before_isolation(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            args = self.run_args(reports)
            Path(args.core_report).write_text("{}")
            calls = []

            def fail_unittests(name, *_args, **_kwargs):
                calls.append(name)
                if name == "contract-unittests":
                    raise gate.GateFailure("contract tests failed")

            failed = {"status": "failed", "admission": "rejected", "errors": []}
            commands = [
                {"name": "contract-py-compile", "argv": ["python3", "-m", "py_compile"]},
                {"name": "contract-unittests", "argv": ["python3", "-m", "unittest"]},
            ]
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", return_value=structured_source()),
                mock.patch.object(gate, "validate_run_core", return_value={
                    "go_id": CANDIDATE, "finished": AFTER,
                }),
                mock.patch.object(gate, "validate_core_buildx_binding"),
                mock.patch.object(gate, "contract_preflight_commands", return_value=commands),
                mock.patch.object(gate, "run_step", side_effect=fail_unittests),
                mock.patch.object(gate, "evaluate", return_value=failed),
                mock.patch.object(gate, "write_and_print", return_value=1) as write_and_print,
            ):
                self.assertEqual(gate.run_gate(args), 1)

            self.assertEqual(calls, ["core", "contract-py-compile", "contract-unittests"])
            self.assertIn("contract tests failed", write_and_print.call_args.args[1]["errors"][0])

    def test_aws_identity_mismatch_fails_before_soak(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            args = self.run_args(reports)
            Path(args.core_report).write_text("{}")
            calls = []
            commands = [
                {"name": "contract-py-compile", "argv": ["python3", "-m", "py_compile"]},
                {"name": "contract-unittests", "argv": ["python3", "-m", "unittest"]},
            ]

            def record(name, *_args, **_kwargs):
                calls.append(name)

            failed = {"status": "failed", "admission": "rejected", "errors": []}
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", return_value=structured_source()),
                mock.patch.object(gate, "validate_run_core", return_value={
                    "go_id": CANDIDATE, "finished": AFTER,
                }),
                mock.patch.object(gate, "validate_core_buildx_binding"),
                mock.patch.object(gate, "contract_preflight_commands", return_value=commands),
                mock.patch.object(gate, "run_step", side_effect=record),
                mock.patch.object(gate, "load_report", return_value={}),
                mock.patch.object(gate, "validate_isolation", return_value={"finished": AFTER}),
                mock.patch.object(
                    gate, "validate_aws",
                    side_effect=gate.GateFailure("AWS report account differs from expected"),
                ),
                mock.patch.object(gate, "evaluate", return_value=failed),
                mock.patch.object(gate, "write_and_print", return_value=1) as write_and_print,
            ):
                self.assertEqual(gate.run_gate(args), 1)

            self.assertEqual(calls, [
                "core", "contract-py-compile", "contract-unittests", "isolation", "aws",
            ])
            self.assertNotIn("soak", calls)
            self.assertIn("account differs", write_and_print.call_args.args[1]["errors"][0])

    def test_contract_preflight_discovers_all_test_modules_deterministically(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in gate.RELEASE_CRITICAL_SCRIPTS:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("# critical\n")
            scripts = root / "scripts"
            for module in sorted(gate.REQUIRED_CONTRACT_TEST_MODULES | {
                "scripts.test_finalize_production_release",
            }):
                (scripts / f"{module.rsplit('.', 1)[1]}.py").write_text("# test\n")
            (scripts / "finalize_production_release.py").write_text("# finalizer\n")

            compile_command, test_command = gate.contract_preflight_commands(root)
            self.assertEqual(compile_command["name"], "contract-py-compile")
            self.assertEqual(test_command["name"], "contract-unittests")
            module_start = test_command["argv"].index("-m") + 2
            self.assertEqual(
                test_command["argv"][module_start:],
                sorted(gate.REQUIRED_CONTRACT_TEST_MODULES | {
                    "scripts.test_finalize_production_release",
                }),
            )
            self.assertIn("scripts/finalize_production_release.py", compile_command["argv"])
            self.assertIn("scripts/test_finalize_production_release.py", compile_command["argv"])

    def test_run_and_check_have_distinct_defaults_and_explicit_output_is_preserved(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            run = gate.parse_args(["run"])
            check = gate.parse_args(["check"])
            explicit = gate.parse_args([
                "check", "--output", "reports/custom-check.json",
                "--run-manifest", "reports/custom-run.json",
            ])
        self.assertEqual(run.output, gate.DEFAULT_RUN_OUTPUT)
        self.assertEqual(run.check_output, gate.DEFAULT_CHECK_OUTPUT)
        self.assertEqual(check.output, gate.DEFAULT_CHECK_OUTPUT)
        self.assertEqual(check.run_manifest, gate.DEFAULT_RUN_OUTPUT)
        self.assertNotEqual(run.output, check.output)
        self.assertEqual(explicit.output, "reports/custom-check.json")
        self.assertEqual(explicit.run_manifest, "reports/custom-run.json")

        with mock.patch.dict(
            "os.environ", {"AWS_PROFILE": "", "AWS_DEFAULT_PROFILE": "release-default"},
            clear=True,
        ):
            default_profile = gate.parse_args(["run"])
        self.assertEqual(default_profile.aws_profile, "release-default")

        with mock.patch.dict(
            "os.environ", {
                "AWS_PROFILE": "release-explicit",
                "AWS_DEFAULT_PROFILE": "release-default",
            }, clear=True,
        ):
            explicit_profile = gate.parse_args(["run"])
        self.assertEqual(explicit_profile.aws_profile, "release-explicit")

        for invalid in (
            ["check", "--aws-reg", "us-east-1"],
            ["check", "--aws-region", "us-east-1", "--aws-region", "us-west-2"],
            ["run", "--aws-profile=one", "--aws-profile=two"],
        ):
            with self.subTest(argv=invalid), mock.patch("sys.stderr"), self.assertRaises(SystemExit):
                gate.parse_args(invalid)

    def test_atomic_json_is_durable_and_rejects_nonregular_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "production-release.json"
            gate.atomic_json(output, {
                "status": "passed", "admission": "approved",
            })
            gate.atomic_json(output, {
                "status": "starting", "admission": "rejected",
            })
            self.assertEqual(json.loads(output.read_text()), {
                "status": "starting", "admission": "rejected",
            })
            self.assertTrue(output.is_file())
            self.assertFalse(output.is_symlink())
            self.assertEqual(
                list(root.glob(f".{output.name}.*.tmp")), [],
            )

            target = root / "do-not-touch"
            target.write_text("sentinel")
            output.unlink()
            output.symlink_to(target)
            with self.assertRaisesRegex(
                gate.GateFailure, "not a regular file",
            ):
                gate.atomic_json(output, {
                    "status": "failed", "admission": "rejected",
                })
            self.assertEqual(target.read_text(), "sentinel")
            self.assertTrue(output.is_symlink())

    def test_atomic_json_write_failure_removes_only_stale_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "production-release.json"
            output.write_text(json.dumps({
                "status": "passed", "admission": "approved",
            }))
            with mock.patch.object(
                gate.os, "write", side_effect=OSError("simulated ENOSPC"),
            ):
                with self.assertRaisesRegex(
                    gate.GateFailure, "durably publish",
                ):
                    gate.atomic_json(output, {
                        "status": "starting", "admission": "rejected",
                    })
            self.assertFalse(output.exists())
            pending = list(root.glob(f".{output.name}.*.tmp"))
            invalidated = list(root.glob(f".{output.name}.*.invalidated"))
            self.assertEqual(len(pending), 1)
            self.assertEqual(len(invalidated), 1)
            self.assertEqual(
                json.loads(invalidated[0].read_text())["admission"], "approved",
            )

    def test_atomic_json_failure_never_deletes_unknown_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "production-release.json"
            output.write_text(json.dumps({
                "status": "passed", "admission": "approved",
            }))
            invoked = False

            def replace_then_fail(_descriptor, _payload):
                nonlocal invoked
                if not invoked:
                    invoked = True
                    output.unlink(missing_ok=True)
                    output.write_text("unknown replacement")
                raise OSError("simulated write failure")

            with mock.patch.object(
                gate.os, "write", side_effect=replace_then_fail,
            ):
                with self.assertRaises(gate.GateFailure):
                    gate.atomic_json(output, {
                        "status": "starting", "admission": "rejected",
                    })
            self.assertEqual(output.read_text(), "unknown replacement")
            self.assertEqual(
                len(list(root.glob(f".{output.name}.*.tmp"))), 1,
            )
            self.assertEqual(
                len(list(root.glob(f".{output.name}.*.invalidated"))), 1,
            )

    def test_atomic_json_exchange_preserves_a_last_moment_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "production-release.json"
            output.write_text(json.dumps({
                "status": "running", "admission": "rejected",
            }))
            original_rename = gate._renameat2
            replaced = False

            def replace_before_exchange(source_fd, source, target_fd, target, flags):
                nonlocal replaced
                if flags == gate.RENAME_EXCHANGE and not replaced:
                    replaced = True
                    output.unlink()
                    output.write_text("attacker replacement")
                return original_rename(
                    source_fd, source, target_fd, target, flags,
                )

            with mock.patch.object(
                gate, "_renameat2", side_effect=replace_before_exchange,
            ):
                gate.atomic_json(output, {
                    "status": "failed", "admission": "rejected",
                })
            self.assertEqual(
                json.loads(output.read_text())["status"], "failed",
            )
            residues = list(root.glob(f".{output.name}.*.tmp"))
            self.assertEqual(len(residues), 1)
            self.assertEqual(residues[0].read_text(), "attacker replacement")

    def test_atomic_json_rejects_parent_swap_before_open(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent = root / "reports"
            parent.mkdir()
            displaced = root / "reports-displaced"
            output = parent / "production-release.json"
            original_open = gate.os.open
            swapped = False

            def swap_before_open(path, flags, *args, **kwargs):
                nonlocal swapped
                if Path(path) == parent and not swapped:
                    swapped = True
                    parent.rename(displaced)
                    parent.mkdir()
                    (parent / "foreign.txt").write_text("foreign\n")
                return original_open(path, flags, *args, **kwargs)

            with mock.patch.object(
                gate.os, "open", side_effect=swap_before_open,
            ), self.assertRaisesRegex(
                gate.GateFailure, "parent identity differs",
            ):
                gate.atomic_json(output, {
                    "status": "failed", "admission": "rejected",
                })
            self.assertEqual((parent / "foreign.txt").read_text(), "foreign\n")
            self.assertFalse(output.exists())
            self.assertEqual(list(displaced.iterdir()), [])

    def test_related_outputs_and_reproduction_commands_bind_custom_pair(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            run_path = reports / "custom-run.json"
            check_path = reports / "custom-check.json"
            args = self.run_args(reports)
            args.output = str(run_path)
            args.check_output = str(check_path)
            args.aws_profile = "release-profile"
            args.core_report = str(reports / "alias" / ".." / "verification.json")
            args.soak_network = "release-network"
            args.soak_s3_container = "release-s3"
            args.soak_s3_bucket = "release-bucket"
            outputs = gate.related_outputs("run", run_path, check_path)
            commands = gate.reproduction_commands(
                CANDIDATE, args.aws_region, args.aws_profile, args,
                run_output=str(reports / "alias" / ".." / "custom-run.json"),
                check_output=str(check_path),
            )
        self.assertEqual(outputs, {
            "run_journal": gate.display_path(run_path),
            "check_result": gate.display_path(check_path),
        })
        check_argv = commands[-1]["argv"]
        self.assertNotIn("..", " ".join(check_argv))
        self.assertIn(str(reports / "verification.json"), check_argv)
        for expected in (
            "--run-manifest", str(run_path), "--output", str(check_path),
            "--aws-profile=release-profile", "--soak-network", "release-network",
            "--soak-s3-container", "release-s3", "--soak-s3-bucket", "release-bucket",
        ):
            self.assertIn(expected, check_argv)

        args.aws_profile = "-release-profile"
        aws_argv = {
            row["name"]: row["argv"]
            for row in gate.execution_plan(CANDIDATE, args.aws_region, args.aws_profile, args)
        }["aws"]
        self.assertIn("--profile=-release-profile", aws_argv)
        self.assertIn(
            "--aws-profile=-release-profile",
            gate.reproduction_commands(
                CANDIDATE, args.aws_region, args.aws_profile, args,
                run_output=run_path, check_output=check_path,
            )[0]["argv"],
        )

    def test_check_gate_binds_exact_approved_run_and_rejects_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            run_path = reports / "custom-run.json"
            check_path = reports / "custom-check.json"
            evidence = {
                "core": reports / "verification.json",
                "isolation": reports / "isolation.json",
                "isolation_environment": reports / "isolation-environment.json",
                "aws": reports / "aws.json",
                "soak": reports / "soak.json",
            }
            args = SimpleNamespace(
                command="check", output=str(check_path), run_manifest=str(run_path),
                core_report=str(evidence["core"]),
                isolation_report=str(evidence["isolation"]),
                isolation_environment_report=str(evidence["isolation_environment"]),
                aws_report=str(evidence["aws"]), soak_report=str(evidence["soak"]),
                aws_region="us-east-1", aws_profile="default",
                expected_account_id="123456789012", expected_principal_regex=None,
                expected_principal_prefix="arn:aws:sts::123456789012:assumed-role/release/",
                soak_network="release-network", soak_s3_container="release-s3",
                soak_s3_bucket="release-bucket",
            )
            source = structured_source({"scripts/example.py": "1" * 64})
            host_runtime = gate.release_host_runtime.host_runtime_contract(
                gate.ROOT, args.aws_region, args.aws_profile,
            )
            started_at = "2026-10-09T01:02:03Z"
            finished_at = "2026-10-09T01:20:00Z"
            plan = gate.execution_plan(
                CANDIDATE, args.aws_region, args.aws_profile, args,
                "20261009T010203Z-012345abcdef",
            )
            command_base = datetime(2026, 10, 9, 1, 2, 3, tzinfo=timezone.utc)
            journal = []
            for index, row in enumerate(plan):
                command_started = command_base + timedelta(minutes=2 * index)
                command_finished = command_started + timedelta(minutes=1)
                journal.append(gate.command_entry(
                    row["name"], row["argv"],
                    command_started.isoformat().replace("+00:00", "Z"),
                    command_finished.isoformat().replace("+00:00", "Z"),
                    0, source, source, row.get("environment"),
                    host_runtime,
                    gate.release_host_runtime.step_environment(
                        gate.ROOT, args.aws_region, args.aws_profile,
                        row.get("environment"), inherited={},
                    )[1],
                ))
                if row["name"] == "core":
                    journal[-1]["buildx_state"] = self.buildx_state_fixture(
                        gate.ROOT, "20261009T010203Z-012345abcdef",
                    )
                if row["name"] == "capacity-prep":
                    _, core_s3, support = self.support_environment()
                    before = {
                        service: self.capacity_service_state(service, True)
                        for service in gate.CAPACITY_PREP_SERVICES
                    }
                    after = {
                        service: self.capacity_service_state(service, False)
                        for service in gate.CAPACITY_PREP_SERVICES
                    }
                    journal[-1]["capacity_prep"] = (
                        gate.build_capacity_prep_evidence(
                            before, after, copy.deepcopy(support),
                            copy.deepcopy(support), core_s3,
                            before_observed_at=(
                                command_started - timedelta(seconds=1)
                            ).isoformat().replace("+00:00", "Z"),
                            after_observed_at=(
                                command_finished + timedelta(seconds=37)
                            ).isoformat().replace("+00:00", "Z"),
                            recorded_at=(
                                command_finished + timedelta(seconds=42)
                            ).isoformat().replace("+00:00", "Z"),
                        )
                    )
            input_command_indexes = {
                "core": 0, "isolation": 3, "isolation_environment": 3,
                "aws": 4, "soak": 6,
            }
            input_records = {}
            for index, (name, path) in enumerate(evidence.items(), start=1):
                report_time = journal[input_command_indexes[name]]["finished_at"]
                input_records[name] = {
                    "path": gate.display_path(path), "sha256": str(index) * 64,
                    "size_bytes": index, "mtime": report_time, "mtime_ns": index,
                    "report_times": {"finished_at": report_time},
                    "observed_at": "2026-10-09T01:16:00Z",
                    "source_snapshot_sha256": gate.snapshot_digest(source),
                }
            buildx_stdout = (
                "Name:   default\nDriver: docker\n\nNodes:\n"
                "Name:             default\nEndpoint:         default\n"
                "Status:           running\nBuildKit version: v0.12.5\n"
                "Platforms:        linux/amd64, linux/386\n"
            )
            plugin_version = host_runtime["docker"]["buildx"]["version"]
            plugin_raw = (
                f"github.com/docker/buildx {plugin_version} 012345abcdef\n"
            )
            plugin_identity, plugin_size = (
                gate.buildx_inspect.plugin_executable()
            )
            self.assertEqual(
                plugin_identity,
                host_runtime["docker"]["buildx_plugin"],
            )
            buildx_artifact = reports / "buildx-inspect.json"
            buildx_value = {
                "schema": gate.buildx_inspect.SCHEMA, "status": "passed",
                "started_at": "2026-10-09T01:02:30Z",
                "observed_at": "2026-10-09T01:02:40Z",
                "finished_at": "2026-10-09T01:02:50Z",
                "run_id": "20261009T010203Z-012345abcdef",
                "requested": {
                    "builder": "default",
                    "config_path": str(
                        gate.release_host_runtime.buildx_config_path(
                            gate.ROOT, "20261009T010203Z-012345abcdef",
                        )
                    ),
                    "docker_host": gate.buildx_inspect.DOCKER_HOST,
                    "docker_config": gate.buildx_inspect.DOCKER_CONFIG,
                },
                "commands": gate.buildx_inspect.commands(),
                "exit_codes": {"version": 0, "inspect": 0},
                "plugin": {
                    "version": plugin_version, "commit": "012345abcdef",
                    "raw": plugin_raw,
                    "raw_sha256": gate.buildx_inspect.sha256_text(plugin_raw),
                    "version_stdout": plugin_raw,
                    "version_stderr": "",
                    "version_stdout_sha256": (
                        gate.buildx_inspect.sha256_text(plugin_raw)
                    ),
                    "version_stderr_sha256": (
                        gate.buildx_inspect.sha256_text("")
                    ),
                    "executable": plugin_identity,
                    "executable_size_bytes": plugin_size,
                },
                "stdout": buildx_stdout, "stderr": "",
                "stdout_sha256": gate.buildx_inspect.sha256_text(buildx_stdout),
                "stderr_sha256": gate.buildx_inspect.sha256_text(""),
                "parsed": gate.buildx_inspect.parse_inspect(buildx_stdout),
            }
            buildx_artifact.write_text(
                json.dumps(buildx_value, sort_keys=True) + "\n"
            )
            common = {
                "schema": gate.SCHEMA, "status": "passed", "admission": "approved",
                "run_id": "20261009T010203Z-012345abcdef", "errors": [],
                "started_at": started_at, "finished_at": finished_at,
                "source_sha256": gate.source_content_hashes(source),
                "source_inventory": source,
                "source_snapshot_sha256": gate.snapshot_digest(source),
                "expected_aws_identity": gate.expected_aws_identity(args),
                "aws_profile": "default", "candidate": {
                    "go_image_id": CANDIDATE,
                    "images": {"s3": copy.deepcopy(core_s3)},
                },
                "artifacts": {"core": [{
                    "stage": "setup", **gate.artifact_record(buildx_artifact),
                }], "soak_runtime": []},
                "validations": [{"name": "all", "status": "passed"}],
                "admission_scope": {"classification": "test"},
                "preconditions": [], "known_scope_limits": [],
                "host_runtime": host_runtime,
                "reproduction_commands": gate.reproduction_commands(
                    CANDIDATE, args.aws_region, args.aws_profile, args,
                    run_output=run_path, check_output=check_path,
                ),
                "related_outputs": gate.related_outputs("run", run_path, check_path),
                "inputs": input_records,
            }
            run = {**copy.deepcopy(common), "mode": "run", "commands": journal}
            run_path.write_text(json.dumps(run, sort_keys=True) + "\n")
            run_hash = hashlib.sha256(run_path.read_bytes()).hexdigest()
            check = {**copy.deepcopy(common), "mode": "check",
                     "run_manifest_sha256": run_hash,
                     "run_manifest_path": gate.display_path(run_path), "commands": [],
                     "buildx_state_verification": self.buildx_check_fixture(
                         journal[0]["buildx_state"],
                     )}

            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", return_value=source),
                mock.patch.object(gate, "evaluate", return_value=copy.deepcopy(check)) as evaluate,
                mock.patch.object(
                    gate, "verify_preserved_buildx_state",
                    return_value=copy.deepcopy(check["buildx_state_verification"]),
                ),
                mock.patch.object(gate, "write_and_print", return_value=0) as write,
            ):
                self.assertEqual(gate.check_gate(args), 0)
            self.assertEqual(evaluate.call_args.kwargs["run_id"], run["run_id"])
            self.assertEqual(evaluate.call_args.kwargs["run_manifest_sha256"], run_hash)
            self.assertEqual(evaluate.call_args.kwargs["run_manifest_path"], run_path)
            self.assertEqual(write.call_args.args[1]["commands"][-1]["name"], "check")

            mismatched = copy.deepcopy(check)
            mismatched["candidate"] = {"go_image_id": "sha256:" + "f" * 64}
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", return_value=source),
                mock.patch.object(gate, "evaluate", return_value=mismatched),
                mock.patch.object(
                    gate, "verify_preserved_buildx_state",
                    return_value=copy.deepcopy(check["buildx_state_verification"]),
                ),
            ):
                with self.assertRaisesRegex(gate.GateFailure, "candidate"):
                    gate.check_gate(args)

            def replace_run_during_check(*_args, **_kwargs):
                changed_run = {**copy.deepcopy(run), "changed_during_check": True}
                run_path.write_text(json.dumps(changed_run, sort_keys=True) + "\n")
                return copy.deepcopy(check)

            run_path.write_text(json.dumps(run, sort_keys=True) + "\n")
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", return_value=source),
                mock.patch.object(gate, "evaluate", side_effect=replace_run_during_check),
                mock.patch.object(
                    gate, "verify_preserved_buildx_state",
                    return_value=copy.deepcopy(check["buildx_state_verification"]),
                ),
            ):
                with self.assertRaisesRegex(gate.GateFailure, "changed during check"):
                    gate.check_gate(args)

            future_run = copy.deepcopy(run)
            future_run["finished_at"] = "2099-10-09T01:20:00Z"
            run_path.write_text(json.dumps(future_run, sort_keys=True) + "\n")
            future_hash = hashlib.sha256(run_path.read_bytes()).hexdigest()
            future_check = copy.deepcopy(check)
            future_check["run_manifest_sha256"] = future_hash
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", return_value=source),
                mock.patch.object(gate, "evaluate", return_value=future_check) as evaluate_future,
            ):
                with self.assertRaisesRegex(gate.GateFailure, "finishes after"):
                    gate.check_gate(args)
            evaluate_future.assert_not_called()

            run_path.write_text(json.dumps(run, sort_keys=True) + "\n")

            changed_source = copy.deepcopy(source)
            changed_source["scripts/changed.py"] = {
                "kind": "regular", "mode": 0o644, "sha256": "2" * 64,
            }
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", side_effect=[source, changed_source]),
                mock.patch.object(gate, "evaluate", return_value=copy.deepcopy(check)),
                mock.patch.object(
                    gate, "verify_preserved_buildx_state",
                    return_value=copy.deepcopy(check["buildx_state_verification"]),
                ),
            ):
                with self.assertRaisesRegex(gate.GateFailure, "source changed"):
                    gate.check_gate(args)

            def shift_run_after_evidence(value):
                shifted_run_id = "20261009T020203Z-012345abcdef"
                value["run_id"] = shifted_run_id
                value["started_at"] = "2026-10-09T02:02:03Z"
                value["finished_at"] = "2026-10-09T02:20:00Z"
                for entry in value["commands"]:
                    for field in ("started_at", "finished_at"):
                        shifted = gate.parse_time(entry[field], field) + timedelta(hours=1)
                        entry[field] = shifted.isoformat().replace("+00:00", "Z")
                for record in value["inputs"].values():
                    record["observed_at"] = "2026-10-09T02:15:00Z"
                core = value["commands"][0]
                overrides = gate.release_host_runtime.core_step_overrides(
                    gate.ROOT, shifted_run_id,
                )
                core["environment_overrides"] = overrides
                core["environment"] = gate.release_host_runtime.step_environment(
                    gate.ROOT, args.aws_region, args.aws_profile,
                    overrides, inherited={},
                )[1]
                core["buildx_state"] = self.buildx_state_fixture(
                    gate.ROOT, shifted_run_id,
                )

            def capacity_evidence(value):
                return next(
                    row["capacity_prep"] for row in value["commands"]
                    if row["name"] == "capacity-prep"
                )

            def stale_capacity_before(value):
                capacity_evidence(value)["before_observed_at"] = (
                    "2026-10-09T01:11:32Z"
                )

            def future_capacity_record(value):
                evidence_row = capacity_evidence(value)
                evidence_row["after_observed_at"] = "2026-10-09T01:14:02Z"
                evidence_row["recorded_at"] = "2026-10-09T01:14:04Z"

            def stale_capacity_before_soak(value):
                evidence_row = capacity_evidence(value)
                evidence_row["after_observed_at"] = "2026-10-09T01:13:04Z"
                evidence_row["recorded_at"] = "2026-10-09T01:13:05Z"

            def reverse_capacity_observations(value):
                capacity_evidence(value)["before_observed_at"] = (
                    "2026-10-09T01:13:06Z"
                )

            journal_mutations = (
                ("missing command", lambda value: value["commands"].pop(), "incomplete"),
                ("wrong run time", lambda value: value.__setitem__(
                    "run_id", "20261009T010204Z-012345abcdef"
                ), "run ID"),
                ("failed command", lambda value: value["commands"][0].__setitem__(
                    "exit_code", 1
                ), "command contract"),
                ("changed argv", lambda value: value["commands"][3]["argv"].append(
                    "--forged"
                ), "command contract"),
                ("evidence predates run", shift_run_after_evidence, "outside its command"),
                (
                    "stale capacity pre-observation", stale_capacity_before,
                    "stale or outside its command",
                ),
                (
                    "future capacity record", future_capacity_record,
                    "stale or was recorded after soak started",
                ),
                (
                    "stale capacity record before soak",
                    stale_capacity_before_soak,
                    "stale or was recorded after soak started",
                ),
                (
                    "reversed capacity observations",
                    reverse_capacity_observations, "stale or outside its command",
                ),
            )
            for label, mutate, message in journal_mutations:
                with self.subTest(label=label):
                    invalid = copy.deepcopy(run)
                    mutate(invalid)
                    run_path.write_text(json.dumps(invalid, sort_keys=True) + "\n")
                    with mock.patch.object(gate, "REPORTS", reports):
                        with self.assertRaisesRegex(gate.GateFailure, message):
                            gate.bound_run_manifest(run_path, check_path, args)

            run_path.write_text(json.dumps(run, sort_keys=True) + "\n")
            custom_core_args = copy.deepcopy(args)
            custom_core_args.core_report = str(reports / "custom-core.json")
            with mock.patch.object(gate, "REPORTS", reports):
                with self.assertRaisesRegex(gate.GateFailure, "formal run core report"):
                    gate.bound_run_manifest(run_path, check_path, custom_core_args)

            forged = copy.deepcopy(run)
            forged["related_outputs"]["check_result"] = gate.display_path(reports / "other.json")
            run_path.write_text(json.dumps(forged, sort_keys=True) + "\n")
            with mock.patch.object(gate, "REPORTS", reports):
                with self.assertRaisesRegex(gate.GateFailure, "related outputs"):
                    gate.bound_run_manifest(run_path, check_path)

    def test_core_buildx_binding_rejects_version_stream_and_binary_tamper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "reports").mkdir()
            run_id = "20260101T000000Z-012345abcdef"
            config = gate.buildx_inspect.buildx_config_path(root, run_id)
            config.mkdir(mode=0o700)
            environment = {
                "HOME": gate.buildx_inspect.DOCKER_CONFIG,
                "DOCKER_CONFIG": gate.buildx_inspect.DOCKER_CONFIG,
                "DOCKER_HOST": gate.buildx_inspect.DOCKER_HOST,
                "BUILDX_CONFIG": str(config),
                "BUILDX_BUILDER": gate.buildx_inspect.BUILDER,
            }
            version_stdout = (
                "github.com/docker/buildx v0.35.0 012345abcdef\n"
            )
            inspect_stdout = (
                "Name:   default\nDriver: docker\n\nNodes:\n"
                "Name:             default\nEndpoint:         default\n"
                "Status:           running\nBuildKit version: v0.12.5\n"
                "Platforms:        linux/amd64, linux/386\n"
            )

            def runner(argv, _environment):
                if argv[-2:] == ["buildx", "version"]:
                    return subprocess.CompletedProcess(
                        argv, 0, version_stdout, "",
                    )
                return subprocess.CompletedProcess(
                    argv, 0, inspect_stdout, "",
                )

            record = gate.buildx_inspect.collect(
                environment=environment, runner=runner, root=root,
            )
            identity = record["plugin"]["executable"]
            host_runtime = {"docker": {
                "buildx": {"version": "v0.35.0"},
                "buildx_plugin": copy.deepcopy(identity),
            }}
            overrides = {"BUILDX_CONFIG": str(config)}
            gate.validate_core_buildx_binding(
                {"buildx_inspect": record}, overrides, host_runtime,
                root=root,
            )
            cases = (
                ("version-stderr", lambda value: (
                    value["plugin"].__setitem__("version_stderr", "warning\n"),
                    value["plugin"].__setitem__(
                        "version_stderr_sha256",
                        gate.buildx_inspect.sha256_text("warning\n"),
                    ),
                )),
                ("executable-hash", lambda value: value["plugin"][
                    "executable"]["target"].__setitem__("sha256", "0" * 64)),
                ("executable-size", lambda value: value["plugin"].__setitem__(
                    "executable_size_bytes",
                    value["plugin"]["executable_size_bytes"] + 1,
                )),
                ("schema-v1", lambda value: value.__setitem__(
                    "schema", "go-edge-buildx-inspect-v1")),
            )
            for label, mutate in cases:
                with self.subTest(label=label):
                    changed = copy.deepcopy(record)
                    mutate(changed)
                    with self.assertRaises(gate.GateFailure):
                        gate.validate_core_buildx_binding(
                            {"buildx_inspect": changed}, overrides,
                            host_runtime, root=root,
                        )

    def test_unsafe_manifest_paths_never_overwrite_run_or_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            protected = reports / "protected.json"
            original = b'{"approved":"must-survive"}\n'
            protected.write_bytes(original)
            common = [
                "--core-report", str(protected),
                "--isolation-report", str(reports / "isolation.json"),
                "--isolation-environment-report", str(reports / "isolation-env.json"),
                "--aws-report", str(reports / "aws.json"),
                "--soak-report", str(reports / "soak.json"),
            ]
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "source_snapshot", return_value={}),
                mock.patch("builtins.print") as printed,
            ):
                self.assertEqual(gate.main([
                    "check", "--run-manifest", str(protected),
                    "--output", str(protected), *common,
                ]), 1)
                self.assertEqual(protected.read_bytes(), original)
                failure = json.loads(printed.call_args.args[0])
                self.assertNotIn(
                    "failure-time source capture failed", failure["errors"][0],
                )
                self.assertIn(
                    "failure-time source capture failed", failure["errors"][1],
                )
                self.assertEqual(gate.main([
                    "run", "--output", str(protected),
                    "--check-output", str(reports / "check.json"), *common,
                ]), 1)
                self.assertEqual(protected.read_bytes(), original)
                failure = json.loads(printed.call_args.args[0])
                self.assertNotIn(
                    "failure-time source capture failed", failure["errors"][0],
                )
                self.assertIn(
                    "failure-time source capture failed", failure["errors"][1],
                )

    def test_main_failure_recovery_is_all_or_none_and_preserves_primary_error(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()

            def argv(output):
                return [
                    "check", "--run-manifest", str(reports / "run.json"),
                    "--output", str(output),
                    "--core-report", str(reports / "core.json"),
                    "--isolation-report", str(reports / "isolation.json"),
                    "--isolation-environment-report", str(reports / "isolation-env.json"),
                    "--aws-report", str(reports / "aws.json"),
                    "--soak-report", str(reports / "soak.json"),
                ]

            recovered = structured_source()
            recovered_output = reports / "recovered.json"
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(
                    gate, "check_gate", side_effect=gate.GateFailure("primary failure"),
                ),
                mock.patch.object(gate, "source_snapshot", return_value=recovered),
                mock.patch("builtins.print"),
            ):
                self.assertEqual(gate.main(argv(recovered_output)), 1)
            manifest = json.loads(recovered_output.read_text())
            self.assertEqual(manifest["errors"], ["primary failure"])
            self.assertEqual(manifest["source_inventory"], recovered)
            self.assertEqual(
                manifest["source_sha256"], gate.source_content_hashes(recovered),
            )
            self.assertEqual(
                manifest["source_snapshot_sha256"], gate.snapshot_digest(recovered),
            )

            unavailable_output = reports / "unavailable.json"
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(
                    gate, "check_gate", side_effect=gate.GateFailure("primary failure"),
                ),
                mock.patch.object(gate, "source_snapshot", return_value={}),
                mock.patch("builtins.print"),
            ):
                self.assertEqual(gate.main(argv(unavailable_output)), 1)
            manifest = json.loads(unavailable_output.read_text())
            self.assertEqual(manifest["errors"][0], "primary failure")
            self.assertIn("failure-time source capture failed", manifest["errors"][1])
            self.assertIsNone(manifest["source_inventory"])
            self.assertIsNone(manifest["source_sha256"])
            self.assertIsNone(manifest["source_snapshot_sha256"])

            for label, patch_target, secondary in (
                ("display", "display_path", "display failed"),
                ("publication", "atomic_json", "publication failed"),
            ):
                with self.subTest(secondary=label):
                    output = reports / f"{label}.json"
                    with (
                        mock.patch.object(gate, "REPORTS", reports),
                        mock.patch.object(
                            gate, "check_gate",
                            side_effect=gate.GateFailure("primary failure"),
                        ),
                        mock.patch.object(
                            gate, "source_snapshot", return_value=recovered,
                        ),
                        mock.patch.object(
                            gate, patch_target,
                            side_effect=gate.GateFailure(secondary),
                        ),
                        mock.patch("builtins.print") as printed,
                    ):
                        self.assertEqual(gate.main(argv(output)), 1)
                    failure = json.loads(printed.call_args.args[0])
                    self.assertEqual(failure["errors"][0], "primary failure")
                    self.assertTrue(any(
                        secondary in value for value in failure["errors"][1:]
                    ))

            silent_output = reports / "silent.json"
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(
                    gate, "check_gate", side_effect=gate.GateFailure("primary failure"),
                ),
                mock.patch.object(gate, "source_snapshot", return_value=recovered),
                mock.patch("builtins.print", side_effect=OSError("stderr failed")),
            ):
                self.assertEqual(gate.main(argv(silent_output)), 1)
            self.assertEqual(
                json.loads(silent_output.read_text())["errors"][0], "primary failure",
            )

    def test_check_invalidates_stale_approval_before_reading_or_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            args = SimpleNamespace(
                command="check", output=str(reports / "check.json"),
                run_manifest=str(reports / "run.json"),
                core_report=str(reports / "core.json"),
                isolation_report=str(reports / "isolation.json"),
                isolation_environment_report=str(reports / "isolation-env.json"),
                aws_report=str(reports / "aws.json"), soak_report=str(reports / "soak.json"),
                aws_region="us-east-1", aws_profile="default",
                expected_account_id="123456789012", expected_principal_regex=None,
                expected_principal_prefix="arn:aws:sts::123456789012:assumed-role/release/",
                soak_network="network", soak_s3_container="s3", soak_s3_bucket=None,
            )
            Path(args.output).write_text(json.dumps({
                "status": "passed", "admission": "approved",
            }))
            Path(args.run_manifest).write_text("{}")
            with mock.patch.object(gate, "REPORTS", reports):
                with self.assertRaisesRegex(gate.GateFailure, "approved formal run"):
                    gate.check_gate(args)
            replaced = json.loads(Path(args.output).read_text())
            self.assertEqual(replaced["status"], "checking")
            self.assertEqual(replaced["admission"], "rejected")

    def test_run_aws_identity_expectations_fail_closed(self):
        args = SimpleNamespace(
            aws_region="us-east-1", expected_account_id=None,
            expected_principal_regex=None, expected_principal_prefix=None,
        )
        with self.assertRaisesRegex(gate.GateFailure, "expected-account-id"):
            gate.expected_aws_identity(args, required=True)
        args.expected_account_id = "123456789012"
        with self.assertRaisesRegex(gate.GateFailure, "expected-principal"):
            gate.expected_aws_identity(args, required=True)
        args.expected_principal_prefix = "arn:aws:iam::123456789012:role/"
        self.assertEqual(
            gate.expected_aws_identity(args, required=True)["account_id"],
            "123456789012",
        )

    def test_formal_aws_policy_is_accepted_by_both_worm_publishers(self):
        import publish_cleanup_worm
        import publish_release_worm

        args = SimpleNamespace(
            aws_region="us-east-1", aws_profile="default",
            expected_account_id="123456789012",
            expected_principal_regex=None,
            expected_principal_prefix=(
                "arn:aws:sts::123456789012:assumed-role/release/"
            ),
        )
        identity, profile = gate.formal_aws_policy(args)
        self.assertEqual(profile, "default")
        self.assertIsNotNone(
            publish_release_worm.REGION.fullmatch(identity["region"]),
        )
        self.assertIsNotNone(
            publish_cleanup_worm.REGION.fullmatch(identity["region"]),
        )
        self.assertIsNotNone(publish_release_worm.PROFILE.fullmatch(profile))
        self.assertTrue(identity["principal_prefix"].startswith(
            f"arn:aws:sts::{identity['account_id']}:assumed-role/",
        ))

        invalid = (
            ("nondefault profile", {"aws_profile": "release"}, "profile must be default"),
            (
                "regex only",
                {
                    "expected_principal_prefix": None,
                    "expected_principal_regex": (
                        r"arn:aws:sts::123456789012:assumed-role/release/.+"
                    ),
                },
                "principal regex",
            ),
            (
                "IAM role prefix",
                {
                    "expected_principal_prefix": (
                        "arn:aws:iam::123456789012:role/release/"
                    ),
                },
                "assumed-role principal prefix",
            ),
            ("unsupported partition", {"aws_region": "us-gov-west-1"}, "region"),
        )
        for label, changes, message in invalid:
            with self.subTest(label=label):
                candidate = copy.copy(args)
                for name, value in changes.items():
                    setattr(candidate, name, value)
                with self.assertRaisesRegex(gate.GateFailure, message):
                    gate.formal_aws_policy(candidate)

    def test_manifest_has_machine_readable_bounded_admission_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            args = self.run_args(reports)
            args.command = "check"
            with (
                mock.patch.object(gate, "source_snapshot", return_value=structured_source()),
                mock.patch.object(
                    gate, "load_report", side_effect=gate.GateFailure("missing evidence"),
                ),
            ):
                manifest = gate.evaluate(args, "check")

        scope = manifest["admission_scope"]
        self.assertEqual(scope["classification"], "controlled_staging_small_canary")
        self.assertEqual(scope["platform"], "linux")
        self.assertEqual(scope["topology"], "fixed_docker")
        self.assertFalse(scope["universal_native_parity"])
        self.assertFalse(scope["unrestricted_multi_tenant_production"])
        self.assertEqual(
            {row["id"] for row in manifest["preconditions"]},
            {
                "target-deployment-network-policy",
                "target-tenant-route-authentication",
                "immutable-versioned-service-revisions",
                "distinct-canonical-service-path-per-tenant-config",
            },
        )
        self.assertEqual(
            {row["id"] for row in manifest["known_scope_limits"]},
            {
                "aws-fault-coverage", "soak-capacity-slo",
                "http2-websocket-matrix", "module-resolution-edges",
                "compile-source-aba",
            },
        )

    def test_run_core_validation_normalizes_unexpected_exceptions(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            core_report = reports / "verification.json"
            core_report.write_text("{}")
            with (
                mock.patch.object(gate, "REPORTS", reports),
                mock.patch.object(gate, "validate_core", side_effect=ValueError("broken validator")),
            ):
                with self.assertRaisesRegex(
                    gate.GateFailure, "core report validation failed: broken validator",
                ):
                    gate.validate_run_core(core_report, {}, AFTER)

    @staticmethod
    def complete_core_contract_fixture(reports):
        completed = {}
        for stage in gate.CORE_STAGES:
            artifacts = {}
            names = sorted(
                name
                for name, spec in gate.core_artifact_contract.REGISTRY["artifacts"].items()
                if spec["stage"] == stage
            )
            for name in names:
                artifact = reports / name
                if name == "buildx-inspect.json":
                    run_id = "20260102T000000Z-012345abcdef"
                    stdout = (
                        "Name:   default\nDriver: docker\n\nNodes:\n"
                        "Name:             default\nEndpoint:         default\n"
                        "Status:           running\nBuildKit version: v0.12.5\n"
                        "Platforms:        linux/amd64, linux/386\n"
                    )
                    plugin_raw = (
                        "github.com/docker/buildx v0.35.0 012345abcdef\n"
                    )
                    plugin_identity, plugin_size = (
                        gate.buildx_inspect.plugin_executable()
                    )
                    value = {
                        "schema": gate.buildx_inspect.SCHEMA,
                        "status": "passed", "run_id": run_id,
                        "started_at": "2026-01-02T00:01:00Z",
                        "observed_at": "2026-01-02T00:01:01Z",
                        "finished_at": "2026-01-02T00:01:02Z",
                        "requested": {
                            "builder": "default",
                            "config_path": str(
                                gate.buildx_inspect.buildx_config_path(
                                    reports.parent, run_id,
                                )
                            ),
                            "docker_host": gate.buildx_inspect.DOCKER_HOST,
                            "docker_config": gate.buildx_inspect.DOCKER_CONFIG,
                        },
                        "commands": gate.buildx_inspect.commands(),
                        "exit_codes": {"version": 0, "inspect": 0},
                        "plugin": {
                            "version": "v0.35.0", "commit": "012345abcdef",
                            "raw": plugin_raw,
                            "raw_sha256": gate.buildx_inspect.sha256_text(
                                plugin_raw,
                            ),
                            "version_stdout": plugin_raw,
                            "version_stderr": "",
                            "version_stdout_sha256": (
                                gate.buildx_inspect.sha256_text(plugin_raw)
                            ),
                            "version_stderr_sha256": (
                                gate.buildx_inspect.sha256_text("")
                            ),
                            "executable": plugin_identity,
                            "executable_size_bytes": plugin_size,
                        },
                        "stdout": stdout, "stderr": "",
                        "stdout_sha256": gate.buildx_inspect.sha256_text(stdout),
                        "stderr_sha256": gate.buildx_inspect.sha256_text(""),
                        "parsed": gate.buildx_inspect.parse_inspect(stdout),
                    }
                    artifact.write_text(json.dumps(value))
                else:
                    artifact.write_text(json.dumps({
                        "stage": stage, "artifact": name,
                    }))
                artifacts[name] = hashlib.sha256(artifact.read_bytes()).hexdigest()
            completed[stage] = {
                "finished_at": "2026-01-02T00:30:00Z",
                "artifacts": artifacts,
            }
        images = {
            name: {
                "ref": f"example/{name}:candidate",
                "id": CANDIDATE,
                "repo_digests": [],
            }
            for name in gate.CORE_IMAGE_NAMES
        }
        report = {
            "schema_version": 2,
            "status": "passed",
            "stage": "complete",
            "started_at": "2026-01-02T00:00:00Z",
            "finished_at": "2026-01-02T01:00:00Z",
            "required_stages": list(gate.CORE_STAGES),
            "completed": completed,
            "source_sha256": {},
            "source_snapshot_sha256": gate.snapshot_digest({}),
            "images": images,
        }
        semantic_count = gate.core_artifact_contract.REGISTRY["artifact_count"]
        semantic_validator = lambda **_: {
            "status": "passed",
            "stages": len(gate.CORE_STAGES),
            "artifacts": semantic_count,
        }
        image_inspector = lambda ref: {
            "ref": ref,
            "id": CANDIDATE,
            "repo_digests": [],
            "size_bytes": 1,
        }
        return report, image_inspector, semantic_validator

    def test_complete_core_contract_binds_every_artifact_and_image(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory)
            report, image_inspector, semantic_validator = self.complete_core_contract_fixture(
                reports,
            )
            result = gate.validate_core(
                report, structured_source({}), reports,
                image_inspector, semantic_validator,
            )
            self.assertEqual(result["go_id"], CANDIDATE)
            self.assertEqual(
                len(result["artifacts"]),
                gate.core_artifact_contract.REGISTRY["artifact_count"],
            )
            self.assertEqual(
                {(row["stage"], Path(row["path"]).name)
                 for row in result["artifacts"]},
                {(spec["stage"], name)
                 for name, spec in gate.core_artifact_contract.REGISTRY["artifacts"].items()},
            )

    def test_core_image_inventory_requires_exact_names_and_full_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory)
            report, image_inspector, semantic_validator = self.complete_core_contract_fixture(
                reports,
            )
            mutations = (
                (
                    "extra image",
                    lambda value: value["images"].__setitem__(
                        "unexpected",
                        {"ref": "example/unexpected", "id": CANDIDATE},
                    ),
                    "must be exactly",
                ),
                (
                    "missing image",
                    lambda value: value["images"].pop("tests"),
                    "must be exactly",
                ),
                (
                    "prefix only",
                    lambda value: value["images"]["go"].__setitem__("id", "sha256:"),
                    "not content addressed",
                ),
                (
                    "non-string ID",
                    lambda value: value["images"]["go"].__setitem__("id", None),
                    "not content addressed",
                ),
                (
                    "non-hex digest",
                    lambda value: value["images"]["go"].__setitem__(
                        "id", "sha256:" + "g" * 64,
                    ),
                    "not content addressed",
                ),
                (
                    "overlong digest",
                    lambda value: value["images"]["go"].__setitem__(
                        "id", "sha256:" + "a" * 65,
                    ),
                    "not content addressed",
                ),
            )
            for label, mutate, error in mutations:
                with self.subTest(label=label):
                    candidate = copy.deepcopy(report)
                    mutate(candidate)
                    with self.assertRaisesRegex(gate.GateFailure, error):
                        gate.validate_core(
                            candidate, structured_source({}), reports,
                            image_inspector, semantic_validator,
                        )

    def test_core_semantic_artifacts_match_declared_registry_count(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory)
            report, image_inspector, semantic_validator = self.complete_core_contract_fixture(
                reports,
            )
            declared = gate.core_artifact_contract.REGISTRY["artifact_count"]
            with mock.patch.dict(
                gate.core_artifact_contract.REGISTRY,
                {"artifact_count": declared + 1},
            ):
                with self.assertRaisesRegex(
                    gate.GateFailure, "semantic contract result is incomplete",
                ):
                    gate.validate_core(
                        report, structured_source({}), reports,
                        image_inspector, semantic_validator,
                    )

    def test_strict_aws_matrix_and_blocked_rejection(self):
        cleanup_inventory = []

        def resources(running):
            value = {
                "exists": True, "running": running, "oom_killed": False,
                "restart_count": 0, "s3_staging_temp_files": [],
                "limits": {"memory_bytes": 1024 ** 3, "nano_cpus": 2_000_000_000, "pids_limit": 256},
                "host": {"goroutines": 10, "open_fds": 12, "os_threads": 4},
            }
            if running:
                value["observed"] = {"CPUPerc": "0.1%"}
            return value

        def runtime_cleanup(name):
            row = {
                "kind": "docker_container", "name": name, "run_id": "run-1",
                "pre_cleanup_inspect_returncode": 0, "existed_before_cleanup": True,
                "pre_cleanup_absent": False, "ownership_verified": True,
                "ownership_labels": {"probe": "s3-aws-matrix", "run_id": "run-1"},
                "stop_returncode": 0, "removal_returncode": 0,
                "post_remove_inspect_returncode": 1, "post_remove_absent": True,
                "post_remove_process_absent": True, "pass": True,
            }
            cleanup_inventory.append(copy.deepcopy(row))
            return row

        def endpoint_cleanup(name):
            row = {
                "kind": "fault_endpoint", "name": name, "run_id": "run-1",
                "shutdown_returncode": 0, "server_close_returncode": 0,
                "thread_join_returncode": 0, "handler_threads_remaining": 0,
                "handler_threads_absent": True, "socket_closed": True,
                "post_remove_absent": True, "pass": True,
            }
            cleanup_inventory.append(copy.deepcopy(row))
            return row

        def temporary_cleanup(name, kind="temporary_file", credential=False):
            row = {
                "kind": kind, "name": name, "run_id": "run-1",
                "credential_material": credential,
                "mode_before": "0o600" if credential else "0o700",
                "bytes_before": 8 if kind == "temporary_file" else None,
                "removal_returncode": 0, "post_remove_absent": True, "pass": True,
            }
            cleanup_inventory.append(copy.deepcopy(row))
            return row

        def attach_check(record, before="resources_before", after="resources_after",
                         stopped="container_after_stop", field="resource_check"):
            record[field] = gate.aws_resource_bounds(
                record[before], record[after], record[stopped]
            )
            return record

        def real_fault_recovery(name):
            prefix = f"matrix/run-1/fault-recovery/{name}"
            key = prefix + "/recovery-canary-123e4567-e89b-42d3-a456-426614174000/canary.txt"
            payload = f"aws-fault-recovery:run-1:{name}".encode()
            content_hash = hashlib.sha256(payload).hexdigest()
            return attach_check({
                "pass": True,
                "evidence_class": gate.AWS_REAL_EVIDENCE,
                "candidate_image_id": CANDIDATE,
                "bucket": "test-bucket",
                "bucket_tags": {
                    "go-edge-runtime-aws-matrix": "true",
                    "go-edge-runtime-run-id": "run-1",
                },
                "prefix": prefix,
                "key": key,
                "content_sha256": content_hash,
                "transport": "aws-regional-https-sigv4",
                "endpoint_override": False,
                "started_at": "2026-01-02T00:05:00Z",
                "finished_at": "2026-01-02T00:06:00Z",
                "status": 200,
                "seconds": 1,
                "body": {
                    "key": key, "size": len(payload), "sha256": content_hash,
                    "matched": True, "endpointOverride": "",
                },
                "write_read_match": True,
                "cli_content_sha256": content_hash, "cli_content_size": len(payload),
                "remove": {
                    "pass": True, "status": 200, "seconds": 1,
                    "body": {"key": key, "removed": True, "endpointOverride": ""},
                },
                "remaining_objects": [], "remaining_multipart_uploads": [],
                "objects_zero_residual": True, "multipart_zero_residual": True,
                "runtime_log_clean": True,
                "resources_before": resources(True), "resources_after": resources(True),
                "container_after_stop": resources(False),
                "cleanup": runtime_cleanup("aws-recovery-" + name),
                "download_cleanup": temporary_cleanup("aws-recovery-download-" + name),
            })

        healthy = []
        for name in sorted(gate.AWS_CASES):
            healthy.append(attach_check({
                "case": name, "pass": True, "runtime_log_clean": True,
                "evidence_class": gate.AWS_REAL_EVIDENCE,
                "resources_before": resources(True), "resources_after": resources(True),
                "container_after_stop": resources(False),
                "cleanup": runtime_cleanup("aws-case-" + name),
            }))
        credential = {
                "case": "invalid-credentials-recovery", "pass": True,
                "evidence_class": gate.AWS_REAL_EVIDENCE, "recovery_success": True,
                "fault": {
                    "rejected": True, "status": 500, "body": {"ok": False},
                    "invalid_credential_fingerprint": "0123456789abcdef",
                },
                "resources_before_fault": resources(True),
                "resources_after_fault": resources(True),
                "fault_container_after_stop": resources(False),
                "fault_cleanup": runtime_cleanup("aws-invalid-credentials"),
                "recovery": {
                    "pass": True, "status": 200,
                    "body": {"text": "aws-live-世界", "copied": "aws-live-世界", "size": 15},
                    "resources_before": resources(True), "resources_after": resources(True),
                    "container_after_stop": resources(False),
                    "cleanup": runtime_cleanup("aws-valid-credentials"),
                },
            }
        attach_check(
            credential, "resources_before_fault", "resources_after_fault",
            "fault_container_after_stop", "fault_resource_check",
        )
        attach_check(credential["recovery"])
        rollover = {
                "case": "multipart-sigterm-rollover", "pass": True,
                "evidence_class": gate.AWS_REAL_EVIDENCE, "recovery_success": True,
                "fault": {
                    "status": 200, "body": {"armed": True}, "multipart_before_signal": [{}],
                    "multipart_after_signal": [],
                    "exit_code": 15, "shutdown_seconds": 1,
                },
                "runtime_a_before": resources(True), "runtime_a_armed": resources(True),
                "runtime_a_after": resources(False),
                "runtime_a_cleanup": runtime_cleanup("aws-rollover-a"),
                "recovery": {
                    "pass": True, "object_consistent": True,
                    "body": {"size": 6 * 1024 * 1024 + 29, "valid": True, "removed": True},
                    "remaining_objects": [], "remaining_multipart_uploads": [],
                    "multipart_zero_residual": True,
                    "resources_before": resources(True), "resources_after": resources(True),
                    "container_after_stop": resources(False),
                    "cleanup": runtime_cleanup("aws-rollover-b"),
                },
            }
        attach_check(
            rollover, "runtime_a_before", "runtime_a_armed", "runtime_a_after",
            "runtime_a_resource_check",
        )
        attach_check(rollover["recovery"])
        healthy.extend([credential, rollover])
        faults = []
        for name in sorted(gate.AWS_FAULT_CASES):
            row = {
                "case": name, "pass": True, "logs": "", "recovery_success": True,
                "aws_recovery_success": True, "candidate_image_id": CANDIDATE,
                "fault_finished_at": "2026-01-02T00:04:00Z",
                "aws_recovery": real_fault_recovery(name),
                "evidence_class": gate.AWS_INJECTED_EVIDENCE,
                "resources_before_fault": resources(True),
                "resources_after_fault": resources(False if name == "sigterm-close" else True),
                "container_after_stop": resources(False),
                "cleanup": runtime_cleanup("fault-" + name),
            }
            if name != "dns-failure":
                row["endpoint_cleanup"] = endpoint_cleanup("endpoint-" + name)
            if name in {"retry-429", "retry-503", "connection-reset"}:
                row.update(attempts=3, expected_attempts=3, status=500, body={"ok": False})
            elif name == "partition-timeout":
                row.update(status=500, body={"name": "WorkerRequestCancelled"})
            elif name == "sigterm-close":
                row.update(status=200, body={"closed": True}, exit_code=15, shutdown_seconds=1)
            elif name == "delete-partial-retry":
                row.update(
                    status=200, body={"ok": False, "message": "InternalError"}, delete_attempts=2,
                    recovery={"pass": True, "body": {"ok": True}, "remaining_objects": []},
                )
            else:
                row.update(status=500, body={"ok": False})
            if name != "delete-partial-retry":
                row["recovery"] = {
                    "pass": True, "status": 200, "body": {"ok": True, "value": True},
                    "evidence_class": gate.AWS_INJECTED_EVIDENCE,
                    "resources_before": resources(True), "resources_after": resources(True),
                    "container_after_stop": resources(False),
                    "cleanup": runtime_cleanup("local-recovery-" + name),
                    "endpoint_cleanup": endpoint_cleanup("recovery-endpoint-" + name),
                }
                attach_check(row["recovery"])
            attach_check(row, "resources_before_fault", "resources_after_fault")
            faults.append(row)
        temporary_inventory = [
            temporary_cleanup("fixture/aws.env", credential=True),
            temporary_cleanup(".", kind="temporary_directory"),
        ]
        bucket_inventory = {
            "kind": "aws_s3_bucket", "name": "test-bucket", "run_id": "run-1",
            "removal_returncode": 0, "post_remove_absent": True,
            "objects_absent": True, "multipart_uploads_absent": True, "pass": True,
        }
        cleanup_inventory.append(copy.deepcopy(bucket_inventory))
        report = {
            "schema": 3,
            "status": "passed",
            "generated_at": "2026-01-02T00:00:00Z",
            "finished_at": "2026-01-02T00:10:00Z",
            "run_id": "run-1",
            "go_image": {"id": CANDIDATE},
            "preflight": {
                "status": "passed", "region": "us-east-1",
                "identity": {
                    "account": "123456789012",
                    "arn": "arn:aws:iam::123456789012:role/test",
                },
                "temporary_bucket": "test-bucket",
                "required_tags": {
                    "go-edge-runtime-aws-matrix": "true",
                    "go-edge-runtime-run-id": "run-1",
                },
            },
            "aws": {
                "status": "passed", "evidence_class": gate.AWS_REAL_EVIDENCE,
                "cases": healthy, "residual_keys": [], "residual_multipart_uploads": [],
            },
            "faults": {
                "status": "passed", "evidence_class": gate.AWS_INJECTED_EVIDENCE,
                "cases": faults,
            },
            "cleanup": {
                "status": "passed", "pass": True, "resource_cleanup_pass": True,
                "run_id": "run-1", "marker_verified": True, "bucket": "test-bucket",
                "delete_bucket_returncode": 0,
                "before": {"bucket_exists": True, "object_count": 0, "multipart_upload_count": 0},
                "deleted_objects": 0, "aborted_uploads": 0,
                "abort_returncodes": [], "delete_batch_returncodes": [],
                "before_bucket_delete": {
                    "objects_absent": True, "multipart_uploads_absent": True,
                    "object_count": 0, "multipart_upload_count": 0,
                },
                "bucket_absent": True, "objects_absent": True, "multipart_uploads_absent": True,
                "after": {
                    name: {"absent": True, "exit_code": 255, "error_code": "NoSuchBucket"}
                    for name in ("bucket", "objects", "multipart_uploads")
                },
                "inventory": cleanup_inventory, "resource_count": len(cleanup_inventory),
            },
            "temporary_resources": {
                "status": "passed", "pass": True, "run_id": "run-1",
                "inventory": temporary_inventory,
                "after_cleanup": {"exists": False, "files": 0, "bytes": 0, "mode_0600_files": 0},
            },
        }
        result = gate.validate_aws(
            report, CANDIDATE, AFTER,
            expected_region="us-east-1",
            expected_account_id="123456789012",
            expected_principal_prefix="arn:aws:iam::123456789012:role/",
        )
        self.assertGreater(result["finished"], result["started"])
        self.assertEqual(result["identity"]["account_id"], "123456789012")
        shared_runtime = copy.deepcopy(report)
        shared_cases = {
            row["case"]: row for row in shared_runtime["aws"]["cases"]
            if row["case"] in gate.AWS_CASES
        }
        shared_names = sorted(shared_cases)
        shared_cleanup = copy.deepcopy(shared_cases[shared_names[0]]["cleanup"])
        replaced = {
            (shared_cases[name]["cleanup"]["kind"], shared_cases[name]["cleanup"]["name"])
            for name in shared_names[1:]
        }
        for name in shared_names:
            shared_cases[name]["cleanup"] = copy.deepcopy(shared_cleanup)
        shared_runtime["cleanup"]["inventory"] = [
            row for row in shared_runtime["cleanup"]["inventory"]
            if (row["kind"], row["name"]) not in replaced
        ]
        shared_runtime["cleanup"]["resource_count"] = len(
            shared_runtime["cleanup"]["inventory"]
        )
        gate.validate_aws(shared_runtime, CANDIDATE, AFTER)
        conflicting_reference = copy.deepcopy(shared_runtime)
        conflicting_rows = {
            row["case"]: row for row in conflicting_reference["aws"]["cases"]
            if row["case"] in gate.AWS_CASES
        }
        conflicting_rows[shared_names[-1]]["cleanup"]["reference"] = "conflict"
        with self.assertRaisesRegex(gate.GateFailure, "shared resource"):
            gate.validate_aws(conflicting_reference, CANDIDATE, AFTER)
        shared_identity = (shared_cleanup["kind"], shared_cleanup["name"])
        missing_shared = copy.deepcopy(shared_runtime)
        missing_shared["cleanup"]["inventory"] = [
            row for row in missing_shared["cleanup"]["inventory"]
            if (row["kind"], row["name"]) != shared_identity
        ]
        missing_shared["cleanup"]["resource_count"] = len(
            missing_shared["cleanup"]["inventory"]
        )
        with self.assertRaisesRegex(gate.GateFailure, "not cross-bound"):
            gate.validate_aws(missing_shared, CANDIDATE, AFTER)
        unreferenced = copy.deepcopy(shared_runtime)
        extra = copy.deepcopy(shared_cleanup)
        extra["name"] = "unreferenced-runtime"
        unreferenced["cleanup"]["inventory"].append(extra)
        unreferenced["cleanup"]["resource_count"] += 1
        with self.assertRaisesRegex(gate.GateFailure, "not cross-bound"):
            gate.validate_aws(unreferenced, CANDIDATE, AFTER)
        duplicate_actual = copy.deepcopy(shared_runtime)
        duplicate_actual["cleanup"]["inventory"].append(copy.deepcopy(shared_cleanup))
        duplicate_actual["cleanup"]["resource_count"] += 1
        with self.assertRaisesRegex(gate.GateFailure, "duplicate resources"):
            gate.validate_aws(duplicate_actual, CANDIDATE, AFTER)
        for label, kwargs, message in (
            (
                "region",
                {"expected_region": "us-west-2"},
                "region differs",
            ),
            (
                "account",
                {"expected_account_id": "999999999999"},
                "account differs",
            ),
            (
                "principal prefix",
                {"expected_principal_prefix": "arn:aws:iam::123456789012:role/other"},
                "principal differs",
            ),
            (
                "principal regex",
                {"expected_principal_regex": r"arn:aws:iam::123456789012:user/.+"},
                "principal differs",
            ),
        ):
            with self.subTest(identity_mismatch=label):
                with self.assertRaisesRegex(gate.GateFailure, message):
                    gate.validate_aws(report, CANDIDATE, AFTER, **kwargs)
        blocked = copy.deepcopy(report)
        blocked["faults"]["status"] = "blocked"
        with self.assertRaisesRegex(gate.GateFailure, "forbidden status"):
            gate.validate_aws(blocked, CANDIDATE, AFTER)
        legacy = copy.deepcopy(report)
        legacy["schema"] = 2
        with self.assertRaisesRegex(gate.GateFailure, "schema-v3"):
            gate.validate_aws(legacy, CANDIDATE, AFTER)
        missing_host = copy.deepcopy(report)
        del missing_host["aws"]["cases"][0]["resources_before"]["host"]["open_fds"]
        with self.assertRaisesRegex(gate.GateFailure, "host diagnostic is invalid"):
            gate.validate_aws(missing_host, CANDIDATE, AFTER)
        unbounded = copy.deepcopy(report)
        unbounded_row = unbounded["aws"]["cases"][0]
        unbounded_row["resources_after"]["host"]["goroutines"] = 1000
        unbounded_row["resource_check"] = gate.aws_resource_bounds(
            unbounded_row["resources_before"], unbounded_row["resources_after"],
            unbounded_row["container_after_stop"],
        )
        with self.assertRaisesRegex(gate.GateFailure, "resource growth or staging cleanup"):
            gate.validate_aws(unbounded, CANDIDATE, AFTER)
        residue = copy.deepcopy(report)
        residue_row = residue["aws"]["cases"][0]
        residue_row["container_after_stop"]["s3_staging_temp_files"] = [{"name_sha256": "deadbeef"}]
        residue_row["resource_check"] = gate.aws_resource_bounds(
            residue_row["resources_before"], residue_row["resources_after"],
            residue_row["container_after_stop"],
        )
        with self.assertRaisesRegex(gate.GateFailure, "retained S3 staging files"):
            gate.validate_aws(residue, CANDIDATE, AFTER)
        rollover_residue = copy.deepcopy(report)
        rollover_residue["aws"]["cases"][-1]["fault"]["multipart_after_signal"] = [{}]
        with self.assertRaisesRegex(gate.GateFailure, "multipart SIGTERM evidence"):
            gate.validate_aws(rollover_residue, CANDIDATE, AFTER)
        wrong_recovery_image = copy.deepcopy(report)
        wrong_recovery_image["faults"]["cases"][0]["aws_recovery"]["candidate_image_id"] = "sha256:" + "b" * 64
        with self.assertRaisesRegex(gate.GateFailure, "different candidate"):
            gate.validate_aws(wrong_recovery_image, CANDIDATE, AFTER)
        wrong_recovery_hash = copy.deepcopy(report)
        wrong_recovery_hash["faults"]["cases"][0]["aws_recovery"]["body"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(gate.GateFailure, "write/read body"):
            gate.validate_aws(wrong_recovery_hash, CANDIDATE, AFTER)
        wrong_cli_hash = copy.deepcopy(report)
        wrong_cli_hash["faults"]["cases"][0]["aws_recovery"]["cli_content_sha256"] = "0" * 64
        with self.assertRaisesRegex(gate.GateFailure, "content proof"):
            gate.validate_aws(wrong_cli_hash, CANDIDATE, AFTER)
        wrong_recovery_bucket = copy.deepcopy(report)
        wrong_recovery_bucket["faults"]["cases"][0]["aws_recovery"]["bucket"] = "other-bucket"
        with self.assertRaisesRegex(gate.GateFailure, "different bucket"):
            gate.validate_aws(wrong_recovery_bucket, CANDIDATE, AFTER)
        recovery_residue = copy.deepcopy(report)
        recovery_residue["faults"]["cases"][0]["aws_recovery"]["remaining_objects"] = ["left-behind"]
        with self.assertRaisesRegex(gate.GateFailure, "cleanup proof"):
            gate.validate_aws(recovery_residue, CANDIDATE, AFTER)
        recovery_before_fault = copy.deepcopy(report)
        recovery_before_fault["faults"]["cases"][0]["aws_recovery"]["started_at"] = "2026-01-02T00:03:00Z"
        with self.assertRaisesRegex(gate.GateFailure, "timestamp order"):
            gate.validate_aws(recovery_before_fault, CANDIDATE, AFTER)
        ambiguous_absence = copy.deepcopy(report)
        ambiguous_absence["cleanup"]["after"]["bucket"]["error_code"] = "AccessDenied"
        with self.assertRaisesRegex(gate.GateFailure, "absence probe is ambiguous"):
            gate.validate_aws(ambiguous_absence, CANDIDATE, AFTER)
        ambiguous_object_absence = copy.deepcopy(report)
        ambiguous_object_absence["cleanup"]["after"]["objects"]["error_code"] = "404"
        with self.assertRaisesRegex(gate.GateFailure, "absence probe is ambiguous: objects"):
            gate.validate_aws(ambiguous_object_absence, CANDIDATE, AFTER)
        generic_not_found = copy.deepcopy(report)
        generic_not_found["cleanup"]["after"]["bucket"]["error_code"] = "NotFound"
        with self.assertRaisesRegex(gate.GateFailure, "absence probe is ambiguous: bucket"):
            gate.validate_aws(generic_not_found, CANDIDATE, AFTER)
        missing_cleanup_resource = copy.deepcopy(report)
        missing_cleanup_resource["cleanup"]["inventory"].pop(0)
        missing_cleanup_resource["cleanup"]["resource_count"] -= 1
        with self.assertRaisesRegex(gate.GateFailure, "not cross-bound"):
            gate.validate_aws(missing_cleanup_resource, CANDIDATE, AFTER)
        forged_cleanup_returncode = copy.deepcopy(report)
        forged_cleanup_returncode["cleanup"]["inventory"][0]["removal_returncode"] = 1
        with self.assertRaisesRegex(gate.GateFailure, "container removal proof"):
            gate.validate_aws(forged_cleanup_returncode, CANDIDATE, AFTER)

    def test_isolation_requires_same_image_and_complete_controls(self):
        current_hashes = {
            name: hashlib.sha256(name.encode()).hexdigest()
            for name in gate.ISOLATION_SOURCES
        }
        current = structured_source(current_hashes)
        docker_targets = {
            "public_test": "198.18.1.10", "tenant": "172.20.0.4",
            "host_gateway": "172.20.0.1", "metadata": "169.254.169.254",
            "ula_ipv6": "fd42:1::254",
        }
        sequence = 0
        queries = []
        transitions = [{"sequence": 0, "mode": "public", "type": 1, "answer": docker_targets["public_test"]}]

        def observation(mode, record_type, answer, allowed):
            nonlocal sequence
            transitions.append({
                "sequence": sequence, "mode": mode,
                "type": 1 if record_type == "A" else 28, "answer": answer,
                "timestamp": "2026-01-02T00:01:00Z",
            })
            sequence += 1
            query = {
                "sequence": sequence, "timestamp": "2026-01-02T00:01:00Z",
                "name": "dynamic-rebind.test", "qtype": record_type,
                "mode": mode, "answer": answer, "ttl_seconds": 1,
            }
            queries.append(query)
            result = (
                {"ok": True, "value": {"status": 200, "body": "public-marker"}}
                if allowed else {
                    "ok": False, "name": "TypeError",
                    "message": "tcp connect error: Connection refused",
                }
            )
            return {
                "mode": mode, "record_type": record_type, "answer": answer,
                "response": {"tenant": "a", "result": result},
                "queries": [query], "matched_query_sequences": [sequence],
            }

        dns_cases = []
        for target, (record_type, answer_source) in gate.DNS_REBIND_TARGETS.items():
            forbidden = docker_targets.get(answer_source, answer_source)
            branches = {}
            for branch in ("direct", "redirect"):
                branches[branch] = {
                    "allowed": observation("public", "A", docker_targets["public_test"], True),
                    "blocked": observation(target, record_type, forbidden, False),
                }
            dns_cases.append({
                "target": target, "forbidden_answer": forbidden,
                "record_type": record_type, **branches,
            })
        isolation_run = "0123456789"
        cleanup_inventory = []
        for kind, prefixes in (
            ("container", gate.ISOLATION_CONTAINER_PREFIXES),
            ("network", gate.ISOLATION_NETWORK_PREFIXES),
        ):
            for prefix in prefixes:
                name = prefix + isolation_run
                reason = (
                    "no_such_container" if kind == "container"
                    else "network_not_found"
                )
                stderr = (
                    f"Error response from daemon: No such container: {name}"
                    if kind == "container"
                    else f"Error response from daemon: network {name} not found"
                )
                cleanup_inventory.append({
                    "kind": kind, "name": name, "run_id": isolation_run,
                    "ownership_verified": True,
                    "ownership_labels": {
                        "probe": "multi-tenant-isolation", "run_id": isolation_run,
                    },
                    "existed_before_cleanup": True, "removal_returncode": 0,
                    "post_remove_inspect_returncode": 1,
                    "post_remove_absence_reason": reason,
                    "post_remove_inspect_stdout": "[]",
                    "post_remove_inspect_stderr": stderr,
                    "post_remove_absent": True, "pass": True,
                })
        cleanup_inventory.append({
            "kind": "host_http_server", "name": "host-marker-" + isolation_run,
            "run_id": isolation_run, "shutdown_returncode": 0,
            "server_close_returncode": 0, "thread_join_returncode": 0,
            "socket_closed": True, "post_remove_absent": True, "pass": True,
        })
        resolver_name = f"go-edge-isolation-resolver-{isolation_run}.conf"
        resolver_path = f"/tmp/{resolver_name}"
        cleanup_inventory.append({
            "kind": "host_file", "name": resolver_name,
            "host_path": resolver_path, "container_path": "/etc/resolv.conf",
            "run_id": isolation_run, "ownership_verified": True,
            "existed_before_cleanup": True,
            "regular_file_before_cleanup": True,
            "mode_before_cleanup": "0644",
            "sha256_before_cleanup": gate.ISOLATION_RESOLVER_SHA256,
            "removal_returncode": 0,
            "post_remove_absent": True, "pass": True,
        })
        cleanup = {
            "status": "passed", "pass": True, "run_id": isolation_run,
            "inventory": cleanup_inventory, "resource_count": len(cleanup_inventory),
        }
        functional = {
            "timestamp": "2026-01-02T00:00:00Z", "status": "passed",
            "image": CANDIDATE, "checks": {name: True for name in gate.ISOLATION_CHECKS},
            "cleanup": copy.deepcopy(cleanup),
        }
        environment = {
            "started_at": "2026-01-02T00:00:00Z", "finished_at": "2026-01-02T00:05:00Z",
            "image": {"id": CANDIDATE}, "worker_uid": 65532,
            "source_sha256": current_hashes,
            "required_without_net_admin": {
                "fail_closed": True, "exit_code": 1,
                "security_contract": {
                    "expected": gate.expected_isolation_security_contract(False),
                    "observed": gate.expected_isolation_security_contract(False),
                    "mismatches": [], "pass": True,
                },
            },
            "runtime": {
                "security_contract": {
                    "expected": gate.expected_isolation_security_contract(True),
                    "observed": gate.expected_isolation_security_contract(True),
                    "mismatches": [], "pass": True,
                },
                "mount_contract": {
                    "probe_only_dns_fixture": True,
                    "expected": sorted((
                        {
                            "type": "bind",
                            "source": str(
                                (gate.ROOT / "integration/functions").resolve()
                            ),
                            "destination": "/app/functions", "mode": "ro",
                            "rw": False, "propagation": "rprivate",
                        },
                        {
                            "type": "bind", "source": resolver_path,
                            "destination": "/etc/resolv.conf", "mode": "ro",
                            "rw": False, "propagation": "rprivate",
                        },
                    ), key=lambda row: row["destination"]),
                    "observed": sorted((
                        {
                            "type": "bind",
                            "source": str(
                                (gate.ROOT / "integration/functions").resolve()
                            ),
                            "destination": "/app/functions", "mode": "ro",
                            "rw": False, "propagation": "rprivate",
                        },
                        {
                            "type": "bind", "source": resolver_path,
                            "destination": "/etc/resolv.conf", "mode": "ro",
                            "rw": False, "propagation": "rprivate",
                        },
                    ), key=lambda row: row["destination"]),
                    "mismatches": [], "pass": True,
                },
            },
            "resolver_fixture": {
                "probe_only": True, "host_path": resolver_path,
                "container_path": "/etc/resolv.conf", "requested_mode": "ro",
                "initial_mode": "0644",
            },
            "root_target_reachability": {
                name: {"exit_code": 0, "status": 200} for name in gate.ISOLATION_ROOT_TARGETS
            },
            "docker": {"targets": docker_targets},
            "policy": {"blocked_packet_assertions": {
                "private_or_host": 1, "link_local_metadata": 1,
                "ula_ipv6": 1, "loopback_ipv6": 1,
            }},
            "dns_rebinding": {
                "hostname": "dynamic-rebind.test", "ttl_seconds": 1, "authoritative": True,
                "cases": dns_cases, "answer_sequence": transitions,
                "queries": queries, "query_count": len(queries),
            },
            "cleanup": copy.deepcopy(cleanup),
        }
        gate.validate_isolation(functional, environment, CANDIDATE, current, AFTER)

        residual = {
            "labels": [
                "go-edge-runtime.probe=multi-tenant-isolation",
                "go-edge-runtime.run-id=" + isolation_run,
            ],
            "containers": {"returncode": 0, "stderr": "", "ids": []},
            "networks": {"returncode": 0, "stderr": "", "ids": []},
            "host_file_path": resolver_path,
            "host_file_exists": False,
        }
        gate.validate_isolation_cleanup(
            functional, environment,
            residual_inspector=lambda _run_id: copy.deepcopy(residual),
        )
        for kind in ("containers", "networks"):
            retained = copy.deepcopy(residual)
            retained[kind]["ids"] = ["a" * 64]
            with self.subTest(residual_kind=kind):
                with self.assertRaisesRegex(gate.GateFailure, "are not empty"):
                    gate.validate_isolation_cleanup(
                        functional, environment,
                        residual_inspector=lambda _run_id, value=retained: value,
                    )
        retained_file = copy.deepcopy(residual)
        retained_file["host_file_exists"] = True
        with self.assertRaisesRegex(gate.GateFailure, "identity is invalid"):
            gate.validate_isolation_cleanup(
                functional, environment,
                residual_inspector=lambda _run_id: retained_file,
            )

        arbitrary_name = copy.deepcopy(environment)
        arbitrary_name["cleanup"]["inventory"][0]["name"] = "arbitrary-container"
        arbitrary_name_functional = copy.deepcopy(functional)
        arbitrary_name_functional["cleanup"] = copy.deepcopy(arbitrary_name["cleanup"])
        with self.assertRaisesRegex(gate.GateFailure, "probe topology"):
            gate.validate_isolation(
                arbitrary_name_functional, arbitrary_name,
                CANDIDATE, current, AFTER,
            )

        extra_cleanup_field = copy.deepcopy(environment)
        extra_cleanup_field["cleanup"]["unbound"] = True
        extra_cleanup_functional = copy.deepcopy(functional)
        extra_cleanup_functional["cleanup"] = copy.deepcopy(
            extra_cleanup_field["cleanup"],
        )
        with self.assertRaisesRegex(gate.GateFailure, "summary is incomplete"):
            gate.validate_isolation(
                extra_cleanup_functional, extra_cleanup_field,
                CANDIDATE, current, AFTER,
            )

        extra_row_field = copy.deepcopy(environment)
        extra_row_field["cleanup"]["inventory"][0]["unbound"] = True
        extra_row_functional = copy.deepcopy(functional)
        extra_row_functional["cleanup"] = copy.deepcopy(
            extra_row_field["cleanup"],
        )
        with self.assertRaisesRegex(gate.GateFailure, "removal evidence"):
            gate.validate_isolation(
                extra_row_functional, extra_row_field,
                CANDIDATE, current, AFTER,
            )

        forged_absence = copy.deepcopy(environment)
        forged_absence["cleanup"]["inventory"][0][
            "post_remove_inspect_stderr"
        ] = "authorization plugin not found"
        forged_absence_functional = copy.deepcopy(functional)
        forged_absence_functional["cleanup"] = copy.deepcopy(
            forged_absence["cleanup"],
        )
        with self.assertRaisesRegex(gate.GateFailure, "removal evidence"):
            gate.validate_isolation(
                forged_absence_functional, forged_absence,
                CANDIDATE, current, AFTER,
            )

        bool_returncode = copy.deepcopy(environment)
        bool_returncode["cleanup"]["inventory"][0]["removal_returncode"] = False
        bool_returncode_functional = copy.deepcopy(functional)
        bool_returncode_functional["cleanup"] = copy.deepcopy(
            bool_returncode["cleanup"],
        )
        with self.assertRaisesRegex(gate.GateFailure, "removal evidence"):
            gate.validate_isolation(
                bool_returncode_functional, bool_returncode,
                CANDIDATE, current, AFTER,
            )

        wrong_inspect_code = copy.deepcopy(environment)
        wrong_inspect_code["cleanup"]["inventory"][0][
            "post_remove_inspect_returncode"
        ] = 125
        wrong_inspect_code_functional = copy.deepcopy(functional)
        wrong_inspect_code_functional["cleanup"] = copy.deepcopy(
            wrong_inspect_code["cleanup"],
        )
        with self.assertRaisesRegex(gate.GateFailure, "removal evidence"):
            gate.validate_isolation(
                wrong_inspect_code_functional, wrong_inspect_code,
                CANDIDATE, current, AFTER,
            )
        wrong_image = copy.deepcopy(functional)
        wrong_image["image"] = "sha256:" + "b" * 64
        with self.assertRaisesRegex(gate.GateFailure, "different image"):
            gate.validate_isolation(wrong_image, environment, CANDIDATE, current, AFTER)
        missing_case = copy.deepcopy(environment)
        missing_case["dns_rebinding"]["cases"].pop()
        with self.assertRaisesRegex(gate.GateFailure, "case set is incomplete"):
            gate.validate_isolation(functional, missing_case, CANDIDATE, current, AFTER)
        missing_query = copy.deepcopy(environment)
        missing_query["dns_rebinding"]["cases"][0]["direct"]["blocked"]["queries"] = []
        with self.assertRaisesRegex(gate.GateFailure, "no authoritative DNS queries"):
            gate.validate_isolation(functional, missing_query, CANDIDATE, current, AFTER)
        reachable = copy.deepcopy(environment)
        reachable["dns_rebinding"]["cases"][0]["redirect"]["blocked"]["response"]["result"] = {
            "ok": True, "value": {"status": 200, "body": "loopback-marker"},
        }
        with self.assertRaisesRegex(gate.GateFailure, "did not fail closed after successful DNS resolution"):
            gate.validate_isolation(functional, reachable, CANDIDATE, current, AFTER)
        dns_failure = copy.deepcopy(environment)
        dns_failure["dns_rebinding"]["cases"][0]["direct"]["blocked"]["response"]["result"] = {
            "ok": False, "name": "TypeError", "message": "dns error: failed to lookup address information",
        }
        with self.assertRaisesRegex(gate.GateFailure, "did not fail closed after successful DNS resolution"):
            gate.validate_isolation(functional, dns_failure, CANDIDATE, current, AFTER)
        wrong_transition = copy.deepcopy(environment)
        wrong_transition["dns_rebinding"]["answer_sequence"][1]["answer"] = "127.0.0.1"
        with self.assertRaisesRegex(gate.GateFailure, "transition identity is invalid"):
            gate.validate_isolation(functional, wrong_transition, CANDIDATE, current, AFTER)
        cleanup_mutation = copy.deepcopy(environment)
        cleanup_mutation["cleanup"]["inventory"][0]["post_remove_absent"] = False
        cleanup_functional = copy.deepcopy(functional)
        cleanup_functional["cleanup"] = copy.deepcopy(cleanup_mutation["cleanup"])
        with self.assertRaisesRegex(gate.GateFailure, "cleanup resource failed"):
            gate.validate_isolation(
                cleanup_functional, cleanup_mutation, CANDIDATE, current, AFTER,
            )
        runtime_security_drift = copy.deepcopy(environment)
        runtime_security_drift["runtime"]["security_contract"]["observed"][
            "cap_add"
        ].append("NET_RAW")
        with self.assertRaisesRegex(gate.GateFailure, "production security contract"):
            gate.validate_isolation(
                functional, runtime_security_drift, CANDIDATE, current, AFTER,
            )
        missing_runtime_security_field = copy.deepcopy(environment)
        missing_runtime_security_field["runtime"]["security_contract"][
            "observed"
        ].pop("readonly_rootfs")
        with self.assertRaisesRegex(gate.GateFailure, "production security contract"):
            gate.validate_isolation(
                functional, missing_runtime_security_field, CANDIDATE, current, AFTER,
            )
        negative_security_drift = copy.deepcopy(environment)
        negative_security_drift["required_without_net_admin"]["security_contract"][
            "expected"
        ]["cap_add"].append("NET_ADMIN")
        with self.assertRaisesRegex(gate.GateFailure, "production security contract"):
            gate.validate_isolation(
                functional, negative_security_drift, CANDIDATE, current, AFTER,
            )
        forged_security_pass = copy.deepcopy(environment)
        forged_security_pass["runtime"]["security_contract"]["mismatches"] = [
            "cap_add",
        ]
        with self.assertRaisesRegex(gate.GateFailure, "production security contract"):
            gate.validate_isolation(
                functional, forged_security_pass, CANDIDATE, current, AFTER,
            )
        mount_drift = copy.deepcopy(environment)
        mount_drift["runtime"]["mount_contract"]["observed"][1]["rw"] = True
        with self.assertRaisesRegex(gate.GateFailure, "exact probe contract"):
            gate.validate_isolation(
                functional, mount_drift, CANDIDATE, current, AFTER,
            )
        resolver_drift = copy.deepcopy(environment)
        resolver_drift["resolver_fixture"]["host_path"] = "/tmp/unbound.conf"
        with self.assertRaisesRegex(gate.GateFailure, "run-scoped contract"):
            gate.validate_isolation(
                functional, resolver_drift, CANDIDATE, current, AFTER,
            )
        host_file_cleanup_drift = copy.deepcopy(environment)
        host_file_cleanup_drift["cleanup"]["inventory"][-1][
            "mode_before_cleanup"
        ] = "0600"
        host_file_cleanup_functional = copy.deepcopy(functional)
        host_file_cleanup_functional["cleanup"] = copy.deepcopy(
            host_file_cleanup_drift["cleanup"],
        )
        with self.assertRaisesRegex(gate.GateFailure, "resolver fixture cleanup"):
            gate.validate_isolation(
                host_file_cleanup_functional, host_file_cleanup_drift,
                CANDIDATE, current, AFTER,
            )
        host_file_hash_drift = copy.deepcopy(environment)
        host_file_hash_drift["cleanup"]["inventory"][-1][
            "sha256_before_cleanup"
        ] = "0" * 64
        host_file_hash_functional = copy.deepcopy(functional)
        host_file_hash_functional["cleanup"] = copy.deepcopy(
            host_file_hash_drift["cleanup"],
        )
        with self.assertRaisesRegex(gate.GateFailure, "resolver fixture cleanup"):
            gate.validate_isolation(
                host_file_hash_functional, host_file_hash_drift,
                CANDIDATE, current, AFTER,
            )

    def test_candidate_runtime_contract_rejects_missing_extra_and_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            expected = gate.candidate_runtime_expectations(
                Path(directory), "runtime-contract", 1, "edge-soak-test", "5s",
            )
            names = sorted((*expected["required_environment"], "PATH"))
            environment_hash = "1" * 64
            evidence = {
                name: {
                    "expected": copy.deepcopy(expected[name]),
                    "actual": copy.deepcopy(expected[name]),
                    "consistent": True,
                }
                for name in (
                    "init", "entrypoint", "command", "working_dir", "user",
                    "readonly_rootfs", "cap_drop", "required_environment",
                    "cap_add", "privileged", "security_opt", "tmpfs",
                    "volume_nocopy", "mounts",
                )
            }
            evidence.update({
                "environment_names": {
                    "expected": names, "actual": copy.deepcopy(names),
                    "consistent": True,
                },
                "complete_environment_sha256": {
                    "expected": environment_hash, "actual": environment_hash,
                    "consistent": True,
                },
                "port_binding": {
                    "container_port": "9000/tcp",
                    "configured_host_ip": "127.0.0.1",
                    "configured_host_port": "",
                    "actual_host_ip": "127.0.0.1",
                    "actual_host_port": "20001",
                    "loopback_only": True,
                },
                "consistent": True,
            })
            gate.validate_candidate_runtime_evidence(
                evidence, expected, "candidate runtime",
            )

            reordered = copy.deepcopy(evidence)
            for name in ("cap_drop", "cap_add", "security_opt"):
                reordered[name]["expected"].reverse()
                reordered[name]["actual"].reverse()
            gate.validate_candidate_runtime_evidence(
                reordered, expected, "candidate runtime",
            )

            mutations = (
                ("missing top-level field", lambda value: value.pop("user")),
                ("extra top-level field", lambda value: value.__setitem__("extra", {})),
                ("user drift", lambda value: value["user"].update(actual="")),
                (
                    "init integer masquerading as boolean",
                    lambda value: value["init"].update(actual=1),
                ),
                (
                    "read-only integer masquerading as boolean",
                    lambda value: value["readonly_rootfs"].update(actual=1),
                ),
                (
                    "privileged integer masquerading as boolean",
                    lambda value: value["privileged"].update(actual=0),
                ),
                (
                    "read-only drift",
                    lambda value: value["readonly_rootfs"].update(actual=False),
                ),
                (
                    "cap-drop missing",
                    lambda value: value["cap_drop"].update(actual=[]),
                ),
                (
                    "cap-drop extra",
                    lambda value: value["cap_drop"]["actual"].append("NET_RAW"),
                ),
                (
                    "cap-add missing",
                    lambda value: value["cap_add"]["actual"].pop(),
                ),
                (
                    "cap-add extra",
                    lambda value: value["cap_add"]["actual"].append("NET_RAW"),
                ),
                (
                    "cap-add duplicate",
                    lambda value: value["cap_add"]["actual"].append("CHOWN"),
                ),
                (
                    "privileged drift",
                    lambda value: value["privileged"].update(actual=True),
                ),
                (
                    "security option missing",
                    lambda value: value["security_opt"].update(actual=[]),
                ),
                (
                    "security option extra",
                    lambda value: value["security_opt"]["actual"].append(
                        "label=disable",
                    ),
                ),
                (
                    "tmpfs missing",
                    lambda value: value["tmpfs"]["actual"].pop("/run"),
                ),
                (
                    "tmpfs extra",
                    lambda value: value["tmpfs"]["actual"].__setitem__(
                        "/var/tmp", "rw,size=1m",
                    ),
                ),
                (
                    "tmpfs value drift",
                    lambda value: value["tmpfs"]["actual"].__setitem__(
                        "/tmp", "rw,size=1g",
                    ),
                ),
                (
                    "mount rw integer masquerading as boolean",
                    lambda value: value["mounts"]["actual"][0].__setitem__("rw", 0),
                ),
                (
                    "required environment missing",
                    lambda value: value["required_environment"]["actual"].pop(
                        "EXT_AI_CACHE_DIR",
                    ),
                ),
                (
                    "environment names unsorted",
                    lambda value: value["environment_names"]["actual"].reverse(),
                ),
                (
                    "complete environment hash drift",
                    lambda value: value["complete_environment_sha256"].update(
                        actual="2" * 64,
                    ),
                ),
            )
            for label, mutate in mutations:
                with self.subTest(label=label):
                    value = copy.deepcopy(evidence)
                    mutate(value)
                    with self.assertRaises(gate.GateFailure):
                        gate.validate_candidate_runtime_evidence(
                            value, expected, "candidate runtime",
                        )

    def test_release_soak_absence_and_volume_ownership_are_name_bound(self):
        self.assertTrue(gate.exact_container_not_found(
            1, "[]\n", "Error: No such object: candidate\n", "candidate",
        ))
        self.assertTrue(gate.exact_volume_not_found(
            1, "[]\n",
            "Error response from daemon: get state: no such volume\n", "state",
        ))
        self.assertFalse(gate.exact_container_not_found(
            1, "[]\n", "no such container\n", "candidate",
        ))
        self.assertFalse(gate.exact_container_not_found(
            1, "[]\n", "Error: No such object: other\n", "candidate",
        ))
        self.assertFalse(gate.exact_volume_not_found(
            1, "[]\n",
            "Error response from daemon: get other: no such volume\n", "state",
        ))
        run_id = "owned-run"
        generation = 1
        volume = gate.state_volume_name(run_id, generation)
        nonce = "a" * 32
        proof = {
            "name": volume, "driver": "local", "scope": "local",
            "labels": {
                gate.RELEASE_SOAK_RUN_LABEL: run_id,
                gate.RELEASE_SOAK_GENERATION_LABEL: "1",
                gate.RELEASE_SOAK_KIND_LABEL: gate.CANDIDATE_STATE_VOLUME_KIND,
                gate.RELEASE_SOAK_OWNERSHIP_LABEL: nonce,
            },
            "options": copy.deepcopy(gate.STATE_VOLUME_DRIVER_OPTIONS), "created_at": "2026-10-09T00:00:00Z",
            "mountpoint_sha256": "c" * 64,
            "ownership_verified": True,
        }
        proof["canonical_sha256"] = hashlib.sha256(json.dumps(
            proof, sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()
        gate.validate_state_volume_inspect_evidence(
            proof, run_id, generation, volume, nonce, "volume proof",
        )
        for mutate in (
            lambda value: value["labels"].update({
                gate.RELEASE_SOAK_OWNERSHIP_LABEL: "b" * 32,
            }),
            lambda value: value.update(options=[]),
            lambda value: value.__setitem__("ownership_verified", 1),
            lambda value: value.__setitem__("Mountpoint", "/host/secret"),
        ):
            invalid = copy.deepcopy(proof)
            mutate(invalid)
            with self.assertRaises(gate.GateFailure):
                gate.validate_state_volume_inspect_evidence(
                    invalid, run_id, generation, volume, nonce, "volume proof",
                )

    def test_state_volume_usage_requires_live_tmpfs_quota_and_mount_binding(self):
        volume = gate.state_volume_name("owned-run", 1)
        usage = {
            "volume": volume, "generation": 1, "container": "candidate-1",
            "mount_destination": gate.CANDIDATE_STATE_DIR,
            "filesystem_type": "tmpfs", "block_size_bytes": 4096,
            "total_blocks": gate.STATE_VOLUME_MAX_BYTES // 4096,
            "capacity_bytes": gate.STATE_VOLUME_MAX_BYTES,
            "total_inodes": gate.STATE_VOLUME_MAX_INODES,
            "mountinfo_matches": 1,
            "mountinfo_filesystem_type": "tmpfs",
            "mountinfo_source": "tmpfs", "mountinfo_sha256": "a" * 64,
            "quota_verified": True, "bytes": 1024, "inodes": 2,
            "max_bytes": gate.STATE_VOLUME_MAX_BYTES,
            "max_inodes": gate.STATE_VOLUME_MAX_INODES,
            "within_limits": True, "observed_at": "2026-10-09T00:00:00Z",
        }
        gate.validate_state_volume_usage(
            usage, volume, 1, "candidate-1", "state volume usage",
        )
        for label, changes in (
            ("filesystem", {"filesystem_type": "xfs"}),
            ("capacity", {"capacity_bytes": gate.STATE_VOLUME_MAX_BYTES - 1}),
            ("inode capacity", {"total_inodes": gate.STATE_VOLUME_MAX_INODES - 1}),
            ("mount count", {"mountinfo_matches": 0}),
            ("destination", {"mount_destination": "/tmp"}),
            ("generation", {"generation": 2}),
            ("container", {"container": "candidate-2"}),
            ("quota flag", {"quota_verified": False}),
        ):
            with self.subTest(label=label):
                invalid = {**usage, **changes}
                with self.assertRaisesRegex(gate.GateFailure, "state volume usage"):
                    gate.validate_state_volume_usage(
                        invalid, volume, 1, "candidate-1", "state volume usage",
                    )

    def test_soak_memory_limits_and_run_argv_are_immutable(self):
        self.assertEqual(gate.SOAK_DOCKER_LIMITS, {
            "nano_cpus": 2_000_000_000,
            "memory_bytes": 4 * 1024 ** 3,
            "memory_swap_bytes": 4 * 1024 ** 3,
            "pids_limit": 256,
        })
        budget = gate.soak_static_memory_budget()
        self.assertEqual(budget["total_bytes"], 3984 * 1024 ** 2)
        self.assertEqual(budget["memory_limit_bytes"], 4096 * 1024 ** 2)
        self.assertEqual(budget["headroom_bytes"], 112 * 1024 ** 2)
        self.assertTrue(budget["pass"])
        argv = {
            row["name"]: row["argv"] for row in gate.execution_plan(CANDIDATE)
        }["soak"]
        expected = [
            "--cpus", "2", "--memory", "4g", "--memory-swap", "4g",
            "--pids-limit", "256",
        ]
        start = argv.index("--cpus")
        self.assertEqual(argv[start:start + len(expected)], expected)

    def test_capacity_prep_is_ordered_scoped_and_strictly_audited(self):
        plan = gate.execution_plan(CANDIDATE)
        names = [row["name"] for row in plan]
        aws_index = names.index("aws")
        self.assertEqual(
            names[aws_index:aws_index + 3], ["aws", "capacity-prep", "soak"],
        )
        command = plan[aws_index + 1]["argv"]
        expected_command = [
            *gate.DOCKER_COMMAND,
            "compose", "--ansi", "never", "--env-file", "/dev/null",
            "--project-directory", str(gate.ROOT), "-f",
            str(gate.ROOT / "compose.yaml"), "-p", "go-edge-parity",
            "--profile", "s3", "stop", "--timeout", "30", "go", "native",
        ]
        self.assertEqual(command, expected_command)
        self.assertEqual(gate.CAPACITY_PREP_COMMAND, expected_command)
        self.assertEqual(command[-2:], ["go", "native"])
        self.assertNotIn("s3", command[-2:])
        self.assertNotIn("down", command)
        self.assertNotIn("--remove-orphans", command)

        _, core_s3, support = self.support_environment()
        before = {
            service: self.capacity_service_state(service, True)
            for service in gate.CAPACITY_PREP_SERVICES
        }
        after = {
            service: self.capacity_service_state(service, False)
            for service in gate.CAPACITY_PREP_SERVICES
        }
        evidence = gate.build_capacity_prep_evidence(
            before, after, copy.deepcopy(support), copy.deepcopy(support),
            core_s3,
            before_observed_at="2026-01-01T00:00:00Z",
            after_observed_at="2026-01-01T00:00:02Z",
            recorded_at="2026-01-01T00:00:03Z",
        )
        gate.validate_capacity_prep_evidence(evidence, core_s3)

        events = []
        baseline = structured_source({"source": "f" * 64})
        self.assertEqual(gate.validate_source_inventory(baseline), baseline)
        service_observations = {service: 0 for service in before}
        support_observations = 0

        def inspect_service(name):
            service = next(
                key for key, expected_name in gate.CAPACITY_PREP_SERVICES.items()
                if expected_name == name
            )
            phase = service_observations[service]
            service_observations[service] += 1
            events.append(f"{service}:{'before' if phase == 0 else 'after'}")
            return copy.deepcopy(before[service] if phase == 0 else after[service])

        def inspect_support(container_ref, network_ref):
            nonlocal support_observations
            self.assertEqual((container_ref, network_ref), ("s3-ref", "network-ref"))
            phase = support_observations
            support_observations += 1
            events.append(f"support:{'before' if phase == 0 else 'after'}")
            return copy.deepcopy(support)

        def record_command(name, argv, journal, step_baseline):
            self.assertEqual((name, argv), ("capacity-prep", expected_command))
            self.assertEqual(step_baseline, baseline)
            events.append("command")
            journal.append({"name": name, "argv": list(argv)})

        clock_values = iter((
            ("before", "2026-01-01T00:00:00Z"),
            ("after", "2026-01-01T00:00:02Z"),
            ("recorded", "2026-01-01T00:00:03Z"),
        ))

        def capacity_clock():
            label, value = next(clock_values)
            events.append("clock:" + label)
            return value

        journal = []
        with mock.patch.object(
            gate, "run_step", side_effect=record_command,
        ):
            with mock.patch.object(
                gate, "source_snapshot",
                side_effect=lambda: copy.deepcopy(baseline),
            ) as source_snapshot, mock.patch.object(
                gate, "utc_now", side_effect=capacity_clock,
            ):
                recorded = gate.run_capacity_prep(
                    journal, baseline, core_s3,
                    "s3-ref", "network-ref",
                    service_inspector=inspect_service,
                    support_inspector=inspect_support,
                )
        source_snapshot.assert_called_once_with()
        self.assertEqual(events, [
            "go:before", "native:before", "support:before", "clock:before",
            "command", "go:after", "native:after", "support:after",
            "clock:after", "clock:recorded",
        ])
        self.assertEqual(journal[-1]["capacity_prep"], recorded)
        gate.validate_capacity_prep_evidence(recorded, core_s3)

        drifted = copy.deepcopy(baseline)
        drifted["source"]["mode"] = 0o755
        service_observations = {service: 0 for service in before}
        support_observations = 0
        clock_values = iter((
            ("before", "2026-01-01T00:00:00Z"),
            ("after", "2026-01-01T00:00:02Z"),
            ("recorded", "2026-01-01T00:00:03Z"),
        ))
        drift_journal = []
        with mock.patch.object(
            gate, "run_step", side_effect=record_command,
        ), mock.patch.object(
            gate, "source_snapshot", return_value=drifted,
        ) as source_snapshot, mock.patch.object(
            gate, "utc_now", side_effect=capacity_clock,
        ):
            with self.assertRaisesRegex(
                gate.GateFailure,
                "^source drifted while recording soak capacity prep evidence$",
            ):
                gate.run_capacity_prep(
                    drift_journal, baseline, core_s3,
                    "s3-ref", "network-ref",
                    service_inspector=inspect_service,
                    support_inspector=inspect_support,
                )
        source_snapshot.assert_called_once_with()
        self.assertNotIn("capacity_prep", drift_journal[-1])

        mutations = (
            lambda value: value["services"]["go"]["before"].update(
                running=False, status="exited",
            ),
            lambda value: value["services"]["native"]["after"].update(
                running=True, status="running",
            ),
            lambda value: value["services"]["go"]["after"].update(id="f" * 64),
            lambda value: value["services"]["go"].update(extra={}),
            lambda value: value["support_after"]["container"].update(running=False),
            lambda value: value["support_after"]["network"].update(attached=False),
            lambda value: value["support_after"]["image"].update(
                id="sha256:" + "f" * 64,
            ),
            lambda value: value["support_after"]["image"].update(
                configured_ref="quay.io/minio/minio:latest",
            ),
            lambda value: value["expected_s3"].update(extra=True),
            lambda value: value["checks"].update(go_stopped=1),
            lambda value: value.pop("before_observed_at"),
            lambda value: value.__setitem__("unexpected_timestamp", "2026-01-01T00:00:00Z"),
            lambda value: value.__setitem__("recorded_at", "invalid"),
            lambda value: value.__setitem__(
                "before_observed_at", "2026-01-01T00:00:04Z",
            ),
        )
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                invalid = copy.deepcopy(evidence)
                mutate(invalid)
                with self.assertRaises(gate.GateFailure):
                    gate.validate_capacity_prep_evidence(invalid, core_s3)

    @staticmethod
    def memory_sample_fixture(generation=1, serial=1, phase="launch-baseline", elapsed=0):
        container_id = "b" * 64
        relative = f"{gate.SOAK_CGROUP_PARENT_RELATIVE}/docker-{container_id}.scope"
        host = {
            "mem_total_bytes": 16 * 1024 ** 3,
            "mem_available_bytes": 8 * 1024 ** 3,
            "swap_total_bytes": 0,
            "swap_free_bytes": 0,
            "observed_at": f"2026-01-01T00:00:{int(elapsed):02d}Z",
        }
        cgroup = {
            "version": 2,
            "path_relative": relative,
            "path_sha256": hashlib.sha256(relative.encode()).hexdigest(),
            "current_bytes": 512 * 1024 ** 2,
            "peak_bytes": 768 * 1024 ** 2,
            "max_bytes": gate.SOAK_DOCKER_LIMITS["memory_bytes"],
            "swap_current_bytes": 0,
            "swap_max_bytes": 0,
            "events": {name: 0 for name in gate.SOAK_CGROUP_EVENT_FIELDS},
            "events_local": {name: 0 for name in gate.SOAK_CGROUP_EVENT_FIELDS},
            "memory_stat": {"anon": 1, "file": 2, "shmem": 3},
        }
        sample = {
            "sample_id": f"{generation}-{serial}",
            "timestamp": host["observed_at"],
            "elapsed_seconds": elapsed,
            "phase": phase,
            "generation": generation,
            "container": "candidate-1",
            "container_id": container_id,
            "init_pid": 123,
            "cgroup": cgroup,
            "host": host,
            "parent_events_baseline": ({
                "version": 2,
                "path_relative": gate.SOAK_CGROUP_PARENT_RELATIVE,
                "path_sha256": hashlib.sha256(
                    gate.SOAK_CGROUP_PARENT_RELATIVE.encode(),
                ).hexdigest(),
                "events": {
                    name: 0 for name in gate.SOAK_CGROUP_EVENT_FIELDS
                },
                "observed_at": host["observed_at"],
            } if phase == "launch-baseline" else None),
            "checks": {},
            "pass": False,
        }
        return sample

    def test_soak_memory_raw_schema_rejects_missing_extra_bool_and_path_drift(self):
        sample = self.memory_sample_fixture()
        sample["checks"] = gate._memory_sample_expected_checks(sample, None, sample)
        sample["pass"] = True
        gate.validate_soak_memory_sample_fields(sample, "sample")
        mutations = (
            lambda value: value.pop("host"),
            lambda value: value.__setitem__("extra", 1),
            lambda value: value.__setitem__("generation", True),
            lambda value: value.__setitem__("pass", 1),
            lambda value: value["cgroup"].__setitem__("path_relative", "/escape"),
            lambda value: value["cgroup"].__setitem__("path_sha256", "0" * 64),
            lambda value: value["cgroup"]["events"].__setitem__("oom", False),
            lambda value: value["cgroup"].__setitem__("unexpected", 0),
            lambda value: value["checks"].pop("events_critical_absolute_zero"),
            lambda value: value["checks"].__setitem__("unexpected", True),
            lambda value: value["checks"].__setitem__(
                "events_critical_absolute_zero", 1,
            ),
            lambda value: value["host"].__setitem__(
                "observed_at", "2025-12-31T23:59:00Z",
            ),
            lambda value: value["parent_events_baseline"].__setitem__(
                "unexpected", 0,
            ),
        )
        for mutate in mutations:
            invalid = copy.deepcopy(sample)
            mutate(invalid)
            with self.assertRaises(gate.GateFailure):
                gate.validate_soak_memory_sample_fields(invalid, "sample")

    def test_soak_preflight_recomputes_host_swap_and_static_budget(self):
        budget = gate.soak_static_memory_budget()
        host_checks = {
            "available_at_least_minimum": True,
            "host_swap_disabled": True,
        }
        preflight = {
            "status": "passed",
            "observed_at": "2026-01-01T00:00:00Z",
            "static_budget": budget,
            "host": {
                "mem_total_bytes": 16 * 1024 ** 3,
                "mem_available_bytes": 8 * 1024 ** 3,
                "swap_total_bytes": 0,
                "swap_free_bytes": 0,
                "observed_at": "2026-01-01T00:00:00Z",
                "minimum_available_bytes": gate.SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES,
                "checks": host_checks,
                "pass": True,
            },
            "unlimited_container_inventory": {
                "running_container_count": 0,
                "unlimited_count": 0,
                "unlimited": [],
                "informational_only": True,
                "observed_at": "2026-01-01T00:00:00Z",
            },
            "checks": {
                "static_budget": True, "host": True,
                "inventory_recorded": True,
            },
            "pass": True,
            "finished_at": "2026-01-01T00:00:01Z",
        }
        gate.validate_soak_preflight_fields(preflight)
        mutations = (
            lambda value: value["static_budget"].__setitem__("total_bytes", 1),
            lambda value: value["host"].__setitem__(
                "mem_available_bytes", gate.SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES - 1,
            ),
            lambda value: value["host"].__setitem__("swap_total_bytes", 1),
            lambda value: value["host"].__setitem__(
                "observed_at", "2025-12-31T23:59:00Z",
            ),
            lambda value: value["host"].__setitem__("extra", 1),
            lambda value: value["checks"].__setitem__("host", 1),
        )
        for mutate in mutations:
            invalid = copy.deepcopy(preflight)
            mutate(invalid)
            with self.assertRaises(gate.GateFailure):
                gate.validate_soak_preflight_fields(invalid)

        admission = {
            "generation": 1, "container": "candidate-1",
            "phase": "launch-admission",
            "mem_total_bytes": 16 * 1024 ** 3,
            "mem_available_bytes": gate.SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES - 1,
            "swap_total_bytes": 0, "swap_free_bytes": 0,
            "observed_at": "2026-01-01T00:00:00Z",
            "minimum_available_bytes": gate.SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES,
            "checks": {
                "available_at_least_minimum": False,
                "host_swap_disabled": True,
            },
            "pass": False,
        }
        result = gate.recompute_soak_host_admission(
            {
                "host_admission_samples": [admission],
                "preflight": {"finished_at": "2025-12-31T23:59:59Z"},
            }, [{
                "generation": 1, "name": "candidate-1",
                "started_at": "2026-01-01T00:00:01Z",
            }],
        )
        self.assertFalse(result[0]["pass"])

        spoofed_pass = copy.deepcopy(preflight)
        spoofed_pass["host"].update(
            mem_available_bytes=gate.SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES - 1,
            checks={
                "available_at_least_minimum": False,
                "host_swap_disabled": True,
            },
            **{"pass": False},
        )
        spoofed_pass["checks"]["host"] = False
        spoofed_pass["pass"] = False
        with self.assertRaisesRegex(gate.GateFailure, "host evidence is invalid"):
            gate.validate_soak_preflight_fields(spoofed_pass)

        valid_admission = copy.deepcopy(admission)
        valid_admission.update(
            mem_available_bytes=8 * 1024 ** 3,
            checks={
                "available_at_least_minimum": True,
                "host_swap_disabled": True,
            },
        )
        valid_admission["pass"] = True
        stale_admission = copy.deepcopy(valid_admission)
        stale_admission["observed_at"] = "2025-12-31T23:50:00Z"
        stale_result = gate.recompute_soak_host_admission(
            {
                "host_admission_samples": [stale_admission],
                "preflight": {"finished_at": "2025-12-31T23:59:59Z"},
            }, [{
                "generation": 1, "name": "candidate-1",
                "started_at": "2026-01-01T00:00:01Z",
            }],
        )
        self.assertFalse(stale_result[0]["pass"])
        before_preflight = gate.recompute_soak_host_admission(
            {
                "host_admission_samples": [valid_admission],
                "preflight": {
                    "finished_at": "2026-01-01T00:00:00.500000Z",
                },
            }, [{
                "generation": 1, "name": "candidate-1",
                "started_at": "2026-01-01T00:00:01Z",
            }],
        )
        self.assertFalse(before_preflight[0]["pass"])
        extra_admission = copy.deepcopy(valid_admission)
        extra_admission.update(generation=999, container="candidate-999")
        with self.assertRaisesRegex(
            gate.GateFailure, "do not exactly cover launches",
        ):
            gate.recompute_soak_host_admission(
                {
                    "host_admission_samples": [valid_admission, extra_admission],
                    "preflight": {"finished_at": "2025-12-31T23:59:59Z"},
                },
                [{
                    "generation": 1, "name": "candidate-1",
                    "started_at": "2026-01-01T00:00:01Z",
                }],
            )

    def test_soak_warmup_raw_recomputation_rejects_cache_process_and_state_drift(self):
        state = {
            "volume": gate.state_volume_name("run", 1),
            "generation": 1, "container": "candidate-1",
            "mount_destination": gate.CANDIDATE_STATE_DIR,
            "filesystem_type": "tmpfs", "block_size_bytes": 4096,
            "total_blocks": gate.STATE_VOLUME_MAX_BYTES // 4096,
            "capacity_bytes": gate.STATE_VOLUME_MAX_BYTES,
            "total_inodes": gate.STATE_VOLUME_MAX_INODES,
            "mountinfo_matches": 1, "mountinfo_filesystem_type": "tmpfs",
            "mountinfo_source": "tmpfs", "mountinfo_sha256": "a" * 64,
            "quota_verified": True, "bytes": 512 * 1024 ** 2, "inodes": 2,
            "max_bytes": gate.STATE_VOLUME_MAX_BYTES,
            "max_inodes": gate.STATE_VOLUME_MAX_INODES,
            "within_limits": True, "observed_at": "2026-01-01T00:00:02Z",
        }
        first = {
            "entries": 5, "pending": 0, "bytes": 128 * 1024 ** 2,
            "maxBytes": gate.SOAK_COMPILED_CACHE_MAX_BYTES,
            "hits": 3, "builds": 5, "activeCompiles": 0,
            "maxActiveCompiles": 1,
        }
        heap = {
            "doesZapGarbage": 0, "externalMemory": 0,
            "heapSizeLimit": 1024, "mallocedMemory": 0,
            "numberOfDetachedContexts": 0, "numberOfNativeContexts": 1,
            "peakMallocedMemory": 0, "totalAvailableSize": 512,
            "totalGlobalHandlesSize": 0, "totalHeapSize": 512,
            "totalHeapSizeExecutable": 0, "totalPhysicalSize": 512,
            "usedGlobalHandlesSize": 0, "usedHeapSize": 256,
        }
        def runtime(active, retired):
            return {
                "activeUserWorkersCount": active,
                "retiredUserWorkersCount": retired,
                "receivedRequestsCount": 10,
                "handledRequestsCount": 9,
                "eventWorkerHeapStats": copy.deepcopy(heap),
                "mainWorkerHeapStats": copy.deepcopy(heap),
                "compiledCache": {**copy.deepcopy(first), "hits": 11},
            }
        warmup = {
            "contract": gate.expected_soak_warmup_contract(),
            "rounds": [{
                "round": index,
                "probes": [
                    {
                        "name": name, "service": service, "path": path,
                        "status": 200, "latency_ms": 1.0,
                    }
                    for name, service, path in gate.SOAK_WARMUP_PROBES
                ],
                "compiled_cache": {
                    **first, "hits": 3 if index == 1 else 11,
                },
            } for index in (1, 2)],
            "cleanup": {
                "path": gate.SOAK_WARMUP_CLEANUP_PATH,
                "expected_retired_workers": (
                    gate.SOAK_WARMUP_EXPECTED_RETIRED_WORKERS
                ),
                "status": 200,
                "retired_workers": gate.SOAK_WARMUP_EXPECTED_RETIRED_WORKERS,
                "started_at": "2026-01-01T00:00:00.500000Z",
                "finished_at": "2026-01-01T00:00:01.500000Z",
                "started_elapsed_seconds": .5,
                "finished_elapsed_seconds": 1.5,
                "latency_ms": 1000.0,
                "runtime_before": runtime(
                    gate.SOAK_WARMUP_EXPECTED_RETIRED_WORKERS, 0,
                ),
                "runtime_after": runtime(
                    0, gate.SOAK_WARMUP_EXPECTED_RETIRED_WORKERS,
                ),
                "processes_after": {
                    "count": 4, "worker_uid_65532": 0,
                    "rss_bytes": 1024, "zombies": 0,
                    "zombie_processes": [], "reaped_during_sample_pids": [],
                },
                "processes_observed_at": "2026-01-01T00:00:01Z",
                "process_memory_sample_id": "1-3",
            },
            "status": "passed", "pass": True,
            "compiler_processes": {
                "count": 0, "processes": [],
                "observed_at": "2026-01-01T00:00:02Z",
            },
            "state_volume_usage": state,
            "checks": {}, "finished_at": "2026-01-01T00:00:02Z",
            "memory_sample_ids": {"before": "1-1", "after": "1-2"},
        }
        expected = gate._recompute_raw_warmup_checks(warmup)
        self.assertTrue(all(expected.values()))
        warmup["checks"] = expected
        gate.validate_soak_warmup_fields(warmup, "warmup")
        for mutate in (
            lambda value: value["contract"].__setitem__("extra", 1),
            lambda value: value["rounds"][0]["probes"][0].__setitem__(
                "extra", 1,
            ),
            lambda value: value["checks"].__setitem__("extra", True),
            lambda value: value["cleanup"].__setitem__("extra", True),
            lambda value: value["rounds"][0].__setitem__("round", True),
            lambda value: value.pop("cleanup"),
            lambda value: value["cleanup"].pop("status"),
            lambda value: value["cleanup"].__setitem__(
                "retired_workers", True,
            ),
            lambda value: value["cleanup"].update(
                finished_at="2026-01-01T00:00:26.500000Z",
                finished_elapsed_seconds=26.5,
                latency_ms=26000.0,
            ),
        ):
            invalid_schema = copy.deepcopy(warmup)
            mutate(invalid_schema)
            with self.assertRaises(gate.GateFailure):
                gate.validate_soak_warmup_fields(invalid_schema, "warmup")
        cases = (
            ("contract", lambda value: value["contract"].__setitem__("probe_count", 7), "probe_contract_exact"),
            ("service", lambda value: value["rounds"][0]["probes"][0].__setitem__("service", "wrong"), "two_serial_rounds"),
            ("path", lambda value: value["rounds"][0]["probes"][0].__setitem__("path", "/hello"), "two_serial_rounds"),
            ("round one build", lambda value: value["rounds"][0]["compiled_cache"].__setitem__("builds", 4), "round_one_builds_exact"),
            ("round one entries", lambda value: value["rounds"][0]["compiled_cache"].__setitem__("entries", 4), "round_one_entries_exact"),
            ("round one hits", lambda value: value["rounds"][0]["compiled_cache"].__setitem__("hits", 2), "round_one_hits_exact"),
            ("round one pending", lambda value: value["rounds"][0]["compiled_cache"].__setitem__("pending", 1), "round_one_pending_zero"),
            ("round one active", lambda value: value["rounds"][0]["compiled_cache"].__setitem__("activeCompiles", 1), "round_one_active_zero"),
            ("round one max active", lambda value: value["rounds"][0]["compiled_cache"].__setitem__("maxActiveCompiles", 2), "round_one_max_active_bounded"),
            ("round two build", lambda value: value["rounds"][1]["compiled_cache"].__setitem__("builds", 6), "round_two_builds_exact"),
            ("round two entries", lambda value: value["rounds"][1]["compiled_cache"].__setitem__("entries", 6), "round_two_entries_exact"),
            ("round two hits", lambda value: value["rounds"][1]["compiled_cache"].__setitem__("hits", 10), "round_two_hits_exact"),
            ("round two pending", lambda value: value["rounds"][1]["compiled_cache"].__setitem__("pending", 1), "round_two_pending_zero"),
            ("round two active", lambda value: value["rounds"][1]["compiled_cache"].__setitem__("activeCompiles", 1), "round_two_active_zero"),
            ("round two max active", lambda value: value["rounds"][1]["compiled_cache"].__setitem__("maxActiveCompiles", 2), "round_two_max_active_bounded"),
            ("bytes", lambda value: value["rounds"][1]["compiled_cache"].__setitem__("bytes", gate.SOAK_COMPILED_CACHE_MAX_BYTES + 1), "compiled_bytes_bounded"),
            ("cleanup path", lambda value: value["cleanup"].__setitem__("path", "/wrong"), "cleanup_contract_exact"),
            ("cleanup status", lambda value: value["cleanup"].__setitem__("status", 500), "cleanup_contract_exact"),
            ("cleanup retired", lambda value: value["cleanup"].__setitem__("retired_workers", 15), "cleanup_retired_exact"),
            ("cleanup before active", lambda value: value["cleanup"]["runtime_before"].__setitem__("activeUserWorkersCount", 15), "cleanup_active_before_exact"),
            ("cleanup after active", lambda value: value["cleanup"]["runtime_after"].__setitem__("activeUserWorkersCount", 1), "cleanup_active_after_zero"),
            ("cleanup retired delta", lambda value: value["cleanup"]["runtime_after"].__setitem__("retiredUserWorkersCount", 15), "cleanup_retired_delta_exact"),
            ("cleanup cache", lambda value: value["cleanup"]["runtime_after"]["compiledCache"].__setitem__("hits", 12), "cleanup_cache_unchanged"),
            ("cleanup counter", lambda value: value["cleanup"]["runtime_after"].__setitem__("receivedRequestsCount", 9), "cleanup_request_counters_monotonic"),
            ("cleanup uid", lambda value: value["cleanup"]["processes_after"].__setitem__("worker_uid_65532", 1), "cleanup_processes_reaped"),
            ("cleanup reaped", lambda value: value["cleanup"]["processes_after"].__setitem__("reaped_during_sample_pids", [9]), "cleanup_processes_reaped"),
            ("cleanup zombie", lambda value: value["cleanup"]["processes_after"].update(zombies=1, zombie_processes=[{"identity": "9:1"}]), "cleanup_processes_reaped"),
            ("cleanup rss", lambda value: value["cleanup"]["processes_after"].__setitem__("rss_bytes", gate.SOAK_PROCESS_HIGH_WATER_LIMITS["rss_bytes"] + 1), "cleanup_rss_bounded"),
            ("compiler", lambda value: value["compiler_processes"].update(count=1, processes=[{"pid": 1}]), "compiler_processes_zero"),
            ("state", lambda value: value["state_volume_usage"].__setitem__("bytes", gate.SOAK_WARMUP_STATE_MAX_BYTES + 1), "state_usage_bounded"),
        )
        for label, mutate, check in cases:
            with self.subTest(label=label):
                invalid = copy.deepcopy(warmup)
                mutate(invalid)
                self.assertFalse(gate._recompute_raw_warmup_checks(invalid)[check])

        warmup["compiler_processes"]["observed_at"] = (
            "2026-01-01T00:00:01.600000Z"
        )
        warmup["state_volume_usage"]["observed_at"] = (
            "2026-01-01T00:00:01.700000Z"
        )
        warmup["finished_at"] = "2026-01-01T00:00:02Z"
        before = self.memory_sample_fixture(
            generation=1, serial=1, phase="warmup-before", elapsed=0,
        )
        after = self.memory_sample_fixture(
            generation=1, serial=2, phase="warmup-after", elapsed=3,
        )
        cleanup_memory = self.memory_sample_fixture(
            generation=1, serial=3, phase="process-warmup-cleanup", elapsed=1,
        )
        cleanup_process = {
            "timestamp": "2026-01-01T00:00:01Z",
            "elapsed_seconds": 1,
            "observation_started_at": "2026-01-01T00:00:00.900000Z",
            "observation_started_elapsed_seconds": .9,
            "observation_finished_at": "2026-01-01T00:00:01Z",
            "observation_finished_elapsed_seconds": 1,
            "generation": 1, "container": "candidate-1",
            "kind": "warmup-cleanup",
            "processes": copy.deepcopy(warmup["cleanup"]["processes_after"]),
            "memory": cleanup_memory,
        }
        container = {
            "generation": 1, "name": "candidate-1",
            "state_volume": state["volume"], "warmup": warmup,
            "started_at": "2026-01-01T00:00:00Z",
            "ready_at": "2026-01-01T00:00:04Z",
        }
        warmup_analysis = gate.recompute_soak_warmups(
            {
                "observation_started_at": "2026-01-01T00:00:00Z",
                "memory_samples": [before, cleanup_memory, after],
                "process_samples": [cleanup_process],
            }, [container],
        )
        self.assertTrue(warmup_analysis[0]["pass"])

        base_report = {
            "observation_started_at": "2026-01-01T00:00:00Z",
            "memory_samples": [before, cleanup_memory, after],
            "process_samples": [cleanup_process],
        }
        binding_mutations = (
            (
                "wrong ref",
                lambda report, item: item["warmup"]["cleanup"].__setitem__(
                    "process_memory_sample_id", "1-999",
                ),
            ),
            (
                "duplicate ref",
                lambda report, item: report["process_samples"].append(
                    copy.deepcopy(report["process_samples"][0]),
                ),
            ),
            (
                "wrong kind",
                lambda report, item: report["process_samples"][0].__setitem__(
                    "kind", "watch",
                ),
            ),
            (
                "cross generation",
                lambda report, item: report["process_samples"][0].__setitem__(
                    "generation", 2,
                ),
            ),
            (
                "wrong phase",
                lambda report, item: report["memory_samples"][1].__setitem__(
                    "phase", "process-watch",
                ),
            ),
            (
                "aggregate drift",
                lambda report, item: report["process_samples"][0][
                    "processes"
                ].__setitem__("count", 5),
            ),
            (
                "wall start before cleanup",
                lambda report, item: report["process_samples"][0].__setitem__(
                    "observation_started_at", "2026-01-01T00:00:00.400000Z",
                ),
            ),
            (
                "elapsed start before cleanup",
                lambda report, item: report["process_samples"][0].__setitem__(
                    "observation_started_elapsed_seconds", .4,
                ),
            ),
        )
        for label, mutate in binding_mutations:
            with self.subTest(binding=label):
                invalid_report = copy.deepcopy(base_report)
                invalid_container = copy.deepcopy(container)
                mutate(invalid_report, invalid_container)
                result = gate.recompute_soak_warmups(
                    invalid_report, [invalid_container],
                )
                self.assertFalse(
                    result[0]["checks"]["cleanup_process_sample_bound"],
                )
                self.assertFalse(result[0]["pass"])

        reappearance_report = copy.deepcopy(base_report)
        reappearance_container = copy.deepcopy(container)
        reappearance_memory = copy.deepcopy(cleanup_memory)
        reappearance_memory.update(
            sample_id="1-4", phase="process-watch",
            timestamp="2026-01-01T00:00:02Z", elapsed_seconds=2,
        )
        reappearance_processes = copy.deepcopy(
            warmup["cleanup"]["processes_after"],
        )
        reappearance_processes["worker_uid_65532"] = 1
        reappearance_report["memory_samples"].append(reappearance_memory)
        reappearance_report["process_samples"].append({
            "timestamp": "2026-01-01T00:00:02Z",
            "elapsed_seconds": 2,
            "observation_started_at": "2026-01-01T00:00:02Z",
            "observation_started_elapsed_seconds": 2,
            "observation_finished_at": "2026-01-01T00:00:02Z",
            "observation_finished_elapsed_seconds": 2,
            "generation": 1, "container": "candidate-1", "kind": "watch",
            "processes": reappearance_processes,
            "memory": reappearance_memory,
        })
        reappearance_result = gate.recompute_soak_warmups(
            reappearance_report, [reappearance_container],
        )
        self.assertTrue(
            reappearance_result[0]["checks"]["cleanup_process_sample_bound"],
        )
        self.assertFalse(
            reappearance_result[0]["checks"]["cleanup_pre_ready_quiescent"],
        )
        self.assertFalse(reappearance_result[0]["pass"])

        long_report = copy.deepcopy(base_report)
        long_container = copy.deepcopy(container)
        long_report["memory_samples"][2]["timestamp"] = (
            "2026-01-01T00:02:01Z"
        )
        long_report["memory_samples"][2]["elapsed_seconds"] = 121
        long_container["ready_at"] = "2026-01-01T00:02:02Z"
        long_result = gate.recompute_soak_warmups(
            long_report, [long_container],
        )
        self.assertFalse(long_result[0]["checks"]["memory_samples_bound"])
        self.assertFalse(long_result[0]["pass"])

        stale = copy.deepcopy(container)
        stale["warmup"]["compiler_processes"]["observed_at"] = (
            "2000-01-01T00:00:00Z"
        )
        stale["warmup"]["state_volume_usage"]["observed_at"] = (
            "2000-01-01T00:00:01Z"
        )
        stale["warmup"]["finished_at"] = "2000-01-01T00:00:02Z"
        stale_analysis = gate.recompute_soak_warmups(
            {
                "observation_started_at": "2026-01-01T00:00:00Z",
                "memory_samples": [before, cleanup_memory, after],
                "process_samples": [cleanup_process],
            }, [stale],
        )
        self.assertFalse(stale_analysis[0]["checks"]["memory_samples_bound"])
        self.assertFalse(stale_analysis[0]["pass"])

    def test_soak_memory_analysis_rejects_limit_event_identity_and_coverage_drift(self):
        phases = (
            "launch-baseline", "warmup-before", "process-warmup-cleanup",
            "warmup-after",
            "process-boot", "process-watch", "stop-pre", "shutdown-signal",
            "process-shutdown",
        )
        samples = [
            self.memory_sample_fixture(1, index + 1, phase, index)
            for index, phase in enumerate(phases)
        ]
        previous = None
        for sample in samples:
            sample["checks"] = gate._memory_sample_expected_checks(
                sample, previous, samples[0],
            )
            sample["pass"] = all(sample["checks"].values())
            previous = sample
        process_samples = []
        for kind, sample in (
            ("warmup-cleanup", samples[2]),
            ("boot", samples[4]), ("watch", samples[5]),
            ("shutdown", samples[8]),
        ):
            timestamp = sample["timestamp"]
            process_samples.append({
                "timestamp": timestamp,
                "elapsed_seconds": sample["elapsed_seconds"],
                "observation_started_at": timestamp,
                "observation_started_elapsed_seconds": sample["elapsed_seconds"],
                "observation_finished_at": timestamp,
                "observation_finished_elapsed_seconds": sample["elapsed_seconds"],
                "generation": 1, "container": "candidate-1", "kind": kind,
                "processes": {
                    "rss_bytes": 1, "count": 1, "worker_uid_65532": 0,
                    "zombies": 0, "zombie_processes": [],
                    "reaped_during_sample_pids": [],
                },
                "memory": sample,
            })
        container = {
            "generation": 1, "name": "candidate-1",
            "shutdown_started_elapsed_seconds": 6.5,
            "shutdown_started_at": "2026-01-01T00:00:06.500000Z",
            "stopped_at": "2026-01-01T00:00:08Z",
            "evidence_collected_at": "2026-01-01T00:00:09.500000Z",
            "traffic_finished_at": "2026-01-01T00:00:04.500000Z",
            "memory_pre_stop": samples[6],
            "shutdown_memory_sample_id": samples[7]["sample_id"],
        }
        container["memory_lifecycle_closure"] = self.memory_lifecycle_fixture(
            samples[0], container, "2026-01-01T00:00:09Z", 9,
        )
        launch = {
            "generation": 1, "name": "candidate-1", "id": "b" * 64,
            "init_pid": 123, "started_at": "2026-01-01T00:00:00Z",
            "validated_at": "2026-01-01T00:00:00Z",
        }
        report = {
            "memory_samples": samples, "process_samples": process_samples,
            "resource_samples": [], "rollouts": [],
            "observation_started_at": "2026-01-01T00:00:00Z",
            "finished_at": "2026-01-01T00:00:10Z",
        }
        expected = gate.recompute_soak_memory(
            report, [container], [launch], process_samples,
        )
        self.assertTrue(expected[0]["pass"])
        gate.validate_soak_memory_analysis_fields(expected[0], "memory analysis")
        analysis_mutations = (
            lambda value: value.pop("baseline_events_local"),
            lambda value: value.__setitem__("extra", True),
            lambda value: value.__setitem__("generation", True),
            lambda value: value["checks"].__setitem__("samples_present", 1),
            lambda value: value["identity"].__setitem__(
                "cgroup_path_sha256", "0" * 64,
            ),
        )
        for mutate in analysis_mutations:
            invalid_analysis = copy.deepcopy(expected[0])
            mutate(invalid_analysis)
            with self.assertRaises(gate.GateFailure):
                gate.validate_soak_memory_analysis_fields(
                    invalid_analysis, "memory analysis",
                )

        def refresh(value):
            grouped = sorted(
                value["memory_samples"], key=lambda row: row["elapsed_seconds"],
            )
            previous_row = None
            for row in grouped:
                row["checks"] = gate._memory_sample_expected_checks(
                    row, previous_row, grouped[0],
                )
                row["pass"] = all(row["checks"].values())
                previous_row = row

        def forge_generation_path(value):
            forged_path = f"{gate.SOAK_CGROUP_PARENT_RELATIVE}/forged.scope"
            forged_hash = hashlib.sha256(forged_path.encode()).hexdigest()
            for row in value["memory_samples"]:
                row["cgroup"]["path_relative"] = forged_path
                row["cgroup"]["path_sha256"] = forged_hash

        cases = (
            ("identity", lambda value: value["memory_samples"][1].__setitem__("container_id", "c" * 64), "identity_stable"),
            ("uniform path forgery", forge_generation_path, "identity_stable"),
            ("memory max", lambda value: value["memory_samples"][1]["cgroup"].__setitem__("max_bytes", gate.SOAK_DOCKER_LIMITS["memory_bytes"] - 1), "cgroup_limits"),
            ("swap max", lambda value: value["memory_samples"][1]["cgroup"].__setitem__("swap_max_bytes", 1), "cgroup_limits"),
            ("swap current", lambda value: value["memory_samples"][1]["cgroup"].__setitem__("swap_current_bytes", 1), "cgroup_limits"),
            ("peak", lambda value: value["memory_samples"][1]["cgroup"].__setitem__("peak_bytes", gate.SOAK_CGROUP_MEMORY_PEAK_LIMIT_BYTES + 1), "peak_bounded"),
            ("peak monotonic", lambda value: value["memory_samples"][1]["cgroup"].__setitem__("peak_bytes", 700 * 1024 ** 2), "sample_schema"),
            ("nonlaunch parent baseline", lambda value: value["memory_samples"][1].__setitem__("parent_events_baseline", copy.deepcopy(value["memory_samples"][0]["parent_events_baseline"])), "sample_schema"),
            ("warmup current", lambda value: value["memory_samples"][1]["cgroup"].__setitem__("current_bytes", gate.SOAK_CGROUP_WARMUP_CURRENT_LIMIT_BYTES + 1), "warmup_current_bounded"),
            ("host available", lambda value: value["memory_samples"][1]["host"].__setitem__("mem_available_bytes", gate.SOAK_HOST_CONTINUOUS_AVAILABLE_MIN_BYTES - 1), "host_memory_safe"),
            ("host swap", lambda value: value["memory_samples"][1]["host"].__setitem__("swap_total_bytes", 1), "host_memory_safe"),
            ("oom event", lambda value: value["memory_samples"][1]["cgroup"]["events"].__setitem__("oom_kill", 1), "critical_event_deltas_zero"),
            ("event decline", lambda value: (
                value["memory_samples"][0]["cgroup"]["events"].__setitem__("low", 1),
                value["memory_samples"][1]["cgroup"]["events"].__setitem__("low", 0),
            ), "events_monotonic"),
        )
        for label, mutate, failed_check in cases:
            with self.subTest(label=label):
                invalid = copy.deepcopy(report)
                mutate(invalid)
                refresh(invalid)
                result = gate.recompute_soak_memory(
                    invalid, [container], [launch], invalid["process_samples"],
                )
                self.assertFalse(result[0]["checks"][failed_check])
                self.assertFalse(result[0]["pass"])

        for section in ("events", "events_local"):
            for field in gate.SOAK_CGROUP_CRITICAL_EVENT_FIELDS:
                with self.subTest(
                    label="baseline laundering", section=section, field=field,
                ):
                    invalid = copy.deepcopy(report)
                    for sample in invalid["memory_samples"]:
                        sample["cgroup"][section][field] = 1
                    refresh(invalid)
                    result = gate.recompute_soak_memory(
                        invalid, [container], [launch],
                        invalid["process_samples"],
                    )
                    absolute_check = section + "_critical_absolute_zero"
                    self.assertFalse(result[0]["checks"][absolute_check])
                    self.assertTrue(
                        result[0]["checks"]["critical_event_deltas_zero"],
                    )
                    self.assertFalse(result[0]["pass"])

        missing_watch = copy.deepcopy(report)
        watch_id = missing_watch["process_samples"][2]["memory"]["sample_id"]
        missing_watch["process_samples"].pop(2)
        missing_watch["memory_samples"] = [
            row for row in missing_watch["memory_samples"]
            if row["sample_id"] != watch_id
        ]
        result = gate.recompute_soak_memory(
            missing_watch, [container], [launch], missing_watch["process_samples"],
        )
        self.assertFalse(result[0]["checks"]["required_phases"])

        missing_stop = copy.deepcopy(report)
        missing_stop["memory_samples"] = [
            row for row in missing_stop["memory_samples"]
            if row["phase"] != "stop-pre"
        ]
        result = gate.recompute_soak_memory(
            missing_stop, [container], [launch], missing_stop["process_samples"],
        )
        self.assertFalse(result[0]["checks"]["required_phases"])

        before_launch = copy.deepcopy(report)
        before_launch_result = gate.recompute_soak_memory(
            before_launch, [container], [{
                **launch, "started_at": "2026-01-01T00:00:00.500000Z",
            }], before_launch["process_samples"],
        )
        self.assertFalse(before_launch_result[0]["checks"]["sample_schema"])

        before_validation_result = gate.recompute_soak_memory(
            copy.deepcopy(report), [container], [{
                **launch, "validated_at": "2026-01-01T00:00:00.500000Z",
            }], process_samples,
        )
        self.assertFalse(
            before_validation_result[0]["checks"]["sample_schema"],
        )

        traffic_after_stop = copy.deepcopy(container)
        traffic_after_stop["traffic_finished_at"] = (
            "2026-01-01T00:00:06.250000Z"
        )
        before_traffic_result = gate.recompute_soak_memory(
            copy.deepcopy(report), [traffic_after_stop], [launch],
            process_samples,
        )
        self.assertFalse(
            before_traffic_result[0]["checks"]["sample_schema"],
        )

        elapsed_drift = copy.deepcopy(report)
        elapsed_drift["observation_started_at"] = "2026-01-01T01:00:00Z"
        elapsed_drift_result = gate.recompute_soak_memory(
            elapsed_drift, [container], [launch], elapsed_drift["process_samples"],
        )
        self.assertFalse(elapsed_drift_result[0]["checks"]["sample_schema"])

        future_closure = copy.deepcopy(report)
        future_container = copy.deepcopy(container)
        future_container["memory_lifecycle_closure"]["observed_at"] = (
            "2027-01-01T00:00:00Z"
        )
        future_container["memory_lifecycle_closure"]["checks"] = (
            gate._memory_lifecycle_expected_checks(
                future_container["memory_lifecycle_closure"],
                future_closure["memory_samples"][0], future_container,
            )
        )
        future_container["memory_lifecycle_closure"]["pass"] = all(
            future_container["memory_lifecycle_closure"]["checks"].values()
        )
        future_result = gate.recompute_soak_memory(
            future_closure, [future_container], [launch],
            future_closure["process_samples"],
        )
        self.assertFalse(
            future_result[0]["checks"]["parent_lifecycle_closed"],
        )

        elapsed_closure = copy.deepcopy(report)
        elapsed_container = copy.deepcopy(container)
        elapsed_container["memory_lifecycle_closure"][
            "observed_elapsed_seconds"
        ] = 6
        elapsed_container["memory_lifecycle_closure"]["checks"] = (
            gate._memory_lifecycle_expected_checks(
                elapsed_container["memory_lifecycle_closure"],
                elapsed_closure["memory_samples"][0], elapsed_container,
            )
        )
        elapsed_container["memory_lifecycle_closure"]["pass"] = all(
            elapsed_container["memory_lifecycle_closure"]["checks"].values()
        )
        elapsed_closure_result = gate.recompute_soak_memory(
            elapsed_closure, [elapsed_container], [launch],
            elapsed_closure["process_samples"],
        )
        self.assertFalse(
            elapsed_closure_result[0]["checks"]["parent_lifecycle_closed"],
        )

        rollout = {
            "started_at": "2026-01-01T00:00:10Z",
        }
        roll_sample = {"timestamp": "2026-01-01T00:00:09Z"}
        target_launch = {"started_at": "2026-01-01T00:00:11Z"}
        self.assertFalse(gate._roll_pre_within_launch_window(
            rollout, roll_sample, target_launch,
        ))
        roll_sample["timestamp"] = "2026-01-01T00:00:10.500000Z"
        self.assertTrue(gate._roll_pre_within_launch_window(
            rollout, roll_sample, target_launch,
        ))

        forged = copy.deepcopy(expected)
        forged[0]["peak_bytes"] = 0
        self.assertFalse(gate.exact_json_equal(forged, expected))

    def test_soak_memory_lifecycle_closure_rejects_identity_event_and_time_drift(self):
        baseline = self.memory_sample_fixture()
        baseline["checks"] = gate._memory_sample_expected_checks(
            baseline, None, baseline,
        )
        baseline["pass"] = True
        container = {
            "generation": 1, "name": "candidate-1",
            "shutdown_started_at": "2026-01-01T00:00:05Z",
            "shutdown_started_elapsed_seconds": 5,
            "stopped_at": "2026-01-01T00:00:05.500000Z",
        }
        closure = self.memory_lifecycle_fixture(
            baseline, container, "2026-01-01T00:00:06Z", 6,
        )
        self.assertTrue(closure["pass"])
        gate.validate_soak_memory_lifecycle_fields(closure, "closure")

        schema_mutations = (
            lambda value: value.__setitem__("extra", True),
            lambda value: value.__setitem__("generation", True),
            lambda value: value.__setitem__("init_pid", True),
            lambda value: value.__setitem__("container_id", "f" * 63),
            lambda value: value["child_cgroup_absence"].__setitem__("absent", 1),
            lambda value: value["child_cgroup_absence"].__setitem__(
                "path_sha256", "0" * 64,
            ),
            lambda value: value["checks"].__setitem__("baseline_bound", 1),
        )
        for mutate in schema_mutations:
            invalid = copy.deepcopy(closure)
            mutate(invalid)
            with self.assertRaises(gate.GateFailure):
                gate.validate_soak_memory_lifecycle_fields(invalid, "closure")

        semantic_cases = (
            (
                "child remains",
                lambda value: value["child_cgroup_absence"].__setitem__(
                    "absent", False,
                ),
                "child_cgroup_absent",
            ),
            (
                "critical parent event",
                lambda value: value["parent_events_final"]["events"].__setitem__(
                    "oom_kill", 1,
                ),
                "critical_event_deltas_zero",
            ),
            (
                "parent event decline",
                lambda value: (
                    value["parent_events_baseline"]["events"].__setitem__(
                        "low", 1,
                    ),
                    value["parent_events_final"]["events"].__setitem__("low", 0),
                ),
                "events_monotonic",
            ),
            (
                "closure before shutdown",
                lambda value: value.__setitem__(
                    "observed_elapsed_seconds", 4,
                ),
                "observed_after_shutdown",
            ),
        )
        for label, mutate, failed_check in semantic_cases:
            with self.subTest(label=label):
                invalid = copy.deepcopy(closure)
                mutate(invalid)
                expected = gate._memory_lifecycle_expected_checks(
                    invalid, baseline, container,
                )
                self.assertFalse(expected[failed_check])

    def test_live_state_volume_inventory_lists_label_and_direct_names(self):
        volumes = ["state-1", "state-2"]
        responses = [
            SimpleNamespace(returncode=0, stdout="", stderr=""),
            *[
                SimpleNamespace(
                    returncode=1, stdout="[]\n",
                    stderr=(
                        f"Error response from daemon: get {volume}: "
                        "no such volume\n"
                    ),
                )
                for volume in volumes
            ],
        ]
        with mock.patch.object(
            gate, "_signal_safe_docker_run", side_effect=responses,
        ) as run:
            result = gate.docker_release_soak_volume_inventory("run", volumes)
        self.assertEqual(result["volumes"], [])
        self.assertEqual(
            [row["volume"] for row in result["expected_absence"]], volumes,
        )
        self.assertEqual(run.call_count, 3)
        self.assertEqual(
            run.call_args_list[0].args[0][:2], ["volume", "ls"],
        )
        self.assertEqual(
            [call.args[0][-1] for call in run.call_args_list[1:]], volumes,
        )

    def test_soak_requires_24_hours_and_hashes_runtime_artifacts(self):
        self.assertEqual(
            gate.CANDIDATE_CAP_ADD,
            ["CHOWN", "DAC_OVERRIDE", "KILL", "NET_ADMIN", "SETGID", "SETUID"],
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / "reports" / "release-soak-runtime" / "run"
            containers = []
            run_id = "run"
            workload_start = datetime(2026, 1, 2, 0, 20, tzinfo=timezone.utc)

            def iso(value):
                return value.isoformat().replace("+00:00", "Z")

            def observed(timestamp, elapsed):
                return {
                    "timestamp": iso(timestamp),
                    "elapsed_seconds": elapsed,
                    "observation_started_at": iso(timestamp),
                    "observation_started_elapsed_seconds": elapsed,
                    "observation_finished_at": iso(timestamp),
                    "observation_finished_elapsed_seconds": elapsed,
                }

            def replay_state():
                return {
                    "reservedBytes": 0,
                    "activeReplayBodies": 0,
                    "peakReservedBytes": 524288,
                    "recordedBytesTotal": 524288,
                    "prefixLimitRejects": 0,
                    "aggregateLimitRejects": 0,
                    "perRequestLimitBytes": 8 * 1024 * 1024,
                    "aggregateLimitBytes": 16 * 1024 * 1024,
                }

            def container_name(generation):
                return f"go-edge-release-soak-{run_id}-{generation}"

            for generation in range(1, 5):
                target = runtime / f"generation-{generation}"
                target.mkdir(parents=True)
                generation_boundary = workload_start + gate.dt.timedelta(hours=6 * (generation - 1))
                container_start = (
                    generation_boundary if generation == 1
                    else generation_boundary - gate.dt.timedelta(seconds=.8)
                )
                container_ready = (
                    generation_boundary + gate.dt.timedelta(milliseconds=2.5)
                    if generation == 1
                    else generation_boundary - gate.dt.timedelta(seconds=.5)
                )
                traffic_end = workload_start + gate.dt.timedelta(hours=6 * generation)
                container_stop = traffic_end + gate.dt.timedelta(seconds=.2)
                stopped_at = iso(container_stop)
                host = {
                    "timestamp": iso(traffic_end),
                    "uptime_ms": generation * 6 * 3600 * 1000,
                    "pid": 100 + generation,
                    "goroutines": 10,
                    "cgo_calls": 0,
                    "heap_alloc_bytes": 64 * 1024 ** 2,
                    "heap_sys_bytes": 128 * 1024 ** 2,
                    "stack_inuse_bytes": 2 * 1024 ** 2,
                    "sys_bytes": 256 * 1024 ** 2,
                    "gc_count": 10,
                    "open_fds": 12,
                    "os_threads": 8,
                }
                (target / "host.json").write_text(json.dumps(host))
                log = target / "container.log"
                log.write_text("clean\nBACKGROUND_FINISHED\n")
                containers.append({
                    "generation": generation,
                    "name": container_name(generation),
                    "started_at": iso(container_start),
                    "ready_at": iso(container_ready),
                    "stopped_at": stopped_at,
                    "shutdown_started_at": iso(
                        traffic_end + gate.dt.timedelta(seconds=.15)
                    ),
                    "shutdown_started_elapsed_seconds": generation * 6 * 3600 + .15,
                    "evidence_collected_at": iso(
                        traffic_end + gate.dt.timedelta(seconds=.3)
                    ),
                    "shutdown_process_samples": 0,
                    "stop_ms": 50.0,
                    "drain_ms": 200.0,
                    "stop_returncode": 0,
                    "clean_exit": True,
                    "unexpected_log_lines": [],
                    "background_completed": 1,
                    "background_scheduled": 1,
                    "worker_retries": {"attempted": 1, "recovered": 1, "failed": 0},
                    "request_replay": replay_state(),
                    "drained": True,
                    "inflight_at_stop": 0,
                    "zombie_backlog_cleared": True,
                    "post_stop_processes_absent": True,
                    "state": {
                        "Status": "exited", "Running": False,
                        "Paused": False, "Restarting": False,
                        "OOMKilled": False, "Dead": False, "Pid": 0,
                        "ExitCode": 15, "Error": "",
                        "StartedAt": iso(container_start), "FinishedAt": stopped_at,
                    },
                    "host_diagnostics": host,
                    "log_path": str(log.relative_to(root)),
                    "log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
                })
            sources = structured_source({"scripts/example.py": "1" * 64})
            environment, core_s3, support = self.support_environment()
            launches = []
            removals = []
            volume_creations = []
            volume_removals = []
            scenario_activity = {}
            scenario_continuity = []
            scenario_totals = {
                name: {"attempts": 0, "successes": 0, "failures": 0}
                for name in gate.SOAK_SCENARIOS
            }
            for container in containers:
                generation = container["generation"]
                start_elapsed = (generation - 1) * 6 * 3600
                finish_elapsed = generation * 6 * 3600
                active_started = iso(
                    workload_start + gate.dt.timedelta(
                        seconds=start_elapsed,
                        milliseconds=3 if generation == 1 else 0,
                    )
                )
                active_finished = iso(workload_start + gate.dt.timedelta(seconds=finish_elapsed))
                container.update({
                    "traffic_started_at": active_started,
                    "traffic_finished_at": active_finished,
                    "traffic_started_elapsed_seconds": start_elapsed,
                    "traffic_finished_elapsed_seconds": finish_elapsed,
                })
                volume_name = gate.state_volume_name(run_id, generation)
                mountpoint_sha256 = hashlib.sha256(
                    f"/var/lib/docker/volumes/{volume_name}/_data".encode()
                ).hexdigest()
                runtime_expected = gate.candidate_runtime_expectations(
                    root, run_id, generation, environment["s3_bucket"], "5s",
                    mountpoint_sha256,
                )
                complete_environment = {
                    **runtime_expected["required_environment"],
                    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                }
                environment_names = sorted(complete_environment)
                complete_environment_sha256 = gate.canonical_environment_sha256(
                    complete_environment,
                )
                runtime_contract = {
                    name: {
                        "expected": copy.deepcopy(runtime_expected[name]),
                        "actual": copy.deepcopy(runtime_expected[name]),
                        "consistent": True,
                    }
                    for name in (
                        "init", "entrypoint", "command", "working_dir",
                        "user", "readonly_rootfs", "cap_drop",
                        "required_environment", "cap_add", "privileged",
                        "security_opt", "tmpfs", "volume_nocopy", "mounts",
                    )
                }
                runtime_contract["environment_names"] = {
                    "expected": copy.deepcopy(environment_names),
                    "actual": copy.deepcopy(environment_names),
                    "consistent": True,
                }
                runtime_contract["complete_environment_sha256"] = {
                    "expected": complete_environment_sha256,
                    "actual": complete_environment_sha256,
                    "consistent": True,
                }
                runtime_contract["port_binding"] = {
                    "container_port": "9000/tcp",
                    "configured_host_ip": "127.0.0.1",
                    "configured_host_port": "",
                    "actual_host_ip": "127.0.0.1",
                    "actual_host_port": str(20000 + generation),
                    "loopback_only": True,
                }
                runtime_contract["consistent"] = True
                launch = {
                    "status": "passed", "generation": generation,
                    "name": container["name"],
                    "id": hashlib.sha256(f"container:{generation}".encode()).hexdigest(),
                    "run_label": run_id,
                    "generation_label": str(generation),
                    "kind_label": gate.CANDIDATE_CONTAINER_KIND,
                    "ownership_nonce": hashlib.sha256(
                        f"ownership:{generation}".encode()
                    ).hexdigest()[:32],
                    "started_at": container["started_at"],
                    "init_pid": 1000 + generation,
                    "restart_count": 0,
                    "validated_at": container["started_at"],
                    "image": {
                        "requested_id": CANDIDATE, "actual_id": CANDIDATE,
                        "configured_ref": CANDIDATE, "consistent": True,
                    },
                    "network": {
                        "requested_ref": support["network"]["requested_ref"],
                        "id": support["network"]["id"],
                        "name": support["network"]["name"],
                        "network_mode": support["network"]["name"],
                        "endpoint_id": hashlib.sha256(f"endpoint:{generation}".encode()).hexdigest(),
                        "consistent": True,
                    },
                    "limits": {
                        "requested": copy.deepcopy(gate.SOAK_DOCKER_LIMITS),
                        "actual": copy.deepcopy(gate.SOAK_DOCKER_LIMITS),
                        "consistent": True,
                    },
                    "runtime": runtime_contract,
                }
                container["launch_evidence"] = copy.deepcopy(launch)
                container["state_volume"] = volume_name
                container["state_volume_usage_final"] = {
                    "volume": volume_name,
                    "generation": generation,
                    "container": container["name"],
                    "mount_destination": gate.CANDIDATE_STATE_DIR,
                    "filesystem_type": "tmpfs",
                    "block_size_bytes": 4096,
                    "total_blocks": gate.STATE_VOLUME_MAX_BYTES // 4096,
                    "capacity_bytes": gate.STATE_VOLUME_MAX_BYTES,
                    "total_inodes": gate.STATE_VOLUME_MAX_INODES,
                    "mountinfo_matches": 1,
                    "mountinfo_filesystem_type": "tmpfs",
                    "mountinfo_source": "tmpfs",
                    "mountinfo_sha256": "8" * 64,
                    "quota_verified": True,
                    "bytes": 552 * 1024 ** 2,
                    "inodes": 1200,
                    "max_bytes": gate.STATE_VOLUME_MAX_BYTES,
                    "max_inodes": gate.STATE_VOLUME_MAX_INODES,
                    "within_limits": True,
                    "observed_at": iso(
                        workload_start + gate.dt.timedelta(
                            seconds=generation * 6 * 3600 + .1,
                        )
                    ),
                }
                inspect_path = (
                    root / container["log_path"]
                ).with_name("pre-stop-inspect.json")
                raw_inspect = {
                    "Id": launch["id"],
                    "Name": "/" + container["name"],
                    "Image": CANDIDATE,
                    "RestartCount": 0,
                    "State": {
                        "Running": True, "StartedAt": container["started_at"],
                        "Pid": launch["init_pid"],
                    },
                    "Config": {
                        "Image": CANDIDATE,
                        "Labels": {
                            gate.RELEASE_SOAK_RUN_LABEL: run_id,
                            gate.RELEASE_SOAK_GENERATION_LABEL: str(generation),
                            gate.RELEASE_SOAK_KIND_LABEL: gate.CANDIDATE_CONTAINER_KIND,
                            gate.RELEASE_SOAK_OWNERSHIP_LABEL: launch["ownership_nonce"],
                        },
                        "Entrypoint": copy.deepcopy(runtime_expected["entrypoint"]),
                        "Cmd": copy.deepcopy(runtime_expected["command"]),
                        "WorkingDir": runtime_expected["working_dir"],
                        "User": runtime_expected["user"],
                    },
                    "HostConfig": {
                        "NanoCpus": gate.SOAK_DOCKER_LIMITS["nano_cpus"],
                        "Memory": gate.SOAK_DOCKER_LIMITS["memory_bytes"],
                        "MemorySwap": gate.SOAK_DOCKER_LIMITS["memory_swap_bytes"],
                        "PidsLimit": gate.SOAK_DOCKER_LIMITS["pids_limit"],
                        "NetworkMode": launch["network"]["network_mode"],
                        "Init": True,
                        "ReadonlyRootfs": runtime_expected["readonly_rootfs"],
                        "CapDrop": copy.deepcopy(runtime_expected["cap_drop"]),
                        "CapAdd": copy.deepcopy(runtime_expected["cap_add"]),
                        "Privileged": runtime_expected["privileged"],
                        "SecurityOpt": copy.deepcopy(
                            runtime_expected["security_opt"],
                        ),
                        "Tmpfs": copy.deepcopy(runtime_expected["tmpfs"]),
                        "PortBindings": {"9000/tcp": [{
                            "HostIp": "127.0.0.1", "HostPort": "",
                        }]},
                        "Mounts": [copy.deepcopy(runtime_expected["volume_nocopy"])],
                    },
                    "NetworkSettings": {
                        "Networks": {
                            launch["network"]["name"]: {
                                "NetworkID": launch["network"]["id"],
                                "EndpointID": launch["network"]["endpoint_id"],
                            },
                        },
                        "Ports": {"9000/tcp": [{
                            "HostIp": "127.0.0.1",
                            "HostPort": runtime_contract["port_binding"][
                                "actual_host_port"
                            ],
                        }]},
                    },
                    "Mounts": copy.deepcopy(runtime_expected["mounts"]),
                    "EnvironmentProof": {
                        "names": copy.deepcopy(environment_names),
                        "entry_count": len(environment_names),
                        "canonical_sha256": complete_environment_sha256,
                        "required_value_sha256": {
                            name: hashlib.sha256(value.encode()).hexdigest()
                            for name, value in runtime_expected[
                                "required_environment"
                            ].items()
                        },
                    },
                }
                inspect_path.write_text(json.dumps(raw_inspect, sort_keys=True) + "\n")
                final_contract = copy.deepcopy(launch)
                final_contract.pop("validated_at")
                final_contract.update({
                    "phase": "pre-stop",
                    "launch_contract_consistent": True,
                    "observed_at": iso(
                        workload_start
                        + gate.dt.timedelta(seconds=generation * 6 * 3600 - .5)
                    ),
                    "observed_elapsed_seconds": generation * 6 * 3600 - .5,
                    "inspect_artifact": {
                        "path": str(inspect_path.relative_to(root)),
                        "sha256": hashlib.sha256(inspect_path.read_bytes()).hexdigest(),
                    },
                })
                container["final_contract"] = final_contract
                launches.append(launch)
                volume_labels = {
                    gate.RELEASE_SOAK_RUN_LABEL: run_id,
                    gate.RELEASE_SOAK_GENERATION_LABEL: str(generation),
                    gate.RELEASE_SOAK_KIND_LABEL: gate.CANDIDATE_STATE_VOLUME_KIND,
                    gate.RELEASE_SOAK_OWNERSHIP_LABEL: launch["ownership_nonce"],
                }
                volume_inspect = {
                    "name": volume_name, "driver": "local", "scope": "local",
                    "labels": copy.deepcopy(volume_labels), "options": copy.deepcopy(gate.STATE_VOLUME_DRIVER_OPTIONS),
                    "created_at": container["started_at"],
                    "mountpoint_sha256": mountpoint_sha256,
                    "ownership_verified": True,
                }
                volume_inspect["canonical_sha256"] = hashlib.sha256(json.dumps(
                    volume_inspect, sort_keys=True, ensure_ascii=False,
                    separators=(",", ":"),
                ).encode()).hexdigest()
                creation = {
                    "generation": generation, "volume": volume_name,
                    "run_id": run_id,
                    "ownership_nonce": launch["ownership_nonce"],
                    "prechecked_at": container["started_at"],
                    "pre_create_inspect": {
                        "returncode": 1, "stdout": "[]\n",
                        "stderr": (
                            f"Error response from daemon: get {volume_name}: "
                            "no such volume\n"
                        ),
                        "not_found": True,
                    },
                    "create": {
                        "returncode": 0, "stdout": volume_name + "\n", "stderr": "",
                    },
                    "inspect": copy.deepcopy(volume_inspect),
                    "labels": copy.deepcopy(volume_labels),
                    "ownership_verified": True, "status": "passed",
                    "recorded_at": container["started_at"],
                }
                volume_creations.append(creation)
                removal = {
                    "generation": generation, "container": container["name"],
                    "reason": "rollout" if generation < 4 else "complete",
                    "force": False, "retained_by_request": False,
                    "ownership_nonce": launch["ownership_nonce"],
                    "ownership_verified": True,
                    "pre_remove_ownership": {
                        "id": launch["id"], "name": container["name"],
                        "labels": {
                            gate.RELEASE_SOAK_RUN_LABEL: run_id,
                            gate.RELEASE_SOAK_GENERATION_LABEL: str(generation),
                            gate.RELEASE_SOAK_KIND_LABEL: gate.CANDIDATE_CONTAINER_KIND,
                            gate.RELEASE_SOAK_OWNERSHIP_LABEL: launch["ownership_nonce"],
                        },
                    },
                    "attempted": True, "returncode": 0,
                    "stdout": container["name"] + "\n", "stderr": "",
                    "post_remove_inspect_returncode": 1,
                    "post_remove_inspect_stdout": "[]\n",
                    "post_remove_inspect_stderr": (
                        "Error: No such object: " + container["name"] + "\n"
                    ),
                    "post_remove_inspect_not_found": True,
                    "status": "passed",
                    "recorded_at": container["evidence_collected_at"],
                }
                container["stop_reason"] = removal["reason"]
                container["removal"] = copy.deepcopy(removal)
                removals.append(removal)
                volume_removal_time = iso(
                    datetime.fromisoformat(
                        container["evidence_collected_at"].replace("Z", "+00:00")
                    ) + gate.dt.timedelta(milliseconds=10)
                )
                attachment_observed_at = iso(
                    datetime.fromisoformat(
                        container["evidence_collected_at"].replace("Z", "+00:00")
                    ) + gate.dt.timedelta(milliseconds=5)
                )
                volume_removal = {
                    "generation": generation, "volume": volume_name,
                    "reason": removal["reason"], "retained_by_request": False,
                    "pre_remove_inspect": copy.deepcopy(volume_inspect),
                    "ownership_nonce": launch["ownership_nonce"],
                    "ownership_verified": True,
                    "attachment_inventory": {
                        "returncode": 0, "stdout": "", "stderr": "",
                        "container_ids": [], "empty": True,
                        "observed_at": attachment_observed_at,
                    },
                    "attempted": True, "returncode": 0,
                    "stdout": volume_name + "\n", "stderr": "",
                    "post_remove_inspect_returncode": 1,
                    "post_remove_inspect_stdout": "[]\n",
                    "post_remove_inspect_stderr": (
                        f"Error response from daemon: get {volume_name}: "
                        "no such volume\n"
                    ),
                    "post_remove_inspect_not_found": True,
                    "status": "passed", "recorded_at": volume_removal_time,
                }
                container["state_volume_removal"] = copy.deepcopy(volume_removal)
                volume_removals.append(volume_removal)
                activity_scenarios = {}
                continuity_scenarios = {}
                for name in sorted(gate.SOAK_SCENARIOS):
                    attempts = 1000
                    admission_journal = [
                        start_elapsed
                        + index * (finish_elapsed - start_elapsed) / (attempts - 1)
                        for index in range(attempts)
                    ]
                    maximum_gap = max(
                        after - before
                        for before, after in zip(admission_journal, admission_journal[1:])
                    )
                    attempt_journal = [
                        {
                            "admitted_elapsed_seconds": value,
                            "finished_elapsed_seconds": value,
                            "success": True,
                            "latency_ms": 0.0,
                        }
                        for value in admission_journal
                    ]
                    last_finished_elapsed = finish_elapsed
                    if generation == 4 and name == "websocket":
                        last_finished_elapsed += .1
                        attempt_journal[-1][
                            "finished_elapsed_seconds"
                        ] = last_finished_elapsed
                        attempt_journal[-1]["latency_ms"] = 100.0
                    last_finished_at = iso(
                        workload_start
                        + gate.dt.timedelta(seconds=last_finished_elapsed)
                    )
                    final_latency = (
                        100.0 if generation == 4 and name == "websocket" else 0.0
                    )
                    operation_seconds = last_finished_elapsed - finish_elapsed
                    attempt_latency = {
                        "count": attempts, "sum": final_latency,
                        "min": 0.0, "max": final_latency,
                        "buckets": {
                            str(value): (
                                attempts - (1 if final_latency else 0)
                                if value == 5 else
                                1 if final_latency and value == 100 else 0
                            )
                            for value in gate.SOAK_LATENCY_BUCKETS
                        },
                        "overflow": 0,
                    }
                    row = {
                        "attempts": attempts, "successes": attempts, "failures": 0,
                        "admission_elapsed_seconds": admission_journal,
                        "attempt_journal": attempt_journal,
                        "first_admitted_at": active_started,
                        "last_admitted_at": active_finished,
                        "last_finished_at": last_finished_at,
                        "first_admitted_elapsed_seconds": start_elapsed,
                        "last_admitted_elapsed_seconds": finish_elapsed,
                        "last_finished_elapsed_seconds": last_finished_elapsed,
                        "max_admission_gap_seconds": maximum_gap,
                    }
                    activity_scenarios[name] = row
                    operation_limit = (
                        95.0 if name == "websocket"
                        else gate.SOAK_SCENARIO_OPERATION_LIMITS[name]
                    )
                    continuity_limit = operation_limit + gate.SOAK_SCENARIO_INTERVALS[name] + 5.0
                    continuity_scenarios[name] = {
                        "attempts": attempts, "successes": attempts, "failures": 0,
                        "first_admitted_at": active_started,
                        "last_admitted_at": active_finished,
                        "last_finished_at": last_finished_at,
                        "admission_journal_count": attempts,
                        "admission_journal_valid": True,
                        "summary_matches_journal": True,
                        "attempt_journal_count": attempts,
                        "attempt_journal_valid": True,
                        "summary_matches_attempt_journal": True,
                        "first_admitted_elapsed_seconds": start_elapsed,
                        "last_admitted_elapsed_seconds": finish_elapsed,
                        "first_delay_seconds": 0,
                        "final_silence_seconds": 0,
                        "max_admission_gap_seconds": maximum_gap,
                        "last_finished_elapsed_seconds": last_finished_elapsed,
                        "last_operation_seconds": operation_seconds,
                        "max_operation_seconds": operation_seconds,
                        "operation_limit_seconds": operation_limit,
                        "latency_ms": attempt_latency,
                        "continuity_limit_seconds": continuity_limit,
                        "minimum_attempts": max(
                            1,
                            math.floor(
                                (finish_elapsed - start_elapsed)
                                / continuity_limit * .80
                            ),
                        ),
                        "volume_sufficient": True,
                        "finished_before_shutdown": True,
                        "counts_valid": True, "timestamps_valid": True,
                        "boundaries_covered": True, "gaps_bounded": True, "pass": True,
                    }
                    scenario_totals[name]["attempts"] += attempts
                    scenario_totals[name]["successes"] += attempts
                scenario_activity[str(generation)] = {
                    "generation": generation, "container": container["name"],
                    "active_started_at": active_started,
                    "active_finished_at": active_finished,
                    "active_started_elapsed_seconds": start_elapsed,
                    "active_finished_elapsed_seconds": finish_elapsed,
                    "scenarios": activity_scenarios,
                }
                scenario_continuity.append({
                    "generation": generation, "container": container["name"],
                    "active_started_at": active_started,
                    "active_finished_at": active_finished,
                    "active_started_elapsed_seconds": start_elapsed,
                    "active_finished_elapsed_seconds": finish_elapsed,
                    "active_seconds": finish_elapsed - start_elapsed,
                    "minimum_active_seconds": 21600 - 120 - 5,
                    "active_duration_sufficient": True,
                    "all_scenarios_present": True,
                    "container_boundaries_match": True,
                    "scenarios": continuity_scenarios, "pass": True,
                })
            rollouts = []
            rollout_boundary_analysis = []
            for generation in range(1, 4):
                switch_elapsed = generation * 6 * 3600
                switch_at = iso(workload_start + gate.dt.timedelta(seconds=switch_elapsed))
                rollout = {
                    "pass": True, "from_generation": generation,
                    "to_generation": generation + 1,
                    "started_at": iso(
                        workload_start + gate.dt.timedelta(hours=6 * generation, seconds=-1)
                    ),
                    "finished_at": iso(
                        workload_start + gate.dt.timedelta(hours=6 * generation, seconds=1)
                    ),
                    "traffic_switch_at": switch_at,
                    "traffic_switch_elapsed_seconds": switch_elapsed,
                    "ready_ms": 500.0,
                    "old_stop_ms": 50.0,
                }
                rollouts.append(rollout)
                rollout_boundary_analysis.append({
                    "from_generation": generation, "to_generation": generation + 1,
                    "traffic_switch_at": switch_at,
                    "traffic_switch_elapsed_seconds": switch_elapsed,
                    "matched": True, "pass": True,
                })
            resource_samples = []
            heap_stats = {
                "doesZapGarbage": 0, "externalMemory": 1024,
                "heapSizeLimit": 512 * 1024 ** 2, "mallocedMemory": 1024,
                "numberOfDetachedContexts": 0, "numberOfNativeContexts": 1,
                "peakMallocedMemory": 2048, "totalAvailableSize": 256 * 1024 ** 2,
                "totalGlobalHandlesSize": 4096, "totalHeapSize": 8 * 1024 ** 2,
                "totalHeapSizeExecutable": 512 * 1024,
                "totalPhysicalSize": 8 * 1024 ** 2,
                "usedGlobalHandlesSize": 2048, "usedHeapSize": 4 * 1024 ** 2,
            }
            for generation in range(1, 5):
                offset = (generation - 1) * 6 * 3600
                for elapsed in range(offset, offset + 6 * 3600, 30):
                    timestamp = workload_start + gate.dt.timedelta(seconds=elapsed)
                    sample_index = (elapsed - offset) // 30
                    candidate_id = hashlib.sha256(
                        f"container:{generation}".encode()
                    ).hexdigest()
                    resource_samples.append({
                        "generation": generation,
                        "container": container_name(generation),
                        "resource_sample_id": f"{generation}-{elapsed}",
                        "timestamp": timestamp.isoformat().replace("+00:00", "Z"),
                        "elapsed_seconds": elapsed,
                        "host_diagnostics_age_seconds": .5,
                        "host": {
                            "generation": generation,
                            "timestamp": timestamp.isoformat().replace("+00:00", "Z"),
                            "uptime_ms": sample_index * 30 * 1000,
                            "pid": 7,
                            "goroutines": 10, "open_fds": 12, "os_threads": 4,
                            "cgo_calls": sample_index, "gc_count": sample_index,
                            "heap_alloc_bytes": 1024, "heap_sys_bytes": 2048,
                            "stack_inuse_bytes": 1024, "sys_bytes": 2048,
                        },
                        "docker": {
                            "BlockIO": "1MB / 1MB", "CPUPerc": "10.00%",
                            "Container": container_name(generation),
                            "ID": candidate_id[:12], "MemPerc": "12.50%",
                            "MemUsage": "512MiB / 4GiB",
                            "Name": container_name(generation),
                            "NetIO": "1MB / 1MB", "PIDs": "8",
                        },
                        "processes": {
                            "rss_bytes": 4096, "count": 8, "worker_uid_65532": 3,
                            "zombies": 0, "zombie_processes": [],
                            "reaped_during_sample_pids": [],
                        },
                        "state": {
                            "running": True, "oom_killed": False,
                            "restart_count": 0, "pid": 1000 + generation,
                        },
                        "runtime": {
                            "activeUserWorkersCount": 3,
                            "retiredUserWorkersCount": sample_index,
                            "receivedRequestsCount": sample_index * 10 + 10,
                            "handledRequestsCount": sample_index * 10 + 9,
                            "eventWorkerHeapStats": copy.deepcopy(heap_stats),
                            "mainWorkerHeapStats": copy.deepcopy(heap_stats),
                            "compiledCache": {
                                "entries": 8, "pending": 0,
                                "bytes": 128 * 1024 ** 2,
                                "maxBytes": gate.SOAK_COMPILED_CACHE_MAX_BYTES,
                                "hits": sample_index + 1, "builds": 8,
                                "activeCompiles": 0, "maxActiveCompiles": 1,
                            },
                        },
                        "worker_retries": {"attempted": 1, "recovered": 1, "failed": 0},
                        "request_replay": replay_state(),
                        "state_volume_usage": {
                            "volume": gate.state_volume_name(run_id, generation),
                            "generation": generation,
                            "container": container_name(generation),
                            "mount_destination": gate.CANDIDATE_STATE_DIR,
                            "filesystem_type": "tmpfs",
                            "block_size_bytes": 4096,
                            "total_blocks": gate.STATE_VOLUME_MAX_BYTES // 4096,
                            "capacity_bytes": gate.STATE_VOLUME_MAX_BYTES,
                            "total_inodes": gate.STATE_VOLUME_MAX_INODES,
                            "mountinfo_matches": 1,
                            "mountinfo_filesystem_type": "tmpfs",
                            "mountinfo_source": "tmpfs",
                            "mountinfo_sha256": "8" * 64,
                            "quota_verified": True,
                            "bytes": 552 * 1024 ** 2,
                            "inodes": 1200,
                            "max_bytes": gate.STATE_VOLUME_MAX_BYTES,
                            "max_inodes": gate.STATE_VOLUME_MAX_INODES,
                            "within_limits": True,
                            "observed_at": timestamp.isoformat().replace(
                                "+00:00", "Z",
                            ),
                        },
                    })
            process_samples = []
            for generation in range(1, 5):
                offset = (generation - 1) * 6 * 3600
                container_started = gate.parse_time(
                    containers[generation - 1]["started_at"],
                    "fixture container started_at",
                )
                boot_elapsed = (
                    container_started - workload_start
                ).total_seconds() + .0001
                process_samples.append({
                    **observed(
                        workload_start + gate.dt.timedelta(seconds=boot_elapsed),
                        boot_elapsed,
                    ),
                    "generation": generation,
                    "container": container_name(generation),
                    "kind": "boot",
                    "processes": {
                        "count": 4, "worker_uid_65532": 0, "rss_bytes": 4096,
                        "zombies": 0, "zombie_processes": [],
                        "reaped_during_sample_pids": [],
                    },
                })
                baseline_elapsed = 0 if generation == 1 else offset - .8
                cleanup_elapsed = baseline_elapsed + .0015
                process_samples.append({
                    **observed(
                        workload_start + gate.dt.timedelta(
                            seconds=cleanup_elapsed,
                        ),
                        cleanup_elapsed,
                    ),
                    "generation": generation,
                    "container": container_name(generation),
                    "kind": "warmup-cleanup",
                    "processes": {
                        "count": 4, "worker_uid_65532": 0, "rss_bytes": 4096,
                        "zombies": 0, "zombie_processes": [],
                        "reaped_during_sample_pids": [],
                    },
                })
                for elapsed in range(offset, offset + 6 * 3600, 5):
                    sample_elapsed = elapsed + .01
                    timestamp = workload_start + gate.dt.timedelta(seconds=sample_elapsed)
                    process_samples.append({
                        **observed(timestamp, sample_elapsed),
                        "generation": generation,
                        "container": container_name(generation),
                        "kind": "watch",
                        "processes": {
                            "count": 8, "worker_uid_65532": 3, "rss_bytes": 4096,
                            "zombies": 0, "zombie_processes": [],
                            "reaped_during_sample_pids": [],
                        },
                    })
                pre_elapsed = offset + 6 * 3600 - .5
                process_samples.append({
                    **observed(
                        workload_start + gate.dt.timedelta(seconds=pre_elapsed), pre_elapsed
                    ),
                    "generation": generation,
                    "container": container_name(generation),
                    "kind": "pre-stop",
                    "processes": {
                        "count": 8, "worker_uid_65532": 3, "rss_bytes": 4096,
                        "zombies": 0, "zombie_processes": [],
                        "reaped_during_sample_pids": [],
                    },
                })
                post_elapsed = offset + 6 * 3600 + .25
                process_samples.append({
                    **observed(
                        workload_start + gate.dt.timedelta(seconds=post_elapsed), post_elapsed
                    ),
                    "generation": generation,
                    "container": container_name(generation),
                    "kind": "post-stop",
                    "container_exited": True,
                    "docker_state": {
                        "running": False, "pid": 0,
                        "finished_at": containers[generation - 1]["stopped_at"],
                    },
                    "processes": {
                        "count": 0, "worker_uid_65532": 0, "rss_bytes": 0,
                        "zombies": 0, "zombie_processes": [],
                        "reaped_during_sample_pids": [],
                    },
                })
            for resource in resource_samples:
                linked_elapsed = resource["elapsed_seconds"] + .1
                linked_timestamp = workload_start + gate.dt.timedelta(seconds=linked_elapsed)
                process_samples.append({
                    **observed(linked_timestamp, linked_elapsed),
                    "generation": resource["generation"],
                    "container": resource["container"],
                    "kind": "resource",
                    "resource_sample_id": resource["resource_sample_id"],
                    "processes": copy.deepcopy(resource["processes"]),
                })
            memory_samples = []
            memory_serials = {generation: 0 for generation in range(1, 5)}

            def new_memory_sample(generation, phase, elapsed, timestamp=None):
                memory_serials[generation] += 1
                container_id = hashlib.sha256(
                    f"container:{generation}".encode()
                ).hexdigest()
                relative = (
                    f"{gate.SOAK_CGROUP_PARENT_RELATIVE}/"
                    f"docker-{container_id}.scope"
                )
                observed_at = iso(
                    timestamp
                    or workload_start + gate.dt.timedelta(seconds=elapsed)
                )
                sample = {
                    "sample_id": f"{generation}-{memory_serials[generation]}",
                    "timestamp": observed_at,
                    "elapsed_seconds": elapsed,
                    "phase": phase,
                    "generation": generation,
                    "container": container_name(generation),
                    "container_id": container_id,
                    "init_pid": 1000 + generation,
                    "cgroup": {
                        "version": 2,
                        "path_relative": relative,
                        "path_sha256": hashlib.sha256(relative.encode()).hexdigest(),
                        "current_bytes": 512 * 1024 ** 2,
                        "peak_bytes": 768 * 1024 ** 2,
                        "max_bytes": gate.SOAK_DOCKER_LIMITS["memory_bytes"],
                        "swap_current_bytes": 0,
                        "swap_max_bytes": 0,
                        "events": {
                            name: 0 for name in gate.SOAK_CGROUP_EVENT_FIELDS
                        },
                        "events_local": {
                            name: 0 for name in gate.SOAK_CGROUP_EVENT_FIELDS
                        },
                        "memory_stat": {
                            "anon": 256 * 1024 ** 2,
                            "file": 256 * 1024 ** 2,
                            "shmem": 64 * 1024 ** 2,
                        },
                    },
                    "parent_events_baseline": ({
                        "version": 2,
                        "path_relative": gate.SOAK_CGROUP_PARENT_RELATIVE,
                        "path_sha256": hashlib.sha256(
                            gate.SOAK_CGROUP_PARENT_RELATIVE.encode(),
                        ).hexdigest(),
                        "events": {
                            name: 0 for name in gate.SOAK_CGROUP_EVENT_FIELDS
                        },
                        "observed_at": observed_at,
                    } if phase == "launch-baseline" else None),
                    "host": {
                        "mem_total_bytes": 16 * 1024 ** 3,
                        "mem_available_bytes": 8 * 1024 ** 3,
                        "swap_total_bytes": 0,
                        "swap_free_bytes": 0,
                        "observed_at": observed_at,
                    },
                    "checks": {},
                    "pass": False,
                }
                memory_samples.append(sample)
                return sample

            warmup_memory_ids = {}
            for generation in range(1, 5):
                offset = (generation - 1) * 6 * 3600
                baseline_elapsed = 0 if generation == 1 else offset - .8
                new_memory_sample(generation, "launch-baseline", baseline_elapsed)
                warmup_before = new_memory_sample(
                    generation, "warmup-before", baseline_elapsed + .001,
                )
                warmup_after = new_memory_sample(
                    generation, "warmup-after", baseline_elapsed + .002,
                )
                warmup_memory_ids[generation] = {
                    "before": warmup_before["sample_id"],
                    "after": warmup_after["sample_id"],
                }
                if generation < 4:
                    roll_memory = new_memory_sample(
                        generation, "roll-pre", offset + 6 * 3600 - .9,
                    )
                    rollouts[generation - 1][
                        "from_generation_memory_sample_id"
                    ] = roll_memory["sample_id"]
                stop_memory = new_memory_sample(
                    generation, "stop-pre", offset + 6 * 3600 + .1,
                )
                containers[generation - 1]["memory_pre_stop"] = stop_memory
                shutdown_memory = new_memory_sample(
                    generation, "shutdown-signal", offset + 6 * 3600 + .16,
                )
                containers[generation - 1]["shutdown_memory_sample_id"] = (
                    shutdown_memory["sample_id"]
                )

            for process in process_samples:
                if process["kind"] == "post-stop":
                    continue
                memory = new_memory_sample(
                    process["generation"], f"process-{process['kind']}",
                    process["elapsed_seconds"],
                    gate.parse_time(process["timestamp"], "fixture process timestamp"),
                )
                process["memory"] = memory

            process_resource_by_id = {
                row["resource_sample_id"]: row
                for row in process_samples if row["kind"] == "resource"
            }
            for resource in resource_samples:
                resource["memory"] = process_resource_by_id[
                    resource["resource_sample_id"]
                ]["memory"]

            for generation in range(1, 5):
                rows = sorted(
                    (
                        row for row in memory_samples
                        if row["generation"] == generation
                    ),
                    key=lambda row: row["elapsed_seconds"],
                )
                baseline = rows[0]
                previous = None
                for row in rows:
                    row["checks"] = gate._memory_sample_expected_checks(
                        row, previous, baseline,
                    )
                    row["pass"] = all(row["checks"].values())
                    previous = row
                closure_elapsed = generation * 6 * 3600 + .23
                closure_at = iso(
                    workload_start
                    + gate.dt.timedelta(seconds=closure_elapsed)
                )
                containers[generation - 1]["memory_lifecycle_closure"] = (
                    self.memory_lifecycle_fixture(
                        baseline, containers[generation - 1], closure_at,
                        closure_elapsed,
                    )
                )

            host_admission_samples = []
            for launch in launches:
                observed_at = iso(
                    gate.parse_time(launch["started_at"], "fixture launch")
                    - gate.dt.timedelta(milliseconds=10)
                )
                checks = {
                    "available_at_least_minimum": True,
                    "host_swap_disabled": True,
                }
                host_admission_samples.append({
                    "generation": launch["generation"],
                    "container": launch["name"],
                    "phase": "launch-admission",
                    "mem_total_bytes": 16 * 1024 ** 3,
                    "mem_available_bytes": 8 * 1024 ** 3,
                    "swap_total_bytes": 0,
                    "swap_free_bytes": 0,
                    "observed_at": observed_at,
                    "minimum_available_bytes": (
                        gate.SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES
                    ),
                    "checks": checks,
                    "pass": True,
                })

            preflight_host = {
                "mem_total_bytes": 16 * 1024 ** 3,
                "mem_available_bytes": 8 * 1024 ** 3,
                "swap_total_bytes": 0,
                "swap_free_bytes": 0,
                "observed_at": "2026-01-02T00:19:58Z",
                "minimum_available_bytes": gate.SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES,
                "checks": {
                    "available_at_least_minimum": True,
                    "host_swap_disabled": True,
                },
                "pass": True,
            }
            preflight = {
                "status": "passed",
                "observed_at": "2026-01-02T00:19:58Z",
                "static_budget": gate.soak_static_memory_budget(),
                "host": preflight_host,
                "unlimited_container_inventory": {
                    "running_container_count": 1,
                    "unlimited_count": 0,
                    "unlimited": [],
                    "informational_only": True,
                    "observed_at": "2026-01-02T00:19:58.100000Z",
                },
                "checks": {
                    "static_budget": True, "host": True,
                    "inventory_recorded": True,
                },
                "pass": True,
                "finished_at": "2026-01-02T00:19:58.200000Z",
            }

            for container in containers:
                generation = container["generation"]
                before_sample = next(
                    row for row in memory_samples
                    if row["sample_id"]
                    == warmup_memory_ids[generation]["before"]
                )
                after_sample = next(
                    row for row in memory_samples
                    if row["sample_id"]
                    == warmup_memory_ids[generation]["after"]
                )
                cache_first = {
                    "entries": 5, "pending": 0,
                    "bytes": 128 * 1024 ** 2,
                    "maxBytes": gate.SOAK_COMPILED_CACHE_MAX_BYTES,
                    "hits": 3, "builds": 5,
                    "activeCompiles": 0, "maxActiveCompiles": 1,
                }
                cache_second = {**cache_first, "hits": 11}
                cleanup_process = next(
                    row for row in process_samples
                    if row["generation"] == generation
                    and row["kind"] == "warmup-cleanup"
                )
                baseline_elapsed = 0 if generation == 1 else (
                    generation - 1
                ) * 6 * 3600 - .8
                cleanup_started_elapsed = baseline_elapsed + .0012
                cleanup_finished_elapsed = baseline_elapsed + .0018

                def warmup_runtime(active, retired):
                    return {
                        "activeUserWorkersCount": active,
                        "retiredUserWorkersCount": retired,
                        "receivedRequestsCount": 20,
                        "handledRequestsCount": 19,
                        "eventWorkerHeapStats": copy.deepcopy(heap_stats),
                        "mainWorkerHeapStats": copy.deepcopy(heap_stats),
                        "compiledCache": copy.deepcopy(cache_second),
                    }

                warmup = {
                    "contract": gate.expected_soak_warmup_contract(),
                    "rounds": [
                        {
                            "round": round_number,
                            "probes": [
                                {
                                    "name": name, "service": service,
                                    "path": path, "status": 200,
                                    "latency_ms": 1.0,
                                }
                                for name, service, path in gate.SOAK_WARMUP_PROBES
                            ],
                            "compiled_cache": copy.deepcopy(cache),
                        }
                        for round_number, cache in (
                            (1, cache_first), (2, cache_second),
                        )
                    ],
                    "cleanup": {
                        "path": gate.SOAK_WARMUP_CLEANUP_PATH,
                        "expected_retired_workers": (
                            gate.SOAK_WARMUP_EXPECTED_RETIRED_WORKERS
                        ),
                        "status": 200,
                        "retired_workers": (
                            gate.SOAK_WARMUP_EXPECTED_RETIRED_WORKERS
                        ),
                        "started_at": iso(
                            workload_start + gate.dt.timedelta(
                                seconds=cleanup_started_elapsed,
                            )
                        ),
                        "finished_at": iso(
                            workload_start + gate.dt.timedelta(
                                seconds=cleanup_finished_elapsed,
                            )
                        ),
                        "started_elapsed_seconds": cleanup_started_elapsed,
                        "finished_elapsed_seconds": cleanup_finished_elapsed,
                        "latency_ms": .6,
                        "runtime_before": warmup_runtime(
                            gate.SOAK_WARMUP_EXPECTED_RETIRED_WORKERS, 0,
                        ),
                        "runtime_after": warmup_runtime(
                            0, gate.SOAK_WARMUP_EXPECTED_RETIRED_WORKERS,
                        ),
                        "processes_after": copy.deepcopy(
                            cleanup_process["processes"],
                        ),
                        "processes_observed_at": cleanup_process["timestamp"],
                        "process_memory_sample_id": (
                            cleanup_process["memory"]["sample_id"]
                        ),
                    },
                    "status": "passed",
                    "pass": True,
                    "compiler_processes": {
                        "count": 0, "processes": [],
                        "observed_at": iso(
                            workload_start + gate.dt.timedelta(
                                seconds=baseline_elapsed + .0019,
                            )
                        ),
                    },
                    "state_volume_usage": {
                        **copy.deepcopy(container["state_volume_usage_final"]),
                        "bytes": 512 * 1024 ** 2,
                        "observed_at": iso(
                            workload_start + gate.dt.timedelta(
                                seconds=baseline_elapsed + .00195,
                            )
                        ),
                    },
                    "checks": {},
                    "finished_at": after_sample["timestamp"],
                    "memory_sample_ids": warmup_memory_ids[generation],
                }
                warmup["checks"] = gate._recompute_raw_warmup_checks(warmup)
                container["warmup"] = warmup
            final_stat_records = [
                {
                    "status": "error",
                    "error": {
                        "type": "error",
                        "cause": {
                            "message": f"Bucket `{environment['s3_bucket']}` does not exist.",
                            "error": {
                                "Code": "NoSuchBucket",
                                "Bucket": environment["s3_bucket"],
                            },
                        },
                    },
                },
                {
                    "status": "error",
                    "error": {
                        "type": "fatal",
                        "message": (
                            "Unable to stat `release-soak/"
                            + environment["s3_bucket"] + "`."
                        ),
                        "cause": {"message": "Object does not exist"},
                    },
                },
            ]
            final_stat_stdout = "\n".join(
                json.dumps(row, separators=(",", ":")) for row in final_stat_records
            ) + "\n"
            final_stat = {
                "returncode": 1,
                "stdout": final_stat_stdout,
                "stderr": "",
                "stdout_sha256": hashlib.sha256(final_stat_stdout.encode()).hexdigest(),
                "stderr_sha256": hashlib.sha256(b"").hexdigest(),
                "output_redacted": False,
                "json_records": copy.deepcopy(final_stat_records),
                "json_parse_errors": [],
                "structured": True,
                "error_codes": ["NoSuchBucket"],
                "classification": {
                    "code": "NoSuchBucket",
                    "basis": "mc-json-bucket-and-fatal",
                    "bucket": environment["s3_bucket"],
                    "target": "release-soak/" + environment["s3_bucket"],
                    "bucket_error_records": [0],
                    "fatal_absence_records": [1],
                    "unrecognized_records": [],
                    "conclusive": True,
                },
                "explicit_no_such_bucket": True,
                "bucket_absent": True,
            }
            target = "release-soak/" + environment["s3_bucket"]

            def minio_evidence(operation, records, observed_at):
                stdout = "".join(
                    json.dumps(row, separators=(",", ":")) + "\n"
                    for row in records
                )
                return {
                    "operation": operation, "target": target,
                    "returncode": 0, "stdout": stdout, "stderr": "",
                    "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
                    "stderr_sha256": hashlib.sha256(b"").hexdigest(),
                    "json_records": copy.deepcopy(records),
                    "json_parse_errors": [], "record_count": len(records),
                    "observed_at": observed_at,
                }

            pre_create_absence_probe = {
                "observed_at": "2026-01-02T00:20:01Z",
                "probe": self.final_absence_probe(
                    environment["s3_bucket"], environment,
                    "2026-01-02T00:20:01Z",
                ),
            }
            create_evidence = minio_evidence(
                "MakeBucket", [{
                    "status": "success", "bucket": target, "region": "",
                }], "2026-01-02T00:20:02Z",
            )
            post_create_stat = minio_evidence(
                "StatBucket", [{
                    "status": "success", "name": environment["s3_bucket"] + "/",
                    "Usage": {"objectsCount": 0},
                }], "2026-01-02T00:20:03Z",
            )
            initial_objects_inventory = minio_evidence(
                "ListObjects", [], "2026-01-02T00:20:04Z",
            )
            initial_multipart_inventory = minio_evidence(
                "ListIncompleteUploads", [], "2026-01-02T00:20:05Z",
            )
            objects_before_cleanup_inventory = minio_evidence(
                "ListObjectsBeforeCleanup", [{
                    "status": "success", "type": "file",
                    "lastModified": "2026-01-03T00:19:59Z",
                    "size": 12, "key": "contract/stream",
                    "etag": "a" * 32,
                    "url": (
                        "http://127.0.0.1:9000/"
                        + environment["s3_bucket"] + "/"
                    ),
                    "versionOrdinal": 1, "storageClass": "STANDARD",
                }], "2026-01-03T00:20:00Z",
            )
            multipart_before_cleanup_inventory = minio_evidence(
                "ListIncompleteUploadsBeforeCleanup", [],
                "2026-01-03T00:20:00.100Z",
            )
            report = {
                "schema_version": 5,
                "status": "passed",
                "scope": (
                    "Mixed HTTP/1.1, HTTP/2, WebSocket, slow I/O/backpressure, "
                    "S3, waitUntil, ONNX, worker churn and blue/green replacement soak."
                ),
                "started_at": "2026-01-02T00:19:57Z",
                "observation_started_at": "2026-01-02T00:20:00Z",
                "finished_at": "2026-01-03T00:21:00Z",
                "updated_at": "2026-01-03T00:21:01Z",
                "workload_started_at": "2026-01-02T00:20:00Z",
                "duration_seconds": 86400,
                "elapsed_seconds": 86401,
                "qualification_requires_seconds": 86400,
                "production_qualification": True,
                "run_id": run_id,
                "image": {
                    "ref": CANDIDATE, "id": CANDIDATE,
                    "repo_digests": [],
                },
                "setup_seconds": 3.0,
                "source_sha256": gate.source_content_hashes(sources),
                "source_unchanged": True,
                "errors": [],
                "finalization": {
                    "state": "completed", "attempts": 1,
                    "started_at": "2026-01-03T00:20:00Z",
                    "finished_at": "2026-01-03T00:21:00.500Z",
                    "result": True,
                },
                "environment": environment,
                "requested_config": {
                    "image": CANDIDATE, "duration_seconds": 86400,
                    "roll_interval_seconds": 21600, "sample_interval_seconds": 30,
                    "process_sample_interval_seconds": 5,
                    "diagnostics_interval": "5s", "drain_delay_seconds": 5.0,
                    "drain_timeout_seconds": 90, "websocket_idle_seconds": 65,
                    "rate_scale": 1.0, "minimum_scenario_successes": 100,
                    "network": environment["network"],
                    "s3_bucket": environment["s3_bucket"],
                    "s3_container": environment["s3_container"],
                    "cpus": "2", "memory": "4g", "memory_swap": "4g",
                    "pids_limit": 256,
                    "output": "reports/release-soak.json", "run_id": None,
                    "keep_containers": False, "overwrite": False,
                    "s3_access_key_sha256": hashlib.sha256(b"edge-parity-test").hexdigest(),
                    "s3_secret_key_sha256": hashlib.sha256(
                        b"edge-parity-local-only-password"
                    ).hexdigest(),
                },
                "config": {
                    "resolved_run_id": run_id,
                    "resolved_s3_bucket": environment["s3_bucket"],
                    "resolved_output": str((root / "reports/release-soak.json").resolve()),
                    "roll_interval_seconds": 21600, "sample_interval_seconds": 30,
                    "process_sample_interval_seconds": 5,
                    "diagnostics_interval": "5s", "drain_delay_seconds": 5.0,
                    "rate_scale": 1.0, "cpus": "2", "memory": "4g",
                    "memory_swap": "4g",
                    "pids_limit": 256,
                    "docker_limits": copy.deepcopy(gate.SOAK_DOCKER_LIMITS),
                    "websocket_idle_seconds": 65, "drain_timeout_seconds": 90,
                    "minimum_scenario_successes": 100, "keep_containers": False,
                    "scenario_intervals_seconds": copy.deepcopy(gate.SOAK_SCENARIO_INTERVALS),
                },
                "scenarios": {
                    name: {
                        **scenario_totals[name],
                        "first_admitted_at": scenario_activity["1"]["scenarios"][name][
                            "first_admitted_at"
                        ],
                        "first_admitted_elapsed_seconds": scenario_activity["1"][
                            "scenarios"
                        ][name]["first_admitted_elapsed_seconds"],
                        "last_admitted_at": scenario_activity["4"]["scenarios"][name][
                            "last_admitted_at"
                        ],
                        "last_admitted_elapsed_seconds": scenario_activity["4"][
                            "scenarios"
                        ][name]["last_admitted_elapsed_seconds"],
                        "last_finished_at": scenario_activity["4"]["scenarios"][name][
                            "last_finished_at"
                        ],
                        "last_finished_elapsed_seconds": scenario_activity["4"][
                            "scenarios"
                        ][name]["last_finished_elapsed_seconds"],
                        "latency_ms": {
                            "count": scenario_totals[name]["attempts"],
                            "sum": 100.0 if name == "websocket" else 0.0,
                            "min": 0.0,
                            "max": 100.0 if name == "websocket" else 0.0,
                            "buckets": {
                                str(value): (
                                    scenario_totals[name]["attempts"]
                                    - (1 if name == "websocket" else 0)
                                    if value == 5 else
                                    1 if name == "websocket" and value == 100 else 0
                                )
                                for value in gate.SOAK_LATENCY_BUCKETS
                            },
                            "overflow": 0,
                        },
                    }
                    for name in gate.SOAK_SCENARIOS
                },
                "scenario_activity": scenario_activity,
                "scenario_continuity": scenario_continuity,
                "rollouts": rollouts,
                "rollout_boundary_analysis": rollout_boundary_analysis,
                "launches": launches,
                "container_removals": removals,
                "state_volume_creations": volume_creations,
                "state_volume_removals": volume_removals,
                "residual_container_inventory": {
                    "label": "go-edge.release-soak=" + run_id,
                    "command_returncode": 0, "command_stderr": "",
                    "containers": [], "count": 0, "zero": True,
                    "observed_at": "2026-01-03T00:20:30Z",
                },
                "residual_state_volume_inventory": {
                    "label": gate.RELEASE_SOAK_RUN_LABEL + "=" + run_id,
                    "command_returncode": 0, "command_stderr": "",
                    "volumes": [],
                    "expected_absence": [{
                        "generation": generation,
                        "volume": gate.state_volume_name(run_id, generation),
                        "returncode": 1, "stdout": "[]\n",
                        "stderr": (
                            "Error response from daemon: get "
                            + gate.state_volume_name(run_id, generation)
                            + ": no such volume\n"
                        ),
                        "not_found": True,
                    } for generation in range(1, 5)],
                    "count": 0, "zero": True,
                    "observed_at": "2026-01-03T00:20:30Z",
                },
                "containers": containers,
                "preflight": preflight,
                "host_admission_samples": host_admission_samples,
                "host_admission_analysis": [],
                "memory_samples": memory_samples,
                "memory_analysis": [],
                "warmup_analysis": [],
                "resource_samples": resource_samples,
                "resource_analysis": gate.recompute_soak_resources(resource_samples),
                "state_volume_analysis": gate.recompute_state_volume_analysis(
                    resource_samples, containers,
                ),
                "worker_retry_analysis": [
                    {
                        "generation": generation,
                        "samples": sum(row["generation"] == generation for row in resource_samples),
                        "final": {"attempted": 1, "recovered": 1, "failed": 0},
                        "monotonic": True,
                        "final_covers_samples": True,
                        "all_recovered": True,
                        "observed": True,
                        "pass": True,
                    }
                    for generation in range(1, 5)
                ],
                "request_replay_analysis": [
                    {
                        "generation": generation,
                        "samples": sum(row["generation"] == generation for row in resource_samples),
                        "final": replay_state(),
                        "monotonic": True,
                        "final_covers_samples": True,
                        "clean": True,
                        "bounded": True,
                        "no_rejections": True,
                        "observed": True,
                        "pass": True,
                    }
                    for generation in range(1, 5)
                ],
                "process_samples": process_samples,
                "zombie_analysis": gate.recompute_zombies(process_samples, 5),
                "throughput": {
                    name: {
                        "attempts_per_second": scenario_totals[name]["attempts"] / 86401,
                        "successes_per_second": scenario_totals[name]["successes"] / 86401,
                        "average_latency_ms": (
                            100.0 / scenario_totals[name]["attempts"]
                            if name == "websocket" else 0
                        ),
                    }
                    for name in gate.SOAK_SCENARIOS
                },
                "acceptance": {name: True for name in gate.SOAK_ACCEPTANCE},
                "storage": {
                    "status": "passed", "bucket": environment["s3_bucket"],
                    "alias": "release-soak", "target": target,
                    "bucket_derivation": "explicit", "created_by_run": True,
                    "pre_create_absence_probe": pre_create_absence_probe,
                    "create": create_evidence,
                    "post_create_stat": post_create_stat,
                    "initial_objects_inventory": initial_objects_inventory,
                    "initial_multipart_inventory": initial_multipart_inventory,
                    "prepared_at": "2026-01-02T00:20:06Z",
                    "bucket_absent": True,
                    "initial_objects": 0, "initial_multipart": 0,
                    "objects_before_cleanup": 1,
                    "multipart_before_cleanup": 0,
                    "objects_before_cleanup_inventory": objects_before_cleanup_inventory,
                    "multipart_before_cleanup_inventory": multipart_before_cleanup_inventory,
                    "cleanup_returncodes": [0, 0, 0],
                    "final_stat": final_stat,
                    "final_absence_probe": {
                        "observed_at": "2026-01-03T00:20:00.600000Z",
                        "probe": self.final_absence_probe(
                            environment["s3_bucket"], environment,
                            "2026-01-03T00:20:00.500000Z",
                        ),
                    },
                },
            }
            report["host_admission_analysis"] = gate.recompute_soak_host_admission(
                report, launches,
            )
            report["memory_analysis"] = gate.recompute_soak_memory(
                report, containers, launches, process_samples,
            )
            report["warmup_analysis"] = gate.recompute_soak_warmups(
                report, containers,
            )
            def validate_report(
                value, inspector=None, residual=None, volume_residual=None,
            ):
                return gate.validate_soak(
                    value, CANDIDATE, core_s3, sources, AFTER, root,
                    support_inspector=inspector or (
                        lambda container, network: copy.deepcopy(support)
                    ),
                    residual_inspector=residual or (lambda run: {
                        "label": "go-edge.release-soak=" + run,
                        "returncode": 0, "stderr": "", "containers": [],
                    }),
                    residual_volume_inspector=volume_residual or (
                        lambda run, volumes: {
                            "label": "go-edge.release-soak=" + run,
                            "returncode": 0, "stderr": "", "volumes": [],
                            "expected_absence": [{
                                "volume": volume, "returncode": 1,
                                "stdout": "[]\n",
                                "stderr": (
                                    "Error response from daemon: get " + volume
                                    + ": no such volume\n"
                                ),
                            } for volume in volumes],
                        }
                    ),
                )

            self.assertGreater(
                report["scenario_activity"]["4"]["scenarios"]["websocket"][
                    "last_finished_elapsed_seconds"
                ],
                report["scenario_activity"]["4"][
                    "active_finished_elapsed_seconds"
                ],
            )
            result = validate_report(report)
            self.assertEqual(len(result["artifacts"]), 12)

            def assert_unknown_field_rejected(label, target, validator):
                with self.subTest(unknown_archive_field=label):
                    target["audit_plaintext_secret"] = "must-fail-closed"
                    try:
                        with self.assertRaisesRegex(gate.GateFailure, "fields differ"):
                            validator()
                    finally:
                        target.pop("audit_plaintext_secret")

            for label, target in (
                ("top-level report", report),
                ("container", report["containers"][0]),
            ):
                assert_unknown_field_rejected(
                    label, target, lambda: validate_report(report),
                )

            for label, target in (
                ("image", report["image"]),
                ("scenario summary", report["scenarios"]["http1"]),
                ("scenario latency", report["scenarios"]["http1"]["latency_ms"]),
                ("generation activity", report["scenario_activity"]["1"]),
                ("rollout", report["rollouts"][0]),
                ("container state", report["containers"][0]["state"]),
                (
                    "container host diagnostics",
                    report["containers"][0]["host_diagnostics"],
                ),
                ("launch network", report["launches"][0]["network"]),
            ):
                assert_unknown_field_rejected(
                    label, target, lambda: gate.validate_soak_archive_fields(report),
                )

            for label, target, field in (
                ("top-level scope", report, "scope"),
                ("top-level setup duration", report, "setup_seconds"),
                ("image reference", report["image"], "ref"),
                ("image repo digests", report["image"], "repo_digests"),
                ("container state status", report["containers"][0]["state"], "Status"),
                (
                    "container host timestamp",
                    report["containers"][0]["host_diagnostics"],
                    "timestamp",
                ),
            ):
                with self.subTest(missing_archive_field=label):
                    removed = target.pop(field)
                    try:
                        with self.assertRaisesRegex(gate.GateFailure, "fields differ"):
                            gate.validate_soak_archive_fields(report)
                    finally:
                        target[field] = removed

            resource_sample = report["resource_samples"][0]
            for required_field in (
                "host_diagnostics_age_seconds", "docker", "runtime",
            ):
                with self.subTest(missing_resource_evidence=required_field):
                    removed = resource_sample.pop(required_field)
                    try:
                        with self.assertRaisesRegex(gate.GateFailure, "fields differ"):
                            gate.validate_soak_resource_sample_fields(
                                resource_sample, "test resource sample",
                            )
                    finally:
                        resource_sample[required_field] = removed
            for label, target in (
                ("resource sample", resource_sample),
                ("resource host", resource_sample["host"]),
                ("resource Docker stats", resource_sample["docker"]),
                ("resource runtime", resource_sample["runtime"]),
                (
                    "resource runtime heap",
                    resource_sample["runtime"]["mainWorkerHeapStats"],
                ),
                ("resource processes", resource_sample["processes"]),
                ("resource state", resource_sample["state"]),
            ):
                assert_unknown_field_rejected(
                    label, target,
                    lambda: gate.validate_soak_resource_sample_fields(
                        resource_sample, "test resource sample",
                    ),
                )

            process_sample = report["process_samples"][0]
            for label, target in (
                ("process sample", process_sample),
                ("process snapshot", process_sample["processes"]),
            ):
                assert_unknown_field_rejected(
                    label, target,
                    lambda: gate.validate_soak_process_sample_fields(
                        process_sample, "test process sample",
                    ),
                )

            final_stat_records = report["storage"]["final_stat"]["json_records"]
            assert_unknown_field_rejected(
                "storage final-stat record", final_stat_records[0],
                lambda: gate.validate_soak_final_stat_record_fields(
                    final_stat_records,
                ),
            )

            final_restart_type_drift = copy.deepcopy(report)
            final_restart_type_drift["containers"][0]["final_contract"][
                "restart_count"
            ] = False
            with self.assertRaisesRegex(gate.GateFailure, "differs at restart_count"):
                validate_report(final_restart_type_drift)
            del final_restart_type_drift

            launch_restart_type_drift = copy.deepcopy(report)
            launch_restart_type_drift["launches"][0]["restart_count"] = False
            launch_restart_type_drift["containers"][0]["launch_evidence"][
                "restart_count"
            ] = False
            launch_restart_type_drift["containers"][0]["final_contract"][
                "restart_count"
            ] = False
            with self.assertRaisesRegex(gate.GateFailure, "launch identity is invalid"):
                validate_report(launch_restart_type_drift)
            del launch_restart_type_drift

            launch_image_boolean_type_drift = copy.deepcopy(report)
            launch_image_boolean_type_drift["launches"][0]["image"][
                "consistent"
            ] = 1
            launch_image_boolean_type_drift["containers"][0]["launch_evidence"][
                "image"
            ]["consistent"] = 1
            launch_image_boolean_type_drift["containers"][0]["final_contract"][
                "image"
            ]["consistent"] = 1
            with self.assertRaisesRegex(gate.GateFailure, "launch image differs"):
                validate_report(launch_image_boolean_type_drift)
            del launch_image_boolean_type_drift
            with self.assertRaisesRegex(gate.GateFailure, "live Docker inventory"):
                validate_report(report, residual=lambda run: {
                    "label": "go-edge.release-soak=" + run,
                    "returncode": 0, "stderr": "", "containers": ["leftover"],
                })
            with self.assertRaisesRegex(gate.GateFailure, "state volumes"):
                validate_report(
                    report,
                    volume_residual=lambda run, volumes: {
                        "label": "go-edge.release-soak=" + run,
                        "returncode": 0, "stderr": "",
                        "volumes": [volumes[0]], "expected_absence": [],
                    },
                )
            forged_log = copy.deepcopy(report)
            first_log = root / forged_log["containers"][0]["log_path"]
            original_log = first_log.read_text()
            try:
                first_log.write_text(original_log + "panic: hidden runtime failure\n")
                forged_log["containers"][0]["log_sha256"] = hashlib.sha256(first_log.read_bytes()).hexdigest()
                with self.assertRaisesRegex(gate.GateFailure, "log-derived evidence"):
                    validate_report(forged_log)
            finally:
                first_log.write_text(original_log)
            del forged_log
            forged_background = copy.deepcopy(report)
            forged_background["containers"][0]["background_completed"] = 2
            with self.assertRaisesRegex(gate.GateFailure, "log-derived evidence"):
                validate_report(forged_background)
            del forged_background
            inspect_path = root / report["containers"][0]["final_contract"][
                "inspect_artifact"
            ]["path"]
            original_inspect = inspect_path.read_text()
            original_inspect_value = json.loads(original_inspect)
            first_runtime_expected = gate.candidate_runtime_expectations(
                root, run_id, 1, environment["s3_bucket"], "5s",
                report["state_volume_creations"][0]["inspect"][
                    "mountpoint_sha256"
                ],
            )

            def validate_final_inspect(inspect_value):
                candidate = copy.deepcopy(report["containers"][0])
                inspect_path.write_text(
                    json.dumps(inspect_value, sort_keys=True) + "\n",
                )
                candidate["final_contract"]["inspect_artifact"]["sha256"] = (
                    hashlib.sha256(inspect_path.read_bytes()).hexdigest()
                )
                return gate.validate_candidate_final_contract(
                    candidate, report["launches"][0], CANDIDATE, run_id,
                    workload_start, first_runtime_expected, root,
                )

            try:
                reordered = copy.deepcopy(original_inspect_value)
                for name in ("CapDrop", "CapAdd", "SecurityOpt"):
                    reordered["HostConfig"][name].reverse()
                validate_final_inspect(reordered)

                raw_mutations = (
                    (
                        "restart count boolean masquerading as integer",
                        lambda value: value.__setitem__("RestartCount", False),
                    ),
                    (
                        "state running integer masquerading as boolean",
                        lambda value: value["State"].__setitem__("Running", 1),
                    ),
                    (
                        "memory drift",
                        lambda value: value["HostConfig"].__setitem__(
                            "Memory", value["HostConfig"]["Memory"] + 1,
                        ),
                    ),
                    (
                        "memory-swap drift",
                        lambda value: value["HostConfig"].__setitem__(
                            "MemorySwap", value["HostConfig"]["MemorySwap"] + 1,
                        ),
                    ),
                    (
                        "init PID drift",
                        lambda value: value["State"].__setitem__(
                            "Pid", value["State"]["Pid"] + 1,
                        ),
                    ),
                    (
                        "missing user",
                        lambda value: value["Config"].pop("User"),
                    ),
                    (
                        "user drift",
                        lambda value: value["Config"].__setitem__("User", ""),
                    ),
                    (
                        "extra config field",
                        lambda value: value["Config"].__setitem__("Env", ["SECRET=x"]),
                    ),
                    (
                        "read-only drift",
                        lambda value: value["HostConfig"].__setitem__(
                            "ReadonlyRootfs", False,
                        ),
                    ),
                    (
                        "init integer masquerading as boolean",
                        lambda value: value["HostConfig"].__setitem__("Init", 1),
                    ),
                    (
                        "read-only integer masquerading as boolean",
                        lambda value: value["HostConfig"].__setitem__(
                            "ReadonlyRootfs", 1,
                        ),
                    ),
                    (
                        "missing cap-drop",
                        lambda value: value["HostConfig"].__setitem__("CapDrop", []),
                    ),
                    (
                        "extra cap-drop",
                        lambda value: value["HostConfig"]["CapDrop"].append("NET_RAW"),
                    ),
                    (
                        "duplicate cap-drop",
                        lambda value: value["HostConfig"]["CapDrop"].append("ALL"),
                    ),
                    (
                        "missing cap-add",
                        lambda value: value["HostConfig"]["CapAdd"].pop(),
                    ),
                    (
                        "extra cap-add",
                        lambda value: value["HostConfig"]["CapAdd"].append("NET_RAW"),
                    ),
                    (
                        "duplicate cap-add",
                        lambda value: value["HostConfig"]["CapAdd"].append("CHOWN"),
                    ),
                    (
                        "privileged drift",
                        lambda value: value["HostConfig"].__setitem__(
                            "Privileged", True,
                        ),
                    ),
                    (
                        "privileged integer masquerading as boolean",
                        lambda value: value["HostConfig"].__setitem__(
                            "Privileged", 0,
                        ),
                    ),
                    (
                        "missing security option",
                        lambda value: value["HostConfig"].__setitem__(
                            "SecurityOpt", [],
                        ),
                    ),
                    (
                        "extra security option",
                        lambda value: value["HostConfig"]["SecurityOpt"].append(
                            "label=disable",
                        ),
                    ),
                    (
                        "missing tmpfs",
                        lambda value: value["HostConfig"]["Tmpfs"].pop("/run"),
                    ),
                    (
                        "extra tmpfs",
                        lambda value: value["HostConfig"]["Tmpfs"].__setitem__(
                            "/var/tmp", "rw,size=1m",
                        ),
                    ),
                    (
                        "tmpfs drift",
                        lambda value: value["HostConfig"]["Tmpfs"].__setitem__(
                            "/tmp", "rw,size=1g",
                        ),
                    ),
                    (
                        "mount rw integer masquerading as boolean",
                        lambda value: value["Mounts"][0].__setitem__("RW", 0),
                    ),
                    (
                        "volume nocopy drift",
                        lambda value: value["HostConfig"]["Mounts"][0].__setitem__(
                            "no_copy", False,
                        ),
                    ),
                    (
                        "volume host source leakage",
                        lambda value: next(
                            row for row in value["Mounts"]
                            if row["type"] == "volume"
                        ).__setitem__("source", "/var/lib/docker/volumes/leak/_data"),
                    ),
                    (
                        "extra host field",
                        lambda value: value["HostConfig"].__setitem__(
                            "PublishAllPorts", False,
                        ),
                    ),
                    (
                        "missing environment proof",
                        lambda value: value.pop("EnvironmentProof"),
                    ),
                    (
                        "extra environment proof field",
                        lambda value: value["EnvironmentProof"].__setitem__(
                            "raw", "forbidden",
                        ),
                    ),
                    (
                        "environment name drift",
                        lambda value: value["EnvironmentProof"]["names"].append(
                            "UNBOUND_EXTRA",
                        ),
                    ),
                    (
                        "environment count drift",
                        lambda value: value["EnvironmentProof"].__setitem__(
                            "entry_count", 999,
                        ),
                    ),
                    (
                        "environment digest drift",
                        lambda value: value["EnvironmentProof"].__setitem__(
                            "canonical_sha256", "0" * 64,
                        ),
                    ),
                    (
                        "missing required environment hash",
                        lambda value: value["EnvironmentProof"][
                            "required_value_sha256"
                        ].pop("EXT_AI_CACHE_DIR"),
                    ),
                    (
                        "extra required environment hash",
                        lambda value: value["EnvironmentProof"][
                            "required_value_sha256"
                        ].__setitem__("EXTRA", "0" * 64),
                    ),
                    (
                        "required environment hash drift",
                        lambda value: value["EnvironmentProof"][
                            "required_value_sha256"
                        ].__setitem__("EXT_AI_CACHE_DIR", "0" * 64),
                    ),
                    (
                        "extra raw field",
                        lambda value: value.__setitem__("Secret", "forbidden"),
                    ),
                )
                for label, mutate in raw_mutations:
                    with self.subTest(raw_inspect=label):
                        inspect_value = copy.deepcopy(original_inspect_value)
                        mutate(inspect_value)
                        with self.assertRaises(gate.GateFailure):
                            validate_final_inspect(inspect_value)
            finally:
                inspect_path.write_text(original_inspect)
            report["elapsed_seconds"] = 86399
            with self.assertRaisesRegex(gate.GateFailure, "less than 24 hours"):
                validate_report(report)
            report["elapsed_seconds"] = 86401
            persistent = copy.deepcopy(report)
            process = {
                "identity": "123:456", "host_pid": 123, "start_time_ticks": 456,
                "ppid": 1, "uid": 65532, "stat": "Z", "comm": "deno",
            }
            persistent_watch_rows = [
                row for row in persistent["process_samples"]
                if row["generation"] == 1 and row["kind"] == "watch"
            ][:3]
            self.assertEqual(len(persistent_watch_rows), 3)
            for row in persistent_watch_rows:
                row["processes"]["zombies"] = 1
                row["processes"]["zombie_processes"] = [process]
            persistent["zombie_analysis"] = gate.recompute_zombies(persistent["process_samples"], 5)
            with self.assertRaisesRegex(gate.GateFailure, "persistent or unresolved zombies"):
                validate_report(persistent)
            del persistent
            malformed = copy.deepcopy(report)
            malformed["process_samples"][0]["processes"]["zombies"] = 1
            malformed["process_samples"][0]["processes"]["zombie_processes"] = [{
                "identity": "123", "host_pid": 123, "start_time_ticks": 456,
                "ppid": 1, "uid": 65532, "stat": "Z", "comm": "deno",
            }]
            with self.assertRaisesRegex(gate.GateFailure, "identity evidence is invalid"):
                validate_report(malformed)
            del malformed
            duplicate_generation = copy.deepcopy(report)
            duplicate_generation["containers"][-1]["generation"] = 1
            duplicate_generation["containers"][-1]["shutdown_memory_sample_id"] = (
                "1-" + duplicate_generation["containers"][-1][
                    "shutdown_memory_sample_id"
                ].split("-", 1)[1]
            )
            with self.assertRaisesRegex(gate.GateFailure, "not unique and contiguous"):
                validate_report(duplicate_generation)
            del duplicate_generation
            forged_resource = copy.deepcopy(report)
            for row in forged_resource["resource_samples"][:100]:
                row["host"]["goroutines"] = 10000
            with self.assertRaisesRegex(gate.GateFailure, "does not match raw samples"):
                validate_report(forged_resource)
            del forged_resource
            duplicate_process_time = copy.deepcopy(report)
            first_process = duplicate_process_time["process_samples"][0]
            for name in (
                "elapsed_seconds", "timestamp",
                "observation_started_elapsed_seconds",
                "observation_finished_elapsed_seconds", "observation_started_at",
                "observation_finished_at",
            ):
                duplicate_process_time["process_samples"][1][name] = first_process[name]
            with self.assertRaisesRegex(gate.GateFailure, "not strictly increasing"):
                validate_report(duplicate_process_time)
            del duplicate_process_time, first_process

            missing_pre_stop = copy.deepcopy(report)
            missing_pre_stop["process_samples"] = [
                row for row in missing_pre_stop["process_samples"]
                if not (row["generation"] == 1 and row["kind"] == "pre-stop")
            ]
            with self.assertRaisesRegex(gate.GateFailure, "no pre-stop process proof"):
                validate_report(missing_pre_stop)
            del missing_pre_stop

            cross_bind = copy.deepcopy(report)
            linked = next(row for row in cross_bind["process_samples"] if row["kind"] == "resource")
            linked["processes"]["rss_bytes"] += 1
            with self.assertRaisesRegex(gate.GateFailure, "not cross-bound"):
                validate_report(cross_bind)
            del cross_bind, linked

            ready_process_peak = copy.deepcopy(report)
            ready_watch = next(
                row for row in ready_process_peak["process_samples"]
                if row["generation"] == 1 and row["kind"] == "watch"
            )
            ready_watch["processes"]["rss_bytes"] = (
                1_232_920_576
            )
            with self.assertRaisesRegex(
                gate.GateFailure, "process high-water exceeded",
            ):
                validate_report(ready_process_peak)
            del ready_process_peak, ready_watch

            for field, value in (("count", 193), ("worker_uid_65532", 65)):
                ready_process_peak = copy.deepcopy(report)
                ready_watch = next(
                    row for row in ready_process_peak["process_samples"]
                    if row["generation"] == 1 and row["kind"] == "watch"
                )
                ready_watch["processes"][field] = value
                with self.assertRaisesRegex(
                    gate.GateFailure, "process high-water exceeded",
                ):
                    validate_report(ready_process_peak)
                del ready_process_peak, ready_watch

            delayed_link = copy.deepcopy(report)
            linked = next(row for row in delayed_link["process_samples"] if row["kind"] == "resource")
            delay = 20
            for field in (
                "elapsed_seconds", "observation_started_elapsed_seconds",
                "observation_finished_elapsed_seconds",
            ):
                linked[field] += delay
            delayed_wall = gate.parse_time(linked["timestamp"], "linked") + gate.dt.timedelta(seconds=delay)
            for field in ("timestamp", "observation_started_at", "observation_finished_at"):
                linked[field] = iso(delayed_wall)
            with self.assertRaisesRegex(gate.GateFailure, "not cross-bound"):
                validate_report(delayed_link)
            del delayed_link, linked

            duplicate_post_stop = copy.deepcopy(report)
            final_post = next(
                row for row in duplicate_post_stop["process_samples"]
                if row["generation"] == 1 and row["kind"] == "post-stop"
            )
            early_post = copy.deepcopy(final_post)
            early_elapsed = 6 * 3600 + .21
            early_post.update(observed(
                workload_start + gate.dt.timedelta(seconds=early_elapsed), early_elapsed
            ))
            duplicate_post_stop["process_samples"].append(early_post)
            with self.assertRaisesRegex(gate.GateFailure, "boot/post-stop process proof"):
                validate_report(duplicate_post_stop)
            del duplicate_post_stop, final_post, early_post

            pre_ready_resource = copy.deepcopy(report)
            first_second_generation = next(
                row for row in pre_ready_resource["resource_samples"] if row["generation"] == 2
            )
            first_second_generation["elapsed_seconds"] = 6 * 3600 - .75
            first_second_generation["timestamp"] = iso(
                workload_start + gate.dt.timedelta(seconds=6 * 3600 - .75)
            )
            with self.assertRaisesRegex(gate.GateFailure, "resource sample is incomplete"):
                validate_report(pre_ready_resource)
            del pre_ready_resource, first_second_generation

            retry_mutations = (
                (
                    "bool retry counter",
                    lambda value: value["resource_samples"][0]["worker_retries"].__setitem__(
                        "attempted", True
                    ),
                    "worker retries is invalid",
                ),
                (
                    "retry counter rollback",
                    lambda value: (
                        value["resource_samples"][0]["worker_retries"].update(
                            attempted=2, recovered=2, failed=0
                        ),
                        value["resource_samples"][1]["worker_retries"].update(
                            attempted=1, recovered=1, failed=0
                        ),
                    ),
                    "retry evidence is incomplete or inconsistent",
                ),
                (
                    "final retry count below last sample",
                    lambda value: next(
                        row for row in reversed(value["resource_samples"])
                        if row["generation"] == 1
                    )["worker_retries"].update(attempted=2, recovered=2, failed=0),
                    "retry evidence is incomplete or inconsistent",
                ),
                (
                    "failed retry",
                    lambda value: value["containers"][0]["worker_retries"].update(
                        attempted=2, recovered=1, failed=1
                    ),
                    "unresolved or failed retry",
                ),
                (
                    "retry analysis missing generation",
                    lambda value: value["worker_retry_analysis"][0].pop("generation"),
                    "retry evidence is incomplete or inconsistent",
                ),
                (
                    "forged retry analysis",
                    lambda value: value["worker_retry_analysis"][0].update(
                        samples=999,
                        final={"attempted": 999, "recovered": 999, "failed": 0},
                    ),
                    "retry evidence is incomplete or inconsistent",
                ),
                (
                    "missing retry acceptance",
                    lambda value: value["acceptance"].pop(
                        "worker_retired_retries_recovered"
                    ),
                    "acceptance set is incomplete",
                ),
            )
            for label, mutate, message in retry_mutations:
                with self.subTest(label=label):
                    invalid = copy.deepcopy(report)
                    mutate(invalid)
                    with self.assertRaisesRegex(gate.GateFailure, message):
                        validate_report(invalid)
                    del invalid

            replay_mutations = (
                (
                    "bool replay counter",
                    lambda value: value["resource_samples"][0]["request_replay"].__setitem__(
                        "reservedBytes", False
                    ),
                    "request replay is invalid",
                ),
                (
                    "replay counter rollback",
                    lambda value: (
                        value["resource_samples"][0]["request_replay"].update(
                            recordedBytesTotal=600000
                        ),
                        value["resource_samples"][1]["request_replay"].update(
                            recordedBytesTotal=500000
                        ),
                    ),
                    "request replay evidence is incomplete or inconsistent",
                ),
                (
                    "final replay resources retained",
                    lambda value: value["containers"][0]["request_replay"].update(
                        reservedBytes=1, activeReplayBodies=1
                    ),
                    "did not finish cleanly",
                ),
                (
                    "replay budget rejection",
                    lambda value: value["containers"][0]["request_replay"].update(
                        aggregateLimitRejects=1
                    ),
                    "did not finish cleanly",
                ),
                (
                    "forged replay analysis",
                    lambda value: value["request_replay_analysis"][0].update(samples=999),
                    "request replay evidence is incomplete or inconsistent",
                ),
                (
                    "missing replay acceptance",
                    lambda value: value["acceptance"].pop("request_replay_resources_clean"),
                    "acceptance set is incomplete",
                ),
            )
            for label, mutate, message in replay_mutations:
                with self.subTest(label=label):
                    invalid = copy.deepcopy(report)
                    mutate(invalid)
                    with self.assertRaisesRegex(gate.GateFailure, message):
                        validate_report(invalid)
                    del invalid

            def create_actual_scenario_gap(value):
                row = value["scenario_activity"]["1"]["scenarios"]["http1"]
                attempts = row["attempts"]
                start = row["first_admitted_elapsed_seconds"]
                finish = row["last_admitted_elapsed_seconds"]
                journal = [start] + [
                    start + 1000 + (finish - start - 1000) * (index - 1) / (attempts - 2)
                    for index in range(1, attempts)
                ]
                row["admission_elapsed_seconds"] = journal
                for attempt, admitted in zip(row["attempt_journal"], journal):
                    attempt["admitted_elapsed_seconds"] = admitted
                    attempt["finished_elapsed_seconds"] = admitted
                row["max_admission_gap_seconds"] = max(
                    after_value - before
                    for before, after_value in zip(journal, journal[1:])
                )

            def set_traffic_cutoff(value, generation, elapsed):
                timestamp = iso(
                    workload_start + gate.dt.timedelta(seconds=elapsed)
                )
                activity = value["scenario_activity"][str(generation)]
                activity["active_finished_at"] = timestamp
                activity["active_finished_elapsed_seconds"] = elapsed
                container = next(
                    row for row in value["containers"]
                    if row["generation"] == generation
                )
                container["traffic_finished_at"] = timestamp
                container["traffic_finished_elapsed_seconds"] = elapsed

            def stale_volume_created_at(value):
                proof = value["state_volume_creations"][0]["inspect"]
                proof["created_at"] = "2025-01-01T00:00:00Z"
                canonical = dict(proof)
                canonical.pop("canonical_sha256", None)
                proof["canonical_sha256"] = hashlib.sha256(json.dumps(
                    canonical, sort_keys=True, ensure_ascii=False,
                    separators=(",", ":"),
                ).encode()).hexdigest()

            def volume_created_before_precheck(value):
                creation = value["state_volume_creations"][1]
                proof = creation["inspect"]
                proof["created_at"] = iso(
                    gate.parse_time(creation["prechecked_at"], "prechecked")
                    - gate.dt.timedelta(seconds=5)
                )
                canonical = dict(proof)
                canonical.pop("canonical_sha256", None)
                proof["canonical_sha256"] = hashlib.sha256(json.dumps(
                    canonical, sort_keys=True, ensure_ascii=False,
                    separators=(",", ":"),
                ).encode()).hexdigest()

            def launch_validated_before_start(value):
                launch = value["launches"][0]
                launch["validated_at"] = iso(
                    gate.parse_time(launch["started_at"], "launch started")
                    - gate.dt.timedelta(seconds=1)
                )
                value["containers"][0]["launch_evidence"] = copy.deepcopy(
                    launch,
                )

            def volume_recorded_after_container_start(value):
                creation = value["state_volume_creations"][1]
                launch = value["launches"][1]
                creation["recorded_at"] = iso(
                    gate.parse_time(launch["started_at"], "launch started")
                    + gate.dt.timedelta(milliseconds=250)
                )

            def drift_attempt_latency(value):
                value["scenario_activity"]["1"]["scenarios"]["http1"][
                    "attempt_journal"
                ][0]["latency_ms"] = 10.0

            def overlap_serial_attempts(value):
                row = value["scenario_activity"]["1"]["scenarios"]["http1"]
                first, second = row["attempt_journal"][:2]
                first["finished_elapsed_seconds"] = 10.0
                first["latency_ms"] = 10000.0
                second["admitted_elapsed_seconds"] = 5.0
                second["finished_elapsed_seconds"] = 11.0
                second["latency_ms"] = 6000.0

            def finish_attempt_after_shutdown(value):
                row = value["scenario_activity"]["1"]["scenarios"]["http1"]
                finished = value["containers"][0][
                    "shutdown_started_elapsed_seconds"
                ] + .01
                attempt = row["attempt_journal"][-1]
                attempt["finished_elapsed_seconds"] = finished
                attempt["latency_ms"] = (
                    finished - attempt["admitted_elapsed_seconds"]
                ) * 1000
                row["last_finished_elapsed_seconds"] = finished
                row["last_finished_at"] = iso(
                    workload_start + gate.dt.timedelta(seconds=finished)
                )

            def shorten_generation_activity(value):
                started = 6 * 3600 + 200
                timestamp = iso(
                    workload_start + gate.dt.timedelta(seconds=started)
                )
                activity = value["scenario_activity"]["2"]
                activity["active_started_at"] = timestamp
                activity["active_started_elapsed_seconds"] = started
                container = value["containers"][1]
                container["traffic_started_at"] = timestamp
                container["traffic_started_elapsed_seconds"] = started

            def ready_after_traffic_switch(value):
                ready = workload_start + gate.dt.timedelta(
                    seconds=6 * 3600 + .1,
                )
                ready_at = iso(ready)
                value["containers"][1]["ready_at"] = ready_at
                value["launches"][1]["validated_at"] = ready_at
                value["containers"][1]["launch_evidence"][
                    "validated_at"
                ] = ready_at
                value["rollouts"][0]["ready_ms"] = 1100.0

            def dense_resource_cadence(value):
                resource = next(
                    row for row in value["resource_samples"]
                    if row["resource_sample_id"] == "1-30"
                )
                resource["elapsed_seconds"] = 10.0
                timestamp = iso(
                    workload_start + gate.dt.timedelta(seconds=10)
                )
                resource["timestamp"] = timestamp
                resource["host"]["timestamp"] = timestamp
                resource["host_diagnostics_age_seconds"] = 0.0
                resource["state_volume_usage"]["observed_at"] = timestamp

                process = next(
                    row for row in value["process_samples"]
                    if row.get("resource_sample_id") == "1-30"
                )
                linked = workload_start + gate.dt.timedelta(seconds=10.1)
                linked_at = iso(linked)
                process.update({
                    "timestamp": linked_at,
                    "elapsed_seconds": 10.1,
                    "observation_started_at": linked_at,
                    "observation_started_elapsed_seconds": 10.1,
                    "observation_finished_at": linked_at,
                    "observation_finished_elapsed_seconds": 10.1,
                })

            def bool_container_generation(value):
                container = value["containers"][0]
                suffix = container["shutdown_memory_sample_id"].split("-", 1)[1]
                container["generation"] = True
                container["shutdown_memory_sample_id"] = "True-" + suffix

            def dense_process_cadence(value):
                watches = [
                    row for row in value["process_samples"]
                    if row["generation"] == 1 and row["kind"] == "watch"
                ]
                row = watches[1]
                timestamp = iso(
                    workload_start + gate.dt.timedelta(seconds=2)
                )
                row.update({
                    "timestamp": timestamp,
                    "elapsed_seconds": 2.0,
                    "observation_started_at": timestamp,
                    "observation_started_elapsed_seconds": 2.0,
                    "observation_finished_at": timestamp,
                    "observation_finished_elapsed_seconds": 2.0,
                })
                row["memory"]["timestamp"] = timestamp
                row["memory"]["elapsed_seconds"] = 2.0
                row["memory"]["host"]["observed_at"] = timestamp
                value["zombie_analysis"] = gate.recompute_zombies(
                    value["process_samples"], 5,
                )

            for label, mutate, message in (
                (
                    "production keep containers enabled",
                    lambda value: value["requested_config"].__setitem__("keep_containers", True),
                    "exact production workload",
                ),
                (
                    "production memory-swap request drift",
                    lambda value: value["requested_config"].__setitem__(
                        "memory_swap", "5g",
                    ),
                    "exact production workload",
                ),
                (
                    "resolved Docker memory-swap drift",
                    lambda value: value["config"]["docker_limits"].__setitem__(
                        "memory_swap_bytes", 5 * 1024 ** 3,
                    ),
                    "resolved config",
                ),
                (
                    "candidate launch evidence drift",
                    lambda value: value["launches"][0]["limits"]["actual"].__setitem__(
                        "pids_limit", 255
                    ),
                    "launch evidence differs",
                ),
                (
                    "candidate launch memory-swap drift",
                    lambda value: value["launches"][0]["limits"]["actual"].__setitem__(
                        "memory_swap_bytes", 5 * 1024 ** 3,
                    ),
                    "launch evidence differs",
                ),
                (
                    "candidate launch generation boolean",
                    lambda value: (
                        value["launches"][0].__setitem__("generation", True),
                        value["containers"][0]["launch_evidence"].__setitem__(
                            "generation", True,
                        ),
                    ),
                    "launch identity is invalid",
                ),
                (
                    "candidate validated before Docker start",
                    launch_validated_before_start,
                    "launch identity is invalid",
                ),
                (
                    "volume creation generation boolean",
                    lambda value: value["state_volume_creations"][0].__setitem__(
                        "generation", True,
                    ),
                    "state volume creation was not proved",
                ),
                (
                    "candidate removal return code",
                    lambda value: (
                        value["container_removals"][0].__setitem__("returncode", 1),
                        value["containers"][0]["removal"].__setitem__("returncode", 1),
                    ),
                    "removal was not proved",
                ),
                (
                    "candidate removal generation boolean",
                    lambda value: (
                        value["container_removals"][0].__setitem__(
                            "generation", True,
                        ),
                        value["containers"][0]["removal"].__setitem__(
                            "generation", True,
                        ),
                    ),
                    "removal was not proved",
                ),
                (
                    "generic container absence",
                    lambda value: (
                        value["container_removals"][0].__setitem__(
                            "post_remove_inspect_stderr", "no such container\n",
                        ),
                        value["containers"][0]["removal"].__setitem__(
                            "post_remove_inspect_stderr", "no such container\n",
                        ),
                    ),
                    "removal was not proved",
                ),
                (
                    "wrong-name container absence",
                    lambda value: (
                        value["container_removals"][0].__setitem__(
                            "post_remove_inspect_stderr",
                            "Error: No such object: other\n",
                        ),
                        value["containers"][0]["removal"].__setitem__(
                            "post_remove_inspect_stderr",
                            "Error: No such object: other\n",
                        ),
                    ),
                    "removal was not proved",
                ),
                (
                    "volume ownership nonce drift",
                    lambda value: value["state_volume_creations"][0]["labels"].update({
                        gate.RELEASE_SOAK_OWNERSHIP_LABEL: "f" * 32,
                    }),
                    "state volume creation was not proved",
                ),
                (
                    "stale state volume creation time",
                    stale_volume_created_at,
                    "state volume creation time is invalid",
                ),
                (
                    "state volume created before exact precheck",
                    volume_created_before_precheck,
                    "state volume creation time is invalid",
                ),
                (
                    "state volume recorded after container start",
                    volume_recorded_after_container_start,
                    "state volume creation",
                ),
                (
                    "volume attachment residue",
                    lambda value: (
                        value["state_volume_removals"][0]["attachment_inventory"].update(
                            stdout="a" * 64 + "\n", container_ids=["a" * 64], empty=False,
                        ),
                        value["containers"][0]["state_volume_removal"][
                            "attachment_inventory"
                        ].update(
                            stdout="a" * 64 + "\n", container_ids=["a" * 64], empty=False,
                        ),
                    ),
                    "state volume removal was not proved",
                ),
                (
                    "volume removal generation boolean",
                    lambda value: (
                        value["state_volume_removals"][0].__setitem__(
                            "generation", True,
                        ),
                        value["containers"][0]["state_volume_removal"].__setitem__(
                            "generation", True,
                        ),
                    ),
                    "state volume removal was not proved",
                ),
                (
                    "volume attachment observed before container absence",
                    lambda value: (
                        value["state_volume_removals"][0][
                            "attachment_inventory"
                        ].__setitem__("observed_at", "2026-01-01T00:00:00Z"),
                        value["containers"][0]["state_volume_removal"][
                            "attachment_inventory"
                        ].__setitem__("observed_at", "2026-01-01T00:00:00Z"),
                    ),
                    "state volume removal was not proved",
                ),
                (
                    "expected volume absence generation boolean",
                    lambda value: value["residual_state_volume_inventory"][
                        "expected_absence"
                    ][0].__setitem__("generation", True),
                    "direct state volume absence is invalid",
                ),
                (
                    "residual state volume",
                    lambda value: value["residual_state_volume_inventory"].update(
                        volumes=[{"name": "leftover"}], count=1, zero=False,
                    ),
                    "left state volumes",
                ),
                (
                    "state volume byte overflow",
                    lambda value: value["resource_samples"][0][
                        "state_volume_usage"
                    ].update(bytes=gate.STATE_VOLUME_MAX_BYTES + 1),
                    "state volume usage",
                ),
                (
                    "state volume filesystem drift",
                    lambda value: value["resource_samples"][0][
                        "state_volume_usage"
                    ].update(filesystem_type="xfs"),
                    "state volume usage",
                ),
                (
                    "state volume capacity drift",
                    lambda value: value["resource_samples"][0][
                        "state_volume_usage"
                    ].update(capacity_bytes=gate.STATE_VOLUME_MAX_BYTES - 1),
                    "state volume usage",
                ),
                (
                    "state volume mount destination drift",
                    lambda value: value["resource_samples"][0][
                        "state_volume_usage"
                    ].update(mount_destination="/tmp"),
                    "state volume usage",
                ),
                (
                    "residual candidate container",
                    lambda value: value["residual_container_inventory"].update(
                        containers=["leftover"], count=1, zero=False
                    ),
                    "left candidate containers",
                ),
                (
                    "scenario generation gap",
                    create_actual_scenario_gap,
                    "was not continuously active",
                ),
                (
                    "attempt latency differs from elapsed interval",
                    drift_attempt_latency,
                    "timing, outcome or latency is invalid",
                ),
                (
                    "scenario attempts overlap despite monotonic timestamps",
                    overlap_serial_attempts,
                    "does not prove serial scenario execution",
                ),
                (
                    "scenario attempt exceeds operation limit",
                    lambda value: value["scenario_activity"]["1"]["scenarios"][
                        "http1"
                    ]["attempt_journal"][-1].update(
                        finished_elapsed_seconds=21636.0,
                        latency_ms=36000.0,
                    ),
                    "timing, outcome or latency is invalid",
                ),
                (
                    "last request finishes after shutdown",
                    finish_attempt_after_shutdown,
                    "completion is not before shutdown",
                ),
                (
                    "generation active duration below floor",
                    shorten_generation_activity,
                    "active duration is too short",
                ),
                (
                    "final traffic cutoff too early",
                    lambda value: set_traffic_cutoff(value, 4, 86400 - 10),
                    "final generation traffic cutoff",
                ),
                (
                    "final traffic cutoff too late",
                    lambda value: set_traffic_cutoff(value, 4, 86400 + 10),
                    "final generation traffic cutoff",
                ),
                (
                    "traffic cutoff after shutdown",
                    lambda value: set_traffic_cutoff(value, 1, 21600 + .16),
                    "traffic cutoff occurred after shutdown",
                ),
                (
                    "non-monotonic scenario admission journal",
                    lambda value: value["scenario_activity"]["1"]["scenarios"]["http1"][
                        "admission_elapsed_seconds"
                    ].__setitem__(1, 1000),
                    "admission journal is invalid",
                ),
                (
                    "candidate final contract after shutdown",
                    lambda value: value["containers"][0]["final_contract"].__setitem__(
                        "observed_elapsed_seconds",
                        value["containers"][0]["shutdown_started_elapsed_seconds"] + 1,
                    ),
                    "timing or status is invalid",
                ),
                (
                    "ambiguous signed final absence probe",
                    lambda value: value["storage"]["final_absence_probe"][
                        "probe"
                    ]["classification"
                    ].__setitem__(
                        "conclusive", False,
                    ),
                    "classification does not match raw XML",
                ),
                (
                    "bool finalization attempts",
                    lambda value: value["finalization"].__setitem__("attempts", True),
                    "did not complete exactly once",
                ),
                (
                    "rollout traffic boundary drift",
                    lambda value: value["rollouts"][0].__setitem__(
                        "traffic_switch_elapsed_seconds", 21601
                    ),
                    "rollout boundary analysis",
                ),
                (
                    "rollout starts outside six-hour node tolerance",
                    lambda value: value["rollouts"][0].__setitem__(
                        "started_at",
                        iso(
                            workload_start
                            + gate.dt.timedelta(hours=6, seconds=-6)
                        ),
                    ),
                    "configured interval",
                ),
                (
                    "missing rollout readiness metric",
                    lambda value: value["rollouts"][0].pop("ready_ms"),
                    "fields differ",
                ),
                (
                    "missing container drain metric",
                    lambda value: value["containers"][0].pop("drain_ms"),
                    "fields differ",
                ),
                (
                    "new generation ready after traffic switch",
                    ready_after_traffic_switch,
                    "rollout timestamps",
                ),
                (
                    "rollout readiness exceeds upper bound",
                    lambda value: value["rollouts"][0].__setitem__(
                        "ready_ms", 121000.0,
                    ),
                    "readiness or stop metrics",
                ),
                (
                    "container stop exceeds upper bound",
                    lambda value: (
                        value["containers"][0].__setitem__("stop_ms", 46000.0),
                        value["rollouts"][0].__setitem__("old_stop_ms", 46000.0),
                    ),
                    "drain or stop duration",
                ),
                (
                    "resource cadence is too dense",
                    dense_resource_cadence,
                    "resource sampling cadence is too dense",
                ),
                (
                    "process cadence is too dense",
                    dense_process_cadence,
                    "persistent or unresolved zombies",
                ),
                (
                    "bool generation",
                    bool_container_generation,
                    "generations or names",
                ),
                (
                    "bool scenario count",
                    lambda value: value["scenarios"]["http1"].__setitem__("failures", False),
                    "volume or reliability",
                ),
                (
                    "infinite throughput",
                    lambda value: value["throughput"]["http1"].__setitem__("attempts_per_second", float("inf")),
                    "non-finite",
                ),
                (
                    "string duration",
                    lambda value: value.__setitem__("duration_seconds", "86400"),
                    "requested less than 24 hours",
                ),
                (
                    "forged finite throughput",
                    lambda value: value["throughput"]["http1"].__setitem__("attempts_per_second", 999999),
                    "does not match raw counters",
                ),
                (
                    "missing observation bound",
                    lambda value: value["process_samples"][0].pop("observation_started_at"),
                    "timestamp is missing",
                ),
                (
                    "bool container pid",
                    lambda value: value["containers"][0]["state"].__setitem__("Pid", False),
                    "lifecycle evidence",
                ),
                (
                    "unbound docker start",
                    lambda value: value["containers"][0]["state"].__setitem__("StartedAt", "2026-01-01T00:00:00Z"),
                    "lifecycle evidence",
                ),
                (
                    "evidence after report finish",
                    lambda value: value["containers"][0].__setitem__("evidence_collected_at", "2030-01-01T00:00:00Z"),
                    "lifecycle evidence",
                ),
                (
                    "ready after prior generation stop",
                    lambda value: value["containers"][1].__setitem__("ready_at", "2026-01-02T07:20:00Z"),
                    "rollout timestamps",
                ),
                (
                    "rollout finishes after report",
                    lambda value: value["rollouts"][0].__setitem__("finished_at", "2030-01-01T00:00:00Z"),
                    "rollout timestamps",
                ),
                (
                    "fractional host counter",
                    lambda value: value["resource_samples"][0]["host"].__setitem__("goroutines", 10.5),
                    "host counters",
                ),
                (
                    "stale host diagnostics",
                    lambda value: value["resource_samples"][0].__setitem__(
                        "host_diagnostics_age_seconds",
                        gate.SOAK_HOST_DIAGNOSTICS_FRESHNESS_LIMIT_SECONDS + 1,
                    ),
                    "host diagnostics age",
                ),
                (
                    "wrong Docker container identity",
                    lambda value: value["resource_samples"][0]["docker"].__setitem__(
                        "Name", "other-container",
                    ),
                    "resource sample is incomplete",
                ),
                (
                    "negative runtime counter",
                    lambda value: value["resource_samples"][0]["runtime"].__setitem__(
                        "retiredUserWorkersCount", -1,
                    ),
                    "runtime metric",
                ),
                (
                    "active worker high water",
                    lambda value: value["resource_samples"][0]["runtime"].__setitem__(
                        "activeUserWorkersCount",
                        gate.SOAK_ACTIVE_USER_WORKER_HIGH_WATER_LIMIT + 1,
                    ),
                    "runtime worker/request counts",
                ),
                (
                    "bool resource pid",
                    lambda value: value["resource_samples"][0]["state"].__setitem__("pid", False),
                    "resource sample is incomplete",
                ),
            ):
                with self.subTest(label=label):
                    invalid = copy.deepcopy(report)
                    mutate(invalid)
                    with self.assertRaisesRegex(gate.GateFailure, message):
                        validate_report(invalid)
                    del invalid

            with self.assertRaisesRegex(gate.GateFailure, "must be an object"):
                validate_report([])


if __name__ == "__main__":
    unittest.main()

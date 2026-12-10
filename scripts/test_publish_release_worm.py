import base64
import copy
import contextlib
import datetime as dt
import hashlib
import io
import json
import os
import signal
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts import finalize_production_release as finalizer
from scripts import publish_release_worm as worm
from scripts import release_consumer_test_helpers as consumer_fixture


RUN_ID = "20261010T120000Z-abcdef123456"
CANDIDATE = "sha256:" + "a" * 64
PAIR = "b" * 64
SUMS = "c" * 64
MANIFEST = "d" * 64
OFFLINE = "e" * 64
BUILDX_INSPECT = "4" * 64
OBJECT = "f" * 64
ATTEMPT = "9" * 64
INTENT = "8" * 64
PUBLISHER_SOURCE = "7" * 64
AWS_CLI = "6" * 64
AWS_CA = "5" * 64
ACCOUNT = "288761729453"
PRINCIPAL_PREFIX = f"arn:aws:sts::{ACCOUNT}:assumed-role/codeck_service_role/"
PRINCIPAL = PRINCIPAL_PREFIX + "i-example"
BUCKET = "go-edge-worm-fixture-288761729453"
KEY = f"releases/{RUN_ID}/release-offline.pax.tar"
VERSION = "fixture-version-123"


def sha(data):
    return hashlib.sha256(data).hexdigest()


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
        "status": "passed", "started_at": "2026-10-10T12:00:02Z",
        "observed_at": "2026-10-10T12:00:03Z",
        "finished_at": "2026-10-10T12:00:04Z", "run_id": run_id,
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
            "raw": version_stdout, "raw_sha256": sha(version_stdout.encode()),
            "version_stdout": version_stdout, "version_stderr": "",
            "version_stdout_sha256": sha(version_stdout.encode()),
            "version_stderr_sha256": sha(b""),
            "executable": copy.deepcopy(executable),
            "executable_size_bytes": 123456,
        },
        "stdout": stdout, "stderr": "",
        "stdout_sha256": sha(stdout.encode()), "stderr_sha256": sha(b""),
        "parsed": finalizer.parse_buildx_inspect_output(stdout),
    }


def buildx_state(root, run_id):
    path = finalizer.buildx_config_path(root, run_id)
    entries = {
        ".lock": {
            "kind": "regular", "uid": os.geteuid(), "gid": os.getegid(),
            "mode": "0600", "device": 1, "inode": 3,
            "size_bytes": 0, "sha256": sha(b""),
        },
        "activity": {
            "kind": "directory", "uid": os.geteuid(), "gid": os.getegid(),
            "mode": "0700", "device": 1, "inode": 4,
        },
        "activity/default": {
            "kind": "regular", "uid": os.geteuid(), "gid": os.getegid(),
            "mode": "0600", "device": 1, "inode": 5,
            "size_bytes": len(b"builder"), "sha256": sha(b"builder"),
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
        "sha256": sha(finalizer.canonical({}).encode()),
    }
    populated = {
        "schema": finalizer.BUILDX_INVENTORY_SCHEMA,
        "entry_count": len(entries), "total_file_bytes": len(b"builder"),
        "entries": entries,
        "sha256": sha(finalizer.canonical(entries).encode()),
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
        "run_state_sha256": sha(finalizer.canonical(state).encode()),
        "directory": copy.deepcopy(state["directory"]),
        "inventory": copy.deepcopy(state["final_inventory"]),
    }


def row(argv, value=None, *, code=0, stderr="", timed_out=False):
    stdout = "" if value is None else json.dumps(value, separators=(",", ":")) + "\n"
    stdout_bytes, stderr_bytes = stdout.encode(), stderr.encode()
    return {
        "argv": list(argv), "started_at_ns": 1, "finished_at_ns": 2,
        "exit_code": None if timed_out else code, "timed_out": timed_out,
        "stdout": worm.stream_record(stdout_bytes),
        "stderr": worm.stream_record(stderr_bytes),
        "combined_nul_sha256": sha(stdout_bytes + b"\0" + stderr_bytes),
    }


def identity():
    return {
        "run_id": RUN_ID, "candidate_image_id": CANDIDATE,
        "release_pair_sha256": PAIR, "sha256sums_sha256": SUMS,
        "archive_manifest_sha256": MANIFEST,
        "offline_smoke_sha256": OFFLINE,
        "buildx_inspect_sha256": BUILDX_INSPECT,
        "publish_attempt_id": ATTEMPT,
        "publish_intent_sha256": INTENT,
        "publisher_source_sha256": PUBLISHER_SOURCE,
        "aws_cli_sha256": AWS_CLI, "aws_ca_sha256": AWS_CA,
        "principal_arn": PRINCIPAL,
        "release_policy": {
            "aws_region": "us-east-1", "aws_profile": "default",
            "account_id": ACCOUNT, "principal_prefix": PRINCIPAL_PREFIX,
        },
    }


def receipt():
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    retained = now + dt.timedelta(days=366)
    release_identity = identity()
    release_identity.pop("release_policy")
    value = {
        "schema": worm.SCHEMA, "status": "passed", **release_identity,
        "aws_region": "us-east-1", "aws_profile": "default",
        "account_id": ACCOUNT, "principal_arn": PRINCIPAL,
        "storage_uri": f"s3://{BUCKET}/{KEY}", "bucket": BUCKET,
        "key": KEY, "version_id": VERSION, "object_sha256": OBJECT,
        "object_size_bytes": 10240,
        "metadata": worm.expected_metadata(identity()),
        "retention_days": 366, "cleanup_max_seconds": 1800,
        "audit_retention_days": 365,
        "retention_mode": "COMPLIANCE",
        "retention_until": worm.utc(retained), "recorded_at": worm.utc(now),
    }
    return value


def local_release_fixture(root, *, mutate_pair=False):
    release = root / "release"
    manifests = release / "manifests"
    manifests.mkdir(parents=True)
    source_hashes = worm.running_source_hashes()
    project_root = Path(worm.__file__).resolve().parents[1]
    source_hashes["scripts/verify.sh"] = sha(
        (project_root / "scripts" / "verify.sh").read_bytes()
    )
    source_inventory = {
        ".": {"kind": "directory", "mode": project_root.stat().st_mode & 0o7777},
    }
    for name, value in source_hashes.items():
        parent = Path(name).parent
        while parent != Path("."):
            directory = project_root / parent
            source_inventory.setdefault(parent.as_posix(), {
                "kind": "directory", "mode": directory.stat().st_mode & 0o7777,
            })
            parent = parent.parent
        path = project_root / name
        source_inventory[name] = {
            "kind": "regular", "mode": path.stat().st_mode & 0o7777,
            "sha256": value,
        }
    source_snapshot = worm.source_snapshot_digest(source_inventory)
    outputs = {
        "run_journal": "reports/production-release.json",
        "check_result": "reports/production-release-check.json",
    }
    state = buildx_state(project_root, RUN_ID)
    executable = buildx_plugin_identity()
    host_runtime = consumer_fixture.portable_host_runtime(
        project_root, source_hashes, executable,
    )
    buildx_value = buildx_inspect_record(RUN_ID, state["path"], executable)
    buildx_raw = json.dumps(buildx_value, sort_keys=True).encode() + b"\n"
    buildx_path = release / "evidence" / "reports" / "buildx-inspect.json"
    buildx_path.parent.mkdir(parents=True)
    buildx_path.write_bytes(buildx_raw)
    buildx_artifact = {
        "stage": "setup", "path": "reports/buildx-inspect.json",
        "sha256": sha(buildx_raw), "size_bytes": len(buildx_raw),
        "mtime": "2026-10-10T12:00:04Z", "mtime_ns": 1,
    }
    run = {
        "schema": finalizer.RELEASE_SCHEMA,
        "status": "passed", "admission": "approved", "mode": "run",
        "run_id": RUN_ID,
        "started_at": "2026-10-10T12:00:00Z",
        "finished_at": "2026-10-11T12:00:00Z",
        "source_snapshot_sha256": source_snapshot,
        "source_sha256": source_hashes,
        "source_inventory": source_inventory,
        "candidate": {"go_image_id": CANDIDATE},
        "related_outputs": outputs,
        "aws_profile": "default",
        "expected_aws_identity": {
            "region": "us-east-1", "account_id": ACCOUNT,
            "principal_prefix": PRINCIPAL_PREFIX, "principal_regex": None,
        },
        "commands": [consumer_fixture.core_command(
            project_root, state, source_snapshot, source_hashes, host_runtime,
            started_at="2026-10-10T12:00:01Z",
            finished_at="2026-10-11T11:59:59Z",
        )],
        "inputs": {}, "artifacts": {"core": [buildx_artifact]},
        "validations": [], "errors": [],
        "admission_scope": {}, "preconditions": {},
        "known_scope_limits": [], "reproduction_commands": [],
        "host_runtime": host_runtime,
    }
    run_raw = json.dumps(run, sort_keys=True).encode() + b"\n"
    run_path = manifests / "production-release-run.json"
    run_path.write_bytes(run_raw)
    run_hash = sha(run_raw)
    check = copy.deepcopy(run)
    check.update({
        "mode": "check",
        "started_at": "2026-10-11T12:01:00Z",
        "finished_at": "2026-10-11T12:02:00Z",
        "commands": [],
        "run_manifest_sha256": run_hash,
        "run_manifest_path": outputs["run_journal"],
        "buildx_state_verification": buildx_check(
            state, "2026-10-11T12:01:30Z",
        ),
    })
    check_raw = json.dumps(check, sort_keys=True).encode() + b"\n"
    check_path = manifests / "production-release-check.json"
    check_path.write_bytes(check_raw)
    check_hash = sha(check_raw)
    pair = {
        "schema": "go-edge-production-release-pair-v1",
        "run_id": RUN_ID,
        "run_started_at": run["started_at"],
        "run_finished_at": run["finished_at"],
        "check_started_at": check["started_at"],
        "check_finished_at": check["finished_at"],
        "run_manifest_path": outputs["run_journal"],
        "check_manifest_path": outputs["check_result"],
        "run_manifest_sha256": run_hash,
        "check_manifest_sha256": check_hash,
        "source_snapshot_sha256": source_snapshot,
        "candidate_image_id": CANDIDATE,
    }
    pair["pair_sha256"] = sha(json.dumps(
        pair, sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode())
    if mutate_pair:
        pair["run_started_at"] = "2026-10-10T12:00:01Z"
    manifest = {
        "schema": worm.ARCHIVE_SCHEMA, "run_id": RUN_ID,
        "candidate_image_id": CANDIDATE,
        "source_snapshot_sha256": source_snapshot,
        "run_manifest_sha256": run_hash,
        "check_manifest_sha256": check_hash,
        "release_pair": pair,
        "evidence": [{
            "source_path": "reports/buildx-inspect.json",
            "archive_path": "evidence/reports/buildx-inspect.json",
            "sha256": sha(buildx_raw), "size_bytes": len(buildx_raw),
        }],
    }
    manifest_raw = json.dumps(manifest, sort_keys=True).encode() + b"\n"
    manifest_path = release / "archive-manifest.json"
    manifest_path.write_bytes(manifest_raw)
    rows = {
        "archive-manifest.json": sha(manifest_raw),
        "manifests/production-release-check.json": check_hash,
        "manifests/production-release-run.json": run_hash,
        "evidence/reports/buildx-inspect.json": sha(buildx_raw),
    }
    checksum_raw = "".join(
        f"{digest}  {name}\n" for name, digest in sorted(rows.items())
    ).encode()
    (release / "SHA256SUMS").write_bytes(checksum_raw)
    offline = root / "offline.json"
    offline.write_text(json.dumps({
        "inputs": {
            "expected_sha256sums_sha256": sha(checksum_raw),
            "expected_docker_host": "unix:///tmp/fixture.sock",
        },
        "release": {
            "run_id": RUN_ID, "candidate_image_id": CANDIDATE,
            "archive_manifest_sha256": sha(manifest_raw),
            "check_manifest_sha256": check_hash,
            "buildx_state_verification_sha256": sha(
                worm.offline_release_smoke.canonical(
                    check["buildx_state_verification"]
                )
            ),
            "buildx_inspect_sha256": sha(buildx_raw),
        },
    }))
    return release, offline, pair


def rewrite_check_and_rebind(release, offline, mutate):
    check_path = release / "manifests" / "production-release-check.json"
    check = json.loads(check_path.read_text())
    mutate(check)
    check_raw = json.dumps(check, sort_keys=True).encode() + b"\n"
    check_path.write_bytes(check_raw)
    check_hash = sha(check_raw)

    manifest_path = release / "archive-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    pair = manifest["release_pair"]
    pair["check_manifest_sha256"] = check_hash
    pair_without_hash = dict(pair)
    pair_without_hash.pop("pair_sha256", None)
    pair["pair_sha256"] = sha(json.dumps(
        pair_without_hash, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode())
    manifest["check_manifest_sha256"] = check_hash
    manifest_raw = json.dumps(manifest, sort_keys=True).encode() + b"\n"
    manifest_path.write_bytes(manifest_raw)

    rows = {
        "archive-manifest.json": sha(manifest_raw),
        "manifests/production-release-check.json": check_hash,
        "manifests/production-release-run.json": sha(
            (release / "manifests" / "production-release-run.json").read_bytes()
        ),
        "evidence/reports/buildx-inspect.json": sha(
            (release / "evidence" / "reports" / "buildx-inspect.json").read_bytes()
        ),
    }
    checksum_raw = "".join(
        f"{digest}  {name}\n" for name, digest in sorted(rows.items())
    ).encode()
    (release / "SHA256SUMS").write_bytes(checksum_raw)
    offline_value = json.loads(offline.read_text())
    offline_value["inputs"]["expected_sha256sums_sha256"] = sha(checksum_raw)
    offline_value["release"]["archive_manifest_sha256"] = sha(manifest_raw)
    offline_value["release"]["check_manifest_sha256"] = check_hash
    offline_value["release"]["buildx_state_verification_sha256"] = sha(
        worm.offline_release_smoke.canonical(
            check.get("buildx_state_verification")
        )
    )
    offline.write_text(json.dumps(offline_value))


def rewrite_run_check_and_rebind(release, offline, mutate):
    run_path = release / "manifests" / "production-release-run.json"
    check_path = release / "manifests" / "production-release-check.json"
    manifest_path = release / "archive-manifest.json"
    run = json.loads(run_path.read_text())
    check = json.loads(check_path.read_text())
    mutate(run, check)
    run_raw = json.dumps(run, sort_keys=True).encode() + b"\n"
    run_path.write_bytes(run_raw)
    check["run_manifest_sha256"] = sha(run_raw)
    check_raw = json.dumps(check, sort_keys=True).encode() + b"\n"
    check_path.write_bytes(check_raw)
    manifest = json.loads(manifest_path.read_text())
    pair = manifest["release_pair"]
    pair["run_manifest_sha256"] = sha(run_raw)
    pair["check_manifest_sha256"] = sha(check_raw)
    pair_without_hash = dict(pair)
    pair_without_hash.pop("pair_sha256", None)
    pair["pair_sha256"] = sha(json.dumps(
        pair_without_hash, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode())
    manifest["run_manifest_sha256"] = sha(run_raw)
    manifest["check_manifest_sha256"] = sha(check_raw)
    manifest_raw = json.dumps(manifest, sort_keys=True).encode() + b"\n"
    manifest_path.write_bytes(manifest_raw)
    rows = []
    for path in sorted(release.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            rows.append((sha(path.read_bytes()), path.relative_to(release).as_posix()))
    checksum_raw = "".join(
        f"{value}  {name}\n" for value, name in rows
    ).encode()
    (release / "SHA256SUMS").write_bytes(checksum_raw)
    offline_value = json.loads(offline.read_text())
    offline_value["inputs"]["expected_sha256sums_sha256"] = sha(checksum_raw)
    offline_value["release"]["sha256sums_sha256"] = sha(checksum_raw)
    offline_value["release"]["archive_manifest_sha256"] = sha(manifest_raw)
    offline_value["release"]["check_manifest_sha256"] = sha(check_raw)
    offline.write_text(json.dumps(offline_value))


def rewrite_buildx_inspect_and_rebind(
    release, offline, mutate=None, *, remove=False,
):
    buildx_path = release / "evidence" / "reports" / "buildx-inspect.json"
    run_path = release / "manifests" / "production-release-run.json"
    check_path = release / "manifests" / "production-release-check.json"
    manifest_path = release / "archive-manifest.json"
    run = json.loads(run_path.read_text())
    manifest = json.loads(manifest_path.read_text())
    if remove:
        buildx_path.unlink()
        run["artifacts"]["core"] = [
            row for row in run["artifacts"]["core"]
            if row.get("path") != "reports/buildx-inspect.json"
        ]
        manifest["evidence"] = [
            row for row in manifest["evidence"]
            if row.get("source_path") != "reports/buildx-inspect.json"
        ]
        buildx_hash = "0" * 64
    else:
        value = json.loads(buildx_path.read_text())
        mutate(value)
        raw = json.dumps(value, sort_keys=True).encode() + b"\n"
        buildx_path.write_bytes(raw)
        buildx_hash = sha(raw)
        artifact = next(
            row for row in run["artifacts"]["core"]
            if row.get("path") == "reports/buildx-inspect.json"
        )
        artifact.update({"sha256": buildx_hash, "size_bytes": len(raw)})
        archived = next(
            row for row in manifest["evidence"]
            if row.get("source_path") == "reports/buildx-inspect.json"
        )
        archived.update({"sha256": buildx_hash, "size_bytes": len(raw)})
    run_raw = json.dumps(run, sort_keys=True).encode() + b"\n"
    run_path.write_bytes(run_raw)
    check = json.loads(check_path.read_text())
    check["run_manifest_sha256"] = sha(run_raw)
    check["artifacts"] = copy.deepcopy(run["artifacts"])
    check_raw = json.dumps(check, sort_keys=True).encode() + b"\n"
    check_path.write_bytes(check_raw)
    pair = manifest["release_pair"]
    pair["run_manifest_sha256"] = sha(run_raw)
    pair["check_manifest_sha256"] = sha(check_raw)
    pair_without_hash = dict(pair)
    pair_without_hash.pop("pair_sha256", None)
    pair["pair_sha256"] = sha(json.dumps(
        pair_without_hash, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode())
    manifest["run_manifest_sha256"] = sha(run_raw)
    manifest["check_manifest_sha256"] = sha(check_raw)
    manifest_raw = json.dumps(manifest, sort_keys=True).encode() + b"\n"
    manifest_path.write_bytes(manifest_raw)
    rows = []
    for path in sorted(release.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            rows.append((
                sha(path.read_bytes()), path.relative_to(release).as_posix(),
            ))
    checksum_raw = "".join(
        f"{digest}  {name}\n" for digest, name in rows
    ).encode()
    (release / "SHA256SUMS").write_bytes(checksum_raw)
    offline_value = json.loads(offline.read_text())
    offline_value["inputs"]["expected_sha256sums_sha256"] = sha(checksum_raw)
    offline_value["release"]["archive_manifest_sha256"] = sha(manifest_raw)
    offline_value["release"]["check_manifest_sha256"] = sha(check_raw)
    offline_value["release"]["buildx_inspect_sha256"] = buildx_hash
    offline.write_text(json.dumps(offline_value))


def bundle_builder(payload=b"fixture-bundle"):
    record = {
        "sha256": sha(payload), "size_bytes": len(payload),
        "sha256sums_sha256": SUMS, "offline_smoke_sha256": OFFLINE,
    }
    outputs = []

    def build(_release, _offline, output=None):
        outputs.append(None if output is None else Path(output))
        if output is not None:
            Path(output).write_bytes(payload)
            Path(output).chmod(0o444)
        return dict(record)

    return record, outputs, build


class FakeAWS:
    def __init__(
        self, expected_receipt=None, mode="pass", principal=PRINCIPAL,
        *, remote_committed=False,
    ):
        self.receipt = expected_receipt or receipt()
        self.mode = mode
        self.principal = principal
        self.calls = []
        self.pass_fds = []
        self.bucket_exists = mode not in {"create", "create-fail"}
        self.put_seen = False
        self.remote_committed = remote_committed

    @staticmethod
    def operation(argv):
        return argv[2]

    def __call__(self, argv, _timeout, *, pass_fds=()):
        argv = list(argv)
        self.calls.append(argv)
        self.pass_fds.append(tuple(pass_fds))
        operation = self.operation(argv)
        if operation == "get-caller-identity":
            account = "000000000000" if self.mode == "account" else ACCOUNT
            return row(argv, {
                "Account": account, "Arn": self.principal, "UserId": "fixture",
            })
        if operation == "get-bucket-versioning":
            return row(argv, {"Status": "Enabled"})
        if operation == "head-bucket":
            if not self.bucket_exists:
                return row(
                    argv, code=254,
                    stderr=("\nAn error occurred (404) when calling the "
                            "HeadBucket operation: Not Found\n"),
                )
            bucket = argv[argv.index("--bucket") + 1]
            region = argv[argv.index("--region") + 1]
            if self.mode == "head-region":
                region = "eu-west-1"
            return row(argv, {
                "AccessPointAlias": False,
                "BucketArn": f"arn:aws:s3:::{bucket}",
                "BucketRegion": region,
            })
        if operation == "get-bucket-location":
            return row(argv, {
                "LocationConstraint": "eu-west-1" if self.mode == "region" else None,
            })
        if operation == "get-object-lock-configuration":
            return row(argv, {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}})
        if operation == "get-bucket-ownership-controls":
            return row(argv, {"OwnershipControls": {
                "Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}],
            }})
        if operation == "create-bucket":
            self.bucket_exists = True
            if self.mode == "create-fail":
                return row(argv, code=1, stderr="simulated ambiguous create failure")
            return row(argv, {"Location": f"/{BUCKET}"})
        if operation == "delete-bucket":
            self.bucket_exists = False
            return row(argv)
        if operation == "put-object":
            self.put_seen = True
            metadata = json.loads(argv[argv.index("--metadata") + 1])
            self.receipt["metadata"] = metadata
            for metadata_name, receipt_name in (
                ("publish-attempt-id", "publish_attempt_id"),
                ("publish-intent-sha256", "publish_intent_sha256"),
                ("publisher-source-sha256", "publisher_source_sha256"),
                ("aws-cli-sha256", "aws_cli_sha256"),
                ("aws-ca-sha256", "aws_ca_sha256"),
                ("uploader-principal-arn", "principal_arn"),
            ):
                self.receipt[receipt_name] = metadata[metadata_name]
            self.receipt["retention_until"] = argv[
                argv.index("--object-lock-retain-until-date") + 1
            ]
            if self.mode == "upload-lost":
                self.remote_committed = True
                return row(argv, stderr="simulated lost response", timed_out=True)
            if self.mode in {"upload-412", "resume-412"}:
                if self.mode == "resume-412":
                    self.remote_committed = True
                return row(
                    argv, code=254,
                    stderr=("An error occurred (PreconditionFailed) when calling "
                            "the PutObject operation: At least one precondition failed\n"),
                )
            self.remote_committed = True
            return row(argv, {
                "VersionId": VERSION,
                "ChecksumSHA256": base64.b64encode(
                    bytes.fromhex(self.receipt["object_sha256"])
                ).decode(),
            })
        if operation == "list-object-versions":
            if self.mode == "preexisting-version":
                return row(argv, {
                    "IsTruncated": False,
                    "Versions": [{
                        "Key": self.receipt["key"],
                        "VersionId": "preexisting-version",
                    }],
                    "DeleteMarkers": [],
                })
            if self.mode == "preexisting-delete-marker":
                return row(argv, {
                    "IsTruncated": False,
                    "Versions": [],
                    "DeleteMarkers": [{
                        "Key": self.receipt["key"],
                        "VersionId": "preexisting-delete-marker",
                    }],
                })
            if self.mode == "hidden-exact":
                return row(argv, {
                    "IsTruncated": False,
                    "Versions": [
                        {"Key": self.receipt["key"],
                         "VersionId": "newer-unrelated-version"},
                        {"Key": self.receipt["key"],
                         "VersionId": self.receipt["version_id"]},
                    ],
                    "DeleteMarkers": [{
                        "Key": self.receipt["key"],
                        "VersionId": "current-delete-marker",
                    }],
                })
            if self.mode in {"head-transient", "nonce-conflict"}:
                return row(argv, {
                    "IsTruncated": False,
                    "Versions": [
                        {"Key": self.receipt["key"],
                         "VersionId": self.receipt["version_id"]},
                        {"Key": self.receipt["key"],
                         "VersionId": "unobserved-version"},
                    ],
                    "DeleteMarkers": [],
                })
            if self.mode == "prefix-neighbor":
                versions = [{
                    "Key": self.receipt["key"] + ".neighbor",
                    "VersionId": "neighbor-version",
                }]
                if self.remote_committed:
                    versions.append({
                        "Key": self.receipt["key"],
                        "VersionId": self.receipt["version_id"],
                    })
                return row(argv, {
                    "IsTruncated": False,
                    "Versions": versions,
                    "DeleteMarkers": [{
                        "Key": self.receipt["key"] + "/neighbor",
                        "VersionId": "neighbor-delete-marker",
                    }],
                })
            if self.remote_committed and self.mode == "post-competing-version":
                return row(argv, {
                    "IsTruncated": False,
                    "Versions": [
                        {"Key": self.receipt["key"],
                         "VersionId": self.receipt["version_id"]},
                        {"Key": self.receipt["key"],
                         "VersionId": "competing-version"},
                    ],
                    "DeleteMarkers": [],
                })
            if self.remote_committed and self.mode == "post-delete-marker":
                return row(argv, {
                    "IsTruncated": False,
                    "Versions": [{
                        "Key": self.receipt["key"],
                        "VersionId": self.receipt["version_id"],
                    }],
                    "DeleteMarkers": [{
                        "Key": self.receipt["key"],
                        "VersionId": "racing-delete-marker",
                    }],
                })
            if not self.remote_committed:
                return row(argv, {"IsTruncated": False})
            return row(argv, {
                "IsTruncated": False,
                "Versions": [{
                    "Key": self.receipt["key"],
                    "VersionId": self.receipt["version_id"],
                }],
                "DeleteMarkers": [],
            })
        if operation == "head-object":
            checksum = base64.b64encode(
                bytes.fromhex(self.receipt["object_sha256"])
            ).decode()
            if self.mode == "checksum":
                checksum = base64.b64encode(b"wrong").decode()
            size = True if self.mode == "bool-size" else self.receipt["object_size_bytes"]
            metadata = dict(self.receipt["metadata"])
            requested_version = (
                argv[argv.index("--version-id") + 1]
                if "--version-id" in argv else self.receipt["version_id"]
            )
            if (self.mode == "head-transient"
                    and requested_version == "unobserved-version"):
                return row(
                    argv, code=254,
                    stderr=("An error occurred (SlowDown) when calling the "
                            "HeadObject operation: retry later\n"),
                )
            if self.mode == "hidden-exact" and requested_version != VERSION:
                metadata["publish-attempt-id"] = "0" * 64
            if (self.mode == "nonce-conflict"
                    and requested_version == "unobserved-version"):
                metadata["publish-intent-sha256"] = "1" * 64
            if self.mode == "metadata":
                metadata["run-id"] = "20261010T120000Z-000000000000"
            return row(argv, {
                "VersionId": requested_version,
                "ContentLength": size, "ChecksumSHA256": checksum,
                "ChecksumType": "FULL_OBJECT",
                "Metadata": metadata,
                "ObjectLockMode": "COMPLIANCE",
                "ObjectLockRetainUntilDate": self.receipt["retention_until"],
            })
        if operation == "get-object-retention":
            return row(argv, {"Retention": {
                "Mode": "COMPLIANCE",
                "RetainUntilDate": self.receipt["retention_until"],
            }})
        raise AssertionError(f"unexpected AWS command: {argv}")


class PublishReleaseWormTests(unittest.TestCase):
    def test_local_release_identity_recomputes_release_pair(self):
        with tempfile.TemporaryDirectory() as directory:
            release, offline, pair = local_release_fixture(Path(directory))
            with mock.patch.object(
                worm.offline_release_smoke, "validate_report_file",
                return_value=json.loads(offline.read_text()),
            ) as validator:
                value, _raw = worm.local_release_identity(release, offline)
            self.assertEqual(value["release_pair_sha256"], pair["pair_sha256"])
            self.assertEqual(value["release_policy"]["account_id"], ACCOUNT)
            self.assertEqual(
                value["buildx_inspect_sha256"],
                sha((
                    release / "evidence" / "reports" / "buildx-inspect.json"
                ).read_bytes()),
            )
            self.assertTrue(validator.call_args.kwargs["require_read_only"])

        with tempfile.TemporaryDirectory() as directory:
            release, offline, _pair = local_release_fixture(
                Path(directory), mutate_pair=True,
            )
            with mock.patch.object(
                worm.offline_release_smoke, "validate_report_file",
                return_value=json.loads(offline.read_text()),
            ), self.assertRaisesRegex(worm.WormError, "release pair differs"):
                worm.local_release_identity(release, offline)

        with tempfile.TemporaryDirectory() as directory:
            release, offline, _pair = local_release_fixture(Path(directory))
            different = json.loads(offline.read_text())
            different["inputs"]["expected_docker_host"] = "unix:///tmp/swapped.sock"
            with mock.patch.object(
                worm.offline_release_smoke, "validate_report_file",
                return_value=different,
            ), self.assertRaisesRegex(worm.WormError, "changed across strict validation"):
                worm.local_release_identity(release, offline)

    def test_local_release_identity_rejects_rebound_invalid_buildx_check(self):
        mutations = {
            "missing": lambda value: value.pop("buildx_state_verification"),
            "tampered": lambda value: value["buildx_state_verification"].__setitem__(
                "run_state_sha256", "0" * 64,
            ),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                release, offline, _pair = local_release_fixture(Path(directory))
                rewrite_check_and_rebind(release, offline, mutate)
                with mock.patch.object(
                    worm.offline_release_smoke, "validate_report_file",
                    return_value=json.loads(offline.read_text()),
                ), self.assertRaisesRegex(
                    worm.WormError,
                    "check manifest fields differ|Buildx state verification differs",
                ):
                    worm.local_release_identity(release, offline)

    def test_local_identity_rejects_rebound_buildx_inspect_delete_or_tamper(self):
        cases = (
            ("deleted", True, None, "cannot open archived Buildx inspection"),
            (
                "tampered", False,
                lambda value: value["plugin"].update({
                    "version_stderr": "forged\n",
                    "version_stderr_sha256": sha(b"forged\n"),
                }),
                "plugin differs from the host runtime",
            ),
        )
        for label, remove, mutate, message in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                release, offline, _pair = local_release_fixture(Path(directory))
                rewrite_buildx_inspect_and_rebind(
                    release, offline, mutate, remove=remove,
                )
                with mock.patch.object(
                    worm.offline_release_smoke, "validate_report_file",
                    return_value=json.loads(offline.read_text()),
                ), self.assertRaisesRegex(worm.WormError, message):
                    worm.local_release_identity(release, offline)

    def test_local_identity_rejects_rebound_inner_contract_attacks(self):
        def tamper_environment(run, _check):
            record = run["commands"][0]["environment"]
            record["effective"]["PATH"] = "/attacker/bin"
            record["effective_sha256"] = worm.offline_release_smoke.release_host_runtime.digest_json(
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
        for label, mutate, message in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                release, offline, _pair = local_release_fixture(Path(directory))
                rewrite_run_check_and_rebind(release, offline, mutate)
                with mock.patch.object(
                    worm.offline_release_smoke, "validate_report_file",
                    return_value=json.loads(offline.read_text()),
                ), self.assertRaisesRegex(worm.WormError, message):
                    worm.local_release_identity(release, offline)

    def test_cli_reports_deferred_signal_as_interrupted(self):
        output = io.StringIO()
        errors = io.StringIO()

        def fake_publish(*_args, phase_changed=None, **_kwargs):
            self.assertIsNotNone(phase_changed)
            phase_changed("commit")
            os.kill(os.getpid(), signal.SIGTERM)
            phase_changed("committed")
            return receipt()

        argv = [
            "--release-root", "/tmp/release",
            "--offline-smoke-report", "/tmp/offline.json",
            "--bundle-output", "/tmp/bundle.tar",
            "--receipt-output", "/tmp/receipt.json",
            "--bucket", BUCKET, "--key", KEY,
            "--region", "us-east-1", "--profile", "default",
            "--retention-days", "30", "--cleanup-max-seconds", "60",
            "--audit-retention-days", "29", "--expected-account-id", ACCOUNT,
            "--expected-principal-prefix", PRINCIPAL_PREFIX,
        ]
        with mock.patch.object(worm, "publish", side_effect=fake_publish), \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            self.assertEqual(worm.main(argv), 1)
        self.assertEqual(output.getvalue(), "")
        result = json.loads(errors.getvalue())
        self.assertEqual(result["status"], "interrupted")
        self.assertEqual(result["deferred_signals"], ["SIGTERM"])
        self.assertEqual(result["version_id"], VERSION)

    def test_post_put_signals_persist_receipt_then_require_clean_resume(self):
        signals = [signal.SIGINT, signal.SIGTERM]
        for name in ("SIGHUP", "SIGQUIT"):
            signum = getattr(signal, name, None)
            if signum is not None:
                signals.append(signum)

        for signum in signals:
            with self.subTest(signal=signal.Signals(signum).name), \
                 tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "release").mkdir()
                (root / "offline.json").write_text("{}\n")
                bundle_path = root / "bundle.tar"
                receipt_path = root / "receipt.json"
                bundle_record, _outputs, build = bundle_builder()
                expected = receipt()
                expected["object_sha256"] = bundle_record["sha256"]
                expected["object_size_bytes"] = bundle_record["size_bytes"]

                class SignalAfterPut(FakeAWS):
                    signal_sent = False

                    def __call__(self, argv, timeout, *, pass_fds=()):
                        result = super().__call__(
                            argv, timeout, pass_fds=pass_fds,
                        )
                        if (not self.signal_sent
                                and self.operation(argv) == "put-object"):
                            self.signal_sent = True
                            os.kill(os.getpid(), signum)
                        return result

                uploader = SignalAfterPut(expected)
                original_publish = worm.publish

                def publish_with(executor):
                    def selected(*args, **kwargs):
                        kwargs["execute"] = executor
                        return original_publish(*args, **kwargs)
                    return selected

                argv = [
                    "--release-root", str(root / "release"),
                    "--offline-smoke-report", str(root / "offline.json"),
                    "--bundle-output", str(bundle_path),
                    "--receipt-output", str(receipt_path),
                    "--bucket", BUCKET, "--key", KEY,
                    "--region", "us-east-1", "--profile", "default",
                    "--retention-days", "366",
                    "--cleanup-max-seconds", "1800",
                    "--audit-retention-days", "365",
                    "--expected-account-id", ACCOUNT,
                    "--expected-principal-prefix", PRINCIPAL_PREFIX,
                ]
                first_output = io.StringIO()
                first_errors = io.StringIO()
                with mock.patch.object(
                    worm, "publish", side_effect=publish_with(uploader),
                ), mock.patch.object(
                    worm, "local_release_identity",
                    return_value=(identity(), b"offline"),
                ), mock.patch.object(
                    worm.release_worm_bundle, "build_bundle",
                    side_effect=build,
                ), contextlib.redirect_stdout(first_output), \
                     contextlib.redirect_stderr(first_errors):
                    self.assertEqual(worm.main(argv), 1)
                self.assertTrue(uploader.signal_sent)
                self.assertTrue(uploader.put_seen)
                self.assertEqual(first_output.getvalue(), "")
                interrupted = json.loads(first_errors.getvalue())
                self.assertEqual(interrupted["status"], "interrupted")
                self.assertEqual(
                    interrupted["deferred_signals"],
                    [signal.Signals(signum).name],
                )
                persisted = json.loads(receipt_path.read_text())
                self.assertEqual(persisted["version_id"], VERSION)
                persisted_bytes = receipt_path.read_bytes()

                verifier = FakeAWS(persisted, remote_committed=True)
                resumed_output = io.StringIO()
                resumed_errors = io.StringIO()
                with mock.patch.object(
                    worm, "publish", side_effect=publish_with(verifier),
                ), mock.patch.object(
                    worm, "local_release_identity",
                    return_value=(identity(), b"offline"),
                ), mock.patch.object(
                    worm.release_worm_bundle, "build_bundle",
                    side_effect=build,
                ), contextlib.redirect_stdout(resumed_output), \
                     contextlib.redirect_stderr(resumed_errors):
                    self.assertEqual(worm.main([*argv, "--resume"]), 0)
                self.assertEqual(resumed_errors.getvalue(), "")
                resumed = json.loads(resumed_output.getvalue())
                self.assertEqual(resumed["status"], "passed")
                self.assertEqual(resumed["deferred_signals"], [])
                self.assertFalse(verifier.put_seen)
                self.assertEqual(receipt_path.read_bytes(), persisted_bytes)

    def test_resume_reconcile_signal_aborts_before_first_put(self):
        signals = [signal.SIGINT, signal.SIGTERM]
        for name in ("SIGHUP", "SIGQUIT"):
            signum = getattr(signal, name, None)
            if signum is not None:
                signals.append(signum)

        for signum in signals:
            with self.subTest(signal=signal.Signals(signum).name), \
                 tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "release").mkdir()
                (root / "offline.json").write_text("{}\n")
                bundle_path = root / "bundle.tar"
                receipt_path = root / "receipt.json"
                bundle_record, _outputs, build = bundle_builder()
                expected = receipt()
                expected["object_sha256"] = bundle_record["sha256"]
                expected["object_size_bytes"] = bundle_record["size_bytes"]

                class SignalDuringReconcile(FakeAWS):
                    signal_sent = False

                    def __call__(self, argv, timeout, *, pass_fds=()):
                        if (not self.signal_sent
                                and self.operation(argv)
                                == "list-object-versions"):
                            self.signal_sent = True
                            os.kill(os.getpid(), signum)
                        return super().__call__(
                            argv, timeout, pass_fds=pass_fds,
                        )

                fake = SignalDuringReconcile(expected)
                original_publish = worm.publish

                def publish_with_fake(*args, **kwargs):
                    kwargs["execute"] = fake
                    return original_publish(*args, **kwargs)

                argv = [
                    "--release-root", str(root / "release"),
                    "--offline-smoke-report", str(root / "offline.json"),
                    "--bundle-output", str(bundle_path),
                    "--receipt-output", str(receipt_path),
                    "--bucket", BUCKET, "--key", KEY,
                    "--region", "us-east-1", "--profile", "default",
                    "--retention-days", "366",
                    "--cleanup-max-seconds", "1800",
                    "--audit-retention-days", "365",
                    "--expected-account-id", ACCOUNT,
                    "--expected-principal-prefix", PRINCIPAL_PREFIX,
                    "--resume",
                ]
                output = io.StringIO()
                errors = io.StringIO()
                with mock.patch.object(
                    worm, "publish", side_effect=publish_with_fake,
                ), mock.patch.object(
                    worm, "local_release_identity",
                    return_value=(identity(), b"offline"),
                ), mock.patch.object(
                    worm.release_worm_bundle, "build_bundle",
                    side_effect=build,
                ), contextlib.redirect_stdout(output), \
                     contextlib.redirect_stderr(errors):
                    self.assertEqual(worm.main(argv), 1)
                self.assertTrue(fake.signal_sent)
                self.assertFalse(fake.put_seen)
                self.assertFalse(receipt_path.exists())
                self.assertIn(
                    signal.Signals(signum).name, errors.getvalue(),
                )

    def test_aws_environment_removes_endpoint_and_ca_overrides(self):
        with mock.patch.dict(os.environ, {
            "AWS_ENDPOINT_URL": "http://127.0.0.1:9000",
            "AWS_ENDPOINT_URL_S3": "http://127.0.0.1:9001",
            "AWS_CA_BUNDLE": "/tmp/untrusted.pem",
            "AWS_PROFILE": "default",
            "LD_PRELOAD": "/tmp/evil.so",
            "LD_LIBRARY_PATH": "/tmp/evil-libs",
            "PYTHONPATH": "/tmp/evil-python",
            "REQUESTS_CA_BUNDLE": "/tmp/evil-ca.pem",
            "HTTPS_PROXY": "http://127.0.0.1:8080",
        }, clear=True):
            environment = worm.aws_cli_environment()
        self.assertNotIn("AWS_ENDPOINT_URL", environment)
        self.assertNotIn("AWS_ENDPOINT_URL_S3", environment)
        self.assertEqual(
            environment["AWS_CA_BUNDLE"],
            str(worm.trusted_aws_runtime()[1].path),
        )
        self.assertEqual(environment["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"], "true")
        self.assertEqual(environment["AWS_CLI_AUTO_PROMPT"], "off")
        self.assertNotIn("AWS_PROFILE", environment)
        self.assertEqual(environment["AWS_CONFIG_FILE"], os.devnull)
        self.assertEqual(environment["AWS_SHARED_CREDENTIALS_FILE"], os.devnull)
        for name in (
            "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH",
            "REQUESTS_CA_BUNDLE", "HTTPS_PROXY",
        ):
            self.assertNotIn(name, environment)

    def test_real_timeout_kills_and_reaps_complete_process_group(self):
        code = (
            "import signal,subprocess,sys,time;"
            "signal.signal(signal.SIGTERM,signal.SIG_IGN);"
            "subprocess.Popen([sys.executable,'-c',"
            "'import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(60)']);"
            "time.sleep(60)"
        )
        result = worm.run_command([sys.executable, "-c", code], 0.05)
        self.assertTrue(result["timed_out"])
        self.assertIsNone(result["exit_code"])
        self.assertTrue(result["process_cleanup"]["term_sent"])
        self.assertTrue(result["process_cleanup"]["kill_sent"])
        self.assertTrue(result["process_cleanup"]["child_reaped"])
        self.assertTrue(result["process_cleanup"]["process_group_absent"])

    def test_successful_parent_with_lingering_descendant_is_killed_and_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            child_pid = Path(directory) / "child.pid"
            child = (
                "import signal,time;"
                "signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(60)"
            )
            parent = (
                "import subprocess,sys;"
                f"p=subprocess.Popen([sys.executable,'-c',{child!r}],"
                "stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);"
                f"open({str(child_pid)!r},'w').write(str(p.pid))"
            )
            with self.assertRaisesRegex(worm.WormError, "descendants remained"):
                worm.run_command([sys.executable, "-c", parent], 5)
            pid = int(child_pid.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_real_signal_interrupt_kills_and_reaps_process_group(self):
        with tempfile.TemporaryDirectory() as directory:
            process_pid = Path(directory) / "process.pid"
            code = (
                "import os,signal,time;"
                f"open({str(process_pid)!r},'w').write(str(os.getpid()));"
                f"os.kill({os.getpid()},signal.SIGALRM);"
                "time.sleep(60)"
            )
            previous = signal.signal(
                signal.SIGALRM,
                lambda _signum, _frame: (_ for _ in ()).throw(
                    worm.WormInterrupted("test signal")
                ),
            )
            try:
                with self.assertRaisesRegex(worm.WormInterrupted, "test signal"):
                    worm.run_command([sys.executable, "-c", code], 30)
            finally:
                signal.signal(signal.SIGALRM, previous)
            pid = int(process_pid.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    @unittest.skipUnless(hasattr(signal, "SIGHUP"), "SIGHUP unavailable")
    def test_cli_sighup_interrupt_kills_child_instead_of_orphaning_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            child_pid = root / "child.pid"
            committed = root / "committed"
            code = (
                "import os,time;"
                f"open({str(child_pid)!r},'w').write(str(os.getpid()));"
                "time.sleep(2);"
                f"open({str(committed)!r},'w').write('committed')"
            )
            sender = None

            def fake_publish(*_args, **_kwargs):
                nonlocal sender

                def send_hup():
                    deadline = time.monotonic() + 2
                    while not child_pid.exists() and time.monotonic() < deadline:
                        time.sleep(0.005)
                    os.kill(os.getpid(), signal.SIGHUP)

                sender = threading.Thread(target=send_hup)
                sender.start()
                worm.run_command([sys.executable, "-c", code], 30)
                raise AssertionError("SIGHUP did not interrupt publication")

            argv = [
                "--release-root", "/tmp/release",
                "--offline-smoke-report", "/tmp/offline",
                "--bundle-output", "/tmp/bundle.tar",
                "--receipt-output", "/tmp/receipt.json",
                "--bucket", BUCKET, "--key", KEY,
                "--region", "us-east-1", "--profile", "default",
                "--retention-days", "30", "--cleanup-max-seconds", "60",
                "--audit-retention-days", "29",
                "--expected-account-id", ACCOUNT,
                "--expected-principal-prefix", PRINCIPAL_PREFIX,
            ]
            errors = io.StringIO()
            with mock.patch.object(worm, "publish", side_effect=fake_publish), \
                 contextlib.redirect_stderr(errors):
                self.assertEqual(worm.main(argv), 1)
            if sender is not None:
                sender.join(timeout=2)
            self.assertIn("SIGHUP", errors.getvalue())
            self.assertFalse(committed.exists())
            pid = int(child_pid.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_online_receipt_verification_binds_identity_object_and_retention(self):
        value = receipt()
        fake = FakeAWS(value)
        evidence = worm.verify_receipt_online(
            value, expected_account_id=ACCOUNT,
            expected_principal_prefix=PRINCIPAL_PREFIX, execute=fake,
        )
        self.assertEqual(
            set(evidence),
            {"identity", "bucket_ownership", "bucket_location",
             "bucket_versioning", "bucket_ownership_controls",
             "bucket_object_lock", "object_head", "object_retention"},
        )
        self.assertEqual([FakeAWS.operation(call) for call in fake.calls], [
            "get-caller-identity", "head-bucket", "get-bucket-location",
            "get-bucket-versioning", "get-bucket-ownership-controls",
            "get-object-lock-configuration", "head-object", "get-object-retention",
        ])
        head = fake.calls[6]
        self.assertIn("--checksum-mode", head)
        self.assertIn("--version-id", head)
        self.assertEqual(head[head.index("--version-id") + 1], VERSION)
        self.assertEqual(
            head[head.index("--expected-bucket-owner") + 1], ACCOUNT,
        )

    def test_online_mutations_fail_closed(self):
        for mode, pattern in (
            ("account", "account differs"),
            ("head-region", "HeadBucket identity differs"),
            ("region", "region differs"),
            ("checksum", "HEAD differs"),
            ("metadata", "HEAD differs"),
            ("bool-size", "HEAD differs"),
        ):
            with self.subTest(mode=mode):
                with self.assertRaisesRegex(worm.WormError, pattern):
                    worm.verify_receipt_online(
                        receipt(), expected_account_id=ACCOUNT,
                        expected_principal_prefix=PRINCIPAL_PREFIX,
                        execute=FakeAWS(mode=mode),
                    )

    def test_shape_rejects_local_uri_boolean_size_and_stale_retention(self):
        cases = []
        local = receipt()
        local["storage_uri"] = "file:///tmp/forged"
        cases.append(local)
        boolean = receipt()
        boolean["object_size_bytes"] = True
        cases.append(boolean)
        stale = receipt()
        stale["retention_until"] = "2020-01-02T00:00:00Z"
        stale["recorded_at"] = "2020-01-01T00:00:00Z"
        cases.append(stale)
        metadata = receipt()
        metadata["metadata"]["run-id"] = "20261010T120000Z-000000000000"
        cases.append(metadata)
        bucket = receipt()
        bucket["bucket"] = "bad..bucket"
        bucket["storage_uri"] = f"s3://{bucket['bucket']}/{bucket['key']}"
        cases.append(bucket)
        for value in cases:
            with self.subTest(value=value):
                with self.assertRaises(worm.WormError):
                    worm.validate_receipt_shape(value)

    def test_output_overlap_and_archived_aws_policy_mismatch_fail_before_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release = root / "release"
            release.mkdir()
            offline = root / "offline.json"
            offline.write_text("{}")
            with self.assertRaisesRegex(worm.WormError, "outside the finalized release"):
                worm.publish(
                    release, offline, release / "bundle.tar", root / "receipt.json",
                    bucket=BUCKET, key=KEY, region="us-east-1", profile="default",
                    retention_days=366, cleanup_max_seconds=1800,
                    audit_retention_days=365, expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX,
                )

            bad_identity = identity()
            bad_identity["release_policy"] = dict(bad_identity["release_policy"])
            bad_identity["release_policy"]["aws_region"] = "eu-west-1"
            with mock.patch.object(
                worm, "local_release_identity", return_value=(bad_identity, b"offline"),
            ), mock.patch.object(worm.release_worm_bundle, "build_bundle") as build:
                with self.assertRaisesRegex(worm.WormError, "archived release policy"):
                    worm.publish(
                        release, offline, root / "bundle.tar", root / "receipt.json",
                        bucket=BUCKET, key=KEY, region="us-east-1", profile="default",
                        retention_days=366, cleanup_max_seconds=1800,
                        audit_retention_days=365, expected_account_id=ACCOUNT,
                        expected_principal_prefix=PRINCIPAL_PREFIX,
                    )
                build.assert_not_called()

            with self.assertRaisesRegex(worm.WormError, "ancestors"):
                worm.validate_output_paths(
                    release, offline, root / "artifact",
                    root / "artifact" / "receipt.json",
                )

    def test_bundle_parent_swap_cannot_retarget_remote_upload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nominal = root / "nominal"
            nominal.mkdir(mode=0o700)
            saved = root / "nominal-saved"
            attacker = root / "attacker"
            attacker.mkdir(mode=0o700)
            fake = FakeAWS(receipt())
            payload = b"attacker-selected-path"

            def build(_release, _offline, output=None):
                nominal.rename(saved)
                nominal.symlink_to(attacker, target_is_directory=True)
                Path(output).write_bytes(payload)
                Path(output).chmod(0o444)
                return {
                    "sha256": sha(payload), "size_bytes": len(payload),
                    "sha256sums_sha256": SUMS,
                    "offline_smoke_sha256": OFFLINE,
                }

            with mock.patch.object(
                worm, "local_release_identity", return_value=(identity(), b"offline"),
            ), mock.patch.object(
                worm.release_worm_bundle, "build_bundle", side_effect=build,
            ), self.assertRaisesRegex(worm.WormError, "bundle output parent changed"):
                worm.publish(
                    root / "release", root / "offline.json",
                    nominal / "bundle.tar", root / "receipt.json",
                    bucket=BUCKET, key=KEY, region="us-east-1",
                    profile="default", retention_days=366,
                    cleanup_max_seconds=1800, audit_retention_days=365,
                    expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX, execute=fake,
                )
            self.assertEqual(fake.calls, [])
            self.assertTrue((attacker / "bundle.tar").is_file())
            self.assertFalse((saved / "bundle.tar").exists())

    def test_receipt_parent_swap_uses_bound_directory_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nominal = root / "nominal"
            nominal.mkdir(mode=0o700)
            saved = root / "nominal-saved"
            attacker = root / "attacker"
            attacker.mkdir(mode=0o700)
            target = worm.prepare_output_parent(nominal / "receipt.json", "receipt")
            real_open = os.open
            swapped = False

            def swapping_open(path, flags, mode=0o777, *, dir_fd=None):
                nonlocal swapped
                if not swapped and dir_fd == target.parent_descriptor:
                    swapped = True
                    nominal.rename(saved)
                    nominal.symlink_to(attacker, target_is_directory=True)
                return real_open(path, flags, mode, dir_fd=dir_fd)

            try:
                with mock.patch.object(os, "open", side_effect=swapping_open), \
                     self.assertRaisesRegex(worm.WormError, "retained residue"):
                    worm.write_receipt_bound(target, receipt())
            finally:
                target.close()
            self.assertTrue(swapped)
            self.assertFalse((attacker / "receipt.json").exists())
            self.assertEqual(json.loads((saved / "receipt.json").read_text()), receipt())

    def test_receipt_failure_cleanup_never_unlinks_replacement_inode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = worm.prepare_output_parent(root / "receipt.json", "receipt")
            alias = root / "builder-receipt.json"
            replacement = b"unrelated replacement"
            real_fsync = os.fsync
            swapped = False

            def failing_fsync(descriptor):
                nonlocal swapped
                if descriptor == target.parent_descriptor and not swapped:
                    swapped = True
                    (root / "receipt.json").rename(alias)
                    (root / "receipt.json").write_bytes(replacement)
                    raise OSError("injected parent fsync failure")
                return real_fsync(descriptor)

            try:
                with mock.patch.object(os, "fsync", side_effect=failing_fsync), \
                     mock.patch.object(os, "unlink", side_effect=AssertionError(
                         "published paths must never be unlinked"
                     )) as unlink, \
                     self.assertRaisesRegex(worm.WormError, "retained residue"):
                    worm.write_receipt_bound(target, receipt())
            finally:
                target.close()
            unlink.assert_not_called()
            self.assertTrue(swapped)
            self.assertEqual((root / "receipt.json").read_bytes(), replacement)
            self.assertEqual(json.loads(alias.read_text()), receipt())

    def test_shared_json_writer_rejects_corrupt_write_before_atomic_link(self):
        cases = (
            ("receipt", "receipt.json", receipt(), True),
            ("intent", "receipt.json.intent.json", {"schema": "intent"}, False),
            (
                "bucket create intent", "receipt.json.bucket-create.json",
                {"schema": "bucket-create-intent"}, False,
            ),
        )
        for label, filename, value, validate_receipt in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = root / filename
                target = worm.prepare_output_parent(path, label)
                real_write = os.write

                def corrupting_write(descriptor, data):
                    corrupted = b"[" + data[1:] if data.startswith(b"{") else data
                    return real_write(descriptor, corrupted)

                try:
                    with mock.patch.object(os, "write", side_effect=corrupting_write), \
                         self.assertRaisesRegex(
                             worm.WormError, "bytes differ before publication",
                         ):
                        if validate_receipt:
                            worm.write_receipt_bound(target, value)
                        else:
                            worm.write_json_bound(target, value)
                finally:
                    target.close()
                self.assertFalse(path.exists())
                self.assertEqual(list(root.iterdir()), [])

    def test_shared_json_writer_rejects_post_link_readback_race(self):
        cases = (
            ("receipt", "receipt.json", receipt(), True),
            ("intent", "receipt.json.intent.json", {"schema": "intent"}, False),
            (
                "bucket create intent", "receipt.json.bucket-create.json",
                {"schema": "bucket-create-intent"}, False,
            ),
        )
        for label, filename, value, validate_receipt in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = root / filename
                target = worm.prepare_output_parent(path, label)
                real_open_existing = target.open_existing
                tampered = False

                def tamper_then_open():
                    nonlocal tampered
                    if not tampered:
                        tampered = True
                        path.chmod(0o644)
                        descriptor = os.open(
                            path, os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
                        )
                        try:
                            self.assertEqual(os.write(descriptor, b"["), 1)
                            os.fsync(descriptor)
                        finally:
                            os.close(descriptor)
                        path.chmod(0o444)
                    return real_open_existing()

                try:
                    with mock.patch.object(
                        target, "open_existing", side_effect=tamper_then_open,
                    ), mock.patch.object(
                        os, "unlink", side_effect=AssertionError(
                            "published paths must never be unlinked"
                        ),
                    ) as unlink, self.assertRaisesRegex(
                        worm.WormError, "retained residue",
                    ):
                        if validate_receipt:
                            worm.write_receipt_bound(target, value)
                        else:
                            worm.write_json_bound(target, value)
                finally:
                    target.close()
                unlink.assert_not_called()
                self.assertTrue(tampered)
                self.assertTrue(path.is_file())
                self.assertEqual(path.read_bytes()[:1], b"[")
                self.assertEqual(path.stat().st_mode & 0o777, 0o444)

    def test_receipt_readback_failure_never_reaches_committed_phase(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt_path = root / "receipt.json"
            bundle_record, _outputs, build = bundle_builder()
            expected = receipt()
            expected["object_sha256"] = bundle_record["sha256"]
            expected["object_size_bytes"] = bundle_record["size_bytes"]
            fake = FakeAWS(expected)
            phases = []
            original_open_existing = worm.BoundOutput.open_existing
            tampered = False

            def tampering_open_existing(target):
                nonlocal tampered
                if target.label == "receipt" and target.path.exists() and not tampered:
                    tampered = True
                    target.path.chmod(0o644)
                    descriptor = os.open(
                        target.path,
                        os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
                    )
                    try:
                        self.assertEqual(os.write(descriptor, b"["), 1)
                        os.fsync(descriptor)
                    finally:
                        os.close(descriptor)
                    target.path.chmod(0o444)
                return original_open_existing(target)

            with mock.patch.object(
                worm, "local_release_identity",
                return_value=(identity(), b"offline"),
            ), mock.patch.object(
                worm.release_worm_bundle, "build_bundle", side_effect=build,
            ), mock.patch.object(
                worm.BoundOutput, "open_existing", new=tampering_open_existing,
            ), mock.patch.object(
                os, "unlink", side_effect=AssertionError(
                    "published paths must never be unlinked"
                ),
            ) as unlink, self.assertRaisesRegex(
                worm.WormError, "retained residue",
            ):
                worm.publish(
                    root / "release", root / "offline.json",
                    root / "bundle.tar", receipt_path,
                    bucket=BUCKET, key=KEY, region="us-east-1",
                    profile="default", retention_days=366,
                    cleanup_max_seconds=1800, audit_retention_days=365,
                    expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX,
                    execute=fake, phase_changed=phases.append,
                )
            unlink.assert_not_called()
            self.assertTrue(tampered)
            self.assertEqual(phases, ["commit"])
            self.assertEqual(receipt_path.read_bytes()[:1], b"[")
            self.assertEqual(receipt_path.stat().st_mode & 0o777, 0o444)

    def test_retention_must_cover_cleanup_and_audit_budgets(self):
        with self.assertRaisesRegex(worm.WormError, "retention days is invalid"):
            worm.publish(
                Path("/tmp/release"), Path("/tmp/offline.json"),
                Path("/tmp/bundle.tar"), Path("/tmp/receipt.json"),
                bucket=BUCKET, key=KEY, region="us-east-1", profile="default",
                retention_days=365, cleanup_max_seconds=1800,
                audit_retention_days=365, expected_account_id=ACCOUNT,
                expected_principal_prefix=PRINCIPAL_PREFIX,
            )
        with self.assertRaisesRegex(worm.WormError, "does not cover"):
            worm.publish(
                Path("/tmp/release"), Path("/tmp/offline.json"),
                Path("/tmp/bundle.tar"), Path("/tmp/receipt.json"),
                bucket=BUCKET, key=KEY, region="us-east-1", profile="default",
                retention_days=366, cleanup_max_seconds=86400,
                audit_retention_days=366, expected_account_id=ACCOUNT,
                expected_principal_prefix=PRINCIPAL_PREFIX,
            )

    def test_publish_uses_conditional_checksum_locked_upload_and_no_replace_receipt(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        bundle_path = root / "bundle.tar"
        receipt_path = root / "receipt.json"
        bundle_bytes = b"fixture-bundle"
        bundle_record = {
            "sha256": sha(bundle_bytes), "size_bytes": len(bundle_bytes),
            "sha256sums_sha256": SUMS,
            "offline_smoke_sha256": OFFLINE,
        }
        expected = receipt()
        expected["object_sha256"] = bundle_record["sha256"]
        expected["object_size_bytes"] = bundle_record["size_bytes"]
        fake = FakeAWS(expected, mode="create")
        phases = []

        def build(_release, _offline, output=None):
            if output is not None:
                Path(output).write_bytes(bundle_bytes)
                Path(output).chmod(0o444)
            return dict(bundle_record)

        with mock.patch.object(worm, "local_release_identity", return_value=(identity(), b"offline")), \
             mock.patch.object(worm.release_worm_bundle, "build_bundle", side_effect=build), \
             mock.patch.object(worm, "utc", side_effect=lambda value=None: (
                 expected["recorded_at"] if value is None else
                 expected["retention_until"] if value > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)
                 else expected["recorded_at"]
             )):
            value = worm.publish(
                root / "release", root / "offline.json", bundle_path,
                receipt_path, bucket=BUCKET, key=KEY, region="us-east-1",
                profile="default", retention_days=366,
                cleanup_max_seconds=1800, audit_retention_days=365,
                expected_account_id=ACCOUNT,
                expected_principal_prefix=PRINCIPAL_PREFIX,
                create_bucket=True, execute=fake, phase_changed=phases.append,
            )
        self.assertEqual(value["version_id"], VERSION)
        self.assertEqual(receipt_path.stat().st_mode & 0o777, 0o444)
        self.assertEqual(json.loads(receipt_path.read_text()), value)
        self.assertEqual(phases, ["commit", "committed"])
        operations = [FakeAWS.operation(call) for call in fake.calls]
        self.assertIn("create-bucket", operations)
        put_index = operations.index("put-object")
        inventory_indexes = [
            index for index, operation in enumerate(operations)
            if operation == "list-object-versions"
        ]
        self.assertEqual(len(inventory_indexes), 2)
        self.assertLess(inventory_indexes[0], put_index)
        self.assertGreater(inventory_indexes[1], put_index)
        put = fake.calls[put_index]
        self.assertEqual(put[put.index("--if-none-match") + 1], "*")
        self.assertEqual(put[put.index("--object-lock-mode") + 1], "COMPLIANCE")
        self.assertEqual(
            put[put.index("--checksum-sha256") + 1],
            base64.b64encode(bytes.fromhex(bundle_record["sha256"])).decode(),
        )
        self.assertRegex(put[put.index("--body") + 1], r"^/proc/self/fd/[0-9]+$")
        self.assertEqual(len(fake.pass_fds[operations.index("put-object")]), 1)
        with self.assertRaisesRegex(worm.WormError, "receipt already exists"):
            worm.write_receipt(receipt_path, value)

    def test_fresh_publish_rejects_preexisting_version_or_delete_marker(self):
        for mode in ("preexisting-version", "preexisting-delete-marker"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                bundle_record, _outputs, build = bundle_builder()
                expected = receipt()
                expected["object_sha256"] = bundle_record["sha256"]
                expected["object_size_bytes"] = bundle_record["size_bytes"]
                fake = FakeAWS(expected, mode=mode)
                with mock.patch.object(
                    worm, "local_release_identity",
                    return_value=(identity(), b"offline"),
                ), mock.patch.object(
                    worm.release_worm_bundle, "build_bundle", side_effect=build,
                ), self.assertRaisesRegex(
                    worm.WormError, "history is not empty before fresh upload",
                ):
                    worm.publish(
                        root / "release", root / "offline.json",
                        root / "bundle.tar", root / "receipt.json",
                        bucket=BUCKET, key=KEY, region="us-east-1",
                        profile="default", retention_days=366,
                        cleanup_max_seconds=1800, audit_retention_days=365,
                        expected_account_id=ACCOUNT,
                        expected_principal_prefix=PRINCIPAL_PREFIX,
                        execute=fake,
                    )
                operations = [FakeAWS.operation(call) for call in fake.calls]
                self.assertEqual(operations.count("list-object-versions"), 1)
                self.assertNotIn("put-object", operations)
                self.assertFalse((root / "receipt.json").exists())

    def test_post_upload_inventory_rejects_competing_version_or_delete_marker(self):
        for mode in ("post-competing-version", "post-delete-marker"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                bundle_record, _outputs, build = bundle_builder()
                expected = receipt()
                expected["object_sha256"] = bundle_record["sha256"]
                expected["object_size_bytes"] = bundle_record["size_bytes"]
                fake = FakeAWS(expected, mode=mode)
                with mock.patch.object(
                    worm, "local_release_identity",
                    return_value=(identity(), b"offline"),
                ), mock.patch.object(
                    worm.release_worm_bundle, "build_bundle", side_effect=build,
                ), self.assertRaisesRegex(
                    worm.WormError, "history is not exclusive after upload",
                ):
                    worm.publish(
                        root / "release", root / "offline.json",
                        root / "bundle.tar", root / "receipt.json",
                        bucket=BUCKET, key=KEY, region="us-east-1",
                        profile="default", retention_days=366,
                        cleanup_max_seconds=1800, audit_retention_days=365,
                        expected_account_id=ACCOUNT,
                        expected_principal_prefix=PRINCIPAL_PREFIX,
                        execute=fake,
                    )
                operations = [FakeAWS.operation(call) for call in fake.calls]
                self.assertEqual(operations.count("list-object-versions"), 2)
                self.assertEqual(operations.count("put-object"), 1)
                self.assertFalse((root / "receipt.json").exists())

    def test_exact_key_inventory_ignores_prefix_neighbors(self):
        value = receipt()
        fresh = FakeAWS(value, mode="prefix-neighbor")
        worm.require_empty_exact_key_history(
            value, expected_account_id=ACCOUNT, execute=fresh,
        )
        committed = FakeAWS(
            value, mode="prefix-neighbor", remote_committed=True,
        )
        worm.require_exclusive_published_history(
            value, expected_account_id=ACCOUNT, execute=committed,
        )

    def test_publish_recovers_exact_locked_version_after_lost_put_response(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        bundle_path = root / "bundle.tar"
        receipt_path = root / "receipt.json"
        bundle_bytes = b"fixture-bundle"
        bundle_record = {
            "sha256": sha(bundle_bytes), "size_bytes": len(bundle_bytes),
            "sha256sums_sha256": SUMS,
            "offline_smoke_sha256": OFFLINE,
        }
        expected = receipt()
        expected["object_sha256"] = bundle_record["sha256"]
        expected["object_size_bytes"] = bundle_record["size_bytes"]
        fake = FakeAWS(expected, mode="upload-lost")
        phases = []

        def build(_release, _offline, output=None):
            if output is not None:
                Path(output).write_bytes(bundle_bytes)
                Path(output).chmod(0o444)
            return dict(bundle_record)

        comparison_now = dt.datetime.now(dt.timezone.utc)
        with mock.patch.object(
            worm, "local_release_identity", return_value=(identity(), b"offline"),
        ), mock.patch.object(
            worm.release_worm_bundle, "build_bundle", side_effect=build,
        ), mock.patch.object(worm, "utc", side_effect=lambda value=None: (
            expected["recorded_at"] if value is None else
            expected["retention_until"]
            if value > comparison_now + dt.timedelta(days=1)
            else expected["recorded_at"]
        )):
            value = worm.publish(
                root / "release", root / "offline.json", bundle_path,
                receipt_path, bucket=BUCKET, key=KEY, region="us-east-1",
                profile="default", retention_days=366,
                cleanup_max_seconds=1800, audit_retention_days=365,
                expected_account_id=ACCOUNT,
                expected_principal_prefix=PRINCIPAL_PREFIX,
                execute=fake, phase_changed=phases.append,
            )
        self.assertEqual(value["version_id"], VERSION)
        self.assertEqual(json.loads(receipt_path.read_text()), value)
        self.assertEqual(phases, ["commit", "committed"])
        operations = [FakeAWS.operation(call) for call in fake.calls]
        put_index = operations.index("put-object")
        self.assertEqual(FakeAWS.operation(fake.calls[put_index + 1]),
                         "list-object-versions")
        recovery_head = fake.calls[put_index + 2]
        self.assertEqual(FakeAWS.operation(recovery_head), "head-object")
        self.assertIn("--version-id", recovery_head)
        self.assertIn("--checksum-mode", recovery_head)

    def test_resume_accepts_empty_and_bundle_only_local_states(self):
        for state in ("empty", "bundle-only"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                bundle_path = root / "bundle.tar"
                receipt_path = root / "receipt.json"
                bundle_record, outputs, build = bundle_builder()
                if state == "bundle-only":
                    bundle_path.write_bytes(b"fixture-bundle")
                    bundle_path.chmod(0o444)
                expected = receipt()
                expected["object_sha256"] = bundle_record["sha256"]
                expected["object_size_bytes"] = bundle_record["size_bytes"]
                fake = FakeAWS(expected, mode="history-empty")
                with mock.patch.object(
                    worm, "local_release_identity",
                    return_value=(identity(), b"offline"),
                ), mock.patch.object(
                    worm.release_worm_bundle, "build_bundle", side_effect=build,
                ):
                    value = worm.publish(
                        root / "release", root / "offline.json", bundle_path,
                        receipt_path, bucket=BUCKET, key=KEY,
                        region="us-east-1", profile="default",
                        retention_days=366, cleanup_max_seconds=1800,
                        audit_retention_days=365,
                        expected_account_id=ACCOUNT,
                        expected_principal_prefix=PRINCIPAL_PREFIX,
                        resume=True, execute=fake,
                    )
                self.assertEqual(
                    outputs[0], None if state == "bundle-only" else bundle_path,
                )
                self.assertTrue(bundle_path.is_file())
                self.assertTrue(
                    receipt_path.with_name(
                        receipt_path.name + ".intent.json"
                    ).is_file()
                )
                self.assertEqual(json.loads(receipt_path.read_text()), value)
                operations = [FakeAWS.operation(call) for call in fake.calls]
                self.assertLess(operations.index("list-object-versions"),
                                operations.index("put-object"))

    def test_resume_rejects_intent_without_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release = root / "release"
            release.mkdir()
            offline = root / "offline.json"
            offline.write_text("{}")
            receipt_path = root / "receipt.json"
            intent_path = receipt_path.with_name(receipt_path.name + ".intent.json")
            intent_path.write_text("{}\n")
            intent_path.chmod(0o444)
            with self.assertRaisesRegex(worm.WormError,
                                        "intent exists without"):
                worm.validate_output_paths(
                    release, offline, root / "bundle.tar", receipt_path,
                    resume=True,
                )

    def test_new_publication_never_adopts_outputs_raced_after_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle_path = root / "bundle.tar"
            receipt_path = root / "receipt.json"
            real_validate = worm.validate_output_paths

            def race_bundle(*args, **kwargs):
                result = real_validate(*args, **kwargs)
                bundle_path.write_bytes(b"same-uid race payload")
                bundle_path.chmod(0o444)
                return result

            with mock.patch.object(
                worm, "validate_output_paths", side_effect=race_bundle,
            ), mock.patch.object(
                worm, "local_release_identity",
            ) as local_identity, mock.patch.object(
                worm.release_worm_bundle, "build_bundle",
            ) as build, self.assertRaisesRegex(
                worm.WormError, "state changed after path validation",
            ):
                worm.publish(
                    root / "release", root / "offline.json", bundle_path,
                    receipt_path, bucket=BUCKET, key=KEY,
                    region="us-east-1", profile="default",
                    retention_days=366, cleanup_max_seconds=1800,
                    audit_retention_days=365, expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX,
                )
            local_identity.assert_not_called()
            build.assert_not_called()

    def test_reconcile_fails_on_unobserved_version_and_nonce_reuse(self):
        for mode, pattern in (
            ("head-transient", "HEAD failed"),
            ("nonce-conflict", "reused the publish nonce"),
        ):
            with self.subTest(mode=mode):
                provisional = receipt()
                provisional["version_id"] = "pending"
                with self.assertRaisesRegex(worm.WormError, pattern):
                    worm.recover_uploaded_object(
                        provisional, expected_account_id=ACCOUNT,
                        execute=FakeAWS(receipt(), mode=mode),
                    )

    def test_resume_recovers_committed_version_and_preserves_first_uploader(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle_path = root / "bundle.tar"
            receipt_path = root / "receipt.json"
            bundle_record, _outputs, build = bundle_builder()
            expected = receipt()
            expected["object_sha256"] = bundle_record["sha256"]
            expected["object_size_bytes"] = bundle_record["size_bytes"]
            first = FakeAWS(expected)

            def crash_after_remote_commit(argv, timeout, *, pass_fds=()):
                result = first(argv, timeout, pass_fds=pass_fds)
                if FakeAWS.operation(argv) == "put-object":
                    raise RuntimeError("simulated process loss after remote commit")
                return result

            patches = (
                mock.patch.object(
                    worm, "local_release_identity",
                    return_value=(identity(), b"offline"),
                ),
                mock.patch.object(
                    worm.release_worm_bundle, "build_bundle", side_effect=build,
                ),
            )
            with patches[0], patches[1], self.assertRaisesRegex(
                RuntimeError, "process loss",
            ):
                worm.publish(
                    root / "release", root / "offline.json", bundle_path,
                    receipt_path, bucket=BUCKET, key=KEY,
                    region="us-east-1", profile="default",
                    retention_days=366, cleanup_max_seconds=1800,
                    audit_retention_days=365, expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX,
                    execute=crash_after_remote_commit,
                )
            intent_path = receipt_path.with_name(receipt_path.name + ".intent.json")
            self.assertTrue(bundle_path.is_file())
            self.assertTrue(intent_path.is_file())
            self.assertFalse(receipt_path.exists())
            durable_intent = json.loads(intent_path.read_text())
            resumed_principal = PRINCIPAL_PREFIX + "i-resumed-session"
            second = FakeAWS(
                expected, principal=resumed_principal, remote_committed=True,
            )
            with mock.patch.object(
                worm, "local_release_identity",
                return_value=(identity(), b"offline"),
            ), mock.patch.object(
                worm.release_worm_bundle, "build_bundle", side_effect=build,
            ):
                value = worm.publish(
                    root / "release", root / "offline.json", bundle_path,
                    receipt_path, bucket=BUCKET, key=KEY,
                    region="us-east-1", profile="default",
                    retention_days=366, cleanup_max_seconds=1800,
                    audit_retention_days=365, expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX,
                    resume=True, execute=second,
                )
            self.assertEqual(value["principal_arn"], PRINCIPAL)
            self.assertNotEqual(value["principal_arn"], resumed_principal)
            self.assertEqual(value["publish_attempt_id"],
                             durable_intent["publish_attempt_id"])
            second_operations = [
                FakeAWS.operation(call) for call in second.calls
            ]
            self.assertIn("list-object-versions", second_operations)
            self.assertNotIn("put-object", second_operations)

    def test_resume_reconciles_412_race_by_exact_version_nonce(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle_path = root / "bundle.tar"
            receipt_path = root / "receipt.json"
            bundle_record, _outputs, build = bundle_builder()
            expected = receipt()
            expected["object_sha256"] = bundle_record["sha256"]
            expected["object_size_bytes"] = bundle_record["size_bytes"]
            first = FakeAWS(expected)

            def stop_before_put(phase):
                if phase == "commit":
                    raise RuntimeError("simulated stop before put")

            with mock.patch.object(
                worm, "local_release_identity",
                return_value=(identity(), b"offline"),
            ), mock.patch.object(
                worm.release_worm_bundle, "build_bundle", side_effect=build,
            ), self.assertRaisesRegex(RuntimeError, "before put"):
                worm.publish(
                    root / "release", root / "offline.json", bundle_path,
                    receipt_path, bucket=BUCKET, key=KEY,
                    region="us-east-1", profile="default",
                    retention_days=366, cleanup_max_seconds=1800,
                    audit_retention_days=365, expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX,
                    execute=first, phase_changed=stop_before_put,
                )
            self.assertNotIn(
                "put-object", [FakeAWS.operation(call) for call in first.calls],
            )
            second = FakeAWS(expected, mode="resume-412")
            with mock.patch.object(
                worm, "local_release_identity",
                return_value=(identity(), b"offline"),
            ), mock.patch.object(
                worm.release_worm_bundle, "build_bundle", side_effect=build,
            ):
                value = worm.publish(
                    root / "release", root / "offline.json", bundle_path,
                    receipt_path, bucket=BUCKET, key=KEY,
                    region="us-east-1", profile="default",
                    retention_days=366, cleanup_max_seconds=1800,
                    audit_retention_days=365, expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX,
                    resume=True, execute=second,
                )
            self.assertEqual(value["version_id"], VERSION)
            operations = [FakeAWS.operation(call) for call in second.calls]
            self.assertEqual(operations.count("list-object-versions"), 3)
            self.assertEqual(operations.count("put-object"), 1)

    def test_resume_with_existing_receipt_is_idempotent_and_online_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle_path = root / "bundle.tar"
            receipt_path = root / "receipt.json"
            bundle_record, _outputs, build = bundle_builder()
            expected = receipt()
            expected["object_sha256"] = bundle_record["sha256"]
            expected["object_size_bytes"] = bundle_record["size_bytes"]
            first = FakeAWS(expected)
            with mock.patch.object(
                worm, "local_release_identity",
                return_value=(identity(), b"offline"),
            ), mock.patch.object(
                worm.release_worm_bundle, "build_bundle", side_effect=build,
            ):
                initial = worm.publish(
                    root / "release", root / "offline.json", bundle_path,
                    receipt_path, bucket=BUCKET, key=KEY,
                    region="us-east-1", profile="default",
                    retention_days=366, cleanup_max_seconds=1800,
                    audit_retention_days=365, expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX, execute=first,
                )
            original_bytes = receipt_path.read_bytes()
            verifier = FakeAWS(
                copy.deepcopy(initial),
                principal=PRINCIPAL_PREFIX + "i-independent-verifier",
            )
            phases = []
            with mock.patch.object(
                worm, "local_release_identity",
                return_value=(identity(), b"offline"),
            ), mock.patch.object(
                worm.release_worm_bundle, "build_bundle", side_effect=build,
            ):
                repeated = worm.publish(
                    root / "release", root / "offline.json", bundle_path,
                    receipt_path, bucket=BUCKET, key=KEY,
                    region="us-east-1", profile="default",
                    retention_days=366, cleanup_max_seconds=1800,
                    audit_retention_days=365, expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX,
                    resume=True, execute=verifier,
                    phase_changed=phases.append,
                )
            self.assertEqual(repeated, initial)
            self.assertEqual(receipt_path.read_bytes(), original_bytes)
            operations = [FakeAWS.operation(call) for call in verifier.calls]
            self.assertNotIn("put-object", operations)
            self.assertNotIn("list-object-versions", operations)
            self.assertIn("head-object", operations)
            self.assertEqual(phases, [])

    def test_nameless_receipt_inode_leaves_no_target_before_atomic_link(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = worm.prepare_output_parent(root / "receipt.json", "receipt")
            try:
                with mock.patch.object(
                    os, "link", side_effect=OSError("injected link failure"),
                ), self.assertRaisesRegex(OSError, "injected link failure"):
                    worm.write_receipt_bound(target, receipt())
            finally:
                target.close()
            self.assertFalse((root / "receipt.json").exists())
            self.assertEqual(list(root.iterdir()), [])

    def test_ambiguous_bucket_create_never_deletes_concurrent_bucket(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload = b"fixture-bundle"
            bundle_record = {
                "sha256": sha(payload), "size_bytes": len(payload),
                "sha256sums_sha256": SUMS,
                "offline_smoke_sha256": OFFLINE,
            }
            expected = receipt()
            expected["object_sha256"] = bundle_record["sha256"]
            expected["object_size_bytes"] = bundle_record["size_bytes"]
            fake = FakeAWS(expected, mode="create-fail")

            def build(_release, _offline, output=None):
                if output is not None:
                    Path(output).write_bytes(payload)
                    Path(output).chmod(0o444)
                return dict(bundle_record)

            with mock.patch.object(
                worm, "local_release_identity", return_value=(identity(), b"offline"),
            ), mock.patch.object(
                worm.release_worm_bundle, "build_bundle", side_effect=build,
            ), self.assertRaisesRegex(worm.WormError, "bucket creation failed"):
                worm.publish(
                    root / "release", root / "offline.json",
                    root / "bundle.tar", root / "receipt.json",
                    bucket=BUCKET, key=KEY, region="us-east-1",
                    profile="default", retention_days=366,
                    cleanup_max_seconds=1800, audit_retention_days=365,
                    expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX,
                    create_bucket=True, execute=fake,
                )
            operations = [FakeAWS.operation(call) for call in fake.calls]
            self.assertIn("create-bucket", operations)
            self.assertNotIn("delete-bucket", operations)
            self.assertFalse((root / "receipt.json").exists())
            marker = root / "receipt.json.bucket-create.json"
            self.assertTrue(marker.is_file())
            with mock.patch.object(
                worm, "local_release_identity", return_value=(identity(), b"offline"),
            ), mock.patch.object(
                worm.release_worm_bundle, "build_bundle", side_effect=build,
            ):
                value = worm.publish(
                    root / "release", root / "offline.json",
                    root / "bundle.tar", root / "receipt.json",
                    bucket=BUCKET, key=KEY, region="us-east-1",
                    profile="default", retention_days=366,
                    cleanup_max_seconds=1800, audit_retention_days=365,
                    expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX,
                    create_bucket=True, resume=True, execute=fake,
                )
            self.assertEqual(value["version_id"], VERSION)
            operations = [FakeAWS.operation(call) for call in fake.calls]
            self.assertEqual(operations.count("create-bucket"), 1)
            self.assertEqual(operations.count("put-object"), 1)
            self.assertNotIn("delete-bucket", operations)

    def test_existing_bucket_without_absence_marker_stays_rejected_on_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle_record, _outputs, build = bundle_builder()
            expected = receipt()
            expected["object_sha256"] = bundle_record["sha256"]
            expected["object_size_bytes"] = bundle_record["size_bytes"]
            fake = FakeAWS(expected)

            def attempt(*, resume):
                with mock.patch.object(
                    worm, "local_release_identity",
                    return_value=(identity(), b"offline"),
                ), mock.patch.object(
                    worm.release_worm_bundle, "build_bundle", side_effect=build,
                ), self.assertRaisesRegex(
                    worm.WormError, "absence-bound create intent",
                ):
                    worm.publish(
                        root / "release", root / "offline.json",
                        root / "bundle.tar", root / "receipt.json",
                        bucket=BUCKET, key=KEY, region="us-east-1",
                        profile="default", retention_days=366,
                        cleanup_max_seconds=1800, audit_retention_days=365,
                        expected_account_id=ACCOUNT,
                        expected_principal_prefix=PRINCIPAL_PREFIX,
                        create_bucket=True, resume=resume, execute=fake,
                    )

            attempt(resume=False)
            attempt(resume=True)
            operations = [FakeAWS.operation(call) for call in fake.calls]
            self.assertNotIn("create-bucket", operations)
            self.assertNotIn("put-object", operations)
            self.assertFalse((root / "receipt.json.bucket-create.json").exists())

    def test_definitive_precondition_failure_is_never_adopted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload = b"fixture-bundle"
            bundle_record = {
                "sha256": sha(payload), "size_bytes": len(payload),
                "sha256sums_sha256": SUMS,
                "offline_smoke_sha256": OFFLINE,
            }
            expected = receipt()
            expected["object_sha256"] = bundle_record["sha256"]
            expected["object_size_bytes"] = bundle_record["size_bytes"]
            fake = FakeAWS(expected, mode="upload-412")

            def build(_release, _offline, output=None):
                if output is not None:
                    Path(output).write_bytes(payload)
                    Path(output).chmod(0o444)
                return dict(bundle_record)

            with mock.patch.object(
                worm, "local_release_identity", return_value=(identity(), b"offline"),
            ), mock.patch.object(
                worm.release_worm_bundle, "build_bundle", side_effect=build,
            ), self.assertRaisesRegex(worm.WormError, "failed definitively"):
                worm.publish(
                    root / "release", root / "offline.json",
                    root / "bundle.tar", root / "receipt.json",
                    bucket=BUCKET, key=KEY, region="us-east-1",
                    profile="default", retention_days=366,
                    cleanup_max_seconds=1800, audit_retention_days=365,
                    expected_account_id=ACCOUNT,
                    expected_principal_prefix=PRINCIPAL_PREFIX, execute=fake,
                )
            operations = [FakeAWS.operation(call) for call in fake.calls]
            put_index = operations.index("put-object")
            self.assertNotIn("head-object", operations[put_index + 1:])
            self.assertFalse((root / "receipt.json").exists())


if __name__ == "__main__":
    unittest.main()

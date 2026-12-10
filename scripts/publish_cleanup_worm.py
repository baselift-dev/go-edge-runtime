#!/usr/bin/env python3
"""Publish completed release-cleanup evidence to S3 Object Lock COMPLIANCE."""

from __future__ import annotations

import argparse
import base64
import contextlib
import ctypes
import datetime as dt
import errno
import hashlib
import json
import math
import os
import re
import secrets
import signal
import stat
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable, Optional, Tuple


def _early_release_python_guard() -> None:
    if __name__ != "__main__":
        return
    launcher = Path(__file__).resolve().with_name("release_python.sh")
    try:
        launcher_sha256 = hashlib.sha256(launcher.read_bytes()).hexdigest()
    except OSError as error:
        raise SystemExit(f"formal release Python launcher is unavailable: {error}")
    account = os.environ.get("USER")
    expected_environment = {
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
        "GO_EDGE_RELEASE_PYTHON_LAUNCHER_SHA256": launcher_sha256,
        "GO_EDGE_RELEASE_PARENT_ENVIRONMENT_NAMES": "",
        "GO_EDGE_RELEASE_DOCKER_HOST_MODE": "default",
    }
    if not all((
        type(account) is str and bool(account)
        and account == os.environ.get("LOGNAME")
        and not any(character.isspace() for character in account),
        dict(os.environ) == expected_environment,
        os.environ.get("GO_EDGE_RELEASE_PYTHON_POLICY")
        == "go-edge-release-python-v1",
        os.environ.get("GO_EDGE_RELEASE_PYTHON_LAUNCHER") == str(launcher),
        os.environ.get("GO_EDGE_RELEASE_PYTHON_LAUNCHER_SHA256")
        == launcher_sha256,
        sys.flags.no_site == 1,
        sys.flags.no_user_site == 1,
        sys.flags.dont_write_bytecode == 1,
        sys.pycache_prefix == "/dev/null",
        sys._xoptions.get("pycache_prefix") == "/dev/null",
    )):
        raise SystemExit(
            "formal release must be started with scripts/release_python.sh"
        )


_early_release_python_guard()

try:
    from scripts import cleanup_worm_bundle
    from scripts import publish_release_worm as release_worm
    from scripts import release_cleanup_sidecar as cleanup_sidecar
    from scripts import release_host_runtime
except ImportError:  # Direct execution with scripts/ on sys.path.
    import cleanup_worm_bundle
    import publish_release_worm as release_worm
    import release_cleanup_sidecar as cleanup_sidecar
    import release_host_runtime  # type: ignore


SCHEMA = "go-edge-cleanup-worm-receipt-v1"
INTENT_SCHEMA = "go-edge-cleanup-worm-intent-v1"
CLEANUP_SCHEMA = "go-edge-release-cleanup-v1"
PRIMARY_SCHEMA = "go-edge-external-worm-receipt-v3"
RUN_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{12}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
ACCOUNT_ID = re.compile(r"\d{12}\Z")
REGION = release_worm.REGION
PROFILE = release_worm.PROFILE
BUCKET = release_worm.BUCKET
KEY = release_worm.KEY
PUT_OBJECT_MAX_BYTES = 5 * 1024 ** 3
MAX_RECONCILE_LIST_ITEMS = 100
MAX_EXACT_KEY_HISTORY = 32
RECEIPT_FIELDS = {
    "schema", "status", "run_id", "candidate_image_id",
    "release_pair_sha256", "primary_trust_receipt_sha256",
    "primary_trust_intent_sha256",
    "primary_bucket_create_intent_sha256",
    "cleanup_sha256sums_sha256", "cleanup_report_sha256",
    "aws_region", "aws_profile", "account_id", "principal_arn",
    "storage_uri", "bucket", "key", "version_id", "object_sha256",
    "object_size_bytes", "metadata", "retention_mode", "retention_until",
    "recorded_at", "publish_attempt_id", "publish_intent_sha256",
    "publisher_source_sha256", "aws_cli_sha256", "aws_ca_sha256",
    "retention_days", "audit_retention_days",
}
METADATA_FIELDS = {
    "run-id", "candidate-image-id", "release-pair-sha256",
    "primary-trust-receipt-sha256", "cleanup-sha256sums-sha256",
    "primary-trust-intent-sha256",
    "primary-bucket-create-intent-sha256",
    "cleanup-report-sha256", "publish-attempt-id",
    "publish-intent-sha256", "publisher-source-sha256",
    "aws-cli-sha256", "aws-ca-sha256", "uploader-principal-arn",
}
INTENT_FIELDS = {
    "schema", "status", "created_at", "publish_attempt_id", "run_id",
    "candidate_image_id", "release_pair_sha256",
    "primary_trust_receipt_sha256", "cleanup_sha256sums_sha256",
    "primary_trust_intent_sha256",
    "primary_bucket_create_intent_sha256",
    "cleanup_report_sha256", "aws_cli_sha256", "aws_ca_sha256",
    "publisher_source_sha256", "uploader_principal_arn",
    "aws_region", "aws_profile", "account_id", "principal_prefix",
    "bucket", "key", "object_sha256", "object_size_bytes",
    "retention_until", "retention_days", "audit_retention_days",
}
RUNNING_SOURCE_MODULES = {
    "scripts/publish_cleanup_worm.py": lambda: Path(__file__),
    "scripts/cleanup_worm_bundle.py": lambda: Path(cleanup_worm_bundle.__file__),
    "scripts/publish_release_worm.py": lambda: Path(release_worm.__file__),
    "scripts/release_cleanup_sidecar.py": lambda: Path(cleanup_sidecar.__file__),
    "scripts/release_host_runtime.py": lambda: Path(release_host_runtime.__file__),
    "scripts/release_python.sh": lambda: (
        Path(__file__).resolve().with_name("release_python.sh")
    ),
    "scripts/release_python_launcher.go": lambda: (
        Path(__file__).resolve().with_name("release_python_launcher.go")
    ),
}
CLEANUP_REPORT_FIELDS = {
    "schema", "status", "pass", "started_at", "started_at_ns",
    "finished_at", "finished_at_ns", "project", "release",
    "offline_smoke_cleanup", "external_trust", "ownership", "cleanup",
    "deadline", "lifecycle_lock", "checks", "signals", "errors", "evidence",
}
REQUIRED_CLEANUP_CHECKS = {
    "primary_release_archive", "strict_release_contract", "live_final_soak",
    "released_compose_source", "offline_smoke_cleanup",
    "external_worm_online_initial", "exact_project_ownership_initial",
    "external_worm_online_pre_mutation", "exact_project_ownership_pre_mutation",
    "durable_cleanup_authorization", "remaining_cleanup_budget",
    "wall_clock_deadline", "exact_captured_cleanup", "exact_resource_absence",
}
REQUIRED_EVIDENCE_NAMES = {
    "archive-manifest.json", "external-trust-receipt.json",
    "external-trust-receipt.json.intent.json",
    "external-trust-receipt.json.bucket-create.json",
    "live-soak-report.json", "offline-smoke-report.json",
    "primary-SHA256SUMS", "production-release-check.json",
    "production-release-run.json",
    "buildx-inspect.json",
}
AT_EMPTY_PATH = 0x1000
HANDLED_SIGNALS = tuple(
    signum for signum in (
        signal.SIGINT, signal.SIGTERM,
        getattr(signal, "SIGHUP", None), getattr(signal, "SIGQUIT", None),
    ) if signum is not None
)
OutputSample = Optional[Tuple[int, int, int, int, int, int, int, int, int]]


class CleanupWormError(RuntimeError):
    pass


class CleanupWormInterrupted(CleanupWormError):
    pass


def require(condition: Any, message: str) -> None:
    if not condition:
        raise CleanupWormError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode()


def utc(value: dt.datetime | None = None) -> str:
    value = (value or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    return value.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_time(value: Any, label: str) -> dt.datetime:
    require(type(value) is str, f"{label} is not a timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise CleanupWormError(f"{label} is invalid") from error
    require(parsed.tzinfo is not None and value.endswith("Z"),
            f"{label} is not canonical UTC")
    return parsed.astimezone(dt.timezone.utc)


def strict_json(data: bytes, label: str) -> Any:
    def reject_constant(value: str) -> None:
        raise CleanupWormError(f"non-finite JSON value in {label}: {value}")

    def parse_float(value: str) -> float:
        parsed = float(value)
        if not math.isfinite(parsed):
            raise CleanupWormError(f"non-finite JSON value in {label}: {value}")
        return parsed

    def pairs(items: Iterable[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise CleanupWormError(f"duplicate JSON key in {label}: {key}")
            result[key] = value
        return result

    try:
        return json.loads(
            data.decode("utf-8"), object_pairs_hook=pairs,
            parse_constant=reject_constant, parse_float=parse_float,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise CleanupWormError(f"invalid JSON in {label}: {error}") from error


def safe_relative(value: Any, label: str) -> Path:
    require(type(value) is str and bool(value), f"{label} is missing")
    require(not any(character in value for character in ("\x00", "\r", "\n", "\\")),
            f"{label} contains unsafe characters")
    pure = PurePosixPath(value)
    require(not pure.is_absolute() and ".." not in pure.parts and "." not in pure.parts
            and pure.as_posix() == value,
            f"{label} is unsafe: {value}")
    return Path(value)


def stable_read(path: Path, label: str) -> tuple[bytes, dict[str, Any]]:
    try:
        return cleanup_worm_bundle.read_regular(path, label)
    except cleanup_worm_bundle.CleanupBundleError as error:
        raise CleanupWormError(str(error)) from error


def running_source_inventory() -> dict[str, dict[str, Any]]:
    """Capture lexical source selectors, including type and permission mode."""
    sources: dict[str, dict[str, Any]] = {}
    for name, resolver in RUNNING_SOURCE_MODULES.items():
        path = resolver()
        require(path.is_absolute(),
                f"running cleanup publisher source path is not absolute: {name}")
        try:
            record = cleanup_sidecar.capture_regular_source_record(
                path, f"running cleanup publisher source {name}",
            )
        except cleanup_sidecar.CleanupError as error:
            raise CleanupWormError(str(error)) from error
        sources[name] = record
    return sources


def publisher_source_sha256() -> str:
    return sha256_bytes(canonical(running_source_inventory()))


def valid_bucket_name(value: Any) -> bool:
    return release_worm.valid_bucket_name(value)


def validate_primary_receipt(value: Any) -> dict[str, Any]:
    try:
        validated = release_worm.validate_receipt_shape(value)
    except release_worm.WormError as error:
        raise CleanupWormError(f"primary WORM receipt validation failed: {error}") from error
    require(validated.get("schema") == PRIMARY_SCHEMA,
            "primary WORM receipt is not schema v3")
    return validated


def validate_primary_intent(
    value: Any, receipt: dict[str, Any], principal_prefix: str,
) -> dict[str, Any]:
    static = {
        "run_id": receipt["run_id"],
        "release_pair_sha256": receipt["release_pair_sha256"],
        "sha256sums_sha256": receipt["sha256sums_sha256"],
        "archive_manifest_sha256": receipt["archive_manifest_sha256"],
        "candidate_image_id": receipt["candidate_image_id"],
        "offline_smoke_sha256": receipt["offline_smoke_sha256"],
        "buildx_inspect_sha256": receipt["buildx_inspect_sha256"],
        "publisher_source_sha256": receipt["publisher_source_sha256"],
        "aws_cli_sha256": receipt["aws_cli_sha256"],
        "aws_ca_sha256": receipt["aws_ca_sha256"],
        "aws_region": receipt["aws_region"],
        "aws_profile": receipt["aws_profile"],
        "account_id": receipt["account_id"],
        "principal_prefix": principal_prefix,
        "bucket": receipt["bucket"],
        "key": receipt["key"],
        "object_sha256": receipt["object_sha256"],
        "object_size_bytes": receipt["object_size_bytes"],
        "retention_days": receipt["retention_days"],
        "cleanup_max_seconds": receipt["cleanup_max_seconds"],
        "audit_retention_days": receipt["audit_retention_days"],
    }
    required = (
        dt.timedelta(seconds=receipt["cleanup_max_seconds"])
        + dt.timedelta(days=receipt["audit_retention_days"])
    )
    try:
        validated = release_worm.validate_publish_intent(value, static, required)
    except release_worm.WormError as error:
        raise CleanupWormError(
            f"primary WORM publish intent validation failed: {error}",
        ) from error
    require(validated["publish_attempt_id"] == receipt["publish_attempt_id"]
            and validated["uploader_principal_arn"] == receipt["principal_arn"]
            and validated["retention_until"] == receipt["retention_until"]
            and parse_time(validated["created_at"], "primary WORM intent created_at")
            <= parse_time(receipt["recorded_at"], "primary WORM recorded_at"),
            "primary WORM publish intent does not bind the receipt")
    return validated


def validate_cleanup_inputs(
    cleanup_root: Path, primary_receipt_path: Path,
) -> tuple[dict[str, Any], bytes, dict[str, Any]]:
    cleanup_root = Path(cleanup_root)
    primary_receipt_path = Path(primary_receipt_path)
    require(cleanup_root.parent.name == "release-cleanup"
            and cleanup_root.parent.parent.name == "reports",
            "cleanup root is outside reports/release-cleanup")
    require(RUN_ID.fullmatch(cleanup_root.name) is not None,
            "cleanup root name is not a formal run ID")
    try:
        primary_receipt_path.resolve(strict=True).relative_to(
            cleanup_root.resolve(strict=True),
        )
    except ValueError:
        pass
    else:
        raise CleanupWormError(
            "primary WORM receipt must be independent of the cleanup output copy",
        )
    try:
        rows, checksum_raw = cleanup_worm_bundle.parse_checksums(cleanup_root)
    except cleanup_worm_bundle.CleanupBundleError as error:
        raise CleanupWormError(f"cleanup output validation failed: {error}") from error
    required_root_files = {"cleanup-report.json", "transaction.json"}
    require(required_root_files <= set(rows),
            "cleanup output is missing its report or transaction journal")
    try:
        persisted = cleanup_sidecar.validate_persisted_cleanup_output(
            cleanup_root, require_read_only=True,
        )
    except cleanup_sidecar.CleanupError as error:
        raise CleanupWormError(
            f"strict persisted cleanup validation failed: {error}",
        ) from error

    report_raw, report_record = stable_read(
        cleanup_root / "cleanup-report.json", "cleanup report",
    )
    require(rows["cleanup-report.json"] == report_record["sha256"],
            "cleanup report is not bound by cleanup SHA256SUMS")
    report = strict_json(report_raw, "cleanup report")
    require(canonical(report) == canonical(persisted["report"]),
            "cleanup report changed after strict persisted validation")
    require(type(report) is dict and set(report) == CLEANUP_REPORT_FIELDS,
            "cleanup report fields differ")
    require(report.get("schema") == CLEANUP_SCHEMA
            and report.get("status") == "passed" and report.get("pass") is True,
            "cleanup report did not pass")
    require(report.get("signals") == [] and report.get("errors") == [],
            "cleanup report has signals or errors")
    checks = report.get("checks")
    require(type(checks) is dict and set(checks) == REQUIRED_CLEANUP_CHECKS
            and all(value is True for value in checks.values()),
            "cleanup report checks are incomplete")
    cleanup = report.get("cleanup")
    require(type(cleanup) is dict and cleanup.get("authorized") is True
            and type(cleanup.get("operations")) is dict
            and cleanup["operations"].get("pass") is True
            and type(cleanup.get("post_cleanup")) is dict
            and cleanup["post_cleanup"].get("pass") is True,
            "cleanup report exact cleanup did not pass")

    release = report.get("release")
    require(type(release) is dict, "cleanup release identity is missing")
    run_id = release.get("run_id")
    candidate = release.get("candidate_image_id")
    pair = release.get("release_pair_sha256")
    require(type(run_id) is str and RUN_ID.fullmatch(run_id)
            and run_id == cleanup_root.name,
            "cleanup run ID differs")
    require(type(candidate) is str and IMAGE_ID.fullmatch(candidate),
            "cleanup candidate image ID is invalid")
    require(type(pair) is str and SHA256.fullmatch(pair),
            "cleanup release pair SHA-256 is invalid")
    policy = release.get("expected_aws_identity")
    profile = release.get("aws_profile")
    require(type(policy) is dict and profile == "default",
            "cleanup archived AWS policy is missing or not profile default")
    account = policy.get("account_id")
    region = policy.get("region")
    prefix = policy.get("principal_prefix")
    require(type(account) is str and ACCOUNT_ID.fullmatch(account),
            "cleanup archived AWS account is invalid")
    require(type(region) is str and REGION.fullmatch(region),
            "cleanup archived AWS region is invalid")
    require(type(prefix) is str
            and prefix.startswith(f"arn:aws:sts::{account}:assumed-role/")
            and prefix.endswith("/") and not any(ch.isspace() for ch in prefix)
            and policy.get("principal_regex") is None,
            "cleanup archived AWS principal-prefix policy is invalid")

    primary_raw, primary_record = stable_read(
        primary_receipt_path, "primary WORM receipt",
    )
    require(primary_record["mode"] == 0o444,
            "primary WORM receipt mode is not 0444")
    primary = validate_primary_receipt(
        strict_json(primary_raw, "primary WORM receipt"),
    )
    primary_intent_path = primary_receipt_path.with_name(
        primary_receipt_path.name + ".intent.json",
    )
    primary_intent_raw, primary_intent_record = stable_read(
        primary_intent_path, "primary WORM publish intent",
    )
    require(primary_intent_record["mode"] == 0o444
            and primary_intent_record["sha256"]
            == primary["publish_intent_sha256"],
            "primary WORM publish intent bytes or mode differ from the receipt")
    primary_intent = validate_primary_intent(
        strict_json(primary_intent_raw, "primary WORM publish intent"),
        primary, prefix,
    )
    primary_bucket_path = primary_receipt_path.with_name(
        primary_receipt_path.name + ".bucket-create.json",
    )
    primary_bucket_raw, primary_bucket_record = stable_read(
        primary_bucket_path, "primary WORM bucket create intent",
    )
    require(primary_bucket_record["mode"] == 0o444,
            "primary WORM bucket create intent mode is not 0444")
    try:
        release_worm.validate_bucket_create_intent(
            strict_json(primary_bucket_raw, "primary WORM bucket create intent"),
            intent=primary_intent,
            intent_sha256=primary_intent_record["sha256"],
        )
    except release_worm.WormError as error:
        raise CleanupWormError(
            f"primary WORM bucket create intent validation failed: {error}",
        ) from error
    bindings = {
        "run_id": run_id, "candidate_image_id": candidate,
        "release_pair_sha256": pair,
        "sha256sums_sha256": release.get("sha256sums_sha256"),
        "archive_manifest_sha256": release.get("archive_manifest_sha256"),
        "buildx_inspect_sha256": release.get("buildx_inspect_sha256"),
    }
    for name, expected in bindings.items():
        require(primary.get(name) == expected,
                f"primary WORM receipt {name} differs from cleanup")
    require(primary.get("aws_region") == region
            and primary.get("aws_profile") == profile
            and primary.get("account_id") == account
            and primary.get("principal_arn", "").startswith(prefix),
            "primary WORM receipt AWS policy differs from cleanup")
    deadline = report.get("deadline")
    require(type(deadline) is dict
            and deadline.get("budget_seconds") == primary["cleanup_max_seconds"]
            and deadline.get("audit_retention_seconds")
            == primary["audit_retention_days"] * 86400,
            "cleanup deadline or audit retention differs from primary WORM receipt")

    evidence = report.get("evidence")
    require(type(evidence) is dict and set(evidence) == REQUIRED_EVIDENCE_NAMES,
            "cleanup report evidence inventory differs")
    expected_evidence_paths = {
        f"evidence/{name}" for name in REQUIRED_EVIDENCE_NAMES
    }
    actual_evidence_paths = {
        name for name in rows if name.startswith("evidence/")
    }
    require(actual_evidence_paths == expected_evidence_paths,
            "cleanup checksummed evidence inventory differs")
    for name, record in evidence.items():
        require(type(record) is dict
                and set(record) == {"path", "sha256", "size_bytes"}
                and record.get("path") == f"evidence/{name}"
                and type(record.get("sha256")) is str
                and SHA256.fullmatch(record["sha256"])
                and type(record.get("size_bytes")) is int
                and not isinstance(record.get("size_bytes"), bool)
                and record["size_bytes"] >= 0,
                f"cleanup evidence record differs: {name}")
        evidence_path = cleanup_root / safe_relative(
            record["path"], f"cleanup evidence {name}",
        )
        raw, observed = stable_read(evidence_path, f"cleanup evidence {name}")
        require(rows[record["path"]] == record["sha256"] == observed["sha256"]
                and record["size_bytes"] == len(raw),
                f"cleanup evidence bytes differ: {name}")
    archived_run_raw, _archived_run_record = stable_read(
        cleanup_root / "evidence" / "production-release-run.json",
        "cleanup archived production run evidence",
    )
    archived_run = strict_json(
        archived_run_raw, "cleanup archived production run evidence",
    )
    archived_inventory = archived_run.get("source_inventory") \
        if type(archived_run) is dict else None
    try:
        archived_inventory = cleanup_sidecar.validate_source_inventory(
            archived_inventory, "cleanup archived production run source inventory",
        )
    except cleanup_sidecar.CleanupError as error:
        raise CleanupWormError(str(error)) from error
    archived_source = archived_run.get("source_sha256")
    require(type(archived_source) is dict
            and archived_source
            == cleanup_sidecar.source_content_hashes(archived_inventory)
            and archived_run.get("source_snapshot_sha256")
            == cleanup_sidecar.source_snapshot_digest(archived_inventory),
            "cleanup archived production run source inventory is inconsistent")
    observed_source = running_source_inventory()
    for name, observed_record in observed_source.items():
        require(archived_inventory.get(name) == observed_record
                and archived_source.get(name) == observed_record["sha256"],
                f"running cleanup publisher source differs from archived release: {name}")
    observed_hashes = {
        name: record["sha256"] for name, record in observed_source.items()
    }
    require(release.get("closure_source_inventory") == observed_source
            and release.get("closure_source_sha256") == observed_hashes,
            "cleanup sidecar source proof differs from archived/live publisher sources")
    evidence_raw, evidence_record = stable_read(
        cleanup_root / "evidence" / "external-trust-receipt.json",
        "cleanup primary WORM receipt evidence",
    )
    require(evidence_raw == primary_raw
            and evidence_record["sha256"] == primary_record["sha256"],
            "cleanup does not contain the exact primary WORM receipt bytes")
    for name, expected_raw, expected_sha in (
        ("external-trust-receipt.json.intent.json", primary_intent_raw,
         primary_intent_record["sha256"]),
        ("external-trust-receipt.json.bucket-create.json", primary_bucket_raw,
         primary_bucket_record["sha256"]),
    ):
        copied_raw, copied_record = stable_read(
            cleanup_root / "evidence" / name,
            f"cleanup primary WORM {name} evidence",
        )
        require(copied_raw == expected_raw
                and copied_record["sha256"] == expected_sha,
                f"cleanup does not contain exact primary WORM {name} bytes")

    external = report.get("external_trust")
    require(type(external) is dict
            and set(external) == {"initial", "pre_mutation"},
            "cleanup online primary trust evidence differs")
    for phase in ("initial", "pre_mutation"):
        proof = external.get(phase)
        require(type(proof) is dict
                and proof.get("receipt_sha256") == primary_record["sha256"]
                and proof.get("storage_uri") == primary["storage_uri"]
                and proof.get("bucket") == primary["bucket"]
                and proof.get("key") == primary["key"]
                and proof.get("version_id") == primary["version_id"],
                f"cleanup primary trust {phase} binding differs")

    identity = {
        "run_id": run_id, "candidate_image_id": candidate,
        "release_pair_sha256": pair,
        "primary_trust_receipt_sha256": primary_record["sha256"],
        "primary_trust_intent_sha256": primary_intent_record["sha256"],
        "primary_bucket_create_intent_sha256": primary_bucket_record["sha256"],
        "cleanup_sha256sums_sha256": sha256_bytes(checksum_raw),
        "cleanup_report_sha256": report_record["sha256"],
        "aws_region": region, "aws_profile": profile,
        "account_id": account, "principal_prefix": prefix,
        "primary_bucket": primary["bucket"],
        "primary_retention_days": primary["retention_days"],
        "primary_cleanup_max_seconds": primary["cleanup_max_seconds"],
        "primary_audit_retention_days": primary["audit_retention_days"],
        "publisher_source_sha256": sha256_bytes(canonical(observed_source)),
    }
    return identity, primary_raw, report


def expected_metadata(value: dict[str, Any]) -> dict[str, str]:
    return {
        "run-id": value["run_id"],
        "candidate-image-id": value["candidate_image_id"],
        "release-pair-sha256": value["release_pair_sha256"],
        "primary-trust-receipt-sha256": value["primary_trust_receipt_sha256"],
        "primary-trust-intent-sha256": value["primary_trust_intent_sha256"],
        "primary-bucket-create-intent-sha256": value[
            "primary_bucket_create_intent_sha256"
        ],
        "cleanup-sha256sums-sha256": value["cleanup_sha256sums_sha256"],
        "cleanup-report-sha256": value["cleanup_report_sha256"],
        "publish-attempt-id": value["publish_attempt_id"],
        "publish-intent-sha256": value["publish_intent_sha256"],
        "publisher-source-sha256": value["publisher_source_sha256"],
        "aws-cli-sha256": value["aws_cli_sha256"],
        "aws-ca-sha256": value["aws_ca_sha256"],
        "uploader-principal-arn": value["principal_arn"],
    }


def validate_receipt_shape(value: Any) -> dict[str, Any]:
    require(type(value) is dict and set(value) == RECEIPT_FIELDS,
            "cleanup WORM receipt fields differ")
    require(value.get("schema") == SCHEMA and value.get("status") == "passed",
            "cleanup WORM receipt schema or status differs")
    require(type(value.get("run_id")) is str and RUN_ID.fullmatch(value["run_id"]),
            "cleanup WORM receipt run ID is invalid")
    require(type(value.get("candidate_image_id")) is str
            and IMAGE_ID.fullmatch(value["candidate_image_id"]),
            "cleanup WORM receipt candidate is invalid")
    for name in (
        "release_pair_sha256", "primary_trust_receipt_sha256",
        "primary_trust_intent_sha256",
        "primary_bucket_create_intent_sha256",
        "cleanup_sha256sums_sha256", "cleanup_report_sha256",
        "object_sha256", "publish_attempt_id", "publish_intent_sha256",
        "publisher_source_sha256", "aws_cli_sha256", "aws_ca_sha256",
    ):
        require(type(value.get(name)) is str and SHA256.fullmatch(value[name]),
                f"cleanup WORM receipt {name} is invalid")
    require(type(value.get("aws_region")) is str and REGION.fullmatch(value["aws_region"])
            and value.get("aws_profile") == "default",
            "cleanup WORM receipt AWS selector is invalid")
    require(type(value.get("account_id")) is str
            and ACCOUNT_ID.fullmatch(value["account_id"]),
            "cleanup WORM receipt account is invalid")
    require(type(value.get("retention_days")) is int
            and not isinstance(value["retention_days"], bool)
            and 366 <= value["retention_days"] <= 3650
            and type(value.get("audit_retention_days")) is int
            and not isinstance(value["audit_retention_days"], bool)
            and 365 <= value["audit_retention_days"] <= 3650
            and value["retention_days"] > value["audit_retention_days"],
            "cleanup WORM receipt retention budgets are invalid")
    require(type(value.get("principal_arn")) is str
            and value["principal_arn"].startswith(
                f"arn:aws:sts::{value['account_id']}:assumed-role/"
            ) and not any(ch.isspace() for ch in value["principal_arn"]),
            "cleanup WORM receipt principal is invalid")
    require(valid_bucket_name(value.get("bucket")),
            "cleanup WORM receipt bucket is invalid")
    require(type(value.get("key")) is str and KEY.fullmatch(value["key"])
            and ".." not in Path(value["key"]).parts,
            "cleanup WORM receipt key is invalid")
    require(value.get("storage_uri") == f"s3://{value['bucket']}/{value['key']}",
            "cleanup WORM receipt URI differs")
    require(type(value.get("version_id")) is str
            and value["version_id"] not in ("", "null", "pending")
            and len(value["version_id"]) <= 1024
            and not any(ch.isspace() for ch in value["version_id"]),
            "cleanup WORM receipt version ID is invalid")
    require(type(value.get("object_size_bytes")) is int
            and not isinstance(value["object_size_bytes"], bool)
            and 0 < value["object_size_bytes"] <= PUT_OBJECT_MAX_BYTES,
            "cleanup WORM receipt object size is invalid")
    require(type(value.get("metadata")) is dict
            and set(value["metadata"]) == METADATA_FIELDS
            and value["metadata"] == expected_metadata(value),
            "cleanup WORM receipt metadata differs")
    require(value.get("retention_mode") == "COMPLIANCE",
            "cleanup WORM receipt retention mode differs")
    recorded = parse_time(value.get("recorded_at"), "cleanup WORM recorded_at")
    retained = parse_time(value.get("retention_until"), "cleanup WORM retention_until")
    require(retained > recorded and retained > dt.datetime.now(dt.timezone.utc)
            and retained - recorded
            >= dt.timedelta(days=value["audit_retention_days"])
            and retained - recorded <= dt.timedelta(days=3651),
            "cleanup WORM receipt retention is not active")
    return value


def validate_head(head: Any, receipt: dict[str, Any], label: str) -> dict[str, Any]:
    expected_checksum = base64.b64encode(
        bytes.fromhex(receipt["object_sha256"]),
    ).decode()
    require(type(head) is dict
            and head.get("VersionId") == receipt["version_id"]
            and type(head.get("ContentLength")) is int
            and not isinstance(head.get("ContentLength"), bool)
            and head.get("ContentLength") == receipt["object_size_bytes"]
            and head.get("ChecksumSHA256") == expected_checksum
            and head.get("ChecksumType") == "FULL_OBJECT"
            and head.get("Metadata") == receipt["metadata"]
            and head.get("ObjectLockMode") == "COMPLIANCE"
            and parse_time(head.get("ObjectLockRetainUntilDate"), f"{label} retention")
            == parse_time(receipt["retention_until"], "cleanup receipt retention")
            and head.get("DeleteMarker") in (None, False)
            and type(head.get("DeleteMarker")) in (type(None), bool)
            and head.get("MissingMeta") in (None, 0)
            and type(head.get("MissingMeta")) in (type(None), int),
            f"{label} differs from the cleanup receipt")
    return head


def aws_base(profile: str, region: str, service: str, operation: str) -> list[str]:
    try:
        return release_worm.aws_base(profile, region, service, operation)
    except release_worm.WormError as error:
        raise CleanupWormError(str(error)) from error


def command_json(row: dict[str, Any], label: str) -> Any:
    try:
        return release_worm.command_json(row, label)
    except release_worm.WormError as error:
        raise CleanupWormError(str(error)) from error


def verify_online(
    receipt: dict[str, Any], *, principal_prefix: str,
    execute: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    validate_receipt_shape(receipt)
    account = receipt["account_id"]
    region = receipt["aws_region"]
    profile = receipt["aws_profile"]
    evidence: dict[str, Any] = {}
    identity_row = execute(aws_base(profile, region, "sts", "get-caller-identity"), 30)
    identity = command_json(identity_row, "cleanup WORM caller identity")
    require(type(identity) is dict and identity.get("Account") == account
            and type(identity.get("Arn")) is str
            and identity["Arn"].startswith(principal_prefix)
            and receipt["principal_arn"].startswith(principal_prefix),
            "cleanup WORM online AWS identity differs")
    evidence["identity"] = {"command": identity_row, "value": identity}
    try:
        evidence["bucket"] = release_worm.verify_bucket_controls(
            bucket=receipt["bucket"], region=region, profile=profile,
            expected_account_id=account, execute=execute,
        )
    except release_worm.WormError as error:
        raise CleanupWormError(f"cleanup WORM bucket verification failed: {error}") from error
    object_args = [
        "--bucket", receipt["bucket"], "--key", receipt["key"],
        "--version-id", receipt["version_id"],
        "--expected-bucket-owner", account,
    ]
    head_row = execute(
        aws_base(profile, region, "s3api", "head-object")
        + object_args + ["--checksum-mode", "ENABLED"], 60,
    )
    head = command_json(head_row, "cleanup WORM exact-version HEAD")
    validate_head(head, receipt, "cleanup WORM exact-version HEAD")
    evidence["object_head"] = {"command": head_row, "value": head}
    retention_row = execute(
        aws_base(profile, region, "s3api", "get-object-retention")
        + object_args, 30,
    )
    retention = command_json(retention_row, "cleanup WORM object retention")
    retention_value = retention.get("Retention") if type(retention) is dict else None
    require(type(retention_value) is dict
            and retention_value.get("Mode") == "COMPLIANCE"
            and parse_time(
                retention_value.get("RetainUntilDate"),
                "cleanup WORM live retention",
            ) == parse_time(receipt["retention_until"], "cleanup receipt retention"),
            "cleanup WORM live retention differs")
    evidence["object_retention"] = {
        "command": retention_row, "value": retention,
    }
    return evidence


def verify_primary_online(
    receipt: dict[str, Any], *, account_id: str, principal_prefix: str,
    execute: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    """Revalidate the exact immutable primary archive version online."""
    try:
        evidence = release_worm.verify_receipt_online(
            receipt, expected_account_id=account_id,
            expected_principal_prefix=principal_prefix, execute=execute,
        )
    except release_worm.WormError as error:
        raise CleanupWormError(
            f"primary WORM exact-version online verification failed: {error}",
        ) from error
    require(type(evidence) is dict and bool(evidence)
            and all(type(record) is dict
                    and set(record) == {"command", "value"}
                    for record in evidence.values()),
            "primary WORM online evidence fields differ")
    return evidence


def require_primary_remaining_retention(
    receipt: dict[str, Any], label: str,
) -> None:
    retained = parse_time(
        receipt.get("retention_until"), "primary WORM retention_until",
    )
    cleanup_seconds = receipt.get("cleanup_max_seconds")
    audit_days = receipt.get("audit_retention_days")
    require(type(cleanup_seconds) is int
            and not isinstance(cleanup_seconds, bool)
            and cleanup_seconds >= 1800
            and type(audit_days) is int
            and not isinstance(audit_days, bool)
            and audit_days >= 365,
            f"{label} primary WORM retention budgets are invalid")
    required = dt.timedelta(
        seconds=cleanup_seconds,
        days=audit_days,
    )
    require(retained - dt.datetime.now(dt.timezone.utc) >= required,
            f"{label} primary WORM remaining retention does not cover "
            "cleanup publication and audit")


def online_evidence_values(evidence: dict[str, Any]) -> dict[str, Any]:
    return {name: record["value"] for name, record in sorted(evidence.items())}


def prepare_output(path: Path, label: str) -> cleanup_worm_bundle.OutputBinding:
    try:
        binding = cleanup_worm_bundle.bind_output(path)
    except (cleanup_worm_bundle.CleanupBundleError, OSError) as error:
        raise CleanupWormError(f"cannot bind cleanup WORM {label} output: {error}") from error
    binding.verify_parent()
    return binding


def sample_output(binding: cleanup_worm_bundle.OutputBinding) -> OutputSample:
    binding.verify_parent()
    metadata = cleanup_worm_bundle.stat_at(binding)
    if metadata is None:
        return None
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid,
        metadata.st_gid, metadata.st_nlink, metadata.st_size,
        metadata.st_mtime_ns, metadata.st_ctime_ns,
    )


def require_output_sample(
    binding: cleanup_worm_bundle.OutputBinding,
    expected: OutputSample,
    label: str,
) -> None:
    require(sample_output(binding) == expected,
            f"cleanup WORM {label} state changed after path validation")


def require_descriptor_sample(
    metadata: os.stat_result, expected: OutputSample, label: str,
) -> None:
    observed: OutputSample = (
        metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid,
        metadata.st_gid, metadata.st_nlink, metadata.st_size,
        metadata.st_mtime_ns, metadata.st_ctime_ns,
    )
    require(expected is None or observed == expected,
            f"cleanup WORM {label} identity changed after path validation")


def write_all(descriptor: int, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        written = os.write(descriptor, data[offset:])
        require(written > 0, "cleanup WORM output write made no progress")
        offset += written


def verify_json_descriptor(
    descriptor: int, raw: bytes, label: str, *, expected_links: int,
) -> os.stat_result:
    metadata = os.fstat(descriptor)
    require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid()
            and metadata.st_nlink == expected_links
            and stat.S_IMODE(metadata.st_mode) == 0o444
            and metadata.st_size == len(raw),
            f"cleanup WORM {label} descriptor identity differs")
    chunks: list[bytes] = []
    offset = 0
    while offset <= len(raw):
        block = os.pread(descriptor, min(1024 * 1024, len(raw) + 1 - offset), offset)
        if not block:
            break
        chunks.append(block)
        offset += len(block)
    observed = b"".join(chunks)
    after = os.fstat(descriptor)
    require(observed == raw and sha256_bytes(observed) == sha256_bytes(raw)
            and (metadata.st_dev, metadata.st_ino, metadata.st_size,
                 metadata.st_mtime_ns, metadata.st_ctime_ns, metadata.st_nlink)
            == (after.st_dev, after.st_ino, after.st_size,
                after.st_mtime_ns, after.st_ctime_ns, after.st_nlink),
            f"cleanup WORM {label} descriptor bytes differ")
    return after


def verify_named_json(
    binding: cleanup_worm_bundle.OutputBinding,
    source_descriptor: int, raw: bytes, label: str,
) -> None:
    binding.verify_parent()
    named_descriptor = os.open(
        binding.path.name,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0),
        dir_fd=binding.parent_descriptor,
    )
    try:
        source = os.fstat(source_descriptor)
        named = verify_json_descriptor(
            named_descriptor, raw, label, expected_links=1,
        )
        require((source.st_dev, source.st_ino) == (named.st_dev, named.st_ino)
                and source.st_nlink == 1,
                f"published cleanup WORM {label} name differs from descriptor")
    finally:
        os.close(named_descriptor)


def link_anonymous(
    descriptor: int, parent_descriptor: int, name: str,
) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    linkat = libc.linkat
    linkat.argtypes = [
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
        ctypes.c_int,
    ]
    linkat.restype = ctypes.c_int
    result = linkat(
        descriptor, ctypes.c_char_p(b""), parent_descriptor,
        ctypes.c_char_p(os.fsencode(name)), AT_EMPTY_PATH,
    )
    if result != 0:
        value = ctypes.get_errno()
        if value not in {errno.ENOENT, errno.EPERM}:
            raise OSError(value, os.strerror(value), name)
        os.link(
            f"/proc/self/fd/{descriptor}", name,
            dst_dir_fd=parent_descriptor, follow_symlinks=True,
        )


def write_json_no_clobber(
    binding: cleanup_worm_bundle.OutputBinding,
    value: dict[str, Any], label: str,
) -> tuple[bytes, str]:
    binding.verify_parent()
    require(cleanup_worm_bundle.stat_at(binding) is None,
            f"cleanup WORM {label} already exists: {binding.path}")
    raw = json.dumps(
        value, indent=2, sort_keys=True, allow_nan=False,
    ).encode() + b"\n"
    descriptor: int | None = None
    published = False
    try:
        temporary_flag = getattr(os, "O_TMPFILE", 0)
        require(temporary_flag != 0,
                f"cleanup WORM {label} requires O_TMPFILE")
        descriptor = os.open(
            ".", os.O_RDWR | temporary_flag | getattr(os, "O_CLOEXEC", 0),
            0o400, dir_fd=binding.parent_descriptor,
        )
        write_all(descriptor, raw)
        os.fchmod(descriptor, 0o444)
        os.fsync(descriptor)
        verify_json_descriptor(
            descriptor, raw, label, expected_links=0,
        )
        try:
            link_anonymous(
                descriptor, binding.parent_descriptor, binding.path.name,
            )
            published = True
        except OSError as error:
            if error.errno == errno.EEXIST:
                raise CleanupWormError(
                    f"cleanup WORM {label} appeared during publication",
                ) from error
            raise CleanupWormError(
                f"cleanup WORM {label} anonymous publication is unavailable: "
                f"{error}",
            ) from error
        os.fsync(binding.parent_descriptor)
        verify_named_json(binding, descriptor, raw, label)
        return raw, sha256_bytes(raw)
    except BaseException as error:
        # Never use a stat-then-unlink cleanup for a published basename.  The
        # anonymous case disappears on close; a linked residue is deliberately
        # retained for review so no racing unknown file is erased.
        if published:
            raise CleanupWormError(
                f"cleanup WORM {label} publication failed ({error}); "
                "published residue was preserved",
            ) from error
        if isinstance(error, CleanupWormError) or not isinstance(error, Exception):
            raise
        raise CleanupWormError(
            f"cleanup WORM {label} failed before publication: {error}",
        ) from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def read_json_bound(
    binding: cleanup_worm_bundle.OutputBinding, label: str,
    expected_sample: OutputSample = None,
) -> tuple[dict[str, Any], bytes, str]:
    binding.verify_parent()
    try:
        descriptor = os.open(
            binding.path.name,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=binding.parent_descriptor,
        )
    except OSError as error:
        raise CleanupWormError(f"cannot open cleanup WORM {label}: {error}") from error
    try:
        before = os.fstat(descriptor)
        require_descriptor_sample(before, expected_sample, label)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o444,
                f"cleanup WORM {label} identity or mode is unsafe")
        chunks: list[bytes] = []
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            chunks.append(block)
        after = os.fstat(descriptor)
        raw = b"".join(chunks)
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                and len(raw) == before.st_size,
                f"cleanup WORM {label} changed while read")
        value = strict_json(raw, f"cleanup WORM {label}")
        require(type(value) is dict, f"cleanup WORM {label} is not an object")
        return value, raw, sha256_bytes(raw)
    finally:
        os.close(descriptor)


def open_bundle_bound(
    binding: cleanup_worm_bundle.OutputBinding,
    expected_sha256: str, expected_size: int,
    expected_sample: OutputSample = None,
) -> int:
    binding.verify_parent()
    descriptor = os.open(
        binding.path.name,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0),
        dir_fd=binding.parent_descriptor,
    )
    try:
        metadata = os.fstat(descriptor)
        require_descriptor_sample(metadata, expected_sample, "bundle")
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid()
                and metadata.st_nlink == 1
                and stat.S_IMODE(metadata.st_mode) == 0o444,
                "cleanup WORM bundle identity or mode is unsafe")
        digest, size = cleanup_worm_bundle.hash_fd(descriptor)
        require(digest == expected_sha256 and size == expected_size,
                "persisted cleanup WORM bundle differs")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def validate_output_paths(
    cleanup_root: Path, primary_receipt: Path, bundle_output: Path,
    receipt_output: Path, *, resume: bool,
) -> tuple[
    Path, Path, Path, cleanup_worm_bundle.OutputBinding,
    cleanup_worm_bundle.OutputBinding, cleanup_worm_bundle.OutputBinding,
    tuple[OutputSample, OutputSample, OutputSample],
]:
    require(type(resume) is bool, "cleanup WORM resume selector is invalid")
    cleanup_root = cleanup_root.resolve(strict=True)
    primary_receipt = primary_receipt.resolve(strict=True)
    bundle_output = bundle_output.parent.resolve() / bundle_output.name
    receipt_output = receipt_output.parent.resolve() / receipt_output.name
    intent_output = receipt_output.with_name(receipt_output.name + ".intent.json")
    outputs = (bundle_output, receipt_output, intent_output)
    for output in outputs:
        require(output != primary_receipt, "cleanup WORM output overlaps primary receipt")
        try:
            output.relative_to(cleanup_root)
        except ValueError:
            pass
        else:
            raise CleanupWormError("cleanup WORM output is inside cleanup evidence")
    require(len(set(outputs)) == 3,
            "cleanup WORM outputs overlap each other")
    require(not any(left in right.parents
                    for left in outputs for right in outputs if left != right),
            "cleanup WORM outputs must not be ancestors of each other")
    bundle = prepare_output(bundle_output, "bundle")
    try:
        receipt = prepare_output(receipt_output, "receipt")
        intent = prepare_output(intent_output, "intent")
    except BaseException:
        bundle.close()
        if "receipt" in locals():
            receipt.close()
        raise
    try:
        bundle_sample = sample_output(bundle)
        receipt_sample = sample_output(receipt)
        intent_sample = sample_output(intent)
        bundle_exists = bundle_sample is not None
        receipt_exists = receipt_sample is not None
        intent_exists = intent_sample is not None
        if resume:
            require(bundle_exists,
                    "cleanup WORM resume has no deterministic bundle")
            require(not intent_exists or bundle_exists,
                    "cleanup WORM resume intent has no bundle")
            require(not receipt_exists or intent_exists,
                    "cleanup WORM resume receipt has no durable intent")
        else:
            require(not bundle_exists and not receipt_exists and not intent_exists,
                    "fresh cleanup WORM publication outputs already exist")
        return (
            bundle_output, receipt_output, intent_output,
            bundle, receipt, intent,
            (bundle_sample, receipt_sample, intent_sample),
        )
    except BaseException:
        bundle.close()
        receipt.close()
        intent.close()
        raise


def intent_static(
    identity: dict[str, Any], bundle: dict[str, Any], *,
    bucket: str, key: str, region: str, profile: str,
    retention_days: int, audit_retention_days: int,
    publisher_source_sha256: str,
    aws_cli_sha256: str, aws_ca_sha256: str,
) -> dict[str, Any]:
    return {
        "run_id": identity["run_id"],
        "candidate_image_id": identity["candidate_image_id"],
        "release_pair_sha256": identity["release_pair_sha256"],
        "primary_trust_receipt_sha256": identity[
            "primary_trust_receipt_sha256"
        ],
        "primary_trust_intent_sha256": identity[
            "primary_trust_intent_sha256"
        ],
        "primary_bucket_create_intent_sha256": identity[
            "primary_bucket_create_intent_sha256"
        ],
        "cleanup_sha256sums_sha256": identity["cleanup_sha256sums_sha256"],
        "cleanup_report_sha256": identity["cleanup_report_sha256"],
        "account_id": identity["account_id"],
        "principal_prefix": identity["principal_prefix"],
        "publisher_source_sha256": publisher_source_sha256,
        "aws_cli_sha256": aws_cli_sha256,
        "aws_ca_sha256": aws_ca_sha256,
        "aws_region": region, "aws_profile": profile,
        "bucket": bucket, "key": key,
        "object_sha256": bundle["sha256"],
        "object_size_bytes": bundle["size_bytes"],
        "retention_days": retention_days,
        "audit_retention_days": audit_retention_days,
    }


def validate_intent(
    value: Any, static: dict[str, Any], required_retention: dt.timedelta,
) -> dict[str, Any]:
    require(type(value) is dict and set(value) == INTENT_FIELDS,
            "cleanup WORM intent fields differ")
    require(value.get("schema") == INTENT_SCHEMA
            and value.get("status") == "prepared",
            "cleanup WORM intent schema or status differs")
    require(all(value.get(name) == expected for name, expected in static.items()),
            "cleanup WORM intent bindings differ")
    require(type(value.get("publish_attempt_id")) is str
            and SHA256.fullmatch(value["publish_attempt_id"]),
            "cleanup WORM publish attempt ID is invalid")
    uploader = value.get("uploader_principal_arn")
    require(type(uploader) is str
            and uploader.startswith(static["principal_prefix"])
            and not any(character.isspace() for character in uploader),
            "cleanup WORM intent uploader principal is invalid")
    created = parse_time(value.get("created_at"), "cleanup WORM intent created_at")
    retained = parse_time(
        value.get("retention_until"), "cleanup WORM intent retention_until",
    )
    require(retained == created + dt.timedelta(days=value["retention_days"])
            and retained - dt.datetime.now(dt.timezone.utc) >= required_retention,
            "cleanup WORM intent retention is insufficient")
    return value


def exact_key_history(
    provisional: dict[str, Any], *, execute: Callable[..., dict[str, Any]],
) -> tuple[list[tuple[str, str]], list[str]]:
    listed_row = execute(
        aws_base(
            provisional["aws_profile"], provisional["aws_region"],
            "s3api", "list-object-versions",
        ) + [
            "--bucket", provisional["bucket"], "--prefix", provisional["key"],
            "--expected-bucket-owner", provisional["account_id"],
            "--page-size", str(MAX_RECONCILE_LIST_ITEMS),
            "--max-items", str(MAX_RECONCILE_LIST_ITEMS),
        ], 60,
    )
    listed = command_json(listed_row, "cleanup WORM object-version inventory")
    require(type(listed) is dict
            and (listed.get("IsTruncated") is None
                 or listed.get("IsTruncated") is False)
            and listed.get("NextToken") is None,
            "cleanup WORM object-version inventory is invalid or truncated")
    histories: list[tuple[str, str]] = []
    versions: list[str] = []
    for field, kind in (("Versions", "version"),
                        ("DeleteMarkers", "delete-marker")):
        rows = listed.get(field, [])
        require(type(rows) is list,
                f"cleanup WORM object-version {field} inventory is invalid")
        for item in rows:
            require(type(item) is dict
                    and type(item.get("Key")) is str
                    and type(item.get("VersionId")) is str
                    and item["VersionId"] not in ("", "null")
                    and len(item["VersionId"]) <= 1024
                    and not any(character.isspace()
                                for character in item["VersionId"]),
                    f"cleanup WORM object-version {field} row is invalid")
            if item["Key"] != provisional["key"]:
                continue
            histories.append((kind, item["VersionId"]))
            if kind == "version":
                versions.append(item["VersionId"])
    require(len(set(histories)) == len(histories),
            "cleanup WORM object-version inventory has duplicate rows")
    require(len(histories) <= MAX_EXACT_KEY_HISTORY,
            "cleanup WORM exact-key version history exceeds recovery bound")
    return histories, versions


def recover_uploaded_object(
    provisional: dict[str, Any], *, principal_prefix: str,
    execute: Callable[..., dict[str, Any]],
) -> dict[str, Any] | None:
    histories, versions = exact_key_history(provisional, execute=execute)
    if not histories:
        return None

    matches: list[dict[str, Any]] = []
    for version_id in versions:
        row = execute(
            aws_base(
                provisional["aws_profile"], provisional["aws_region"],
                "s3api", "head-object",
            ) + [
                "--bucket", provisional["bucket"], "--key", provisional["key"],
                "--version-id", version_id,
                "--expected-bucket-owner", provisional["account_id"],
                "--checksum-mode", "ENABLED",
            ], 60,
        )
        head = command_json(
            row, f"cleanup WORM immutable version {version_id} HEAD",
        )
        require(type(head) is dict and head.get("VersionId") == version_id
                and type(head.get("Metadata")) is dict,
                f"cleanup WORM immutable version {version_id} HEAD is invalid")
        attempt = head["Metadata"].get("publish-attempt-id")
        require(type(attempt) is str and SHA256.fullmatch(attempt),
                f"cleanup WORM immutable version {version_id} has no valid nonce")
        if attempt != provisional["publish_attempt_id"]:
            continue
        require(head["Metadata"].get("publish-intent-sha256")
                == provisional["publish_intent_sha256"],
                "cleanup WORM history reused the nonce with another intent")
        receipt = dict(provisional)
        receipt["version_id"] = version_id
        receipt["recorded_at"] = utc()
        receipt = validate_receipt_shape(receipt)
        require(receipt["principal_arn"].startswith(principal_prefix),
                "cleanup WORM recovered principal differs")
        validate_head(
            head, receipt,
            f"cleanup WORM immutable version {version_id} HEAD",
        )
        matches.append(receipt)
    require(len(matches) == 1,
            "cleanup WORM history does not contain exactly one matching version")
    return matches[0]


def require_unique_receipt_history(
    receipt: dict[str, Any], *, execute: Callable[..., dict[str, Any]],
) -> None:
    histories, versions = exact_key_history(receipt, execute=execute)
    require(histories == [("version", receipt["version_id"])]
            and versions == [receipt["version_id"]],
            "cleanup WORM first receipt requires one data version and no delete marker")


def ambiguous_upload_result(row: dict[str, Any]) -> bool:
    return release_worm.ambiguous_upload_result(row)


def exact_precondition_failure(row: dict[str, Any]) -> bool:
    return release_worm.exact_precondition_failure(row)


@contextlib.contextmanager
def managed_bindings(*bindings: cleanup_worm_bundle.OutputBinding):
    try:
        yield
    finally:
        for binding in reversed(bindings):
            binding.close()


def publish(
    cleanup_root: Path, primary_receipt: Path, bundle_output: Path,
    receipt_output: Path, *, bucket: str, key: str, region: str,
    profile: str, retention_days: int, audit_retention_days: int,
    resume: bool = False,
    execute: Callable[..., dict[str, Any]] = release_worm.run_command,
    phase_changed: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    require(type(resume) is bool, "cleanup WORM resume selector is invalid")
    require(valid_bucket_name(bucket), "cleanup WORM bucket is invalid")
    require(type(key) is str and KEY.fullmatch(key)
            and not PurePosixPath(key).is_absolute()
            and PurePosixPath(key).as_posix() == key
            and "." not in PurePosixPath(key).parts
            and ".." not in PurePosixPath(key).parts,
            "cleanup WORM key is invalid")
    require(type(region) is str and REGION.fullmatch(region),
            "cleanup WORM region is invalid")
    require(profile == "default",
            "only isolated instance-role AWS profile default is supported")
    require(type(retention_days) is int and not isinstance(retention_days, bool)
            and 366 <= retention_days <= 3650,
            "cleanup WORM retention days is invalid")
    require(type(audit_retention_days) is int
            and not isinstance(audit_retention_days, bool)
            and 365 <= audit_retention_days <= 3650,
            "cleanup WORM audit retention days is invalid")
    required_retention = dt.timedelta(days=audit_retention_days)
    require(retention_days > audit_retention_days
            and dt.timedelta(days=retention_days) >= required_retention,
            "cleanup WORM retention does not cover audit retention")

    cleanup_root = Path(cleanup_root).resolve(strict=True)
    primary_receipt = Path(primary_receipt).resolve(strict=True)
    identity, _primary_raw, _cleanup_report = validate_cleanup_inputs(
        cleanup_root, primary_receipt,
    )
    primary_receipt_value = validate_primary_receipt(
        strict_json(_primary_raw, "primary WORM receipt"),
    )
    require(region == identity["aws_region"] and profile == identity["aws_profile"],
            "cleanup WORM AWS selectors differ from the archived release")
    require(bucket == identity["primary_bucket"],
            "cleanup WORM bucket differs from the primary WORM bucket")
    require(identity["run_id"] in PurePosixPath(key).parts,
            "cleanup WORM key does not contain the exact formal run ID")
    require(retention_days == identity["primary_retention_days"]
            and audit_retention_days == identity["primary_audit_retention_days"],
            "cleanup WORM retention budgets differ from the primary WORM receipt")
    (
        bundle_output, receipt_output, intent_output,
        bundle_binding, receipt_binding, intent_binding,
        initial_output_samples,
    ) = validate_output_paths(
        cleanup_root, primary_receipt, Path(bundle_output), Path(receipt_output),
        resume=resume,
    )
    with managed_bindings(bundle_binding, receipt_binding, intent_binding):
        initial_bundle_sample, initial_receipt_sample, initial_intent_sample = (
            initial_output_samples
        )
        for binding, expected, label in (
            (bundle_binding, initial_bundle_sample, "bundle"),
            (receipt_binding, initial_receipt_sample, "receipt"),
            (intent_binding, initial_intent_sample, "intent"),
        ):
            require_output_sample(binding, expected, label)
        try:
            bundle = cleanup_worm_bundle.build_bundle(
                cleanup_root, primary_receipt,
                None if resume else bundle_output,
            )
        except cleanup_worm_bundle.CleanupBundleError as error:
            raise CleanupWormError(f"cannot build cleanup WORM bundle: {error}") from error
        require(bundle["cleanup_sha256sums_sha256"]
                == identity["cleanup_sha256sums_sha256"]
                and bundle["primary_trust_receipt_sha256"]
                == identity["primary_trust_receipt_sha256"]
                and bundle["primary_trust_intent_sha256"]
                == identity["primary_trust_intent_sha256"]
                and bundle["primary_bucket_create_intent_sha256"]
                == identity["primary_bucket_create_intent_sha256"],
                "cleanup WORM bundle identity differs")
        require(type(bundle.get("size_bytes")) is int
                and 0 < bundle["size_bytes"] <= PUT_OBJECT_MAX_BYTES,
                "cleanup WORM bundle exceeds PutObject limit")
        bound_bundle_sample = (
            initial_bundle_sample if resume else sample_output(bundle_binding)
        )
        require(bound_bundle_sample is not None,
                "cleanup WORM bundle was not durably published")
        bundle_descriptor = open_bundle_bound(
            bundle_binding, bundle["sha256"], bundle["size_bytes"],
            bound_bundle_sample,
        )
        try:
            try:
                cli_trust, ca_trust = release_worm.trusted_aws_runtime()
            except release_worm.WormError as error:
                raise CleanupWormError(f"cannot pin AWS runtime: {error}") from error
            source_sha256 = publisher_source_sha256()
            require(source_sha256 == identity["publisher_source_sha256"],
                    "cleanup WORM publisher sources differ from archived release")
            caller_row = execute(
                aws_base(profile, region, "sts", "get-caller-identity"), 30,
            )
            caller = command_json(caller_row, "cleanup WORM caller identity")
            arn = caller.get("Arn") if type(caller) is dict else None
            require(type(caller) is dict
                    and caller.get("Account") == identity["account_id"]
                    and type(arn) is str
                    and arn.startswith(identity["principal_prefix"])
                    and not any(character.isspace() for character in arn),
                    "cleanup WORM caller is outside archived AWS policy")
            primary_online_initial = verify_primary_online(
                primary_receipt_value, account_id=identity["account_id"],
                principal_prefix=identity["principal_prefix"], execute=execute,
            )
            require_primary_remaining_retention(
                primary_receipt_value, "initial",
            )
            static = intent_static(
                identity, bundle, bucket=bucket, key=key, region=region,
                profile=profile, retention_days=retention_days,
                audit_retention_days=audit_retention_days,
                publisher_source_sha256=source_sha256,
                aws_cli_sha256=cli_trust.sha256, aws_ca_sha256=ca_trust.sha256,
            )
            if initial_intent_sample is not None:
                intent, intent_raw, intent_sha256 = read_json_bound(
                    intent_binding, "intent", initial_intent_sample,
                )
                bound_intent_sample = initial_intent_sample
            else:
                created = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
                intent = {
                    "schema": INTENT_SCHEMA, "status": "prepared",
                    "created_at": utc(created),
                    "publish_attempt_id": secrets.token_hex(32),
                    "uploader_principal_arn": arn,
                    "retention_until": utc(
                        created + dt.timedelta(days=retention_days),
                    ),
                    **static,
                }
                intent_raw, intent_sha256 = write_json_no_clobber(
                    intent_binding, intent, "intent",
                )
                bound_intent_sample = sample_output(intent_binding)
                require(bound_intent_sample is not None,
                        "cleanup WORM intent was not durably published")
                persisted, persisted_raw, persisted_sha = read_json_bound(
                    intent_binding, "intent", bound_intent_sample,
                )
                require(persisted == intent and persisted_raw == intent_raw
                        and persisted_sha == intent_sha256,
                        "persisted cleanup WORM intent differs")
            intent = validate_intent(intent, static, required_retention)
            require(intent["uploader_principal_arn"] == arn or resume,
                    "cleanup WORM fresh intent uploader differs")
            retained = parse_time(
                intent["retention_until"], "cleanup WORM retention_until",
            )
            provisional = {
                "schema": SCHEMA, "status": "passed",
                "run_id": identity["run_id"],
                "candidate_image_id": identity["candidate_image_id"],
                "release_pair_sha256": identity["release_pair_sha256"],
                "primary_trust_receipt_sha256": identity[
                    "primary_trust_receipt_sha256"
                ],
                "primary_trust_intent_sha256": identity[
                    "primary_trust_intent_sha256"
                ],
                "primary_bucket_create_intent_sha256": identity[
                    "primary_bucket_create_intent_sha256"
                ],
                "cleanup_sha256sums_sha256": identity[
                    "cleanup_sha256sums_sha256"
                ],
                "cleanup_report_sha256": identity["cleanup_report_sha256"],
                "publish_attempt_id": intent["publish_attempt_id"],
                "publish_intent_sha256": intent_sha256,
                "publisher_source_sha256": source_sha256,
                "aws_cli_sha256": cli_trust.sha256,
                "aws_ca_sha256": ca_trust.sha256,
                "retention_days": intent["retention_days"],
                "audit_retention_days": intent["audit_retention_days"],
                "aws_region": region, "aws_profile": profile,
                "account_id": identity["account_id"],
                "principal_arn": intent["uploader_principal_arn"],
                "storage_uri": f"s3://{bucket}/{key}",
                "bucket": bucket, "key": key, "version_id": "pending",
                "object_sha256": bundle["sha256"],
                "object_size_bytes": bundle["size_bytes"],
                "retention_mode": "COMPLIANCE",
                "retention_until": utc(retained), "recorded_at": utc(),
            }
            provisional["metadata"] = expected_metadata(provisional)
            require(publisher_source_sha256() == source_sha256,
                    "cleanup WORM publisher sources changed before verification")
            try:
                release_worm.verify_bucket_controls(
                    bucket=bucket, region=region, profile=profile,
                    expected_account_id=identity["account_id"], execute=execute,
                )
            except release_worm.WormError as error:
                raise CleanupWormError(
                    f"cleanup WORM bucket controls failed: {error}",
                ) from error

            persisted_intent, persisted_intent_raw, persisted_intent_sha = (
                read_json_bound(intent_binding, "intent", bound_intent_sample)
            )
            require(persisted_intent == intent
                    and persisted_intent_raw == intent_raw
                    and persisted_intent_sha == intent_sha256,
                    "cleanup WORM intent changed before upload")
            bundle_sha, bundle_size = cleanup_worm_bundle.hash_fd(bundle_descriptor)
            require(bundle_sha == bundle["sha256"]
                    and bundle_size == bundle["size_bytes"],
                    "cleanup WORM bundle changed before upload")
            require_descriptor_sample(
                os.fstat(bundle_descriptor), bound_bundle_sample, "bundle",
            )
            require_output_sample(bundle_binding, bound_bundle_sample, "bundle")
            require_output_sample(intent_binding, bound_intent_sample, "intent")
            require_output_sample(
                receipt_binding, initial_receipt_sample, "receipt",
            )
            checksum_b64 = base64.b64encode(
                bytes.fromhex(bundle["sha256"]),
            ).decode()
            upload = aws_base(profile, region, "s3api", "put-object") + [
                "--bucket", bucket, "--key", key,
                "--body", f"/proc/self/fd/{bundle_descriptor}",
                "--expected-bucket-owner", identity["account_id"],
                "--if-none-match", "*", "--checksum-algorithm", "SHA256",
                "--checksum-sha256", checksum_b64,
                "--metadata", json.dumps(
                    provisional["metadata"], sort_keys=True, separators=(",", ":"),
                ),
                "--object-lock-mode", "COMPLIANCE",
                "--object-lock-retain-until-date", provisional["retention_until"],
            ]
            bundle_binding.verify_parent()
            receipt_binding.verify_parent()
            intent_binding.verify_parent()
            require(publisher_source_sha256() == source_sha256,
                    "cleanup WORM publisher sources changed before upload")
            require_output_sample(bundle_binding, bound_bundle_sample, "bundle")
            require_output_sample(intent_binding, bound_intent_sample, "intent")
            require_output_sample(
                receipt_binding, initial_receipt_sample, "receipt",
            )
            require_descriptor_sample(
                os.fstat(bundle_descriptor), bound_bundle_sample, "bundle",
            )
            require(publisher_source_sha256() == source_sha256,
                    "cleanup WORM publisher sources changed at commit")
            primary_online_precommit = verify_primary_online(
                primary_receipt_value, account_id=identity["account_id"],
                principal_prefix=identity["principal_prefix"], execute=execute,
            )
            require_primary_remaining_retention(
                primary_receipt_value, "precommit",
            )
            require(
                canonical(online_evidence_values(primary_online_precommit))
                == canonical(online_evidence_values(primary_online_initial)),
                "primary WORM online identity drifted before cleanup upload",
            )
            if not resume:
                fresh_histories, _fresh_versions = exact_key_history(
                    provisional, execute=execute,
                )
                require(fresh_histories == [],
                        "fresh cleanup WORM key already has object history")
            receipt: dict[str, Any] | None = None
            commit_begun = False
            if initial_receipt_sample is not None:
                existing, _existing_raw, _existing_sha = read_json_bound(
                    receipt_binding, "receipt", initial_receipt_sample,
                )
                existing = validate_receipt_shape(existing)
                for field in RECEIPT_FIELDS - {"version_id", "recorded_at"}:
                    require(existing.get(field) == provisional.get(field),
                            f"existing cleanup WORM receipt {field} differs")
                receipt = existing
            elif resume:
                require_output_sample(bundle_binding, bound_bundle_sample, "bundle")
                require_output_sample(intent_binding, bound_intent_sample, "intent")
                require_output_sample(
                    receipt_binding, initial_receipt_sample, "receipt",
                )
                require_descriptor_sample(
                    os.fstat(bundle_descriptor), bound_bundle_sample, "bundle",
                )
                require(publisher_source_sha256() == source_sha256,
                        "cleanup WORM publisher sources changed at recovery commit")
                receipt = recover_uploaded_object(
                    provisional,
                    principal_prefix=identity["principal_prefix"],
                    execute=execute,
                )
            if receipt is None:
                require_output_sample(bundle_binding, bound_bundle_sample, "bundle")
                require_output_sample(intent_binding, bound_intent_sample, "intent")
                require_output_sample(
                    receipt_binding, initial_receipt_sample, "receipt",
                )
                require_descriptor_sample(
                    os.fstat(bundle_descriptor), bound_bundle_sample, "bundle",
                )
                require(publisher_source_sha256() == source_sha256,
                        "cleanup WORM publisher sources changed at upload commit")
                # All filesystem, descriptor, and source checks must finish
                # while signals are still interruptible.  Once the callback
                # returns, the next operation is the irreversible PutObject.
                if phase_changed is not None and not commit_begun:
                    phase_changed("commit")
                commit_begun = True
                upload_row = execute(
                    upload, 3600, pass_fds=(bundle_descriptor,),
                )
                try:
                    uploaded = command_json(upload_row, "cleanup WORM bundle upload")
                    require(type(uploaded) is dict
                            and type(uploaded.get("VersionId")) is str
                            and uploaded["VersionId"] not in ("", "null"),
                            "cleanup WORM upload returned no immutable version")
                    if uploaded.get("ChecksumSHA256") is not None:
                        require(uploaded["ChecksumSHA256"] == checksum_b64,
                                "cleanup WORM upload checksum differs")
                    provisional["version_id"] = uploaded["VersionId"]
                    provisional["recorded_at"] = utc()
                    receipt = validate_receipt_shape(provisional)
                except CleanupWormError as upload_error:
                    precondition = exact_precondition_failure(upload_row)
                    require(not precondition or resume,
                            "fresh cleanup WORM upload hit 412; adoption is forbidden")
                    require(precondition or ambiguous_upload_result(upload_row),
                            "cleanup WORM upload failed definitively; recovery is forbidden")
                    try:
                        receipt = recover_uploaded_object(
                            provisional,
                            principal_prefix=identity["principal_prefix"],
                            execute=execute,
                        )
                        require(receipt is not None,
                                "cleanup WORM recovery found no exact object history")
                    except Exception as recovery_error:
                        raise CleanupWormError(
                            "cleanup WORM upload failed and no exact intent-bound "
                            "immutable version could be recovered",
                        ) from recovery_error
            require(receipt is not None,
                    "cleanup WORM publication produced no immutable receipt")
            if initial_receipt_sample is None:
                require_unique_receipt_history(receipt, execute=execute)
            require(parse_time(receipt["retention_until"], "cleanup retention")
                    - parse_time(receipt["recorded_at"], "cleanup recorded_at")
                    >= required_retention,
                    "remaining cleanup WORM retention is below audit budget")
            verify_online(
                receipt, principal_prefix=identity["principal_prefix"],
                execute=execute,
            )
            repeated_identity, repeated_primary, _repeated_report = (
                validate_cleanup_inputs(cleanup_root, primary_receipt)
            )
            require(repeated_identity == identity and repeated_primary == _primary_raw,
                    "cleanup WORM local identity changed after upload")
            try:
                repeated_bundle = cleanup_worm_bundle.build_bundle(
                    cleanup_root, primary_receipt,
                )
            except cleanup_worm_bundle.CleanupBundleError as error:
                raise CleanupWormError(
                    f"cannot recompute cleanup WORM bundle: {error}",
                ) from error
            require(repeated_bundle["sha256"] == bundle["sha256"]
                    and repeated_bundle["size_bytes"] == bundle["size_bytes"],
                    "cleanup WORM bundle inputs changed after upload")
            final_intent, final_intent_raw, final_intent_sha = read_json_bound(
                intent_binding, "intent", bound_intent_sample,
            )
            require(final_intent == intent and final_intent_raw == intent_raw
                    and final_intent_sha == intent_sha256,
                    "cleanup WORM intent changed after upload")
            require(publisher_source_sha256() == source_sha256,
                    "cleanup WORM publisher sources changed after upload")
            require_output_sample(bundle_binding, bound_bundle_sample, "bundle")
            require_output_sample(intent_binding, bound_intent_sample, "intent")
            require_descriptor_sample(
                os.fstat(bundle_descriptor), bound_bundle_sample, "bundle",
            )
            receipt = validate_receipt_shape(dict(receipt))
            require(parse_time(receipt["retention_until"], "cleanup retention")
                    - parse_time(receipt["recorded_at"], "cleanup recorded_at")
                    >= required_retention,
                    "remaining cleanup WORM retention is below audit budget")
            if initial_receipt_sample is None:
                require_output_sample(receipt_binding, None, "receipt")
                write_json_no_clobber(receipt_binding, receipt, "receipt")
                bound_receipt_sample = sample_output(receipt_binding)
                require(bound_receipt_sample is not None,
                        "cleanup WORM receipt was not durably published")
            else:
                bound_receipt_sample = initial_receipt_sample
            persisted_receipt, _receipt_raw, _receipt_sha = read_json_bound(
                receipt_binding, "receipt", bound_receipt_sample,
            )
            require(persisted_receipt == receipt,
                    "persisted cleanup WORM receipt differs")
            if phase_changed is not None and commit_begun:
                phase_changed("committed")
            return receipt
        finally:
            os.close(bundle_descriptor)


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--cleanup-root", required=True)
    value.add_argument("--primary-trust-receipt", required=True)
    value.add_argument("--bundle-output")
    value.add_argument("--output-receipt", "--receipt-output", required=True)
    value.add_argument("--bucket", required=True)
    value.add_argument("--key", required=True)
    value.add_argument("--region", required=True)
    value.add_argument("--profile", required=True)
    value.add_argument("--retention-days", required=True, type=int)
    value.add_argument("--audit-retention-days", required=True, type=int)
    value.add_argument("--resume", action="store_true")
    return value


def main(argv: list[str] | None = None) -> int:
    formal_invocation = argv is None
    args = parser().parse_args(argv)
    if formal_invocation:
        release_host_runtime.validate_current_python(
            Path(__file__).resolve().parents[1],
            expected_docker_host=release_host_runtime.DOCKER_HOST,
        )
    receipt_output = Path(args.output_receipt)
    bundle_output = (
        Path(args.bundle_output) if args.bundle_output
        else receipt_output.with_name(receipt_output.stem + ".pax")
    )
    state: dict[str, Any] = {"phase": "interruptible", "deferred": []}
    old_handlers: dict[int, Any] = {}
    receipt: dict[str, Any] | None = None

    def interrupted(signum: int, _frame: Any) -> None:
        name = signal.Signals(signum).name
        if name not in state["deferred"]:
            state["deferred"].append(name)
        if state["phase"] == "interruptible":
            raise CleanupWormInterrupted(f"received {name}")

    def phase_changed(value: str) -> None:
        require(value in {"commit", "committed"},
                "cleanup WORM publication phase is invalid")
        state["phase"] = value

    try:
        for signum in HANDLED_SIGNALS:
            old_handlers[signum] = signal.signal(signum, interrupted)
        receipt = publish(
            Path(args.cleanup_root), Path(args.primary_trust_receipt),
            bundle_output, receipt_output,
            bucket=args.bucket, key=args.key, region=args.region,
            profile=args.profile, retention_days=args.retention_days,
            audit_retention_days=args.audit_retention_days,
            resume=args.resume, phase_changed=phase_changed,
        )
        if state["deferred"]:
            raise CleanupWormInterrupted(
                "received deferred signal after immutable upload; the exact "
                "receipt was persisted and explicit --resume verification is "
                "required: " + ",".join(state["deferred"])
            )
    except CleanupWormInterrupted as error:
        interrupted_output: dict[str, Any] = {
            "status": "interrupted", "error": str(error),
            "deferred_signals": state["deferred"],
            "receipt_output": str(receipt_output.resolve()),
            "receipt_persisted": receipt is not None,
        }
        if receipt is not None:
            interrupted_output.update({
                "run_id": receipt["run_id"],
                "storage_uri": receipt["storage_uri"],
                "version_id": receipt["version_id"],
            })
        print(json.dumps(interrupted_output, indent=2, sort_keys=True),
              file=sys.stderr)
        return 1
    except (
        CleanupWormError, cleanup_worm_bundle.CleanupBundleError,
        release_worm.WormError,
    ) as error:
        print(json.dumps({"status": "failed", "error": str(error)}, indent=2),
              file=sys.stderr)
        return 1
    finally:
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)
    print(json.dumps({
        "status": "passed", "run_id": receipt["run_id"],
        "storage_uri": receipt["storage_uri"],
        "version_id": receipt["version_id"],
        "bundle_output": str(bundle_output.resolve()),
        "receipt_output": str(receipt_output.resolve()),
        "deferred_signals": state["deferred"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

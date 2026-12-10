#!/usr/bin/env python3
"""Build an immutable, self-checking archive from a passed production gate."""

import argparse
import ctypes
import datetime as dt
import gzip
import hashlib
import importlib
import io
import json
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path, PurePosixPath


def _early_release_python_guard():
    if __name__ != "__main__":
        return
    launcher = Path(__file__).resolve().with_name("release_python.sh")
    try:
        launcher_sha256 = hashlib.sha256(launcher.read_bytes()).hexdigest()
    except OSError as error:
        raise SystemExit(f"formal release Python launcher is unavailable: {error}")
    checks = (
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
    )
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
    if (not all(checks) or not account
            or dict(os.environ) != expected_environment):
        raise SystemExit(
            "formal release must be started with scripts/release_python.sh"
        )


_early_release_python_guard()

try:
    from scripts import engine_image_attestation, release_host_runtime
except ImportError:  # Direct execution with scripts/ as sys.path[0].
    import engine_image_attestation
    import release_host_runtime


ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
ARCHIVE_SCHEMA = "go-edge-production-archive-v2"
ARCHIVE_ENGINE_ATTESTATION_SCHEMA = "go-edge-production-engine-image-attestation-v2"
RELEASE_SCHEMA = "go-edge-production-release-v1"
SHA256 = re.compile(r"sha256:[0-9a-f]{64}\Z")
BARE_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
WORM_COMPATIBLE_AWS_REGION = re.compile(
    r"(?:af|ap|ca|eu|il|me|mx|sa|us)-"
    r"(?!gov(?:-|$)|iso(?:b)?(?:-|$))[a-z0-9-]+-[0-9]\Z"
)
RENAME_NOREPLACE = 1
ENGINE_BUILD_MANIFEST_PATH = "reports/engine-build-manifest.json"
ENGINE_IMAGE_ATTESTATION_PATH = "reports/engine-image-attestation.json"
BUILDX_INSPECT_PATH = "reports/buildx-inspect.json"
BUILDX_INSPECT_SCHEMA = "go-edge-buildx-inspect-v2"
BUILDX_PLUGIN_PATH = Path("/usr/libexec/docker/cli-plugins/docker-buildx")
GO_ENGINE_WRAPPER_PATH = "scripts/go_with_engine_pins.sh"
RELEASE_PYTHON_LAUNCHER = "scripts/release_python.sh"
PYTHON_COMMAND = [
    "/usr/bin/python3", "-S", "-B", "-s", "-X",
    "pycache_prefix=/dev/null",
]
DOCKER_COMMAND = [
    "/usr/bin/docker", "--host", "unix:///var/run/docker.sock",
    "--config", "/usr/share/empty",
]
REQUIRED_RUN_COMMANDS = (
    "core", "contract-py-compile", "contract-unittests", "isolation", "aws",
    "capacity-prep", "soak",
)
REQUIRED_CONTRACT_TEST_MODULES = {
    "scripts.test_buildx_inspect",
    "scripts.test_compare_polling",
    "scripts.test_cleanup_worm_bundle",
    "scripts.test_core_artifact_contract",
    "scripts.test_engine_image_attestation",
    "scripts.test_finalize_production_release",
    "scripts.test_offline_release_smoke",
    "scripts.test_probe_cleanup",
    "scripts.test_probe_lifecycle",
    "scripts.test_probe_multi_tenant_isolation",
    "scripts.test_probe_runtime_init",
    "scripts.test_probe_runtime_init_crypto_stress",
    "scripts.test_probe_s3_aws_matrix",
    "scripts.test_probe_tmp_quota",
    "scripts.test_production_release_gate",
    "scripts.test_release_cleanup_sidecar",
    "scripts.test_release_images",
    "scripts.test_release_host_runtime",
    "scripts.test_release_soak",
    "scripts.test_release_worm_bundle",
    "scripts.test_publish_release_worm",
    "scripts.test_publish_cleanup_worm",
    "scripts.test_verification_manifest",
}
RELEASE_CRITICAL_SCRIPTS = (
    "scripts/buildx_inspect.py",
    "scripts/core_artifact_contract.py",
    "scripts/cleanup_worm_bundle.py",
    "scripts/engine_image_attestation.py",
    "scripts/finalize_production_release.py",
    "scripts/offline_release_smoke.py",
    "scripts/probe_multi_tenant_isolation.py",
    "scripts/probe_s3_aws_matrix.py",
    "scripts/probe_tmp_quota.py",
    "scripts/production_release_gate.py",
    "scripts/release_host_runtime.py",
    "scripts/release_python.sh",
    "scripts/release_python_launcher.go",
    "scripts/release_cleanup_sidecar.py",
    "scripts/release_images.py",
    "scripts/release_soak.py",
    "scripts/release_worm_bundle.py",
    "scripts/publish_release_worm.py",
    "scripts/publish_cleanup_worm.py",
    "scripts/verification_manifest.py",
    "scripts/test_probe_tmp_quota.py",
)
REQUIRED_VALIDATIONS = {
    "core-52-stage", "multi-tenant-isolation", "real-aws-matrix", "24-hour-soak",
}
REQUIRED_INPUT_ORDER = (
    "core", "isolation", "isolation_environment", "aws", "soak",
)
REQUIRED_INPUTS = set(REQUIRED_INPUT_ORDER)
REQUIRED_IMAGES = {"go", "native", "engine", "tests", "s3"}
REQUIRED_STABLE_DOCUMENTS = {
    "docs/PRODUCTION_RELEASE_GATE.md", "docs/COMPATIBILITY.md",
    "docs/MULTI_TENANT_ISOLATION.md", "docs/S3_AWS_MATRIX.md",
}
REQUIRED_RUN_DOCUMENTS = {"ADMISSION.md", "RISKS.md", "REPRODUCTION.md"}
RUN_ID = re.compile(r"(?P<timestamp>\d{8}T\d{6}Z)-[0-9a-f]{12}\Z")
RUN_MANIFEST_FIELDS = {
    "schema", "status", "admission", "mode", "run_id", "started_at",
    "finished_at", "source_sha256", "source_inventory",
    "source_snapshot_sha256",
    "expected_aws_identity", "aws_profile", "related_outputs", "candidate",
    "commands", "inputs", "artifacts", "validations", "errors",
    "admission_scope", "preconditions", "known_scope_limits",
    "reproduction_commands",
    "host_runtime",
}
CHECK_MANIFEST_FIELDS = RUN_MANIFEST_FIELDS | {
    "run_manifest_sha256", "run_manifest_path",
    "buildx_state_verification",
}
PURE_CHECK_MANIFEST_FIELDS = CHECK_MANIFEST_FIELDS - {
    "buildx_state_verification",
}
CANDIDATE_FIELDS = {"go_image_id", "go_image_ref", "images", "live_images"}
IMAGE_FIELDS = {"ref", "id", "repo_digests", "size_bytes"}
AWS_IDENTITY_POLICY_FIELDS = {
    "region", "account_id", "principal_regex", "principal_prefix",
}
AWS_VALIDATION_IDENTITY_FIELDS = {"region", "account_id", "principal"}
ADMISSION_SCOPE = {
    "classification": "controlled_staging_small_canary",
    "platform": "linux",
    "topology": "fixed_docker",
    "permitted_uses": ["controlled_staging", "small_canary"],
    "universal_native_parity": False,
    "unrestricted_multi_tenant_production": False,
}
PRECONDITION_STATUSES = {
    "target-deployment-network-policy": "rerun_required_at_deployment_boundary",
    "target-tenant-route-authentication": "rerun_required_at_deployment_boundary",
    "immutable-versioned-service-revisions": "required_at_deployment_boundary",
    "distinct-canonical-service-path-per-tenant-config": "required_at_deployment_boundary",
}
KNOWN_LIMIT_CLASSIFICATIONS = {
    "compile-source-aba": "requires_immutable_revision_publish",
    "aws-fault-coverage": "bounded",
    "soak-capacity-slo": "not_measured",
    "http2-websocket-matrix": "incomplete_exhaustive_matrix",
    "module-resolution-edges": "incomplete_exhaustive_matrix",
}
CORE_ARTIFACT_FIELDS = {"stage", "path", "sha256", "size_bytes", "mtime", "mtime_ns"}
SOAK_ARTIFACT_FIELDS = {"path", "sha256", "size_bytes", "mtime", "mtime_ns"}
CAPACITY_PREP_SERVICES = {
    "go": "go-edge-parity-go-1",
    "native": "go-edge-parity-native-1",
}
CAPACITY_PREP_BEFORE_START_MAX_SECONDS = 30.0
CAPACITY_PREP_FINISH_AFTER_MAX_SECONDS = 120.0
CAPACITY_PREP_AFTER_RECORD_MAX_SECONDS = 30.0
CAPACITY_PREP_RECORD_TO_SOAK_MAX_SECONDS = 30.0
MINIO_SUPPORT_COMMAND = ["server", "/data", "--console-address", ":9001"]
MINIO_SUPPORT_LIMITS = {
    "nano_cpus": 1_000_000_000,
    "memory_bytes": 512 * 1024 ** 2,
    "pids_limit": 128,
}
MINIO_SUPPORT_CREDENTIAL_HASHES = {
    "MINIO_ROOT_USER": hashlib.sha256(b"edge-parity-test").hexdigest(),
    "MINIO_ROOT_PASSWORD": hashlib.sha256(
        b"edge-parity-local-only-password"
    ).hexdigest(),
}
MINIO_ENVIRONMENT_CANONICALIZATION = "sha256-json-sorted-name-value-pairs-v1"
COMMAND_BASE_FIELDS = {
    "name", "argv", "cwd", "started_at", "finished_at", "exit_code",
    "source_snapshot_before_sha256", "source_snapshot_after_sha256",
    "source_unchanged", "host_runtime_sha256", "environment",
}
BUILDX_STATE_SCHEMA = "go-edge-release-buildx-state-v2"
BUILDX_INVENTORY_SCHEMA = "go-edge-release-buildx-inventory-v1"
BUILDX_CHECK_SCHEMA = "go-edge-release-buildx-independent-check-v1"
BUILDX_STATE_PREFIX = ".go-edge-buildx-"
BUILDX_MAX_ENTRIES = 4096
BUILDX_MAX_FILE_BYTES = 64 * 1024 * 1024
SOAK_REQUEST_FIELDS = {
    "image", "duration_seconds", "roll_interval_seconds", "sample_interval_seconds",
    "process_sample_interval_seconds", "diagnostics_interval", "drain_delay_seconds",
    "drain_timeout_seconds", "websocket_idle_seconds", "rate_scale",
    "minimum_scenario_successes", "network", "s3_bucket", "s3_container",
    "cpus", "memory", "memory_swap", "pids_limit", "output", "run_id",
    "keep_containers",
    "overwrite", "s3_access_key_sha256", "s3_secret_key_sha256",
}
CHECK_PATH_DEFAULTS = {
    "core-report": "reports/verification.json",
    "isolation-report": "reports/multi-tenant-isolation.json",
    "isolation-environment-report": "reports/multi-tenant-isolation-environment.json",
    "aws-report": "reports/s3-aws-matrix.json",
    "soak-report": "reports/release-soak.json",
    "run-manifest": "reports/production-release.json",
    "output": "reports/production-release-check.json",
}
CHECK_VALUE_OPTIONS = frozenset({
    *CHECK_PATH_DEFAULTS,
    "soak-network", "soak-s3-container", "soak-s3-bucket",
    "aws-region", "aws-profile", "expected-account-id",
    "expected-principal-regex", "expected-principal-prefix",
})
INPUT_FIELDS = {
    "path", "observed_at", "sha256", "size_bytes", "mtime", "mtime_ns",
    "report_times", "source_snapshot_sha256",
}
SEMANTIC_REVALIDATION_FIELDS = (
    "schema", "run_id", "source_sha256", "source_inventory",
    "source_snapshot_sha256",
    "candidate", "artifacts", "validations", "admission_scope",
    "preconditions", "known_scope_limits", "expected_aws_identity",
    "aws_profile", "host_runtime", "reproduction_commands", "related_outputs",
)
REPORT_TIME_FIELDS = (
    "timestamp", "generated_at", "started_at", "finished_at", "updated_at",
)


class FinalizeError(RuntimeError):
    pass


class FinalizeTermination(FinalizeError):
    pass


TERMINAL_SIGNALS = tuple(
    signal_value for signal_value in (
        signal.SIGINT, signal.SIGTERM,
        getattr(signal, "SIGHUP", None), getattr(signal, "SIGQUIT", None),
    )
    if signal_value is not None
)


def require(condition, message):
    if not condition:
        raise FinalizeError(message)


def require_mapping(value, label):
    require(type(value) is dict, f"{label} is not an object")
    return value


def require_exact_fields(value, fields, label):
    value = require_mapping(value, label)
    require(set(value) == set(fields), f"{label} fields differ")
    return value


def validate_worm_compatible_aws_policy(identity, profile):
    identity = require_exact_fields(
        identity, AWS_IDENTITY_POLICY_FIELDS, "expected AWS identity",
    )
    region = identity.get("region")
    account = identity.get("account_id")
    prefix = identity.get("principal_prefix")
    require(
        type(region) is str
        and WORM_COMPATIBLE_AWS_REGION.fullmatch(region) is not None,
        "expected AWS region is not supported by the WORM publishers",
    )
    require(
        type(account) is str and re.fullmatch(r"\d{12}", account),
        "expected AWS account is invalid",
    )
    require(
        profile == "default",
        "formal release AWS profile must be default for the WORM publishers",
    )
    require(
        identity.get("principal_regex") is None,
        "formal release principal regex is not supported by the WORM publishers",
    )
    require(
        type(prefix) is str
        and prefix.startswith(f"arn:aws:sts::{account}:assumed-role/")
        and prefix.endswith("/")
        and not any(character.isspace() for character in prefix),
        "formal release requires a nonempty assumed-role principal prefix",
    )
    return identity


def nonnegative_int(value):
    return type(value) is int and value >= 0


def capacity_prep_command(root=ROOT):
    return [
        *DOCKER_COMMAND, "compose", "--ansi", "never", "--env-file", "/dev/null",
        "--project-directory", str(root.resolve()), "-f",
        str((root / "compose.yaml").resolve()), "-p", "go-edge-parity",
        "--profile", "s3", "stop", "--timeout", "30", "go", "native",
    ]


def utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def source_digest(path):
    if path.is_symlink():
        return sha256_bytes(b"symlink\0" + os.readlink(path).encode())
    return sha256_file(path)


def _canonical_source_paths(root):
    root = Path(root).absolute()
    selected = {
        root / name for name in (
            "go.mod", "go.sum", "Dockerfile", ".dockerignore", "compose.yaml",
            *sorted(REQUIRED_STABLE_DOCUMENTS),
        )
    }
    for name in ("cmd", "internal", "engine", "integration/functions", "scripts"):
        base = root / name
        if base.exists() or base.is_symlink():
            selected.add(base)
            if not base.is_symlink():
                selected.update(
                    path for path in base.rglob("*")
                    if "__pycache__" not in path.parts
                )
    require(all(path.exists() or path.is_symlink() for path in selected),
            "canonical source inventory contains a missing path")
    expanded = {root}
    for path in selected:
        current = path
        while True:
            expanded.add(current)
            if current == root:
                break
            require(root in current.parents,
                    f"canonical source path escapes workspace: {path}")
            current = current.parent
    return expanded


def _canonical_source_record(path):
    try:
        before = path.lstat()
        mode = stat.S_IMODE(before.st_mode)
        if stat.S_ISREG(before.st_mode):
            descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            try:
                opened = os.fstat(descriptor)
                require(stat.S_ISREG(opened.st_mode)
                        and (opened.st_dev, opened.st_ino)
                        == (before.st_dev, before.st_ino),
                        f"source changed before capture: {path}")
                digest_value = hashlib.sha256()
                while True:
                    block = os.read(descriptor, 1024 * 1024)
                    if not block:
                        break
                    digest_value.update(block)
                after_open = os.fstat(descriptor)
            finally:
                os.close(descriptor)
            after = path.lstat()
            require(
                (after_open.st_dev, after_open.st_ino, after_open.st_size,
                 after_open.st_mtime_ns, stat.S_IMODE(after_open.st_mode))
                == (opened.st_dev, opened.st_ino, opened.st_size,
                    opened.st_mtime_ns, mode)
                and (after.st_dev, after.st_ino, after.st_size,
                     after.st_mtime_ns, stat.S_IMODE(after.st_mode))
                == (before.st_dev, before.st_ino, before.st_size,
                    before.st_mtime_ns, mode),
                f"source changed while captured: {path}",
            )
            return {"kind": "regular", "mode": mode,
                    "sha256": digest_value.hexdigest()}
        if stat.S_ISLNK(before.st_mode):
            target = os.readlink(path)
            after = path.lstat()
            require(
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                 stat.S_IMODE(after.st_mode))
                == (before.st_dev, before.st_ino, before.st_size,
                    before.st_mtime_ns, mode),
                f"source symlink changed while captured: {path}",
            )
            target_bytes = os.fsencode(target)
            return {
                "kind": "symlink", "mode": mode,
                "sha256": sha256_bytes(b"symlink\0" + target_bytes),
                "target_sha256": sha256_bytes(target_bytes),
            }
        if stat.S_ISDIR(before.st_mode):
            after = path.lstat()
            require((after.st_dev, after.st_ino, stat.S_IMODE(after.st_mode))
                    == (before.st_dev, before.st_ino, mode),
                    f"source directory changed while captured: {path}")
            return {"kind": "directory", "mode": mode}
    except OSError as error:
        raise FinalizeError(f"cannot capture source identity {path}: {error}") from error
    raise FinalizeError(f"source inventory contains unsupported file type: {path}")


def validate_source_inventory(value, label="source inventory"):
    require(type(value) is dict and bool(value), f"{label} is missing")
    require("." in value, f"{label} does not bind the workspace root directory")
    for name, record in value.items():
        require(type(name) is str and bool(name), f"{label} path is invalid")
        if name == ".":
            require(type(record) is dict and record.get("kind") == "directory",
                    f"{label} workspace root record is invalid")
        else:
            pure = PurePosixPath(name)
            require(not pure.is_absolute() and ".." not in pure.parts
                    and "." not in pure.parts and pure.as_posix() == name,
                    f"{label} path is not canonical: {name}")
        require(type(record) is dict, f"{label} record is invalid: {name}")
        kind = record.get("kind")
        expected_fields = {
            "regular": {"kind", "mode", "sha256"},
            "symlink": {"kind", "mode", "sha256", "target_sha256"},
            "directory": {"kind", "mode"},
        }.get(kind)
        require(expected_fields is not None and set(record) == expected_fields,
                f"{label} record fields are invalid: {name}")
        require(type(record["mode"]) is int and 0 <= record["mode"] <= 0o7777,
                f"{label} mode is invalid: {name}")
        if kind != "directory":
            require(type(record["sha256"]) is str
                    and BARE_SHA256.fullmatch(record["sha256"]),
                    f"{label} content hash is invalid: {name}")
        if kind == "symlink":
            require(type(record["target_sha256"]) is str
                    and BARE_SHA256.fullmatch(record["target_sha256"]),
                    f"{label} symlink target hash is invalid: {name}")
        if name != ".":
            parent = PurePosixPath(name).parent.as_posix()
            require(parent in value and value[parent].get("kind") == "directory",
                    f"{label} parent directory is missing: {name}")
    return value


def source_content_hashes(source_inventory):
    validate_source_inventory(source_inventory)
    return {name: record["sha256"] for name, record in source_inventory.items()
            if record["kind"] != "directory"}


def canonical_source_inventory(root=ROOT):
    root = Path(root).absolute()
    before_paths = _canonical_source_paths(root)
    inventory = {
        "." if path == root else path.relative_to(root).as_posix():
        _canonical_source_record(path)
        for path in sorted(before_paths)
    }
    require(before_paths == _canonical_source_paths(root),
            "canonical source path inventory changed while captured")
    return validate_source_inventory(inventory, "canonical source inventory")


def strict_json_bytes(data, label):
    def reject_constant(value):
        raise FinalizeError(f"non-finite JSON number in {label}: {value}")

    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise FinalizeError(f"duplicate JSON key in {label}: {key}")
            value[key] = item
        return value

    def parse_float(value):
        parsed = float(value)
        if not math.isfinite(parsed):
            raise FinalizeError(f"non-finite JSON number in {label}: {value}")
        return parsed

    try:
        return json.loads(
            data.decode(), parse_constant=reject_constant,
            parse_float=parse_float, object_pairs_hook=pairs,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise FinalizeError(f"cannot parse {label}: {error}") from error


def read_json_once(path):
    try:
        data = path.read_bytes()
    except OSError as error:
        raise FinalizeError(f"cannot read {path}: {error}") from error
    return data, strict_json_bytes(data, str(path))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def safe_relative(value, label):
    require(type(value) is str and value, f"{label} path is missing")
    require(not any(character in value for character in ("\x00", "\r", "\n")), f"unsafe characters in {label} path")
    relative = Path(value)
    require(not relative.is_absolute() and ".." not in relative.parts, f"unsafe {label} path: {value}")
    return relative


def workspace_file(value, label, root=ROOT):
    relative = safe_relative(value, label)
    path = root / relative
    require(path.exists() or path.is_symlink(), f"{label} is missing: {relative}")
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError as error:
        raise FinalizeError(f"{label} resolves outside workspace: {relative}") from error
    require(path.is_file() or path.is_symlink(), f"{label} is not a file: {relative}")
    return relative, path


def validate_document_inventory(documents, run_id):
    require(isinstance(documents, (list, tuple)), "release document inventory is invalid")
    values = [str(value) for value in documents]
    expected = set(REQUIRED_STABLE_DOCUMENTS)
    expected.update(
        f"reports/release-documents/{run_id}/{name}"
        for name in REQUIRED_RUN_DOCUMENTS
    )
    require(
        len(values) == len(set(values)) and set(values) == expected,
        "release document inventory must contain exactly the seven mandatory documents",
    )
    return sorted(values)


def validate_document_content(relative, data, release_pair):
    require(len(data) >= 100, f"release document is too small: {relative}")
    try:
        text = data.decode("utf-8")
    except UnicodeError as error:
        raise FinalizeError(f"release document is not UTF-8: {relative}") from error
    require("\x00" not in text, f"release document contains NUL: {relative}")
    name = Path(relative).name
    if name == "ADMISSION.md":
        required = (
            release_pair["run_id"], release_pair["candidate_image_id"],
            release_pair["run_manifest_sha256"], release_pair["check_manifest_sha256"],
            "AWS identity", "controlled_staging_small_canary",
            "deployment-boundary", "immutable versioned revision", "compile",
            "Worker", "canonical servicePath", "approver", "rollback",
        )
    elif name == "RISKS.md":
        required = (
            "native compatibility", "fixed native bugs", "HTTP/2", "WebSocket",
            "npm", "BYONM", "workspace", "ESZIP", "AWS", "loopback",
            "network-policy", "performance", "compile-source ABA",
            "operational owners",
        )
    elif name == "REPRODUCTION.md":
        required = (
            release_pair["run_id"], release_pair["candidate_image_id"],
            release_pair["source_snapshot_sha256"], "production_release_gate.py run",
            "production_release_gate.py check", "finalize_production_release.py",
            "environment policy", "report locations", "sha256sum -c",
            "docker image load", "offline smoke", "external trust receipt", "cleanup",
        )
    else:
        return
    missing = [value for value in required if value.lower() not in text.lower()]
    require(not missing, f"release document is missing bound content: {relative}: {missing}")


def normalized_inputs(value):
    require(isinstance(value, dict) and value, "release inputs are missing")
    normalized = {}
    for name, record in value.items():
        require(isinstance(record, dict), f"input record is invalid: {name}")
        row = dict(record)
        row.pop("observed_at", None)
        normalized[name] = row
    return normalized


def load_production_release_gate():
    """Load the producer lazily so direct scripts/ execution remains supported."""
    try:
        return importlib.import_module("scripts.production_release_gate")
    except ModuleNotFoundError as error:
        if error.name not in {"scripts", "scripts.production_release_gate"}:
            raise
        return importlib.import_module("production_release_gate")


def production_gate_semantic_revalidator(
    *, run, check, run_path, check_path, run_bytes, root=ROOT,
):
    """Re-run the producer's pure check evaluation against current evidence."""
    del check_path
    try:
        gate = load_production_release_gate()
    except Exception as error:
        raise FinalizeError(
            f"cannot load production gate semantic revalidator: {error}"
        ) from error
    require(
        Path(gate.ROOT).resolve() == root.resolve(),
        "production gate semantic revalidator root differs",
    )
    commands = require_mapping(check, "check manifest").get("commands")
    require(
        type(commands) is list and len(commands) == 1
        and type(commands[0]) is dict,
        "check command journal is missing or invalid",
    )
    argv = commands[0].get("argv")
    parse_check_options(argv)
    try:
        args = gate.parse_args(argv[2:])
    except SystemExit as error:
        raise FinalizeError(
            "production gate rejected the stored check command"
        ) from error
    require(args.command == "check", "stored command is not a production check")
    try:
        return gate.evaluate(
            args,
            mode="check",
            run_id=run["run_id"],
            run_manifest_sha256=sha256_bytes(run_bytes),
            run_manifest_path=run_path,
            not_before=parse_release_time(
                run["started_at"], "run.started_at",
            ),
        )
    except Exception as error:
        raise FinalizeError(
            f"production gate semantic revalidation failed: {error}"
        ) from error


def validate_semantic_revalidation(
    fresh, run, check, run_path, run_bytes, invocation_started,
    invocation_finished, root=ROOT,
):
    fresh = require_exact_fields(
        fresh, PURE_CHECK_MANIFEST_FIELDS, "fresh semantic check result",
    )
    require(
        fresh.get("mode") == "check"
        and fresh.get("status") == "passed"
        and fresh.get("admission") == "approved"
        and fresh.get("errors") == [],
        "fresh semantic check did not approve the release evidence",
    )
    require(
        fresh.get("commands") == [],
        "fresh semantic check is not a pure evidence evaluation",
    )
    fresh_started = parse_release_time(
        fresh.get("started_at"), "fresh semantic check.started_at",
    )
    fresh_finished = parse_release_time(
        fresh.get("finished_at"), "fresh semantic check.finished_at",
    )
    check_finished = parse_release_time(
        check.get("finished_at"), "check.finished_at",
    )
    tolerance = dt.timedelta(seconds=2)
    require(
        check_finished <= fresh_started <= fresh_finished
        and invocation_started - tolerance <= fresh_started
        and fresh_finished <= invocation_finished + tolerance,
        "fresh semantic check timeline is outside the finalizer invocation",
    )
    require(
        fresh.get("run_manifest_sha256") == sha256_bytes(run_bytes)
        and fresh.get("run_manifest_path") == check.get("run_manifest_path")
        and fresh.get("run_manifest_path") == manifest_path(run_path, root),
        "fresh semantic check is not bound to the selected run manifest",
    )
    for field in SEMANTIC_REVALIDATION_FIELDS:
        for label, manifest in (("run", run), ("check", check)):
            require(
                canonical(fresh.get(field)) == canonical(manifest.get(field)),
                f"fresh semantic check differs from the {label} manifest: {field}",
            )
    fresh_inputs = require_mapping(
        fresh.get("inputs"), "fresh semantic check inputs",
    )
    require(
        set(fresh_inputs) == REQUIRED_INPUTS,
        "fresh semantic check input inventory differs",
    )
    previous_observed = fresh_started
    for name in REQUIRED_INPUT_ORDER:
        record = require_exact_fields(
            fresh_inputs.get(name), INPUT_FIELDS,
            f"fresh semantic check input {name}",
        )
        observed_at = parse_report_time(
            record.get("observed_at"),
            f"fresh semantic check input {name} observation",
        )
        require(
            previous_observed <= observed_at <= fresh_finished,
            "fresh semantic check input observations are outside its evaluation "
            f"or out of order: {name}",
        )
        previous_observed = observed_at
    normalized_fresh = canonical(normalized_inputs(fresh_inputs))
    for label, manifest in (("run", run), ("check", check)):
        require(
            normalized_fresh == canonical(normalized_inputs(manifest.get("inputs"))),
            f"fresh semantic check inputs differ from the {label} manifest",
        )
    return fresh


def snapshot_digest(source_hashes):
    return sha256_bytes(canonical(source_hashes).encode())


def parse_release_time(value, label):
    require(type(value) is str and value, f"{label} timestamp is missing")
    try:
        parsed = dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as error:
        raise FinalizeError(f"{label} timestamp is invalid: {value!r}") from error
    return parsed.replace(tzinfo=dt.timezone.utc)


def parse_report_time(value, label):
    require(type(value) is str and value, f"{label} timestamp is missing")
    match = re.fullmatch(
        r"(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
        r"(?:\.(?P<fraction>\d{1,9}))?(?P<zone>Z|[+-]\d{2}:\d{2})",
        value,
    )
    require(match is not None, f"{label} timestamp is invalid: {value!r}")
    normalized = match.group("base")
    if match.group("fraction"):
        normalized += "." + (match.group("fraction") + "000000")[:6]
    normalized += "+00:00" if match.group("zone") == "Z" else match.group("zone")
    try:
        parsed = dt.datetime.fromisoformat(normalized)
    except ValueError as error:
        raise FinalizeError(f"{label} timestamp is invalid: {value!r}") from error
    return parsed.astimezone(dt.timezone.utc)


def manifest_path(path, root):
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(root.resolve())
    except ValueError as error:
        raise FinalizeError(f"release manifest is outside workspace: {path}") from error
    try:
        resolved.relative_to((root / "reports").resolve())
    except ValueError as error:
        raise FinalizeError(f"release manifest is outside reports: {path}") from error
    return str(relative)


def resolve_path(value, root=ROOT):
    path = Path(value)
    return (root / path).resolve() if not path.is_absolute() else path.resolve()


def display_path(path, root=ROOT):
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path.resolve())


def command_artifact(path, root=ROOT):
    path = path.resolve()
    require(
        path.is_file() and not path.is_symlink(),
        f"command entrypoint is missing or is not a regular file: {path}",
    )
    stat = path.stat()
    return {
        "path": display_path(path, root),
        "sha256": sha256_file(path),
        "size_bytes": stat.st_size,
        "mtime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stat.st_mtime)),
        "mtime_ns": stat.st_mtime_ns,
    }


def command_entrypoint(argv, root=ROOT):
    for value in argv:
        path = resolve_path(value, root)
        if path.is_file() and path.suffix in (".py", ".sh"):
            return command_artifact(path, root)
    return None


def contract_preflight_commands(root=ROOT):
    scripts = root / "scripts"
    tests = sorted(scripts.glob("test_*.py"), key=lambda path: path.name)
    modules = [f"scripts.{path.stem}" for path in tests]
    missing = sorted(REQUIRED_CONTRACT_TEST_MODULES - set(modules))
    require(not missing, f"release contract test modules are missing: {missing}")
    critical = [root / name for name in RELEASE_CRITICAL_SCRIPTS]
    finalizer = scripts / "finalize_production_release.py"
    if finalizer.exists():
        critical.append(finalizer)
    required_paths = {path for path in (*critical, *tests)}
    require(
        all(path.is_file() and not path.is_symlink() for path in required_paths),
        "release-critical source is missing or is not a regular file",
    )
    compile_paths = sorted(
        {path for path in required_paths if path.suffix == ".py"},
        key=lambda path: str(path.relative_to(root)),
    )
    relative = [str(path.relative_to(root)) for path in compile_paths]
    compile_source = (
        "import pathlib,sys;"
        "[compile(pathlib.Path(p).read_bytes(),p,'exec',dont_inherit=True) "
        "for p in sys.argv[1:]]"
    )
    return [
        {
            "name": "contract-py-compile",
            "argv": [*PYTHON_COMMAND, "-c", compile_source, *relative],
        },
        {
            "name": "contract-unittests",
            "argv": [*PYTHON_COMMAND, "-m", "unittest", *modules],
        },
    ]


def validate_support_container_evidence(value, label):
    value = require_exact_fields(
        value, {"container", "image", "network", "launch_contract"}, label,
    )
    container = require_exact_fields(value["container"], {
        "requested_ref", "id", "name", "running", "started_at", "restart_count",
    }, f"{label} container")
    require(
        type(container["requested_ref"]) is str and bool(container["requested_ref"])
        and type(container["id"]) is str
        and re.fullmatch(r"[0-9a-f]{64}", container["id"]) is not None
        and type(container["name"]) is str and bool(container["name"])
        and container["running"] is True
        and type(container["restart_count"]) is int
        and container["restart_count"] == 0,
        f"{label} container identity or running state is invalid",
    )
    parse_report_time(container["started_at"], f"{label} container.started_at")

    image = require_exact_fields(
        value["image"], {"configured_ref", "id", "repo_digests"},
        f"{label} image",
    )
    digests = image["repo_digests"]
    require(
        type(image["configured_ref"]) is str and bool(image["configured_ref"])
        and type(image["id"]) is str and SHA256.fullmatch(image["id"]) is not None
        and type(digests) is list and bool(digests)
        and all(
            type(item) is str
            and re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", item) is not None
            for item in digests
        )
        and digests == sorted(digests) and len(digests) == len(set(digests)),
        f"{label} image identity is invalid",
    )

    network = require_exact_fields(value["network"], {
        "requested_ref", "id", "name", "network_mode", "attached", "endpoint_id",
    }, f"{label} network")
    require(
        type(network["requested_ref"]) is str and bool(network["requested_ref"])
        and type(network["id"]) is str
        and re.fullmatch(r"[0-9a-f]{64}", network["id"]) is not None
        and type(network["name"]) is str and bool(network["name"])
        and network["network_mode"] in {
            network["requested_ref"], network["id"], network["name"],
        }
        and network["attached"] is True
        and type(network["endpoint_id"]) is str
        and re.fullmatch(r"[0-9a-f]{64}", network["endpoint_id"]) is not None,
        f"{label} network identity or attachment is invalid",
    )

    launch = require_exact_fields(value["launch_contract"], {
        "init", "command", "limits", "entrypoint", "working_dir", "user",
        "environment_sha256", "complete_environment_sha256", "port_binding",
        "consistent",
    }, f"{label} launch contract")
    init = require_mapping(launch["init"], f"{label} launch init")
    command = require_mapping(launch["command"], f"{label} launch command")
    limits = require_mapping(launch["limits"], f"{label} launch limits")
    credentials = require_mapping(
        launch["environment_sha256"], f"{label} launch credential hashes",
    )
    for field in ("entrypoint", "working_dir", "user"):
        row = require_exact_fields(
            launch[field], {"expected", "actual", "consistent"},
            f"{label} launch {field}",
        )
        require(
            row["actual"] == row["expected"] and row["consistent"] is True,
            f"{label} launch {field} is inconsistent",
        )
    entrypoint = launch["entrypoint"]
    require(
        type(entrypoint["expected"]) is list and bool(entrypoint["expected"])
        and all(type(item) is str and item for item in entrypoint["expected"]),
        f"{label} launch entrypoint is invalid",
    )
    require(
        type(launch["working_dir"]["expected"]) is str
        and type(launch["user"]["expected"]) is str,
        f"{label} launch identity fields are invalid",
    )
    complete = require_exact_fields(launch["complete_environment_sha256"], {
        "canonicalization", "expected", "actual", "image_default_count",
        "expected_count", "actual_count", "override_names", "consistent",
    }, f"{label} complete environment hash")
    port = require_exact_fields(launch["port_binding"], {
        "container_port", "host_ip", "host_port", "loopback_only",
    }, f"{label} launch port binding")
    require(
        init == {"expected": True, "actual": True, "consistent": True}
        and command == {
            "expected": MINIO_SUPPORT_COMMAND,
            "actual": MINIO_SUPPORT_COMMAND,
            "consistent": True,
        }
        and limits == {
            "expected": MINIO_SUPPORT_LIMITS,
            "actual": MINIO_SUPPORT_LIMITS,
            "consistent": True,
        }
        and credentials == {
            "expected": MINIO_SUPPORT_CREDENTIAL_HASHES,
            "actual": MINIO_SUPPORT_CREDENTIAL_HASHES,
            "consistent": True,
        }
        and complete["canonicalization"] == MINIO_ENVIRONMENT_CANONICALIZATION
        and type(complete["expected"]) is str
        and BARE_SHA256.fullmatch(complete["expected"]) is not None
        and complete["actual"] == complete["expected"]
        and nonnegative_int(complete["image_default_count"])
        and complete["expected_count"] == complete["image_default_count"] + 2
        and complete["actual_count"] == complete["expected_count"]
        and complete["override_names"] == ["MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD"]
        and complete["consistent"] is True
        and port["container_port"] == "9000/tcp"
        and port["host_ip"] == "127.0.0.1"
        and type(port["host_port"]) is str
        and re.fullmatch(r"[1-9]\d{0,4}", port["host_port"]) is not None
        and int(port["host_port"]) <= 65535
        and port["loopback_only"] is True
        and launch["consistent"] is True,
        f"{label} launch contract is invalid",
    )
    return value


def validate_capacity_prep_evidence(value, expected_s3):
    value = require_exact_fields(value, {
        "services", "support_before", "support_after", "expected_s3",
        "before_observed_at", "after_observed_at", "recorded_at", "checks",
        "pass",
    }, "soak capacity prep")
    before_observed_at = parse_release_time(
        value["before_observed_at"],
        "soak capacity prep before_observed_at",
    )
    after_observed_at = parse_release_time(
        value["after_observed_at"],
        "soak capacity prep after_observed_at",
    )
    recorded_at = parse_release_time(
        value["recorded_at"], "soak capacity prep recorded_at",
    )
    require(
        before_observed_at <= after_observed_at <= recorded_at,
        "soak capacity prep evidence timeline is reversed",
    )
    services = require_exact_fields(
        value["services"], set(CAPACITY_PREP_SERVICES),
        "soak capacity prep services",
    )
    service_checks = {}
    state_fields = {
        "id", "name", "image_id", "running", "status", "restart_count",
        "compose_project", "compose_service",
    }
    for service, expected_name in CAPACITY_PREP_SERVICES.items():
        row = require_exact_fields(
            services[service], {"before", "after"},
            f"soak capacity prep {service}",
        )
        before = require_exact_fields(
            row["before"], state_fields, f"soak capacity prep {service} before",
        )
        after = require_exact_fields(
            row["after"], state_fields, f"soak capacity prep {service} after",
        )
        require(
            type(before["id"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", before["id"]) is not None
            and type(before["image_id"]) is str
            and SHA256.fullmatch(before["image_id"]) is not None
            and type(before["restart_count"]) is int
            and type(after["restart_count"]) is int,
            f"soak capacity prep {service} identity is invalid",
        )
        service_checks[f"{service}_stopped"] = (
            before["name"] == after["name"] == expected_name
            and before["compose_project"] == after["compose_project"]
            == "go-edge-parity"
            and before["compose_service"] == after["compose_service"] == service
            and before["id"] == after["id"]
            and before["image_id"] == after["image_id"]
            and before["restart_count"] == after["restart_count"] == 0
            and before["running"] is True and before["status"] == "running"
            and after["running"] is False and after["status"] == "exited"
        )

    expected_s3 = require_exact_fields(
        expected_s3, IMAGE_FIELDS, "capacity prep expected S3",
    )
    recorded = require_exact_fields(
        value["expected_s3"], {"ref", "id", "repo_digests"},
        "capacity prep expected S3 record",
    )
    # Formal Compose receives the immutable image ID exported by verify.sh;
    # keep the registry ref in expected_s3 as provenance, but bind the live
    # support container to the ID that was actually executed.
    expected_image = {
        "configured_ref": expected_s3["id"],
        "id": expected_s3["id"],
        "repo_digests": sorted(expected_s3["repo_digests"]),
    }
    support_before = validate_support_container_evidence(
        value["support_before"], "capacity prep support before",
    )
    support_after = validate_support_container_evidence(
        value["support_after"], "capacity prep support after",
    )
    checks = {
        **service_checks,
        "support_unchanged": support_after == support_before,
        "support_image_pinned": (
            recorded == {
                "ref": expected_s3["ref"],
                "id": expected_s3["id"],
                "repo_digests": sorted(expected_s3["repo_digests"]),
            }
            and support_after["image"] == expected_image
        ),
        "support_running": support_after["container"]["running"] is True,
        "support_network_attached": support_after["network"]["attached"] is True,
    }
    require(
        type(value["checks"]) is dict and value["checks"] == checks
        and all(checks.values()) and value["pass"] is True,
        "soak capacity prep did not preserve the pinned S3 support boundary",
    )
    return value


def buildx_config_path(root, run_id):
    require(
        type(run_id) is str and RUN_ID.fullmatch(run_id) is not None,
        "formal Buildx run ID is invalid",
    )
    suffix = sha256_bytes(
        ("go-edge-release-buildx-v1\0" + run_id).encode(),
    )
    return (
        Path(root).resolve() / "reports"
        / f"{BUILDX_STATE_PREFIX}{run_id}-{suffix}"
    )


def core_step_overrides(root, run_id):
    return {
        "RUN_BENCHMARK": "1",
        "BUILDX_CONFIG": str(buildx_config_path(root, run_id)),
        "BUILDX_BUILDER": "default",
    }


def validate_buildx_state_record(value, run_id, root=ROOT):
    value = require_exact_fields(value, {
        "schema", "run_id", "name", "path", "builder", "parent",
        "directory", "initial_inventory", "final_inventory", "limits",
        "disposition",
    }, "formal Buildx state")
    require(
        value["schema"] == BUILDX_STATE_SCHEMA
        and value["run_id"] == run_id
        and value["builder"] == "default"
        and value["disposition"] == "preserved_for_independent_verification",
        "formal Buildx state fields differ",
    )
    expected = buildx_config_path(root, run_id)
    require(
        value["name"] == expected.name and value["path"] == str(expected),
        "formal Buildx state path differs",
    )
    for key, expected_path in (("parent", expected.parent), ("directory", expected)):
        record = require_exact_fields(value[key], {
            "path", "type", "uid", "gid", "mode", "device", "inode",
        }, f"formal Buildx state {key}")
        require(
            record["path"] == str(expected_path)
            and record["type"] == "directory"
            and type(record["uid"]) is int and record["uid"] == os.geteuid()
            and type(record["gid"]) is int and record["gid"] >= 0
            and type(record["device"]) is int and record["device"] >= 0
            and type(record["inode"]) is int and record["inode"] > 0
            and type(record["mode"]) is str
            and re.fullmatch(r"[0-7]{4}", record["mode"]) is not None,
            f"formal Buildx state {key} metadata is invalid",
        )
        mode = int(record["mode"], 8)
        require(
            (mode == 0o700 if key == "directory" else mode & 0o022 == 0),
            f"formal Buildx state {key} mode is unsafe",
        )

    def inventory(record, label):
        record = require_exact_fields(record, {
            "schema", "entry_count", "total_file_bytes", "entries", "sha256",
        }, label)
        entries = require_mapping(record["entries"], f"{label} entries")
        require(
            record["schema"] == BUILDX_INVENTORY_SCHEMA
            and list(entries) == sorted(entries)
            and type(record["entry_count"]) is int
            and record["entry_count"] == len(entries)
            and record["entry_count"] <= BUILDX_MAX_ENTRIES
            and type(record["total_file_bytes"]) is int
            and 0 <= record["total_file_bytes"] <= BUILDX_MAX_FILE_BYTES,
            f"{label} counts are invalid",
        )
        total = 0
        for name, node in entries.items():
            pure = PurePosixPath(name)
            require(
                type(name) is str and name and not pure.is_absolute()
                and ".." not in pure.parts and pure.as_posix() == name,
                f"{label} entry path is invalid",
            )
            node = require_mapping(node, f"{label} entry {name}")
            kind = node.get("kind")
            fields = {"kind", "uid", "gid", "mode", "device", "inode"}
            if kind == "regular":
                fields |= {"size_bytes", "sha256"}
            require(
                kind in ("regular", "directory") and set(node) == fields
                and type(node["uid"]) is int and node["uid"] == os.geteuid()
                and type(node["gid"]) is int and node["gid"] >= 0
                and type(node["device"]) is int and node["device"] >= 0
                and type(node["inode"]) is int and node["inode"] > 0
                and type(node["mode"]) is str
                and re.fullmatch(r"[0-7]{4}", node["mode"]) is not None
                and int(node["mode"], 8) & 0o022 == 0,
                f"{label} entry metadata is invalid: {name}",
            )
            if kind == "regular":
                require(
                    type(node["size_bytes"]) is int
                    and 0 <= node["size_bytes"] <= BUILDX_MAX_FILE_BYTES
                    and type(node["sha256"]) is str
                    and BARE_SHA256.fullmatch(node["sha256"]),
                    f"{label} file metadata is invalid: {name}",
                )
                total += node["size_bytes"]
        require(
            total == record["total_file_bytes"]
            and record["sha256"] == sha256_bytes(canonical(entries).encode()),
            f"{label} aggregate differs",
        )
        return record

    initial = inventory(value["initial_inventory"], "formal Buildx initial inventory")
    final = inventory(value["final_inventory"], "formal Buildx final inventory")
    require(
        initial["entry_count"] == 0 and initial["total_file_bytes"] == 0
        and initial["entries"] == {}
        and final["entry_count"] > 0
        and final["entries"].get(".lock", {}).get("kind") == "regular"
        and final["entries"][".lock"].get("size_bytes") == 0
        and final["entries"][".lock"].get("sha256")
        == sha256_bytes(b"")
        and final["entries"].get("activity", {}).get("kind") == "directory"
        and final["entries"].get("activity/default", {}).get("kind")
        == "regular"
        and final["entries"]["activity/default"].get("size_bytes", 0) > 0
        and final["entries"].get("defaults", {}).get("kind") == "directory"
        and final["entries"].get("instances", {}).get("kind") == "directory"
        and value["limits"] == {
            "max_entries": BUILDX_MAX_ENTRIES,
            "max_file_bytes": BUILDX_MAX_FILE_BYTES,
        },
        "formal Buildx state lifecycle evidence is invalid",
    )
    return value


def validate_buildx_check_record(value, run_state, run_id, root=ROOT):
    run_state = validate_buildx_state_record(run_state, run_id, root)
    value = require_exact_fields(value, {
        "schema", "status", "run_id", "path", "observed_at",
        "run_state_sha256", "directory", "inventory",
    }, "independent Buildx state verification")
    require(
        value["schema"] == BUILDX_CHECK_SCHEMA
        and value["status"] == "passed"
        and value["run_id"] == run_id
        and value["path"] == run_state["path"]
        and value["run_state_sha256"]
        == sha256_bytes(canonical(run_state).encode())
        and value["directory"] == run_state["directory"]
        and value["inventory"] == run_state["final_inventory"],
        "independent Buildx state verification differs from the run",
    )
    parse_release_time(
        value["observed_at"], "independent Buildx observation",
    )
    return value


def parse_buildx_inspect_output(value):
    require(type(value) is str and value
            and len(value.encode()) <= 1024 * 1024
            and "\x00" not in value
            and "\r" not in value,
            "Buildx inspect stdout is invalid")
    lines = value.splitlines()
    markers = [index for index, line in enumerate(lines) if line == "Nodes:"]
    require(len(markers) == 1 and markers[0] >= 2,
            "Buildx inspect output layout differs")
    marker = markers[0]
    last_activity = re.compile(
        r"Last Activity:[ \t][0-9]{4}-[0-9]{2}-[0-9]{2} "
        r"[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4} UTC\Z"
    )

    def valid_last_activity(value):
        if not last_activity.fullmatch(value):
            return False
        try:
            time.strptime(
                value[len("Last Activity:"):].lstrip(" \t"),
                "%Y-%m-%d %H:%M:%S %z UTC",
            )
        except ValueError:
            return False
        return True

    header_separators = lines[2:marker]
    require(
        header_separators == [""]
        or (
            len(header_separators) == 2
            and valid_last_activity(header_separators[0])
            and header_separators[1] == ""
        ),
        "Buildx inspect header separator differs",
    )

    def one(rows, key, label):
        prefix = key + ":"
        values = [row[len(prefix):].strip() for row in rows
                  if row.startswith(prefix)]
        require(len(values) == 1 and values[0],
                f"{label} {key} is missing or duplicated")
        return values[0]

    header = lines[:marker]
    nodes = lines[marker + 1:]
    require(sum(row.startswith("Name:") for row in nodes) == 1,
            "Buildx inspect must report exactly one node")
    platforms = [item.strip() for item in one(
        nodes, "Platforms", "Buildx inspect node",
    ).split(",")]
    require(platforms and all(platforms)
            and len(platforms) == len(set(platforms)),
            "Buildx inspect platforms are invalid")
    return {
        "name": one(header, "Name", "Buildx inspect header"),
        "driver": one(header, "Driver", "Buildx inspect header"),
        "nodes": [{
            "name": one(nodes, "Name", "Buildx inspect node"),
            "endpoint": one(nodes, "Endpoint", "Buildx inspect node"),
            "status": one(nodes, "Status", "Buildx inspect node"),
            "buildkit_version": one(
                nodes, "BuildKit version", "Buildx inspect node",
            ),
            "platforms": platforms,
        }],
    }


def buildx_executable_node(path, follow=True):
    path = Path(path)
    try:
        info = path.stat() if follow else path.lstat()
    except OSError as error:
        raise FinalizeError(
            f"Buildx plugin executable could not be inspected: {error}"
        ) from error
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISREG(info.st_mode):
        kind = "regular"
    elif stat.S_ISDIR(info.st_mode):
        kind = "directory"
    elif stat.S_ISLNK(info.st_mode):
        kind = "symlink"
    elif stat.S_ISSOCK(info.st_mode):
        kind = "socket"
    else:
        kind = "other"
    value = {
        "path": str(path), "type": kind, "uid": info.st_uid,
        "gid": info.st_gid, "mode": format(mode, "04o"),
        "device": info.st_dev, "inode": info.st_ino,
    }
    if kind == "symlink":
        try:
            value["target"] = os.readlink(str(path))
        except OSError as error:
            raise FinalizeError(
                f"Buildx plugin symlink could not be read: {error}"
            ) from error
    return value


def validate_buildx_plugin_executable(plugin, host_runtime):
    executable = require_exact_fields(plugin["executable"], {
        "path", "resolved_path", "selector", "target",
    }, "Buildx plugin executable")
    selector_fields = {
        "path", "type", "uid", "gid", "mode", "device", "inode",
    }
    selector = require_exact_fields(
        executable["selector"], selector_fields,
        "Buildx plugin executable selector",
    )
    target = require_exact_fields(
        executable["target"], selector_fields | {"sha256"},
        "Buildx plugin executable target",
    )
    host_docker = require_mapping(
        host_runtime.get("docker"), "host runtime Docker contract",
    )
    host_identity = require_mapping(
        host_docker.get("buildx_plugin"),
        "host runtime Buildx plugin identity",
    )
    common_target = {key: target[key] for key in selector_fields}
    require(
        executable == host_identity
        and executable["path"] == str(BUILDX_PLUGIN_PATH)
        and executable["resolved_path"] == str(BUILDX_PLUGIN_PATH)
        and selector == common_target
        and selector["path"] == str(BUILDX_PLUGIN_PATH)
        and selector["type"] == "regular"
        and selector["uid"] == 0
        and type(selector["gid"]) is int
        and type(selector["device"]) is int
        and type(selector["inode"]) is int
        and type(selector["mode"]) is str
        and re.fullmatch(r"[0-7]{4}", selector["mode"]) is not None
        and int(selector["mode"], 8) & 0o111 != 0
        and int(selector["mode"], 8) & 0o022 == 0
        and type(target["sha256"]) is str
        and BARE_SHA256.fullmatch(target["sha256"]) is not None
        and type(plugin["executable_size_bytes"]) is int
        and plugin["executable_size_bytes"] > 0,
        "Buildx plugin executable differs from the host runtime",
    )
    try:
        resolved = BUILDX_PLUGIN_PATH.resolve(strict=True)
        live_selector = buildx_executable_node(
            BUILDX_PLUGIN_PATH, follow=False,
        )
        live_target = buildx_executable_node(resolved)
        live_size = resolved.stat().st_size
        live_sha256 = sha256_file(resolved)
        resolved_after = BUILDX_PLUGIN_PATH.resolve(strict=True)
        selector_after = buildx_executable_node(
            BUILDX_PLUGIN_PATH, follow=False,
        )
        target_after = buildx_executable_node(resolved_after)
        size_after = resolved_after.stat().st_size
    except OSError as error:
        raise FinalizeError(
            f"Buildx plugin executable could not be inspected: {error}"
        ) from error
    live_target["sha256"] = live_sha256
    require(
        resolved == BUILDX_PLUGIN_PATH
        and resolved_after == resolved
        and live_selector == selector_after
        and live_target == {**target_after, "sha256": live_sha256}
        and live_size == size_after
        and executable == {
            "path": str(BUILDX_PLUGIN_PATH),
            "resolved_path": str(resolved),
            "selector": live_selector,
            "target": live_target,
        }
        and plugin["executable_size_bytes"] == live_size,
        "Buildx plugin executable differs from the current trusted file",
    )
    return executable


def validate_buildx_inspect_artifact(run, core_window, root=ROOT):
    rows = [
        row for row in run["artifacts"]["core"]
        if type(row) is dict and row.get("path") == BUILDX_INSPECT_PATH
    ]
    require(len(rows) == 1 and rows[0].get("stage") == "setup",
            "release has no unique setup Buildx inspection artifact")
    path = root / BUILDX_INSPECT_PATH
    raw, value = read_json_once(path)
    require(rows[0].get("sha256") == sha256_bytes(raw),
            "Buildx inspection artifact hash differs")
    value = require_exact_fields(value, {
        "schema", "status", "started_at", "finished_at", "observed_at",
        "run_id", "requested", "commands", "exit_codes", "plugin",
        "stdout", "stderr", "stdout_sha256", "stderr_sha256", "parsed",
    }, "Buildx inspection artifact")
    require(value["schema"] == BUILDX_INSPECT_SCHEMA
            and value["status"] == "passed"
            and value["run_id"] == run["run_id"],
            "Buildx inspection identity differs")
    expected_config = buildx_config_path(root, run["run_id"])
    require(value["requested"] == {
        "builder": "default", "config_path": str(expected_config),
        "docker_host": "unix:///var/run/docker.sock",
        "docker_config": "/usr/share/empty",
    }, "Buildx inspection request differs")
    prefix = [
        "/usr/bin/docker", "--host", "unix:///var/run/docker.sock",
        "--config", "/usr/share/empty", "buildx",
    ]
    require(value["commands"] == {
        "version": [*prefix, "version"],
        "inspect": [*prefix, "inspect", "default"],
    } and value["exit_codes"] == {"version": 0, "inspect": 0},
            "Buildx inspection command differs")
    stdout = value["stdout"]
    stderr = value["stderr"]
    require(type(stdout) is str and type(stderr) is str and stderr == ""
            and value["stdout_sha256"] == sha256_bytes(stdout.encode())
            and value["stderr_sha256"] == sha256_bytes(stderr.encode()),
            "Buildx inspection output digest differs")
    parsed = parse_buildx_inspect_output(stdout)
    require(value["parsed"] == parsed
            and parsed["name"] == "default" and parsed["driver"] == "docker"
            and parsed["nodes"] == [{
                "name": "default", "endpoint": "default",
                "status": "running",
                "buildkit_version": parsed["nodes"][0]["buildkit_version"],
                "platforms": parsed["nodes"][0]["platforms"],
            }]
            and parsed["nodes"][0]["buildkit_version"]
            and "linux/amd64" in parsed["nodes"][0]["platforms"],
            "Buildx inspection parsed builder differs")
    plugin = require_exact_fields(value["plugin"], {
        "version", "commit", "raw", "raw_sha256",
        "version_stdout", "version_stderr",
        "version_stdout_sha256", "version_stderr_sha256",
        "executable", "executable_size_bytes",
    }, "Buildx inspection plugin")
    match = re.fullmatch(
        r"github\.com/docker/buildx\s+(v[^\s]+)\s+([0-9a-f]{7,64})\s*",
        plugin["raw"],
    ) if type(plugin.get("raw")) is str else None
    host_runtime = require_mapping(
        run.get("host_runtime"), "release host runtime",
    )
    host_version = host_runtime["docker"]["buildx"]["version"]
    require(match is not None and plugin["version"] == match.group(1)
            and plugin["commit"] == match.group(2)
            and plugin["raw_sha256"] == sha256_bytes(plugin["raw"].encode())
            and plugin["version_stdout"] == plugin["raw"]
            and plugin["version_stderr"] == ""
            and plugin["version_stdout_sha256"] == plugin["raw_sha256"]
            and plugin["version_stderr_sha256"]
            == sha256_bytes(plugin["version_stderr"].encode())
            and plugin["version"] == host_version,
            "Buildx inspection plugin differs from the host runtime")
    validate_buildx_plugin_executable(plugin, host_runtime)
    started = parse_release_time(value["started_at"], "Buildx inspection start")
    finished = parse_release_time(value["finished_at"], "Buildx inspection finish")
    observed = parse_release_time(value["observed_at"], "Buildx inspection observation")
    require(core_window[0] <= started <= observed <= finished <= core_window[1],
            "Buildx inspection is outside the core command")
    return value


def bound_input_path(run, name, root=ROOT):
    inputs = run.get("inputs")
    require(isinstance(inputs, dict), "release inputs are missing")
    record = inputs.get(name)
    require(isinstance(record, dict), f"release input is missing: {name}")
    raw = record.get("path")
    require(type(raw) is str and raw, f"release input path is missing: {name}")
    path = resolve_path(raw, root)
    try:
        path.relative_to((root / "reports").resolve())
    except ValueError as error:
        raise FinalizeError(f"release input escapes reports: {name}") from error
    require(
        raw == display_path(path, root),
        f"release input path is not canonical: {name}",
    )
    require(path.is_file() and not path.is_symlink(), f"release input is not a regular file: {name}")
    require(set(record) == INPUT_FIELDS, f"release input fields differ: {name}")
    try:
        data = path.read_bytes()
        stat = path.stat()
    except OSError as error:
        raise FinalizeError(f"cannot read release input {name}: {error}") from error
    require(
        record.get("sha256") == sha256_bytes(data)
        and type(record.get("size_bytes")) is int
        and record["size_bytes"] == len(data)
        and record.get("mtime")
        == time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stat.st_mtime))
        and type(record.get("mtime_ns")) is int
        and record["mtime_ns"] == stat.st_mtime_ns
        and record.get("source_snapshot_sha256")
        == run.get("source_snapshot_sha256"),
        f"release input bytes drifted: {name}",
    )
    report = strict_json_bytes(data, f"release input {name}")
    require(isinstance(report, dict), f"release input is not an object: {name}")
    report_times = {
        key: report[key] for key in REPORT_TIME_FIELDS if key in report
    }
    require(
        report_times and record.get("report_times") == report_times,
        f"release input report timestamps differ: {name}",
    )
    return raw, path


def bound_soak_request(run, candidate_id, root=ROOT):
    soak_argument, soak_path = bound_input_path(run, "soak", root)
    try:
        raw = soak_path.read_bytes()
    except OSError as error:
        raise FinalizeError(f"cannot read release soak input: {error}") from error
    report = strict_json_bytes(raw, "release soak input")
    require(isinstance(report, dict), "release soak input is not an object")
    requested = report.get("requested_config")
    require(
        isinstance(requested, dict) and set(requested) == SOAK_REQUEST_FIELDS,
        "release soak requested config fields differ",
    )
    fixed = {
        "image": candidate_id,
        "duration_seconds": 24 * 60 * 60,
        "roll_interval_seconds": 6 * 60 * 60,
        "sample_interval_seconds": 30,
        "process_sample_interval_seconds": 5,
        "diagnostics_interval": "5s",
        "drain_delay_seconds": 5.0,
        "drain_timeout_seconds": 90,
        "websocket_idle_seconds": 65,
        "rate_scale": 1.0,
        "minimum_scenario_successes": 100,
        "cpus": "2",
        "memory": "4g",
        "memory_swap": "4g",
        "pids_limit": 256,
        "run_id": None,
        "keep_containers": False,
        "overwrite": False,
        "s3_access_key_sha256": sha256_bytes(b"edge-parity-test"),
        "s3_secret_key_sha256": sha256_bytes(b"edge-parity-local-only-password"),
    }
    require(
        all(requested.get(name) == value for name, value in fixed.items()),
        "release soak requested config differs from the production command contract",
    )
    require(
        type(requested.get("network")) is str and requested["network"]
        and type(requested.get("s3_container")) is str and requested["s3_container"]
        and (
            requested.get("s3_bucket") is None
            or type(requested.get("s3_bucket")) is str and requested["s3_bucket"]
        )
        and type(requested.get("output")) is str and requested["output"]
        and requested["output"] == soak_argument
        and resolve_path(requested["output"], root) == soak_path,
        "release soak requested paths or support resources are invalid",
    )
    return soak_argument, requested


def expected_release_commands(run, run_path, check_path, root=ROOT):
    candidate_id = run["candidate"]["go_image_id"]
    input_arguments = {
        name: bound_input_path(run, name, root)[0]
        for name in ("core", "isolation", "isolation_environment", "aws")
    }
    soak_argument, requested = bound_soak_request(run, candidate_id, root)
    input_arguments["soak"] = soak_argument
    identity = run.get("expected_aws_identity")
    require(isinstance(identity, dict), "expected AWS identity is missing")
    region = identity.get("region")
    require(type(region) is str and region, "expected AWS region is missing")
    profile = run.get("aws_profile")
    require(
        profile is None or (
            type(profile) is str and profile
            and not any(character in profile for character in "\x00\r\n")
        ),
        "AWS profile is invalid",
    )

    isolation = [
        *PYTHON_COMMAND, "scripts/probe_multi_tenant_isolation.py",
        "--image", candidate_id,
        "--output", input_arguments["isolation"],
        "--environment-output", input_arguments["isolation_environment"],
    ]
    aws = [
        *PYTHON_COMMAND, "scripts/probe_s3_aws_matrix.py", "--run-aws",
        "--go-image", candidate_id, "--region", region,
    ]
    if profile:
        aws.append(f"--profile={profile}")
    aws.extend(("--output", input_arguments["aws"]))
    soak = [
        *PYTHON_COMMAND, "scripts/release_soak.py", "--image", candidate_id,
        "--duration", "24h", "--roll-interval", "6h", "--sample-interval", "30s",
        "--process-sample-interval", "5s", "--minimum-scenario-successes", "100",
        "--network", requested["network"],
        "--s3-container", requested["s3_container"],
        "--cpus", "2", "--memory", "4g", "--memory-swap", "4g",
        "--pids-limit", "256",
        "--output", requested["output"],
    ]
    if requested["s3_bucket"]:
        soak.extend(("--s3-bucket", requested["s3_bucket"]))
    run_commands = [
        {
            "name": "core", "argv": ["/bin/bash", "--noprofile", "--norc", "scripts/verify.sh"],
            "environment_overrides": core_step_overrides(
                root, run["run_id"],
            ),
            "run_id": run["run_id"],
        },
        *contract_preflight_commands(root),
        {"name": "isolation", "argv": isolation},
        {"name": "aws", "argv": aws},
        {
            "name": "capacity-prep", "argv": capacity_prep_command(root),
            "expected_s3": run["candidate"]["images"]["s3"],
        },
        {"name": "soak", "argv": soak},
    ]

    run_relative = manifest_path(run_path, root)
    check_relative = manifest_path(check_path, root)
    common = [
        "--core-report", input_arguments["core"],
        "--isolation-report", input_arguments["isolation"],
        "--isolation-environment-report", input_arguments["isolation_environment"],
        "--aws-report", input_arguments["aws"],
        "--soak-report", input_arguments["soak"],
    ]
    run_argv = [
        RELEASE_PYTHON_LAUNCHER, "scripts/production_release_gate.py", "run", *common,
        "--output", run_relative,
        "--check-output", check_relative,
    ]
    check_argv = [
        RELEASE_PYTHON_LAUNCHER, "scripts/production_release_gate.py", "check", *common,
        "--run-manifest", run_relative,
        "--output", check_relative,
    ]
    for argv in (run_argv, check_argv):
        argv.extend(("--aws-region", region))
        if profile:
            argv.append(f"--aws-profile={profile}")
        argv.extend(("--expected-account-id", identity["account_id"]))
        if identity.get("principal_regex"):
            argv.extend(("--expected-principal-regex", identity["principal_regex"]))
        if identity.get("principal_prefix"):
            argv.extend(("--expected-principal-prefix", identity["principal_prefix"]))
        argv.extend((
            "--soak-network", requested["network"],
            "--soak-s3-container", requested["s3_container"],
        ))
        if requested["s3_bucket"]:
            argv.extend(("--soak-s3-bucket", requested["s3_bucket"]))

    reproduction = [
        {
            "name": "production-run", "argv": run_argv,
            "writes": run_relative, "related_check_result": check_relative,
        },
        {
            "name": "production-check", "argv": check_argv,
            "related_run_journal": run_relative, "writes": check_relative,
        },
    ]
    context = {
        "inputs": input_arguments,
        "requested": requested,
        "identity": identity,
        "profile": profile,
        "run_path": run_path.resolve(),
        "check_path": check_path.resolve(),
    }
    return run_commands, reproduction, context


def validate_command_entry(
    row, expected, source_sha256, label, host_runtime, region, profile,
    root=ROOT,
):
    require(isinstance(row, dict), f"{label} is not an object")
    expected_entrypoint = command_entrypoint(expected["argv"], root)
    fields = set(COMMAND_BASE_FIELDS)
    if expected.get("environment_overrides") is not None:
        fields.add("environment_overrides")
    if expected["name"] == "core":
        fields.add("buildx_state")
    if expected_entrypoint is not None:
        fields.add("entrypoint")
    if expected["name"] == "capacity-prep":
        fields.add("capacity_prep")
    require(set(row) == fields, f"{label} fields differ")
    require(row.get("name") == expected["name"], f"{label} name differs")
    require(
        isinstance(row.get("argv"), list)
        and all(type(value) is str for value in row["argv"])
        and row["argv"] == expected["argv"],
        f"{label} argv differs from the production command contract",
    )
    require(row.get("cwd") == str(root.resolve()), f"{label} cwd differs")
    require(
        type(row.get("exit_code")) is int and row["exit_code"] == 0,
        f"{label} contains a failure",
    )
    require(row.get("source_unchanged") is True, f"source changed during {label}")
    require(
        row.get("source_snapshot_before_sha256") == source_sha256
        and row.get("source_snapshot_after_sha256") == source_sha256,
        f"{label} source snapshot differs",
    )
    require(
        row.get("host_runtime_sha256")
        == host_runtime.get("contract_sha256"),
        f"{label} host runtime differs",
    )
    try:
        release_host_runtime.validate_step_environment(
            row.get("environment"), root, region, profile,
            expected.get("environment_overrides"),
        )
    except release_host_runtime.RuntimeTrustError as error:
        raise FinalizeError(f"{label} environment differs: {error}") from error
    if expected.get("environment_overrides") is not None:
        require(
            row.get("environment_overrides") == expected["environment_overrides"],
            f"{label} environment overrides differ",
        )
    if expected["name"] == "core":
        validate_buildx_state_record(
            row.get("buildx_state"), expected["run_id"], root,
        )
    if expected_entrypoint is not None:
        require(row.get("entrypoint") == expected_entrypoint, f"{label} entrypoint differs")
    if expected["name"] == "capacity-prep":
        validate_capacity_prep_evidence(
            row.get("capacity_prep"), expected.get("expected_s3"),
        )
    return (
        parse_release_time(row.get("started_at"), f"{label}.started_at"),
        parse_release_time(row.get("finished_at"), f"{label}.finished_at"),
    )


def parse_check_options(argv):
    require(
        isinstance(argv, list)
        and all(type(value) is str for value in argv)
        and argv[:3] == [
            RELEASE_PYTHON_LAUNCHER,
            "scripts/production_release_gate.py", "check",
        ],
        "check command argv prefix differs",
    )
    result = {}
    index = 3
    while index < len(argv):
        token = argv[index]
        require(token.startswith("--"), f"check command contains a positional argument: {token!r}")
        if "=" in token:
            option, value = token[2:].split("=", 1)
            index += 1
        else:
            option = token[2:]
            require(index + 1 < len(argv), f"check command option has no value: {token}")
            value = argv[index + 1]
            index += 2
        require(option in CHECK_VALUE_OPTIONS, f"check command option is not allowed: --{option}")
        require(option not in result, f"check command option is duplicated: --{option}")
        require(value and not any(character in value for character in "\x00\r\n"), f"check command option value is invalid: --{option}")
        result[option] = value
    require(
        not ({"expected-principal-regex", "expected-principal-prefix"} <= set(result)),
        "check command supplies both AWS principal matchers",
    )
    return result


def validate_check_argv(argv, context, root=ROOT):
    options = parse_check_options(argv)
    expected_paths = {
        "core-report": resolve_path(context["inputs"]["core"], root),
        "isolation-report": resolve_path(context["inputs"]["isolation"], root),
        "isolation-environment-report": resolve_path(
            context["inputs"]["isolation_environment"], root,
        ),
        "aws-report": resolve_path(context["inputs"]["aws"], root),
        "soak-report": resolve_path(context["inputs"]["soak"], root),
        "run-manifest": context["run_path"],
        "output": context["check_path"],
    }
    for name, expected in expected_paths.items():
        actual = resolve_path(options.get(name, CHECK_PATH_DEFAULTS[name]), root)
        require(actual == expected, f"check command --{name} differs from the bound release pair")

    requested = context["requested"]
    require(
        options.get("soak-network", "go-edge-parity_default") == requested["network"]
        and options.get("soak-s3-container", "go-edge-parity-s3-1")
        == requested["s3_container"]
        and options.get("soak-s3-bucket") == requested["s3_bucket"],
        "check command soak parameters differ from the bound soak request",
    )
    identity = context["identity"]
    explicit_identity = {
        "aws-region": identity.get("region"),
        "expected-account-id": identity.get("account_id"),
        "expected-principal-regex": identity.get("principal_regex"),
        "expected-principal-prefix": identity.get("principal_prefix"),
        "aws-profile": context.get("profile"),
    }
    for name, expected in explicit_identity.items():
        if name in options:
            require(
                expected is not None and options[name] == expected,
                f"check command --{name} differs from the bound AWS policy",
            )


def validate_release_journals(
    run, check, run_path, check_path, run_started, run_finished,
    check_started, check_finished, root=ROOT,
):
    expected, reproduction, context = expected_release_commands(
        run, run_path, check_path, root,
    )
    require(
        tuple(row["name"] for row in expected) == REQUIRED_RUN_COMMANDS,
        "derived run command order differs from the production contract",
    )
    require(
        run.get("reproduction_commands") == reproduction
        and check.get("reproduction_commands") == reproduction,
        "run/check reproduction commands differ from the independently derived contract",
    )
    commands = run.get("commands")
    require(
        isinstance(commands, list) and len(commands) == len(expected),
        "run command journal is incomplete",
    )
    previous_finished = run_started
    command_windows = {}
    capacity_prep_times = None
    for row, spec in zip(commands, expected):
        started, finished = validate_command_entry(
            row, spec, run["source_snapshot_sha256"],
            f"run command {spec['name']}", run["host_runtime"],
            context["identity"]["region"], context["profile"], root,
        )
        require(
            previous_finished <= started <= finished <= run_finished,
            f"run command timeline is inconsistent: {spec['name']}",
        )
        command_windows[spec["name"]] = (started, finished)
        if spec["name"] == "capacity-prep":
            evidence = row["capacity_prep"]
            before_observed_at = parse_release_time(
                evidence["before_observed_at"],
                "soak capacity prep before observation",
            )
            after_observed_at = parse_release_time(
                evidence["after_observed_at"],
                "soak capacity prep after observation",
            )
            recorded_at = parse_release_time(
                evidence["recorded_at"], "soak capacity prep record",
            )
            require(
                before_observed_at <= started <= finished
                <= after_observed_at <= recorded_at
                and (started - before_observed_at).total_seconds()
                <= CAPACITY_PREP_BEFORE_START_MAX_SECONDS
                and (after_observed_at - finished).total_seconds()
                <= CAPACITY_PREP_FINISH_AFTER_MAX_SECONDS
                and (recorded_at - after_observed_at).total_seconds()
                <= CAPACITY_PREP_AFTER_RECORD_MAX_SECONDS,
                "soak capacity prep observations are stale or outside its command",
            )
            capacity_prep_times = {
                "before": before_observed_at,
                "after": after_observed_at,
                "recorded": recorded_at,
            }
        previous_finished = finished

    validate_buildx_inspect_artifact(run, command_windows["core"], root)
    require(capacity_prep_times is not None, "soak capacity prep evidence is missing")
    soak_started = command_windows["soak"][0]
    require(
        capacity_prep_times["recorded"] <= soak_started
        and (soak_started - capacity_prep_times["recorded"]).total_seconds()
        <= CAPACITY_PREP_RECORD_TO_SOAK_MAX_SECONDS,
        "soak capacity prep evidence was recorded too early or after soak started",
    )

    inputs = run.get("inputs")
    require(isinstance(inputs, dict), "release inputs are missing")
    input_commands = {
        "core": "core",
        "isolation": "isolation",
        "isolation_environment": "isolation",
        "aws": "aws",
        "soak": "soak",
    }
    require(set(inputs) == REQUIRED_INPUTS, "release input inventory is incomplete")
    previous_input_observed = previous_finished
    for name in REQUIRED_INPUT_ORDER:
        command_name = input_commands[name]
        record = require_exact_fields(
            inputs.get(name), INPUT_FIELDS, f"run release input {name}",
        )
        command_started, command_finished = command_windows[command_name]
        report_times = record.get("report_times")
        require(
            isinstance(report_times, dict) and report_times,
            f"release input has no report timestamps: {name}",
        )
        for label, timestamp in {"mtime": record.get("mtime"), **report_times}.items():
            observed = parse_report_time(timestamp, f"release input {name} {label}")
            require(
                command_started <= observed <= command_finished,
                f"release input timestamp is outside its command: {name}.{label}",
            )
        observed_at = parse_report_time(
            record.get("observed_at"), f"release input {name} observation",
        )
        require(
            previous_input_observed <= observed_at <= run_finished,
            f"release input observation is outside final validation or out of order: {name}",
        )
        previous_input_observed = observed_at

    check_commands = check.get("commands")
    require(
        isinstance(check_commands, list) and len(check_commands) == 1,
        "check command journal is missing or invalid",
    )
    row = check_commands[0]
    require(isinstance(row, dict), "check command journal is missing or invalid")
    actual_argv = row.get("argv")
    spec = {"name": "check", "argv": actual_argv}
    started, finished = validate_command_entry(
        row, spec, run["source_snapshot_sha256"], "check command",
        run["host_runtime"], context["identity"]["region"],
        context["profile"], root,
    )
    validate_check_argv(actual_argv, context, root)
    require(
        run_finished <= started <= check_started <= finished <= check_finished,
        "check command timeline is inconsistent",
    )
    check_inputs = require_mapping(check.get("inputs"), "check release inputs")
    require(
        set(check_inputs) == REQUIRED_INPUTS,
        "check release input inventory is incomplete",
    )
    previous_observed = started
    for name in REQUIRED_INPUT_ORDER:
        run_record = require_exact_fields(
            inputs.get(name), INPUT_FIELDS, f"run release input {name}",
        )
        check_record = require_exact_fields(
            check_inputs.get(name), INPUT_FIELDS, f"check release input {name}",
        )
        require(
            {key: value for key, value in check_record.items() if key != "observed_at"}
            == {key: value for key, value in run_record.items() if key != "observed_at"},
            f"check release input differs from run: {name}",
        )
        observed = parse_report_time(
            check_record.get("observed_at"),
            f"check release input {name} observation",
        )
        require(
            previous_observed <= observed <= finished,
            f"check release input observation is outside the check command or out of order: {name}",
        )
        previous_observed = observed


def validate_image_record(value, label):
    value = require_exact_fields(value, IMAGE_FIELDS, label)
    require(
        type(value["ref"]) is str and bool(value["ref"])
        and not any(character in value["ref"] for character in "\x00\r\n")
        and type(value["id"]) is str and SHA256.fullmatch(value["id"]) is not None
        and type(value["repo_digests"]) is list
        and all(
            type(item) is str
            and re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", item) is not None
            for item in value["repo_digests"]
        )
        and value["repo_digests"] == sorted(value["repo_digests"])
        and len(value["repo_digests"]) == len(set(value["repo_digests"]))
        and type(value["size_bytes"]) is int and value["size_bytes"] > 0,
        f"{label} identity is invalid",
    )
    return value


def validate_candidate_record(candidate):
    candidate = require_exact_fields(candidate, CANDIDATE_FIELDS, "candidate record")
    images = require_exact_fields(
        candidate["images"], REQUIRED_IMAGES, "candidate image inventory",
    )
    live_images = require_exact_fields(
        candidate["live_images"], REQUIRED_IMAGES, "live image inventory",
    )
    for name in sorted(REQUIRED_IMAGES):
        recorded = validate_image_record(images[name], f"candidate image {name}")
        live = validate_image_record(live_images[name], f"live image {name}")
        require(live == recorded, f"live image record differs from candidate image: {name}")
    require(
        candidate["go_image_id"] == images["go"]["id"]
        and candidate["go_image_ref"] == images["go"]["ref"],
        "candidate Go image identity differs from image inventory",
    )
    return images


def validate_admission_boundaries(manifest):
    require(
        manifest.get("admission_scope") == ADMISSION_SCOPE,
        "release admission scope differs from the production contract",
    )
    preconditions = manifest.get("preconditions")
    require(
        type(preconditions) is list
        and [row.get("id") if type(row) is dict else None for row in preconditions]
        == list(PRECONDITION_STATUSES),
        "release deployment precondition IDs or order differ",
    )
    for row in preconditions:
        require_exact_fields(row, {"id", "status", "requirement"}, "release precondition")
        require(
            row["status"] == PRECONDITION_STATUSES[row["id"]]
            and type(row["requirement"]) is str and bool(row["requirement"]),
            f"release deployment precondition differs: {row['id']}",
        )
    limits = manifest.get("known_scope_limits")
    require(
        type(limits) is list
        and [row.get("id") if type(row) is dict else None for row in limits]
        == list(KNOWN_LIMIT_CLASSIFICATIONS),
        "release known-limit IDs or order differ",
    )
    for row in limits:
        require_exact_fields(row, {"id", "classification", "detail"}, "release known limit")
        require(
            row["classification"] == KNOWN_LIMIT_CLASSIFICATIONS[row["id"]]
            and type(row["detail"]) is str and bool(row["detail"]),
            f"release known-limit classification differs: {row['id']}",
        )


def validate_release_validations(value, expected_aws_identity):
    require(type(value) is list and len(value) == 4, "release validation inventory is incomplete")
    expected = (
        ("core-52-stage", {"name", "status"}),
        ("multi-tenant-isolation", {"name", "status"}),
        ("real-aws-matrix", {"name", "status", "identity"}),
        ("24-hour-soak", {"name", "status"}),
    )
    for row, (name, fields) in zip(value, expected):
        row = require_exact_fields(row, fields, f"release validation {name}")
        require(
            row["name"] == name and row["status"] == "passed",
            f"release validation differs: {name}",
        )
        if name == "real-aws-matrix":
            identity = require_exact_fields(
                row["identity"], AWS_VALIDATION_IDENTITY_FIELDS,
                "release AWS validation identity",
            )
            principal = identity["principal"]
            require(
                identity["region"] == expected_aws_identity["region"]
                and identity["account_id"] == expected_aws_identity["account_id"]
                and type(principal) is str and bool(principal),
                "release AWS validation identity differs from its policy",
            )
            prefix = expected_aws_identity["principal_prefix"]
            pattern = expected_aws_identity["principal_regex"]
            if prefix is not None:
                require(
                    principal.startswith(prefix),
                    "release AWS validation principal differs from its prefix policy",
                )
            else:
                try:
                    matched = re.fullmatch(pattern, principal) is not None
                except re.error as error:
                    raise FinalizeError(
                        f"expected AWS principal regex is invalid: {error}"
                    ) from error
                require(matched, "release AWS validation principal differs from its regex policy")


def validate_evidence_file_record(record, fields, label, root=ROOT):
    record = require_exact_fields(record, fields, label)
    raw = record["path"]
    require(type(raw) is str and raw, f"{label} path is missing")
    path = resolve_path(raw, root)
    try:
        path.relative_to((root / "reports").resolve())
    except ValueError as error:
        raise FinalizeError(f"{label} escapes reports: {raw}") from error
    require(raw == display_path(path, root), f"{label} path is not canonical")
    require(path.is_file() and not path.is_symlink(), f"{label} is not a regular file")
    try:
        data = path.read_bytes()
        stat = path.stat()
    except OSError as error:
        raise FinalizeError(f"cannot read {label}: {error}") from error
    require(
        type(record["sha256"]) is str
        and BARE_SHA256.fullmatch(record["sha256"]) is not None
        and record["sha256"] == sha256_bytes(data)
        and type(record["size_bytes"]) is int
        and record["size_bytes"] == len(data)
        and record["mtime"]
        == time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stat.st_mtime))
        and type(record["mtime_ns"]) is int
        and record["mtime_ns"] == stat.st_mtime_ns,
        f"{label} bytes or metadata drifted",
    )
    return raw


def validate_artifact_inventory(manifest, root=ROOT):
    artifacts = require_exact_fields(
        manifest.get("artifacts"), {"core", "soak_runtime"},
        "release artifact inventory",
    )
    require(
        type(artifacts["core"]) is list and bool(artifacts["core"])
        and type(artifacts["soak_runtime"]) is list
        and bool(artifacts["soak_runtime"]),
        "release artifact inventory is incomplete",
    )
    seen = set()
    inputs = require_mapping(manifest.get("inputs"), "release inputs")
    for name, record in inputs.items():
        require(type(record) is dict, f"input record is invalid: {name}")
        raw = record.get("path")
        require(type(raw) is str and raw, f"release input path is missing: {name}")
        require(raw not in seen, f"duplicate evidence path: {raw}")
        seen.add(raw)
    for row in artifacts["core"]:
        raw = validate_evidence_file_record(
            row, CORE_ARTIFACT_FIELDS, "core artifact", root,
        )
        require(type(row["stage"]) is str and row["stage"], "core artifact stage is invalid")
        require(raw not in seen, f"duplicate evidence path: {raw}")
        seen.add(raw)
    for row in artifacts["soak_runtime"]:
        raw = validate_evidence_file_record(
            row, SOAK_ARTIFACT_FIELDS, "soak runtime artifact", root,
        )
        require(raw not in seen, f"duplicate evidence path: {raw}")
        seen.add(raw)


def validate_release_pair(run, check, run_path, check_path, run_bytes, check_bytes, root=ROOT):
    for label, value, mode in (("run", run, "run"), ("check", check, "check")):
        require(isinstance(value, dict), f"{label} manifest is not an object")
        expected_fields = RUN_MANIFEST_FIELDS if mode == "run" else CHECK_MANIFEST_FIELDS
        require(set(value) == expected_fields, f"{label} manifest fields differ")
        require(value.get("schema") == RELEASE_SCHEMA, f"{label} manifest schema is invalid")
        require(value.get("mode") == mode, f"{label} manifest mode is invalid")
        require(value.get("status") == "passed", f"{label} manifest did not pass")
        require(value.get("admission") == "approved", f"{label} manifest admission is not approved")
        require(value.get("errors") == [], f"{label} manifest contains errors")
    for field in (
        "source_sha256", "source_inventory", "source_snapshot_sha256",
        "candidate", "artifacts",
        "validations", "known_scope_limits", "admission_scope", "preconditions",
        "expected_aws_identity",
        "aws_profile", "host_runtime",
    ):
        require(canonical(run.get(field)) == canonical(check.get(field)), f"run/check {field} differs")
    require(
        canonical(normalized_inputs(run.get("inputs"))) == canonical(normalized_inputs(check.get("inputs"))),
        "run/check inputs differ",
    )
    run_id = run.get("run_id")
    run_id_match = RUN_ID.fullmatch(run_id) if type(run_id) is str else None
    require(run_id_match is not None, "run manifest has no valid formal run ID")
    run_relative = manifest_path(run_path, root)
    check_relative = manifest_path(check_path, root)
    run_started = parse_release_time(run.get("started_at"), "run.started_at")
    run_finished = parse_release_time(run.get("finished_at"), "run.finished_at")
    check_started = parse_release_time(check.get("started_at"), "check.started_at")
    check_finished = parse_release_time(check.get("finished_at"), "check.finished_at")
    run_id_started = dt.datetime.strptime(
        run_id_match.group("timestamp"), "%Y%m%dT%H%M%SZ",
    ).replace(tzinfo=dt.timezone.utc)
    require(run_id_started == run_started, "formal run ID timestamp differs from run.started_at")
    require(check.get("run_id") == run_id, "check manifest run ID differs")
    require(
        check.get("run_manifest_sha256") == sha256_bytes(run_bytes),
        "check manifest is not bound to the selected run manifest bytes",
    )
    require(
        check.get("run_manifest_path") == run_relative,
        "check manifest path does not identify the selected run manifest",
    )
    require(
        run_started <= run_finished <= check_started <= check_finished,
        "run/check manifest timeline is inconsistent",
    )
    core_rows = [
        row for row in run.get("commands", [])
        if type(row) is dict and row.get("name") == "core"
    ]
    require(
        len(core_rows) == 1,
        "run command journal does not contain exactly one core command",
    )
    buildx_observation = validate_buildx_check_record(
        check.get("buildx_state_verification"),
        core_rows[0].get("buildx_state"), run_id, root,
    )
    observed_at = parse_release_time(
        buildx_observation["observed_at"],
        "independent Buildx observation",
    )
    require(
        check_started <= observed_at <= check_finished,
        "independent Buildx observation is outside the check window",
    )
    source = run.get("source_sha256")
    inventory = validate_source_inventory(
        run.get("source_inventory"), "release source inventory",
    )
    require(isinstance(source, dict) and source, "source hash inventory is missing")
    require(
        all(type(value) is str and BARE_SHA256.fullmatch(value) for value in source.values()),
        "source hash inventory is invalid",
    )
    require(
        source == source_content_hashes(inventory),
        "source hashes differ from the structured inventory",
    )
    require(
        run.get("source_snapshot_sha256") == snapshot_digest(inventory),
        "source snapshot aggregate is invalid",
    )
    require(
        inventory == canonical_source_inventory(root),
        "release source inventory differs from the canonical current workspace",
    )
    candidate = run.get("candidate")
    images = validate_candidate_record(candidate)
    aws_expectation = validate_worm_compatible_aws_policy(
        run.get("expected_aws_identity"), run.get("aws_profile"),
    )
    try:
        release_host_runtime.validate_host_runtime(
            run.get("host_runtime"), root, aws_expectation["region"],
            run.get("aws_profile"),
        )
    except release_host_runtime.RuntimeTrustError as error:
        raise FinalizeError(str(error)) from error
    validate_release_validations(run.get("validations"), aws_expectation)
    validate_admission_boundaries(run)
    require(set(run.get("inputs") or {}) == REQUIRED_INPUTS, "release input inventory is incomplete")
    validate_artifact_inventory(run, root)
    expected_outputs = {"run_journal": run_relative, "check_result": check_relative}
    require(run.get("related_outputs") == expected_outputs, "run manifest related outputs are inconsistent")
    require(check.get("related_outputs") == expected_outputs, "check manifest related outputs are inconsistent")
    validate_release_journals(
        run, check, run_path, check_path, run_started, run_finished,
        check_started, check_finished, root,
    )
    return images, {
        "run_id": run_id,
        "run_started_at": run["started_at"],
        "run_finished_at": run["finished_at"],
        "check_started_at": check["started_at"],
        "check_finished_at": check["finished_at"],
        "run_manifest_path": run_relative,
        "check_manifest_path": check_relative,
    }


def release_pair_record(identity, run_bytes, check_bytes, source_snapshot, candidate_image):
    record = {
        "schema": "go-edge-production-release-pair-v1",
        **identity,
        "run_manifest_sha256": sha256_bytes(run_bytes),
        "check_manifest_sha256": sha256_bytes(check_bytes),
        "source_snapshot_sha256": source_snapshot,
        "candidate_image_id": candidate_image,
    }
    record["pair_sha256"] = sha256_bytes(canonical(record).encode())
    return record


def collect_records(manifest):
    records = {}
    for name, record in manifest["inputs"].items():
        require(isinstance(record, dict) and re.fullmatch(r"[0-9a-f]{64}", record.get("sha256", "")), f"input is not hash-bound: {name}")
        require(record["path"] not in records, f"duplicate evidence path: {record['path']}")
        records[record["path"]] = record["sha256"]
    artifacts = manifest.get("artifacts")
    require(isinstance(artifacts, dict), "artifact inventory is missing")
    for group, rows in artifacts.items():
        require(isinstance(rows, list), f"artifact group is invalid: {group}")
        for record in rows:
            require(isinstance(record, dict) and re.fullmatch(r"[0-9a-f]{64}", record.get("sha256", "")), f"artifact is not hash-bound: {group}")
            path = record.get("path")
            require(path not in records, f"duplicate evidence path: {path}")
            records[path] = record["sha256"]
    require(records, "release has no evidence records")
    return records


def copy_evidence(records, destination, root=ROOT):
    copied = []
    captured = {}
    for raw, expected in sorted(records.items()):
        relative, source = workspace_file(raw, "evidence", root)
        try:
            data = source.read_bytes()
        except OSError as error:
            raise FinalizeError(f"cannot read evidence {relative}: {error}") from error
        actual = sha256_bytes(data)
        require(actual == expected, f"evidence hash drifted: {relative}")
        target = destination / "evidence" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        require(sha256_file(target) == expected, f"copied evidence hash differs: {relative}")
        copied.append({
            "source_path": str(relative),
            "archive_path": str(target.relative_to(destination)),
            "sha256": expected,
            "size_bytes": target.stat().st_size,
        })
        captured[str(relative)] = data
    return copied, captured


def source_tar(source_inventory, destination, root=ROOT):
    source_inventory = validate_source_inventory(
        source_inventory, "source archive inventory",
    )
    captured = []
    for raw, expected in sorted(source_inventory.items()):
        relative = Path(".") if raw == "." else safe_relative(raw, "source")
        source = root / relative
        require(source.exists() or source.is_symlink(), f"source is missing: {relative}")
        try:
            before = source.lstat()
            mode = stat.S_IMODE(before.st_mode)
            if stat.S_ISLNK(before.st_mode):
                link = os.readlink(source)
                data = None
                target_bytes = os.fsencode(link)
                actual = {
                    "kind": "symlink", "mode": mode,
                    "sha256": sha256_bytes(b"symlink\0" + target_bytes),
                    "target_sha256": sha256_bytes(target_bytes),
                }
                after = source.lstat()
            elif stat.S_ISREG(before.st_mode):
                link = None
                descriptor = os.open(
                    source, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                )
                try:
                    opened = os.fstat(descriptor)
                    require(stat.S_ISREG(opened.st_mode)
                            and (opened.st_dev, opened.st_ino)
                            == (before.st_dev, before.st_ino),
                            f"source changed before archive capture: {relative}")
                    blocks = []
                    while True:
                        block = os.read(descriptor, 1024 * 1024)
                        if not block:
                            break
                        blocks.append(block)
                    data = b"".join(blocks)
                    after_open = os.fstat(descriptor)
                finally:
                    os.close(descriptor)
                link = None
                actual = {
                    "kind": "regular", "mode": mode,
                    "sha256": sha256_bytes(data),
                }
                require(
                    (after_open.st_dev, after_open.st_ino, after_open.st_size,
                     after_open.st_mtime_ns, stat.S_IMODE(after_open.st_mode))
                    == (opened.st_dev, opened.st_ino, opened.st_size,
                        opened.st_mtime_ns, mode),
                    f"source changed during archive capture: {relative}",
                )
                after = source.lstat()
            elif stat.S_ISDIR(before.st_mode):
                link = None
                data = None
                actual = {"kind": "directory", "mode": mode}
                after = source.lstat()
            else:
                raise FinalizeError(
                    f"source archive contains unsupported file type: {relative}"
                )
        except OSError as error:
            raise FinalizeError(f"cannot capture source {relative}: {error}") from error
        require(
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
             stat.S_IMODE(after.st_mode))
            == (before.st_dev, before.st_ino, before.st_size,
                before.st_mtime_ns, mode),
            f"source identity changed during archive capture: {relative}",
        )
        require(actual == expected, f"source identity drifted: {relative}")
        captured.append((raw, relative, actual, link, data))

    destination.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(destination, "w", format=tarfile.PAX_FORMAT, dereference=False) as archive:
        for raw, relative, record, link, data in captured:
            name = "source" if raw == "." else f"source/{relative.as_posix()}"
            info = tarfile.TarInfo(name)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            info.mode = record["mode"]
            if record["kind"] == "directory":
                info.type = tarfile.DIRTYPE
                info.size = 0
                archive.addfile(info)
            elif link is not None:
                info.type = tarfile.SYMTYPE
                info.linkname = link
                info.size = 0
                archive.addfile(info)
            else:
                info.type = tarfile.REGTYPE
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    expected_names = [
        "source" if row[0] == "." else f"source/{row[1].as_posix()}"
        for row in captured
    ]
    with tarfile.open(destination, "r") as archive:
        members = archive.getmembers()
        require([member.name for member in members] == expected_names, "source tar member inventory differs")
        for member, (_raw, _relative, expected, link, _data) in zip(members, captured):
            require(member.mode == expected["mode"],
                    f"source tar member mode differs: {member.name}")
            if expected["kind"] == "directory":
                require(member.isdir(), f"source tar directory differs: {member.name}")
                continue
            if link is not None:
                require(member.issym() and member.linkname == link, f"source tar symlink differs: {member.name}")
                target_bytes = os.fsencode(member.linkname)
                actual = {
                    "kind": "symlink", "mode": member.mode,
                    "sha256": sha256_bytes(b"symlink\0" + target_bytes),
                    "target_sha256": sha256_bytes(target_bytes),
                }
            else:
                require(member.isfile(), f"source tar member is not a file: {member.name}")
                stream = archive.extractfile(member)
                require(stream is not None, f"source tar member cannot be read: {member.name}")
                actual = {"kind": "regular", "mode": member.mode,
                          "sha256": sha256_bytes(stream.read())}
            require(actual == expected, f"source tar identity differs: {member.name}")
    return {
        "path": str(destination.relative_to(destination.parents[1])),
        "sha256": sha256_file(destination),
        "files": len(source_content_hashes(source_inventory)),
    }


def docker_inspect(image_id):
    output = _signal_safe_docker_capture(
        [*DOCKER_COMMAND, "image", "inspect", image_id], timeout=60,
    )
    value = json.loads(output)
    require(isinstance(value, list) and len(value) == 1 and value[0].get("Id") == image_id, f"Docker image inspect mismatch: {image_id}")
    return value[0]


def _process_group_present(process_group):
    try:
        os.killpg(process_group, 0)
    except ProcessLookupError:
        return False
    return True


def _terminate_and_reap_process_group(process, label):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired as error:
            raise FinalizeError(
                f"{label} process group survived SIGKILL deadline"
            ) from error
    if _process_group_present(process.pid):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 10
        while (_process_group_present(process.pid)
               and time.monotonic() < deadline):
            time.sleep(0.02)
    require(
        process.returncode is not None
        and not _process_group_present(process.pid),
        f"{label} process-group cleanup is incomplete",
    )


def _signal_safe_docker_capture(argv, timeout):
    process = None
    previous_mask = None
    try:
        try:
            if hasattr(signal, "pthread_sigmask"):
                previous_mask = signal.pthread_sigmask(
                    signal.SIG_BLOCK, set(TERMINAL_SIGNALS),
                )
            child_preexec = (
                (lambda: signal.pthread_sigmask(
                    signal.SIG_SETMASK, previous_mask,
                )) if previous_mask is not None else None
            )
            process = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, start_new_session=True,
                env=release_host_runtime.minimal_system_environment(),
                preexec_fn=child_preexec,
            )
        finally:
            if previous_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
                previous_mask = None
        stdout, stderr = process.communicate(timeout=timeout)
        if _process_group_present(process.pid):
            _terminate_and_reap_process_group(process, "docker image inspect")
            raise FinalizeError(
                "docker image inspect left descendants after exit"
            )
        if process.returncode != 0:
            raise subprocess.CalledProcessError(
                process.returncode, argv, stdout, stderr,
            )
        return stdout
    except subprocess.TimeoutExpired:
        require(process is not None, "docker image inspect was not started")
        _terminate_and_reap_process_group(process, "docker image inspect")
        raise
    except BaseException:
        if process is not None and (
            process.returncode is None
            or _process_group_present(process.pid)
        ):
            _terminate_and_reap_process_group(process, "docker image inspect")
        raise
    finally:
        if process is not None:
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()


def docker_save_gzip(image_id, destination):
    process = None
    try:
        with destination.open("xb") as raw:
            with gzip.GzipFile(
                filename="", mode="wb", fileobj=raw, mtime=0,
            ) as compressed:
                previous_mask = None
                try:
                    if hasattr(signal, "pthread_sigmask"):
                        previous_mask = signal.pthread_sigmask(
                            signal.SIG_BLOCK, set(TERMINAL_SIGNALS),
                        )
                    child_preexec = (
                        (lambda: signal.pthread_sigmask(
                            signal.SIG_SETMASK, previous_mask,
                        ))
                        if previous_mask is not None else None
                    )
                    process = subprocess.Popen(
                        [*DOCKER_COMMAND, "image", "save", image_id],
                        stdout=subprocess.PIPE, start_new_session=True,
                        env=release_host_runtime.minimal_system_environment(),
                        preexec_fn=child_preexec,
                    )
                    if previous_mask is not None:
                        signal.pthread_sigmask(
                            signal.SIG_SETMASK, previous_mask,
                        )
                        previous_mask = None
                    require(process.stdout is not None,
                            "docker image save has no stdout pipe")
                    shutil.copyfileobj(
                        process.stdout, compressed, length=1024 * 1024,
                    )
                    code = process.wait()
                    if _process_group_present(process.pid):
                        _terminate_and_reap_process_group(
                            process, "docker image save",
                        )
                        raise FinalizeError(
                            "docker image save left descendants after exit"
                        )
                except BaseException:
                    if process is not None and (
                        process.returncode is None
                        or _process_group_present(process.pid)
                    ):
                        _terminate_and_reap_process_group(
                            process, "docker image save",
                        )
                    raise
                finally:
                    if process is not None and process.stdout is not None:
                        process.stdout.close()
                    if previous_mask is not None:
                        signal.pthread_sigmask(
                            signal.SIG_SETMASK, previous_mask,
                        )
        require(
            code == 0,
            f"docker image save failed for {image_id}: exit {code}",
        )
    except BaseException:
        # Keep the uniquely staged partial archive.  A stat/unlink cleanup can
        # delete a same-UID replacement inserted between those operations.
        raise


def validate_docker_archive(path, image_id):
    require(path.is_file() and path.stat().st_size > 0, f"Docker image archive is empty: {image_id}")
    digest = image_id.removeprefix("sha256:")
    try:
        with tarfile.open(path, "r:gz") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            require(
                members and len(names) == len(set(names))
                and all(
                    type(name) is str and name
                    and not any(character in name for character in ("\x00", "\r", "\n", "\\"))
                    and not PurePosixPath(name).is_absolute()
                    and ".." not in PurePosixPath(name).parts
                    for name in names
                )
                and all(member.isfile() or member.isdir() for member in members),
                f"Docker image archive has an unsafe member inventory: {image_id}",
            )
            manifest_member = next((member for member in members if member.name == "manifest.json"), None)
            require(manifest_member is not None and manifest_member.isfile(), f"Docker image archive has no manifest: {image_id}")
            stream = archive.extractfile(manifest_member)
            require(stream is not None, f"Docker image manifest cannot be read: {image_id}")
            manifest = strict_json_bytes(stream.read(), f"Docker image archive manifest {image_id}")
            require(
                type(manifest) is list and len(manifest) == 1 and type(manifest[0]) is dict,
                f"Docker image archive manifest must contain exactly one image: {image_id}",
            )
            row = manifest[0]
            config_names = {
                f"{digest}.json", f"blobs/sha256/{digest}",
            }
            config_name = row.get("Config")
            require(config_name is not None and config_name in names, f"Docker image archive is not bound to {image_id}")
            require(config_name in config_names, f"Docker image archive config path differs from {image_id}")
            config_member = archive.getmember(config_name)
            require(config_member.isfile(), f"Docker image config is not a regular file: {image_id}")
            config_stream = archive.extractfile(config_member)
            require(config_stream is not None, f"Docker image config cannot be read: {image_id}")
            config_data = config_stream.read()
            require(
                sha256_bytes(config_data) == digest,
                f"Docker image config digest differs: {image_id}",
            )
            config = strict_json_bytes(config_data, f"Docker image config {image_id}")
            require(type(config) is dict, f"Docker image config is not an object: {image_id}")
            rootfs = config.get("rootfs")
            require(
                type(rootfs) is dict and rootfs.get("type") == "layers",
                f"Docker image config rootfs differs: {image_id}",
            )
            diff_ids = rootfs.get("diff_ids")
            layers = row.get("Layers")
            require(
                type(diff_ids) is list and diff_ids
                and all(type(value) is str and SHA256.fullmatch(value) is not None for value in diff_ids),
                f"Docker image config diff_ids are invalid: {image_id}",
            )
            require(
                type(layers) is list and layers
                and len(layers) == len(diff_ids)
                and all(type(value) is str for value in layers)
                and len(layers) == len(set(layers)),
                f"Docker image layer inventory differs from config diff_ids: {image_id}",
            )
            for index, (layer_name, diff_id) in enumerate(zip(layers, diff_ids)):
                require(
                    type(layer_name) is str and layer_name in names
                    and layer_name not in {config_name, "manifest.json"}
                    and not PurePosixPath(layer_name).is_absolute()
                    and ".." not in PurePosixPath(layer_name).parts
                    and not any(character in layer_name for character in ("\x00", "\r", "\n", "\\")),
                    f"Docker image layer path is unsafe or missing at index {index}: {image_id}",
                )
                layer_member = archive.getmember(layer_name)
                require(
                    layer_member.isfile() and layer_member.size > 0,
                    f"Docker image layer is empty or not a regular file at index {index}: {image_id}",
                )
                layer_stream = archive.extractfile(layer_member)
                require(layer_stream is not None, f"Docker image layer cannot be read at index {index}: {image_id}")
                layer_digest = hashlib.sha256()
                for block in iter(lambda: layer_stream.read(1024 * 1024), b""):
                    layer_digest.update(block)
                require(
                    layer_digest.hexdigest() == diff_id.removeprefix("sha256:"),
                    f"Docker image layer digest differs at index {index}: {image_id}",
                )
    except (OSError, tarfile.TarError, KeyError) as error:
        raise FinalizeError(f"cannot validate Docker image archive {image_id}: {error}") from error


def archive_images(images, destination, inspector=docker_inspect, saver=docker_save_gzip, extra_images=None):
    rows = {}
    combined = dict(images)
    combined.update(extra_images or {})
    for name, record in sorted(combined.items()):
        require(re.fullmatch(r"[a-z][a-z0-9-]{0,63}", name or ""), f"unsafe image inventory key: {name!r}")
        image_id = record["id"]
        try:
            live = inspector(image_id)
        except FinalizeError:
            raise
        except Exception as error:
            raise FinalizeError(f"cannot inspect Docker image {name}: {error}") from error
        require(live.get("Id") == image_id, f"image ID drifted: {name}")
        inspect_path = destination / "images" / f"{name}.inspect.json"
        inspect_path.parent.mkdir(parents=True, exist_ok=True)
        inspect_path.write_text(json.dumps(live, indent=2, sort_keys=True) + "\n")
        row = {
            "id": image_id,
            "ref": record.get("ref"),
            "repo_digests": sorted(record.get("repo_digests") or []),
            "inspect": str(inspect_path.relative_to(destination)),
        }
        image_path = destination / "images" / f"{name}.image.tar.gz"
        try:
            saver(image_id, image_path)
        except FinalizeError:
            raise
        except Exception as error:
            raise FinalizeError(f"cannot save Docker image {name}: {error}") from error
        validate_docker_archive(image_path, image_id)
        row["archive"] = str(image_path.relative_to(destination))
        row["archive_sha256"] = sha256_file(image_path)
        rows[name] = row
    return rows


def _exact_keys(value, expected, label):
    require(type(value) is dict, f"{label} is not an object")
    require(set(value) == set(expected), f"{label} fields differ")


def _captured_evidence(records, captured, path, label):
    require(path in records, f"{label} is absent from exact evidence path {path}")
    require(path in captured, f"captured {label} is missing from exact evidence path {path}")
    require(
        sha256_bytes(captured[path]) == records[path],
        f"captured {label} hash differs",
    )
    return captured[path]


def engine_image_attestation_input(records, captured, images, run):
    """Validate the image attestation and all release-journal cross-bindings."""
    build_raw = _captured_evidence(
        records, captured, ENGINE_BUILD_MANIFEST_PATH, "engine build manifest",
    )
    attestation_raw = _captured_evidence(
        records, captured, ENGINE_IMAGE_ATTESTATION_PATH,
        "engine image attestation",
    )
    build = strict_json_bytes(build_raw, "captured engine build manifest")
    attestation = strict_json_bytes(
        attestation_raw, "captured engine image attestation",
    )
    try:
        evidence = engine_image_attestation.validate_collect_report(attestation)
    except Exception as error:
        raise FinalizeError(f"engine image attestation is invalid: {error}") from error

    source = evidence["source"]
    require(
        source["engine_build_manifest_path"] == ENGINE_BUILD_MANIFEST_PATH,
        "engine image attestation build manifest path differs",
    )
    require(
        build.get("toolchain_image") == evidence["manifest"].get("toolchain_image"),
        "engine builder ID drifted between build manifest and image attestation",
    )
    require(
        build == evidence["manifest"],
        "engine build manifest differs from the image attestation manifest",
    )
    require(
        source["engine_build_manifest_sha256"] == records[ENGINE_BUILD_MANIFEST_PATH],
        "engine image attestation build manifest hash differs",
    )
    builder_id = build.get("toolchain_image")
    require(SHA256.fullmatch(builder_id or ""), "engine builder image is not content addressed")

    source_snapshot = run["source_snapshot_sha256"]
    require(
        source["verification_source_snapshot_sha256"] == source_snapshot,
        "engine image attestation source snapshot differs from the release",
    )
    require(
        source["go_wrapper_source_path"] == GO_ENGINE_WRAPPER_PATH,
        "engine image attestation Go wrapper source path differs",
    )
    require(
        source["go_wrapper_source_sha256"]
        == (run.get("source_sha256") or {}).get(GO_ENGINE_WRAPPER_PATH),
        "engine image attestation Go wrapper hash differs from the release source",
    )

    core_path = (run.get("inputs") or {}).get("core", {}).get("path")
    require(type(core_path) is str and core_path, "release core input path is missing")
    require(
        source["verification_path"] == core_path,
        "engine image attestation verification path differs from the core input",
    )
    core_raw = _captured_evidence(records, captured, core_path, "core verification report")
    core = strict_json_bytes(core_raw, "captured core verification report")
    core_images = core.get("images") if type(core) is dict else None
    require(type(core_images) is dict, "captured core verification report has no image inventory")
    canonical_records = {}
    for role in engine_image_attestation.IMAGE_ROLES:
        core_record = core_images.get(role)
        require(type(core_record) is dict, f"core verification image role is missing: {role}")
        canonical_records[role] = core_record
        require(
            core_record == images.get(role),
            f"core verification image record differs from release candidate: {role}",
        )
        require(
            evidence["images"][role]["id"] == images[role]["id"],
            f"engine image attestation role ID differs from release candidate: {role}",
        )
    require(
        source["verification_image_records_sha256"]
        == engine_image_attestation.canonical_sha256(canonical_records),
        "engine image attestation canonical verification image records differ",
    )
    return {
        "attestation": attestation,
        "evidence": evidence,
        "builder_id": builder_id,
        "attestation_sha256": records[ENGINE_IMAGE_ATTESTATION_PATH],
        "build_manifest_sha256": records[ENGINE_BUILD_MANIFEST_PATH],
        "extra_images": {
            "engine-builder": {
                "id": builder_id, "ref": builder_id, "repo_digests": [],
            },
        },
    }


def _archived_evidence_record(copied, source_path):
    rows = [row for row in copied if row.get("source_path") == source_path]
    require(len(rows) == 1, f"archive evidence record is not unique: {source_path}")
    row = rows[0]
    return {
        "source_path": source_path,
        "archive_path": row["archive_path"],
        "sha256": row["sha256"],
    }


def engine_image_attestation_archive_record(binding, copied, archived_images, source_snapshot):
    evidence = binding["evidence"]
    archived_attestation = _archived_evidence_record(
        copied, ENGINE_IMAGE_ATTESTATION_PATH,
    )
    archived_build_manifest = _archived_evidence_record(
        copied, ENGINE_BUILD_MANIFEST_PATH,
    )
    require(
        archived_attestation["sha256"] == binding["attestation_sha256"],
        "archived engine image attestation hash differs from validated evidence",
    )
    require(
        archived_build_manifest["sha256"] == binding["build_manifest_sha256"],
        "archived engine build manifest hash differs from validated evidence",
    )
    require(
        source_snapshot == evidence["source"]["verification_source_snapshot_sha256"],
        "archived engine attestation source snapshot differs from validated evidence",
    )
    archived_attestation["source_snapshot_sha256"] = evidence["source"]["verification_source_snapshot_sha256"]
    archived_attestation["image_ids_sha256"] = sha256_bytes(canonical({
        role: evidence["images"][role]["id"]
        for role in engine_image_attestation.IMAGE_ROLES
    }).encode())
    archived_build_manifest["builder_id"] = binding["builder_id"]
    image_rows = {}
    for role in engine_image_attestation.IMAGE_ROLES:
        archived = archived_images[role]
        captured = evidence["images"][role]
        require(
            archived["id"] == captured["id"],
            f"archived Docker image ID differs from engine attestation: {role}",
        )
        files = captured["files"]
        image_rows[role] = {
            "id": captured["id"],
            "docker_archive_path": archived["archive"],
            "docker_archive_sha256": archived["archive_sha256"],
            "engine_files_sha256": {
                "engine_manifest": files["engine_manifest"]["sha256"],
                "engine_archive": files["engine_archive"]["sha256"],
                "archive_denort": files["archive_denort"]["sha256"],
                "deno_cli": files["deno_cli"]["sha256"],
            },
            "runtime_sha256": files["runtime"]["sha256"] if role != "engine" else None,
            "runtime_pins_sha256": (
                sha256_bytes(canonical(captured["runtime_attestation"]).encode())
                if role != "engine" else None
            ),
        }
    builder = archived_images["engine-builder"]
    require(
        builder["id"] == binding["builder_id"],
        "archived engine builder ID differs from the engine manifest",
    )
    record = {
        "schema": ARCHIVE_ENGINE_ATTESTATION_SCHEMA,
        "source_snapshot_sha256": source_snapshot,
        "evidence": {
            "attestation": archived_attestation,
            "engine_build_manifest": archived_build_manifest,
        },
        "images": image_rows,
        "wrapper": {
            "source_path": GO_ENGINE_WRAPPER_PATH,
            "source_sha256": evidence["source"]["go_wrapper_source_sha256"],
            "test_image_sha256": evidence["images"]["tests"]["files"]["go_wrapper"]["sha256"],
            "go_real_sha256": evidence["images"]["tests"]["files"]["go_real"]["sha256"],
            "go_real_environment": evidence["images"]["tests"]["environment"]["GO_EDGE_REAL_GO"],
            "required_environment": evidence["images"]["tests"]["environment"],
        },
        "engine_builder": {
            "id": binding["builder_id"],
            "docker_archive_path": builder["archive"],
            "docker_archive_sha256": builder["archive_sha256"],
            "build_manifest_sha256": archived_build_manifest["sha256"],
        },
    }
    record["relationship_sha256"] = sha256_bytes(canonical(record).encode())
    validate_engine_image_attestation_archive_record(record)
    return record


def validate_engine_image_attestation_archive_record(record):
    _exact_keys(record, {
        "schema", "source_snapshot_sha256", "evidence", "images", "wrapper",
        "engine_builder", "relationship_sha256",
    }, "archive engine image attestation")
    require(
        record["schema"] == ARCHIVE_ENGINE_ATTESTATION_SCHEMA,
        "archive engine image attestation schema differs",
    )
    require(
        BARE_SHA256.fullmatch(record.get("source_snapshot_sha256", "")),
        "archive engine image attestation source snapshot is invalid",
    )
    _exact_keys(record["evidence"], {"attestation", "engine_build_manifest"}, "archive engine attestation evidence")
    attestation_evidence = record["evidence"]["attestation"]
    _exact_keys(attestation_evidence, {
        "source_path", "archive_path", "sha256", "source_snapshot_sha256",
        "image_ids_sha256",
    }, "archive engine evidence attestation")
    require(attestation_evidence["source_path"] == ENGINE_IMAGE_ATTESTATION_PATH,
            "archive engine evidence source path differs: attestation")
    require(attestation_evidence["archive_path"] == "evidence/" + ENGINE_IMAGE_ATTESTATION_PATH,
            "archive engine evidence archive path differs: attestation")
    require(
        all(type(attestation_evidence[key]) is str and BARE_SHA256.fullmatch(attestation_evidence[key])
            for key in ("sha256", "source_snapshot_sha256", "image_ids_sha256")),
        "archive engine attestation evidence hashes are invalid",
    )
    require(
        attestation_evidence["source_snapshot_sha256"] == record["source_snapshot_sha256"],
        "archive engine attestation source snapshot binding differs",
    )
    build_evidence = record["evidence"]["engine_build_manifest"]
    _exact_keys(build_evidence, {
        "source_path", "archive_path", "sha256", "builder_id",
    }, "archive engine evidence engine_build_manifest")
    require(build_evidence["source_path"] == ENGINE_BUILD_MANIFEST_PATH,
            "archive engine evidence source path differs: engine_build_manifest")
    require(build_evidence["archive_path"] == "evidence/" + ENGINE_BUILD_MANIFEST_PATH,
            "archive engine evidence archive path differs: engine_build_manifest")
    require(type(build_evidence["sha256"]) is str and BARE_SHA256.fullmatch(build_evidence["sha256"]),
            "archive engine build manifest evidence hash is invalid")
    require(type(build_evidence["builder_id"]) is str and SHA256.fullmatch(build_evidence["builder_id"]),
            "archive engine build manifest builder ID is invalid")
    _exact_keys(record["images"], set(engine_image_attestation.IMAGE_ROLES), "archive engine images")
    for role, row in record["images"].items():
        _exact_keys(row, {
            "id", "docker_archive_path", "docker_archive_sha256",
            "engine_files_sha256", "runtime_sha256", "runtime_pins_sha256",
        }, f"archive engine image {role}")
        require(SHA256.fullmatch(row.get("id", "")), f"archive engine image ID is invalid: {role}")
        require(row["docker_archive_path"] == f"images/{role}.image.tar.gz", f"archive engine Docker path differs: {role}")
        require(BARE_SHA256.fullmatch(row.get("docker_archive_sha256", "")), f"archive engine Docker hash is invalid: {role}")
        _exact_keys(row["engine_files_sha256"], {
            "engine_manifest", "engine_archive", "archive_denort", "deno_cli",
        }, f"archive engine file hashes {role}")
        require(
            all(BARE_SHA256.fullmatch(value or "") for value in row["engine_files_sha256"].values()),
            f"archive engine file hash is invalid: {role}",
        )
        if role == "engine":
            require(row["runtime_sha256"] is None and row["runtime_pins_sha256"] is None,
                    "engine-only image unexpectedly has Go runtime hashes")
        else:
            require(BARE_SHA256.fullmatch(row.get("runtime_sha256") or ""), f"runtime hash is invalid: {role}")
            require(BARE_SHA256.fullmatch(row.get("runtime_pins_sha256") or ""), f"runtime pins hash is invalid: {role}")
    image_ids = {role: record["images"][role]["id"] for role in engine_image_attestation.IMAGE_ROLES}
    require(len(set(image_ids.values())) == len(image_ids), "archive engine image IDs are not distinct")
    require(
        attestation_evidence["image_ids_sha256"] == sha256_bytes(canonical(image_ids).encode()),
        "archive engine attestation image ID binding differs",
    )
    engine_files = [
        record["images"][role]["engine_files_sha256"]
        for role in engine_image_attestation.IMAGE_ROLES
    ]
    require(
        all(value == engine_files[0] for value in engine_files[1:]),
        "archive engine file hashes differ across image roles",
    )
    require(
        engine_files[0]["engine_manifest"] == build_evidence["sha256"],
        "archive engine manifest hash differs from build manifest evidence",
    )
    require(
        record["images"]["go"]["runtime_sha256"]
        == record["images"]["tests"]["runtime_sha256"],
        "archive Go and test runtime hashes differ",
    )
    require(
        record["images"]["go"]["runtime_pins_sha256"]
        == record["images"]["tests"]["runtime_pins_sha256"],
        "archive Go and test runtime pin hashes differ",
    )
    wrapper = record["wrapper"]
    _exact_keys(wrapper, {
        "source_path", "source_sha256", "test_image_sha256",
        "go_real_sha256", "go_real_environment", "required_environment",
    }, "archive engine wrapper")
    require(wrapper["source_path"] == GO_ENGINE_WRAPPER_PATH, "archive engine wrapper source path differs")
    require(
        all(BARE_SHA256.fullmatch(wrapper[key] or "") for key in (
            "source_sha256", "test_image_sha256", "go_real_sha256",
        )),
        "archive engine wrapper hash is invalid",
    )
    require(
        wrapper["source_sha256"] == wrapper["test_image_sha256"],
        "archive engine wrapper source/image hashes differ",
    )
    require(
        wrapper["go_real_environment"] == engine_image_attestation.TEST_GO_REAL_PATH,
        "archive engine wrapper environment differs",
    )
    require(
        wrapper["required_environment"] == engine_image_attestation.TEST_REQUIRED_ENVIRONMENT,
        "archive engine wrapper required environment differs",
    )
    builder = record["engine_builder"]
    _exact_keys(builder, {
        "id", "docker_archive_path", "docker_archive_sha256", "build_manifest_sha256",
    }, "archive engine builder")
    require(SHA256.fullmatch(builder.get("id", "")), "archive engine builder ID is invalid")
    require(builder["docker_archive_path"] == "images/engine-builder.image.tar.gz", "archive engine builder path differs")
    require(BARE_SHA256.fullmatch(builder.get("docker_archive_sha256", "")), "archive engine builder hash is invalid")
    require(type(builder["build_manifest_sha256"]) is str and BARE_SHA256.fullmatch(builder["build_manifest_sha256"]),
            "archive engine builder build manifest hash is invalid")
    require(builder["id"] == build_evidence["builder_id"],
            "archive engine builder differs from build manifest evidence")
    require(builder["build_manifest_sha256"] == build_evidence["sha256"],
            "archive engine builder build manifest hash binding differs")
    reported = record["relationship_sha256"]
    require(BARE_SHA256.fullmatch(reported or ""), "archive engine relationship hash is invalid")
    canonical_record = dict(record)
    canonical_record.pop("relationship_sha256")
    require(
        reported == sha256_bytes(canonical(canonical_record).encode()),
        "archive engine relationship canonical hash differs",
    )
    return record


def write_checksums(destination):
    rows = []
    for path in sorted(destination.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            relative = path.relative_to(destination)
            name = str(relative)
            require(not any(character in name for character in ("\x00", "\r", "\n")), "unsafe archive checksum path")
            rows.append((sha256_file(path), name))
    checksum_path = destination / "SHA256SUMS"
    checksum_path.write_text("".join(f"{digest}  {name}\n" for digest, name in rows))
    for expected, name in rows:
        require(sha256_file(destination / name) == expected, f"archive checksum verification failed: {name}")
    return rows


def make_read_only(destination):
    for path in sorted(destination.rglob("*"), reverse=True):
        if path.is_file():
            path.chmod(0o444)
        elif path.is_dir():
            path.chmod(0o555)
    destination.chmod(0o555)


def fsync_tree(destination):
    for path in sorted(destination.rglob("*")):
        if path.is_file():
            try:
                with path.open("rb") as stream:
                    os.fsync(stream.fileno())
            except OSError as error:
                raise FinalizeError(f"cannot fsync archive file {path}: {error}") from error
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    for path in sorted(
        (item for item in destination.rglob("*") if item.is_dir()),
        key=lambda item: len(item.parts), reverse=True,
    ) + [destination]:
        descriptor = None
        try:
            descriptor = os.open(path, os.O_RDONLY | directory_flag)
            os.fsync(descriptor)
        except OSError as error:
            raise FinalizeError(f"cannot fsync archive directory {path}: {error}") from error
        finally:
            if descriptor is not None:
                os.close(descriptor)


def _renameat2_noreplace(source_directory, source, target_directory, target):
    function = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(function is not None, "renameat2 is unavailable")
    function.argtypes = [
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
        ctypes.c_uint,
    ]
    function.restype = ctypes.c_int
    result = function(
        source_directory, os.fsencode(source), target_directory,
        os.fsencode(target), RENAME_NOREPLACE,
    )
    if result != 0:
        error_number = ctypes.get_errno()
        raise OSError(error_number, os.strerror(error_number), target)


def _open_bound_directory(path, label):
    """Open *path* and bind its lexical name to the returned directory inode."""
    flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        before = os.stat(path, follow_symlinks=False)
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        after = os.stat(path, follow_symlinks=False)
    except OSError as error:
        if "descriptor" in locals():
            os.close(descriptor)
        raise FinalizeError(f"cannot bind {label} {path}: {error}") from error
    identity = (opened.st_dev, opened.st_ino)
    if not (
        stat.S_ISDIR(before.st_mode) and stat.S_ISDIR(opened.st_mode)
        and stat.S_ISDIR(after.st_mode)
        and (before.st_dev, before.st_ino) == identity
        and (after.st_dev, after.st_ino) == identity
    ):
        os.close(descriptor)
        raise FinalizeError(f"{label} identity is unsafe: {path}")
    return descriptor, identity


def _require_bound_directory(path, descriptor, identity, label):
    """Revalidate a held directory against its lexical path."""
    try:
        opened = os.fstat(descriptor)
        lexical = os.stat(path, follow_symlinks=False)
    except OSError as error:
        raise FinalizeError(f"cannot revalidate {label} {path}: {error}") from error
    require(
        stat.S_ISDIR(opened.st_mode) and stat.S_ISDIR(lexical.st_mode)
        and (opened.st_dev, opened.st_ino) == identity
        and (lexical.st_dev, lexical.st_ino) == identity,
        f"{label} identity changed: {path}",
    )


def _require_entry_absent(directory_descriptor, name, label):
    try:
        os.stat(name, dir_fd=directory_descriptor, follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError as error:
        raise FinalizeError(f"cannot prove {label} absence: {error}") from error
    raise FinalizeError(f"{label} already exists: {name}")


def finalize(
    run_path, check_path, output, documents=(), root=ROOT,
    inspector=docker_inspect, saver=docker_save_gzip,
    semantic_revalidator=production_gate_semantic_revalidator,
):
    output = Path(os.path.abspath(output))
    archive_root = Path(os.path.abspath(root / "reports" / "releases"))
    try:
        output.relative_to(archive_root)
    except ValueError as error:
        raise FinalizeError(f"archive output must be inside {archive_root}") from error
    output.parent.mkdir(parents=True, exist_ok=True)
    require(
        output.parent.resolve(strict=True) == output.parent
        and output.parent.is_dir() and not output.parent.is_symlink(),
        "archive output parent is not a real directory",
    )
    run_bytes, run = read_json_once(run_path)
    check_bytes, check = read_json_once(check_path)
    images, release_identity = validate_release_pair(
        run, check, run_path, check_path, run_bytes, check_bytes, root,
    )
    require(callable(semantic_revalidator), "semantic revalidator is unavailable")
    semantic_invocation_started = dt.datetime.now(dt.timezone.utc)
    fresh_semantics = semantic_revalidator(
        run=run, check=check, run_path=run_path, check_path=check_path,
        run_bytes=run_bytes, root=root,
    )
    semantic_invocation_finished = dt.datetime.now(dt.timezone.utc)
    validate_semantic_revalidation(
        fresh_semantics, run, check, run_path, run_bytes,
        semantic_invocation_started, semantic_invocation_finished, root,
    )
    release_pair = release_pair_record(
        release_identity, run_bytes, check_bytes,
        run["source_snapshot_sha256"], run["candidate"]["go_image_id"],
    )
    documents = validate_document_inventory(documents, release_identity["run_id"])
    records = collect_records(run)
    parent_descriptor = None
    temporary_descriptor = None
    temporary_name = f".{output.name}.{os.getpid()}.{uuid.uuid4().hex}.staging"
    temporary = None
    published = False
    try:
        parent_descriptor, parent_identity = _open_bound_directory(
            output.parent, "release archive parent",
        )
        _require_entry_absent(parent_descriptor, output.name, "archive output")
        os.mkdir(temporary_name, 0o700, dir_fd=parent_descriptor)
        temporary_descriptor = os.open(
            temporary_name,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=parent_descriptor,
        )
        temporary_metadata = os.fstat(temporary_descriptor)
        temporary_lexical = os.stat(
            temporary_name, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        temporary_identity = (temporary_metadata.st_dev, temporary_metadata.st_ino)
        require(
            stat.S_ISDIR(temporary_metadata.st_mode)
            and temporary_identity
            == (temporary_lexical.st_dev, temporary_lexical.st_ino),
            "release archive staging directory identity is unsafe",
        )
        temporary = Path(f"/proc/self/fd/{temporary_descriptor}")
        manifests = temporary / "manifests"
        manifests.mkdir()
        run_copy = manifests / "production-release-run.json"
        check_copy = manifests / "production-release-check.json"
        run_copy.write_bytes(run_bytes)
        check_copy.write_bytes(check_bytes)
        require(sha256_file(run_copy) == sha256_bytes(run_bytes), "copied run manifest differs")
        require(sha256_file(check_copy) == sha256_bytes(check_bytes), "copied check manifest differs")
        copied, captured_evidence = copy_evidence(records, temporary, root)
        engine_attestation_binding = engine_image_attestation_input(
            records, captured_evidence, images, run,
        )
        source = source_tar(
            run["source_inventory"], temporary / "source" / "source.tar", root,
        )
        archived_documents = []
        for raw in documents:
            relative, source_path = workspace_file(raw, "release document", root)
            require(
                not source_path.is_symlink() and source_path.is_file(),
                f"release document is not a regular file: {relative}",
            )
            try:
                before = source_path.stat()
                document_data = source_path.read_bytes()
                after = source_path.stat()
            except OSError as error:
                raise FinalizeError(f"cannot read release document {relative}: {error}") from error
            require(
                (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns),
                f"release document changed while being captured: {relative}",
            )
            document_sha256 = sha256_bytes(document_data)
            relative_text = str(relative)
            if relative_text in REQUIRED_STABLE_DOCUMENTS:
                require(
                    run["source_sha256"].get(relative_text) == document_sha256,
                    f"stable release document differs from the source snapshot: {relative}",
                )
            validate_document_content(str(relative), document_data, release_pair)
            target = temporary / "documents" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(document_data)
            require(
                sha256_file(target) == document_sha256,
                f"archived release document differs: {relative}",
            )
            archived_documents.append({
                "source_path": relative_text,
                "archive_path": str(target.relative_to(temporary)),
                "sha256": document_sha256,
            })
        archived_images = archive_images(
            images, temporary, inspector, saver,
            engine_attestation_binding["extra_images"],
        )
        archived_engine_attestation = engine_image_attestation_archive_record(
            engine_attestation_binding, copied, archived_images,
            run["source_snapshot_sha256"],
        )
        metadata = {
            "schema": ARCHIVE_SCHEMA,
            "created_at": utc(),
            "source_snapshot_sha256": run["source_snapshot_sha256"],
            "candidate_image_id": run["candidate"]["go_image_id"],
            "run_id": release_identity["run_id"],
            "run_manifest_sha256": release_pair["run_manifest_sha256"],
            "check_manifest_sha256": release_pair["check_manifest_sha256"],
            "release_pair": release_pair,
            "evidence": copied,
            "source": source,
            "documents": archived_documents,
            "images": archived_images,
            "engine_image_attestation": archived_engine_attestation,
            "verification": "sha256sum -c SHA256SUMS",
        }
        (temporary / "archive-manifest.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        rows = write_checksums(temporary)
        require(rows, "archive is empty")
        make_read_only(temporary)
        fsync_tree(temporary)
        _require_bound_directory(
            output.parent, parent_descriptor, parent_identity,
            "release archive parent",
        )
        current_temporary = os.stat(
            temporary_name, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        require(
            stat.S_ISDIR(current_temporary.st_mode)
            and (current_temporary.st_dev, current_temporary.st_ino)
            == temporary_identity,
            "release archive staging directory identity changed",
        )
        _require_entry_absent(parent_descriptor, output.name, "archive output")
        try:
            _renameat2_noreplace(
                parent_descriptor, temporary_name,
                parent_descriptor, output.name,
            )
        except FileExistsError as error:
            raise FinalizeError(f"archive output already exists: {output}") from error
        published = True
        published_metadata = os.stat(
            output.name, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        require(
            stat.S_ISDIR(published_metadata.st_mode)
            and (published_metadata.st_dev, published_metadata.st_ino)
            == temporary_identity,
            "published release archive identity differs",
        )
        _require_bound_directory(
            output.parent, parent_descriptor, parent_identity,
            "release archive parent",
        )
        os.fsync(parent_descriptor)
        published_metadata = os.stat(
            output.name, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        require(
            stat.S_ISDIR(published_metadata.st_mode)
            and (published_metadata.st_dev, published_metadata.st_ino)
            == temporary_identity,
            "published release archive was replaced",
        )
        checksum_path = (
            Path(f"/proc/self/fd/{parent_descriptor}")
            / output.name / "SHA256SUMS"
        )
        sha256sums_sha256 = sha256_file(checksum_path)
        _require_bound_directory(
            output.parent, parent_descriptor, parent_identity,
            "release archive parent",
        )
        final_metadata = os.stat(
            output.name, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        require(
            stat.S_ISDIR(final_metadata.st_mode)
            and (final_metadata.st_dev, final_metadata.st_ino)
            == temporary_identity,
            "published release archive was replaced",
        )
    except BaseException:
        # Preserve the exact staging or published inode as forensic evidence.
        # Pathname cleanup after a same-UID replacement cannot be made atomic.
        raise
    finally:
        if temporary_descriptor is not None:
            os.close(temporary_descriptor)
        if parent_descriptor is not None:
            os.close(parent_descriptor)
    require(published, "release archive was not published")
    return {
        "status": "passed",
        "archive": str(output),
        "files": len(rows) + 1,
        "sha256sums_sha256": sha256sums_sha256,
        "candidate_image_id": run["candidate"]["go_image_id"],
        "source_snapshot_sha256": run["source_snapshot_sha256"],
        "run_id": release_identity["run_id"],
        "release_pair_sha256": release_pair["pair_sha256"],
    }


def parser():
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--run-manifest", default="reports/production-release.json")
    value.add_argument("--check-manifest", default="reports/production-release-check.json")
    value.add_argument("--output", required=True)
    value.add_argument("--document", action="append", default=[])
    return value


def main(argv=None):
    args = parser().parse_args(argv)
    previous_handlers = {}
    try:
        if argv is None:
            release_host_runtime.validate_current_python(
                ROOT, release_host_runtime.DOCKER_HOST,
            )
            def terminate(signum, _frame):
                raise FinalizeTermination(
                    f"finalizer terminated by {signal.Signals(signum).name}"
                )

            for signum in TERMINAL_SIGNALS:
                previous_handlers[signum] = signal.getsignal(signum)
                signal.signal(signum, terminate)
        result = finalize(
            (ROOT / args.run_manifest).resolve(),
            (ROOT / args.check_manifest).resolve(),
            (ROOT / args.output).resolve(),
            args.document,
        )
    except FinalizeError as error:
        print(json.dumps({"status": "failed", "error": str(error)}, indent=2))
        return 1
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

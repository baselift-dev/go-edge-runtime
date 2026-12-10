#!/usr/bin/env python3
"""Verify a finalized release and remove its exact Docker Compose resources.

This is deliberately a post-release sidecar.  It removes only captured
``go-edge-parity`` resource identities after the release archive, final soak,
offline smoke, external WORM receipt, and every live project resource have been
tied to the same formal run and content-addressed candidate.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import ctypes
import datetime as dt
import errno
import fcntl
import hashlib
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
import urllib.parse
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable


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
    from scripts import release_host_runtime
except ImportError:  # Direct execution with scripts/ on sys.path.
    import release_host_runtime  # type: ignore


SCHEMA = "go-edge-release-cleanup-v1"
ARCHIVE_SCHEMA = "go-edge-production-archive-v2"
RELEASE_PAIR_SCHEMA = "go-edge-production-release-pair-v1"
OFFLINE_SCHEMA = "go-edge-offline-release-smoke-v1"
TRUST_SCHEMA = "go-edge-external-worm-receipt-v3"
PROJECT = "go-edge-parity"
RUN_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{12}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
OBJECT_ID = re.compile(r"[0-9a-f]{64}\Z")
RESOURCE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}\Z")
SERVICES = {"go", "native", "s3"}
RELEASE_PAIR_FIELDS = {
    "schema", "run_id", "run_started_at", "run_finished_at",
    "check_started_at", "check_finished_at", "run_manifest_path",
    "check_manifest_path", "run_manifest_sha256", "check_manifest_sha256",
    "source_snapshot_sha256", "candidate_image_id", "pair_sha256",
}
TRUST_FIELDS = {
    "schema", "status", "run_id", "release_pair_sha256",
    "sha256sums_sha256", "archive_manifest_sha256", "candidate_image_id",
    "offline_smoke_sha256", "buildx_inspect_sha256",
    "aws_region", "aws_profile", "account_id",
    "principal_arn", "storage_uri", "bucket", "key", "version_id",
    "object_sha256", "object_size_bytes", "metadata", "retention_mode",
    "retention_until", "recorded_at",
    "publish_attempt_id", "publish_intent_sha256",
    "publisher_source_sha256", "aws_cli_sha256", "aws_ca_sha256",
    "retention_days", "cleanup_max_seconds", "audit_retention_days",
}
TRUST_METADATA_FIELDS = {
    "run-id", "release-pair-sha256", "sha256sums-sha256",
    "archive-manifest-sha256", "candidate-image-id", "offline-smoke-sha256",
    "buildx-inspect-sha256",
    "publish-attempt-id", "publish-intent-sha256",
    "publisher-source-sha256", "aws-cli-sha256", "aws-ca-sha256",
    "uploader-principal-arn",
}
S3_BUCKET = re.compile(
    r"(?=.{3,63}\Z)(?!\d+\.\d+\.\d+\.\d+\Z)"
    r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\Z"
)
AWS_ACCOUNT = re.compile(r"\d{12}\Z")
AWS_PROFILE = re.compile(r"[A-Za-z0-9_+=,.@-]{1,128}\Z")
AWS_REGION = re.compile(r"[a-z]{2}(?:-gov)?-[a-z0-9-]+-\d\Z")
RENAME_NOREPLACE = 1
AT_FDCWD = -100
CHILD_TERM_SECONDS = 2.0
CHILD_KILL_SECONDS = 2.0
COMMAND_TERMINATION_RESERVE_SECONDS = CHILD_TERM_SECONDS + CHILD_KILL_SECONDS
OUTPUT_PUBLICATION_RESERVE_SECONDS = 10.0
DOCKER_READ_TIMEOUT_SECONDS = 8.0
COMPOSE_READ_TIMEOUT_SECONDS = 12.0
DOCKER_STOP_TIMEOUT_SECONDS = 25.0
DOCKER_MUTATION_TIMEOUT_SECONDS = 15.0
AWS_READ_TIMEOUT_SECONDS = 30.0
AWS_CLI = "/usr/local/bin/aws"
AWS_CA_BUNDLE = "/etc/pki/tls/cert.pem"
DOCKER_CLI = "/usr/bin/docker"
DOCKER_COMPOSE_PLUGIN = "/usr/libexec/docker/cli-plugins/docker-compose"
DOCKER_CONFIG = "/usr/share/empty"
LIVE_DOCKER_HOST = "unix:///var/run/docker.sock"
BASE_CHILD_ENVIRONMENT = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": DOCKER_CONFIG,
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TZ": "UTC",
}
AWS_CHILD_ENVIRONMENT = {
    **BASE_CHILD_ENVIRONMENT,
    "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
    "AWS_PAGER": "",
    "AWS_CLI_AUTO_PROMPT": "off",
    "AWS_CA_BUNDLE": AWS_CA_BUNDLE,
}
DOCKER_CHILD_ENVIRONMENT = {
    **BASE_CHILD_ENVIRONMENT,
    "DOCKER_HOST": LIVE_DOCKER_HOST,
    "DOCKER_CONFIG": DOCKER_CONFIG,
}
DOCKER_INFO_FORMAT = (
    '{"ID":{{json .ID}},"Name":{{json .Name}},'
    '"ServerVersion":{{json .ServerVersion}},"OSType":{{json .OSType}},'
    '"Architecture":{{json .Architecture}},'
    '"DockerRootDir":{{json .DockerRootDir}}}'
)
DOCKER_VERSION_FORMAT = (
    '{"ClientVersion":{{json .Client.Version}},'
    '"ClientAPIVersion":{{json .Client.APIVersion}},'
    '"ServerVersion":{{json .Server.Version}},'
    '"ServerAPIVersion":{{json .Server.APIVersion}},'
    '"ServerMinAPIVersion":{{json .Server.MinAPIVersion}}}'
)
LIFECYCLE_LOCK_RELATIVE = Path("reports/.go-edge-release-lifecycle.lock")
CLOSURE_SOURCE_RELATIVES = (
    "scripts/release_cleanup_sidecar.py",
    "scripts/cleanup_worm_bundle.py",
    "scripts/publish_cleanup_worm.py",
    "scripts/publish_release_worm.py",
    "scripts/release_host_runtime.py",
    "scripts/release_python.sh",
    "scripts/release_python_launcher.go",
)
RELEASE_CHECK_SOURCE_RELATIVES = (
    "scripts/offline_release_smoke.py",
    "scripts/finalize_production_release.py",
    "scripts/engine_image_attestation.py",
)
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
REQUIRED_CLEANUP_EVIDENCE = {
    "archive-manifest.json", "external-trust-receipt.json",
    "external-trust-receipt.json.intent.json",
    "external-trust-receipt.json.bucket-create.json",
    "live-soak-report.json", "offline-smoke-report.json",
    "primary-SHA256SUMS", "production-release-check.json",
    "production-release-run.json",
    "buildx-inspect.json",
}
HANDLED_SIGNALS = tuple(
    signum for signum in (
        signal.SIGINT, signal.SIGTERM,
        getattr(signal, "SIGHUP", None), getattr(signal, "SIGQUIT", None),
    ) if signum is not None
)


class CleanupError(RuntimeError):
    pass


class CleanupInterrupted(CleanupError):
    pass


def require(condition: Any, message: str) -> None:
    if not condition:
        raise CleanupError(message)


def utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode()


def command_environment_overrides(argv: list[str]) -> dict[str, str]:
    """Return the complete child environment allowed for an executable class."""
    require(type(argv) is list and bool(argv)
            and all(type(part) is str and part for part in argv),
            "subprocess argv is invalid")
    if argv[0] == AWS_CLI:
        return dict(AWS_CHILD_ENVIRONMENT)
    if argv[0] == DOCKER_CLI:
        require(argv[:5] == [
            DOCKER_CLI, "--config", DOCKER_CONFIG, "--host", LIVE_DOCKER_HOST,
        ], "Docker command does not bind the fixed CLI, socket, and config")
        return dict(DOCKER_CHILD_ENVIRONMENT)
    if argv[0] == DOCKER_COMPOSE_PLUGIN:
        return dict(DOCKER_CHILD_ENVIRONMENT)
    require(argv[0] != "docker", "bare Docker executable is forbidden")
    return dict(BASE_CHILD_ENVIRONMENT)


def environment_policy_snapshot() -> dict[str, Any]:
    """Bind each exact allowlist to the ambient names it removes."""
    ambient = sorted(os.environ)
    classes = {
        "base": dict(BASE_CHILD_ENVIRONMENT),
        "aws": dict(AWS_CHILD_ENVIRONMENT),
        "docker": dict(DOCKER_CHILD_ENVIRONMENT),
    }
    removed = {
        name: sorted(item for item in ambient if item not in overrides)
        for name, overrides in classes.items()
    }
    core = {
        "schema": "go-edge-cleanup-child-environment-policy-v1",
        "ambient_variable_names": ambient,
        "classes": classes,
        "removed_by_class": removed,
    }
    return {**core, "sha256": sha256_bytes(canonical(core))}


def validate_environment_policy(value: Any) -> dict[str, Any]:
    require(type(value) is dict and set(value) == {
        "schema", "ambient_variable_names", "classes", "removed_by_class",
        "sha256",
    } and value.get("schema") == "go-edge-cleanup-child-environment-policy-v1",
            "cleanup child environment policy fields differ")
    ambient = value.get("ambient_variable_names")
    require(type(ambient) is list and ambient == sorted(set(ambient))
            and all(type(name) is str and name for name in ambient),
            "cleanup ambient environment inventory differs")
    expected_classes = {
        "base": dict(BASE_CHILD_ENVIRONMENT),
        "aws": dict(AWS_CHILD_ENVIRONMENT),
        "docker": dict(DOCKER_CHILD_ENVIRONMENT),
    }
    require(value.get("classes") == expected_classes,
            "cleanup child environment allowlist differs")
    expected_removed = {
        name: sorted(item for item in ambient if item not in overrides)
        for name, overrides in expected_classes.items()
    }
    require(value.get("removed_by_class") == expected_removed,
            "cleanup removed environment inventory differs")
    core = {key: value[key] for key in value if key != "sha256"}
    require(type(value.get("sha256")) is str
            and value["sha256"] == sha256_bytes(canonical(core)),
            "cleanup child environment policy SHA-256 differs")
    return value


def command_environment_class(argv: list[str]) -> str:
    if argv[0] == AWS_CLI:
        return "aws"
    if argv[0] in {DOCKER_CLI, DOCKER_COMPOSE_PLUGIN}:
        return "docker"
    return "base"


def strict_json(data: bytes, label: str) -> Any:
    def reject_constant(value: str) -> None:
        raise CleanupError(f"non-finite JSON value in {label}: {value}")

    def parse_float(value: str) -> float:
        parsed = float(value)
        if not math.isfinite(parsed):
            raise CleanupError(f"non-finite JSON value in {label}: {value}")
        return parsed

    def pairs(items: Iterable[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise CleanupError(f"duplicate JSON key in {label}: {key}")
            result[key] = value
        return result

    try:
        return json.loads(
            data.decode("utf-8"), object_pairs_hook=pairs,
            parse_constant=reject_constant, parse_float=parse_float,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise CleanupError(f"invalid JSON in {label}: {error}") from error


def stable_read(path: Path, label: str) -> tuple[bytes, dict[str, Any]]:
    require(path.is_file() and not path.is_symlink(), f"{label} is not a regular file")
    before = path.stat()
    data = path.read_bytes()
    after = path.stat()
    identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    require(
        identity == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        and len(data) == before.st_size,
        f"{label} changed while it was read",
    )
    return data, {
        "sha256": sha256_bytes(data), "size_bytes": len(data),
        "mtime_ns": before.st_mtime_ns,
    }


def trusted_system_file(
    raw_path: str, label: str, *, executable: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Bind an absolute system file to a root-controlled path and its bytes."""
    path = Path(raw_path)
    require(path.is_absolute(), f"{label} path is not absolute")
    try:
        link_stat = path.lstat()
        resolved = path.resolve(strict=True)
        target_stat = resolved.stat()
    except OSError as error:
        raise CleanupError(f"cannot resolve {label}: {error}") from error
    require(
        stat.S_ISREG(link_stat.st_mode) or stat.S_ISLNK(link_stat.st_mode),
        f"{label} selector is not a regular file or symlink",
    )
    require(link_stat.st_uid == 0, f"{label} selector is not root-owned")
    require(resolved.is_file() and not resolved.is_symlink(),
            f"{label} target is not a regular file")
    require(target_stat.st_uid == 0, f"{label} target is not root-owned")
    require(target_stat.st_mode & 0o022 == 0,
            f"{label} target is group/world writable")
    if executable:
        require(target_stat.st_mode & 0o111 != 0,
                f"{label} target is not executable")
    # Both the fixed selector directory and resolved target hierarchy must be
    # root-controlled.  Symlink replacement therefore requires root access;
    # an unprivileged caller cannot redirect either the AWS binary or CA.
    directories = {path.parent, resolved.parent, *resolved.parents}
    for directory in directories:
        directory_stat = directory.stat()
        require(stat.S_ISDIR(directory_stat.st_mode)
                and directory_stat.st_uid == 0
                and directory_stat.st_mode & 0o022 == 0,
                f"{label} directory is not root-controlled: {directory}")
    data, record = stable_read(resolved, f"resolved {label}")
    selector_after = path.lstat()
    require(
        (link_stat.st_dev, link_stat.st_ino, link_stat.st_size,
         link_stat.st_mtime_ns)
        == (selector_after.st_dev, selector_after.st_ino, selector_after.st_size,
            selector_after.st_mtime_ns),
        f"{label} selector changed during validation",
    )
    return data, {
        "path": raw_path,
        "resolved_path": str(resolved),
        "sha256": record["sha256"],
        "size_bytes": record["size_bytes"],
        "mode": stat.S_IMODE(target_stat.st_mode),
        "uid": target_stat.st_uid,
        "gid": target_stat.st_gid,
        "device": target_stat.st_dev, "inode": target_stat.st_ino,
        "mtime_ns": target_stat.st_mtime_ns, "ctime_ns": target_stat.st_ctime_ns,
    }


def validate_aws_runtime() -> dict[str, Any]:
    _aws, aws = trusted_system_file(AWS_CLI, "AWS CLI", executable=True)
    ca_bytes, ca = trusted_system_file(AWS_CA_BUNDLE, "AWS CA bundle")
    require(b"-----BEGIN CERTIFICATE-----" in ca_bytes,
            "AWS CA bundle has no PEM certificate")
    return {"aws_cli": aws, "ca_bundle": ca}


def validate_docker_runtime(expected_host: str) -> dict[str, Any]:
    require(expected_host == LIVE_DOCKER_HOST,
            "live Docker host must be the fixed production Unix socket")
    _docker_raw, docker = trusted_system_file(
        DOCKER_CLI, "Docker CLI", executable=True,
    )
    _compose_raw, compose = trusted_system_file(
        DOCKER_COMPOSE_PLUGIN, "Docker Compose plugin", executable=True,
    )
    config = Path(DOCKER_CONFIG)
    config_stat = config.stat()
    require(config.is_dir() and not config.is_symlink()
            and config_stat.st_uid == 0 and config_stat.st_mode & 0o022 == 0,
            "Docker CLI config directory is not fixed root-controlled storage")
    for directory in {config.parent, *config.parents}:
        directory_stat = directory.stat()
        require(stat.S_ISDIR(directory_stat.st_mode)
                and directory_stat.st_uid == 0
                and directory_stat.st_mode & 0o022 == 0,
                f"Docker CLI config hierarchy is not root-controlled: {directory}")
    require(list(config.iterdir()) == [],
            "Docker CLI config directory is not empty")
    socket_path = Path(expected_host.removeprefix("unix://"))
    require(socket_path.is_absolute(), "live Docker socket path is not absolute")
    socket_stat = socket_path.stat()
    require(stat.S_ISSOCK(socket_stat.st_mode) and socket_stat.st_uid == 0,
            "live Docker endpoint is not a root-owned Unix socket")
    resolved_socket = socket_path.resolve(strict=True)
    for directory in {resolved_socket.parent, *resolved_socket.parents}:
        metadata = directory.stat()
        require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == 0
                and metadata.st_mode & 0o022 == 0,
                f"live Docker socket directory is not root-controlled: {directory}")
    return {
        "host": expected_host,
        "cli": docker,
        "compose_plugin": compose,
        "config_directory": {
            "path": DOCKER_CONFIG, "uid": config_stat.st_uid,
            "gid": config_stat.st_gid, "mode": stat.S_IMODE(config_stat.st_mode),
            "device": config_stat.st_dev, "inode": config_stat.st_ino,
            "mtime_ns": config_stat.st_mtime_ns,
            "ctime_ns": config_stat.st_ctime_ns,
        },
        "socket": {
            "path": str(socket_path), "resolved_path": str(resolved_socket),
            "device": socket_stat.st_dev, "inode": socket_stat.st_ino,
            "uid": socket_stat.st_uid, "gid": socket_stat.st_gid,
            "mode": stat.S_IMODE(socket_stat.st_mode),
        },
        "environment_policy": environment_policy_snapshot(),
        "daemon_initial": None,
        "daemon_final": None,
    }


def revalidate_docker_runtime(expected: dict[str, Any]) -> None:
    require(expected.get("host") == LIVE_DOCKER_HOST,
            "live Docker host identity changed")
    for name in ("cli", "compose_plugin"):
        record = expected.get(name)
        require(type(record) is dict, f"Docker runtime {name} proof is missing")
        current = Path(record["resolved_path"]).stat()
        require(
            (current.st_dev, current.st_ino, current.st_size,
             current.st_mtime_ns, current.st_ctime_ns,
             current.st_uid, current.st_gid, stat.S_IMODE(current.st_mode))
            == (record["device"], record["inode"], record["size_bytes"],
                record["mtime_ns"], record["ctime_ns"],
                record["uid"], record["gid"], record["mode"]),
            f"Docker runtime {name} identity changed",
        )
    config = expected.get("config_directory")
    config_stat = Path(DOCKER_CONFIG).stat()
    require(type(config) is dict and list(Path(DOCKER_CONFIG).iterdir()) == []
            and (config_stat.st_dev, config_stat.st_ino, config_stat.st_mtime_ns,
                 config_stat.st_ctime_ns, config_stat.st_uid, config_stat.st_gid,
                 stat.S_IMODE(config_stat.st_mode))
            == (config["device"], config["inode"], config["mtime_ns"],
                config["ctime_ns"], config["uid"], config["gid"], config["mode"]),
            "Docker config directory identity changed")
    validate_environment_policy(expected.get("environment_policy"))
    socket = expected.get("socket")
    socket_stat = Path(socket["path"]).stat() if type(socket) is dict else None
    require(socket_stat is not None
            and stat.S_ISSOCK(socket_stat.st_mode)
            and (socket_stat.st_dev, socket_stat.st_ino, socket_stat.st_uid,
                 socket_stat.st_gid, stat.S_IMODE(socket_stat.st_mode))
            == (socket["device"], socket["inode"], socket["uid"],
                socket["gid"], socket["mode"]),
            "live Docker socket identity changed")


def fixed_docker_argv(argv: list[str]) -> list[str]:
    require(type(argv) is list and bool(argv) and argv[0] == "docker"
            and all(type(part) is str and part for part in argv),
            "logical Docker command is invalid")
    return [
        DOCKER_CLI, "--config", DOCKER_CONFIG,
        "--host", LIVE_DOCKER_HOST, *argv[1:],
    ]


def parse_docker_daemon_identity(
    version_row: dict[str, Any], info_row: dict[str, Any],
    compose_row: dict[str, Any], *, label: str,
) -> dict[str, Any]:
    version = strict_json(
        successful(version_row, f"{label} Docker version").encode(),
        f"{label} Docker version",
    )
    info = strict_json(
        successful(info_row, f"{label} Docker daemon info").encode(),
        f"{label} Docker daemon info",
    )
    compose_version = successful(
        compose_row, f"{label} Docker Compose plugin version",
    ).strip()
    require(type(version) is dict and set(version) == {
        "ClientVersion", "ClientAPIVersion", "ServerVersion",
        "ServerAPIVersion", "ServerMinAPIVersion",
    } and all(type(item) is str and item for item in version.values()),
            "fixed Docker version identity differs")
    require(type(info) is dict and set(info) == {
        "ID", "Name", "ServerVersion", "OSType", "Architecture",
        "DockerRootDir",
    } and all(type(item) is str and item for item in info.values()),
            "fixed Docker daemon identity differs")
    require(info["ServerVersion"] == version["ServerVersion"],
            "Docker info/version server identity differs")
    require(re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z_.-]+)?",
                         compose_version) is not None,
            "Docker Compose plugin version is invalid")
    return {
        "identity": {"version": version, "daemon": info,
                     "compose_version": compose_version},
        "commands": {
            "docker_version": version_row, "docker_info": info_row,
            "compose_version": compose_row,
        },
    }


def capture_docker_daemon_identity(
    execute: Callable[[list[str], float], dict[str, Any]],
) -> dict[str, Any]:
    version_argv = ["docker", "version", "--format", DOCKER_VERSION_FORMAT]
    info_argv = ["docker", "info", "--format", DOCKER_INFO_FORMAT]
    compose_argv = [DOCKER_COMPOSE_PLUGIN, "version", "--short"]
    return parse_docker_daemon_identity(
        execute(version_argv, DOCKER_READ_TIMEOUT_SECONDS),
        execute(info_argv, DOCKER_READ_TIMEOUT_SECONDS),
        execute(compose_argv, DOCKER_READ_TIMEOUT_SECONDS),
        label="fixed",
    )


def safe_relative(value: Any, label: str) -> Path:
    require(type(value) is str and bool(value), f"{label} is missing")
    require(
        not any(character in value for character in ("\x00", "\r", "\n", "\\")),
        f"{label} contains unsafe characters",
    )
    pure = PurePosixPath(value)
    require(
        not pure.is_absolute() and ".." not in pure.parts and "." not in pure.parts
        and pure.as_posix() == value,
        f"{label} is unsafe: {value}",
    )
    return Path(value)


def parse_rfc3339(value: Any, label: str) -> dt.datetime:
    require(type(value) is str, f"{label} is not a timestamp")
    match = re.fullmatch(
        r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
        r"(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})",
        value,
    )
    require(match is not None, f"{label} is invalid")
    fraction = match.group(2)
    normalized = match.group(1)
    if fraction:
        normalized += "." + (fraction + "000000")[:6]
    normalized += "+00:00" if match.group(3) == "Z" else match.group(3)
    try:
        parsed = dt.datetime.fromisoformat(normalized)
    except ValueError as error:
        raise CleanupError(f"{label} is invalid") from error
    require(parsed.tzinfo is not None, f"{label} has no timezone")
    return parsed.astimezone(dt.timezone.utc)


def parse_checksums(release_root: Path) -> tuple[dict[str, str], bytes, dict[str, Any]]:
    raw, record = stable_read(release_root / "SHA256SUMS", "release SHA256SUMS")
    try:
        text = raw.decode("utf-8")
    except UnicodeError as error:
        raise CleanupError("release SHA256SUMS is not UTF-8") from error
    require(text.endswith("\n"), "release SHA256SUMS has no final newline")
    rows: dict[str, str] = {}
    for index, line in enumerate(text.splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, f"invalid release SHA256SUMS row {index}")
        digest, raw_name = match.groups()
        name = safe_relative(raw_name, f"release SHA256SUMS row {index}").as_posix()
        require(name != "SHA256SUMS" and name not in rows, f"duplicate checksum path: {name}")
        rows[name] = digest
    require(rows and list(rows) == sorted(rows), "release SHA256SUMS is empty or unsorted")
    actual: set[str] = set()
    for path in release_root.rglob("*"):
        require(not path.is_symlink(), f"release archive contains a symlink: {path}")
        if path.is_file():
            name = path.relative_to(release_root).as_posix()
            if name != "SHA256SUMS":
                actual.add(name)
        else:
            require(path.is_dir(), f"release archive has a non-file entry: {path}")
    require(set(rows) == actual, "release SHA256SUMS inventory differs")
    for name, expected in rows.items():
        _raw, observed = stable_read(release_root / name, f"release archive file {name}")
        require(observed["sha256"] == expected, f"release archive checksum differs: {name}")
    return rows, raw, record


def validate_source_inventory(
    value: Any, label: str = "source inventory",
) -> dict[str, dict[str, Any]]:
    """Validate the release gate's full source type/mode/content contract."""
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
        require(type(record["mode"]) is int
                and 0 <= record["mode"] <= 0o7777,
                f"{label} mode is invalid: {name}")
        if kind != "directory":
            require(type(record["sha256"]) is str
                    and SHA256.fullmatch(record["sha256"]),
                    f"{label} content hash is invalid: {name}")
        if kind == "symlink":
            require(type(record["target_sha256"]) is str
                    and SHA256.fullmatch(record["target_sha256"]),
                    f"{label} symlink target hash is invalid: {name}")
        if name != ".":
            parent = PurePosixPath(name).parent.as_posix()
            require(parent in value
                    and type(value[parent]) is dict
                    and value[parent].get("kind") == "directory",
                    f"{label} parent directory is missing: {name}")
    return value


def source_content_hashes(
    source_inventory: Any,
) -> dict[str, str]:
    inventory = validate_source_inventory(source_inventory)
    return {
        name: record["sha256"]
        for name, record in inventory.items()
        if record["kind"] != "directory"
    }


def source_snapshot_digest(source_inventory: Any) -> str:
    inventory = validate_source_inventory(source_inventory)
    return sha256_bytes(canonical(inventory))


def capture_regular_source_record(path: Path, label: str) -> dict[str, Any]:
    """Capture one lexical source path without following a symlink selector."""
    descriptor: int | None = None
    try:
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode), f"{label} is not a regular file")
        mode = stat.S_IMODE(before.st_mode)
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
        opened = os.fstat(descriptor)
        digest_value = hashlib.sha256()
        size = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            digest_value.update(chunk)
        after_open = os.fstat(descriptor)
        after = path.lstat()
        expected = (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, mode,
        )
        require(
            (opened.st_dev, opened.st_ino, opened.st_size,
             opened.st_mtime_ns, stat.S_IMODE(opened.st_mode)) == expected
            and (after_open.st_dev, after_open.st_ino, after_open.st_size,
                 after_open.st_mtime_ns,
                 stat.S_IMODE(after_open.st_mode)) == expected
            and (after.st_dev, after.st_ino, after.st_size,
                 after.st_mtime_ns, stat.S_IMODE(after.st_mode)) == expected
            and size == before.st_size,
            f"{label} changed while captured",
        )
        return {
            "kind": "regular", "mode": mode,
            "sha256": digest_value.hexdigest(),
        }
    except OSError as error:
        raise CleanupError(f"cannot capture {label}: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def validate_closure_source_inventory(
    archived_inventory: Any, archived_source: Any,
) -> dict[str, dict[str, Any]]:
    """Bind every cleanup-closure executable to the frozen run inventory."""
    inventory = validate_source_inventory(
        archived_inventory, "archived release source inventory",
    )
    require(type(archived_source) is dict
            and archived_source == source_content_hashes(inventory),
            "archived release source hashes differ from its full inventory")
    project_source_root = Path(__file__).resolve().parents[1]
    observed: dict[str, dict[str, Any]] = {}
    for relative in CLOSURE_SOURCE_RELATIVES:
        expected = inventory.get(relative)
        require(type(expected) is dict and expected.get("kind") == "regular",
                f"archived release source is missing cleanup closure module: {relative}")
        path = project_source_root / relative
        record = capture_regular_source_record(
            path, f"running cleanup closure source {relative}",
        )
        require(record == expected and archived_source.get(relative) == record["sha256"],
                f"running cleanup closure source differs from archived release: {relative}")
        observed[relative] = record
    return observed


def validate_release_check_source_inventory(
    archived_inventory: Any, archived_source: Any,
) -> dict[str, dict[str, Any]]:
    """Bind helpers executed by the portable release-check validator."""
    inventory = validate_source_inventory(
        archived_inventory, "archived release source inventory",
    )
    require(type(archived_source) is dict
            and archived_source == source_content_hashes(inventory),
            "archived release source hashes differ from its full inventory")
    project_source_root = Path(__file__).resolve().parents[1]
    observed: dict[str, dict[str, Any]] = {}
    for relative in RELEASE_CHECK_SOURCE_RELATIVES:
        expected = inventory.get(relative)
        require(type(expected) is dict and expected.get("kind") == "regular",
                f"archived release source is missing check helper: {relative}")
        record = capture_regular_source_record(
            project_source_root / relative,
            f"running release-check helper source {relative}",
        )
        require(record == expected
                and archived_source.get(relative) == record["sha256"],
                f"running release-check helper differs from archived release: {relative}")
        observed[relative] = record
    return observed


def validate_soak(
    soak: Any, run_id: str, candidate: str,
) -> dict[str, Any]:
    require(type(soak) is dict, "final soak report is not an object")
    require(type(soak.get("schema_version")) is int and soak["schema_version"] == 5,
            "final soak schema version differs")
    require(soak.get("status") == "passed", "final soak did not pass")
    require(soak.get("production_qualification") is True,
            "final soak is not production-qualified")
    require(soak.get("run_id") == run_id, "final soak run ID differs")
    require(soak.get("errors") == [], "final soak contains errors")
    image = soak.get("image")
    require(type(image) is dict and image.get("id") == candidate,
            "final soak candidate differs")
    requested = soak.get("requested_config")
    require(type(requested) is dict, "final soak requested_config is missing")
    require(requested.get("run_id") == run_id, "final soak requested run ID differs")
    require(requested.get("keep_containers") is False,
            "final soak retained candidate containers")
    duration = requested.get("duration_seconds")
    require(
        isinstance(duration, (int, float)) and not isinstance(duration, bool)
        and math.isfinite(duration) and duration >= 24 * 3600,
        "final soak requested duration is below 24 hours",
    )
    network = requested.get("network")
    s3_container = requested.get("s3_container")
    require(type(network) is str and bool(network), "final soak network is missing")
    require(type(s3_container) is str and bool(s3_container),
            "final soak S3 container is missing")
    environment = soak.get("environment")
    require(type(environment) is dict, "final soak environment is missing")
    require(environment.get("network") == network, "final soak network binding differs")
    require(environment.get("s3_container") == s3_container,
            "final soak S3 binding differs")
    support = environment.get("support_container")
    support_final = environment.get("support_container_final")
    require(type(support) is dict and support_final == support,
            "final soak support container changed")
    acceptance = soak.get("acceptance")
    require(type(acceptance) is dict and bool(acceptance),
            "final soak acceptance is missing")
    require(all(value is True for value in acceptance.values()),
            "final soak acceptance is not entirely true")
    require(acceptance.get("support_container_unchanged") is True,
            "final soak support-container acceptance is absent")
    return {
        "run_id": run_id, "candidate_image_id": candidate,
        "network": network, "s3_container": s3_container,
        "support_container": support,
        "duration_seconds": duration,
    }


def strict_release_contract(
    run: dict[str, Any], check: dict[str, Any], run_path: Path,
    check_path: Path, run_raw: bytes, check_raw: bytes, project_root: Path,
) -> dict[str, Any]:
    """Reuse the release gate/finalizer's complete persisted contract.

    The first validator covers exact schemas, modes, paths, chronology, source,
    candidate, inputs, validations, artifacts and command journals.  The fresh
    semantic revalidation then re-runs the production evidence checks, including
    the full schema-v5 soak validator, against the current workspace and live
    support container.
    """
    try:
        try:
            from scripts import finalize_production_release as finalizer
        except ImportError:
            import finalize_production_release as finalizer  # type: ignore
        images, identity = finalizer.validate_release_pair(
            run, check, run_path, check_path, run_raw, check_raw,
            root=project_root,
        )
        invoked_at = dt.datetime.now(dt.timezone.utc)
        fresh = finalizer.production_gate_semantic_revalidator(
            run=run, check=check, run_path=run_path, check_path=check_path,
            run_bytes=run_raw, root=project_root,
        )
        finished_at = dt.datetime.now(dt.timezone.utc)
        finalizer.validate_semantic_revalidation(
            fresh, run, check, run_path, run_raw, invoked_at, finished_at,
            root=project_root,
        )
    except Exception as error:
        raise CleanupError(f"strict release revalidation failed: {error}") from error
    require(type(images) is dict and set(images) >= SERVICES,
            "strict release image inventory differs")
    normalized_images: dict[str, dict[str, Any]] = {}
    for service in sorted(SERVICES):
        image = images.get(service)
        require(type(image) is dict and type(image.get("id")) is str
                and IMAGE_ID.fullmatch(image["id"]),
                f"strict release image identity differs: {service}")
        normalized_images[service] = dict(image)
    return {
        "images": normalized_images,
        "pair_identity": identity,
        "fresh_semantic_sha256": sha256_bytes(canonical(fresh)),
    }


def validate_release_check_contract(
    run: dict[str, Any], check: dict[str, Any], run_manifest_sha256: str,
) -> dict[str, Any]:
    """Apply the archive consumer's exact check and Buildx binding contract."""
    try:
        try:
            from scripts import offline_release_smoke
        except ImportError:
            import offline_release_smoke  # type: ignore
        return offline_release_smoke.validate_release_check_contract(
            run, check, run_manifest_sha256=run_manifest_sha256,
        )
    except Exception as error:
        raise CleanupError(
            f"archived production check contract failed: {error}",
        ) from error


def validate_archived_buildx_inspect(
    release_root: Path, checksums: dict[str, str], manifest: dict[str, Any],
    run: dict[str, Any], run_id: str,
) -> dict[str, Any]:
    """Apply the archive consumer's portable Buildx inspection contract."""
    try:
        try:
            from scripts import offline_release_smoke
        except ImportError:
            import offline_release_smoke  # type: ignore
        return offline_release_smoke.validate_archived_buildx_inspect(
            release_root, checksums, manifest, run, run_id,
        )
    except Exception as error:
        raise CleanupError(
            f"archived Buildx inspection contract failed: {error}",
        ) from error


def validate_release(
    release_root: Path, project_root: Path, live_soak_path: Path,
    strict_validator: Callable[..., dict[str, Any]] = strict_release_contract,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    require(release_root.is_dir() and not release_root.is_symlink(),
            "release root is not a directory")
    checksums, checksum_raw, checksum_record = parse_checksums(release_root)
    manifest_raw, manifest_record = stable_read(
        release_root / "archive-manifest.json", "archive manifest",
    )
    require(checksums.get("archive-manifest.json") == manifest_record["sha256"],
            "archive manifest is not bound by release SHA256SUMS")
    manifest = strict_json(manifest_raw, "archive manifest")
    require(type(manifest) is dict and manifest.get("schema") == ARCHIVE_SCHEMA,
            "archive manifest schema differs")
    run_id = manifest.get("run_id")
    candidate = manifest.get("candidate_image_id")
    source_snapshot = manifest.get("source_snapshot_sha256")
    require(type(run_id) is str and RUN_ID.fullmatch(run_id), "archive run ID is invalid")
    require(type(candidate) is str and IMAGE_ID.fullmatch(candidate),
            "archive candidate ID is invalid")
    require(type(source_snapshot) is str and SHA256.fullmatch(source_snapshot),
            "archive source snapshot is invalid")
    release_pair = manifest.get("release_pair")
    require(type(release_pair) is dict and set(release_pair) == RELEASE_PAIR_FIELDS,
            "archive release pair fields differ")
    require(release_pair.get("schema") == RELEASE_PAIR_SCHEMA,
            "archive release pair schema differs")
    require(
        release_pair.get("run_id") == run_id
        and release_pair.get("candidate_image_id") == candidate
        and release_pair.get("source_snapshot_sha256") == source_snapshot,
        "archive release pair identity differs",
    )
    pair_without_hash = dict(release_pair)
    reported_pair_hash = pair_without_hash.pop("pair_sha256")
    require(
        type(reported_pair_hash) is str and SHA256.fullmatch(reported_pair_hash)
        and reported_pair_hash == sha256_bytes(canonical(pair_without_hash)),
        "archive release pair hash differs",
    )
    require(
        manifest.get("run_manifest_sha256") == release_pair["run_manifest_sha256"]
        and manifest.get("check_manifest_sha256") == release_pair["check_manifest_sha256"],
        "archive run/check manifest binding differs",
    )

    run_name = "manifests/production-release-run.json"
    check_name = "manifests/production-release-check.json"
    run_raw, run_record = stable_read(release_root / run_name, "archived run manifest")
    check_raw, check_record = stable_read(release_root / check_name, "archived check manifest")
    require(
        checksums.get(run_name) == run_record["sha256"]
        == release_pair["run_manifest_sha256"],
        "archived run manifest hash differs",
    )
    require(
        checksums.get(check_name) == check_record["sha256"]
        == release_pair["check_manifest_sha256"],
        "archived check manifest hash differs",
    )
    run = strict_json(run_raw, "archived run manifest")
    check = strict_json(check_raw, "archived check manifest")
    for label, value in (("run", run), ("check", check)):
        require(type(value) is dict, f"archived {label} manifest is not an object")
        require(value.get("status") == "passed" and value.get("admission") == "approved",
                f"archived {label} manifest did not pass")
        require(value.get("errors") == [], f"archived {label} manifest contains errors")
        require(value.get("run_id") == run_id, f"archived {label} run ID differs")
    require(check.get("run_manifest_sha256") == run_record["sha256"],
            "archived check does not bind the run bytes")
    require(check.get("run_manifest_path") == release_pair["run_manifest_path"],
            "archived check run path differs")
    source_inventory = validate_source_inventory(
        run.get("source_inventory"), "archived run source inventory",
    )
    source = run.get("source_sha256")
    require(type(source) is dict
            and source == source_content_hashes(source_inventory),
            "archived run source hashes differ from its full inventory")
    require(run.get("source_snapshot_sha256") == source_snapshot
            == source_snapshot_digest(source_inventory),
            "archived source aggregate differs")
    closure_source_inventory = validate_closure_source_inventory(
        source_inventory, source,
    )
    validate_release_check_source_inventory(source_inventory, source)
    closure_source = {
        name: record["sha256"]
        for name, record in closure_source_inventory.items()
    }
    buildx_verification = validate_release_check_contract(
        run, check, run_record["sha256"],
    )
    buildx_inspect = validate_archived_buildx_inspect(
        release_root, checksums, manifest, run, run_id,
    )
    run_candidate = run.get("candidate")
    require(type(run_candidate) is dict and run_candidate.get("go_image_id") == candidate,
            "archived run candidate differs")
    require(check.get("source_sha256") == source
            and check.get("source_inventory") == source_inventory
            and check.get("source_snapshot_sha256") == source_snapshot
            and check.get("candidate") == run_candidate,
            "archived run/check source or candidate differs")

    live_run_path = project_root / safe_relative(
        release_pair["run_manifest_path"], "release run manifest path",
    )
    live_check_path = project_root / safe_relative(
        release_pair["check_manifest_path"], "release check manifest path",
    )
    live_run_raw, live_run_record = stable_read(live_run_path, "live run manifest")
    live_check_raw, live_check_record = stable_read(live_check_path, "live check manifest")
    require(
        live_run_record["sha256"] == run_record["sha256"]
        and live_check_record["sha256"] == check_record["sha256"]
        and live_run_raw == run_raw and live_check_raw == check_raw,
        "live run/check bytes differ from the finalized release",
    )
    strict = strict_validator(
        run, check, live_run_path, live_check_path, live_run_raw,
        live_check_raw, project_root,
    )
    require(type(strict) is dict and type(strict.get("images")) is dict,
            "strict release validator returned invalid evidence")

    compose_path = project_root / "compose.yaml"
    compose_raw, compose_record = stable_read(compose_path, "live Compose file")
    require(source.get("compose.yaml") == compose_record["sha256"],
            "live Compose file differs from the released source")
    inputs = run.get("inputs")
    require(type(inputs) is dict and type(inputs.get("soak")) is dict,
            "archived run has no soak input")
    soak_input = inputs["soak"]
    soak_source_path = soak_input.get("path")
    soak_sha = soak_input.get("sha256")
    require(type(soak_source_path) is str and type(soak_sha) is str
            and SHA256.fullmatch(soak_sha), "archived soak input is invalid")
    live_soak_raw, live_soak_record = stable_read(live_soak_path, "live final soak report")
    require(live_soak_record["sha256"] == soak_sha,
            "live final soak bytes differ from the release input")
    evidence = manifest.get("evidence")
    require(type(evidence) is list, "archive evidence inventory is missing")
    matches = [row for row in evidence if type(row) is dict
               and row.get("source_path") == soak_source_path]
    require(len(matches) == 1, "archived soak evidence is not unique")
    evidence_row = matches[0]
    archive_evidence_name = evidence_row.get("archive_path")
    require(type(archive_evidence_name) is str, "archived soak evidence path is missing")
    archive_evidence_relative = safe_relative(
        archive_evidence_name, "archived soak evidence path",
    ).as_posix()
    require(evidence_row.get("sha256") == soak_sha
            and checksums.get(archive_evidence_relative) == soak_sha,
            "archived soak evidence hash differs")
    archived_soak_raw, archived_soak_record = stable_read(
        release_root / archive_evidence_relative, "archived soak evidence",
    )
    require(archived_soak_record["sha256"] == soak_sha
            and archived_soak_raw == live_soak_raw,
            "archived and live soak bytes differ")
    soak = strict_json(live_soak_raw, "live final soak report")
    soak_identity = validate_soak(soak, run_id, candidate)
    return {
        "run_id": run_id,
        "candidate_image_id": candidate,
        "source_snapshot_sha256": source_snapshot,
        "release_pair_sha256": reported_pair_hash,
        "sha256sums_sha256": checksum_record["sha256"],
        "archive_manifest_sha256": manifest_record["sha256"],
        "run_manifest_sha256": run_record["sha256"],
        "check_manifest_sha256": check_record["sha256"],
        "buildx_state_verification_sha256": sha256_bytes(
            canonical(buildx_verification)
        ),
        "buildx_inspect_sha256": buildx_inspect["sha256"],
        "soak_sha256": soak_sha,
        "soak_source_path": soak_source_path,
        "soak_archive_path": archive_evidence_relative,
        "compose_sha256": sha256_bytes(compose_raw),
        "closure_source_inventory": closure_source_inventory,
        "closure_source_sha256": closure_source,
        "images": strict["images"],
        "expected_aws_identity": run.get("expected_aws_identity"),
        "aws_profile": run.get("aws_profile"),
        "strict_contract": {
            key: value for key, value in strict.items() if key != "images"
        },
        "live_run_manifest_path": str(live_run_path),
        "live_check_manifest_path": str(live_check_path),
        "soak": soak_identity,
    }, {
        "primary-SHA256SUMS": checksum_raw,
        "archive-manifest.json": manifest_raw,
        "live-soak-report.json": live_soak_raw,
        "production-release-run.json": run_raw,
        "production-release-check.json": check_raw,
        "buildx-inspect.json": buildx_inspect["raw"],
    }


def strict_offline_report_validator(
    path: Path, *, release_root: Path, expected_sha256sums_sha256: str,
    expected_docker_host: str,
) -> dict[str, Any]:
    try:
        try:
            from scripts import offline_release_smoke
        except ImportError:
            import offline_release_smoke  # type: ignore
        return offline_release_smoke.validate_report_file(
            path,
            release_root=release_root,
            expected_sha256sums_sha256=expected_sha256sums_sha256,
            expected_docker_host=expected_docker_host,
            require_read_only=False,
        )
    except Exception as error:
        raise CleanupError(f"strict offline smoke revalidation failed: {error}") from error


def validate_offline(
    path: Path, release_root: Path, release: dict[str, Any],
    expected_docker_host: str,
    validator: Callable[..., dict[str, Any]] = strict_offline_report_validator,
) -> tuple[dict[str, Any], bytes, str]:
    raw, record = stable_read(path, "offline smoke report")
    parsed = strict_json(raw, "offline smoke report")
    require(type(parsed) is dict, "offline smoke report is not an object")
    inputs = parsed.get("inputs")
    require(type(inputs) is dict, "offline smoke independent inputs are missing")
    require(type(expected_docker_host) is str
            and expected_docker_host.startswith("unix:///")
            and "\x00" not in expected_docker_host,
            "independently supplied offline Docker host is invalid")
    require(inputs.get("expected_docker_host") == expected_docker_host,
            "offline smoke Docker host differs from the independent input")
    validated = validator(
        path,
        release_root=release_root,
        expected_sha256sums_sha256=release["sha256sums_sha256"],
        expected_docker_host=expected_docker_host,
    )
    require(type(validated) is dict and canonical(validated) == canonical(parsed),
            "offline validator returned different report bytes")
    require(validated.get("schema") == OFFLINE_SCHEMA
            and validated.get("status") == "passed"
            and validated.get("pass") is True
            and validated.get("errors") == []
            and validated.get("signals") == [],
            "offline smoke did not strictly pass")
    identity = validated.get("release")
    require(type(identity) is dict, "offline smoke release identity is missing")
    for name in (
        "run_id", "candidate_image_id", "source_snapshot_sha256",
        "sha256sums_sha256", "archive_manifest_sha256",
        "check_manifest_sha256", "buildx_state_verification_sha256",
        "buildx_inspect_sha256",
    ):
        require(identity.get(name) == release[name],
                f"offline smoke release {name} differs")
    proof = {
        "report_sha256": record["sha256"],
        "run_id": identity["run_id"],
        "candidate_image_id": identity["candidate_image_id"],
        "expected_docker_host": expected_docker_host,
        "checks": dict(validated["checks"]),
        "container_cleanup": validated["container"]["cleanup"],
        "id_absence": validated["container"]["id_absence"],
        "name_absence": validated["container"]["name_absence"],
        "label_absence": validated["container"]["label_absence"],
        "final_daemon_inventory": validated["daemon"]["final_inventory"],
        "fixture_removed": validated["fixture"]["removed_after_run"],
    }
    return proof, raw, record["sha256"]


def validate_trust(
    path: Path, release_root: Path, offline_path: Path,
    release: dict[str, Any], offline_sha256: str,
    execute: Callable[[list[str], float], dict[str, Any]],
    cleanup_deadline_seconds: float = 1800.0,
    audit_retention_seconds: float = 0.0,
) -> tuple[dict[str, Any], bytes, str]:
    raw, record = stable_read(path, "external trust receipt")
    require(stat.S_IMODE(path.stat().st_mode) == 0o444,
            "external trust receipt is not mode 0444")
    value = strict_json(raw, "external trust receipt")
    intent_path = path.with_name(path.name + ".intent.json")
    bucket_create_path = path.with_name(path.name + ".bucket-create.json")
    intent_raw, intent_record = stable_read(
        intent_path, "external trust publish intent",
    )
    bucket_create_raw, bucket_create_record = stable_read(
        bucket_create_path, "external trust bucket create intent",
    )
    require(stat.S_IMODE(intent_path.stat().st_mode) == 0o444
            and stat.S_IMODE(bucket_create_path.stat().st_mode) == 0o444,
            "external trust durable intents are not mode 0444")
    try:
        try:
            from scripts import publish_release_worm
        except ImportError:
            import publish_release_worm  # type: ignore
        shared_value = publish_release_worm.validate_receipt_shape(value)
    except Exception as error:
        raise CleanupError(f"shared WORM receipt validation failed: {error}") from error
    require(canonical(shared_value) == canonical(value),
            "shared WORM receipt validator changed the receipt")
    require(type(value) is dict and set(value) == TRUST_FIELDS,
            "external trust receipt fields differ")
    require(value.get("schema") == TRUST_SCHEMA, "external trust receipt schema differs")
    require(value.get("status") == "passed", "external trust receipt did not pass")
    bindings = {
        "run_id": release["run_id"],
        "release_pair_sha256": release["release_pair_sha256"],
        "sha256sums_sha256": release["sha256sums_sha256"],
        "archive_manifest_sha256": release["archive_manifest_sha256"],
        "candidate_image_id": release["candidate_image_id"],
        "offline_smoke_sha256": offline_sha256,
        "buildx_inspect_sha256": release["buildx_inspect_sha256"],
    }
    for name, expected in bindings.items():
        require(value.get(name) == expected, f"external trust receipt {name} differs")

    try:
        try:
            from scripts import release_worm_bundle
        except ImportError:
            import release_worm_bundle  # type: ignore
        bundle = release_worm_bundle.build_bundle(
            release_root, offline_path, output=None,
        )
    except Exception as error:
        raise CleanupError(f"cannot recompute deterministic WORM bundle: {error}") from error
    require(bundle.get("sha256sums_sha256") == release["sha256sums_sha256"]
            and bundle.get("offline_smoke_sha256") == offline_sha256,
            "deterministic WORM bundle input binding differs")
    require(value.get("object_sha256") == bundle.get("sha256")
            and type(value.get("object_size_bytes")) is int
            and value["object_size_bytes"] == bundle.get("size_bytes")
            and 0 < value["object_size_bytes"] <= 5 * 1024 ** 3,
            "external WORM object bytes differ from the deterministic bundle")

    expectation = release.get("expected_aws_identity")
    require(type(expectation) is dict, "release AWS identity policy is missing")
    region = value.get("aws_region")
    profile = value.get("aws_profile")
    account = value.get("account_id")
    principal = value.get("principal_arn")
    require(type(region) is str and AWS_REGION.fullmatch(region)
            and region == expectation.get("region"),
            "external trust AWS region differs")
    require(profile == release.get("aws_profile")
            and type(profile) is str and AWS_PROFILE.fullmatch(profile),
            "external trust AWS profile differs")
    require(type(account) is str and AWS_ACCOUNT.fullmatch(account)
            and account == expectation.get("account_id"),
            "external trust AWS account differs")
    require(type(principal) is str and bool(principal)
            and "\x00" not in principal and "\n" not in principal,
            "external trust principal ARN is invalid")
    prefix = expectation.get("principal_prefix")
    regex = expectation.get("principal_regex")
    require(type(prefix) is str and bool(prefix) and regex is None,
            "v3 external trust requires one archived principal prefix")
    require(value.get("publish_intent_sha256") == intent_record["sha256"],
            "external trust durable publish intent hash differs")
    intent = strict_json(intent_raw, "external trust publish intent")
    intent_static = {
        "run_id": value["run_id"],
        "release_pair_sha256": value["release_pair_sha256"],
        "sha256sums_sha256": value["sha256sums_sha256"],
        "archive_manifest_sha256": value["archive_manifest_sha256"],
        "candidate_image_id": value["candidate_image_id"],
        "offline_smoke_sha256": value["offline_smoke_sha256"],
        "buildx_inspect_sha256": value["buildx_inspect_sha256"],
        "publisher_source_sha256": value["publisher_source_sha256"],
        "aws_cli_sha256": value["aws_cli_sha256"],
        "aws_ca_sha256": value["aws_ca_sha256"],
        "aws_region": value["aws_region"],
        "aws_profile": value["aws_profile"],
        "account_id": value["account_id"],
        "principal_prefix": prefix,
        "bucket": value["bucket"], "key": value["key"],
        "object_sha256": value["object_sha256"],
        "object_size_bytes": value["object_size_bytes"],
        "retention_days": value["retention_days"],
        "cleanup_max_seconds": value["cleanup_max_seconds"],
        "audit_retention_days": value["audit_retention_days"],
    }
    required_retention = (
        dt.timedelta(seconds=value["cleanup_max_seconds"])
        + dt.timedelta(days=value["audit_retention_days"])
    )
    try:
        intent = publish_release_worm.validate_publish_intent(
            intent, intent_static, required_retention,
        )
        require(intent.get("publish_attempt_id") == value["publish_attempt_id"]
                and intent.get("uploader_principal_arn") == principal
                and intent.get("retention_until") == value["retention_until"],
                "external trust durable publish intent differs from receipt")
        bucket_create = publish_release_worm.validate_bucket_create_intent(
            strict_json(bucket_create_raw, "external trust bucket create intent"),
            intent=intent, intent_sha256=intent_record["sha256"],
        )
    except Exception as error:
        raise CleanupError(
            f"external trust durable intent validation failed: {error}",
        ) from error

    bucket = value.get("bucket")
    key = value.get("key")
    version_id = value.get("version_id")
    require(type(bucket) is str and S3_BUCKET.fullmatch(bucket),
            "external trust bucket is invalid")
    require(type(key) is str and bool(key) and not key.startswith("/")
            and not any(character in key for character in ("\x00", "\r", "\n")),
            "external trust key is invalid")
    require(type(version_id) is str and bool(version_id) and version_id != "null"
            and not any(character in version_id for character in ("\x00", "\r", "\n")),
            "external trust version ID is invalid")
    derived_uri = "s3://" + bucket + "/" + key
    require(value.get("storage_uri") == derived_uri,
            "external trust S3 URI is not the exact bucket/key URI")

    metadata = value.get("metadata")
    expected_metadata = {
        "run-id": bindings["run_id"],
        "release-pair-sha256": bindings["release_pair_sha256"],
        "sha256sums-sha256": bindings["sha256sums_sha256"],
        "archive-manifest-sha256": bindings["archive_manifest_sha256"],
        "candidate-image-id": bindings["candidate_image_id"],
        "offline-smoke-sha256": bindings["offline_smoke_sha256"],
        "buildx-inspect-sha256": bindings["buildx_inspect_sha256"],
        "publish-attempt-id": value["publish_attempt_id"],
        "publish-intent-sha256": value["publish_intent_sha256"],
        "publisher-source-sha256": value["publisher_source_sha256"],
        "aws-cli-sha256": value["aws_cli_sha256"],
        "aws-ca-sha256": value["aws_ca_sha256"],
        "uploader-principal-arn": principal,
    }
    require(type(metadata) is dict and set(metadata) == TRUST_METADATA_FIELDS
            and metadata == expected_metadata,
            "external trust metadata differs")
    require(value.get("retention_mode") == "COMPLIANCE",
            "external trust retention mode is not COMPLIANCE")
    recorded = parse_rfc3339(value.get("recorded_at"), "external trust recorded_at")
    retained = parse_rfc3339(value.get("retention_until"), "external trust retention_until")
    now = dt.datetime.now(dt.timezone.utc)
    require(value.get("cleanup_max_seconds") == cleanup_deadline_seconds
            and value.get("audit_retention_days") * 86400
            == audit_retention_seconds,
            "external trust receipt budgets differ from cleanup invocation")
    require(recorded <= now + dt.timedelta(minutes=5)
            and retained > recorded
            and retained >= recorded + dt.timedelta(
                seconds=cleanup_deadline_seconds + audit_retention_seconds
            )
            and retained >= now + dt.timedelta(seconds=cleanup_deadline_seconds),
            "external trust retention does not cover cleanup and audit budgets")

    runtime = validate_aws_runtime()
    require(runtime["aws_cli"]["sha256"] == value["aws_cli_sha256"]
            and runtime["ca_bundle"]["sha256"] == value["aws_ca_sha256"],
            "external trust receipt AWS runtime hashes differ")
    base = [AWS_CLI, "--no-cli-pager", f"--region={region}", "--output=json"]
    base.append(f"--profile={profile}")

    def call(
        arguments: list[str], label: str,
        timeout: float = AWS_READ_TIMEOUT_SECONDS,
    ) -> tuple[Any, dict[str, Any]]:
        row = execute(base + arguments, timeout)
        output = successful(row, label)
        parsed: Any = {}
        if output.strip():
            parsed = strict_json(output.encode(), label)
        require(type(parsed) is dict, f"{label} returned a non-object")
        return parsed, row

    commands: dict[str, Any] = {}
    sts, commands["sts_get_caller_identity"] = call(
        ["sts", "get-caller-identity"], "AWS caller identity",
    )
    live_principal = sts.get("Arn")
    require(sts.get("Account") == account and type(live_principal) is str
            and type(sts.get("UserId")) is str and bool(sts["UserId"]),
            "online AWS caller identity differs from the release account")
    require(prefix.startswith("arn:aws:") and prefix.endswith("/")
            and "\x00" not in prefix and "\n" not in prefix,
            "release AWS principal prefix is not safely anchored")
    require(principal.startswith(prefix), "publisher AWS principal prefix differs")
    require(live_principal.startswith(prefix), "online AWS principal prefix differs")

    common_bucket = [f"--bucket={bucket}", f"--expected-bucket-owner={account}"]
    head_bucket, commands["s3_head_bucket"] = call(
        ["s3api", "head-bucket", *common_bucket], "AWS S3 head bucket",
    )
    if "BucketRegion" in head_bucket:
        require(type(head_bucket["BucketRegion"]) is str
                and head_bucket["BucketRegion"] == region,
                "AWS S3 HEAD bucket region differs")
    location, commands["s3_get_bucket_location"] = call(
        ["s3api", "get-bucket-location", *common_bucket],
        "AWS S3 bucket location",
    )
    constraint = location.get("LocationConstraint")
    require(constraint is None or type(constraint) is str,
            "AWS S3 bucket location is invalid")
    actual_region = (
        "us-east-1" if constraint is None else
        "eu-west-1" if constraint == "EU" else constraint
    )
    require(actual_region == region, "AWS S3 bucket region differs")
    versioning, commands["s3_get_bucket_versioning"] = call(
        ["s3api", "get-bucket-versioning", *common_bucket],
        "AWS S3 bucket versioning",
    )
    require(versioning.get("Status") == "Enabled",
            "AWS S3 bucket versioning is not enabled")
    lock, commands["s3_get_object_lock_configuration"] = call(
        ["s3api", "get-object-lock-configuration", *common_bucket],
        "AWS S3 Object Lock configuration",
    )
    require(type(lock.get("ObjectLockConfiguration")) is dict
            and lock["ObjectLockConfiguration"].get("ObjectLockEnabled") == "Enabled",
            "AWS S3 Object Lock is not enabled")

    object_args = [
        f"--bucket={bucket}", f"--key={key}", f"--version-id={version_id}",
        f"--expected-bucket-owner={account}",
    ]
    head, commands["s3_head_object"] = call(
        ["s3api", "head-object", *object_args, "--checksum-mode=ENABLED"],
        "AWS S3 immutable object HEAD",
    )
    checksum_base64 = base64.b64encode(
        bytes.fromhex(bundle["sha256"]),
    ).decode("ascii")
    head_retained = parse_rfc3339(
        head.get("ObjectLockRetainUntilDate"),
        "AWS S3 HEAD ObjectLockRetainUntilDate",
    )
    require(
        head.get("VersionId") == version_id
        and type(head.get("ContentLength")) is int
        and head["ContentLength"] == bundle["size_bytes"]
        and head.get("ChecksumSHA256") == checksum_base64
        and head.get("ChecksumType") == "FULL_OBJECT"
        and head.get("Metadata") == expected_metadata
        and head.get("ObjectLockMode") == "COMPLIANCE"
        and head_retained == retained
        and (head.get("DeleteMarker") is None
             or head.get("DeleteMarker") is False)
        and (head.get("MissingMeta") is None
             or (type(head.get("MissingMeta")) is int
                 and head.get("MissingMeta") == 0)),
        "AWS S3 HEAD evidence differs from the exact immutable bundle version",
    )
    retention, commands["s3_get_object_retention"] = call(
        ["s3api", "get-object-retention", *object_args],
        "AWS S3 object retention",
    )
    live_retention = retention.get("Retention")
    require(type(live_retention) is dict
            and live_retention.get("Mode") == "COMPLIANCE"
            and parse_rfc3339(
                live_retention.get("RetainUntilDate"),
                "AWS S3 live retention date",
            ) == retained,
            "AWS S3 live retention differs")
    # This validator runs both initially and immediately before the fsynced
    # cleanup authorization.  Re-evaluate the remaining window each time so a
    # still-locked but nearly expired primary archive cannot authorize Docker
    # mutation without also covering the whole cleanup budget and audit term.
    require(
        retained >= dt.datetime.now(dt.timezone.utc) + dt.timedelta(
            seconds=cleanup_deadline_seconds + audit_retention_seconds,
        ),
        "external trust remaining retention does not cover cleanup and audit",
    )
    return {
        "receipt_sha256": record["sha256"],
        "storage_uri": value["storage_uri"], "bucket": bucket, "key": key,
        "version_id": version_id,
        "aws_identity": {
            "account_id": account, "publisher_principal_arn": principal,
            "verifier_principal_arn": live_principal,
        },
        "bundle": bundle,
        "retention_mode": value["retention_mode"],
        "retention_until": value["retention_until"],
        "publish_intent_sha256": intent_record["sha256"],
        "bucket_create_intent_sha256": bucket_create_record["sha256"],
        "bucket_create_intent": bucket_create,
        "bindings": bindings,
        "metadata": expected_metadata,
        "runtime": runtime,
        "commands": commands,
        "verified_at": utc(),
    }, raw, record["sha256"]


def stream_record(data: bytes) -> dict[str, Any]:
    try:
        return {
            "encoding": "utf-8", "text": data.decode("utf-8"),
            "bytes": len(data), "sha256": sha256_bytes(data),
        }
    except UnicodeError:
        return {
            "encoding": "base64", "data": base64.b64encode(data).decode(),
            "bytes": len(data), "sha256": sha256_bytes(data),
        }


def process_group_exists(process_group_id: int) -> bool:
    try:
        os.killpg(process_group_id, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def bounded_communicate(
    process: subprocess.Popen[bytes], timeout: float,
) -> tuple[bytes, bytes]:
    require(type(timeout) in (int, float) and not isinstance(timeout, bool)
            and math.isfinite(timeout) and timeout > 0,
            "child cleanup timeout is invalid")
    try:
        return process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as error:
        raise CleanupError(
            f"child process group {process.pid} did not terminate within {timeout}s"
        ) from error


def terminate_process_group(
    process: subprocess.Popen[bytes], signum: int,
) -> tuple[bytes, bytes]:
    try:
        os.killpg(process.pid, signum)
    except ProcessLookupError:
        pass
    try:
        output = bounded_communicate(process, CHILD_TERM_SECONDS)
    except CleanupError:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        output = bounded_communicate(process, CHILD_KILL_SECONDS)
    if process_group_exists(process.pid):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + CHILD_KILL_SECONDS
    while process_group_exists(process.pid):
        require(time.monotonic() < deadline,
                f"child process group {process.pid} survived SIGKILL")
        time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))
    return output


def run_command(argv: list[str], timeout: float) -> dict[str, Any]:
    started_at = utc()
    started_ns = time.time_ns()
    started_mono = time.monotonic_ns()
    require(type(argv) is list and bool(argv)
            and all(type(part) is str and part for part in argv),
            "subprocess argv is invalid")
    environment_overrides = command_environment_overrides(argv)
    environment = dict(environment_overrides)
    environment_removed = sorted(
        name for name in os.environ if name not in environment
    )
    process: subprocess.Popen[bytes] | None = None
    previous_mask: set[signal.Signals] | None = None
    try:
        if hasattr(signal, "pthread_sigmask"):
            previous_mask = signal.pthread_sigmask(
                signal.SIG_BLOCK, set(HANDLED_SIGNALS),
            )
        try:
            process = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True, env=environment,
                preexec_fn=(
                    (lambda: signal.pthread_sigmask(
                        signal.SIG_SETMASK, previous_mask,
                    )) if previous_mask is not None else None
                ),
            )
        finally:
            if previous_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
                previous_mask = None
        stdout, stderr = process.communicate(timeout=timeout)
        timed_out = False
        if process_group_exists(process.pid):
            terminate_process_group(process, signal.SIGTERM)
            raise CleanupError(
                f"command exited while child process group {process.pid} remained"
            )
    except subprocess.TimeoutExpired:
        require(process is not None, "subprocess was not created")
        timed_out = True
        stdout, stderr = terminate_process_group(process, signal.SIGTERM)
    except BaseException as trigger:
        # A signal handler raises CleanupInterrupted in the main thread.  Stop
        # the whole Compose process group before propagating so teardown cannot
        # continue in the background after the sidecar has failed closed.
        if process is not None and (
            process.returncode is None or process_group_exists(process.pid)
        ):
            try:
                terminate_process_group(process, signal.SIGTERM)
            except CleanupError as cleanup_error:
                raise cleanup_error from trigger
        raise trigger
    require(process is not None, "subprocess was not created")
    return {
        "argv": list(argv), "started_at": started_at, "started_at_ns": started_ns,
        "finished_at": utc(), "finished_at_ns": time.time_ns(),
        "duration_ns": time.monotonic_ns() - started_mono,
        "exit_code": process.returncode, "timed_out": timed_out,
        "stdout": stream_record(stdout), "stderr": stream_record(stderr),
        "combined_nul_sha256": sha256_bytes(stdout + b"\0" + stderr),
        "environment_overrides": environment_overrides,
        "environment_removed": environment_removed,
    }


def command_text(row: dict[str, Any], stream: str) -> str:
    value = row.get(stream)
    require(type(value) is dict and value.get("encoding") == "utf-8",
            f"command {stream} is not UTF-8")
    text = value.get("text")
    require(type(text) is str, f"command {stream} text is missing")
    return text


def successful(row: dict[str, Any], label: str, *, stderr_empty: bool = True) -> str:
    require(row.get("timed_out") is False, f"{label} timed out")
    require(type(row.get("exit_code")) is int and row["exit_code"] == 0,
            f"{label} failed")
    stdout = command_text(row, "stdout")
    stderr = command_text(row, "stderr")
    if stderr_empty:
        require(stderr == "", f"{label} wrote stderr")
    return stdout


def one_json_object(row: dict[str, Any], label: str) -> dict[str, Any]:
    raw = successful(row, label)
    value = strict_json(raw.encode(), label)
    require(type(value) is list and len(value) == 1 and type(value[0]) is dict,
            f"{label} did not return one object")
    return value[0]


def inventory_lines(row: dict[str, Any], label: str, pattern: re.Pattern[str]) -> list[str]:
    raw = successful(row, label)
    values = raw.splitlines()
    require(all(pattern.fullmatch(value) for value in values),
            f"{label} returned an invalid identifier")
    require(len(values) == len(set(values)), f"{label} returned duplicate identifiers")
    return sorted(values)


def compose_base(project_root: Path) -> list[str]:
    return [
        DOCKER_COMPOSE_PLUGIN, "--ansi", "never",
        "--project-directory", str(project_root), "--env-file", "/dev/null",
        "-f", str(project_root / "compose.yaml"), "-p", PROJECT, "--profile", "s3",
    ]


def compose_ps_command(project_root: Path) -> list[str]:
    return compose_base(project_root) + ["ps", "--all", "--no-trunc", "--format", "json"]


def parse_compose_ps(row: dict[str, Any], label: str) -> list[dict[str, Any]]:
    raw = successful(row, label)
    if not raw.strip():
        return []
    stripped = raw.strip()
    if stripped.startswith("["):
        value = strict_json(stripped.encode(), label)
        require(type(value) is list and all(type(item) is dict for item in value),
                f"{label} is not an object list")
        rows = value
    else:
        rows = [strict_json(line.encode(), f"{label} row {index}")
                for index, line in enumerate(stripped.splitlines(), 1)]
        require(all(type(item) is dict for item in rows), f"{label} has a non-object row")
    return rows


def project_inventory(
    execute: Callable[[list[str], float], dict[str, Any]], project_root: Path,
) -> dict[str, Any]:
    container_row = execute([
        "docker", "container", "ls", "--all", "--no-trunc", "--quiet",
        "--filter", f"label=com.docker.compose.project={PROJECT}",
    ], DOCKER_READ_TIMEOUT_SECONDS)
    network_row = execute([
        "docker", "network", "ls", "--no-trunc", "--quiet",
        "--filter", f"label=com.docker.compose.project={PROJECT}",
    ], DOCKER_READ_TIMEOUT_SECONDS)
    volume_row = execute([
        "docker", "volume", "ls", "--quiet",
        "--filter", f"label=com.docker.compose.project={PROJECT}",
    ], DOCKER_READ_TIMEOUT_SECONDS)
    ps_row = execute(compose_ps_command(project_root), COMPOSE_READ_TIMEOUT_SECONDS)
    return {
        "container_ids": inventory_lines(container_row, "project container inventory", OBJECT_ID),
        "network_ids": inventory_lines(network_row, "project network inventory", OBJECT_ID),
        "labeled_volume_names": inventory_lines(volume_row, "project volume inventory", RESOURCE_NAME),
        "compose_ps": parse_compose_ps(ps_row, "Compose project inventory"),
        "commands": {
            "containers": container_row, "networks": network_row,
            "volumes": volume_row, "compose_ps": ps_row,
        },
    }


def container_projection(
    value: dict[str, Any], project_root: Path, *, require_running: bool = True,
) -> dict[str, Any]:
    container_id = value.get("Id")
    name = value.get("Name")
    image = value.get("Image")
    config = value.get("Config")
    state = value.get("State")
    restart_count = value.get("RestartCount")
    networks = (value.get("NetworkSettings") or {}).get("Networks")
    mounts = value.get("Mounts")
    require(type(container_id) is str and OBJECT_ID.fullmatch(container_id),
            "project container ID is invalid")
    require(type(name) is str and name.startswith("/")
            and RESOURCE_NAME.fullmatch(name[1:]), "project container name is invalid")
    require(type(image) is str and IMAGE_ID.fullmatch(image), "project container image ID is invalid")
    require(type(config) is dict and type(config.get("Labels")) is dict,
            "project container labels are missing")
    labels = config["Labels"]
    expected_config = str(project_root / "compose.yaml")
    require(labels.get("com.docker.compose.project") == PROJECT,
            "project container has an unknown project label")
    require(labels.get("com.docker.compose.project.working_dir") == str(project_root),
            "project container working-dir ownership differs")
    require(labels.get("com.docker.compose.project.config_files") == expected_config,
            "project container config-file ownership differs")
    require(labels.get("com.docker.compose.project.environment_file") == "/dev/null",
            "project container environment-file ownership differs")
    service = labels.get("com.docker.compose.service")
    require(service in SERVICES, "project container service is unknown")
    require(labels.get("com.docker.compose.oneoff") == "False",
            "project one-off container is not owned by the release topology")
    require(labels.get("com.docker.compose.container-number") == "1",
            "project container number differs")
    config_hash = labels.get("com.docker.compose.config-hash")
    require(type(config_hash) is str and SHA256.fullmatch(config_hash),
            "project container Compose config hash is invalid")
    require(labels.get("com.docker.compose.image") == image,
            "project container Compose image label differs")
    require(name[1:] == f"{PROJECT}-{service}-1",
            "project container canonical Compose name differs")
    require(type(state) is dict, "project container state is missing")
    for field in ("Running", "Paused", "Restarting", "OOMKilled", "Dead"):
        require(type(state.get(field)) is bool, f"project container state {field} is not boolean")
    require(type(state.get("ExitCode")) is int, "project container exit code is not an integer")
    require(type(restart_count) is int and restart_count >= 0,
            "project container restart count is invalid")
    if require_running:
        require(state.get("Running") is True and state.get("Paused") is False
                and state.get("Restarting") is False and state.get("OOMKilled") is False
                and state.get("Dead") is False and restart_count == 0,
                "project container is not a healthy stable live service")
    require(type(networks) is dict and bool(networks), "project container network is missing")
    require(type(mounts) is list and all(type(item) is dict for item in mounts),
            "project container mounts are invalid")
    volume_names: list[str] = []
    for mount in mounts:
        if mount.get("Type") == "volume":
            volume_name = mount.get("Name")
            require(type(volume_name) is str and RESOURCE_NAME.fullmatch(volume_name),
                    "project container volume name is invalid")
            volume_names.append(volume_name)
    require(len(volume_names) == len(set(volume_names)),
            "project container has duplicate volume mounts")
    return {
        "id": container_id, "name": name[1:], "image_id": image,
        "service": service, "labels": labels, "state": state,
        "config_hash": config_hash,
        "restart_count": restart_count,
        "networks": {
            network_name: {
                "network_id": attachment.get("NetworkID"),
                "endpoint_id": attachment.get("EndpointID"),
            }
            for network_name, attachment in networks.items()
            if type(network_name) is str and type(attachment) is dict
        },
        "volume_names": sorted(volume_names),
    }


def network_projection(value: dict[str, Any]) -> dict[str, Any]:
    network_id = value.get("Id")
    name = value.get("Name")
    labels = value.get("Labels")
    members = value.get("Containers")
    require(type(network_id) is str and OBJECT_ID.fullmatch(network_id),
            "project network ID is invalid")
    require(type(name) is str and RESOURCE_NAME.fullmatch(name),
            "project network name is invalid")
    require(type(labels) is dict and labels.get("com.docker.compose.project") == PROJECT,
            "project network has unknown ownership")
    require(labels.get("com.docker.compose.network") == "default",
            "project network role differs")
    require(type(members) is dict, "project network members are invalid")
    projected_members: dict[str, dict[str, Any]] = {}
    for container_id, member in members.items():
        require(type(container_id) is str and OBJECT_ID.fullmatch(container_id)
                and type(member) is dict, "project network member is invalid")
        member_name = member.get("Name")
        endpoint = member.get("EndpointID")
        require(type(member_name) is str and RESOURCE_NAME.fullmatch(member_name)
                and type(endpoint) is str and OBJECT_ID.fullmatch(endpoint),
                "project network member identity is invalid")
        projected_members[container_id] = {"name": member_name, "endpoint_id": endpoint}
    return {"id": network_id, "name": name, "labels": labels,
            "members": projected_members}


def volume_projection(value: dict[str, Any], attached: bool) -> dict[str, Any]:
    name = value.get("Name")
    labels = value.get("Labels")
    require(type(name) is str and RESOURCE_NAME.fullmatch(name),
            "project volume name is invalid")
    require(labels is None or type(labels) is dict, "project volume labels are invalid")
    labels = labels or {}
    project = labels.get("com.docker.compose.project")
    if project is not None:
        require(project == PROJECT and type(labels.get("com.docker.compose.volume")) is str
                and bool(labels["com.docker.compose.volume"]),
                "project volume has unknown ownership")
    else:
        require(attached, "unlabeled volume is not attached to an owned container")
    return {"name": name, "driver": value.get("Driver"), "labels": labels,
            "anonymous_attached": project is None}


def validate_compose_ps(
    rows: list[dict[str, Any]], containers: dict[str, dict[str, Any]],
) -> None:
    ids: list[str] = []
    for row in rows:
        container_id = row.get("ID")
        require(type(container_id) is str and OBJECT_ID.fullmatch(container_id),
                "Compose ps container ID is invalid")
        require(row.get("Project") == PROJECT, "Compose ps project differs")
        require(container_id in containers, "Compose ps returned an uninspected container")
        projection = containers[container_id]["projection"]
        require(row.get("Name") == projection["name"]
                and row.get("Service") == projection["service"],
                "Compose ps identity differs from inspect")
        ids.append(container_id)
    require(len(ids) == len(set(ids)), "Compose ps returned duplicate containers")
    require(set(ids) == set(containers), "Compose ps and project-label inventory differ")


def validate_support_binding(
    release: dict[str, Any], containers: dict[str, dict[str, Any]],
    networks: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    soak = release["soak"]
    require(len(containers) == len(SERVICES)
            and {row["projection"]["service"] for row in containers.values()} == SERVICES,
            "Compose project must contain exactly go, native, and s3")
    expected_images = release.get("images")
    require(type(expected_images) is dict and set(expected_images) >= SERVICES,
            "released image inventory is incomplete")
    by_service = {
        row["projection"]["service"]: row["projection"]
        for row in containers.values()
    }
    for service in sorted(SERVICES):
        require(by_service[service]["image_id"] == expected_images[service].get("id"),
                f"live {service} image differs from the released image")
    support = soak["support_container"]
    expected_container = support.get("container")
    expected_image = support.get("image")
    expected_network = support.get("network")
    require(type(expected_container) is dict and type(expected_image) is dict
            and type(expected_network) is dict, "soak support identity is incomplete")
    container_id = expected_container.get("id")
    network_id = expected_network.get("id")
    require(type(container_id) is str and OBJECT_ID.fullmatch(container_id)
            and container_id in containers, "soak S3 container is absent from the project")
    require(type(network_id) is str and OBJECT_ID.fullmatch(network_id)
            and network_id in networks, "soak network is absent from the project")
    require(set(networks) == {network_id}, "project has an unexpected Compose network")
    container = containers[container_id]["projection"]
    network = networks[network_id]["projection"]
    require(
        expected_container.get("requested_ref") == soak["s3_container"]
        and expected_container.get("name") == soak["s3_container"]
        and container["name"] == soak["s3_container"]
        and container["service"] == "s3",
        "soak S3 container name or service differs",
    )
    require(expected_container.get("running") is True
            and type(expected_container.get("restart_count")) is int
            and expected_container["restart_count"] == 0,
            "soak S3 container state evidence is invalid")
    require(container["state"].get("Running") is True
            and container["state"].get("OOMKilled") is False
            and container["restart_count"] == 0,
            "live S3 container state differs")
    require(expected_image.get("id") == container["image_id"],
            "live S3 image differs from the soak")
    require(
        expected_network.get("requested_ref") == soak["network"]
        and expected_network.get("name") == soak["network"]
        and expected_network.get("id") == network["id"]
        and network["name"] == soak["network"],
        "live S3 network differs from the soak",
    )
    attachment = container["networks"].get(network["name"])
    member = network["members"].get(container_id)
    require(type(attachment) is dict and type(member) is dict
            and attachment.get("network_id") == network_id
            and attachment.get("endpoint_id") == expected_network.get("endpoint_id")
            and member.get("endpoint_id") == expected_network.get("endpoint_id")
            and member.get("name") == container["name"],
            "live S3 network membership differs from the soak")
    require(set(network["members"]) == set(containers),
            "project network contains an unowned member or misses a project container")
    return {
        "container_id": container_id, "container_name": container["name"],
        "image_id": container["image_id"], "network_id": network_id,
        "network_name": network["name"],
        "endpoint_id": expected_network.get("endpoint_id"),
        "service_images": {
            service: by_service[service]["image_id"] for service in sorted(SERVICES)
        },
    }


def inspect_project(
    execute: Callable[[list[str], float], dict[str, Any]],
    project_root: Path, release: dict[str, Any],
    evidence_sink: dict[str, Any] | None = None,
) -> dict[str, Any]:
    first = project_inventory(execute, project_root)
    result: dict[str, Any] = evidence_sink if evidence_sink is not None else {}
    result.clear()
    result.update({
        "initial_inventory": first, "confirmed_inventory": None,
        "containers": {}, "networks": {}, "volumes": {}, "support": None,
    })
    require(first["container_ids"], "Compose project has no containers")
    require(first["network_ids"], "Compose project has no network")
    containers: dict[str, dict[str, Any]] = result["containers"]
    attached_volumes: set[str] = set()
    services: list[str] = []
    for container_id in first["container_ids"]:
        row = execute(
            ["docker", "container", "inspect", container_id],
            DOCKER_READ_TIMEOUT_SECONDS,
        )
        value = one_json_object(row, "project container inspect")
        containers[container_id] = {
            "command": row, "projection": None,
            "inspect_sha256": sha256_bytes(canonical(value)),
        }
        projection = container_projection(value, project_root)
        require(projection["id"] == container_id, "project container inspect ID differs")
        containers[container_id]["projection"] = projection
        attached_volumes.update(projection["volume_names"])
        services.append(projection["service"])
    require(len(services) == len(set(services)), "Compose project has duplicate service containers")
    validate_compose_ps(first["compose_ps"], containers)

    networks: dict[str, dict[str, Any]] = result["networks"]
    for network_id in first["network_ids"]:
        row = execute(
            ["docker", "network", "inspect", network_id],
            DOCKER_READ_TIMEOUT_SECONDS,
        )
        value = one_json_object(row, "project network inspect")
        networks[network_id] = {
            "command": row, "projection": None,
            "inspect_sha256": sha256_bytes(canonical(value)),
        }
        projection = network_projection(value)
        require(projection["id"] == network_id, "project network inspect ID differs")
        networks[network_id]["projection"] = projection

    volume_names = sorted(set(first["labeled_volume_names"]) | attached_volumes)
    volumes: dict[str, dict[str, Any]] = result["volumes"]
    for name in volume_names:
        row = execute(
            ["docker", "volume", "inspect", name],
            DOCKER_READ_TIMEOUT_SECONDS,
        )
        volumes[name] = {
            "command": row, "users_command": None, "users": None,
            "projection": None,
        }
        projection = volume_projection(
            one_json_object(row, "project volume inspect"), name in attached_volumes,
        )
        require(projection["name"] == name, "project volume inspect name differs")
        users_row = execute([
            "docker", "container", "ls", "--all", "--no-trunc", "--quiet",
            "--filter", f"volume={name}",
        ], DOCKER_READ_TIMEOUT_SECONDS)
        users = inventory_lines(users_row, "project volume users", OBJECT_ID)
        require(users and set(users) <= set(containers),
                "project volume is used by an unowned container")
        raw_volume = one_json_object(row, "project volume inspect hash")
        volumes[name].update({
            "users_command": users_row, "users": users,
            "projection": projection,
            "inspect_sha256": sha256_bytes(canonical(raw_volume)),
        })

    support = validate_support_binding(release, containers, networks)
    result["support"] = support
    second = project_inventory(execute, project_root)
    result["confirmed_inventory"] = second
    require(second["container_ids"] == first["container_ids"]
            and second["network_ids"] == first["network_ids"]
            and second["labeled_volume_names"] == first["labeled_volume_names"],
            "Compose project resources changed during ownership validation")
    validate_compose_ps(second["compose_ps"], containers)
    return result


def ownership_signature(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Canonical full ownership state, excluding command timing wrappers."""
    initial = snapshot["initial_inventory"]
    confirmed = snapshot["confirmed_inventory"]
    return {
        "initial": {
            "container_ids": initial["container_ids"],
            "network_ids": initial["network_ids"],
            "labeled_volume_names": initial["labeled_volume_names"],
            "compose_ps": sorted(initial["compose_ps"], key=lambda row: row.get("ID", "")),
        },
        "confirmed": {
            "container_ids": confirmed["container_ids"],
            "network_ids": confirmed["network_ids"],
            "labeled_volume_names": confirmed["labeled_volume_names"],
            "compose_ps": sorted(confirmed["compose_ps"], key=lambda row: row.get("ID", "")),
        },
        "containers": {
            key: {
                "inspect_sha256": value["inspect_sha256"],
                "projection": value["projection"],
            }
            for key, value in sorted(snapshot["containers"].items())
        },
        "networks": {
            key: {
                "inspect_sha256": value["inspect_sha256"],
                "projection": value["projection"],
            }
            for key, value in sorted(snapshot["networks"].items())
        },
        "volumes": {
            key: {
                "inspect_sha256": value["inspect_sha256"],
                "projection": value["projection"], "users": value["users"],
            }
            for key, value in sorted(snapshot["volumes"].items())
        },
        "support": snapshot["support"],
    }


def exact_absence(
    row: dict[str, Any], kind: str, reference: str, label: str,
) -> dict[str, Any]:
    require(row.get("timed_out") is False, f"{label} absence probe timed out")
    require(type(row.get("exit_code")) is int and row["exit_code"] == 1,
            f"{label} absence probe exit differs")
    require(command_text(row, "stdout") == "[]\n",
            f"{label} absence probe stdout is not canonical Docker inspect absence")
    stderr = command_text(row, "stderr")
    if kind == "container":
        expected = f"Error response from daemon: No such container: {reference}\n"
    elif kind == "network":
        expected = f"Error response from daemon: network {reference} not found\n"
    elif kind == "volume":
        expected = f"Error response from daemon: get {reference}: no such volume\n"
    else:
        raise CleanupError(f"unsupported absence resource kind: {kind}")
    require(stderr == expected, f"{label} absence diagnostic differs")
    return {"reference": reference, "kind": kind, "command": row, "pass": True}


def exact_command_stdout(row: dict[str, Any], expected: str, label: str) -> None:
    stdout = successful(row, label)
    require(stdout == expected + "\n", f"{label} stdout differs")


def guard_project_inventory(
    execute: Callable[[list[str], float], dict[str, Any]], project_root: Path,
    *, container_ids: set[str], network_ids: set[str],
    labeled_volume_names: set[str], label: str,
) -> dict[str, Any]:
    inventory = project_inventory(execute, project_root)
    require(set(inventory["container_ids"]) == container_ids,
            f"{label}: project container inventory drifted")
    require(set(inventory["network_ids"]) == network_ids,
            f"{label}: project network inventory drifted")
    require(set(inventory["labeled_volume_names"]) == labeled_volume_names,
            f"{label}: project volume inventory drifted")
    ps_ids = {row.get("ID") for row in inventory["compose_ps"]}
    require(ps_ids == container_ids,
            f"{label}: Compose ps inventory drifted")
    return inventory


def container_static_identity(projection: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value for key, value in projection.items()
        if key not in {"state", "restart_count"}
    }


def remaining_cleanup_worst_case_seconds(owned: dict[str, Any]) -> float:
    """Bound all post-authorization commands plus process-group cleanup."""
    inventory = 3 * DOCKER_READ_TIMEOUT_SECONDS + COMPOSE_READ_TIMEOUT_SECONDS
    margin = COMMAND_TERMINATION_RESERVE_SECONDS
    container_count = len(owned["containers"])
    network_count = len(owned["networks"])
    volume_count = len(owned["volumes"])

    container_commands = 10
    per_container = (
        inventory + DOCKER_READ_TIMEOUT_SECONDS
        + DOCKER_STOP_TIMEOUT_SECONDS + DOCKER_READ_TIMEOUT_SECONDS
        + DOCKER_MUTATION_TIMEOUT_SECONDS + 2 * DOCKER_READ_TIMEOUT_SECONDS
        + container_commands * margin
    )
    network_commands = 8
    per_network = (
        inventory + DOCKER_READ_TIMEOUT_SECONDS
        + DOCKER_MUTATION_TIMEOUT_SECONDS + 2 * DOCKER_READ_TIMEOUT_SECONDS
        + network_commands * margin
    )
    volume_commands = 8
    per_volume = (
        inventory + 2 * DOCKER_READ_TIMEOUT_SECONDS
        + DOCKER_MUTATION_TIMEOUT_SECONDS + DOCKER_READ_TIMEOUT_SECONDS
        + volume_commands * margin
    )
    final_guard = inventory + 4 * margin
    post_command_count = (
        2 * container_count + 2 * network_count + volume_count + 4
    )
    post_verification = (
        2 * container_count * DOCKER_READ_TIMEOUT_SECONDS
        + 2 * network_count * DOCKER_READ_TIMEOUT_SECONDS
        + volume_count * DOCKER_READ_TIMEOUT_SECONDS
        + inventory + post_command_count * margin
    )
    return (
        container_count * per_container
        + network_count * per_network
        + volume_count * per_volume
        + final_guard + post_verification
        + 3 * DOCKER_READ_TIMEOUT_SECONDS + 3 * margin
        + OUTPUT_PUBLICATION_RESERVE_SECONDS
    )


def cleanup_exact_resources(
    execute: Callable[[list[str], float], dict[str, Any]],
    project_root: Path, owned: dict[str, Any],
    checkpoint: Callable[[str, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Remove only captured objects, never a project/prefix expansion."""
    containers = owned["containers"]
    networks = owned["networks"]
    volumes = owned["volumes"]
    container_order = sorted(
        containers,
        key=lambda container_id: (
            {"go": 0, "native": 1, "s3": 2}[
                containers[container_id]["projection"]["service"]
            ],
            container_id,
        ),
    )
    network_order = sorted(networks)
    volume_order = sorted(volumes)
    remaining_containers = set(container_order)
    remaining_networks = set(network_order)
    remaining_volumes = set(volume_order)
    remaining_labeled_volumes = {
        name for name in volume_order
        if volumes[name]["projection"]["labels"].get(
            "com.docker.compose.project"
        ) == PROJECT
    }
    result: dict[str, Any] = {
        "strategy": "captured-resource-identities-v1",
        "plan": {
            "container_ids": container_order,
            "network_ids": network_order,
            "volume_names": volume_order,
        },
        "guards": [], "containers": {}, "networks": {}, "volumes": {},
        "pass": False,
    }

    def journal(phase_name: str, payload: dict[str, Any]) -> None:
        if checkpoint is not None:
            checkpoint(phase_name, payload)

    for container_id in container_order:
        guard = guard_project_inventory(
            execute, project_root, container_ids=remaining_containers,
            network_ids=remaining_networks,
            labeled_volume_names=remaining_labeled_volumes,
            label=f"pre-stop guard {container_id}",
        )
        result["guards"].append(guard)
        captured = containers[container_id]["projection"]
        inspect_row = execute(
            ["docker", "container", "inspect", container_id],
            DOCKER_READ_TIMEOUT_SECONDS,
        )
        current = container_projection(
            one_json_object(inspect_row, "pre-stop container inspect"),
            project_root,
        )
        require(current == captured,
                f"captured container changed before stop: {container_id}")
        journal("intent", {
            "resource": "container", "operation": "stop",
            "id": container_id,
            "argv": ["docker", "container", "stop", "--time=20", container_id],
        })
        stop_row = execute(
            ["docker", "container", "stop", "--time=20", container_id],
            DOCKER_STOP_TIMEOUT_SECONDS,
        )
        exact_command_stdout(stop_row, container_id, "captured container stop")
        journal("outcome", {
            "resource": "container", "operation": "stop",
            "id": container_id, "command": stop_row,
        })
        stopped_row = execute(
            ["docker", "container", "inspect", container_id],
            DOCKER_READ_TIMEOUT_SECONDS,
        )
        stopped = container_projection(
            one_json_object(stopped_row, "stopped container inspect"),
            project_root, require_running=False,
        )
        stopped_state = stopped["state"]
        require(
            container_static_identity(stopped) == container_static_identity(captured)
            and stopped_state.get("Running") is False
            and stopped_state.get("Paused") is False
            and stopped_state.get("Restarting") is False
            and stopped_state.get("OOMKilled") is False
            and stopped_state.get("Dead") is False
            and stopped["restart_count"] == captured["restart_count"],
            f"captured container post-stop identity/state differs: {container_id}",
        )
        journal("intent", {
            "resource": "container", "operation": "remove",
            "id": container_id,
            "argv": ["docker", "container", "rm", container_id],
        })
        remove_row = execute(
            ["docker", "container", "rm", container_id],
            DOCKER_MUTATION_TIMEOUT_SECONDS,
        )
        exact_command_stdout(remove_row, container_id, "captured container remove")
        name = captured["name"]
        id_absence = exact_absence(
            execute(
                ["docker", "container", "inspect", container_id],
                DOCKER_READ_TIMEOUT_SECONDS,
            ),
            "container", container_id, "removed captured container ID",
        )
        name_absence = exact_absence(
            execute(
                ["docker", "container", "inspect", name],
                DOCKER_READ_TIMEOUT_SECONDS,
            ),
            "container", name, "removed captured container name",
        )
        journal("outcome", {
            "resource": "container", "operation": "remove",
            "id": container_id, "name": name, "command": remove_row,
            "id_absence": id_absence, "name_absence": name_absence,
        })
        result["containers"][container_id] = {
            "pre_stop_inspect": inspect_row, "stop": stop_row,
            "stopped_inspect": stopped_row, "stopped_projection": stopped,
            "remove": remove_row, "id_absence": id_absence,
            "name_absence": name_absence,
        }
        remaining_containers.remove(container_id)

    for network_id in network_order:
        guard = guard_project_inventory(
            execute, project_root, container_ids=set(),
            network_ids=remaining_networks,
            labeled_volume_names=remaining_labeled_volumes,
            label=f"pre-network-remove guard {network_id}",
        )
        result["guards"].append(guard)
        captured = networks[network_id]["projection"]
        inspect_row = execute(
            ["docker", "network", "inspect", network_id],
            DOCKER_READ_TIMEOUT_SECONDS,
        )
        current = network_projection(
            one_json_object(inspect_row, "pre-remove network inspect"),
        )
        require(
            current["id"] == captured["id"]
            and current["name"] == captured["name"]
            and current["labels"] == captured["labels"]
            and current["members"] == {},
            f"captured network identity or membership drifted: {network_id}",
        )
        journal("intent", {
            "resource": "network", "operation": "remove", "id": network_id,
            "name": captured["name"],
            "argv": ["docker", "network", "rm", network_id],
        })
        remove_row = execute(
            ["docker", "network", "rm", network_id],
            DOCKER_MUTATION_TIMEOUT_SECONDS,
        )
        exact_command_stdout(remove_row, network_id, "captured network remove")
        name = captured["name"]
        network_result = {
            "pre_remove_inspect": inspect_row, "remove": remove_row,
            "id_absence": exact_absence(
                execute(
                    ["docker", "network", "inspect", network_id],
                    DOCKER_READ_TIMEOUT_SECONDS,
                ),
                "network", network_id, "removed captured network ID",
            ),
            "name_absence": exact_absence(
                execute(
                    ["docker", "network", "inspect", name],
                    DOCKER_READ_TIMEOUT_SECONDS,
                ),
                "network", name, "removed captured network name",
            ),
        }
        result["networks"][network_id] = network_result
        journal("outcome", {
            "resource": "network", "operation": "remove", "id": network_id,
            "name": name, **network_result,
        })
        remaining_networks.remove(network_id)

    for name in volume_order:
        guard = guard_project_inventory(
            execute, project_root, container_ids=set(), network_ids=set(),
            labeled_volume_names=remaining_labeled_volumes,
            label=f"pre-volume-remove guard {name}",
        )
        result["guards"].append(guard)
        captured = volumes[name]["projection"]
        inspect_row = execute(
            ["docker", "volume", "inspect", name],
            DOCKER_READ_TIMEOUT_SECONDS,
        )
        current = volume_projection(
            one_json_object(inspect_row, "pre-remove volume inspect"),
            captured["anonymous_attached"],
        )
        require(current == captured, f"captured volume identity drifted: {name}")
        users_row = execute([
            "docker", "container", "ls", "--all", "--no-trunc", "--quiet",
            "--filter", f"volume={name}",
        ], DOCKER_READ_TIMEOUT_SECONDS)
        require(inventory_lines(users_row, "pre-remove volume users", OBJECT_ID) == [],
                f"captured volume gained a user: {name}")
        journal("intent", {
            "resource": "volume", "operation": "remove", "name": name,
            "argv": ["docker", "volume", "rm", name],
        })
        remove_row = execute(
            ["docker", "volume", "rm", name],
            DOCKER_MUTATION_TIMEOUT_SECONDS,
        )
        exact_command_stdout(remove_row, name, "captured volume remove")
        volume_result = {
            "pre_remove_inspect": inspect_row, "users": users_row,
            "remove": remove_row,
            "absence": exact_absence(
                execute(
                    ["docker", "volume", "inspect", name],
                    DOCKER_READ_TIMEOUT_SECONDS,
                ),
                "volume", name, "removed captured volume",
            ),
        }
        result["volumes"][name] = volume_result
        journal("outcome", {
            "resource": "volume", "operation": "remove", "name": name,
            **volume_result,
        })
        remaining_volumes.remove(name)
        remaining_labeled_volumes.discard(name)

    final = guard_project_inventory(
        execute, project_root, container_ids=set(), network_ids=set(),
        labeled_volume_names=set(), label="final exact cleanup guard",
    )
    result["final_inventory"] = final
    result["pass"] = True
    journal("complete", {"final_inventory": final, "pass": True})
    return result


def verify_removed(
    execute: Callable[[list[str], float], dict[str, Any]],
    project_root: Path, owned: dict[str, Any],
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "containers": {}, "networks": {}, "volumes": {},
        "final_inventory": None, "errors": [], "pass": False,
    }

    def probe(kind: str, reference: str, label: str) -> dict[str, Any]:
        argv = ["docker", kind, "inspect", reference]
        try:
            row = execute(argv, DOCKER_READ_TIMEOUT_SECONDS)
            return exact_absence(row, kind, reference, label)
        except BaseException as error:
            message = f"{label}: {error}"
            result["errors"].append(message)
            return {
                "reference": reference, "kind": kind, "pass": False,
                "error": str(error) or repr(error),
            }

    for container_id, item in owned["containers"].items():
        name = item["projection"]["name"]
        result["containers"][container_id] = {
            "id": probe(
                "container", container_id, "removed project container ID",
            ),
            "name": probe(
                "container", name, "removed project container name",
            ),
        }
    for network_id, item in owned["networks"].items():
        name = item["projection"]["name"]
        result["networks"][network_id] = {
            "id": probe("network", network_id, "removed project network ID"),
            "name": probe("network", name, "removed project network name"),
        }
    for name in owned["volumes"]:
        result["volumes"][name] = probe("volume", name, "removed project volume")
    try:
        final_inventory = project_inventory(execute, project_root)
        result["final_inventory"] = final_inventory
        for field, message in (
            ("container_ids", "Compose project container residue remains"),
            ("network_ids", "Compose project network residue remains"),
            ("labeled_volume_names", "Compose project labeled volume residue remains"),
            ("compose_ps", "Compose project is not empty"),
        ):
            if final_inventory[field] != []:
                result["errors"].append(message)
    except BaseException as error:
        result["errors"].append(
            f"final Compose project inventory: {str(error) or repr(error)}"
        )
    result["pass"] = result["errors"] == []
    return result


def write_checksums(
    destination: Path, *, parent_descriptor: int | None = None,
    parent_identity: tuple[int, int] | None = None,
    evidence_descriptor: int | None = None,
) -> dict[str, str]:
    if parent_descriptor is not None:
        require(evidence_descriptor is not None,
                "cleanup evidence descriptor is unavailable")
        files = collect_bound_output_files(
            parent_descriptor, evidence_descriptor,
        )
        require("SHA256SUMS" not in files,
                "cleanup SHA256SUMS appeared before publication")
        rows = {
            name: sha256_bytes(record["data"])
            for name, record in sorted(files.items())
        }
        checksum_raw = "".join(
            f"{digest}  {name}\n" for name, digest in rows.items()
        ).encode()
        atomic_file(
            destination / "SHA256SUMS", checksum_raw,
            parent_descriptor=parent_descriptor,
            parent_identity=parent_identity,
        )
        observed = collect_bound_output_files(
            parent_descriptor, evidence_descriptor,
        )
        require(set(observed) == set(rows) | {"SHA256SUMS"}
                and observed["SHA256SUMS"]["data"] == checksum_raw,
                "cleanup sidecar checksum inventory changed during publication")
        for name, digest in rows.items():
            require(sha256_bytes(observed[name]["data"]) == digest,
                    f"cleanup sidecar checksum verification failed: {name}")
        return rows
    rows: dict[str, str] = {}
    for path in sorted(destination.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            name = path.relative_to(destination).as_posix()
            rows[name] = sha256_bytes(path.read_bytes())
    checksum_raw = "".join(
        f"{digest}  {name}\n" for name, digest in rows.items()
    ).encode()
    atomic_file(
        destination / "SHA256SUMS", checksum_raw,
        parent_descriptor=parent_descriptor, parent_identity=parent_identity,
    )
    for name, digest in rows.items():
        require(sha256_bytes((destination / name).read_bytes()) == digest,
                f"cleanup sidecar checksum verification failed: {name}")
    return rows


def read_regular_at(
    parent_descriptor: int, name: str, label: str,
) -> dict[str, Any]:
    descriptor: int | None = None
    try:
        descriptor = os.open(
            name,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=parent_descriptor,
        )
        before = os.fstat(descriptor)
        named_before = os.stat(
            name, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        require(stat.S_ISREG(before.st_mode)
                and before.st_uid == os.geteuid()
                and before.st_nlink == 1
                and (before.st_dev, before.st_ino)
                == (named_before.st_dev, named_before.st_ino),
                f"{label} identity is unsafe")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
        after = os.fstat(descriptor)
        named_after = os.stat(
            name, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        require((after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                == (before.st_dev, before.st_ino, before.st_size,
                    before.st_mtime_ns)
                and (named_after.st_dev, named_after.st_ino)
                == (before.st_dev, before.st_ino)
                and len(data) == before.st_size,
                f"{label} changed while read")
        return {
            "data": data, "mode": stat.S_IMODE(before.st_mode),
            "identity": (before.st_dev, before.st_ino),
        }
    finally:
        if descriptor is not None:
            os.close(descriptor)


def collect_bound_output_files(
    staging_descriptor: int, evidence_descriptor: int,
) -> dict[str, dict[str, Any]]:
    """Read the sidecar tree only through held directory descriptors."""
    files: dict[str, dict[str, Any]] = {}
    root_names = os.listdir(staging_descriptor)
    require(len(root_names) == len(set(root_names)),
            "cleanup staging directory contains duplicate names")
    evidence_metadata = os.fstat(evidence_descriptor)
    for name in root_names:
        require(type(name) is str and name not in ("", ".", "..")
                and "/" not in name and "\x00" not in name,
                "cleanup staging entry name is unsafe")
        metadata = os.stat(
            name, dir_fd=staging_descriptor, follow_symlinks=False,
        )
        if name == "evidence":
            require(stat.S_ISDIR(metadata.st_mode)
                    and (metadata.st_dev, metadata.st_ino)
                    == (evidence_metadata.st_dev, evidence_metadata.st_ino),
                    "cleanup evidence directory binding differs")
            continue
        require(stat.S_ISREG(metadata.st_mode),
                f"cleanup staging contains a non-file entry: {name}")
        files[name] = read_regular_at(
            staging_descriptor, name, f"cleanup staged file {name}",
        )
    require("evidence" in root_names,
            "cleanup staging evidence directory is missing")
    evidence_names = os.listdir(evidence_descriptor)
    require(len(evidence_names) == len(set(evidence_names)),
            "cleanup evidence directory contains duplicate names")
    for name in evidence_names:
        require(type(name) is str and RESOURCE_NAME.fullmatch(name),
                f"unsafe cleanup evidence name: {name}")
        metadata = os.stat(
            name, dir_fd=evidence_descriptor, follow_symlinks=False,
        )
        require(stat.S_ISREG(metadata.st_mode),
                f"cleanup evidence contains a non-file entry: {name}")
        files[f"evidence/{name}"] = read_regular_at(
            evidence_descriptor, name, f"cleanup staged evidence {name}",
        )
    return files


def make_bound_tree_read_only(
    staging_descriptor: int, evidence_descriptor: int,
) -> None:
    files = collect_bound_output_files(staging_descriptor, evidence_descriptor)
    for relative in sorted(files):
        parent = evidence_descriptor if relative.startswith("evidence/") \
            else staging_descriptor
        name = relative.split("/", 1)[-1]
        descriptor = os.open(
            name,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=parent,
        )
        try:
            os.fchmod(descriptor, 0o444)
        finally:
            os.close(descriptor)
    os.fchmod(evidence_descriptor, 0o555)
    os.fchmod(staging_descriptor, 0o555)


def fsync_bound_tree(
    staging_descriptor: int, evidence_descriptor: int,
) -> None:
    files = collect_bound_output_files(staging_descriptor, evidence_descriptor)
    for relative in sorted(files):
        parent = evidence_descriptor if relative.startswith("evidence/") \
            else staging_descriptor
        name = relative.split("/", 1)[-1]
        descriptor = os.open(
            name,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=parent,
        )
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    os.fsync(evidence_descriptor)
    os.fsync(staging_descriptor)


def make_read_only(destination: Path) -> None:
    for path in sorted(destination.rglob("*"), reverse=True):
        if path.is_file():
            path.chmod(0o444)
        elif path.is_dir():
            path.chmod(0o555)
    destination.chmod(0o555)


def fsync_tree(destination: Path) -> None:
    for path in sorted(destination.rglob("*")):
        if path.is_file():
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    directories = sorted(
        (path for path in destination.rglob("*") if path.is_dir()),
        key=lambda path: len(path.parts), reverse=True,
    ) + [destination]
    for path in directories:
        descriptor = os.open(path, os.O_RDONLY | directory_flag)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def fsync_directory(path: Path) -> None:
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def acquire_lifecycle_lock(
    project_root: Path, *, run_id: str, mode: str,
) -> dict[str, Any]:
    project_root = project_root.resolve(strict=True)
    reports = project_root / "reports"
    path = project_root / LIFECYCLE_LOCK_RELATIVE
    require(LIFECYCLE_LOCK_RELATIVE.parent == Path("reports"),
            "release lifecycle lock path contract differs")
    flags = (
        os.O_RDWR | os.O_CREAT
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    project_descriptor: int | None = None
    reports_descriptor: int | None = None
    descriptor: int | None = None
    project_locked = False
    lock_locked = False
    try:
        project_descriptor = os.open(
            project_root,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        project_metadata = os.fstat(project_descriptor)
        named_project = os.stat(project_root, follow_symlinks=False)
        require(stat.S_ISDIR(project_metadata.st_mode)
                and (project_metadata.st_dev, project_metadata.st_ino)
                == (named_project.st_dev, named_project.st_ino),
                "release lifecycle project root identity is unsafe")
        try:
            fcntl.flock(project_descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            project_locked = True
        except BlockingIOError as error:
            raise CleanupError(
                "release lifecycle lock is held by another gate or cleanup process"
            ) from error
        try:
            os.mkdir("reports", mode=0o755, dir_fd=project_descriptor)
        except FileExistsError:
            pass
        reports_descriptor = os.open(
            "reports",
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=project_descriptor,
        )
        reports_metadata = os.fstat(reports_descriptor)
        named_reports = os.stat(
            "reports", dir_fd=project_descriptor, follow_symlinks=False,
        )
        require(stat.S_ISDIR(reports_metadata.st_mode)
                and reports_metadata.st_uid == os.geteuid()
                and reports_metadata.st_mode & 0o022 == 0
                and (reports_metadata.st_dev, reports_metadata.st_ino)
                == (named_reports.st_dev, named_reports.st_ino),
                "release lifecycle lock directory is unsafe")
        descriptor = os.open(
            LIFECYCLE_LOCK_RELATIVE.name, flags, 0o600,
            dir_fd=reports_descriptor,
        )
        metadata = os.fstat(descriptor)
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
                and metadata.st_uid == os.geteuid(),
                "release lifecycle lock is not a private regular file")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            lock_locked = True
        except BlockingIOError as error:
            raise CleanupError(
                "release lifecycle lock is held by another gate or cleanup process"
            ) from error
        project_after = os.stat(project_root, follow_symlinks=False)
        reports_after = os.stat(
            "reports", dir_fd=project_descriptor, follow_symlinks=False,
        )
        lock_after = os.stat(
            LIFECYCLE_LOCK_RELATIVE.name,
            dir_fd=reports_descriptor, follow_symlinks=False,
        )
        require((project_after.st_dev, project_after.st_ino)
                == (project_metadata.st_dev, project_metadata.st_ino)
                and (reports_after.st_dev, reports_after.st_ino)
                == (reports_metadata.st_dev, reports_metadata.st_ino)
                and reports_after.st_uid == os.geteuid()
                and reports_after.st_mode & 0o022 == 0
                and (lock_after.st_dev, lock_after.st_ino)
                == (metadata.st_dev, metadata.st_ino),
                "release lifecycle lock path changed during acquisition")
        record = canonical({
            "schema": "go-edge-release-lifecycle-lock-v1",
            "mode": mode, "run_id": run_id, "pid": os.getpid(),
            "acquired_at": utc(),
        }) + b"\n"
        os.ftruncate(descriptor, 0)
        os.lseek(descriptor, 0, os.SEEK_SET)
        written = 0
        while written < len(record):
            count = os.write(descriptor, record[written:])
            require(count > 0, "short write to release lifecycle lock")
            written += count
        os.fchmod(descriptor, 0o600)
        os.fsync(descriptor)
        os.fsync(reports_descriptor)
        return {
            "path": path, "descriptor": descriptor,
            "reports_descriptor": reports_descriptor,
            "project_descriptor": project_descriptor,
            "project_identity": (
                project_metadata.st_dev, project_metadata.st_ino,
            ),
            "reports_identity": (
                reports_metadata.st_dev, reports_metadata.st_ino,
            ),
            "record": strict_json(record, "release lifecycle lock record"),
        }
    except BaseException:
        if descriptor is not None:
            if lock_locked:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)
        if reports_descriptor is not None:
            os.close(reports_descriptor)
        if project_descriptor is not None:
            if project_locked:
                fcntl.flock(project_descriptor, fcntl.LOCK_UN)
            os.close(project_descriptor)
        raise


def release_lifecycle_lock(lock: dict[str, Any]) -> None:
    failure: BaseException | None = None
    descriptor = lock.get("descriptor")
    reports_descriptor = lock.get("reports_descriptor")
    project_descriptor = lock.get("project_descriptor")
    try:
        if (descriptor is not None and reports_descriptor is not None
                and project_descriptor is not None):
            try:
                named_reports = os.stat(
                    "reports", dir_fd=project_descriptor,
                    follow_symlinks=False,
                )
                named_lock = os.stat(
                    LIFECYCLE_LOCK_RELATIVE.name,
                    dir_fd=reports_descriptor, follow_symlinks=False,
                )
                require((named_reports.st_dev, named_reports.st_ino)
                        == lock["reports_identity"]
                        and named_reports.st_uid == os.geteuid()
                        and named_reports.st_mode & 0o022 == 0
                        and (named_lock.st_dev, named_lock.st_ino)
                        == (os.fstat(descriptor).st_dev,
                            os.fstat(descriptor).st_ino),
                        "release lifecycle lock path changed while held")
                os.fsync(reports_descriptor)
            except BaseException as error:
                failure = error
        if descriptor is not None:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        if descriptor is not None:
            os.close(descriptor)
            lock["descriptor"] = None
        if reports_descriptor is not None:
            os.close(reports_descriptor)
            lock["reports_descriptor"] = None
        if project_descriptor is not None:
            try:
                fcntl.flock(project_descriptor, fcntl.LOCK_UN)
            finally:
                os.close(project_descriptor)
                lock["project_descriptor"] = None
    if failure is not None:
        raise failure


def reserve_output(output: Path) -> dict[str, Any]:
    output = output.absolute()
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent = output.parent
    require(parent.resolve(strict=True) == parent,
            "cleanup output parent is unsafe")
    lock_path = parent / f".{output.name}.lock"
    staging = parent / f".{output.name}.in-progress"
    lock_name = lock_path.name
    staging_name = staging.name
    flags = (
        os.O_RDWR | os.O_CREAT | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    parent_descriptor: int | None = None
    lock_descriptor: int | None = None
    staging_descriptor: int | None = None
    try:
        parent_descriptor = os.open(
            parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        parent_metadata = os.fstat(parent_descriptor)
        named_parent = os.stat(parent, follow_symlinks=False)
        parent_identity = (parent_metadata.st_dev, parent_metadata.st_ino)
        parent_mode = stat.S_IMODE(parent_metadata.st_mode)
        require(stat.S_ISDIR(parent_metadata.st_mode)
                and parent_metadata.st_uid == os.geteuid()
                and parent_metadata.st_mode & 0o022 == 0
                and parent_identity
                == (named_parent.st_dev, named_parent.st_ino),
                "cleanup output parent ownership or mode is unsafe")
        try:
            os.stat(output.name, dir_fd=parent_descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise CleanupError(f"cleanup output already exists: {output}")
        lock_descriptor = os.open(
            lock_name, flags, 0o400, dir_fd=parent_descriptor,
        )
    except FileExistsError as error:
        if parent_descriptor is not None:
            os.close(parent_descriptor)
        raise CleanupError(
            "cleanup transaction lock exists; recovery review is required"
        ) from error
    except BaseException:
        if lock_descriptor is not None:
            os.close(lock_descriptor)
        if parent_descriptor is not None:
            os.close(parent_descriptor)
        raise
    try:
        require(parent_descriptor is not None,
                "cleanup output parent was not acquired")
        require(lock_descriptor is not None, "cleanup transaction lock was not acquired")
        fcntl.flock(lock_descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        lock_metadata = os.fstat(lock_descriptor)
        named_lock = os.stat(
            lock_name, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        require(stat.S_ISREG(lock_metadata.st_mode)
                and lock_metadata.st_uid == os.geteuid()
                and lock_metadata.st_nlink == 1
                and (lock_metadata.st_dev, lock_metadata.st_ino)
                == (named_lock.st_dev, named_lock.st_ino),
                "cleanup transaction lock identity is unsafe")
        try:
            os.mkdir(staging_name, mode=0o700, dir_fd=parent_descriptor)
        except FileExistsError as error:
            raise CleanupError(
                f"cleanup transaction exists; recovery review is required: {staging}"
            ) from error
        staging_descriptor = os.open(
            staging_name,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=parent_descriptor,
        )
        staging_metadata = os.fstat(staging_descriptor)
        named_staging = os.stat(
            staging_name, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        require(stat.S_ISDIR(staging_metadata.st_mode)
                and staging_metadata.st_uid == os.geteuid()
                and (staging_metadata.st_dev, staging_metadata.st_ino)
                == (named_staging.st_dev, named_staging.st_ino),
                "cleanup staging directory identity is unsafe")
        lock_record = canonical({
            "schema": "go-edge-release-cleanup-lock-v1",
            "run_id": output.name, "pid": os.getpid(), "created_at": utc(),
            "staging": str(staging), "output": str(output),
        }) + b"\n"
        written = 0
        while written < len(lock_record):
            count = os.write(lock_descriptor, lock_record[written:])
            require(count > 0, "short write to cleanup transaction lock")
            written += count
        os.fchmod(lock_descriptor, 0o400)
        os.fsync(lock_descriptor)
        current_parent = os.stat(parent, follow_symlinks=False)
        require((current_parent.st_dev, current_parent.st_ino) == parent_identity
                and current_parent.st_uid == os.geteuid()
                and stat.S_IMODE(current_parent.st_mode) == parent_mode,
                "cleanup output parent changed during reservation")
        os.fsync(parent_descriptor)
        return {
            "parent": parent, "lock_path": lock_path,
            "parent_descriptor": parent_descriptor,
            "parent_identity": parent_identity,
            "parent_mode": parent_mode,
            "parent_uid": parent_metadata.st_uid,
            "output_name": output.name,
            "lock_name": lock_name,
            "lock_identity": (
                lock_metadata.st_dev, lock_metadata.st_ino,
            ),
            "lock_descriptor": lock_descriptor, "staging": staging,
            "staging_name": staging_name,
            "staging_descriptor": staging_descriptor,
            "staging_identity": (
                staging_metadata.st_dev, staging_metadata.st_ino,
            ),
            "transaction_descriptor": None,
            "transaction_identity": None,
            "published": False,
        }
    except BaseException:
        if staging_descriptor is not None:
            os.close(staging_descriptor)
        if lock_descriptor is not None:
            os.close(lock_descriptor)
        if parent_descriptor is not None:
            os.close(parent_descriptor)
        # The lock or staging basename may have been replaced by another
        # same-UID process.  Preserve every named residue for recovery review;
        # never delete a pathname whose inode is no longer held and proven.
        raise


def validate_transaction_parent(transaction: dict[str, Any]) -> os.stat_result:
    descriptor = transaction.get("parent_descriptor")
    require(type(descriptor) is int and descriptor >= 0,
            "cleanup output parent descriptor is unavailable")
    metadata = os.fstat(descriptor)
    named = os.stat(transaction["parent"], follow_symlinks=False)
    require(stat.S_ISDIR(metadata.st_mode)
            and metadata.st_uid == transaction.get("parent_uid") == os.geteuid()
            and stat.S_IMODE(metadata.st_mode) == transaction.get("parent_mode")
            and metadata.st_mode & 0o022 == 0
            and (metadata.st_dev, metadata.st_ino)
            == (named.st_dev, named.st_ino)
            == transaction.get("parent_identity"),
            "cleanup output parent changed while reserved")
    return metadata


def atomic_file(
    path: Path, data: bytes, mode: int = 0o600, *,
    parent_descriptor: int | None = None,
    parent_identity: tuple[int, int] | None = None,
) -> None:
    temporary_name = f".{path.name}.{os.getpid()}.{os.urandom(8).hex()}.tmp"
    descriptor: int | None = None
    bound_parent: int | None = None
    try:
        bound_parent = (
            os.dup(parent_descriptor) if parent_descriptor is not None
            else os.open(
                path.parent,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            )
        )
        parent_metadata = os.fstat(bound_parent)
        expected_parent = parent_identity or (
            parent_metadata.st_dev, parent_metadata.st_ino,
        )
        named_parent = os.stat(path.parent, follow_symlinks=False)
        require(stat.S_ISDIR(parent_metadata.st_mode)
                and parent_metadata.st_uid == os.geteuid()
                and (parent_metadata.st_dev, parent_metadata.st_ino)
                == (named_parent.st_dev, named_parent.st_ino)
                == expected_parent,
                f"staged file parent identity differs: {path.parent}")
        descriptor = os.open(
            temporary_name,
            os.O_RDWR | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            mode, dir_fd=bound_parent,
        )
        written = 0
        while written < len(data):
            count = os.write(descriptor, data[written:])
            require(count > 0, f"short write while publishing {path.name}")
            written += count
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
        before_publish = os.fstat(descriptor)
        observed = os.pread(descriptor, len(data) + 1, 0)
        require(stat.S_ISREG(before_publish.st_mode)
                and before_publish.st_uid == os.geteuid()
                and before_publish.st_nlink == 1
                and before_publish.st_size == len(data)
                and observed == data,
                f"staged file identity differs before publishing {path.name}")
        rename_noreplace_at(
            bound_parent, temporary_name, bound_parent, path.name,
            destination_label=str(path),
        )
        os.fsync(bound_parent)
        published = os.stat(
            path.name, dir_fd=bound_parent, follow_symlinks=False,
        )
        after_publish = os.fstat(descriptor)
        require((published.st_dev, published.st_ino)
                == (after_publish.st_dev, after_publish.st_ino)
                == (before_publish.st_dev, before_publish.st_ino)
                and after_publish.st_nlink == 1
                and after_publish.st_size == len(data),
                f"published staged file identity differs: {path.name}")
        final_parent = os.stat(path.parent, follow_symlinks=False)
        require((final_parent.st_dev, final_parent.st_ino) == expected_parent,
                f"staged file parent changed during publish: {path.parent}")
    finally:
        if descriptor is not None:
            os.close(descriptor)
        # Before os.replace the uniquely named residue is useful failure
        # evidence.  After os.replace the basename is absent.  Never unlink by
        # pathname here because a same-UID process could have replaced it.
        if bound_parent is not None:
            os.close(bound_parent)


def write_transaction(transaction: dict[str, Any], value: dict[str, Any]) -> None:
    raw = json.dumps(
        value, indent=2, sort_keys=True, allow_nan=False,
    ).encode() + b"\n"
    staging = transaction["staging"]
    staging_descriptor = transaction.get("staging_descriptor")
    require(type(staging_descriptor) is int and staging_descriptor >= 0,
            "cleanup staging descriptor is unavailable")
    staging_metadata = os.fstat(staging_descriptor)
    validate_transaction_parent(transaction)
    require((staging_metadata.st_dev, staging_metadata.st_ino)
            == transaction["staging_identity"],
            "cleanup staging descriptor identity changed")
    path_metadata = os.stat(
        transaction["staging_name"],
        dir_fd=transaction["parent_descriptor"], follow_symlinks=False,
    )
    require((path_metadata.st_dev, path_metadata.st_ino)
            == transaction["staging_identity"],
            "cleanup staging pathname identity changed")
    descriptor = transaction.get("transaction_descriptor")
    if descriptor is None:
        descriptor = os.open(
            "transaction.json",
            os.O_RDWR | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            0o600, dir_fd=staging_descriptor,
        )
        created = os.fstat(descriptor)
        require(stat.S_ISREG(created.st_mode)
                and created.st_uid == os.geteuid() and created.st_nlink == 1,
                "cleanup transaction journal identity is unsafe")
        transaction["transaction_descriptor"] = descriptor
        transaction["transaction_identity"] = (created.st_dev, created.st_ino)
    require(type(descriptor) is int and descriptor >= 0,
            "cleanup transaction journal descriptor is invalid")
    before = os.fstat(descriptor)
    named_before = os.stat(
        "transaction.json", dir_fd=staging_descriptor, follow_symlinks=False,
    )
    require((before.st_dev, before.st_ino)
            == (named_before.st_dev, named_before.st_ino)
            == transaction["transaction_identity"]
            and stat.S_ISREG(before.st_mode)
            and before.st_uid == os.geteuid() and before.st_nlink == 1,
            "cleanup transaction journal pathname changed")
    os.ftruncate(descriptor, 0)
    os.lseek(descriptor, 0, os.SEEK_SET)
    written = 0
    while written < len(raw):
        count = os.write(descriptor, raw[written:])
        require(count > 0, "short write to cleanup transaction journal")
        written += count
    os.fchmod(descriptor, 0o600)
    os.fsync(descriptor)
    observed = os.pread(descriptor, len(raw) + 1, 0)
    after = os.fstat(descriptor)
    named_after = os.stat(
        "transaction.json", dir_fd=staging_descriptor, follow_symlinks=False,
    )
    require(observed == raw
            and (after.st_dev, after.st_ino)
            == (named_after.st_dev, named_after.st_ino)
            == transaction["transaction_identity"]
            and after.st_nlink == 1 and after.st_size == len(raw),
            "cleanup transaction journal changed while written")


def rename_noreplace_at(
    source_dir_fd: int, source: str, destination_dir_fd: int,
    destination: str, *, destination_label: str,
) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    function = getattr(libc, "renameat2", None)
    require(function is not None, "atomic no-clobber directory publish is unsupported")
    function.argtypes = [
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
        ctypes.c_uint,
    ]
    function.restype = ctypes.c_int
    result = function(
        source_dir_fd, os.fsencode(source),
        destination_dir_fd, os.fsencode(destination),
        RENAME_NOREPLACE,
    )
    if result != 0:
        number = ctypes.get_errno()
        if number == errno.EEXIST:
            raise CleanupError(
                f"cleanup output appeared during publish: {destination_label}"
            )
        raise CleanupError(
            f"atomic no-clobber cleanup publish failed: {os.strerror(number)}"
        )


def rename_noreplace(source: Path, destination: Path) -> None:
    rename_noreplace_at(
        AT_FDCWD, os.fspath(source), AT_FDCWD, os.fspath(destination),
        destination_label=str(destination),
    )


COMMAND_RECORD_FIELDS = {
    "argv", "started_at", "started_at_ns", "finished_at", "finished_at_ns",
    "duration_ns", "exit_code", "timed_out", "stdout", "stderr",
    "combined_nul_sha256", "environment_overrides", "environment_removed",
    "sidecar_deadline",
}
COMMAND_DEADLINE_FIELDS = {
    "requested_timeout_seconds", "effective_timeout_seconds",
    "remaining_before_seconds", "remaining_after_seconds",
    "absolute_budget_seconds",
}


def _strict_number(value: Any, label: str, *, positive: bool = False) -> float:
    require(type(value) in (int, float) and not isinstance(value, bool)
            and math.isfinite(value), f"{label} is not a finite number")
    if positive:
        require(value > 0, f"{label} is not positive")
    return float(value)


def _persisted_stream_bytes(value: Any, label: str) -> bytes:
    require(type(value) is dict, f"{label} is not an object")
    encoding = value.get("encoding")
    if encoding == "utf-8":
        require(set(value) == {"encoding", "text", "bytes", "sha256"}
                and type(value.get("text")) is str,
                f"{label} UTF-8 fields differ")
        raw = value["text"].encode("utf-8")
    elif encoding == "base64":
        require(set(value) == {"encoding", "data", "bytes", "sha256"}
                and type(value.get("data")) is str,
                f"{label} base64 fields differ")
        try:
            raw = base64.b64decode(value["data"], validate=True)
        except (ValueError, binascii.Error) as error:
            raise CleanupError(f"{label} base64 bytes are invalid") from error
    else:
        raise CleanupError(f"{label} encoding differs")
    require(type(value.get("bytes")) is int
            and not isinstance(value["bytes"], bool)
            and value["bytes"] == len(raw)
            and type(value.get("sha256")) is str
            and value["sha256"] == sha256_bytes(raw),
            f"{label} byte count or SHA-256 differs")
    return raw


def validate_persisted_command(
    value: Any, label: str, *, budget_seconds: float,
    environment_policy: dict[str, Any],
    expected_argv: list[str] | None = None,
) -> dict[str, Any]:
    require(type(value) is dict and set(value) == COMMAND_RECORD_FIELDS,
            f"{label} command fields differ")
    argv = value.get("argv")
    require(type(argv) is list and bool(argv)
            and all(type(part) is str and part for part in argv),
            f"{label} argv is invalid")
    require(argv[0] in {DOCKER_CLI, DOCKER_COMPOSE_PLUGIN, AWS_CLI},
            f"{label} executable is outside the fixed command policy")
    if expected_argv is not None:
        if expected_argv and expected_argv[0] == "docker":
            expected_argv = fixed_docker_argv(expected_argv)
        require(argv == expected_argv, f"{label} argv differs")
    started = parse_rfc3339(value.get("started_at"), f"{label} started_at")
    finished = parse_rfc3339(value.get("finished_at"), f"{label} finished_at")
    require(started <= finished, f"{label} command timeline differs")
    for field in ("started_at_ns", "finished_at_ns", "duration_ns"):
        require(type(value.get(field)) is int and not isinstance(value[field], bool)
                and value[field] >= 0, f"{label} {field} is invalid")
    require(value["started_at_ns"] <= value["finished_at_ns"],
            f"{label} nanosecond timeline differs")
    require(type(value.get("exit_code")) is int
            and not isinstance(value["exit_code"], bool),
            f"{label} exit code is not an integer")
    require(type(value.get("timed_out")) is bool and value["timed_out"] is False,
            f"{label} timed_out differs")
    stdout = _persisted_stream_bytes(value.get("stdout"), f"{label} stdout")
    stderr = _persisted_stream_bytes(value.get("stderr"), f"{label} stderr")
    require(value.get("combined_nul_sha256")
            == sha256_bytes(stdout + b"\0" + stderr),
            f"{label} combined stream SHA-256 differs")
    overrides = value.get("environment_overrides")
    removed = value.get("environment_removed")
    require(type(overrides) is dict
            and all(type(key) is str and type(item) is str
                    for key, item in overrides.items()),
            f"{label} environment overrides differ")
    require(type(removed) is list and removed == sorted(set(removed))
            and all(type(name) is str and name for name in removed),
            f"{label} removed environment inventory differs")
    policy = validate_environment_policy(environment_policy)
    environment_class = command_environment_class(argv)
    require(overrides == policy["classes"][environment_class]
            and removed == policy["removed_by_class"][environment_class]
            and set(overrides).isdisjoint(removed),
            f"{label} fixed child environment proof differs")
    deadline = value.get("sidecar_deadline")
    require(type(deadline) is dict and set(deadline) == COMMAND_DEADLINE_FIELDS,
            f"{label} command deadline fields differ")
    requested = _strict_number(
        deadline.get("requested_timeout_seconds"),
        f"{label} requested timeout", positive=True,
    )
    effective = _strict_number(
        deadline.get("effective_timeout_seconds"),
        f"{label} effective timeout", positive=True,
    )
    before = _strict_number(
        deadline.get("remaining_before_seconds"),
        f"{label} remaining budget before command", positive=True,
    )
    after = _strict_number(
        deadline.get("remaining_after_seconds"),
        f"{label} remaining budget after command", positive=True,
    )
    absolute = _strict_number(
        deadline.get("absolute_budget_seconds"),
        f"{label} absolute budget", positive=True,
    )
    require(effective <= requested and after <= before
            and absolute == float(budget_seconds),
            f"{label} command deadline semantics differ")
    return value


def validate_persisted_docker_runtime(
    value: Any, *, budget_seconds: float,
) -> dict[str, Any]:
    require(type(value) is dict and set(value) == {
        "host", "cli", "compose_plugin", "config_directory", "socket",
        "environment_policy", "daemon_initial", "daemon_final",
    }, "persisted Docker runtime fields differ")
    current = validate_docker_runtime(LIVE_DOCKER_HOST)
    for field in ("host", "cli", "compose_plugin", "config_directory", "socket"):
        require(canonical(value.get(field)) == canonical(current[field]),
                f"persisted Docker runtime {field} differs from the live runtime")
    policy = validate_environment_policy(value.get("environment_policy"))
    captures: dict[str, dict[str, Any]] = {}
    expected_commands = {
        "docker_version": [
            "docker", "version", "--format", DOCKER_VERSION_FORMAT,
        ],
        "docker_info": ["docker", "info", "--format", DOCKER_INFO_FORMAT],
        "compose_version": [DOCKER_COMPOSE_PLUGIN, "version", "--short"],
    }
    for phase in ("daemon_initial", "daemon_final"):
        capture = value.get(phase)
        require(type(capture) is dict and set(capture) == {"identity", "commands"}
                and type(capture.get("commands")) is dict
                and set(capture["commands"]) == set(expected_commands),
                f"persisted Docker {phase} capture fields differ")
        for name, argv in expected_commands.items():
            validate_persisted_command(
                capture["commands"][name], f"persisted Docker {phase} {name}",
                budget_seconds=budget_seconds, environment_policy=policy,
                expected_argv=argv,
            )
        reconstructed = parse_docker_daemon_identity(
            capture["commands"]["docker_version"],
            capture["commands"]["docker_info"],
            capture["commands"]["compose_version"],
            label=f"persisted {phase}",
        )
        require(canonical(reconstructed) == canonical(capture),
                f"persisted Docker {phase} identity differs")
        captures[phase] = capture
    require(canonical(captures["daemon_initial"]["identity"])
            == canonical(captures["daemon_final"]["identity"]),
            "Docker daemon or Compose plugin identity drifted during cleanup")
    return value


def validate_persisted_external_trust(
    proof: Any, receipt: dict[str, Any], *, receipt_sha256: str,
    intent_sha256: str, bucket_create_sha256: str,
    environment_policy: dict[str, Any], budget_seconds: float,
) -> dict[str, Any]:
    require(type(proof) is dict and set(proof) == {
        "receipt_sha256", "storage_uri", "bucket", "key", "version_id",
        "aws_identity", "bundle", "retention_mode", "retention_until",
        "publish_intent_sha256", "bucket_create_intent_sha256",
        "bucket_create_intent", "bindings", "metadata", "runtime",
        "commands", "verified_at",
    }, "persisted external trust proof fields differ")
    parse_rfc3339(proof.get("verified_at"), "persisted trust verified_at")
    require(proof.get("receipt_sha256") == receipt_sha256
            and proof.get("publish_intent_sha256") == intent_sha256
            and proof.get("bucket_create_intent_sha256") == bucket_create_sha256
            and proof.get("storage_uri") == receipt["storage_uri"]
            and proof.get("bucket") == receipt["bucket"]
            and proof.get("key") == receipt["key"]
            and proof.get("version_id") == receipt["version_id"]
            and proof.get("retention_mode") == "COMPLIANCE"
            and proof.get("retention_until") == receipt["retention_until"]
            and proof.get("metadata") == receipt["metadata"],
            "persisted external trust receipt identity differs")
    identity = proof.get("aws_identity")
    require(type(identity) is dict and set(identity) == {
        "account_id", "publisher_principal_arn", "verifier_principal_arn",
    } and identity.get("account_id") == receipt["account_id"]
            and identity.get("publisher_principal_arn") == receipt["principal_arn"],
            "persisted external trust AWS identity differs")
    bundle = proof.get("bundle")
    require(type(bundle) is dict and bundle.get("sha256") == receipt["object_sha256"]
            and bundle.get("size_bytes") == receipt["object_size_bytes"]
            and bundle.get("sha256sums_sha256") == receipt["sha256sums_sha256"]
            and bundle.get("offline_smoke_sha256")
            == receipt["offline_smoke_sha256"],
            "persisted external trust bundle identity differs")
    bindings = proof.get("bindings")
    require(bindings == {
        "run_id": receipt["run_id"],
        "release_pair_sha256": receipt["release_pair_sha256"],
        "sha256sums_sha256": receipt["sha256sums_sha256"],
        "archive_manifest_sha256": receipt["archive_manifest_sha256"],
        "candidate_image_id": receipt["candidate_image_id"],
        "offline_smoke_sha256": receipt["offline_smoke_sha256"],
        "buildx_inspect_sha256": receipt["buildx_inspect_sha256"],
    }, "persisted external trust release bindings differ")
    runtime = proof.get("runtime")
    current_runtime = validate_aws_runtime()
    require(canonical(runtime) == canonical(current_runtime)
            and runtime["aws_cli"]["sha256"] == receipt["aws_cli_sha256"]
            and runtime["ca_bundle"]["sha256"] == receipt["aws_ca_sha256"],
            "persisted external trust AWS runtime differs")
    commands = proof.get("commands")
    require(type(commands) is dict and set(commands) == {
        "sts_get_caller_identity", "s3_head_bucket",
        "s3_get_bucket_location", "s3_get_bucket_versioning",
        "s3_get_object_lock_configuration", "s3_head_object",
        "s3_get_object_retention",
    }, "persisted external trust command inventory differs")
    base = [
        AWS_CLI, "--no-cli-pager", f"--region={receipt['aws_region']}",
        "--output=json", f"--profile={receipt['aws_profile']}",
    ]
    bucket_args = [
        f"--bucket={receipt['bucket']}",
        f"--expected-bucket-owner={receipt['account_id']}",
    ]
    object_args = [
        f"--bucket={receipt['bucket']}", f"--key={receipt['key']}",
        f"--version-id={receipt['version_id']}",
        f"--expected-bucket-owner={receipt['account_id']}",
    ]
    expected = {
        "sts_get_caller_identity": base + ["sts", "get-caller-identity"],
        "s3_head_bucket": base + ["s3api", "head-bucket", *bucket_args],
        "s3_get_bucket_location": base + [
            "s3api", "get-bucket-location", *bucket_args,
        ],
        "s3_get_bucket_versioning": base + [
            "s3api", "get-bucket-versioning", *bucket_args,
        ],
        "s3_get_object_lock_configuration": base + [
            "s3api", "get-object-lock-configuration", *bucket_args,
        ],
        "s3_head_object": base + [
            "s3api", "head-object", *object_args, "--checksum-mode=ENABLED",
        ],
        "s3_get_object_retention": base + [
            "s3api", "get-object-retention", *object_args,
        ],
    }
    parsed: dict[str, Any] = {}
    for name, argv in expected.items():
        row = validate_persisted_command(
            commands[name], f"persisted external trust {name}",
            budget_seconds=budget_seconds,
            environment_policy=environment_policy, expected_argv=argv,
        )
        parsed[name] = strict_json(
            successful(row, f"persisted external trust {name}").encode(),
            f"persisted external trust {name}",
        )
        require(type(parsed[name]) is dict,
                f"persisted external trust {name} output differs")
    sts = parsed["sts_get_caller_identity"]
    require(sts.get("Account") == receipt["account_id"]
            and sts.get("Arn") == identity["verifier_principal_arn"],
            "persisted external trust caller output differs")
    location = parsed["s3_get_bucket_location"].get("LocationConstraint")
    actual_region = "us-east-1" if location is None else (
        "eu-west-1" if location == "EU" else location
    )
    require(actual_region == receipt["aws_region"]
            and parsed["s3_get_bucket_versioning"].get("Status") == "Enabled"
            and parsed["s3_get_object_lock_configuration"].get(
                "ObjectLockConfiguration", {}
            ).get("ObjectLockEnabled") == "Enabled",
            "persisted external trust bucket controls differ")
    head = parsed["s3_head_object"]
    expected_checksum = base64.b64encode(
        bytes.fromhex(receipt["object_sha256"]),
    ).decode("ascii")
    require(head.get("VersionId") == receipt["version_id"]
            and type(head.get("ContentLength")) is int
            and not isinstance(head.get("ContentLength"), bool)
            and head.get("ContentLength") == receipt["object_size_bytes"]
            and head.get("ChecksumSHA256") == expected_checksum
            and head.get("ChecksumType") == "FULL_OBJECT"
            and head.get("Metadata") == receipt["metadata"]
            and head.get("ObjectLockMode") == "COMPLIANCE"
            and parse_rfc3339(
                head.get("ObjectLockRetainUntilDate"),
                "persisted external trust HEAD retention",
            ) == parse_rfc3339(
                receipt["retention_until"], "primary receipt retention",
            ) and head.get("DeleteMarker") in (None, False)
            and type(head.get("DeleteMarker")) in (type(None), bool)
            and head.get("MissingMeta") in (None, 0)
            and type(head.get("MissingMeta")) in (type(None), int),
            "persisted external trust object HEAD differs")
    retention = parsed["s3_get_object_retention"].get("Retention")
    require(type(retention) is dict and retention.get("Mode") == "COMPLIANCE"
            and parse_rfc3339(
                retention.get("RetainUntilDate"),
                "persisted external trust live retention",
            ) == parse_rfc3339(
                receipt["retention_until"], "primary receipt retention",
            ), "persisted external trust object retention differs")
    return proof


def _validate_persisted_inventory(
    value: Any, label: str, *, project_root: Path, budget_seconds: float,
    environment_policy: dict[str, Any],
    expected_containers: set[str] | None = None,
    expected_networks: set[str] | None = None,
    expected_volumes: set[str] | None = None,
) -> dict[str, Any]:
    require(type(value) is dict and set(value) == {
        "container_ids", "network_ids", "labeled_volume_names",
        "compose_ps", "commands",
    }, f"{label} inventory fields differ")
    container_ids = value["container_ids"]
    network_ids = value["network_ids"]
    volume_names = value["labeled_volume_names"]
    require(type(container_ids) is list and container_ids == sorted(set(container_ids))
            and all(type(item) is str and OBJECT_ID.fullmatch(item)
                    for item in container_ids),
            f"{label} container inventory differs")
    require(type(network_ids) is list and network_ids == sorted(set(network_ids))
            and all(type(item) is str and OBJECT_ID.fullmatch(item)
                    for item in network_ids),
            f"{label} network inventory differs")
    require(type(volume_names) is list and volume_names == sorted(set(volume_names))
            and all(type(item) is str and RESOURCE_NAME.fullmatch(item)
                    for item in volume_names),
            f"{label} volume inventory differs")
    if expected_containers is not None:
        require(set(container_ids) == expected_containers,
                f"{label} container set differs")
    if expected_networks is not None:
        require(set(network_ids) == expected_networks,
                f"{label} network set differs")
    if expected_volumes is not None:
        require(set(volume_names) == expected_volumes,
                f"{label} volume set differs")
    commands = value.get("commands")
    require(type(commands) is dict
            and set(commands) == {"containers", "networks", "volumes", "compose_ps"},
            f"{label} inventory command set differs")
    expected_commands = {
        "containers": [
            "docker", "container", "ls", "--all", "--no-trunc", "--quiet",
            "--filter", f"label=com.docker.compose.project={PROJECT}",
        ],
        "networks": [
            "docker", "network", "ls", "--no-trunc", "--quiet", "--filter",
            f"label=com.docker.compose.project={PROJECT}",
        ],
        "volumes": [
            "docker", "volume", "ls", "--quiet", "--filter",
            f"label=com.docker.compose.project={PROJECT}",
        ],
        "compose_ps": compose_ps_command(project_root),
    }
    for name, argv in expected_commands.items():
        validate_persisted_command(
            commands[name], f"{label} {name}", budget_seconds=budget_seconds,
            environment_policy=environment_policy,
            expected_argv=argv,
        )
    require(inventory_lines(
        commands["containers"], f"{label} containers", OBJECT_ID,
    ) == container_ids, f"{label} container command output differs")
    require(inventory_lines(
        commands["networks"], f"{label} networks", OBJECT_ID,
    ) == network_ids, f"{label} network command output differs")
    require(inventory_lines(
        commands["volumes"], f"{label} volumes", RESOURCE_NAME,
    ) == volume_names, f"{label} volume command output differs")
    compose_rows = parse_compose_ps(commands["compose_ps"], f"{label} Compose ps")
    require(canonical(compose_rows) == canonical(value.get("compose_ps")),
            f"{label} Compose ps command output differs")
    return value


def _validated_absence(
    value: Any, kind: str, reference: str, label: str, *, budget_seconds: float,
    environment_policy: dict[str, Any],
) -> dict[str, Any]:
    require(type(value) is dict
            and set(value) == {"reference", "kind", "command", "pass"}
            and value.get("reference") == reference
            and value.get("kind") == kind and value.get("pass") is True,
            f"{label} typed absence fields differ")
    validate_persisted_command(
        value["command"], label, budget_seconds=budget_seconds,
        environment_policy=environment_policy,
        expected_argv=["docker", kind, "inspect", reference],
    )
    reconstructed = exact_absence(value["command"], kind, reference, label)
    require(canonical(reconstructed) == canonical(value),
            f"{label} typed absence proof differs")
    return value


def _validate_persisted_ownership(
    value: Any, label: str, *, project_root: Path, budget_seconds: float,
    release: dict[str, Any], environment_policy: dict[str, Any],
) -> dict[str, Any]:
    require(type(value) is dict and set(value) == {
        "initial_inventory", "confirmed_inventory", "containers", "networks",
        "volumes", "support",
    }, f"{label} ownership fields differ")
    containers = value.get("containers")
    networks = value.get("networks")
    volumes = value.get("volumes")
    require(type(containers) is dict and len(containers) == len(SERVICES)
            and all(type(key) is str and OBJECT_ID.fullmatch(key)
                    for key in containers),
            f"{label} container ownership differs")
    require(type(networks) is dict and len(networks) == 1
            and all(type(key) is str and OBJECT_ID.fullmatch(key) for key in networks),
            f"{label} network ownership differs")
    require(type(volumes) is dict and all(
        type(key) is str and RESOURCE_NAME.fullmatch(key) for key in volumes
    ), f"{label} volume ownership differs")
    initial = _validate_persisted_inventory(
        value["initial_inventory"], f"{label} initial", project_root=project_root,
        budget_seconds=budget_seconds, environment_policy=environment_policy,
        expected_containers=set(containers),
        expected_networks=set(networks),
    )
    confirmed = _validate_persisted_inventory(
        value["confirmed_inventory"], f"{label} confirmed", project_root=project_root,
        budget_seconds=budget_seconds, environment_policy=environment_policy,
        expected_containers=set(containers),
        expected_networks=set(networks),
        expected_volumes=set(initial["labeled_volume_names"]),
    )
    require(initial["container_ids"] == confirmed["container_ids"]
            and initial["network_ids"] == confirmed["network_ids"]
            and initial["labeled_volume_names"] == confirmed["labeled_volume_names"],
            f"{label} inventory drifted")
    attached: set[str] = set()
    services: set[str] = set()
    for container_id, record in containers.items():
        require(type(record) is dict
                and set(record) == {"command", "projection", "inspect_sha256"},
                f"{label} container record fields differ: {container_id}")
        validate_persisted_command(
            record["command"], f"{label} container inspect {container_id}",
            budget_seconds=budget_seconds,
            environment_policy=environment_policy,
            expected_argv=["docker", "container", "inspect", container_id],
        )
        raw = one_json_object(record["command"], f"{label} container inspect")
        projection = container_projection(raw, project_root)
        require(projection["id"] == container_id
                and canonical(projection) == canonical(record["projection"])
                and record.get("inspect_sha256") == sha256_bytes(canonical(raw)),
                f"{label} container projection differs: {container_id}")
        services.add(projection["service"])
        attached.update(projection["volume_names"])
    require(services == SERVICES, f"{label} service inventory differs")
    validate_compose_ps(initial["compose_ps"], containers)
    validate_compose_ps(confirmed["compose_ps"], containers)
    for network_id, record in networks.items():
        require(type(record) is dict
                and set(record) == {"command", "projection", "inspect_sha256"},
                f"{label} network record fields differ: {network_id}")
        validate_persisted_command(
            record["command"], f"{label} network inspect {network_id}",
            budget_seconds=budget_seconds,
            environment_policy=environment_policy,
            expected_argv=["docker", "network", "inspect", network_id],
        )
        raw = one_json_object(record["command"], f"{label} network inspect")
        projection = network_projection(raw)
        require(projection["id"] == network_id
                and canonical(projection) == canonical(record["projection"])
                and record.get("inspect_sha256") == sha256_bytes(canonical(raw)),
                f"{label} network projection differs: {network_id}")
    expected_volume_names = set(initial["labeled_volume_names"]) | attached
    require(set(volumes) == expected_volume_names,
            f"{label} attached volume inventory differs")
    for name, record in volumes.items():
        require(type(record) is dict and set(record) == {
            "command", "users_command", "users", "projection", "inspect_sha256",
        }, f"{label} volume record fields differ: {name}")
        validate_persisted_command(
            record["command"], f"{label} volume inspect {name}",
            budget_seconds=budget_seconds,
            environment_policy=environment_policy,
            expected_argv=["docker", "volume", "inspect", name],
        )
        raw = one_json_object(record["command"], f"{label} volume inspect")
        projection = volume_projection(raw, name in attached)
        validate_persisted_command(
            record["users_command"], f"{label} volume users {name}",
            budget_seconds=budget_seconds,
            environment_policy=environment_policy,
            expected_argv=[
                "docker", "container", "ls", "--all", "--no-trunc", "--quiet",
                "--filter", f"volume={name}",
            ],
        )
        users = inventory_lines(
            record["users_command"], f"{label} volume users", OBJECT_ID,
        )
        require(users == record["users"] and bool(users)
                and set(users) <= set(containers)
                and canonical(projection) == canonical(record["projection"])
                and record.get("inspect_sha256") == sha256_bytes(canonical(raw)),
                f"{label} volume ownership differs: {name}")
    support = validate_support_binding(release, containers, networks)
    require(canonical(value.get("support")) == canonical(support),
            f"{label} support binding differs")
    return value


def _validate_persisted_cleanup(
    report: dict[str, Any], transaction: dict[str, Any], *, project_root: Path,
    budget_seconds: float, environment_policy: dict[str, Any],
) -> None:
    ownership = report.get("ownership")
    require(type(ownership) is dict and set(ownership) == {"initial", "pre_mutation"},
            "persisted cleanup ownership phases differ")
    initial = _validate_persisted_ownership(
        ownership["initial"], "persisted initial ownership",
        project_root=project_root, budget_seconds=budget_seconds,
        release=report["release"], environment_policy=environment_policy,
    )
    before = _validate_persisted_ownership(
        ownership["pre_mutation"], "persisted pre-mutation ownership",
        project_root=project_root, budget_seconds=budget_seconds,
        release=report["release"], environment_policy=environment_policy,
    )
    require(canonical(ownership_signature(initial))
            == canonical(ownership_signature(before)),
            "persisted ownership snapshots differ")
    cleanup = report.get("cleanup")
    require(type(cleanup) is dict and set(cleanup) == {
        "authorized", "authorization_journal", "operations", "post_cleanup",
        "remaining_budget_admission",
    } and cleanup.get("authorized") is True
            and cleanup.get("authorization_journal") == "transaction.json",
            "persisted cleanup authorization differs")
    admission = cleanup.get("remaining_budget_admission")
    require(type(admission) is dict and set(admission) == {
        "required_worst_case_seconds", "remaining_seconds", "admitted",
        "container_count", "network_count", "volume_count",
    } and admission.get("admitted") is True,
            "persisted cleanup budget admission differs")
    for field, expected in (
        ("container_count", len(before["containers"])),
        ("network_count", len(before["networks"])),
        ("volume_count", len(before["volumes"])),
    ):
        require(type(admission.get(field)) is int
                and not isinstance(admission[field], bool)
                and admission[field] == expected,
                f"persisted cleanup budget {field} differs")
    required_worst = _strict_number(
        admission.get("required_worst_case_seconds"),
        "persisted cleanup worst-case budget", positive=True,
    )
    remaining = _strict_number(
        admission.get("remaining_seconds"),
        "persisted cleanup remaining budget", positive=True,
    )
    require(remaining >= required_worst,
            "persisted cleanup budget was not sufficient")

    operations = cleanup.get("operations")
    require(type(operations) is dict and set(operations) == {
        "strategy", "plan", "guards", "containers", "networks", "volumes",
        "final_inventory", "pass",
    } and operations.get("strategy") == "captured-resource-identities-v1"
            and operations.get("pass") is True,
            "persisted exact cleanup result differs")
    plan = operations.get("plan")
    require(type(plan) is dict
            and set(plan) == {"container_ids", "network_ids", "volume_names"},
            "persisted exact cleanup plan fields differ")
    container_order = sorted(
        before["containers"],
        key=lambda item: ({"go": 0, "native": 1, "s3": 2}[
            before["containers"][item]["projection"]["service"]
        ], item),
    )
    network_order = sorted(before["networks"])
    volume_order = sorted(before["volumes"])
    require(plan == {
        "container_ids": container_order, "network_ids": network_order,
        "volume_names": volume_order,
    }, "persisted exact cleanup plan differs from captured ownership")
    require(type(operations.get("guards")) is list
            and len(operations["guards"])
            == len(container_order) + len(network_order) + len(volume_order),
            "persisted exact cleanup guard count differs")
    guard_index = 0
    remaining_containers = set(container_order)
    remaining_networks = set(network_order)
    remaining_labeled_volumes = {
        name for name in volume_order
        if before["volumes"][name]["projection"]["labels"].get(
            "com.docker.compose.project"
        ) == PROJECT
    }
    expected_events: list[dict[str, Any]] = []
    require(type(operations.get("containers")) is dict
            and set(operations["containers"]) == set(container_order),
            "persisted cleaned container inventory differs")
    for container_id in container_order:
        _validate_persisted_inventory(
            operations["guards"][guard_index],
            f"persisted pre-stop guard {container_id}", project_root=project_root,
            budget_seconds=budget_seconds, environment_policy=environment_policy,
            expected_containers=remaining_containers,
            expected_networks=remaining_networks,
            expected_volumes=remaining_labeled_volumes,
        )
        guard_index += 1
        record = operations["containers"][container_id]
        require(type(record) is dict and set(record) == {
            "pre_stop_inspect", "stop", "stopped_inspect", "stopped_projection",
            "remove", "id_absence", "name_absence",
        }, f"persisted container cleanup fields differ: {container_id}")
        validate_persisted_command(
            record["pre_stop_inspect"], f"persisted pre-stop inspect {container_id}",
            budget_seconds=budget_seconds,
            environment_policy=environment_policy,
            expected_argv=["docker", "container", "inspect", container_id],
        )
        pre = container_projection(
            one_json_object(record["pre_stop_inspect"], "persisted pre-stop inspect"),
            project_root,
        )
        require(canonical(pre) == canonical(
            before["containers"][container_id]["projection"]
        ), f"persisted pre-stop identity differs: {container_id}")
        stop_argv = ["docker", "container", "stop", "--time=20", container_id]
        validate_persisted_command(
            record["stop"], f"persisted container stop {container_id}",
            budget_seconds=budget_seconds, environment_policy=environment_policy,
            expected_argv=stop_argv,
        )
        exact_command_stdout(record["stop"], container_id, "persisted container stop")
        validate_persisted_command(
            record["stopped_inspect"], f"persisted stopped inspect {container_id}",
            budget_seconds=budget_seconds,
            environment_policy=environment_policy,
            expected_argv=["docker", "container", "inspect", container_id],
        )
        stopped = container_projection(
            one_json_object(record["stopped_inspect"], "persisted stopped inspect"),
            project_root, require_running=False,
        )
        require(canonical(stopped) == canonical(record["stopped_projection"])
                and container_static_identity(stopped) == container_static_identity(pre)
                and stopped["state"].get("Running") is False
                and stopped["state"].get("Paused") is False
                and stopped["state"].get("Restarting") is False
                and stopped["state"].get("OOMKilled") is False
                and stopped["state"].get("Dead") is False
                and stopped["restart_count"] == pre["restart_count"],
                f"persisted stopped container differs: {container_id}")
        remove_argv = ["docker", "container", "rm", container_id]
        validate_persisted_command(
            record["remove"], f"persisted container remove {container_id}",
            budget_seconds=budget_seconds, environment_policy=environment_policy,
            expected_argv=remove_argv,
        )
        exact_command_stdout(record["remove"], container_id, "persisted container remove")
        name = pre["name"]
        _validated_absence(
            record["id_absence"], "container", container_id,
            f"persisted container ID absence {container_id}",
            budget_seconds=budget_seconds, environment_policy=environment_policy,
        )
        _validated_absence(
            record["name_absence"], "container", name,
            f"persisted container name absence {name}",
            budget_seconds=budget_seconds, environment_policy=environment_policy,
        )
        expected_events.extend([
            {"phase": "intent", "payload": {
                "resource": "container", "operation": "stop",
                "id": container_id, "argv": stop_argv,
            }},
            {"phase": "outcome", "payload": {
                "resource": "container", "operation": "stop",
                "id": container_id, "command": record["stop"],
            }},
            {"phase": "intent", "payload": {
                "resource": "container", "operation": "remove",
                "id": container_id, "argv": remove_argv,
            }},
            {"phase": "outcome", "payload": {
                "resource": "container", "operation": "remove",
                "id": container_id, "name": name, "command": record["remove"],
                "id_absence": record["id_absence"],
                "name_absence": record["name_absence"],
            }},
        ])
        remaining_containers.remove(container_id)

    require(type(operations.get("networks")) is dict
            and set(operations["networks"]) == set(network_order),
            "persisted cleaned network inventory differs")
    for network_id in network_order:
        _validate_persisted_inventory(
            operations["guards"][guard_index],
            f"persisted pre-network guard {network_id}", project_root=project_root,
            budget_seconds=budget_seconds, environment_policy=environment_policy,
            expected_containers=set(),
            expected_networks=remaining_networks,
            expected_volumes=remaining_labeled_volumes,
        )
        guard_index += 1
        record = operations["networks"][network_id]
        require(type(record) is dict and set(record) == {
            "pre_remove_inspect", "remove", "id_absence", "name_absence",
        }, f"persisted network cleanup fields differ: {network_id}")
        validate_persisted_command(
            record["pre_remove_inspect"], f"persisted network inspect {network_id}",
            budget_seconds=budget_seconds,
            environment_policy=environment_policy,
            expected_argv=["docker", "network", "inspect", network_id],
        )
        current = network_projection(one_json_object(
            record["pre_remove_inspect"], "persisted network inspect",
        ))
        captured = before["networks"][network_id]["projection"]
        require(current["id"] == captured["id"]
                and current["name"] == captured["name"]
                and current["labels"] == captured["labels"]
                and current["members"] == {},
                f"persisted pre-remove network differs: {network_id}")
        remove_argv = ["docker", "network", "rm", network_id]
        validate_persisted_command(
            record["remove"], f"persisted network remove {network_id}",
            budget_seconds=budget_seconds, environment_policy=environment_policy,
            expected_argv=remove_argv,
        )
        exact_command_stdout(record["remove"], network_id, "persisted network remove")
        name = captured["name"]
        _validated_absence(
            record["id_absence"], "network", network_id,
            f"persisted network ID absence {network_id}", budget_seconds=budget_seconds,
            environment_policy=environment_policy,
        )
        _validated_absence(
            record["name_absence"], "network", name,
            f"persisted network name absence {name}", budget_seconds=budget_seconds,
            environment_policy=environment_policy,
        )
        expected_events.extend([
            {"phase": "intent", "payload": {
                "resource": "network", "operation": "remove", "id": network_id,
                "name": name, "argv": remove_argv,
            }},
            {"phase": "outcome", "payload": {
                "resource": "network", "operation": "remove", "id": network_id,
                "name": name, **record,
            }},
        ])
        remaining_networks.remove(network_id)

    require(type(operations.get("volumes")) is dict
            and set(operations["volumes"]) == set(volume_order),
            "persisted cleaned volume inventory differs")
    for name in volume_order:
        _validate_persisted_inventory(
            operations["guards"][guard_index],
            f"persisted pre-volume guard {name}", project_root=project_root,
            budget_seconds=budget_seconds, environment_policy=environment_policy,
            expected_containers=set(),
            expected_networks=set(), expected_volumes=remaining_labeled_volumes,
        )
        guard_index += 1
        record = operations["volumes"][name]
        require(type(record) is dict and set(record) == {
            "pre_remove_inspect", "users", "remove", "absence",
        }, f"persisted volume cleanup fields differ: {name}")
        validate_persisted_command(
            record["pre_remove_inspect"], f"persisted volume inspect {name}",
            budget_seconds=budget_seconds,
            environment_policy=environment_policy,
            expected_argv=["docker", "volume", "inspect", name],
        )
        current = volume_projection(
            one_json_object(record["pre_remove_inspect"], "persisted volume inspect"),
            before["volumes"][name]["projection"]["anonymous_attached"],
        )
        require(canonical(current) == canonical(before["volumes"][name]["projection"]),
                f"persisted pre-remove volume differs: {name}")
        validate_persisted_command(
            record["users"], f"persisted volume users {name}",
            budget_seconds=budget_seconds,
            environment_policy=environment_policy,
            expected_argv=[
                "docker", "container", "ls", "--all", "--no-trunc", "--quiet",
                "--filter", f"volume={name}",
            ],
        )
        require(inventory_lines(
            record["users"], f"persisted volume users {name}", OBJECT_ID,
        ) == [], f"persisted volume gained a user: {name}")
        remove_argv = ["docker", "volume", "rm", name]
        validate_persisted_command(
            record["remove"], f"persisted volume remove {name}",
            budget_seconds=budget_seconds, environment_policy=environment_policy,
            expected_argv=remove_argv,
        )
        exact_command_stdout(record["remove"], name, "persisted volume remove")
        _validated_absence(
            record["absence"], "volume", name, f"persisted volume absence {name}",
            budget_seconds=budget_seconds, environment_policy=environment_policy,
        )
        expected_events.extend([
            {"phase": "intent", "payload": {
                "resource": "volume", "operation": "remove", "name": name,
                "argv": remove_argv,
            }},
            {"phase": "outcome", "payload": {
                "resource": "volume", "operation": "remove", "name": name,
                **record,
            }},
        ])
        remaining_labeled_volumes.discard(name)
    final_inventory = _validate_persisted_inventory(
        operations["final_inventory"], "persisted final cleanup inventory",
        project_root=project_root, budget_seconds=budget_seconds,
        environment_policy=environment_policy,
        expected_containers=set(), expected_networks=set(), expected_volumes=set(),
    )
    expected_events.append({
        "phase": "complete",
        "payload": {"final_inventory": final_inventory, "pass": True},
    })

    post = cleanup.get("post_cleanup")
    require(type(post) is dict and set(post) == {
        "containers", "networks", "volumes", "final_inventory", "errors", "pass",
    } and post.get("errors") == [] and post.get("pass") is True,
            "persisted post-cleanup result differs")
    require(type(post["containers"]) is dict
            and set(post["containers"]) == set(container_order),
            "persisted post-cleanup container inventory differs")
    for container_id in container_order:
        value = post["containers"][container_id]
        name = before["containers"][container_id]["projection"]["name"]
        require(type(value) is dict and set(value) == {"id", "name"},
                f"persisted post-cleanup container fields differ: {container_id}")
        _validated_absence(
            value["id"], "container", container_id,
            f"persisted final container ID absence {container_id}",
            budget_seconds=budget_seconds, environment_policy=environment_policy,
        )
        _validated_absence(
            value["name"], "container", name,
            f"persisted final container name absence {name}",
            budget_seconds=budget_seconds, environment_policy=environment_policy,
        )
    require(type(post["networks"]) is dict
            and set(post["networks"]) == set(network_order),
            "persisted post-cleanup network inventory differs")
    for network_id in network_order:
        value = post["networks"][network_id]
        name = before["networks"][network_id]["projection"]["name"]
        require(type(value) is dict and set(value) == {"id", "name"},
                f"persisted post-cleanup network fields differ: {network_id}")
        _validated_absence(
            value["id"], "network", network_id,
            f"persisted final network ID absence {network_id}",
            budget_seconds=budget_seconds, environment_policy=environment_policy,
        )
        _validated_absence(
            value["name"], "network", name,
            f"persisted final network name absence {name}",
            budget_seconds=budget_seconds, environment_policy=environment_policy,
        )
    require(type(post["volumes"]) is dict
            and set(post["volumes"]) == set(volume_order),
            "persisted post-cleanup volume inventory differs")
    for name in volume_order:
        _validated_absence(
            post["volumes"][name], "volume", name,
            f"persisted final volume absence {name}", budget_seconds=budget_seconds,
            environment_policy=environment_policy,
        )
    _validate_persisted_inventory(
        post["final_inventory"], "persisted post-cleanup final inventory",
        project_root=project_root, budget_seconds=budget_seconds,
        environment_policy=environment_policy,
        expected_containers=set(), expected_networks=set(), expected_volumes=set(),
    )

    expected_transaction_fields = {
        "schema", "phase", "authorized_at", "run_id", "release_pair_sha256",
        "sha256sums_sha256", "offline_smoke_sha256", "trust_receipt_sha256",
        "worm", "ownership", "ownership_signature_sha256", "deadline",
        "docker_runtime", "remaining_budget_admission", "intended_operations", "events",
        "updated_at", "authorized", "prospective_status", "checks", "signals",
        "errors", "cleanup_result",
    }
    require(type(transaction) is dict and set(transaction) == expected_transaction_fields,
            "persisted cleanup transaction fields differ")
    require(transaction.get("schema") == "go-edge-release-cleanup-transaction-v1"
            and transaction.get("phase") == "finalizing"
            and transaction.get("authorized") is True
            and transaction.get("prospective_status") == "passed"
            and transaction.get("signals") == [] and transaction.get("errors") == [],
            "persisted cleanup transaction outcome differs")
    parse_rfc3339(transaction.get("authorized_at"), "transaction authorized_at")
    parse_rfc3339(transaction.get("updated_at"), "transaction updated_at")
    release = report["release"]
    offline = report["offline_smoke_cleanup"]
    require(transaction.get("run_id") == release.get("run_id")
            and transaction.get("release_pair_sha256")
            == release.get("release_pair_sha256")
            and transaction.get("sha256sums_sha256")
            == release.get("sha256sums_sha256")
            and transaction.get("offline_smoke_sha256")
            == offline.get("report_sha256"),
            "persisted cleanup transaction release identity differs")
    trust_record = report["evidence"]["external-trust-receipt.json"]
    require(transaction.get("trust_receipt_sha256") == trust_record.get("sha256")
            and canonical(transaction.get("worm"))
            == canonical(report["external_trust"]["pre_mutation"])
            and canonical(transaction.get("ownership")) == canonical(before)
            and transaction.get("ownership_signature_sha256")
            == sha256_bytes(canonical(ownership_signature(before)))
            and canonical(transaction.get("deadline")) == canonical(report["deadline"])
            and canonical(transaction.get("docker_runtime"))
            == canonical(report["project"]["docker_runtime"])
            and canonical(transaction.get("remaining_budget_admission"))
            == canonical(admission)
            and canonical(transaction.get("cleanup_result")) == canonical(cleanup)
            and canonical(transaction.get("checks")) == canonical(report["checks"]),
            "persisted cleanup transaction binding differs")
    intended = transaction.get("intended_operations")
    require(intended == {
        "containers": [{
            "id": item,
            "stop_argv": ["docker", "container", "stop", "--time=20", item],
            "remove_argv": ["docker", "container", "rm", item],
        } for item in sorted(before["containers"])],
        "networks": [{
            "id": item, "remove_argv": ["docker", "network", "rm", item],
        } for item in sorted(before["networks"])],
        "volumes": [{
            "name": item, "remove_argv": ["docker", "volume", "rm", item],
        } for item in sorted(before["volumes"])],
    }, "persisted cleanup intended operations differ")
    events = transaction.get("events")
    require(type(events) is list and len(events) == len(expected_events),
            "persisted cleanup WAL event count differs")
    for index, (event, expected) in enumerate(zip(events, expected_events), 1):
        require(type(event) is dict
                and set(event) == {"sequence", "recorded_at", "phase", "payload"}
                and type(event.get("sequence")) is int
                and not isinstance(event["sequence"], bool)
                and event["sequence"] == index
                and event.get("phase") == expected["phase"]
                and canonical(event.get("payload")) == canonical(expected["payload"]),
                f"persisted cleanup WAL event differs: {index}")
        parse_rfc3339(event.get("recorded_at"), f"transaction event {index} time")


def validate_persisted_cleanup_output(
    destination: Path, *, require_read_only: bool = True,
) -> dict[str, Any]:
    """Independently validate a published, passed cleanup output tree."""
    destination = Path(destination)
    validate_output_tree(
        destination, None, modes=require_read_only, compare_report=False,
    )
    report_raw, _report_record = stable_read(
        destination / "cleanup-report.json", "persisted cleanup report",
    )
    transaction_raw, _transaction_record = stable_read(
        destination / "transaction.json", "persisted cleanup transaction",
    )
    report = strict_json(report_raw, "persisted cleanup report")
    transaction = strict_json(transaction_raw, "persisted cleanup transaction")
    require(type(report) is dict and set(report) == CLEANUP_REPORT_FIELDS,
            "persisted cleanup report fields differ")
    require(report.get("schema") == SCHEMA and report.get("status") == "passed"
            and report.get("pass") is True and report.get("signals") == []
            and report.get("errors") == [],
            "persisted cleanup report did not pass")
    started = parse_rfc3339(report.get("started_at"), "cleanup started_at")
    finished = parse_rfc3339(report.get("finished_at"), "cleanup finished_at")
    require(started <= finished, "persisted cleanup report timeline differs")
    for field in ("started_at_ns", "finished_at_ns"):
        require(type(report.get(field)) is int and not isinstance(report[field], bool)
                and report[field] >= 0, f"persisted cleanup {field} is invalid")
    require(report["started_at_ns"] <= report["finished_at_ns"],
            "persisted cleanup nanosecond timeline differs")
    checks = report.get("checks")
    require(type(checks) is dict and set(checks) == REQUIRED_CLEANUP_CHECKS
            and all(value is True for value in checks.values()),
            "persisted cleanup checks are incomplete")
    project = report.get("project")
    require(type(project) is dict and set(project) == {
        "name", "root", "compose_file", "cleanup_strategy",
        "broad_project_teardown", "docker_runtime",
    } and project.get("name") == PROJECT
            and project.get("cleanup_strategy") == "captured-resource-identities-v1"
            and project.get("broad_project_teardown") is False
            and type(project.get("root")) is str
            and Path(project["root"]).is_absolute()
            and project.get("compose_file") == str(Path(project["root"]) / "compose.yaml"),
            "persisted cleanup project identity differs")
    release = report.get("release")
    require(type(release) is dict
            and type(release.get("run_id")) is str and RUN_ID.fullmatch(release["run_id"])
            and destination.name == release["run_id"]
            and type(release.get("candidate_image_id")) is str
            and IMAGE_ID.fullmatch(release["candidate_image_id"])
            and type(release.get("release_pair_sha256")) is str
            and SHA256.fullmatch(release["release_pair_sha256"])
            and type(release.get("buildx_inspect_sha256")) is str
            and SHA256.fullmatch(release["buildx_inspect_sha256"]),
            "persisted cleanup release identity differs")
    deadline = report.get("deadline")
    require(type(deadline) is dict and set(deadline) == {
        "budget_seconds", "audit_retention_seconds",
        "command_termination_reserve_seconds", "output_publication_reserve_seconds",
        "monotonic_started_ns", "elapsed_seconds_before_publication",
        "remaining_seconds_before_publication",
    }, "persisted cleanup deadline fields differ")
    budget = _strict_number(
        deadline.get("budget_seconds"), "persisted cleanup budget", positive=True,
    )
    docker_runtime = validate_persisted_docker_runtime(
        project.get("docker_runtime"), budget_seconds=budget,
    )
    audit_seconds = _strict_number(
        deadline.get("audit_retention_seconds"),
        "persisted cleanup audit retention", positive=True,
    )
    require(audit_seconds % 86400 == 0,
            "persisted cleanup audit retention is not whole days")
    for field in (
        "command_termination_reserve_seconds", "output_publication_reserve_seconds",
        "elapsed_seconds_before_publication", "remaining_seconds_before_publication",
    ):
        _strict_number(deadline.get(field), f"persisted cleanup {field}",
                       positive=field != "elapsed_seconds_before_publication")
    require(type(deadline.get("monotonic_started_ns")) is int
            and not isinstance(deadline["monotonic_started_ns"], bool)
            and deadline["monotonic_started_ns"] > 0
            and deadline["elapsed_seconds_before_publication"]
            + deadline["remaining_seconds_before_publication"] <= budget + 0.01,
            "persisted cleanup deadline semantics differ")
    offline = report.get("offline_smoke_cleanup")
    require(type(offline) is dict and set(offline) == {
        "run_id", "candidate_image_id", "expected_docker_host", "report_sha256",
        "container_cleanup", "id_absence", "name_absence", "label_absence",
        "final_daemon_inventory", "fixture_removed", "checks",
    } and offline.get("run_id") == release["run_id"]
            and offline.get("candidate_image_id") == release["candidate_image_id"]
            and offline.get("fixture_removed") is True
            and type(offline.get("report_sha256")) is str
            and SHA256.fullmatch(offline["report_sha256"])
            and type(offline.get("checks")) is dict and bool(offline["checks"])
            and all(value is True for value in offline["checks"].values()),
            "persisted offline cleanup proof differs")
    for name in ("id_absence", "name_absence", "label_absence"):
        require(type(offline.get(name)) is dict
                and offline[name].get("pass") is True,
                f"persisted offline {name} proof differs")
    lifecycle = report.get("lifecycle_lock")
    require(type(lifecycle) is dict and set(lifecycle) == {"path", "record", "scope"}
            and lifecycle.get("scope")
            == "cooperating-production-gate-and-cleanup-processes"
            and type(lifecycle.get("record")) is dict
            and lifecycle["record"].get("schema")
            == "go-edge-release-lifecycle-lock-v1"
            and lifecycle["record"].get("mode") == "cleanup"
            and lifecycle["record"].get("run_id") == release["run_id"],
            "persisted lifecycle lock proof differs")
    evidence = report.get("evidence")
    require(type(evidence) is dict and set(evidence) == REQUIRED_CLEANUP_EVIDENCE,
            "persisted cleanup evidence inventory differs")
    for name, record in evidence.items():
        require(type(record) is dict
                and set(record) == {"path", "sha256", "size_bytes"}
                and record.get("path") == f"evidence/{name}"
                and type(record.get("sha256")) is str
                and SHA256.fullmatch(record["sha256"])
                and type(record.get("size_bytes")) is int
                and not isinstance(record["size_bytes"], bool)
                and record["size_bytes"] >= 0,
                f"persisted cleanup evidence record differs: {name}")
    evidence_hashes = {
        "primary-SHA256SUMS": release.get("sha256sums_sha256"),
        "archive-manifest.json": release.get("archive_manifest_sha256"),
        "live-soak-report.json": release.get("soak_sha256"),
        "offline-smoke-report.json": offline.get("report_sha256"),
        "production-release-run.json": release.get("run_manifest_sha256"),
        "production-release-check.json": release.get("check_manifest_sha256"),
        "buildx-inspect.json": release.get("buildx_inspect_sha256"),
    }
    for name, expected_hash in evidence_hashes.items():
        require(type(expected_hash) is str and SHA256.fullmatch(expected_hash)
                and evidence[name]["sha256"] == expected_hash,
                f"persisted cleanup evidence is not identity-bound: {name}")
    external = report.get("external_trust")
    require(type(external) is dict
            and set(external) == {"initial", "pre_mutation"},
            "persisted external trust phases differ")
    for phase in ("initial", "pre_mutation"):
        proof = external.get(phase)
        require(type(proof) is dict
                and proof.get("receipt_sha256")
                == evidence["external-trust-receipt.json"]["sha256"]
                and proof.get("publish_intent_sha256")
                == evidence["external-trust-receipt.json.intent.json"]["sha256"]
                and proof.get("bucket_create_intent_sha256")
                == evidence[
                    "external-trust-receipt.json.bucket-create.json"
                ]["sha256"],
                f"persisted external trust evidence binding differs: {phase}")

    def evidence_bytes(name: str) -> tuple[bytes, dict[str, Any]]:
        raw, record = stable_read(
            destination / "evidence" / name, f"persisted evidence {name}",
        )
        require(record["sha256"] == evidence[name]["sha256"]
                and len(raw) == evidence[name]["size_bytes"],
                f"persisted evidence bytes differ: {name}")
        return raw, record

    def evidence_json(name: str) -> Any:
        raw, _record = evidence_bytes(name)
        return strict_json(raw, f"persisted evidence {name}")

    archive = evidence_json("archive-manifest.json")
    require(type(archive) is dict and archive.get("schema") == ARCHIVE_SCHEMA
            and archive.get("run_id") == release["run_id"]
            and archive.get("candidate_image_id") == release["candidate_image_id"]
            and archive.get("source_snapshot_sha256")
            == release.get("source_snapshot_sha256")
            and archive.get("run_manifest_sha256")
            == release["run_manifest_sha256"]
            and archive.get("check_manifest_sha256")
            == release["check_manifest_sha256"],
            "persisted archive manifest identity differs")
    pair = archive.get("release_pair")
    require(type(pair) is dict and set(pair) == RELEASE_PAIR_FIELDS,
            "persisted archive release pair fields differ")
    pair_core = dict(pair)
    pair_hash = pair_core.pop("pair_sha256", None)
    require(pair_hash == release["release_pair_sha256"]
            and pair_hash == sha256_bytes(canonical(pair_core)),
            "persisted archive release pair differs")
    run = evidence_json("production-release-run.json")
    check = evidence_json("production-release-check.json")
    for label, manifest in (("run", run), ("check", check)):
        require(type(manifest) is dict and manifest.get("status") == "passed"
                and manifest.get("admission") == "approved"
                and manifest.get("errors") == []
                and manifest.get("run_id") == release["run_id"]
                and manifest.get("source_snapshot_sha256")
                == release.get("source_snapshot_sha256"),
                f"persisted production {label} manifest identity differs")
    require(check.get("run_manifest_sha256") == release["run_manifest_sha256"]
            and check.get("run_manifest_path") == pair["run_manifest_path"],
            "persisted production check/run binding differs")
    source_inventory = validate_source_inventory(
        run.get("source_inventory"), "persisted production source inventory",
    )
    source = run.get("source_sha256")
    require(type(source) is dict
            and source == source_content_hashes(source_inventory)
            and source_snapshot_digest(source_inventory)
            == release["source_snapshot_sha256"],
            "persisted production source snapshot differs")
    require(check.get("source_inventory") == source_inventory
            and check.get("source_sha256") == source
            and check.get("source_snapshot_sha256")
            == release["source_snapshot_sha256"],
            "persisted production run/check source inventory differs")
    closure_inventory = release.get("closure_source_inventory")
    closure_hashes = release.get("closure_source_sha256")
    require(type(closure_inventory) is dict
            and set(closure_inventory) == set(CLOSURE_SOURCE_RELATIVES)
            and type(closure_hashes) is dict
            and set(closure_hashes) == set(CLOSURE_SOURCE_RELATIVES),
            "persisted cleanup closure source proof differs")
    for relative in CLOSURE_SOURCE_RELATIVES:
        require(source_inventory.get(relative) == closure_inventory.get(relative)
                and type(closure_inventory[relative]) is dict
                and closure_inventory[relative].get("kind") == "regular"
                and source.get(relative) == closure_hashes.get(relative)
                == closure_inventory[relative].get("sha256"),
                f"persisted cleanup closure source differs: {relative}")
    validate_closure_source_inventory(source_inventory, source)
    validate_release_check_source_inventory(source_inventory, source)
    validate_release_check_contract(
        run, check, evidence["production-release-run.json"]["sha256"],
    )
    primary_checksum_raw, _primary_checksum_record = evidence_bytes(
        "primary-SHA256SUMS",
    )
    try:
        primary_checksum_text = primary_checksum_raw.decode("utf-8")
    except UnicodeError as error:
        raise CleanupError("persisted primary SHA256SUMS is not UTF-8") from error
    require(
        primary_checksum_text.endswith("\n"),
        "persisted primary SHA256SUMS has no final newline",
    )
    primary_checksums: dict[str, str] = {}
    for index, line in enumerate(primary_checksum_text.splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None,
                f"persisted primary SHA256SUMS row is invalid: {index}")
        digest, raw_name = match.groups()
        name = safe_relative(
            raw_name, f"persisted primary SHA256SUMS row {index}",
        ).as_posix()
        require(
            name != "SHA256SUMS" and name not in primary_checksums,
            f"persisted primary SHA256SUMS path is duplicated: {name}",
        )
        primary_checksums[name] = digest
    require(
        bool(primary_checksums)
        and list(primary_checksums) == sorted(primary_checksums),
        "persisted primary SHA256SUMS is empty or unsorted",
    )
    buildx_raw, buildx_record = evidence_bytes("buildx-inspect.json")
    try:
        try:
            from scripts import offline_release_smoke
        except ImportError:
            import offline_release_smoke  # type: ignore
        buildx_inspect = offline_release_smoke.validate_buildx_inspect_evidence(
            primary_checksums, archive, run, release["run_id"],
            buildx_raw, buildx_record,
        )
    except Exception as error:
        raise CleanupError(
            f"persisted Buildx inspection contract failed: {error}",
        ) from error
    require(
        buildx_inspect["sha256"] == release["buildx_inspect_sha256"],
        "persisted Buildx inspection identity differs",
    )
    candidate = run.get("candidate")
    candidate_images = candidate.get("images") if type(candidate) is dict else None
    release_images = release.get("images")
    require(type(candidate_images) is dict and type(release_images) is dict
            and set(release_images) >= SERVICES
            and all(type(candidate_images.get(service)) is dict
                    and candidate_images[service].get("id")
                    == release_images[service].get("id")
                    for service in SERVICES)
            and candidate.get("go_image_id") == release["candidate_image_id"],
            "persisted released image inventory differs")
    soak = evidence_json("live-soak-report.json")
    require(canonical(validate_soak(
        soak, release["run_id"], release["candidate_image_id"],
    )) == canonical(release.get("soak")),
            "persisted live soak evidence differs")
    offline_report = evidence_json("offline-smoke-report.json")
    offline_release = offline_report.get("release") \
        if type(offline_report) is dict else None
    require(type(offline_report) is dict
            and offline_report.get("schema") == OFFLINE_SCHEMA
            and offline_report.get("status") == "passed"
            and offline_report.get("pass") is True
            and offline_report.get("errors") == []
            and offline_report.get("signals") == []
            and type(offline_release) is dict
            and offline_release.get("run_id") == release["run_id"]
            and offline_release.get("candidate_image_id")
            == release["candidate_image_id"]
            and offline_release.get("sha256sums_sha256")
            == release["sha256sums_sha256"]
            and offline_release.get("archive_manifest_sha256")
            == release["archive_manifest_sha256"]
            and offline_release.get("check_manifest_sha256")
            == release["check_manifest_sha256"]
            and offline_release.get("buildx_state_verification_sha256")
            == release["buildx_state_verification_sha256"]
            and offline_release.get("buildx_inspect_sha256")
            == release["buildx_inspect_sha256"],
            "persisted offline smoke evidence differs")
    trust = evidence_json("external-trust-receipt.json")
    try:
        try:
            from scripts import publish_release_worm
        except ImportError:
            import publish_release_worm  # type: ignore
        trust = publish_release_worm.validate_receipt_shape(trust)
    except Exception as error:
        raise CleanupError(
            f"persisted primary WORM receipt validation failed: {error}",
        ) from error
    for name, expected in {
        "run_id": release["run_id"],
        "candidate_image_id": release["candidate_image_id"],
        "release_pair_sha256": release["release_pair_sha256"],
        "sha256sums_sha256": release["sha256sums_sha256"],
        "archive_manifest_sha256": release["archive_manifest_sha256"],
        "offline_smoke_sha256": offline["report_sha256"],
        "buildx_inspect_sha256": release["buildx_inspect_sha256"],
    }.items():
        require(trust.get(name) == expected,
                f"persisted primary WORM receipt {name} differs")
    require(trust.get("publish_intent_sha256")
            == evidence["external-trust-receipt.json.intent.json"]["sha256"],
            "persisted primary WORM intent hash differs")
    policy = release.get("expected_aws_identity")
    require(type(policy) is dict and type(policy.get("principal_prefix")) is str,
            "persisted release AWS policy differs")
    primary_intent = evidence_json(
        "external-trust-receipt.json.intent.json",
    )
    intent_static = {
        "run_id": trust["run_id"],
        "release_pair_sha256": trust["release_pair_sha256"],
        "sha256sums_sha256": trust["sha256sums_sha256"],
        "archive_manifest_sha256": trust["archive_manifest_sha256"],
        "candidate_image_id": trust["candidate_image_id"],
        "offline_smoke_sha256": trust["offline_smoke_sha256"],
        "buildx_inspect_sha256": trust["buildx_inspect_sha256"],
        "publisher_source_sha256": trust["publisher_source_sha256"],
        "aws_cli_sha256": trust["aws_cli_sha256"],
        "aws_ca_sha256": trust["aws_ca_sha256"],
        "aws_region": trust["aws_region"], "aws_profile": trust["aws_profile"],
        "account_id": trust["account_id"],
        "principal_prefix": policy["principal_prefix"],
        "bucket": trust["bucket"], "key": trust["key"],
        "object_sha256": trust["object_sha256"],
        "object_size_bytes": trust["object_size_bytes"],
        "retention_days": trust["retention_days"],
        "cleanup_max_seconds": trust["cleanup_max_seconds"],
        "audit_retention_days": trust["audit_retention_days"],
    }
    try:
        primary_intent = publish_release_worm.validate_publish_intent(
            primary_intent, intent_static,
            dt.timedelta(seconds=trust["cleanup_max_seconds"])
            + dt.timedelta(days=trust["audit_retention_days"]),
        )
        require(primary_intent.get("publish_attempt_id")
                == trust["publish_attempt_id"]
                and primary_intent.get("uploader_principal_arn")
                == trust["principal_arn"],
                "persisted primary WORM intent identity differs")
        bucket_marker = publish_release_worm.validate_bucket_create_intent(
            evidence_json("external-trust-receipt.json.bucket-create.json"),
            intent=primary_intent,
            intent_sha256=trust["publish_intent_sha256"],
        )
        require(external["initial"].get("bucket_create_intent") == bucket_marker
                and external["pre_mutation"].get("bucket_create_intent")
                == bucket_marker,
                "persisted primary WORM bucket-create evidence differs")
    except Exception as error:
        raise CleanupError(
            f"persisted primary WORM durable intent validation failed: {error}",
        ) from error
    for phase in ("initial", "pre_mutation"):
        validate_persisted_external_trust(
            external[phase], trust,
            receipt_sha256=evidence[
                "external-trust-receipt.json"
            ]["sha256"],
            intent_sha256=evidence[
                "external-trust-receipt.json.intent.json"
            ]["sha256"],
            bucket_create_sha256=evidence[
                "external-trust-receipt.json.bucket-create.json"
            ]["sha256"],
            environment_policy=docker_runtime["environment_policy"],
            budget_seconds=budget,
        )
    _validate_persisted_cleanup(
        report, transaction, project_root=Path(project["root"]),
        budget_seconds=budget,
        environment_policy=docker_runtime["environment_policy"],
    )
    return {"report": report, "transaction": transaction}


def validate_output_tree(
    destination: Path, expected_report: dict[str, Any] | None, *, modes: bool,
    compare_report: bool = True,
) -> None:
    require(destination.is_dir() and not destination.is_symlink(),
            "cleanup output is not a regular directory")
    checksum_raw, _checksum_record = stable_read(
        destination / "SHA256SUMS", "cleanup SHA256SUMS",
    )
    require(checksum_raw.endswith(b"\n"), "cleanup SHA256SUMS has no final newline")
    rows: dict[str, str] = {}
    for index, line in enumerate(checksum_raw.decode().splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, f"invalid cleanup SHA256SUMS row {index}")
        digest, raw_name = match.groups()
        name = safe_relative(raw_name, f"cleanup SHA256SUMS row {index}").as_posix()
        require(name != "SHA256SUMS" and name not in rows,
                f"duplicate cleanup checksum path: {name}")
        rows[name] = digest
    require(list(rows) == sorted(rows) and bool(rows),
            "cleanup SHA256SUMS is empty or unsorted")
    actual: set[str] = set()
    for path in destination.rglob("*"):
        require(not path.is_symlink(), f"cleanup output contains symlink: {path}")
        if path.is_file():
            name = path.relative_to(destination).as_posix()
            if name != "SHA256SUMS":
                actual.add(name)
            if modes:
                require(stat.S_IMODE(path.stat().st_mode) == 0o444,
                        f"cleanup output file mode differs: {name}")
        else:
            require(path.is_dir(), f"cleanup output entry is not a file/directory: {path}")
            if modes:
                require(stat.S_IMODE(path.stat().st_mode) == 0o555,
                        f"cleanup output directory mode differs: {path}")
    require(set(rows) == actual, "cleanup SHA256SUMS inventory differs")
    for name, digest in rows.items():
        require(sha256_bytes((destination / name).read_bytes()) == digest,
                f"cleanup output checksum differs: {name}")
    persisted = strict_json(
        (destination / "cleanup-report.json").read_bytes(),
        "persisted cleanup report",
    )
    if compare_report:
        require(type(expected_report) is dict
                and canonical(persisted) == canonical(expected_report),
                "persisted cleanup report roundtrip differs")
    require(persisted.get("schema") == SCHEMA
            and type(persisted.get("pass")) is bool
            and persisted.get("status") == (
                "passed" if persisted["pass"] else "failed"
            ), "persisted cleanup outcome differs")
    evidence = persisted.get("evidence")
    require(type(evidence) is dict, "persisted cleanup evidence inventory differs")
    for name, record in evidence.items():
        require(type(record) is dict and record.get("path") == f"evidence/{name}"
                and type(record.get("sha256")) is str
                and SHA256.fullmatch(record["sha256"])
                and type(record.get("size_bytes")) is int,
                f"persisted cleanup evidence record differs: {name}")
        data = (destination / record["path"]).read_bytes()
        require(len(data) == record["size_bytes"]
                and sha256_bytes(data) == record["sha256"],
                f"persisted cleanup evidence bytes differ: {name}")
    if modes:
        require(stat.S_IMODE(destination.stat().st_mode) == 0o555,
                "cleanup output root mode differs")


def validate_bound_output_tree(
    staging_descriptor: int, evidence_descriptor: int,
    expected_report: dict[str, Any], *, modes: bool,
) -> None:
    """Validate the pending/published tree without resolving its pathname."""
    files = collect_bound_output_files(staging_descriptor, evidence_descriptor)
    require("SHA256SUMS" in files and "cleanup-report.json" in files,
            "cleanup bound output is missing its manifest or report")
    checksum_raw = files["SHA256SUMS"]["data"]
    require(checksum_raw.endswith(b"\n"),
            "cleanup SHA256SUMS has no final newline")
    try:
        checksum_text = checksum_raw.decode("utf-8")
    except UnicodeError as error:
        raise CleanupError("cleanup SHA256SUMS is not UTF-8") from error
    rows: dict[str, str] = {}
    for index, line in enumerate(checksum_text.splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, f"invalid cleanup SHA256SUMS row {index}")
        digest, raw_name = match.groups()
        name = safe_relative(
            raw_name, f"cleanup SHA256SUMS row {index}",
        ).as_posix()
        require(name != "SHA256SUMS" and name not in rows,
                f"duplicate cleanup checksum path: {name}")
        rows[name] = digest
    require(list(rows) == sorted(rows) and bool(rows),
            "cleanup SHA256SUMS is empty or unsorted")
    actual = set(files) - {"SHA256SUMS"}
    require(set(rows) == actual, "cleanup SHA256SUMS inventory differs")
    for name, digest in rows.items():
        require(sha256_bytes(files[name]["data"]) == digest,
                f"cleanup output checksum differs: {name}")
    persisted = strict_json(
        files["cleanup-report.json"]["data"], "persisted cleanup report",
    )
    require(canonical(persisted) == canonical(expected_report),
            "persisted cleanup report roundtrip differs")
    require(persisted.get("schema") == SCHEMA
            and type(persisted.get("pass")) is bool
            and persisted.get("status") == (
                "passed" if persisted["pass"] else "failed"
            ), "persisted cleanup outcome differs")
    evidence = persisted.get("evidence")
    require(type(evidence) is dict,
            "persisted cleanup evidence inventory differs")
    for name, record in evidence.items():
        require(type(record) is dict
                and record.get("path") == f"evidence/{name}"
                and type(record.get("sha256")) is str
                and SHA256.fullmatch(record["sha256"])
                and type(record.get("size_bytes")) is int
                and not isinstance(record["size_bytes"], bool),
                f"persisted cleanup evidence record differs: {name}")
        relative = record["path"]
        require(relative in files
                and len(files[relative]["data"]) == record["size_bytes"]
                and sha256_bytes(files[relative]["data"]) == record["sha256"],
                f"persisted cleanup evidence bytes differ: {name}")
    if modes:
        require(stat.S_IMODE(os.fstat(staging_descriptor).st_mode) == 0o555
                and stat.S_IMODE(os.fstat(evidence_descriptor).st_mode) == 0o555,
                "cleanup bound output directory mode differs")
        for name, record in files.items():
            require(record["mode"] == 0o444,
                    f"cleanup output file mode differs: {name}")


def write_output(
    output: Path, report: dict[str, Any], evidence: dict[str, bytes],
    transaction: dict[str, Any],
    before_publish: Callable[[], None] | None = None,
) -> None:
    output = output.absolute()
    validate_transaction_parent(transaction)
    parent_descriptor = transaction["parent_descriptor"]
    require(output.parent == transaction["parent"]
            and output.name == transaction["output_name"],
            "cleanup output path differs from its reserved parent binding")
    try:
        os.stat(output.name, dir_fd=parent_descriptor, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise CleanupError(f"cleanup output already exists: {output}")
    temporary = transaction["staging"]
    staging_descriptor = transaction.get("staging_descriptor")
    staging_identity = transaction.get("staging_identity")
    require(type(staging_descriptor) is int and staging_descriptor >= 0
            and type(staging_identity) is tuple and len(staging_identity) == 2,
            "cleanup staging binding is unavailable")
    staging_metadata = os.fstat(staging_descriptor)
    named_staging = os.stat(
        transaction["staging_name"], dir_fd=parent_descriptor,
        follow_symlinks=False,
    )
    require((staging_metadata.st_dev, staging_metadata.st_ino)
            == (named_staging.st_dev, named_staging.st_ino)
            == staging_identity,
            "cleanup staging directory identity changed")
    evidence_descriptor: int | None = None
    try:
        evidence_root = temporary / "evidence"
        os.mkdir("evidence", mode=0o700, dir_fd=staging_descriptor)
        evidence_descriptor = os.open(
            "evidence",
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=staging_descriptor,
        )
        evidence_metadata = os.fstat(evidence_descriptor)
        require(stat.S_ISDIR(evidence_metadata.st_mode)
                and evidence_metadata.st_uid == os.geteuid()
                and evidence_metadata.st_nlink >= 2,
                "cleanup evidence directory identity is unsafe")
        evidence_identity = (
            evidence_metadata.st_dev, evidence_metadata.st_ino,
        )
        evidence_records: dict[str, dict[str, Any]] = {}
        for name, data in sorted(evidence.items()):
            require(RESOURCE_NAME.fullmatch(name), f"unsafe cleanup evidence name: {name}")
            path = evidence_root / name
            atomic_file(
                path, data, parent_descriptor=evidence_descriptor,
                parent_identity=evidence_identity,
            )
            named_evidence = os.stat(
                "evidence", dir_fd=staging_descriptor, follow_symlinks=False,
            )
            require((named_evidence.st_dev, named_evidence.st_ino)
                    == evidence_identity,
                    "cleanup evidence directory changed during publication")
            evidence_records[name] = {
                "path": f"evidence/{name}", "sha256": sha256_bytes(data),
                "size_bytes": len(data),
            }
        report["evidence"] = evidence_records
        for _attempt in range(3):
            if before_publish is not None:
                before_publish()
            transaction_bytes = read_regular_at(
                staging_descriptor, "transaction.json",
                "cleanup transaction journal",
            )["data"]
            serialized = json.dumps(
                report, indent=2, sort_keys=True, allow_nan=False,
            ).encode() + b"\n"
            if before_publish is not None:
                before_publish()
            current_transaction = read_regular_at(
                staging_descriptor, "transaction.json",
                "cleanup transaction journal",
            )["data"]
            current_serialized = json.dumps(
                report, indent=2, sort_keys=True, allow_nan=False,
            ).encode() + b"\n"
            if (current_serialized == serialized
                    and current_transaction == transaction_bytes):
                if before_publish is not None:
                    before_publish()
                final_transaction = read_regular_at(
                    staging_descriptor, "transaction.json",
                    "cleanup transaction journal",
                )["data"]
                final_serialized = json.dumps(
                    report, indent=2, sort_keys=True, allow_nan=False,
                ).encode() + b"\n"
                if (final_serialized == serialized
                        and final_transaction == transaction_bytes):
                    break
        else:
            raise CleanupError("cleanup report changed repeatedly before publication")
        # Signals are blocked and the final report/WAL snapshot is now stable.
        # Publish every remaining final pathname exactly once with
        # renameat2(RENAME_NOREPLACE); collision residues are retained.
        atomic_file(
            temporary / "cleanup-report.json", serialized,
            parent_descriptor=staging_descriptor,
            parent_identity=staging_identity,
        )
        rows = write_checksums(
            temporary, parent_descriptor=staging_descriptor,
            parent_identity=staging_identity,
            evidence_descriptor=evidence_descriptor,
        )
        require(rows, "cleanup sidecar output is empty")
        validate_bound_output_tree(
            staging_descriptor, evidence_descriptor, report, modes=False,
        )
        make_bound_tree_read_only(staging_descriptor, evidence_descriptor)
        fsync_bound_tree(staging_descriptor, evidence_descriptor)
        validate_bound_output_tree(
            staging_descriptor, evidence_descriptor, report, modes=True,
        )
        validate_transaction_parent(transaction)
        staged_before_publish = os.stat(
            transaction["staging_name"], dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        require((staged_before_publish.st_dev, staged_before_publish.st_ino)
                == staging_identity,
                "cleanup staging pathname changed before final publish")
        rename_noreplace_at(
            parent_descriptor, transaction["staging_name"],
            parent_descriptor, transaction["output_name"],
            destination_label=str(output),
        )
        transaction["published"] = True
        published = os.stat(
            transaction["output_name"], dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        require((published.st_dev, published.st_ino) == staging_identity
                == (os.fstat(staging_descriptor).st_dev,
                    os.fstat(staging_descriptor).st_ino),
                "cleanup output identity differs after final publish")
        validate_transaction_parent(transaction)
        named_output = os.stat(output, follow_symlinks=False)
        require((named_output.st_dev, named_output.st_ino) == staging_identity,
                "cleanup output pathname changed after final publish")
        os.fsync(parent_descriptor)
        validate_bound_output_tree(
            staging_descriptor, evidence_descriptor, report, modes=True,
        )
    except BaseException:
        # Preserve an unpublished transaction as recovery evidence.  A
        # published tree is never replaced in place.
        raise
    finally:
        if evidence_descriptor is not None:
            os.close(evidence_descriptor)


def close_transaction(transaction: dict[str, Any]) -> None:
    failure: BaseException | None = None
    parent_descriptor = transaction.get("parent_descriptor")
    if parent_descriptor is not None:
        try:
            validate_transaction_parent(transaction)
        except BaseException as error:
            failure = error
    for key in (
        "transaction_descriptor", "staging_descriptor", "lock_descriptor",
    ):
        descriptor = transaction.get(key)
        if descriptor is not None:
            if key == "lock_descriptor":
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                finally:
                    os.close(descriptor)
            else:
                os.close(descriptor)
            transaction[key] = None
    if parent_descriptor is not None:
        try:
            if transaction.get("published"):
                # Keep the fsynced lock record as a terminal transaction
                # marker.  All durability is relative to the parent inode
                # held since reservation; no pathname cleanup is attempted.
                os.fsync(parent_descriptor)
        except BaseException as error:
            if failure is None:
                failure = error
        finally:
            os.close(parent_descriptor)
            transaction["parent_descriptor"] = None
    if failure is not None:
        raise failure


def run_cleanup(
    release_root: Path, offline_path: Path, trust_path: Path,
    soak_path: Path, project_root: Path, output: Path,
    expected_offline_docker_host: str,
    expected_live_docker_host: str = LIVE_DOCKER_HOST,
    deadline_seconds: float = 1800.0,
    audit_retention_seconds: float = 0.0,
    execute: Callable[[list[str], float], dict[str, Any]] = run_command,
    strict_release_validator: Callable[..., dict[str, Any]] = strict_release_contract,
    offline_report_validator: Callable[..., dict[str, Any]] = strict_offline_report_validator,
    trust_validator: Callable[..., tuple[dict[str, Any], bytes, str]] = validate_trust,
) -> dict[str, Any]:
    monotonic_started = time.monotonic()
    require(hasattr(signal, "pthread_sigmask")
            and hasattr(signal, "sigpending") and hasattr(signal, "sigwait"),
            "cleanup sidecar requires POSIX thread signal masking")
    require(type(deadline_seconds) in (int, float)
            and math.isfinite(deadline_seconds) and deadline_seconds > 0,
            "cleanup deadline seconds is invalid")
    require(type(audit_retention_seconds) in (int, float)
            and math.isfinite(audit_retention_seconds)
            and audit_retention_seconds >= 0,
            "cleanup audit retention seconds is invalid")
    deadline_seconds = float(deadline_seconds)
    audit_retention_seconds = float(audit_retention_seconds)
    monotonic_deadline = monotonic_started + deadline_seconds
    docker_runtime = validate_docker_runtime(expected_live_docker_host)
    require(project_root.is_dir() and not project_root.is_symlink(),
            "project root is not a regular directory path")
    require(release_root.is_dir() and not release_root.is_symlink(),
            "release root is not a regular directory path")
    trust_intent_path = trust_path.with_name(trust_path.name + ".intent.json")
    trust_bucket_create_path = trust_path.with_name(
        trust_path.name + ".bucket-create.json",
    )
    for raw_path, label in (
        (offline_path, "offline smoke report"),
        (trust_path, "external trust receipt"),
        (trust_intent_path, "external trust publish intent"),
        (trust_bucket_create_path, "external trust bucket create intent"),
        (soak_path, "live final soak report"),
    ):
        require(raw_path.is_file() and not raw_path.is_symlink(),
                f"{label} is not a regular file path")
    project_root = project_root.resolve()
    release_root = release_root.resolve()
    offline_path = offline_path.resolve()
    trust_path = trust_path.resolve()
    trust_intent_path = trust_intent_path.resolve()
    trust_bucket_create_path = trust_bucket_create_path.resolve()
    soak_path = soak_path.resolve()
    output = output.resolve()
    require((project_root / "compose.yaml").is_file()
            and not (project_root / "compose.yaml").is_symlink(),
            "project root has no regular compose.yaml")
    expected_parent = project_root / "reports" / "release-cleanup"
    require(output.parent == expected_parent and RUN_ID.fullmatch(output.name),
            f"cleanup output must be {expected_parent}/<formal-run-id>")
    require(not output.exists() and not output.is_symlink(),
            f"cleanup output already exists: {output}")
    lifecycle_lock = acquire_lifecycle_lock(
        project_root, run_id=output.name, mode="cleanup",
    )
    try:
        transaction = reserve_output(output)
    except BaseException:
        release_lifecycle_lock(lifecycle_lock)
        raise

    raw_execute = execute

    def remaining_seconds() -> float:
        return monotonic_deadline - time.monotonic()

    def budgeted_execute(argv: list[str], requested_timeout: float) -> dict[str, Any]:
        require(type(requested_timeout) in (int, float)
                and math.isfinite(requested_timeout) and requested_timeout > 0,
                "subcommand timeout is invalid")
        before = remaining_seconds()
        usable = (
            before - COMMAND_TERMINATION_RESERVE_SECONDS
            - OUTPUT_PUBLICATION_RESERVE_SECONDS
        )
        require(usable > 0, "cleanup wall-clock deadline is exhausted")
        effective = min(float(requested_timeout), usable)
        logical_argv = list(argv)
        docker_command = bool(logical_argv and logical_argv[0] == "docker")
        compose_command = bool(
            logical_argv and logical_argv[0] == DOCKER_COMPOSE_PLUGIN
        )
        actual_argv = fixed_docker_argv(logical_argv) if docker_command else logical_argv
        if docker_command or compose_command:
            revalidate_docker_runtime(docker_runtime)
        row = raw_execute(actual_argv, effective)
        if docker_command or compose_command:
            revalidate_docker_runtime(docker_runtime)
        after = remaining_seconds()
        require(after >= OUTPUT_PUBLICATION_RESERVE_SECONDS,
                "cleanup wall-clock deadline reserve is exhausted")
        require(type(row) is dict, "subcommand returned a non-object result")
        row = dict(row)
        if raw_execute is run_command:
            require(row.get("argv") == actual_argv,
                    "subcommand evidence argv differs from the executed command")
        else:
            row["argv"] = actual_argv
        row["sidecar_deadline"] = {
            "requested_timeout_seconds": float(requested_timeout),
            "effective_timeout_seconds": effective,
            "remaining_before_seconds": before,
            "remaining_after_seconds": after,
            "absolute_budget_seconds": deadline_seconds,
        }
        return row

    execute = budgeted_execute

    report: dict[str, Any] = {
        "schema": SCHEMA, "status": "running", "pass": False,
        "started_at": utc(), "started_at_ns": time.time_ns(),
        "finished_at": None, "finished_at_ns": None,
        "project": {
            "name": PROJECT, "root": str(project_root),
            "compose_file": str(project_root / "compose.yaml"),
            "cleanup_strategy": "captured-resource-identities-v1",
            "broad_project_teardown": False,
            "docker_runtime": docker_runtime,
        },
        "release": None, "offline_smoke_cleanup": None,
        "external_trust": {"initial": None, "pre_mutation": None},
        "ownership": {"initial": None, "pre_mutation": None},
        "cleanup": {
            "authorized": False, "authorization_journal": "transaction.json",
            "operations": None, "post_cleanup": None,
            "remaining_budget_admission": None,
        },
        "deadline": {
            "budget_seconds": deadline_seconds,
            "audit_retention_seconds": audit_retention_seconds,
            "command_termination_reserve_seconds": COMMAND_TERMINATION_RESERVE_SECONDS,
            "output_publication_reserve_seconds": OUTPUT_PUBLICATION_RESERVE_SECONDS,
            "monotonic_started_ns": int(monotonic_started * 1_000_000_000),
            "elapsed_seconds_before_publication": None,
            "remaining_seconds_before_publication": None,
        },
        "lifecycle_lock": {
            "path": str(lifecycle_lock["path"]),
            "record": lifecycle_lock["record"],
            "scope": "cooperating-production-gate-and-cleanup-processes",
        },
        "checks": {}, "signals": [], "errors": [], "evidence": {},
    }
    evidence: dict[str, bytes] = {}
    owned: dict[str, Any] | None = None
    wal: dict[str, Any] | None = None
    cleanup_started = False
    old_handlers: dict[int, Any] = {}
    phase = {"value": "work"}
    required_checks = {
        "primary_release_archive", "strict_release_contract",
        "live_final_soak", "released_compose_source",
        "offline_smoke_cleanup", "external_worm_online_initial",
        "exact_project_ownership_initial", "external_worm_online_pre_mutation",
        "exact_project_ownership_pre_mutation", "durable_cleanup_authorization",
        "remaining_cleanup_budget", "wall_clock_deadline",
        "exact_captured_cleanup", "exact_resource_absence",
    }

    def append_error(message: Any) -> None:
        value = str(message) or repr(message)
        if value not in report["errors"]:
            report["errors"].append(value)

    def interrupted(signum: int, _frame: Any) -> None:
        name = signal.Signals(signum).name
        if phase["value"] == "committed":
            # Atomic publication is the commit point.  A signal delivered
            # afterward is deferred and cannot retroactively invalidate the
            # immutable output or turn a committed cleanup into a nonzero exit.
            return
        if name not in report["signals"]:
            report["signals"].append(name)
        if phase["value"] == "work":
            raise CleanupInterrupted(f"received signal {name}")

    def finalize_status() -> None:
        passed = (
            set(report["checks"]) == required_checks
            and all(report["checks"].get(name) is True for name in required_checks)
            and report["cleanup"].get("authorized") is True
            and report["cleanup"].get("operations", {}).get("pass") is True
            and report["cleanup"].get("post_cleanup", {}).get("pass") is True
            and report["signals"] == [] and report["errors"] == []
        )
        report["pass"] = passed
        report["status"] = "passed" if passed else "failed"

    def trust_identity(value: dict[str, Any]) -> dict[str, Any]:
        return {
            key: item for key, item in value.items()
            if key not in {"commands", "verified_at", "aws_identity"}
        }

    try:
        for signum in HANDLED_SIGNALS:
            old_handlers[signum] = signal.signal(signum, interrupted)
        docker_runtime["daemon_initial"] = capture_docker_daemon_identity(execute)
        offline_input_raw, _offline_input_record = stable_read(
            offline_path, "offline smoke report input",
        )
        trust_input_raw, _trust_input_record = stable_read(
            trust_path, "external trust receipt input",
        )
        trust_intent_input_raw, trust_intent_input_record = stable_read(
            trust_intent_path, "external trust publish intent input",
        )
        trust_bucket_input_raw, trust_bucket_input_record = stable_read(
            trust_bucket_create_path, "external trust bucket create intent input",
        )
        soak_input_raw, _soak_input_record = stable_read(
            soak_path, "live final soak report input",
        )
        checksum_input_raw, _checksum_input_record = stable_read(
            release_root / "SHA256SUMS", "primary release SHA256SUMS input",
        )
        archive_input_raw, _archive_input_record = stable_read(
            release_root / "archive-manifest.json", "primary archive manifest input",
        )
        evidence["offline-smoke-report.json"] = offline_input_raw
        evidence["external-trust-receipt.json"] = trust_input_raw
        evidence["external-trust-receipt.json.intent.json"] = trust_intent_input_raw
        evidence[
            "external-trust-receipt.json.bucket-create.json"
        ] = trust_bucket_input_raw
        evidence["live-soak-report.json"] = soak_input_raw
        evidence["primary-SHA256SUMS"] = checksum_input_raw
        evidence["archive-manifest.json"] = archive_input_raw

        release, primary_evidence = validate_release(
            release_root, project_root, soak_path,
            strict_validator=strict_release_validator,
        )
        require(primary_evidence["live-soak-report.json"] == soak_input_raw,
                "live final soak changed between validation reads")
        require(primary_evidence["primary-SHA256SUMS"] == checksum_input_raw
                and primary_evidence["archive-manifest.json"] == archive_input_raw,
                "primary release changed between validation reads")
        report["release"] = release
        evidence.update(primary_evidence)
        require(release["run_id"] == output.name,
                "cleanup output run ID differs from the release")
        report["checks"]["primary_release_archive"] = True
        report["checks"]["strict_release_contract"] = True
        report["checks"]["live_final_soak"] = True
        report["checks"]["released_compose_source"] = True

        offline, offline_raw, offline_sha = validate_offline(
            offline_path, release_root, release, expected_offline_docker_host,
            validator=offline_report_validator,
        )
        require(offline_raw == offline_input_raw,
                "offline smoke changed between validation reads")
        report["offline_smoke_cleanup"] = offline
        report["checks"]["offline_smoke_cleanup"] = True

        trust, trust_raw, _trust_sha = trust_validator(
            trust_path, release_root, offline_path, release, offline_sha, execute,
            deadline_seconds, audit_retention_seconds,
        )
        require(trust_raw == trust_input_raw,
                "external trust receipt changed between validation reads")
        require(trust.get("publish_intent_sha256")
                == trust_intent_input_record["sha256"]
                and trust.get("bucket_create_intent_sha256")
                == trust_bucket_input_record["sha256"],
                "external trust durable intents changed between validation reads")
        report["external_trust"]["initial"] = trust
        report["checks"]["external_worm_online_initial"] = True

        initial_ownership = inspect_project(execute, project_root, release)
        report["ownership"]["initial"] = initial_ownership
        report["checks"]["exact_project_ownership_initial"] = True

        owned = inspect_project(execute, project_root, release)
        report["ownership"]["pre_mutation"] = owned
        require(ownership_signature(owned) == ownership_signature(initial_ownership),
                "full project ownership snapshot drifted before cleanup")
        report["checks"]["exact_project_ownership_pre_mutation"] = True

        # Put the second online immutable-version verification after the full
        # Docker ownership comparison so it is the last remote precondition
        # before the fsynced authorization record and first exact-ID mutation.
        pre_trust, pre_trust_raw, _pre_trust_sha = trust_validator(
            trust_path, release_root, offline_path, release, offline_sha, execute,
            deadline_seconds, audit_retention_seconds,
        )
        require(pre_trust_raw == trust_input_raw == trust_raw,
                "external trust receipt changed before cleanup")
        require(trust_identity(pre_trust) == trust_identity(trust),
                "external WORM version or retention changed before cleanup")
        report["external_trust"]["pre_mutation"] = pre_trust
        report["checks"]["external_worm_online_pre_mutation"] = True

        worst_case = remaining_cleanup_worst_case_seconds(owned)
        remaining_before_mutation = remaining_seconds()
        report["cleanup"]["remaining_budget_admission"] = {
            "required_worst_case_seconds": worst_case,
            "remaining_seconds": remaining_before_mutation,
            "admitted": remaining_before_mutation >= worst_case,
            "container_count": len(owned["containers"]),
            "network_count": len(owned["networks"]),
            "volume_count": len(owned["volumes"]),
        }
        require(remaining_before_mutation >= worst_case,
                "remaining wall-clock budget cannot cover worst-case exact cleanup")
        report["checks"]["remaining_cleanup_budget"] = True

        authorization = {
            "schema": "go-edge-release-cleanup-transaction-v1",
            "phase": "authorized", "authorized_at": utc(),
            "run_id": release["run_id"],
            "release_pair_sha256": release["release_pair_sha256"],
            "sha256sums_sha256": release["sha256sums_sha256"],
            "offline_smoke_sha256": offline_sha,
            "trust_receipt_sha256": _trust_sha,
            "worm": pre_trust,
            "ownership": owned,
            "ownership_signature_sha256": sha256_bytes(
                canonical(ownership_signature(owned))
            ),
            "docker_runtime": docker_runtime,
            "deadline": report["deadline"],
            "remaining_budget_admission": report["cleanup"][
                "remaining_budget_admission"
            ],
            "intended_operations": {
                "containers": [
                    {
                        "id": container_id,
                        "stop_argv": [
                            "docker", "container", "stop", "--time=20",
                            container_id,
                        ],
                        "remove_argv": [
                            "docker", "container", "rm", container_id,
                        ],
                    }
                    for container_id in sorted(owned["containers"])
                ],
                "networks": [
                    {
                        "id": network_id,
                        "remove_argv": ["docker", "network", "rm", network_id],
                    }
                    for network_id in sorted(owned["networks"])
                ],
                "volumes": [
                    {
                        "name": name,
                        "remove_argv": ["docker", "volume", "rm", name],
                    }
                    for name in sorted(owned["volumes"])
                ],
            },
        }
        write_transaction(transaction, authorization)
        report["cleanup"]["authorized"] = True
        report["checks"]["durable_cleanup_authorization"] = True

        wal = dict(authorization)
        wal["events"] = []

        def checkpoint(event_phase: str, payload: dict[str, Any]) -> None:
            wal["phase"] = "cleaning" if event_phase != "complete" else "cleaned"
            wal["updated_at"] = utc()
            wal["events"].append({
                "sequence": len(wal["events"]) + 1,
                "recorded_at": utc(), "phase": event_phase,
                "payload": payload,
            })
            write_transaction(transaction, wal)

        cleanup_started = True
        operations = cleanup_exact_resources(
            execute, project_root, owned, checkpoint=checkpoint,
        )
        report["cleanup"]["operations"] = operations
        report["checks"]["exact_captured_cleanup"] = True
    except BaseException as error:
        if isinstance(error, (KeyboardInterrupt, SystemExit)):
            append_error(type(error).__name__)
        else:
            append_error(error)
    finally:
        if cleanup_started and owned is not None:
            try:
                post = verify_removed(execute, project_root, owned)
                report["cleanup"]["post_cleanup"] = post
                if post["pass"] is True:
                    report["checks"]["exact_resource_absence"] = True
                else:
                    append_error(
                        "post-cleanup verification: " + "; ".join(post["errors"])
                    )
            except BaseException as error:
                append_error(f"post-cleanup verification: {error}")
        if docker_runtime.get("daemon_initial") is not None:
            try:
                docker_runtime["daemon_final"] = capture_docker_daemon_identity(execute)
                require(
                    canonical(docker_runtime["daemon_final"]["identity"])
                    == canonical(docker_runtime["daemon_initial"]["identity"]),
                    "Docker daemon or Compose plugin identity drifted during cleanup",
                )
            except BaseException as error:
                append_error(f"post-cleanup Docker runtime verification: {error}")
        remaining_before_publication = remaining_seconds()
        report["deadline"]["elapsed_seconds_before_publication"] = (
            time.monotonic() - monotonic_started
        )
        report["deadline"]["remaining_seconds_before_publication"] = (
            remaining_before_publication
        )
        if remaining_before_publication >= OUTPUT_PUBLICATION_RESERVE_SECONDS:
            report["checks"]["wall_clock_deadline"] = True
        else:
            append_error("cleanup wall-clock deadline reserve is exhausted")
        finalize_status()
        report["finished_at"] = utc()
        report["finished_at_ns"] = time.time_ns()
        handled = set(old_handlers)
        previous_mask = None
        try:
            while previous_mask is None:
                try:
                    # Keep phase=work until the kernel confirms every handled
                    # signal is blocked.  A signal in this narrow syscall
                    # window therefore fails the report and is retried safely.
                    previous_mask = signal.pthread_sigmask(
                        signal.SIG_BLOCK, handled,
                    )
                except CleanupInterrupted as error:
                    append_error(error)
                    finalize_status()
            phase["value"] = "publishing"
        except BaseException:
            release_lifecycle_lock(lifecycle_lock)
            raise

        final_journal = dict(wal or {
            "schema": "go-edge-release-cleanup-transaction-v1",
            "run_id": (report.get("release") or {}).get("run_id"),
            "events": [],
        })

        def persist_final_journal() -> None:
            final_journal.update({
                "phase": "finalizing", "updated_at": utc(),
                "authorized": report["cleanup"]["authorized"],
                "prospective_status": report["status"],
                "checks": report["checks"], "signals": report["signals"],
                "errors": report["errors"],
                "cleanup_result": report["cleanup"],
            })
            write_transaction(transaction, final_journal)

        def consume_pending() -> None:
            changed = False
            if hasattr(signal, "sigpending") and hasattr(signal, "sigwait"):
                pending = signal.sigpending() & handled
                while pending:
                    signum = min(pending)
                    signal.sigwait({signum})
                    name = signal.Signals(signum).name
                    if name not in report["signals"]:
                        report["signals"].append(name)
                        changed = True
                    append_error(f"received signal {name}")
                    pending = signal.sigpending() & handled
            if remaining_seconds() <= 0:
                message = "cleanup wall-clock deadline expired before publication"
                if message not in report["errors"]:
                    append_error(message)
                    changed = True
            finalize_status()
            if changed:
                report["finished_at"] = utc()
                report["finished_at_ns"] = time.time_ns()
                # Keep the fsynced WAL outcome aligned with any signal that
                # changes the report while publication signals are blocked.
                persist_final_journal()

        try:
            try:
                persist_final_journal()
                consume_pending()
                write_output(
                    output, report, evidence, transaction,
                    before_publish=consume_pending,
                )
                close_transaction(transaction)
            except BaseException:
                # The fsynced in-progress transaction and lock intentionally
                # remain for fail-closed recovery review.
                raise
        finally:
            phase["value"] = "committed"
            try:
                if previous_mask is not None:
                    # Keep our non-terminating committed handler installed
                    # while pending signals are delivered on unmask.
                    signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
                    previous_mask = None
                for signum, handler in old_handlers.items():
                    signal.signal(signum, handler)
            finally:
                release_lifecycle_lock(lifecycle_lock)
    return report


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--release-root", required=True)
    value.add_argument("--offline-smoke-report", required=True)
    value.add_argument("--trust-receipt", required=True)
    value.add_argument("--soak-report", required=True)
    value.add_argument("--project-root", required=True)
    value.add_argument("--output", required=True)
    value.add_argument("--expected-offline-docker-host", required=True)
    value.add_argument("--expected-live-docker-host", required=True)
    value.add_argument("--deadline-seconds", required=True, type=float)
    value.add_argument("--audit-retention-seconds", required=True, type=float)
    return value


def main(argv: list[str] | None = None) -> int:
    formal_invocation = argv is None
    args = parser().parse_args(argv)
    try:
        if formal_invocation:
            release_host_runtime.validate_current_python(
                Path(__file__).resolve().parents[1],
                expected_docker_host=args.expected_live_docker_host,
            )
        report = run_cleanup(
            Path(args.release_root), Path(args.offline_smoke_report),
            Path(args.trust_receipt), Path(args.soak_report),
            Path(args.project_root), Path(args.output),
            args.expected_offline_docker_host,
            expected_live_docker_host=args.expected_live_docker_host,
            deadline_seconds=args.deadline_seconds,
            audit_retention_seconds=args.audit_retention_seconds,
        )
    except CleanupError as error:
        print(json.dumps({"status": "failed", "error": str(error)}, indent=2),
              file=os.sys.stderr)
        return 1
    print(json.dumps({
        "schema": report["schema"], "status": report["status"],
        "pass": report["pass"],
        "run_id": (report.get("release") or {}).get("run_id"),
        "candidate_image_id": (report.get("release") or {}).get("candidate_image_id"),
        "output": str(Path(args.output).resolve()),
    }, indent=2, sort_keys=True))
    return 0 if report["pass"] is True else 1


if __name__ == "__main__":
    raise SystemExit(main())

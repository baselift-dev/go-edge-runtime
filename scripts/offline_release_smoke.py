#!/usr/bin/env python3
"""Verify a finalized release and smoke its Go image on an empty Docker daemon."""

from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import math
import os
import re
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import types
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable


def _early_release_python_guard() -> None:
    """Reject formal CLI execution before any project module can be imported."""
    if __name__ != "__main__":
        return
    launcher = Path(__file__).resolve().with_name("release_python.sh")
    try:
        launcher_sha256 = hashlib.sha256(launcher.read_bytes()).hexdigest()
    except OSError as error:
        raise SystemExit(
            f"formal release Python launcher is unavailable: {error}"
        )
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
    docker_host = os.environ.get("DOCKER_HOST", "")
    raw_socket = docker_host[len("unix://"):] if docker_host.startswith("unix:///") else ""
    socket_path = Path(raw_socket) if raw_socket else None
    normalized_socket = (
        socket_path is not None and socket_path.is_absolute()
        and str(socket_path) == raw_socket and ".." not in socket_path.parts
        and socket_path != Path("/")
    )
    account = os.environ.get("USER")
    expected_environment = {
        "PATH": "/usr/bin:/usr/local/bin:/bin:/usr/sbin:/usr/local/sbin",
        "HOME": "/usr/share/empty", "USER": account, "LOGNAME": account,
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
        "DOCKER_HOST": docker_host,
        "DOCKER_CONFIG": "/usr/share/empty", "AWS_PAGER": "",
        "AWS_CA_BUNDLE": "/etc/pki/tls/cert.pem",
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
        "AWS_CLI_AUTO_PROMPT": "off", "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPYCACHEPREFIX": "/dev/null", "PYTHONNOUSERSITE": "1",
        "GO_EDGE_RELEASE_PYTHON_POLICY": "go-edge-release-python-v1",
        "GO_EDGE_RELEASE_PYTHON_LAUNCHER": str(launcher),
        "GO_EDGE_RELEASE_PYTHON_LAUNCHER_SHA256": launcher_sha256,
        "GO_EDGE_RELEASE_PARENT_ENVIRONMENT_NAMES": "",
        "GO_EDGE_RELEASE_DOCKER_HOST_MODE": (
            "default" if docker_host == "unix:///var/run/docker.sock"
            else "explicit"
        ),
    }
    if (not all(checks) or not normalized_socket or not account
            or dict(os.environ) != expected_environment):
        raise SystemExit(
            "formal release must be started with scripts/release_python.sh"
        )


_early_release_python_guard()

try:
    from scripts import release_host_runtime
except ImportError:  # Direct execution with scripts/ as sys.path[0].
    import release_host_runtime


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "go-edge-offline-release-smoke-v1"
ARCHIVE_SCHEMA = "go-edge-production-archive-v2"
PROBE_LABEL = "go-edge-runtime.probe=offline-release-smoke-v1"
RUN_LABEL_NAME = "go-edge-runtime.offline-release-run"
OWNER_LABEL_NAME = "go-edge-runtime.offline-release-owner"
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
RUN_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{12}\Z")
CONTAINER_ID = re.compile(r"[0-9a-f]{64}\Z")
CONTAINER_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}\Z")
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
FIXTURE_MEMBERS = (
    "source/integration/functions/main/index.ts",
    "source/integration/functions/hello/index.ts",
)
SCRIPT_SOURCE_PATH = "scripts/offline_release_smoke.py"
RUNNING_VERIFIER_SOURCES = {
    SCRIPT_SOURCE_PATH: lambda: Path(__file__).resolve(),
    "scripts/finalize_production_release.py": lambda: (
        Path(__file__).resolve().with_name("finalize_production_release.py")
    ),
    "scripts/engine_image_attestation.py": lambda: (
        Path(__file__).resolve().with_name("engine_image_attestation.py")
    ),
    "scripts/release_host_runtime.py": lambda: Path(
        release_host_runtime.__file__
    ).resolve(),
    "scripts/release_python.sh": lambda: (
        Path(__file__).resolve().with_name("release_python.sh")
    ),
    "scripts/release_python_launcher.go": lambda: (
        Path(__file__).resolve().with_name("release_python_launcher.go")
    ),
}
DOCKER_CLI = "/usr/bin/docker"
DOCKER_CONFIG = "/usr/share/empty"
RENAME_NOREPLACE = 1
ABSENCE_RECHECKS = 20
ABSENCE_MAX_OBSERVATIONS = 40
ABSENCE_RECHECK_DELAY_SECONDS = 0.1
ABSENCE_MIN_SPAN_NS = 1_800_000_000
STOP_EXIT_CODES = (0, 15, 143)
HANDLED_SIGNALS = tuple(
    signum for signum in (
        signal.SIGINT, signal.SIGTERM,
        getattr(signal, "SIGHUP", None), getattr(signal, "SIGQUIT", None),
    ) if signum is not None
)
HEALTH_FETCH_TIMEOUT_MS = 1_000
HELLO_FETCH_TIMEOUT_MS = 30_000
DOCKER_INFO_TEMPLATE = (
    '{"id":{{json .ID}},"name":{{json .Name}},'
    '"root":{{json .DockerRootDir}},'
    '"server_version":{{json .ServerVersion}}}'
)
CONTAINER_COMMAND = [
    "start", "--main-service", "/app/functions/main", "--port", "9000",
    "--max-parallelism", "2",
]
UNEXPECTED_LOG = re.compile(
    r"\bpanic(?:ked)?\b|panicked\s+at|\bfatal(?:\s+error)?\b|"
    r"\boom\b|\boom[- ]?kill(?:ed)?\b|out\s+of\s+memory|"
    r"segmentation\s+fault|\bsegfault\b|uncaught|\bruntime\s+failed\b|"
    r"worker\s+boot(?:strap)?\s+(?:error|failed|failure)|"
    r"failed\s+to\s+(?:boot|bootstrap)|bootstrap\s+(?:error|failed|failure)",
    re.IGNORECASE,
)


class SmokeError(RuntimeError):
    pass


class SmokeInterrupted(SmokeError):
    pass


def require(condition: Any, message: str) -> None:
    if not condition:
        raise SmokeError(message)


def utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode()


def validate_source_inventory(value: Any) -> dict[str, dict[str, Any]]:
    require(type(value) is dict and bool(value),
            "production structured source inventory is missing")
    require("." in value, "production source inventory omits workspace root")
    for name, record in value.items():
        require(type(name) is str and bool(name),
                "production source inventory path is invalid")
        if name == ".":
            require(type(record) is dict and record.get("kind") == "directory",
                    "production source root record is invalid")
        else:
            pure = PurePosixPath(name)
            require(not pure.is_absolute() and ".." not in pure.parts
                    and "." not in pure.parts and pure.as_posix() == name,
                    f"production source path is not canonical: {name}")
        require(type(record) is dict,
                f"production source record is invalid: {name}")
        kind = record.get("kind")
        expected_fields = {
            "regular": {"kind", "mode", "sha256"},
            "symlink": {"kind", "mode", "sha256", "target_sha256"},
            "directory": {"kind", "mode"},
        }.get(kind)
        require(expected_fields is not None and set(record) == expected_fields,
                f"production source record fields differ: {name}")
        require(type(record["mode"]) is int and 0 <= record["mode"] <= 0o7777,
                f"production source mode is invalid: {name}")
        if kind != "directory":
            require(type(record["sha256"]) is str
                    and SHA256.fullmatch(record["sha256"]),
                    f"production source content hash is invalid: {name}")
        if kind == "symlink":
            require(type(record["target_sha256"]) is str
                    and SHA256.fullmatch(record["target_sha256"]),
                    f"production symlink target hash is invalid: {name}")
        if name != ".":
            parent = PurePosixPath(name).parent.as_posix()
            require(parent in value and value[parent].get("kind") == "directory",
                    f"production source parent directory is missing: {name}")
    return value


def source_content_hashes(source_inventory: dict[str, dict[str, Any]]) -> dict[str, str]:
    validate_source_inventory(source_inventory)
    return {name: record["sha256"] for name, record in source_inventory.items()
            if record["kind"] != "directory"}


def strict_json(data: bytes, label: str) -> Any:
    def reject_constant(value: str) -> None:
        raise SmokeError(f"non-finite JSON value in {label}: {value}")

    def parse_float(value: str) -> float:
        parsed = float(value)
        if not math.isfinite(parsed):
            raise SmokeError(f"non-finite JSON value in {label}: {value}")
        return parsed

    def pairs(items: Iterable[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise SmokeError(f"duplicate JSON key in {label}: {key}")
            result[key] = value
        return result

    try:
        return json.loads(
            data.decode("utf-8"), object_pairs_hook=pairs,
            parse_constant=reject_constant, parse_float=parse_float,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise SmokeError(f"invalid JSON in {label}: {error}") from error


def safe_relative(value: Any, label: str) -> Path:
    require(type(value) is str and bool(value), f"{label} path is missing")
    require(
        not any(character in value for character in ("\x00", "\r", "\n", "\\")),
        f"{label} path contains unsafe characters",
    )
    path = Path(value)
    pure = PurePosixPath(value)
    require(
        not path.is_absolute() and not pure.is_absolute()
        and ".." not in pure.parts and "." not in pure.parts
        and pure.as_posix() == value,
        f"{label} path is unsafe: {value}",
    )
    return path


def _release_finalizer() -> Any:
    """Load the authoritative release schema only after its source is bound."""
    try:
        from scripts import finalize_production_release as finalizer
    except ImportError:  # Direct execution with scripts/ as sys.path[0].
        import finalize_production_release as finalizer  # type: ignore
    return finalizer


def _portable_buildx_check(
    finalizer: Any, value: Any, run_state: Any, run_id: str,
) -> dict[str, Any]:
    """Validate captured Buildx evidence without using this host's path or UID."""
    require(type(run_state) is dict and set(run_state) == {
        "schema", "run_id", "name", "path", "builder", "parent",
        "directory", "initial_inventory", "final_inventory", "limits",
        "disposition",
    }, "formal Buildx state fields differ")
    require(
        run_state["schema"] == finalizer.BUILDX_STATE_SCHEMA
        and run_state["run_id"] == run_id
        and run_state["builder"] == "default"
        and run_state["disposition"]
        == "preserved_for_independent_verification",
        "formal Buildx state fields differ",
    )

    def absolute_path(raw: Any, label: str) -> PurePosixPath:
        require(
            type(raw) is str and raw.startswith("/")
            and not any(character in raw for character in "\x00\r\n"),
            f"{label} path is invalid",
        )
        path = PurePosixPath(raw)
        require(
            path.is_absolute() and path.as_posix() == raw
            and "." not in path.parts and ".." not in path.parts,
            f"{label} path is not canonical",
        )
        return path

    parent = run_state["parent"]
    directory = run_state["directory"]
    expected_metadata_fields = {
        "path", "type", "uid", "gid", "mode", "device", "inode",
    }
    require(
        type(parent) is dict and set(parent) == expected_metadata_fields
        and type(directory) is dict and set(directory) == expected_metadata_fields,
        "formal Buildx state directory metadata differs",
    )
    parent_path = absolute_path(parent["path"], "formal Buildx parent")
    directory_path = absolute_path(
        directory["path"], "formal Buildx directory",
    )
    require(
        parent_path.name == "reports" and parent_path.parent != PurePosixPath("/")
        and directory_path.parent == parent_path,
        "formal Buildx state workspace path differs",
    )
    suffix = sha256_bytes(
        ("go-edge-release-buildx-v1\0" + run_id).encode()
    )
    expected_name = f".go-edge-buildx-{run_id}-{suffix}"
    require(
        run_state["name"] == expected_name
        and run_state["path"] == (parent_path / expected_name).as_posix()
        and directory_path.as_posix() == run_state["path"],
        "formal Buildx state path differs",
    )
    directory_uid = directory.get("uid")
    for label, record, expected_path in (
        ("parent", parent, parent_path),
        ("directory", directory, directory_path),
    ):
        require(
            record["path"] == expected_path.as_posix()
            and record["type"] == "directory"
            and type(record["uid"]) is int and record["uid"] >= 0
            and record["uid"] == directory_uid
            and type(record["gid"]) is int and record["gid"] >= 0
            and type(record["device"]) is int and record["device"] >= 0
            and type(record["inode"]) is int and record["inode"] > 0
            and type(record["mode"]) is str
            and re.fullmatch(r"[0-7]{4}", record["mode"]) is not None,
            f"formal Buildx state {label} metadata is invalid",
        )
        mode = int(record["mode"], 8)
        require(
            mode == 0o700 if label == "directory" else mode & 0o022 == 0,
            f"formal Buildx state {label} mode is unsafe",
        )

    def inventory(record: Any, label: str) -> dict[str, Any]:
        require(type(record) is dict and set(record) == {
            "schema", "entry_count", "total_file_bytes", "entries", "sha256",
        }, f"{label} fields differ")
        entries = record["entries"]
        require(
            record["schema"] == finalizer.BUILDX_INVENTORY_SCHEMA
            and type(entries) is dict and list(entries) == sorted(entries)
            and type(record["entry_count"]) is int
            and record["entry_count"] == len(entries)
            and record["entry_count"] <= finalizer.BUILDX_MAX_ENTRIES
            and type(record["total_file_bytes"]) is int
            and 0 <= record["total_file_bytes"]
            <= finalizer.BUILDX_MAX_FILE_BYTES,
            f"{label} counts are invalid",
        )
        total = 0
        for name, node in entries.items():
            path = PurePosixPath(name) if type(name) is str else None
            require(
                path is not None and name and not path.is_absolute()
                and path.as_posix() == name
                and "." not in path.parts and ".." not in path.parts,
                f"{label} entry path is invalid",
            )
            require(type(node) is dict, f"{label} entry metadata is invalid: {name}")
            kind = node.get("kind")
            fields = {"kind", "uid", "gid", "mode", "device", "inode"}
            if kind == "regular":
                fields |= {"size_bytes", "sha256"}
            require(
                kind in ("regular", "directory") and set(node) == fields
                and type(node["uid"]) is int and node["uid"] == directory_uid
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
                    and 0 <= node["size_bytes"] <= finalizer.BUILDX_MAX_FILE_BYTES
                    and type(node["sha256"]) is str
                    and SHA256.fullmatch(node["sha256"]) is not None,
                    f"{label} file metadata is invalid: {name}",
                )
                total += node["size_bytes"]
        require(
            total == record["total_file_bytes"]
            and record["sha256"] == sha256_bytes(canonical(entries)),
            f"{label} aggregate differs",
        )
        return record

    initial = inventory(
        run_state["initial_inventory"], "formal Buildx initial inventory",
    )
    final = inventory(
        run_state["final_inventory"], "formal Buildx final inventory",
    )
    require(
        initial["entry_count"] == 0 and initial["total_file_bytes"] == 0
        and initial["entries"] == {}
        and final["entry_count"] > 0
        and final["entries"].get(".lock", {}).get("kind") == "regular"
        and final["entries"][".lock"].get("size_bytes") == 0
        and final["entries"][".lock"].get("sha256") == sha256_bytes(b"")
        and final["entries"].get("activity", {}).get("kind") == "directory"
        and final["entries"].get("activity/default", {}).get("kind")
        == "regular"
        and final["entries"]["activity/default"].get("size_bytes", 0) > 0
        and final["entries"].get("defaults", {}).get("kind") == "directory"
        and final["entries"].get("instances", {}).get("kind") == "directory"
        and run_state["limits"] == {
            "max_entries": finalizer.BUILDX_MAX_ENTRIES,
            "max_file_bytes": finalizer.BUILDX_MAX_FILE_BYTES,
        },
        "formal Buildx state lifecycle evidence is invalid",
    )

    require(type(value) is dict and set(value) == {
        "schema", "status", "run_id", "path", "observed_at",
        "run_state_sha256", "directory", "inventory",
    }, "independent Buildx state verification fields differ")
    require(
        value["schema"] == finalizer.BUILDX_CHECK_SCHEMA
        and value["status"] == "passed"
        and value["run_id"] == run_id
        and value["path"] == run_state["path"]
        and value["run_state_sha256"]
        == sha256_bytes(finalizer.canonical(run_state).encode())
        and value["directory"] == directory
        and value["inventory"] == final,
        "independent Buildx state verification differs from the run",
    )
    return value


def _portable_trusted_buildx_executable(value: Any, label: str) -> dict[str, Any]:
    """Validate the recorded fixed Buildx executable without reading this host."""
    node_fields = {
        "path", "type", "uid", "gid", "mode", "device", "inode",
    }
    require(
        type(value) is dict and set(value) == {
            "path", "resolved_path", "selector", "target",
        },
        f"{label} identity fields differ",
    )
    selector = value["selector"]
    target = value["target"]
    require(
        type(selector) is dict and set(selector) == node_fields
        and type(target) is dict and set(target) == node_fields | {"sha256"},
        f"{label} metadata fields differ",
    )
    fixed_path = "/usr/libexec/docker/cli-plugins/docker-buildx"
    require(
        value["path"] == fixed_path and value["resolved_path"] == fixed_path
        and selector == {key: target[key] for key in node_fields}
        and selector["path"] == fixed_path and selector["type"] == "regular"
        and type(selector["uid"]) is int and selector["uid"] == 0
        and type(selector["gid"]) is int and selector["gid"] >= 0
        and type(selector["device"]) is int and selector["device"] >= 0
        and type(selector["inode"]) is int and selector["inode"] > 0
        and type(selector["mode"]) is str
        and re.fullmatch(r"[0-7]{4}", selector["mode"]) is not None
        and int(selector["mode"], 8) & 0o111 != 0
        and int(selector["mode"], 8) & 0o022 == 0
        and type(target["sha256"]) is str
        and SHA256.fullmatch(target["sha256"]) is not None,
        f"{label} is invalid",
    )
    return value


def _producer_fixed_environment(
    run: dict[str, Any], cwd: PurePosixPath, host_runtime: dict[str, Any],
) -> dict[str, str]:
    """Recover and validate the producer base environment from signed data."""
    policy = host_runtime.get("environment_policy")
    policy_fields = {
        "schema", "fixed_environment", "fixed_environment_sha256",
        "allowed_step_overrides", "cleared_exact", "cleared_prefixes",
        "cleared_proxy_names_casefolded", "passthrough_across_python_launcher",
    }
    require(
        type(policy) is dict and set(policy) == policy_fields
        and policy.get("schema") == "go-edge-release-environment-policy-v1",
        "host runtime environment policy fields differ",
    )
    fixed = policy.get("fixed_environment")
    require(
        type(fixed) is dict
        and all(type(key) is str and type(value) is str for key, value in fixed.items())
        and policy.get("fixed_environment_sha256")
        == release_host_runtime.digest_json(fixed)
        and policy.get("allowed_step_overrides")
        == sorted(release_host_runtime.ALLOWED_STEP_OVERRIDES)
        and policy.get("cleared_exact")
        == sorted(release_host_runtime.FORBIDDEN_EXACT)
        and policy.get("cleared_prefixes")
        == list(release_host_runtime.FORBIDDEN_PREFIXES)
        and policy.get("cleared_proxy_names_casefolded")
        == sorted(release_host_runtime.PROXY_NAMES)
        and policy.get("passthrough_across_python_launcher")
        == sorted(release_host_runtime.PASSTHROUGH_NAMES),
        "host runtime environment policy differs",
    )
    account = fixed.get("USER")
    source_sha256 = run.get("source_sha256")
    launcher_sha256 = (
        source_sha256.get(release_host_runtime.LAUNCHER_RELATIVE)
        if type(source_sha256) is dict else None
    )
    expected = {
        "PATH": release_host_runtime.FIXED_PATH,
        "HOME": str(release_host_runtime.DOCKER_CONFIG),
        "USER": account, "LOGNAME": account,
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
        "DOCKER_HOST": release_host_runtime.DOCKER_HOST,
        "DOCKER_CONFIG": str(release_host_runtime.DOCKER_CONFIG),
        "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPYCACHEPREFIX": "/dev/null",
        "PYTHONNOUSERSITE": "1",
        "GO_EDGE_RELEASE_PYTHON_POLICY": release_host_runtime.PYTHON_POLICY,
        "GO_EDGE_RELEASE_PYTHON_LAUNCHER": (
            cwd / release_host_runtime.LAUNCHER_RELATIVE
        ).as_posix(),
        "GO_EDGE_RELEASE_PYTHON_LAUNCHER_SHA256": launcher_sha256,
        "GO_EDGE_RELEASE_DOCKER_HOST_MODE": "default",
        "AWS_PAGER": "", "AWS_CA_BUNDLE": str(release_host_runtime.AWS_CA_BUNDLE),
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
        "AWS_CLI_AUTO_PROMPT": "off",
    }
    require(
        type(account) is str and bool(account)
        and not any(character in account for character in "\x00\r\n")
        and type(launcher_sha256) is str
        and SHA256.fullmatch(launcher_sha256) is not None
        and fixed == expected,
        "host runtime fixed producer environment differs",
    )
    return fixed


def _validate_portable_host_runtime(
    run: dict[str, Any], cwd: PurePosixPath,
) -> dict[str, Any]:
    """Validate the host contract as self-contained producer evidence."""
    value = run.get("host_runtime")
    require(
        type(value) is dict and set(value) == {
            "schema", "python", "docker", "aws", "host_tools",
            "environment_policy", "contract_sha256",
        }
        and value.get("schema") == release_host_runtime.SCHEMA,
        "host runtime contract fields differ",
    )
    unhashed = dict(value)
    contract_sha256 = unhashed.pop("contract_sha256")
    require(
        type(contract_sha256) is str
        and SHA256.fullmatch(contract_sha256) is not None
        and contract_sha256 == release_host_runtime.digest_json(unhashed),
        "host runtime contract hash differs",
    )
    python = value.get("python")
    require(
        type(python) is dict and set(python) == {
            "interpreter", "launcher", "launcher_rebuild", "environment_cli",
            "shell", "argv_prefix", "flags",
        }
        and python.get("argv_prefix") == release_host_runtime.LAUNCHER_ARGV
        and python.get("flags") == {
            "no_site": True, "no_user_site": True,
            "dont_write_bytecode": True, "pycache_prefix": "/dev/null",
        },
        "host runtime Python contract differs",
    )
    launcher = python.get("launcher")
    launcher_source = launcher.get("source") if type(launcher) is dict else None
    source_sha256 = run.get("source_sha256")
    require(
        type(launcher) is dict
        and launcher.get("path") == release_host_runtime.LAUNCHER_RELATIVE
        and type(source_sha256) is dict
        and launcher.get("sha256")
        == source_sha256.get(release_host_runtime.LAUNCHER_RELATIVE)
        and type(launcher_source) is dict
        and launcher_source.get("path")
        == release_host_runtime.LAUNCHER_SOURCE_RELATIVE
        and launcher_source.get("sha256")
        == source_sha256.get(release_host_runtime.LAUNCHER_SOURCE_RELATIVE),
        "host runtime launcher differs from the run source",
    )
    docker = value.get("docker")
    require(
        type(docker) is dict and set(docker) == {
            "cli", "compose_plugin", "buildx_plugin", "endpoint", "resolution",
            "client", "daemon", "compose", "buildx",
        }
        and all(type(docker[name]) is dict for name in (
            "cli", "compose_plugin", "buildx_plugin", "endpoint", "resolution",
            "client", "daemon", "compose", "buildx",
        )),
        "host runtime Docker contract fields differ",
    )
    buildx = docker["buildx"]
    require(
        set(buildx) == {"path", "version", "schema_version", "vendor"}
        and buildx.get("path")
        == "/usr/libexec/docker/cli-plugins/docker-buildx"
        and type(buildx.get("version")) is str and bool(buildx["version"]),
        "host runtime Buildx plugin record differs",
    )
    _portable_trusted_buildx_executable(
        docker["buildx_plugin"], "host runtime Buildx plugin executable",
    )
    require(
        type(value.get("aws")) is dict
        and set(value["aws"]) == {
            "cli", "path_alias_evidence", "ca_bundle", "invocation_path",
            "environment",
        }
        and type(value.get("host_tools")) is dict
        and set(value["host_tools"]) == set(release_host_runtime.REQUIRED_HOST_TOOLS),
        "host runtime supporting tool contract differs",
    )
    _producer_fixed_environment(run, cwd, value)
    return value


def _portable_step_overrides(
    cwd: PurePosixPath, run_id: str, overrides: Any,
) -> dict[str, str]:
    require(
        type(overrides) is dict
        and overrides == {
            "RUN_BENCHMARK": "1",
            "BUILDX_CONFIG": overrides.get("BUILDX_CONFIG"),
            "BUILDX_BUILDER": "default",
        },
        "release step environment override is invalid",
    )
    suffix = hashlib.sha256(
        ("go-edge-release-buildx-v1\0" + run_id).encode(),
    ).hexdigest()
    expected = (
        cwd / "reports"
        / f"{release_host_runtime.BUILDX_STATE_PREFIX}{run_id}-{suffix}"
    ).as_posix()
    require(
        overrides["BUILDX_CONFIG"] == expected,
        "formal Buildx config path is invalid",
    )
    return dict(overrides)


def _validate_portable_core_environment(
    run: dict[str, Any], core: dict[str, Any], cwd: PurePosixPath,
    overrides: dict[str, str], host_runtime: dict[str, Any],
) -> None:
    identity = run.get("expected_aws_identity")
    region = identity.get("region") if type(identity) is dict else None
    profile = run.get("aws_profile")
    require(
        type(region) is str and bool(region) and profile == "default",
        "run AWS environment binding is invalid",
    )
    fixed = _producer_fixed_environment(run, cwd, host_runtime)
    base = dict(fixed)
    base["GO_EDGE_RELEASE_PARENT_ENVIRONMENT_NAMES"] = ""

    def portable_base(root: Any, actual_region: Any, actual_profile: Any) -> dict[str, str]:
        require(
            str(root) == cwd.as_posix()
            and actual_region == region and actual_profile == profile,
            "release step producer context differs",
        )
        return dict(base)

    def portable_overrides(root: Any, actual: Any) -> dict[str, str]:
        require(str(root) == cwd.as_posix(), "release step producer cwd differs")
        return _portable_step_overrides(cwd, run["run_id"], actual)

    validator_globals = dict(
        release_host_runtime.validate_step_environment.__globals__,
    )
    validator_globals["base_environment"] = portable_base
    validator_globals["validate_step_overrides"] = portable_overrides
    validator = types.FunctionType(
        release_host_runtime.validate_step_environment.__code__,
        validator_globals,
        release_host_runtime.validate_step_environment.__name__,
        release_host_runtime.validate_step_environment.__defaults__,
        release_host_runtime.validate_step_environment.__closure__,
    )
    try:
        validator(
            core.get("environment"), cwd.as_posix(), region, profile, overrides,
        )
    except release_host_runtime.RuntimeTrustError as error:
        raise SmokeError(f"core command environment differs: {error}") from error


def _portable_core_buildx_row(
    finalizer: Any, run: Any, run_id: str,
) -> tuple[dict[str, Any], dict[str, Any], Any, Any]:
    """Bind captured Buildx state to the producer core command, portably."""
    commands = run.get("commands") if type(run) is dict else None
    require(type(commands) is list, "run command journal is invalid")
    core_rows = [
        row for row in commands
        if type(row) is dict and row.get("name") == "core"
    ]
    require(
        len(core_rows) == 1,
        "run command journal does not contain exactly one core command",
    )
    core = core_rows[0]
    expected_fields = set(finalizer.COMMAND_BASE_FIELDS) | {
        "environment_overrides", "buildx_state", "entrypoint",
    }
    require(set(core) == expected_fields, "core command fields differ")
    require(
        core.get("argv") == [
            "/bin/bash", "--noprofile", "--norc", "scripts/verify.sh",
        ],
        "core command argv differs from the production command contract",
    )
    state = core.get("buildx_state")
    require(type(state) is dict, "formal Buildx state is missing")

    raw_cwd = core.get("cwd")
    require(
        type(raw_cwd) is str and raw_cwd.startswith("/")
        and not any(character in raw_cwd for character in "\x00\r\n"),
        "core command cwd is invalid",
    )
    cwd = PurePosixPath(raw_cwd)
    require(
        cwd.is_absolute() and cwd.as_posix() == raw_cwd
        and "." not in cwd.parts and ".." not in cwd.parts,
        "core command cwd is not canonical",
    )
    parent = state.get("parent")
    require(
        type(parent) is dict
        and parent.get("path") == (cwd / "reports").as_posix(),
        "formal Buildx state parent is not bound to the core cwd",
    )
    require(
        core.get("environment_overrides") == {
            "RUN_BENCHMARK": "1",
            "BUILDX_CONFIG": state.get("path"),
            "BUILDX_BUILDER": "default",
        },
        "core command Buildx environment binding differs",
    )
    snapshot = run.get("source_snapshot_sha256")
    host_runtime = _validate_portable_host_runtime(run, cwd)
    require(
        type(core.get("exit_code")) is int and core["exit_code"] == 0,
        "core command contains a failure",
    )
    require(core.get("source_unchanged") is True, "source changed during core command")
    require(
        type(snapshot) is str and SHA256.fullmatch(snapshot) is not None
        and core.get("source_snapshot_before_sha256") == snapshot
        and core.get("source_snapshot_after_sha256") == snapshot,
        "core command source snapshot differs",
    )
    require(
        core.get("host_runtime_sha256") == host_runtime["contract_sha256"],
        "core command host runtime differs",
    )
    entrypoint = core.get("entrypoint")
    source_sha256 = run.get("source_sha256")
    require(
        type(entrypoint) is dict
        and set(entrypoint) == {
            "path", "sha256", "size_bytes", "mtime", "mtime_ns",
        }
        and entrypoint.get("path") == "scripts/verify.sh"
        and type(source_sha256) is dict
        and entrypoint.get("sha256") == source_sha256.get("scripts/verify.sh")
        and type(entrypoint.get("size_bytes")) is int
        and not isinstance(entrypoint["size_bytes"], bool)
        and entrypoint["size_bytes"] > 0
        and type(entrypoint.get("mtime_ns")) is int
        and not isinstance(entrypoint["mtime_ns"], bool)
        and entrypoint["mtime_ns"] >= 0
        and type(entrypoint.get("mtime")) is str
        and TIMESTAMP.fullmatch(entrypoint["mtime"]) is not None,
        "core command entrypoint differs",
    )
    _validate_portable_core_environment(
        run, core, cwd, core["environment_overrides"], host_runtime,
    )
    try:
        started = finalizer.parse_release_time(
            core.get("started_at"), "core command start",
        )
        finished = finalizer.parse_release_time(
            core.get("finished_at"), "core command finish",
        )
    except finalizer.FinalizeError as error:
        raise SmokeError(str(error)) from error
    require(started <= finished, "core command timeline is reversed")
    return core, state, started, finished


def _validate_portable_buildx_inspect_value(
    finalizer: Any, value: Any, run: Any, run_id: str,
    state: dict[str, Any], core_started: Any, core_finished: Any,
) -> dict[str, Any]:
    """Validate Buildx inspection semantics from captured evidence alone."""
    expected_schema = getattr(finalizer, "BUILDX_INSPECT_SCHEMA", None)
    require(
        expected_schema == "go-edge-buildx-inspect-v2",
        "running finalizer has no supported Buildx inspection schema",
    )
    require(type(value) is dict and set(value) == {
        "schema", "status", "started_at", "finished_at", "observed_at",
        "run_id", "requested", "commands", "exit_codes", "plugin",
        "stdout", "stderr", "stdout_sha256", "stderr_sha256", "parsed",
    }, "Buildx inspection artifact fields differ")
    require(
        value["schema"] == expected_schema
        and value["status"] == "passed" and value["run_id"] == run_id,
        "Buildx inspection identity differs",
    )
    require(value["requested"] == {
        "builder": "default", "config_path": state.get("path"),
        "docker_host": "unix:///var/run/docker.sock",
        "docker_config": "/usr/share/empty",
    }, "Buildx inspection request differs")
    prefix = [
        "/usr/bin/docker", "--host", "unix:///var/run/docker.sock",
        "--config", "/usr/share/empty", "buildx",
    ]
    require(
        value["commands"] == {
            "version": [*prefix, "version"],
            "inspect": [*prefix, "inspect", "default"],
        }
        and value["exit_codes"] == {"version": 0, "inspect": 0},
        "Buildx inspection command differs",
    )
    stdout = value["stdout"]
    stderr = value["stderr"]
    require(
        type(stdout) is str and 0 < len(stdout.encode()) <= 1024 * 1024
        and type(stderr) is str and stderr == ""
        and value["stdout_sha256"] == sha256_bytes(stdout.encode())
        and value["stderr_sha256"] == sha256_bytes(stderr.encode())
        and SHA256.fullmatch(value["stdout_sha256"] or "") is not None
        and SHA256.fullmatch(value["stderr_sha256"] or "") is not None,
        "Buildx inspection output digest differs",
    )
    try:
        parsed = finalizer.parse_buildx_inspect_output(stdout)
    except finalizer.FinalizeError as error:
        raise SmokeError(str(error)) from error
    require(
        value["parsed"] == parsed
        and parsed["name"] == "default" and parsed["driver"] == "docker"
        and parsed["nodes"] == [{
            "name": "default", "endpoint": "default", "status": "running",
            "buildkit_version": parsed["nodes"][0]["buildkit_version"],
            "platforms": parsed["nodes"][0]["platforms"],
        }]
        and parsed["nodes"][0]["buildkit_version"]
        and "linux/amd64" in parsed["nodes"][0]["platforms"],
        "Buildx inspection parsed builder differs",
    )

    plugin = value["plugin"]
    require(type(plugin) is dict and set(plugin) == {
        "version", "commit", "raw", "raw_sha256",
        "version_stdout", "version_stderr",
        "version_stdout_sha256", "version_stderr_sha256",
        "executable", "executable_size_bytes",
    }, "Buildx inspection plugin fields differ")
    raw_version = plugin.get("raw")
    match = re.fullmatch(
        r"github\.com/docker/buildx\s+(v[^\s]+)\s+([0-9a-f]{7,64})\s*",
        raw_version if type(raw_version) is str else "",
    )
    host_runtime = run.get("host_runtime") if type(run) is dict else None
    docker_runtime = (
        host_runtime.get("docker") if type(host_runtime) is dict else None
    )
    buildx_runtime = (
        docker_runtime.get("buildx") if type(docker_runtime) is dict else None
    )
    host_executable = (
        docker_runtime.get("buildx_plugin")
        if type(docker_runtime) is dict else None
    )
    require(
        match is not None and plugin["version"] == match.group(1)
        and plugin["commit"] == match.group(2)
        and plugin["raw_sha256"] == sha256_bytes(raw_version.encode())
        and plugin["version_stdout"] == raw_version
        and plugin["version_stderr"] == ""
        and plugin["version_stdout_sha256"] == plugin["raw_sha256"]
        and plugin["version_stderr_sha256"] == sha256_bytes(b"")
        and type(buildx_runtime) is dict
        and plugin["version"] == buildx_runtime.get("version"),
        "Buildx inspection plugin differs from the host runtime",
    )

    executable = plugin["executable"]
    node_fields = {
        "path", "type", "uid", "gid", "mode", "device", "inode",
    }
    require(
        type(executable) is dict and set(executable) == {
            "path", "resolved_path", "selector", "target",
        },
        "Buildx plugin executable identity fields differ",
    )
    selector = executable["selector"]
    target = executable["target"]
    require(
        type(selector) is dict and set(selector) == node_fields
        and type(target) is dict and set(target) == node_fields | {"sha256"},
        "Buildx plugin executable metadata fields differ",
    )
    fixed_path = "/usr/libexec/docker/cli-plugins/docker-buildx"
    common_target = {key: target[key] for key in node_fields}
    require(
        executable == host_executable
        and executable["path"] == fixed_path
        and executable["resolved_path"] == fixed_path
        and selector == common_target
        and selector["path"] == fixed_path
        and selector["type"] == "regular"
        and type(selector["uid"]) is int and selector["uid"] == 0
        and type(selector["gid"]) is int and selector["gid"] >= 0
        and type(selector["device"]) is int and selector["device"] >= 0
        and type(selector["inode"]) is int and selector["inode"] > 0
        and type(selector["mode"]) is str
        and re.fullmatch(r"[0-7]{4}", selector["mode"]) is not None
        and int(selector["mode"], 8) & 0o111 != 0
        and int(selector["mode"], 8) & 0o022 == 0
        and type(target["sha256"]) is str
        and SHA256.fullmatch(target["sha256"]) is not None
        and type(plugin["executable_size_bytes"]) is int
        and not isinstance(plugin["executable_size_bytes"], bool)
        and plugin["executable_size_bytes"] > 0,
        "Buildx plugin executable differs from the host runtime",
    )
    try:
        started = finalizer.parse_release_time(
            value["started_at"], "Buildx inspection start",
        )
        observed = finalizer.parse_release_time(
            value["observed_at"], "Buildx inspection observation",
        )
        finished = finalizer.parse_release_time(
            value["finished_at"], "Buildx inspection finish",
        )
    except finalizer.FinalizeError as error:
        raise SmokeError(str(error)) from error
    require(
        core_started <= started <= observed <= finished <= core_finished,
        "Buildx inspection is outside the core command",
    )
    return value


def validate_buildx_inspect_evidence(
    checksums: dict[str, str], manifest: Any, run: Any, run_id: str,
    raw: bytes, record: dict[str, Any],
) -> dict[str, Any]:
    """Bind supplied Buildx bytes to run and archive records, portably."""
    finalizer = _release_finalizer()
    _core, state, core_started, core_finished = _portable_core_buildx_row(
        finalizer, run, run_id,
    )
    artifacts = run.get("artifacts") if type(run) is dict else None
    core_artifacts = artifacts.get("core") if type(artifacts) is dict else None
    require(type(core_artifacts) is list, "run core artifact inventory is missing")
    artifact_rows = [
        row for row in core_artifacts
        if type(row) is dict and row.get("path") == "reports/buildx-inspect.json"
    ]
    require(
        len(artifact_rows) == 1,
        "run has no unique Buildx inspection artifact",
    )
    artifact = artifact_rows[0]
    require(
        set(artifact) == finalizer.CORE_ARTIFACT_FIELDS
        and artifact.get("stage") == "setup"
        and type(artifact.get("sha256")) is str
        and SHA256.fullmatch(artifact["sha256"]) is not None
        and type(artifact.get("size_bytes")) is int
        and not isinstance(artifact["size_bytes"], bool)
        and artifact["size_bytes"] > 0,
        "run Buildx inspection artifact record differs",
    )

    evidence = manifest.get("evidence") if type(manifest) is dict else None
    require(type(evidence) is list, "archive evidence inventory is missing")
    evidence_rows = [
        row for row in evidence
        if type(row) is dict
        and (
            row.get("source_path") == "reports/buildx-inspect.json"
            or row.get("archive_path")
            == "evidence/reports/buildx-inspect.json"
        )
    ]
    require(
        len(evidence_rows) == 1,
        "archive has no unique Buildx inspection evidence",
    )
    archived = evidence_rows[0]
    archive_name = "evidence/reports/buildx-inspect.json"
    require(
        set(archived) == {
            "source_path", "archive_path", "sha256", "size_bytes",
        }
        and archived.get("source_path") == "reports/buildx-inspect.json"
        and archived.get("archive_path") == archive_name
        and archived.get("sha256") == artifact["sha256"]
        and archived.get("size_bytes") == artifact["size_bytes"]
        and checksums.get(archive_name) == artifact["sha256"],
        "archived Buildx inspection binding differs",
    )
    require(
        record["sha256"] == artifact["sha256"]
        and record["size_bytes"] == artifact["size_bytes"],
        "archived Buildx inspection bytes differ",
    )
    value = strict_json(raw, "archived Buildx inspection")
    _validate_portable_buildx_inspect_value(
        finalizer, value, run, run_id, state, core_started, core_finished,
    )
    return {
        "sha256": record["sha256"], "size_bytes": record["size_bytes"],
        "raw": raw, "value": value,
    }


def validate_archived_buildx_inspect(
    release_root: Path, checksums: dict[str, str], manifest: Any,
    run: Any, run_id: str,
) -> dict[str, Any]:
    """Read and validate the archived Buildx inspection evidence."""
    archive_name = "evidence/reports/buildx-inspect.json"
    raw, record = stable_read(
        release_root / archive_name, "archived Buildx inspection",
    )
    return validate_buildx_inspect_evidence(
        checksums, manifest, run, run_id, raw, record,
    )


def validate_release_check_contract(
    run: Any, check: Any, *, run_manifest_sha256: str,
) -> dict[str, Any]:
    """Validate the archived check's exact schema and independent Buildx proof."""
    finalizer = _release_finalizer()
    for label, value, mode, fields in (
        ("run", run, "run", finalizer.RUN_MANIFEST_FIELDS),
        ("check", check, "check", finalizer.CHECK_MANIFEST_FIELDS),
    ):
        require(type(value) is dict, f"{label} manifest is not an object")
        require(set(value) == fields, f"{label} manifest fields differ")
        require(
            value.get("schema") == finalizer.RELEASE_SCHEMA,
            f"{label} manifest schema is invalid",
        )
        require(value.get("mode") == mode, f"{label} manifest mode is invalid")
        require(value.get("status") == "passed", f"{label} manifest did not pass")
        require(
            value.get("admission") == "approved",
            f"{label} manifest admission is not approved",
        )
        require(value.get("errors") == [], f"{label} manifest contains errors")

    run_id = run.get("run_id")
    require(
        type(run_id) is str and RUN_ID.fullmatch(run_id) is not None,
        "run manifest has no valid formal run ID",
    )
    require(check.get("run_id") == run_id, "check manifest run ID differs")
    for field in (
        "schema", "run_id", "source_sha256", "source_inventory",
        "source_snapshot_sha256", "expected_aws_identity", "aws_profile",
        "candidate", "artifacts", "host_runtime", "validations",
        "admission_scope", "preconditions", "known_scope_limits",
        "reproduction_commands", "related_outputs",
    ):
        require(
            check.get(field) == run.get(field),
            f"independent check differs from the bound run: {field}",
        )
    run_inputs = run.get("inputs")
    check_inputs = check.get("inputs")
    require(
        type(run_inputs) is dict and type(check_inputs) is dict
        and set(run_inputs) == set(check_inputs),
        "independent check input set differs from the bound run",
    )
    for name in sorted(run_inputs):
        run_record = run_inputs[name]
        check_record = check_inputs[name]
        require(
            type(run_record) is dict and type(check_record) is dict,
            f"independent check input is invalid: {name}",
        )
        require(
            {key: value for key, value in run_record.items() if key != "observed_at"}
            == {
                key: value for key, value in check_record.items()
                if key != "observed_at"
            },
            f"independent check input differs from the bound run: {name}",
        )
    recorded_run_sha256 = check.get("run_manifest_sha256")
    require(
        type(run_manifest_sha256) is str
        and SHA256.fullmatch(run_manifest_sha256) is not None,
        "archived run manifest hash is invalid",
    )
    require(
        type(recorded_run_sha256) is str
        and SHA256.fullmatch(recorded_run_sha256) is not None,
        "check manifest run hash is invalid",
    )
    require(
        recorded_run_sha256 == run_manifest_sha256,
        "check manifest is not bound to the archived run manifest bytes",
    )
    run_manifest_path = safe_relative(
        check.get("run_manifest_path"), "check manifest run manifest",
    )
    require(
        run_manifest_path.parts[0] == "reports",
        "check manifest run path is outside reports",
    )

    try:
        run_started = finalizer.parse_release_time(
            run.get("started_at"), "run.started_at",
        )
        run_finished = finalizer.parse_release_time(
            run.get("finished_at"), "run.finished_at",
        )
        check_started = finalizer.parse_release_time(
            check.get("started_at"), "check.started_at",
        )
        check_finished = finalizer.parse_release_time(
            check.get("finished_at"), "check.finished_at",
        )
    except finalizer.FinalizeError as error:
        raise SmokeError(str(error)) from error
    require(
        run_started <= run_finished <= check_started <= check_finished,
        "run/check manifest timeline is inconsistent",
    )
    core, run_state, core_started, core_finished = _portable_core_buildx_row(
        finalizer, run, run_id,
    )
    require(
        run_started <= core_started <= core_finished <= run_finished,
        "core command is outside the run window",
    )
    try:
        buildx = _portable_buildx_check(
            finalizer, check.get("buildx_state_verification"),
            run_state, run_id,
        )
        observed_at = finalizer.parse_release_time(
            buildx["observed_at"], "independent Buildx observation",
        )
    except finalizer.FinalizeError as error:
        raise SmokeError(str(error)) from error
    require(
        check_started <= observed_at <= check_finished,
        "independent Buildx observation is outside the check window",
    )
    return buildx


def stable_read(path: Path, label: str) -> tuple[bytes, dict[str, Any]]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SmokeError(f"cannot open {label}: {error}") from error
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode), f"{label} is not a regular file")
        chunks: list[bytes] = []
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            chunks.append(block)
        after = os.fstat(descriptor)
        data = b"".join(chunks)
        identity = (
            before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
            before.st_ctime_ns,
        )
        require(
            identity == (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                after.st_ctime_ns,
            )
            and len(data) == before.st_size,
            f"{label} changed while it was read",
        )
        return data, {
            "sha256": sha256_bytes(data), "size_bytes": len(data),
            "mtime_ns": before.st_mtime_ns, "device": before.st_dev,
            "inode": before.st_ino, "mode": stat.S_IMODE(before.st_mode),
        }
    finally:
        os.close(descriptor)


def parse_checksums(release_root: Path) -> tuple[dict[str, str], dict[str, Any]]:
    checksum_path = release_root / "SHA256SUMS"
    raw, checksum_record = stable_read(checksum_path, "SHA256SUMS")
    try:
        text = raw.decode("utf-8")
    except UnicodeError as error:
        raise SmokeError("SHA256SUMS is not UTF-8") from error
    require(text.endswith("\n"), "SHA256SUMS has no final newline")
    rows: dict[str, str] = {}
    for index, line in enumerate(text.splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, f"invalid SHA256SUMS row {index}")
        digest, raw_name = match.groups()
        relative = safe_relative(raw_name, f"SHA256SUMS row {index}")
        name = relative.as_posix()
        require(name not in rows and name != "SHA256SUMS", f"duplicate checksum path: {name}")
        rows[name] = digest
    require(rows and list(rows) == sorted(rows), "SHA256SUMS rows are empty or unsorted")

    actual_files: set[str] = set()
    for path in release_root.rglob("*"):
        require(not path.is_symlink(), f"release archive contains a symlink: {path}")
        if path.is_file():
            name = path.relative_to(release_root).as_posix()
            if name != "SHA256SUMS":
                actual_files.add(name)
        else:
            require(path.is_dir(), f"release archive contains a non-file entry: {path}")
    require(set(rows) == actual_files, "SHA256SUMS file inventory differs from the archive")
    for name, expected in rows.items():
        _data, record = stable_read(release_root / name, f"release file {name}")
        require(record["sha256"] == expected, f"release checksum differs: {name}")
    return rows, checksum_record


def archive_contract(
    release_root: Path, checksums: dict[str, str], checksum_record: dict[str, Any],
    expected_sha256sums_sha256: str, *, bind_running_verifier: bool = True,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    require(
        type(expected_sha256sums_sha256) is str
        and SHA256.fullmatch(expected_sha256sums_sha256),
        "independent SHA256SUMS digest is invalid",
    )

    require(
        checksum_record["sha256"] == expected_sha256sums_sha256,
        "SHA256SUMS differs from the independently supplied digest",
    )
    manifest_path = release_root / "archive-manifest.json"
    raw, manifest_file = stable_read(manifest_path, "archive manifest")
    require(
        checksums.get("archive-manifest.json") == manifest_file["sha256"],
        "archive manifest is not bound by SHA256SUMS",
    )
    manifest = strict_json(raw, "archive manifest")
    require(type(manifest) is dict, "archive manifest is not an object")
    require(manifest.get("schema") == ARCHIVE_SCHEMA, "archive manifest schema differs")
    run_id = manifest.get("run_id")
    candidate = manifest.get("candidate_image_id")
    source_snapshot = manifest.get("source_snapshot_sha256")
    require(type(run_id) is str and RUN_ID.fullmatch(run_id), "archive run ID is invalid")
    require(type(candidate) is str and IMAGE_ID.fullmatch(candidate), "candidate image ID is invalid")
    require(
        type(source_snapshot) is str and SHA256.fullmatch(source_snapshot),
        "archive source snapshot is invalid",
    )
    require(manifest.get("verification") == "sha256sum -c SHA256SUMS", "archive verification contract differs")

    images = manifest.get("images")
    require(type(images) is dict and type(images.get("go")) is dict, "archive Go image record is missing")
    go_image = images["go"]
    require(go_image.get("id") == candidate, "archive Go image differs from candidate")
    require(go_image.get("archive") == "images/go.image.tar.gz", "archive Go image path differs")
    require(go_image.get("inspect") == "images/go.inspect.json", "archive Go inspect path differs")
    image_archive_hash = go_image.get("archive_sha256")
    require(
        type(image_archive_hash) is str and SHA256.fullmatch(image_archive_hash)
        and checksums.get("images/go.image.tar.gz") == image_archive_hash,
        "archived Go image hash differs",
    )
    inspect_raw, inspect_file = stable_read(release_root / "images/go.inspect.json", "archived Go inspect")
    require(
        checksums.get("images/go.inspect.json") == inspect_file["sha256"],
        "archived Go inspect hash differs",
    )
    inspect_value = strict_json(inspect_raw, "archived Go inspect")
    require(
        type(inspect_value) is dict and inspect_value.get("Id") == candidate,
        "archived Go inspect identity differs",
    )

    source = manifest.get("source")
    require(type(source) is dict, "archive source record is missing")
    require(source.get("path") == "source/source.tar", "archive source path differs")
    source_hash = source.get("sha256")
    require(
        type(source_hash) is str and SHA256.fullmatch(source_hash)
        and checksums.get("source/source.tar") == source_hash,
        "source archive hash differs",
    )

    run_manifest_path = release_root / "manifests/production-release-run.json"
    run_raw, run_file = stable_read(run_manifest_path, "archived production run manifest")
    require(
        checksums.get("manifests/production-release-run.json") == run_file["sha256"]
        and manifest.get("run_manifest_sha256") == run_file["sha256"],
        "production run manifest hash differs",
    )
    run = strict_json(run_raw, "archived production run manifest")
    require(type(run) is dict and run.get("run_id") == run_id, "production run ID differs")
    require(run.get("source_snapshot_sha256") == source_snapshot, "production source snapshot differs")
    check_manifest_path = release_root / "manifests/production-release-check.json"
    check_raw, check_file = stable_read(
        check_manifest_path, "archived production check manifest",
    )
    require(
        checksums.get("manifests/production-release-check.json")
        == check_file["sha256"]
        and manifest.get("check_manifest_sha256") == check_file["sha256"],
        "production check manifest hash differs",
    )
    check = strict_json(check_raw, "archived production check manifest")
    source_inventory = validate_source_inventory(run.get("source_inventory"))
    source_hashes = run.get("source_sha256")
    require(
        type(source_hashes) is dict and bool(source_hashes)
        and all(type(key) is str and type(value) is str and SHA256.fullmatch(value) for key, value in source_hashes.items()),
        "production source hash inventory is invalid",
    )
    for raw_name in source_hashes:
        require(
            safe_relative(raw_name, "production source inventory").as_posix() == raw_name,
            f"production source inventory path is not canonical: {raw_name}",
        )
    require(
        source_hashes == source_content_hashes(source_inventory),
        "production source hashes differ from its structured inventory",
    )
    require(
        sha256_bytes(canonical(source_inventory)) == source_snapshot,
        "production source aggregate differs",
    )
    require(
        type(source.get("files")) is int
        and source.get("files") == len(source_hashes),
        "source archive file count differs",
    )
    verifier_source_hash = source_hashes.get(SCRIPT_SOURCE_PATH)
    require(
        type(verifier_source_hash) is str and SHA256.fullmatch(verifier_source_hash),
        "archived offline smoke verifier hash is missing",
    )
    if bind_running_verifier:
        for relative, resolve_running in RUNNING_VERIFIER_SOURCES.items():
            _running_source, running_source_record = stable_read(
                resolve_running(), f"running offline source {relative}",
            )
            require(
                source_hashes.get(relative) == running_source_record["sha256"],
                f"running offline source differs from the archive: {relative}",
            )

    buildx_verification = validate_release_check_contract(
        run, check, run_manifest_sha256=run_file["sha256"],
    )
    buildx_inspect = validate_archived_buildx_inspect(
        release_root, checksums, manifest, run, run_id,
    )

    fixture: dict[str, bytes] = {}
    source_tar_path = release_root / "source/source.tar"
    try:
        with tarfile.open(source_tar_path, "r:") as archive:
            members = archive.getmembers()
            expected_names = [
                "source" if name == "." else f"source/{name}"
                for name in sorted(source_inventory)
            ]
            require(
                [member.name for member in members] == expected_names,
                "source archive inventory differs from the production manifest",
            )
            require(len(members) == len({member.name for member in members}), "source archive has duplicate members")
            for member in members:
                relative = "." if member.name == "source" else member.name.removeprefix("source/")
                require(
                    member.name == "source" or member.name == f"source/{relative}",
                    f"source archive path is unsafe: {member.name}",
                )
                expected = source_inventory[relative]
                require(member.mode == expected["mode"],
                        f"source archive member mode differs: {member.name}")
                if expected["kind"] == "directory":
                    require(member.isdir(),
                            f"source archive directory differs: {member.name}")
                    continue
                if expected["kind"] == "symlink":
                    require(member.issym(),
                            f"source archive symlink differs: {member.name}")
                    target_bytes = os.fsencode(member.linkname)
                    actual = {
                        "kind": "symlink", "mode": member.mode,
                        "sha256": sha256_bytes(b"symlink\0" + target_bytes),
                        "target_sha256": sha256_bytes(target_bytes),
                    }
                else:
                    require(member.isfile(), f"source archive member is not a file: {member.name}")
                    stream = archive.extractfile(member)
                    require(stream is not None, f"source archive member cannot be read: {member.name}")
                    data = stream.read()
                    actual = {"kind": "regular", "mode": member.mode,
                              "sha256": sha256_bytes(data)}
                    if member.name in FIXTURE_MEMBERS:
                        fixture[member.name] = data
                require(actual == expected,
                        f"source archive member identity differs: {member.name}")
    except (OSError, tarfile.TarError, KeyError) as error:
        raise SmokeError(f"cannot validate source archive: {error}") from error
    require(set(fixture) == set(FIXTURE_MEMBERS), "offline fixture source files are missing or are symlinks")
    return {
        "root": str(release_root),
        "run_id": run_id,
        "candidate_image_id": candidate,
        "source_snapshot_sha256": source_snapshot,
        "check_manifest_sha256": check_file["sha256"],
        "buildx_state_verification_sha256": sha256_bytes(
            canonical(buildx_verification)
        ),
        "buildx_inspect_sha256": buildx_inspect["sha256"],
        "archive_manifest_sha256": manifest_file["sha256"],
        "sha256sums_sha256": checksum_record["sha256"],
        "independently_supplied_sha256sums_sha256": expected_sha256sums_sha256,
        "sha256sums_entries": len(checksums),
        "go_image_archive_sha256": image_archive_hash,
        "archived_go_inspect_sha256": inspect_file["sha256"],
        "source_archive_sha256": source_hash,
        "fixture_sha256": {
            name: sha256_bytes(fixture[name]) for name in FIXTURE_MEMBERS
        },
        "verifier_source_sha256": verifier_source_hash,
    }, fixture


def stream_record(data: bytes) -> dict[str, Any]:
    try:
        text = data.decode("utf-8")
        return {
            "encoding": "utf-8", "text": text, "bytes": len(data),
            "sha256": sha256_bytes(data),
        }
    except UnicodeError:
        return {
            "encoding": "base64", "data": base64.b64encode(data).decode(),
            "bytes": len(data), "sha256": sha256_bytes(data),
        }


def stream_bytes(value: Any, label: str) -> bytes:
    require(type(value) is dict, f"{label} is not an object")
    encoding = value.get("encoding")
    if encoding == "utf-8":
        require(
            set(value) == {"encoding", "text", "bytes", "sha256"}
            and type(value.get("text")) is str,
            f"{label} UTF-8 fields differ",
        )
        data = value["text"].encode("utf-8")
    elif encoding == "base64":
        require(
            set(value) == {"encoding", "data", "bytes", "sha256"}
            and type(value.get("data")) is str,
            f"{label} base64 fields differ",
        )
        try:
            data = base64.b64decode(value["data"], validate=True)
        except Exception as error:
            raise SmokeError(f"{label} base64 is invalid: {error}") from error
        require(
            base64.b64encode(data).decode() == value["data"],
            f"{label} base64 is not canonical",
        )
    else:
        raise SmokeError(f"{label} encoding differs")
    require(
        type(value.get("bytes")) is int and value["bytes"] == len(data)
        and type(value.get("sha256")) is str
        and value["sha256"] == sha256_bytes(data),
        f"{label} byte evidence differs",
    )
    return data


def hash_fd(descriptor: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    offset = os.lseek(descriptor, 0, os.SEEK_CUR)
    try:
        os.lseek(descriptor, 0, os.SEEK_SET)
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            digest.update(block)
            size += len(block)
    finally:
        os.lseek(descriptor, offset, os.SEEK_SET)
    return digest.hexdigest(), size


def open_verified_image_archive(path: Path, expected_sha256: str) -> tuple[int, dict[str, Any]]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SmokeError(f"cannot open archived Go image: {error}") from error
    try:
        metadata = os.fstat(descriptor)
        require(stat.S_ISREG(metadata.st_mode), "archived Go image is not a regular file")
        actual, size = hash_fd(descriptor)
        require(size == metadata.st_size and actual == expected_sha256, "archived Go image descriptor hash differs")
        os.lseek(descriptor, 0, os.SEEK_SET)
        return descriptor, {
            "sha256_before_load": actual, "size_bytes": size,
            "device": metadata.st_dev, "inode": metadata.st_ino,
        }
    except BaseException:
        os.close(descriptor)
        raise


def verify_open_image_archive(
    descriptor: int, expected_sha256: str, opened: dict[str, Any], label: str,
) -> dict[str, Any]:
    metadata = os.fstat(descriptor)
    require(
        stat.S_ISREG(metadata.st_mode)
        and metadata.st_dev == opened["device"]
        and metadata.st_ino == opened["inode"]
        and metadata.st_size == opened["size_bytes"],
        f"{label} image archive descriptor identity differs",
    )
    actual, size = hash_fd(descriptor)
    require(
        actual == expected_sha256 and size == opened["size_bytes"],
        f"{label} image archive descriptor hash differs",
    )
    return {
        "sha256": actual, "size_bytes": size,
        "device": metadata.st_dev, "inode": metadata.st_ino,
    }


def docker_argv(expected_docker_host: str, argv: list[str]) -> list[str]:
    require(
        type(argv) is list and bool(argv) and argv[0] == "docker"
        and all(type(value) is str and value and "\x00" not in value
                for value in argv),
        "Docker command is invalid",
    )
    require(
        type(expected_docker_host) is str
        and expected_docker_host.startswith("unix:///")
        and not any(value in expected_docker_host for value in "\x00\r\n"),
        "Docker endpoint is invalid",
    )
    return [
        DOCKER_CLI, "--host", expected_docker_host,
        "--config", DOCKER_CONFIG, *argv[1:],
    ]


def docker_child_environment(expected_docker_host: str) -> dict[str, str]:
    return {
        "PATH": release_host_runtime.FIXED_PATH,
        "HOME": DOCKER_CONFIG,
        "USER": os.environ.get("USER", ""),
        "LOGNAME": os.environ.get("LOGNAME", ""),
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
        "DOCKER_HOST": expected_docker_host,
        "DOCKER_CONFIG": DOCKER_CONFIG,
    }


def _process_group_present(process_group: int) -> bool:
    try:
        os.killpg(process_group, 0)
    except ProcessLookupError:
        return False
    return True


def _terminate_process_group(
    process: subprocess.Popen[bytes], *, term_seconds: float = 2.0,
    kill_seconds: float = 2.0,
) -> tuple[bytes, bytes]:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        stdout, stderr = process.communicate(timeout=term_seconds)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            stdout, stderr = process.communicate(timeout=kill_seconds)
        except subprocess.TimeoutExpired as error:
            raise SmokeError(
                "Docker command process group survived SIGKILL deadline"
            ) from error
    if _process_group_present(process.pid):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + kill_seconds
        while (_process_group_present(process.pid)
               and time.monotonic() < deadline):
            time.sleep(0.02)
    require(
        process.returncode is not None
        and not _process_group_present(process.pid),
        "Docker command process-group cleanup is incomplete",
    )
    return stdout or b"", stderr or b""


def run_command(
    argv: list[str], timeout: float, *, stdin_fd: int | None = None,
) -> dict[str, Any]:
    started_wall = utc()
    started_ns = time.time_ns()
    started_mono = time.monotonic_ns()
    require(
        len(argv) >= 6 and argv[0] == DOCKER_CLI
        and argv[1] == "--host" and argv[3:5] == ["--config", DOCKER_CONFIG],
        "Docker command must use the fixed CLI, endpoint, and config",
    )
    expected_docker_host = argv[2]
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
                stdin=stdin_fd, start_new_session=True,
                env=docker_child_environment(expected_docker_host),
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
        code: int | None = process.returncode
        timed_out = False
        if _process_group_present(process.pid):
            _terminate_process_group(process)
            raise SmokeError("Docker command left descendants after exit")
    except subprocess.TimeoutExpired:
        require(process is not None, "Docker command was not started")
        stdout, stderr = _terminate_process_group(process)
        code, timed_out = None, True
    except BaseException:
        if process is not None and (
            process.returncode is None or _process_group_present(process.pid)
        ):
            _terminate_process_group(process)
        raise
    finished_ns = time.time_ns()
    row = {
        "argv": list(argv),
        "started_at": started_wall,
        "started_at_ns": started_ns,
        "finished_at": utc(),
        "finished_at_ns": finished_ns,
        "duration_ns": time.monotonic_ns() - started_mono,
        "exit_code": code,
        "timed_out": timed_out,
        "stdin": "verified-image-archive-fd" if stdin_fd is not None else "none",
        "stdout": stream_record(stdout),
        "stderr": stream_record(stderr),
        "combined_nul_sha256": sha256_bytes(stdout + b"\0" + stderr),
    }
    return row


COMMAND_FIELDS = {
    "argv", "started_at", "started_at_ns", "finished_at", "finished_at_ns",
    "duration_ns", "exit_code", "timed_out", "stdin", "stdout", "stderr",
    "combined_nul_sha256",
}


def logical_docker_argv(row: dict[str, Any]) -> list[str]:
    argv = row.get("argv")
    require(
        type(argv) is list and len(argv) >= 6
        and argv[0] == DOCKER_CLI and argv[1] == "--host"
        and type(argv[2]) is str and argv[2].startswith("unix:///")
        and not any(value in argv[2] for value in "\x00\r\n")
        and argv[3:5] == ["--config", DOCKER_CONFIG]
        and all(type(value) is str and value and "\x00" not in value
                for value in argv),
        "persisted Docker command does not use the fixed runtime",
    )
    return ["docker", *argv[5:]]


def validate_command_record(row: Any, label: str) -> tuple[bytes, bytes]:
    require(type(row) is dict and set(row) == COMMAND_FIELDS, f"{label} fields differ")
    require(
        type(row.get("argv")) is list and bool(row["argv"])
        and all(type(item) is str and item and "\x00" not in item for item in row["argv"]),
        f"{label} argv is invalid",
    )
    logical_docker_argv(row)
    require(
        type(row.get("started_at")) is str and TIMESTAMP.fullmatch(row["started_at"])
        and type(row.get("finished_at")) is str and TIMESTAMP.fullmatch(row["finished_at"])
        and type(row.get("started_at_ns")) is int
        and type(row.get("finished_at_ns")) is int
        and row["started_at_ns"] <= row["finished_at_ns"]
        and type(row.get("duration_ns")) is int and row["duration_ns"] >= 0,
        f"{label} timing is invalid",
    )
    require(type(row.get("timed_out")) is bool, f"{label} timeout flag differs")
    if row["timed_out"]:
        require(row.get("exit_code") is None, f"{label} timed-out exit code differs")
    else:
        require(type(row.get("exit_code")) is int, f"{label} exit code type differs")
    require(
        row.get("stdin") in {"none", "verified-image-archive-fd"},
        f"{label} stdin evidence differs",
    )
    require(
        row.get("stdin") == "none"
        or logical_docker_argv(row) == ["docker", "image", "load"],
        f"{label} unexpectedly consumed the verified archive descriptor",
    )
    stdout = stream_bytes(row.get("stdout"), f"{label}.stdout")
    stderr = stream_bytes(row.get("stderr"), f"{label}.stderr")
    require(
        row.get("combined_nul_sha256") == sha256_bytes(stdout + b"\0" + stderr),
        f"{label} combined stream hash differs",
    )
    return stdout, stderr


def validate_all_command_records(
    value: Any, label: str = "report", expected_docker_host: str | None = None,
) -> None:
    if type(value) is dict:
        if "argv" in value and "stdout" in value and "stderr" in value:
            validate_command_record(value, label)
            if expected_docker_host is not None:
                require(
                    value["argv"][2] == expected_docker_host,
                    f"{label} Docker endpoint differs",
                )
            return
        for key, child in value.items():
            validate_all_command_records(
                child, f"{label}.{key}", expected_docker_host,
            )
    elif type(value) is list:
        for index, child in enumerate(value):
            validate_all_command_records(
                child, f"{label}[{index}]", expected_docker_host,
            )


def text_stream(row: dict[str, Any], name: str) -> str:
    stream = row.get(name)
    require(type(stream) is dict and stream.get("encoding") == "utf-8", f"command {name} is not UTF-8")
    text = stream.get("text")
    require(type(text) is str, f"command {name} text is missing")
    return text


def successful(row: dict[str, Any], label: str, *, stderr_empty: bool = True) -> str:
    validate_command_record(row, label)
    require(
        row.get("timed_out") is False and type(row.get("exit_code")) is int
        and row.get("exit_code") == 0,
        f"{label} failed",
    )
    stdout = text_stream(row, "stdout")
    stderr = text_stream(row, "stderr")
    if stderr_empty:
        require(stderr == "", f"{label} wrote stderr")
    return stdout


def docker_json_one(row: dict[str, Any], label: str) -> dict[str, Any]:
    raw = successful(row, label)
    value = strict_json(raw.encode(), label)
    require(type(value) is list and len(value) == 1 and type(value[0]) is dict, f"{label} did not return one object")
    return value[0]


def parse_id_inventory(row: dict[str, Any], label: str, pattern: re.Pattern[str]) -> list[str]:
    stdout = successful(row, label)
    require(stdout == "" or stdout.endswith("\n"), f"{label} has no final newline")
    values = stdout[:-1].split("\n") if stdout else []
    require(all(values), f"{label} contains an empty row")
    require(len(values) == len(set(values)), f"{label} contains duplicate IDs")
    require(all(pattern.fullmatch(value) for value in values), f"{label} contains an invalid ID")
    return sorted(values)


def validate_owned_inspect(
    value: dict[str, Any], candidate: str, name: str, fixture_root: Path,
    run_id: str, owner_token: str,
) -> dict[str, Any]:
    container_id = value.get("Id")
    state = value.get("State")
    config = value.get("Config")
    host = value.get("HostConfig")
    mounts = value.get("Mounts")
    restart_count = value.get("RestartCount")
    networks = (value.get("NetworkSettings") or {}).get("Networks")
    require(type(container_id) is str and CONTAINER_ID.fullmatch(container_id), "smoke container ID is invalid")
    require(value.get("Name") == f"/{name}", "smoke container name differs")
    require(value.get("Image") == candidate, "smoke container image differs")
    require(type(config) is dict and config.get("Image") == candidate, "smoke configured image differs")
    require(config.get("Cmd") == CONTAINER_COMMAND, "smoke container command differs")
    labels = config.get("Labels")
    require(
        type(labels) is dict and labels.get("go-edge-runtime.probe") == "offline-release-smoke-v1"
        and labels.get(RUN_LABEL_NAME) == run_id
        and labels.get(OWNER_LABEL_NAME) == owner_token,
        "smoke container labels differ",
    )
    environment = config.get("Env")
    require(type(environment) is list and all(type(item) is str for item in environment), "smoke environment is invalid")
    policy = [item for item in environment if item.startswith("EDGE_RUNTIME_LOOPBACK_POLICY=")]
    require(policy == ["EDGE_RUNTIME_LOOPBACK_POLICY=required"], "loopback policy environment differs")
    require(type(host) is dict, "smoke HostConfig is missing")
    require(host.get("Init") is True, "smoke container does not use Docker init")
    require(host.get("NetworkMode") == "none", "smoke container network mode differs")
    require(
        type(host.get("NanoCpus")) is int
        and host.get("NanoCpus") == 2_000_000_000,
        "smoke CPU limit differs",
    )
    require(
        type(host.get("Memory")) is int and host.get("Memory") == 1024 ** 3,
        "smoke memory limit differs",
    )
    require(type(host.get("PidsLimit")) is int and host.get("PidsLimit") == 256, "smoke PID limit differs")
    require(host.get("AutoRemove") is False, "smoke container unexpectedly auto-removes")
    require(host.get("PortBindings") in (None, {}), "smoke container publishes a port")
    require(host.get("CapAdd") == ["NET_ADMIN"], "smoke container capabilities differ")
    require(type(mounts) is list and len(mounts) == 1 and type(mounts[0]) is dict, "smoke fixture mount differs")
    mount = mounts[0]
    require(
        mount.get("Type") == "bind" and mount.get("Source") == str(fixture_root)
        and mount.get("Destination") == "/app/functions" and mount.get("RW") is False,
        "smoke fixture mount contract differs",
    )
    require(
        type(networks) is dict and set(networks) == {"none"}
        and type(networks.get("none")) is dict,
        "smoke container network attachment differs",
    )
    require(type(state) is dict, "smoke container state is missing")
    require(
        all(type(state.get(name)) is bool for name in (
            "Running", "Paused", "Restarting", "OOMKilled", "Dead",
        ))
        and type(state.get("Pid")) is int
        and type(state.get("ExitCode")) is int
        and type(state.get("Error")) is str,
        "smoke container state types differ",
    )
    require(type(restart_count) is int, "smoke container restart count type differs")
    return {
        "id": container_id,
        "name": name,
        "image_id": candidate,
        "command": list(CONTAINER_COMMAND),
        "network_mode": "none",
        "init": True,
        "limits": {"nano_cpus": 2_000_000_000, "memory_bytes": 1024 ** 3, "pids_limit": 256},
        "cap_add": ["NET_ADMIN"],
        "fixture_mount": {"source": str(fixture_root), "destination": "/app/functions", "read_only": True},
        "restart_count": restart_count,
        "owner_token": owner_token,
        "state": {
            key: state.get(key) for key in (
                "Status", "Running", "Paused", "Restarting", "OOMKilled",
                "Dead", "Pid", "ExitCode", "Error", "StartedAt", "FinishedAt",
            )
        },
    }


def validate_launch_inspect(
    value: dict[str, Any], candidate: str, name: str, fixture_root: Path,
    run_id: str, owner_token: str,
) -> dict[str, Any]:
    projection = validate_owned_inspect(
        value, candidate, name, fixture_root, run_id, owner_token,
    )
    state = value["State"]
    require(
        state.get("Running") is True and state.get("Paused") is False
        and state.get("Restarting") is False and state.get("OOMKilled") is False
        and state.get("Dead") is False and state.get("Pid") > 0
        and state.get("ExitCode") == 0 and state.get("Error") == ""
        and value.get("RestartCount") == 0,
        "smoke container launch state is unhealthy",
    )
    return projection


def exact_absence(row: dict[str, Any], ref: str, label: str) -> dict[str, Any]:
    validate_command_record(row, label)
    stdout = text_stream(row, "stdout")
    stderr = text_stream(row, "stderr")
    expected = f"Error response from daemon: No such container: {ref}\n"
    passed = (
        row.get("timed_out") is False and type(row.get("exit_code")) is int
        and row.get("exit_code") == 1
        and stdout == "[]\n" and stderr == expected
    )
    require(passed, f"{label} did not prove typed container absence")
    return {"reference": ref, "expected_stderr": expected, "pass": True, "command": row}


def valid_docker_time(value: Any, *, allow_zero: bool = False) -> bool:
    if type(value) is not str:
        return False
    if allow_zero and value == "0001-01-01T00:00:00Z":
        return True
    return re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z", value,
    ) is not None and not value.startswith("0001-")


def final_state(value: dict[str, Any], container_id: str) -> dict[str, Any]:
    require(value.get("Id") == container_id, "final container ID differs")
    state = value.get("State")
    require(type(state) is dict, "final container state is missing")
    restart_count = value.get("RestartCount")
    passed = (
        state.get("Running") is False and state.get("Paused") is False
        and state.get("Restarting") is False and state.get("OOMKilled") is False
        and state.get("Dead") is False and type(state.get("ExitCode")) is int
        and state.get("ExitCode") in set(STOP_EXIT_CODES)
        and type(state.get("Pid")) is int
        and state.get("Pid") == 0
        and state.get("Error") == "" and type(restart_count) is int
        and restart_count == 0
        and valid_docker_time(state.get("StartedAt"))
        and valid_docker_time(state.get("FinishedAt"))
    )
    require(passed, "smoke container final state is unhealthy")
    return {
        "running": state.get("Running"), "paused": state.get("Paused"),
        "restarting": state.get("Restarting"), "oom_killed": state.get("OOMKilled"),
        "dead": state.get("Dead"), "exit_code": state.get("ExitCode"),
        "error": state.get("Error"), "restart_count": restart_count,
        "expected_exit_codes_after_explicit_stop": list(STOP_EXIT_CODES),
        "started_at": state.get("StartedAt"), "finished_at": state.get("FinishedAt"),
        "pass": True,
    }


def write_fixture(root: Path, fixture: dict[str, bytes]) -> Path:
    functions = root / "functions"
    for member in FIXTURE_MEMBERS:
        relative = Path(member).relative_to("source/integration/functions")
        target = functions / relative
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target.write_bytes(fixture[member])
        target.chmod(0o444)
        require(sha256_bytes(target.read_bytes()) == sha256_bytes(fixture[member]), f"fixture write differs: {member}")
    return functions


def require_path_absent(path: Path, label: str) -> None:
    """Require an exact lstat ENOENT result, including for broken symlinks."""
    try:
        os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError as error:
        raise SmokeError(f"cannot prove {label} absence: {error}") from error
    raise SmokeError(f"{label} remains: {path}")


def eval_request(url: str, timeout_ms: int) -> str:
    require(type(timeout_ms) is int and 1 <= timeout_ms <= 120_000, "eval request timeout is invalid")
    return (
        "const r=await fetch(" + json.dumps(url) + ","
        f"{{signal:AbortSignal.timeout({timeout_ms})}});"
        "console.log(JSON.stringify({status:r.status,body:await r.text()}));"
    )


def response_value(row: dict[str, Any], label: str) -> dict[str, Any]:
    stdout = successful(row, label)
    require(stdout.endswith("\n") and stdout.count("\n") == 1, f"{label} stdout differs")
    value = strict_json(stdout.encode(), label)
    require(type(value) is dict and set(value) == {"status", "body"}, f"{label} response fields differ")
    return value


def serialized_report(report: dict[str, Any]) -> bytes:
    return json.dumps(
        report, indent=2, sort_keys=True, allow_nan=False,
    ).encode("utf-8") + b"\n"


def _renameat2_noreplace(
    source_directory: int, source: str,
    target_directory: int, target: str,
) -> None:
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


def _require_bound_parent(
    path: Path, descriptor: int, identity: tuple[int, int],
) -> None:
    try:
        opened = os.fstat(descriptor)
        lexical = os.stat(path, follow_symlinks=False)
    except OSError as error:
        raise SmokeError(f"cannot revalidate output parent: {error}") from error
    require(
        stat.S_ISDIR(opened.st_mode) and stat.S_ISDIR(lexical.st_mode)
        and (opened.st_dev, opened.st_ino) == identity
        and (lexical.st_dev, lexical.st_ino) == identity,
        "output parent identity changed",
    )


def write_report(
    path: Path, report: dict[str, Any],
    *, before_publish: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Durably publish a read-only report without replacing any existing path."""
    path = Path(os.path.abspath(path))
    require(path.name not in {"", ".", ".."}, "output filename is invalid")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent = path.parent
    require(
        parent.resolve(strict=True) == parent
        and parent.is_dir() and not parent.is_symlink(),
        "output parent is not a real directory",
    )
    destination = path.name
    resolved_path = path
    temporary = f".{destination}.{os.getpid()}.{os.urandom(12).hex()}.tmp"
    before_parent = os.stat(parent, follow_symlinks=False)
    parent_descriptor = os.open(
        parent,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    descriptor: int | None = None
    temporary_identity: tuple[int, int] | None = None

    try:
        opened_parent = os.fstat(parent_descriptor)
        after_parent = os.stat(parent, follow_symlinks=False)
        parent_identity = (opened_parent.st_dev, opened_parent.st_ino)
        require(
            stat.S_ISDIR(before_parent.st_mode)
            and stat.S_ISDIR(opened_parent.st_mode)
            and stat.S_ISDIR(after_parent.st_mode)
            and (before_parent.st_dev, before_parent.st_ino) == parent_identity
            and (after_parent.st_dev, after_parent.st_ino) == parent_identity,
            "output parent identity is unsafe",
        )
        require_path_absent(
            Path(f"/proc/self/fd/{parent_descriptor}") / destination,
            "output",
        )
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(temporary, flags, 0o400, dir_fd=parent_descriptor)
        temporary_stat = os.fstat(descriptor)
        temporary_identity = (temporary_stat.st_dev, temporary_stat.st_ino)
        for _attempt in range(3):
            if before_publish is not None:
                before_publish()
            data = serialized_report(report)
            os.lseek(descriptor, 0, os.SEEK_SET)
            os.ftruncate(descriptor, 0)
            written = 0
            while written < len(data):
                written += os.write(descriptor, data[written:])
            os.fchmod(descriptor, 0o444)
            os.fsync(descriptor)
            if before_publish is None:
                break
            before = data
            before_publish()
            if serialized_report(report) == before:
                break
        else:
            raise SmokeError("report changed repeatedly before atomic publish")
        require(
            serialized_report(report) == data,
            "report changed after its final serialization",
        )
        os.close(descriptor)
        descriptor = None
        _require_bound_parent(parent, parent_descriptor, parent_identity)
        current_temporary = os.stat(
            temporary, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        require(
            stat.S_ISREG(current_temporary.st_mode)
            and (current_temporary.st_dev, current_temporary.st_ino)
            == temporary_identity,
            "temporary report identity changed",
        )
        try:
            _renameat2_noreplace(
                parent_descriptor, temporary,
                parent_descriptor, destination,
            )
        except FileExistsError as error:
            raise SmokeError(
                f"output appeared during write: {resolved_path}",
            ) from error
        os.fsync(parent_descriptor)
        published_stat = os.stat(
            destination, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        require(
            stat.S_ISREG(published_stat.st_mode)
            and (published_stat.st_dev, published_stat.st_ino)
            == temporary_identity
            and stat.S_IMODE(published_stat.st_mode) == 0o444,
            "published report mode differs",
        )
        _require_bound_parent(parent, parent_descriptor, parent_identity)
        published_stat = os.stat(
            destination, dir_fd=parent_descriptor, follow_symlinks=False,
        )
        require(
            stat.S_ISREG(published_stat.st_mode)
            and (published_stat.st_dev, published_stat.st_ino)
            == temporary_identity,
            "published report was replaced",
        )
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent_descriptor)
    require(temporary_identity is not None, "published report identity is missing")
    return {
        "device": temporary_identity[0], "inode": temporary_identity[1],
        "sha256": sha256_bytes(data), "size_bytes": len(data), "mode": 0o444,
    }


def inventory(
    execute: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    containers_row = execute(
        ["docker", "container", "ls", "--all", "--no-trunc", "--quiet"], 20,
    )
    images_row = execute(
        ["docker", "image", "ls", "--all", "--no-trunc", "--quiet"], 20,
    )
    containers = parse_id_inventory(containers_row, "Docker container inventory", CONTAINER_ID)
    images = parse_id_inventory(images_row, "Docker image inventory", IMAGE_ID)
    return {
        "container_ids": containers, "image_ids": images,
        "containers_command": containers_row, "images_command": images_row,
    }


def daemon_identity(execute: Callable[..., dict[str, Any]]) -> dict[str, Any]:
    info_row = execute(["docker", "info", "--format", DOCKER_INFO_TEMPLATE], 20)
    raw = successful(info_row, "Docker daemon identity")
    value = strict_json(raw.encode(), "Docker daemon identity")
    require(type(value) is dict and set(value) == {"id", "name", "root", "server_version"}, "Docker daemon identity fields differ")
    require(
        all(type(value[name]) is str and bool(value[name]) for name in value),
        "Docker daemon identity values are invalid",
    )
    context_row = execute(["docker", "context", "show"], 20)
    context_stdout = successful(context_row, "Docker context")
    require(
        context_stdout.endswith("\n") and context_stdout.count("\n") == 1
        and "\r" not in context_stdout,
        "Docker context output differs",
    )
    context = context_stdout[:-1]
    require(context, "Docker context is invalid")
    return {
        "identity": value,
        "info_command": info_row,
        "context": context,
        "context_command": context_row,
        "environment": {
            "DOCKER_HOST": os.environ.get("DOCKER_HOST"),
            "DOCKER_CONTEXT": os.environ.get("DOCKER_CONTEXT"),
            "DOCKER_TLS_VERIFY": os.environ.get("DOCKER_TLS_VERIFY"),
        },
    }


def unexpected_log_lines(stdout: str, stderr: str) -> list[str]:
    findings: list[str] = []
    for source, content in (
        ("stdout", stdout), ("stderr", stderr),
        ("stdout+stderr", stdout + stderr),
        ("stderr+stdout", stderr + stdout),
    ):
        findings.extend(
            f"{source}:{line}" for line in content.splitlines()
            if UNEXPECTED_LOG.search(line)
        )
    return findings


def logs_evidence(row: dict[str, Any], label: str) -> dict[str, Any]:
    validate_command_record(row, label)
    require(
        row.get("timed_out") is False
        and type(row.get("exit_code")) is int and row.get("exit_code") == 0,
        f"{label} command failed",
    )
    stdout = text_stream(row, "stdout")
    stderr = text_stream(row, "stderr")
    findings = unexpected_log_lines(stdout, stderr)
    return {"command": row, "unexpected_lines": findings, "pass": findings == []}


REQUIRED_CHECKS = {
    "release_archive_verified", "empty_image_container_inventory",
    "candidate_loaded_by_id", "network_none_launch_contract",
    "loopback_health_and_worker", "logs_clean",
    "container_lifecycle_healthy", "container_cleanup", "fixture_removed",
    "daemon_identity_stable", "archive_unchanged",
}


def append_error(report: dict[str, Any], message: Any) -> None:
    text = str(message) or repr(message)
    if text not in report["errors"]:
        report["errors"].append(text)


def exact_id_stdout(row: dict[str, Any], container_id: str, label: str) -> None:
    stdout = successful(row, label)
    require(stdout == container_id + "\n", f"{label} stdout differs")


def inspect_reference(
    execute: Callable[..., dict[str, Any]], reference: str, label: str,
) -> tuple[dict[str, Any] | None, dict[str, Any], dict[str, Any] | None]:
    row = execute(["docker", "container", "inspect", reference], 20)
    if (
        row.get("timed_out") is False
        and type(row.get("exit_code")) is int and row.get("exit_code") == 0
    ):
        return docker_json_one(row, label), row, None
    return None, row, exact_absence(row, reference, label)


def cleanup_owned_container(
    *, report: dict[str, Any], value: dict[str, Any],
    execute: Callable[..., dict[str, Any]], candidate: str, name: str,
    fixture_root: Path, run_id: str, owner_token: str,
) -> dict[str, Any]:
    projection = validate_owned_inspect(
        value, candidate, name, fixture_root, run_id, owner_token,
    )
    container_id = projection["id"]
    operation: dict[str, Any] = {
        "container_id": container_id, "ownership": projection,
        "stop": None, "final_inspect": None, "final_state": None,
        "logs": None, "remove": None, "lifecycle_pass": True,
        "cleanup_pass": False, "errors": [],
    }

    def operation_error(message: Any) -> None:
        text = str(message) or repr(message)
        if text not in operation["errors"]:
            operation["errors"].append(text)
        append_error(report, f"container {container_id}: {text}")

    state = value["State"]
    if state.get("Running") is True:
        stop_row = None
        stop_pass = False
        try:
            stop_row = execute(
                ["docker", "stop", "--time", "20", container_id], 40,
            )
            exact_id_stdout(stop_row, container_id, "smoke container stop")
            stop_pass = True
        except BaseException as error:
            operation_error(f"stop: {error}")
        operation["stop"] = {"command": stop_row, "pass": stop_pass}
    else:
        operation_error("container was not running before the explicit stop")

    try:
        final_value, final_row, absence = inspect_reference(
            execute, container_id, "final smoke inspect",
        )
        operation["final_inspect"] = {
            "command": final_row, "absence": absence,
            "present": final_value is not None,
        }
        if final_value is None:
            operation_error("container disappeared before final state capture")
        else:
            validate_owned_inspect(
                final_value, candidate, name, fixture_root, run_id, owner_token,
            )
            try:
                operation["final_state"] = final_state(final_value, container_id)
            except BaseException as error:
                current = final_value.get("State") or {}
                operation["final_state"] = {
                    "running": current.get("Running"),
                    "paused": current.get("Paused"),
                    "restarting": current.get("Restarting"),
                    "oom_killed": current.get("OOMKilled"),
                    "dead": current.get("Dead"),
                    "exit_code": current.get("ExitCode"),
                    "error": current.get("Error"),
                    "restart_count": final_value.get("RestartCount"),
                    "expected_exit_codes_after_explicit_stop": list(STOP_EXIT_CODES),
                    "started_at": current.get("StartedAt"),
                    "finished_at": current.get("FinishedAt"),
                    "pass": False,
                }
                operation_error(f"final state: {error}")
    except BaseException as error:
        operation_error(f"final inspect: {error}")

    try:
        logs_row = execute(["docker", "logs", container_id], 30)
        operation["logs"] = logs_evidence(logs_row, "final smoke logs")
        if operation["logs"]["pass"] is not True:
            operation_error("final logs contain an unexpected runtime failure")
    except BaseException as error:
        operation_error(f"final logs: {error}")

    try:
        remove_row = execute(
            ["docker", "container", "rm", "--force", container_id], 30,
        )
        exact_id_stdout(remove_row, container_id, "smoke container force-remove")
        operation["remove"] = {"command": remove_row, "pass": True}
        operation["cleanup_pass"] = True
    except BaseException as error:
        operation_error(f"force-remove: {error}")
        if operation["remove"] is None:
            operation["remove"] = {"command": locals().get("remove_row"), "pass": False}

    operation["lifecycle_pass"] = (
        operation["stop"] is not None
        and operation["stop"]["pass"] is True
        and type(operation["final_state"]) is dict
        and operation["final_state"].get("pass") is True
        and type(operation["logs"]) is dict
        and operation["logs"].get("pass") is True
        and operation["errors"] == []
    )
    return operation


def bounded_container_cleanup(
    *, report: dict[str, Any], execute: Callable[..., dict[str, Any]],
    sleep: Callable[[float], None], monotonic_ns: Callable[[], int],
    candidate: str, name: str, fixture_root: Path, run_id: str,
    owner_token: str, launch_container_id: str | None,
) -> dict[str, Any]:
    started_ns = monotonic_ns()
    last_activity_ns = started_ns
    known_ids: set[str] = set()
    if launch_container_id is not None:
        known_ids.add(launch_container_id)
    removed_ids: set[str] = set()
    foreign: list[dict[str, Any]] = []
    operations: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    quiet = 0

    label_argv = [
        "docker", "container", "ls", "--all", "--no-trunc", "--quiet",
        "--filter", f"label={PROBE_LABEL}",
        "--filter", f"label={RUN_LABEL_NAME}={run_id}",
        "--filter", f"label={OWNER_LABEL_NAME}={owner_token}",
    ]

    for number in range(1, ABSENCE_MAX_OBSERVATIONS + 1):
        observation: dict[str, Any] = {
            "number": number, "observed_at_ns": monotonic_ns(),
            "name": None, "known_ids": [], "labels": None,
            "owned_ids": [], "foreign_ids": [], "clean": False,
        }
        present: dict[str, dict[str, Any]] = {}
        references = [name] + sorted(known_ids - {name})
        for reference in references:
            try:
                value, row, absence = inspect_reference(
                    execute, reference, f"cleanup observation {number} {reference}",
                )
                record = {
                    "reference": reference, "command": row,
                    "absence": absence, "present": value is not None,
                }
                if reference == name:
                    observation["name"] = record
                else:
                    observation["known_ids"].append(record)
                if value is not None:
                    present[value.get("Id", reference)] = value
            except BaseException as error:
                append_error(report, f"cleanup observation {number}: {error}")
                observation["foreign_ids"].append(reference)

        try:
            label_row = execute(label_argv, 20)
            label_ids = parse_id_inventory(
                label_row, f"cleanup label observation {number}", CONTAINER_ID,
            )
            observation["labels"] = {
                "command": label_row, "container_ids": label_ids,
            }
            for container_id in label_ids:
                known_ids.add(container_id)
                if container_id not in present:
                    try:
                        value, row, absence = inspect_reference(
                            execute, container_id,
                            f"cleanup label inspect {number} {container_id}",
                        )
                        observation["known_ids"].append({
                            "reference": container_id, "command": row,
                            "absence": absence, "present": value is not None,
                        })
                        if value is not None:
                            present[container_id] = value
                    except BaseException as error:
                        append_error(report, f"cleanup label inspect: {error}")
                        observation["foreign_ids"].append(container_id)
        except BaseException as error:
            append_error(report, f"cleanup label inventory: {error}")
            observation["foreign_ids"].append("label-inventory-error")

        owned_now: list[tuple[str, dict[str, Any]]] = []
        for container_id, value in present.items():
            try:
                validate_owned_inspect(
                    value, candidate, name, fixture_root, run_id, owner_token,
                )
                known_ids.add(container_id)
                observation["owned_ids"].append(container_id)
                if container_id not in removed_ids:
                    owned_now.append((container_id, value))
            except BaseException as error:
                finding = {"container_id": container_id, "error": str(error)}
                if finding not in foreign:
                    foreign.append(finding)
                observation["foreign_ids"].append(container_id)
                append_error(
                    report,
                    f"refusing to delete unowned container {container_id}: {error}",
                )

        if owned_now:
            quiet = 0
            last_activity_ns = monotonic_ns()
            for container_id, value in owned_now:
                operation = cleanup_owned_container(
                    report=report, value=value, execute=execute,
                    candidate=candidate, name=name, fixture_root=fixture_root,
                    run_id=run_id, owner_token=owner_token,
                )
                operations.append(operation)
                if operation["cleanup_pass"] is True:
                    removed_ids.add(container_id)
        else:
            clean = not observation["foreign_ids"] and not present
            if observation.get("labels") is not None:
                clean = clean and observation["labels"]["container_ids"] == []
            observation["clean"] = clean
            quiet = quiet + 1 if clean else 0
        observations.append(observation)

        span_ns = monotonic_ns() - last_activity_ns
        if quiet >= ABSENCE_RECHECKS and span_ns >= ABSENCE_MIN_SPAN_NS:
            break
        if number < ABSENCE_MAX_OBSERVATIONS:
            sleep(ABSENCE_RECHECK_DELAY_SECONDS)

    final_id_absence = None
    if launch_container_id is not None:
        try:
            _value, row, absence = inspect_reference(
                execute, launch_container_id, "final removed smoke container ID",
            )
            require(_value is None, "final smoke container ID is still present")
            final_id_absence = absence
        except BaseException as error:
            append_error(report, f"final ID absence: {error}")
    final_name_absence = None
    try:
        value, row, absence = inspect_reference(
            execute, name, "final removed smoke container name",
        )
        require(value is None, "final smoke container name is still present")
        final_name_absence = absence
    except BaseException as error:
        append_error(report, f"final name absence: {error}")
    final_label_absence = None
    try:
        label_row = execute(label_argv, 20)
        label_ids = parse_id_inventory(
            label_row, "final offline smoke label inventory", CONTAINER_ID,
        )
        require(label_ids == [], "offline smoke label residue remains")
        final_label_absence = {
            "container_ids": label_ids, "command": label_row, "pass": True,
        }
    except BaseException as error:
        append_error(report, f"final label absence: {error}")

    finished_ns = monotonic_ns()
    pass_value = (
        quiet >= ABSENCE_RECHECKS
        and finished_ns - last_activity_ns >= ABSENCE_MIN_SPAN_NS
        and foreign == []
        and all(row["cleanup_pass"] is True for row in operations)
        and final_name_absence is not None
        and final_label_absence is not None
        and (launch_container_id is None or final_id_absence is not None)
    )
    return {
        "started_at_ns": started_ns, "finished_at_ns": finished_ns,
        "minimum_quiet_span_ns": ABSENCE_MIN_SPAN_NS,
        "quiet_observations_required": ABSENCE_RECHECKS,
        "quiet_observations": quiet,
        "observations": observations, "operations": operations,
        "owned_ids": sorted(known_ids), "removed_ids": sorted(removed_ids),
        "foreign": foreign, "id_absence": final_id_absence,
        "name_absence": final_name_absence,
        "label_absence": final_label_absence, "pass": pass_value,
    }


def validate_daemon_environment(expected_docker_host: str) -> dict[str, Any]:
    require(
        type(expected_docker_host) is str
        and expected_docker_host.startswith("unix:///")
        and not any(character in expected_docker_host for character in "\x00\r\n"),
        "expected Docker host must be an absolute unix socket URI",
    )
    actual = os.environ.get("DOCKER_HOST")
    context_override = os.environ.get("DOCKER_CONTEXT")
    require(actual == expected_docker_host, "DOCKER_HOST differs from the explicit isolated daemon")
    require(context_override in (None, ""), "DOCKER_CONTEXT must be unset for isolated-daemon proof")
    require(
        os.environ.get("DOCKER_TLS_VERIFY") in (None, ""),
        "DOCKER_TLS_VERIFY must be unset for a unix-socket isolated daemon",
    )
    return {
        "DOCKER_HOST": actual, "DOCKER_CONTEXT": context_override,
        "DOCKER_TLS_VERIFY": os.environ.get("DOCKER_TLS_VERIFY"),
    }


def run_smoke(
    release_root: Path, output: Path, *,
    expected_sha256sums_sha256: str,
    expected_docker_host: str,
    execute: Callable[..., dict[str, Any]] = run_command,
    sleep: Callable[[float], None] = time.sleep,
    monotonic_ns: Callable[[], int] = time.monotonic_ns,
) -> dict[str, Any]:
    underlying_execute = execute

    def fixed_execute(
        argv: list[str], timeout: float, *, stdin_fd: int | None = None,
    ) -> dict[str, Any]:
        """Force every Docker child through the fixed CLI and endpoint."""
        return underlying_execute(
            docker_argv(expected_docker_host, argv), timeout,
            stdin_fd=stdin_fd,
        )

    execute = fixed_execute
    original_release_root = Path(release_root)
    require(not original_release_root.is_symlink(), "release root must not be a symlink")
    release_root = original_release_root.resolve()
    original_output = Path(output)
    require(
        original_output.name not in {"", ".", ".."},
        "output filename is invalid",
    )
    require(
        not original_output.exists() and not original_output.is_symlink(),
        f"output already exists: {original_output}",
    )
    output = original_output.parent.resolve() / original_output.name
    require(release_root.is_dir(), "release root is not a directory")
    try:
        output.relative_to(release_root)
    except ValueError:
        pass
    else:
        raise SmokeError("offline smoke output must be outside the finalized release")
    require_path_absent(output, "output")
    require(
        type(expected_sha256sums_sha256) is str
        and SHA256.fullmatch(expected_sha256sums_sha256),
        "independent SHA256SUMS digest is invalid",
    )

    report: dict[str, Any] = {
        "schema": SCHEMA, "status": "running", "pass": False,
        "started_at": utc(), "started_at_ns": time.time_ns(),
        "finished_at": None, "finished_at_ns": None,
        "inputs": {
            "expected_sha256sums_sha256": expected_sha256sums_sha256,
            "expected_docker_host": expected_docker_host,
        },
        "release": None, "daemon": None, "fixture": None,
        "image_load": None,
        "container": {
            "name": None, "owner_token": None, "id": None,
            "initial_name_absence": None, "launch": None, "inspect": None,
            "readiness": [], "health_response": None,
            "hello_response": None, "stop": None, "final_inspect": None,
            "final_state": None, "logs": None, "remove": None,
            "id_absence": None, "name_absence": None,
            "label_absence": None, "cleanup": None,
        },
        "checks": {name: False for name in sorted(REQUIRED_CHECKS)},
        "signals": [], "errors": [],
    }
    candidate: str | None = None
    run_id: str | None = None
    name: str | None = None
    owner_token: str | None = None
    container_id: str | None = None
    fixture_root: Path | None = None
    fixture_temporary: tempfile.TemporaryDirectory[str] | None = None
    image_descriptor: int | None = None
    image_descriptor_opened: dict[str, Any] | None = None
    initial_checksums: dict[str, str] | None = None
    old_handlers: dict[int, Any] = {}
    phase = {"value": "work"}

    def record_signal(signum: int) -> str:
        value = signal.Signals(signum).name
        if value not in report["signals"]:
            report["signals"].append(value)
        append_error(report, f"received signal: {value}")
        return value

    def interrupted(signum: int, _frame: Any) -> None:
        value = record_signal(signum)
        if phase["value"] == "work":
            raise SmokeInterrupted(f"received signal {value}")

    def finalize_status() -> None:
        passed = (
            set(report["checks"]) == REQUIRED_CHECKS
            and all(report["checks"].get(check) is True for check in REQUIRED_CHECKS)
            and report["errors"] == [] and report["signals"] == []
        )
        report["pass"] = passed
        report["status"] = "passed" if passed else "failed"

    try:
        for signum in HANDLED_SIGNALS:
            old_handlers[signum] = signal.signal(signum, interrupted)

        initial_checksums, checksum_record = parse_checksums(release_root)
        release, fixture = archive_contract(
            release_root, initial_checksums, checksum_record,
            expected_sha256sums_sha256,
        )
        report["release"] = release
        candidate = release["candidate_image_id"]
        run_id = release["run_id"]
        report["checks"]["release_archive_verified"] = True

        daemon_environment = validate_daemon_environment(expected_docker_host)
        before_identity = daemon_identity(execute)
        require(
            before_identity["environment"] == daemon_environment,
            "Docker identity environment projection differs",
        )
        before_inventory = inventory(execute)
        require(
            before_inventory["container_ids"] == [],
            "offline Docker daemon already has containers",
        )
        require(
            before_inventory["image_ids"] == [],
            "offline Docker daemon already has images",
        )
        report["daemon"] = {
            "expected_docker_host": expected_docker_host,
            "before": before_identity, "after": None,
            "initial_inventory": before_inventory,
            "final_inventory": None, "stable": False,
        }
        report["checks"]["empty_image_container_inventory"] = True

        image_descriptor, image_descriptor_opened = open_verified_image_archive(
            release_root / "images/go.image.tar.gz",
            release["go_image_archive_sha256"],
        )
        load = execute(
            ["docker", "image", "load"], 300, stdin_fd=image_descriptor,
        )
        require(
            load.get("stdin") == "verified-image-archive-fd",
            "Docker image load did not record the verified descriptor",
        )
        load_stdout = successful(load, "Docker image load")
        require(
            load_stdout == f"Loaded image ID: {candidate}\n",
            "Docker image load stdout differs",
        )
        descriptor_after_load = verify_open_image_archive(
            image_descriptor, release["go_image_archive_sha256"],
            image_descriptor_opened, "post-load",
        )
        after_load = inventory(execute)
        require(after_load["container_ids"] == [], "image load created a container")
        require(
            after_load["image_ids"] == [candidate],
            "image load did not create exactly the candidate image",
        )
        image_inspect_row = execute(["docker", "image", "inspect", candidate], 30)
        image_inspect = docker_json_one(image_inspect_row, "loaded candidate inspect")
        require(image_inspect.get("Id") == candidate, "loaded candidate image ID differs")
        report["image_load"] = {
            "command": load,
            "descriptor": {
                "before_load": image_descriptor_opened,
                "after_load": descriptor_after_load,
                "before_close": None,
            },
            "inventory": after_load, "inspect_command": image_inspect_row,
            "identity": {
                "id": image_inspect.get("Id"),
                "repo_digests": image_inspect.get("RepoDigests"),
                "repo_tags": image_inspect.get("RepoTags"),
            },
            "pass": True,
        }
        report["checks"]["candidate_loaded_by_id"] = True

        name = f"go-edge-offline-{run_id.lower()}-{os.urandom(4).hex()}"
        owner_token = os.urandom(16).hex()
        require(CONTAINER_NAME.fullmatch(name), "generated smoke container name is invalid")
        report["container"]["name"] = name
        report["container"]["owner_token"] = owner_token
        initial_absence_row = execute(["docker", "container", "inspect", name], 20)
        report["container"]["initial_name_absence"] = exact_absence(
            initial_absence_row, name, "initial smoke name",
        )

        fixture_temporary = tempfile.TemporaryDirectory(
            prefix="go-edge-offline-fixture-",
        )
        fixture_root = write_fixture(Path(fixture_temporary.name), fixture).resolve()
        report["fixture"] = {
            "archive_members": list(FIXTURE_MEMBERS),
            "sha256": release["fixture_sha256"],
            "mount_source": str(fixture_root.resolve()),
            "removed_after_run": False,
        }
        launch_argv = [
            "docker", "run", "--detach", "--name", name, "--init",
            "--network", "none", "--label", PROBE_LABEL,
            "--label", f"{RUN_LABEL_NAME}={run_id}",
            "--label", f"{OWNER_LABEL_NAME}={owner_token}",
            "--cpus", "2", "--memory", "1g", "--pids-limit", "256",
            "--cap-add", "NET_ADMIN",
            "--env", "EDGE_RUNTIME_LOOPBACK_POLICY=required",
            "--mount", f"type=bind,src={fixture_root.resolve()},dst=/app/functions,readonly",
            candidate, *CONTAINER_COMMAND,
        ]
        launch = execute(launch_argv, 60)
        report["container"]["launch"] = launch
        launch_stdout = successful(launch, "smoke container launch")
        require(
            CONTAINER_ID.fullmatch(launch_stdout[:-1] if launch_stdout.endswith("\n") else "")
            and launch_stdout.count("\n") == 1,
            "smoke launch stdout differs",
        )
        container_id = launch_stdout[:-1]
        report["container"]["id"] = container_id

        inspect_row = execute(["docker", "container", "inspect", container_id], 20)
        inspect_value = docker_json_one(inspect_row, "smoke launch inspect")
        projection = validate_launch_inspect(
            inspect_value, candidate, name, fixture_root, run_id, owner_token,
        )
        require(projection["id"] == container_id, "smoke inspect ID differs from launch")
        report["container"]["inspect"] = {
            "command": inspect_row, "projection": projection, "pass": True,
        }
        report["checks"]["network_none_launch_contract"] = True

        deadline_ns = monotonic_ns() + 30_000_000_000
        health_value = None
        while monotonic_ns() < deadline_ns and len(report["container"]["readiness"]) < 60:
            health_row = execute([
                "docker", "exec", container_id, "deno", "eval",
                eval_request(
                    "http://127.0.0.1:9000/_internal/health",
                    HEALTH_FETCH_TIMEOUT_MS,
                ),
            ], 5)
            attempt: dict[str, Any] = {
                "command": health_row, "response": None, "pass": False,
            }
            if (
                health_row.get("timed_out") is False
                and type(health_row.get("exit_code")) is int
                and health_row.get("exit_code") == 0
            ):
                try:
                    value = response_value(health_row, "health request")
                    attempt["response"] = value
                    attempt["pass"] = value == {
                        "status": 200, "body": '{"message":"ok"}',
                    }
                    if attempt["pass"]:
                        health_value = value
                except SmokeError as error:
                    attempt["parse_error"] = str(error)
            report["container"]["readiness"].append(attempt)
            if health_value is not None:
                break
            sleep(0.25)
        require(
            health_value == {"status": 200, "body": '{"message":"ok"}'},
            "smoke health endpoint did not become ready",
        )
        report["container"]["health_response"] = health_value

        hello_row = execute([
            "docker", "exec", container_id, "deno", "eval",
            eval_request("http://127.0.0.1:9000/hello", HELLO_FETCH_TIMEOUT_MS),
        ], 40)
        hello_value = response_value(hello_row, "hello request")
        require(
            hello_value == {"status": 200, "body": "Hello, World!"},
            "offline hello response differs",
        )
        report["container"]["hello_response"] = {
            "command": hello_row, "response": hello_value, "pass": True,
        }
        report["checks"]["loopback_health_and_worker"] = True
    except BaseException as error:
        if isinstance(error, (KeyboardInterrupt, SystemExit)):
            append_error(report, type(error).__name__)
        else:
            append_error(report, error)
    finally:
        phase["value"] = "cleanup"
        if (
            candidate is not None and run_id is not None and name is not None
            and owner_token is not None and fixture_root is not None
        ):
            try:
                cleanup = bounded_container_cleanup(
                    report=report, execute=execute, sleep=sleep,
                    monotonic_ns=monotonic_ns, candidate=candidate, name=name,
                    fixture_root=fixture_root, run_id=run_id,
                    owner_token=owner_token,
                    launch_container_id=container_id,
                )
                report["container"]["cleanup"] = cleanup
                report["container"]["id_absence"] = cleanup["id_absence"]
                report["container"]["name_absence"] = cleanup["name_absence"]
                report["container"]["label_absence"] = cleanup["label_absence"]
                report["checks"]["container_cleanup"] = cleanup["pass"] is True
                operations = cleanup["operations"]
                if operations:
                    primary = operations[0]
                    report["container"]["stop"] = primary["stop"]
                    report["container"]["final_inspect"] = primary["final_inspect"]
                    report["container"]["final_state"] = primary["final_state"]
                    report["container"]["logs"] = primary["logs"]
                    report["container"]["remove"] = primary["remove"]
                report["checks"]["logs_clean"] = (
                    len(operations) == 1
                    and operations[0].get("logs", {}).get("pass") is True
                )
                report["checks"]["container_lifecycle_healthy"] = (
                    len(operations) == 1
                    and operations[0]["container_id"] == container_id
                    and operations[0]["lifecycle_pass"] is True
                )
            except BaseException as error:
                append_error(report, f"cleanup: {error}")
        else:
            report["checks"]["container_cleanup"] = True

        if fixture_temporary is not None:
            fixture_path = Path(fixture_temporary.name)
            try:
                fixture_temporary.cleanup()
                require_path_absent(fixture_path, "offline fixture directory")
                if report["fixture"] is not None:
                    report["fixture"]["removed_after_run"] = True
                report["checks"]["fixture_removed"] = True
            except BaseException as error:
                append_error(report, f"fixture cleanup: {error}")
        else:
            report["checks"]["fixture_removed"] = True

        if image_descriptor is not None:
            try:
                before_close = verify_open_image_archive(
                    image_descriptor,
                    report["release"]["go_image_archive_sha256"],
                    image_descriptor_opened,
                    "pre-close",
                )
                if report["image_load"] is not None:
                    report["image_load"]["descriptor"]["before_close"] = before_close
            except BaseException as error:
                append_error(report, f"image archive descriptor: {error}")
            finally:
                os.close(image_descriptor)

        if initial_checksums is not None:
            try:
                final_checksums, final_checksum_record = parse_checksums(release_root)
                require(
                    final_checksums == initial_checksums
                    and final_checksum_record["sha256"]
                    == expected_sha256sums_sha256,
                    "release archive changed during offline smoke",
                )
                report["checks"]["archive_unchanged"] = True
            except BaseException as error:
                append_error(report, f"archive recheck: {error}")

        if report["daemon"] is not None and candidate is not None:
            try:
                final_inventory = inventory(execute)
                after_identity = daemon_identity(execute)
                report["daemon"]["final_inventory"] = final_inventory
                report["daemon"]["after"] = after_identity
                require(
                    final_inventory["container_ids"] == [],
                    "offline daemon has a container after cleanup",
                )
                require(
                    final_inventory["image_ids"] == [candidate],
                    "offline daemon image inventory drifted",
                )
                require(
                    after_identity["identity"]
                    == report["daemon"]["before"]["identity"]
                    and after_identity["context"]
                    == report["daemon"]["before"]["context"]
                    and after_identity["environment"]
                    == report["daemon"]["before"]["environment"],
                    "Docker daemon identity or context changed during smoke",
                )
                report["daemon"]["stable"] = True
                report["checks"]["daemon_identity_stable"] = True
            except BaseException as error:
                append_error(report, f"daemon final proof: {error}")

        missing = [
            name for name in sorted(REQUIRED_CHECKS)
            if report["checks"].get(name) is not True
        ]
        if missing and not report["errors"]:
            append_error(report, "required checks failed: " + ",".join(missing))
        report["finished_at"] = utc()
        report["finished_at_ns"] = time.time_ns()
        finalize_status()
        phase["value"] = "publishing"

        handled = set(old_handlers)
        previous_mask = None
        if old_handlers and hasattr(signal, "pthread_sigmask"):
            previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, handled)

        def before_publish() -> None:
            if hasattr(signal, "sigpending"):
                for signum in sorted(signal.sigpending() & handled):
                    record_signal(signum)
            finalize_status()
            validate_report(
                report,
                expected_sha256sums_sha256=expected_sha256sums_sha256,
                expected_docker_host=expected_docker_host,
                release_root=release_root,
            )

        try:
            before_publish()
            write_report(
                output, report, before_publish=before_publish,
            )
            # A publication that fails the independent read-back remains as
            # forensic evidence.  Removing a pathname after validating its
            # inode would introduce a same-UID stat/unlink replacement race.
            validate_report_file(
                output,
                expected_sha256sums_sha256=expected_sha256sums_sha256,
                expected_docker_host=expected_docker_host,
                release_root=release_root, require_read_only=True,
            )
        finally:
            phase["value"] = "committed"
            for signum, handler in old_handlers.items():
                signal.signal(signum, handler)
            if previous_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
    return report


REPORT_FIELDS = {
    "schema", "status", "pass", "started_at", "started_at_ns",
    "finished_at", "finished_at_ns", "inputs", "release", "daemon",
    "fixture", "image_load", "container", "checks", "signals", "errors",
}
CONTAINER_FIELDS = {
    "name", "owner_token", "id", "initial_name_absence", "launch",
    "inspect", "readiness", "health_response", "hello_response", "stop",
    "final_inspect", "final_state", "logs", "remove", "id_absence",
    "name_absence", "label_absence", "cleanup",
}
RELEASE_FIELDS = {
    "root", "run_id", "candidate_image_id", "source_snapshot_sha256",
    "check_manifest_sha256", "buildx_state_verification_sha256",
    "buildx_inspect_sha256",
    "archive_manifest_sha256", "sha256sums_sha256",
    "independently_supplied_sha256sums_sha256", "sha256sums_entries",
    "go_image_archive_sha256", "archived_go_inspect_sha256",
    "source_archive_sha256", "fixture_sha256", "verifier_source_sha256",
}


def validate_inventory_evidence(
    value: Any, label: str, *, expected_containers: list[str],
    expected_images: list[str],
) -> None:
    require(
        type(value) is dict
        and set(value) == {
            "container_ids", "image_ids", "containers_command",
            "images_command",
        },
        f"{label} inventory fields differ",
    )
    require(
        logical_docker_argv(value["containers_command"])
        == ["docker", "container", "ls", "--all", "--no-trunc", "--quiet"]
        and logical_docker_argv(value["images_command"])
        == ["docker", "image", "ls", "--all", "--no-trunc", "--quiet"],
        f"{label} inventory commands differ",
    )
    containers = parse_id_inventory(
        value["containers_command"], f"{label} containers", CONTAINER_ID,
    )
    images = parse_id_inventory(
        value["images_command"], f"{label} images", IMAGE_ID,
    )
    require(
        value["container_ids"] == containers == expected_containers
        and value["image_ids"] == images == expected_images,
        f"{label} inventory values differ",
    )


def validate_daemon_identity_evidence(
    value: Any, label: str, expected_docker_host: str,
) -> None:
    require(
        type(value) is dict
        and set(value) == {
            "identity", "info_command", "context", "context_command",
            "environment",
        },
        f"{label} fields differ",
    )
    environment = value["environment"]
    require(
        type(environment) is dict
        and set(environment) == {
            "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY",
        }
        and environment["DOCKER_HOST"] == expected_docker_host
        and environment["DOCKER_CONTEXT"] in (None, "")
        and environment["DOCKER_TLS_VERIFY"] in (None, ""),
        f"{label} environment differs",
    )
    info = value["info_command"]
    require(
        logical_docker_argv(info)
        == ["docker", "info", "--format", DOCKER_INFO_TEMPLATE],
        f"{label} info argv differs",
    )
    raw = successful(info, f"{label} info")
    parsed = strict_json(raw.encode(), f"{label} info")
    require(
        type(parsed) is dict
        and set(parsed) == {"id", "name", "root", "server_version"}
        and all(type(parsed[name]) is str and parsed[name] for name in parsed)
        and value["identity"] == parsed,
        f"{label} identity differs from command evidence",
    )
    context_command = value["context_command"]
    require(
        logical_docker_argv(context_command) == ["docker", "context", "show"],
        f"{label} context argv differs",
    )
    context_stdout = successful(context_command, f"{label} context")
    require(
        context_stdout.endswith("\n") and context_stdout.count("\n") == 1
        and "\r" not in context_stdout and context_stdout[:-1]
        and value["context"] == context_stdout[:-1],
        f"{label} context differs from command evidence",
    )


def validate_report(
    report: Any, *, expected_sha256sums_sha256: str,
    expected_docker_host: str, release_root: Path,
) -> dict[str, Any]:
    require(
        type(expected_sha256sums_sha256) is str
        and SHA256.fullmatch(expected_sha256sums_sha256),
        "expected SHA256SUMS digest is invalid",
    )
    require(
        type(expected_docker_host) is str
        and expected_docker_host.startswith("unix:///")
        and not any(character in expected_docker_host for character in "\x00\r\n"),
        "expected Docker host is not an absolute unix socket URI",
    )
    require(type(report) is dict and set(report) == REPORT_FIELDS, "offline report fields differ")
    require(report.get("schema") == SCHEMA, "offline report schema differs")
    require(
        type(report.get("started_at")) is str
        and TIMESTAMP.fullmatch(report["started_at"])
        and type(report.get("finished_at")) is str
        and TIMESTAMP.fullmatch(report["finished_at"])
        and type(report.get("started_at_ns")) is int
        and type(report.get("finished_at_ns")) is int
        and report["started_at_ns"] <= report["finished_at_ns"],
        "offline report timing differs",
    )
    require(
        report.get("inputs") == {
            "expected_sha256sums_sha256": expected_sha256sums_sha256,
            "expected_docker_host": expected_docker_host,
        },
        "offline report independently supplied inputs differ",
    )
    require(
        type(report.get("checks")) is dict
        and set(report["checks"]) == REQUIRED_CHECKS
        and all(type(value) is bool for value in report["checks"].values()),
        "offline report checks differ",
    )
    require(
        type(report.get("signals")) is list
        and len(report["signals"]) == len(set(report["signals"]))
        and all(
            value in {"SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"}
            for value in report["signals"]
        ),
        "offline report signal evidence differs",
    )
    require(
        type(report.get("errors")) is list
        and all(type(value) is str and value for value in report["errors"]),
        "offline report errors differ",
    )
    expected_pass = (
        all(report["checks"].values())
        and report["errors"] == [] and report["signals"] == []
    )
    require(
        report.get("pass") is expected_pass
        and report.get("status") == ("passed" if expected_pass else "failed"),
        "offline report top-level outcome differs",
    )
    container = report.get("container")
    require(
        type(container) is dict and set(container) == CONTAINER_FIELDS,
        "offline report container fields differ",
    )
    validate_all_command_records(
        report, expected_docker_host=expected_docker_host,
    )

    release = report.get("release")
    if release is not None:
        require(
            type(release) is dict and set(release) == RELEASE_FIELDS,
            "offline release binding fields differ",
        )
        require(
            release.get("sha256sums_sha256") == expected_sha256sums_sha256
            and release.get("independently_supplied_sha256sums_sha256")
            == expected_sha256sums_sha256,
            "offline release digest binding differs",
        )
        recorded_root = release.get("root")
        require(
            type(recorded_root) is str
            and not any(character in recorded_root for character in "\x00\r\n")
            and Path(recorded_root).is_absolute(),
            "recorded producer release root is invalid",
        )
        explicit_root_path = Path(release_root)
        require(
            not explicit_root_path.is_symlink(),
            "explicit finalized release root must not be a symlink",
        )
        explicit_root = explicit_root_path.resolve()
        require(explicit_root.is_dir(), "explicit finalized release root is not a directory")
        checksums, checksum_record = parse_checksums(explicit_root)
        expected_release, _fixture = archive_contract(
            explicit_root, checksums, checksum_record,
            expected_sha256sums_sha256, bind_running_verifier=False,
        )
        require(
            all(
                release.get(name) == expected_release.get(name)
                for name in RELEASE_FIELDS - {"root"}
            ),
            "offline release binding differs from the explicit finalized archive",
        )

    if not expected_pass:
        return report

    require(type(release) is dict, "passed offline report has no release binding")
    candidate = release.get("candidate_image_id")
    run_id = release.get("run_id")
    require(
        type(candidate) is str and IMAGE_ID.fullmatch(candidate)
        and type(run_id) is str and RUN_ID.fullmatch(run_id),
        "passed offline release identity differs",
    )

    daemon = report.get("daemon")
    require(
        type(daemon) is dict
        and set(daemon) == {
            "expected_docker_host", "before", "after", "initial_inventory",
            "final_inventory", "stable",
        }
        and daemon.get("expected_docker_host") == expected_docker_host
        and daemon.get("stable") is True,
        "passed daemon evidence differs",
    )
    for side in ("before", "after"):
        validate_daemon_identity_evidence(
            daemon.get(side), f"daemon {side}", expected_docker_host,
        )
    require(
        daemon["before"]["identity"] == daemon["after"]["identity"]
        and daemon["before"]["context"] == daemon["after"]["context"]
        and daemon["before"]["environment"] == daemon["after"]["environment"],
        "passed daemon identity changed",
    )
    validate_inventory_evidence(
        daemon["initial_inventory"], "persisted initial daemon",
        expected_containers=[], expected_images=[],
    )
    validate_inventory_evidence(
        daemon["final_inventory"], "persisted final daemon",
        expected_containers=[], expected_images=[candidate],
    )

    image_load = report.get("image_load")
    require(
        type(image_load) is dict
        and set(image_load) == {
            "command", "descriptor", "inventory", "inspect_command",
            "identity", "pass",
        }
        and image_load.get("pass") is True
        and image_load.get("identity", {}).get("id") == candidate,
        "passed image load evidence differs",
    )
    load_stdout = successful(image_load["command"], "persisted image load")
    require(
        logical_docker_argv(image_load["command"])
        == ["docker", "image", "load"]
        and image_load["command"].get("stdin") == "verified-image-archive-fd"
        and load_stdout == f"Loaded image ID: {candidate}\n",
        "persisted image load command differs",
    )
    validate_inventory_evidence(
        image_load["inventory"], "persisted post-load daemon",
        expected_containers=[], expected_images=[candidate],
    )
    inspect_command = image_load["inspect_command"]
    require(
        logical_docker_argv(inspect_command)
        == ["docker", "image", "inspect", candidate],
        "persisted image inspect argv differs",
    )
    inspected_image = docker_json_one(inspect_command, "persisted image inspect")
    require(
        type(image_load["identity"]) is dict
        and set(image_load["identity"]) == {"id", "repo_digests", "repo_tags"}
        and image_load["identity"] == {
            "id": inspected_image.get("Id"),
            "repo_digests": inspected_image.get("RepoDigests"),
            "repo_tags": inspected_image.get("RepoTags"),
        }
        and inspected_image.get("Id") == candidate,
        "persisted image identity differs from inspect evidence",
    )
    descriptor = image_load.get("descriptor")
    require(
        type(descriptor) is dict
        and set(descriptor) == {"before_load", "after_load", "before_close"}
        and all(type(descriptor[name]) is dict for name in descriptor)
        and set(descriptor["before_load"])
        == {"sha256_before_load", "size_bytes", "device", "inode"}
        and set(descriptor["after_load"])
        == {"sha256", "size_bytes", "device", "inode"}
        and set(descriptor["before_close"])
        == {"sha256", "size_bytes", "device", "inode"}
        and {
            descriptor[name].get("sha256")
            or descriptor[name].get("sha256_before_load")
            for name in descriptor
        } == {release["go_image_archive_sha256"]}
        and all(
            type(descriptor[name].get(field)) is int
            for name in descriptor
            for field in ("size_bytes", "device", "inode")
        )
        and descriptor["before_load"]["size_bytes"] > 0
        and len({descriptor[name].get("device") for name in descriptor}) == 1
        and len({descriptor[name].get("inode") for name in descriptor}) == 1
        and len({descriptor[name].get("size_bytes") for name in descriptor}) == 1,
        "persisted image descriptor evidence differs",
    )

    fixture = report.get("fixture")
    require(
        type(fixture) is dict
        and set(fixture) == {
            "archive_members", "sha256", "mount_source", "removed_after_run",
        }
        and fixture.get("removed_after_run") is True
        and fixture.get("archive_members") == list(FIXTURE_MEMBERS)
        and fixture.get("sha256") == release.get("fixture_sha256")
        and type(fixture.get("mount_source")) is str
        and Path(fixture["mount_source"]).is_absolute(),
        "passed fixture cleanup evidence differs",
    )
    name = container.get("name")
    owner_token = container.get("owner_token")
    container_id = container.get("id")
    require(
        type(name) is str and CONTAINER_NAME.fullmatch(name)
        and type(owner_token) is str and re.fullmatch(r"[0-9a-f]{32}", owner_token)
        and type(container_id) is str and CONTAINER_ID.fullmatch(container_id),
        "passed container identity differs",
    )
    initial_absence = container.get("initial_name_absence")
    recomputed_initial_absence = exact_absence(
        initial_absence["command"], name, "persisted initial name absence",
    ) if type(initial_absence) is dict and "command" in initial_absence else None
    require(
        recomputed_initial_absence is not None
        and initial_absence == recomputed_initial_absence,
        "persisted initial name absence differs",
    )
    launch = container.get("launch")
    exact_id_stdout(launch, container_id, "persisted container launch")
    fixture_root = Path(fixture["mount_source"])
    expected_launch_argv = [
        "docker", "run", "--detach", "--name", name, "--init",
        "--network", "none", "--label", PROBE_LABEL,
        "--label", f"{RUN_LABEL_NAME}={run_id}",
        "--label", f"{OWNER_LABEL_NAME}={owner_token}",
        "--cpus", "2", "--memory", "1g", "--pids-limit", "256",
        "--cap-add", "NET_ADMIN",
        "--env", "EDGE_RUNTIME_LOOPBACK_POLICY=required",
        "--mount", f"type=bind,src={fixture_root},dst=/app/functions,readonly",
        candidate, *CONTAINER_COMMAND,
    ]
    require(
        logical_docker_argv(launch) == expected_launch_argv,
        "persisted launch command differs",
    )
    inspect = container.get("inspect")
    require(
        type(inspect) is dict
        and set(inspect) == {"command", "projection", "pass"}
        and logical_docker_argv(inspect["command"])
        == ["docker", "container", "inspect", container_id],
        "persisted launch inspect fields differ",
    )
    inspect_value = docker_json_one(inspect["command"], "persisted launch inspect")
    projection = validate_launch_inspect(
        inspect_value, candidate, name, fixture_root, run_id, owner_token,
    )
    require(
        inspect.get("pass") is True and inspect.get("projection") == projection
        and projection["id"] == container_id,
        "persisted launch inspect projection differs",
    )
    readiness = container.get("readiness")
    require(
        type(readiness) is list and 1 <= len(readiness) <= 60,
        "persisted readiness attempt count differs",
    )
    health_argv = [
        "docker", "exec", container_id, "deno", "eval",
        eval_request(
            "http://127.0.0.1:9000/_internal/health",
            HEALTH_FETCH_TIMEOUT_MS,
        ),
    ]
    for index, attempt in enumerate(readiness):
        require(
            type(attempt) is dict and type(attempt.get("command")) is dict
            and logical_docker_argv(attempt["command"]) == health_argv,
            f"persisted readiness attempt {index} command differs",
        )
        expected_attempt: dict[str, Any] = {
            "command": attempt["command"], "response": None, "pass": False,
        }
        command = attempt["command"]
        if (
            command.get("timed_out") is False
            and type(command.get("exit_code")) is int
            and command.get("exit_code") == 0
        ):
            try:
                parsed_response = response_value(
                    command, "health request",
                )
                expected_attempt["response"] = parsed_response
                expected_attempt["pass"] = parsed_response == {
                    "status": 200, "body": '{"message":"ok"}',
                }
            except SmokeError as error:
                expected_attempt["parse_error"] = str(error)
        require(
            attempt == expected_attempt,
            f"persisted readiness attempt {index} evidence differs",
        )
    require(
        all(attempt.get("pass") is False for attempt in readiness[:-1])
        and readiness[-1].get("pass") is True
        and readiness[-1].get("response")
        == container.get("health_response")
        == {"status": 200, "body": '{"message":"ok"}'},
        "persisted readiness evidence differs",
    )
    hello = container.get("hello_response")
    require(
        type(hello) is dict
        and set(hello) == {"command", "response", "pass"}
        and hello.get("pass") is True
        and logical_docker_argv(hello["command"]) == [
            "docker", "exec", container_id, "deno", "eval",
            eval_request(
                "http://127.0.0.1:9000/hello", HELLO_FETCH_TIMEOUT_MS,
            ),
        ]
        and response_value(hello["command"], "persisted hello response")
        == hello.get("response")
        == {"status": 200, "body": "Hello, World!"}
        ,
        "persisted hello evidence differs",
    )
    stop = container.get("stop")
    require(
        type(stop) is dict and set(stop) == {"command", "pass"}
        and stop.get("pass") is True
        and logical_docker_argv(stop["command"])
        == ["docker", "stop", "--time", "20", container_id],
        "persisted stop evidence differs",
    )
    exact_id_stdout(stop["command"], container_id, "persisted container stop")
    logs = container.get("logs")
    require(
        type(logs) is dict and logs_evidence(
            logs["command"], "persisted final logs",
        ) == logs and logs.get("pass") is True
        and logical_docker_argv(logs["command"])
        == ["docker", "logs", container_id],
        "persisted final log evidence differs",
    )
    final_inspect = container.get("final_inspect")
    require(
        type(final_inspect) is dict
        and set(final_inspect) == {"command", "absence", "present"}
        and final_inspect.get("present") is True
        and final_inspect.get("absence") is None
        and logical_docker_argv(final_inspect["command"])
        == ["docker", "container", "inspect", container_id],
        "persisted final inspect evidence differs",
    )
    final_value = docker_json_one(
        final_inspect["command"], "persisted final inspect",
    )
    require(
        final_state(final_value, container_id) == container.get("final_state"),
        "persisted final state differs",
    )
    remove = container.get("remove")
    require(
        type(remove) is dict and set(remove) == {"command", "pass"}
        and remove.get("pass") is True,
        "persisted remove evidence differs",
    )
    exact_id_stdout(remove["command"], container_id, "persisted force-remove")
    require(
        logical_docker_argv(remove["command"])
        == ["docker", "container", "rm", "--force", container_id],
        "persisted force-remove argv differs",
    )
    cleanup = container.get("cleanup")
    require(
        type(cleanup) is dict
        and set(cleanup) == {
            "started_at_ns", "finished_at_ns", "minimum_quiet_span_ns",
            "quiet_observations_required", "quiet_observations",
            "observations", "operations", "owned_ids", "removed_ids",
            "foreign", "id_absence", "name_absence", "label_absence", "pass",
        }
        and cleanup.get("pass") is True
        and cleanup.get("foreign") == []
        and cleanup.get("owned_ids") == [container_id]
        and cleanup.get("removed_ids") == [container_id]
        and type(cleanup.get("started_at_ns")) is int
        and type(cleanup.get("finished_at_ns")) is int
        and cleanup["started_at_ns"] <= cleanup["finished_at_ns"]
        and cleanup.get("minimum_quiet_span_ns") == ABSENCE_MIN_SPAN_NS
        and cleanup.get("quiet_observations_required") == ABSENCE_RECHECKS
        and type(cleanup.get("quiet_observations")) is int
        and cleanup.get("quiet_observations") >= ABSENCE_RECHECKS
        and cleanup.get("finished_at_ns") - cleanup.get("started_at_ns")
        >= ABSENCE_MIN_SPAN_NS,
        "persisted cleanup sweep differs",
    )
    operations = cleanup.get("operations")
    require(
        type(operations) is list and len(operations) == 1
        and type(operations[0]) is dict
        and set(operations[0]) == {
            "container_id", "ownership", "stop", "final_inspect",
            "final_state", "logs", "remove", "lifecycle_pass",
            "cleanup_pass", "errors",
        },
        "persisted cleanup operations differ",
    )
    operation = operations[0]
    require(
        operation["container_id"] == container_id
        and operation["ownership"] == inspect["projection"]
        and operation["stop"] == stop
        and operation["final_inspect"] == final_inspect
        and operation["final_state"] == container["final_state"]
        and operation["logs"] == logs
        and operation["remove"] == remove
        and operation["lifecycle_pass"] is True
        and operation["cleanup_pass"] is True
        and operation["errors"] == [],
        "persisted cleanup operation evidence differs",
    )
    observations = cleanup.get("observations")
    require(
        type(observations) is list
        and ABSENCE_RECHECKS + 1 <= len(observations) <= ABSENCE_MAX_OBSERVATIONS,
        "persisted cleanup observation count differs",
    )
    previous_observed_ns = cleanup["started_at_ns"]
    for index, observation in enumerate(observations, 1):
        require(
            type(observation) is dict
            and set(observation) == {
                "number", "observed_at_ns", "name", "known_ids", "labels",
                "owned_ids", "foreign_ids", "clean",
            }
            and observation.get("number") == index
            and type(observation.get("number")) is int
            and type(observation.get("observed_at_ns")) is int
            and previous_observed_ns <= observation["observed_at_ns"]
            and type(observation.get("known_ids")) is list
            and type(observation.get("owned_ids")) is list
            and type(observation.get("foreign_ids")) is list
            and observation["foreign_ids"] == []
            and type(observation.get("clean")) is bool,
            f"persisted cleanup observation {index} fields differ",
        )
        previous_observed_ns = observation["observed_at_ns"]
        reference_records = [observation.get("name"), *observation["known_ids"]]
        require(
            type(reference_records[0]) is dict
            and reference_records[0].get("reference") == name
            and all(type(record) is dict for record in reference_records),
            f"persisted cleanup observation {index} references differ",
        )
        present_values: list[dict[str, Any]] = []
        for record in reference_records:
            require(
                set(record) == {"reference", "command", "absence", "present"}
                and type(record["reference"]) is str
                and type(record["present"]) is bool
                and logical_docker_argv(record["command"])
                == ["docker", "container", "inspect", record["reference"]],
                f"persisted cleanup observation {index} reference differs",
            )
            if record["present"]:
                require(
                    record["absence"] is None,
                    f"persisted cleanup observation {index} present/absence differs",
                )
                present_value = docker_json_one(
                    record["command"],
                    f"persisted cleanup observation {index} inspect",
                )
                projection_value = validate_owned_inspect(
                    present_value, candidate, name, fixture_root, run_id,
                    owner_token,
                )
                require(
                    projection_value["id"] == container_id,
                    f"persisted cleanup observation {index} owner differs",
                )
                present_values.append(present_value)
            else:
                require(
                    record["absence"] == exact_absence(
                        record["command"], record["reference"],
                        f"persisted cleanup observation {index} absence",
                    ),
                    f"persisted cleanup observation {index} absence differs",
                )
        labels = observation.get("labels")
        label_argv = [
            "docker", "container", "ls", "--all", "--no-trunc", "--quiet",
            "--filter", f"label={PROBE_LABEL}",
            "--filter", f"label={RUN_LABEL_NAME}={run_id}",
            "--filter", f"label={OWNER_LABEL_NAME}={owner_token}",
        ]
        require(
            type(labels) is dict and set(labels) == {"command", "container_ids"}
            and logical_docker_argv(labels["command"]) == label_argv,
            f"persisted cleanup observation {index} label evidence differs",
        )
        label_ids = parse_id_inventory(
            labels["command"],
            f"persisted cleanup observation {index} labels", CONTAINER_ID,
        )
        require(
            labels["container_ids"] == label_ids
            and observation["owned_ids"]
            == ([container_id] if present_values else [])
            and observation["clean"]
            is (not present_values and label_ids == []),
            f"persisted cleanup observation {index} projection differs",
        )
    trailing_clean = 0
    for observation in reversed(observations):
        if observation["clean"] is not True:
            break
        trailing_clean += 1
    require(
        cleanup["quiet_observations"] == trailing_clean
        and previous_observed_ns <= cleanup["finished_at_ns"],
        "persisted cleanup quiet window differs",
    )
    require(
        cleanup["id_absence"] == container.get("id_absence")
        and cleanup["name_absence"] == container.get("name_absence")
        and cleanup["label_absence"] == container.get("label_absence")
        and exact_absence(
            container["id_absence"]["command"], container_id,
            "persisted ID absence",
        ) == container["id_absence"]
        and exact_absence(
            container["name_absence"]["command"], name,
            "persisted name absence",
        ) == container["name_absence"]
        and type(container["label_absence"]) is dict
        and set(container["label_absence"])
        == {"container_ids", "command", "pass"}
        and container["label_absence"].get("pass") is True
        and logical_docker_argv(
            container["label_absence"]["command"]
        ) == label_argv
        and parse_id_inventory(
            container["label_absence"]["command"],
            "persisted label absence", CONTAINER_ID,
        ) == container["label_absence"]["container_ids"] == [],
        "persisted final absence evidence differs",
    )
    return report


def validate_report_file(
    path: Path, *, expected_sha256sums_sha256: str,
    expected_docker_host: str, release_root: Path,
    require_read_only: bool = False,
) -> dict[str, Any]:
    require(type(require_read_only) is bool, "report mode policy is invalid")
    raw, record = stable_read(path, "persisted offline smoke report")
    if require_read_only:
        require(
            record["mode"] == 0o444,
            "persisted offline smoke report mode differs",
        )
    value = strict_json(raw, "persisted offline smoke report")
    return validate_report(
        value,
        expected_sha256sums_sha256=expected_sha256sums_sha256,
        expected_docker_host=expected_docker_host,
        release_root=release_root,
    )


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--release-root", required=True)
    value.add_argument("--output", required=True)
    value.add_argument("--expected-sha256sums-sha256", required=True)
    value.add_argument("--expected-docker-host", required=True)
    return value


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if argv is None:
            release_host_runtime.validate_current_python(
                ROOT, args.expected_docker_host,
            )
        report = run_smoke(
            Path(args.release_root), Path(args.output),
            expected_sha256sums_sha256=args.expected_sha256sums_sha256,
            expected_docker_host=args.expected_docker_host,
        )
    except (SmokeError, release_host_runtime.RuntimeTrustError) as error:
        print(json.dumps({"status": "failed", "error": str(error)}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps({
        "schema": report["schema"], "status": report["status"],
        "pass": report["pass"], "output": str(Path(args.output).resolve()),
        "run_id": (report.get("release") or {}).get("run_id"),
        "candidate_image_id": (report.get("release") or {}).get("candidate_image_id"),
    }, indent=2, sort_keys=True))
    return 0 if report["pass"] is True else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Publish a finalized release recovery bundle to S3 Object Lock COMPLIANCE."""

from __future__ import annotations

import argparse
import base64
import contextlib
import dataclasses
import datetime as dt
import hashlib
import functools
import json
import math
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
import time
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
    from scripts import offline_release_smoke
    from scripts import release_host_runtime
    from scripts import release_worm_bundle
except ImportError:  # Direct execution with scripts/ on sys.path.
    import offline_release_smoke
    import release_host_runtime
    import release_worm_bundle


SCHEMA = "go-edge-external-worm-receipt-v3"
INTENT_SCHEMA = "go-edge-external-worm-intent-v1"
BUCKET_CREATE_SCHEMA = "go-edge-worm-bucket-create-intent-v1"
ARCHIVE_SCHEMA = "go-edge-production-archive-v2"
RUN_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{12}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
ACCOUNT_ID = re.compile(r"\d{12}\Z")
BUCKET = re.compile(r"(?=.{3,63}\Z)(?!\d+\.\d+\.\d+\.\d+\Z)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\Z")
KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/=-]{0,900}\Z")
REGION = re.compile(
    r"(?:af|ap|ca|eu|il|me|mx|sa|us)-(?!gov(?:-|$)|iso(?:b)?(?:-|$))[a-z0-9-]+-[0-9]\Z"
)
PROFILE = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
RECEIPT_FIELDS = {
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
METADATA_KEYS = {
    "run-id", "release-pair-sha256", "sha256sums-sha256",
    "archive-manifest-sha256", "candidate-image-id",
    "offline-smoke-sha256", "buildx-inspect-sha256",
    "publish-attempt-id", "publish-intent-sha256",
    "publisher-source-sha256", "aws-cli-sha256", "aws-ca-sha256",
    "uploader-principal-arn",
}
INTENT_FIELDS = {
    "schema", "status", "created_at", "publish_attempt_id",
    "run_id", "release_pair_sha256", "sha256sums_sha256",
    "archive_manifest_sha256", "candidate_image_id", "offline_smoke_sha256",
    "buildx_inspect_sha256",
    "publisher_source_sha256", "aws_cli_sha256", "aws_ca_sha256",
    "aws_region", "aws_profile", "account_id", "principal_prefix",
    "bucket", "key", "object_sha256", "object_size_bytes",
    "retention_until", "retention_days", "cleanup_max_seconds",
    "audit_retention_days",
    "uploader_principal_arn",
}
BUCKET_CREATE_FIELDS = {
    "schema", "status", "created_at", "publish_attempt_id",
    "publish_intent_sha256", "bucket", "region", "account_id",
}
RELEASE_PAIR_FIELDS = {
    "schema", "run_id", "run_started_at", "run_finished_at",
    "check_started_at", "check_finished_at", "run_manifest_path",
    "check_manifest_path", "run_manifest_sha256", "check_manifest_sha256",
    "source_snapshot_sha256", "candidate_image_id", "pair_sha256",
}
PUT_OBJECT_MAX_BYTES = 5 * 1024 ** 3
MAX_RECONCILE_LIST_ITEMS = 100
MAX_EXACT_KEY_HISTORY = 32
MIN_RETENTION_DAYS = 366
MIN_CLEANUP_MAX_SECONDS = 1800
MIN_AUDIT_RETENTION_DAYS = 365
AWS_CLI_ENTRYPOINT = Path("/usr/local/bin/aws")
AWS_CA_ENTRYPOINT = Path("/etc/pki/tls/certs/ca-bundle.crt")
ROOT = Path(__file__).resolve().parents[1]
RUNNING_SOURCE_MODULES = {
    "scripts/publish_release_worm.py": lambda: Path(__file__),
    "scripts/release_worm_bundle.py": lambda: Path(release_worm_bundle.__file__),
    "scripts/offline_release_smoke.py": lambda: Path(offline_release_smoke.__file__),
    "scripts/finalize_production_release.py": lambda: (
        Path(__file__).resolve().with_name("finalize_production_release.py")
    ),
    "scripts/engine_image_attestation.py": lambda: (
        Path(__file__).resolve().with_name("engine_image_attestation.py")
    ),
    "scripts/release_host_runtime.py": lambda: Path(release_host_runtime.__file__),
    "scripts/release_python.sh": lambda: (
        Path(__file__).resolve().with_name("release_python.sh")
    ),
    "scripts/release_python_launcher.go": lambda: (
        Path(__file__).resolve().with_name("release_python_launcher.go")
    ),
}


@dataclasses.dataclass(frozen=True)
class TrustedFile:
    path: Path
    device: int
    inode: int
    size_bytes: int
    mtime_ns: int
    sha256: str


@dataclasses.dataclass
class BoundOutput:
    path: Path
    label: str
    parent_descriptor: int
    parent_device: int
    parent_inode: int

    def verify_parent(self) -> None:
        try:
            descriptor_metadata = os.fstat(self.parent_descriptor)
            path_metadata = os.stat(self.path.parent, follow_symlinks=False)
            require(
                stat.S_ISDIR(path_metadata.st_mode)
                and (descriptor_metadata.st_dev, descriptor_metadata.st_ino)
                == (self.parent_device, self.parent_inode)
                == (path_metadata.st_dev, path_metadata.st_ino)
                and self.path.parent.resolve(strict=True) == self.path.parent,
                f"WORM {self.label} output parent changed",
            )
        except OSError as error:
            raise WormError(
                f"cannot revalidate WORM {self.label} output parent: {error}"
            ) from error

    def target_exists(self) -> bool:
        try:
            os.stat(self.path.name, dir_fd=self.parent_descriptor,
                    follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True

    def open_existing(self) -> int:
        self.verify_parent()
        try:
            descriptor = os.open(
                self.path.name,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=self.parent_descriptor,
            )
        except OSError as error:
            raise WormError(
                f"cannot open bound WORM {self.label} output: {error}"
            ) from error
        try:
            metadata = os.fstat(descriptor)
            require(
                stat.S_ISREG(metadata.st_mode)
                and metadata.st_uid == os.geteuid()
                and metadata.st_nlink == 1
                and metadata.st_mode & 0o222 == 0,
                f"WORM {self.label} output identity or mode is unsafe",
            )
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise

    def close(self) -> None:
        if self.parent_descriptor >= 0:
            os.close(self.parent_descriptor)
            self.parent_descriptor = -1

    def __del__(self) -> None:
        try:
            self.close()
        except OSError:
            pass


_TRUSTED_AWS_CLI: TrustedFile | None = None
_TRUSTED_AWS_CA: TrustedFile | None = None
HANDLED_SIGNALS = tuple(
    signum for signum in (
        signal.SIGINT, signal.SIGTERM,
        getattr(signal, "SIGHUP", None), getattr(signal, "SIGQUIT", None),
    ) if signum is not None
)
SPAWN_BLOCKED_SIGNALS = frozenset(
    signum for signum in signal.valid_signals()
    if signum not in {signal.SIGKILL, signal.SIGSTOP}
)


class WormError(RuntimeError):
    pass


class WormInterrupted(WormError):
    pass


def require(condition: Any, message: str) -> None:
    if not condition:
        raise WormError(message)


def utc(value: dt.datetime | None = None) -> str:
    value = value or dt.datetime.now(dt.timezone.utc)
    value = value.astimezone(dt.timezone.utc).replace(microsecond=0)
    return value.isoformat().replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strict_json(data: bytes, label: str) -> Any:
    def reject_constant(value: str) -> None:
        raise WormError(f"non-finite JSON value in {label}: {value}")

    def parse_float(value: str) -> float:
        parsed = float(value)
        if not math.isfinite(parsed):
            raise WormError(f"non-finite JSON value in {label}: {value}")
        return parsed

    def pairs(items: Iterable[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise WormError(f"duplicate JSON key in {label}: {key}")
            result[key] = value
        return result

    try:
        return json.loads(
            data.decode("utf-8"), object_pairs_hook=pairs,
            parse_constant=reject_constant, parse_float=parse_float,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise WormError(f"invalid JSON in {label}: {error}") from error


def stable_read(path: Path, label: str) -> tuple[bytes, dict[str, Any]]:
    descriptor: int | None = None
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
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
        identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        require(
            identity == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            and len(data) == before.st_size,
            f"{label} changed while read",
        )
        return data, {"sha256": sha256_bytes(data), "size_bytes": len(data)}
    except OSError as error:
        raise WormError(f"cannot read {label}: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _trusted_root_file(entrypoint: Path, label: str, *, executable: bool) -> TrustedFile:
    """Resolve a fixed system entrypoint and reject user-mutable trust roots."""
    descriptor: int | None = None
    try:
        lexical = entrypoint.absolute()
        link_metadata = os.lstat(lexical)
        require(link_metadata.st_uid == 0, f"{label} entrypoint is not root-owned")
        resolved = lexical.resolve(strict=True)
        descriptor = os.open(
            resolved,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
        before = os.fstat(descriptor)
        digest = hashlib.sha256()
        size_bytes = 0
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            digest.update(block)
            size_bytes += len(block)
        after = os.fstat(descriptor)
        path_metadata = os.stat(resolved, follow_symlinks=False)
        metadata_identity = (
            before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
        )
        require(
            metadata_identity == (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
            ) == (
                path_metadata.st_dev, path_metadata.st_ino,
                path_metadata.st_size, path_metadata.st_mtime_ns,
            )
            and size_bytes == before.st_size
            and lexical.resolve(strict=True) == resolved
            and stat.S_ISREG(before.st_mode) and before.st_uid == 0
            and before.st_nlink >= 1 and before.st_mode & 0o022 == 0,
            f"{label} is not a protected root-owned regular file",
        )
        if executable:
            require(before.st_mode & 0o111 != 0, f"{label} is not executable")
        for directory in {lexical.parent, *lexical.parent.parents,
                          resolved.parent, *resolved.parent.parents}:
            directory_metadata = directory.stat()
            require(
                stat.S_ISDIR(directory_metadata.st_mode)
                and directory_metadata.st_uid == 0
                and directory_metadata.st_mode & 0o022 == 0,
                f"{label} path has an untrusted directory: {directory}",
            )
        return TrustedFile(
            path=resolved, device=before.st_dev, inode=before.st_ino,
            size_bytes=size_bytes, mtime_ns=before.st_mtime_ns,
            sha256=digest.hexdigest(),
        )
    except OSError as error:
        raise WormError(f"cannot validate {label}: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def trusted_aws_runtime() -> tuple[TrustedFile, TrustedFile]:
    """Pin AWS CLI and TLS roots for this process and detect later replacement."""
    global _TRUSTED_AWS_CLI, _TRUSTED_AWS_CA
    if _TRUSTED_AWS_CLI is None:
        cli = _trusted_root_file(AWS_CLI_ENTRYPOINT, "AWS CLI", executable=True)
        ca = _trusted_root_file(AWS_CA_ENTRYPOINT, "AWS CA bundle", executable=False)
        _TRUSTED_AWS_CLI = cli
        _TRUSTED_AWS_CA = ca
    else:
        require(_TRUSTED_AWS_CA is not None,
                "AWS CA trust root pin is missing")
        for entrypoint, pinned, label in (
            (AWS_CLI_ENTRYPOINT, _TRUSTED_AWS_CLI, "AWS CLI"),
            (AWS_CA_ENTRYPOINT, _TRUSTED_AWS_CA, "AWS CA bundle"),
        ):
            try:
                resolved = entrypoint.resolve(strict=True)
                metadata = resolved.stat()
            except OSError as error:
                raise WormError(f"cannot revalidate {label}: {error}") from error
            require(
                resolved == pinned.path
                and (metadata.st_dev, metadata.st_ino, metadata.st_size,
                     metadata.st_mtime_ns)
                == (pinned.device, pinned.inode, pinned.size_bytes,
                    pinned.mtime_ns)
                and metadata.st_uid == 0 and metadata.st_mode & 0o022 == 0,
                "AWS CLI or CA trust root changed during publication",
            )
    return _TRUSTED_AWS_CLI, _TRUSTED_AWS_CA


def running_source_hashes() -> dict[str, str]:
    values: dict[str, str] = {}
    for relative, resolver in RUNNING_SOURCE_MODULES.items():
        path = resolver().resolve(strict=True)
        _data, record = stable_read(path, f"running source {relative}")
        values[relative] = record["sha256"]
    return values


def source_snapshot_digest(values: dict[str, str]) -> str:
    return sha256_bytes(json.dumps(
        values, sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode())


def parse_time(value: Any, label: str) -> dt.datetime:
    require(type(value) is str, f"{label} is not a timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise WormError(f"{label} is invalid") from error
    require(parsed.tzinfo is not None, f"{label} has no timezone")
    return parsed.astimezone(dt.timezone.utc)


def stream_record(data: bytes) -> dict[str, Any]:
    try:
        return {
            "encoding": "utf-8", "text": data.decode(), "bytes": len(data),
            "sha256": sha256_bytes(data),
        }
    except UnicodeError:
        return {
            "encoding": "base64", "data": base64.b64encode(data).decode(),
            "bytes": len(data), "sha256": sha256_bytes(data),
        }


def aws_cli_environment() -> dict[str, str]:
    """Use only the instance-role chain, fixed CLI config files, and fixed CA."""
    _cli, ca = trusted_aws_runtime()
    environment = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    environment["AWS_CONFIG_FILE"] = os.devnull
    environment["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull
    environment["AWS_CA_BUNDLE"] = str(ca.path)
    environment["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] = "true"
    environment["AWS_CLI_AUTO_PROMPT"] = "off"
    environment["AWS_EC2_METADATA_DISABLED"] = "false"
    return environment


def _group_present(process_group: int) -> bool:
    try:
        os.killpg(process_group, 0)
    except ProcessLookupError:
        return False
    return True


def _wait_group_absent(process_group: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _group_present(process_group):
            return True
        time.sleep(0.05)
    return not _group_present(process_group)


def _terminate_group(
    process: subprocess.Popen[bytes], cleanup: dict[str, Any],
) -> tuple[bytes, bytes]:
    try:
        os.killpg(process.pid, signal.SIGTERM)
        cleanup["term_sent"] = True
    except ProcessLookupError:
        pass
    try:
        stdout, stderr = process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
            cleanup["kill_sent"] = True
        except ProcessLookupError:
            pass
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired as error:
            raise WormError("AWS CLI process group survived SIGKILL deadline") from error
    if _group_present(process.pid):
        try:
            os.killpg(process.pid, signal.SIGKILL)
            cleanup["kill_sent"] = True
        except ProcessLookupError:
            pass
    cleanup["child_reaped"] = process.returncode is not None
    cleanup["process_group_absent"] = _wait_group_absent(process.pid, 5)
    require(cleanup["child_reaped"] and cleanup["process_group_absent"],
            "AWS CLI process-group cleanup is incomplete")
    return stdout or b"", stderr or b""


def run_command(
    argv: list[str], timeout: float, *, pass_fds: tuple[int, ...] = (),
) -> dict[str, Any]:
    started = time.time_ns()
    process: subprocess.Popen[bytes] | None = None
    cleanup: dict[str, Any] = {
        "process_group_isolated": True, "term_sent": False,
        "kill_sent": False, "child_reaped": False,
        "process_group_absent": False,
    }
    previous_mask: set[signal.Signals] | None = None
    try:
        if hasattr(signal, "pthread_sigmask"):
            previous_mask = signal.pthread_sigmask(
                signal.SIG_BLOCK, SPAWN_BLOCKED_SIGNALS,
            )
        try:
            process = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True, env=aws_cli_environment(),
                pass_fds=pass_fds,
                preexec_fn=(
                    (lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask))
                    if previous_mask is not None else None
                ),
            )
        finally:
            if previous_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
                previous_mask = None
        stdout, stderr = process.communicate(timeout=timeout)
        code: int | None = process.returncode
        timed_out = False
        cleanup["child_reaped"] = True
        if not _group_present(process.pid):
            cleanup["process_group_absent"] = True
        else:
            _terminate_group(process, cleanup)
            raise WormError("AWS CLI exited while descendants remained")
    except subprocess.TimeoutExpired:
        code, timed_out = None, True
        require(process is not None, "AWS CLI process was not created")
        stdout, stderr = _terminate_group(process, cleanup)
    except BaseException:
        if process is not None and (
            process.returncode is None or _group_present(process.pid)
        ):
            _terminate_group(process, cleanup)
        raise
    return {
        "argv": list(argv), "started_at_ns": started,
        "finished_at_ns": time.time_ns(), "exit_code": code,
        "timed_out": timed_out, "stdout": stream_record(stdout),
        "stderr": stream_record(stderr),
        "combined_nul_sha256": sha256_bytes(stdout + b"\0" + stderr),
        "inherited_file_descriptor_count": len(pass_fds),
        "process_cleanup": cleanup,
    }


def text_stream(row: dict[str, Any], name: str) -> str:
    stream = row.get(name)
    require(type(stream) is dict and stream.get("encoding") == "utf-8",
            f"AWS command {name} is not UTF-8")
    text = stream.get("text")
    require(type(text) is str, f"AWS command {name} text is missing")
    return text


def command_json(row: dict[str, Any], label: str) -> Any:
    require(
        row.get("timed_out") is False
        and type(row.get("exit_code")) is int and row.get("exit_code") == 0,
        f"{label} failed",
    )
    require(text_stream(row, "stderr") == "", f"{label} wrote stderr")
    return strict_json(text_stream(row, "stdout").encode(), label)


def command_success(row: dict[str, Any], label: str) -> str:
    require(
        row.get("timed_out") is False
        and type(row.get("exit_code")) is int and row.get("exit_code") == 0,
        f"{label} failed",
    )
    require(text_stream(row, "stderr") == "", f"{label} wrote stderr")
    return text_stream(row, "stdout")


def bucket_head_value(
    row: dict[str, Any], *, bucket: str, region: str,
) -> dict[str, Any]:
    value = command_json(row, "S3 bucket ownership")
    require(
        type(value) is dict
        and set(value) == {"AccessPointAlias", "BucketArn", "BucketRegion"}
        and value.get("AccessPointAlias") is False
        and value.get("BucketArn") == f"arn:aws:s3:::{bucket}"
        and value.get("BucketRegion") == region,
        "S3 bucket ownership or HeadBucket identity differs",
    )
    return value


def normalized_bucket_location(value: Any) -> Any:
    # S3's legacy GetBucketLocation wire value for eu-west-1 is ``EU``.
    return "eu-west-1" if value == "EU" else value


def exact_missing_bucket(row: dict[str, Any]) -> None:
    require(
        row.get("timed_out") is False
        and type(row.get("exit_code")) is int and row.get("exit_code") == 254
        and text_stream(row, "stdout") == ""
        and re.fullmatch(
            r"\n?An error occurred \(404\) when calling the HeadBucket "
            r"operation: Not Found\n",
            text_stream(row, "stderr"),
        ) is not None,
        "S3 bucket absence was not an exact HeadBucket 404",
    )


def aws_base(profile: str, region: str, service: str, operation: str) -> list[str]:
    require(profile == "default",
            "only isolated instance-role AWS profile default is supported")
    cli, ca = trusted_aws_runtime()
    return [
        str(cli.path), service, operation,
        "--region", region, "--ca-bundle", str(ca.path),
        "--no-cli-pager", "--output", "json",
    ]


def local_release_identity(
    release_root: Path, offline_path: Path,
) -> tuple[dict[str, Any], bytes]:
    rows, checksum_raw = release_worm_bundle.parse_checksums(release_root)
    manifest_raw, manifest_record = stable_read(
        release_root / "archive-manifest.json", "archive manifest",
    )
    require(
        rows.get("archive-manifest.json") == manifest_record["sha256"],
        "archive manifest is not bound by SHA256SUMS",
    )
    manifest = strict_json(manifest_raw, "archive manifest")
    require(type(manifest) is dict and manifest.get("schema") == ARCHIVE_SCHEMA,
            "archive manifest schema differs")
    run_id = manifest.get("run_id")
    candidate = manifest.get("candidate_image_id")
    pair = manifest.get("release_pair")
    require(type(run_id) is str and RUN_ID.fullmatch(run_id), "release run ID is invalid")
    require(type(candidate) is str and IMAGE_ID.fullmatch(candidate),
            "release candidate image ID is invalid")
    require(type(pair) is dict, "release pair is missing")
    pair_hash = pair.get("pair_sha256")
    require(type(pair_hash) is str and SHA256.fullmatch(pair_hash),
            "release pair SHA-256 is invalid")

    offline_raw, offline_record = stable_read(offline_path, "offline smoke report")
    offline = strict_json(offline_raw, "offline smoke report")
    require(type(offline) is dict, "offline smoke report is not an object")
    inputs = offline.get("inputs")
    require(type(inputs) is dict, "offline smoke inputs are missing")
    expected_checksum = sha256_bytes(checksum_raw)
    require(inputs.get("expected_sha256sums_sha256") == expected_checksum,
            "offline smoke checksum input differs")
    validated_offline = offline_release_smoke.validate_report_file(
        offline_path,
        release_root=release_root,
        expected_sha256sums_sha256=expected_checksum,
        expected_docker_host=inputs.get("expected_docker_host"),
        require_read_only=True,
    )
    require(validated_offline == offline,
            "offline smoke changed across strict validation")
    repeated_offline_raw, repeated_offline_record = stable_read(
        offline_path, "offline smoke report after strict validation",
    )
    require(repeated_offline_raw == offline_raw
            and repeated_offline_record == offline_record,
            "offline smoke changed during strict validation")
    binding = offline.get("release")
    require(
        type(binding) is dict and binding.get("run_id") == run_id
        and binding.get("candidate_image_id") == candidate
        and binding.get("archive_manifest_sha256") == manifest_record["sha256"],
        "offline smoke release identity differs",
    )
    run_raw, run_record = stable_read(
        release_root / "manifests" / "production-release-run.json",
        "archived production release run manifest",
    )
    require(
        rows.get("manifests/production-release-run.json") == run_record["sha256"]
        and manifest.get("run_manifest_sha256") == run_record["sha256"]
        and pair.get("run_manifest_sha256") == run_record["sha256"],
        "archived production release run manifest is not bound",
    )
    run = strict_json(run_raw, "archived production release run manifest")
    require(type(run) is dict and run.get("status") == "passed"
            and run.get("admission") == "approved",
            "archived production release was not approved")
    source_hashes = run.get("source_sha256")
    require(type(source_hashes) is dict and source_hashes
            and all(type(name) is str and type(digest) is str
                    and SHA256.fullmatch(digest)
                    for name, digest in source_hashes.items()),
            "archived production release source hashes are invalid")
    try:
        source_inventory = offline_release_smoke.validate_source_inventory(
            run.get("source_inventory")
        )
        expected_hashes = offline_release_smoke.source_content_hashes(
            source_inventory
        )
    except offline_release_smoke.SmokeError as error:
        raise WormError(str(error)) from error
    require(source_hashes == expected_hashes,
            "archived production source hashes differ from its structured inventory")
    running_sources = running_source_hashes()
    require(
        all(source_hashes.get(name) == digest
            for name, digest in running_sources.items()),
        "running WORM publisher sources differ from the archived release",
    )
    run_candidate = run.get("candidate")
    require(run.get("run_id") == run_id and type(run_candidate) is dict
            and run_candidate.get("go_image_id") == candidate,
            "archived production release identity differs")
    source_snapshot = manifest.get("source_snapshot_sha256")
    require(type(source_snapshot) is str and SHA256.fullmatch(source_snapshot)
            and run.get("source_snapshot_sha256") == source_snapshot
            and source_snapshot_digest(source_inventory) == source_snapshot,
            "archived production release source snapshot differs")

    check_raw, check_record = stable_read(
        release_root / "manifests" / "production-release-check.json",
        "archived production release check manifest",
    )
    require(
        rows.get("manifests/production-release-check.json") == check_record["sha256"]
        and manifest.get("check_manifest_sha256") == check_record["sha256"]
        and pair.get("check_manifest_sha256") == check_record["sha256"],
        "archived production release check manifest is not bound",
    )
    check = strict_json(check_raw, "archived production release check manifest")
    check_candidate = check.get("candidate") if type(check) is dict else None
    require(type(check) is dict and check.get("status") == "passed"
            and check.get("admission") == "approved"
            and check.get("run_id") == run_id
            and type(check_candidate) is dict
            and check_candidate.get("go_image_id") == candidate
            and check.get("source_sha256") == source_hashes
            and check.get("source_inventory") == source_inventory
            and check.get("source_snapshot_sha256") == source_snapshot
            and check.get("run_manifest_sha256") == run_record["sha256"],
            "archived production release check identity differs")
    try:
        buildx_verification = offline_release_smoke.validate_release_check_contract(
            run, check, run_manifest_sha256=run_record["sha256"],
        )
        buildx_inspect = offline_release_smoke.validate_archived_buildx_inspect(
            release_root, rows, manifest, run, run_id,
        )
        buildx_inspect_sha256 = buildx_inspect["sha256"]
    except offline_release_smoke.SmokeError as error:
        raise WormError(
            f"archived production release check contract failed: {error}",
        ) from error
    require(
        binding.get("check_manifest_sha256") == check_record["sha256"]
        and binding.get("buildx_state_verification_sha256")
        == sha256_bytes(offline_release_smoke.canonical(buildx_verification))
        and binding.get("buildx_inspect_sha256") == buildx_inspect_sha256,
        "offline smoke production check binding differs",
    )

    run_outputs = run.get("related_outputs")
    check_outputs = check.get("related_outputs")
    pair_without_hash = dict(pair)
    claimed_pair_hash = pair_without_hash.pop("pair_sha256", None)
    require(
        set(pair) == RELEASE_PAIR_FIELDS
        and pair.get("schema") == "go-edge-production-release-pair-v1"
        and pair.get("run_id") == run_id
        and pair.get("run_started_at") == run.get("started_at")
        and pair.get("run_finished_at") == run.get("finished_at")
        and pair.get("check_started_at") == check.get("started_at")
        and pair.get("check_finished_at") == check.get("finished_at")
        and type(run_outputs) is dict and run_outputs == check_outputs
        and pair.get("run_manifest_path") == run_outputs.get("run_journal")
        and pair.get("check_manifest_path") == run_outputs.get("check_result")
        and pair.get("run_manifest_sha256") == run_record["sha256"]
        and pair.get("check_manifest_sha256") == check_record["sha256"]
        and pair.get("source_snapshot_sha256") == source_snapshot
        and pair.get("candidate_image_id") == candidate
        and claimed_pair_hash == pair_hash
        and sha256_bytes(json.dumps(
            pair_without_hash, sort_keys=True, separators=(",", ":"),
            allow_nan=False,
        ).encode()) == pair_hash,
        "archived production release pair differs",
    )
    policy = run.get("expected_aws_identity")
    require(type(policy) is dict, "archived AWS identity policy is missing")
    principal_prefix = policy.get("principal_prefix")
    require(type(principal_prefix) is str and bool(principal_prefix)
            and policy.get("principal_regex") is None,
            "archived AWS identity policy is not a principal-prefix policy")
    release_policy = {
        "aws_region": policy.get("region"),
        "aws_profile": run.get("aws_profile"),
        "account_id": policy.get("account_id"),
        "principal_prefix": principal_prefix,
    }
    return {
        "run_id": run_id, "candidate_image_id": candidate,
        "release_pair_sha256": pair_hash,
        "sha256sums_sha256": expected_checksum,
        "archive_manifest_sha256": manifest_record["sha256"],
        "offline_smoke_sha256": offline_record["sha256"],
        "buildx_inspect_sha256": buildx_inspect_sha256,
        "release_policy": release_policy,
    }, offline_raw


def expected_metadata(identity: dict[str, Any]) -> dict[str, str]:
    return {
        "run-id": identity["run_id"],
        "release-pair-sha256": identity["release_pair_sha256"],
        "sha256sums-sha256": identity["sha256sums_sha256"],
        "archive-manifest-sha256": identity["archive_manifest_sha256"],
        "candidate-image-id": identity["candidate_image_id"],
        "offline-smoke-sha256": identity["offline_smoke_sha256"],
        "buildx-inspect-sha256": identity["buildx_inspect_sha256"],
        "publish-attempt-id": identity["publish_attempt_id"],
        "publish-intent-sha256": identity["publish_intent_sha256"],
        "publisher-source-sha256": identity["publisher_source_sha256"],
        "aws-cli-sha256": identity["aws_cli_sha256"],
        "aws-ca-sha256": identity["aws_ca_sha256"],
        "uploader-principal-arn": identity["principal_arn"],
    }


def valid_bucket_name(value: Any) -> bool:
    return (
        type(value) is str and BUCKET.fullmatch(value) is not None
        and ".." not in value and ".-" not in value and "-." not in value
        and not value.startswith("xn--")
        and not value.endswith(("-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"))
    )


def validate_receipt_shape(receipt: Any) -> dict[str, Any]:
    require(type(receipt) is dict and set(receipt) == RECEIPT_FIELDS,
            "WORM receipt fields differ")
    require(receipt.get("schema") == SCHEMA and receipt.get("status") == "passed",
            "WORM receipt schema or status differs")
    require(type(receipt.get("run_id")) is str and RUN_ID.fullmatch(receipt["run_id"]),
            "WORM receipt run ID is invalid")
    for field in (
        "release_pair_sha256", "sha256sums_sha256", "archive_manifest_sha256",
        "offline_smoke_sha256", "buildx_inspect_sha256", "object_sha256",
        "publish_attempt_id",
        "publish_intent_sha256", "publisher_source_sha256",
        "aws_cli_sha256", "aws_ca_sha256",
    ):
        require(type(receipt.get(field)) is str and SHA256.fullmatch(receipt[field]),
                f"WORM receipt {field} is invalid")
    require(type(receipt.get("candidate_image_id")) is str
            and IMAGE_ID.fullmatch(receipt["candidate_image_id"]),
            "WORM receipt candidate is invalid")
    require(type(receipt.get("account_id")) is str
            and ACCOUNT_ID.fullmatch(receipt["account_id"]),
            "WORM receipt account ID is invalid")
    require(type(receipt.get("principal_arn")) is str
            and receipt["principal_arn"].startswith(
                f"arn:aws:sts::{receipt['account_id']}:assumed-role/"
            )
            and not any(character.isspace() for character in receipt["principal_arn"]),
            "WORM receipt principal is invalid")
    require(type(receipt.get("retention_days")) is int
            and MIN_RETENTION_DAYS <= receipt["retention_days"] <= 3650
            and type(receipt.get("cleanup_max_seconds")) is int
            and MIN_CLEANUP_MAX_SECONDS <= receipt["cleanup_max_seconds"]
            <= 24 * 60 * 60
            and type(receipt.get("audit_retention_days")) is int
            and MIN_AUDIT_RETENTION_DAYS
            <= receipt["audit_retention_days"] <= 3650,
            "WORM receipt retention budgets are invalid")
    required_retention = (
        dt.timedelta(seconds=receipt["cleanup_max_seconds"])
        + dt.timedelta(days=receipt["audit_retention_days"])
    )
    require(dt.timedelta(days=receipt["retention_days"]) >= required_retention,
            "WORM receipt retention does not cover cleanup and audit budgets")
    require(type(receipt.get("aws_region")) is str
            and REGION.fullmatch(receipt["aws_region"])
            and type(receipt.get("aws_profile")) is str
            and PROFILE.fullmatch(receipt["aws_profile"])
            and receipt["aws_profile"] == "default",
            "WORM receipt AWS selector is invalid")
    require(valid_bucket_name(receipt.get("bucket")),
            "WORM receipt bucket is invalid")
    require(type(receipt.get("key")) is str and KEY.fullmatch(receipt["key"])
            and ".." not in Path(receipt["key"]).parts,
            "WORM receipt key is invalid")
    require(receipt.get("storage_uri") == f"s3://{receipt['bucket']}/{receipt['key']}",
            "WORM receipt storage URI differs")
    require(type(receipt.get("version_id")) is str and bool(receipt["version_id"])
            and receipt["version_id"] != "null"
            and len(receipt["version_id"]) <= 1024
            and not any(ch.isspace() for ch in receipt["version_id"]),
            "WORM receipt version ID is invalid")
    require(type(receipt.get("object_size_bytes")) is int
            and 0 < receipt["object_size_bytes"] <= PUT_OBJECT_MAX_BYTES,
            "WORM receipt object size is invalid")
    require(type(receipt.get("metadata")) is dict
            and set(receipt["metadata"]) == METADATA_KEYS
            and all(type(value) is str and value for value in receipt["metadata"].values()),
            "WORM receipt metadata differs")
    require(receipt["metadata"] == expected_metadata(receipt),
            "WORM receipt metadata is not bound to its release identity")
    require(receipt.get("retention_mode") == "COMPLIANCE",
            "WORM receipt retention mode differs")
    recorded = parse_time(receipt.get("recorded_at"), "WORM receipt recorded_at")
    retained = parse_time(receipt.get("retention_until"), "WORM receipt retention_until")
    require(receipt["recorded_at"].endswith("Z")
            and receipt["retention_until"].endswith("Z")
            and retained > recorded
            and retained - recorded <= dt.timedelta(days=3651)
            and retained - recorded >= required_retention
            and retained > dt.datetime.now(dt.timezone.utc),
            "WORM receipt retention is not active")
    return receipt


def validate_object_head(
    head: Any, receipt: dict[str, Any], *, label: str,
) -> dict[str, Any]:
    checksum = base64.b64encode(bytes.fromhex(receipt["object_sha256"])).decode()
    require(
        type(head) is dict and head.get("VersionId") == receipt["version_id"]
        and type(head.get("ContentLength")) is int
        and head.get("ContentLength") == receipt["object_size_bytes"]
        and head.get("ChecksumSHA256") == checksum
        and head.get("ChecksumType") == "FULL_OBJECT"
        and head.get("Metadata") == receipt["metadata"]
        and head.get("DeleteMarker") in (None, False)
        and type(head.get("DeleteMarker")) in (type(None), bool)
        and head.get("MissingMeta") in (None, 0)
        and type(head.get("MissingMeta")) in (type(None), int)
        and head.get("ObjectLockMode") == "COMPLIANCE"
        and parse_time(head.get("ObjectLockRetainUntilDate"), f"{label} retention")
        == parse_time(receipt["retention_until"], "receipt retention"),
        f"{label} differs from receipt",
    )
    return head


def verify_receipt_online(
    receipt: dict[str, Any], *, expected_account_id: str,
    expected_principal_prefix: str,
    execute: Callable[[list[str], float], dict[str, Any]] = run_command,
) -> dict[str, Any]:
    validate_receipt_shape(receipt)
    profile, region = receipt["aws_profile"], receipt["aws_region"]
    evidence: dict[str, Any] = {}
    identity_row = execute(aws_base(profile, region, "sts", "get-caller-identity"), 30)
    identity = command_json(identity_row, "AWS caller identity")
    require(type(identity) is dict and identity.get("Account") == expected_account_id,
            "AWS WORM account differs")
    arn = identity.get("Arn")
    require(type(arn) is str and arn.startswith(expected_principal_prefix),
            "AWS WORM principal differs")
    require(receipt["account_id"] == expected_account_id
            and receipt["principal_arn"].startswith(expected_principal_prefix),
            "WORM receipt AWS identity differs")
    evidence["identity"] = {"command": identity_row, "value": identity}

    bucket_args = [
        "--bucket", receipt["bucket"],
        "--expected-bucket-owner", expected_account_id,
    ]
    head_bucket_row = execute(
        aws_base(profile, region, "s3api", "head-bucket") + bucket_args, 30,
    )
    bucket_head = bucket_head_value(
        head_bucket_row, bucket=receipt["bucket"], region=region,
    )
    evidence["bucket_ownership"] = {
        "command": head_bucket_row, "value": bucket_head,
    }

    location_row = execute(
        aws_base(profile, region, "s3api", "get-bucket-location") + bucket_args, 30,
    )
    location = command_json(location_row, "S3 bucket location")
    expected_location = None if region == "us-east-1" else region
    require(type(location) is dict
            and normalized_bucket_location(location.get("LocationConstraint"))
            == expected_location,
            "S3 bucket region differs")
    evidence["bucket_location"] = {"command": location_row, "value": location}

    versioning_row = execute(
        aws_base(profile, region, "s3api", "get-bucket-versioning") + bucket_args, 30,
    )
    versioning = command_json(versioning_row, "S3 bucket versioning")
    require(type(versioning) is dict and versioning.get("Status") == "Enabled",
            "S3 bucket versioning is not enabled")
    evidence["bucket_versioning"] = {"command": versioning_row, "value": versioning}

    ownership_row = execute(
        aws_base(profile, region, "s3api", "get-bucket-ownership-controls")
        + bucket_args, 30,
    )
    ownership = command_json(ownership_row, "S3 bucket ownership controls")
    require(type(ownership) is dict and ownership == {
        "OwnershipControls": {
            "Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}],
        },
    }, "S3 bucket ownership controls are not BucketOwnerEnforced")
    evidence["bucket_ownership_controls"] = {
        "command": ownership_row, "value": ownership,
    }

    lock_row = execute(
        aws_base(profile, region, "s3api", "get-object-lock-configuration")
        + bucket_args, 30,
    )
    lock = command_json(lock_row, "S3 Object Lock configuration")
    require(type(lock) is dict
            and lock.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled") == "Enabled",
            "S3 Object Lock is not enabled")
    evidence["bucket_object_lock"] = {"command": lock_row, "value": lock}

    object_args = [
        "--bucket", receipt["bucket"], "--key", receipt["key"],
        "--version-id", receipt["version_id"],
        "--expected-bucket-owner", expected_account_id,
    ]
    head_row = execute(
        aws_base(profile, region, "s3api", "head-object")
        + object_args + ["--checksum-mode", "ENABLED"], 60,
    )
    head = command_json(head_row, "S3 locked object HEAD")
    validate_object_head(head, receipt, label="S3 locked object HEAD")
    evidence["object_head"] = {"command": head_row, "value": head}

    retention_row = execute(
        aws_base(profile, region, "s3api", "get-object-retention") + object_args, 30,
    )
    retention = command_json(retention_row, "S3 object retention")
    value = retention.get("Retention") if type(retention) is dict else None
    require(type(value) is dict and value.get("Mode") == "COMPLIANCE"
            and parse_time(value.get("RetainUntilDate"), "S3 retention date")
            == parse_time(receipt["retention_until"], "receipt retention"),
            "S3 object retention differs from receipt")
    evidence["object_retention"] = {"command": retention_row, "value": retention}
    return evidence


def write_json_bound(target: BoundOutput, value: dict[str, Any]) -> bytes:
    """Atomically publish JSON from a nameless inode and never unlink a target.

    There is no POSIX unlink-if-inode primitive.  Once the final name is linked,
    every exceptional path therefore preserves it for an operator to inspect;
    deleting by basename after a stat check would permit a same-UID replacement
    race.  O_TMPFILE keeps the pre-publication inode nameless, so closing it is
    sufficient when publication has not happened.
    """
    target.verify_parent()
    require(not target.target_exists(),
            f"WORM {target.label} already exists: {target.path}")
    data = json.dumps(
        value, indent=2, sort_keys=True, allow_nan=False,
    ).encode() + b"\n"
    descriptor: int | None = None
    published = False
    try:
        require(hasattr(os, "O_TMPFILE"),
                "this platform cannot create nameless WORM output inodes")
        descriptor = os.open(
            ".",
            os.O_RDWR | os.O_TMPFILE
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            0o400,
            dir_fd=target.parent_descriptor,
        )
        written = 0
        while written < len(data):
            count = os.write(descriptor, data[written:])
            require(type(count) is int and 0 < count <= len(data) - written,
                    f"short write while creating WORM {target.label}")
            written += count
        os.fchmod(descriptor, 0o444)
        os.fsync(descriptor)
        temporary_metadata = os.fstat(descriptor)
        temporary_identity = (temporary_metadata.st_dev, temporary_metadata.st_ino)
        require(
            stat.S_ISREG(temporary_metadata.st_mode)
            and temporary_metadata.st_uid == os.geteuid()
            and temporary_metadata.st_nlink == 0
            and temporary_metadata.st_size == len(data)
            and stat.S_IMODE(temporary_metadata.st_mode) == 0o444,
            f"anonymous WORM {target.label} identity or size differs",
        )
        os.lseek(descriptor, 0, os.SEEK_SET)
        temporary_chunks: list[bytes] = []
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            temporary_chunks.append(block)
        temporary_after = os.fstat(descriptor)
        temporary_data = b"".join(temporary_chunks)
        require(
            (temporary_after.st_dev, temporary_after.st_ino)
            == temporary_identity
            and stat.S_ISREG(temporary_after.st_mode)
            and temporary_after.st_uid == os.geteuid()
            and temporary_after.st_nlink == 0
            and temporary_after.st_size == len(data)
            and stat.S_IMODE(temporary_after.st_mode) == 0o444
            and temporary_data == data
            and sha256_bytes(temporary_data) == sha256_bytes(data),
            f"anonymous WORM {target.label} bytes differ before publication",
        )
        try:
            os.link(
                f"/proc/self/fd/{descriptor}", target.path.name,
                dst_dir_fd=target.parent_descriptor,
                follow_symlinks=True,
            )
        except FileExistsError as error:
            raise WormError(
                f"WORM {target.label} appeared during publish: {target.path}"
            ) from error
        published = True
        os.fsync(target.parent_descriptor)
        target.verify_parent()
        final_descriptor = target.open_existing()
        try:
            final_before = os.fstat(final_descriptor)
            final_chunks: list[bytes] = []
            while True:
                block = os.read(final_descriptor, 1024 * 1024)
                if not block:
                    break
                final_chunks.append(block)
            final_after = os.fstat(final_descriptor)
            final_data = b"".join(final_chunks)
            target.verify_parent()
            final_path_metadata = os.stat(
                target.path.name, dir_fd=target.parent_descriptor,
                follow_symlinks=False,
            )
            require(
                (final_before.st_dev, final_before.st_ino)
                == (final_after.st_dev, final_after.st_ino)
                == (final_path_metadata.st_dev, final_path_metadata.st_ino)
                == temporary_identity
                and stat.S_ISREG(final_after.st_mode)
                and final_after.st_uid == os.geteuid()
                and final_after.st_nlink == 1
                and final_after.st_size == len(data)
                and stat.S_IMODE(final_after.st_mode) == 0o444
                and final_data == data
                and sha256_bytes(final_data) == sha256_bytes(data),
                f"published WORM {target.label} identity or bytes changed",
            )
        finally:
            os.close(final_descriptor)
        return data
    except BaseException as error:
        if published:
            raise WormError(
                f"WORM {target.label} failed after publication; retained residue: "
                f"{target.path}"
            ) from error
        raise
    finally:
        if descriptor is not None:
            os.close(descriptor)


def write_receipt_bound(target: BoundOutput, receipt: dict[str, Any]) -> None:
    validate_receipt_shape(receipt)
    write_json_bound(target, receipt)


def read_json_bound(target: BoundOutput) -> tuple[dict[str, Any], bytes, str]:
    descriptor = target.open_existing()
    try:
        before = os.fstat(descriptor)
        chunks: list[bytes] = []
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            chunks.append(block)
        after = os.fstat(descriptor)
        raw = b"".join(chunks)
        require(
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            and len(raw) == before.st_size,
            f"WORM {target.label} changed while read",
        )
        value = strict_json(raw, f"WORM {target.label}")
        require(type(value) is dict, f"WORM {target.label} is not an object")
        return value, raw, sha256_bytes(raw)
    finally:
        os.close(descriptor)


def write_receipt(path: Path, receipt: dict[str, Any]) -> None:
    path = Path(path).resolve()
    target = prepare_output_parent(path, "receipt")
    try:
        write_receipt_bound(target, receipt)
    finally:
        target.close()


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def prepare_output_parent(path: Path, label: str) -> BoundOutput:
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as error:
        raise WormError(f"cannot create WORM {label} output parent: {error}") from error
    parent = path.parent.resolve()
    require(parent == path.parent and parent.is_dir() and not parent.is_symlink(),
            f"WORM {label} output parent is unsafe")
    descriptor: int | None = None
    try:
        descriptor = os.open(
            parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        metadata = os.fstat(descriptor)
        require(stat.S_ISDIR(metadata.st_mode)
                and metadata.st_uid == os.geteuid()
                and metadata.st_nlink >= 2
                and metadata.st_mode & 0o022 == 0,
                f"WORM {label} output parent ownership or mode is unsafe")
        os.fsync(descriptor)
        result = BoundOutput(
            path=path, label=label, parent_descriptor=descriptor,
            parent_device=metadata.st_dev, parent_inode=metadata.st_ino,
        )
        descriptor = None
        result.verify_parent()
        return result
    except OSError as error:
        raise WormError(f"cannot verify WORM {label} output parent: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def validate_output_paths(
    release_root: Path, offline_report: Path,
    bundle_output: Path, receipt_output: Path, *, resume: bool = False,
) -> tuple[
    Path, Path, Path, Path,
    BoundOutput, BoundOutput, BoundOutput, BoundOutput,
    tuple[bool, bool, bool, bool],
]:
    require(type(resume) is bool, "WORM resume selector is invalid")
    release_root = release_root.resolve()
    offline_report = offline_report.resolve()
    bundle_output = bundle_output.parent.resolve() / bundle_output.name
    receipt_output = receipt_output.parent.resolve() / receipt_output.name
    intent_output = receipt_output.with_name(receipt_output.name + ".intent.json")
    bucket_create_output = receipt_output.with_name(
        receipt_output.name + ".bucket-create.json"
    )
    require(not _inside(bundle_output, release_root)
            and not _inside(receipt_output, release_root)
            and not _inside(intent_output, release_root)
            and not _inside(bucket_create_output, release_root),
            "WORM outputs must be outside the finalized release")
    require(len({bundle_output, receipt_output, intent_output,
                 bucket_create_output, offline_report}) == 5,
            "WORM output paths overlap an input or each other")
    outputs = (bundle_output, receipt_output, intent_output, bucket_create_output)
    require(not any(left in right.parents
                    for left in outputs for right in outputs if left != right),
            "WORM output paths must not be ancestors of each other")
    bundle_target = prepare_output_parent(bundle_output, "bundle")
    try:
        receipt_target = prepare_output_parent(receipt_output, "receipt")
        intent_target = prepare_output_parent(intent_output, "intent")
        bucket_create_target = prepare_output_parent(
            bucket_create_output, "bucket create intent",
        )
    except BaseException:
        bundle_target.close()
        if "receipt_target" in locals():
            receipt_target.close()
        if "intent_target" in locals():
            intent_target.close()
        raise
    try:
        for target in (
            bundle_target, receipt_target, intent_target, bucket_create_target,
        ):
            target.verify_parent()
        bundle_exists = bundle_target.target_exists()
        intent_exists = intent_target.target_exists()
        receipt_exists = receipt_target.target_exists()
        bucket_create_exists = bucket_create_target.target_exists()
        if resume:
            require(not intent_exists or bundle_exists,
                    "WORM resume intent exists without its deterministic bundle")
            require(not receipt_exists or (bundle_exists and intent_exists),
                    "WORM resume receipt exists without its bundle and intent")
            require(not bucket_create_exists or (bundle_exists and intent_exists),
                    "WORM bucket create intent exists without publish inputs")
        else:
            require(not bundle_exists and not intent_exists and not receipt_exists
                    and not bucket_create_exists,
                    "new WORM publication outputs already exist")
        return (
            bundle_output, receipt_output, intent_output, bucket_create_output,
            bundle_target, receipt_target, intent_target, bucket_create_target,
            (bundle_exists, intent_exists, receipt_exists, bucket_create_exists),
        )
    except BaseException:
        bundle_target.close()
        receipt_target.close()
        intent_target.close()
        bucket_create_target.close()
        raise


def verify_bucket_controls(
    *, bucket: str, region: str, profile: str, expected_account_id: str,
    execute: Callable[[list[str], float], dict[str, Any]],
) -> dict[str, Any]:
    bucket_args = [
        "--bucket", bucket, "--expected-bucket-owner", expected_account_id,
    ]
    evidence: dict[str, Any] = {}
    head = execute(
        aws_base(profile, region, "s3api", "head-bucket") + bucket_args, 30,
    )
    bucket_head = bucket_head_value(head, bucket=bucket, region=region)
    evidence["bucket_ownership"] = {"command": head, "value": bucket_head}
    location_row = execute(
        aws_base(profile, region, "s3api", "get-bucket-location") + bucket_args, 30,
    )
    location = command_json(location_row, "S3 bucket location")
    expected_location = None if region == "us-east-1" else region
    require(type(location) is dict
            and normalized_bucket_location(location.get("LocationConstraint"))
            == expected_location,
            "S3 bucket region differs")
    evidence["bucket_location"] = {"command": location_row, "value": location}
    versioning_row = execute(
        aws_base(profile, region, "s3api", "get-bucket-versioning") + bucket_args, 30,
    )
    versioning = command_json(versioning_row, "S3 bucket versioning")
    require(type(versioning) is dict and versioning.get("Status") == "Enabled",
            "S3 bucket versioning is not enabled")
    evidence["bucket_versioning"] = {"command": versioning_row, "value": versioning}
    ownership_row = execute(
        aws_base(profile, region, "s3api", "get-bucket-ownership-controls")
        + bucket_args, 30,
    )
    ownership = command_json(ownership_row, "S3 bucket ownership controls")
    require(type(ownership) is dict and ownership == {
        "OwnershipControls": {
            "Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}],
        },
    }, "S3 bucket ownership controls are not BucketOwnerEnforced")
    evidence["bucket_ownership_controls"] = {
        "command": ownership_row, "value": ownership,
    }
    lock_row = execute(
        aws_base(profile, region, "s3api", "get-object-lock-configuration")
        + bucket_args, 30,
    )
    lock = command_json(lock_row, "S3 Object Lock configuration")
    require(type(lock) is dict
            and lock.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled") == "Enabled",
            "S3 Object Lock is not enabled")
    evidence["bucket_object_lock"] = {"command": lock_row, "value": lock}
    return evidence


def exact_key_version_history(
    provisional: dict[str, Any], *, expected_account_id: str,
    execute: Callable[[list[str], float], dict[str, Any]],
) -> tuple[list[str], list[str]]:
    """Return bounded, exact-key data versions and delete markers."""
    profile = provisional["aws_profile"]
    region = provisional["aws_region"]
    listed_row = execute(
        aws_base(profile, region, "s3api", "list-object-versions") + [
            "--bucket", provisional["bucket"], "--prefix", provisional["key"],
            "--expected-bucket-owner", expected_account_id,
            "--page-size", str(MAX_RECONCILE_LIST_ITEMS),
            "--max-items", str(MAX_RECONCILE_LIST_ITEMS),
        ], 60,
    )
    listed = command_json(listed_row, "S3 WORM object-version inventory")
    require(type(listed) is dict
            and listed.get("IsTruncated") in (None, False)
            and listed.get("NextToken") is None,
            "S3 WORM object-version inventory is invalid or truncated")
    versions: list[str] = []
    delete_markers: list[str] = []
    for field, kind in (("Versions", "version"), ("DeleteMarkers", "delete-marker")):
        rows = listed.get(field, [])
        require(type(rows) is list,
                f"S3 WORM object-version {field} inventory is invalid")
        for item in rows:
            require(type(item) is dict
                    and type(item.get("Key")) is str
                    and type(item.get("VersionId")) is str
                    and item["VersionId"] not in ("", "null")
                    and len(item["VersionId"]) <= 1024
                    and not any(character.isspace()
                                for character in item["VersionId"]),
                    f"S3 WORM object-version {field} row is invalid")
            if item["Key"] != provisional["key"]:
                continue
            if kind == "version":
                versions.append(item["VersionId"])
            else:
                delete_markers.append(item["VersionId"])
    histories = versions + delete_markers
    require(len(set(histories)) == len(histories),
            "S3 WORM object-version inventory has duplicate rows")
    require(len(histories) <= MAX_EXACT_KEY_HISTORY,
            "S3 WORM exact-key version history exceeds the recovery bound")
    return versions, delete_markers


def require_empty_exact_key_history(
    provisional: dict[str, Any], *, expected_account_id: str,
    execute: Callable[[list[str], float], dict[str, Any]],
) -> None:
    versions, delete_markers = exact_key_version_history(
        provisional, expected_account_id=expected_account_id, execute=execute,
    )
    require(not versions and not delete_markers,
            "S3 WORM exact-key history is not empty before fresh upload")


def require_exclusive_published_history(
    receipt: dict[str, Any], *, expected_account_id: str,
    execute: Callable[[list[str], float], dict[str, Any]],
) -> None:
    versions, delete_markers = exact_key_version_history(
        receipt, expected_account_id=expected_account_id, execute=execute,
    )
    require(versions == [receipt["version_id"]] and not delete_markers,
            "S3 WORM exact-key history is not exclusive after upload")


def recover_uploaded_object(
    provisional: dict[str, Any], *, expected_account_id: str,
    execute: Callable[[list[str], float], dict[str, Any]],
) -> dict[str, Any] | None:
    """Reconcile exact immutable versions for this durable publish attempt.

    An unversioned HEAD is insufficient because a later version or delete marker
    can hide the committed version.  Enumerate the exact key and validate every
    immutable version by VersionId.  No exact history means the caller may try a
    conditional PutObject; any history without exactly one matching nonce is a
    collision and fails closed.
    """
    versions, delete_markers = exact_key_version_history(
        provisional, expected_account_id=expected_account_id, execute=execute,
    )
    histories = versions + delete_markers
    if not histories:
        return None

    profile = provisional["aws_profile"]
    region = provisional["aws_region"]
    matches: list[dict[str, Any]] = []
    for version_id in versions:
        head_row = execute(
            aws_base(profile, region, "s3api", "head-object") + [
                "--bucket", provisional["bucket"], "--key", provisional["key"],
                "--version-id", version_id,
                "--expected-bucket-owner", expected_account_id,
                "--checksum-mode", "ENABLED",
            ], 60,
        )
        head = command_json(
            head_row, f"S3 WORM immutable version {version_id} HEAD",
        )
        require(type(head) is dict and head.get("VersionId") == version_id
                and type(head.get("Metadata")) is dict,
                f"S3 WORM immutable version {version_id} HEAD is invalid")
        observed_attempt = head["Metadata"].get("publish-attempt-id")
        require(type(observed_attempt) is str
                and SHA256.fullmatch(observed_attempt),
                f"S3 WORM immutable version {version_id} has no valid publish nonce")
        if observed_attempt != provisional["publish_attempt_id"]:
            continue
        require(
            head["Metadata"].get("publish-intent-sha256")
            == provisional["publish_intent_sha256"],
            "S3 WORM history reused the publish nonce with another intent",
        )
        candidate = dict(provisional)
        candidate["version_id"] = version_id
        candidate["recorded_at"] = utc()
        candidate = validate_receipt_shape(candidate)
        validate_object_head(
            head, candidate,
            label=f"S3 WORM immutable version {version_id} HEAD",
        )
        matches.append(candidate)
    require(len(matches) == 1,
            "S3 WORM history does not contain exactly one matching immutable version")
    return matches[0]


def ambiguous_upload_result(row: dict[str, Any]) -> bool:
    """Accept recovery only when PutObject may have reached S3."""
    if row.get("timed_out") is True and row.get("exit_code") is None:
        return True
    if row.get("timed_out") is False and row.get("exit_code") == 0:
        # A successful CLI exit with an unparsable or incomplete response can
        # still describe a committed object.
        return True
    if row.get("timed_out") is False and row.get("exit_code") == 255:
        try:
            stderr = text_stream(row, "stderr")
        except WormError:
            return False
        return re.search(
            r"(?i)(connection (?:was )?(?:closed|reset)|broken pipe|"
            r"read timeout|connect timeout|timed out|endpoint connection)",
            stderr,
        ) is not None
    return False


def exact_precondition_failure(row: dict[str, Any]) -> bool:
    try:
        stderr = text_stream(row, "stderr")
        stdout = text_stream(row, "stdout")
    except WormError:
        return False
    return (
        row.get("timed_out") is False and row.get("exit_code") == 254
        and stdout == ""
        and re.search(
            r"An error occurred \((?:PreconditionFailed|412)\) when calling "
            r"the PutObject operation:", stderr,
        ) is not None
    )


def intent_static_values(
    identity: dict[str, Any], bundle: dict[str, Any], *,
    bucket: str, key: str, region: str, profile: str,
    expected_account_id: str, expected_principal_prefix: str,
    retention_days: int, cleanup_max_seconds: int,
    audit_retention_days: int, publisher_source_sha256: str,
    aws_cli_sha256: str, aws_ca_sha256: str,
) -> dict[str, Any]:
    return {
        "run_id": identity["run_id"],
        "release_pair_sha256": identity["release_pair_sha256"],
        "sha256sums_sha256": identity["sha256sums_sha256"],
        "archive_manifest_sha256": identity["archive_manifest_sha256"],
        "candidate_image_id": identity["candidate_image_id"],
        "offline_smoke_sha256": identity["offline_smoke_sha256"],
        "buildx_inspect_sha256": identity["buildx_inspect_sha256"],
        "publisher_source_sha256": publisher_source_sha256,
        "aws_cli_sha256": aws_cli_sha256,
        "aws_ca_sha256": aws_ca_sha256,
        "aws_region": region, "aws_profile": profile,
        "account_id": expected_account_id,
        "principal_prefix": expected_principal_prefix,
        "bucket": bucket, "key": key,
        "object_sha256": bundle["sha256"],
        "object_size_bytes": bundle["size_bytes"],
        "retention_days": retention_days,
        "cleanup_max_seconds": cleanup_max_seconds,
        "audit_retention_days": audit_retention_days,
    }


def validate_publish_intent(
    value: Any, static: dict[str, Any], required_retention: dt.timedelta,
) -> dict[str, Any]:
    require(type(value) is dict and set(value) == INTENT_FIELDS,
            "WORM publish intent fields differ")
    require(value.get("schema") == INTENT_SCHEMA
            and value.get("status") == "prepared",
            "WORM publish intent schema or status differs")
    require(all(value.get(name) == expected for name, expected in static.items()),
            "WORM publish intent bindings differ")
    require(type(value.get("publish_attempt_id")) is str
            and SHA256.fullmatch(value["publish_attempt_id"]),
            "WORM publish attempt ID is invalid")
    uploader = value.get("uploader_principal_arn")
    require(type(uploader) is str
            and uploader.startswith(static["principal_prefix"])
            and not any(character.isspace() for character in uploader),
            "WORM publish intent uploader principal is invalid")
    created = parse_time(value.get("created_at"), "WORM intent created_at")
    retained = parse_time(value.get("retention_until"), "WORM intent retention_until")
    require(value["created_at"].endswith("Z")
            and value["retention_until"].endswith("Z")
            and retained == created + dt.timedelta(days=value["retention_days"])
            and retained - dt.datetime.now(dt.timezone.utc) >= required_retention,
            "WORM publish intent retention is insufficient")
    return value


def validate_bucket_create_intent(
    value: Any, *, intent: dict[str, Any], intent_sha256: str,
) -> dict[str, Any]:
    require(type(value) is dict and set(value) == BUCKET_CREATE_FIELDS,
            "WORM bucket create intent fields differ")
    require(value.get("schema") == BUCKET_CREATE_SCHEMA
            and value.get("status") == "authorized-after-absence",
            "WORM bucket create intent schema or status differs")
    require(value.get("publish_attempt_id") == intent["publish_attempt_id"]
            and value.get("publish_intent_sha256") == intent_sha256
            and value.get("bucket") == intent["bucket"]
            and value.get("region") == intent["aws_region"]
            and value.get("account_id") == intent["account_id"],
            "WORM bucket create intent bindings differ")
    created = parse_time(
        value.get("created_at"), "WORM bucket create intent created_at",
    )
    require(value["created_at"].endswith("Z")
            and created <= dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=1),
            "WORM bucket create intent time is invalid")
    return value


def managed_resources(function: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
    @functools.wraps(function)
    def wrapped(*args: Any, **kwargs: Any) -> dict[str, Any]:
        with contextlib.ExitStack() as resources:
            kwargs["_resources"] = resources
            return function(*args, **kwargs)
    return wrapped


@managed_resources
def publish(
    release_root: Path, offline_report: Path, bundle_output: Path,
    receipt_output: Path, *, bucket: str, key: str, region: str, profile: str,
    retention_days: int, cleanup_max_seconds: int, audit_retention_days: int,
    expected_account_id: str,
    expected_principal_prefix: str, create_bucket: bool = False,
    resume: bool = False,
    execute: Callable[[list[str], float], dict[str, Any]] = run_command,
    phase_changed: Callable[[str], None] | None = None,
    _resources: contextlib.ExitStack | None = None,
) -> dict[str, Any]:
    require(_resources is not None, "WORM resource manager is unavailable")
    require(type(resume) is bool, "WORM resume selector is invalid")
    require(valid_bucket_name(bucket), "S3 bucket name is invalid")
    require(type(key) is str and KEY.fullmatch(key) and ".." not in Path(key).parts,
            "S3 object key is invalid")
    require(type(region) is str and REGION.fullmatch(region), "AWS region is invalid")
    require(type(profile) is str and PROFILE.fullmatch(profile), "AWS profile is invalid")
    require(profile == "default",
            "only isolated instance-role AWS profile default is supported")
    require(type(retention_days) is int
            and MIN_RETENTION_DAYS <= retention_days <= 3650,
            "retention days is invalid")
    require(type(cleanup_max_seconds) is int
            and MIN_CLEANUP_MAX_SECONDS <= cleanup_max_seconds <= 24 * 60 * 60,
            "cleanup maximum seconds is invalid")
    require(type(audit_retention_days) is int
            and MIN_AUDIT_RETENTION_DAYS <= audit_retention_days <= 3650,
            "audit retention days is invalid")
    required_retention = (
        dt.timedelta(seconds=cleanup_max_seconds)
        + dt.timedelta(days=audit_retention_days)
    )
    require(dt.timedelta(days=retention_days) >= required_retention,
            "Object Lock retention does not cover cleanup and audit budgets")
    require(type(expected_account_id) is str and ACCOUNT_ID.fullmatch(expected_account_id),
            "expected AWS account ID is invalid")
    require(type(expected_principal_prefix) is str
            and expected_principal_prefix.startswith(
                f"arn:aws:sts::{expected_account_id}:assumed-role/"
            ) and expected_principal_prefix.endswith("/")
            and not any(character.isspace() for character in expected_principal_prefix),
            "expected AWS principal prefix is invalid")
    release_root = Path(release_root).resolve()
    offline_report = Path(offline_report).resolve()
    (bundle_output, receipt_output, intent_output, bucket_create_output,
     bundle_target, receipt_target, intent_target, bucket_create_target,
     initial_output_state) = validate_output_paths(
        release_root, offline_report, Path(bundle_output), Path(receipt_output),
        resume=resume,
    )
    _resources.callback(bucket_create_target.close)
    _resources.callback(intent_target.close)
    _resources.callback(receipt_target.close)
    _resources.callback(bundle_target.close)
    observed_output_state = (
        bundle_target.target_exists(), intent_target.target_exists(),
        receipt_target.target_exists(), bucket_create_target.target_exists(),
    )
    require(observed_output_state == initial_output_state,
            "WORM output state changed after path validation")
    (bundle_preexisting, intent_preexisting, receipt_preexisting,
     bucket_create_preexisting) = initial_output_state
    require(create_bucket or not bucket_create_preexisting,
            "bucket create intent exists when bucket creation is disabled")
    identity, _offline_raw = local_release_identity(release_root, offline_report)
    require(PurePosixPath(key).as_posix() == key
            and identity["run_id"] in PurePosixPath(key).parts,
            "S3 object key is not namespaced by the finalized run ID")
    release_policy = identity.get("release_policy")
    require(type(release_policy) is dict
            and release_policy == {
                "aws_region": region,
                "aws_profile": profile,
                "account_id": expected_account_id,
                "principal_prefix": expected_principal_prefix,
            }, "WORM AWS selectors differ from the archived release policy")
    bundle = release_worm_bundle.build_bundle(
        release_root, offline_report,
        None if bundle_preexisting else bundle_output,
    )
    require(bundle["sha256sums_sha256"] == identity["sha256sums_sha256"]
            and bundle["offline_smoke_sha256"] == identity["offline_smoke_sha256"],
            "WORM bundle bindings differ")
    require(
        type(bundle.get("size_bytes")) is int
        and 0 < bundle["size_bytes"] <= PUT_OBJECT_MAX_BYTES,
        "WORM bundle exceeds the atomic conditional PutObject size limit",
    )
    bundle_stream = _resources.enter_context(
        os.fdopen(bundle_target.open_existing(), "rb", closefd=True)
    )
    observed_bundle_sha, observed_bundle_size = release_worm_bundle.hash_fd(
        bundle_stream.fileno(),
    )
    require(
        observed_bundle_sha == bundle["sha256"]
        and observed_bundle_size == bundle["size_bytes"],
        "bound WORM bundle output differs from the deterministic bundle",
    )
    receipt_target.verify_parent()
    require(receipt_target.target_exists() is receipt_preexisting,
            "WORM receipt state changed during local validation")
    cli_trust, ca_trust = trusted_aws_runtime()
    publisher_source_sha256 = source_snapshot_digest(running_source_hashes())

    # Bind the first authorized uploader before persisting the durable intent.
    # A resumed verifier may have another session ARN under the same role prefix;
    # it must never replace the original uploader identity.
    identity_row = execute(aws_base(profile, region, "sts", "get-caller-identity"), 30)
    caller = command_json(identity_row, "AWS caller identity")
    arn = caller.get("Arn") if type(caller) is dict else None
    require(type(caller) is dict
            and caller.get("Account") == expected_account_id
            and type(arn) is str and arn.startswith(expected_principal_prefix)
            and not any(character.isspace() for character in arn),
            "AWS caller is outside the authorized WORM identity boundary")
    static_intent = intent_static_values(
        identity, bundle, bucket=bucket, key=key, region=region,
        profile=profile, expected_account_id=expected_account_id,
        expected_principal_prefix=expected_principal_prefix,
        retention_days=retention_days,
        cleanup_max_seconds=cleanup_max_seconds,
        audit_retention_days=audit_retention_days,
        publisher_source_sha256=publisher_source_sha256,
        aws_cli_sha256=cli_trust.sha256, aws_ca_sha256=ca_trust.sha256,
    )
    if intent_preexisting:
        intent, _intent_raw, intent_sha256 = read_json_bound(intent_target)
    else:
        initiated = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        intent = {
            "schema": INTENT_SCHEMA, "status": "prepared",
            "created_at": utc(initiated),
            "publish_attempt_id": secrets.token_hex(32),
            "uploader_principal_arn": arn,
            "retention_until": utc(
                initiated + dt.timedelta(days=retention_days)
            ),
            **static_intent,
        }
        written_intent = write_json_bound(intent_target, intent)
        persisted_intent, persisted_raw, intent_sha256 = read_json_bound(intent_target)
        require(persisted_intent == intent and persisted_raw == written_intent,
                "persisted WORM publish intent differs")
    intent = validate_publish_intent(intent, static_intent, required_retention)
    retained = parse_time(intent["retention_until"], "WORM intent retention_until")

    provisional = {
        "schema": SCHEMA, "status": "passed",
        "run_id": identity["run_id"],
        "candidate_image_id": identity["candidate_image_id"],
        "release_pair_sha256": identity["release_pair_sha256"],
        "sha256sums_sha256": identity["sha256sums_sha256"],
        "archive_manifest_sha256": identity["archive_manifest_sha256"],
        "offline_smoke_sha256": identity["offline_smoke_sha256"],
        "buildx_inspect_sha256": identity["buildx_inspect_sha256"],
        "publish_attempt_id": intent["publish_attempt_id"],
        "publish_intent_sha256": intent_sha256,
        "publisher_source_sha256": publisher_source_sha256,
        "aws_cli_sha256": cli_trust.sha256,
        "aws_ca_sha256": ca_trust.sha256,
        "retention_days": intent["retention_days"],
        "cleanup_max_seconds": intent["cleanup_max_seconds"],
        "audit_retention_days": intent["audit_retention_days"],
        "aws_region": region, "aws_profile": profile,
        "account_id": expected_account_id,
        "principal_arn": intent["uploader_principal_arn"],
        "storage_uri": f"s3://{bucket}/{key}", "bucket": bucket, "key": key,
        "version_id": "pending", "object_sha256": bundle["sha256"],
        "object_size_bytes": bundle["size_bytes"],
        "retention_mode": "COMPLIANCE", "retention_until": utc(retained),
        "recorded_at": utc(),
    }
    provisional["metadata"] = expected_metadata(provisional)
    metadata = provisional["metadata"]
    bucket_create_intent: dict[str, Any] | None = None
    bucket_create_sha256: str | None = None
    if bucket_create_preexisting:
        (bucket_create_intent, _bucket_create_raw,
         bucket_create_sha256) = read_json_bound(bucket_create_target)
        bucket_create_intent = validate_bucket_create_intent(
            bucket_create_intent, intent=intent, intent_sha256=intent_sha256,
        )
    if create_bucket:
        observed_bucket = execute(
            aws_base(profile, region, "s3api", "head-bucket") + [
                "--bucket", bucket,
                "--expected-bucket-owner", expected_account_id,
            ], 30,
        )
        bucket_present = (
            observed_bucket.get("timed_out") is False
            and observed_bucket.get("exit_code") == 0
        )
        if bucket_present:
            require(resume and bucket_create_intent is not None,
                    "publication without an absence-bound create intent found "
                    "an existing bucket")
            bucket_head_value(observed_bucket, bucket=bucket, region=region)
        else:
            exact_missing_bucket(observed_bucket)
            if bucket_create_intent is None:
                bucket_create_intent = {
                    "schema": BUCKET_CREATE_SCHEMA,
                    "status": "authorized-after-absence",
                    "created_at": utc(),
                    "publish_attempt_id": intent["publish_attempt_id"],
                    "publish_intent_sha256": intent_sha256,
                    "bucket": bucket, "region": region,
                    "account_id": expected_account_id,
                }
                written_bucket_create = write_json_bound(
                    bucket_create_target, bucket_create_intent,
                )
                (persisted_bucket_create, persisted_bucket_create_raw,
                 bucket_create_sha256) = read_json_bound(bucket_create_target)
                require(persisted_bucket_create == bucket_create_intent
                        and persisted_bucket_create_raw == written_bucket_create,
                        "persisted WORM bucket create intent differs")
            bucket_create_intent = validate_bucket_create_intent(
                bucket_create_intent, intent=intent,
                intent_sha256=intent_sha256,
            )
            create = aws_base(profile, region, "s3api", "create-bucket") + [
                "--bucket", bucket, "--object-lock-enabled-for-bucket",
                "--object-ownership", "BucketOwnerEnforced",
            ]
            if region != "us-east-1":
                create += [
                    "--create-bucket-configuration",
                    f"LocationConstraint={region}",
                ]
            # A failed or ambiguous create is deliberately never followed by
            # DeleteBucket: ownership cannot be proven across the race.
            command_json(execute(create, 120), "S3 Object Lock bucket creation")

    # Prove bucket ownership, region, ownership controls, versioning, and
    # Object Lock before the irreversible object upload.
    verify_bucket_controls(
        bucket=bucket, region=region, profile=profile,
        expected_account_id=expected_account_id, execute=execute,
    )

    checksum_b64 = base64.b64encode(bytes.fromhex(bundle["sha256"])).decode()
    upload = aws_base(profile, region, "s3api", "put-object") + [
        "--bucket", bucket, "--key", key,
        "--body", f"/proc/self/fd/{bundle_stream.fileno()}",
        "--expected-bucket-owner", expected_account_id,
        "--if-none-match", "*", "--checksum-algorithm", "SHA256",
        "--checksum-sha256", checksum_b64,
        "--metadata", json.dumps(metadata, sort_keys=True, separators=(",", ":")),
        "--object-lock-mode", "COMPLIANCE",
        "--object-lock-retain-until-date", provisional["retention_until"],
    ]
    bundle_target.verify_parent()
    receipt_target.verify_parent()
    intent_target.verify_parent()
    bucket_create_target.verify_parent()
    precommit_intent, precommit_intent_raw, precommit_intent_sha = read_json_bound(
        intent_target,
    )
    require(precommit_intent == intent
            and precommit_intent_sha == intent_sha256
            and sha256_bytes(precommit_intent_raw) == intent_sha256,
            "WORM publish intent changed before upload")
    if bucket_create_intent is not None:
        (precommit_bucket_create, precommit_bucket_create_raw,
         precommit_bucket_create_sha) = read_json_bound(bucket_create_target)
        require(precommit_bucket_create == bucket_create_intent
                and precommit_bucket_create_sha == bucket_create_sha256
                and sha256_bytes(precommit_bucket_create_raw)
                == bucket_create_sha256,
                "WORM bucket create intent changed before upload")
    if not resume:
        require_empty_exact_key_history(
            provisional, expected_account_id=expected_account_id,
            execute=execute,
        )
    receipt: dict[str, Any] | None = None
    if receipt_preexisting:
        existing_receipt, _receipt_raw, _receipt_sha = read_json_bound(
            receipt_target,
        )
        existing_receipt = validate_receipt_shape(existing_receipt)
        for field in RECEIPT_FIELDS - {"version_id", "recorded_at"}:
            require(existing_receipt.get(field) == provisional.get(field),
                    f"existing WORM receipt {field} differs from durable intent")
        receipt = existing_receipt
    elif resume:
        require(not receipt_target.target_exists(),
                "WORM receipt appeared during resume")
        receipt = recover_uploaded_object(
            provisional, expected_account_id=expected_account_id,
            execute=execute,
        )
    irreversible_commit_started = False
    if receipt is None:
        # Reading an existing receipt and reconciling an interrupted attempt
        # are side-effect free.  Keep signals interruptible through both so an
        # operator cancellation can never cause the first PutObject.  Once the
        # Put starts its outcome may be ambiguous, so defer signals until the
        # exact VersionId has been recovered and the local receipt is durable.
        if phase_changed is not None:
            phase_changed("commit")
        irreversible_commit_started = True
        upload_row = execute(upload, 3600, pass_fds=(bundle_stream.fileno(),))
        try:
            uploaded = command_json(upload_row, "S3 WORM bundle upload")
            require(type(uploaded) is dict
                    and type(uploaded.get("VersionId")) is str
                    and uploaded["VersionId"] not in ("", "null"),
                    "S3 WORM upload returned no immutable version")
            if uploaded.get("ChecksumSHA256") is not None:
                require(uploaded["ChecksumSHA256"] == checksum_b64,
                        "S3 upload checksum differs")
            provisional["version_id"] = uploaded["VersionId"]
            provisional["recorded_at"] = utc()
            receipt = validate_receipt_shape(provisional)
        except WormError as upload_error:
            require(
                ambiguous_upload_result(upload_row)
                or (resume and exact_precondition_failure(upload_row)),
                "S3 WORM upload failed definitively; recovery is forbidden",
            )
            try:
                receipt = recover_uploaded_object(
                    provisional, expected_account_id=expected_account_id,
                    execute=execute,
                )
                require(receipt is not None,
                        "S3 WORM upload recovery found no exact object history")
            except Exception as recovery_error:
                raise WormError(
                    "S3 WORM upload failed and no exact immutable version could be recovered"
                ) from recovery_error
    require(receipt is not None,
            "S3 WORM publication produced no immutable receipt")
    if not receipt_preexisting:
        require_exclusive_published_history(
            receipt, expected_account_id=expected_account_id,
            execute=execute,
        )
    require(
        parse_time(receipt["retention_until"], "receipt retention")
        - parse_time(receipt["recorded_at"], "receipt recorded_at")
        >= required_retention,
        "remaining Object Lock retention does not cover cleanup and audit budgets",
    )
    verify_receipt_online(
        receipt, expected_account_id=expected_account_id,
        expected_principal_prefix=expected_principal_prefix, execute=execute,
    )
    # Recompute from local finalized inputs after the upload and before receipt
    # publication, closing the local mutation window.
    repeated = release_worm_bundle.build_bundle(release_root, offline_report)
    require(repeated["sha256"] == bundle["sha256"]
            and repeated["size_bytes"] == bundle["size_bytes"],
            "local WORM bundle inputs changed after upload")
    repeated_identity, _ = local_release_identity(release_root, offline_report)
    require(repeated_identity == identity,
            "local WORM release identity changed after upload")
    repeated_bundle_sha, repeated_bundle_size = release_worm_bundle.hash_fd(
        bundle_stream.fileno(),
    )
    require(repeated_bundle_sha == bundle["sha256"]
            and repeated_bundle_size == bundle["size_bytes"],
            "local WORM bundle output changed after upload")
    repeated_intent, repeated_intent_raw, repeated_intent_sha = read_json_bound(
        intent_target,
    )
    require(repeated_intent == intent
            and repeated_intent_sha == intent_sha256
            and sha256_bytes(repeated_intent_raw) == intent_sha256,
            "WORM publish intent changed after upload")
    if bucket_create_intent is not None:
        (repeated_bucket_create, repeated_bucket_create_raw,
         repeated_bucket_create_sha) = read_json_bound(bucket_create_target)
        require(repeated_bucket_create == bucket_create_intent
                and repeated_bucket_create_sha == bucket_create_sha256
                and sha256_bytes(repeated_bucket_create_raw)
                == bucket_create_sha256,
                "WORM bucket create intent changed after upload")
    receipt = dict(receipt)
    if not receipt_preexisting:
        receipt["recorded_at"] = utc()
    receipt = validate_receipt_shape(receipt)
    require(
        parse_time(receipt["retention_until"], "receipt retention")
        - parse_time(receipt["recorded_at"], "receipt recorded_at")
        >= required_retention,
        "remaining Object Lock retention does not cover cleanup and audit budgets",
    )
    if receipt_preexisting:
        repeated_receipt, _repeated_raw, _repeated_sha = read_json_bound(
            receipt_target,
        )
        require(repeated_receipt == receipt,
                "existing WORM receipt changed during verification")
    else:
        write_receipt_bound(receipt_target, receipt)
    if phase_changed is not None and irreversible_commit_started:
        phase_changed("committed")
    return receipt


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--release-root", required=True)
    value.add_argument("--offline-smoke-report", required=True)
    value.add_argument("--bundle-output", required=True)
    value.add_argument("--receipt-output", required=True)
    value.add_argument("--bucket", required=True)
    value.add_argument("--key", required=True)
    value.add_argument("--region", required=True)
    value.add_argument("--profile", required=True)
    value.add_argument("--retention-days", required=True, type=int)
    value.add_argument("--cleanup-max-seconds", required=True, type=int)
    value.add_argument("--audit-retention-days", required=True, type=int)
    value.add_argument("--expected-account-id", required=True)
    value.add_argument("--expected-principal-prefix", required=True)
    value.add_argument("--create-bucket", action="store_true")
    value.add_argument("--resume", action="store_true")
    return value


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    old_handlers: dict[int, Any] = {}
    signal_state: dict[str, Any] = {
        "phase": "interruptible", "deferred": [],
    }

    def interrupted(signum: int, _frame: Any) -> None:
        name = signal.Signals(signum).name
        if name not in signal_state["deferred"]:
            signal_state["deferred"].append(name)
        if signal_state["phase"] == "interruptible":
            raise WormInterrupted(f"received {name}")

    def phase_changed(value: str) -> None:
        require(value in {"commit", "committed"}, "WORM publish phase is invalid")
        signal_state["phase"] = value

    try:
        for signum in HANDLED_SIGNALS:
            old_handlers[signum] = signal.signal(signum, interrupted)
        if argv is None:
            release_host_runtime.validate_current_python(
                ROOT, release_host_runtime.DOCKER_HOST,
            )
        receipt = publish(
            Path(args.release_root), Path(args.offline_smoke_report),
            Path(args.bundle_output), Path(args.receipt_output),
            bucket=args.bucket, key=args.key, region=args.region,
            profile=args.profile, retention_days=args.retention_days,
            cleanup_max_seconds=args.cleanup_max_seconds,
            audit_retention_days=args.audit_retention_days,
            expected_account_id=args.expected_account_id,
            expected_principal_prefix=args.expected_principal_prefix,
            create_bucket=args.create_bucket,
            resume=args.resume,
            phase_changed=phase_changed,
        )
    except (WormError, release_worm_bundle.BundleError,
            release_host_runtime.RuntimeTrustError,
            offline_release_smoke.SmokeError) as error:
        print(json.dumps({"status": "failed", "error": str(error)}, indent=2),
              file=sys.stderr)
        return 1
    finally:
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)
    result = {
        "status": "passed", "run_id": receipt["run_id"],
        "storage_uri": receipt["storage_uri"],
        "version_id": receipt["version_id"],
        "receipt_output": str(Path(args.receipt_output).resolve()),
        "intent_output": str(
            Path(args.receipt_output).resolve().with_name(
                Path(args.receipt_output).name + ".intent.json"
            )
        ),
        "bucket_create_intent_output": str(
            Path(args.receipt_output).resolve().with_name(
                Path(args.receipt_output).name + ".bucket-create.json"
            )
        ) if args.create_bucket else None,
        "publish_attempt_id": receipt["publish_attempt_id"],
        "deferred_signals": signal_state["deferred"],
    }
    if signal_state["deferred"]:
        result["status"] = "interrupted"
        result["error"] = (
            "publication reached a durable exact receipt after a terminal "
            "signal; explicit --resume verification is required"
        )
        print(json.dumps(result, indent=2, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Attest that the release images contain one exact independent Deno build.

``collect`` reads the immutable engine, production, and test image IDs from the
core verification report.  It copies the engine artifacts out of *created but
never started* containers, then asks the two Go binaries for their link-time
engine pins in a tightly isolated container.  ``verify`` repeats that process
and compares all stable evidence with a previously collected report.

The report is deliberately about image contents.  Image tags are never used
for either extraction or execution.
"""

import argparse
import contextlib
import copy
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import resource
import secrets
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VERIFICATION = Path("reports/verification.json")
DEFAULT_BUILD_MANIFEST = Path("reports/engine-build-manifest.json")
DEFAULT_REPORT = Path("reports/engine-image-attestation.json")
DEFAULT_CHECK_REPORT = Path("reports/engine-image-attestation-check.json")

REPORT_SCHEMA = "go-edge-runtime-engine-image-attestation-v2"
PIN_SCHEMA = "go-edge-runtime-engine-pins-v1"
ENGINE_VERSION = "2.1.4"
REQUIRED_CAPABILITIES = [
    "standalone-inspector-v5",
    "main-inspector-ephemeral-v1",
    "isolate-resources-v3",
    "runtime-init-v1",
    "native-frame-v1",
]

IMAGE_ROLES = ("engine", "go", "tests")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
TARGETS = {"x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"}
MAX_JSON_BYTES = 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024 * 1024
MAX_PROBE_STDOUT_BYTES = 4096  # The contract is strictly less than this.
PROBE_TIMEOUT_SECONDS = 10
COPY_TIMEOUT_SECONDS = 180
PROBE_PIDS_LIMIT = 32
PROBE_MEMORY = "64m"
PROBE_CPUS = "1"

ENGINE_DIRECTORY = "/deno-compile-cache/dl/release/v2.1.4"
MANIFEST_PATH = ENGINE_DIRECTORY + "/go-edge-engine.json"
CLI_PATH = "/deno-compile-cache/deno"
PROD_RUNTIME_PATH = "/usr/local/bin/edge-runtime"
TEST_RUNTIME_PATH = "/edge-runtime"
TEST_GO_WRAPPER_PATH = "/usr/local/go/bin/go"
TEST_GO_REAL_PATH = "/usr/local/go/bin/go-real"
TEST_REQUIRED_ENVIRONMENT = {
    "GO_EDGE_REAL_GO": TEST_GO_REAL_PATH,
    "DENO_COMPILE_CACHE": "/deno-compile-cache",
    "TEST_DENO_INSPECTOR_CACHE": "/deno-compile-cache",
}
NEVER_STARTED_COMMAND = "/__go_edge_attestation_never_started__"
GO_WRAPPER_SOURCE = ROOT / "scripts/go_with_engine_pins.sh"

MANIFEST_KEYS = {
    "schema", "engine", "version", "target", "capabilities", "archive",
    "archive_sha256", "denort_sha256", "deno_cli_sha256",
    "source_tar_sha256", "patch_sha256", "native_frame_patch_sha256", "toolchain_image",
    "build_inputs_sha256", "build_flags",
}
PIN_KEYS = {
    "schema", "engine", "version", "target", "archive_sha256",
    "deno_cli_sha256", "required_capabilities",
}
FILE_RECORD_KEYS = {"path", "sha256", "size_bytes"}
ZIP_RECORD_KEYS = {"member", "sha256", "size_bytes"}
RELATIONSHIP_KEYS = {
    "image_ids_immutable",
    "image_ids_distinct",
    "manifests_identical",
    "archives_match_manifest",
    "denort_matches_manifest",
    "deno_cli_matches_manifest",
    "runtime_binaries_identical",
    "runtime_attestations_identical",
    "runtime_pins_match_manifest",
    "test_go_wrapper_matches_source",
    "test_required_environment",
}
PROBE_CONTRACT = {
    "network": "none",
    "read_only": True,
    "cap_drop": ["ALL"],
    "pids_limit": PROBE_PIDS_LIMIT,
    "memory": PROBE_MEMORY,
    "cpus": PROBE_CPUS,
    "security_options": ["no-new-privileges"],
    "log_driver": "none",
    "timeout_seconds": PROBE_TIMEOUT_SECONDS,
    "stdout_max_exclusive_bytes": MAX_PROBE_STDOUT_BYTES,
    "stderr_must_be_empty": True,
}


class AttestationError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise AttestationError(message)


def exact_keys(value, keys, label):
    require(type(value) is dict, f"{label} is not an object")
    actual = set(value)
    require(actual == set(keys), f"{label} fields differ: expected {sorted(keys)}, got {sorted(actual)}")


def strict_json_bytes(data, label, limit=MAX_JSON_BYTES):
    require(type(data) is bytes, f"{label} is not bytes")
    require(len(data) <= limit, f"{label} exceeds {limit} bytes")

    def reject_constant(value):
        raise AttestationError(f"non-finite JSON number in {label}: {value}")

    def parse_float(value):
        parsed = float(value)
        if not math.isfinite(parsed):
            raise AttestationError(f"non-finite JSON number in {label}: {value}")
        return parsed

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise AttestationError(f"duplicate JSON key in {label}: {key}")
            result[key] = value
        return result

    try:
        text = data.decode("utf-8", errors="strict")
        return json.loads(
            text, parse_constant=reject_constant,
            parse_float=parse_float, object_pairs_hook=pairs,
        )
    except AttestationError:
        raise
    except (UnicodeError, json.JSONDecodeError) as error:
        raise AttestationError(f"cannot parse {label}: {error}") from error


def read_regular_bytes(path, label, limit=MAX_JSON_BYTES):
    path = Path(path)
    nofollow = getattr(os, "O_NOFOLLOW", None)
    require(nofollow is not None, "this platform cannot open evidence without following symlinks")
    flags = os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0)
    descriptor = None
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise AttestationError(f"cannot open regular {label} {path} without following symlinks: {error}") from error
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode), f"{label} is not a regular file: {path}")
        require(before.st_size <= limit, f"{label} exceeds {limit} bytes: {path}")
        data = bytearray()
        while len(data) <= limit:
            block = os.read(descriptor, min(1024 * 1024, limit + 1 - len(data)))
            if not block:
                break
            data.extend(block)
        require(len(data) <= limit, f"{label} exceeds {limit} bytes: {path}")
        after = os.fstat(descriptor)
        identity = lambda value: (
            value.st_dev, value.st_ino, value.st_mode, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns,
        )
        require(identity(before) == identity(after), f"{label} changed while it was read: {path}")
        require(len(data) == before.st_size, f"{label} changed while it was read: {path}")
        return bytes(data)
    except OSError as error:
        raise AttestationError(f"cannot read {label} {path}: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def read_strict_json(path, label):
    data = read_regular_bytes(path, label)
    return data, strict_json_bytes(data, label)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(value):
    try:
        data = json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise AttestationError(f"cannot canonicalize JSON value: {error}") from error
    return sha256_bytes(data)


def sha256_file(path):
    digest = hashlib.sha256()
    size = 0
    try:
        with Path(path).open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                size += len(block)
                require(size <= MAX_FILE_BYTES, f"file exceeds {MAX_FILE_BYTES} bytes: {path}")
                digest.update(block)
    except OSError as error:
        raise AttestationError(f"cannot hash {path}: {error}") from error
    return digest.hexdigest(), size


def display_path(path):
    path = Path(path).resolve()
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def resolve_path(path):
    path = Path(path)
    return path.resolve() if path.is_absolute() else (ROOT / path).resolve()


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def validate_engine_manifest(value, label="engine manifest"):
    exact_keys(value, MANIFEST_KEYS, label)
    require(type(value["schema"]) is int and value["schema"] == 1, f"{label} schema is not 1")
    require(value["engine"] == "deno", f"{label} engine is not deno")
    require(value["version"] == ENGINE_VERSION, f"{label} version differs")
    require(value["target"] in TARGETS, f"{label} target is unsupported")
    require(value["capabilities"] == REQUIRED_CAPABILITIES, f"{label} capabilities differ")
    expected_archive = f"denort-{value['target']}.zip"
    require(value["archive"] == expected_archive, f"{label} archive name differs")
    for key in (
        "archive_sha256", "denort_sha256", "deno_cli_sha256",
        "source_tar_sha256", "patch_sha256", "native_frame_patch_sha256",
    ):
        require(type(value[key]) is str and SHA256.fullmatch(value[key]) is not None, f"{label} has invalid {key}")
    require(type(value["toolchain_image"]) is str and IMAGE_ID.fullmatch(value["toolchain_image"]) is not None,
            f"{label} toolchain image is not immutable")
    inputs = value["build_inputs_sha256"]
    require(type(inputs) is dict and bool(inputs), f"{label} build inputs are empty or invalid")
    for path, digest in inputs.items():
        require(type(path) is str and path.startswith("engine/") and ".." not in PurePosixPath(path).parts,
                f"{label} has unsafe build input path")
        require(type(digest) is str and SHA256.fullmatch(digest) is not None,
                f"{label} has invalid build input digest for {path}")
    require(value["patch_sha256"] == inputs.get("engine/deno-inspector.patch"),
            f"{label} inspector patch hash differs from build inputs")
    require(value["native_frame_patch_sha256"] == inputs.get("engine/deno-native-frame.patch"),
            f"{label} native frame patch hash differs from build inputs")
    flags = value["build_flags"]
    expected_flags = {
        "release_lto": False, "codegen_units": 16,
        "incremental": False, "jobs": 2,
    }
    require(type(flags) is dict and set(flags) == set(expected_flags), f"{label} build flags differ")
    require(type(flags["release_lto"]) is bool and flags["release_lto"] is False,
            f"{label} release_lto build flag differs")
    require(type(flags["codegen_units"]) is int and flags["codegen_units"] == 16,
            f"{label} codegen_units build flag differs")
    require(type(flags["incremental"]) is bool and flags["incremental"] is False,
            f"{label} incremental build flag differs")
    require(type(flags["jobs"]) is int and flags["jobs"] == 2,
            f"{label} jobs build flag differs")
    return value


def validate_runtime_attestation(value, label="runtime attestation"):
    exact_keys(value, PIN_KEYS, label)
    require(value["schema"] == PIN_SCHEMA, f"{label} schema differs")
    require(value["engine"] == "deno", f"{label} engine differs")
    require(value["version"] == ENGINE_VERSION, f"{label} version differs")
    require(value["target"] in TARGETS, f"{label} target is unsupported")
    for key in ("archive_sha256", "deno_cli_sha256"):
        require(type(value[key]) is str and SHA256.fullmatch(value[key]) is not None, f"{label} has invalid {key}")
    require(value["required_capabilities"] == REQUIRED_CAPABILITIES, f"{label} capabilities differ")
    return value


def validate_verification(value):
    require(type(value) is dict, "verification report is not an object")
    source_snapshot = value.get("source_snapshot_sha256")
    require(type(source_snapshot) is str and SHA256.fullmatch(source_snapshot) is not None,
            "verification report source snapshot is invalid")
    images = value.get("images")
    require(type(images) is dict, "verification report has no images object")
    result = {}
    for role in IMAGE_ROLES:
        record = images.get(role)
        require(type(record) is dict, f"verification image {role} is missing")
        image_id = record.get("id")
        require(type(image_id) is str and IMAGE_ID.fullmatch(image_id) is not None,
                f"verification image {role} does not have an immutable ID")
        result[role] = image_id
    require(len(set(result.values())) == len(result), "engine, Go, and test image IDs are not distinct")
    image_records = {role: images[role] for role in IMAGE_ROLES}
    return result, source_snapshot, canonical_sha256(image_records)


def safe_tar_member(member, expected_basename, label):
    name = member.name
    require(type(name) is str and name, f"{label} tar member has no name")
    require(not any(character in name for character in ("\x00", "\r", "\n", "\\")),
            f"{label} tar member has unsafe characters")
    path = PurePosixPath(name)
    require(not path.is_absolute() and ".." not in path.parts,
            f"{label} tar member escapes its archive: {name}")
    require(path.name == expected_basename, f"{label} tar member name differs: {name}")
    require(member.isfile() and not member.issym() and not member.islnk(),
            f"{label} tar member is not a regular file")
    require(0 < member.size <= MAX_FILE_BYTES, f"{label} tar member size is invalid")


def extract_single_regular_file(tar_path, destination, expected_basename, label="docker cp archive"):
    """Manually extract exactly one safe regular member from a docker-cp tar."""
    try:
        with tarfile.open(tar_path, mode="r:*") as archive:
            members = archive.getmembers()
            require(len(members) == 1, f"{label} must contain exactly one member")
            member = members[0]
            safe_tar_member(member, expected_basename, label)
            payload_end = archive.offset
            with Path(tar_path).open("rb") as raw_archive:
                raw_archive.seek(payload_end)
                for block in iter(lambda: raw_archive.read(1024 * 1024), b""):
                    require(not any(block), f"{label} has non-zero data after its end marker")
            source = archive.extractfile(member)
            require(source is not None, f"{label} regular member cannot be read")
            total = 0
            with Path(destination).open("xb") as output:
                while True:
                    block = source.read(1024 * 1024)
                    if not block:
                        break
                    total += len(block)
                    require(total <= member.size and total <= MAX_FILE_BYTES,
                            f"{label} payload exceeds its declared size")
                    output.write(block)
            require(total == member.size, f"{label} payload size differs from its header")
    except AttestationError:
        Path(destination).unlink(missing_ok=True)
        raise
    except (OSError, tarfile.TarError) as error:
        Path(destination).unlink(missing_ok=True)
        raise AttestationError(f"cannot extract {label}: {error}") from error


def inspect_denort_zip(path, label="standalone engine archive"):
    try:
        path = Path(path)
        size = path.stat().st_size
        require(0 < size <= MAX_FILE_BYTES, f"{label} file size is invalid")
        with path.open("rb") as raw_archive:
            raw_archive.seek(max(0, size - 65557))
            tail = raw_archive.read()
        end_record = tail.rfind(b"PK\x05\x06")
        require(end_record >= 0 and max(0, size - 65557) + end_record + 22 == size,
                f"{label} has a preamble, trailing data, or ZIP comment")
        with zipfile.ZipFile(path) as archive:
            require(archive.comment == b"", f"{label} has an archive comment")
            members = archive.infolist()
            require(len(members) == 1, f"{label} must contain exactly denort")
            member = members[0]
            require(member.filename == "denort" and not member.is_dir(), f"{label} member is not exactly denort")
            mode = (member.external_attr >> 16) & 0o177777
            require(member.header_offset == 0, f"{label} has a preamble before denort")
            require(not stat.S_ISLNK(mode), f"{label} denort member is a symlink")
            require(stat.S_ISREG(mode), f"{label} denort member is not a regular file")
            require(mode & 0o111 == 0o111, f"{label} denort member is not executable")
            require(member.compress_type == zipfile.ZIP_DEFLATED, f"{label} denort compression differs")
            require(member.date_time == (1980, 1, 1, 0, 0, 0), f"{label} denort timestamp differs")
            require(member.extra == b"" and member.comment == b"", f"{label} denort member has extra metadata")
            require(not (member.flag_bits & 0x1), f"{label} denort member is encrypted")
            require(0 < member.file_size <= MAX_FILE_BYTES, f"{label} denort size is invalid")
            digest = hashlib.sha256()
            total = 0
            with archive.open(member, "r") as source:
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    total += len(block)
                    require(total <= member.file_size and total <= MAX_FILE_BYTES,
                            f"{label} denort exceeds its declared size")
                    digest.update(block)
            require(total == member.file_size, f"{label} denort size differs")
            return {"member": "denort", "sha256": digest.hexdigest(), "size_bytes": total}
    except AttestationError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError) as error:
        raise AttestationError(f"cannot inspect {label}: {error}") from error


def file_record(container_path, local_path):
    digest, size = sha256_file(local_path)
    require(size > 0, f"captured file is empty: {container_path}")
    return {"path": container_path, "sha256": digest, "size_bytes": size}


def _result_bytes(value):
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    return str(value).encode("utf-8", errors="replace")


def _short_error(value):
    data = _result_bytes(value)[:1024]
    return data.decode("utf-8", errors="replace").strip()


def runtime_probe_command(image_id, entrypoint, container_name=None):
    require(type(image_id) is str and IMAGE_ID.fullmatch(image_id) is not None, "runtime probe image ID is not immutable")
    require(entrypoint in (PROD_RUNTIME_PATH, TEST_RUNTIME_PATH), "runtime probe entrypoint is not approved")
    container_name = container_name or f"go-edge-engine-attestation-{os.getpid()}-{secrets.token_hex(8)}"
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", container_name) is not None,
            "runtime probe container name is invalid")
    return [
        "docker", "run", "--pull", "never", "--name", container_name,
        "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--pids-limit", str(PROBE_PIDS_LIMIT), "--memory", PROBE_MEMORY,
        "--cpus", PROBE_CPUS,
        "--log-driver", "none",
        "--security-opt", "no-new-privileges",
        "--entrypoint", entrypoint,
        image_id, "__engine-build-attestation",
    ]


class DockerClient:
    """Small injectable Docker boundary; tests supply a fake implementation."""

    def __init__(self, runner=subprocess.run):
        self.runner = runner

    def _run(self, command, **kwargs):
        try:
            return self.runner(command, check=False, **kwargs)
        except subprocess.TimeoutExpired as error:
            raise AttestationError(f"command timed out after {error.timeout}s: {' '.join(command[:3])}") from error
        except OSError as error:
            raise AttestationError(f"cannot execute {' '.join(command[:2])}: {error}") from error

    def _bounded_runtime_run(self, command):
        if self.runner is not subprocess.run:
            result = self._run(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=PROBE_TIMEOUT_SECONDS,
            )
            return result, _result_bytes(result.stdout), _result_bytes(result.stderr)

        def limit_output_files():
            soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
            cap = MAX_PROBE_STDOUT_BYTES
            limited_hard = cap if hard == resource.RLIM_INFINITY else min(hard, cap)
            resource.setrlimit(resource.RLIMIT_FSIZE, (min(cap, limited_hard), limited_hard))

        with tempfile.TemporaryDirectory(prefix="go-edge-engine-probe-output-") as temporary:
            stdout_path = Path(temporary) / "stdout"
            stderr_path = Path(temporary) / "stderr"
            with stdout_path.open("w+b") as stdout_file, stderr_path.open("w+b") as stderr_file:
                result = self._run(
                    command, stdout=stdout_file, stderr=stderr_file,
                    timeout=PROBE_TIMEOUT_SECONDS, preexec_fn=limit_output_files,
                )
                stdout_file.flush()
                stderr_file.flush()
                stdout_file.seek(0)
                stderr_file.seek(0)
                stdout = stdout_file.read(MAX_PROBE_STDOUT_BYTES + 1)
                stderr = stderr_file.read(MAX_PROBE_STDOUT_BYTES + 1)
            return result, stdout, stderr

    @contextlib.contextmanager
    def created_container(self, image_id):
        require(IMAGE_ID.fullmatch(image_id) is not None, "container image ID is not immutable")
        command = [
            "docker", "create", "--pull=never", "--network", "none",
            "--read-only", "--cap-drop", "ALL",
            "--pids-limit", str(PROBE_PIDS_LIMIT), "--memory", PROBE_MEMORY,
            # The scratch engine image deliberately has no CMD. Supplying an
            # impossible command lets Docker create it for `docker cp` while
            # preserving the stronger invariant that the container is never
            # started or exec'd.
            image_id, NEVER_STARTED_COMMAND,
        ]
        result = self._run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=PROBE_TIMEOUT_SECONDS)
        require(result.returncode == 0, f"docker create failed: {_short_error(result.stderr)}")
        output = _result_bytes(result.stdout)
        require(len(output) < 256, "docker create returned an oversized container ID")
        try:
            container_id = output.decode("ascii", errors="strict").strip()
        except UnicodeError as error:
            raise AttestationError("docker create returned a non-ASCII container ID") from error
        require(re.fullmatch(r"[0-9a-f]{12,64}", container_id) is not None,
                "docker create returned an invalid container ID")
        active_error = None
        try:
            yield container_id
        except BaseException as error:
            active_error = error
            raise
        finally:
            try:
                cleanup = self._run(
                    ["docker", "rm", "-f", container_id],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=PROBE_TIMEOUT_SECONDS,
                )
                if cleanup.returncode != 0 and active_error is None:
                    raise AttestationError(f"docker container cleanup failed: {_short_error(cleanup.stderr)}")
            except Exception:
                if active_error is None:
                    raise

    def copy_regular_file(self, container_id, container_path, destination):
        expected = PurePosixPath(container_path).name
        require(expected not in ("", ".", ".."), f"invalid container path: {container_path}")
        destination = Path(destination)
        tar_path = destination.with_name(destination.name + ".docker-cp.tar")
        require(not tar_path.exists() and not destination.exists(), "temporary capture path already exists")
        try:
            with tar_path.open("xb") as output:
                result = self._run(
                    ["docker", "cp", f"{container_id}:{container_path}", "-"],
                    stdout=output, stderr=subprocess.PIPE,
                    timeout=COPY_TIMEOUT_SECONDS,
                )
            require(result.returncode == 0, f"docker cp failed for {container_path}: {_short_error(result.stderr)}")
            require(tar_path.stat().st_size > 0, f"docker cp returned an empty archive for {container_path}")
            require(tar_path.stat().st_size <= MAX_FILE_BYTES + 1024 * 1024,
                    f"docker cp archive is oversized for {container_path}")
            extract_single_regular_file(tar_path, destination, expected, f"docker cp {container_path}")
        finally:
            tar_path.unlink(missing_ok=True)

    def runtime_attestation(self, image_id, entrypoint):
        container_name = f"go-edge-engine-attestation-{os.getpid()}-{secrets.token_hex(8)}"
        command = runtime_probe_command(image_id, entrypoint, container_name)
        active_error = None
        try:
            result, stdout, stderr = self._bounded_runtime_run(command)
            require(stderr == b"", "runtime attestation wrote to stderr")
            require(0 < len(stdout) < MAX_PROBE_STDOUT_BYTES,
                    f"runtime attestation stdout must be 1..{MAX_PROBE_STDOUT_BYTES - 1} bytes")
            require(result.returncode == 0, f"runtime attestation exited {result.returncode}: {_short_error(stderr)}")
            value = strict_json_bytes(stdout, "runtime attestation stdout", limit=MAX_PROBE_STDOUT_BYTES - 1)
            return validate_runtime_attestation(value)
        except BaseException as error:
            active_error = error
            raise
        finally:
            try:
                cleanup = self._run(
                    ["docker", "rm", "-f", container_name],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=PROBE_TIMEOUT_SECONDS,
                )
                if cleanup.returncode != 0 and active_error is None:
                    raise AttestationError(
                        f"runtime attestation container cleanup failed: {_short_error(cleanup.stderr)}"
                    )
            except Exception:
                if active_error is None:
                    raise

    def image_environment(self, image_id):
        require(type(image_id) is str and IMAGE_ID.fullmatch(image_id) is not None,
                "image environment ID is not immutable")
        command = [
            "docker", "image", "inspect", image_id,
            "--format", "{{json .Config.Env}}",
        ]
        result = self._run(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=PROBE_TIMEOUT_SECONDS,
        )
        stdout = _result_bytes(result.stdout)
        stderr = _result_bytes(result.stderr)
        require(result.returncode == 0, f"docker image inspect exited {result.returncode}: {_short_error(stderr)}")
        require(stderr == b"", "docker image inspect wrote to stderr")
        require(0 < len(stdout) < 65536, "docker image inspect environment output size is invalid")
        value = strict_json_bytes(stdout, "Docker image environment", limit=65535)
        require(type(value) is list and all(type(item) is str for item in value),
                "Docker image environment is not a string list")
        environment = {}
        for name, expected in TEST_REQUIRED_ENVIRONMENT.items():
            matches = [item.split("=", 1)[1] for item in value if item.startswith(name + "=")]
            require(matches == [expected], f"test image {name} is missing, duplicated, or incorrect")
            environment[name] = matches[0]
        return environment


def _copy_record(docker, container_id, container_path, local_path):
    docker.copy_regular_file(container_id, container_path, local_path)
    try:
        return file_record(container_path, local_path)
    finally:
        local_path.unlink(missing_ok=True)


def capture_image(docker, role, image_id, directory):
    files = {}
    with docker.created_container(image_id) as container_id:
        manifest_file = directory / f"{role}-manifest.json"
        docker.copy_regular_file(container_id, MANIFEST_PATH, manifest_file)
        try:
            manifest_raw = read_regular_bytes(manifest_file, f"{role} image engine manifest")
            manifest = strict_json_bytes(manifest_raw, f"{role} image engine manifest")
            validate_engine_manifest(manifest, f"{role} image engine manifest")
            files["engine_manifest"] = file_record(MANIFEST_PATH, manifest_file)
        finally:
            manifest_file.unlink(missing_ok=True)

        archive_path = ENGINE_DIRECTORY + "/" + manifest["archive"]
        archive_file = directory / f"{role}-engine.zip"
        docker.copy_regular_file(container_id, archive_path, archive_file)
        try:
            files["engine_archive"] = file_record(archive_path, archive_file)
            files["archive_denort"] = inspect_denort_zip(archive_file, f"{role} image engine archive")
        finally:
            archive_file.unlink(missing_ok=True)

        files["deno_cli"] = _copy_record(
            docker, container_id, CLI_PATH, directory / f"{role}-deno",
        )
        if role == "go":
            files["runtime"] = _copy_record(
                docker, container_id, PROD_RUNTIME_PATH, directory / "go-edge-runtime-prod",
            )
        elif role == "tests":
            files["runtime"] = _copy_record(
                docker, container_id, TEST_RUNTIME_PATH, directory / "go-edge-runtime-test",
            )
            files["go_wrapper"] = _copy_record(
                docker, container_id, TEST_GO_WRAPPER_PATH, directory / "go-wrapper",
            )
            files["go_real"] = _copy_record(
                docker, container_id, TEST_GO_REAL_PATH, directory / "go-real",
            )
    result = {"id": image_id, "files": files}
    if role == "go":
        result["runtime_attestation"] = docker.runtime_attestation(image_id, PROD_RUNTIME_PATH)
    elif role == "tests":
        result["runtime_attestation"] = docker.runtime_attestation(image_id, TEST_RUNTIME_PATH)
        result["environment"] = docker.image_environment(image_id)
    return manifest_raw, manifest, result


def relationship_values(evidence):
    manifest = evidence["manifest"]
    images = evidence["images"]
    ids = [images[role]["id"] for role in IMAGE_ROLES]
    manifest_hash = evidence["source"]["engine_build_manifest_sha256"]
    manifests = [images[role]["files"]["engine_manifest"]["sha256"] for role in IMAGE_ROLES]
    archives = [images[role]["files"]["engine_archive"]["sha256"] for role in IMAGE_ROLES]
    denorts = [images[role]["files"]["archive_denort"]["sha256"] for role in IMAGE_ROLES]
    clis = [images[role]["files"]["deno_cli"]["sha256"] for role in IMAGE_ROLES]
    prod_attestation = images["go"]["runtime_attestation"]
    test_attestation = images["tests"]["runtime_attestation"]
    expected_pins = {
        "schema": PIN_SCHEMA,
        "engine": manifest["engine"],
        "version": manifest["version"],
        "target": manifest["target"],
        "archive_sha256": manifest["archive_sha256"],
        "deno_cli_sha256": manifest["deno_cli_sha256"],
        "required_capabilities": manifest["capabilities"],
    }
    return {
        "image_ids_immutable": all(IMAGE_ID.fullmatch(value) is not None for value in ids),
        "image_ids_distinct": len(set(ids)) == len(ids),
        "manifests_identical": manifests == [manifest_hash] * len(IMAGE_ROLES),
        "archives_match_manifest": archives == [manifest["archive_sha256"]] * len(IMAGE_ROLES),
        "denort_matches_manifest": denorts == [manifest["denort_sha256"]] * len(IMAGE_ROLES),
        "deno_cli_matches_manifest": clis == [manifest["deno_cli_sha256"]] * len(IMAGE_ROLES),
        "runtime_binaries_identical": (
            images["go"]["files"]["runtime"]["sha256"]
            == images["tests"]["files"]["runtime"]["sha256"]
        ),
        "runtime_attestations_identical": prod_attestation == test_attestation,
        "runtime_pins_match_manifest": prod_attestation == expected_pins and test_attestation == expected_pins,
        "test_go_wrapper_matches_source": (
            images["tests"]["files"]["go_wrapper"]["sha256"]
            == evidence["source"]["go_wrapper_source_sha256"]
        ),
        "test_required_environment": images["tests"]["environment"] == TEST_REQUIRED_ENVIRONMENT,
    }


def _validate_file_record(value, expected_path, label):
    exact_keys(value, FILE_RECORD_KEYS, label)
    require(value["path"] == expected_path, f"{label} path differs")
    require(type(value["sha256"]) is str and SHA256.fullmatch(value["sha256"]) is not None,
            f"{label} SHA-256 is invalid")
    require(type(value["size_bytes"]) is int and value["size_bytes"] > 0,
            f"{label} size is invalid")


def validate_evidence(evidence):
    exact_keys(evidence, {"source", "manifest", "images", "runtime_probe_contract", "relationships"}, "evidence")
    source = evidence["source"]
    exact_keys(source, {
        "verification_path", "verification_sha256",
        "verification_source_snapshot_sha256", "verification_image_records_sha256",
        "engine_build_manifest_path", "engine_build_manifest_sha256",
        "go_wrapper_source_path", "go_wrapper_source_sha256",
    }, "evidence source")
    for key in ("verification_path", "engine_build_manifest_path", "go_wrapper_source_path"):
        require(type(source[key]) is str and bool(source[key]), f"evidence source {key} is invalid")
    for key in (
        "verification_sha256", "verification_source_snapshot_sha256",
        "verification_image_records_sha256", "engine_build_manifest_sha256",
        "go_wrapper_source_sha256",
    ):
        require(type(source[key]) is str and SHA256.fullmatch(source[key]) is not None,
                f"evidence source {key} is invalid")
    manifest = validate_engine_manifest(evidence["manifest"], "evidence manifest")
    require(evidence["runtime_probe_contract"] == PROBE_CONTRACT, "runtime probe contract differs")
    images = evidence["images"]
    exact_keys(images, set(IMAGE_ROLES), "evidence images")
    archive_path = ENGINE_DIRECTORY + "/" + manifest["archive"]
    common_paths = {
        "engine_manifest": MANIFEST_PATH,
        "engine_archive": archive_path,
        "deno_cli": CLI_PATH,
    }
    for role in IMAGE_ROLES:
        record = images[role]
        expected_record_keys = {"id", "files"} | ({"runtime_attestation"} if role != "engine" else set())
        if role == "tests":
            expected_record_keys.add("environment")
        exact_keys(record, expected_record_keys, f"evidence image {role}")
        require(type(record["id"]) is str and IMAGE_ID.fullmatch(record["id"]) is not None,
                f"evidence image {role} ID is invalid")
        expected_files = set(common_paths)
        if role == "go":
            expected_files.add("runtime")
        elif role == "tests":
            expected_files.update(("runtime", "go_wrapper", "go_real"))
        # archive_denort is a ZIP member record, rather than a container file.
        expected_files.add("archive_denort")
        exact_keys(record["files"], expected_files, f"evidence image {role} files")
        for name, path in common_paths.items():
            _validate_file_record(record["files"][name], path, f"evidence image {role} {name}")
        member = record["files"]["archive_denort"]
        exact_keys(member, ZIP_RECORD_KEYS, f"evidence image {role} archive denort")
        require(member["member"] == "denort", f"evidence image {role} ZIP member differs")
        require(type(member["sha256"]) is str and SHA256.fullmatch(member["sha256"]) is not None,
                f"evidence image {role} ZIP SHA-256 is invalid")
        require(type(member["size_bytes"]) is int and member["size_bytes"] > 0,
                f"evidence image {role} ZIP size is invalid")
        if role == "go":
            _validate_file_record(record["files"]["runtime"], PROD_RUNTIME_PATH, "production runtime")
        elif role == "tests":
            _validate_file_record(record["files"]["runtime"], TEST_RUNTIME_PATH, "test runtime")
            _validate_file_record(record["files"]["go_wrapper"], TEST_GO_WRAPPER_PATH, "test Go wrapper")
            _validate_file_record(record["files"]["go_real"], TEST_GO_REAL_PATH, "test real Go binary")
        if role != "engine":
            validate_runtime_attestation(record["runtime_attestation"], f"evidence image {role} runtime attestation")
        if role == "tests":
            require(record["environment"] == TEST_REQUIRED_ENVIRONMENT,
                    "test image Go wrapper environment differs")
    exact_keys(evidence["relationships"], RELATIONSHIP_KEYS, "evidence relationships")
    computed = relationship_values(evidence)
    require(evidence["relationships"] == computed, "recorded image relationships do not match the evidence")
    failed = sorted(key for key, value in computed.items() if value is not True)
    require(not failed, "engine image relationships failed: " + ", ".join(failed))
    return evidence


def collect_evidence(verification_path, build_manifest_path, docker=None, wrapper_source_path=GO_WRAPPER_SOURCE):
    verification_path = Path(verification_path)
    build_manifest_path = Path(build_manifest_path)
    verification_raw, verification = read_strict_json(verification_path, "verification report")
    image_ids, source_snapshot, image_records_sha = validate_verification(verification)
    manifest_raw, manifest = read_strict_json(build_manifest_path, "engine build manifest")
    validate_engine_manifest(manifest)
    wrapper_source_path = Path(wrapper_source_path)
    wrapper_source = read_regular_bytes(
        wrapper_source_path, "Go engine pin wrapper source", limit=1024 * 1024,
    )
    docker = docker or DockerClient()
    images = {}
    with tempfile.TemporaryDirectory(prefix="go-edge-engine-attestation-") as temporary:
        directory = Path(temporary)
        for role in IMAGE_ROLES:
            copied_raw, copied_manifest, image = capture_image(
                docker, role, image_ids[role], directory,
            )
            require(copied_raw == manifest_raw, f"{role} image engine manifest bytes differ from the build manifest")
            require(copied_manifest == manifest, f"{role} image engine manifest differs from the build manifest")
            images[role] = image
    evidence = {
        "source": {
            "verification_path": display_path(verification_path),
            "verification_sha256": sha256_bytes(verification_raw),
            "verification_source_snapshot_sha256": source_snapshot,
            "verification_image_records_sha256": image_records_sha,
            "engine_build_manifest_path": display_path(build_manifest_path),
            "engine_build_manifest_sha256": sha256_bytes(manifest_raw),
            "go_wrapper_source_path": display_path(wrapper_source_path),
            "go_wrapper_source_sha256": sha256_bytes(wrapper_source),
        },
        "manifest": manifest,
        "images": images,
        "runtime_probe_contract": copy.deepcopy(PROBE_CONTRACT),
        "relationships": {},
    }
    evidence["relationships"] = relationship_values(evidence)
    return validate_evidence(evidence)


def valid_timestamp(value):
    if type(value) is not str or re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value) is None:
        return False
    try:
        dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        return True
    except ValueError:
        return False


def validate_collect_report(value):
    exact_keys(value, {"schema", "command", "status", "recorded_at", "expected", "evidence", "errors"}, "expected report")
    require(value["schema"] == REPORT_SCHEMA, "expected report schema differs")
    require(value["command"] == "collect", "expected report was not produced by collect")
    require(value["status"] == "passed", "expected report did not pass")
    require(valid_timestamp(value["recorded_at"]), "expected report timestamp is invalid")
    require(value["expected"] is None, "collect report unexpectedly names another report")
    require(value["errors"] == [], "expected report contains errors")
    return validate_evidence(value["evidence"])


def first_difference(expected, actual, path="evidence"):
    if type(expected) is not type(actual):
        return f"{path} type differs"
    if isinstance(expected, dict):
        if set(expected) != set(actual):
            return f"{path} fields differ"
        for key in sorted(expected):
            difference = first_difference(expected[key], actual[key], f"{path}.{key}")
            if difference:
                return difference
        return None
    if isinstance(expected, list):
        if len(expected) != len(actual):
            return f"{path} length differs"
        for index, (left, right) in enumerate(zip(expected, actual)):
            difference = first_difference(left, right, f"{path}[{index}]")
            if difference:
                return difference
        return None
    if expected != actual:
        return f"{path} differs"
    return None


def stable_evidence(value):
    """Return the fields that must survive a later release-gate recheck.

    The core verification journal is atomically checkpointed as later stages
    complete, so its path and whole-file digest are useful collection-time
    provenance but cannot be equality keys.  The three immutable IDs taken
    from that live journal remain in ``images`` and are compared exactly.
    """
    stable = copy.deepcopy(value)
    stable["source"].pop("verification_path")
    stable["source"].pop("verification_sha256")
    return stable


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("xb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        try:
            descriptor = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except OSError:
            # The atomic file replacement is the portable guarantee.  Some
            # filesystems do not permit directory fsync.
            pass
    finally:
        temporary.unlink(missing_ok=True)


def base_report(command):
    return {
        "schema": REPORT_SCHEMA,
        "command": command,
        "status": "failed",
        "recorded_at": utc_now(),
        "expected": None,
        "evidence": None,
        "errors": [],
    }


def execute(command, verification_path, build_manifest_path, output_path, expected_path=None, docker=None):
    report = base_report(command)
    output_path = Path(output_path)
    try:
        if command == "verify":
            require(expected_path is not None, "verify requires an expected report")
            expected_path = Path(expected_path)
            require(expected_path.resolve() != output_path.resolve(), "verify output must not overwrite its expected report")
            expected_raw, expected_report = read_strict_json(expected_path, "expected image attestation report")
            expected_evidence = validate_collect_report(expected_report)
            report["expected"] = {
                "path": display_path(expected_path),
                "sha256": sha256_bytes(expected_raw),
            }
        else:
            expected_evidence = None
        report["evidence"] = collect_evidence(
            verification_path, build_manifest_path, docker=docker,
        )
        if command == "verify":
            difference = first_difference(
                stable_evidence(expected_evidence),
                stable_evidence(report["evidence"]),
            )
            require(difference is None, "stable image attestation differs: " + str(difference))
        report["status"] = "passed"
    except Exception as error:  # Persist every fail-closed outcome atomically.
        report["errors"].append(str(error) or error.__class__.__name__)
    atomic_json(output_path, report)
    return 0 if report["status"] == "passed" else 1


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("collect", "verify"):
        subparser = subparsers.add_parser(name)
        subparser.add_argument("--verification", default=str(DEFAULT_VERIFICATION))
        subparser.add_argument("--build-manifest", default=str(DEFAULT_BUILD_MANIFEST))
        if name == "collect":
            subparser.add_argument("--output", default=str(DEFAULT_REPORT))
        else:
            subparser.add_argument("--expected", default=str(DEFAULT_REPORT))
            subparser.add_argument("--output", default=str(DEFAULT_CHECK_REPORT))
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    return execute(
        args.command,
        resolve_path(args.verification),
        resolve_path(args.build_manifest),
        resolve_path(args.output),
        expected_path=resolve_path(args.expected) if args.command == "verify" else None,
    )


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Resolve release Docker images to immutable IDs without mutating state.

When ``GO_EDGE_RELEASE_IMAGE_MANIFEST`` is set, every caller is in formal mode.
The verification journal, current source snapshot, exact five-role inventory,
and optional per-role environment bindings must all agree. Development callers
without that variable retain the checked-in tag/digest fallbacks.
"""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat

try:
    from scripts import verification_manifest
except ModuleNotFoundError:
    import verification_manifest


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_ENV = "GO_EDGE_RELEASE_IMAGE_MANIFEST"
ROLES = ("go", "native", "engine", "tests", "s3")
ROLE_SET = frozenset(ROLES)
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
BARE_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
REPO_DIGEST = re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}\Z")
IMAGE_RECORD_KEYS = {"ref", "id", "repo_digests", "size_bytes"}
ROLE_ENV = {
    "go": "GO_EDGE_GO_IMAGE",
    "native": "GO_EDGE_NATIVE_IMAGE",
    "engine": "GO_EDGE_ENGINE_IMAGE",
    "tests": "GO_EDGE_TESTS_IMAGE",
    "s3": "GO_EDGE_S3_IMAGE",
}
DEVELOPMENT_REFS = {
    "go": "go-edge-runtime:local",
    "native": "supabase/edge-runtime:v1.76.2@sha256:edd22bef4477b900d5c300e287ce9b18bff9b81a0291bee14ee0b7c7b71a2899",
    "engine": "go-edge-deno-engine:2.1.4-resources-v5",
    "tests": "go-edge-runtime-tests:local",
    "s3": "quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z@sha256:14cea493d9a34af32f524e538b8346cf79f3321eff8e708c1e2960462bd8936e",
}


class ReleaseImageError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise ReleaseImageError(message)


def strict_json_bytes(data, label):
    require(type(data) is bytes, f"{label} is not bytes")

    def reject_constant(value):
        raise ReleaseImageError(f"{label} contains non-finite JSON: {value}")

    def parse_float(value):
        parsed = float(value)
        if not math.isfinite(parsed):
            raise ReleaseImageError(f"{label} contains non-finite JSON: {value}")
        return parsed

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ReleaseImageError(f"{label} contains duplicate key: {key}")
            result[key] = value
        return result

    try:
        return json.loads(
            data.decode("utf-8", errors="strict"),
            parse_constant=reject_constant,
            parse_float=parse_float,
            object_pairs_hook=pairs,
        )
    except ReleaseImageError:
        raise
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ReleaseImageError(f"cannot parse {label}: {error}") from error


def _manifest_path(path, environ):
    raw = path if path is not None else environ.get(MANIFEST_ENV)
    require(isinstance(raw, (str, os.PathLike)) and bool(str(raw)),
            f"{MANIFEST_ENV} is required in formal mode")
    candidate = Path(raw)
    # Keep the final path component unresolved so O_NOFOLLOW can reject it.
    return candidate.absolute() if candidate.is_absolute() else (ROOT / candidate).absolute()


def _read_manifest(path):
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ReleaseImageError(f"cannot read release image manifest {path}: {error}") from error
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode),
                f"release image manifest is not a regular file: {path}")
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
        after = os.fstat(descriptor)
    except OSError as error:
        raise ReleaseImageError(f"cannot read release image manifest {path}: {error}") from error
    finally:
        os.close(descriptor)
    fingerprint = lambda value: (
        value.st_dev, value.st_ino, value.st_mode, value.st_size,
        value.st_mtime_ns, value.st_ctime_ns,
    )
    require(fingerprint(before) == fingerprint(after) and len(data) == before.st_size,
            f"release image manifest changed while reading: {path}")
    return strict_json_bytes(data, "release image manifest")


def load_release_images(path, current_sources=None, environ=None):
    """Load and validate the exact formal five-role immutable image map."""
    environ = os.environ if environ is None else environ
    manifest_path = _manifest_path(path, environ)
    manifest = _read_manifest(manifest_path)
    require(type(manifest) is dict, "release image manifest is not an object")
    require(type(manifest.get("schema_version")) is int and manifest["schema_version"] == 2,
            "release image manifest schema differs")
    require(manifest.get("status") in {"running", "passed"},
            "release image manifest is not running or passed")

    recorded_sources = manifest.get("source_sha256")
    require(type(recorded_sources) is dict and bool(recorded_sources),
            "release image manifest source map is missing")
    if current_sources is None:
        current_sources = verification_manifest.sources()
    require(recorded_sources == current_sources,
            "release image manifest source snapshot drifted")
    expected_snapshot = verification_manifest.snapshot_digest(current_sources)
    require(
        type(manifest.get("source_snapshot_sha256")) is str
        and BARE_SHA256.fullmatch(manifest["source_snapshot_sha256"]) is not None
        and manifest["source_snapshot_sha256"] == expected_snapshot,
        "release image manifest aggregate source snapshot drifted",
    )

    records = manifest.get("images")
    require(type(records) is dict and set(records) == ROLE_SET,
            "release image roles must be exactly go, native, engine, tests, and s3")
    result = {}
    for role in ROLES:
        record = records[role]
        require(type(record) is dict and set(record) == IMAGE_RECORD_KEYS,
                f"release image record fields differ: {role}")
        image_id = record.get("id")
        require(type(image_id) is str and IMAGE_ID.fullmatch(image_id) is not None,
                f"release image is not an immutable full ID: {role}")
        require(type(record.get("ref")) is str and bool(record["ref"]),
                f"release image reference is missing: {role}")
        require(type(record.get("repo_digests")) is list
                and all(type(item) is str and REPO_DIGEST.fullmatch(item) is not None
                        for item in record["repo_digests"])
                and len(record["repo_digests"]) == len(set(record["repo_digests"])),
                f"release image repo digests are invalid: {role}")
        require(type(record.get("size_bytes")) is int and record["size_bytes"] > 0,
                f"release image size is invalid: {role}")
        result[role] = image_id
    require(len(set(result.values())) == len(ROLES),
            "release image IDs must be distinct across all five roles")

    for role, variable in ROLE_ENV.items():
        override = environ.get(variable)
        if override is None:
            continue
        require(IMAGE_ID.fullmatch(override) is not None,
                f"formal image override is not an immutable ID: {variable}")
        require(override == result[role],
                f"formal image override differs from the manifest: {variable}")
    return result


def formal_mode(environ=None):
    environ = os.environ if environ is None else environ
    return bool(environ.get(MANIFEST_ENV))


def image(role, development_fallback=None, environ=None):
    """Return one role as an immutable ID in formal mode, otherwise a dev ref."""
    require(role in ROLE_SET, f"unknown release image role: {role}")
    environ = os.environ if environ is None else environ
    if formal_mode(environ):
        return load_release_images(None, environ=environ)[role]
    fallback = development_fallback or DEVELOPMENT_REFS[role]
    override = environ.get(ROLE_ENV[role])
    return override or fallback


def parser():
    value = argparse.ArgumentParser(description=__doc__)
    subparsers = value.add_subparsers(dest="command", required=True)
    get = subparsers.add_parser("get")
    get.add_argument("role", choices=ROLES)
    subparsers.add_parser("json")
    return value


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        images = load_release_images(None)
    except ReleaseImageError as error:
        print(str(error), file=os.sys.stderr)
        return 1
    if args.command == "get":
        print(images[args.role])
    else:
        print(json.dumps(images, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

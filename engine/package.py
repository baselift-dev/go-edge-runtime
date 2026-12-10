#!/usr/bin/env python3
"""Package the independently built Deno CLI and standalone engine, with hashes."""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SHA = "218346a11671b858ec4c5e6202d489ce66ea11bcf131af2f803f3bf37d97330a"
ENGINE_VERSION = "2.1.4"
CAPABILITIES = ["standalone-inspector-v5", "main-inspector-ephemeral-v1", "isolate-resources-v3", "runtime-init-v1", "native-frame-v1"]
BUILD_FLAGS = {"release_lto": False, "codegen_units": 16, "incremental": False, "jobs": 2}
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")


def valid_build_flags(value):
    return (
        type(value) is dict
        and set(value) == set(BUILD_FLAGS)
        and type(value["release_lto"]) is bool
        and value["release_lto"] is False
        and type(value["codegen_units"]) is int
        and value["codegen_units"] == 16
        and type(value["incremental"]) is bool
        and value["incremental"] is False
        and type(value["jobs"]) is int
        and value["jobs"] == 2
    )


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inputs():
    return {str(p.relative_to(ROOT)): sha(p) for p in sorted((ROOT / "engine").iterdir()) if p.is_file() and p.name != "README.md"}


def archive_binary_sha(path):
    digest = hashlib.sha256()
    with zipfile.ZipFile(path) as archive:
        if archive.namelist() != ["denort"]:
            raise ValueError("standalone archive must contain exactly denort")
        with archive.open("denort") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["check", "package"])
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--binaries", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--builder")
    args = parser.parse_args()
    directory = args.cache / "dl/release/v2.1.4"
    manifest_path = directory / "go-edge-engine.json"
    arch = subprocess.check_output(["uname", "-m"], text=True).strip()
    if arch not in ("x86_64", "aarch64"):
        raise SystemExit("independent engine build supports Linux amd64/arm64")
    target = arch + "-unknown-linux-gnu"
    archive = directory / f"denort-{target}.zip"
    if args.command == "check":
        try:
            manifest = json.loads(manifest_path.read_text())
            valid = (type(manifest["schema"]) is int and manifest["schema"] == 1
                     and manifest["engine"] == "deno"
                     and manifest["version"] == ENGINE_VERSION
                     and manifest["target"] == target
                     and manifest["archive"] == archive.name
                     and manifest["capabilities"] == CAPABILITIES
                     and valid_build_flags(manifest["build_flags"])
                     and manifest["build_inputs_sha256"] == inputs()
                     and manifest["source_tar_sha256"] == SOURCE_SHA
                     and manifest["archive_sha256"] == sha(archive)
                     and manifest["denort_sha256"] == archive_binary_sha(archive)
                     and manifest["deno_cli_sha256"] == sha(args.cache / "deno")
                     and manifest["patch_sha256"] == sha(ROOT / "engine/deno-inspector.patch")
                     and manifest["native_frame_patch_sha256"] == sha(ROOT / "engine/deno-native-frame.patch")
                     and type(manifest["toolchain_image"]) is str
                     and IMAGE_ID.fullmatch(manifest["toolchain_image"]) is not None)
        except (OSError, TypeError, ValueError, KeyError, zipfile.BadZipFile):
            valid = False
        raise SystemExit(0 if valid else 1)
    if not args.binaries or not args.source:
        parser.error("package requires --binaries and --source")
    if type(args.builder) is not str or IMAGE_ID.fullmatch(args.builder) is None:
        parser.error("package requires --builder with a complete immutable sha256 image ID")
    directory.mkdir(parents=True, exist_ok=True)
    # Stable zip timestamps and permissions avoid incidental package hash drift.
    info = zipfile.ZipInfo("denort", date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100755 << 16
    with zipfile.ZipFile(archive, "w", compresslevel=6) as output:
        output.writestr(info, (args.binaries / "denort").read_bytes())
    shutil.copy2(args.binaries / "deno", args.cache / "deno")
    shutil.copy2(args.source / "LICENSE.md", args.cache / "LICENSE")
    manifest = {"schema": 1, "engine": "deno", "version": ENGINE_VERSION, "target": target,
                "capabilities": CAPABILITIES,
                "archive": archive.name, "archive_sha256": sha(archive),
                "denort_sha256": sha(args.binaries / "denort"),
                "deno_cli_sha256": sha(args.cache / "deno"),
                "source_tar_sha256": SOURCE_SHA, "patch_sha256": sha(ROOT / "engine/deno-inspector.patch"),
                "native_frame_patch_sha256": sha(ROOT / "engine/deno-native-frame.patch"),
                "toolchain_image": args.builder, "build_inputs_sha256": inputs(),
                "build_flags": BUILD_FLAGS}
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Record one fail-closed verification gate and reject stale evidence."""

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
PATH = Path(os.environ.get("VERIFICATION_MANIFEST_PATH", REPORTS / "verification.json"))
PRIMARY_PATH = REPORTS / "verification.json"
REQUIRED_IMAGE_NAMES = frozenset({"go", "native", "engine", "tests", "s3"})
CONTENT_ADDRESSED_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
STABLE_RELEASE_DOCUMENTS = (
    "docs/PRODUCTION_RELEASE_GATE.md",
    "docs/COMPATIBILITY.md",
    "docs/MULTI_TENANT_ISOLATION.md",
    "docs/S3_AWS_MATRIX.md",
)


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def digest(path):
    data = b"symlink\0" + os.readlink(path).encode() if path.is_symlink() else path.read_bytes()
    return hashlib.sha256(data).hexdigest()


def sources(root=ROOT):
    files = [
        root / name for name in (
            "go.mod", "go.sum", "Dockerfile", ".dockerignore", "compose.yaml",
            *STABLE_RELEASE_DOCUMENTS,
        )
    ]
    for name in ("cmd", "internal", "engine", "integration/functions", "scripts"):
        base = root / name
        if not base.exists():
            continue
        files.extend(
            path
            for path in base.rglob("*")
            if (path.is_file() or path.is_symlink()) and "__pycache__" not in path.parts
        )
    missing = [
        str(path.relative_to(root)) for path in files
        if not (path.exists() or path.is_symlink())
    ]
    if missing:
        raise RuntimeError(f"verification source inputs are missing: {missing}")
    return {
        str(path.relative_to(root)): digest(path)
        for path in sorted(set(files))
    }


def snapshot_digest(source_hashes):
    encoded = json.dumps(source_hashes, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def artifact_path(name):
    relative = Path(name)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"invalid report artifact path: {name}")
    return REPORTS / relative


def inspect_image(ref):
    raw = subprocess.check_output(["docker", "image", "inspect", ref], text=True)
    info = json.loads(raw)[0]
    return {
        "ref": ref,
        "id": info["Id"],
        "repo_digests": sorted(info.get("RepoDigests") or []),
        "size_bytes": info.get("Size"),
    }


def validation_failures(data):
    failures = []
    current_sources = sources()
    if current_sources != data.get("source_sha256"):
        failures.append({"kind": "source", "message": "verification source snapshot changed"})
    expected_snapshot = snapshot_digest(current_sources)
    if expected_snapshot != data.get("source_snapshot_sha256"):
        failures.append(
            {
                "kind": "source_snapshot",
                "expected_sha256": data.get("source_snapshot_sha256"),
                "actual_sha256": expected_snapshot,
            }
        )
    for stage, result in data.get("completed", {}).items():
        for name, expected in result.get("artifacts", {}).items():
            path = artifact_path(name)
            actual = digest(path) if path.exists() or path.is_symlink() else None
            if actual != expected:
                failures.append(
                    {
                        "kind": "artifact",
                        "stage": stage,
                        "path": name,
                        "expected_sha256": expected,
                        "actual_sha256": actual,
                    }
                )
    for name, expected in data.get("images", {}).items():
        try:
            actual = inspect_image(expected["ref"])
            if actual["id"] != expected["id"]:
                failures.append(
                    {
                        "kind": "image",
                        "name": name,
                        "ref": expected["ref"],
                        "expected_id": expected["id"],
                        "actual_id": actual["id"],
                    }
                )
        except Exception as error:
            failures.append(
                {
                    "kind": "image",
                    "name": name,
                    "ref": expected.get("ref"),
                    "message": str(error),
                }
            )
    return failures


def validate(data, record_failure=True):
    failures = validation_failures(data)
    if not failures:
        return
    if record_failure:
        data["integrity_failures"] = failures
        data["updated_at"] = now()
        PATH.parent.mkdir(parents=True, exist_ok=True)
        PATH.write_text(json.dumps(data, indent=2) + "\n")
    raise SystemExit(
        "verification inputs changed; refusing to continue: " + json.dumps(failures)
    )


def load():
    return json.loads(PATH.read_text())


def save(data):
    data["updated_at"] = now()
    PATH.parent.mkdir(parents=True, exist_ok=True)
    PATH.write_text(json.dumps(data, indent=2) + "\n")


def write_comparison_status(data, message):
    if PATH.resolve() != PRIMARY_PATH.resolve():
        return
    (REPORTS / "COMPARISON.md").write_text(
        "# Docker verification status\n\n"
        f"Gate started {data['started_at']}; status: **{data['status']}**; stage: **{data['stage']}**.\n\n"
        f"{message}\n"
    )


def require_running(data):
    if data.get("status") != "running":
        raise SystemExit(f"verification gate is not running: {data.get('status')!r}")


def main(argv):
    if len(argv) < 2:
        raise SystemExit("usage: verification_manifest.py COMMAND [ARGS...]")
    command = argv[1]

    if command == "begin":
        source_hashes = sources()
        data = {
            "schema_version": 2,
            "started_at": now(),
            "started_at_ns": time.time_ns(),
            "status": "running",
            "stage": "setup",
            "completed": {},
            "source_sha256": source_hashes,
            "source_snapshot_sha256": snapshot_digest(source_hashes),
            "images": {},
        }
        save(data)
        write_comparison_status(
            data,
            "The release gate is running. No prior artifact or image is current evidence for this source snapshot.",
        )
        return 0

    data = load()
    if command == "check":
        validate(data, record_failure=False)
        if data.get("schema_version") != 2:
            raise SystemExit("verification manifest predates the release-gate schema")
        if data.get("status") != "passed" or data.get("stage") != "complete":
            raise SystemExit("latest verification gate did not complete")
        required = data.get("required_stages", [])
        if (
            not required
            or len(required) != len(set(required))
            or set(required) != set(data.get("completed", {}))
        ):
            raise SystemExit("completed stages do not exactly match the release contract")
        images = data.get("images")
        if (
            not isinstance(images, dict)
            or set(images) != REQUIRED_IMAGE_NAMES
            or any(
                not isinstance(value, dict)
                or not isinstance(value.get("id"), str)
                or CONTENT_ADDRESSED_IMAGE_ID.fullmatch(value["id"]) is None
                for value in images.values()
            )
        ):
            raise SystemExit(
                "verification image identities must be exactly go, native, engine, "
                "tests, and s3 with content-addressed IDs"
            )
        print(
            json.dumps(
                {
                    "status": data["status"],
                    "stages": len(data.get("completed", {})),
                    "source_snapshot_sha256": data.get("source_snapshot_sha256"),
                    "images": {
                        name: value["id"] for name, value in data.get("images", {}).items()
                    },
                },
                sort_keys=True,
            )
        )
        return 0

    if command == "fail":
        data["status"] = "failed"
        data["exit_code"] = int(argv[2])
        data["finished_at"] = now()
        save(data)
        write_comparison_status(
            data,
            "[verification.json](verification.json) records completed stages and exact artifact hashes. "
            "Other mutable JSON files may belong to an earlier run. Historical tagged comparison reports retain their evidence. "
            "No full-parity or current-image performance claim follows from this failed gate.",
        )
        return 0

    require_running(data)
    validate(data)

    if command == "images":
        if len(argv) < 3:
            raise SystemExit("images requires NAME=IMAGE_REF arguments")
        if data.get("images"):
            raise SystemExit("verification images were already recorded")
        images = {}
        for value in argv[2:]:
            name, separator, ref = value.partition("=")
            if not separator or not name or not ref or name in images:
                raise SystemExit(f"invalid image argument: {value!r}")
            images[name] = inspect_image(ref)
        data["images"] = images
        data["images_recorded_at"] = now()
    elif command == "stage":
        stage = argv[2]
        if stage in data.get("completed", {}):
            raise SystemExit(f"verification stage already completed: {stage}")
        active = data.get("stage")
        if active and active != stage and active not in data.get("completed", {}):
            raise SystemExit(f"verification stage is still incomplete: {active}")
        data["stage"] = stage
    elif command == "passed":
        stage = argv[2]
        names = argv[3:]
        if not names:
            raise SystemExit(f"verification stage has no artifacts: {stage}")
        if data.get("stage") != stage:
            raise SystemExit(
                f"verification stage mismatch: active={data.get('stage')!r} passed={stage!r}"
            )
        if stage in data.get("completed", {}):
            raise SystemExit(f"verification stage already completed: {stage}")
        if not data.get("images"):
            raise SystemExit("verification images were not recorded")
        artifacts = {}
        for name in names:
            path = artifact_path(name)
            if not path.exists() and not path.is_symlink():
                raise SystemExit(f"verification artifact does not exist: {name}")
            if path.stat().st_mtime_ns < data["started_at_ns"]:
                raise SystemExit(f"verification artifact predates this gate: {name}")
            artifacts[name] = digest(path)
        data["completed"][stage] = {"finished_at": now(), "artifacts": artifacts}
    elif command == "finish":
        required = argv[2:]
        if not required or len(required) != len(set(required)):
            raise SystemExit("finish requires a non-empty unique stage list")
        completed = set(data.get("completed", {}))
        missing = sorted(set(required) - completed)
        if missing:
            raise SystemExit("required verification stages are missing: " + ", ".join(missing))
        unexpected = sorted(completed - set(required))
        if unexpected:
            raise SystemExit(
                "completed verification stages are absent from the release contract: "
                + ", ".join(unexpected)
            )
        if not data.get("images"):
            raise SystemExit("verification images were not recorded")
        data["required_stages"] = required
        data["status"] = "passed"
        data["stage"] = "complete"
        data["finished_at"] = now()
    else:
        raise SystemExit(f"unknown verification manifest command: {command}")

    save(data)
    if command == "finish":
        write_comparison_status(
            data,
            "The release gate passed. Run scripts/render_report.py only when this manifest includes the benchmark and startup stages.",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

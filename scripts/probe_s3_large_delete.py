#!/usr/bin/env python3
"""Compare recursive deletion of a prefix containing more than 1000 objects."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image

import argparse
import hashlib
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = release_image("native")
parser = argparse.ArgumentParser()
parser.add_argument("--go", default="http://127.0.0.1:19080")
parser.add_argument("--native", default="http://127.0.0.1:19081")
parser.add_argument("--s3-endpoint", default="http://127.0.0.1:19082")
parser.add_argument("--output", default="reports/s3-large-delete.json")
args = parser.parse_args()


def docker_image(ref):
    return subprocess.check_output(
        ["docker", "image", "inspect", ref, "--format", "{{.Id}}"], text=True
    ).strip()


def run_case(runtime, base):
    started = time.monotonic()
    url = base.rstrip("/") + "/s3fs?case=large-delete&force=1"
    try:
        with urllib.request.urlopen(url, timeout=300) as response:
            status, body = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, body = error.code, error.read()
    value = json.loads(body)
    return {
        "runtime": runtime,
        "status": status,
        "body": value,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "pass": status == 200 and value.get("count") == 1001,
    }


def cleanup(bucket):
    env = os.environ.copy()
    env.update(
        AWS_ACCESS_KEY_ID="edge-parity-test",
        AWS_SECRET_ACCESS_KEY="edge-parity-local-only-password",
        AWS_DEFAULT_REGION="us-east-1",
    )
    result = subprocess.run(
        [
            "aws",
            "--endpoint-url",
            args.s3_endpoint,
            "s3",
            "rm",
            f"s3://{bucket}",
            "--recursive",
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    return {"returncode": result.returncode, "stderr": result.stderr[-2000:]}


def main():
    images = {"native": NATIVE, "go": release_image("go")}
    rows = [run_case("native", args.native), run_case("go", args.go)]
    native, go = rows
    # Native's error is retained as evidence of the known defect. Go is the
    # corrected behavior and must remove the complete prefix.
    native_expected = (
        native["pass"]
        and native["body"].get("removeError")
        and native["body"].get("remaining") == 1001
    )
    go_expected = go["pass"] and go["body"].get("removeError") is None and go["body"].get("remaining") == 0
    cleanup_results = {
        bucket: cleanup(bucket) for bucket in ("edge-parity-native", "edge-parity-go")
    }
    passed = native_expected and go_expected and all(
        result["returncode"] == 0 for result in cleanup_results.values()
    )
    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "status": "passed" if passed else "failed",
        "images": {runtime: docker_image(ref) for runtime, ref in images.items()},
        "fixture": "integration/functions/s3fs/index.ts?case=large-delete",
        "fixture_sha256": hashlib.sha256(
            (ROOT / "integration/functions/s3fs/index.ts").read_bytes()
        ).hexdigest(),
        "native_known_difference": "native sends one DeleteObjects request for all objects and fails above the S3 1000-object limit",
        "cases": rows,
        "cleanup": cleanup_results,
    }
    output = ROOT / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["status"] == "passed" else 1


raise SystemExit(main())

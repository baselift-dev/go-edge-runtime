#!/usr/bin/env python3
"""Repeat S3 stream creation/close on reused workers for a bounded soak."""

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
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = release_image("native")
parser = argparse.ArgumentParser()
parser.add_argument("--go-image", default=release_image("go"))
parser.add_argument("--output", default="reports/s3-longrun-boundaries-functional.json")
parser.add_argument("--iterations", type=int, default=40)
args = parser.parse_args()
if args.iterations < 1:
    parser.error("--iterations must be positive")


def docker(*argv):
    return subprocess.check_output(["docker", *argv], text=True, stderr=subprocess.STDOUT).strip()


def request(base, path):
    with urllib.request.urlopen(base + path, timeout=30) as response:
        return response.status, response.read()


image_refs = {
    "native": NATIVE,
    "go": args.go_image,
}
report = {
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "status": "running",
    "iterations": args.iterations,
    "images": {
        runtime: {"ref": ref, "id": docker("image", "inspect", ref, "--format", "{{.Id}}")}
        for runtime, ref in image_refs.items()
    },
    "source_sha256": {
        str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (Path(__file__).resolve(), ROOT / "integration/functions/s3fs/index.ts")
    },
    "cases": [],
}
output = Path(args.output)
if not output.is_absolute():
    output = ROOT / output
output.parent.mkdir(parents=True, exist_ok=True)

for runtime, image, bucket in (
    ("native", NATIVE, "edge-parity-native"),
    ("go", args.go_image, "edge-parity-go"),
):
    name = f"go-edge-s3-longrun-{runtime}-{os.getpid()}"
    row = {"runtime": runtime, "image": report["images"][runtime],
           "iterations": args.iterations, "pass": False}
    try:
        docker("run", "-d", "--init", "--name", name, "--network", "go-edge-parity_default",
               "-p", "127.0.0.1::9000", "-v", str(ROOT / "integration/functions") + ":/app/functions:ro",
               "-e", "S3FS_TEST_BUCKET=" + bucket, image, "start", "--main-service", "/app/functions/main",
               "--event-worker", "/app/functions/events", "--graceful-exit-timeout", "1")
        info = json.loads(docker("inspect", name))[0]
        base = "http://127.0.0.1:" + info["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostPort"]
        deadline = time.monotonic() + 15
        while True:
            try:
                assert request(base, "/_internal/health")[0] == 200
                break
            except Exception:
                if time.monotonic() > deadline:
                    raise
                time.sleep(.1)
        started = time.monotonic()
        for index in range(args.iterations):
            status, body = request(base, "/s3fs?case=stream&iteration=" + str(index))
            assert status == 200 and json.loads(body) == {"text": "hello stream"}, (status, body)
        row["seconds"] = time.monotonic() - started
        cleanup_status, _ = request(base, "/_internal/cleanup")
        assert cleanup_status == 200, cleanup_status
        time.sleep(.5)
        row["logs"] = docker("logs", name)
        row["boot_events"] = row["logs"].count('"type":"Boot"')
        row["uncaught"] = "Uncaught" in row["logs"]
        assert row["boot_events"] >= 1 and not row["uncaught"], row
        row["pass"] = True
    except Exception as error:
        row["error"] = str(error) or repr(error)
        try:
            row["logs"] = docker("logs", name)
        except Exception:
            pass
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    report["cases"].append(row)
    output.write_text(json.dumps(report, indent=2) + "\n")
    print("PASS" if row["pass"] else "FAIL", runtime, row.get("error", ""), flush=True)

report["status"] = (
    "passed"
    if len(report["cases"]) == 2 and all(row["pass"] for row in report["cases"])
    else "failed"
)
report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
output.write_text(json.dumps(report, indent=2) + "\n")
raise SystemExit(0 if report["status"] == "passed" else 1)

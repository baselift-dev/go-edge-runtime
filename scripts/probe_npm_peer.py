#!/usr/bin/env python3
"""Cross-producer/consumer Docker probe for managed npm peer contexts."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = release_image("native")

parser = argparse.ArgumentParser()
parser.add_argument("--go-image", default=release_image("go"))
parser.add_argument("--native-image", default=NATIVE)
parser.add_argument("--output", type=Path, default=ROOT / "reports/npm-peer-context.json")
args = parser.parse_args()

def docker(*args, check=True, capture=False, timeout=120):
    return subprocess.run(["docker", *args], check=check, text=True,
                          capture_output=capture, timeout=timeout)

def image_id(ref):
    return docker("image", "inspect", ref, "--format", "{{.Id}}",
                  capture=True).stdout.strip()

images = {"native": args.native_image, "go": args.go_image}
report = {
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "status": "running",
    "images": {name: {"ref": ref, "id": image_id(ref)} for name, ref in images.items()},
    "source_sha256": {
        str(Path(__file__).resolve().relative_to(ROOT)): hashlib.sha256(
            Path(__file__).resolve().read_bytes()
        ).hexdigest()
    },
    "fixture": {
        "package": "react-dom@18.3.1",
        "peer": "react@18.3.1",
        "expected": {"kind": "object", "marker": "peer-ok"},
    },
    "bundle": [],
    "execution": [],
}
args.output.parent.mkdir(parents=True, exist_ok=True)

with tempfile.TemporaryDirectory(prefix="npm-peer-", dir=ROOT / ".cache") as temp:
    root = Path(temp)
    source = root / "source"
    output = root / "archives"
    source.mkdir()
    output.mkdir()
    (source / "index.ts").write_text(
        'import ReactDOM from "npm:react-dom@18.3.1";\n'
        'Deno.serve(() => new Response(JSON.stringify({kind: typeof ReactDOM, marker: "peer-ok"}), '
        '{headers:{"content-type":"application/json"}}));\n'
    )
    (source / "deno.json").write_text('{"nodeModulesDir":"auto"}\n')

    for producer, image in images.items():
        archive = output / f"{producer}.eszip"
        row = {"producer": producer, "image": report["images"][producer],
               "archive": archive.name, "pass": False}
        try:
            # nodeModulesDir=auto materializes packages beside the writable temp source.
            result = docker("run", "--rm", "-v", f"{source}:/input", "-v",
                            f"{output}:/out", image, "bundle", "--entrypoint",
                            "/input/index.ts", "--output", f"/out/{archive.name}",
                            "--checksum", "no-checksum", capture=True, timeout=180)
            row.update(exit=result.returncode, stdout=result.stdout, stderr=result.stderr,
                       sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                       size=archive.stat().st_size)
            row["pass"] = True
        except Exception as error:
            row["error"] = str(error)
        report["bundle"].append(row)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
        print("PASS" if row["pass"] else "FAIL", "bundle", producer, row.get("error", ""), flush=True)

    if not all(row["pass"] for row in report["bundle"]):
        report["status"] = "failed"
    else:
        for producer in images:
            archive = output / f"{producer}.eszip"
            for consumer, image in images.items():
                name = f"go-edge-npm-peer-{os.getpid()}-{producer}-{consumer}"
                row = {"producer": producer, "consumer": consumer,
                       "image": report["images"][consumer], "archive": archive.name,
                       "network": "none", "sourceMounted": False, "pass": False}
                try:
                    docker("run", "-d", "--name", name, "--network", "none",
                           "-v", f"{archive}:/input.eszip:ro", "-v",
                           f"{ROOT / '.cache' / 'bin' / 'edge-probe'}:/probe:ro", image,
                           "start", "--main-service", "/input.eszip", "--port", "9000",
                           capture=True)
                    response = docker("exec", name, "/probe", "--fail-response",
                                      "--timeout", "25s", "--request-timeout", "15s",
                                      "--json", json.dumps(report["fixture"]["expected"]),
                                      capture=True, timeout=35).stdout.strip()
                    row.update(response=json.loads(response))
                    row["pass"] = row["response"] == report["fixture"]["expected"]
                except Exception as error:
                    row["error"] = str(error)
                    try:
                        row["logs"] = docker("logs", name, capture=True).stdout
                    except Exception:
                        pass
                finally:
                    docker("rm", "-f", name, check=False, capture=True)
                report["execution"].append(row)
                args.output.write_text(json.dumps(report, indent=2) + "\n")
                print("PASS" if row["pass"] else "FAIL", "execution", producer, consumer, row.get("error", ""), flush=True)
        report["status"] = (
            "passed"
            if len(report["bundle"]) == 2
            and all(row["pass"] for row in report["bundle"])
            and len(report["execution"]) == 4
            and all(row["pass"] for row in report["execution"])
            else "failed"
        )

    try:
        docker("run", "--rm", "-v", f"{root}:/work", "--entrypoint", "/bin/chown",
               args.native_image, "-R", f"{os.getuid()}:{os.getgid()}", "/work",
               capture=True)
    except Exception:
        # A failed cleanup must not hide the probe result; the temporary tree
        # is task-owned and can be removed by the next workspace cleanup.
        pass

report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
args.output.write_text(json.dumps(report, indent=2) + "\n")
# Bundling intentionally runs as root so both pinned images can materialize
# Deno's managed npm cache. Return the temporary tree to the invoking user
# before TemporaryDirectory cleanup sees those files.
raise SystemExit(0 if report["status"] == "passed" else 1)

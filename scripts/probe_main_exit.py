#!/usr/bin/env python3
"""Observe the process status after main-worker termination or failure."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import json
import subprocess
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGES = {"native": release_image("native"), "go": release_image("go")}
parser = argparse.ArgumentParser()
parser.add_argument("--output", default="reports/main-exit-functional.json")
parser.add_argument("--diagnostic", action="store_true")
args = parser.parse_args()
rows = []


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT).strip()


def request(url):
    with urllib.request.urlopen(url, timeout=2) as response:
        return response.read().decode()


for case in ("exit-zero", "exit-seven", "terminate", "throw", "reject"):
    for runtime, image in IMAGES.items():
        name = f"go-edge-main-exit-{runtime}-{case}"
        row = {"case": case, "runtime": runtime, "image_ref": image, "pass": False}
        try:
            docker("run", "-d", "--name", name, "--cpus", "2", "--memory", "1g", "--pids-limit", "256", "-p", "127.0.0.1:0:9000", "-v", f"{ROOT}/integration/functions:/app/functions:ro", image, "start", "--main-service", "/app/functions/exit-main", "--graceful-exit-timeout", "1")
            info = json.loads(docker("inspect", name))[0]
            row["image"] = info["Image"]
            base = "http://127.0.0.1:" + info["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostPort"]
            deadline = time.monotonic() + 8
            while True:
                try:
                    assert request(base + "/health") == "ready"
                    break
                except Exception:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(.1)
            row["api"] = json.loads(request(base + "/api"))
            assert request(base + "/" + case) == "triggered"
            started = time.monotonic()
            while True:
                state = json.loads(docker("inspect", name))[0]["State"]
                if not state["Running"] or time.monotonic() - started > 6:
                    break
                time.sleep(.1)
            row["seconds"] = time.monotonic() - started
            row["state"] = state
            row["logs"] = docker("logs", name)
            # Native has no public main Deno.exit; calling it throws TypeError.
            # Losing the main worker, including scheduleTermination, is fatal.
            row["pass"] = not state["Running"] and not state["OOMKilled"] and state["ExitCode"] == 1 and row["api"] == {"exitType": "undefined", "ownsExit": False}
        except Exception as error:
            row["error"] = str(error)
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        rows.append(row)
        (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
        print(("PASS" if row["pass"] else "FAIL"), runtime, case, row.get("state", {}).get("ExitCode"), row.get("error", ""), flush=True)
raise SystemExit(0 if args.diagnostic or all(row["pass"] for row in rows) else 1)

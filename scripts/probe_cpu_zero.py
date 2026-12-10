#!/usr/bin/env python3
"""Mixed zero/nonzero CPU limits across all scheduling policies."""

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
parser.add_argument("--output", default="reports/cpu-zero-functional.json")
parser.add_argument("--diagnostic", action="store_true")
args = parser.parse_args()
rows = []


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT).strip()


def request(url):
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.read().decode()


for policy in ("per_worker", "per_request", "oneshot"):
    for runtime, image in IMAGES.items():
        name = f"go-edge-cpu-zero-{runtime}-{policy}"
        try:
            docker("run", "-d", "--name", name, "--cpus", "2", "--memory", "1g", "--pids-limit", "256", "-p", "127.0.0.1:0:9000", "-v", f"{ROOT}/integration/functions:/app/functions:ro", image, "start", "--main-service", "/app/functions/cpu-zero-main", "--policy", policy, "--graceful-exit-timeout", "1")
            info = json.loads(docker("inspect", name))[0]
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
            for soft, hard in ((0, 0), (0, 1000), (1000, 0), (1000, 1000)):
                row = {"runtime": runtime, "policy": policy, "soft": soft, "hard": hard, "image": info["Image"], "image_ref": image, "pass": False}
                try:
                    row["response"] = value = json.loads(request(base + f"/?soft={soft}&hard={hard}"))
                    expected_alive = (soft == 0 and hard == 0) or (hard > 0 and (policy != "per_worker" or soft > 0))
                    expected = {"alive": True, "body": "alive"} if expected_alive else {"alive": False, "phase": "fetch", "name": "InvalidWorkerResponse", "message": "user worker not available"}
                    row["pass"] = value == expected
                except Exception as error:
                    row["error"] = str(error)
                rows.append(row)
                print(("PASS" if row["pass"] else "FAIL"), runtime, policy, soft, hard, row.get("response", row.get("error")), flush=True)
            row["container_logs"] = docker("logs", name)
            (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
raise SystemExit(0 if args.diagnostic or all(row["pass"] for row in rows) else 1)

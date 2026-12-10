#!/usr/bin/env python3
"""Compare the first user request and template-warm worker boot separately."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import json
import statistics
import subprocess
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGES = {
    "native": release_image("native"),
    "go": release_image("go"),
}
report = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "samples": [], "method": "Three fresh containers per runtime, alternating order; equal 2 CPU / 1 GiB / 256 PID limits. Health readiness precedes timing. First source worker invocation includes graph preparation. Five further invocations force worker creation and idle cleanup with module/template caches retained. Image pull and HTTP readiness are excluded from request latency. No npm or model download is involved."}


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT).strip()


def request(base, path):
    start = time.perf_counter()
    with urllib.request.urlopen(base + path, timeout=15) as response:
        body = response.read().decode()
        assert response.status == 200, body
    return body, (time.perf_counter() - start) * 1000


for round_number in range(1, 4):
    for runtime in (("native", "go") if round_number % 2 else ("go", "native")):
        name = f"go-edge-first-start-{runtime}"
        row = {"runtime": runtime, "round": round_number, "image_ref": IMAGES[runtime], "pass": False}
        try:
            start = time.perf_counter()
            docker("run", "-d", "--name", name, "--cpus", "2", "--memory", "1g", "--pids-limit", "256", "-p", "127.0.0.1:0:9000", "-v", f"{ROOT}/integration/functions:/app/functions:ro", IMAGES[runtime], "start", "--main-service", "/app/functions/main", "--graceful-exit-timeout", "2")
            info = json.loads(docker("inspect", name))[0]
            row["image"] = info["Image"]
            base = "http://127.0.0.1:" + info["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostPort"]
            deadline = time.monotonic() + 15
            while True:
                try:
                    request(base, "/_internal/health")
                    break
                except Exception:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(.05)
            row["docker_run_to_health_ms"] = (time.perf_counter() - start) * 1000
            path = "/hello?bench=1&force=1&cold=1"
            body, row["first_user_request_ms"] = request(base, path)
            assert body == "Hello, World!", body
            row["warm_cache_new_worker_ms"] = []
            for _ in range(5):
                body, duration = request(base, path)
                assert body == "Hello, World!", body
                row["warm_cache_new_worker_ms"].append(duration)
            row["pass"] = True
        except Exception as error:
            row["error"] = str(error)
            try:
                row["logs"] = docker("logs", name)
            except Exception:
                pass
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        report["samples"].append(row)
        (ROOT / "reports/cold-start.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(row), flush=True)
if all(row["pass"] for row in report["samples"]):
    report["summary"] = {}
    for runtime in IMAGES:
        samples = [row for row in report["samples"] if row["runtime"] == runtime]
        report["summary"][runtime] = {
            "first_user_request_median_ms": statistics.median(row["first_user_request_ms"] for row in samples),
            "warm_cache_new_worker_median_ms": statistics.median(value for row in samples for value in row["warm_cache_new_worker_ms"]),
        }
(ROOT / "reports/cold-start.json").write_text(json.dumps(report, indent=2) + "\n")
raise SystemExit(0 if all(row["pass"] for row in report["samples"]) else 1)

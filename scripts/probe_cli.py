#!/usr/bin/env python3
"""Execute CLI behavior in disposable Docker containers with pinned native image."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import json
import ssl
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGES = {
    "native": release_image("native"),
    "go": release_image("go"),
}
parser = argparse.ArgumentParser()
parser.add_argument("--runtime", choices=IMAGES)
parser.add_argument("--output", default="reports/cli-functional.json")
args = parser.parse_args()
rows = []


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT).strip()


def request(port, path, secure=False):
    context = ssl._create_unverified_context() if secure else None
    with urllib.request.urlopen(f'{"https" if secure else "http"}://127.0.0.1:{port}{path}', timeout=10, context=context) as response:
        return response.status, response.read().decode()


cases = []
for mode, flag in (("wall_clock", "wall-clock"), ("cpu", "cpu"), ("memory", "memory")):
    for ratio in (0, 10 if mode == "memory" else 20):
        cases.append((f"{mode}-ratio-{ratio}", [f"--dispatch-beforeunload-{flag}-ratio", str(ratio)], "unload", {"mode": mode, "triggered": ratio != 0}))
cases += [
    ("events-source-entrypoint", ["--event-worker", "/app/functions/events-entrypoint", "--events-entrypoint", "file:///app/functions/events-entrypoint/alternate.ts"], "events", "ALTERNATE"),
    ("events-eszip-metadata-entrypoint", ["--event-worker", "/out/events-entrypoint.eszip", "--events-entrypoint", "file:///app/functions/events-entrypoint/alternate.ts"], "events", "DEFAULT"),
    ("tls-default-port", ["--tls", "--cert", "/cert/cert.pem", "--key", "/cert/key.pem"], "tls", None),
    ("sigint-exit", [], "signal", None),
    ("sigint-during-sigterm-drain", [], "interrupt-drain", None),
]
with tempfile.TemporaryDirectory(prefix="cli-cert-", dir=ROOT / ".cache") as certificates:
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", certificates + "/key.pem", "-out", certificates + "/cert.pem", "-days", "1", "-subj", "/CN=localhost"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for case, flags, kind, expected in cases:
        for runtime, image in IMAGES.items():
            if args.runtime and args.runtime != runtime:
                continue
            name = f"go-edge-cli-{runtime}-{case}"
            row = {"runtime": runtime, "case": case, "flags": flags, "image_ref": image, "pass": False}
            try:
                command = ["run", "-d", "--name", name, "--cpus", "2", "--memory", "1g", "--pids-limit", "256", "-p", "127.0.0.1:0:9000", "-v", f"{ROOT}/integration/functions:/app/functions:ro", "-v", f"{ROOT}/reports:/out:ro"]
                if kind == "tls":
                    command += ["-p", "127.0.0.1:0:443", "-v", certificates + ":/cert:ro"]
                grace = "8" if kind == "interrupt-drain" else "2"
                docker(*command, image, "start", "--main-service", "/app/functions/main", "--graceful-exit-timeout", grace, *flags)
                info = json.loads(docker("inspect", name))[0]
                row["image"] = info["Image"]
                ports = {p: mappings[0]["HostPort"] for p, mappings in info["NetworkSettings"]["Ports"].items() if mappings}
                deadline = time.monotonic() + 12
                while True:
                    try:
                        request(ports["9000/tcp"], "/_internal/health")
                        break
                    except Exception:
                        if time.monotonic() > deadline:
                            raise
                        time.sleep(.1)
                path = "/configurable-unload?force=1&mode=" + expected["mode"] if kind == "unload" else "/hello"
                if kind in ("signal", "interrupt-drain"):
                    path = "/lifecycle-background?delay=5000"
                status, body = request(ports["443/tcp"] if kind == "tls" else ports["9000/tcp"], path, kind == "tls")
                row["response"] = {"status": status, "body": body}
                assert status == 200, row["response"]
                if kind == "unload":
                    assert json.loads(body) == expected, body
                else:
                    assert body == ("started" if kind in ("signal", "interrupt-drain") else "Hello, World!"), body
                if kind in ("signal", "interrupt-drain"):
                    if kind == "interrupt-drain":
                        docker("kill", "--signal", "SIGTERM", name)
                        time.sleep(.4)
                        assert json.loads(docker("inspect", name))[0]["State"]["Running"], "exited before interrupting the drain"
                    stop_start = time.monotonic()
                    docker("kill", "--signal", "SIGINT", name)
                    deadline = time.monotonic() + 6
                    while json.loads(docker("inspect", name))[0]["State"]["Running"]:
                        if time.monotonic() > deadline:
                            raise AssertionError("SIGINT did not terminate within 6 seconds")
                        time.sleep(.1)
                    row["stop_seconds"] = time.monotonic() - stop_start
                    assert row["stop_seconds"] < 1.5, "SIGINT waited for background work"
                else:
                    docker("stop", "--time", "4", name)
                row["state"] = json.loads(docker("inspect", name))[0]["State"]
                row["logs"] = docker("logs", name)
                assert not row["state"]["OOMKilled"], row["state"]
                assert row["state"]["ExitCode"] == (0 if kind == "signal" else 15), row["state"]
                if kind in ("signal", "interrupt-drain"):
                    assert "BACKGROUND_FINISHED" not in row["logs"], row["logs"]
                if kind == "events":
                    assert expected + "_EVENT_ENTRYPOINT Boot" in row["logs"], row["logs"]
                    assert expected + "_EVENT_ENTRYPOINT Shutdown" in row["logs"], row["logs"]
                    other = "DEFAULT" if expected == "ALTERNATE" else "ALTERNATE"
                    assert other + "_EVENT_ENTRYPOINT" not in row["logs"], row["logs"]
                row["pass"] = True
            except Exception as error:
                row["error"] = str(error)
                try:
                    row["logs"] = docker("logs", name)
                except Exception:
                    pass
            finally:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            rows.append(row)
            (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
            print(("PASS" if row["pass"] else "FAIL"), runtime, case, row.get("error", ""), flush=True)
raise SystemExit(0 if all(row["pass"] for row in rows) else 1)

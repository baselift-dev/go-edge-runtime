#!/usr/bin/env python3
"""Docker event delivery and native signal-exit contracts."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image

import argparse
import json
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
IMAGES = {
    "native": release_image("native"),
    "go": release_image("go"),
}
CANCELLED = {
    "name": "WorkerRequestCancelled",
    "message": "request has been cancelled by supervisor",
}
NATIVE_EMPTY_503_DIFFERENCE = (
    "native CPU-limit cancellation may race and return an empty server 503"
)


def events(logs):
    result = []
    for line in logs.splitlines():
        message = re.search(r'message=("(?:[^"\\]|\\.)*")', line)
        if message:
            line = json.loads(message.group(1))
        if line.startswith("LIFECYCLE_EVENT "):
            result.append(json.loads(line[len("LIFECYCLE_EVENT ") :]))
    return result


def cpu_response_contract(runtime, response, logs):
    """Validate the two pinned-native race outcomes while keeping Go strict."""
    body = None
    try:
        body = json.loads(response.get("body"))
    except (TypeError, json.JSONDecodeError):
        pass
    if (
        response.get("status") == 500
        and response.get("x_served_by") is None
        and body == CANCELLED
    ):
        return True, None
    native_empty_503 = (
        runtime == "native"
        and response.get("status") == 503
        and response.get("body") == ""
        and response.get("x_served_by") == "base/server"
        and "connection aborted (uri:" in logs
    )
    if native_empty_503:
        return True, NATIVE_EMPTY_503_DIFFERENCE
    return False, None


def request(base, path):
    try:
        with urllib.request.urlopen(base + path, timeout=10) as response:
            return {
                "status": response.status,
                "body": response.read().decode(),
                "x_served_by": response.headers.get("x-served-by"),
            }
    except urllib.error.HTTPError as error:
        return {
            "status": error.code,
            "body": error.read().decode(),
            "x_served_by": error.headers.get("x-served-by"),
        }


def run_case(runtime, image, mode):
    name = f"go-edge-lifecycle-{runtime}-{mode}"
    row = {
        "runtime": runtime,
        "mode": mode,
        "compatibility_difference": None,
    }
    try:
        subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                name,
                "--cpus",
                "2",
                "--memory",
                "1g",
                "--pids-limit",
                "256",
                "-p",
                "127.0.0.1:0:9000",
                "-v",
                str(ROOT / "integration/functions") + ":/app/functions:ro",
                "-e",
                "EVENT_DELAY_MS=" + ("200" if mode == "shutdown" else "0"),
                image,
                "start",
                "--main-service",
                "/app/functions/main",
                "--event-worker",
                "/app/functions/events-lifecycle",
                "--graceful-exit-timeout",
                "2",
            ],
            check=True,
            capture_output=True,
        )
        info = json.loads(subprocess.check_output(["docker", "inspect", name]))[0]
        port = info["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostPort"]
        base = "http://127.0.0.1:" + port
        deadline = time.monotonic() + 10
        while True:
            try:
                with urllib.request.urlopen(base + "/_internal/health", timeout=1) as response:
                    response.read()
                break
            except Exception:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.1)
        path = (
            "/conformance/spin?force=1&cpu=300"
            if mode == "cpu"
            else "/lifecycle-background"
            if mode == "background"
            else "/hello"
        )
        row["response"] = request(base, path)
        if mode == "cpu":
            time.sleep(0.8)
        started = time.monotonic()
        subprocess.run(
            ["docker", "stop", "--time", "4", name],
            check=True,
            capture_output=True,
        )
        row["stop_seconds"] = time.monotonic() - started
        row["state"] = json.loads(
            subprocess.check_output(["docker", "inspect", name])
        )[0]["State"]
        row["logs"] = subprocess.check_output(
            ["docker", "logs", name], text=True, stderr=subprocess.STDOUT
        )
        row["events"] = events(row["logs"])
        row["iterator_done"] = "LIFECYCLE_EVENTS_DONE" in row["logs"]
        service = "/app/functions/" + (
            "conformance"
            if mode == "cpu"
            else "lifecycle-background"
            if mode == "background"
            else "hello"
        )
        expected = [
            {"type": "Boot", "service": service},
            {
                "type": "Shutdown",
                "reason": "CPUTime" if mode == "cpu" else "TerminationRequested",
                "service": service,
            },
        ]
        if mode == "background":
            expected.insert(1, {"type": "Log", "service": service})
        if mode == "cpu":
            response_ok, difference = cpu_response_contract(
                runtime, row["response"], row["logs"]
            )
            row["compatibility_difference"] = difference
        else:
            response_ok = (
                row["response"]["status"] == 200
                and row["response"]["body"]
                == ("started" if mode == "background" else "Hello, World!")
            )
        row["pass"] = (
            row["events"] == expected
            and row["iterator_done"]
            and response_ok
            and row["state"]["ExitCode"] == 15
            and not row["state"]["OOMKilled"]
        )
    except Exception as error:
        row["error"] = str(error)
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    return row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="reports/lifecycle-current.json")
    parser.add_argument("--assert-parity", action="store_true")
    args = parser.parse_args()
    rows = []
    for mode in ("cpu", "shutdown", "background"):
        for runtime, image in IMAGES.items():
            row = run_case(runtime, image, mode)
            rows.append(row)
            print(runtime, mode, json.dumps(row), flush=True)
    (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
    if args.assert_parity:
        raise SystemExit(0 if all(row.get("pass") for row in rows) else 1)


if __name__ == "__main__":
    main()

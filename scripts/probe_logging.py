#!/usr/bin/env python3
"""CLI log filtering and global argument placement in fresh containers."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import json
import re
import subprocess
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGES = {"native": release_image("native"), "go": release_image("go")}
parser = argparse.ArgumentParser()
parser.add_argument("--runtime", choices=IMAGES)
parser.add_argument("--output", default="reports/logging-functional.json")
parser.add_argument("--diagnostic", action="store_true")
args = parser.parse_args()
rows = []
READINESS_REQUEST_TIMEOUT_SECONDS = 2
READINESS_DEADLINE_SECONDS = 20
# The runtime's worker-acquisition timeout is 10 seconds. Functional probes
# must observe that result instead of imposing a shorter client-side failure.
FUNCTIONAL_REQUEST_TIMEOUT_SECONDS = 15
FAILURE_LOG_DELAY_SECONDS = 1


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT).strip()


def request(base, path, timeout):
    with urllib.request.urlopen(base + path, timeout=timeout) as response:
        return response.read().decode()


def observed_request(row, base, phase, path, timeout):
    started = time.monotonic()
    observation = {
        "phase": phase,
        "path": path,
        "timeout_seconds": timeout,
        "outcome": "running",
    }
    row["requests"].append(observation)
    try:
        body = request(base, path, timeout)
    except Exception as error:
        observation["outcome"] = "failed"
        observation["error"] = str(error)
        observation["elapsed_seconds"] = round(time.monotonic() - started, 6)
        raise
    observation["outcome"] = "passed"
    observation["elapsed_seconds"] = round(time.monotonic() - started, 6)
    return body


cases = [
    ("default", ["start"], False, False, False, False),
    ("verbose-global", ["--verbose", "start"], True, False, False, False),
    ("verbose-subcommand", ["start", "-v"], True, False, False, False),
    ("quiet-global", ["--quiet", "start"], False, True, False, False),
    ("quiet-subcommand", ["start", "-q"], False, True, False, False),
    ("log-source", ["start", "--log-source"], False, False, True, False),
    ("event-routing", ["start"], False, False, False, True),
    ("quiet-events", ["start", "--quiet"], False, True, False, True),
]
for case, flags, verbose, quiet, source, events in cases:
    for runtime, image in IMAGES.items():
        if args.runtime and args.runtime != runtime:
            continue
        name = f"go-edge-logging-{runtime}-{case}"
        row = {"case": case, "runtime": runtime, "flags": flags, "image_ref": image, "pass": False, "requests": []}
        phase = "container-start"
        try:
            event_args = ["--event-worker", "/app/functions/logging-events"] if events else []
            docker("run", "-d", "--name", name, "--cpus", "2", "--memory", "1g", "--pids-limit", "256", "-p", "127.0.0.1:0:9000", "-v", f"{ROOT}/integration/functions:/app/functions:ro", image, *flags, "--main-service", "/app/functions/logging-main", "--graceful-exit-timeout", "1", *event_args)
            phase = "container-inspect"
            info = json.loads(docker("inspect", name))[0]
            row["image"] = info["Image"]
            row["container_id"] = info["Id"]
            base = "http://127.0.0.1:" + info["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostPort"]
            # The canonical gate runs this matrix while the two long-lived
            # comparison services and the race-test container may still be
            # consuming the host's two available CPUs. Keep the readiness
            # bound finite, but allow a cold worker to start under that load.
            phase = "readiness"
            deadline = time.monotonic() + READINESS_DEADLINE_SECONDS
            while True:
                try:
                    assert request(base, "/health", READINESS_REQUEST_TIMEOUT_SECONDS) == "ready"
                    break
                except Exception:
                    if time.monotonic() > deadline or not json.loads(docker("inspect", name))[0]["State"]["Running"]:
                        raise
                    time.sleep(.1)
            phase = "main-log"
            assert observed_request(row, base, "main-log", "/log", FUNCTIONAL_REQUEST_TIMEOUT_SECONDS) == "logged"
            phase = "user-log"
            assert observed_request(row, base, "user-log", "/user", FUNCTIONAL_REQUEST_TIMEOUT_SECONDS) == "logged-user"
            phase = "container-stop"
            docker("stop", "--time", "3", name)
            phase = "log-collection"
            row["logs"] = logs = docker("logs", name)
            levels = ("INFO", "WARN", "ERROR", "DEBUG")
            row["levels"] = {level: "MAIN_LOG_LEVEL_" + level in logs for level in levels}
            row["eventMessages"] = []
            user_lines = []
            for line in logs.splitlines():
                wrapped = re.search(r'message=("(?:[^"\\]|\\.)*")', line)
                message = json.loads(wrapped.group(1)) if wrapped else line
                if message.startswith("LOG_EVENT "):
                    row["eventMessages"].append(json.loads(message[len("LOG_EVENT "):]))
                elif "USER_LOG_LEVEL_" in message:
                    user_lines.append(message)
            row["userLevels"] = {level: any("USER_LOG_LEVEL_" + level in line for line in user_lines) for level in levels}
            host_lines = [line for line in logs.splitlines() if "shutdown signal received" in line]
            row["hostShutdownLog"] = bool(host_lines)
            row["hostDebugLog"] = bool(re.search(r"DEBUG.*listening", logs))
            row["sourceAttached"] = any(re.search(r"(?:\.rs-\d+|\.go:\d+)", line) for line in host_lines)
            expected_events = [{"msg": "USER_LOG_LEVEL_" + suffix + "\n", "level": level} for suffix, level in (("INFO", "Info"), ("WARN", "Warning"), ("ERROR", "Error"), ("DEBUG", "Debug"))] if events else []
            row["pass"] = row["levels"] == dict.fromkeys(levels, True) and row["userLevels"] == dict.fromkeys(levels, not quiet and not events) and row["sourceAttached"] == source and row["hostShutdownLog"] == (not quiet) and row["hostDebugLog"] == verbose and row["eventMessages"] == expected_events
        except Exception as error:
            row["error"] = str(error)
            row["failed_phase"] = phase
            try:
                time.sleep(FAILURE_LOG_DELAY_SECONDS)
                row["failure_log_delay_seconds"] = FAILURE_LOG_DELAY_SECONDS
                row["logs"] = docker("logs", name)
            except Exception:
                pass
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        rows.append(row)
        (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
        print(("PASS" if row["pass"] else "FAIL"), runtime, case, row.get("levels", row.get("error")), flush=True)
raise SystemExit(0 if args.diagnostic or all(row["pass"] for row in rows) else 1)

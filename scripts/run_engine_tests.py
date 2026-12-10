#!/usr/bin/env python3
"""Run the race-enabled Go suite and preserve independently checkable events."""

import argparse
import datetime as dt
import hashlib
import json
import math
import os
import re
import subprocess
import time
from pathlib import Path

from release_images import image as release_image
from verification_manifest import inspect_image, snapshot_digest, sources


ROOT = Path(__file__).resolve().parents[1]
ENGINE_TEST_TIMEOUT_SECONDS = 1800
GO_TEST_ACTIONS = {"start", "run", "pause", "cont", "pass", "bench", "fail", "output", "skip"}
GO_TEST_EVENT_KEYS = {"Time", "Action", "Package", "Test", "Elapsed", "Output", "FailedBuild"}
GO_TEST_TERMINAL_ACTIONS = {"pass", "fail", "skip", "bench"}
RACE_MARKER = re.compile(r"\bdata race\b", re.IGNORECASE)
RFC3339 = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
TEST_GO_WRAPPER_PATH = "/usr/local/go/bin/go"


def utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def finite_float(value):
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError(f"non-finite number {value}")
    return parsed


def nonnegative_number(value):
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value) and value >= 0
    except (OverflowError, ValueError):
        return False


def valid_time(value):
    if type(value) is not str:
        return False
    match = RFC3339.fullmatch(value)
    if match is None:
        return False
    normalized = match.group(1)
    if match.group(2):
        normalized += "." + (match.group(2) + "000000")[:6]
    normalized += "+00:00" if match.group(3) == "Z" else match.group(3)
    try:
        dt.datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return True


def strict_event(line, number):
    def reject_constant(value):
        raise ValueError(f"non-finite number {value}")

    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError(f"duplicate key {key!r}")
            value[key] = item
        return value

    event = json.loads(
        line,
        parse_constant=reject_constant,
        parse_float=finite_float,
        object_pairs_hook=pairs,
    )
    if not isinstance(event, dict):
        raise ValueError(f"line {number} is not a Go test event")
    if not set(event) <= GO_TEST_EVENT_KEYS:
        raise ValueError(f"line {number} has unknown Go test event fields")
    action = event.get("Action")
    if type(action) is not str or action not in GO_TEST_ACTIONS:
        raise ValueError(f"line {number} has invalid Action")
    if "Time" in event and not valid_time(event["Time"]):
        raise ValueError(f"line {number} has invalid Time")
    for field in ("Package", "Test", "Output", "FailedBuild"):
        if field in event and type(event[field]) is not str:
            raise ValueError(f"line {number} has non-string {field}")
    if type(event.get("Package")) is not str or not event["Package"]:
        raise ValueError(f"line {number} has missing or empty Package")
    if "Test" in event and (not event["Test"] or not event.get("Package")):
        raise ValueError(f"line {number} has Test without Package")
    elapsed = event.get("Elapsed")
    if "Elapsed" in event and (action not in GO_TEST_TERMINAL_ACTIONS or not nonnegative_number(elapsed)):
        raise ValueError(f"line {number} has invalid elapsed time")
    if ("Output" in event) != (action == "output"):
        raise ValueError(f"line {number} has Output/Action mismatch")
    if "FailedBuild" in event and (action != "fail" or not event["FailedBuild"]):
        raise ValueError(f"line {number} has FailedBuild/Action mismatch")
    if action == "start" and "Test" in event:
        raise ValueError(f"line {number} package start names a test")
    if action in {"run", "pause", "cont", "bench"} and "Test" not in event:
        raise ValueError(f"line {number} {action} event has no Test")
    return event


def terminal_rows(events):
    tests = {}
    packages = {}
    for number, event in enumerate(events, 1):
        action = event["Action"]
        if action not in GO_TEST_TERMINAL_ACTIONS:
            continue
        package = event.get("Package")
        test = event.get("Test")
        if not isinstance(package, str) or not package:
            raise ValueError(f"event {number} terminal event has no Package")
        if action == "bench" and test is None:
            raise ValueError(f"event {number} package terminal action is bench")
        row = {"package": package, "action": action}
        if "Elapsed" in event:
            row["elapsed_seconds"] = event["Elapsed"]
        if isinstance(test, str) and test:
            key = (package, test)
            if key in tests:
                raise ValueError(f"event {number} duplicates terminal test {package}/{test}")
            row["test"] = test
            tests[key] = row
        else:
            if package in packages:
                raise ValueError(f"event {number} duplicates terminal package {package}")
            packages[package] = row
    return [tests[key] for key in sorted(tests)], [packages[key] for key in sorted(packages)]


def text_from_subprocess(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def atomic_json(path, value):
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")
    temporary.replace(path)


def resolve_test_image(reference, inspector=inspect_image):
    image = inspector(reference)
    if type(image) is not dict:
        raise ValueError("test image inspection did not return an object")
    image_id = image.get("id")
    if type(image_id) is not str or IMAGE_ID.fullmatch(image_id) is None:
        raise ValueError("test image did not resolve to a complete immutable ID")
    return image


def engine_test_command(image_id, reports=ROOT / "reports"):
    if type(image_id) is not str or IMAGE_ID.fullmatch(image_id) is None:
        raise ValueError("engine test command requires a complete immutable image ID")
    return [
        "docker", "run", "--rm", "--network", "go-edge-parity_default",
        "--cpus", "2", "--memory", "2g", "--pids-limit", "256",
        "-v", "go-edge-parity-go-build:/root/.cache/go-build",
        "-e", "TEST_S3_ENDPOINT=http://s3:9000",
        "-e", "TEST_BYONM_REMOTE_ARCHIVE=/out/byonm-go-remote.eszip",
        "-v", f"{Path(reports).resolve()}:/out",
        "--entrypoint", TEST_GO_WRAPPER_PATH, image_id,
        "test", "-json", "-race", "-count=1", "./...",
    ]


def argument_parser():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default=release_image("tests"))
    parser.add_argument("--output", default="reports/engine-tests.json")
    parser.add_argument("--events", default="reports/engine-tests.jsonl")
    return parser


def main(argv=None):
    args = argument_parser().parse_args(argv)
    output = (ROOT / args.output).resolve()
    events_path = (ROOT / args.events).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    events_path.parent.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)
    events_path.unlink(missing_ok=True)

    started_at = utc()
    source_hashes = sources()
    image = resolve_test_image(args.image)
    command = engine_test_command(image["id"])
    runner_error = None
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            capture_output=True,
            timeout=ENGINE_TEST_TIMEOUT_SECONDS,
        )
        stdout = text_from_subprocess(result.stdout)
        stderr = text_from_subprocess(result.stderr)
        exit_code = result.returncode
    except subprocess.TimeoutExpired as error:
        stdout = text_from_subprocess(error.stdout)
        stderr = text_from_subprocess(error.stderr)
        exit_code = 124
        runner_error = f"docker test command timed out after {ENGINE_TEST_TIMEOUT_SECONDS} seconds"
        stderr = (stderr + "\n" + runner_error).strip()
    except OSError as error:
        stdout = ""
        stderr = str(error)
        exit_code = 127
        runner_error = f"docker test command could not start: {error}"
    events_path.write_text(stdout)

    parse_errors = []
    if runner_error is not None:
        parse_errors.append(runner_error)
    parsed = []
    try:
        parsed = [strict_event(line, number) for number, line in enumerate(stdout.splitlines(), 1) if line.strip()]
    except Exception as error:
        parse_errors.append(str(error))

    test_rows = []
    package_rows = []
    if parsed:
        try:
            test_rows, package_rows = terminal_rows(parsed)
        except Exception as error:
            parse_errors.append(str(error))
    failed_tests = {
        (event["Package"], event["Test"])
        for event in parsed
        if event["Action"] == "fail" and isinstance(event.get("Package"), str)
        and isinstance(event.get("Test"), str) and event["Test"]
    }
    failed_packages = {
        event["Package"]
        for event in parsed
        if event["Action"] == "fail" and isinstance(event.get("Package"), str)
        and not event.get("Test")
    }
    parse_error = "; ".join(parse_errors) if parse_errors else None
    race_detected = bool(RACE_MARKER.search(stdout) or RACE_MARKER.search(stderr))
    passed = (
        exit_code == 0 and parse_error is None and bool(parsed)
        and bool(package_rows) and bool(test_rows)
        and not failed_tests and not failed_packages
        and not race_detected
        and all(row["action"] in {"pass", "skip", "bench"} for row in package_rows + test_rows)
    )
    report = {
        "schema_version": 1,
        "status": "passed" if passed else "failed",
        "started_at": started_at,
        "finished_at": utc(),
        "image": image,
        "source_snapshot_sha256": snapshot_digest(source_hashes),
        "command": command,
        "race": True,
        "exit_code": exit_code,
        "event_count": len(parsed),
        "events": parsed,
        "events_sha256": digest(events_path),
        "stderr": stderr,
        "parse_error": parse_error,
        "packages": package_rows,
        "tests": test_rows,
        "summary": {
            "packages": len(package_rows),
            "tests": len(test_rows),
            "failed_packages": len(failed_packages),
            "failed_tests": len(failed_tests),
        },
    }
    atomic_json(output, report)
    print(json.dumps({"status": report["status"], **report["summary"]}, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

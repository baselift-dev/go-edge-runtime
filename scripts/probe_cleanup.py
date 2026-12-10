#!/usr/bin/env python3
"""Fresh-container cleanup acknowledgements and pending-work oracle."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image

import argparse
import json
import math
import subprocess
import time
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
IMAGES = {
    "native": release_image("native"),
    "go": release_image("go"),
}
CASES = (
    ("ack-deadline", "per_worker"),
    ("background", "per_worker"),
    ("reserved", "per_request"),
    ("zero-deadline", "per_worker"),
    ("top-level-await", "per_worker"),
)
EARLY_TERMINATION_LOG = "early termination has been triggered: isolate:"
NATIVE_ZERO_DEADLINE_DIFFERENCE = (
    "native zero-deadline cleanup may briefly reuse the worker before asynchronous retirement"
)
RETIREMENT_DEADLINE_SECONDS = 3.0
POLL_INTERVAL_SECONDS = 0.01


def docker(*args):
    return subprocess.check_output(
        ["docker", *args], text=True, stderr=subprocess.STDOUT
    ).strip()


def request(base, path, timeout=15):
    with urllib.request.urlopen(base + path, timeout=timeout) as response:
        data = response.read().decode()
        return data if path == "/health" else json.loads(data)


def finite_nonnegative(value):
    return (
        type(value) in (int, float)
        and math.isfinite(value)
        and value >= 0
    )


def wait_for_log(name, marker):
    """Give an already-dispatched native retirement a bounded time to log."""
    deadline = time.monotonic() + RETIREMENT_DEADLINE_SECONDS
    logs = docker("logs", name)
    while marker not in logs and time.monotonic() < deadline:
        time.sleep(POLL_INTERVAL_SECONDS)
        logs = docker("logs", name)
    return logs


def observe_zero_deadline_retirement(runtime, name, base, initial_identity):
    """Observe native retirement after its causal log marker, then check reuse."""
    started = time.monotonic()
    if runtime == "native":
        logs = wait_for_log(name, EARLY_TERMINATION_LOG)
        log_observed_ms = (
            (time.monotonic() - started) * 1000
            if EARLY_TERMINATION_LOG in logs
            else None
        )
        final_identity = request(base, "/identity", timeout=1)
        final_identity_observed_ms = (time.monotonic() - started) * 1000
        observations = 2
    else:
        logs = docker("logs", name)
        log_observed_ms = None
        final_identity = initial_identity
        final_identity_observed_ms = 0.0
        observations = 1
    return (
        {
            "finalIdentity": final_identity,
            "observations": observations,
            "terminationLogObservedMs": log_observed_ms,
            "finalIdentityObservedMs": final_identity_observed_ms,
        },
        logs,
    )


def cleanup_contract(runtime, case, response, logs):
    """Recompute cleanup semantics and classify the single native race."""
    if runtime not in IMAGES or case not in {item[0] for item in CASES}:
        return False, None
    if not isinstance(response, dict) or not isinstance(logs, str):
        return False, None
    cleanup = response.get("cleanup")
    if not isinstance(cleanup, dict) or set(cleanup) != {"count", "elapsedMs"}:
        return False, None
    if (
        type(cleanup.get("count")) is not int
        or not finite_nonnegative(cleanup.get("elapsedMs"))
        or cleanup["elapsedMs"] >= 2000
    ):
        return False, None

    if case == "reserved":
        valid = (
            set(response) == {"cleanup", "state"}
            and cleanup["count"] == 0
            and response.get("state") == {"completed": False}
        )
        return valid, None

    identity = response.get("identity")
    if identity not in ({"same": True}, {"same": False}):
        return False, None

    if case == "background":
        after = response.get("afterBackground")
        valid = (
            set(response)
            == {"cleanup", "identity", "state", "afterBackground"}
            and cleanup["count"] == 0
            and identity == {"same": True}
            and response.get("state") == {"completed": True}
            and isinstance(after, dict)
            and set(after) == {"count", "elapsedMs"}
            and after.get("count") == 1
            and finite_nonnegative(after.get("elapsedMs"))
            and after["elapsedMs"] < 2000
        )
        return valid, None

    if case in ("ack-deadline", "top-level-await"):
        valid = (
            set(response) == {"cleanup", "identity"}
            and cleanup["count"] == 1
            and identity == {"same": False}
        )
        return valid, None

    if set(response) != {"cleanup", "identity", "retirement"}:
        return False, None
    retirement = response.get("retirement")
    if not isinstance(retirement, dict) or set(retirement) != {
        "finalIdentity",
        "observations",
        "terminationLogObservedMs",
        "finalIdentityObservedMs",
    }:
        return False, None
    final_identity = retirement.get("finalIdentity")
    observations = retirement.get("observations")
    log_observed_ms = retirement.get("terminationLogObservedMs")
    final_identity_observed_ms = retirement.get("finalIdentityObservedMs")
    well_formed = (
        cleanup["count"] in (0, 1)
        and final_identity == {"same": False}
        and type(observations) is int
        and observations >= 1
        and finite_nonnegative(final_identity_observed_ms)
        and final_identity_observed_ms <= RETIREMENT_DEADLINE_SECONDS * 1000
    )
    if not well_formed:
        return False, None

    if runtime == "go":
        valid = (
            identity == {"same": False}
            and observations == 1
            and log_observed_ms is None
            and final_identity_observed_ms == 0.0
        )
        return valid, None

    native_base = (
        observations == 2
        and finite_nonnegative(log_observed_ms)
        and log_observed_ms <= final_identity_observed_ms
        and EARLY_TERMINATION_LOG in logs
    )
    if not native_base:
        return False, None
    if cleanup["count"] == 1:
        return identity == {"same": False}, None
    if identity == {"same": False}:
        return True, None
    return True, NATIVE_ZERO_DEADLINE_DIFFERENCE


def run_case(runtime, image, case, policy):
    name = f"go-edge-cleanup-{runtime}-{case}"
    row = {
        "case": case,
        "runtime": runtime,
        "policy": policy,
        "image_ref": image,
        "compatibility_difference": None,
        "pass": False,
    }
    try:
        docker(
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
            f"{ROOT}/integration/functions:/app/functions:ro",
            image,
            "start",
            "--main-service",
            "/app/functions/cleanup-main",
            "--policy",
            policy,
            "--max-parallelism",
            "2",
            "--request-wait-timeout",
            "4000",
            "--graceful-exit-timeout",
            "4",
        )
        info = json.loads(docker("inspect", name))[0]
        row["image"] = info["Image"]
        base = (
            "http://127.0.0.1:"
            + info["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostPort"]
        )
        deadline = time.monotonic() + 12
        while True:
            try:
                assert request(base, "/health") == "ready"
                break
            except Exception:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.1)

        create_path = "/create?legacy=1" if case == "top-level-await" else "/create"
        assert request(base, create_path) == {"created": True}
        if case == "background":
            assert request(base, "/background") == {"started": True}
        timeout = (
            10000
            if case == "ack-deadline"
            else 1000
            if case == "top-level-await"
            else 0
        )
        cleanup = request(base, f"/cleanup?timeout={timeout}")
        row["response"] = {"cleanup": cleanup}

        if case == "reserved":
            row["response"]["state"] = request(base, "/state")
        else:
            identity = request(base, "/identity")
            row["response"]["identity"] = identity
            if case == "background":
                time.sleep(3.2)
                row["response"]["state"] = request(base, "/state")
                row["response"]["afterBackground"] = request(
                    base, "/cleanup?timeout=1000"
                )
            elif case == "zero-deadline":
                retirement, logs = observe_zero_deadline_retirement(
                    runtime, name, base, identity
                )
                row["response"]["retirement"] = retirement
                row["logs"] = logs

        if "logs" not in row:
            row["logs"] = docker("logs", name)
        row["pass"], row["compatibility_difference"] = cleanup_contract(
            runtime, case, row["response"], row["logs"]
        )
    except Exception as error:
        row["error"] = str(error)
        try:
            row["logs"] = docker("logs", name)
        except Exception:
            pass
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    return row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime", choices=IMAGES)
    parser.add_argument("--output", default="reports/cleanup-functional.json")
    parser.add_argument("--diagnostic", action="store_true")
    args = parser.parse_args()
    rows = []
    for case, policy in CASES:
        for runtime, image in IMAGES.items():
            if args.runtime and args.runtime != runtime:
                continue
            row = run_case(runtime, image, case, policy)
            rows.append(row)
            (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
            print(
                ("PASS" if row["pass"] else "FAIL"),
                runtime,
                case,
                json.dumps(row.get("response", row.get("error"))),
                flush=True,
            )
    raise SystemExit(0 if args.diagnostic or all(row["pass"] for row in rows) else 1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Fail-closed tmp quota matrix with a fixed concurrent-copy sample."""

from __future__ import annotations

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image

import argparse
import copy
import hashlib
import json
import os
import re
import secrets
import socket
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "integration/functions/tmp-quota"
NATIVE = release_image("native")
SCHEMA_VERSION = 2

PROBE_LABEL = "go-edge-runtime.probe"
RUN_LABEL = "go-edge-runtime.run-id"
PROBE_LABEL_VALUE = "tmp-quota"
IMAGE_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}$")
RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")

ORDINARY_MODES = (
    "stream", "stream-prototype", "handle", "copy", "copy-sync", "cp",
    "cp-sync", "copy-failed", "cp-directory",
)
EQUIVALENT_MODES = frozenset(("handle", "copy-failed"))
RUNTIMES = ("native", "go")
COPY_TRIALS_PER_RUNTIME = 30
COPY_TOTAL_TRIALS = 60

CPU_COUNT = 2
NANO_CPUS = 2_000_000_000
MEMORY_BYTES = 1_073_741_824
PIDS_LIMIT = 256
MATRIX_DEADLINE_SECONDS = 900
READINESS_DEADLINE_SECONDS = 15
REQUEST_DEADLINE_SECONDS = 20
CLEANUP_DEADLINE_SECONDS = 10
COMMAND_DEADLINE_SECONDS = 30

POLICY = {
    "name": "tmp-quota-production-matrix-v2",
    "ordinary": {
        "modes": list(ORDINARY_MODES),
        "trials_per_runtime_mode": 1,
        "scheduled_trials": 18,
    },
    "copy_concurrent": {
        "mode": "copy-concurrent",
        "trials_per_runtime": COPY_TRIALS_PER_RUNTIME,
        "scheduled_trials": COPY_TOTAL_TRIALS,
        "order": "odd-attempt-native-first-even-attempt-go-first",
        "sampling": "fixed-before-execution",
        "request_retries": 0,
        "accepted_timeouts": 0,
        "required_exact_successes": COPY_TOTAL_TRIALS,
    },
    "limits": {
        "matrix_deadline_seconds": MATRIX_DEADLINE_SECONDS,
        "readiness_deadline_seconds": READINESS_DEADLINE_SECONDS,
        "request_deadline_seconds": REQUEST_DEADLINE_SECONDS,
        "cleanup_deadline_seconds": CLEANUP_DEADLINE_SECONDS,
        "cpus": CPU_COUNT,
        "memory_bytes": MEMORY_BYTES,
        "pids_limit": PIDS_LIMIT,
    },
    "cleanup": {
        "required_before_next_trial": True,
        "rm_required_returncode": 0,
        "inspect_absence_required": True,
        "run_label_absence_required": True,
        "daemon_probe_required": True,
        "global_run_label_absence_required": True,
    },
}


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def duration(start: float, finish: float) -> float:
    return float(round(max(0.0, finish - start), 6))


def strict_equal(actual: Any, expected: Any) -> bool:
    """JSON equality without Python's True == 1 coercion."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return set(actual) == set(expected) and all(
            strict_equal(actual[key], expected[key]) for key in expected
        )
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            strict_equal(left, right) for left, right in zip(actual, expected)
        )
    return actual == expected


def expected_result(runtime: str, mode: str) -> dict[str, Any]:
    if runtime not in RUNTIMES:
        raise ValueError("unknown runtime")
    if mode in ("stream", "stream-prototype", "handle"):
        return {
            "limited": runtime == "go" or mode == "handle",
            "size": 8,
            "recovered": 16,
        }
    if mode == "copy-failed":
        return {"failed": True, "recovered": True, "total": 16}
    if mode not in {"copy", "copy-sync", "cp", "cp-sync", "copy-concurrent", "cp-directory"}:
        raise ValueError("unknown mode")
    unit = 4096 if mode == "cp-directory" else 8
    return {
        "copies": 1 if runtime == "go" else 2,
        "total": (2 if runtime == "go" else 3) * unit,
        "extra": runtime == "native",
    }


def ordinary_schedule() -> list[dict[str, Any]]:
    return [{"runtime": runtime, "mode": mode} for mode in ORDINARY_MODES for runtime in RUNTIMES]


def copy_schedule() -> list[dict[str, Any]]:
    result = []
    execution_order = 0
    for attempt in range(1, COPY_TRIALS_PER_RUNTIME + 1):
        runtimes = ("native", "go") if attempt % 2 else ("go", "native")
        for runtime in runtimes:
            execution_order += 1
            result.append({
                "execution_order": execution_order,
                "attempt": attempt,
                "runtime": runtime,
                "mode": "copy-concurrent",
            })
    return result


def global_labels(run_id: str) -> dict[str, str]:
    return {PROBE_LABEL: PROBE_LABEL_VALUE, RUN_LABEL: run_id}


def trial_labels(run_id: str, item: dict[str, Any]) -> dict[str, str]:
    return {
        **global_labels(run_id),
        "go-edge-runtime.runtime": item["runtime"],
        "go-edge-runtime.attempt": str(item["attempt"]),
        "go-edge-runtime.execution-order": str(item["execution_order"]),
    }


def timeout_error(error: BaseException) -> bool:
    return isinstance(error, (TimeoutError, socket.timeout)) or (
        isinstance(error, urllib.error.URLError)
        and isinstance(error.reason, (TimeoutError, socket.timeout))
    )


def classified_error(error: BaseException) -> str:
    return "TimeoutError" if timeout_error(error) else type(error).__name__


def http_get(url: str, timeout: float) -> tuple[int, str]:
    try:
        response = urllib.request.urlopen(url, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, response.read().decode("utf-8")


@dataclass(frozen=True)
class CommandResult:
    outcome: str
    rc: int | None
    stdout: bytes
    stderr: bytes
    elapsed_seconds: float
    error_type: str | None


class DockerBackend:
    """Small injectable Docker boundary used by the production probe and tests."""

    def __init__(self, monotonic: Callable[[], float] = time.monotonic):
        self.monotonic = monotonic

    def command(self, arguments: list[str], timeout: float) -> CommandResult:
        started = self.monotonic()
        try:
            completed = subprocess.run(
                ["docker", *arguments], capture_output=True, check=False, timeout=timeout
            )
            return CommandResult(
                "completed", completed.returncode, completed.stdout, completed.stderr,
                duration(started, self.monotonic()), None,
            )
        except subprocess.TimeoutExpired as error:
            return CommandResult(
                "timeout", None,
                error.stdout if isinstance(error.stdout, bytes) else b"",
                error.stderr if isinstance(error.stderr, bytes) else b"",
                duration(started, self.monotonic()), "CommandTimeout",
            )
        except OSError as error:
            return CommandResult(
                "os_error", None, b"", b"", duration(started, self.monotonic()),
                type(error).__name__,
            )

    def resolve_image(self, reference: str) -> CommandResult:
        return self.command(["image", "inspect", reference, "--format", "{{.Id}}"], COMMAND_DEADLINE_SECONDS)

    def launch(self, name: str, labels: dict[str, str], fixture: Path, image: str) -> CommandResult:
        label_args = [part for item in sorted(labels.items()) for part in ("--label", f"{item[0]}={item[1]}")]
        return self.command([
            "run", "-d", "--name", name, *label_args,
            "--cpus", str(CPU_COUNT), "--memory", "1g", "--pids-limit", str(PIDS_LIMIT),
            "-p", "127.0.0.1::9000", "-v", f"{fixture}:/app/probe:ro", image,
            "start", "--main-service", "/app/probe/main",
        ], COMMAND_DEADLINE_SECONDS)

    def inspect(self, target: str) -> CommandResult:
        return self.command(["inspect", target], COMMAND_DEADLINE_SECONDS)

    def logs(self, target: str) -> CommandResult:
        return self.command(["logs", target], COMMAND_DEADLINE_SECONDS)

    def remove(self, target: str) -> CommandResult:
        return self.command(["rm", "-f", target], CLEANUP_DEADLINE_SECONDS)

    def inspect_absence(self, target: str) -> CommandResult:
        return self.command(["inspect", target], CLEANUP_DEADLINE_SECONDS)

    def label_absence(self, labels: dict[str, str]) -> CommandResult:
        filters = [part for item in sorted(labels.items()) for part in ("--filter", f"label={item[0]}={item[1]}")]
        return self.command(["ps", "-aq", "--no-trunc", *filters], CLEANUP_DEADLINE_SECONDS)

    def daemon_probe(self) -> CommandResult:
        return self.command(["version", "--format", "{{.Server.Version}}"], CLEANUP_DEADLINE_SECONDS)


def command_ok(result: CommandResult) -> bool:
    return result.outcome == "completed" and type(result.rc) is int and result.rc == 0


def stdout_text(result: CommandResult) -> str:
    return result.stdout.decode("utf-8", errors="strict").strip()


def command_evidence(result: CommandResult) -> dict[str, Any]:
    return {
        "command_outcome": result.outcome,
        "deadline_seconds": CLEANUP_DEADLINE_SECONDS,
        "elapsed_seconds": result.elapsed_seconds,
        "rc": result.rc,
        "error_type": result.error_type,
    }


def parse_inspect(result: CommandResult) -> dict[str, Any] | None:
    if not command_ok(result):
        return None
    try:
        value = json.loads(result.stdout.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value[0] if type(value) is list and len(value) == 1 and type(value[0]) is dict else None


def phase(phase_name: str, deadline: int, outcome: str = "not_run") -> dict[str, Any]:
    return {
        "phase": phase_name,
        "outcome": outcome,
        "deadline_seconds": deadline,
        "elapsed_seconds": 0.0,
        "status": None,
        "result": None,
        "error_type": None,
    }


def cleanup_blank(outcome: str = "not_run") -> dict[str, Any]:
    value = {
        "outcome": outcome, "command_outcome": None,
        "deadline_seconds": CLEANUP_DEADLINE_SECONDS,
        "elapsed_seconds": 0.0, "rc": None, "error_type": None,
    }
    return {
        "rm": dict(value), "inspect_absence": dict(value),
        "label_absence": {**value, "container_ids": None},
        "daemon": {**value, "server_version": None}, "pass": False,
    }


def inspect_evidence(
    value: dict[str, Any] | None, *, container_id: str | None, name: str,
    image: str, labels: dict[str, str], fixture: Path,
) -> dict[str, Any]:
    empty = {
        "image": None, "config_image": None, "name": None,
        "resources": {"nano_cpus": None, "memory_bytes": None, "pids_limit": None},
        "labels": None, "probe_labels": None, "fixture_mount": None,
        "restart_count": None,
        "pass": False, "mismatches": ["inspect"],
    }
    if value is None:
        return empty
    config = value.get("Config") if type(value.get("Config")) is dict else {}
    host = value.get("HostConfig") if type(value.get("HostConfig")) is dict else {}
    actual_labels = config.get("Labels") if type(config.get("Labels")) is dict else {}
    probe_labels = {
        key: item for key, item in actual_labels.items()
        if type(key) is str and key.startswith("go-edge-runtime.")
    }
    resources = {
        "nano_cpus": host.get("NanoCpus"), "memory_bytes": host.get("Memory"),
        "pids_limit": host.get("PidsLimit"),
    }
    mounts = value.get("Mounts") if type(value.get("Mounts")) is list else []
    selected = [item for item in mounts if type(item) is dict and item.get("Destination") == "/app/probe"]
    mount = None if len(selected) != 1 else {
        "type": selected[0].get("Type"), "source": selected[0].get("Source"),
        "destination": selected[0].get("Destination"), "rw": selected[0].get("RW"),
    }
    checks = {
        "container_id": type(value.get("Id")) is str and value.get("Id") == container_id,
        "image": type(value.get("Image")) is str and value.get("Image") == image,
        "config_image": type(config.get("Image")) is str and config.get("Image") == image,
        "name": type(value.get("Name")) is str and value.get("Name") == "/" + name,
        "nano_cpus": type(resources["nano_cpus"]) is int and resources["nano_cpus"] == NANO_CPUS,
        "memory_bytes": type(resources["memory_bytes"]) is int and resources["memory_bytes"] == MEMORY_BYTES,
        "pids_limit": type(resources["pids_limit"]) is int and resources["pids_limit"] == PIDS_LIMIT,
        "labels": strict_equal(probe_labels, labels),
        "restart_count": type(value.get("RestartCount")) is int and value.get("RestartCount") == 0,
        "fixture_mount": mount == {
            "type": "bind", "source": str(fixture.resolve()),
            "destination": "/app/probe", "rw": False,
        },
    }
    return {
        "image": value.get("Image"), "config_image": config.get("Image"),
        "name": value.get("Name"), "resources": resources, "labels": actual_labels,
        "probe_labels": probe_labels, "fixture_mount": mount,
        "restart_count": value.get("RestartCount"),
        "pass": all(checks.values()),
        "mismatches": [key for key, passed in checks.items() if not passed],
    }


def endpoint(value: dict[str, Any] | None) -> str | None:
    try:
        bindings = value["NetworkSettings"]["Ports"]["9000/tcp"]
        port = bindings[0]["HostPort"]
    except (KeyError, IndexError, TypeError):
        return None
    return f"http://127.0.0.1:{port}" if type(port) is str and port.isdigit() and 1 <= int(port) <= 65535 else None


def post_state(result: CommandResult) -> dict[str, Any]:
    value = parse_inspect(result)
    state = value.get("State") if value is not None and type(value.get("State")) is dict else {}
    observed = {
        "status": state.get("Status"), "running": state.get("Running"),
        "exit_code": state.get("ExitCode"), "oom_killed": state.get("OOMKilled"),
        "error": state.get("Error"),
        "restart_count": value.get("RestartCount") if value is not None else None,
    }
    passed = (
        observed["status"] == "running" and observed["running"] is True
        and type(observed["exit_code"]) is int and observed["exit_code"] == 0
        and observed["oom_killed"] is False and observed["error"] == ""
        and type(observed["restart_count"]) is int and observed["restart_count"] == 0
    )
    return {
        "outcome": "inspected" if value is not None else "inspect_error",
        "observed": observed, "pass": passed,
        "error_type": None if value is not None else (result.error_type or "InvalidInspectResponse"),
    }


class MatrixRunner:
    def __init__(
        self, *, docker: DockerBackend,
        requester: Callable[[str, float], tuple[int, str]] = http_get,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        fixture: Path = FIXTURE,
        progress: Callable[[dict[str, Any]], None] | None = None,
    ):
        self.docker = docker
        self.requester = requester
        self.monotonic = monotonic
        self.sleep = sleep
        self.fixture = fixture.resolve()
        self.progress = progress
        self.seen_ids: set[str] = set()

    def resolve_images(self, references: dict[str, str]) -> dict[str, str]:
        images = {}
        for runtime in RUNTIMES:
            result = self.docker.resolve_image(references[runtime])
            if not command_ok(result):
                raise RuntimeError(f"cannot resolve {runtime} image")
            try:
                image = stdout_text(result)
            except UnicodeDecodeError as error:
                raise RuntimeError(f"cannot decode {runtime} image ID") from error
            if not IMAGE_RE.fullmatch(image):
                raise RuntimeError(f"{runtime} image is not a full image ID")
            images[runtime] = image
        if images["native"] == images["go"]:
            raise RuntimeError("native and Go images must differ")
        return images

    def wait_ready(self, base: str) -> dict[str, Any]:
        started = self.monotonic()
        deadline = started + READINESS_DEADLINE_SECONDS
        attempts, status, result, last_error = 0, None, None, None
        while True:
            attempts += 1
            try:
                status, result = self.requester(base + "/health", 1)
                if type(status) is not int or type(result) is not str:
                    last_error = "InvalidHTTPResponse"
                elif (status, result) == (200, "ready"):
                    observed_elapsed = duration(started, self.monotonic())
                    if observed_elapsed > READINESS_DEADLINE_SECONDS:
                        return {
                            **phase("readiness", READINESS_DEADLINE_SECONDS, "timeout"),
                            "elapsed_seconds": observed_elapsed, "status": status,
                            "result": result, "error_type": "ReadinessDeadlineExceeded",
                            "attempts": attempts,
                        }
                    return {
                        **phase("readiness", READINESS_DEADLINE_SECONDS, "ready"),
                        "elapsed_seconds": observed_elapsed,
                        "status": status, "result": result, "attempts": attempts,
                    }
                else:
                    last_error = "ReadinessContractMismatch"
            except Exception as error:
                last_error = classified_error(error)
            if self.monotonic() >= deadline:
                return {
                    **phase("readiness", READINESS_DEADLINE_SECONDS, "timeout"),
                    "elapsed_seconds": duration(started, self.monotonic()),
                    "status": status if type(status) is int else None,
                    "result": result if type(result) is str else None,
                    "error_type": last_error or "ReadinessTimeout", "attempts": attempts,
                }
            self.sleep(0.1)

    def make_request(self, base: str, mode: str, expected: dict[str, Any]) -> dict[str, Any]:
        started = self.monotonic()
        record = phase("request", REQUEST_DEADLINE_SECONDS)
        try:
            status, body = self.requester(base + "/" + mode, REQUEST_DEADLINE_SECONDS)
        except Exception as error:
            record.update({
                "outcome": "timeout" if timeout_error(error) else "transport_error",
                "elapsed_seconds": duration(started, self.monotonic()),
                "error_type": classified_error(error),
            })
            return record
        record["elapsed_seconds"] = duration(started, self.monotonic())
        if record["elapsed_seconds"] > REQUEST_DEADLINE_SECONDS:
            record.update({"outcome": "timeout", "error_type": "RequestDeadlineExceeded"})
            return record
        if type(status) is not int or type(body) is not str:
            record.update({"outcome": "invalid_response", "error_type": "InvalidHTTPResponse"})
            return record
        record["status"] = status
        if status != 200:
            record.update({"outcome": "http_error", "error_type": "HTTPStatusError"})
            return record
        try:
            observed = json.loads(body)
        except (json.JSONDecodeError, UnicodeError):
            record.update({"outcome": "invalid_json", "error_type": "InvalidJSON"})
            return record
        record["result"] = observed
        if not strict_equal(observed, expected):
            record.update({"outcome": "contract_mismatch", "error_type": "ContractMismatch"})
            return record
        record.update({"outcome": "exact_success", "error_type": None})
        return record

    def cleanup(self, target: str, labels: dict[str, str]) -> dict[str, Any]:
        remove_result = self.docker.remove(target)
        inspect_result = self.docker.inspect_absence(target)
        labels_result = self.docker.label_absence(labels)
        daemon_result = self.docker.daemon_probe()
        remove = {
            **command_evidence(remove_result),
            "outcome": "removed" if command_ok(remove_result) else remove_result.outcome,
        }
        absence = command_evidence(inspect_result)
        absence["outcome"] = (
            "absent" if inspect_result.outcome == "completed"
            and type(inspect_result.rc) is int and inspect_result.rc != 0
            else "present_or_unverified"
        )
        try:
            ids = stdout_text(labels_result) if command_ok(labels_result) else None
        except UnicodeDecodeError:
            ids = None
        label_absence = {
            **command_evidence(labels_result),
            "outcome": "absent" if ids == "" else "present_or_unverified",
            "container_ids": [] if ids == "" else (ids.splitlines() if ids is not None else None),
        }
        try:
            version = stdout_text(daemon_result) if command_ok(daemon_result) else None
        except UnicodeDecodeError:
            version = None
        daemon = {
            **command_evidence(daemon_result),
            "outcome": "reachable" if version else "unreachable",
            "server_version": version,
        }
        return {
            "rm": remove, "inspect_absence": absence,
            "label_absence": label_absence, "daemon": daemon,
            "pass": command_ok(remove_result)
            and type(remove_result.elapsed_seconds) is float
            and remove_result.elapsed_seconds <= CLEANUP_DEADLINE_SECONDS
            and absence["outcome"] == "absent"
            and type(inspect_result.elapsed_seconds) is float
            and inspect_result.elapsed_seconds <= CLEANUP_DEADLINE_SECONDS
            and label_absence["outcome"] == "absent"
            and type(labels_result.elapsed_seconds) is float
            and labels_result.elapsed_seconds <= CLEANUP_DEADLINE_SECONDS
            and daemon["outcome"] == "reachable"
            and type(daemon_result.elapsed_seconds) is float
            and daemon_result.elapsed_seconds <= CLEANUP_DEADLINE_SECONDS,
        }

    def global_absence(self, labels: dict[str, str]) -> dict[str, Any]:
        labels_result = self.docker.label_absence(labels)
        daemon_result = self.docker.daemon_probe()
        try:
            ids = stdout_text(labels_result) if command_ok(labels_result) else None
        except UnicodeDecodeError:
            ids = None
        try:
            version = stdout_text(daemon_result) if command_ok(daemon_result) else None
        except UnicodeDecodeError:
            version = None
        return {
            "label_absence": {
                **command_evidence(labels_result),
                "outcome": "absent" if ids == "" else "present_or_unverified",
                "container_ids": [] if ids == "" else (ids.splitlines() if ids is not None else None),
            },
            "daemon": {
                **command_evidence(daemon_result),
                "outcome": "reachable" if version else "unreachable", "server_version": version,
            },
            "pass": ids == "" and bool(version)
            and type(labels_result.elapsed_seconds) is float
            and labels_result.elapsed_seconds <= CLEANUP_DEADLINE_SECONDS
            and type(daemon_result.elapsed_seconds) is float
            and daemon_result.elapsed_seconds <= CLEANUP_DEADLINE_SECONDS,
        }

    def blank_trial(
        self, item: dict[str, Any], image: str, name: str,
        labels: dict[str, str], outcome: str,
    ) -> dict[str, Any]:
        return {
            **item, "image": image, "pass": False, "container_name": name,
            "container_id": None, "labels": labels,
            "actual": inspect_evidence(
                None, container_id=None, name=name, image=image,
                labels=labels, fixture=self.fixture,
            ),
            "readiness": {**phase("readiness", READINESS_DEADLINE_SECONDS, outcome), "attempts": 0},
            "request": phase("request", REQUEST_DEADLINE_SECONDS, outcome),
            "post_state": {"outcome": outcome, "observed": None, "pass": False, "error_type": None},
            "logs_sha256": None,
            "logs": {"outcome": outcome, "bytes": None, "content": None, "error_type": None},
            "cleanup": cleanup_blank(outcome),
        }

    def run_copy_trial(
        self, item: dict[str, Any], images: dict[str, str], run_id: str,
    ) -> dict[str, Any]:
        runtime, mode = item["runtime"], item["mode"]
        image = images[runtime]
        name = f"go-edge-tmpq-{run_id}-copy-{item['execution_order']:03d}"
        labels = trial_labels(run_id, item)
        row = self.blank_trial(item, image, name, labels, "not_run")
        launch = self.docker.launch(name, labels, self.fixture, image)
        container_id = None
        if command_ok(launch):
            try:
                candidate = stdout_text(launch)
            except UnicodeDecodeError:
                candidate = ""
            if CONTAINER_ID_RE.fullmatch(candidate) and candidate not in self.seen_ids:
                container_id = candidate
                self.seen_ids.add(candidate)
        row["container_id"] = container_id
        target = container_id or name
        inspected = parse_inspect(self.docker.inspect(target))
        row["actual"] = inspect_evidence(
            inspected, container_id=container_id, name=name, image=image,
            labels=labels, fixture=self.fixture,
        )
        base = endpoint(inspected)
        if container_id is not None and row["actual"]["pass"] and base is not None:
            row["readiness"] = self.wait_ready(base)
            if row["readiness"]["outcome"] == "ready":
                row["request"] = self.make_request(base, mode, expected_result(runtime, mode))
            else:
                row["request"] = phase("request", REQUEST_DEADLINE_SECONDS, "not_run_readiness_failed")
        else:
            row["readiness"] = {**phase("readiness", READINESS_DEADLINE_SECONDS, "not_run_attestation_failed"), "attempts": 0}
            row["request"] = phase("request", REQUEST_DEADLINE_SECONDS, "not_run_attestation_failed")
        row["post_state"] = post_state(self.docker.inspect(target))
        logs = self.docker.logs(target)
        if command_ok(logs):
            try:
                log_content = logs.stdout.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                log_content = None
            if log_content is not None:
                row["logs_sha256"] = hashlib.sha256(logs.stdout).hexdigest()
                row["logs"] = {
                    "outcome": "captured", "bytes": len(logs.stdout),
                    "content": log_content, "error_type": None,
                }
            else:
                row["logs"] = {
                    "outcome": "invalid_utf8", "bytes": len(logs.stdout),
                    "content": None, "error_type": "UnicodeDecodeError",
                }
        else:
            row["logs"] = {
                "outcome": logs.outcome, "bytes": None, "content": None,
                "error_type": logs.error_type or "DockerLogsError",
            }
        row["cleanup"] = self.cleanup(target, labels)
        row["pass"] = (
            row["actual"]["pass"] and row["readiness"]["outcome"] == "ready"
            and row["request"]["outcome"] == "exact_success" and row["post_state"]["pass"]
            and row["logs"]["outcome"] == "captured"
            and type(row["logs"]["content"]) is str
            and len(row["logs"]["content"].encode("utf-8")) == row["logs"]["bytes"]
            and hashlib.sha256(row["logs"]["content"].encode("utf-8")).hexdigest() == row["logs_sha256"]
            and type(row["logs_sha256"]) is str
            and bool(re.fullmatch(r"[0-9a-f]{64}", row["logs_sha256"]))
            and row["cleanup"]["pass"]
        )
        return row

    def run_ordinary(
        self, item: dict[str, str], images: dict[str, str], run_id: str, sequence: int,
    ) -> dict[str, Any]:
        runtime, mode = item["runtime"], item["mode"]
        image = images[runtime]
        name = f"go-edge-tmpq-{run_id}-ordinary-{sequence:03d}"
        labels = global_labels(run_id)
        result, logs_text, passed = None, "", False
        launch = self.docker.launch(name, labels, self.fixture, image)
        target = name
        if command_ok(launch):
            try:
                candidate = stdout_text(launch)
            except UnicodeDecodeError:
                candidate = ""
            if CONTAINER_ID_RE.fullmatch(candidate) and candidate not in self.seen_ids:
                target = candidate
                self.seen_ids.add(candidate)
                inspected = parse_inspect(self.docker.inspect(target))
                actual = inspect_evidence(
                    inspected, container_id=candidate, name=name, image=image,
                    labels=labels, fixture=self.fixture,
                )
                base = endpoint(inspected)
                if actual["pass"] and base is not None:
                    ready = self.wait_ready(base)
                    if ready["outcome"] == "ready":
                        request = self.make_request(base, mode, expected_result(runtime, mode))
                        result = request["result"]
                        passed = request["outcome"] == "exact_success"
        logs = self.docker.logs(target)
        if command_ok(logs):
            logs_text = logs.stdout.decode("utf-8", errors="replace")
        cleanup = self.cleanup(target, labels)
        passed = passed and cleanup["pass"]
        return {"runtime": runtime, "mode": mode, "image": image, "pass": passed, "result": result, "logs": logs_text}, cleanup["pass"]

    def execute(self, *, images: dict[str, str], run_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        if not RUN_ID_RE.fullmatch(run_id):
            raise ValueError("invalid run_id")
        if set(images) != set(RUNTIMES) or images["native"] == images["go"] or any(
            type(value) is not str or not IMAGE_RE.fullmatch(value) for value in images.values()
        ):
            raise ValueError("images must be distinct full IDs")
        labels = global_labels(run_id)
        started, stop_reason = self.monotonic(), None
        deadline = started + MATRIX_DEADLINE_SECONDS
        initial_cleanup = self.global_absence(labels)
        if not initial_cleanup["pass"]:
            stop_reason = "initial_residual"
        ordinary_rows = []
        ordinary_cleanup = True
        for sequence, item in enumerate(ordinary_schedule(), 1):
            if stop_reason is None and self.monotonic() >= deadline:
                stop_reason = "matrix_deadline"
            if stop_reason is None:
                row, cleaned = self.run_ordinary(item, images, run_id, sequence)
                ordinary_cleanup = ordinary_cleanup and cleaned
                if not cleaned:
                    stop_reason = "prior_cleanup_failed"
            else:
                row = {
                    "runtime": item["runtime"], "mode": item["mode"],
                    "image": images[item["runtime"]], "pass": False,
                    "result": None, "logs": "",
                }
            ordinary_rows.append(row)
        trials = []
        for item in copy_schedule():
            if stop_reason is None and self.monotonic() >= deadline:
                stop_reason = "matrix_deadline"
            if stop_reason is None:
                row = self.run_copy_trial(item, images, run_id)
                if not row["cleanup"]["pass"]:
                    stop_reason = "prior_cleanup_failed"
            else:
                name = f"go-edge-tmpq-{run_id}-copy-{item['execution_order']:03d}"
                row = self.blank_trial(
                    item, images[item["runtime"]], name,
                    trial_labels(run_id, item), "not_run_" + stop_reason,
                )
            trials.append(row)
            if self.progress is not None:
                self.progress(row)
        global_cleanup = self.global_absence(labels)
        finished = self.monotonic()
        outcomes = (
            "exact_success", "timeout", "http_error", "transport_error",
            "invalid_response", "invalid_json", "contract_mismatch", "not_run",
        )
        classification = {key: 0 for key in outcomes}
        for row in trials:
            outcome = row["request"]["outcome"]
            classification[outcome if outcome in classification else "not_run"] += 1
        exact_native = sum(
            row["runtime"] == "native" and row["request"]["outcome"] == "exact_success"
            for row in trials
        )
        exact_go = sum(
            row["runtime"] == "go" and row["request"]["outcome"] == "exact_success"
            for row in trials
        )
        total_elapsed = duration(started, finished)
        copy_pass = (
            len(trials) == COPY_TOTAL_TRIALS and all(row["pass"] for row in trials)
            and exact_native == COPY_TRIALS_PER_RUNTIME and exact_go == COPY_TRIALS_PER_RUNTIME
            and classification["timeout"] == 0 and classification["not_run"] == 0
            and global_cleanup["pass"]
            and type(total_elapsed) is float and total_elapsed <= MATRIX_DEADLINE_SECONDS
            and finished <= deadline
        )
        report = {
            "schema_version": SCHEMA_VERSION,
            "policy": copy.deepcopy(POLICY),
            "equivalent": [row for row in ordinary_rows if row["mode"] in EQUIVALENT_MODES],
            "differences": [row for row in ordinary_rows if row["mode"] not in EQUIVALENT_MODES],
            "copy_concurrent": {
                "pass": copy_pass, "classification": classification,
                "summary": {
                    "scheduled_trials": COPY_TOTAL_TRIALS,
                    "executed_trials": sum(row["container_id"] is not None for row in trials),
                    "native_trials": sum(row["runtime"] == "native" for row in trials),
                    "go_trials": sum(row["runtime"] == "go" for row in trials),
                    "native_exact_successes": exact_native, "go_exact_successes": exact_go,
                    "request_retries": 0, "accepted_timeouts": 0,
                },
                "trials": trials, "global_cleanup": global_cleanup,
                "total_elapsed_seconds": total_elapsed,
            },
        }
        overall_pass = (
            initial_cleanup["pass"] and ordinary_cleanup
            and len(report["equivalent"]) == 4 and len(report["differences"]) == 14
            and all(row["pass"] for row in ordinary_rows) and copy_pass
            and global_cleanup["pass"] and total_elapsed <= MATRIX_DEADLINE_SECONDS
            and finished <= deadline
        )
        environment_state = {
            "pass": overall_pass,
            "matrix": {
                "scheduled_trials": 78,
                "executed_trials": sum(row["pass"] or row["result"] is not None for row in ordinary_rows)
                + sum(row["container_id"] is not None for row in trials),
                "deadline_seconds": MATRIX_DEADLINE_SECONDS,
                "elapsed_seconds": total_elapsed,
                "deadline_exceeded": finished > deadline,
                "stop_reason": stop_reason,
            },
            "initial_cleanup": initial_cleanup, "global_cleanup": global_cleanup,
        }
        return report, environment_state


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".tmp-{os.getpid()}")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def default_run_id() -> str:
    return time.strftime("%Y%m%dt%H%M%Sz", time.gmtime()) + "-" + secrets.token_hex(6)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--go-image", default=release_image("go"))
    parser.add_argument("--output", default="reports/tmp-quota-functional.json")
    parser.add_argument("--environment-output", default="reports/tmp-quota-environment.json")
    parser.add_argument("--run-id")
    arguments = parser.parse_args(argv)
    run_id = arguments.run_id or default_run_id()
    if not RUN_ID_RE.fullmatch(run_id):
        parser.error("--run-id must be 1-40 lowercase name-safe characters")
    runner = MatrixRunner(docker=DockerBackend())
    references = {"native": NATIVE, "go": arguments.go_image}
    images = runner.resolve_images(references)
    sources = [Path(__file__), *sorted(FIXTURE.rglob("*.ts"))]
    environment = {
        "schema_version": SCHEMA_VERSION, "run_id": run_id, "started_at": utc_now(),
        "finished_at": None,
        "purpose": "Fixed fail-closed native/Go tmp-quota compatibility and defect/fix observations; no performance measurement.",
        "policy": copy.deepcopy(POLICY),
        "source_sha256": {
            str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sources
        },
        "images": images, "image_refs": references,
        "cpus": CPU_COUNT, "memory": "1g", "memory_bytes": MEMORY_BYTES,
        "pids_limit": PIDS_LIMIT, "matrix_deadline_seconds": MATRIX_DEADLINE_SECONDS,
        "pass": False, "matrix": None, "initial_cleanup": None, "global_cleanup": None,
    }
    environment_path, output_path = ROOT / arguments.environment_output, ROOT / arguments.output
    write_json(environment_path, environment)

    def progress(row: dict[str, Any]) -> None:
        print(
            "PASS" if row["pass"] else "FAIL", row["execution_order"],
            row["runtime"], row["attempt"], row["request"]["outcome"], flush=True,
        )

    runner.progress = progress
    state = None
    try:
        report, state = runner.execute(images=images, run_id=run_id)
        write_json(output_path, report)
    finally:
        environment["finished_at"] = utc_now()
        if state is not None:
            environment.update(state)
        write_json(environment_path, environment)
    return 0 if state is not None and state["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

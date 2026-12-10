#!/usr/bin/env python3
"""Compare the user-module initialization boundary with auditable Docker evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import time
from dataclasses import dataclass
from typing import Any

try:
    from scripts.release_images import image as release_image
    from scripts.runtime_init_contract import MODES, evaluate, expected
    from scripts.probe_resources import get
except ModuleNotFoundError:
    from release_images import image as release_image
    from runtime_init_contract import MODES, evaluate, expected
    from probe_resources import get


SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[1]
FIXTURE = ROOT / "integration/functions/runtime-init"
CONTRACT = ROOT / "scripts/runtime_init_contract.py"

SCHEMA_VERSION = 4
PURPOSE = (
    "Static dependency TLA, microtask, immediate IO, crypto, data fetch, "
    "network and timer initialization boundaries. No performance measurement."
)
PROBE_LABEL_KEY = "go-edge-runtime.probe"
PROBE_LABEL_VALUE = "runtime-init-paired-v2"
RUN_LABEL_KEY = "go-edge-runtime.run"
RUNTIME_LABEL_KEY = "go-edge-runtime.runtime"
GLOBAL_LABELS = {PROBE_LABEL_KEY: PROBE_LABEL_VALUE}
CPUS = 2
NANO_CPUS = 2_000_000_000
MEMORY = "1g"
MEMORY_BYTES = 1_073_741_824
PIDS_LIMIT = 256
READINESS_DEADLINE_SECONDS = 15
REQUEST_TIMEOUT_SECONDS = 30
COMMAND_TIMEOUT_SECONDS = 30
# One initial observation plus twenty 100 ms rechecks covers a two-second race.
INVENTORY_MAX_OBSERVATIONS = 21
INVENTORY_RECHECK_DELAY_SECONDS = 0.1
INVENTORY_MIN_SPAN_NS = 1_800_000_000
MAIN_COMMAND = ["start", "--main-service", "/app/functions/runtime-init/main"]
LOOPBACK_ENVIRONMENT = {"EDGE_RUNTIME_LOOPBACK_POLICY": "required"}
IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
CONTAINER_ID = re.compile(r"^[0-9a-f]{64}$")
RUN_ID = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{12}$")
UNEXPECTED_LOG = re.compile(
    r"\bpanic(?:ked)?\b|panicked\s+at|\bfatal(?:\s+error)?\b|"
    r"\boom\b|\boom[- ]?kill(?:ed)?\b|out\s+of\s+memory|"
    r"segmentation\s+fault|"
    r"\bsegfault\b|uncaught|\bruntime\s+failed\b|"
    r"worker\s+boot(?:strap)?\s+(?:error|failed|failure)|"
    r"failed\s+to\s+(?:boot|bootstrap)|bootstrap\s+(?:error|failed|failure)",
    re.IGNORECASE,
)
HANDLED_SIGNALS = (signal.SIGINT, signal.SIGTERM)

_signals: list[str] = []
_active: dict[str, Any] | None = None
_last_event_ns = 0


class ProbeInterrupted(KeyboardInterrupt):
    pass


@dataclass(frozen=True)
class CommandResult:
    returncode: int | None
    stdout: str
    stderr: str
    error: str | None


def event_time() -> tuple[str, int]:
    """Return a strictly increasing UTC timestamp with nanosecond evidence."""
    global _last_event_ns
    value = max(time.time_ns(), _last_event_ns + 1)
    _last_event_ns = value
    seconds, nanos = divmod(value, 1_000_000_000)
    text = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds))
    return f"{text}.{nanos:09d}Z", value


def strict_equal(left: Any, right: Any) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(right, dict):
        return set(left) == set(right) and all(
            strict_equal(left[key], value) for key, value in right.items()
        )
    if isinstance(right, list):
        return len(left) == len(right) and all(
            strict_equal(a, b) for a, b in zip(left, right)
        )
    return left == right


def command(*arguments: str, timeout: float = COMMAND_TIMEOUT_SECONDS) -> CommandResult:
    try:
        result = subprocess.run(
            ["docker", *arguments],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=timeout,
        )
        return CommandResult(result.returncode, result.stdout, result.stderr, None)
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout if isinstance(error.stdout, str) else ""
        stderr = error.stderr if isinstance(error.stderr, str) else ""
        return CommandResult(None, stdout, stderr, "CommandTimeout")
    except OSError as error:
        return CommandResult(None, "", "", type(error).__name__)


def checked(*arguments: str, timeout: float = COMMAND_TIMEOUT_SECONDS) -> str:
    result = command(*arguments, timeout=timeout)
    if result.returncode != 0 or result.error is not None:
        detail = result.stderr.strip() or result.error or "unknown Docker error"
        raise RuntimeError("docker " + " ".join(arguments) + ": " + detail)
    return result.stdout.strip()


def result_evidence(result: CommandResult) -> dict[str, Any]:
    return {
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "error": result.error,
    }


def observed_result(arguments: tuple[str, ...], result: CommandResult) -> dict[str, Any]:
    observed_at, observed_at_ns = event_time()
    return {
        "command": ["docker", *arguments],
        "observed_at": observed_at,
        "observed_at_ns": observed_at_ns,
        **result_evidence(result),
    }


def label_arguments(labels: dict[str, str]) -> list[str]:
    return [
        part
        for key, value in sorted(labels.items())
        for part in ("--label", f"{key}={value}")
    ]


def inventory(labels: dict[str, str]) -> dict[str, Any]:
    filters = [
        part
        for key, value in sorted(labels.items())
        for part in ("--filter", f"label={key}={value}")
    ]
    arguments = ("ps", "-aq", "--no-trunc", *filters)
    result = command(*arguments)
    values = sorted(line.strip() for line in result.stdout.splitlines() if line.strip())
    valid = all(CONTAINER_ID.fullmatch(value) is not None for value in values)
    return {
        "labels": labels,
        **observed_result(arguments, result),
        "container_ids": values,
        "pass": (
            result.returncode == 0 and result.error is None
            and result.stdout == "" and result.stderr == ""
            and valid and values == []
        ),
    }


def source_hashes() -> dict[str, str]:
    paths = sorted(
        (
            SCRIPT,
            CONTRACT,
            *(path for path in FIXTURE.rglob("*") if path.is_file()),
        ),
        key=lambda path: str(path.relative_to(ROOT)),
    )
    return {
        str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in paths
    }


def resolve_image(reference: str) -> str:
    image = checked("image", "inspect", reference, "--format", "{{.Id}}")
    if IMAGE_ID.fullmatch(image) is None:
        raise RuntimeError("image reference did not resolve to one immutable full ID")
    return image


def inspect_command(target: str) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    arguments = ("container", "inspect", target)
    result = command(*arguments)
    evidence = {
        "command": ["docker", *arguments],
        **result_evidence(result),
        "sha256": hashlib.sha256(
            (result.stdout + "\0" + result.stderr).encode("utf-8")
        ).hexdigest(),
    }
    info = None
    if result.returncode == 0 and result.error is None and result.stderr == "":
        try:
            value = json.loads(result.stdout)
            if (
                isinstance(value, list) and len(value) == 1
                and isinstance(value[0], dict)
            ):
                info = value[0]
        except json.JSONDecodeError:
            pass
    return info, evidence


def parse_inspect(target: str) -> tuple[dict[str, Any], dict[str, Any]]:
    info, evidence = inspect_command(target)
    if info is None:
        detail = evidence["stderr"].strip() or evidence["error"] or "invalid JSON/cardinality"
        raise RuntimeError("docker container inspect " + target + ": " + detail)
    return info, evidence


def state_evidence(info: dict[str, Any]) -> dict[str, Any]:
    state = info.get("State") if isinstance(info.get("State"), dict) else {}
    value = {
        "status": state.get("Status"),
        "running": state.get("Running"),
        "restarting": state.get("Restarting"),
        "dead": state.get("Dead"),
        "oom_killed": state.get("OOMKilled"),
        "pid": state.get("Pid"),
        "exit_code": state.get("ExitCode"),
        "error": state.get("Error"),
        "restart_count": info.get("RestartCount"),
    }
    value["pass"] = (
        value["status"] == "running"
        and value["running"] is True
        and value["restarting"] is False
        and value["dead"] is False
        and value["oom_killed"] is False
        and type(value["pid"]) is int
        and value["pid"] > 0
        and type(value["exit_code"]) is int
        and value["exit_code"] == 0
        and value["error"] == ""
        and type(value["restart_count"]) is int
        and value["restart_count"] == 0
    )
    return value


def selected_loopback_environment(
    config: dict[str, Any],
) -> tuple[list[str], dict[str, str]]:
    entries = [
        item for item in (config.get("Env") or [])
        if isinstance(item, str)
        and item.startswith("EDGE_RUNTIME_LOOPBACK_POLICY=")
    ]
    return entries, {
        item.split("=", 1)[0]: item.split("=", 1)[1] for item in entries
    }


def inspect_evidence(
    info: dict[str, Any], *, runtime: str, container_id: str, name: str,
    image: str, labels: dict[str, str], inspect_command: dict[str, Any],
) -> dict[str, Any]:
    config = info.get("Config") if isinstance(info.get("Config"), dict) else {}
    host = info.get("HostConfig") if isinstance(info.get("HostConfig"), dict) else {}
    actual_labels = config.get("Labels") if isinstance(config.get("Labels"), dict) else {}
    probe_labels = {
        key: value for key, value in actual_labels.items()
        if isinstance(key, str) and key.startswith("go-edge-runtime.")
    }
    environment_entries, environment = selected_loopback_environment(config)
    mounts = info.get("Mounts") if isinstance(info.get("Mounts"), list) else []
    selected = [
        item for item in mounts
        if isinstance(item, dict) and item.get("Destination") == "/app/functions"
    ]
    mount = None
    if len(selected) == 1:
        mount = {
            "type": selected[0].get("Type"),
            "source": selected[0].get("Source"),
            "destination": selected[0].get("Destination"),
            "mode": selected[0].get("Mode"),
            "rw": selected[0].get("RW"),
            "propagation": selected[0].get("Propagation"),
        }
    bindings = (info.get("NetworkSettings") or {}).get("Ports") or {}
    published = bindings.get("9000/tcp") if isinstance(bindings, dict) else None
    binding = published[0] if isinstance(published, list) and len(published) == 1 else {}
    port = {
        "container_port": "9000/tcp",
        "host_ip": binding.get("HostIp"),
        "host_port": binding.get("HostPort"),
    }
    limits = {
        "nano_cpus": host.get("NanoCpus"),
        "memory_bytes": host.get("Memory"),
        "pids_limit": host.get("PidsLimit"),
        "cap_add": host.get("CapAdd") or [],
    }
    identity = {
        "container_id": info.get("Id"),
        "name": info.get("Name"),
        "image": info.get("Image"),
        "config_image": config.get("Image"),
    }
    command_value = config.get("Cmd")
    initial_state = state_evidence(info)
    wanted_environment = LOOPBACK_ENVIRONMENT if runtime == "go" else {}
    wanted_environment_entries = (
        ["EDGE_RUNTIME_LOOPBACK_POLICY=required"] if runtime == "go" else []
    )
    wanted_cap_add = ["NET_ADMIN"] if runtime == "go" else []
    checks = {
        "container_id": identity["container_id"] == container_id,
        "name": identity["name"] == "/" + name,
        "image": identity["image"] == image and identity["config_image"] == image,
        "command": strict_equal(command_value, MAIN_COMMAND),
        "environment": (
            strict_equal(environment_entries, wanted_environment_entries)
            and strict_equal(environment, wanted_environment)
        ),
        "labels": strict_equal(probe_labels, labels),
        "init": host.get("Init") is True,
        "limits": strict_equal(limits, {
            "nano_cpus": NANO_CPUS,
            "memory_bytes": MEMORY_BYTES,
            "pids_limit": PIDS_LIMIT,
            "cap_add": wanted_cap_add,
        }),
        "mount": strict_equal(mount, {
            "type": "bind",
            "source": str(FIXTURE.parent.resolve()),
            "destination": "/app/functions",
            "mode": "ro",
            "rw": False,
            "propagation": "rprivate",
        }),
        "port": (
            port["host_ip"] == "127.0.0.1"
            and isinstance(port["host_port"], str)
            and port["host_port"].isdigit()
            and 1 <= int(port["host_port"]) <= 65535
        ),
        "state": initial_state["pass"] is True,
    }
    observed_at, observed_at_ns = event_time()
    return {
        "observed_at": observed_at,
        "observed_at_ns": observed_at_ns,
        "inspect_command": inspect_command,
        "identity": identity,
        "command": command_value,
        "environment_entries": environment_entries,
        "environment": environment,
        "probe_labels": probe_labels,
        "init": host.get("Init"),
        "limits": limits,
        "mount": mount,
        "port": port,
        "state": initial_state,
        "mismatches": [key for key, passed in checks.items() if not passed],
        "pass": all(checks.values()),
    }


def unexpected_log_lines(stdout: str, stderr: str) -> list[str]:
    findings: list[str] = []
    for source, content in (
        ("stdout", stdout),
        ("stderr", stderr),
        ("stdout+stderr", stdout + stderr),
        ("stderr+stdout", stderr + stdout),
    ):
        findings.extend(
            source + ":" + line
            for line in content.splitlines()
            if UNEXPECTED_LOG.search(line)
        )
    return findings


def logs_evidence(container_id: str) -> dict[str, Any]:
    arguments = ("logs", container_id)
    result = command(*arguments)
    digest = hashlib.sha256(
        (result.stdout + "\0" + result.stderr).encode("utf-8")
    ).hexdigest()
    unexpected = unexpected_log_lines(result.stdout, result.stderr)
    return {
        **observed_result(arguments, result),
        "sha256": digest,
        "unexpected_lines": unexpected,
        "pass": result.returncode == 0 and result.error is None and unexpected == [],
    }


def absence_error(target: str, result: CommandResult) -> str | None:
    messages = {
        f"Error: No such object: {target}",
        f"Error: No such container: {target}",
        f"Error response from daemon: No such object: {target}",
        f"Error response from daemon: No such container: {target}",
    }
    exact_stderr = messages | {message + "\n" for message in messages}
    if (
        result.returncode == 1 and result.error is None
        and result.stdout in {"", "[]\n"}
        and result.stderr in exact_stderr
    ):
        return "NoSuchContainer"
    return None


def absence_evidence(kind: str, target: str) -> dict[str, Any]:
    arguments = ("container", "inspect", target)
    result = command(*arguments)
    error_type = absence_error(target, result)
    return {
        "target_kind": kind,
        "target": target,
        **observed_result(arguments, result),
        "error_type": error_type,
        "outcome": "absent" if error_type is not None else "present_or_unverified",
        "pass": error_type is not None,
    }


def removal_evidence(container_id: str) -> dict[str, Any]:
    arguments = ("rm", "-f", container_id)
    result = command(*arguments)
    return {
        "target_kind": "container-id",
        "target": container_id,
        **observed_result(arguments, result),
        "pass": (
            result.returncode == 0 and result.error is None
            and result.stdout == container_id + "\n" and result.stderr == ""
        ),
    }


def cleanup_container(
    container_id: str, name: str, labels: dict[str, str]
) -> dict[str, Any]:
    started_at, started_at_ns = event_time()
    removal = removal_evidence(container_id)
    id_absence = absence_evidence("container-id", container_id)
    name_absence = absence_evidence("container-name", name)
    label_absence = inventory(labels)
    finished_at, finished_at_ns = event_time()
    return {
        "started_at": started_at,
        "started_at_ns": started_at_ns,
        "finished_at": finished_at,
        "finished_at_ns": finished_at_ns,
        "rm": removal,
        "id_absence": id_absence,
        "name_absence": name_absence,
        "label_absence": label_absence,
        "pass": (
            removal["pass"] is True
            and id_absence["pass"] is True
            and name_absence["pass"] is True
            and label_absence["pass"] is True
        ),
    }


def residue_cleanup(container_id: str) -> dict[str, Any]:
    """Remove one discovered full ID and retain ID/name absence evidence."""
    started_at, started_at_ns = event_time()
    arguments = ("container", "inspect", container_id)
    result = command(*arguments)
    inspection = observed_result(arguments, result)
    name = None
    try:
        info = json.loads(result.stdout)[0]
        candidate = info.get("Name")
        if info.get("Id") == container_id and isinstance(candidate, str):
            candidate = candidate.removeprefix("/")
            if candidate:
                name = candidate
    except (IndexError, AttributeError, TypeError, json.JSONDecodeError):
        pass
    removal = removal_evidence(container_id)
    id_absence = absence_evidence("container-id", container_id)
    name_absence = absence_evidence("container-name", name) if name else None
    finished_at, finished_at_ns = event_time()
    return {
        "started_at": started_at,
        "started_at_ns": started_at_ns,
        "finished_at": finished_at,
        "finished_at_ns": finished_at_ns,
        "container_id": container_id,
        "name": name,
        "inspect": inspection,
        "rm": removal,
        "id_absence": id_absence,
        "name_absence": name_absence,
        "pass": (
            name is not None and removal["pass"] is True
            and id_absence["pass"] is True
            and isinstance(name_absence, dict)
            and name_absence.get("pass") is True
        ),
    }


def stabilize_inventory(labels: dict[str, str]) -> dict[str, Any]:
    """Bound stable-label discovery and clean every full ID it observes."""
    observations: list[dict[str, Any]] = []
    cleanups: list[dict[str, Any]] = []
    residue_ids: list[str] = []
    cleaned: set[str] = set()
    empty_streak = 0
    for index in range(INVENTORY_MAX_OBSERVATIONS):
        observation = inventory(labels)
        observations.append(observation)
        ids = observation["container_ids"]
        if observation["returncode"] != 0 or observation["error"] is not None:
            empty_streak = 0
            break
        if any(CONTAINER_ID.fullmatch(container_id) is None for container_id in ids):
            empty_streak = 0
            break
        if ids:
            empty_streak = 0
            for container_id in ids:
                if container_id not in residue_ids:
                    residue_ids.append(container_id)
                if container_id not in cleaned:
                    cleanups.append(residue_cleanup(container_id))
                    cleaned.add(container_id)
        elif observation["pass"] is True:
            empty_streak += 1
        else:
            empty_streak = 0
            break
        if index + 1 < INVENTORY_MAX_OBSERVATIONS:
            time.sleep(INVENTORY_RECHECK_DELAY_SECONDS)
    # If the last bounded observation discovered a late registration, retain a
    # final global-label absence check after removing its captured full ID.
    if observations[-1]["container_ids"]:
        observations.append(inventory(labels))
    observed_span_ns = (
        observations[-1]["observed_at_ns"] - observations[0]["observed_at_ns"]
    )
    stable_empty = (
        empty_streak >= 2
        and len(observations) == INVENTORY_MAX_OBSERVATIONS
        and observed_span_ns >= INVENTORY_MIN_SPAN_NS
    )
    cleanup_succeeded = all(item["pass"] is True for item in cleanups)
    residue_found = residue_ids != []
    return {
        "labels": labels,
        "max_observations": INVENTORY_MAX_OBSERVATIONS,
        "observed_span_ns": observed_span_ns,
        "observations": observations,
        "initial_inventory": observations[0],
        "final_inventory": observations[-1],
        "residue_container_ids": residue_ids,
        "residue_cleanups": cleanups,
        "residue_found": residue_found,
        "stable_empty": stable_empty,
        "cleanup_succeeded": cleanup_succeeded,
        "pass": stable_empty and cleanup_succeeded and not residue_found,
    }


def name_probe(
    name: str, labels: dict[str, str], image: str, runtime: str,
) -> dict[str, Any]:
    arguments = ("container", "inspect", name)
    result = command(*arguments)
    evidence = observed_result(arguments, result)
    error_type = absence_error(name, result)
    container_id = None
    observed_identity = None
    observed_command = None
    observed_environment_entries = None
    observed_environment = None
    observed_probe_labels = None
    ownership_mismatches: list[str] = []
    owned = False
    outcome = "unverified"
    if error_type is not None:
        outcome = "absent"
    elif result.returncode == 0 and result.error is None and result.stderr == "":
        try:
            values = json.loads(result.stdout)
            if (
                not isinstance(values, list) or len(values) != 1
                or not isinstance(values[0], dict)
            ):
                raise ValueError("inspect cardinality")
            info = values[0]
            config = info.get("Config") if isinstance(info.get("Config"), dict) else {}
            actual_labels = (
                config.get("Labels") if isinstance(config.get("Labels"), dict) else {}
            )
            observed_probe_labels = {
                key: value for key, value in actual_labels.items()
                if isinstance(key, str) and key.startswith("go-edge-runtime.")
            }
            observed_environment_entries, observed_environment = (
                selected_loopback_environment(config)
            )
            observed_command = config.get("Cmd")
            candidate = info.get("Id")
            observed_identity = {
                "container_id": candidate,
                "name": info.get("Name"),
                "image": info.get("Image"),
                "config_image": config.get("Image"),
            }
            wanted_environment = LOOPBACK_ENVIRONMENT if runtime == "go" else {}
            wanted_entries = (
                ["EDGE_RUNTIME_LOOPBACK_POLICY=required"] if runtime == "go" else []
            )
            ownership_checks = {
                "container_id": (
                    isinstance(candidate, str)
                    and CONTAINER_ID.fullmatch(candidate) is not None
                ),
                "name": info.get("Name") == "/" + name,
                "image": (
                    info.get("Image") == image and config.get("Image") == image
                ),
                "command": strict_equal(observed_command, MAIN_COMMAND),
                "environment": (
                    strict_equal(observed_environment_entries, wanted_entries)
                    and strict_equal(observed_environment, wanted_environment)
                ),
                "labels": strict_equal(observed_probe_labels, labels),
            }
            ownership_mismatches = [
                key for key, passed in ownership_checks.items() if not passed
            ]
            if isinstance(candidate, str) and CONTAINER_ID.fullmatch(candidate):
                container_id = candidate
            owned = ownership_mismatches == []
            outcome = "present-owned" if owned else "present-unowned"
        except (IndexError, AttributeError, TypeError, ValueError, json.JSONDecodeError):
            ownership_mismatches = ["inspect-result"]
    return {
        "target_kind": "container-name",
        "target": name,
        **evidence,
        "container_id": container_id,
        "error_type": error_type,
        "expected_runtime": runtime,
        "expected_image": image,
        "expected_labels": labels,
        "observed_identity": observed_identity,
        "observed_command": observed_command,
        "observed_environment_entries": observed_environment_entries,
        "observed_environment": observed_environment,
        "observed_probe_labels": observed_probe_labels,
        "ownership_mismatches": ownership_mismatches,
        "owned": owned,
        "outcome": outcome,
        "pass": outcome in {"absent", "present-owned"},
    }


def recovery_evidence(
    name: str, labels: dict[str, str], image: str, runtime: str,
) -> dict[str, Any]:
    started_at, started_at_ns = event_time()
    probe = name_probe(name, labels, image, runtime)
    cleanup = (
        residue_cleanup(probe["container_id"])
        if probe["outcome"] == "present-owned" else None
    )
    stable = stabilize_inventory(labels)
    finished_at, finished_at_ns = event_time()
    return {
        "started_at": started_at,
        "started_at_ns": started_at_ns,
        "finished_at": finished_at,
        "finished_at_ns": finished_at_ns,
        "name_probe": probe,
        "name_cleanup": cleanup,
        "label_inventory": stable,
        "pass": (
            probe["pass"] is True
            and (cleanup is None or cleanup["pass"] is True)
            and stable["pass"] is True
        ),
    }


def launch_arguments(
    runtime: str, name: str, labels: dict[str, str], image: str,
) -> tuple[str, ...]:
    hardening: list[str] = []
    if runtime == "go":
        hardening = [
            "--cap-add", "NET_ADMIN",
            "-e", "EDGE_RUNTIME_LOOPBACK_POLICY=required",
        ]
    return (
        "run", "-d", "--init", "--name", name,
        *label_arguments(labels),
        "--cpus", str(CPUS), "--memory", MEMORY,
        "--pids-limit", str(PIDS_LIMIT),
        *hardening,
        "-p", "127.0.0.1::9000",
        "-v", f"{FIXTURE.parent.resolve()}:/app/functions:ro",
        image, *MAIN_COMMAND,
    )


def probe_runtime(
    runtime: str, image: str, run_id: str, producer_pid: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    global _active
    token = run_id.rsplit("-", 1)[-1]
    name = f"go-edge-runtime-init-{runtime}-{producer_pid}-{token}"
    labels = {
        PROBE_LABEL_KEY: PROBE_LABEL_VALUE,
        RUN_LABEL_KEY: run_id,
        RUNTIME_LABEL_KEY: runtime,
    }
    started_at, started_at_ns = event_time()
    row: dict[str, Any] = {
        "runtime": runtime,
        "producer_pid": producer_pid,
        "name": name,
        "labels": labels,
        "container_id": None,
        "image": image,
        "started_at": started_at,
        "started_at_ns": started_at_ns,
        "finished_at": None,
        "finished_at_ns": None,
        "launch": None,
        "inspect": None,
        "readiness_attempts": 0,
        "final_state": None,
        "logs": None,
        "cleanup": None,
        "recovery": None,
        "error": None,
        "pass": False,
    }
    functional: list[dict[str, Any]] = []
    container_id: str | None = None
    _active = {"name": name, "container_id": None, "labels": labels}
    try:
        arguments = launch_arguments(runtime, name, labels, image)
        result = command(*arguments)
        launch = observed_result(arguments, result)
        candidate = result.stdout.strip()
        if result.returncode == 0 and CONTAINER_ID.fullmatch(candidate):
            container_id = candidate
        launch["container_id"] = container_id
        launch["pass"] = (
            container_id is not None
            and result.returncode == 0
            and result.error is None
            and result.stdout == container_id + "\n"
            and result.stderr == ""
        )
        row["launch"] = launch
        if launch["pass"] is not True:
            raise RuntimeError(
                "runtime-init container launch failed: "
                + (result.stderr.strip() or result.error or "invalid container ID/output")
            )
        row["container_id"] = container_id
        _active["container_id"] = container_id
        info, raw_inspect = parse_inspect(container_id)
        row["inspect"] = inspect_evidence(
            info, runtime=runtime, container_id=container_id, name=name,
            image=image, labels=labels, inspect_command=raw_inspect,
        )
        if row["inspect"]["pass"] is not True:
            raise RuntimeError("runtime-init container inspect evidence drifted")
        port = row["inspect"]["port"]["host_port"]
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + READINESS_DEADLINE_SECONDS
        while True:
            row["readiness_attempts"] += 1
            try:
                if get(base + "/health", 1) == (200, "ready"):
                    break
            except Exception:
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError("runtime-init readiness deadline exceeded")
            time.sleep(0.1)
        for mode in MODES:
            item: dict[str, Any] = {
                "runtime": runtime,
                "mode": mode,
                "image": image,
                "native_variation": None,
                "pass": False,
            }
            try:
                status, body = get(base + "/" + mode, REQUEST_TIMEOUT_SECONDS)
                item["status"] = status
                item["result"] = json.loads(body)
                item["expected"] = expected(mode, runtime)
                matches, variation = evaluate(runtime, mode, item["result"])
                item["native_variation"] = variation
                if status != 200 or not matches:
                    raise RuntimeError("runtime-init result differed")
                item["pass"] = True
            except Exception as error:
                item["error"] = str(error) or repr(error)
            functional.append(item)
            print(json.dumps(item, sort_keys=True), flush=True)
    except ProbeInterrupted as error:
        row["error"] = str(error) or "probe interrupted"
    except Exception as error:
        row["error"] = str(error) or repr(error)
    finally:
        if container_id is not None:
            try:
                final_info, final_inspect = parse_inspect(container_id)
                observed_at, observed_at_ns = event_time()
                row["final_state"] = {
                    "observed_at": observed_at,
                    "observed_at_ns": observed_at_ns,
                    "inspect_command": final_inspect,
                    **state_evidence(final_info),
                }
            except ProbeInterrupted as error:
                row["error"] = row["error"] or str(error) or "probe interrupted"
            except Exception as error:
                row["error"] = row["error"] or str(error) or repr(error)
            try:
                row["logs"] = logs_evidence(container_id)
            except ProbeInterrupted as error:
                row["error"] = row["error"] or str(error) or "probe interrupted"
            except Exception as error:
                row["error"] = row["error"] or str(error) or repr(error)
            try:
                row["cleanup"] = cleanup_container(container_id, name, labels)
            except ProbeInterrupted as error:
                row["error"] = row["error"] or str(error) or "probe interrupted"
            except Exception as error:
                row["error"] = row["error"] or str(error) or repr(error)
        try:
            row["recovery"] = recovery_evidence(name, labels, image, runtime)
        except ProbeInterrupted as error:
            row["error"] = row["error"] or str(error) or "probe interrupted"
        except Exception as error:
            row["error"] = row["error"] or str(error) or repr(error)
        finished_at, finished_at_ns = event_time()
        row["finished_at"] = finished_at
        row["finished_at_ns"] = finished_at_ns
        initial_pid = (
            row["inspect"].get("state", {}).get("pid")
            if isinstance(row["inspect"], dict) else None
        )
        final_pid = (
            row["final_state"].get("pid")
            if isinstance(row["final_state"], dict) else None
        )
        row["pass"] = (
            row["error"] is None
            and len(functional) == len(MODES)
            and all(item["pass"] is True for item in functional)
            and isinstance(row["launch"], dict)
            and row["launch"].get("pass") is True
            and isinstance(row["inspect"], dict)
            and row["inspect"].get("pass") is True
            and type(row["readiness_attempts"]) is int
            and row["readiness_attempts"] > 0
            and isinstance(row["final_state"], dict)
            and row["final_state"].get("pass") is True
            and type(initial_pid) is int
            and final_pid == initial_pid
            and isinstance(row["logs"], dict)
            and row["logs"].get("pass") is True
            and isinstance(row["cleanup"], dict)
            and row["cleanup"].get("pass") is True
            and isinstance(row["recovery"], dict)
            and row["recovery"].get("pass") is True
            and row["recovery"].get("name_probe", {}).get("outcome") == "absent"
            and row["recovery"].get("name_cleanup") is None
            and row["recovery"].get("label_inventory", {}).get("pass") is True
        )
        _active = None
    return row, functional

def output_path(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--go-image", default=release_image("go"))
    value.add_argument("--output", default="reports/runtime-init-functional.json")
    value.add_argument(
        "--environment-output", default="reports/runtime-init-environment.json"
    )
    return value


def _record_signal(signum: int) -> bool:
    name = signal.Signals(signum).name
    if name not in _signals:
        _signals.append(name)
        return True
    return False


def _signal_handler(signum: int, _frame: Any) -> None:
    if _record_signal(signum) and len(_signals) == 1:
        raise ProbeInterrupted("received " + signal.Signals(signum).name)


def _cleanup_signal_handler(signum: int, _frame: Any) -> None:
    _record_signal(signum)


def _replace_signal_handlers(handlers: dict[int, Any]) -> None:
    """Replace both handlers while their signals cannot be delivered."""
    previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, HANDLED_SIGNALS)
    try:
        for signum, handler in handlers.items():
            signal.signal(signum, handler)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


def _record_pending_signals() -> None:
    pending = signal.sigpending()
    for signum in HANDLED_SIGNALS:
        if signum in pending:
            _record_signal(signum)


def _update_environment_verdict(
    environment: dict[str, Any], functional: list[dict[str, Any]],
) -> None:
    if _signals and environment["error"] is None:
        environment["error"] = "probe interrupted by " + ",".join(_signals)
    environment["pass"] = (
        environment["error"] is None
        and _signals == []
        and isinstance(environment["initial_inventory"], dict)
        and environment["initial_inventory"].get("pass") is True
        and len(environment["containers"]) == 2
        and all(row.get("pass") is True for row in environment["containers"])
        and isinstance(environment["cleanup"], dict)
        and environment["cleanup"].get("pass") is True
        and len(functional) == len(MODES) * 2
        and all(row.get("pass") is True for row in functional)
    )


def _write_final_evidence(
    functional_path: Path, environment_path: Path,
    functional: list[dict[str, Any]], environment: dict[str, Any],
) -> None:
    """Write an immutable verdict snapshot while handled signals are blocked."""
    while True:
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, HANDLED_SIGNALS)
        try:
            _record_pending_signals()
            _update_environment_verdict(environment, functional)
            signals_before = tuple(_signals)
            functional_snapshot = json.loads(json.dumps(functional))
            environment_snapshot = json.loads(json.dumps(environment))
            write_json(functional_path, functional_snapshot)
            write_json(environment_path, environment_snapshot)
            _record_pending_signals()
            stable = signals_before == tuple(_signals)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        if stable and signals_before == tuple(_signals):
            return


def main(argv: list[str] | None = None) -> int:
    global _active, _last_event_ns
    args = parser().parse_args(argv)
    _signals.clear()
    _active = None
    _last_event_ns = 0
    producer_pid = os.getpid()
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(6)
    if RUN_ID.fullmatch(run_id) is None:
        raise RuntimeError("invalid generated run ID")
    started_at, started_at_ns = event_time()
    environment: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "producer_pid": producer_pid,
        "started_at": started_at,
        "started_at_ns": started_at_ns,
        "finished_at": None,
        "finished_at_ns": None,
        "purpose": PURPOSE,
        "probe_label": GLOBAL_LABELS,
        "source_sha256": source_hashes(),
        "images": {},
        "cpus": CPUS,
        "memory": MEMORY,
        "memory_bytes": MEMORY_BYTES,
        "pids_limit": PIDS_LIMIT,
        "initial_inventory": None,
        "containers": [],
        "cleanup": None,
        "signals": _signals,
        "error": None,
        "pass": False,
    }
    functional: list[dict[str, Any]] = []
    old_handlers = {signum: signal.getsignal(signum) for signum in HANDLED_SIGNALS}
    active_handlers = {signum: _signal_handler for signum in HANDLED_SIGNALS}
    cleanup_handlers = {signum: _cleanup_signal_handler for signum in HANDLED_SIGNALS}
    try:
        _replace_signal_handlers(active_handlers)
        environment["images"] = {
            "native": resolve_image(release_image("native")),
            "go": resolve_image(args.go_image),
        }
        environment["initial_inventory"] = stabilize_inventory(GLOBAL_LABELS)
        if environment["initial_inventory"]["pass"] is not True:
            if environment["initial_inventory"]["residue_found"] is True:
                raise RuntimeError("pre-existing runtime-init paired probe container residue")
            raise RuntimeError("runtime-init paired initial label inventory was not stable")
        for runtime in ("native", "go"):
            container, items = probe_runtime(
                runtime, environment["images"][runtime], run_id, producer_pid
            )
            environment["containers"].append(container)
            functional.extend(items)
            if _signals:
                environment["error"] = container["error"] or "probe interrupted"
                break
    except ProbeInterrupted as error:
        environment["error"] = str(error) or "probe interrupted"
    except Exception as error:
        environment["error"] = str(error) or repr(error)
    finally:
        # A first signal can land at the finally boundary while the raising
        # handler is still installed. Catch it, then retry the atomic switch.
        try:
            _replace_signal_handlers(cleanup_handlers)
        except ProbeInterrupted as error:
            environment["error"] = environment["error"] or str(error) or "probe interrupted"
            _replace_signal_handlers(cleanup_handlers)
        try:
            try:
                environment["cleanup"] = stabilize_inventory(GLOBAL_LABELS)
                if (
                    environment["cleanup"]["residue_found"] is True
                    and environment["error"] is None
                ):
                    environment["error"] = (
                        "runtime-init paired final label inventory found residue"
                    )
            except Exception as error:
                environment["error"] = environment["error"] or str(error) or repr(error)
            finished_at, finished_at_ns = event_time()
            environment["finished_at"] = finished_at
            environment["finished_at_ns"] = finished_at_ns
            _write_final_evidence(
                output_path(args.output), output_path(args.environment_output),
                functional, environment,
            )
        finally:
            _replace_signal_handlers(old_handlers)
    return 0 if environment["pass"] is True and _signals == [] else 1


if __name__ == "__main__":
    raise SystemExit(main())

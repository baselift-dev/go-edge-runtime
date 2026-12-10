#!/usr/bin/env python3
"""Stress the corrected Go WebCrypto initialization boundary in fresh batches."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import time
import urllib.parse
import uuid

try:
    from scripts.release_images import image as release_image
    from scripts.probe_resources import get
    from scripts.runtime_init_contract import expected
except ModuleNotFoundError:
    from release_images import image as release_image
    from probe_resources import get
    from runtime_init_contract import expected


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path(__file__).resolve()
FIXTURE = ROOT / "integration/functions/runtime-init"
FUNCTIONS_MOUNT = FIXTURE.parent.resolve()
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
CONTAINER_ID = re.compile(r"[0-9a-f]{64}\Z")
UUID4 = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z"
)
UNEXPECTED_LOG = re.compile(
    r"\bpanic(?:ked)?\b|panicked\s+at|\bfatal(?:\s+error)?\b|"
    r"\boom(?:killed)?\b|out\s+of\s+memory|segmentation\s+fault|"
    r"\bsegfault\b|uncaught|\bruntime\s+failed\b|"
    r"worker\s+boot(?:strap)?\s+(?:error|failed|failure)|"
    r"failed\s+to\s+(?:boot|bootstrap)|bootstrap\s+(?:error|failed|failure)",
    re.IGNORECASE,
)
TRIALS = 128
BATCH_SIZE = 8
CPUS = "2"
MEMORY = "1g"
MEMORY_BYTES = 1024 * 1024 * 1024
PIDS_LIMIT = 256
READINESS_DEADLINE_SECONDS = 15
REQUEST_TIMEOUT_SECONDS = 30
COMMAND_TIMEOUT_SECONDS = 30
RECOVERY_ATTEMPTS = 20
RECOVERY_INTERVAL_SECONDS = 0.1
SWEEP_MAX_OBSERVATIONS = RECOVERY_ATTEMPTS * 2
SWEEP_REQUIRED_EMPTY_OBSERVATIONS = RECOVERY_ATTEMPTS
SWEEP_MIN_SPAN_NS = 1_800_000_000
PROBE_LABEL_KEY = "go-edge-runtime.probe"
PROBE_LABEL_VALUE = "runtime-init-crypto-v1"
LABEL_PROBE = f"{PROBE_LABEL_KEY}={PROBE_LABEL_VALUE}"
RUN_LABEL_KEY = "go-edge-runtime.run"
BATCH_LABEL_KEY = "go-edge-runtime.batch"

EXPECTED = expected("crypto")
ACTIVE_CONTAINERS = {}
INTERRUPTED_BY = None
_EVENT_WALL_BASE_NS = None
_EVENT_MONOTONIC_BASE_NS = None
_LAST_EVENT_NS = None


@dataclass(frozen=True)
class CommandResult:
    returncode: int | None
    stdout: str
    stderr: str
    error: str | None
    timeout_seconds: float


def event_time():
    global _EVENT_WALL_BASE_NS, _EVENT_MONOTONIC_BASE_NS, _LAST_EVENT_NS
    monotonic_now = time.monotonic_ns()
    if _EVENT_WALL_BASE_NS is None:
        _EVENT_WALL_BASE_NS = time.time_ns()
        _EVENT_MONOTONIC_BASE_NS = monotonic_now
    value = _EVENT_WALL_BASE_NS + (monotonic_now - _EVENT_MONOTONIC_BASE_NS)
    if _LAST_EVENT_NS is not None:
        value = max(value, _LAST_EVENT_NS + 1)
    _LAST_EVENT_NS = value
    return render_event_time(value), value


def render_event_time(value):
    seconds, nanos = divmod(value, 1_000_000_000)
    rendered = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds))
    return rendered + f".{nanos:09d}Z"


def exact_equal(got, wanted):
    if type(got) is not type(wanted):
        return False
    if isinstance(wanted, dict):
        return set(got) == set(wanted) and all(
            exact_equal(got[key], value) for key, value in wanted.items()
        )
    if isinstance(wanted, list):
        return len(got) == len(wanted) and all(
            exact_equal(left, right) for left, right in zip(got, wanted)
        )
    return got == wanted


def strict_json(value):
    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise ValueError("duplicate JSON key " + repr(key))
            result[key] = item
        return result

    def bad_constant(item):
        raise ValueError("non-finite JSON value " + item)

    def finite_float(item):
        result = float(item)
        if not math.isfinite(result):
            raise ValueError("non-finite JSON value " + item)
        return result

    return json.loads(
        value, object_pairs_hook=pairs, parse_constant=bad_constant,
        parse_float=finite_float,
    )


def evidence_time(record, prefix="observed"):
    if not isinstance(record, dict):
        return None
    text = record.get(prefix + "_at")
    value = record.get(prefix + "_at_ns")
    if type(text) is not str or type(value) is not int:
        return None
    return value if text == render_event_time(value) else None


def run(*arguments, timeout=COMMAND_TIMEOUT_SECONDS):
    try:
        result = subprocess.run(
            ["docker", *arguments], text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False, timeout=timeout,
        )
        return CommandResult(
            result.returncode, result.stdout, result.stderr, None, timeout
        )
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout if isinstance(error.stdout, str) else ""
        stderr = error.stderr if isinstance(error.stderr, str) else ""
        return CommandResult(None, stdout, stderr, "CommandTimeout", timeout)
    except OSError as error:
        return CommandResult(None, "", "", type(error).__name__, timeout)


def command_record(result):
    return {
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "error": result.error,
        "timeout_seconds": result.timeout_seconds,
        "stdout_sha256": hashlib.sha256(result.stdout.encode()).hexdigest(),
    }


def label_inventory(*filters):
    command = ["ps", "-aq", "--no-trunc"]
    for value in filters:
        command.extend(("--filter", "label=" + value))
    result = run(*command)
    values = sorted(value for value in result.stdout.splitlines() if value)
    valid = (
        type(result.returncode) is int and result.returncode == 0
        and result.error is None and result.stderr == ""
        and type(result.timeout_seconds) is int
        and result.timeout_seconds == COMMAND_TIMEOUT_SECONDS
        and all(CONTAINER_ID.fullmatch(value) is not None for value in values)
        and len(values) == len(set(values))
    )
    return {
        "filters": list(filters), "returncode": result.returncode,
        "stdout": result.stdout, "stderr": result.stderr,
        "error": result.error, "timeout_seconds": result.timeout_seconds,
        "container_ids": values, "pass": valid,
    }


def container_ids(*filters):
    evidence = label_inventory(*filters)
    if evidence["pass"] is not True:
        raise RuntimeError("docker label inventory failed: " + evidence["stderr"].strip())
    return evidence["container_ids"]


def inventory():
    observed_at, observed_at_ns = event_time()
    command = label_inventory(LABEL_PROBE)
    if command["pass"] is not True:
        raise RuntimeError("docker global label inventory failed: " + command["stderr"].strip())
    return {
        "label": LABEL_PROBE, "observed_at": observed_at,
        "observed_at_ns": observed_at_ns,
        "command": command, "container_ids": command["container_ids"],
    }


def source_hashes():
    return {
        str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted((
            SCRIPT, ROOT / "scripts/runtime_init_contract.py",
            *(path for path in FIXTURE.rglob("*") if path.is_file()),
        ))
    }


def inspect_image(reference):
    result = run("image", "inspect", reference)
    if (
        type(result.returncode) is not int or result.returncode != 0
        or result.error is not None or result.stderr != ""
        or type(result.timeout_seconds) is not int
        or result.timeout_seconds != COMMAND_TIMEOUT_SECONDS
    ):
        raise RuntimeError(
            "docker image inspect failed: " + (result.error or result.stderr.strip())
        )
    try:
        values = strict_json(result.stdout)
    except ValueError as error:
        raise RuntimeError("docker image inspect returned invalid JSON") from error
    if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict):
        raise RuntimeError("docker image inspect did not return exactly one object")
    info = values[0]
    image = info.get("Id")
    if not isinstance(image, str) or IMAGE_ID.fullmatch(image) is None:
        raise RuntimeError("Go image did not resolve to one immutable full ID")
    return image, command_record(result)


def inspect_container(target):
    result = run("container", "inspect", target)
    if (
        type(result.returncode) is not int or result.returncode != 0
        or result.error is not None or result.stderr != ""
        or type(result.timeout_seconds) is not int
        or result.timeout_seconds != COMMAND_TIMEOUT_SECONDS
    ):
        raise RuntimeError(
            "docker container inspect failed for " + target + ": "
            + (result.error or result.stderr.strip())
        )
    try:
        values = strict_json(result.stdout)
    except ValueError as error:
        raise RuntimeError("docker container inspect returned invalid JSON") from error
    if (
        not isinstance(values, list) or len(values) != 1
        or not isinstance(values[0], dict)
    ):
        raise RuntimeError("docker container inspect did not return exactly one object")
    evidence = {"target": target, **command_record(result)}
    return values[0], evidence


def state_snapshot(info):
    state = info.get("State") or {}
    return {
        "running": state.get("Running"), "oom_killed": state.get("OOMKilled"),
        "restarting": state.get("Restarting"), "pid": state.get("Pid"),
        "exit_code": state.get("ExitCode"), "error": state.get("Error"),
        "restart_count": info.get("RestartCount"),
    }


def batch_runtime_evidence_passes(batch):
    inspect = batch.get("inspect")
    final_state = batch.get("final_state")
    pid_samples = batch.get("pid_samples")
    if (
        batch.get("error") is not None
        or not isinstance(inspect, dict)
        or not isinstance(final_state, dict)
        or not isinstance(pid_samples, list)
    ):
        return False
    initial_state = inspect.get("state")
    if not isinstance(initial_state, dict):
        return False
    initial_pid = initial_state.get("pid")
    return (
        type(initial_pid) is int
        and initial_pid > 0
        and final_state.get("running") is True
        and final_state.get("oom_killed") is False
        and final_state.get("restarting") is False
        and type(final_state.get("restart_count")) is int
        and final_state["restart_count"] == 0
        and type(final_state.get("exit_code")) is int
        and final_state["exit_code"] == 0
        and final_state.get("error") == ""
        and type(final_state.get("pid")) is int
        and final_state["pid"] == initial_pid
        and all(
            isinstance(sample, dict)
            and type(sample.get("host_pid")) is int
            and sample["host_pid"] == initial_pid
            and sample.get("running") is True
            and sample.get("oom_killed") is False
            and sample.get("restarting") is False
            and type(sample.get("restart_count")) is int
            and sample["restart_count"] == 0
            for sample in pid_samples
        )
    )


def batch_time_evidence_passes(batch, trials):
    if not isinstance(batch, dict) or not isinstance(trials, list):
        return False
    started = batch.get("started_at_ns")
    finished = batch.get("finished_at_ns")
    if (
        type(started) is not int or type(finished) is not int
        or batch.get("started_at") != render_event_time(started)
        or batch.get("finished_at") != render_event_time(finished)
        or started >= finished
    ):
        return False
    inspect = batch.get("inspect")
    samples = batch.get("pid_samples")
    final_state = batch.get("final_state")
    cleanup = batch.get("cleanup")
    inspect_time = evidence_time(inspect)
    final_time = evidence_time(final_state)
    cleanup_time = evidence_time(cleanup, "finished")
    if (
        inspect_time is None or final_time is None or cleanup_time is None
        or not isinstance(samples, list) or len(samples) != len(trials) + 1
        or not started <= inspect_time < finished
    ):
        return False
    sample_times = [evidence_time(sample) for sample in samples]
    if any(value is None for value in sample_times):
        return False
    previous = inspect_time
    for value in sample_times:
        if not previous < value < finished:
            return False
        previous = value
    if not sample_times[-1] < final_time < cleanup_time <= finished:
        return False
    first_trial = batch.get("first_trial")
    if type(first_trial) is not int:
        return False
    for offset, row in enumerate(trials):
        if (
            type(row) is not dict or type(row.get("trial")) is not int
            or row["trial"] != first_trial + offset
        ):
            return False
        row_started = row.get("started_at_ns")
        row_finished = row.get("finished_at_ns")
        if (
            type(row_started) is not int or type(row_finished) is not int
            or row.get("started_at") != render_event_time(row_started)
            or row.get("finished_at") != render_event_time(row_finished)
            or not sample_times[offset] < row_started < row_finished < sample_times[offset + 1]
        ):
            return False
    return True


def inspect_evidence(info, inspect_command, container, name, image, run_id, batch_number):
    host = info.get("HostConfig") or {}
    config = info.get("Config") or {}
    labels = config.get("Labels") or {}
    ports = ((info.get("NetworkSettings") or {}).get("Ports") or {}).get("9000/tcp")
    if not isinstance(ports, list) or len(ports) != 1:
        raise RuntimeError("runtime-init stress port binding drifted")
    mounts = [
        value for value in (info.get("Mounts") or [])
        if value.get("Destination") == "/app/functions"
    ]
    if len(mounts) != 1:
        raise RuntimeError("runtime-init stress functions mount drifted")
    mount = mounts[0]
    env = {}
    for item in config.get("Env") or []:
        if isinstance(item, str) and "=" in item:
            key, value = item.split("=", 1)
            if key == "EDGE_RUNTIME_LOOPBACK_POLICY":
                env[key] = value
    observed_at, observed_at_ns = event_time()
    evidence = {
        "observed_at": observed_at, "observed_at_ns": observed_at_ns,
        "inspect_command": inspect_command,
        "container_id": info.get("Id"), "name": info.get("Name"),
        "image_id": info.get("Image"), "config_image": config.get("Image"),
        "command": config.get("Cmd"), "init": host.get("Init"),
        "labels": {
            PROBE_LABEL_KEY: labels.get(PROBE_LABEL_KEY),
            RUN_LABEL_KEY: labels.get(RUN_LABEL_KEY),
            BATCH_LABEL_KEY: labels.get(BATCH_LABEL_KEY),
        },
        "environment": env,
        "mount": {
            "type": mount.get("Type"), "source": mount.get("Source"),
            "destination": mount.get("Destination"), "mode": mount.get("Mode"),
            "rw": mount.get("RW"),
        },
        "port": {
            "container_port": "9000/tcp", "host_ip": ports[0].get("HostIp"),
            "host_port": ports[0].get("HostPort"),
        },
        "limits": {
            "nano_cpus": host.get("NanoCpus"), "memory_bytes": host.get("Memory"),
            "pids_limit": host.get("PidsLimit"), "cap_add": host.get("CapAdd") or [],
        },
        "state": state_snapshot(info),
    }
    wanted = {
        "container_id": container, "name": "/" + name, "image_id": image,
        "config_image": image,
        "command": ["start", "--main-service", "/app/functions/runtime-init/main"],
        "init": True,
        "labels": {
            PROBE_LABEL_KEY: PROBE_LABEL_VALUE, RUN_LABEL_KEY: run_id,
            BATCH_LABEL_KEY: str(batch_number),
        },
        "environment": {"EDGE_RUNTIME_LOOPBACK_POLICY": "required"},
        "mount": {
            "type": "bind", "source": str(FUNCTIONS_MOUNT),
            "destination": "/app/functions", "mode": "ro", "rw": False,
        },
        "limits": {
            "nano_cpus": 2_000_000_000, "memory_bytes": MEMORY_BYTES,
            "pids_limit": PIDS_LIMIT, "cap_add": ["NET_ADMIN"],
        },
        "state": {
            "running": True, "oom_killed": False, "restarting": False,
            "exit_code": 0, "error": "", "restart_count": 0,
        },
    }
    for key, value in wanted.items():
        if key == "state":
            if any(
                not exact_equal(evidence[key].get(field), expected_value)
                for field, expected_value in value.items()
            ):
                raise RuntimeError("runtime-init stress initial state drifted")
            if type(evidence[key].get("pid")) is not int or evidence[key]["pid"] <= 0:
                raise RuntimeError("runtime-init stress initial PID is invalid")
            if (
                type(evidence[key].get("exit_code")) is not int
                or type(evidence[key].get("restart_count")) is not int
            ):
                raise RuntimeError("runtime-init stress initial state integer drifted")
        elif not exact_equal(evidence.get(key), value):
            raise RuntimeError("runtime-init stress inspect drifted: " + key)
    port = evidence["port"]
    if (
        port["host_ip"] != "127.0.0.1"
        or not isinstance(port["host_port"], str)
        or re.fullmatch(r"[1-9][0-9]{0,4}", port["host_port"]) is None
        or not 1 <= int(port["host_port"]) <= 65535
    ):
        raise RuntimeError("runtime-init stress host port drifted")
    return evidence


def pid_sample(container, phase, trial, initial_state):
    info, state_inspect = inspect_container(container)
    top = run("top", container, "-eo", "pid")
    if (
        type(top.returncode) is not int or top.returncode != 0
        or top.error is not None or top.stderr != ""
        or type(top.timeout_seconds) is not int
        or top.timeout_seconds != COMMAND_TIMEOUT_SECONDS
    ):
        raise RuntimeError("docker top failed: " + (top.error or top.stderr.strip()))
    pids = []
    for line in top.stdout.splitlines():
        token = line.strip().split(maxsplit=1)[0] if line.strip() else ""
        if token.isdigit():
            pids.append(int(token))
        elif token.upper() != "PID" and token:
            raise RuntimeError("docker top returned a malformed PID row")
    if not pids or len(pids) != len(set(pids)) or len(pids) > PIDS_LIMIT:
        raise RuntimeError("runtime-init stress process count crossed its PID gate")
    state = state_snapshot(info)
    if (
        state["running"] is not True or state["oom_killed"] is not False
        or state["restarting"] is not False
        or type(state["restart_count"]) is not int or state["restart_count"] != 0
        or type(state["pid"]) is not int or state["pid"] <= 0
        or type(state["exit_code"]) is not int or state["exit_code"] != 0
        or type(state["error"]) is not str or state["error"] != ""
        or not exact_equal(state, initial_state)
    ):
        raise RuntimeError("runtime-init stress PID sample observed an unhealthy container")
    if state["pid"] not in pids:
        raise RuntimeError("runtime-init stress host PID is absent from docker top")
    observed_at, observed_at_ns = event_time()
    return {
        "observed_at": observed_at, "observed_at_ns": observed_at_ns,
        "phase": phase, "trial": trial, "host_pid": state["pid"],
        "state_inspect": state_inspect,
        "top_returncode": top.returncode, "top_stdout": top.stdout,
        "top_stderr": top.stderr, "top_error": top.error,
        "top_timeout_seconds": top.timeout_seconds,
        "process_count_source": "docker top -eo pid",
        "process_pids": pids,
        "process_count": len(pids), "running": state["running"],
        "oom_killed": state["oom_killed"], "restarting": state["restarting"],
        "restart_count": state["restart_count"],
    }


def typed_absence(target_type, target):
    result = run("container", "inspect", target)
    expected_error_lines = {
        f"Error: No such object: {target}",
        f"Error: No such container: {target}",
        f"Error response from daemon: No such object: {target}",
        f"Error response from daemon: No such container: {target}",
    }
    expected_errors = expected_error_lines | {
        value + "\n" for value in expected_error_lines
    }
    error_kind = (
        "no-such-container" if result.stderr in expected_errors else None
    )
    return {
        "target_type": target_type, "target": target,
        "returncode": result.returncode, "stdout": result.stdout,
        "stderr": result.stderr, "error": result.error,
        "timeout_seconds": result.timeout_seconds, "error_kind": error_kind,
        "absent": (
            type(result.returncode) is int and result.returncode == 1
            and result.stdout in {"", "[]\n"}
            and result.error is None
            and type(result.timeout_seconds) is int
            and result.timeout_seconds == COMMAND_TIMEOUT_SECONDS
            and error_kind == "no-such-container"
        ),
    }


def cleanup(container, name, run_label, batch_label):
    removal = run("rm", "-f", container)
    id_absence = typed_absence("container-id", container)
    name_absence = typed_absence("container-name", name)
    remaining = label_inventory(LABEL_PROBE, run_label, batch_label)
    finished_at, finished_at_ns = event_time()
    evidence = {
        "target_container_id": container, "target_name": name,
        "rm_returncode": removal.returncode, "rm_stdout": removal.stdout,
        "rm_stderr": removal.stderr, "rm_error": removal.error,
        "rm_timeout_seconds": removal.timeout_seconds,
        "id_absence": id_absence,
        "name_absence": name_absence,
        "label_absence": remaining, "finished_at": finished_at,
        "finished_at_ns": finished_at_ns,
    }
    evidence["pass"] = (
        type(removal.returncode) is int and removal.returncode == 0
        and removal.error is None and removal.stderr == ""
        and type(removal.timeout_seconds) is int
        and removal.timeout_seconds == COMMAND_TIMEOUT_SECONDS
        and removal.stdout in {container, container + "\n"}
        and id_absence["absent"] is True and name_absence["absent"] is True
        and remaining["pass"] is True and remaining["container_ids"] == []
    )
    return evidence


def cleanup_initial_residue(container):
    started_at, started_at_ns = event_time()
    inspected = run("container", "inspect", container)
    inspect_command = {"target": container, **command_record(inspected)}
    name = ""
    inspect_error = inspected.error
    if (
        type(inspected.returncode) is int and inspected.returncode == 0
        and inspected.error is None and inspected.stderr == ""
        and type(inspected.timeout_seconds) is int
        and inspected.timeout_seconds == COMMAND_TIMEOUT_SECONDS
    ):
        try:
            values = strict_json(inspected.stdout)
            if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict):
                raise RuntimeError("unexpected inspect identity")
            if values[0].get("Id") != container:
                raise RuntimeError("unexpected inspect container ID")
            candidate = values[0].get("Name")
            if not isinstance(candidate, str) or not candidate.startswith("/"):
                raise RuntimeError("unexpected inspect name")
            name = candidate.removeprefix("/")
            if not name:
                raise RuntimeError("unexpected inspect name")
            inspect_error = None
        except Exception as error:
            inspect_error = str(error) or repr(error)
    elif inspect_error is None:
        inspect_error = inspected.stderr
    removal = run("rm", "-f", container)
    id_absence = typed_absence("container-id", container)
    name_absence = typed_absence("container-name", name) if name else None
    finished_at, finished_at_ns = event_time()
    evidence = {
        "started_at": started_at, "started_at_ns": started_at_ns,
        "finished_at": finished_at, "finished_at_ns": finished_at_ns,
        "target_container_id": container, "target_name": name,
        "inspect_command": inspect_command, "inspect_error": inspect_error,
        "rm_returncode": removal.returncode,
        "rm_stdout": removal.stdout, "rm_stderr": removal.stderr,
        "rm_error": removal.error, "rm_timeout_seconds": removal.timeout_seconds,
        "id_absence": id_absence, "name_absence": name_absence,
    }
    evidence["pass"] = (
        inspect_error is None
        and type(removal.returncode) is int and removal.returncode == 0
        and removal.stdout in {container, container + "\n"}
        and removal.stderr == "" and removal.error is None
        and type(removal.timeout_seconds) is int
        and removal.timeout_seconds == COMMAND_TIMEOUT_SECONDS
        and id_absence["absent"] is True
        and isinstance(name_absence, dict) and name_absence["absent"] is True
    )
    return evidence


def crypto_result(result, nonce):
    if not isinstance(result, list) or len(result) != len(EXPECTED) + 2:
        return None
    if (
        not exact_equal(result[:-2], EXPECTED)
        or not exact_equal(result[-2], ["trial-nonce", nonce])
    ):
        return None
    last = result[-1]
    instance_id = last[1] if isinstance(last, list) and len(last) == 2 and last[0] == "instance-id" else None
    if not isinstance(instance_id, str) or UUID4.fullmatch(instance_id) is None:
        return None
    try:
        parsed = uuid.UUID(instance_id)
    except ValueError:
        return None
    if parsed.version != 4 or parsed.variant != uuid.RFC_4122 or str(parsed) != instance_id:
        return None
    return instance_id


def unexpected_log_lines(stdout, stderr):
    findings = []
    for source, content in (
        ("stdout", stdout), ("stderr", stderr),
        ("stdout+stderr", stdout + stderr),
        ("stderr+stdout", stderr + stdout),
    ):
        findings.extend(
            source + ":" + line
            for line in content.splitlines() if UNEXPECTED_LOG.search(line)
        )
    return findings


def recover_container_id(name, run_label, batch_label):
    attempts = []
    found = None
    for number in range(1, RECOVERY_ATTEMPTS + 1):
        by_name = run("container", "inspect", name)
        candidate = None
        if (
            type(by_name.returncode) is int and by_name.returncode == 0
            and by_name.error is None and by_name.stderr == ""
            and type(by_name.timeout_seconds) is int
            and by_name.timeout_seconds == COMMAND_TIMEOUT_SECONDS
        ):
            try:
                values = strict_json(by_name.stdout)
                item = (
                    values[0]
                    if isinstance(values, list) and len(values) == 1
                    and isinstance(values[0], dict)
                    else None
                )
                possible = item.get("Id") if isinstance(item, dict) else None
                labels = ((item or {}).get("Config") or {}).get("Labels") or {}
                identity_matches = (
                    (item or {}).get("Name") == "/" + name
                    and labels.get(PROBE_LABEL_KEY) == PROBE_LABEL_VALUE
                    and labels.get(RUN_LABEL_KEY) == run_label.split("=", 1)[1]
                    and labels.get(BATCH_LABEL_KEY) == batch_label.split("=", 1)[1]
                )
                if (
                    identity_matches and isinstance(possible, str)
                    and CONTAINER_ID.fullmatch(possible)
                ):
                    candidate = possible
            except (AttributeError, IndexError, ValueError):
                pass
        labeled = label_inventory(LABEL_PROBE, run_label, batch_label)
        candidates = set(labeled["container_ids"] if labeled["pass"] is True else [])
        if candidate is not None:
            candidates.add(candidate)
        attempts.append({
            "attempt": number,
            "name_inspect": command_record(by_name),
            "label_inventory": labeled,
            "candidate_ids": sorted(candidates),
        })
        if len(candidates) == 1:
            found = next(iter(candidates))
            break
        if len(candidates) > 1:
            break
        time.sleep(RECOVERY_INTERVAL_SECONDS)
    return {
        "attempted": True,
        "attempts": attempts,
        "container_id": found,
        "pass": found is not None,
    }


def post_cleanup_absence_sweep(scope, filters, residue_ids, cleanups,
                               successfully_cleaned):
    observations = []
    empty_streak = 0
    empty_started_ns = None
    for attempt in range(1, SWEEP_MAX_OBSERVATIONS + 1):
        observed_at, observed_at_ns = event_time()
        current = label_inventory(*filters)
        observations.append({
            "attempt": attempt,
            "observed_at": observed_at,
            "observed_at_ns": observed_at_ns,
            "inventory": current,
        })
        if current["pass"] is not True:
            empty_streak = 0
            empty_started_ns = None
            break
        if current["container_ids"]:
            empty_streak = 0
            empty_started_ns = None
            for container in current["container_ids"]:
                if container not in residue_ids:
                    residue_ids.append(container)
                if container not in successfully_cleaned:
                    evidence = cleanup_initial_residue(container)
                    cleanups.append(evidence)
                    if evidence["pass"] is True:
                        successfully_cleaned.add(container)
        else:
            if empty_streak == 0:
                empty_started_ns = observed_at_ns
            empty_streak += 1
        if (
            empty_streak >= SWEEP_REQUIRED_EMPTY_OBSERVATIONS
            and observed_at_ns - empty_started_ns >= SWEEP_MIN_SPAN_NS
        ):
            break
        if attempt < SWEEP_MAX_OBSERVATIONS:
            time.sleep(RECOVERY_INTERVAL_SECONDS)
    stable_empty = (
        empty_streak >= SWEEP_REQUIRED_EMPTY_OBSERVATIONS
        and empty_started_ns is not None
        and observations[-1]["observed_at_ns"] - empty_started_ns
        >= SWEEP_MIN_SPAN_NS
        and observations[-1]["inventory"]["container_ids"] == []
    )
    cleanup_succeeded = all(item["pass"] is True for item in cleanups)
    return {
        "scope": scope,
        "filters": list(filters),
        "max_observations": SWEEP_MAX_OBSERVATIONS,
        "required_empty_observations": SWEEP_REQUIRED_EMPTY_OBSERVATIONS,
        "minimum_span_ns": SWEEP_MIN_SPAN_NS,
        "observations": observations,
        "stable_empty": stable_empty,
        "cleanup_succeeded": cleanup_succeeded,
        "pass": (
            stable_empty and cleanup_succeeded
            and all(item["inventory"]["pass"] is True for item in observations)
        ),
    }


def bounded_residue_sweep(scope, *filters):
    observations = []
    cleanups = []
    residue_ids = []
    successfully_cleaned = set()
    empty_streak = 0
    empty_started_ns = None
    for attempt in range(1, SWEEP_MAX_OBSERVATIONS + 1):
        observed_at, observed_at_ns = event_time()
        current = label_inventory(*filters)
        observation = {
            "attempt": attempt,
            "observed_at": observed_at,
            "observed_at_ns": observed_at_ns,
            "inventory": current,
        }
        observations.append(observation)
        if current["pass"] is not True:
            empty_streak = 0
            empty_started_ns = None
            break
        if current["container_ids"]:
            empty_streak = 0
            empty_started_ns = None
            for container in current["container_ids"]:
                if container not in residue_ids:
                    residue_ids.append(container)
                if container not in successfully_cleaned:
                    evidence = cleanup_initial_residue(container)
                    cleanups.append(evidence)
                    if evidence["pass"] is True:
                        successfully_cleaned.add(container)
        else:
            if empty_streak == 0:
                empty_started_ns = observed_at_ns
            empty_streak += 1
        if (
            empty_streak >= SWEEP_REQUIRED_EMPTY_OBSERVATIONS
            and observed_at_ns - empty_started_ns >= SWEEP_MIN_SPAN_NS
        ):
            break
        if attempt < SWEEP_MAX_OBSERVATIONS:
            time.sleep(RECOVERY_INTERVAL_SECONDS)
    stable_empty = (
        empty_streak >= SWEEP_REQUIRED_EMPTY_OBSERVATIONS
        and empty_started_ns is not None
        and observations[-1]["observed_at_ns"] - empty_started_ns
        >= SWEEP_MIN_SPAN_NS
        and observations[-1]["inventory"]["container_ids"] == []
    )
    cleanup_verification = None
    if residue_ids and not stable_empty:
        time.sleep(RECOVERY_INTERVAL_SECONDS)
        cleanup_verification = post_cleanup_absence_sweep(
            scope, filters, residue_ids, cleanups, successfully_cleaned
        )
    cleanup_succeeded = all(item["pass"] is True for item in cleanups)
    residue_found = residue_ids != []
    return {
        "scope": scope,
        "filters": list(filters),
        "max_observations": SWEEP_MAX_OBSERVATIONS,
        "required_empty_observations": SWEEP_REQUIRED_EMPTY_OBSERVATIONS,
        "minimum_span_ns": SWEEP_MIN_SPAN_NS,
        "observations": observations,
        "cleanup_verification": cleanup_verification,
        "residue_container_ids": residue_ids,
        "residue_cleanups": cleanups,
        "residue_found": residue_found,
        "stable_empty": stable_empty,
        "cleanup_succeeded": cleanup_succeeded,
        "pass": (
            not residue_found and cleanup_succeeded and stable_empty
            and cleanup_verification is None
            and all(item["inventory"]["pass"] is True for item in observations)
        ),
    }


def final_sweep(run_id):
    return bounded_residue_sweep(
        "run", LABEL_PROBE, RUN_LABEL_KEY + "=" + run_id
    )


def final_global_sweep():
    return bounded_residue_sweep("global", LABEL_PROBE)


def run_batch(image, run_id, producer_pid, batch_number, first_trial, trial_count):
    token = run_id.rsplit("-", 1)[-1]
    name = f"go-edge-init-crypto-{producer_pid}-{token}-{batch_number:02d}"
    run_label = RUN_LABEL_KEY + "=" + run_id
    batch_label = BATCH_LABEL_KEY + "=" + str(batch_number)
    started_at, started_at_ns = event_time()
    batch = {
        "batch": batch_number, "run_id": run_id, "producer_pid": producer_pid,
        "name": name, "first_trial": first_trial, "scheduled_trials": trial_count,
        "started_at": started_at, "started_at_ns": started_at_ns,
        "finished_at": None, "finished_at_ns": None, "container_id": None,
        "image": image, "launch": None,
        "launch_recovery": {
            "attempted": False, "attempts": [], "container_id": None,
            "pass": True,
        },
        "inspect": None, "readiness_attempts": 0,
        "pid_samples": [], "final_state": None, "logs": "",
        "logs_stdout": "", "logs_stderr": "", "logs_returncode": None,
        "logs_error": None, "logs_timeout_seconds": COMMAND_TIMEOUT_SECONDS,
        "logs_sha256": hashlib.sha256(b"\0").hexdigest(),
        "unexpected_log_lines": [], "cleanup": None, "pass": False,
    }
    trials = []
    container = None
    try:
        launch = run(
            "run", "-d", "--init", "--name", name,
            "--label", LABEL_PROBE, "--label", run_label, "--label", batch_label,
            "--cpus", CPUS, "--memory", MEMORY, "--pids-limit", str(PIDS_LIMIT),
            "--cap-add", "NET_ADMIN", "-e", "EDGE_RUNTIME_LOOPBACK_POLICY=required",
            "-p", "127.0.0.1::9000", "-v", f"{FUNCTIONS_MOUNT}:/app/functions:ro",
            image, "start", "--main-service", "/app/functions/runtime-init/main",
        )
        batch["launch"] = command_record(launch)
        candidate = launch.stdout.strip()
        launch_ok = (
            type(launch.returncode) is int and launch.returncode == 0
            and launch.error is None and launch.stderr == ""
            and type(launch.timeout_seconds) is int
            and launch.timeout_seconds == COMMAND_TIMEOUT_SECONDS
            and CONTAINER_ID.fullmatch(candidate) is not None
            and launch.stdout in {candidate, candidate + "\n"}
        )
        if launch_ok:
            container = candidate
        else:
            batch["launch_recovery"] = recover_container_id(
                name, run_label, batch_label
            )
            container = batch["launch_recovery"]["container_id"]
        if container is None or CONTAINER_ID.fullmatch(container) is None:
            raise RuntimeError("docker run identity could not be recovered")
        ACTIVE_CONTAINERS[container] = name
        batch["container_id"] = container
        if not launch_ok:
            raise RuntimeError("docker run command did not complete cleanly")
        if INTERRUPTED_BY is not None:
            raise RuntimeError("runtime-init stress interrupted by " + INTERRUPTED_BY)
        info, inspect_command = inspect_container(container)
        batch["inspect"] = inspect_evidence(
            info, inspect_command, container, name, image, run_id, batch_number
        )
        port = batch["inspect"]["port"]["host_port"]
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + READINESS_DEADLINE_SECONDS
        while True:
            batch["readiness_attempts"] += 1
            try:
                if get(base + "/health", 1) == (200, "ready"):
                    break
            except Exception:
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError("runtime-init stress readiness deadline exceeded")
            time.sleep(0.1)
        initial_state = batch["inspect"]["state"]
        batch["pid_samples"].append(
            pid_sample(container, "readiness", None, initial_state)
        )
        for offset in range(trial_count):
            number = first_trial + offset
            nonce = f"{run_id}-trial-{number:03d}"
            trial_started_at, trial_started_at_ns = event_time()
            row = {
                "trial": number, "batch": batch_number, "nonce": nonce,
                "instance_id": None, "image": image,
                "started_at": trial_started_at, "started_at_ns": trial_started_at_ns,
                "finished_at": None, "finished_at_ns": None, "status": None,
                "request_url": base + "/crypto?trial=" + urllib.parse.quote(nonce, safe=""),
                "body": None, "body_sha256": None, "result": None,
                "expected": EXPECTED, "pass": False,
            }
            try:
                status, body = get(row["request_url"], REQUEST_TIMEOUT_SECONDS)
                result = strict_json(body)
                instance_id = crypto_result(result, nonce)
                row["body"] = body
                row["body_sha256"] = hashlib.sha256(body.encode()).hexdigest()
                row["status"], row["result"], row["instance_id"] = status, result, instance_id
                row["pass"] = (
                    type(status) is int and status == 200 and instance_id is not None
                )
            except Exception as error:
                row["error"] = str(error) or repr(error)
            row["finished_at"], row["finished_at_ns"] = event_time()
            trials.append(row)
            print(json.dumps(row, sort_keys=True), flush=True)
            batch["pid_samples"].append(
                pid_sample(container, "trial", number, initial_state)
            )
            if INTERRUPTED_BY is not None:
                raise RuntimeError("runtime-init stress interrupted by " + INTERRUPTED_BY)
        final_info, final_inspect = inspect_container(container)
        final_state = state_snapshot(final_info)
        observed_at, observed_at_ns = event_time()
        batch["final_state"] = {
            "observed_at": observed_at, "observed_at_ns": observed_at_ns,
            "inspect_command": final_inspect, **final_state,
        }
        if (
            final_state["running"] is not True or final_state["oom_killed"] is not False
            or final_state["restarting"] is not False
            or type(final_state["restart_count"]) is not int
            or final_state["restart_count"] != 0
            or type(final_state["exit_code"]) is not int
            or final_state["exit_code"] != 0 or final_state["error"] != ""
            or type(final_state["pid"]) is not int or final_state["pid"] <= 0
        ):
            raise RuntimeError("runtime-init stress final container state is unhealthy")
    except Exception as error:
        batch["error"] = str(error) or repr(error)
    finally:
        if container is None:
            recovery = recover_container_id(name, run_label, batch_label)
            batch["launch_recovery"] = recovery
            container = recovery["container_id"]
            if container is not None:
                batch["container_id"] = container
                ACTIVE_CONTAINERS[container] = name
        if container is not None:
            logs = run("logs", container)
            batch["logs_returncode"] = logs.returncode
            batch["logs_stdout"] = logs.stdout
            batch["logs_stderr"] = logs.stderr
            batch["logs_error"] = logs.error
            batch["logs_timeout_seconds"] = logs.timeout_seconds
            batch["logs"] = logs.stdout + "\0" + logs.stderr
            batch["logs_sha256"] = hashlib.sha256(batch["logs"].encode()).hexdigest()
            batch["unexpected_log_lines"] = unexpected_log_lines(logs.stdout, logs.stderr)
            batch["cleanup"] = cleanup(container, name, run_label, batch_label)
            ACTIVE_CONTAINERS.pop(container, None)
        batch["finished_at"], batch["finished_at_ns"] = event_time()
        batch["pass"] = (
            len(trials) == trial_count
            and all(row.get("pass") is True for row in trials)
            and batch["inspect"] is not None and batch["final_state"] is not None
            and len(batch["pid_samples"]) == trial_count + 1
            and batch_runtime_evidence_passes(batch)
            and batch_time_evidence_passes(batch, trials)
            and type(batch["logs_returncode"]) is int
            and batch["logs_returncode"] == 0 and batch["logs_error"] is None
            and type(batch["logs_timeout_seconds"]) is int
            and batch["logs_timeout_seconds"] == COMMAND_TIMEOUT_SECONDS
            and type(batch["logs_stdout"]) is str
            and type(batch["logs_stderr"]) is str
            and batch["unexpected_log_lines"] == []
            and isinstance(batch["cleanup"], dict) and batch["cleanup"]["pass"] is True
        )
    return batch, trials


def handle_signal(signum, _frame):
    global INTERRUPTED_BY
    INTERRUPTED_BY = signal.Signals(signum).name
    for container in tuple(ACTIVE_CONTAINERS):
        run("rm", "-f", container)


def parser():
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--go-image", default=release_image("go"))
    value.add_argument("--output", default="reports/runtime-init-crypto-stress.json")
    return value


def write_report(report, output):
    path = ROOT / output
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


def summarize(report):
    trials = report["trials"]
    passed = sum(row.get("pass") is True for row in trials)
    instances = {row.get("instance_id") for row in trials if isinstance(row.get("instance_id"), str)}
    nonces = {row.get("nonce") for row in trials if isinstance(row.get("nonce"), str)}
    samples = [sample for batch in report["batches"] for sample in batch.get("pid_samples", [])]
    unexpected = [line for batch in report["batches"] for line in batch.get("unexpected_log_lines", [])]
    return {
        "scheduled": TRIALS, "executed": len(trials), "passed": passed,
        "failed": len(trials) - passed,
        "asset_after_await": sum(
            isinstance(row.get("result"), list)
            and ["crypto-await", "asset"] in row["result"] for row in trials
        ),
        "unique_nonces": len(nonces), "unique_instances": len(instances),
        "pid_samples": len(samples),
        "pid_high_water": max((sample.get("process_count", 0) for sample in samples), default=0),
        "unexpected_log_lines": len(unexpected),
    }


def passed_sweep_time_bounds(record, scope, filters):
    if not isinstance(record, dict):
        return None
    observations = record.get("observations")
    if (
        record.get("scope") != scope
        or not exact_equal(record.get("filters"), list(filters))
        or type(record.get("max_observations")) is not int
        or record["max_observations"] != SWEEP_MAX_OBSERVATIONS
        or type(record.get("required_empty_observations")) is not int
        or record["required_empty_observations"] != SWEEP_REQUIRED_EMPTY_OBSERVATIONS
        or type(record.get("minimum_span_ns")) is not int
        or record["minimum_span_ns"] != SWEEP_MIN_SPAN_NS
        or not isinstance(observations, list)
        or len(observations) != SWEEP_REQUIRED_EMPTY_OBSERVATIONS
        or record.get("cleanup_verification") is not None
        or record.get("residue_container_ids") != []
        or record.get("residue_cleanups") != []
        or record.get("residue_found") is not False
        or record.get("stable_empty") is not True
        or record.get("cleanup_succeeded") is not True
        or record.get("pass") is not True
    ):
        return None
    times = []
    previous = None
    for attempt, observation in enumerate(observations, 1):
        if (
            type(observation) is not dict
            or type(observation.get("attempt")) is not int
            or observation["attempt"] != attempt
        ):
            return None
        observed = evidence_time(observation)
        inventory_evidence = observation.get("inventory")
        if (
            observed is None
            or previous is not None and observed <= previous
            or not isinstance(inventory_evidence, dict)
            or not exact_equal(inventory_evidence.get("filters"), list(filters))
            or inventory_evidence.get("pass") is not True
            or inventory_evidence.get("container_ids") != []
        ):
            return None
        previous = observed
        times.append(observed)
    if times[-1] - times[0] < SWEEP_MIN_SPAN_NS:
        return None
    return times[0], times[-1]


def report_time_evidence_passes(report):
    if not isinstance(report, dict):
        return False
    started = report.get("started_at_ns")
    finished = report.get("finished_at_ns")
    if (
        type(started) is not int or type(finished) is not int
        or report.get("started_at") != render_event_time(started)
        or report.get("finished_at") != render_event_time(finished)
        or started >= finished
    ):
        return False
    run_id = report.get("run_id")
    compact = report["started_at"][:19].replace("-", "").replace(":", "") + "Z"
    if (
        type(run_id) is not str
        or re.fullmatch(r"\d{8}T\d{6}Z-[0-9a-f]{12}", run_id) is None
        or not run_id.startswith(compact + "-")
    ):
        return False
    initial = evidence_time(report.get("initial_inventory"))
    if initial is None or initial < started:
        return False
    previous = initial
    batches = report.get("batches")
    if not isinstance(batches, list) or len(batches) != TRIALS // BATCH_SIZE:
        return False
    for batch in batches:
        batch_started = batch.get("started_at_ns") if isinstance(batch, dict) else None
        batch_finished = batch.get("finished_at_ns") if isinstance(batch, dict) else None
        if (
            type(batch_started) is not int or type(batch_finished) is not int
            or batch.get("started_at") != render_event_time(batch_started)
            or batch.get("finished_at") != render_event_time(batch_finished)
            or not previous < batch_started < batch_finished
        ):
            return False
        previous = batch_finished
    run_bounds = passed_sweep_time_bounds(
        report.get("final_sweep"), "run",
        [LABEL_PROBE, RUN_LABEL_KEY + "=" + run_id],
    )
    global_bounds = passed_sweep_time_bounds(
        report.get("final_inventory"), "global", [LABEL_PROBE]
    )
    return (
        run_bounds is not None and global_bounds is not None
        and previous < run_bounds[0] <= run_bounds[1]
        and run_bounds[1] < global_bounds[0] <= global_bounds[1] < finished
    )


def main(argv=None):
    global INTERRUPTED_BY
    INTERRUPTED_BY = None
    ACTIVE_CONTAINERS.clear()
    args = parser().parse_args(argv)
    image, image_inspect = inspect_image(args.go_image)
    producer_pid = os.getpid()
    started_at, started_at_ns = event_time()
    run_id = (
        started_at[:19].replace("-", "").replace(":", "") + "Z-"
        + secrets.token_hex(6)
    )
    initial = inventory()
    report = {
        "schema": "go-edge-runtime-init-crypto-stress-v3", "status": "running",
        "run_id": run_id, "producer_pid": producer_pid, "interrupted_by": None,
        "started_at": started_at, "started_at_ns": started_at_ns,
        "finished_at": None, "finished_at_ns": None, "image": image,
        "image_inspect": image_inspect,
        "policy": {
            "trials": TRIALS, "batch_size": BATCH_SIZE,
            "batches": TRIALS // BATCH_SIZE,
            "pid_samples_per_batch": BATCH_SIZE + 1, "cpus": 2,
            "memory_bytes": MEMORY_BYTES, "pids_limit": PIDS_LIMIT,
            "readiness_deadline_seconds": READINESS_DEADLINE_SECONDS,
            "request_timeout_seconds": REQUEST_TIMEOUT_SECONDS,
            "command_timeout_seconds": COMMAND_TIMEOUT_SECONDS,
            "recovery_attempts": RECOVERY_ATTEMPTS,
            "recovery_interval_milliseconds": int(RECOVERY_INTERVAL_SECONDS * 1000),
            "sweep_max_observations": SWEEP_MAX_OBSERVATIONS,
            "sweep_required_empty_observations": SWEEP_REQUIRED_EMPTY_OBSERVATIONS,
            "sweep_minimum_span_ns": SWEEP_MIN_SPAN_NS,
            "process_count_source": "docker top -eo pid",
            "loopback_policy": "required", "container_init": True,
            "probe_label": LABEL_PROBE,
        },
        "source_sha256": source_hashes(), "initial_inventory": initial,
        "initial_residue_cleanup": [], "batches": [], "trials": [],
        "summary": None, "final_sweep": None, "final_inventory": None,
    }
    old_handlers = {
        sig: signal.signal(sig, handle_signal) for sig in (signal.SIGINT, signal.SIGTERM)
    }
    try:
        if initial["container_ids"]:
            report["initial_residue_cleanup"] = [
                cleanup_initial_residue(container) for container in initial["container_ids"]
            ]
        else:
            for batch_number, first_trial in enumerate(range(1, TRIALS + 1, BATCH_SIZE), 1):
                if INTERRUPTED_BY is not None:
                    break
                batch, trials = run_batch(
                    image, run_id, producer_pid, batch_number, first_trial, BATCH_SIZE
                )
                report["batches"].append(batch)
                report["trials"].extend(trials)
                if INTERRUPTED_BY is not None:
                    break
    finally:
        for container in tuple(ACTIVE_CONTAINERS):
            run("rm", "-f", container)
            ACTIVE_CONTAINERS.pop(container, None)
        report["interrupted_by"] = INTERRUPTED_BY
        report["final_sweep"] = final_sweep(run_id)
        report["final_inventory"] = final_global_sweep()
        report["summary"] = summarize(report)
        report["finished_at"], report["finished_at_ns"] = event_time()
        summary = report["summary"]
        report["status"] = "passed" if (
            INTERRUPTED_BY is None and initial["container_ids"] == []
            and report["initial_residue_cleanup"] == []
            and len(report["batches"]) == TRIALS // BATCH_SIZE
            and all(batch.get("pass") is True for batch in report["batches"])
            and summary["scheduled"] == 128 and summary["executed"] == 128
            and summary["passed"] == 128 and summary["failed"] == 0
            and summary["asset_after_await"] == 0 and summary["unique_nonces"] == 128
            and summary["unique_instances"] == 128 and summary["pid_samples"] == 144
            and 1 <= summary["pid_high_water"] <= PIDS_LIMIT
            and summary["unexpected_log_lines"] == 0
            and report["final_sweep"]["pass"] is True
            and report["final_inventory"]["pass"] is True
            and report_time_evidence_passes(report)
        ) else "failed"
        write_report(report, args.output)
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)
    print(json.dumps(report["summary"], sort_keys=True), flush=True)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

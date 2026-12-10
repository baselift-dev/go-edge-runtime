#!/usr/bin/env python3
"""Run a resumable-evidence, mixed release-candidate soak.

The default is a production qualification: 24 hours with blue/green container
replacement every six hours. Shorter runs are diagnostics and can never be
reported as a production soak pass.
"""
import argparse
import base64
import errno
from decimal import Decimal, InvalidOperation
import hashlib
import hmac
import http.client
import json
import math
import os
import platform
import random
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
BUCKETS_MS = (5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000)
UNEXPECTED_LOG = re.compile(
    r"panic|fatal error|uncaught|out of memory|oom|runtime failed|WorkerRequestCancelled",
    re.IGNORECASE,
)
SCENARIO_INTERVALS = {
    "http1": .25,
    "http2": 2.0,
    "websocket": 5.0,
    "slow-upload": 5.0,
    "backpressure": 8.0,
    "s3": 3.0,
    "wait-until": 5.0,
    "onnx": 30.0,
    "worker-churn": 15.0,
}
SCENARIO_NAMES = frozenset(SCENARIO_INTERVALS)
SCENARIO_OPERATION_LIMITS = {
    "http1": 35.0,
    "http2": 25.0,
    "slow-upload": 35.0,
    "backpressure": 45.0,
    "s3": 70.0,
    "wait-until": 15.0,
    "onnx": 35.0,
    # Every twentieth churn also exercises retirement, a 512 KiB replay and
    # the replay-drain endpoint, so its legitimate operation bound is wider.
    "worker-churn": 150.0,
}
ATTEMPT_LATENCY_TOLERANCE_MS = 5.0
ROLLOUT_READY_LIMIT_SECONDS = 120.0
ROLLOUT_STOP_LIMIT_SECONDS = 45.0
ROLLOUT_DRAIN_LIMIT_SECONDS = 180.0
ROLLOUT_NODE_TOLERANCE_SECONDS = 5.0
MINIO_SUPPORT_COMMAND = ["server", "/data", "--console-address", ":9001"]
MINIO_SUPPORT_LIMITS = {
    "nano_cpus": 1_000_000_000,
    "memory_bytes": 512 * 1024 ** 2,
    "pids_limit": 128,
}
MINIO_CREDENTIAL_ENV = ("MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD")
MINIO_ENVIRONMENT_CANONICALIZATION = "sha256-json-sorted-name-value-pairs-v1"

MIB = 1024 ** 2
GIB = 1024 ** 3
CANDIDATE_MEMORY_BYTES = 4 * GIB
CANDIDATE_MEMORY_SWAP_BYTES = 4 * GIB
CGROUP_MEMORY_PEAK_LIMIT_BYTES = 3584 * MIB
CGROUP_WARMUP_CURRENT_LIMIT_BYTES = 3 * GIB
HOST_LAUNCH_AVAILABLE_MIN_BYTES = 4608 * MIB
HOST_CONTINUOUS_AVAILABLE_MIN_BYTES = 1 * GIB
MEMORY_SAFETY_BYTES = 512 * MIB
WARMUP_STATE_MAX_BYTES = 1280 * MIB
WARMUP_STATE_MIN_REMAINING_BYTES = 768 * MIB
COMPILED_CACHE_MAX_BYTES = 768 * MIB
CGROUP_EVENT_FIELDS = frozenset({
    "low", "high", "max", "oom", "oom_kill", "oom_group_kill",
})
CGROUP_ZERO_DELTA_EVENT_FIELDS = frozenset({
    "max", "oom", "oom_kill", "oom_group_kill",
})
CGROUP_STAT_FIELDS = frozenset({"anon", "file", "shmem"})
CGROUP_PARENT_RELATIVE = "system.slice"
COMPILED_CACHE_FIELDS = frozenset({
    "entries", "pending", "bytes", "maxBytes", "hits", "builds",
    "activeCompiles", "maxActiveCompiles",
})
WARMUP_PROBES = (
    ("hello", "hello", "/hello?force=1", "GET", None, None, 200),
    ("conformance", "conformance", "/conformance/crypto?force=1", "GET", None, None, 200),
    ("slow-upload-service", "conformance", "/conformance/upload-stream?force=1", "POST", b"warmup", None, 200),
    ("backpressure-service", "conformance", "/conformance/backpressure?chunks=1&force=1", "GET", None, None, 200),
    ("s3", "s3fs", "/s3fs?case=stream&force=1", "GET", None, None, 200),
    ("wait-until", "lifecycle-background", "/lifecycle-background?delay=10&force=1", "GET", None, None, 200),
    ("onnx", "onnx", "/onnx?force=1", "GET", None, None, 200),
    ("forced-worker", "hello", "/hello?force=1", "GET", None, None, 200),
)
WARMUP_PROBE_COUNT = len(WARMUP_PROBES)
WARMUP_SERVICE_IDENTITIES = tuple(row[1] for row in WARMUP_PROBES)
WARMUP_UNIQUE_SERVICES = tuple(sorted(set(WARMUP_SERVICE_IDENTITIES)))
WARMUP_UNIQUE_SERVICE_COUNT = len(WARMUP_UNIQUE_SERVICES)
WARMUP_DUPLICATE_PROBE_COUNT = WARMUP_PROBE_COUNT - WARMUP_UNIQUE_SERVICE_COUNT
WARMUP_ROUND_ONE_EXPECTED = {
    "builds": WARMUP_UNIQUE_SERVICE_COUNT,
    "entries": WARMUP_UNIQUE_SERVICE_COUNT,
    "hits": WARMUP_DUPLICATE_PROBE_COUNT,
}
WARMUP_ROUND_TWO_EXPECTED = {
    "builds": WARMUP_UNIQUE_SERVICE_COUNT,
    "entries": WARMUP_UNIQUE_SERVICE_COUNT,
    "hits": WARMUP_DUPLICATE_PROBE_COUNT + WARMUP_PROBE_COUNT,
}
WARMUP_CLEANUP_PATH = "/_internal/cleanup?timeout=10000"
# The second force=1 round replaces the first round's workers in place.
# Cleanup therefore observes one live worker per probe, while the first-round
# workers have already been counted in retiredUserWorkersCount.
WARMUP_EXPECTED_RETIRED_WORKERS = WARMUP_PROBE_COUNT
WARMUP_CLEANUP_SETTLE_SECONDS = 10
WARMUP_CLEANUP_MAX_SECONDS = 25


def normalized_environment(values, label):
    """Return a unique NAME/value map suitable for canonical hashing."""
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise RuntimeError(f"{label} environment is invalid")
    environment = {}
    for value in values:
        if "=" not in value:
            raise RuntimeError(f"{label} environment contains an invalid entry")
        name, item = value.split("=", 1)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise RuntimeError(f"{label} environment contains an invalid name")
        if name in environment:
            raise RuntimeError(f"{label} environment contains a duplicate name")
        environment[name] = item
    return environment


def canonical_environment_sha256(environment):
    encoded = json.dumps(
        sorted(environment.items()), ensure_ascii=False, separators=(",", ":"),
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def candidate_environment_proof(values, required_environment):
    """Return a value-free proof of the complete candidate environment."""
    environment = normalized_environment(values, "candidate")
    if type(required_environment) is not dict:
        raise RuntimeError("candidate required environment contract is invalid")
    required_value_sha256 = {}
    for name, expected in required_environment.items():
        if environment.get(name) != expected:
            raise RuntimeError(
                f"candidate required environment {name} differs from the launch contract"
            )
        required_value_sha256[name] = hashlib.sha256(expected.encode()).hexdigest()
    return {
        "canonical_sha256": canonical_environment_sha256(environment),
        "entry_count": len(environment),
        "names": sorted(environment),
        "required_value_sha256": required_value_sha256,
    }


CANDIDATE_ENTRYPOINT = ["/usr/local/bin/edge-runtime"]
CANDIDATE_COMMAND = [
    "start", "--main-service", "/app/functions/main",
    "--event-worker", "/app/functions/events", "--port", "9000",
    "--max-parallelism", "8", "--graceful-exit-timeout", "15",
    "--state-dir", "/var/lib/go-edge-runtime",
]
CANDIDATE_WORKING_DIR = "/app"
CANDIDATE_USER = "0:0"
CANDIDATE_READONLY_ROOTFS = True
CANDIDATE_CAP_DROP = ["ALL"]
CANDIDATE_CAP_ADD = [
    "CHOWN", "DAC_OVERRIDE", "KILL", "NET_ADMIN", "SETGID", "SETUID",
]
CANDIDATE_PRIVILEGED = False
CANDIDATE_SECURITY_OPT = ["no-new-privileges=true"]
CANDIDATE_TMPFS = {
    "/run": "rw,nosuid,nodev,noexec,mode=0755,size=16m",
    "/tmp": "rw,nosuid,nodev,exec,mode=1777,size=512m",
}
CANDIDATE_AI_CACHE_DIR = "/tmp/go-edge-ai-cache"
CANDIDATE_STATE_DIR = "/var/lib/go-edge-runtime"
RELEASE_SOAK_RUN_LABEL = "go-edge.release-soak"
RELEASE_SOAK_GENERATION_LABEL = "go-edge.release-soak-generation"
RELEASE_SOAK_KIND_LABEL = "go-edge.release-soak-kind"
RELEASE_SOAK_OWNERSHIP_LABEL = "go-edge.release-soak-ownership"
CANDIDATE_CONTAINER_KIND = "candidate"
CANDIDATE_STATE_VOLUME_KIND = "candidate-state"
REQUIRED_STABLE_DOCUMENTS = (
    "docs/PRODUCTION_RELEASE_GATE.md",
    "docs/COMPATIBILITY.md",
    "docs/MULTI_TENANT_ISOLATION.md",
    "docs/S3_AWS_MATRIX.md",
)
STATE_VOLUME_MAX_BYTES = 2 * 1024 ** 3
STATE_VOLUME_MAX_INODES = 100_000
STATE_VOLUME_DRIVER_OPTIONS = {
    "type": "tmpfs",
    "device": "tmpfs",
    "o": f"size={STATE_VOLUME_MAX_BYTES},nr_inodes={STATE_VOLUME_MAX_INODES}",
}
STATE_VOLUME_MAX_STEADY_GROWTH_BYTES = 256 * 1024 ** 2
STATE_VOLUME_MAX_STEADY_GROWTH_INODES = 10_000
RESOURCE_WINDOW_COUNT = 5
HOST_RESOURCE_GROWTH_LIMITS = {
    "goroutines": (50, .50),
    "open_fds": (32, .25),
    "os_threads": (16, .50),
    "heap_alloc_bytes": (128 * 1024 ** 2, .75),
    "sys_bytes": (192 * 1024 ** 2, .50),
}
HOST_RESOURCE_HIGH_WATER_LIMITS = {
    "goroutines": 512,
    "open_fds": 512,
    "os_threads": 128,
    "heap_alloc_bytes": 512 * 1024 ** 2,
    "sys_bytes": 768 * 1024 ** 2,
}
PROCESS_RESOURCE_GROWTH_LIMITS = {
    "rss_bytes": (256 * 1024 ** 2, .75),
    "count": (32, .50),
    "worker_uid_65532": (32, .50),
}
PROCESS_RESOURCE_HIGH_WATER_LIMITS = {
    "rss_bytes": 896 * 1024 ** 2,
    "count": 192,
    "worker_uid_65532": 64,
}
PROCESS_RSS_HIGH_WATER_BYTES = PROCESS_RESOURCE_HIGH_WATER_LIMITS["rss_bytes"]
PROCESS_OBSERVATION_RETRIES = 3
PROCESS_OBSERVATION_RETRY_DELAY_SECONDS = 0.05
TMPFS_ACCOUNTED_BYTES = 512 * MIB + 16 * MIB
STATIC_MEMORY_BUDGET_BYTES = (
    STATE_VOLUME_MAX_BYTES
    + TMPFS_ACCOUNTED_BYTES
    + MEMORY_SAFETY_BYTES
    + PROCESS_RSS_HIGH_WATER_BYTES
)
ACTIVE_USER_WORKER_GROWTH_LIMIT = (8, .50)
ACTIVE_USER_WORKER_HIGH_WATER_LIMIT = 32
# The fixed churn scenario performs a global zero-idle cleanup every 15s. One
# sweep can retire several bounded service pools at once, so adjacent samples
# may legitimately observe a short burst above 4/s. Live worker, PID and RSS
# high-water checks independently reject retained-resource growth.
RETIRED_USER_WORKER_RATE_LIMIT_PER_SECOND = 5.0
HOST_DIAGNOSTICS_FRESHNESS_LIMIT_SECONDS = 15.0
HOST_DIAGNOSTIC_FIELDS = {
    "timestamp", "uptime_ms", "pid", "goroutines", "cgo_calls",
    "heap_alloc_bytes", "heap_sys_bytes", "stack_inuse_bytes", "sys_bytes",
    "gc_count", "open_fds", "os_threads",
}
DOCKER_STATS_FIELDS = {
    "BlockIO", "CPUPerc", "Container", "ID", "MemPerc", "MemUsage", "Name",
    "NetIO", "PIDs",
}
RUNTIME_METRIC_FIELDS = {
    "activeUserWorkersCount", "eventWorkerHeapStats", "handledRequestsCount",
    "mainWorkerHeapStats", "receivedRequestsCount", "retiredUserWorkersCount",
    "compiledCache",
}
RUNTIME_HEAP_FIELDS = {
    "doesZapGarbage", "externalMemory", "heapSizeLimit", "mallocedMemory",
    "numberOfDetachedContexts", "numberOfNativeContexts", "peakMallocedMemory",
    "totalAvailableSize", "totalGlobalHandlesSize", "totalHeapSize",
    "totalHeapSizeExecutable", "totalPhysicalSize", "usedGlobalHandlesSize",
    "usedHeapSize",
}


def state_volume_name(run_id, generation):
    """Return the deterministic state volume name for one candidate generation."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", run_id or ""):
        raise ValueError("run ID is invalid for a state volume")
    if type(generation) is not int or generation <= 0:
        raise ValueError("state volume generation must be a positive integer")
    return f"go-edge-release-soak-state-{run_id.lower()}-{generation}"


def stable_host_diagnostics(path, observation_started, attempts=3):
    """Read one inode-stable diagnostics snapshot and bind its observation time."""
    path = Path(path)
    for _ in range(attempts):
        try:
            before = path.stat()
            raw = path.read_text()
            after = path.stat()
        except FileNotFoundError:
            continue
        before_identity = (
            before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
        )
        after_identity = (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
        )
        if before_identity != after_identity:
            continue
        host = json.loads(raw)
        observed_wall = time.time()
        observed_monotonic = time.monotonic()
        return {
            "host": host,
            "timestamp": utc(observed_wall),
            "elapsed_seconds": max(0, observed_monotonic - observation_started),
            "host_diagnostics_age_seconds": observed_wall - after.st_mtime,
        }
    raise RuntimeError(
        f"host diagnostics changed during {attempts} snapshot attempts"
    )


def candidate_runtime_expectations(
    s3_bucket, diagnostics_interval, functions_source, diagnostics_source,
    state_volume, state_mountpoint_sha256=None,
):
    """Return the source-bound runtime settings used for every soak candidate."""
    return {
        "init": True,
        "entrypoint": list(CANDIDATE_ENTRYPOINT),
        "command": list(CANDIDATE_COMMAND),
        "working_dir": CANDIDATE_WORKING_DIR,
        "user": CANDIDATE_USER,
        "readonly_rootfs": CANDIDATE_READONLY_ROOTFS,
        "cap_drop": list(CANDIDATE_CAP_DROP),
        "privileged": CANDIDATE_PRIVILEGED,
        "security_opt": list(CANDIDATE_SECURITY_OPT),
        "tmpfs": dict(CANDIDATE_TMPFS),
        "volume_nocopy": {
            "type": "volume",
            "source": state_volume,
            "target": CANDIDATE_STATE_DIR,
            "read_only": False,
            "no_copy": True,
        },
        "required_environment": {
            "S3FS_TEST_BUCKET": s3_bucket,
            "EDGE_RUNTIME_LOOPBACK_POLICY": "required",
            "EDGE_RUNTIME_DIAGNOSTICS_FILE": "/diagnostics/host.json",
            "EDGE_RUNTIME_DIAGNOSTICS_INTERVAL": diagnostics_interval,
            "EXT_AI_CACHE_DIR": CANDIDATE_AI_CACHE_DIR,
        },
        "cap_add": list(CANDIDATE_CAP_ADD),
        "mounts": sorted((
            {
                "type": "bind",
                "source": str(Path(functions_source).resolve()),
                "destination": "/app/functions",
                "mode": "ro",
                "rw": False,
                "propagation": "rprivate",
            },
            {
                "type": "bind",
                "source": str(Path(diagnostics_source).resolve()),
                "destination": "/diagnostics",
                "mode": "",
                "rw": True,
                "propagation": "rprivate",
            },
            {
                "type": "volume",
                "name": state_volume,
                "driver": "local",
                "source_sha256": state_mountpoint_sha256,
                "destination": CANDIDATE_STATE_DIR,
                "mode": "z",
                "rw": True,
                "propagation": "",
            },
        ), key=lambda row: row["destination"]),
    }


def candidate_launch_command(
    *, name, run_id, generation, ownership_nonce, network, cpus, memory,
    memory_swap, pids_limit, diagnostics_dir, diagnostics_interval, volume_name,
    s3_bucket, image_id,
):
    """Build the fixed candidate argv so its memory contract is directly testable."""
    return [
        "run", "-d", "--init", "--name", name,
        "--label", f"{RELEASE_SOAK_RUN_LABEL}={run_id}",
        "--label", f"{RELEASE_SOAK_GENERATION_LABEL}={generation}",
        "--label", f"{RELEASE_SOAK_KIND_LABEL}={CANDIDATE_CONTAINER_KIND}",
        "--label", f"{RELEASE_SOAK_OWNERSHIP_LABEL}={ownership_nonce}",
        "--network", network,
        "--user", CANDIDATE_USER, "--read-only",
        "--cap-drop", "ALL",
        *[
            value
            for capability in CANDIDATE_CAP_ADD
            for value in ("--cap-add", capability)
        ],
        "--security-opt", CANDIDATE_SECURITY_OPT[0],
        "--tmpfs", f"/run:{CANDIDATE_TMPFS['/run']}",
        "--tmpfs", f"/tmp:{CANDIDATE_TMPFS['/tmp']}",
        "--cpus", cpus, "--memory", memory, "--memory-swap", memory_swap,
        "--pids-limit", str(pids_limit), "-p", "127.0.0.1::9000",
        "-v", f"{ROOT / 'integration/functions'}:/app/functions:ro",
        "-v", f"{diagnostics_dir}:/diagnostics",
        "--mount", (
            f"type=volume,source={volume_name},target={CANDIDATE_STATE_DIR},volume-nocopy"
        ),
        "-e", f"S3FS_TEST_BUCKET={s3_bucket}",
        "-e", "EDGE_RUNTIME_LOOPBACK_POLICY=required",
        "-e", "EDGE_RUNTIME_DIAGNOSTICS_FILE=/diagnostics/host.json",
        "-e", f"EDGE_RUNTIME_DIAGNOSTICS_INTERVAL={diagnostics_interval}",
        "-e", f"EXT_AI_CACHE_DIR={CANDIDATE_AI_CACHE_DIR}",
        image_id, *CANDIDATE_COMMAND,
    ]


def _contract_value(expected, actual):
    return {"expected": expected, "actual": actual, "consistent": True}


def attempt_journal_evidence(journal, operation_limit=None):
    """Recompute per-scenario counters, timing and latency from attempt events."""
    if not isinstance(journal, list) or not journal:
        return None
    required = {
        "admitted_elapsed_seconds", "finished_elapsed_seconds", "success", "latency_ms",
    }
    for row in journal:
        if type(row) is not dict or set(row) != required:
            return None
        admitted = row.get("admitted_elapsed_seconds")
        finished = row.get("finished_elapsed_seconds")
        latency = row.get("latency_ms")
        if (
            type(admitted) not in (int, float) or not math.isfinite(admitted) or admitted < 0
            or type(finished) not in (int, float) or not math.isfinite(finished)
            or finished < admitted
            or type(latency) not in (int, float) or not math.isfinite(latency) or latency < 0
            or type(row.get("success")) is not bool
            or abs(latency - (finished - admitted) * 1000)
            > ATTEMPT_LATENCY_TOLERANCE_MS
            or (
                operation_limit is not None
                and finished - admitted > operation_limit
            )
        ):
            return None
    admissions = [row["admitted_elapsed_seconds"] for row in journal]
    finishes = [row["finished_elapsed_seconds"] for row in journal]
    if (
        any(after < before for before, after in zip(admissions, admissions[1:]))
        or any(after < before for before, after in zip(finishes, finishes[1:]))
        or any(
            next_admitted < previous_finished
            for previous_finished, next_admitted in zip(finishes, admissions[1:])
        )
    ):
        return None
    latency = {
        "count": len(journal),
        "sum": 0.0,
        "min": None,
        "max": None,
        "buckets": {str(value): 0 for value in BUCKETS_MS},
        "overflow": 0,
    }
    for row in journal:
        value = row["latency_ms"]
        latency["sum"] += value
        latency["min"] = value if latency["min"] is None else min(latency["min"], value)
        latency["max"] = value if latency["max"] is None else max(latency["max"], value)
        for bucket in BUCKETS_MS:
            if value <= bucket:
                latency["buckets"][str(bucket)] += 1
                break
        else:
            latency["overflow"] += 1
    successes = sum(row["success"] is True for row in journal)
    maximum_gap = max(
        (after - before for before, after in zip(admissions, admissions[1:])),
        default=0.0,
    )
    return {
        "attempts": len(journal),
        "successes": successes,
        "failures": len(journal) - successes,
        "admission_elapsed_seconds": admissions,
        "first_admitted_elapsed_seconds": admissions[0],
        "last_admitted_elapsed_seconds": admissions[-1],
        "last_finished_elapsed_seconds": finishes[-1],
        "last_operation_seconds": finishes[-1] - admissions[-1],
        "max_operation_seconds": max(
            finished - admitted for admitted, finished in zip(admissions, finishes)
        ),
        "max_admission_gap_seconds": maximum_gap,
        "latency_ms": latency,
    }


def resource_series_evidence(rows, section, field, growth_limit, high_water_limit):
    """Summarize a nonnegative counter/gauge across the full generation."""
    values = []
    for row in rows:
        section_value = row.get(section)
        value = section_value.get(field) if type(section_value) is dict else None
        if type(value) is not int or value < 0:
            return {
                "first_median": None, "last_median": None, "delta": None,
                "limit": None, "high_water": None,
                "high_water_limit": high_water_limit, "window_medians": [],
                "max_window_growth": None, "window_growth_limit": None,
                "pass": False,
            }
        values.append(value)
    if not values:
        return {
            "first_median": None, "last_median": None, "delta": None,
            "limit": None, "high_water": None,
            "high_water_limit": high_water_limit, "window_medians": [],
            "max_window_growth": None, "window_growth_limit": None,
            "pass": False,
        }
    width = max(1, len(values) // RESOURCE_WINDOW_COUNT)
    before = Soak.median(values[:width])
    after = Soak.median(values[-width:])
    absolute, ratio = growth_limit
    limit = max(absolute, before * ratio)
    window_count = min(RESOURCE_WINDOW_COUNT, len(values))
    windows = [
        values[index * len(values) // window_count:(index + 1) * len(values) // window_count]
        for index in range(window_count)
    ]
    window_medians = [Soak.median(window) for window in windows]
    low = window_medians[0]
    max_window_growth = 0
    for value in window_medians[1:]:
        max_window_growth = max(max_window_growth, value - low)
        low = min(low, value)
    delta = after - before
    high_water = max(values)
    passed = (
        delta <= limit
        and high_water <= high_water_limit
        and max_window_growth <= limit
    )
    return {
        "first_median": before, "last_median": after, "delta": delta,
        "limit": limit, "high_water": high_water,
        "high_water_limit": high_water_limit,
        "window_medians": window_medians,
        "max_window_growth": max_window_growth,
        "window_growth_limit": limit,
        "pass": passed,
    }


def retired_worker_rate_evidence(rows):
    """Treat retired workers as a cumulative event counter, not a live gauge."""
    points = []
    for row in rows:
        elapsed = row.get("elapsed_seconds")
        runtime = row.get("runtime")
        value = runtime.get("retiredUserWorkersCount") if type(runtime) is dict else None
        if (
            type(elapsed) not in (int, float) or isinstance(elapsed, bool)
            or not math.isfinite(elapsed) or elapsed < 0
            or type(value) is not int or value < 0
        ):
            return {
                "first": None, "last": None, "monotonic": False,
                "max_rate_per_second": None, "overall_rate_per_second": None,
                "rate_limit_per_second": RETIRED_USER_WORKER_RATE_LIMIT_PER_SECOND,
                "pass": False,
            }
        points.append((elapsed, value))
    monotonic = bool(points) and all(
        after_time > before_time and after_value >= before_value
        for (before_time, before_value), (after_time, after_value)
        in zip(points, points[1:])
    )
    rates = [
        (after_value - before_value) / (after_time - before_time)
        for (before_time, before_value), (after_time, after_value)
        in zip(points, points[1:])
        if after_time > before_time
    ]
    span = points[-1][0] - points[0][0] if len(points) > 1 else 0
    overall = (
        (points[-1][1] - points[0][1]) / span if span > 0 else 0.0
    )
    maximum = max(rates, default=0.0)
    passed = (
        monotonic
        and maximum <= RETIRED_USER_WORKER_RATE_LIMIT_PER_SECOND
        and overall <= RETIRED_USER_WORKER_RATE_LIMIT_PER_SECOND
    )
    return {
        "first": points[0][1] if points else None,
        "last": points[-1][1] if points else None,
        "monotonic": monotonic,
        "max_rate_per_second": maximum,
        "overall_rate_per_second": overall,
        "rate_limit_per_second": RETIRED_USER_WORKER_RATE_LIMIT_PER_SECOND,
        "pass": passed,
    }


def requested_nano_cpus(value):
    try:
        cpus = Decimal(str(value))
        nano_cpus = cpus * Decimal(1_000_000_000)
    except (InvalidOperation, ValueError) as error:
        raise ValueError(f"invalid Docker CPU limit: {value!r}") from error
    if cpus <= 0 or nano_cpus != nano_cpus.to_integral_value():
        raise ValueError(f"invalid Docker CPU limit: {value!r}")
    return int(nano_cpus)


def requested_memory_bytes(value):
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kmgtpe]?)(?:i?b)?\s*", str(value), re.I)
    if not match:
        raise ValueError(f"invalid Docker memory limit: {value!r}")
    try:
        amount = Decimal(match.group(1))
    except InvalidOperation as error:
        raise ValueError(f"invalid Docker memory limit: {value!r}") from error
    multiplier = 1024 ** " kmgtpe".index(match.group(2).lower())
    size = amount * multiplier
    if amount <= 0 or size != size.to_integral_value():
        raise ValueError(f"invalid Docker memory limit: {value!r}")
    return int(size)


def static_memory_budget_evidence(memory_bytes, memory_swap_bytes):
    """Recompute the fixed worst-case candidate memory budget."""
    values = (memory_bytes, memory_swap_bytes)
    if any(type(value) is not int or value <= 0 for value in values):
        raise ValueError("candidate memory limits must be positive integers")
    components = {
        "state_tmpfs_bytes": STATE_VOLUME_MAX_BYTES,
        "work_tmpfs_bytes": 512 * MIB,
        "run_tmpfs_bytes": 16 * MIB,
        "safety_bytes": MEMORY_SAFETY_BYTES,
        "process_rss_high_water_bytes": PROCESS_RSS_HIGH_WATER_BYTES,
    }
    total = sum(components.values())
    checks = {
        "fixed_memory_limit": memory_bytes == CANDIDATE_MEMORY_BYTES,
        "memory_swap_equals_memory": memory_swap_bytes == memory_bytes,
        "static_budget_within_limit": total <= memory_bytes,
        "expected_static_budget": total == 3984 * MIB,
    }
    return {
        "components": components,
        "total_bytes": total,
        "memory_limit_bytes": memory_bytes,
        "memory_swap_limit_bytes": memory_swap_bytes,
        "headroom_bytes": memory_bytes - total,
        "checks": checks,
        "pass": all(checks.values()),
    }


def _read_regular_nofollow(path, label):
    """Read one regular file without following its final path component."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise RuntimeError(f"cannot safely open {label}") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise RuntimeError(f"{label} is not a regular file")
        chunks = []
        while True:
            chunk = os.read(descriptor, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            if sum(map(len, chunks)) > 1024 * 1024:
                raise RuntimeError(f"{label} is unexpectedly large")
        try:
            return b"".join(chunks).decode("utf-8")
        except UnicodeDecodeError as error:
            raise RuntimeError(f"{label} is not UTF-8") from error
    finally:
        os.close(descriptor)


def _safe_directory_beneath(root, relative, label):
    """Resolve a directory lexically beneath root and reject every symlink."""
    root = Path(root)
    relative = PurePosixPath(relative)
    if relative.is_absolute() or any(part in ("", ".", "..") for part in relative.parts):
        raise RuntimeError(f"{label} path is invalid")
    try:
        root_metadata = root.lstat()
    except OSError as error:
        raise RuntimeError(f"{label} root is unavailable") from error
    if stat.S_ISLNK(root_metadata.st_mode) or not stat.S_ISDIR(root_metadata.st_mode):
        raise RuntimeError(f"{label} root is not a real directory")
    current = root
    for part in relative.parts:
        current = current / part
        try:
            metadata = current.lstat()
        except OSError as error:
            raise RuntimeError(f"{label} directory is unavailable") from error
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise RuntimeError(f"{label} directory is not a real directory")
    try:
        current.relative_to(root)
    except ValueError as error:
        raise RuntimeError(f"{label} escaped its root") from error
    return current


def locate_cgroup_v2(init_pid, proc_root=Path("/proc"), cgroup_root=Path("/sys/fs/cgroup")):
    """Locate one process' unified cgroup without accepting path traversal."""
    if type(init_pid) is not int or init_pid <= 0:
        raise RuntimeError("candidate init PID is invalid")
    proc_pid = _safe_directory_beneath(proc_root, str(init_pid), "proc PID")
    raw = _read_regular_nofollow(proc_pid / "cgroup", "proc cgroup")
    lines = raw.splitlines()
    if len(lines) != 1 or not lines[0].startswith("0::/"):
        raise RuntimeError("candidate is not in one cgroup v2 hierarchy")
    relative_text = lines[0][4:]
    if not relative_text or "\x00" in relative_text:
        raise RuntimeError("candidate cgroup v2 path is invalid")
    relative = PurePosixPath(relative_text)
    directory = _safe_directory_beneath(cgroup_root, relative, "cgroup v2")
    return directory, relative.as_posix()


def _parse_nonnegative_text(raw, label):
    value = raw.strip()
    if re.fullmatch(r"(?:0|[1-9]\d*)", value) is None:
        raise RuntimeError(f"{label} is not a nonnegative integer")
    return int(value)


def _parse_named_counters(raw, expected, label, allow_extra=False):
    values = {}
    for line in raw.splitlines():
        match = re.fullmatch(r"([a-z][a-z0-9_]*) (0|[1-9]\d*)", line)
        if match is None or match.group(1) in values:
            raise RuntimeError(f"{label} fields are invalid")
        values[match.group(1)] = int(match.group(2))
    if (not allow_extra and set(values) != set(expected)) or not set(expected) <= set(values):
        raise RuntimeError(f"{label} fields are incomplete")
    return {name: values[name] for name in sorted(expected)}


def read_cgroup_memory(
    init_pid, *, proc_root=Path("/proc"), cgroup_root=Path("/sys/fs/cgroup"),
    expected_relative=None,
):
    """Read a strict cgroup-v2 memory projection for a container init PID."""
    directory, relative = locate_cgroup_v2(init_pid, proc_root, cgroup_root)
    if expected_relative is not None and relative != expected_relative:
        raise RuntimeError("candidate cgroup v2 identity drifted")
    names = {
        "current_bytes": "memory.current",
        "peak_bytes": "memory.peak",
        "max_bytes": "memory.max",
        "swap_current_bytes": "memory.swap.current",
        "swap_max_bytes": "memory.swap.max",
    }
    result = {
        field: _parse_nonnegative_text(
            _read_regular_nofollow(directory / filename, filename), filename,
        )
        for field, filename in names.items()
    }
    result["events"] = _parse_named_counters(
        _read_regular_nofollow(directory / "memory.events", "memory.events"),
        CGROUP_EVENT_FIELDS, "memory.events",
    )
    result["events_local"] = _parse_named_counters(
        _read_regular_nofollow(
            directory / "memory.events.local", "memory.events.local",
        ),
        CGROUP_EVENT_FIELDS, "memory.events.local",
    )
    result["memory_stat"] = _parse_named_counters(
        _read_regular_nofollow(directory / "memory.stat", "memory.stat"),
        CGROUP_STAT_FIELDS, "memory.stat", allow_extra=True,
    )
    result.update({
        "version": 2,
        "path_relative": relative,
        "path_sha256": hashlib.sha256(relative.encode()).hexdigest(),
    })
    return result


def _parent_relative_for_child(child_relative):
    try:
        child = PurePosixPath(child_relative)
    except (TypeError, ValueError) as error:
        raise RuntimeError("candidate child cgroup path is invalid") from error
    if (
        not isinstance(child_relative, str)
        or not child_relative
        or child.is_absolute()
        or any(part in ("", ".", "..") for part in child.parts)
        or len(child.parts) < 2
        or child.as_posix() != child_relative
    ):
        raise RuntimeError("candidate child cgroup path is invalid")
    parent = child.parent.as_posix()
    if parent != CGROUP_PARENT_RELATIVE:
        raise RuntimeError(
            "candidate cgroup parent differs from the dedicated host contract"
        )
    return child, parent


def _candidate_cgroup_relative(container_id):
    if (
        type(container_id) is not str
        or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
    ):
        raise RuntimeError("candidate container ID is invalid for cgroup identity")
    return f"{CGROUP_PARENT_RELATIVE}/docker-{container_id}.scope"


def read_parent_cgroup_events(
    child_relative, *, cgroup_root=Path("/sys/fs/cgroup"), expected_parent=None,
):
    """Read hierarchical events from the persistent parent of one child cgroup."""
    _, parent = _parent_relative_for_child(child_relative)
    if expected_parent is not None and parent != expected_parent:
        raise RuntimeError("candidate parent cgroup identity drifted")
    directory = _safe_directory_beneath(cgroup_root, parent, "parent cgroup v2")
    events = _parse_named_counters(
        _read_regular_nofollow(directory / "memory.events", "parent memory.events"),
        CGROUP_EVENT_FIELDS, "parent memory.events",
    )
    return {
        "version": 2,
        "path_relative": parent,
        "path_sha256": hashlib.sha256(parent.encode()).hexdigest(),
        "events": events,
        "observed_at": utc(),
    }


def cgroup_child_absence_evidence(
    child_relative, *, cgroup_root=Path("/sys/fs/cgroup"),
):
    """Prove one direct child is absent beneath its nofollow-opened parent."""
    child, parent = _parent_relative_for_child(child_relative)
    directory = _safe_directory_beneath(cgroup_root, parent, "parent cgroup v2")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_DIRECTORY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(directory, flags)
    except OSError as error:
        raise RuntimeError("cannot safely open parent cgroup v2") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISDIR(metadata.st_mode):
            raise RuntimeError("parent cgroup v2 is not a real directory")
        try:
            os.stat(child.name, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            absent = True
        except OSError as error:
            raise RuntimeError("cannot safely inspect candidate child cgroup") from error
        else:
            absent = False
    finally:
        os.close(descriptor)
    return {
        "path_relative": child.as_posix(),
        "path_sha256": hashlib.sha256(child.as_posix().encode()).hexdigest(),
        "absent": absent,
        "observed_at": utc(),
    }


def read_host_meminfo(path=Path("/proc/meminfo")):
    """Read the exact host capacity fields used by the admission contract."""
    raw = _read_regular_nofollow(Path(path), "host meminfo")
    wanted = {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}
    values = {}
    for line in raw.splitlines():
        match = re.fullmatch(r"([A-Za-z_()]+):\s+(\d+) kB", line)
        if match is None:
            continue
        if match.group(1) in wanted:
            if match.group(1) in values:
                raise RuntimeError("host meminfo contains duplicate fields")
            values[match.group(1)] = int(match.group(2)) * 1024
    if set(values) != wanted:
        raise RuntimeError("host meminfo fields are incomplete")
    if (
        values["MemAvailable"] > values["MemTotal"]
        or values["SwapFree"] > values["SwapTotal"]
    ):
        raise RuntimeError("host meminfo values are inconsistent")
    return {
        "mem_total_bytes": values["MemTotal"],
        "mem_available_bytes": values["MemAvailable"],
        "swap_total_bytes": values["SwapTotal"],
        "swap_free_bytes": values["SwapFree"],
        "observed_at": utc(),
    }


def compiled_cache_metric(value):
    """Validate the exact compiled executable cache metric schema."""
    if type(value) is not dict or set(value) != COMPILED_CACHE_FIELDS:
        raise RuntimeError("compiled cache metric fields are invalid")
    if any(type(value.get(name)) is not int or value[name] < 0 for name in value):
        raise RuntimeError("compiled cache metric values are invalid")
    if (
        value["maxBytes"] != COMPILED_CACHE_MAX_BYTES
        or value["bytes"] > value["maxBytes"]
        or value["maxActiveCompiles"] < value["activeCompiles"]
    ):
        raise RuntimeError("compiled cache metric limits are invalid")
    return dict(value)


def valid_host_memory_evidence(value):
    fields = {
        "mem_total_bytes", "mem_available_bytes", "swap_total_bytes",
        "swap_free_bytes", "observed_at",
    }
    return (
        type(value) is dict
        and set(value) == fields
        and all(
            type(value.get(name)) is int and value[name] >= 0
            for name in fields - {"observed_at"}
        )
        and value["mem_total_bytes"] > 0
        and value["mem_available_bytes"] <= value["mem_total_bytes"]
        and value["swap_free_bytes"] <= value["swap_total_bytes"]
        and valid_utc_timestamp(value.get("observed_at"))
    )


def valid_cgroup_memory_evidence(value):
    fields = {
        "version", "path_relative", "path_sha256", "current_bytes",
        "peak_bytes", "max_bytes", "swap_current_bytes", "swap_max_bytes",
        "events", "events_local", "memory_stat",
    }
    if type(value) is not dict or set(value) != fields or value.get("version") != 2:
        return False
    relative = value.get("path_relative")
    try:
        pure = PurePosixPath(relative)
    except (TypeError, ValueError):
        return False
    if (
        not isinstance(relative, str) or not relative
        or pure.is_absolute()
        or any(part in ("", ".", "..") for part in pure.parts)
        or value.get("path_sha256") != hashlib.sha256(relative.encode()).hexdigest()
    ):
        return False
    integer_fields = {
        "current_bytes", "peak_bytes", "max_bytes", "swap_current_bytes",
        "swap_max_bytes",
    }
    if any(type(value.get(name)) is not int or value[name] < 0 for name in integer_fields):
        return False
    for section, expected in (
        ("events", CGROUP_EVENT_FIELDS),
        ("events_local", CGROUP_EVENT_FIELDS),
        ("memory_stat", CGROUP_STAT_FIELDS),
    ):
        counters = value.get(section)
        if (
            type(counters) is not dict or set(counters) != set(expected)
            or any(type(item) is not int or item < 0 for item in counters.values())
        ):
            return False
    return True


def valid_parent_cgroup_events(value):
    fields = {"version", "path_relative", "path_sha256", "events", "observed_at"}
    return (
        type(value) is dict
        and set(value) == fields
        and value.get("version") == 2
        and value.get("path_relative") == CGROUP_PARENT_RELATIVE
        and value.get("path_sha256")
        == hashlib.sha256(CGROUP_PARENT_RELATIVE.encode()).hexdigest()
        and type(value.get("events")) is dict
        and set(value["events"]) == set(CGROUP_EVENT_FIELDS)
        and all(type(item) is int and item >= 0 for item in value["events"].values())
        and valid_utc_timestamp(value.get("observed_at"))
    )


def valid_cgroup_child_absence(value, child_relative):
    try:
        child, _ = _parent_relative_for_child(child_relative)
    except RuntimeError:
        return False
    return (
        type(value) is dict
        and set(value) == {"path_relative", "path_sha256", "absent", "observed_at"}
        and value.get("path_relative") == child.as_posix()
        and value.get("path_sha256")
        == hashlib.sha256(child.as_posix().encode()).hexdigest()
        and value.get("absent") is True
        and valid_utc_timestamp(value.get("observed_at"))
    )


def memory_lifecycle_closure_checks(value, baseline_sample, container):
    """Recompute the parent-cgroup closure contract from persisted raw fields."""
    failed = {
        "schema_and_identity": False,
        "baseline_bound": False,
        "child_cgroup_absent": False,
        "parent_identity_stable": False,
        "events_monotonic": False,
        "critical_event_deltas_zero": False,
        "observed_after_shutdown": False,
    }
    fields = {
        "generation", "container", "container_id", "init_pid",
        "parent_events_baseline", "child_cgroup_absence",
        "parent_events_final", "event_deltas", "checks", "pass",
        "observed_at", "observed_elapsed_seconds",
    }
    if (
        type(value) is not dict
        or set(value) != fields
        or type(baseline_sample) is not dict
        or type(container) is not dict
    ):
        return failed
    child = baseline_sample.get("cgroup")
    if not valid_cgroup_memory_evidence(child):
        return failed
    try:
        expected_child_relative = _candidate_cgroup_relative(
            value.get("container_id")
        )
    except RuntimeError:
        expected_child_relative = None
    baseline = value.get("parent_events_baseline")
    final = value.get("parent_events_final")
    deltas = value.get("event_deltas")
    elapsed = value.get("observed_elapsed_seconds")
    shutdown_elapsed = container.get("shutdown_started_elapsed_seconds")
    baseline_elapsed = baseline_sample.get("elapsed_seconds")
    failed["schema_and_identity"] = (
        type(value.get("generation")) is int
        and value["generation"] >= 1
        and type(value.get("container")) is str
        and bool(value["container"])
        and type(value.get("container_id")) is str
        and re.fullmatch(r"[0-9a-f]{64}", value["container_id"]) is not None
        and type(value.get("init_pid")) is int
        and value["init_pid"] > 0
        and value.get("generation") == container.get("generation")
        == baseline_sample.get("generation")
        and value.get("container") == container.get("name")
        == baseline_sample.get("container")
        and value.get("container_id") == baseline_sample.get("container_id")
        and value.get("init_pid") == baseline_sample.get("init_pid")
        and expected_child_relative is not None
        and child.get("path_relative") == expected_child_relative
        and valid_utc_timestamp(value.get("observed_at"))
        and type(elapsed) in (int, float)
        and not isinstance(elapsed, bool)
        and math.isfinite(elapsed)
        and elapsed >= 0
    )
    failed["baseline_bound"] = (
        valid_parent_cgroup_events(baseline)
        and baseline == baseline_sample.get("parent_events_baseline")
    )
    failed["child_cgroup_absent"] = valid_cgroup_child_absence(
        value.get("child_cgroup_absence"), child["path_relative"],
    )
    failed["parent_identity_stable"] = (
        valid_parent_cgroup_events(final)
        and valid_parent_cgroup_events(baseline)
        and final["path_relative"] == baseline["path_relative"]
        and final["path_sha256"] == baseline["path_sha256"]
    )
    if failed["parent_identity_stable"]:
        expected_deltas = {
            field: final["events"][field] - baseline["events"][field]
            for field in sorted(CGROUP_EVENT_FIELDS)
        }
        failed["events_monotonic"] = all(
            value >= 0 for value in expected_deltas.values()
        )
        failed["critical_event_deltas_zero"] = all(
            expected_deltas[field] == 0
            for field in CGROUP_ZERO_DELTA_EVENT_FIELDS
        )
        failed["schema_and_identity"] &= (
            type(deltas) is dict
            and set(deltas) == set(CGROUP_EVENT_FIELDS)
            and all(type(item) is int for item in deltas.values())
            and deltas == expected_deltas
        )
    baseline_wall = _utc_timestamp_value(
        baseline.get("observed_at") if type(baseline) is dict else None
    )
    shutdown_wall = _utc_timestamp_value(container.get("shutdown_started_at"))
    absence_value = value.get("child_cgroup_absence")
    absence_wall = _utc_timestamp_value(
        absence_value.get("observed_at")
        if type(absence_value) is dict else None
    )
    final_wall = _utc_timestamp_value(
        final.get("observed_at") if type(final) is dict else None
    )
    closure_wall = _utc_timestamp_value(value.get("observed_at"))
    wall_ordered = (
        all(item is not None for item in (
            baseline_wall, shutdown_wall, absence_wall, final_wall, closure_wall,
        ))
        and baseline_wall <= shutdown_wall
        and shutdown_wall <= absence_wall <= final_wall <= closure_wall
    )
    elapsed_ordered = (
        type(baseline_elapsed) in (int, float)
        and not isinstance(baseline_elapsed, bool)
        and math.isfinite(baseline_elapsed)
        and baseline_elapsed >= 0
        and type(shutdown_elapsed) in (int, float)
        and not isinstance(shutdown_elapsed, bool)
        and math.isfinite(shutdown_elapsed)
        and type(elapsed) in (int, float)
        and not isinstance(elapsed, bool)
        and math.isfinite(elapsed)
        and baseline_elapsed <= shutdown_elapsed <= elapsed
    )
    failed["observed_after_shutdown"] = wall_ordered and elapsed_ordered
    return failed


def warmup_contract_evidence():
    return {
        "probe_count": WARMUP_PROBE_COUNT,
        "service_identities": list(WARMUP_SERVICE_IDENTITIES),
        "unique_services": list(WARMUP_UNIQUE_SERVICES),
        "unique_service_count": WARMUP_UNIQUE_SERVICE_COUNT,
        "duplicate_probe_count": WARMUP_DUPLICATE_PROBE_COUNT,
        "round_one_expected": dict(WARMUP_ROUND_ONE_EXPECTED),
        "round_two_expected": dict(WARMUP_ROUND_TWO_EXPECTED),
        "second_round_expected_hit_delta": WARMUP_PROBE_COUNT,
        "cleanup_path": WARMUP_CLEANUP_PATH,
        "cleanup_expected_retired_workers": WARMUP_EXPECTED_RETIRED_WORKERS,
        "cleanup_max_seconds": WARMUP_CLEANUP_MAX_SECONDS,
    }


def warmup_evidence_checks(value):
    """Recompute warmup admission checks exclusively from raw evidence."""
    failed = {
        "probe_contract_exact": False,
        "two_serial_rounds": False,
        "round_one_builds_exact": False,
        "round_one_entries_exact": False,
        "round_one_hits_exact": False,
        "round_one_pending_zero": False,
        "round_one_active_zero": False,
        "round_one_max_active_bounded": False,
        "round_two_builds_exact": False,
        "round_two_entries_exact": False,
        "round_two_hits_exact": False,
        "second_round_hit_delta_exact": False,
        "round_two_pending_zero": False,
        "round_two_active_zero": False,
        "round_two_max_active_bounded": False,
        "compiled_bytes_bounded": False,
        "compiled_cache_limit_fixed": False,
        "cleanup_contract_exact": False,
        "cleanup_active_before_exact": False,
        "cleanup_retired_exact": False,
        "cleanup_active_after_zero": False,
        "cleanup_retired_delta_exact": False,
        "cleanup_cache_unchanged": False,
        "cleanup_request_counters_monotonic": False,
        "cleanup_processes_reaped": False,
        "cleanup_rss_bounded": False,
        "compiler_processes_zero": False,
        "state_quota_verified": False,
        "state_usage_bounded": False,
        "state_quota_remaining": False,
    }
    if type(value) is not dict:
        return failed
    failed["probe_contract_exact"] = (
        value.get("contract") == warmup_contract_evidence()
    )
    rounds = value.get("rounds")
    if not isinstance(rounds, list) or len(rounds) != 2:
        return failed
    caches = []
    rounds_valid = True
    for index, row in enumerate(rounds, 1):
        if type(row) is not dict or set(row) != {"round", "probes", "compiled_cache"}:
            rounds_valid = False
            continue
        probes = row.get("probes")
        if (
            type(row.get("round")) is not int
            or row.get("round") != index
            or not isinstance(probes, list)
            or len(probes) != len(WARMUP_PROBES)
        ):
            rounds_valid = False
        else:
            for probe, expected in zip(probes, WARMUP_PROBES):
                expected_name, expected_service, expected_path = expected[:3]
                if (
                    type(probe) is not dict
                    or set(probe) != {
                        "name", "service", "path", "status", "latency_ms",
                    }
                    or probe.get("name") != expected_name
                    or probe.get("service") != expected_service
                    or probe.get("path") != expected_path
                    or probe.get("status") != 200
                    or type(probe.get("latency_ms")) not in (int, float)
                    or isinstance(probe.get("latency_ms"), bool)
                    or not math.isfinite(probe["latency_ms"])
                    or probe["latency_ms"] < 0
                ):
                    rounds_valid = False
        try:
            caches.append(compiled_cache_metric(row.get("compiled_cache")))
        except RuntimeError:
            rounds_valid = False
    failed["two_serial_rounds"] = rounds_valid
    if len(caches) == 2:
        first, second = caches
        failed.update({
            "round_one_builds_exact": (
                first["builds"] == WARMUP_ROUND_ONE_EXPECTED["builds"]
            ),
            "round_one_entries_exact": (
                first["entries"] == WARMUP_ROUND_ONE_EXPECTED["entries"]
            ),
            "round_one_hits_exact": (
                first["hits"] == WARMUP_ROUND_ONE_EXPECTED["hits"]
            ),
            "round_one_pending_zero": first["pending"] == 0,
            "round_one_active_zero": first["activeCompiles"] == 0,
            "round_one_max_active_bounded": first["maxActiveCompiles"] <= 1,
            "round_two_builds_exact": (
                second["builds"] == WARMUP_ROUND_TWO_EXPECTED["builds"]
            ),
            "round_two_entries_exact": (
                second["entries"] == WARMUP_ROUND_TWO_EXPECTED["entries"]
            ),
            "round_two_hits_exact": (
                second["hits"] == WARMUP_ROUND_TWO_EXPECTED["hits"]
            ),
            "second_round_hit_delta_exact": (
                second["hits"] - first["hits"] == WARMUP_PROBE_COUNT
            ),
            "round_two_pending_zero": second["pending"] == 0,
            "round_two_active_zero": second["activeCompiles"] == 0,
            "round_two_max_active_bounded": second["maxActiveCompiles"] <= 1,
            "compiled_bytes_bounded": all(
                cache["bytes"] <= cache["maxBytes"] for cache in caches
            ),
            "compiled_cache_limit_fixed": all(
                cache["maxBytes"] == COMPILED_CACHE_MAX_BYTES for cache in caches
            ),
        })
    cleanup = value.get("cleanup")
    cleanup_schema = (
        type(cleanup) is dict
        and set(cleanup) == {
            "path", "expected_retired_workers", "status", "retired_workers",
            "started_at", "finished_at", "latency_ms", "runtime_before",
            "runtime_after", "processes_after", "processes_observed_at",
            "process_memory_sample_id",
            "started_elapsed_seconds", "finished_elapsed_seconds",
        }
        and cleanup.get("path") == WARMUP_CLEANUP_PATH
        and cleanup.get("expected_retired_workers")
        == WARMUP_EXPECTED_RETIRED_WORKERS
        and cleanup.get("status") == 200
        and type(cleanup.get("retired_workers")) is int
        and type(cleanup.get("latency_ms")) in (int, float)
        and not isinstance(cleanup.get("latency_ms"), bool)
        and math.isfinite(cleanup["latency_ms"])
        and cleanup["latency_ms"] >= 0
        and cleanup["latency_ms"] <= WARMUP_CLEANUP_MAX_SECONDS * 1000
        and type(cleanup.get("started_elapsed_seconds")) in (int, float)
        and not isinstance(cleanup.get("started_elapsed_seconds"), bool)
        and math.isfinite(cleanup["started_elapsed_seconds"])
        and cleanup["started_elapsed_seconds"] >= 0
        and type(cleanup.get("finished_elapsed_seconds")) in (int, float)
        and not isinstance(cleanup.get("finished_elapsed_seconds"), bool)
        and math.isfinite(cleanup["finished_elapsed_seconds"])
        and cleanup["finished_elapsed_seconds"]
        >= cleanup["started_elapsed_seconds"]
        and valid_utc_timestamp(cleanup.get("started_at"))
        and valid_utc_timestamp(cleanup.get("finished_at"))
        and valid_utc_timestamp(cleanup.get("processes_observed_at"))
        and re.fullmatch(
            r"\d+-\d+", cleanup.get("process_memory_sample_id") or "",
        ) is not None
    )
    before_runtime = None
    after_runtime = None
    if cleanup_schema:
        started = _utc_timestamp_value(cleanup["started_at"])
        finished = _utc_timestamp_value(cleanup["finished_at"])
        processes_observed = _utc_timestamp_value(cleanup["processes_observed_at"])
        cleanup_schema = (
            started <= processes_observed <= finished
            and started <= finished
            and abs(
                (finished - started).total_seconds() * 1000
                - cleanup["latency_ms"]
            ) <= 5
            and abs(
                (
                    cleanup["finished_elapsed_seconds"]
                    - cleanup["started_elapsed_seconds"]
                ) * 1000 - cleanup["latency_ms"]
            ) <= 5
        )
        try:
            before_runtime = resource_runtime_metric(cleanup.get("runtime_before"))
            after_runtime = resource_runtime_metric(cleanup.get("runtime_after"))
        except RuntimeError:
            cleanup_schema = False
    failed["cleanup_contract_exact"] = cleanup_schema
    if cleanup_schema:
        processes = cleanup.get("processes_after")
        process_schema = (
            type(processes) is dict
            and set(processes) == {
                "count", "worker_uid_65532", "rss_bytes", "zombies",
                "zombie_processes", "reaped_during_sample_pids",
            }
            and all(
                type(processes.get(field)) is int and processes[field] >= 0
                for field in (
                    "count", "worker_uid_65532", "rss_bytes", "zombies",
                )
            )
            and isinstance(processes.get("zombie_processes"), list)
            and processes["zombies"] == len(processes["zombie_processes"])
            and isinstance(processes.get("reaped_during_sample_pids"), list)
        )
        failed.update({
            "cleanup_active_before_exact": (
                before_runtime["activeUserWorkersCount"]
                == WARMUP_EXPECTED_RETIRED_WORKERS
            ),
            "cleanup_retired_exact": (
                cleanup["retired_workers"] == WARMUP_EXPECTED_RETIRED_WORKERS
            ),
            "cleanup_active_after_zero": (
                after_runtime["activeUserWorkersCount"] == 0
            ),
            "cleanup_retired_delta_exact": (
                after_runtime["retiredUserWorkersCount"]
                - before_runtime["retiredUserWorkersCount"]
                == WARMUP_EXPECTED_RETIRED_WORKERS
            ),
            "cleanup_cache_unchanged": (
                len(caches) == 2
                and before_runtime["compiledCache"] == caches[1]
                and after_runtime["compiledCache"] == caches[1]
            ),
            "cleanup_request_counters_monotonic": all(
                after_runtime[field] >= before_runtime[field]
                for field in ("receivedRequestsCount", "handledRequestsCount")
            ),
            "cleanup_processes_reaped": (
                process_schema
                and processes["worker_uid_65532"] == 0
                and processes["worker_uid_65532"] <= processes["count"]
                and processes["zombies"] == 0
                and processes["zombie_processes"] == []
                and processes["reaped_during_sample_pids"] == []
            ),
            "cleanup_rss_bounded": (
                process_schema
                and processes["rss_bytes"] <= PROCESS_RSS_HIGH_WATER_BYTES
            ),
        })
    compiler = value.get("compiler_processes")
    failed["compiler_processes_zero"] = (
        type(compiler) is dict
        and set(compiler) == {"count", "processes", "observed_at"}
        and type(compiler.get("count")) is int
        and compiler.get("count") == 0
        and compiler.get("processes") == []
        and valid_utc_timestamp(compiler.get("observed_at"))
    )
    usage = value.get("state_volume_usage")
    if type(usage) is dict:
        failed["state_quota_verified"] = usage.get("quota_verified") is True
        failed["state_usage_bounded"] = (
            type(usage.get("bytes")) is int
            and 0 <= usage["bytes"] <= WARMUP_STATE_MAX_BYTES
        )
        failed["state_quota_remaining"] = (
            type(usage.get("max_bytes")) is int
            and type(usage.get("bytes")) is int
            and not isinstance(usage.get("max_bytes"), bool)
            and not isinstance(usage.get("bytes"), bool)
            and usage["max_bytes"] == STATE_VOLUME_MAX_BYTES
            and usage["max_bytes"] - usage["bytes"]
            >= WARMUP_STATE_MIN_REMAINING_BYTES
        )
    return failed


def parse_warmup_cleanup_response(status, body):
    """Validate the internal cleanup response before waiting for process exit."""
    if status != 200:
        raise RuntimeError(f"warmup cleanup returned HTTP {status}")
    try:
        retired_workers = json.loads(body)
    except (TypeError, ValueError) as error:
        raise RuntimeError("warmup cleanup response is not JSON") from error
    if (
        type(retired_workers) is not int
        or retired_workers != WARMUP_EXPECTED_RETIRED_WORKERS
    ):
        raise RuntimeError("warmup cleanup response is not the exact retired count")
    return retired_workers


def warmup_cleanup_observation_state(runtime_before, runtime_after, processes_after):
    """Classify asynchronous worker-exit evidence as pending, complete, or invalid."""
    try:
        retired_delta = (
            runtime_after["retiredUserWorkersCount"]
            - runtime_before["retiredUserWorkersCount"]
        )
        if retired_delta < 0 or retired_delta > WARMUP_EXPECTED_RETIRED_WORKERS:
            return "invalid"
        complete = (
            runtime_after["activeUserWorkersCount"] == 0
            and retired_delta == WARMUP_EXPECTED_RETIRED_WORKERS
            and processes_after["worker_uid_65532"] == 0
            and processes_after["zombies"] == 0
            and processes_after["zombie_processes"] == []
            and processes_after["reaped_during_sample_pids"] == []
        )
        return "complete" if complete else "pending"
    except (KeyError, TypeError):
        return "invalid"


def resource_runtime_metric(value):
    if type(value) is not dict or set(value) != RUNTIME_METRIC_FIELDS:
        raise RuntimeError("runtime resource metric fields are invalid")
    for name in (
        "activeUserWorkersCount", "retiredUserWorkersCount",
        "handledRequestsCount", "receivedRequestsCount",
    ):
        if type(value.get(name)) is not int or value[name] < 0:
            raise RuntimeError(f"runtime resource metric {name} is invalid")
    if (
        value["activeUserWorkersCount"] > ACTIVE_USER_WORKER_HIGH_WATER_LIMIT
        or value["handledRequestsCount"] > value["receivedRequestsCount"]
    ):
        raise RuntimeError("runtime worker/request resource metrics are invalid")
    for name in ("eventWorkerHeapStats", "mainWorkerHeapStats"):
        heap = value.get(name)
        if (
            type(heap) is not dict or set(heap) != RUNTIME_HEAP_FIELDS
            or any(type(heap.get(field)) is not int or heap[field] < 0 for field in RUNTIME_HEAP_FIELDS)
            or not (heap["usedHeapSize"] <= heap["totalHeapSize"] <= heap["heapSizeLimit"])
            or heap["usedGlobalHandlesSize"] > heap["totalGlobalHandlesSize"]
        ):
            raise RuntimeError(f"runtime resource metric {name} is invalid")
    compiled_cache_metric(value["compiledCache"])
    return value


def resource_docker_stats(value, target, limits):
    if (
        type(value) is not dict or set(value) != DOCKER_STATS_FIELDS
        or any(not isinstance(value.get(field), str) or not value[field]
               for field in DOCKER_STATS_FIELDS)
    ):
        raise RuntimeError("Docker resource stats fields are invalid")
    launch_id = (target.get("launch_evidence") or {}).get("id")
    if (
        value.get("Name") != target.get("name")
        or value.get("Container") != target.get("name")
        or not isinstance(launch_id, str)
        or not launch_id.startswith(value.get("ID", ""))
        or re.fullmatch(r"[0-9a-f]{12,64}", value.get("ID", "")) is None
        or re.fullmatch(r"\d+", value.get("PIDs", "")) is None
        or int(value["PIDs"]) > limits["pids_limit"]
        or re.fullmatch(r"\d+(?:\.\d+)?%", value.get("CPUPerc", "")) is None
        or re.fullmatch(r"\d+(?:\.\d+)?%", value.get("MemPerc", "")) is None
        or re.fullmatch(
            r"\d+(?:\.\d+)?\s*[kMGT]?i?B / \d+(?:\.\d+)?\s*[kMGT]?i?B",
            value.get("MemUsage", ""),
        ) is None
        or any(
            re.fullmatch(
                r"\d+(?:\.\d+)?\s*[kMGT]?i?B / \d+(?:\.\d+)?\s*[kMGT]?i?B",
                value.get(field, ""),
            ) is None
            for field in ("BlockIO", "NetIO")
        )
    ):
        raise RuntimeError("Docker resource stats values or identity are invalid")
    return value


def candidate_mount_evidence(mount):
    """Return a safe, type-specific projection of one Docker mount."""
    if type(mount) is not dict:
        raise RuntimeError("candidate mount is invalid")
    mount_type = mount.get("Type")
    common = {
        "destination": mount.get("Destination"),
        "mode": mount.get("Mode"),
        "rw": mount.get("RW"),
        "propagation": mount.get("Propagation"),
    }
    if mount_type == "bind":
        if set(mount) != {
            "Type", "Source", "Destination", "Mode", "RW", "Propagation",
        }:
            raise RuntimeError("candidate mounts differ")
        return {"type": "bind", "source": mount.get("Source"), **common}
    if mount_type == "volume":
        source = mount.get("Source")
        name = mount.get("Name")
        if set(mount) != {
            "Type", "Name", "Source", "Destination", "Driver", "Mode",
            "RW", "Propagation",
        }:
            raise RuntimeError("candidate mounts differ")
        if (
            not isinstance(name, str)
            or not isinstance(source, str)
            or not source.startswith("/")
            or not source.endswith(f"/volumes/{name}/_data")
        ):
            raise RuntimeError("candidate state volume source is invalid")
        return {
            "type": "volume",
            "name": name,
            "driver": mount.get("Driver"),
            "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
            **common,
        }
    raise RuntimeError(f"candidate mount type is unsupported: {mount_type!r}")


def candidate_host_volume_mount_evidence(host_mounts):
    """Validate Docker's --mount volume-nocopy request without host paths."""
    if not isinstance(host_mounts, list) or len(host_mounts) != 1:
        raise RuntimeError("candidate HostConfig volume mount is invalid")
    mount = host_mounts[0]
    options = mount.get("VolumeOptions") if type(mount) is dict else None
    if (
        type(mount) is not dict
        or set(mount) != {"Type", "Source", "Target", "VolumeOptions"}
        or mount.get("Type") != "volume"
        or type(options) is not dict
        or set(options) != {"DriverConfig", "NoCopy"}
        or options.get("DriverConfig") != {}
        or options.get("NoCopy") is not True
    ):
        raise RuntimeError("candidate state volume is missing volume-nocopy")
    return {
        "type": "volume",
        "source": mount.get("Source"),
        "target": mount.get("Target"),
        "read_only": mount.get("ReadOnly", False),
        "no_copy": options.get("NoCopy"),
    }


def state_volume_inspect_evidence(
    detail, name, run_id, generation, ownership_nonce,
):
    """Validate ownership and return a host-path-free volume inspect proof."""
    expected_labels = {
        RELEASE_SOAK_RUN_LABEL: run_id,
        RELEASE_SOAK_GENERATION_LABEL: str(generation),
        RELEASE_SOAK_KIND_LABEL: CANDIDATE_STATE_VOLUME_KIND,
        RELEASE_SOAK_OWNERSHIP_LABEL: ownership_nonce,
    }
    if type(detail) is not dict or set(detail) != {
        "CreatedAt", "Driver", "Labels", "Mountpoint", "Name", "Options", "Scope",
    }:
        raise RuntimeError("state volume inspect fields differ from the contract")
    mountpoint = detail.get("Mountpoint")
    created_at = detail.get("CreatedAt")
    options = detail.get("Options")
    if (
        detail.get("Name") != name
        or detail.get("Driver") != "local"
        or detail.get("Scope") != "local"
        or detail.get("Labels") != expected_labels
        or re.fullmatch(r"[0-9a-f]{32}", ownership_nonce or "") is None
        or options != STATE_VOLUME_DRIVER_OPTIONS
        or not isinstance(mountpoint, str)
        or not mountpoint.startswith("/")
        or not mountpoint.endswith(f"/volumes/{name}/_data")
        or not isinstance(created_at, str)
        or not created_at
    ):
        raise RuntimeError("state volume ownership or local-driver contract differs")
    evidence = {
        "name": name,
        "driver": "local",
        "scope": "local",
        "labels": expected_labels,
        "options": dict(STATE_VOLUME_DRIVER_OPTIONS),
        "created_at": created_at,
        "mountpoint_sha256": hashlib.sha256(mountpoint.encode()).hexdigest(),
        "ownership_verified": True,
    }
    evidence["canonical_sha256"] = hashlib.sha256(json.dumps(
        evidence, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode()).hexdigest()
    return evidence


def candidate_container_evidence(
    detail, name, generation, run_id, ownership_nonce, image_id, network, limits,
    runtime_expected,
):
    """Validate and normalize the immutable launch contract from Docker inspect."""
    if type(detail) is not dict:
        raise RuntimeError("candidate container inspect is invalid")
    container_id = detail.get("Id")
    container_name = detail.get("Name")
    state = detail.get("State")
    config = detail.get("Config")
    host = detail.get("HostConfig")
    network_settings = detail.get("NetworkSettings")
    networks = (network_settings or {}).get("Networks")
    ports = (network_settings or {}).get("Ports")
    mounts = detail.get("Mounts")
    if not re.fullmatch(r"[0-9a-f]{64}", container_id or ""):
        raise RuntimeError("candidate container ID is invalid")
    if container_name != "/" + name:
        raise RuntimeError("candidate container name differs from the requested name")
    if type(state) is not dict or state.get("Running") is not True:
        raise RuntimeError("candidate container is not running after launch")
    if type(state.get("Pid")) is not int or state["Pid"] <= 0:
        raise RuntimeError("candidate container init PID is invalid")
    if type(detail.get("RestartCount")) is not int or detail["RestartCount"] != 0:
        raise RuntimeError("candidate container restarted during launch")
    if detail.get("Image") != image_id:
        raise RuntimeError("candidate container image differs from the resolved candidate")
    if type(config) is not dict or config.get("Image") != image_id:
        raise RuntimeError("candidate configured image differs from the resolved candidate")
    labels = config.get("Labels") or {}
    expected_ownership_labels = {
        RELEASE_SOAK_RUN_LABEL: run_id,
        RELEASE_SOAK_GENERATION_LABEL: str(generation),
        RELEASE_SOAK_KIND_LABEL: CANDIDATE_CONTAINER_KIND,
        RELEASE_SOAK_OWNERSHIP_LABEL: ownership_nonce,
    }
    if (
        type(labels) is not dict
        or re.fullmatch(r"[0-9a-f]{32}", ownership_nonce or "") is None
        or any(labels.get(key) != value for key, value in expected_ownership_labels.items())
    ):
        raise RuntimeError("candidate container ownership labels are inconsistent")
    if type(host) is not dict:
        raise RuntimeError("candidate HostConfig is missing")
    if type(runtime_expected) is not dict or set(runtime_expected) != {
        "init", "entrypoint", "command", "working_dir", "required_environment",
        "user", "readonly_rootfs", "cap_drop", "cap_add", "privileged",
        "security_opt", "tmpfs", "mounts",
        "volume_nocopy",
    }:
        raise RuntimeError("candidate runtime expectations are missing or invalid")
    if host.get("Init") is not runtime_expected["init"]:
        raise RuntimeError("candidate Docker init differs from the launch contract")
    if config.get("Entrypoint") != runtime_expected["entrypoint"]:
        raise RuntimeError("candidate entrypoint differs from the launch contract")
    if config.get("Cmd") != runtime_expected["command"]:
        raise RuntimeError("candidate command differs from the launch contract")
    if config.get("WorkingDir") != runtime_expected["working_dir"]:
        raise RuntimeError("candidate working directory differs from the launch contract")
    if config.get("User") != runtime_expected["user"]:
        raise RuntimeError("candidate container user differs from the launch contract")
    environment_proof = candidate_environment_proof(
        config.get("Env"), runtime_expected["required_environment"],
    )
    required_environment = dict(runtime_expected["required_environment"])
    cap_drop = host.get("CapDrop")
    if (
        not isinstance(cap_drop, list)
        or len(cap_drop) != len(set(cap_drop))
        or sorted(cap_drop) != sorted(runtime_expected["cap_drop"])
    ):
        raise RuntimeError("candidate dropped capabilities differ from the launch contract")
    cap_add = host.get("CapAdd")
    if (
        not isinstance(cap_add, list)
        or len(cap_add) != len(set(cap_add))
        or sorted(cap_add) != sorted(runtime_expected["cap_add"])
    ):
        raise RuntimeError("candidate Linux capabilities differ from the launch contract")
    if host.get("ReadonlyRootfs") is not runtime_expected["readonly_rootfs"]:
        raise RuntimeError("candidate read-only root filesystem differs from the launch contract")
    if host.get("Privileged") is not runtime_expected["privileged"]:
        raise RuntimeError("candidate privileged mode differs from the launch contract")
    security_opt = host.get("SecurityOpt")
    if (
        not isinstance(security_opt, list)
        or len(security_opt) != len(set(security_opt))
        or sorted(security_opt) != sorted(runtime_expected["security_opt"])
    ):
        raise RuntimeError("candidate security options differ from the launch contract")
    if host.get("Tmpfs") != runtime_expected["tmpfs"]:
        raise RuntimeError("candidate tmpfs mounts differ from the launch contract")
    actual_volume_nocopy = candidate_host_volume_mount_evidence(host.get("Mounts"))
    if actual_volume_nocopy != runtime_expected["volume_nocopy"]:
        raise RuntimeError("candidate volume-nocopy mount differs from the launch contract")
    port_bindings = host.get("PortBindings")
    configured = port_bindings.get("9000/tcp") if type(port_bindings) is dict else None
    actual = ports.get("9000/tcp") if type(ports) is dict else None
    if (
        type(port_bindings) is not dict or set(port_bindings) != {"9000/tcp"}
        or not isinstance(configured, list) or len(configured) != 1
        or type(configured[0]) is not dict
        or configured[0].get("HostIp") != "127.0.0.1"
        or configured[0].get("HostPort") != ""
        or type(ports) is not dict or set(ports) != {"9000/tcp"}
        or not isinstance(actual, list) or len(actual) != 1
        or type(actual[0]) is not dict
        or actual[0].get("HostIp") != "127.0.0.1"
        or re.fullmatch(r"[1-9]\d{0,4}", actual[0].get("HostPort") or "") is None
        or int(actual[0]["HostPort"]) > 65535
    ):
        raise RuntimeError("candidate API port is not bound to one dynamic loopback port")
    if not isinstance(mounts, list) or len(mounts) != len(runtime_expected["mounts"]):
        raise RuntimeError("candidate mounts differ from the launch contract")
    actual_mounts = [candidate_mount_evidence(mount) for mount in mounts]
    actual_mounts.sort(key=lambda row: str(row["destination"]))
    if actual_mounts != runtime_expected["mounts"]:
        raise RuntimeError("candidate mounts differ from the launch contract")
    actual_limits = {
        "nano_cpus": host.get("NanoCpus"),
        "memory_bytes": host.get("Memory"),
        "memory_swap_bytes": host.get("MemorySwap"),
        "pids_limit": host.get("PidsLimit"),
    }
    if actual_limits != limits:
        raise RuntimeError(
            f"candidate Docker limits differ: actual={actual_limits!r} requested={limits!r}"
        )
    if type(networks) is not dict:
        raise RuntimeError("candidate network settings are missing")
    attachment = networks.get(network["name"])
    if (
        set(networks) != {network["name"]}
        or type(attachment) is not dict
        or attachment.get("NetworkID") != network["id"]
        or not re.fullmatch(r"[0-9a-f]{64}", attachment.get("EndpointID") or "")
        or host.get("NetworkMode") not in {
            network["requested_ref"], network["name"], network["id"],
        }
    ):
        raise RuntimeError("candidate container is not attached to the resolved soak network")
    return {
        "generation": generation,
        "name": name,
        "id": container_id,
        "run_label": run_id,
        "generation_label": str(generation),
        "kind_label": CANDIDATE_CONTAINER_KIND,
        "ownership_nonce": ownership_nonce,
        "init_pid": state["Pid"],
        "image": {
            "requested_id": image_id,
            "actual_id": detail["Image"],
            "configured_ref": config["Image"],
            "consistent": True,
        },
        "network": {
            "requested_ref": network["requested_ref"],
            "id": network["id"],
            "name": network["name"],
            "network_mode": host["NetworkMode"],
            "endpoint_id": attachment["EndpointID"],
            "consistent": True,
        },
        "limits": {
            "requested": dict(limits),
            "actual": actual_limits,
            "consistent": True,
        },
        "runtime": {
            "init": _contract_value(runtime_expected["init"], host["Init"]),
            "entrypoint": _contract_value(
                list(runtime_expected["entrypoint"]), list(config["Entrypoint"]),
            ),
            "command": _contract_value(
                list(runtime_expected["command"]), list(config["Cmd"]),
            ),
            "working_dir": _contract_value(
                runtime_expected["working_dir"], config["WorkingDir"],
            ),
            "user": _contract_value(runtime_expected["user"], config["User"]),
            "readonly_rootfs": _contract_value(
                runtime_expected["readonly_rootfs"], host["ReadonlyRootfs"],
            ),
            "cap_drop": _contract_value(
                list(runtime_expected["cap_drop"]), sorted(cap_drop),
            ),
            "required_environment": _contract_value(
                dict(runtime_expected["required_environment"]), required_environment,
            ),
            "environment_names": _contract_value(
                list(environment_proof["names"]), list(environment_proof["names"]),
            ),
            "complete_environment_sha256": _contract_value(
                environment_proof["canonical_sha256"],
                environment_proof["canonical_sha256"],
            ),
            "cap_add": _contract_value(
                list(runtime_expected["cap_add"]), sorted(cap_add),
            ),
            "privileged": _contract_value(
                runtime_expected["privileged"], host["Privileged"],
            ),
            "security_opt": _contract_value(
                list(runtime_expected["security_opt"]), sorted(security_opt),
            ),
            "tmpfs": _contract_value(
                dict(runtime_expected["tmpfs"]), dict(host["Tmpfs"]),
            ),
            "volume_nocopy": _contract_value(
                dict(runtime_expected["volume_nocopy"]), actual_volume_nocopy,
            ),
            "mounts": _contract_value(
                [dict(row) for row in runtime_expected["mounts"]], actual_mounts,
            ),
            "port_binding": {
                "container_port": "9000/tcp",
                "configured_host_ip": configured[0]["HostIp"],
                "configured_host_port": configured[0]["HostPort"],
                "actual_host_ip": actual[0]["HostIp"],
                "actual_host_port": actual[0]["HostPort"],
                "loopback_only": True,
            },
            "consistent": True,
        },
        "started_at": state.get("StartedAt"),
        "restart_count": detail["RestartCount"],
        "validated_at": utc(),
    }


def candidate_final_contract_evidence(
    detail, launch_contract, name, generation, run_id, ownership_nonce, image_id,
    network, limits, runtime_expected,
):
    """Revalidate a running candidate against its immutable launch evidence."""
    if type(launch_contract) is not dict or launch_contract.get("status") != "passed":
        raise RuntimeError("candidate launch contract is missing or invalid")
    final_contract = candidate_container_evidence(
        detail, name, generation, run_id, ownership_nonce, image_id, network,
        limits, runtime_expected,
    )
    contract_fields = (
        "generation", "name", "id", "run_label", "generation_label", "kind_label",
        "ownership_nonce", "init_pid", "image", "network", "limits", "runtime",
        "started_at", "restart_count",
    )
    mismatches = [
        field for field in contract_fields
        if final_contract.get(field) != launch_contract.get(field)
    ]
    if mismatches:
        raise RuntimeError(
            "candidate pre-stop inspect differs from its launch contract: "
            + ", ".join(mismatches)
        )
    final_contract.update({
        "phase": "pre-stop",
        "status": "passed",
        "launch_contract_consistent": True,
        "observed_at": final_contract.pop("validated_at"),
    })
    return final_contract


def docker_inspect_not_found(result, name):
    return (
        type(result.returncode) is int
        and result.returncode == 1
        and result.stdout == "[]\n"
        and result.stderr == f"Error: No such object: {name}\n"
    )


def docker_volume_inspect_not_found(result, name):
    return docker_volume_not_found_values(
        result.returncode, result.stdout, result.stderr, name,
    )


def docker_volume_not_found_values(returncode, stdout, stderr, name):
    return (
        type(returncode) is int
        and returncode == 1
        and stdout == "[]\n"
        and stderr
        == f"Error response from daemon: get {name}: no such volume\n"
    )


def safe_command_result_evidence(result, expose_streams):
    """Persist exact known-safe streams or only hashes for unexpected output."""
    evidence = {"returncode": result.returncode}
    if expose_streams:
        evidence.update({"stdout": result.stdout, "stderr": result.stderr})
        return evidence
    for name in ("stdout", "stderr"):
        value = getattr(result, name)
        encoded = value.encode()
        evidence[f"{name}_bytes"] = len(encoded)
        evidence[f"{name}_sha256"] = hashlib.sha256(encoded).hexdigest()
    return evidence


def safe_command_exception_evidence(error):
    """Describe a command exception without persisting its argv or raw streams."""
    evidence = {"exception_type": type(error).__name__}
    for name in ("stdout", "stderr"):
        value = getattr(error, name, None)
        if value is None and name == "stdout":
            value = getattr(error, "output", None)
        if value is None:
            continue
        encoded = value if isinstance(value, bytes) else str(value).encode()
        evidence[f"{name}_bytes"] = len(encoded)
        evidence[f"{name}_sha256"] = hashlib.sha256(encoded).hexdigest()
    return evidence


def valid_utc_timestamp(value):
    """Return whether value is a real ISO-8601 timestamp in UTC."""
    if type(value) is not str:
        return False
    match = re.fullmatch(
        r"(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
        r"(?:\.(?P<fraction>\d{1,9}))?(?:Z|\+00:00)",
        value,
    )
    if match is None:
        return False
    normalized = match.group("base")
    if match.group("fraction"):
        normalized += "." + (match.group("fraction") + "000000")[:6]
    normalized += "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset().total_seconds() == 0


def _utc_timestamp_value(value):
    """Return a comparable UTC datetime after applying the strict timestamp schema."""
    if not valid_utc_timestamp(value):
        return None
    match = re.fullmatch(
        r"(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
        r"(?:\.(?P<fraction>\d{1,9}))?(?:Z|\+00:00)",
        value,
    )
    normalized = match.group("base")
    if match.group("fraction"):
        normalized += "." + (match.group("fraction") + "000000")[:6]
    normalized += "+00:00"
    return datetime.fromisoformat(normalized)


def parse_duration(value):
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)\s*", value)
    if not match:
        raise argparse.ArgumentTypeError("duration must use ms, s, m, h or d")
    amount = float(match.group(1))
    scale = {"ms": .001, "s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)]
    seconds = amount * scale
    if seconds <= 0:
        raise argparse.ArgumentTypeError("duration must be positive")
    return seconds


def utc(epoch=None):
    value = time.time() if epoch is None else epoch
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def digest(path):
    data = b"symlink\0" + os.readlink(path).encode() if path.is_symlink() else path.read_bytes()
    return hashlib.sha256(data).hexdigest()


def source_snapshot(root=ROOT):
    root = Path(root)
    files = [
        root / name for name in (
            "go.mod", "go.sum", "Dockerfile", ".dockerignore", "compose.yaml",
            *REQUIRED_STABLE_DOCUMENTS,
        )
    ]
    for name in ("cmd", "internal", "engine", "integration/functions", "scripts"):
        files.extend(
            path for path in (root / name).rglob("*")
            if (path.is_file() or path.is_symlink()) and "__pycache__" not in path.parts
        )
    return {
        str(path.relative_to(root)): digest(path)
        for path in sorted(set(files))
    }


def run(arguments, check=True, timeout=60):
    result = subprocess.run(arguments, text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(arguments)}\n{result.stderr.strip()}")
    return result


def docker(*arguments, check=True, timeout=60):
    try:
        result = run(
            ["docker", *arguments], check=False, timeout=timeout,
        )
    except Exception as error:
        safe_error = safe_command_exception_evidence(error)
        raise RuntimeError(
            f"Docker command execution raised an exception: {safe_error!r}"
        ) from None
    if check and result.returncode:
        safe_result = safe_command_result_evidence(
            result, expose_streams=False,
        )
        raise RuntimeError(f"Docker command failed: {safe_result!r}")
    return result


def docker_inspect_one(arguments, label):
    result = docker(*arguments, check=False)
    if result.returncode != 0:
        safe_result = safe_command_result_evidence(
            result, expose_streams=False,
        )
        raise RuntimeError(f"{label} inspect failed: {safe_result!r}")
    try:
        values = json.loads(result.stdout)
    except (json.JSONDecodeError, TypeError) as error:
        raise RuntimeError(f"{label} inspect returned invalid JSON") from error
    if not isinstance(values, list) or len(values) != 1 or type(values[0]) is not dict:
        raise RuntimeError(f"{label} inspect did not return exactly one object")
    return values[0]


def inspect_support_container(
    container_ref, network_ref, access_key, secret_key,
):
    """Return fail-closed, content-addressed evidence for the soak S3 service."""
    if not isinstance(container_ref, str) or not container_ref:
        raise RuntimeError("S3 support container reference is invalid")
    if not isinstance(network_ref, str) or not network_ref:
        raise RuntimeError("soak Docker network reference is invalid")
    if not isinstance(access_key, str) or not access_key:
        raise RuntimeError("S3 support access credential is invalid")
    if not isinstance(secret_key, str) or not secret_key:
        raise RuntimeError("S3 support secret credential is invalid")

    container = docker_inspect_one(("inspect", container_ref), "S3 support container")
    container_id = container.get("Id")
    container_name = container.get("Name")
    state = container.get("State")
    config = container.get("Config")
    host = container.get("HostConfig")
    image_id = container.get("Image")
    restart_count = container.get("RestartCount")
    networks = (container.get("NetworkSettings") or {}).get("Networks")
    if not re.fullmatch(r"[0-9a-f]{64}", container_id or ""):
        raise RuntimeError("S3 support container inspect has an invalid container ID")
    if not isinstance(container_name, str) or not container_name.startswith("/") or len(container_name) < 2:
        raise RuntimeError("S3 support container inspect has an invalid name")
    if type(state) is not dict or state.get("Running") is not True:
        raise RuntimeError("S3 support container is not running")
    started_at = state.get("StartedAt") if type(state) is dict else None
    time_match = re.fullmatch(
        r"(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
        r"(?:\.(?P<fraction>\d{1,9}))?Z",
        started_at or "",
    )
    try:
        normalized = time_match.group("base")
        if time_match.group("fraction"):
            normalized += "." + (time_match.group("fraction") + "000000")[:6]
        parsed_started_at = datetime.fromisoformat(normalized + "+00:00")
    except (AttributeError, ValueError):
        parsed_started_at = None
    if parsed_started_at is None or parsed_started_at.year < 1970:
        raise RuntimeError("S3 support container inspect has an invalid start time")
    if type(restart_count) is not int or restart_count != 0:
        raise RuntimeError("S3 support container has restarted")
    if type(config) is not dict or not isinstance(config.get("Image"), str) or not config["Image"]:
        raise RuntimeError("S3 support container inspect has no configured image reference")
    if type(host) is not dict:
        raise RuntimeError("S3 support container inspect has no HostConfig")
    if host.get("Init") is not True:
        raise RuntimeError("S3 support container is not using Docker init")
    command = config.get("Cmd")
    if command != MINIO_SUPPORT_COMMAND:
        raise RuntimeError("S3 support container command differs from the MinIO launch contract")
    actual_limits = {
        "nano_cpus": host.get("NanoCpus"),
        "memory_bytes": host.get("Memory"),
        "pids_limit": host.get("PidsLimit"),
    }
    if actual_limits != MINIO_SUPPORT_LIMITS:
        raise RuntimeError(
            "S3 support container Docker limits differ from the MinIO launch contract"
        )
    actual_environment = normalized_environment(
        config.get("Env"), "S3 support container",
    )
    credential_values = {}
    for name in MINIO_CREDENTIAL_ENV:
        if name not in actual_environment:
            raise RuntimeError(f"S3 support container {name} is missing")
        credential_values[name] = actual_environment[name]
    expected_credentials = {
        "MINIO_ROOT_USER": hashlib.sha256(access_key.encode()).hexdigest(),
        "MINIO_ROOT_PASSWORD": hashlib.sha256(secret_key.encode()).hexdigest(),
    }
    actual_credentials = {
        name: hashlib.sha256(value.encode()).hexdigest()
        for name, value in credential_values.items()
    }
    if actual_credentials != expected_credentials:
        raise RuntimeError("S3 support container credential hashes differ from the launch contract")
    port_bindings = host.get("PortBindings")
    api_bindings = port_bindings.get("9000/tcp") if type(port_bindings) is dict else None
    if (
        type(port_bindings) is not dict
        or set(port_bindings) != {"9000/tcp"}
        or not isinstance(api_bindings, list) or len(api_bindings) != 1
        or type(api_bindings[0]) is not dict
        or api_bindings[0].get("HostIp") != "127.0.0.1"
        or not re.fullmatch(r"[1-9]\d{0,4}", api_bindings[0].get("HostPort") or "")
        or int(api_bindings[0]["HostPort"]) > 65535
    ):
        raise RuntimeError("S3 support container API port is not bound to one loopback port")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id or ""):
        raise RuntimeError("S3 support container inspect has an invalid image ID")
    if type(networks) is not dict:
        raise RuntimeError("S3 support container inspect has invalid network settings")

    image = docker_inspect_one(
        ("image", "inspect", config["Image"]), "S3 support image",
    )
    repo_digests = image.get("RepoDigests")
    image_config = image.get("Config")
    if image.get("Id") != image_id:
        raise RuntimeError("S3 support container image differs from its configured image reference")
    if (
        not isinstance(repo_digests, list) or not repo_digests
        or len(repo_digests) != len(set(repo_digests))
        or not all(
            isinstance(value, str)
            and re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", value)
            for value in repo_digests
        )
    ):
        raise RuntimeError("S3 support image inspect has invalid repository digests")
    if type(image_config) is not dict:
        raise RuntimeError("S3 support image inspect has no Config")
    image_environment = normalized_environment(
        image_config.get("Env"), "S3 support image",
    )
    inherited_credentials = sorted(set(image_environment) & set(MINIO_CREDENTIAL_ENV))
    if inherited_credentials:
        raise RuntimeError(
            "S3 support image default environment defines MinIO root credentials"
        )
    expected_environment = dict(image_environment)
    expected_environment.update({
        "MINIO_ROOT_USER": access_key,
        "MINIO_ROOT_PASSWORD": secret_key,
    })
    if actual_environment != expected_environment:
        raise RuntimeError(
            "S3 support container environment differs from image defaults plus credentials"
        )
    expected_environment_sha256 = canonical_environment_sha256(expected_environment)
    actual_environment_sha256 = canonical_environment_sha256(actual_environment)

    image_entrypoint = image_config.get("Entrypoint")
    actual_entrypoint = config.get("Entrypoint")
    if (
        not isinstance(image_entrypoint, list) or not image_entrypoint
        or not all(isinstance(value, str) and value for value in image_entrypoint)
        or actual_entrypoint != image_entrypoint
    ):
        raise RuntimeError("S3 support container entrypoint differs from the image default")
    image_working_dir = image_config.get("WorkingDir")
    actual_working_dir = config.get("WorkingDir")
    if not isinstance(image_working_dir, str) or actual_working_dir != image_working_dir:
        raise RuntimeError("S3 support container working directory differs from the image default")
    image_user = image_config.get("User")
    actual_user = config.get("User")
    if not isinstance(image_user, str) or actual_user != image_user:
        raise RuntimeError("S3 support container user differs from the image default")

    network = docker_inspect_one(("network", "inspect", network_ref), "soak Docker network")
    network_id = network.get("Id")
    network_name = network.get("Name")
    if not re.fullmatch(r"[0-9a-f]{64}", network_id or ""):
        raise RuntimeError("soak Docker network inspect has an invalid network ID")
    if not isinstance(network_name, str) or not network_name:
        raise RuntimeError("soak Docker network inspect has an invalid name")
    attachment = networks.get(network_name)
    members = network.get("Containers")
    member = members.get(container_id) if type(members) is dict else None
    if (
        set(networks) != {network_name}
        or type(attachment) is not dict
        or attachment.get("NetworkID") != network_id
        or not re.fullmatch(r"[0-9a-f]{64}", attachment.get("EndpointID") or "")
        or type(member) is not dict
        or member.get("Name") != container_name.removeprefix("/")
        or member.get("EndpointID") != attachment["EndpointID"]
        or host.get("NetworkMode") not in {network_ref, network_name, network_id}
    ):
        raise RuntimeError("S3 support container is not attached to the requested Docker network")

    return {
        "container": {
            "requested_ref": container_ref,
            "id": container_id,
            "name": container_name.removeprefix("/"),
            "running": True,
            "started_at": started_at,
            "restart_count": restart_count,
        },
        "image": {
            "configured_ref": config["Image"],
            "id": image_id,
            "repo_digests": sorted(repo_digests),
        },
        "network": {
            "requested_ref": network_ref,
            "id": network_id,
            "name": network_name,
            "network_mode": host["NetworkMode"],
            "attached": True,
            "endpoint_id": attachment["EndpointID"],
        },
        "launch_contract": {
            "init": {"expected": True, "actual": host["Init"], "consistent": True},
            "command": {
                "expected": list(MINIO_SUPPORT_COMMAND),
                "actual": list(command),
                "consistent": True,
            },
            "limits": {
                "expected": dict(MINIO_SUPPORT_LIMITS),
                "actual": actual_limits,
                "consistent": True,
            },
            "entrypoint": {
                "expected": list(image_entrypoint),
                "actual": list(actual_entrypoint),
                "consistent": True,
            },
            "working_dir": {
                "expected": image_working_dir,
                "actual": actual_working_dir,
                "consistent": True,
            },
            "user": {
                "expected": image_user,
                "actual": actual_user,
                "consistent": True,
            },
            "environment_sha256": {
                "expected": expected_credentials,
                "actual": actual_credentials,
                "consistent": True,
            },
            "complete_environment_sha256": {
                "canonicalization": MINIO_ENVIRONMENT_CANONICALIZATION,
                "expected": expected_environment_sha256,
                "actual": actual_environment_sha256,
                "image_default_count": len(image_environment),
                "expected_count": len(expected_environment),
                "actual_count": len(actual_environment),
                "override_names": list(MINIO_CREDENTIAL_ENV),
                "consistent": True,
            },
            "port_binding": {
                "container_port": "9000/tcp",
                "host_ip": api_bindings[0]["HostIp"],
                "host_port": api_bindings[0]["HostPort"],
                "loopback_only": True,
            },
            "consistent": True,
        },
    }


def _structured_error_codes(value):
    codes = []
    if type(value) is dict:
        for key, child in value.items():
            if key.lower().replace("_", "") in {"code", "errorcode"} and isinstance(child, str):
                codes.append(child)
            codes.extend(_structured_error_codes(child))
    elif isinstance(value, list):
        for child in value:
            codes.extend(_structured_error_codes(child))
    return codes


def minio_bucket_stat_evidence(result, bucket, target, sensitive_values=()):
    """Prove absence only from a bucket-bound, exact NoSuchBucket code."""
    raw_stdout = result.stdout or ""
    raw_stderr = result.stderr or ""
    stdout, stderr = raw_stdout, raw_stderr
    redacted = False
    for value in sorted(
        {value for value in sensitive_values if isinstance(value, str) and value},
        key=len, reverse=True,
    ):
        if value in stdout or value in stderr:
            redacted = True
        stdout = stdout.replace(value, "<redacted>")
        stderr = stderr.replace(value, "<redacted>")
    records = []
    parse_errors = []
    for stream, value in (("stdout", stdout), ("stderr", stderr)):
        for line_number, line in enumerate(value.splitlines(), 1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as error:
                parse_errors.append({
                    "stream": stream,
                    "line": line_number,
                    "error": error.msg,
                })
    error_codes = sorted(set(_structured_error_codes(records)))
    structured = bool(records) and not parse_errors
    bucket_error_records = []
    fatal_absence_records = []
    unrecognized_records = []
    for index, record in enumerate(records):
        error = record.get("error") if type(record) is dict else None
        cause = error.get("cause") if type(error) is dict else None
        detail = cause.get("error") if type(cause) is dict else None
        code = detail.get("Code") if type(detail) is dict else None
        reported_bucket = None
        if type(detail) is dict:
            reported_bucket = detail.get("Bucket") or detail.get("BucketName")
        bucket_missing = (
            type(record) is dict
            and record.get("status") == "error"
            and type(error) is dict
            and error.get("type") == "error"
            and type(cause) is dict
            and code == "NoSuchBucket"
            and reported_bucket == bucket
        )
        fatal_absence = (
            type(record) is dict
            and record.get("status") == "error"
            and type(error) is dict
            and error.get("type") == "fatal"
            and error.get("message") == f"Unable to stat `{target}`."
            and type(cause) is dict
            and cause.get("message") == "Object does not exist"
        )
        if bucket_missing:
            bucket_error_records.append(index)
        elif fatal_absence:
            fatal_absence_records.append(index)
        else:
            unrecognized_records.append(index)
    normalized_no_such_bucket = (
        result.returncode != 0
        and structured
        and bool(bucket_error_records)
        and bool(fatal_absence_records)
        and not unrecognized_records
        and all(code == "NoSuchBucket" for code in error_codes)
    )
    explicit_no_such_bucket = (
        normalized_no_such_bucket
    )
    return {
        "returncode": result.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_sha256": hashlib.sha256(raw_stdout.encode()).hexdigest(),
        "stderr_sha256": hashlib.sha256(raw_stderr.encode()).hexdigest(),
        "output_redacted": redacted,
        "json_records": records,
        "json_parse_errors": parse_errors,
        "structured": structured,
        "error_codes": error_codes,
        "classification": {
            "code": "NoSuchBucket" if normalized_no_such_bucket else None,
            "basis": "mc-json-bucket-and-fatal" if normalized_no_such_bucket else None,
            "bucket": bucket,
            "target": target,
            "bucket_error_records": bucket_error_records,
            "fatal_absence_records": fatal_absence_records,
            "unrecognized_records": unrecognized_records,
            "conclusive": normalized_no_such_bucket,
        },
        "explicit_no_such_bucket": explicit_no_such_bucket,
        "bucket_absent": explicit_no_such_bucket,
    }


def minio_json_command_evidence(
    result, operation, target, *, sensitive_values=(), observed_at=None,
):
    """Archive one bucket-bound MinIO command with reparsable NDJSON output."""
    if not isinstance(operation, str) or not operation:
        raise RuntimeError("MinIO evidence operation is invalid")
    if not isinstance(target, str) or not target:
        raise RuntimeError("MinIO evidence target is invalid")
    stdout, stderr = result.stdout or "", result.stderr or ""
    for secret in sensitive_values:
        if isinstance(secret, str) and secret and (
            secret in stdout or secret in stderr
        ):
            raise RuntimeError("MinIO evidence contained sensitive material")
    records, parse_errors = [], []
    for stream, value in (("stdout", stdout), ("stderr", stderr)):
        for line_number, line in enumerate(value.splitlines(), 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                parse_errors.append({
                    "stream": stream, "line": line_number,
                    "error": error.msg,
                })
            else:
                records.append(record)
    return {
        "operation": operation,
        "target": target,
        "returncode": result.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode()).hexdigest(),
        "json_records": records,
        "json_parse_errors": parse_errors,
        "record_count": len(records),
        "observed_at": observed_at or utc(),
    }


def minio_bucket_stat_proves_presence(evidence, bucket, *, require_empty=False):
    """Return whether one reparsable mc stat result proves this bucket exists."""
    if type(evidence) is not dict:
        return False
    records = evidence.get("json_records")
    usage = (
        records[0].get("Usage")
        if isinstance(records, list) and len(records) == 1
        and type(records[0]) is dict else None
    )
    objects = usage.get("objectsCount") if type(usage) is dict else None
    return (
        evidence.get("returncode") == 0
        and evidence.get("stderr") == ""
        and evidence.get("json_parse_errors") == []
        and evidence.get("record_count") == 1
        and records[0].get("status") == "success"
        and records[0].get("name") == bucket + "/"
        and type(objects) is int and not isinstance(objects, bool)
        and objects >= 0
        and (not require_empty or objects == 0)
    )


def minio_object_inventory_proves_activity(records, bucket):
    """Validate pinned mc ls object records and require one nonempty contract file."""
    if not isinstance(records, list) or not records:
        return False
    keys = set()
    active = False
    expected_url = f"http://127.0.0.1:9000/{bucket}/"
    required = {
        "status", "type", "lastModified", "size", "key", "etag", "url",
        "versionOrdinal", "storageClass",
    }
    for record in records:
        if type(record) is not dict or not required.issubset(record):
            return False
        key = record.get("key")
        object_type = record.get("type")
        size = record.get("size")
        if (
            record.get("status") != "success"
            or object_type not in {"file", "folder"}
            or not isinstance(record.get("lastModified"), str)
            or not record["lastModified"]
            or type(size) is not int or isinstance(size, bool) or size < 0
            or not isinstance(key, str) or not key or key in keys
            or not isinstance(record.get("etag"), str)
            or re.fullmatch(r"[0-9a-f]{32}(?:-[1-9]\d*)?", record["etag"] or "") is None
            or record.get("url") != expected_url
            or type(record.get("versionOrdinal")) is not int
            or isinstance(record.get("versionOrdinal"), bool)
            or record["versionOrdinal"] < 1
            or not isinstance(record.get("storageClass"), str)
            or not record["storageClass"]
            or (object_type == "folder") != key.endswith("/")
            or (object_type == "folder" and size != 0)
        ):
            return False
        keys.add(key)
        active = active or (
            object_type == "file" and key.startswith("contract/") and size > 0
        )
    return active


def support_s3_loopback_endpoint(support_container):
    """Read the S3 endpoint only from the already validated launch contract."""
    if type(support_container) is not dict:
        raise RuntimeError("S3 support launch evidence is invalid")
    contract = support_container.get("launch_contract")
    binding = contract.get("port_binding") if type(contract) is dict else None
    if (
        type(contract) is not dict
        or contract.get("consistent") is not True
        or type(binding) is not dict
        or set(binding) != {
            "container_port", "host_ip", "host_port", "loopback_only",
        }
        or binding.get("container_port") != "9000/tcp"
        or binding.get("host_ip") != "127.0.0.1"
        or binding.get("loopback_only") is not True
        or not re.fullmatch(r"[1-9]\d{0,4}", binding.get("host_port") or "")
        or int(binding["host_port"]) > 65535
    ):
        raise RuntimeError("S3 support launch contract has no verified loopback endpoint")
    return "127.0.0.1", int(binding["host_port"])


def _sigv4_key(secret_key, date_stamp, region, service):
    date_key = hmac.new(
        ("AWS4" + secret_key).encode(), date_stamp.encode(), hashlib.sha256,
    ).digest()
    region_key = hmac.new(date_key, region.encode(), hashlib.sha256).digest()
    service_key = hmac.new(region_key, service.encode(), hashlib.sha256).digest()
    return hmac.new(service_key, b"aws4_request", hashlib.sha256).digest()


def _s3_error_classification(body, status, bucket):
    values = {
        "code": None,
        "bucket_name": None,
        "resource": None,
        "request_id": None,
        "host_id": None,
    }
    structurally_valid = False
    try:
        if b"<!DOCTYPE" in body.upper() or b"<!ENTITY" in body.upper():
            raise ET.ParseError("DTD and entities are forbidden")
        root = ET.fromstring(body)
        children = list(root)
        tags = [child.tag for child in children]
        required_tags = {
            "Code", "Message", "BucketName", "Resource", "RequestId", "HostId",
        }
        structurally_valid = (
            root.tag == "Error"
            and not root.attrib
            and set(tags) == required_tags
            and len(tags) == len(required_tags)
            and all(
                isinstance(child.tag, str)
                and not child.attrib
                and not list(child)
                and child.text is not None
                and bool(child.text.strip())
                for child in children
            )
        )
        mapping = {
            "code": "Code",
            "bucket_name": "BucketName",
            "resource": "Resource",
            "request_id": "RequestId",
            "host_id": "HostId",
        }
        if structurally_valid:
            by_tag = {child.tag: child for child in children}
            for name, tag in mapping.items():
                child = by_tag.get(tag)
                text = child.text.strip() if child is not None and child.text else None
                values[name] = text or None
            structurally_valid = all(values.values())
    except ET.ParseError:
        structurally_valid = False
    conclusive = (
        structurally_valid
        and status == 404
        and values["code"] == "NoSuchBucket"
        and values["bucket_name"] == bucket
        and values["resource"] == "/" + bucket
    )
    return {**values, "conclusive": conclusive}


def s3_bucket_absence_probe(
    support_container, bucket, access_key, secret_key, *, now=None,
    connection_factory=http.client.HTTPConnection,
):
    """Prove post-cleanup bucket absence with a loopback SigV4 ListObjectsV2."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket or ""):
        raise RuntimeError("S3 absence probe bucket is invalid")
    if not isinstance(access_key, str) or not access_key:
        raise RuntimeError("S3 absence probe access credential is invalid")
    if not isinstance(secret_key, str) or not secret_key:
        raise RuntimeError("S3 absence probe secret credential is invalid")
    host, port = support_s3_loopback_endpoint(support_container)
    timestamp = now or datetime.now(timezone.utc)
    if not isinstance(timestamp, datetime) or timestamp.tzinfo is None:
        raise RuntimeError("S3 absence probe timestamp is invalid")
    timestamp = timestamp.astimezone(timezone.utc)
    amz_date = timestamp.strftime("%Y%m%dT%H%M%SZ")
    signed_at = timestamp.isoformat(timespec="microseconds").replace("+00:00", "Z")
    date_stamp = timestamp.strftime("%Y%m%d")
    method = "GET"
    region = "us-east-1"
    service = "s3"
    algorithm = "AWS4-HMAC-SHA256"
    canonical_uri = "/" + bucket
    canonical_query = "list-type=2&max-keys=1"
    payload_hash = hashlib.sha256(b"").hexdigest()
    host_header = f"{host}:{port}"
    canonical_headers = (
        f"host:{host_header}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = "\n".join((
        method, canonical_uri, canonical_query, canonical_headers,
        signed_headers, payload_hash,
    ))
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join((
        algorithm, amz_date, credential_scope,
        hashlib.sha256(canonical_request.encode()).hexdigest(),
    ))
    signature = hmac.new(
        _sigv4_key(secret_key, date_stamp, region, service),
        string_to_sign.encode(), hashlib.sha256,
    ).hexdigest()
    authorization = (
        f"{algorithm} Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    connection = connection_factory(host, port, timeout=30)
    try:
        connection.request(
            method, canonical_uri + "?" + canonical_query,
            headers={
                "Host": host_header,
                "x-amz-content-sha256": payload_hash,
                "x-amz-date": amz_date,
                "Authorization": authorization,
            },
        )
        response = connection.getresponse()
        status = response.status
        body = response.read(1024 * 1024 + 1)
    finally:
        connection.close()
    if type(status) is not int or isinstance(status, bool):
        raise RuntimeError("S3 absence probe returned an invalid HTTP status")
    if not isinstance(body, bytes) or len(body) > 1024 * 1024:
        raise RuntimeError("S3 absence probe returned an invalid response body")
    for credential in (access_key, secret_key):
        if credential.encode() in body:
            raise RuntimeError("S3 absence probe response contained sensitive material")
    try:
        body_text = body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RuntimeError("S3 absence probe response is not UTF-8 XML") from error
    classification = _s3_error_classification(body, status, bucket)
    conclusive = classification["conclusive"]
    return {
        "operation": "ListObjectsV2",
        "endpoint": {
            "scheme": "http", "host": host, "port": port, "loopback_only": True,
        },
        "request": {
            "method": method,
            "bucket": bucket,
            "region": region,
            "service": service,
            "canonical_uri": canonical_uri,
            "canonical_query": canonical_query,
            "signature_algorithm": algorithm,
            "x_amz_date": amz_date,
            "signed_at": signed_at,
            "credential_sha256": {
                "access_key": hashlib.sha256(access_key.encode()).hexdigest(),
                "secret_key": hashlib.sha256(secret_key.encode()).hexdigest(),
            },
        },
        "response": {
            "http_status": status,
            "body": body_text,
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "body_bytes": len(body),
        },
        "classification": classification,
        "explicit_no_such_bucket": conclusive,
        "bucket_absent": conclusive,
    }


def s3_absence_evidence_matches(
    evidence, support_container, bucket, access_key, secret_key,
):
    """Recompute the nonsecret parts of a persisted signed absence proof."""
    if type(evidence) is not dict or set(evidence) != {
        "operation", "endpoint", "request", "response", "classification",
        "explicit_no_such_bucket", "bucket_absent",
    }:
        return False
    try:
        host, port = support_s3_loopback_endpoint(support_container)
    except RuntimeError:
        return False
    endpoint = evidence.get("endpoint")
    request = evidence.get("request")
    response = evidence.get("response")
    if type(endpoint) is not dict or type(request) is not dict or type(response) is not dict:
        return False
    body = response.get("body")
    if not isinstance(body, str):
        return False
    try:
        body_bytes = body.encode("utf-8")
    except UnicodeEncodeError:
        return False
    classification = _s3_error_classification(
        body_bytes, response.get("http_status"), bucket,
    )
    expected_credentials = {
        "access_key": hashlib.sha256(access_key.encode()).hexdigest(),
        "secret_key": hashlib.sha256(secret_key.encode()).hexdigest(),
    }
    if (
        not isinstance(request.get("x_amz_date"), str)
        or re.fullmatch(r"\d{8}T\d{6}Z", request["x_amz_date"]) is None
        or not valid_utc_timestamp(request.get("signed_at"))
    ):
        return False
    try:
        x_amz_date = datetime.strptime(
            request["x_amz_date"], "%Y%m%dT%H%M%SZ",
        ).replace(tzinfo=timezone.utc)
        signed_at = datetime.fromisoformat(
            request["signed_at"].replace("Z", "+00:00"),
        )
    except ValueError:
        return False
    return (
        evidence.get("operation") == "ListObjectsV2"
        and endpoint == {
            "scheme": "http", "host": host, "port": port,
            "loopback_only": True,
        }
        and request.get("method") == "GET"
        and request.get("bucket") == bucket
        and request.get("region") == "us-east-1"
        and request.get("service") == "s3"
        and request.get("canonical_uri") == "/" + bucket
        and request.get("canonical_query") == "list-type=2&max-keys=1"
        and request.get("signature_algorithm") == "AWS4-HMAC-SHA256"
        and x_amz_date == signed_at.replace(microsecond=0)
        and request.get("credential_sha256") == expected_credentials
        and response.get("http_status") == 404
        and response.get("body_sha256") == hashlib.sha256(body_bytes).hexdigest()
        and response.get("body_bytes") == len(body_bytes)
        and evidence.get("classification") == classification
        and classification.get("conclusive") is True
        and evidence.get("explicit_no_such_bucket") is True
        and evidence.get("bucket_absent") is True
    )


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")
    os.replace(temporary, path)


def request(base, path, method="GET", body=None, headers=None, timeout=30):
    target = urlsplit(base)
    connection = http.client.HTTPConnection(target.hostname, target.port, timeout=timeout)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.getheaders(), response.read()
    finally:
        connection.close()


def recv_exact(sock, size):
    value = b""
    while len(value) < size:
        part = sock.recv(size - len(value))
        if not part:
            raise RuntimeError("unexpected websocket EOF")
        value += part
    return value


def require_probe(condition, message, detail=None):
    if not condition:
        suffix = "" if detail is None else f": {detail!r}"
        raise RuntimeError(message + suffix)


def worker_retry_metrics(base):
    status, _, body = request(base, "/_internal/worker-retries", timeout=10)
    require_probe(status == 200, "worker retry metric endpoint failed", status)
    value = json.loads(body)
    require_probe(
        isinstance(value, dict)
        and set(value) == {"attempted", "recovered", "failed"}
        and all(isinstance(value[key], int) and not isinstance(value[key], bool) and value[key] >= 0 for key in value)
        and value["recovered"] + value["failed"] <= value["attempted"],
        "worker retry metrics are invalid", value,
    )
    return value


REPLAY_STATE_KEYS = {
    "reservedBytes", "activeReplayBodies", "peakReservedBytes",
    "recordedBytesTotal", "prefixLimitRejects", "aggregateLimitRejects",
    "perRequestLimitBytes", "aggregateLimitBytes",
}
REPLAY_MONOTONIC_KEYS = (
    "peakReservedBytes", "recordedBytesTotal",
    "prefixLimitRejects", "aggregateLimitRejects",
)


def request_replay_state(base):
    status, _, body = request(base, "/_internal/replay-state", timeout=10)
    require_probe(status == 200, "request replay state endpoint failed", status)
    value = json.loads(body)
    require_probe(
        isinstance(value, dict)
        and set(value) == REPLAY_STATE_KEYS
        and all(isinstance(value[key], int) and not isinstance(value[key], bool) and value[key] >= 0 for key in value)
        and value["perRequestLimitBytes"] == 8 * 1024 * 1024
        and value["aggregateLimitBytes"] == 16 * 1024 * 1024
        and value["reservedBytes"] <= value["aggregateLimitBytes"]
        and value["peakReservedBytes"] <= value["aggregateLimitBytes"],
        "request replay state is invalid", value,
    )
    return value


def wait_request_replay_clean(base, timeout=5, interval=.05):
    deadline = time.monotonic() + timeout
    while True:
        value = request_replay_state(base)
        if value["reservedBytes"] == 0 and value["activeReplayBodies"] == 0:
            return value
        remaining = deadline - time.monotonic()
        require_probe(remaining > 0, "request replay resources did not become idle", value)
        time.sleep(min(interval, remaining))


def websocket_frame(sock, first_byte=None):
    """Read one RFC 6455 frame and return its observable wire fields."""
    if first_byte is None:
        first, second = recv_exact(sock, 2)
    else:
        first = first_byte if isinstance(first_byte, int) else first_byte[0]
        second = recv_exact(sock, 1)[0]
    length_code = second & 0x7f
    length = length_code
    if length_code == 126:
        length = struct.unpack("!H", recv_exact(sock, 2))[0]
    elif length_code == 127:
        length = struct.unpack("!Q", recv_exact(sock, 8))[0]
    opcode = first & 0x0f
    rsv = (first >> 4) & 0x07
    if rsv:
        raise RuntimeError(f"websocket frame used unnegotiated RSV bits: {rsv}")
    if opcode not in {0, 1, 2, 8, 9, 10}:
        raise RuntimeError(f"websocket frame used reserved opcode: {opcode}")
    if opcode >= 8 and (not (first & 0x80) or length_code > 125):
        raise RuntimeError("websocket control frame is fragmented or oversized")
    masked = bool(second & 0x80)
    mask = recv_exact(sock, 4) if masked else b""
    payload = recv_exact(sock, length)
    if masked:
        payload = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
    return {
        "fin": bool(first & 0x80), "opcode": opcode, "rsv": rsv,
        "masked": masked, "payload": payload,
    }


def send_websocket_frame(sock, opcode, payload=b""):
    """Send a complete masked client frame."""
    payload = bytes(payload)
    mask = os.urandom(4)
    if len(payload) < 126:
        size = bytes([0x80 | len(payload)])
    elif len(payload) < 1 << 16:
        size = bytes([0x80 | 126]) + struct.pack("!H", len(payload))
    else:
        size = bytes([0x80 | 127]) + struct.pack("!Q", len(payload))
    sock.sendall(bytes([0x80 | opcode]) + size + mask + bytes(
        value ^ mask[index % 4] for index, value in enumerate(payload)
    ))


def websocket_data_frame(sock, expected_opcode, expected_payload, timeout=10):
    """Read through control traffic until the expected application frame."""
    deadline = time.monotonic() + timeout
    previous_timeout = sock.gettimeout()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out waiting for websocket data frame")
            sock.settimeout(remaining)
            frame = websocket_frame(sock)
            opcode, payload = frame["opcode"], frame["payload"]
            if frame["masked"]:
                raise RuntimeError("server sent a masked websocket frame")
            if not frame["fin"]:
                raise RuntimeError(f"fragmented websocket frame is unsupported: opcode={opcode}")
            if opcode == 9:
                send_websocket_frame(sock, 10, payload)
                continue
            if opcode == 10:
                continue
            if opcode == 8:
                code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
                reason = payload[2:].decode(errors="replace") if len(payload) >= 2 else ""
                raise RuntimeError(f"websocket closed before echo: code={code} reason={reason!r}")
            if opcode != expected_opcode or payload != expected_payload:
                raise RuntimeError(
                    f"unexpected websocket frame: opcode={opcode} bytes={len(payload)} "
                    f"expected_opcode={expected_opcode} expected_bytes={len(expected_payload)}"
                )
            return frame
    finally:
        sock.settimeout(previous_timeout)


def websocket_idle(sock, duration, frame_timeout=5):
    """Keep a socket protocol-active while proving application-level idleness."""
    deadline = time.monotonic() + duration
    previous_timeout = sock.gettimeout()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            sock.settimeout(remaining)
            try:
                first = recv_exact(sock, 1)[0]
            except socket.timeout:
                return
            # Once a frame has begun, give it a separate bounded completion
            # window. A header byte arriving at the idle deadline is traffic,
            # not proof that the connection timed out.
            sock.settimeout(frame_timeout)
            frame = websocket_frame(sock, first)
            opcode, payload = frame["opcode"], frame["payload"]
            if frame["masked"]:
                raise RuntimeError("server sent a masked websocket frame")
            if not frame["fin"]:
                raise RuntimeError(f"fragmented websocket frame during idle: opcode={opcode}")
            if opcode == 9:
                send_websocket_frame(sock, 10, payload)
            elif opcode == 10:
                continue
            elif opcode == 8:
                code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
                reason = payload[2:].decode(errors="replace") if len(payload) >= 2 else ""
                raise RuntimeError(f"websocket closed while idle: code={code} reason={reason!r}")
            else:
                raise RuntimeError(
                    f"unexpected websocket data while idle: opcode={opcode} bytes={len(payload)}"
                )
    finally:
        sock.settimeout(previous_timeout)


def websocket_close(sock, timeout=5):
    """Complete the client side of a normal WebSocket close handshake."""
    send_websocket_frame(sock, 8, struct.pack("!H", 1000))
    deadline = time.monotonic() + timeout
    previous_timeout = sock.gettimeout()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out waiting for websocket close frame")
            sock.settimeout(remaining)
            frame = websocket_frame(sock)
            opcode, payload = frame["opcode"], frame["payload"]
            if frame["masked"] or not frame["fin"]:
                raise RuntimeError("invalid server websocket control frame during close")
            if opcode == 9:
                send_websocket_frame(sock, 10, payload)
                continue
            if opcode == 10:
                continue
            if opcode != 8:
                raise RuntimeError(f"unexpected websocket opcode during close: {opcode}")
            code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
            reason = payload[2:].decode(errors="replace") if len(payload) >= 2 else ""
            if code != 1000:
                raise RuntimeError(f"unexpected websocket close: code={code} reason={reason!r}")
            return
    finally:
        sock.settimeout(previous_timeout)


def zombie_evidence(samples, expected_interval):
    """Classify identity-stable zombie observations and watcher coverage."""
    ordered = sorted(samples, key=lambda row: row.get("elapsed_seconds", -1))
    active, events = {}, []
    seen = set()
    reappearances = []
    previous = set()
    gaps = []
    observation_durations = []
    previous_finished = None
    previous_started = None
    for index, sample in enumerate(ordered):
        now = sample["elapsed_seconds"]
        observation_started = sample["observation_started_elapsed_seconds"]
        observation_finished = sample["observation_finished_elapsed_seconds"]
        if not (
            type(now) in (int, float) and math.isfinite(now)
            and type(observation_started) in (int, float) and math.isfinite(observation_started)
            and type(observation_finished) in (int, float) and math.isfinite(observation_finished)
            and 0 <= observation_started <= observation_finished == now
            and (previous_finished is None or observation_started >= previous_finished)
        ):
            raise RuntimeError("invalid or overlapping process observation interval")
        observation_durations.append(observation_finished - observation_started)
        if previous_started is not None:
            # A snapshot can represent any instant within its command interval.
            # Use the largest possible blind window between consecutive samples.
            gaps.append(observation_finished - previous_started)
        previous_started = observation_started
        previous_finished = observation_finished
        rows = (sample.get("processes") or {}).get("zombie_processes") or []
        current = {row["identity"]: row for row in rows}
        for identity in sorted(previous - set(current)):
            event = active.pop(identity)
            event["resolution"] = "reaped"
            events.append(event)
        for identity, process in current.items():
            if identity not in active:
                if identity in seen:
                    reappearances.append(identity)
                seen.add(identity)
                active[identity] = {
                    "identity": identity,
                    "host_pid": process["host_pid"],
                    "start_time_ticks": process["start_time_ticks"],
                    "first_elapsed_seconds": now,
                    "last_elapsed_seconds": now,
                    "first_observation_finished_elapsed_seconds": observation_finished,
                    "last_observation_started_elapsed_seconds": observation_started,
                    "observations": 1,
                }
            elif identity in previous:
                active[identity]["last_elapsed_seconds"] = now
                active[identity]["last_observation_started_elapsed_seconds"] = observation_started
                active[identity]["observations"] += 1
        previous = set(current)
    for identity in sorted(active):
        event = active[identity]
        event["resolution"] = "unresolved"
        events.append(event)
    for event in events:
        event["observed_span_seconds"] = max(
            0,
            event["last_observation_started_elapsed_seconds"]
            - event["first_observation_finished_elapsed_seconds"],
        )
        event["persistent"] = (
            event["observations"] >= 2 and event["observed_span_seconds"] >= 10
        )
    events.sort(key=lambda event: (event["first_elapsed_seconds"], event["identity"]))
    maximum_gap = max(gaps, default=0)
    maximum_observation_duration = max(observation_durations, default=0)
    coverage_limit = max(1.0, min(9.0, expected_interval * 2.0))
    duration_limit = max(1.0, expected_interval)
    watch_rows = [row for row in ordered if row.get("kind") == "watch"]
    watch_gaps = [
        after["observation_started_elapsed_seconds"]
        - before["observation_started_elapsed_seconds"]
        for before, after in zip(watch_rows, watch_rows[1:])
    ]
    cadence_evidence_present = any("kind" in row for row in ordered)
    cadence_minimum = expected_interval * .5
    cadence_maximum = coverage_limit
    cadence_pass = (
        not cadence_evidence_present
        or (
            len(watch_rows) >= 2
            and all(
                cadence_minimum <= gap <= cadence_maximum
                for gap in watch_gaps
            )
        )
    )
    persistent = [event for event in events if event["persistent"]]
    unresolved = [event for event in events if event["resolution"] == "unresolved"]
    continuity_pass = not reappearances
    coverage_pass = (
        len(ordered) >= 2
        and maximum_gap <= coverage_limit
        and maximum_observation_duration <= duration_limit
        and cadence_pass
    )
    return {
        "samples": len(ordered),
        "max_gap_seconds": maximum_gap,
        "coverage_limit_seconds": coverage_limit,
        "max_observation_duration_seconds": maximum_observation_duration,
        "observation_duration_limit_seconds": duration_limit,
        "periodic_watch_samples": len(watch_rows),
        "periodic_min_gap_seconds": min(watch_gaps, default=None),
        "periodic_max_gap_seconds": max(watch_gaps, default=None),
        "periodic_gap_minimum_seconds": cadence_minimum,
        "periodic_gap_maximum_seconds": cadence_maximum,
        "periodic_cadence_pass": cadence_pass,
        "coverage_pass": coverage_pass,
        "identity_reappearances": sorted(set(reappearances)),
        "identity_continuity_pass": continuity_pass,
        "events": events,
        "persistent_count": len(persistent),
        "unresolved_count": len(unresolved),
        "persistent_zombies_zero": not persistent,
        "zombie_backlog_cleared": not unresolved,
        "pass": coverage_pass and continuity_pass and not persistent and not unresolved,
    }


class Soak:
    def __init__(self, args):
        self.args = args
        self.output = (ROOT / args.output).resolve()
        try:
            self.output.relative_to((ROOT / "reports").resolve())
        except ValueError as error:
            raise ValueError("soak output must be inside reports/") from error
        if self.output.exists() and not args.overwrite:
            raise FileExistsError(f"refusing to overwrite existing soak report: {self.output}")
        self.started_wall = time.time()
        self.started = time.monotonic()
        self.observation_started_wall = self.started_wall
        self.observation_started = self.started
        self.deadline = self.started + args.duration
        self.stop = threading.Event()
        self.process_stop = threading.Event()
        self.sample_wakeup = threading.Event()
        self.interrupted = False
        self.lock = threading.RLock()
        self.drained = threading.Condition(self.lock)
        self.process_watch_lock = threading.Lock()
        self._finalize_condition = threading.Condition(threading.Lock())
        self._finalize_state = "pending"
        self._finalize_result = None
        self._finalize_error = None
        self.monitored_targets = {}
        self.target = None
        self.generation = 0
        self.churn_iterations = 0
        self.run_id = args.run_id or (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + os.urandom(4).hex())
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", self.run_id):
            raise ValueError("run ID must contain only letters, digits, underscore and hyphen")
        self.s3_bucket = args.s3_bucket or ("edge-soak-" + re.sub(r"[^a-z0-9]", "", self.run_id.lower())[-36:])
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", self.s3_bucket):
            raise ValueError(f"invalid S3 bucket name: {self.s3_bucket!r}")
        self.runtime_root = ROOT / "reports" / "release-soak-runtime" / self.run_id
        if self.runtime_root.exists():
            raise FileExistsError(f"refusing to reuse an existing soak evidence directory: {self.runtime_root}")
        self.sources = source_snapshot()
        image = docker("image", "inspect", args.image, "--format", "{{.Id}} {{json .RepoDigests}}")
        image_id, repo_digests = image.stdout.strip().split(" ", 1)
        self.image_id = image_id
        self.repo_digests = json.loads(repo_digests)
        self.support_container = inspect_support_container(
            args.s3_container, args.network, args.s3_access_key, args.s3_secret_key,
        )
        self.requested_limits = {
            "nano_cpus": requested_nano_cpus(args.cpus),
            "memory_bytes": requested_memory_bytes(args.memory),
            "memory_swap_bytes": requested_memory_bytes(args.memory_swap),
            "pids_limit": args.pids_limit,
        }
        self.runtime_root.mkdir(parents=True, mode=0o700)
        self.qualification = (
            args.duration >= 24 * 3600
            and 0 < args.roll_interval <= args.duration / 4
            and 0 < args.sample_interval <= 30
            and 0 < args.process_sample_interval <= 5
            and args.websocket_idle >= 65
            and args.minimum_scenario_successes >= 100
            and self.requested_limits["memory_bytes"] == CANDIDATE_MEMORY_BYTES
            and self.requested_limits["memory_swap_bytes"] == CANDIDATE_MEMORY_SWAP_BYTES
        )
        self.state = {
            "schema_version": 5,
            "status": "running",
            "scope": "Mixed HTTP/1.1, HTTP/2, WebSocket, slow I/O/backpressure, S3, waitUntil, ONNX, worker churn and blue/green replacement soak.",
            "started_at": utc(self.started_wall),
            "observation_started_at": utc(self.observation_started_wall),
            "updated_at": utc(),
            "duration_seconds": args.duration,
            "qualification_requires_seconds": 24 * 3600,
            "production_qualification": self.qualification,
            "run_id": self.run_id,
            "image": {"ref": args.image, "id": self.image_id, "repo_digests": self.repo_digests},
            "source_sha256": self.sources,
            "environment": {
                "platform": platform.platform(),
                "cpu_count": os.cpu_count(),
                "docker_server": docker("version", "--format", "{{.Server.Version}}").stdout.strip(),
                "network": args.network,
                "s3_bucket": self.s3_bucket,
                "s3_container": args.s3_container,
                "support_container": self.support_container,
            },
            "requested_config": {
                "image": args.image,
                "duration_seconds": args.duration,
                "roll_interval_seconds": args.roll_interval,
                "sample_interval_seconds": args.sample_interval,
                "process_sample_interval_seconds": args.process_sample_interval,
                "diagnostics_interval": args.diagnostics_interval,
                "drain_delay_seconds": args.drain_delay,
                "drain_timeout_seconds": args.drain_timeout,
                "websocket_idle_seconds": args.websocket_idle,
                "rate_scale": args.rate_scale,
                "minimum_scenario_successes": args.minimum_scenario_successes,
                "network": args.network,
                "s3_bucket": args.s3_bucket,
                "s3_container": args.s3_container,
                "cpus": args.cpus,
                "memory": args.memory,
                "memory_swap": args.memory_swap,
                "pids_limit": args.pids_limit,
                "output": args.output,
                "run_id": args.run_id,
                "keep_containers": args.keep_containers,
                "overwrite": args.overwrite,
                "s3_access_key_sha256": hashlib.sha256(args.s3_access_key.encode()).hexdigest(),
                "s3_secret_key_sha256": hashlib.sha256(args.s3_secret_key.encode()).hexdigest(),
            },
            "config": {
                "resolved_run_id": self.run_id,
                "resolved_s3_bucket": self.s3_bucket,
                "resolved_output": str(self.output),
                "roll_interval_seconds": args.roll_interval,
                "sample_interval_seconds": args.sample_interval,
                "process_sample_interval_seconds": args.process_sample_interval,
                "process_observation_retry_count": PROCESS_OBSERVATION_RETRIES,
                "process_observation_retry_delay_seconds": PROCESS_OBSERVATION_RETRY_DELAY_SECONDS,
                "diagnostics_interval": args.diagnostics_interval,
                "drain_delay_seconds": args.drain_delay,
                "rate_scale": args.rate_scale,
                "cpus": args.cpus,
                "memory": args.memory,
                "memory_swap": args.memory_swap,
                "pids_limit": args.pids_limit,
                "docker_limits": self.requested_limits,
                "websocket_idle_seconds": args.websocket_idle,
                "drain_timeout_seconds": args.drain_timeout,
                "minimum_scenario_successes": args.minimum_scenario_successes,
                "keep_containers": args.keep_containers,
                "scenario_intervals_seconds": {
                    name: interval / args.rate_scale
                    for name, interval in SCENARIO_INTERVALS.items()
                },
            },
            "scenarios": {},
            "scenario_activity": {},
            "resource_samples": [],
            "process_samples": [],
            "process_observation_retries": [],
            "memory_samples": [],
            "host_admission_samples": [],
            "rollouts": [],
            "launches": [],
            "container_removals": [],
            "state_volume_creations": [],
            "state_volume_removals": [],
            "containers": [],
            "errors": [],
            "storage": {"status": "not-started", "bucket": self.s3_bucket},
            "preflight": {"status": "not-started"},
            "finalization": {"state": "pending", "attempts": 0},
        }
        if self.qualification and args.keep_containers:
            self.state["errors"].append({
                "timestamp": utc(),
                "scenario": "keep-containers",
                "generation": None,
                "error": "--keep-containers is forbidden for a production-qualification soak",
            })

    def minio(self, *arguments, check=True, timeout=60):
        try:
            return docker(
                "exec", self.args.s3_container, "mc", *arguments,
                check=check, timeout=timeout,
            )
        except Exception as error:
            # `mc alias set` carries both credentials in argv. In particular,
            # TimeoutExpired renders that argv in its message, so never allow a
            # command exception to cross into the persisted error ledger.
            error_type = type(error).__name__
            raise RuntimeError(
                f"MinIO command execution raised {error_type}"
            ) from None

    def prepare_storage(self):
        alias = "release-soak"
        credentials = (self.args.s3_access_key, self.args.s3_secret_key)
        alias_result = self.minio(
            "alias", "set", alias, "http://127.0.0.1:9000",
            self.args.s3_access_key, self.args.s3_secret_key, check=False,
        )
        if alias_result.returncode != 0:
            raise RuntimeError("could not configure the isolated MinIO alias")
        target = f"{alias}/{self.s3_bucket}"
        existing = self.minio("stat", "--json", target, check=False)
        pre_create_absence_probe = {
            "observed_at": utc(),
            "probe": s3_bucket_absence_probe(
                self.support_container, self.s3_bucket,
                self.args.s3_access_key, self.args.s3_secret_key,
            ),
        }
        if (
            existing.returncode == 0
            or pre_create_absence_probe["probe"].get("bucket_absent") is not True
        ):
            raise RuntimeError(
                "refusing to create a soak bucket without typed pre-creation absence"
            )
        self.state["storage"] = {
            "status": "creation-intent", "bucket": self.s3_bucket,
            "alias": alias,
            "target": target,
            "bucket_derivation": (
                "run-id" if self.args.s3_bucket is None else "explicit"
            ),
            "created_by_run": False,
            "creation_attempted": True,
            "pre_create_absence_probe": pre_create_absence_probe,
        }
        # Persist the unique, signed-absence-bound intent before the side
        # effect. If the CLI loses its response, finalization can confirm the
        # now-present empty bucket before claiming and deleting it.
        self.checkpoint()
        result = None
        creation_error = None
        try:
            result = self.minio("mb", "--json", target, check=False)
            self.state["storage"]["create"] = minio_json_command_evidence(
                result, "MakeBucket", target, sensitive_values=credentials,
            )
        except Exception as error:
            creation_error = error
            self.state["storage"]["create_exception_type"] = type(error).__name__

        post_create_stat = None
        try:
            post = self.minio("stat", "--json", target, check=False)
            post_create_stat = minio_json_command_evidence(
                post, "StatBucket", target, sensitive_values=credentials,
            )
        except Exception as error:
            self.state["storage"]["presence_exception_type"] = type(error).__name__

        command_succeeded = result is not None and result.returncode == 0
        unique_run_bucket = (
            self.args.s3_bucket is None
            and self.s3_bucket == "edge-soak-" + re.sub(
                r"[^a-z0-9]", "", self.run_id.lower(),
            )[-36:]
        )
        ownership_confirmed = (
            (command_succeeded or unique_run_bucket)
            and minio_bucket_stat_proves_presence(
                post_create_stat, self.s3_bucket, require_empty=True,
            )
        )
        if ownership_confirmed:
            storage = self.state["storage"]
            storage["created_by_run"] = True
            storage["post_create_stat"] = post_create_stat
            storage["status"] = "preparing"
            storage.pop("presence_exception_type", None)
            # Persist ownership before interpreting the mc response. A valid
            # side effect with malformed or lost response must still be safely
            # cleaned during finalization.
            self.checkpoint()
        else:
            # One bounded recovery stat covers a transient response failure and
            # records ownership only for a run-derived bucket or an rc=0 create.
            try:
                self.ensure_storage_cleanup_ownership()
            except Exception:
                pass

        create = self.state["storage"].get("create")
        created = (
            creation_error is None
            and type(create) is dict
            and create.get("returncode") == 0
            and create.get("stderr") == ""
            and create.get("json_parse_errors") == []
            and create.get("record_count") == 1
            and create.get("json_records") == [{
                "status": "success", "bucket": target, "region": "",
            }]
        )
        if creation_error is not None:
            raise RuntimeError(
                f"isolated soak bucket creation raised {type(creation_error).__name__}"
            ) from None
        if not created:
            safe_result = safe_command_result_evidence(
                result, expose_streams=False,
            )
            raise RuntimeError(
                f"could not create isolated soak bucket: {safe_result!r}"
            )
        if self.state["storage"].get("created_by_run") is not True:
            raise RuntimeError("created soak bucket stat proof is invalid")
        listed = self.minio("ls", "--recursive", "--json", target, check=False)
        initial_objects = minio_json_command_evidence(
            listed, "ListObjects", target, sensitive_values=credentials,
        )
        incomplete = self.minio(
            "ls", "--recursive", "--incomplete", "--json", target,
            check=False,
        )
        initial_multipart = minio_json_command_evidence(
            incomplete, "ListIncompleteUploads", target,
            sensitive_values=credentials,
        )
        if not (
            listed.returncode == incomplete.returncode == 0
            and listed.stderr == incomplete.stderr == ""
            and initial_objects["json_parse_errors"] == []
            and initial_multipart["json_parse_errors"] == []
            and initial_objects["record_count"] == 0
            and initial_multipart["record_count"] == 0
        ):
            raise RuntimeError("isolated soak bucket was not empty at creation")
        self.state["storage"].update({
            "status": "running",
            "initial_objects_inventory": initial_objects,
            "initial_multipart_inventory": initial_multipart,
            "initial_objects": initial_objects["record_count"],
            "initial_multipart": initial_multipart["record_count"],
            "prepared_at": utc(),
        })
        self.state["storage"].pop("creation_attempted", None)
        self.state["storage"].pop("create_exception_type", None)
        self.checkpoint()

    def storage_ownership_context_valid(self, storage):
        """Check that cleanup ownership is bound to this run and signed absence."""
        alias = "release-soak"
        target = f"{alias}/{self.s3_bucket}"
        requested_bucket = self.args.s3_bucket
        expected_derivation = "run-id" if requested_bucket is None else "explicit"
        expected_bucket = (
            "edge-soak-" + re.sub(r"[^a-z0-9]", "", self.run_id.lower())[-36:]
            if requested_bucket is None else requested_bucket
        )
        pre = storage.get("pre_create_absence_probe")
        return (
            storage.get("bucket") == self.s3_bucket == expected_bucket
            and storage.get("alias") == alias
            and storage.get("target") == target
            and storage.get("bucket_derivation") == expected_derivation
            and type(pre) is dict and set(pre) == {"observed_at", "probe"}
            and valid_utc_timestamp(pre.get("observed_at"))
            and s3_absence_evidence_matches(
                pre.get("probe"), self.support_container, self.s3_bucket,
                self.args.s3_access_key, self.args.s3_secret_key,
            )
        )

    def ensure_storage_cleanup_ownership(self):
        """Recover only a pre-proved run bucket after an ambiguous create."""
        storage = self.state["storage"]
        if not self.storage_ownership_context_valid(storage):
            raise RuntimeError("refusing storage cleanup without bound run ownership")
        if storage.get("created_by_run") is True:
            if not minio_bucket_stat_proves_presence(
                storage.get("post_create_stat"), self.s3_bucket,
                require_empty=True,
            ):
                raise RuntimeError("owned bucket creation stat proof is invalid")
            return
        if storage.get("creation_attempted") is not True:
            raise RuntimeError("refusing storage cleanup without a creation attempt")
        create = storage.get("create")
        command_succeeded = type(create) is dict and create.get("returncode") == 0
        unique_run_bucket = storage.get("bucket_derivation") == "run-id"
        if not (command_succeeded or unique_run_bucket):
            raise RuntimeError("ambiguous explicit bucket creation is not owned")
        target = storage["target"]
        credentials = (self.args.s3_access_key, self.args.s3_secret_key)
        post = self.minio("stat", "--json", target, check=False)
        evidence = minio_json_command_evidence(
            post, "StatBucket", target, sensitive_values=credentials,
        )
        if not minio_bucket_stat_proves_presence(
            evidence, self.s3_bucket, require_empty=True,
        ):
            raise RuntimeError("ambiguous bucket creation could not be verified")
        storage["post_create_stat"] = evidence
        storage["created_by_run"] = True
        storage["status"] = "preparing"
        storage.pop("presence_exception_type", None)
        self.checkpoint()

    def cleanup_storage(self):
        storage = self.state["storage"]
        self.ensure_storage_cleanup_ownership()
        alias = storage.get("alias", "release-soak")
        target = f"{alias}/{self.s3_bucket}"
        credentials = (self.args.s3_access_key, self.args.s3_secret_key)
        objects = incomplete = None
        try:
            objects = self.minio("ls", "--recursive", "--json", target, check=False)
            object_inventory = minio_json_command_evidence(
                objects, "ListObjectsBeforeCleanup", target,
                sensitive_values=credentials,
            )
        except Exception as error:
            object_inventory = {"exception_type": type(error).__name__}
        try:
            incomplete = self.minio(
                "ls", "--recursive", "--incomplete", "--json", target,
                check=False,
            )
            multipart_inventory = minio_json_command_evidence(
                incomplete, "ListIncompleteUploadsBeforeCleanup", target,
                sensitive_values=credentials,
            )
        except Exception as error:
            multipart_inventory = {"exception_type": type(error).__name__}
        storage["objects_before_cleanup_inventory"] = object_inventory
        storage["multipart_before_cleanup_inventory"] = multipart_inventory
        storage["objects_before_cleanup"] = object_inventory.get("record_count")
        storage["multipart_before_cleanup"] = multipart_inventory.get("record_count")
        inventories_valid = (
            objects is not None and incomplete is not None
            and
            objects.returncode == incomplete.returncode == 0
            and objects.stderr == incomplete.stderr == ""
            and object_inventory["json_parse_errors"] == []
            and multipart_inventory["json_parse_errors"] == []
            and minio_object_inventory_proves_activity(
                object_inventory["json_records"], self.s3_bucket,
            )
        )
        if not inventories_valid:
            self.add_error(
                "storage-pre-cleanup-inventory",
                "MinIO object or multipart inventory command failed",
            )
        cleanup_arguments = (
            ("rm", "--incomplete", "--recursive", "--force", target),
            ("rm", "--recursive", "--force", target),
            ("rb", target),
        )

        def cleanup_sweep():
            returncodes = []
            for arguments in cleanup_arguments:
                try:
                    row = self.minio(*arguments, check=False)
                except Exception:
                    returncodes.append(None)
                else:
                    returncodes.append(row.returncode)
            return returncodes

        cleanup_returncodes = cleanup_sweep()

        def final_proofs():
            try:
                verify = self.minio("stat", "--json", target, check=False)
                stat = minio_bucket_stat_evidence(
                    verify, self.s3_bucket, target, credentials,
                )
            except Exception as error:
                stat = {"exception_type": type(error).__name__}
            try:
                proof = s3_bucket_absence_probe(
                    self.support_container, self.s3_bucket,
                    self.args.s3_access_key, self.args.s3_secret_key,
                )
                absence = {
                    "observed_at": utc(),
                    "probe": proof,
                }
            except Exception as error:
                absence = {
                    "observed_at": utc(),
                    "exception_type": type(error).__name__,
                }
            return stat, absence

        final_stat, final_absence_probe = final_proofs()
        if (
            not all(value == 0 for value in cleanup_returncodes)
            or (final_absence_probe.get("probe") or {}).get(
                "bucket_absent"
            ) is not True
        ):
            storage["cleanup_retry_returncodes"] = cleanup_sweep()
            final_stat, final_absence_probe = final_proofs()
        storage["cleanup_returncodes"] = cleanup_returncodes
        storage["final_stat"] = final_stat
        storage["final_absence_probe"] = final_absence_probe
        cleanup_succeeded = (
            inventories_valid
            and all(value == 0 for value in cleanup_returncodes)
            and (final_absence_probe.get("probe") or {}).get(
                "bucket_absent"
            ) is True
        )
        # Report physical absence independently from qualification evidence.
        # A failed inventory or transient command still fails the run, while a
        # signed final probe can prove that no bucket was left behind.
        storage["bucket_absent"] = (
            (final_absence_probe.get("probe") or {}).get("bucket_absent") is True
        )
        storage["status"] = "passed" if cleanup_succeeded else "failed"
        if storage["status"] != "passed":
            self.add_error("storage-cleanup", {
                "cleanup_returncodes": storage["cleanup_returncodes"],
                "final_stat": final_stat,
                "final_absence_probe": final_absence_probe,
            })

    def checkpoint(self, refresh_elapsed=True):
        with self.lock:
            self.state["updated_at"] = utc()
            if refresh_elapsed:
                self.state["elapsed_seconds"] = time.monotonic() - self.started
            atomic_json(self.output, self.state)

    def add_error(self, scenario, error, generation=None):
        message = str(error) or repr(error)
        with self.lock:
            if len(self.state["errors"]) < 200:
                self.state["errors"].append({
                    "timestamp": utc(), "scenario": scenario, "generation": generation,
                    "error": message[:2000],
                })
        # Every persisted error already makes acceptance impossible. Wake the
        # executor immediately so it closes admission and runs the ordinary
        # drain/evidence/cleanup path instead of consuming the rest of a 24h
        # qualification window. Some credential-redaction and finalization
        # tests deliberately construct only the persistence subset of Soak.
        stop = getattr(self, "stop", None)
        if stop is not None:
            stop.set()
        sample_wakeup = getattr(self, "sample_wakeup", None)
        if sample_wakeup is not None:
            sample_wakeup.set()

    def mark_terminal_error(self, scenario, error, finalization_failed=False):
        """Record a terminal error without allowing persistence failures to replace it."""
        message = str(error) or repr(error)
        with self.lock:
            errors = self.state.setdefault("errors", [])
            already_recorded = any(
                type(row) is dict
                and row.get("scenario") == scenario
                and row.get("generation") is None
                and row.get("error") == message[:2000]
                for row in errors
            )
            if scenario is not None and not already_recorded and len(errors) < 200:
                errors.append({
                    "timestamp": utc(), "scenario": scenario, "generation": None,
                    "error": message[:2000],
                })
            self.state["status"] = (
                "interrupted" if getattr(self, "interrupted", False) else "failed"
            )
            self.state.setdefault("finished_at", utc())
            self.state.setdefault(
                "elapsed_seconds",
                max(0, time.monotonic() - getattr(self, "started", time.monotonic())),
            )
            if finalization_failed:
                record = self.state["finalization"]
                record.pop("result", None)
                record.update({
                    "state": "failed",
                    "finished_at": utc(),
                    "error": message,
                })

    def checkpoint_terminal_error(self, original_error):
        """Best-effort atomic terminal checkpoint while preserving original_error."""
        try:
            self.checkpoint(refresh_elapsed=False)
            return True
        except BaseException as checkpoint_error:
            checkpoint_message = str(checkpoint_error) or repr(checkpoint_error)
            try:
                with self.lock:
                    errors = self.state.setdefault("errors", [])
                    if len(errors) < 200:
                        errors.append({
                            "timestamp": utc(), "scenario": "terminal-checkpoint",
                            "generation": None, "error": checkpoint_message[:2000],
                        })
                    self.state["status"] = (
                        "interrupted" if getattr(self, "interrupted", False) else "failed"
                    )
                    self.state.setdefault("finished_at", utc())
                    self.state.setdefault(
                        "elapsed_seconds",
                        max(
                            0,
                            time.monotonic()
                            - getattr(self, "started", time.monotonic()),
                        ),
                    )
                    self.state["updated_at"] = utc()
                    atomic_json(self.output, self.state)
            except BaseException:
                pass
            if original_error is None:
                raise
            return False

    def mark_generation_active(self, target, wall=None, elapsed=None):
        wall = time.time() if wall is None else wall
        elapsed = max(0, time.monotonic() - self.observation_started) if elapsed is None else elapsed
        key = str(target["generation"])
        with self.lock:
            if key in self.state["scenario_activity"]:
                raise RuntimeError(f"generation {target['generation']} was activated twice")
            row = {
                "generation": target["generation"],
                "container": target["name"],
                "active_started_at": utc(wall),
                "active_started_elapsed_seconds": elapsed,
                "active_finished_at": None,
                "active_finished_elapsed_seconds": None,
                "scenarios": {},
            }
            self.state["scenario_activity"][key] = row
            target["traffic_started_at"] = row["active_started_at"]
            target["traffic_started_elapsed_seconds"] = elapsed

    def mark_generation_retired(self, target, wall=None, elapsed=None):
        wall = time.time() if wall is None else wall
        elapsed = max(0, time.monotonic() - self.observation_started) if elapsed is None else elapsed
        key = str(target["generation"])
        with self.lock:
            row = self.state["scenario_activity"].get(key)
            if not isinstance(row, dict):
                raise RuntimeError(f"generation {target['generation']} has no traffic start boundary")
            if row["active_finished_at"] is not None:
                return
            if elapsed < row["active_started_elapsed_seconds"]:
                raise RuntimeError(f"generation {target['generation']} traffic boundaries are reversed")
            row["active_finished_at"] = utc(wall)
            row["active_finished_elapsed_seconds"] = elapsed
            target["traffic_finished_at"] = row["active_finished_at"]
            target["traffic_finished_elapsed_seconds"] = elapsed

    def stop_admissions(self):
        """Atomically close admission and persist the current traffic boundary."""
        with self.drained:
            observed_monotonic = time.monotonic()
            observed_wall = time.time()
            deadline = getattr(self, "deadline", None)
            if (
                type(deadline) in (int, float)
                and not isinstance(deadline, bool)
                and math.isfinite(deadline)
                and observed_monotonic >= deadline
            ):
                cutoff_monotonic = deadline
                workload_started_wall = getattr(self, "workload_started_wall", None)
                workload_started_monotonic = getattr(self, "started", None)
                if (
                    type(workload_started_wall) in (int, float)
                    and not isinstance(workload_started_wall, bool)
                    and math.isfinite(workload_started_wall)
                    and type(workload_started_monotonic) in (int, float)
                    and not isinstance(workload_started_monotonic, bool)
                    and math.isfinite(workload_started_monotonic)
                ):
                    cutoff_wall = (
                        workload_started_wall
                        + cutoff_monotonic - workload_started_monotonic
                    )
                else:
                    cutoff_wall = observed_wall - (observed_monotonic - cutoff_monotonic)
            else:
                cutoff_monotonic = observed_monotonic
                cutoff_wall = observed_wall
            self.stop.set()
            target = self.target
            if target is not None:
                target["retiring"] = True
                cutoff_elapsed = max(
                    0, cutoff_monotonic - self.observation_started,
                )
                self.mark_generation_retired(target, cutoff_wall, cutoff_elapsed)
            self.drained.notify_all()
            return target

    def scenario_continuity_limit(self, name):
        operation = (
            self.args.websocket_idle + 30.0
            if name == "websocket" else SCENARIO_OPERATION_LIMITS[name]
        )
        return operation + SCENARIO_INTERVALS[name] / self.args.rate_scale + 5.0

    def remove_container(self, name, generation, force=False, retain=False, reason="cleanup"):
        evidence = {
            "generation": generation,
            "container": name,
            "reason": reason,
            "force": force,
            "retained_by_request": retain,
        }
        try:
            creation = self.state_volume_creation(
                state_volume_name(self.run_id, generation), generation,
            )
            ownership_nonce = creation.get("ownership_nonce")
            detail = docker_inspect_one(
                ("inspect", name), "candidate container before removal",
            )
            labels = (detail.get("Config") or {}).get("Labels") or {}
            expected_labels = {
                RELEASE_SOAK_RUN_LABEL: self.run_id,
                RELEASE_SOAK_GENERATION_LABEL: str(generation),
                RELEASE_SOAK_KIND_LABEL: CANDIDATE_CONTAINER_KIND,
                RELEASE_SOAK_OWNERSHIP_LABEL: ownership_nonce,
            }
            if (
                detail.get("Name") != "/" + name
                or re.fullmatch(r"[0-9a-f]{64}", detail.get("Id") or "") is None
                or type(labels) is not dict
                or any(labels.get(key) != value for key, value in expected_labels.items())
            ):
                raise RuntimeError("candidate container ownership differs before removal")
            evidence.update({
                "ownership_nonce": ownership_nonce,
                "ownership_verified": True,
                "pre_remove_ownership": {
                    "id": detail["Id"],
                    "name": name,
                    "labels": expected_labels,
                },
            })
        except Exception as error:
            evidence.update({
                "attempted": False,
                "returncode": None,
                "ownership_verified": False,
                "status": "failed",
                "error": str(error),
                "recorded_at": utc(),
            })
            with self.lock:
                self.state["container_removals"].append(evidence)
            self.add_error("container-remove", evidence, generation)
            return evidence
        if retain:
            evidence.update({
                "attempted": False,
                "returncode": None,
                "status": "retained",
                "recorded_at": utc(),
            })
        else:
            arguments = ["rm"]
            if force:
                arguments.append("-f")
            arguments.append(name)
            try:
                result = docker(*arguments, check=False, timeout=30)
            except Exception as error:
                evidence.update({
                    "attempted": True,
                    "returncode": None,
                    "remove_exception": safe_command_exception_evidence(error),
                    "status": "failed",
                    "error": "container removal command raised an exception",
                    "recorded_at": utc(),
                })
                with self.lock:
                    self.state["container_removals"].append(evidence)
                self.add_error("container-remove", evidence, generation)
                return evidence
            remove_succeeded = (
                type(result.returncode) is int
                and result.returncode == 0
                and result.stdout == name + "\n"
                and result.stderr == ""
            )
            remove_result = safe_command_result_evidence(
                result, expose_streams=remove_succeeded,
            )
            try:
                inspect_result = docker(
                    "inspect", name, check=False, timeout=15,
                )
            except Exception as error:
                evidence.update({
                    "attempted": True,
                    **remove_result,
                    "post_remove_inspect_exception": (
                        safe_command_exception_evidence(error)
                    ),
                    "post_remove_inspect_not_found": False,
                    "status": "failed",
                    "error": "post-removal container absence probe raised an exception",
                    "recorded_at": utc(),
                })
                with self.lock:
                    self.state["container_removals"].append(evidence)
                self.add_error("container-remove", evidence, generation)
                return evidence
            not_found = docker_inspect_not_found(inspect_result, name)
            passed = (
                remove_succeeded and not_found
            )
            post_inspect = safe_command_result_evidence(
                inspect_result, expose_streams=not_found,
            )
            evidence.update({
                "attempted": True,
                **remove_result,
                **{
                    f"post_remove_inspect_{key}": value
                    for key, value in post_inspect.items()
                },
                "post_remove_inspect_not_found": not_found,
                "status": "passed" if passed else "failed",
                "recorded_at": utc(),
            })
        with self.lock:
            self.state["container_removals"].append(evidence)
        if not retain and evidence["status"] != "passed":
            self.add_error("container-remove", evidence, generation)
        return evidence

    def create_state_volume(self, generation, ownership_nonce):
        name = state_volume_name(self.run_id, generation)
        if re.fullmatch(r"[0-9a-f]{32}", ownership_nonce or "") is None:
            raise ValueError("state volume ownership nonce is invalid")
        pre_create = docker("volume", "inspect", name, check=False, timeout=15)
        pre_create_not_found = docker_volume_inspect_not_found(pre_create, name)
        evidence = {
            "generation": generation,
            "volume": name,
            "run_id": self.run_id,
            "ownership_nonce": ownership_nonce,
            "prechecked_at": utc(),
            "pre_create_inspect": {
                **safe_command_result_evidence(
                    pre_create, expose_streams=pre_create_not_found,
                ),
                "not_found": pre_create_not_found,
            },
            "ownership_verified": False,
            "status": "creating",
            "recorded_at": utc(),
        }
        with self.lock:
            self.state["state_volume_creations"].append(evidence)
        # Persist ownership intent before the Docker create side effect. A
        # terminal restart can therefore recover this deterministic resource.
        self.checkpoint()
        try:
            if evidence["pre_create_inspect"]["not_found"] is not True:
                raise RuntimeError(
                    f"refusing to reuse or ambiguously classify state volume {name}"
                )
            labels = {
                RELEASE_SOAK_RUN_LABEL: self.run_id,
                RELEASE_SOAK_GENERATION_LABEL: str(generation),
                RELEASE_SOAK_KIND_LABEL: CANDIDATE_STATE_VOLUME_KIND,
                RELEASE_SOAK_OWNERSHIP_LABEL: ownership_nonce,
            }
            try:
                result = docker(
                    "volume", "create",
                    "--driver", "local",
                    "--opt", f"type={STATE_VOLUME_DRIVER_OPTIONS['type']}",
                    "--opt", f"device={STATE_VOLUME_DRIVER_OPTIONS['device']}",
                    "--opt", f"o={STATE_VOLUME_DRIVER_OPTIONS['o']}",
                    "--label", f"{RELEASE_SOAK_RUN_LABEL}={self.run_id}",
                    "--label", f"{RELEASE_SOAK_GENERATION_LABEL}={generation}",
                    "--label", f"{RELEASE_SOAK_KIND_LABEL}={CANDIDATE_STATE_VOLUME_KIND}",
                    "--label", f"{RELEASE_SOAK_OWNERSHIP_LABEL}={ownership_nonce}",
                    name, check=False, timeout=30,
                )
            except Exception as error:
                evidence["create"] = safe_command_exception_evidence(error)
                raise RuntimeError(
                    "state volume creation command raised an exception"
                ) from None
            create_succeeded = (
                type(result.returncode) is int
                and result.returncode == 0
                and result.stdout == name + "\n"
                and result.stderr == ""
            )
            evidence["create"] = safe_command_result_evidence(
                result, expose_streams=create_succeeded,
            )
            if not create_succeeded:
                raise RuntimeError("state volume creation command failed")
            detail = docker_inspect_one(
                ("volume", "inspect", name), "candidate state volume",
            )
            evidence["inspect"] = state_volume_inspect_evidence(
                detail, name, self.run_id, generation, ownership_nonce,
            )
            evidence.update({
                "labels": labels,
                "ownership_verified": True,
                "status": "passed",
                "recorded_at": utc(),
            })
        except Exception as error:
            evidence.update({
                "ownership_verified": False,
                "status": "failed",
                "error": str(error),
                "recorded_at": utc(),
            })
            try:
                self.checkpoint()
            except Exception:
                pass
            raise
        self.checkpoint()
        return evidence

    def state_volume_creation(self, name, generation):
        with self.lock:
            matches = [
                row for row in self.state.get("state_volume_creations", [])
                if row.get("volume") == name and row.get("generation") == generation
            ]
        if len(matches) != 1:
            raise RuntimeError(
                f"state volume ownership ledger is ambiguous for {name}: {len(matches)} rows"
            )
        return matches[0]

    def remove_state_volume(
        self, name, generation, retain=False, reason="cleanup",
    ):
        evidence = {
            "generation": generation,
            "volume": name,
            "reason": reason,
            "retained_by_request": retain,
        }
        try:
            creation = self.state_volume_creation(name, generation)
            ownership_nonce = creation.get("ownership_nonce")
            detail = docker_inspect_one(
                ("volume", "inspect", name), "candidate state volume before removal",
            )
            evidence["pre_remove_inspect"] = state_volume_inspect_evidence(
                detail, name, self.run_id, generation, ownership_nonce,
            )
            evidence["ownership_nonce"] = ownership_nonce
            evidence["ownership_verified"] = True
        except Exception as error:
            evidence.update({
                "attempted": False,
                "returncode": None,
                "ownership_verified": False,
                "status": "failed",
                "error": str(error),
                "recorded_at": utc(),
            })
            with self.lock:
                self.state["state_volume_removals"].append(evidence)
            self.add_error("state-volume-remove", evidence, generation)
            return evidence
        if retain:
            evidence.update({
                "attempted": False,
                "returncode": None,
                "status": "retained",
                "recorded_at": utc(),
            })
        else:
            try:
                attachments = docker(
                    "ps", "-a", "--no-trunc", "--filter", f"volume={name}",
                    "--format", "{{.ID}}", check=False, timeout=30,
                )
            except Exception as error:
                evidence["attachment_inventory"] = {
                    **safe_command_exception_evidence(error),
                    "empty": False,
                    "observed_at": utc(),
                }
                attachments_empty = False
            else:
                attachments_empty = (
                    type(attachments.returncode) is int
                    and attachments.returncode == 0
                    and attachments.stdout == ""
                    and attachments.stderr == ""
                )
                evidence["attachment_inventory"] = {
                    **safe_command_result_evidence(
                        attachments, expose_streams=attachments_empty,
                    ),
                    **({"container_ids": []} if attachments_empty else {}),
                    "empty": attachments_empty,
                    "observed_at": utc(),
                }
            if not attachments_empty:
                evidence.update({
                    "attempted": False,
                    "returncode": None,
                    "status": "failed",
                    "error": "state volume attachment absence was not proved",
                    "recorded_at": utc(),
                })
                with self.lock:
                    self.state["state_volume_removals"].append(evidence)
                self.add_error("state-volume-remove", evidence, generation)
                return evidence
            try:
                result = docker("volume", "rm", name, check=False, timeout=30)
            except Exception as error:
                evidence.update({
                    "attempted": True,
                    "returncode": None,
                    "remove_exception": safe_command_exception_evidence(error),
                    "status": "failed",
                    "error": "state volume removal command raised an exception",
                    "recorded_at": utc(),
                })
                with self.lock:
                    self.state["state_volume_removals"].append(evidence)
                self.add_error("state-volume-remove", evidence, generation)
                return evidence
            remove_succeeded = (
                type(result.returncode) is int
                and result.returncode == 0
                and result.stdout == name + "\n"
                and result.stderr == ""
            )
            remove_result = safe_command_result_evidence(
                result, expose_streams=remove_succeeded,
            )
            try:
                post_remove = docker(
                    "volume", "inspect", name, check=False, timeout=15,
                )
            except Exception as error:
                evidence.update({
                    "attempted": True,
                    **remove_result,
                    "post_remove_inspect_exception": (
                        safe_command_exception_evidence(error)
                    ),
                    "post_remove_inspect_not_found": False,
                    "status": "failed",
                    "error": "post-removal volume absence probe raised an exception",
                    "recorded_at": utc(),
                })
                with self.lock:
                    self.state["state_volume_removals"].append(evidence)
                self.add_error("state-volume-remove", evidence, generation)
                return evidence
            not_found = docker_volume_inspect_not_found(post_remove, name)
            passed = (
                remove_succeeded and not_found
            )
            post_inspect = safe_command_result_evidence(
                post_remove, expose_streams=not_found,
            )
            evidence.update({
                "attempted": True,
                **remove_result,
                **{
                    f"post_remove_inspect_{key}": value
                    for key, value in post_inspect.items()
                },
                "post_remove_inspect_not_found": not_found,
                "status": "passed" if passed else "failed",
                "recorded_at": utc(),
            })
        with self.lock:
            self.state["state_volume_removals"].append(evidence)
        if evidence["status"] != "passed" and not retain:
            self.add_error("state-volume-remove", evidence, generation)
        return evidence

    def residual_container_inventory(self):
        label = f"go-edge.release-soak={self.run_id}"
        inventory = {
            "label": label,
            "containers": [],
            "count": None,
            "zero": False,
            "observed_at": utc(),
        }
        try:
            result = docker(
                "ps", "-a", "--no-trunc", "--filter", f"label={label}",
                "--format", "{{.ID}}", check=False, timeout=30,
            )
        except Exception as error:
            inventory.update({
                "command_returncode": None,
                "command_exception": safe_command_exception_evidence(error),
            })
            self.add_error(
                "residual-container-inventory",
                "residual container listing raised an exception",
            )
            return inventory
        listing_absent = (
            type(result.returncode) is int
            and result.returncode == 0
            and result.stdout == ""
            and result.stderr == ""
        )
        listing_evidence = safe_command_result_evidence(
            result, expose_streams=listing_absent,
        )
        inventory["command_returncode"] = listing_evidence.pop("returncode")
        if listing_absent:
            inventory["command_stderr"] = listing_evidence["stderr"]
            inventory["count"] = 0
            inventory["zero"] = True
        else:
            inventory.update({
                f"command_{key}": value
                for key, value in listing_evidence.items()
            })
            self.add_error(
                "residual-container-inventory",
                "residual container listing did not prove exact absence",
            )
            return inventory
        return inventory

    def residual_state_volume_inventory(self):
        label = f"{RELEASE_SOAK_RUN_LABEL}={self.run_id}"
        inventory = {
            "label": label,
            "volumes": [],
            "expected_absence": [],
            "count": None,
            "zero": False,
            "observed_at": utc(),
        }
        try:
            result = docker(
                "volume", "ls", "--filter", f"label={label}",
                "--format", "{{.Name}}", check=False, timeout=30,
            )
        except Exception as error:
            inventory.update({
                "command_returncode": None,
                "command_exception": safe_command_exception_evidence(error),
            })
            self.add_error(
                "residual-state-volume-inventory",
                "residual state volume listing raised an exception",
            )
            return inventory
        listing_absent = (
            type(result.returncode) is int
            and result.returncode == 0
            and result.stdout == ""
            and result.stderr == ""
        )
        listing_evidence = safe_command_result_evidence(
            result, expose_streams=listing_absent,
        )
        inventory["command_returncode"] = listing_evidence.pop("returncode")
        if listing_absent:
            # The successful gate schema needs exact empty stderr. Empty stdout
            # is additionally bound by `zero` and the direct name probes below.
            inventory["command_stderr"] = listing_evidence["stderr"]
        else:
            inventory.update({
                f"command_{key}": value
                for key, value in listing_evidence.items()
            })
            self.add_error(
                "residual-state-volume-inventory",
                "residual state volume listing did not prove exact absence",
            )
        names = []
        with self.lock:
            creations = [
                dict(row) for row in self.state.get("state_volume_creations", [])
                if type(row.get("generation")) is int
                and row.get("generation") > 0
                and row.get("volume")
                == state_volume_name(self.run_id, row["generation"])
                and re.fullmatch(
                    r"[0-9a-f]{32}", row.get("ownership_nonce") or "",
                ) is not None
            ]
        creations_by_name = {row.get("volume"): row for row in creations}
        if len(creations_by_name) != len(creations):
            self.add_error(
                "residual-state-volume-inventory",
                "state volume ownership ledger contains duplicate names",
            )
            return inventory
        for name in sorted(names):
            try:
                creation = creations_by_name.get(name)
                if creation is None:
                    raise RuntimeError(
                        f"label-selected state volume is absent from the ownership ledger: {name!r}"
                    )
                generation = creation["generation"]
                detail = docker_inspect_one(
                    ("volume", "inspect", name), "residual candidate state volume",
                )
                inventory["volumes"].append(state_volume_inspect_evidence(
                    detail, name, self.run_id, generation,
                    creation.get("ownership_nonce"),
                ))
            except Exception as error:
                self.add_error("residual-state-volume-inventory", error)
                inventory["volumes"].append({"name": name, "error": str(error)})
        for name, creation in sorted(creations_by_name.items()):
            inspected = docker(
                "volume", "inspect", name, check=False, timeout=15,
            )
            not_found = docker_volume_inspect_not_found(inspected, name)
            row = {
                "generation": creation["generation"],
                "volume": name,
                **safe_command_result_evidence(
                    inspected, expose_streams=not_found,
                ),
                "not_found": not_found,
            }
            inventory["expected_absence"].append(row)
            if not not_found and name not in names:
                try:
                    detail = docker_inspect_one(
                        ("volume", "inspect", name),
                        "direct residual candidate state volume",
                    )
                    inventory["volumes"].append(state_volume_inspect_evidence(
                        detail, name, self.run_id, creation["generation"],
                        creation.get("ownership_nonce"),
                    ))
                except Exception as error:
                    self.add_error("residual-state-volume-inventory", error)
                    inventory["volumes"].append({"name": name, "error": str(error)})
        unique_volume_names = {
            row.get("name") for row in inventory["volumes"] if type(row) is dict
        }
        inventory["count"] = len(unique_volume_names)
        inventory["zero"] = (
            listing_absent
            and not inventory["volumes"]
            and all(row["not_found"] is True for row in inventory["expected_absence"])
        )
        return inventory

    def container_cleanup_checks(self, residual_inventory, residual_volume_inventory):
        launches = self.state.get("launches", [])
        removals = self.state.get("container_removals", [])
        volume_creations = self.state.get("state_volume_creations", [])
        volume_removals = self.state.get("state_volume_removals", [])
        containers = self.state.get("containers", [])
        return {
            "production_keep_containers_disabled": not (
                self.qualification and self.args.keep_containers
            ),
            "candidate_launch_contract": bool(launches)
            and all(
                type(row.get("generation")) is int
                and row["generation"] > 0
                and row.get("status") == "passed"
                for row in launches
            )
            and {(row.get("generation"), row.get("name")) for row in launches}
            == {(row.get("generation"), row.get("name")) for row in containers},
            "container_removals_verified": bool(removals)
            and all(
                row.get("attempted") is True
                and type(row.get("generation")) is int
                and row["generation"] > 0
                and row.get("status") == "passed"
                and row.get("ownership_verified") is True
                and type(row.get("returncode")) is int
                and row["returncode"] == 0
                and row.get("stdout") == row.get("container", "") + "\n"
                and row.get("stderr") == ""
                and type(row.get("post_remove_inspect_returncode")) is int
                and row["post_remove_inspect_returncode"] == 1
                and row.get("post_remove_inspect_stdout") == "[]\n"
                and row.get("post_remove_inspect_stderr")
                == f"Error: No such object: {row.get('container')}\n"
                and row.get("post_remove_inspect_not_found") is True
                and row.get("retained_by_request") is False
                for row in removals
            )
            and {(row.get("generation"), row.get("container")) for row in removals}
            == {(row.get("generation"), row.get("name")) for row in launches},
            "residual_containers_zero": type(
                residual_inventory.get("command_returncode")
            ) is int
            and residual_inventory["command_returncode"] == 0
            and type(residual_inventory.get("count")) is int
            and residual_inventory["count"] == 0
            and residual_inventory.get("zero") is True,
            "state_volume_creations_verified": bool(volume_creations)
            and all(
                row.get("status") == "passed"
                and type(row.get("generation")) is int
                and row["generation"] > 0
                and row.get("ownership_verified") is True
                and re.fullmatch(r"[0-9a-f]{32}", row.get("ownership_nonce") or "")
                is not None
                and docker_volume_not_found_values(
                    (row.get("pre_create_inspect") or {}).get("returncode"),
                    (row.get("pre_create_inspect") or {}).get("stdout"),
                    (row.get("pre_create_inspect") or {}).get("stderr"),
                    row.get("volume"),
                )
                and (row.get("pre_create_inspect") or {}).get("not_found") is True
                and type((row.get("create") or {}).get("returncode")) is int
                and (row.get("create") or {})["returncode"] == 0
                and (row.get("create") or {}).get("stdout")
                == row.get("volume", "") + "\n"
                and (row.get("create") or {}).get("stderr") == ""
                for row in volume_creations
            )
            and {(row.get("generation"), row.get("volume")) for row in volume_creations}
            == {
                (row.get("generation"), state_volume_name(self.run_id, row.get("generation")))
                for row in launches
            },
            "state_volume_removals_verified": bool(volume_removals)
            and all(
                row.get("status") == "passed"
                and type(row.get("generation")) is int
                and row["generation"] > 0
                and row.get("attempted") is True
                and type(row.get("returncode")) is int
                and row["returncode"] == 0
                and row.get("stdout") == row.get("volume", "") + "\n"
                and row.get("stderr") == ""
                and row.get("ownership_verified") is True
                and type(
                    (row.get("attachment_inventory") or {}).get("returncode")
                ) is int
                and (row.get("attachment_inventory") or {})["returncode"] == 0
                and (row.get("attachment_inventory") or {}).get("stdout") == ""
                and (row.get("attachment_inventory") or {}).get("stderr") == ""
                and (row.get("attachment_inventory") or {}).get("container_ids") == []
                and (row.get("attachment_inventory") or {}).get("empty") is True
                and isinstance(
                    (row.get("attachment_inventory") or {}).get("observed_at"), str,
                )
                and bool(
                    (row.get("attachment_inventory") or {}).get("observed_at"),
                )
                and type(row.get("post_remove_inspect_returncode")) is int
                and row["post_remove_inspect_returncode"] == 1
                and row.get("post_remove_inspect_stdout") == "[]\n"
                and row.get("post_remove_inspect_stderr")
                == (
                    "Error response from daemon: get "
                    + str(row.get("volume")) + ": no such volume\n"
                )
                and row.get("post_remove_inspect_not_found") is True
                and row.get("retained_by_request") is False
                for row in volume_removals
            )
            and {(row.get("generation"), row.get("volume")) for row in volume_removals}
            == {(row.get("generation"), row.get("volume")) for row in volume_creations},
            "residual_state_volumes_zero": (
                type(residual_volume_inventory.get("command_returncode")) is int
                and residual_volume_inventory["command_returncode"] == 0
                and residual_volume_inventory.get("command_stderr") == ""
                and type(residual_volume_inventory.get("count")) is int
                and residual_volume_inventory["count"] == 0
                and residual_volume_inventory.get("zero") is True
                and len(residual_volume_inventory.get("expected_absence") or [])
                == len(volume_creations)
                and all(
                    row.get("not_found") is True
                    and docker_volume_not_found_values(
                        row.get("returncode"), row.get("stdout"),
                        row.get("stderr"),
                        row.get("volume"),
                    )
                    for row in residual_volume_inventory.get("expected_absence") or []
                )
            ),
        }

    def cleanup_owned_resource_ledger(self):
        """Clean every owned generation, including timed-out launch side effects."""
        unresolved = False
        with self.lock:
            resource_ledger = list(self.state.get("state_volume_creations", []))
            successful_container_removals = {
                row.get("container")
                for row in self.state.get("container_removals", [])
                if row.get("status") == "passed"
            }
        container_disposition = {}
        for creation in resource_ledger:
            generation = creation.get("generation")
            if (
                type(generation) is not int
                or generation <= 0
                or creation.get("volume")
                != state_volume_name(self.run_id, generation)
                or re.fullmatch(
                    r"[0-9a-f]{32}", creation.get("ownership_nonce") or "",
                ) is None
            ):
                unresolved = True
                continue
            container_name = (
                f"go-edge-release-soak-{self.run_id.lower()}-{generation}"
            )
            if container_name in successful_container_removals:
                container_disposition[generation] = "absent"
                continue
            try:
                inspected = docker(
                    "inspect", container_name, check=False, timeout=15,
                )
                if inspected.returncode == 0:
                    removal = self.remove_container(
                        container_name, generation, force=True,
                        retain=self.args.keep_containers,
                        reason="finalization-ledger-cleanup",
                    )
                    if removal.get("status") == "passed":
                        container_disposition[generation] = "absent"
                    elif removal.get("status") == "retained":
                        container_disposition[generation] = "retained"
                    else:
                        unresolved = True
                elif docker_inspect_not_found(inspected, container_name):
                    container_disposition[generation] = "absent"
                else:
                    safe_result = safe_command_result_evidence(
                        inspected, expose_streams=False,
                    )
                    raise RuntimeError(
                        "candidate container ledger inspect was not an exact "
                        f"absence: {safe_result!r}"
                    )
            except Exception as error:
                unresolved = True
                self.add_error(
                    "container-ledger-cleanup-inspect",
                    error,
                    generation,
                )
        with self.lock:
            successful_volume_removals = {
                row.get("volume")
                for row in self.state.get("state_volume_removals", [])
                if row.get("status") == "passed"
            }
        for creation in resource_ledger:
            volume_name = creation.get("volume")
            generation = creation.get("generation")
            if (
                volume_name in successful_volume_removals
                or type(generation) is not int
                or generation <= 0
                or volume_name != state_volume_name(self.run_id, generation)
                or re.fullmatch(
                    r"[0-9a-f]{32}", creation.get("ownership_nonce") or "",
                ) is None
            ):
                if volume_name not in successful_volume_removals:
                    unresolved = True
                continue
            disposition = container_disposition.get(generation)
            if disposition not in {"absent", "retained"}:
                unresolved = True
                self.add_error(
                    "state-volume-ledger-cleanup-order",
                    "container absence or retention was not proved before volume cleanup",
                    generation,
                )
                continue
            try:
                inspected = docker(
                    "volume", "inspect", volume_name, check=False, timeout=15,
                )
                if inspected.returncode == 0:
                    values = json.loads(inspected.stdout)
                    if not isinstance(values, list) or len(values) != 1:
                        raise RuntimeError("state volume ledger inspect is ambiguous")
                    state_volume_inspect_evidence(
                        values[0], volume_name, self.run_id, generation,
                        creation["ownership_nonce"],
                    )
                    removal = self.remove_state_volume(
                        volume_name, generation,
                        retain=self.args.keep_containers,
                        reason="finalization-orphan-cleanup",
                    )
                    if removal.get("status") not in {"passed", "retained"}:
                        unresolved = True
                elif not docker_volume_inspect_not_found(inspected, volume_name):
                    safe_result = safe_command_result_evidence(
                        inspected, expose_streams=False,
                    )
                    raise RuntimeError(
                        "candidate state volume ledger inspect was not an exact "
                        f"absence: {safe_result!r}"
                    )
            except Exception as error:
                unresolved = True
                self.add_error(
                    "state-volume-ledger-cleanup-inspect",
                    error,
                    generation,
                )
        return not unresolved

    def cleanup_owned_resource_ledger_with_retry(self):
        """Run at most two ledger sweeps so transient removals can recover."""
        for _ in range(2):
            if self.cleanup_owned_resource_ledger():
                return True
        return False

    def unlimited_container_inventory(self):
        """Record existing unlimited containers without making them a rejection."""
        listing = docker(
            "ps", "--no-trunc", "--format", "{{.ID}}", timeout=30,
        )
        identifiers = [line for line in listing.stdout.splitlines() if line]
        if (
            listing.stderr != ""
            or len(identifiers) != len(set(identifiers))
            or any(re.fullmatch(r"[0-9a-f]{64}", value) is None for value in identifiers)
        ):
            raise RuntimeError("running container inventory is invalid")
        unlimited = []
        for identifier in sorted(identifiers):
            detail = docker_inspect_one(("inspect", identifier), "running container")
            host = detail.get("HostConfig")
            name = detail.get("Name")
            if (
                detail.get("Id") != identifier
                or type(host) is not dict
                or type(host.get("Memory")) is not int
                or type(host.get("MemorySwap")) is not int
                or not isinstance(name, str)
                or not name.startswith("/")
            ):
                raise RuntimeError("running container inventory fields are invalid")
            if host["Memory"] == 0:
                unlimited.append({
                    "id": identifier,
                    "name": name[1:],
                    "memory_bytes": host["Memory"],
                    "memory_swap_bytes": host["MemorySwap"],
                })
        return {
            "running_container_count": len(identifiers),
            "unlimited_count": len(unlimited),
            "unlimited": unlimited,
            "informational_only": True,
            "observed_at": utc(),
        }

    @staticmethod
    def _host_checks(host, minimum_available):
        return {
            "available_at_least_minimum": (
                type(host.get("mem_available_bytes")) is int
                and host["mem_available_bytes"] >= minimum_available
            ),
            "host_swap_disabled": (
                host.get("swap_total_bytes") == 0
                and host.get("swap_free_bytes") == 0
            ),
        }

    def run_memory_preflight(self):
        """Persist and enforce static, host, and inventory admission evidence."""
        evidence = {"status": "running", "observed_at": utc()}
        self.state["preflight"] = evidence
        try:
            evidence["static_budget"] = static_memory_budget_evidence(
                self.requested_limits["memory_bytes"],
                self.requested_limits["memory_swap_bytes"],
            )
            host = read_host_meminfo()
            host_checks = self._host_checks(host, HOST_LAUNCH_AVAILABLE_MIN_BYTES)
            evidence["host"] = {
                **host,
                "minimum_available_bytes": HOST_LAUNCH_AVAILABLE_MIN_BYTES,
                "checks": host_checks,
                "pass": all(host_checks.values()),
            }
            evidence["unlimited_container_inventory"] = self.unlimited_container_inventory()
            checks = {
                "static_budget": evidence["static_budget"]["pass"] is True,
                "host": evidence["host"]["pass"] is True,
                "inventory_recorded": (
                    evidence["unlimited_container_inventory"].get("informational_only")
                    is True
                ),
            }
            evidence.update({"checks": checks, "pass": all(checks.values())})
            if not evidence["pass"]:
                raise RuntimeError("candidate memory preflight failed")
            evidence["status"] = "passed"
            evidence["finished_at"] = utc()
            return evidence
        except Exception as error:
            evidence.update({
                "status": "failed", "pass": False, "error": str(error),
                "finished_at": utc(),
            })
            raise

    def host_admission_sample(self, generation, container):
        host = read_host_meminfo()
        checks = self._host_checks(host, HOST_LAUNCH_AVAILABLE_MIN_BYTES)
        sample = {
            "generation": generation,
            "container": container,
            "phase": "launch-admission",
            **host,
            "minimum_available_bytes": HOST_LAUNCH_AVAILABLE_MIN_BYTES,
            "checks": checks,
            "pass": all(checks.values()),
        }
        with self.lock:
            self.state["host_admission_samples"].append(sample)
        if not sample["pass"]:
            raise RuntimeError("host memory launch admission failed")
        return sample

    def memory_snapshot(self, target, phase):
        """Bind one cgroup and host memory sample to an immutable generation."""
        launch = target.get("launch_evidence") or {}
        container_id = launch.get("id")
        init_pid = target.get("init_pid")
        if (
            not re.fullmatch(r"[0-9a-f]{64}", container_id or "")
            or type(init_pid) is not int or init_pid <= 0
            or launch.get("init_pid") != init_pid
        ):
            raise RuntimeError("candidate memory sample identity is invalid")
        baseline = target.get("_memory_baseline")
        expected_relative = (
            (baseline.get("cgroup") or {}).get("path_relative")
            if type(baseline) is dict else None
        )
        identity_relative = _candidate_cgroup_relative(container_id)
        if expected_relative is not None and expected_relative != identity_relative:
            raise RuntimeError("candidate cgroup identity differs from its container ID")
        expected_relative = identity_relative
        cgroup = read_cgroup_memory(init_pid, expected_relative=expected_relative)
        parent_events_baseline = (
            read_parent_cgroup_events(cgroup["path_relative"])
            if phase == "launch-baseline" else None
        )
        host = read_host_meminfo()
        checks = {
            "memory_max": cgroup["max_bytes"] == self.requested_limits["memory_bytes"],
            "swap_current_zero": cgroup["swap_current_bytes"] == 0,
            "swap_max_zero": cgroup["swap_max_bytes"] == 0,
            "peak_within_limit": cgroup["peak_bytes"] <= CGROUP_MEMORY_PEAK_LIMIT_BYTES,
            "host_available": (
                host["mem_available_bytes"] >= HOST_CONTINUOUS_AVAILABLE_MIN_BYTES
            ),
            "host_swap_disabled": (
                host["swap_total_bytes"] == 0 and host["swap_free_bytes"] == 0
            ),
            "events_critical_absolute_zero": all(
                cgroup["events"][field] == 0
                for field in CGROUP_ZERO_DELTA_EVENT_FIELDS
            ),
            "events_local_critical_absolute_zero": all(
                cgroup["events_local"][field] == 0
                for field in CGROUP_ZERO_DELTA_EVENT_FIELDS
            ),
            "parent_events_baseline_valid": (
                valid_parent_cgroup_events(parent_events_baseline)
                if phase == "launch-baseline"
                else parent_events_baseline is None
            ),
        }
        previous = target.get("_memory_previous")
        if type(previous) is dict:
            previous_cgroup = previous["cgroup"]
            checks["peak_monotonic"] = cgroup["peak_bytes"] >= previous_cgroup["peak_bytes"]
            for section in ("events", "events_local"):
                checks[section + "_monotonic"] = all(
                    cgroup[section][field] >= previous_cgroup[section][field]
                    for field in CGROUP_EVENT_FIELDS
                )
        if type(baseline) is dict:
            for section in ("events", "events_local"):
                checks[section + "_critical_delta_zero"] = all(
                    cgroup[section][field] - baseline["cgroup"][section][field] == 0
                    for field in CGROUP_ZERO_DELTA_EVENT_FIELDS
                )
        if phase in {"warmup-before", "warmup-after"}:
            checks["warmup_current_within_limit"] = (
                cgroup["current_bytes"] <= CGROUP_WARMUP_CURRENT_LIMIT_BYTES
            )
        observed_wall = time.time()
        sample = {
            "sample_id": f"{target['generation']}-{time.time_ns()}",
            "timestamp": utc(observed_wall),
            "elapsed_seconds": max(0, time.monotonic() - self.observation_started),
            "phase": phase,
            "generation": target["generation"],
            "container": target["name"],
            "container_id": container_id,
            "init_pid": init_pid,
            "cgroup": cgroup,
            "parent_events_baseline": parent_events_baseline,
            "host": host,
            "checks": checks,
            "pass": all(checks.values()),
        }
        if not sample["pass"]:
            raise RuntimeError(f"candidate memory contract failed during {phase}")
        target["_memory_previous"] = sample
        return sample

    def append_memory_sample(self, sample):
        with self.lock:
            if any(
                row.get("sample_id") == sample.get("sample_id")
                for row in self.state["memory_samples"]
            ):
                raise RuntimeError("duplicate candidate memory sample ID")
            self.state["memory_samples"].append(sample)

    def record_memory_sample(self, target, phase):
        process_lock = target.get("_process_lock")
        if process_lock is None:
            sample = self.memory_snapshot(target, phase)
            self.append_memory_sample(sample)
            return sample
        # The process watcher and resource sampler use this same target lock.
        # Keep `_memory_previous` and the persisted journal in one serialized
        # critical section so explicit warmup/roll/stop samples cannot race it.
        with process_lock:
            sample = self.memory_snapshot(target, phase)
            self.append_memory_sample(sample)
            return sample

    @staticmethod
    def process_snapshot(target):
        top = docker("top", target["name"], "-eo", "pid,ppid,uid,stat,comm", timeout=20)
        lines = [line for line in top.stdout.splitlines()[1:] if line.strip()]
        rows = [line.split(None, 4) for line in lines]
        rss_bytes = 0
        reaped = []
        zombies = []
        for row in rows:
            if (
                len(row) < 4
                or not all(value.isdigit() for value in row[:3])
            ):
                safe_top = safe_command_result_evidence(
                    top, expose_streams=False,
                )
                raise RuntimeError(
                    f"invalid docker top output: {safe_top!r}"
                )
            pid = int(row[0])
            try:
                status_lines = Path(f"/proc/{pid}/status").read_text().splitlines()
            except FileNotFoundError:
                status_lines = []
            for status_line in status_lines:
                if status_line.startswith("VmRSS:"):
                    rss_bytes += int(status_line.split()[1]) * 1024
                    break
            if "Z" not in row[3]:
                continue
            try:
                stat = Path(f"/proc/{pid}/stat").read_text()
            except FileNotFoundError:
                reaped.append(pid)
                continue
            end = stat.rfind(")")
            fields = stat[end + 2:].split() if end >= 0 else []
            if len(fields) < 20:
                raise RuntimeError(f"invalid /proc/{pid}/stat data")
            if fields[0] != "Z":
                reaped.append(pid)
                continue
            start_time_ticks = int(fields[19])
            zombies.append({
                "identity": f"{pid}:{start_time_ticks}",
                "host_pid": pid,
                "start_time_ticks": start_time_ticks,
                "ppid": int(row[1]),
                "uid": int(row[2]),
                "stat": row[3],
                "comm": row[4] if len(row) >= 5 else "",
            })
        zombies.sort(key=lambda row: (row["host_pid"], row["start_time_ticks"]))
        return {
            "count": len(lines),
            "worker_uid_65532": sum(1 for row in rows if len(row) >= 3 and row[2] == "65532"),
            "rss_bytes": rss_bytes,
            "zombies": len(zombies),
            "zombie_processes": zombies,
            "reaped_during_sample_pids": sorted(reaped),
        }

    @staticmethod
    def compiler_process_snapshot(target):
        """Return a redacted inventory of live `deno compile` processes."""
        top = docker(
            "top", target["name"], "-eo", "pid,ppid,uid,stat,args", timeout=20,
        )
        lines = [line for line in top.stdout.splitlines()[1:] if line.strip()]
        matches = []
        for line in lines:
            fields = line.split(None, 4)
            if len(fields) != 5 or not all(value.isdigit() for value in fields[:3]):
                raise RuntimeError(
                    f"invalid compiler process inventory: "
                    f"{safe_command_result_evidence(top, expose_streams=False)!r}"
                )
            arguments = fields[4]
            tokens = arguments.split()
            executable = Path(tokens[0]).name if tokens else ""
            if executable != "deno" or "compile" not in tokens[1:]:
                continue
            matches.append({
                "pid": int(fields[0]), "ppid": int(fields[1]),
                "uid": int(fields[2]), "stat": fields[3],
                "executable": executable,
                "arguments_sha256": hashlib.sha256(arguments.encode()).hexdigest(),
            })
        return {"count": len(matches), "processes": matches, "observed_at": utc()}

    def state_volume_usage(self, target):
        """Measure usage and prove the live mount has the configured hard quota."""
        command = (
            "set -eu; "
            f"bytes=$(du -sb -- {CANDIDATE_STATE_DIR} | awk '{{print $1}}'); "
            f"inodes=$(find {CANDIDATE_STATE_DIR} -xdev -printf . | wc -c); "
            "printf '%s %s\\n' \"$bytes\" \"$inodes\"; "
            f"stat -f -c '%T %S %b %c' {CANDIDATE_STATE_DIR}; "
            f"awk '$5 == \"{CANDIDATE_STATE_DIR}\" {{ "
            "count++; if (count == 1) { "
            "for (i = 1; i <= NF; i++) if ($i == \"-\") { "
            "filesystem = $(i + 1); source = $(i + 2); break } } } "
            "END { if (count == 1) printf \"%d %s %s\\n\", count, filesystem, source; "
            "else printf \"%d invalid invalid\\n\", count }' /proc/self/mountinfo; "
            f"awk '$5 == \"{CANDIDATE_STATE_DIR}\" {{print}}' /proc/self/mountinfo "
            "| sha256sum | awk '{print $1}'"
        )
        result = docker(
            "exec", "--user", "0:0", target["name"],
            "/bin/sh", "-c", command, timeout=30,
        )
        lines = result.stdout.splitlines()
        usage_match = re.fullmatch(r"(\d+) (\d+)", lines[0]) if len(lines) == 4 else None
        stat_match = (
            re.fullmatch(r"([^\s]+) (\d+) (\d+) (\d+)", lines[1])
            if len(lines) == 4 else None
        )
        mount_match = (
            re.fullmatch(r"(\d+) ([^\s]+) ([^\s]+)", lines[2])
            if len(lines) == 4 else None
        )
        hash_match = (
            re.fullmatch(r"[0-9a-f]{64}", lines[3])
            if len(lines) == 4 else None
        )
        if (
            usage_match is None or stat_match is None or mount_match is None
            or hash_match is None or result.stderr != ""
        ):
            raise RuntimeError("candidate state volume usage output is invalid")
        byte_count = int(usage_match.group(1))
        inode_count = int(usage_match.group(2))
        filesystem_type = stat_match.group(1)
        block_size = int(stat_match.group(2))
        total_blocks = int(stat_match.group(3))
        total_inodes = int(stat_match.group(4))
        capacity_bytes = block_size * total_blocks
        mount_matches = int(mount_match.group(1))
        quota_verified = (
            filesystem_type == "tmpfs"
            and capacity_bytes == STATE_VOLUME_MAX_BYTES
            and total_inodes == STATE_VOLUME_MAX_INODES
            and mount_matches == 1
            and mount_match.group(2) == "tmpfs"
            and mount_match.group(3) == "tmpfs"
        )
        return {
            "volume": target["state_volume"],
            "generation": target["generation"],
            "container": target["name"],
            "mount_destination": CANDIDATE_STATE_DIR,
            "filesystem_type": filesystem_type,
            "block_size_bytes": block_size,
            "total_blocks": total_blocks,
            "capacity_bytes": capacity_bytes,
            "total_inodes": total_inodes,
            "mountinfo_matches": mount_matches,
            "mountinfo_filesystem_type": mount_match.group(2),
            "mountinfo_source": mount_match.group(3),
            "mountinfo_sha256": lines[3],
            "quota_verified": quota_verified,
            "bytes": byte_count,
            "inodes": inode_count,
            "max_bytes": STATE_VOLUME_MAX_BYTES,
            "max_inodes": STATE_VOLUME_MAX_INODES,
            "within_limits": (
                quota_verified
                and
                byte_count <= STATE_VOLUME_MAX_BYTES
                and inode_count <= STATE_VOLUME_MAX_INODES
            ),
            "observed_at": utc(),
        }

    @staticmethod
    def is_transient_process_observation_error(error):
        if isinstance(error, (FileNotFoundError, ProcessLookupError)):
            return True
        return getattr(error, "errno", None) in {errno.ENOENT, errno.ESRCH}

    def process_sample_with_retry(self, target, kind):
        last_error = None
        for attempt in range(PROCESS_OBSERVATION_RETRIES):
            try:
                return self.process_sample(target, kind)
            except Exception as error:
                last_error = error
                if (
                    not self.is_transient_process_observation_error(error)
                    or attempt + 1 >= PROCESS_OBSERVATION_RETRIES
                ):
                    raise
                state = getattr(self, "state", None)
                if isinstance(state, dict):
                    retries = state.setdefault("process_observation_retries", [])
                    if isinstance(retries, list) and len(retries) < 200:
                        retries.append({
                            "timestamp": utc(),
                            "generation": target.get("generation"),
                            "container": target.get("name"),
                            "kind": kind,
                            "attempt": attempt + 1,
                            "error": str(error) or repr(error),
                        })
                time.sleep(PROCESS_OBSERVATION_RETRY_DELAY_SECONDS)
        raise last_error

    def process_sample(self, target, kind):
        started_wall = time.time()
        started_elapsed = max(0, time.monotonic() - self.observation_started)
        processes = self.process_snapshot(target)
        memory = self.memory_snapshot(target, f"process-{kind}")
        finished_wall = time.time()
        finished_elapsed = max(0, time.monotonic() - self.observation_started)
        sample = {
            "timestamp": utc(finished_wall),
            "elapsed_seconds": finished_elapsed,
            "observation_started_at": utc(started_wall),
            "observation_started_elapsed_seconds": started_elapsed,
            "observation_finished_at": utc(finished_wall),
            "observation_finished_elapsed_seconds": finished_elapsed,
            "generation": target["generation"],
            "container": target["name"],
            "kind": kind,
            "processes": processes,
        }
        sample["memory"] = memory
        return sample

    def append_process_sample(self, sample):
        with self.lock:
            self.state["process_samples"].append(sample)
        if type(sample.get("memory")) is dict:
            self.append_memory_sample(sample["memory"])

    def register_process_target(self, target):
        target["_process_lock"] = threading.Lock()
        target["_process_monitoring"] = True
        try:
            with target["_process_lock"]:
                with self.process_watch_lock:
                    self.monitored_targets[target["generation"]] = target
                # Bind the first process proof to the Docker generation before
                # health checks and warmup can create or reap worker processes.
                self.append_process_sample(self.process_sample_with_retry(target, "boot"))
        except Exception:
            with self.process_watch_lock:
                self.monitored_targets.pop(target["generation"], None)
            target["_process_monitoring"] = False
            raise

    def unregister_process_target(self, target):
        with self.process_watch_lock:
            self.monitored_targets.pop(target["generation"], None)
        with target["_process_lock"]:
            target["_process_monitoring"] = False

    def sample_processes(self):
        while not self.process_stop.is_set():
            cycle = time.monotonic()
            with self.process_watch_lock:
                targets = list(self.monitored_targets.values())
            for target in targets:
                with target["_process_lock"]:
                    if not target["_process_monitoring"]:
                        continue
                    try:
                        kind = (
                            "shutdown" if target.get("shutdown_started")
                            else "pre-stop" if target.get("pre_stop_started")
                            else "watch"
                        )
                        sample = self.process_sample_with_retry(target, kind)
                        if kind == "shutdown":
                            target["shutdown_process_samples"] += 1
                        # Keep persistence inside the target barrier: once
                        # unregister returns, no late sample can mutate evidence.
                        self.append_process_sample(sample)
                    except Exception as error:
                        if target.get("shutdown_started"):
                            try:
                                detail = docker("inspect", target["name"], check=False, timeout=10)
                                if detail.returncode == 0:
                                    state = json.loads(detail.stdout)[0].get("State") or {}
                                    if state.get("Running") is False:
                                        continue
                            except Exception:
                                pass
                        now_wall = time.time()
                        now_elapsed = max(0, time.monotonic() - self.observation_started)
                        sample = {
                            "timestamp": utc(now_wall),
                            "elapsed_seconds": now_elapsed,
                            "observation_started_at": utc(now_wall),
                            "observation_started_elapsed_seconds": now_elapsed,
                            "observation_finished_at": utc(now_wall),
                            "observation_finished_elapsed_seconds": now_elapsed,
                            "generation": target["generation"],
                            "container": target["name"],
                            "kind": (
                                "shutdown" if target.get("shutdown_started")
                                else "pre-stop" if target.get("pre_stop_started")
                                else "watch"
                            ),
                            "error": str(error) or repr(error),
                        }
                        self.append_process_sample(sample)
                        self.add_error("process-watch", error, target["generation"])
            remaining = self.args.process_sample_interval - (time.monotonic() - cycle)
            if remaining > 0:
                self.process_stop.wait(remaining)

    def confirm_processes_reaped(self, target):
        target["pre_stop_started"] = True
        deadline = time.monotonic() + 12
        last = None
        while True:
            try:
                with target["_process_lock"]:
                    last = self.process_sample_with_retry(target, "pre-stop")
                self.append_process_sample(last)
            except Exception as error:
                self.add_error("process-pre-stop", error, target["generation"])
                return False
            if last["processes"]["zombies"] == 0:
                return True
            if time.monotonic() >= deadline:
                self.add_error(
                    "zombie-backlog",
                    f"zombies remained before stop: {last['processes']['zombie_processes']}",
                    target["generation"],
                )
                return False
            time.sleep(2)

    def signal_shutdown(self, target):
        """Atomically advance process evidence to the TERM observation phase."""
        with target["_process_lock"]:
            if target.get("_shutdown_signal_sample_attempted"):
                raise RuntimeError("candidate shutdown signal memory sample was attempted twice")
            target["_shutdown_signal_sample_attempted"] = True
            shutdown_started_wall = time.time()
            shutdown_started_elapsed = max(
                0, time.monotonic() - self.observation_started,
            )
            target["shutdown_started"] = True
            target["shutdown_started_at"] = utc(shutdown_started_wall)
            target["shutdown_started_elapsed_seconds"] = shutdown_started_elapsed
            result = docker("kill", "--signal", "TERM", target["name"], check=False, timeout=15)
            shutdown_memory = None
            if result.returncode == 0:
                try:
                    shutdown_memory = self.memory_snapshot(target, "shutdown-signal")
                    self.append_memory_sample(shutdown_memory)
                except Exception as error:
                    self.add_error(
                        "memory-shutdown-signal", error, target["generation"],
                    )
        return shutdown_started_wall, shutdown_started_elapsed, result, shutdown_memory

    def close_memory_lifecycle(self, target):
        """Close the child deletion race with hierarchical parent events."""
        baseline_sample = target.get("_memory_baseline")
        child = (baseline_sample or {}).get("cgroup")
        parent_baseline = (baseline_sample or {}).get("parent_events_baseline")
        if (
            not valid_cgroup_memory_evidence(child)
            or not valid_parent_cgroup_events(parent_baseline)
        ):
            raise RuntimeError("candidate memory lifecycle baseline is invalid")
        deadline = time.monotonic() + 10
        while True:
            absence = cgroup_child_absence_evidence(child["path_relative"])
            if absence["absent"] is True:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("candidate child cgroup still exists after container exit")
            time.sleep(.05)
        final = read_parent_cgroup_events(
            child["path_relative"],
            expected_parent=parent_baseline["path_relative"],
        )
        observed_wall = time.time()
        observed_elapsed = max(0, time.monotonic() - self.observation_started)
        deltas = {
            field: final["events"][field] - parent_baseline["events"][field]
            for field in sorted(CGROUP_EVENT_FIELDS)
        }
        launch = target["launch_evidence"]
        evidence = {
            "generation": target["generation"],
            "container": target["name"],
            "container_id": launch["id"],
            "init_pid": target["init_pid"],
            "parent_events_baseline": parent_baseline,
            "child_cgroup_absence": absence,
            "parent_events_final": final,
            "event_deltas": deltas,
            "checks": {},
            "pass": False,
            "observed_at": utc(observed_wall),
            "observed_elapsed_seconds": observed_elapsed,
        }
        identity = {
            "generation": target["generation"],
            "name": target["name"],
            "shutdown_started_at": target.get("shutdown_started_at"),
            "shutdown_started_elapsed_seconds": target.get(
                "shutdown_started_elapsed_seconds"
            ),
        }
        checks = memory_lifecycle_closure_checks(
            evidence, baseline_sample, identity,
        )
        evidence["checks"] = checks
        evidence["pass"] = all(checks.values())
        return evidence

    def observation(
        self, scenario, elapsed_ms, ok, error=None, generation=None,
        admitted_wall=None, admitted_elapsed=None, finished_wall=None,
        finished_elapsed=None,
    ):
        if scenario not in SCENARIO_NAMES:
            raise RuntimeError(f"unknown soak scenario: {scenario!r}")
        if type(generation) is not int or generation < 1:
            raise RuntimeError(f"invalid soak generation: {generation!r}")
        admitted_wall = time.time() if admitted_wall is None else admitted_wall
        admitted_elapsed = (
            max(0, time.monotonic() - self.observation_started)
            if admitted_elapsed is None else admitted_elapsed
        )
        finished_wall = time.time() if finished_wall is None else finished_wall
        finished_elapsed = (
            max(0, time.monotonic() - self.observation_started)
            if finished_elapsed is None else finished_elapsed
        )
        if finished_elapsed < admitted_elapsed:
            raise RuntimeError("scenario observation timestamps are reversed")
        expected_latency_ms = (finished_elapsed - admitted_elapsed) * 1000
        if (
            type(elapsed_ms) not in (int, float)
            or not math.isfinite(elapsed_ms)
            or elapsed_ms < 0
            or abs(elapsed_ms - expected_latency_ms)
            > ATTEMPT_LATENCY_TOLERANCE_MS
        ):
            raise RuntimeError("scenario observation latency does not match its timestamps")
        admitted_at, finished_at = utc(admitted_wall), utc(finished_wall)
        with self.lock:
            row = self.state["scenarios"].setdefault(scenario, {
                "attempts": 0, "successes": 0, "failures": 0,
                "first_admitted_at": admitted_at,
                "first_admitted_elapsed_seconds": admitted_elapsed,
                "last_admitted_at": admitted_at,
                "last_admitted_elapsed_seconds": admitted_elapsed,
                "last_finished_at": finished_at,
                "last_finished_elapsed_seconds": finished_elapsed,
                "latency_ms": {"count": 0, "sum": 0.0, "min": None, "max": None,
                               "buckets": {str(value): 0 for value in BUCKETS_MS}, "overflow": 0},
            })
            row["attempts"] += 1
            row["successes" if ok else "failures"] += 1
            row["last_admitted_at"] = admitted_at
            row["last_admitted_elapsed_seconds"] = admitted_elapsed
            row["last_finished_at"] = finished_at
            row["last_finished_elapsed_seconds"] = finished_elapsed
            latency = row["latency_ms"]
            latency["count"] += 1
            latency["sum"] += elapsed_ms
            latency["min"] = elapsed_ms if latency["min"] is None else min(latency["min"], elapsed_ms)
            latency["max"] = elapsed_ms if latency["max"] is None else max(latency["max"], elapsed_ms)
            for bucket in BUCKETS_MS:
                if elapsed_ms <= bucket:
                    latency["buckets"][str(bucket)] += 1
                    break
            else:
                latency["overflow"] += 1
            activity = self.state["scenario_activity"].get(str(generation))
            if not isinstance(activity, dict):
                raise RuntimeError(f"scenario observation has no generation boundary: {generation}")
            generation_row = activity["scenarios"].setdefault(scenario, {
                "attempts": 0,
                "successes": 0,
                "failures": 0,
                "admission_elapsed_seconds": [],
                "attempt_journal": [],
                "first_admitted_at": admitted_at,
                "first_admitted_elapsed_seconds": admitted_elapsed,
                "last_admitted_at": admitted_at,
                "last_admitted_elapsed_seconds": admitted_elapsed,
                "last_finished_at": finished_at,
                "last_finished_elapsed_seconds": finished_elapsed,
                "max_admission_gap_seconds": 0.0,
            })
            admission_journal = generation_row.get("admission_elapsed_seconds")
            attempt_journal = generation_row.get("attempt_journal")
            if not isinstance(admission_journal, list):
                raise RuntimeError(
                    f"scenario admission journal is invalid: {scenario!r} generation {generation}"
                )
            if not isinstance(attempt_journal, list):
                raise RuntimeError(
                    f"scenario attempt journal is invalid: {scenario!r} generation {generation}"
                )
            previous = admission_journal[-1] if admission_journal else admitted_elapsed
            if admitted_elapsed < previous:
                raise RuntimeError(
                    f"scenario admission journal is not monotonic: {scenario!r} generation {generation}"
                )
            admission_journal.append(admitted_elapsed)
            attempt_journal.append({
                "admitted_elapsed_seconds": admitted_elapsed,
                "finished_elapsed_seconds": finished_elapsed,
                "success": ok,
                "latency_ms": elapsed_ms,
            })
            generation_row["attempts"] += 1
            generation_row["successes" if ok else "failures"] += 1
            generation_row["max_admission_gap_seconds"] = max(
                generation_row["max_admission_gap_seconds"],
                admitted_elapsed - previous,
            )
            generation_row["last_admitted_at"] = admitted_at
            generation_row["last_admitted_elapsed_seconds"] = admitted_elapsed
            generation_row["last_finished_at"] = finished_at
            generation_row["last_finished_elapsed_seconds"] = finished_elapsed
        if error is not None:
            self.add_error(scenario, error, generation)

    def current_target(self):
        with self.lock:
            return self.target

    @staticmethod
    def runtime_metric(base):
        status, _, body = request(base, "/_internal/metric", timeout=10)
        require_probe(status == 200, "runtime metric endpoint failed", status)
        return resource_runtime_metric(json.loads(body))

    def warmup(self, target):
        """Compile every service twice and prove the second round is cache-only."""
        evidence = {
            "contract": warmup_contract_evidence(),
            "rounds": [], "status": "running", "pass": False,
        }
        target["warmup"] = evidence
        last_metric = None
        for round_number in (1, 2):
            rows = []
            for (
                name, service, path, method, body, headers, expected,
            ) in WARMUP_PROBES:
                started = time.monotonic()
                status, _, response = request(
                    target["base"], path, method, body, headers, timeout=120,
                )
                row = {
                    "name": name, "service": service, "path": path,
                    "status": status,
                    "latency_ms": (time.monotonic() - started) * 1000,
                }
                rows.append(row)
                if status != expected:
                    raise RuntimeError(
                        f"warmup round {round_number} {name} returned "
                        f"{status}: {response[:500]!r}"
                    )
            time.sleep(.1)
            metric = self.runtime_metric(target["base"])
            last_metric = metric
            evidence["rounds"].append({
                "round": round_number,
                "probes": rows,
                "compiled_cache": dict(metric["compiledCache"]),
            })
        cleanup_started_wall = time.time()
        cleanup_started = time.monotonic()
        cleanup_started_elapsed = max(
            0, cleanup_started - self.observation_started,
        )
        status, _, body = request(
            target["base"], WARMUP_CLEANUP_PATH, timeout=15,
        )
        retired_workers = parse_warmup_cleanup_response(status, body)
        settle_deadline = min(
            cleanup_started + WARMUP_CLEANUP_MAX_SECONDS,
            time.monotonic() + WARMUP_CLEANUP_SETTLE_SECONDS,
        )
        runtime_after = None
        processes_after = None
        while True:
            runtime_after = self.runtime_metric(target["base"])
            processes_after = self.process_snapshot(target)
            observation_state = warmup_cleanup_observation_state(
                last_metric, runtime_after, processes_after,
            )
            if observation_state in {"complete", "invalid"}:
                break
            if time.monotonic() >= settle_deadline:
                break
            time.sleep(.1)
        with target["_process_lock"]:
            cleanup_process_sample = self.process_sample_with_retry(
                target, "warmup-cleanup",
            )
            self.append_process_sample(cleanup_process_sample)
        cleanup_finished = time.monotonic()
        cleanup_finished_wall = time.time()
        evidence["cleanup"] = {
            "path": WARMUP_CLEANUP_PATH,
            "expected_retired_workers": WARMUP_EXPECTED_RETIRED_WORKERS,
            "status": status,
            "retired_workers": retired_workers,
            "started_at": utc(cleanup_started_wall),
            "finished_at": utc(cleanup_finished_wall),
            "started_elapsed_seconds": cleanup_started_elapsed,
            "finished_elapsed_seconds": max(
                0, cleanup_finished - self.observation_started,
            ),
            "latency_ms": (cleanup_finished - cleanup_started) * 1000,
            "runtime_before": last_metric,
            "runtime_after": runtime_after,
            "processes_after": cleanup_process_sample["processes"],
            "processes_observed_at": cleanup_process_sample["timestamp"],
            "process_memory_sample_id": (
                cleanup_process_sample["memory"]["sample_id"]
            ),
        }
        compiler_processes = self.compiler_process_snapshot(target)
        state_usage = self.state_volume_usage(target)
        evidence.update({
            "compiler_processes": compiler_processes,
            "state_volume_usage": state_usage,
            "finished_at": utc(),
        })
        checks = warmup_evidence_checks(evidence)
        evidence.update({
            "checks": checks,
            "pass": all(checks.values()),
            "status": "passed" if all(checks.values()) else "failed",
        })
        if not evidence["pass"]:
            failed_checks = sorted(
                name for name, passed in checks.items() if passed is not True
            )
            raise RuntimeError(
                "candidate warmup memory/cache contract failed: "
                + ", ".join(failed_checks)
            )
        return evidence

    def launch(self):
        self.generation += 1
        generation = self.generation
        name = f"go-edge-release-soak-{self.run_id.lower()}-{generation}"
        volume_name = state_volume_name(self.run_id, generation)
        ownership_nonce = secrets.token_hex(16)
        diagnostic_dir = self.runtime_root / f"generation-{generation}"
        diagnostic_dir.mkdir(mode=0o700)
        diagnostic_file = diagnostic_dir / "host.json"
        runtime_expected = candidate_runtime_expectations(
            self.s3_bucket, self.args.diagnostics_interval,
            ROOT / "integration/functions", diagnostic_dir, volume_name,
        )
        command = candidate_launch_command(
            name=name, run_id=self.run_id, generation=generation,
            ownership_nonce=ownership_nonce, network=self.args.network,
            cpus=self.args.cpus, memory=self.args.memory,
            memory_swap=self.args.memory_swap, pids_limit=self.args.pids_limit,
            diagnostics_dir=diagnostic_dir,
            diagnostics_interval=self.args.diagnostics_interval,
            volume_name=volume_name, s3_bucket=self.s3_bucket,
            image_id=self.image_id,
        )
        started = time.monotonic()
        target = None
        launched = False
        volume_created = False
        try:
            self.host_admission_sample(generation, name)
            volume_creation = self.create_state_volume(generation, ownership_nonce)
            for mount in runtime_expected["mounts"]:
                if mount.get("type") == "volume":
                    mount["source_sha256"] = volume_creation["inspect"][
                        "mountpoint_sha256"
                    ]
            volume_created = True
            docker(*command, timeout=120)
            launched = True
            detail = docker_inspect_one(("inspect", name), "candidate container")
            try:
                launch_evidence = candidate_container_evidence(
                    detail, name, generation, self.run_id, ownership_nonce,
                    self.image_id,
                    self.support_container["network"], self.requested_limits,
                    runtime_expected,
                )
                launch_evidence["status"] = "passed"
            except Exception as error:
                launch_evidence = {
                    "generation": generation,
                    "name": name,
                    "status": "failed",
                    "error": str(error),
                    "observed_image_id": detail.get("Image"),
                    "observed_at": utc(),
                }
                with self.lock:
                    self.state["launches"].append(launch_evidence)
                raise
            with self.lock:
                self.state["launches"].append(launch_evidence)
            port = detail["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostPort"]
            base = f"http://127.0.0.1:{port}"
            target = {
                "generation": generation, "name": name, "base": base,
                "diagnostic_file": str(diagnostic_file),
                "started_at": detail["State"]["StartedAt"],
                "init_pid": detail["State"]["Pid"],
                "ready_ms": None, "wait_until_scheduled": 2,
                "inflight": 0, "retiring": False, "warmup": [],
                "pre_stop_started": False, "shutdown_started": False,
                "shutdown_process_samples": 0,
                "launch_evidence": launch_evidence,
                "runtime_expected": runtime_expected,
                "state_volume": volume_name,
                "ownership_nonce": ownership_nonce,
            }
            baseline = self.memory_snapshot(target, "launch-baseline")
            target["_memory_baseline"] = baseline
            target["_memory_previous"] = baseline
            self.append_memory_sample(baseline)
            self.register_process_target(target)
            health_deadline = time.monotonic() + 90
            while True:
                try:
                    status, _, body = request(base, "/_internal/health", timeout=2)
                    if status == 200 and json.loads(body) == {"message": "ok"}:
                        break
                except Exception:
                    pass
                if time.monotonic() >= health_deadline:
                    raise RuntimeError("candidate did not become healthy within 90 seconds")
                time.sleep(.2)
            diagnostics_deadline = time.monotonic() + 15
            while not diagnostic_file.exists():
                if time.monotonic() >= diagnostics_deadline:
                    raise RuntimeError("host diagnostics file was not created")
                time.sleep(.1)
            warmup_before = self.record_memory_sample(target, "warmup-before")
            try:
                warmup = self.warmup(target)
            finally:
                warmup_after = self.record_memory_sample(target, "warmup-after")
                if type(target.get("warmup")) is dict:
                    target["warmup"]["memory_sample_ids"] = {
                        "before": warmup_before["sample_id"],
                        "after": warmup_after["sample_id"],
                    }
            target["ready_ms"] = (time.monotonic() - started) * 1000
            target["ready_at"] = utc()
            target["warmup"] = warmup
            return target
        except Exception:
            if target is not None:
                self.unregister_process_target(target)
            if not launched:
                inspect_result = docker("inspect", name, check=False, timeout=15)
                launched = inspect_result.returncode == 0
                if (
                    not launched
                    and not docker_inspect_not_found(inspect_result, name)
                ):
                    self.add_error(
                        "container-launch-cleanup-inspect",
                        safe_command_result_evidence(
                            inspect_result, expose_streams=False,
                        ),
                        generation,
                    )
            if launched:
                self.remove_container(
                    name, generation, force=True, retain=self.args.keep_containers,
                    reason="launch-failure",
                )
            if not volume_created:
                with self.lock:
                    volume_created = any(
                        row.get("generation") == generation
                        and type((row.get("create") or {}).get("returncode")) is int
                        and (row.get("create") or {})["returncode"] == 0
                        for row in self.state.get("state_volume_creations", [])
                    )
            if not volume_created:
                volume_inspect = docker(
                    "volume", "inspect", volume_name, check=False, timeout=15,
                )
                if volume_inspect.returncode == 0:
                    try:
                        values = json.loads(volume_inspect.stdout)
                        if not isinstance(values, list) or len(values) != 1:
                            raise RuntimeError("state volume recovery inspect is ambiguous")
                        state_volume_inspect_evidence(
                            values[0], volume_name, self.run_id, generation,
                            ownership_nonce,
                        )
                        volume_created = True
                    except Exception as inspect_error:
                        self.add_error(
                            "state-volume-launch-cleanup-inspect", inspect_error,
                            generation,
                        )
                elif not docker_volume_inspect_not_found(
                    volume_inspect, volume_name,
                ):
                    self.add_error(
                        "state-volume-launch-cleanup-inspect",
                        safe_command_result_evidence(
                            volume_inspect, expose_streams=False,
                        ),
                        generation,
                    )
            if volume_created:
                self.remove_state_volume(
                    volume_name, generation, retain=self.args.keep_containers,
                    reason="launch-failure",
                )
            raise

    def inspect_candidate_final_contract(self, target):
        """Validate and persist a value-free pre-stop Docker contract."""
        observed_at = utc()
        artifact = None
        try:
            detail = docker_inspect_one(("inspect", target["name"]), "candidate pre-stop container")
            contract = candidate_final_contract_evidence(
                detail, target.get("launch_evidence"), target["name"],
                target["generation"], self.run_id, target["ownership_nonce"],
                self.image_id,
                self.support_container["network"], self.requested_limits,
                target.get("runtime_expected"),
            )
            environment_proof = candidate_environment_proof(
                (detail.get("Config") or {}).get("Env"),
                target["runtime_expected"]["required_environment"],
            )
            safe_mounts = [
                candidate_mount_evidence(mount)
                for mount in (detail.get("Mounts") or [])
            ]
            safe_mounts.sort(key=lambda row: str(row["destination"]))
            safe_host_volume_mount = candidate_host_volume_mount_evidence(
                (detail.get("HostConfig") or {}).get("Mounts"),
            )
            raw_contract = {
                "Id": detail.get("Id"),
                "Name": detail.get("Name"),
                "Image": detail.get("Image"),
                "RestartCount": detail.get("RestartCount"),
                "State": {
                    key: (detail.get("State") or {}).get(key)
                    for key in ("Running", "StartedAt", "Pid")
                },
                "Config": {
                    "Image": (detail.get("Config") or {}).get("Image"),
                    "Labels": (detail.get("Config") or {}).get("Labels"),
                    "Entrypoint": (detail.get("Config") or {}).get("Entrypoint"),
                    "Cmd": (detail.get("Config") or {}).get("Cmd"),
                    "WorkingDir": (detail.get("Config") or {}).get("WorkingDir"),
                    "User": (detail.get("Config") or {}).get("User"),
                },
                "EnvironmentProof": environment_proof,
                "HostConfig": {
                    key: (detail.get("HostConfig") or {}).get(key)
                    for key in (
                        "NanoCpus", "Memory", "MemorySwap", "PidsLimit", "NetworkMode", "Init",
                        "ReadonlyRootfs", "CapDrop", "CapAdd", "Privileged",
                        "SecurityOpt", "Tmpfs", "PortBindings",
                    )
                },
                "NetworkSettings": {
                    "Networks": (detail.get("NetworkSettings") or {}).get("Networks"),
                    "Ports": (detail.get("NetworkSettings") or {}).get("Ports"),
                },
                "Mounts": safe_mounts,
            }
            raw_contract["HostConfig"]["Mounts"] = [safe_host_volume_mount]
            artifact_path = Path(target["diagnostic_file"]).with_name("pre-stop-inspect.json")
            atomic_json(artifact_path, raw_contract)
            artifact = {
                "path": str(artifact_path.relative_to(ROOT)),
                "sha256": digest(artifact_path),
            }
            contract["observed_elapsed_seconds"] = max(
                0, time.monotonic() - self.observation_started,
            )
            contract["inspect_artifact"] = artifact
            return contract
        except Exception as error:
            failed = {
                "generation": target.get("generation"),
                "name": target.get("name"),
                "phase": "pre-stop",
                "status": "failed",
                "launch_contract_consistent": False,
                "observed_at": observed_at,
                "observed_elapsed_seconds": max(
                    0, time.monotonic() - self.observation_started,
                ),
                "error": str(error),
            }
            if artifact is not None:
                failed["inspect_artifact"] = artifact
            return failed

    def collect_and_stop(self, target, reason):
        if target.get("traffic_finished_at") is None:
            self.mark_generation_retired(target)
        drain_started = time.monotonic()
        with self.drained:
            deadline = drain_started + self.args.drain_timeout
            while target["inflight"] and time.monotonic() < deadline:
                self.drained.wait(deadline - time.monotonic())
            drained = target["inflight"] == 0
            inflight_at_stop = target["inflight"]
        memory_pre_stop = None
        try:
            memory_pre_stop = self.record_memory_sample(target, "stop-pre")
        except Exception as error:
            self.add_error("memory-stop-pre", error, target["generation"])
        retries = None
        try:
            retries = worker_retry_metrics(target["base"])
        except Exception as error:
            self.add_error("worker-retry-metrics-final", error, target["generation"])
        replay = None
        try:
            replay = request_replay_state(target["base"])
        except Exception as error:
            self.add_error("request-replay-state-final", error, target["generation"])
        state_volume_usage_final = None
        try:
            state_volume_usage_final = self.state_volume_usage(target)
            if state_volume_usage_final["within_limits"] is not True:
                raise RuntimeError("candidate state volume exceeded its evidence limit")
        except Exception as error:
            self.add_error("state-volume-usage-final", error, target["generation"])
        time.sleep(self.args.drain_delay)
        zombie_backlog_cleared = self.confirm_processes_reaped(target)
        final_contract = self.inspect_candidate_final_contract(target)
        if final_contract["status"] != "passed":
            self.add_error(
                "candidate-final-contract", final_contract["error"], target["generation"],
            )
        stopped_start = time.monotonic()
        (
            shutdown_started_wall, shutdown_started_elapsed, stop_result,
            shutdown_memory,
        ) = self.signal_shutdown(target)
        shutdown_deadline = time.monotonic() + 30
        detail = {}
        while stop_result.returncode == 0:
            inspect_result = docker("inspect", target["name"], check=False, timeout=10)
            detail = json.loads(inspect_result.stdout)[0] if inspect_result.returncode == 0 else {}
            state = detail.get("State") or {}
            if state.get("Running") is False:
                break
            try:
                with target["_process_lock"]:
                    shutdown_sample = self.process_sample_with_retry(target, "shutdown")
                    target["shutdown_process_samples"] += 1
                self.append_process_sample(shutdown_sample)
            except Exception as error:
                retry = docker("inspect", target["name"], check=False, timeout=10)
                retry_detail = json.loads(retry.stdout)[0] if retry.returncode == 0 else {}
                if (retry_detail.get("State") or {}).get("Running") is False:
                    detail = retry_detail
                    break
                self.add_error("process-shutdown", error, target["generation"])
                break
            if time.monotonic() >= shutdown_deadline:
                docker("kill", "--signal", "KILL", target["name"], check=False, timeout=15)
                break
            time.sleep(min(1.0, self.args.process_sample_interval))
        if (detail.get("State") or {}).get("Running") is not False:
            wait_deadline = time.monotonic() + 10
            while time.monotonic() < wait_deadline:
                inspect_result = docker("inspect", target["name"], check=False, timeout=10)
                detail = json.loads(inspect_result.stdout)[0] if inspect_result.returncode == 0 else {}
                if (detail.get("State") or {}).get("Running") is False:
                    break
                time.sleep(.2)
        self.unregister_process_target(target)
        stop_ms = (time.monotonic() - stopped_start) * 1000
        state = detail.get("State") or {}
        post_stop_processes_absent = (
            state.get("Running") is False and int(state.get("Pid", -1)) == 0
        )
        memory_lifecycle_closure = None
        if post_stop_processes_absent:
            post_stop_wall = time.time()
            post_stop_elapsed = max(0, time.monotonic() - self.observation_started)
            self.append_process_sample({
                "timestamp": utc(post_stop_wall),
                "elapsed_seconds": post_stop_elapsed,
                "observation_started_at": utc(post_stop_wall),
                "observation_started_elapsed_seconds": post_stop_elapsed,
                "observation_finished_at": utc(post_stop_wall),
                "observation_finished_elapsed_seconds": post_stop_elapsed,
                "generation": target["generation"],
                "container": target["name"],
                "kind": "post-stop",
                "container_exited": True,
                "docker_state": {
                    "running": state.get("Running"),
                    "pid": state.get("Pid"),
                    "finished_at": state.get("FinishedAt"),
                },
                "processes": {
                    "count": 0, "worker_uid_65532": 0, "rss_bytes": 0,
                    "zombies": 0, "zombie_processes": [],
                    "reaped_during_sample_pids": [],
                },
            })
            try:
                memory_lifecycle_closure = self.close_memory_lifecycle(target)
                if memory_lifecycle_closure["pass"] is not True:
                    self.add_error(
                        "memory-lifecycle-closure",
                        "candidate parent cgroup lifecycle closure failed",
                        target["generation"],
                    )
            except Exception as error:
                self.add_error(
                    "memory-lifecycle-closure", error, target["generation"],
                )
        else:
            self.add_error("post-stop-processes", f"container still has a process namespace: {state}", target["generation"])
        log_result = docker("logs", target["name"], check=False, timeout=30)
        if log_result.returncode == 0:
            logs = log_result.stdout + log_result.stderr
        else:
            logs = ""
            self.add_error(
                "container-logs",
                safe_command_result_evidence(
                    log_result, expose_streams=False,
                ),
                target["generation"],
            )
        log_path = Path(target["diagnostic_file"]).with_name("container.log")
        log_path.write_text(logs)
        unexpected = [line[:2000] for line in logs.splitlines() if UNEXPECTED_LOG.search(line)]
        host = None
        try:
            host = json.loads(Path(target["diagnostic_file"]).read_text())
        except Exception as error:
            self.add_error("host-diagnostics-final", error, target["generation"])
        evidence_collected_wall = time.time()
        container = {
            "generation": target["generation"], "name": target["name"],
            "started_at": target["started_at"], "stopped_at": state.get("FinishedAt"),
            "ready_at": target["ready_at"],
            "shutdown_started_at": target["shutdown_started_at"],
            "shutdown_started_elapsed_seconds": shutdown_started_elapsed,
            "evidence_collected_at": utc(evidence_collected_wall),
            "shutdown_process_samples": target["shutdown_process_samples"],
            "stop_reason": reason,
            "stop_ms": stop_ms, "stop_returncode": stop_result.returncode,
            "drain_ms": (time.monotonic() - drain_started) * 1000,
            "drained": drained, "inflight_at_stop": inflight_at_stop,
            "zombie_backlog_cleared": zombie_backlog_cleared,
            "state": detail.get("State"), "host_diagnostics": host,
            "log_path": str(log_path.relative_to(ROOT)), "log_sha256": digest(log_path),
            "unexpected_log_lines": unexpected[:50],
            "background_scheduled": target["wait_until_scheduled"],
            "background_completed": logs.count("BACKGROUND_FINISHED"),
            "worker_retries": retries,
            "request_replay": replay,
            "state_volume_usage_final": state_volume_usage_final,
            "memory_pre_stop": memory_pre_stop,
            "shutdown_memory_sample_id": (
                shutdown_memory["sample_id"]
                if type(shutdown_memory) is dict else None
            ),
            "memory_lifecycle_closure": memory_lifecycle_closure,
            "warmup": target["warmup"],
            "launch_evidence": target["launch_evidence"],
            "final_contract": final_contract,
            "traffic_started_at": target.get("traffic_started_at"),
            "traffic_started_elapsed_seconds": target.get("traffic_started_elapsed_seconds"),
            "traffic_finished_at": target.get("traffic_finished_at"),
            "traffic_finished_elapsed_seconds": target.get("traffic_finished_elapsed_seconds"),
        }
        container["post_stop_processes_absent"] = post_stop_processes_absent
        container["clean_exit"] = (
            not state.get("OOMKilled", False)
            and state.get("ExitCode") in (0, 15)
        )
        container["removal"] = self.remove_container(
            target["name"], target["generation"],
            retain=self.args.keep_containers, reason=reason,
        )
        container["state_volume"] = target["state_volume"]
        container["state_volume_removal"] = self.remove_state_volume(
            target["state_volume"], target["generation"],
            retain=self.args.keep_containers, reason=reason,
        )
        with self.lock:
            self.state["containers"].append(container)
        if stop_result.returncode != 0:
            self.add_error(
                "container-stop",
                safe_command_result_evidence(
                    stop_result, expose_streams=False,
                ),
                target["generation"],
            )
        if not container["clean_exit"]:
            self.add_error("container-exit", f"unexpected container state: {state}", target["generation"])
        if unexpected:
            self.add_error("container-log", unexpected[0], target["generation"])
        if not drained:
            self.add_error("container-drain", f"{inflight_at_stop} requests remained in flight", target["generation"])
        if container["background_completed"] < container["background_scheduled"]:
            self.add_error(
                "wait-until-drain",
                f"completed {container['background_completed']} of {container['background_scheduled']}",
                target["generation"],
            )
        return container

    def acquire_target(self, with_evidence=False):
        with self.drained:
            admitted_monotonic = time.monotonic()
            deadline = getattr(self, "deadline", None)
            target = self.target
            if (
                self.stop.is_set()
                or (
                    type(deadline) in (int, float)
                    and not isinstance(deadline, bool)
                    and admitted_monotonic >= deadline
                )
                or target is None
                or target.get("retiring")
            ):
                return None
            target["inflight"] += 1
            if not with_evidence:
                return target
            admitted_wall = time.time()
            admitted_elapsed = max(0, admitted_monotonic - self.observation_started)
            return target, admitted_wall, admitted_elapsed

    def release_target(self, target):
        with self.drained:
            target["inflight"] -= 1
            if target["inflight"] < 0:
                raise RuntimeError("negative in-flight request count")
            self.drained.notify_all()

    def scenario(self, name, interval, callback):
        while not self.stop.is_set() and time.monotonic() < self.deadline:
            acquired = self.acquire_target(with_evidence=True)
            if acquired is None:
                self.stop.wait(.1)
                continue
            target, admitted_wall, admitted_elapsed = acquired
            try:
                callback(target)
                finished = time.monotonic()
                finished_elapsed = max(0, finished - self.observation_started)
                self.observation(
                    name, (finished_elapsed - admitted_elapsed) * 1000, True,
                    generation=target["generation"], admitted_wall=admitted_wall,
                    admitted_elapsed=admitted_elapsed, finished_wall=time.time(),
                    finished_elapsed=finished_elapsed,
                )
            except Exception as error:
                finished = time.monotonic()
                finished_elapsed = max(0, finished - self.observation_started)
                self.observation(
                    name, (finished_elapsed - admitted_elapsed) * 1000, False, error,
                    target["generation"], admitted_wall=admitted_wall,
                    admitted_elapsed=admitted_elapsed, finished_wall=time.time(),
                    finished_elapsed=finished_elapsed,
                )
            finally:
                self.release_target(target)
            remaining = interval / self.args.rate_scale - (
                time.monotonic() - (self.observation_started + admitted_elapsed)
            )
            if remaining > 0:
                self.stop.wait(remaining)

    def http1(self, target):
        variant = random.randrange(3)
        if variant == 0:
            status, _, body = request(target["base"], "/hello")
            require_probe(status == 200 and body == b"Hello, World!", "HTTP/1 hello mismatch", (status, body[:200]))
        elif variant == 1:
            status, _, body = request(target["base"], "/conformance/crypto")
            value = json.loads(body)
            require_probe(status == 200 and value["web"] == value["node"] and len(value["web"]) == 64, "HTTP/1 crypto mismatch", value)
        else:
            payload = b"release-soak"
            status, _, body = request(
                target["base"], "/conformance/echo?soak=1", "POST", payload,
                {"content-type": "application/octet-stream", "x-test": "soak"},
            )
            value = json.loads(body)
            require_probe(status == 200 and value["body"] == payload.decode() and value["testHeader"] == "soak", "HTTP/1 echo mismatch", value)

    def http2(self, target):
        result = run([
            "curl", "-sS", "--http2-prior-knowledge", "--max-time", "15",
            "-w", "\n_META_%{http_code} %{http_version} %{num_connects}\n",
            target["base"] + "/hello", target["base"] + "/conformance/crypto",
        ], check=False, timeout=20)
        require_probe(
            result.returncode == 0
            and "_META_200 2 1" in result.stdout
            and "_META_200 2 0" in result.stdout
            and "Hello, World!" in result.stdout
            and '"web"' in result.stdout,
            "HTTP/2 reuse mismatch", {
            "exit": result.returncode, "body": result.stdout, "stderr": result.stderr,
        })

    def websocket(self, target):
        parsed = urlsplit(target["base"])
        sock = socket.create_connection((parsed.hostname, parsed.port), timeout=10)
        try:
            key = base64.b64encode(os.urandom(16)).decode()
            sock.sendall((
                "GET /conformance/ws HTTP/1.1\r\n" + f"Host: {parsed.netloc}\r\n" +
                "Upgrade: websocket\r\nConnection: Upgrade\r\n" +
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode())
            header = b""
            while not header.endswith(b"\r\n\r\n"):
                header += recv_exact(sock, 1)
            lines = header.decode("latin1").split("\r\n")
            headers = {
                name.strip().lower(): value.strip()
                for line in lines[1:] if ":" in line
                for name, value in [line.split(":", 1)]
            }
            expected_accept = base64.b64encode(hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
            ).digest()).decode()
            require_probe(
                " 101 " in lines[0]
                and headers.get("sec-websocket-accept") == expected_accept
                and headers.get("upgrade", "").lower() == "websocket"
                and "upgrade" in headers.get("connection", "").lower(),
                "websocket handshake failed", header[:1000],
            )
            for opcode, payload in ((1, b"release-soak"), (2, bytes(range(128)))):
                send_websocket_frame(sock, opcode, payload)
                websocket_data_frame(sock, opcode, payload)
                if opcode == 1:
                    websocket_idle(sock, self.args.websocket_idle)
            websocket_close(sock)
        finally:
            sock.close()

    def slow_upload(self, target):
        parsed = urlsplit(target["base"])
        sock = socket.create_connection((parsed.hostname, parsed.port), timeout=10)
        try:
            sock.sendall((
                "POST /conformance/upload-stream HTTP/1.1\r\n" +
                f"Host: {parsed.netloc}\r\nTransfer-Encoding: chunked\r\n\r\n"
            ).encode())
            expected = bytearray()
            for index in range(16):
                part = bytes([index % 251]) * (16 * 1024)
                expected.extend(part)
                sock.sendall(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                time.sleep(.02)
            sock.sendall(b"0\r\n\r\n")
            sock.settimeout(20)
            response = http.client.HTTPResponse(sock)
            response.begin()
            body = response.read()
            require_probe(response.status == 200 and body == bytes(expected), "slow upload mismatch", (response.status, len(body)))
        finally:
            sock.close()

    def retired_body_retry(self, target):
        parsed = urlsplit(target["base"])
        payload = (bytes(range(251)) * (512 * 1024 // 251 + 1))[:512 * 1024]
        sock = socket.create_connection((parsed.hostname, parsed.port), timeout=10)
        try:
            sock.sendall((
                "POST /conformance/body-digest?retire=once&preconsume=65536 HTTP/1.1\r\n"
                f"Host: {parsed.netloc}\r\nTransfer-Encoding: chunked\r\n"
                "Content-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
            ).encode())
            for offset in range(0, len(payload), 32 * 1024):
                part = payload[offset:offset + 32 * 1024]
                sock.sendall(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                time.sleep(.01)
            sock.sendall(b"0\r\n\r\n")
            sock.settimeout(30)
            response = http.client.HTTPResponse(sock)
            response.begin()
            body = response.read()
            value = json.loads(body)
            require_probe(
                response.status == 200
                and value == {"size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()},
                "retired slow body retry mismatch", (response.status, body[:300]),
            )
        finally:
            sock.close()

    def backpressure(self, target):
        parsed = urlsplit(target["base"])
        connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=30)
        try:
            connection.request("GET", "/conformance/backpressure?chunks=128")
            response = connection.getresponse()
            received = 0
            while True:
                part = response.read(16 * 1024)
                if not part:
                    break
                received += len(part)
                time.sleep(.01)
            require_probe(response.status == 200 and received == 128 * 64 * 1024, "backpressure stream mismatch", (response.status, received))
        finally:
            connection.close()

    def s3(self, target):
        status, _, body = request(target["base"], f"/s3fs?case=stream&iteration={time.time_ns()}", timeout=60)
        require_probe(status == 200 and json.loads(body) == {"text": "hello stream"}, "S3 stream mismatch", (status, body[:300]))

    def wait_until(self, target):
        status, _, body = request(target["base"], "/lifecycle-background?delay=200", timeout=10)
        require_probe(status == 200 and body == b"started", "waitUntil start mismatch", (status, body))
        with self.lock:
            target["wait_until_scheduled"] += 1

    def onnx(self, target):
        status, _, body = request(target["base"], "/onnx", timeout=30)
        value = json.loads(body)
        require_probe(status == 200 and value["data"] == [5, 7, 9] and value["sameSession"] is True, "ONNX response mismatch", value)

    def churn(self, target):
        status, _, body = request(target["base"], "/hello?force=1", timeout=30)
        require_probe(status == 200 and body == b"Hello, World!", "forced worker mismatch", (status, body[:200]))
        status, _, body = request(target["base"], "/_internal/cleanup", timeout=30)
        try:
            retired_workers = json.loads(body)
        except (TypeError, ValueError) as error:
            raise RuntimeError("worker cleanup response is not JSON") from error
        require_probe(
            status == 200
            and type(retired_workers) is int
            and retired_workers >= 0,
            "worker cleanup mismatch", (status, body),
        )
        with self.lock:
            self.churn_iterations += 1
            exercise_retired_retry = self.churn_iterations % 20 == 0
        if exercise_retired_retry:
            status, _, body = request(target["base"], "/hello?retire=once", timeout=30)
            require_probe(status == 200 and body == b"Hello, World!", "retired worker retry mismatch", (status, body[:200]))
            self.retired_body_retry(target)
            wait_request_replay_clean(target["base"])

    def sample_resources(self):
        while not self.stop.is_set() and time.monotonic() < self.deadline:
            target = self.acquire_target()
            if target is not None:
                sample = {
                    "generation": target["generation"],
                    "container": target["name"],
                    "resource_sample_id": f"{target['generation']}-{time.time_ns()}",
                }
                try:
                    host_path = Path(target["diagnostic_file"])
                    snapshot = stable_host_diagnostics(
                        host_path, self.observation_started,
                    )
                    sample.update(snapshot)
                    age = snapshot["host_diagnostics_age_seconds"]
                    host = sample["host"]
                    if (
                        type(host) is not dict or set(host) != HOST_DIAGNOSTIC_FIELDS
                        or not valid_utc_timestamp(host.get("timestamp"))
                        or type(host.get("pid")) is not int or host["pid"] <= 0
                        or any(
                            type(host.get(field)) is not int or host[field] < 0
                            for field in HOST_DIAGNOSTIC_FIELDS - {"timestamp", "pid"}
                        )
                    ):
                        raise RuntimeError("host diagnostics fields or values are invalid")
                    host["generation"] = target["generation"]
                    if (
                        not isinstance(age, (int, float)) or isinstance(age, bool)
                        or not math.isfinite(age) or age < 0
                        or age > HOST_DIAGNOSTICS_FRESHNESS_LIMIT_SECONDS
                    ):
                        raise RuntimeError(f"host diagnostics stale by {age:.1f}s")
                    stats = docker("stats", "--no-stream", "--format", "{{json .}}", target["name"], timeout=20)
                    sample["docker"] = resource_docker_stats(
                        json.loads(stats.stdout), target, self.requested_limits,
                    )
                    detail = docker_inspect_one(
                        ("inspect", target["name"]),
                        "candidate resource sample",
                    )
                    init_pid = int(detail["State"]["Pid"])
                    sample["state"] = {
                        "running": detail["State"]["Running"], "oom_killed": detail["State"]["OOMKilled"],
                        "restart_count": detail["RestartCount"], "pid": init_pid,
                    }
                    with target["_process_lock"]:
                        process_sample = self.process_sample_with_retry(target, "resource")
                    process_sample["resource_sample_id"] = sample["resource_sample_id"]
                    sample["processes"] = process_sample["processes"]
                    sample["memory"] = process_sample["memory"]
                    self.append_process_sample(process_sample)
                    status, _, body = request(target["base"], "/_internal/metric", timeout=10)
                    require_probe(status == 200, "runtime metric endpoint failed", status)
                    sample["runtime"] = resource_runtime_metric(json.loads(body))
                    sample["worker_retries"] = worker_retry_metrics(target["base"])
                    sample["request_replay"] = request_replay_state(target["base"])
                    sample["state_volume_usage"] = self.state_volume_usage(target)
                    if sample["state_volume_usage"]["within_limits"] is not True:
                        raise RuntimeError(
                            "candidate state volume exceeded its evidence limit"
                        )
                    if sample["state"]["oom_killed"] or sample["state"]["restart_count"]:
                        raise RuntimeError(f"unhealthy container state: {sample['state']}")
                except Exception as error:
                    sample["error"] = str(error)
                    self.add_error("resource-sample", error, target["generation"])
                try:
                    with self.lock:
                        self.state["resource_samples"].append(sample)
                    self.checkpoint()
                finally:
                    self.release_target(target)
            self.sample_wakeup.wait(self.args.sample_interval)
            self.sample_wakeup.clear()

    def roll(self):
        if self.args.roll_interval <= 0:
            return
        next_roll = self.started + self.args.roll_interval
        while not self.stop.is_set() and next_roll < self.deadline:
            if self.stop.wait(max(0, next_roll - time.monotonic())):
                return
            old = self.current_target()
            rollout = {"started_at": utc(), "from_generation": old["generation"] if old else None, "pass": False}
            try:
                if old is not None:
                    roll_memory = self.record_memory_sample(old, "roll-pre")
                    rollout["from_generation_memory_sample_id"] = roll_memory["sample_id"]
                new = self.launch()
                aborted_before_switch = False
                with self.drained:
                    switch_monotonic = time.monotonic()
                    if self.stop.is_set() or switch_monotonic >= self.deadline:
                        self.stop_admissions()
                        new["retiring"] = True
                        aborted_before_switch = True
                    else:
                        switch_wall = time.time()
                        switch_elapsed = max(
                            0, switch_monotonic - self.observation_started,
                        )
                        if old:
                            old["retiring"] = True
                            self.mark_generation_retired(old, switch_wall, switch_elapsed)
                        self.target = new
                        self.mark_generation_active(new, switch_wall, switch_elapsed)
                rollout["to_generation"] = new["generation"]
                rollout["ready_ms"] = new["ready_ms"]
                if aborted_before_switch:
                    rollout["aborted_before_switch"] = True
                    rollout["error"] = "traffic admission closed before generation switch"
                    try:
                        self.unregister_process_target(new)
                    finally:
                        rollout["new_removal"] = self.remove_container(
                            new["name"], new["generation"], force=True,
                            retain=self.args.keep_containers,
                            reason="rollout-aborted-before-switch",
                        )
                        rollout["new_state_volume_removal"] = self.remove_state_volume(
                            new["state_volume"], new["generation"],
                            retain=self.args.keep_containers,
                            reason="rollout-aborted-before-switch",
                        )
                else:
                    self.sample_wakeup.set()
                    rollout["traffic_switch_at"] = utc(switch_wall)
                    rollout["traffic_switch_elapsed_seconds"] = switch_elapsed
                    if old:
                        container = self.collect_and_stop(old, "blue-green-rollout")
                        rollout["old_stop_ms"] = container["stop_ms"]
                        if (
                            container["stop_returncode"] != 0
                            or container["unexpected_log_lines"]
                            or not 0 <= new["ready_ms"] <= ROLLOUT_READY_LIMIT_SECONDS * 1000
                            or not 0 <= container["stop_ms"] <= ROLLOUT_STOP_LIMIT_SECONDS * 1000
                            or not 0 <= container["drain_ms"] <= ROLLOUT_DRAIN_LIMIT_SECONDS * 1000
                        ):
                            raise RuntimeError("old generation did not drain cleanly")
                    rollout["pass"] = True
            except Exception as error:
                rollout["error"] = str(error)
                self.add_error("rollout", error, old["generation"] if old else None)
                self.stop_admissions()
            rollout["finished_at"] = utc()
            with self.lock:
                self.state["rollouts"].append(rollout)
            self.checkpoint()
            next_roll += self.args.roll_interval

    @staticmethod
    def median(values):
        values = sorted(values)
        if not values:
            return None
        middle = len(values) // 2
        return values[middle] if len(values) % 2 else (values[middle - 1] + values[middle]) / 2

    def analyze_resources(self):
        groups = {}
        for sample in self.state["resource_samples"]:
            if "host" not in sample:
                continue
            groups.setdefault(sample["generation"], []).append(sample)
        result = []
        for generation, samples in sorted(groups.items()):
            samples = sorted(samples, key=lambda row: row["elapsed_seconds"])
            checks = {}
            values = {}
            for field, growth_limit in HOST_RESOURCE_GROWTH_LIMITS.items():
                evidence = resource_series_evidence(
                    samples, "host", field, growth_limit,
                    HOST_RESOURCE_HIGH_WATER_LIMITS[field],
                )
                checks[field] = evidence["pass"]
                values[field] = evidence
            for field, growth_limit in PROCESS_RESOURCE_GROWTH_LIMITS.items():
                name = "processes_" + field
                evidence = resource_series_evidence(
                    samples, "processes", field, growth_limit,
                    PROCESS_RESOURCE_HIGH_WATER_LIMITS[field],
                )
                checks[name] = evidence["pass"]
                values[name] = evidence
            active = resource_series_evidence(
                samples, "runtime", "activeUserWorkersCount",
                ACTIVE_USER_WORKER_GROWTH_LIMIT,
                ACTIVE_USER_WORKER_HIGH_WATER_LIMIT,
            )
            checks["runtime_active_user_workers"] = active["pass"]
            values["runtime_active_user_workers"] = active
            retired = retired_worker_rate_evidence(samples)
            checks["runtime_retired_user_workers"] = retired["pass"]
            values["runtime_retired_user_workers"] = retired
            request_counters_monotonic = bool(samples) and all(
                type(row.get("runtime")) is dict
                and type(row["runtime"].get("receivedRequestsCount")) is int
                and type(row["runtime"].get("handledRequestsCount")) is int
                and 0 <= row["runtime"]["handledRequestsCount"]
                <= row["runtime"]["receivedRequestsCount"]
                for row in samples
            ) and all(
                after["runtime"][field] >= before["runtime"][field]
                for before, after in zip(samples, samples[1:])
                for field in ("receivedRequestsCount", "handledRequestsCount")
            )
            checks["runtime_request_counters_monotonic"] = request_counters_monotonic
            values["runtime_request_counters"] = {
                "first_received": samples[0]["runtime"]["receivedRequestsCount"]
                if request_counters_monotonic else None,
                "last_received": samples[-1]["runtime"]["receivedRequestsCount"]
                if request_counters_monotonic else None,
                "first_handled": samples[0]["runtime"]["handledRequestsCount"]
                if request_counters_monotonic else None,
                "last_handled": samples[-1]["runtime"]["handledRequestsCount"]
                if request_counters_monotonic else None,
                "monotonic": request_counters_monotonic,
            }
            result.append({
                "generation": generation, "samples": len(samples), "values": values,
                "checks": checks, "pass": bool(samples) and all(checks.values()),
            })
        return result

    def analyze_state_volume_usage(self):
        fields = {
            "volume", "generation", "container", "mount_destination",
            "filesystem_type", "block_size_bytes", "total_blocks",
            "capacity_bytes", "total_inodes", "mountinfo_matches",
            "mountinfo_filesystem_type", "mountinfo_source",
            "mountinfo_sha256", "quota_verified", "bytes", "inodes",
            "max_bytes", "max_inodes", "within_limits", "observed_at",
        }
        result = []
        containers = {
            row.get("generation"): row for row in self.state.get("containers", [])
        }
        for generation, container in sorted(containers.items()):
            samples = [
                row.get("state_volume_usage")
                for row in self.state.get("resource_samples", [])
                if row.get("generation") == generation
            ]
            final = container.get("state_volume_usage_final")
            observations = samples + ([final] if type(final) is dict else [])
            volume = container.get("state_volume")
            try:
                expected_volume = state_volume_name(self.run_id, generation)
            except (AttributeError, TypeError, ValueError):
                expected_volume = None
            valid = (
                bool(samples)
                and type(final) is dict
                and type(generation) is int
                and generation > 0
                and type(volume) is str
                and volume == expected_volume
                and all(
                    type(row) is dict
                    and set(row) == fields
                    and row.get("volume") == volume
                    and row.get("generation") == generation
                    and row.get("container") == container.get("name")
                    and row.get("mount_destination") == CANDIDATE_STATE_DIR
                    and row.get("filesystem_type") == "tmpfs"
                    and type(row.get("block_size_bytes")) is int
                    and row["block_size_bytes"] > 0
                    and type(row.get("total_blocks")) is int
                    and row["total_blocks"] > 0
                    and row.get("capacity_bytes")
                    == row["block_size_bytes"] * row["total_blocks"]
                    == STATE_VOLUME_MAX_BYTES
                    and row.get("total_inodes") == STATE_VOLUME_MAX_INODES
                    and row.get("mountinfo_matches") == 1
                    and row.get("mountinfo_filesystem_type") == "tmpfs"
                    and row.get("mountinfo_source") == "tmpfs"
                    and re.fullmatch(
                        r"[0-9a-f]{64}", row.get("mountinfo_sha256") or "",
                    ) is not None
                    and row.get("quota_verified") is True
                    and type(row.get("bytes")) is int
                    and 0 <= row["bytes"] <= STATE_VOLUME_MAX_BYTES
                    and type(row.get("inodes")) is int
                    and 0 <= row["inodes"] <= STATE_VOLUME_MAX_INODES
                    and type(row.get("max_bytes")) is int
                    and row["max_bytes"] == STATE_VOLUME_MAX_BYTES
                    and type(row.get("max_inodes")) is int
                    and row["max_inodes"] == STATE_VOLUME_MAX_INODES
                    and row.get("within_limits") is True
                    and valid_utc_timestamp(row.get("observed_at"))
                    for row in observations
                )
            )
            bytes_values = [row["bytes"] for row in observations] if valid else []
            inode_values = [row["inodes"] for row in observations] if valid else []
            byte_growth = (
                max(bytes_values) - min(bytes_values) if valid else None
            )
            inode_growth = (
                max(inode_values) - min(inode_values) if valid else None
            )
            bounded = (
                valid
                and max(bytes_values) <= STATE_VOLUME_MAX_BYTES
                and max(inode_values) <= STATE_VOLUME_MAX_INODES
                and byte_growth <= STATE_VOLUME_MAX_STEADY_GROWTH_BYTES
                and inode_growth <= STATE_VOLUME_MAX_STEADY_GROWTH_INODES
            )
            result.append({
                "generation": generation,
                "volume": volume,
                "sample_count": len(samples),
                "final_observed": type(final) is dict,
                "peak_bytes": max(bytes_values) if valid else None,
                "peak_inodes": max(inode_values) if valid else None,
                "steady_growth_bytes": byte_growth,
                "steady_growth_inodes": inode_growth,
                "max_bytes": STATE_VOLUME_MAX_BYTES,
                "max_inodes": STATE_VOLUME_MAX_INODES,
                "max_steady_growth_bytes": STATE_VOLUME_MAX_STEADY_GROWTH_BYTES,
                "max_steady_growth_inodes": STATE_VOLUME_MAX_STEADY_GROWTH_INODES,
                "pass": bounded,
            })
        return result

    def analyze_memory_contract(self):
        """Recompute cgroup and host checks from persisted raw samples."""
        groups = {}
        raw_samples = self.state.get("memory_samples", [])
        if not isinstance(raw_samples, list):
            raw_samples = [raw_samples]
        invalid_unassigned = []
        for row in raw_samples:
            if type(row) is dict and type(row.get("generation")) is int:
                groups.setdefault(row["generation"], []).append(row)
            else:
                invalid_unassigned.append(row)
        launches = {
            row.get("generation"): row
            for row in self.state.get("launches", [])
            if type(row) is dict and row.get("status") == "passed"
        }
        roll_generations = {
            row.get("from_generation") for row in self.state.get("rollouts", [])
            if type(row) is dict and type(row.get("from_generation")) is int
        }
        containers = {
            row.get("generation"): row
            for row in self.state.get("containers", [])
            if type(row) is dict and type(row.get("generation")) is int
        }
        memory_by_id = {
            row.get("sample_id"): row
            for row in raw_samples
            if type(row) is dict and isinstance(row.get("sample_id"), str)
        }
        process_memory_ids = {
            (row.get("memory") or {}).get("sample_id")
            for row in self.state.get("process_samples", [])
            if type(row) is dict and type(row.get("memory")) is dict
        }
        process_rows_complete = all(
            (
                type(row.get("memory")) is dict
                and memory_by_id.get(row["memory"].get("sample_id")) == row["memory"]
                and row["memory"].get("generation") == row.get("generation")
                and row["memory"].get("container") == row.get("container")
            )
            for row in self.state.get("process_samples", [])
            if type(row) is dict and row.get("kind") != "post-stop"
        )
        results = []
        sample_fields = {
            "sample_id", "timestamp", "elapsed_seconds", "phase", "generation",
            "container", "container_id", "init_pid", "cgroup", "host",
            "parent_events_baseline", "checks", "pass",
        }
        allowed_phases = {
            "launch-baseline", "warmup-before", "warmup-after", "roll-pre",
            "stop-pre", "process-boot", "process-watch", "process-resource",
            "process-warmup-cleanup",
            "process-pre-stop", "process-shutdown", "shutdown-signal",
        }
        for generation, launch in sorted(launches.items()):
            def sample_order(row):
                elapsed = row.get("elapsed_seconds")
                if (
                    type(elapsed) in (int, float)
                    and not isinstance(elapsed, bool)
                    and math.isfinite(elapsed)
                ):
                    return (0, elapsed)
                return (1, 0)

            samples = sorted(groups.get(generation, []), key=sample_order)
            phases = [row.get("phase") for row in samples]
            checks = {
                "samples_present": bool(samples),
                "sample_schema": len({
                    row.get("sample_id") for row in samples if type(row) is dict
                }) == len(samples),
                "identity_stable": True,
                "host_memory_safe": True,
                "cgroup_limits": True,
                "peak_bounded": True,
                "warmup_current_bounded": True,
                "events_monotonic": True,
                "events_critical_absolute_zero": True,
                "events_local_critical_absolute_zero": True,
                "critical_event_deltas_zero": True,
                "required_phases": True,
                "shutdown_signal_after_term": True,
                "parent_lifecycle_closed": True,
                "process_samples_linked": process_rows_complete,
            }
            launch_baselines = [
                row for row in samples if row.get("phase") == "launch-baseline"
            ]
            baseline = launch_baselines[0] if len(launch_baselines) == 1 else None
            baseline_cgroup = (
                baseline.get("cgroup")
                if type(baseline) is dict
                and valid_cgroup_memory_evidence(baseline.get("cgroup"))
                else None
            )
            previous = None
            for index, row in enumerate(samples):
                valid_schema = (
                    type(row) is dict
                    and set(row) == sample_fields
                    and re.fullmatch(rf"{generation}-\d+", row.get("sample_id") or "") is not None
                    and valid_utc_timestamp(row.get("timestamp"))
                    and type(row.get("elapsed_seconds")) in (int, float)
                    and not isinstance(row.get("elapsed_seconds"), bool)
                    and math.isfinite(row["elapsed_seconds"])
                    and row["elapsed_seconds"] >= 0
                    and row.get("phase") in allowed_phases
                    and valid_cgroup_memory_evidence(row.get("cgroup"))
                    and valid_host_memory_evidence(row.get("host"))
                    and type(row.get("checks")) is dict
                    and type(row.get("pass")) is bool
                )
                checks["sample_schema"] &= valid_schema
                if not valid_schema:
                    continue
                cgroup = row["cgroup"]
                host = row["host"]
                parent_baseline = row.get("parent_events_baseline")
                try:
                    _, expected_parent = _parent_relative_for_child(
                        cgroup["path_relative"]
                    )
                except RuntimeError:
                    expected_parent = None
                try:
                    expected_identity = _candidate_cgroup_relative(
                        launch.get("id")
                    )
                except RuntimeError:
                    expected_identity = None
                parent_baseline_valid = (
                    valid_parent_cgroup_events(parent_baseline)
                    and parent_baseline["path_relative"] == expected_parent
                    if row["phase"] == "launch-baseline"
                    else parent_baseline is None
                )
                identity_ok = (
                    row["generation"] == generation
                    and row["container"] == launch.get("name")
                    and row["container_id"] == launch.get("id")
                    and row["init_pid"] == launch.get("init_pid")
                    and baseline_cgroup is not None
                    and expected_identity is not None
                    and cgroup["path_relative"] == expected_identity
                    and cgroup["path_relative"] == baseline_cgroup["path_relative"]
                    and cgroup["path_sha256"] == baseline_cgroup["path_sha256"]
                )
                checks["identity_stable"] &= identity_ok
                checks["host_memory_safe"] &= (
                    host["mem_available_bytes"] >= HOST_CONTINUOUS_AVAILABLE_MIN_BYTES
                    and host["swap_total_bytes"] == 0
                    and host["swap_free_bytes"] == 0
                )
                checks["cgroup_limits"] &= (
                    cgroup["max_bytes"] == self.requested_limits["memory_bytes"]
                    and cgroup["swap_current_bytes"] == 0
                    and cgroup["swap_max_bytes"] == 0
                )
                checks["peak_bounded"] &= cgroup["peak_bytes"] <= CGROUP_MEMORY_PEAK_LIMIT_BYTES
                if row["phase"] in {"warmup-before", "warmup-after"}:
                    checks["warmup_current_bounded"] &= (
                        cgroup["current_bytes"] <= CGROUP_WARMUP_CURRENT_LIMIT_BYTES
                    )
                expected_checks = {
                    "memory_max": cgroup["max_bytes"] == self.requested_limits["memory_bytes"],
                    "swap_current_zero": cgroup["swap_current_bytes"] == 0,
                    "swap_max_zero": cgroup["swap_max_bytes"] == 0,
                    "peak_within_limit": cgroup["peak_bytes"] <= CGROUP_MEMORY_PEAK_LIMIT_BYTES,
                    "host_available": host["mem_available_bytes"] >= HOST_CONTINUOUS_AVAILABLE_MIN_BYTES,
                    "host_swap_disabled": host["swap_total_bytes"] == 0 and host["swap_free_bytes"] == 0,
                    "events_critical_absolute_zero": all(
                        cgroup["events"][field] == 0
                        for field in CGROUP_ZERO_DELTA_EVENT_FIELDS
                    ),
                    "events_local_critical_absolute_zero": all(
                        cgroup["events_local"][field] == 0
                        for field in CGROUP_ZERO_DELTA_EVENT_FIELDS
                    ),
                    "parent_events_baseline_valid": parent_baseline_valid,
                }
                checks["events_critical_absolute_zero"] &= expected_checks[
                    "events_critical_absolute_zero"
                ]
                checks["events_local_critical_absolute_zero"] &= expected_checks[
                    "events_local_critical_absolute_zero"
                ]
                if previous is not None:
                    expected_checks["peak_monotonic"] = (
                        cgroup["peak_bytes"] >= previous["cgroup"]["peak_bytes"]
                    )
                    for section in ("events", "events_local"):
                        monotonic = all(
                            cgroup[section][field] >= previous["cgroup"][section][field]
                            for field in CGROUP_EVENT_FIELDS
                        )
                        expected_checks[section + "_monotonic"] = monotonic
                        checks["events_monotonic"] &= monotonic
                if index > 0 and baseline_cgroup is not None:
                    for section in ("events", "events_local"):
                        zero = all(
                            cgroup[section][field]
                            - baseline_cgroup[section][field] == 0
                            for field in CGROUP_ZERO_DELTA_EVENT_FIELDS
                        )
                        expected_checks[section + "_critical_delta_zero"] = zero
                        checks["critical_event_deltas_zero"] &= zero
                elif index > 0:
                    checks["critical_event_deltas_zero"] = False
                if row["phase"] in {"warmup-before", "warmup-after"}:
                    expected_checks["warmup_current_within_limit"] = (
                        cgroup["current_bytes"] <= CGROUP_WARMUP_CURRENT_LIMIT_BYTES
                    )
                expected_pass = all(expected_checks.values())
                checks["sample_schema"] &= (
                    row["checks"] == expected_checks
                    and row["pass"] is expected_pass
                    and expected_pass
                )
                previous = row
            required_counts = {
                "launch-baseline": 1, "warmup-before": 1,
                "process-warmup-cleanup": 1, "warmup-after": 1,
                "stop-pre": 1, "shutdown-signal": 1,
            }
            checks["required_phases"] &= all(
                phases.count(name) == count for name, count in required_counts.items()
            )
            checks["required_phases"] &= (
                generation not in roll_generations or phases.count("roll-pre") == 1
            )
            if self.qualification:
                checks["required_phases"] &= phases.count("process-watch") >= 1
            phase_elapsed = {
                name: [
                    row["elapsed_seconds"] for row in samples
                    if row.get("phase") == name
                ]
                for name in required_counts
            }
            if all(len(phase_elapsed[name]) == 1 for name in required_counts):
                ordered_elapsed = [
                    phase_elapsed[name][0] for name in (
                        "launch-baseline", "warmup-before",
                        "process-warmup-cleanup", "warmup-after", "stop-pre",
                        "shutdown-signal",
                    )
                ]
                checks["required_phases"] &= (
                    all(
                        type(item) in (int, float)
                        and not isinstance(item, bool)
                        and math.isfinite(item)
                        for item in ordered_elapsed
                    )
                    and all(
                        before <= after
                        for before, after in zip(
                            ordered_elapsed, ordered_elapsed[1:],
                        )
                    )
                )
            container = containers.get(generation)
            shutdown_samples = [
                row for row in samples if row.get("phase") == "shutdown-signal"
            ]
            shutdown_started = (
                container.get("shutdown_started_elapsed_seconds")
                if type(container) is dict else None
            )
            checks["shutdown_signal_after_term"] = (
                len(shutdown_samples) == 1
                and type(shutdown_started) in (int, float)
                and not isinstance(shutdown_started, bool)
                and math.isfinite(shutdown_started)
                and type(shutdown_samples[0].get("elapsed_seconds"))
                in (int, float)
                and not isinstance(
                    shutdown_samples[0].get("elapsed_seconds"), bool,
                )
                and math.isfinite(shutdown_samples[0]["elapsed_seconds"])
                and shutdown_samples[0].get("elapsed_seconds") >= shutdown_started
                and container.get("shutdown_memory_sample_id")
                == shutdown_samples[0].get("sample_id")
            )
            closure = (
                container.get("memory_lifecycle_closure")
                if type(container) is dict else None
            )
            closure_checks = memory_lifecycle_closure_checks(
                closure, baseline, container,
            )
            checks["parent_lifecycle_closed"] = (
                type(closure) is dict
                and closure.get("checks") == closure_checks
                and closure.get("pass") is all(closure_checks.values())
                and all(closure_checks.values())
            )
            checks["process_samples_linked"] &= all(
                sample_id in {row.get("sample_id") for row in samples}
                for sample_id in process_memory_ids
                if isinstance(sample_id, str) and sample_id.startswith(f"{generation}-")
            )
            cgroups = [row.get("cgroup") for row in samples if valid_cgroup_memory_evidence(row.get("cgroup"))]
            event_deltas = {}
            event_local_deltas = {}
            if cgroups:
                for field in sorted(CGROUP_EVENT_FIELDS):
                    event_deltas[field] = cgroups[-1]["events"][field] - cgroups[0]["events"][field]
                    event_local_deltas[field] = (
                        cgroups[-1]["events_local"][field]
                        - cgroups[0]["events_local"][field]
                    )
            results.append({
                "generation": generation,
                "samples": len(samples),
                "phases": phases,
                "identity": ({
                    "container": launch.get("name"), "container_id": launch.get("id"),
                    "init_pid": launch.get("init_pid"),
                    "cgroup_path_relative": cgroups[0]["path_relative"],
                    "cgroup_path_sha256": cgroups[0]["path_sha256"],
                } if cgroups else None),
                "peak_bytes": max((row["peak_bytes"] for row in cgroups), default=None),
                "max_current_bytes": max((row["current_bytes"] for row in cgroups), default=None),
                "baseline_events": dict(cgroups[0]["events"]) if cgroups else None,
                "final_events": dict(cgroups[-1]["events"]) if cgroups else None,
                "baseline_events_local": (
                    dict(cgroups[0]["events_local"]) if cgroups else None
                ),
                "final_events_local": (
                    dict(cgroups[-1]["events_local"]) if cgroups else None
                ),
                "event_deltas": event_deltas,
                "event_local_deltas": event_local_deltas,
                "checks": checks,
                "pass": bool(samples) and all(checks.values()),
            })
        for generation in sorted(set(groups) - set(launches)):
            results.append({
                "generation": generation,
                "samples": len(groups[generation]),
                "phases": [row.get("phase") for row in groups[generation]],
                "identity": None,
                "peak_bytes": None,
                "max_current_bytes": None,
                "baseline_events": None,
                "final_events": None,
                "baseline_events_local": None,
                "final_events_local": None,
                "event_deltas": {},
                "event_local_deltas": {},
                "checks": {
                    "samples_present": True, "sample_schema": False,
                    "identity_stable": False, "host_memory_safe": False,
                    "cgroup_limits": False, "peak_bounded": False,
                    "warmup_current_bounded": False, "events_monotonic": False,
                    "events_critical_absolute_zero": False,
                    "events_local_critical_absolute_zero": False,
                    "critical_event_deltas_zero": False,
                    "required_phases": False,
                    "shutdown_signal_after_term": False,
                    "parent_lifecycle_closed": False,
                    "process_samples_linked": False,
                },
                "pass": False,
            })
        if invalid_unassigned:
            results.append({
                "generation": None,
                "samples": len(invalid_unassigned),
                "phases": [],
                "identity": None,
                "peak_bytes": None,
                "max_current_bytes": None,
                "baseline_events": None,
                "final_events": None,
                "baseline_events_local": None,
                "final_events_local": None,
                "event_deltas": {},
                "event_local_deltas": {},
                "checks": {
                    "samples_present": True, "sample_schema": False,
                    "identity_stable": False, "host_memory_safe": False,
                    "cgroup_limits": False, "peak_bounded": False,
                    "warmup_current_bounded": False, "events_monotonic": False,
                    "events_critical_absolute_zero": False,
                    "events_local_critical_absolute_zero": False,
                    "critical_event_deltas_zero": False,
                    "required_phases": False,
                    "shutdown_signal_after_term": False,
                    "parent_lifecycle_closed": False,
                    "process_samples_linked": False,
                },
                "pass": False,
            })
        results.sort(key=lambda row: (
            row["generation"] is None,
            row["generation"] if row["generation"] is not None else 0,
        ))
        return results

    def analyze_host_admission(self):
        results = []
        rows = self.state.get("host_admission_samples", [])
        fields = {
            "generation", "container", "phase", "mem_total_bytes",
            "mem_available_bytes", "swap_total_bytes", "swap_free_bytes",
            "observed_at", "minimum_available_bytes", "checks", "pass",
        }
        launches = [
            row for row in self.state.get("launches", [])
            if type(row) is dict and row.get("status") == "passed"
        ]
        for launch in launches:
            matched = [
                row for row in rows
                if type(row) is dict
                and row.get("generation") == launch.get("generation")
            ]
            valid = len(matched) == 1
            row = matched[0] if valid else {}
            host = {name: row.get(name) for name in (
                "mem_total_bytes", "mem_available_bytes", "swap_total_bytes",
                "swap_free_bytes", "observed_at",
            )}
            expected_checks = {
                "available_at_least_minimum": (
                    type(row.get("mem_available_bytes")) is int
                    and row["mem_available_bytes"] >= HOST_LAUNCH_AVAILABLE_MIN_BYTES
                ),
                "host_swap_disabled": (
                    row.get("swap_total_bytes") == 0 and row.get("swap_free_bytes") == 0
                ),
            }
            valid &= (
                set(row) == fields
                and type(row.get("generation")) is int
                and row["generation"] >= 1
                and type(row.get("container")) is str
                and bool(row["container"])
                and type(launch.get("generation")) is int
                and launch["generation"] >= 1
                and type(launch.get("name")) is str
                and bool(launch["name"])
                and row.get("container") == launch.get("name")
                and row.get("phase") == "launch-admission"
                and row.get("minimum_available_bytes") == HOST_LAUNCH_AVAILABLE_MIN_BYTES
                and valid_host_memory_evidence(host)
                and row.get("checks") == expected_checks
                and row.get("pass") is all(expected_checks.values())
                and all(expected_checks.values())
            )
            results.append({
                "generation": launch.get("generation"),
                "sample_count": len(matched),
                "checks": expected_checks,
                "pass": bool(valid),
            })
        launch_generations = {row.get("generation") for row in launches}
        for row in rows:
            if type(row) is not dict or row.get("generation") not in launch_generations:
                results.append({
                    "generation": row.get("generation") if type(row) is dict else None,
                    "sample_count": 1,
                    "checks": {
                        "available_at_least_minimum": False,
                        "host_swap_disabled": False,
                    },
                    "pass": False,
                })
        return results

    def preflight_passes_from_raw(self):
        value = self.state.get("preflight")
        if type(value) is not dict or set(value) != {
            "status", "observed_at", "static_budget", "host",
            "unlimited_container_inventory", "checks", "pass", "finished_at",
        }:
            return False
        try:
            expected_budget = static_memory_budget_evidence(
                self.requested_limits["memory_bytes"],
                self.requested_limits["memory_swap_bytes"],
            )
        except (KeyError, ValueError):
            return False
        host = value.get("host")
        if type(host) is not dict or set(host) != {
            "mem_total_bytes", "mem_available_bytes", "swap_total_bytes",
            "swap_free_bytes", "observed_at", "minimum_available_bytes",
            "checks", "pass",
        }:
            return False
        raw_host = {name: host[name] for name in (
            "mem_total_bytes", "mem_available_bytes", "swap_total_bytes",
            "swap_free_bytes", "observed_at",
        )}
        host_checks = self._host_checks(raw_host, HOST_LAUNCH_AVAILABLE_MIN_BYTES)
        host_valid = (
            valid_host_memory_evidence(raw_host)
            and host["minimum_available_bytes"] == HOST_LAUNCH_AVAILABLE_MIN_BYTES
            and host["checks"] == host_checks
            and host["pass"] is all(host_checks.values())
        )
        inventory = value.get("unlimited_container_inventory")
        inventory_valid = (
            type(inventory) is dict
            and set(inventory) == {
                "running_container_count", "unlimited_count", "unlimited",
                "informational_only", "observed_at",
            }
            and type(inventory.get("running_container_count")) is int
            and inventory["running_container_count"] >= 0
            and type(inventory.get("unlimited_count")) is int
            and inventory["unlimited_count"] >= 0
            and isinstance(inventory.get("unlimited"), list)
            and inventory["unlimited_count"] == len(inventory["unlimited"])
            and inventory["unlimited_count"] <= inventory["running_container_count"]
            and inventory.get("informational_only") is True
            and valid_utc_timestamp(inventory.get("observed_at"))
            and all(
                type(row) is dict
                and set(row) == {"id", "name", "memory_bytes", "memory_swap_bytes"}
                and re.fullmatch(r"[0-9a-f]{64}", row.get("id") or "") is not None
                and isinstance(row.get("name"), str) and bool(row["name"])
                and type(row.get("memory_bytes")) is int
                and row["memory_bytes"] == 0
                and type(row.get("memory_swap_bytes")) is int
                for row in inventory.get("unlimited", [])
            )
        )
        expected_checks = {
            "static_budget": expected_budget["pass"] is True,
            "host": host_valid and host["pass"] is True,
            "inventory_recorded": inventory_valid,
        }
        return (
            value.get("status") == "passed"
            and value.get("static_budget") == expected_budget
            and host_valid and inventory_valid
            and value.get("checks") == expected_checks
            and value.get("pass") is all(expected_checks.values())
            and all(expected_checks.values())
            and valid_utc_timestamp(value.get("observed_at"))
            and valid_utc_timestamp(value.get("finished_at"))
        )

    def analyze_warmups(self):
        memory_by_id = {
            row.get("sample_id"): row for row in self.state.get("memory_samples", [])
            if type(row) is dict
        }
        process_by_memory_id = {}
        for row in self.state.get("process_samples", []):
            if type(row) is not dict or type(row.get("memory")) is not dict:
                continue
            process_by_memory_id.setdefault(
                row["memory"].get("sample_id"), [],
            ).append(row)
        result = []
        expected_fields = {
            "contract", "rounds", "status", "pass", "compiler_processes",
            "state_volume_usage", "checks", "finished_at", "memory_sample_ids",
            "cleanup",
        }
        for container in sorted(
            self.state.get("containers", []), key=lambda row: row.get("generation", -1),
        ):
            value = container.get("warmup")
            checks = warmup_evidence_checks(value)
            refs = value.get("memory_sample_ids") if type(value) is dict else None
            memory_refs = (
                type(refs) is dict and set(refs) == {"before", "after"}
                and all(isinstance(item, str) and item in memory_by_id for item in refs.values())
                and memory_by_id[refs["before"]].get("phase") == "warmup-before"
                and memory_by_id[refs["after"]].get("phase") == "warmup-after"
                and all(
                    memory_by_id[item].get("generation") == container.get("generation")
                    for item in refs.values()
                )
            )
            cleanup = value.get("cleanup") if type(value) is dict else None
            cleanup_process_rows = (
                process_by_memory_id.get(cleanup.get("process_memory_sample_id"), [])
                if type(cleanup) is dict else []
            )
            generation_cleanup_rows = [
                row for row in self.state.get("process_samples", [])
                if type(row) is dict
                and row.get("generation") == container.get("generation")
                and row.get("kind") == "warmup-cleanup"
            ]
            cleanup_process_bound = (
                len(cleanup_process_rows) == 1
                and generation_cleanup_rows == cleanup_process_rows
                and cleanup_process_rows[0].get("kind") == "warmup-cleanup"
                and cleanup_process_rows[0].get("generation")
                == container.get("generation")
                and cleanup_process_rows[0].get("container")
                == container.get("name")
                and cleanup_process_rows[0].get("timestamp")
                == cleanup.get("processes_observed_at")
                and cleanup_process_rows[0].get("processes")
                == cleanup.get("processes_after")
                and cleanup_process_rows[0].get("memory")
                == memory_by_id.get(cleanup.get("process_memory_sample_id"))
                and cleanup_process_rows[0].get("memory", {}).get("phase")
                == "process-warmup-cleanup"
            )
            pre_ready_quiescent = False
            if memory_refs and cleanup_process_bound:
                before = memory_by_id[refs["before"]]
                after = memory_by_id[refs["after"]]
                process = cleanup_process_rows[0]
                times = [
                    container.get("started_at"), before.get("timestamp"),
                    cleanup.get("started_at"),
                    process.get("observation_started_at"),
                    process.get("observation_finished_at"),
                    cleanup.get("finished_at"),
                    value.get("compiler_processes", {}).get("observed_at"),
                    value.get("state_volume_usage", {}).get("observed_at"),
                    value.get("finished_at"), after.get("timestamp"),
                    container.get("ready_at"),
                ]
                parsed = [_utc_timestamp_value(item) for item in times]
                observation_origin = _utc_timestamp_value(
                    self.state.get("observation_started_at"),
                )
                elapsed_values = (
                    before.get("elapsed_seconds"),
                    process.get("elapsed_seconds"),
                    after.get("elapsed_seconds"),
                )
                cleanup_process_bound = (
                    all(item is not None for item in parsed)
                    and all(left <= right for left, right in zip(parsed, parsed[1:]))
                    and process.get("observation_finished_at")
                    == process.get("timestamp")
                    and observation_origin is not None
                    and (parsed[9] - parsed[1]).total_seconds()
                    <= ROLLOUT_READY_LIMIT_SECONDS
                    and all(
                        type(item) in (int, float)
                        and not isinstance(item, bool)
                        and math.isfinite(item)
                        for item in elapsed_values
                    )
                    and elapsed_values[0]
                    <= cleanup["started_elapsed_seconds"]
                    <= process["observation_started_elapsed_seconds"]
                    <= process["observation_finished_elapsed_seconds"]
                    == elapsed_values[1]
                    <= cleanup["finished_elapsed_seconds"]
                    <= elapsed_values[2]
                    and process.get("observation_started_elapsed_seconds")
                    <= process.get("observation_finished_elapsed_seconds")
                    == process.get("elapsed_seconds")
                    and abs(
                        (parsed[3] - observation_origin).total_seconds()
                        - process["observation_started_elapsed_seconds"]
                    ) <= 2
                    and abs(
                        (parsed[4] - observation_origin).total_seconds()
                        - process["observation_finished_elapsed_seconds"]
                    ) <= 2
                    and abs(
                        (parsed[2] - observation_origin).total_seconds()
                        - cleanup["started_elapsed_seconds"]
                    ) <= 2
                    and abs(
                        (parsed[5] - observation_origin).total_seconds()
                        - cleanup["finished_elapsed_seconds"]
                    ) <= 2
                )
                ready_at = parsed[-1]
                cleanup_sample_started = parsed[3]
                quiescence_rows = []
                for row in self.state.get("process_samples", []):
                    if (
                        type(row) is not dict
                        or row.get("generation") != container.get("generation")
                        or not valid_utc_timestamp(row.get("observation_started_at"))
                    ):
                        continue
                    row_started = _utc_timestamp_value(
                        row["observation_started_at"],
                    )
                    if cleanup_sample_started <= row_started < ready_at:
                        quiescence_rows.append(row)
                pre_ready_quiescent = (
                    cleanup_process_bound
                    and cleanup_process_rows[0] in quiescence_rows
                    and all(
                        valid_utc_timestamp(row.get("observation_finished_at"))
                        and _utc_timestamp_value(row["observation_finished_at"])
                        <= ready_at
                        and type(row.get("processes")) is dict
                        and row["processes"].get("worker_uid_65532") == 0
                        and row["processes"].get("zombies") == 0
                        and row["processes"].get("zombie_processes") == []
                        and row["processes"].get(
                            "reaped_during_sample_pids"
                        ) == []
                        for row in quiescence_rows
                    )
                )
            checks["memory_samples_bound"] = memory_refs
            checks["cleanup_process_sample_bound"] = cleanup_process_bound
            checks["cleanup_pre_ready_quiescent"] = pre_ready_quiescent
            stored_valid = (
                type(value) is dict
                and set(value) == expected_fields
                and value.get("status") == "passed"
                and value.get("pass") is True
                and value.get("checks") == {
                    name: status for name, status in checks.items()
                    if name not in {
                        "memory_samples_bound", "cleanup_process_sample_bound",
                        "cleanup_pre_ready_quiescent",
                    }
                }
                and valid_utc_timestamp(value.get("finished_at"))
            )
            checks["stored_contract_consistent"] = stored_valid
            result.append({
                "generation": container.get("generation"),
                "checks": checks,
                "pass": all(checks.values()),
            })
        return result

    def process_runtime_high_water_passes(self):
        """Bound every process observation made while a generation is ready."""
        containers = {
            row.get("generation"): row
            for row in self.state.get("containers", [])
            if type(row) is dict and type(row.get("generation")) is int
        }
        if not containers:
            return False
        covered = set()
        for row in self.state.get("process_samples", []):
            if type(row) is not dict or "error" in row:
                continue
            generation = row.get("generation")
            container = containers.get(generation)
            if container is None:
                continue
            observed = _utc_timestamp_value(row.get("observation_finished_at"))
            ready = _utc_timestamp_value(container.get("ready_at"))
            shutdown = _utc_timestamp_value(container.get("shutdown_started_at"))
            if (
                observed is None or ready is None or shutdown is None
                or not ready <= observed <= shutdown
            ):
                continue
            covered.add(generation)
            processes = row.get("processes")
            if type(processes) is not dict or any(
                type(processes.get(field)) is not int
                or processes[field] < 0
                or processes[field] > limit
                for field, limit in PROCESS_RESOURCE_HIGH_WATER_LIMITS.items()
            ):
                return False
        return covered == set(containers)

    def analyze_zombies(self):
        groups = {}
        for sample in self.state["process_samples"]:
            if "error" not in sample and "processes" in sample:
                groups.setdefault(sample["generation"], []).append(sample)
        return [
            {"generation": generation, **zombie_evidence(samples, self.args.process_sample_interval)}
            for generation, samples in sorted(groups.items())
        ]

    def analyze_worker_retries(self):
        result = []
        for container in sorted(self.state["containers"], key=lambda row: row["generation"]):
            generation = container["generation"]
            samples = [
                row["worker_retries"] for row in self.state["resource_samples"]
                if row.get("generation") == generation and isinstance(row.get("worker_retries"), dict)
            ]
            final = container.get("worker_retries")
            monotonic = bool(samples) and all(
                all(after[key] >= before[key] for key in ("attempted", "recovered", "failed"))
                for before, after in zip(samples, samples[1:])
            )
            final_covers_samples = isinstance(final, dict) and (
                not samples or all(final[key] >= samples[-1][key] for key in ("attempted", "recovered", "failed"))
            )
            recovered = (
                isinstance(final, dict)
                and final.get("failed") == 0
                and final.get("attempted") == final.get("recovered")
            )
            observed = isinstance(final, dict) and final.get("attempted", 0) > 0
            result.append({
                "generation": generation, "samples": len(samples), "final": final,
                "monotonic": monotonic, "final_covers_samples": final_covers_samples,
                "all_recovered": recovered, "observed": observed,
                "pass": monotonic and final_covers_samples and recovered
                and (observed or not self.qualification),
            })
        return result

    def analyze_request_replay(self):
        result = []
        for container in sorted(self.state["containers"], key=lambda row: row["generation"]):
            generation = container["generation"]
            samples = [
                row["request_replay"] for row in self.state["resource_samples"]
                if row.get("generation") == generation and isinstance(row.get("request_replay"), dict)
            ]
            final = container.get("request_replay")
            monotonic = bool(samples) and all(
                all(after[key] >= before[key] for key in REPLAY_MONOTONIC_KEYS)
                for before, after in zip(samples, samples[1:])
            )
            final_covers_samples = isinstance(final, dict) and (
                not samples or all(final[key] >= samples[-1][key] for key in REPLAY_MONOTONIC_KEYS)
            )
            clean = (
                isinstance(final, dict)
                and final.get("reservedBytes") == 0
                and final.get("activeReplayBodies") == 0
            )
            bounded = isinstance(final, dict) and all(
                row.get("reservedBytes", -1) <= row.get("aggregateLimitBytes", -1)
                and row.get("peakReservedBytes", -1) <= row.get("aggregateLimitBytes", -1)
                and row.get("activeReplayBodies", -1) <= 8
                for row in samples + [final]
            )
            no_rejections = (
                isinstance(final, dict)
                and final.get("prefixLimitRejects") == 0
                and final.get("aggregateLimitRejects") == 0
            )
            observed = (
                isinstance(final, dict)
                and final.get("recordedBytesTotal", 0) > 0
                and final.get("peakReservedBytes", 0) > 0
            )
            result.append({
                "generation": generation, "samples": len(samples), "final": final,
                "monotonic": monotonic, "final_covers_samples": final_covers_samples,
                "clean": clean, "bounded": bounded, "no_rejections": no_rejections,
                "observed": observed,
                "pass": monotonic and final_covers_samples and clean and bounded
                and no_rejections and (observed or not self.qualification),
            })
        return result

    def analyze_scenario_continuity(self):
        result = []
        activity_by_generation = {
            row.get("generation"): row
            for row in self.state.get("scenario_activity", {}).values()
            if isinstance(row, dict)
        }
        for container in sorted(self.state["containers"], key=lambda row: row["generation"]):
            generation = container["generation"]
            activity = activity_by_generation.get(generation)
            if not isinstance(activity, dict):
                result.append({
                    "generation": generation,
                    "container": container.get("name"),
                    "active_started_at": None,
                    "active_finished_at": None,
                    "active_seconds": None,
                    "all_scenarios_present": False,
                    "container_boundaries_match": False,
                    "scenarios": {},
                    "pass": False,
                })
                continue
            active_start = activity.get("active_started_elapsed_seconds")
            active_finish = activity.get("active_finished_elapsed_seconds")
            valid_boundaries = (
                isinstance(active_start, (int, float)) and not isinstance(active_start, bool)
                and isinstance(active_finish, (int, float)) and not isinstance(active_finish, bool)
                and math.isfinite(active_start) and math.isfinite(active_finish)
                and 0 <= active_start <= active_finish
            )
            active_seconds = active_finish - active_start if valid_boundaries else None
            minimum_active_seconds = (
                max(
                    0.0,
                    getattr(self.args, "roll_interval", 0.0)
                    - ROLLOUT_READY_LIMIT_SECONDS
                    - ROLLOUT_NODE_TOLERANCE_SECONDS,
                )
                if getattr(self, "qualification", False) else 0.0
            )
            active_duration_sufficient = (
                valid_boundaries and active_seconds >= minimum_active_seconds
            )
            container_boundaries_match = (
                container.get("name") == activity.get("container")
                and container.get("traffic_started_at") == activity.get("active_started_at")
                and container.get("traffic_finished_at") == activity.get("active_finished_at")
                and container.get("traffic_started_elapsed_seconds") == active_start
                and container.get("traffic_finished_elapsed_seconds") == active_finish
            )
            scenarios = {}
            raw_scenarios = activity.get("scenarios")
            all_present = type(raw_scenarios) is dict and set(raw_scenarios) == SCENARIO_NAMES
            for name in SCENARIO_INTERVALS:
                row = raw_scenarios.get(name) if type(raw_scenarios) is dict else None
                limit = self.scenario_continuity_limit(name)
                operation_limit = (
                    self.args.websocket_idle + 30.0
                    if name == "websocket" else SCENARIO_OPERATION_LIMITS[name]
                )
                journal = row.get("admission_elapsed_seconds") if type(row) is dict else None
                attempt_journal = row.get("attempt_journal") if type(row) is dict else None
                attempt_summary = attempt_journal_evidence(
                    attempt_journal, operation_limit,
                )
                attempt_journal_valid = attempt_summary is not None
                valid_counts = (
                    attempt_journal_valid
                    and type(row.get("attempts")) is int and row["attempts"] >= 1
                    and type(row.get("successes")) is int and row["successes"] >= 0
                    and type(row.get("failures")) is int and row["failures"] >= 0
                    and row["attempts"] == attempt_summary["attempts"]
                    and row["successes"] == attempt_summary["successes"]
                    and row["failures"] == attempt_summary["failures"]
                )
                journal_valid = (
                    isinstance(journal, list)
                    and bool(journal)
                    and valid_counts
                    and journal == attempt_summary["admission_elapsed_seconds"]
                    and all(
                        isinstance(value, (int, float)) and not isinstance(value, bool)
                        and math.isfinite(value) and value >= 0
                        for value in journal
                    )
                    and all(after >= before for before, after in zip(journal, journal[1:]))
                )
                first = attempt_summary["first_admitted_elapsed_seconds"] if attempt_journal_valid else None
                last = attempt_summary["last_admitted_elapsed_seconds"] if attempt_journal_valid else None
                maximum_gap = attempt_summary["max_admission_gap_seconds"] if attempt_journal_valid else None
                finished = attempt_summary["last_finished_elapsed_seconds"] if attempt_journal_valid else None
                max_operation = attempt_summary["max_operation_seconds"] if attempt_journal_valid else None
                last_operation = attempt_summary["last_operation_seconds"] if attempt_journal_valid else None
                summary_matches_journal = (
                    journal_valid
                    and row.get("first_admitted_elapsed_seconds") == first
                    and row.get("last_admitted_elapsed_seconds") == last
                    and row.get("max_admission_gap_seconds") == maximum_gap
                )
                summary_matches_attempt_journal = (
                    valid_counts and summary_matches_journal
                    and row.get("last_finished_elapsed_seconds") == finished
                )
                valid_times = (
                    valid_boundaries
                    and summary_matches_attempt_journal
                    and all(
                        isinstance(value, (int, float)) and not isinstance(value, bool)
                        and math.isfinite(value)
                        for value in (first, last, finished, maximum_gap)
                    )
                    and active_start <= first <= last <= active_finish
                    and finished >= last
                    and maximum_gap >= 0
                )
                shutdown_elapsed = container.get("shutdown_started_elapsed_seconds")
                finished_before_shutdown = (
                    valid_times
                    and isinstance(shutdown_elapsed, (int, float))
                    and not isinstance(shutdown_elapsed, bool)
                    and math.isfinite(shutdown_elapsed)
                    and finished <= shutdown_elapsed
                )
                first_delay = first - active_start if valid_times else None
                final_silence = active_finish - last if valid_times else None
                boundary_covered = (
                    valid_times and first_delay <= limit and final_silence <= limit
                )
                gaps_bounded = valid_times and maximum_gap <= limit
                minimum_attempts = (
                    max(1, math.floor(active_seconds / limit * .80))
                    if valid_boundaries else None
                )
                volume_sufficient = (
                    valid_counts and attempt_summary["attempts"] >= minimum_attempts
                    if minimum_attempts is not None else False
                )
                scenarios[name] = {
                    "attempts": attempt_summary["attempts"] if attempt_journal_valid else None,
                    "successes": attempt_summary["successes"] if attempt_journal_valid else None,
                    "failures": attempt_summary["failures"] if attempt_journal_valid else None,
                    "first_admitted_at": row.get("first_admitted_at") if type(row) is dict else None,
                    "last_admitted_at": row.get("last_admitted_at") if type(row) is dict else None,
                    "last_finished_at": row.get("last_finished_at") if type(row) is dict else None,
                    "admission_journal_count": len(journal) if isinstance(journal, list) else None,
                    "admission_journal_valid": journal_valid,
                    "summary_matches_journal": summary_matches_journal,
                    "attempt_journal_count": (
                        len(attempt_journal) if isinstance(attempt_journal, list) else None
                    ),
                    "attempt_journal_valid": attempt_journal_valid,
                    "summary_matches_attempt_journal": summary_matches_attempt_journal,
                    "first_admitted_elapsed_seconds": first,
                    "last_admitted_elapsed_seconds": last,
                    "first_delay_seconds": first_delay,
                    "final_silence_seconds": final_silence,
                    "max_admission_gap_seconds": maximum_gap,
                    "last_finished_elapsed_seconds": finished,
                    "last_operation_seconds": last_operation,
                    "max_operation_seconds": max_operation,
                    "operation_limit_seconds": operation_limit,
                    "latency_ms": (
                        attempt_summary["latency_ms"] if attempt_journal_valid else None
                    ),
                    "continuity_limit_seconds": limit,
                    "minimum_attempts": minimum_attempts,
                    "volume_sufficient": volume_sufficient,
                    "finished_before_shutdown": finished_before_shutdown,
                    "counts_valid": valid_counts,
                    "timestamps_valid": valid_times,
                    "boundaries_covered": boundary_covered,
                    "gaps_bounded": gaps_bounded,
                    "pass": (
                        valid_counts and summary_matches_attempt_journal
                        and boundary_covered and gaps_bounded
                        and volume_sufficient and finished_before_shutdown
                    ),
                }
            result.append({
                "generation": generation,
                "container": container.get("name"),
                "active_started_at": activity.get("active_started_at"),
                "active_finished_at": activity.get("active_finished_at"),
                "active_started_elapsed_seconds": active_start,
                "active_finished_elapsed_seconds": active_finish,
                "active_seconds": active_seconds,
                "minimum_active_seconds": minimum_active_seconds,
                "active_duration_sufficient": active_duration_sufficient,
                "all_scenarios_present": all_present,
                "container_boundaries_match": container_boundaries_match,
                "scenarios": scenarios,
                "pass": all_present and container_boundaries_match
                and active_duration_sufficient
                and all(row["pass"] for row in scenarios.values()),
            })
        return result

    def scenario_totals_consistent(self):
        for name in SCENARIO_NAMES:
            global_row = self.state["scenarios"].get(name)
            if type(global_row) is not dict:
                return False
            generation_rows = [
                activity.get("scenarios", {}).get(name)
                for activity in sorted(
                    self.state.get("scenario_activity", {}).values(),
                    key=lambda row: row.get("generation", -1) if type(row) is dict else -1,
                )
            ]
            if any(type(row) is not dict for row in generation_rows):
                return False
            summaries = [
                attempt_journal_evidence(row.get("attempt_journal"))
                for row in generation_rows
            ]
            if any(summary is None for summary in summaries):
                return False
            for row, summary in zip(generation_rows, summaries):
                if (
                    row.get("attempts") != summary["attempts"]
                    or row.get("successes") != summary["successes"]
                    or row.get("failures") != summary["failures"]
                    or row.get("admission_elapsed_seconds")
                    != summary["admission_elapsed_seconds"]
                    or row.get("first_admitted_elapsed_seconds")
                    != summary["first_admitted_elapsed_seconds"]
                    or row.get("last_admitted_elapsed_seconds")
                    != summary["last_admitted_elapsed_seconds"]
                    or row.get("last_finished_elapsed_seconds")
                    != summary["last_finished_elapsed_seconds"]
                    or row.get("max_admission_gap_seconds")
                    != summary["max_admission_gap_seconds"]
                ):
                    return False
            combined = attempt_journal_evidence([
                attempt
                for row in generation_rows
                for attempt in row["attempt_journal"]
            ])
            if combined is None:
                return False
            first_row, last_row = generation_rows[0], generation_rows[-1]
            expected = {
                "attempts": combined["attempts"],
                "successes": combined["successes"],
                "failures": combined["failures"],
                "first_admitted_at": first_row.get("first_admitted_at"),
                "first_admitted_elapsed_seconds": combined["first_admitted_elapsed_seconds"],
                "last_admitted_at": last_row.get("last_admitted_at"),
                "last_admitted_elapsed_seconds": combined["last_admitted_elapsed_seconds"],
                "last_finished_at": last_row.get("last_finished_at"),
                "last_finished_elapsed_seconds": combined["last_finished_elapsed_seconds"],
                "latency_ms": combined["latency_ms"],
            }
            if any(global_row.get(field) != value for field, value in expected.items()):
                return False
        return True

    def analyze_rollout_boundaries(self):
        activity = self.state.get("scenario_activity", {})
        result = []
        for rollout in self.state["rollouts"]:
            old = activity.get(str(rollout.get("from_generation")))
            new = activity.get(str(rollout.get("to_generation")))
            switch_at = rollout.get("traffic_switch_at")
            switch_elapsed = rollout.get("traffic_switch_elapsed_seconds")
            matched = (
                type(old) is dict and type(new) is dict
                and switch_at == old.get("active_finished_at") == new.get("active_started_at")
                and switch_elapsed == old.get("active_finished_elapsed_seconds")
                == new.get("active_started_elapsed_seconds")
            )
            result.append({
                "from_generation": rollout.get("from_generation"),
                "to_generation": rollout.get("to_generation"),
                "traffic_switch_at": switch_at,
                "traffic_switch_elapsed_seconds": switch_elapsed,
                "matched": matched,
                "pass": rollout.get("pass") is True and matched,
            })
        return result

    def finalize(self):
        """Run finalization once; concurrent and repeated callers share its result."""
        cached = False
        cached_result = None
        cached_error = None
        with self._finalize_condition:
            while self._finalize_state == "running":
                self._finalize_condition.wait()
            if self._finalize_state == "completed":
                cached = True
                cached_result = self._finalize_result
            elif self._finalize_state == "failed":
                cached = True
                cached_error = self._finalize_error
            else:
                if self._finalize_state != "pending":
                    raise RuntimeError(f"invalid finalization state: {self._finalize_state!r}")
                self._finalize_state = "running"
                with self.lock:
                    record = self.state["finalization"]
                    record["state"] = "running"
                    record["attempts"] += 1
                    record["started_at"] = utc()
        if cached:
            # Repeated callers may have appended a terminal error after the first
            # finalization checkpoint. Persist the current state before returning
            # or re-raising the cached outcome.
            self.checkpoint_terminal_error(cached_error)
            if cached_error is not None:
                raise cached_error
            return cached_result
        try:
            result = self._finalize_once()
            with self.lock:
                self.state["finalization"].update({
                    "state": "completed",
                    "finished_at": utc(),
                    "result": result,
                })
            self.checkpoint(refresh_elapsed=False)
        except BaseException as error:
            self.mark_terminal_error("finalization", error, finalization_failed=True)
            self.checkpoint_terminal_error(error)
            with self._finalize_condition:
                self._finalize_state = "failed"
                self._finalize_error = error
                self._finalize_condition.notify_all()
            raise
        with self._finalize_condition:
            self._finalize_state = "completed"
            self._finalize_result = result
            self._finalize_condition.notify_all()
        return result

    def _finalize_once(self):
        with self.lock:
            target = self.target
            self.target = None
            if target:
                target["retiring"] = True
        if target:
            try:
                self.mark_generation_retired(target)
                self.collect_and_stop(
                    target, "soak-complete" if not self.interrupted else "interrupted",
                )
            except Exception as error:
                self.add_error("candidate-finalization", error, target.get("generation"))
                try:
                    self.unregister_process_target(target)
                except Exception as unregister_error:
                    self.add_error(
                        "process-unregister-finalization", unregister_error,
                        target.get("generation"),
                    )
                with self.lock:
                    removed = any(
                        row.get("container") == target.get("name")
                        for row in self.state.get("container_removals", [])
                    )
                if not removed:
                    try:
                        self.remove_container(
                            target["name"], target["generation"], force=True,
                            retain=self.args.keep_containers,
                            reason="finalization-failure",
                        )
                    except Exception as removal_error:
                        self.add_error(
                            "container-remove-finalization", removal_error,
                            target.get("generation"),
                        )
                with self.lock:
                    volume_removed = any(
                        row.get("volume") == target.get("state_volume")
                        and row.get("status") == "passed"
                        for row in self.state.get("state_volume_removals", [])
                    )
                if not volume_removed and target.get("state_volume"):
                    try:
                        self.remove_state_volume(
                            target["state_volume"], target["generation"],
                            retain=self.args.keep_containers,
                            reason="finalization-failure",
                        )
                    except Exception as removal_error:
                        self.add_error(
                            "state-volume-remove-finalization", removal_error,
                            target.get("generation"),
                        )
        try:
            # A second bounded pass handles transient Docker failures and
            # side effects whose first removal timed out. Earlier failure
            # evidence remains in the report, so qualification stays closed.
            if not self.cleanup_owned_resource_ledger_with_retry():
                self.add_error(
                    "owned-resource-ledger-cleanup",
                    "owned resources remained unresolved after two cleanup sweeps",
                )
        except Exception as error:
            # The ledger cleaner isolates each owned resource. Keep this guard
            # so an unexpected ledger-shape failure cannot suppress residual
            # container/volume inventories and the final failed report.
            self.add_error("owned-resource-ledger-cleanup", error)
        try:
            self.cleanup_storage()
        except Exception as error:
            self.state["storage"]["status"] = "failed"
            self.state["storage"]["error"] = str(error)
            self.add_error("storage-cleanup", error)
        try:
            support_container_final = inspect_support_container(
                self.args.s3_container, self.args.network,
                self.args.s3_access_key, self.args.s3_secret_key,
            )
            self.state["environment"]["support_container_final"] = support_container_final
        except Exception as error:
            support_container_final = None
            self.state["environment"]["support_container_final"] = None
            self.add_error("support-container-final", error)
        try:
            residual_inventory = self.residual_container_inventory()
        except Exception as error:
            residual_inventory = {
                "label": f"go-edge.release-soak={getattr(self, 'run_id', '')}",
                "command_returncode": None,
                "containers": [],
                "count": None,
                "zero": False,
                "error": str(error),
                "observed_at": utc(),
            }
            self.add_error("residual-container-inventory", error)
        self.state["residual_container_inventory"] = residual_inventory
        try:
            residual_volume_inventory = self.residual_state_volume_inventory()
        except Exception as error:
            residual_volume_inventory = {
                "label": f"{RELEASE_SOAK_RUN_LABEL}={getattr(self, 'run_id', '')}",
                "command_returncode": None,
                "command_stderr": "",
                "volumes": [],
                "count": None,
                "zero": False,
                "error": str(error),
                "observed_at": utc(),
            }
            self.add_error("residual-state-volume-inventory", error)
        self.state["residual_state_volume_inventory"] = residual_volume_inventory
        self.state["finished_at"] = utc()
        self.state["elapsed_seconds"] = time.monotonic() - self.started
        self.state["resource_analysis"] = self.analyze_resources()
        self.state["state_volume_analysis"] = self.analyze_state_volume_usage()
        self.state["memory_analysis"] = self.analyze_memory_contract()
        self.state["host_admission_analysis"] = self.analyze_host_admission()
        self.state["warmup_analysis"] = self.analyze_warmups()
        self.state["zombie_analysis"] = self.analyze_zombies()
        self.state["worker_retry_analysis"] = self.analyze_worker_retries()
        self.state["request_replay_analysis"] = self.analyze_request_replay()
        self.state["scenario_continuity"] = self.analyze_scenario_continuity()
        self.state["rollout_boundary_analysis"] = self.analyze_rollout_boundaries()
        self.state["throughput"] = {
            name: {
                "attempts_per_second": row["attempts"] / max(self.state["elapsed_seconds"], .001),
                "successes_per_second": row["successes"] / max(self.state["elapsed_seconds"], .001),
                "average_latency_ms": row["latency_ms"]["sum"] / max(row["latency_ms"]["count"], 1),
            }
            for name, row in self.state["scenarios"].items()
        }
        self.state["source_unchanged"] = source_snapshot() == self.sources
        minimum = self.args.minimum_scenario_successes if self.qualification else 1
        checks = {
            "duration_complete": self.state["elapsed_seconds"] >= self.args.duration * .999,
            "source_unchanged": self.state["source_unchanged"],
            "all_scenarios_present": set(self.state["scenarios"]) == SCENARIO_NAMES,
            "scenario_failures_zero": all(row["failures"] == 0 for row in self.state["scenarios"].values()),
            "scenario_volume": all(row["successes"] >= minimum for row in self.state["scenarios"].values()),
            "scenario_generation_continuity": bool(self.state["scenario_continuity"])
            and all(row["pass"] for row in self.state["scenario_continuity"])
            and {row["generation"] for row in self.state["scenario_continuity"]}
            == {row["generation"] for row in self.state["containers"]},
            "scenario_totals_consistent": self.scenario_totals_consistent(),
            "rollouts_passed": all(row["pass"] for row in self.state["rollouts"]),
            "rollout_boundaries_attributable": len(self.state["rollout_boundary_analysis"])
            == len(self.state["rollouts"])
            and all(row["pass"] for row in self.state["rollout_boundary_analysis"]),
            "required_rollouts": (len(self.state["rollouts"]) >= 3) if self.qualification else True,
            **self.container_cleanup_checks(
                residual_inventory, residual_volume_inventory,
            ),
            "container_logs_clean": all(not row["unexpected_log_lines"] for row in self.state["containers"]),
            "containers_exited_cleanly": all(row["clean_exit"] for row in self.state["containers"]),
            "wait_until_drained": all(
                row["background_completed"] >= row["background_scheduled"] for row in self.state["containers"]
            ),
            "worker_retired_retries_recovered": bool(self.state["worker_retry_analysis"]) and all(
                row["pass"] for row in self.state["worker_retry_analysis"]
            ),
            "request_replay_resources_clean": bool(self.state["request_replay_analysis"]) and all(
                row["pass"] for row in self.state["request_replay_analysis"]
            ),
            "resource_samples_clean": bool(self.state["resource_samples"]) and all(
                "error" not in row for row in self.state["resource_samples"]
            ),
            "resource_growth_bounded": bool(self.state["resource_analysis"]) and all(
                row["pass"] for row in self.state["resource_analysis"]
            ),
            "state_volume_usage_bounded": bool(self.state["state_volume_analysis"])
            and all(row["pass"] for row in self.state["state_volume_analysis"]),
            "preflight_passed": self.preflight_passes_from_raw(),
            "cgroup_memory_clean": bool(self.state["memory_analysis"])
            and all(row["pass"] for row in self.state["memory_analysis"]),
            "cgroup_generation_coverage": {
                row["generation"] for row in self.state["memory_analysis"]
            } == {
                row["generation"] for row in self.state["containers"]
            },
            "host_memory_clean": bool(self.state["host_admission_analysis"])
            and all(row["pass"] for row in self.state["host_admission_analysis"]),
            "warmups_passed": bool(self.state["warmup_analysis"])
            and all(row["pass"] for row in self.state["warmup_analysis"]),
            "process_samples_clean": bool(self.state["process_samples"]) and all(
                "error" not in row for row in self.state["process_samples"]
            ) and self.process_runtime_high_water_passes(),
            "process_watch_coverage": bool(self.state["zombie_analysis"]) and all(
                row["coverage_pass"] for row in self.state["zombie_analysis"]
            ),
            "process_identity_continuity": bool(self.state["zombie_analysis"]) and all(
                row["identity_continuity_pass"] for row in self.state["zombie_analysis"]
            ),
            "persistent_zombies_zero": bool(self.state["zombie_analysis"]) and all(
                row["persistent_zombies_zero"] for row in self.state["zombie_analysis"]
            ),
            "zombie_backlog_cleared": bool(self.state["zombie_analysis"]) and all(
                row["zombie_backlog_cleared"] for row in self.state["zombie_analysis"]
            ) and all(row["zombie_backlog_cleared"] for row in self.state["containers"]),
            "resource_generation_coverage": {
                row["generation"] for row in self.state["resource_analysis"]
            } == {
                row["generation"] for row in self.state["containers"]
            },
            "process_generation_coverage": {
                row["generation"] for row in self.state["zombie_analysis"]
            } == {
                row["generation"] for row in self.state["containers"]
            },
            "storage_cleanup": self.state["storage"].get("status") == "passed",
            "candidate_final_contracts_valid": bool(self.state["containers"]) and all(
                type(row.get("final_contract")) is dict
                and row["final_contract"].get("status") == "passed"
                and row["final_contract"].get("launch_contract_consistent") is True
                and isinstance(
                    row["final_contract"].get("observed_elapsed_seconds"), (int, float),
                )
                and not isinstance(
                    row["final_contract"].get("observed_elapsed_seconds"), bool,
                )
                and isinstance(row.get("shutdown_started_elapsed_seconds"), (int, float))
                and not isinstance(row.get("shutdown_started_elapsed_seconds"), bool)
                and math.isfinite(row["final_contract"]["observed_elapsed_seconds"])
                and math.isfinite(row["shutdown_started_elapsed_seconds"])
                and row["final_contract"]["observed_elapsed_seconds"]
                < row["shutdown_started_elapsed_seconds"]
                for row in self.state["containers"]
            ),
            "support_container_unchanged": (
                support_container_final == self.support_container
            ),
            "not_interrupted": not self.interrupted,
        }
        self.state["acceptance"] = checks
        valid = all(checks.values()) and not self.state["errors"]
        if valid and self.qualification:
            self.state["status"] = "passed"
        elif valid:
            self.state["status"] = "diagnostic_passed"
        elif self.interrupted:
            self.state["status"] = "interrupted"
        else:
            self.state["status"] = "failed"
        return valid

    def execute(self):
        process_thread = threading.Thread(target=self.sample_processes, name="soak-processes", daemon=True)
        process_started = False
        threads = []
        execution_error = None
        execution_traceback = None
        finalization_error = None
        finalization_traceback = None
        result = None
        try:
            process_thread.start()
            process_started = True
            docker("network", "inspect", self.args.network)
            self.run_memory_preflight()
            self.prepare_storage()
            initial = self.launch()
            with self.lock:
                self.target = initial
                self.mark_generation_active(initial)
            self.sample_wakeup.set()
            setup_finished = time.monotonic()
            self.state["setup_seconds"] = setup_finished - self.started
            self.workload_started_wall = time.time()
            self.state["workload_started_at"] = utc(self.workload_started_wall)
            self.started = setup_finished
            self.deadline = self.started + self.args.duration
            # The setup wakeup predates the sampling thread. Clear it so the
            # first periodic wait cannot create a back-to-back resource sample.
            self.sample_wakeup.clear()
            callbacks = {
                "http1": self.http1, "http2": self.http2,
                "websocket": self.websocket, "slow-upload": self.slow_upload,
                "backpressure": self.backpressure, "s3": self.s3,
                "wait-until": self.wait_until, "onnx": self.onnx,
                "worker-churn": self.churn,
            }
            workers = [
                (name, interval, callbacks[name])
                for name, interval in SCENARIO_INTERVALS.items()
            ]
            threads = [
                threading.Thread(target=self.scenario, args=row, name="soak-" + row[0], daemon=True)
                for row in workers
            ]
            threads.append(threading.Thread(target=self.sample_resources, name="soak-resources", daemon=True))
            threads.append(threading.Thread(target=self.roll, name="soak-roll", daemon=True))
            for thread in threads:
                thread.start()
            while not self.stop.is_set() and time.monotonic() < self.deadline:
                remaining = self.deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.stop.wait(min(30, remaining))
                self.checkpoint()
        except BaseException as error:
            execution_error = error
            execution_traceback = error.__traceback__
            try:
                self.add_error("execute", error)
            except Exception:
                pass
        finally:
            self.stop_admissions()
            self.sample_wakeup.set()
            for thread in threads:
                if thread.ident is not None:
                    try:
                        thread.join()
                    except BaseException as error:
                        if execution_error is None:
                            execution_error = error
                            execution_traceback = error.__traceback__
                        try:
                            self.add_error("thread-join", error)
                        except Exception:
                            pass
            try:
                result = self.finalize()
            except BaseException as error:
                finalization_error = error
                finalization_traceback = error.__traceback__
            finally:
                self.process_stop.set()
                if process_started:
                    try:
                        process_thread.join()
                    except BaseException as error:
                        if execution_error is None:
                            execution_error = error
                            execution_traceback = error.__traceback__
        if execution_error is not None:
            self.mark_terminal_error("execute", execution_error)
            self.checkpoint_terminal_error(execution_error)
            if finalization_error is not None:
                raise execution_error.with_traceback(execution_traceback) from finalization_error
            raise execution_error.with_traceback(execution_traceback)
        if finalization_error is not None:
            raise finalization_error.with_traceback(finalization_traceback)
        return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default="go-edge-runtime:local")
    parser.add_argument("--duration", type=parse_duration, default=parse_duration("24h"))
    parser.add_argument("--roll-interval", type=parse_duration, default=parse_duration("6h"))
    parser.add_argument("--sample-interval", type=parse_duration, default=parse_duration("30s"))
    parser.add_argument("--process-sample-interval", type=parse_duration, default=parse_duration("5s"))
    parser.add_argument("--diagnostics-interval", default="5s")
    parser.add_argument("--drain-delay", type=float, default=5.0)
    parser.add_argument("--drain-timeout", type=parse_duration, default=parse_duration("90s"))
    parser.add_argument("--websocket-idle", type=parse_duration, default=parse_duration("65s"))
    parser.add_argument("--rate-scale", type=float, default=1.0)
    parser.add_argument("--minimum-scenario-successes", type=int, default=100)
    parser.add_argument("--network", default="go-edge-parity_default")
    parser.add_argument("--s3-bucket")
    parser.add_argument("--s3-container", default="go-edge-parity-s3-1")
    parser.add_argument("--s3-access-key", default="edge-parity-test")
    parser.add_argument("--s3-secret-key", default="edge-parity-local-only-password")
    parser.add_argument("--cpus", default="2")
    parser.add_argument("--memory", default="4g")
    parser.add_argument("--memory-swap", default="4g")
    parser.add_argument("--pids-limit", type=int, default=256)
    parser.add_argument("--output", default="reports/release-soak.json")
    parser.add_argument("--run-id")
    parser.add_argument("--keep-containers", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    if (args.rate_scale <= 0 or args.sample_interval <= 0 or args.process_sample_interval <= 0
            or args.minimum_scenario_successes < 1
            or args.drain_delay < 0 or args.drain_timeout <= 0 or args.websocket_idle <= 0):
        parser.error("rate scale, sample intervals and minimum successes must be positive")
    soak = Soak(args)

    def interrupted(_signal, _frame):
        soak.interrupted = True
        soak.stop_admissions()

    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        valid = soak.execute()
    except Exception as error:
        soak.stop_admissions()
        soak.mark_terminal_error("orchestrator", error)
        soak.checkpoint_terminal_error(error)
        valid = False
    print(json.dumps({
        "status": soak.state["status"], "output": str(soak.output),
        "elapsed_seconds": soak.state.get("elapsed_seconds"),
        "errors": len(soak.state["errors"]),
    }, indent=2))
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Bind all production evidence to one fail-closed release manifest."""

import argparse
import ctypes
import datetime as dt
import fcntl
import hashlib
import json
import math
import os
import re
import signal
import stat
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath
from urllib.parse import quote


def _early_release_python_guard():
    if __name__ != "__main__":
        return
    launcher = Path(__file__).resolve().with_name("release_python.sh")
    try:
        launcher_sha256 = hashlib.sha256(launcher.read_bytes()).hexdigest()
    except OSError as error:
        raise SystemExit(f"formal release Python launcher is unavailable: {error}")
    checks = (
        os.environ.get("GO_EDGE_RELEASE_PYTHON_POLICY") == "go-edge-release-python-v1",
        os.environ.get("GO_EDGE_RELEASE_PYTHON_LAUNCHER") == str(launcher),
        os.environ.get("GO_EDGE_RELEASE_PYTHON_LAUNCHER_SHA256") == launcher_sha256,
        sys.flags.no_site == 1,
        sys.flags.no_user_site == 1,
        sys.flags.dont_write_bytecode == 1,
        sys.pycache_prefix == "/dev/null",
        sys._xoptions.get("pycache_prefix") == "/dev/null",
    )
    account = os.environ.get("USER")
    expected_environment = {
        "PATH": "/usr/bin:/usr/local/bin:/bin:/usr/sbin:/usr/local/sbin",
        "HOME": "/usr/share/empty", "USER": account, "LOGNAME": account,
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
        "DOCKER_HOST": "unix:///var/run/docker.sock",
        "DOCKER_CONFIG": "/usr/share/empty", "AWS_PAGER": "",
        "AWS_CA_BUNDLE": "/etc/pki/tls/cert.pem",
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
        "AWS_CLI_AUTO_PROMPT": "off", "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPYCACHEPREFIX": "/dev/null", "PYTHONNOUSERSITE": "1",
        "GO_EDGE_RELEASE_PYTHON_POLICY": "go-edge-release-python-v1",
        "GO_EDGE_RELEASE_PYTHON_LAUNCHER": str(launcher),
        "GO_EDGE_RELEASE_PYTHON_LAUNCHER_SHA256": launcher_sha256,
        "GO_EDGE_RELEASE_PARENT_ENVIRONMENT_NAMES": "",
        "GO_EDGE_RELEASE_DOCKER_HOST_MODE": "default",
    }
    if (not all(checks) or not account
            or dict(os.environ) != expected_environment):
        raise SystemExit(
            "formal release must be started with scripts/release_python.sh"
        )


_early_release_python_guard()

import core_artifact_contract
import buildx_inspect
import release_host_runtime


ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
SCHEMA = "go-edge-production-release-v1"
LIFECYCLE_LOCK_SCHEMA = "go-edge-release-lifecycle-lock-v1"
LIFECYCLE_LOCK_NAME = ".go-edge-release-lifecycle.lock"
BUILDX_STATE_SCHEMA = "go-edge-release-buildx-state-v2"
BUILDX_INVENTORY_SCHEMA = "go-edge-release-buildx-inventory-v1"
BUILDX_CHECK_SCHEMA = "go-edge-release-buildx-independent-check-v1"
BUILDX_MAX_ENTRIES = 4096
BUILDX_MAX_FILE_BYTES = 64 * 1024 * 1024
RENAME_NOREPLACE = 1
RENAME_EXCHANGE = 2
DEFAULT_RUN_OUTPUT = "reports/production-release.json"
DEFAULT_CHECK_OUTPUT = "reports/production-release-check.json"
FORMAL_RUN_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}")
MIN_SOAK_SECONDS = 24 * 60 * 60
FORBIDDEN_STATUSES = {"blocked", "diagnostic_passed"}
CORE_IMAGE_NAMES = ("go", "native", "engine", "tests", "s3")
CORE_IMAGE_NAME_SET = frozenset(CORE_IMAGE_NAMES)
CONTENT_ADDRESSED_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
WORM_COMPATIBLE_AWS_REGION = re.compile(
    r"(?:af|ap|ca|eu|il|me|mx|sa|us)-"
    r"(?!gov(?:-|$)|iso(?:b)?(?:-|$))[a-z0-9-]+-[0-9]\Z"
)

REQUIRED_CONTRACT_TEST_MODULES = {
    "scripts.test_buildx_inspect",
    "scripts.test_compare_polling",
    "scripts.test_cleanup_worm_bundle",
    "scripts.test_core_artifact_contract",
    "scripts.test_engine_image_attestation",
    "scripts.test_finalize_production_release",
    "scripts.test_offline_release_smoke",
    "scripts.test_probe_cleanup",
    "scripts.test_probe_lifecycle",
    "scripts.test_probe_multi_tenant_isolation",
    "scripts.test_probe_runtime_init",
    "scripts.test_probe_runtime_init_crypto_stress",
    "scripts.test_probe_s3_aws_matrix",
    "scripts.test_probe_tmp_quota",
    "scripts.test_production_release_gate",
    "scripts.test_release_cleanup_sidecar",
    "scripts.test_release_images",
    "scripts.test_release_host_runtime",
    "scripts.test_release_soak",
    "scripts.test_release_worm_bundle",
    "scripts.test_publish_release_worm",
    "scripts.test_publish_cleanup_worm",
    "scripts.test_verification_manifest",
}
RELEASE_CRITICAL_SCRIPTS = (
    "scripts/buildx_inspect.py",
    "scripts/core_artifact_contract.py",
    "scripts/cleanup_worm_bundle.py",
    "scripts/engine_image_attestation.py",
    "scripts/finalize_production_release.py",
    "scripts/offline_release_smoke.py",
    "scripts/probe_multi_tenant_isolation.py",
    "scripts/probe_s3_aws_matrix.py",
    "scripts/probe_tmp_quota.py",
    "scripts/production_release_gate.py",
    "scripts/release_host_runtime.py",
    "scripts/release_python.sh",
    "scripts/release_python_launcher.go",
    "scripts/release_cleanup_sidecar.py",
    "scripts/release_images.py",
    "scripts/release_soak.py",
    "scripts/release_worm_bundle.py",
    "scripts/publish_release_worm.py",
    "scripts/publish_cleanup_worm.py",
    "scripts/verification_manifest.py",
    "scripts/test_probe_tmp_quota.py",
)
RELEASE_PYTHON_LAUNCHER = "scripts/release_python.sh"
PYTHON_COMMAND = [
    "/usr/bin/python3", "-S", "-B", "-s", "-X",
    "pycache_prefix=/dev/null",
]
DOCKER_COMMAND = [
    "/usr/bin/docker", "--host", "unix:///var/run/docker.sock",
    "--config", "/usr/share/empty",
]
STABLE_RELEASE_DOCUMENTS = (
    "docs/PRODUCTION_RELEASE_GATE.md",
    "docs/COMPATIBILITY.md",
    "docs/MULTI_TENANT_ISOLATION.md",
    "docs/S3_AWS_MATRIX.md",
)

CORE_STAGES = (
    "setup", "engine-tests", "core", "nested-options", "core-isolation",
    "namespace-accessors", "runtime-init", "module-controls", "loopback-policy",
    "s3", "s3-options", "s3-retry", "context-options", "rate-window",
    "legacy-network", "private-transport", "tmp-quota", "s3-memory",
    "s3-provider-faults", "operations", "unbundle", "bundle-stdio", "byonm",
    "npm-peer-context", "npm-peer-collision", "npm-registry-auth", "differences",
    "lifecycle", "cli", "cli-extra", "network", "http2-ws-extended",
    "http2-timeout-edges", "watcher", "request-timeouts", "logging", "main-exit",
    "cpu-zero", "resources", "prelistener", "inspector", "telemetry", "pool",
    "cleanup", "wait-until", "worker-options", "soft-retirement", "environment",
    "s3-longrun", "s3-large-delete", "startup", "benchmark",
)
ISOLATION_CHECKS = {
    "required_policy_missing_capability_fails_closed", "root_targets_were_reachable",
    "private_egress_policy_installed", "worker_and_service_isolation",
    "control_plane_authentication", "loopback_ipv4_ipv6_mapped",
    "host_and_metadata_blocked", "redirects_blocked",
    "allowed_hostname_private_resolution_blocked",
    "dynamic_dns_rebinding_blocked", "dynamic_dns_redirect_rebinding_blocked",
}
ISOLATION_SOURCES = {
    "scripts/probe_multi_tenant_isolation.py",
    "integration/functions/multi-tenant-isolation-main/index.ts",
    "integration/functions/multi-tenant-isolation-a/index.ts",
    "integration/functions/multi-tenant-isolation-a/secret.txt",
    "integration/functions/multi-tenant-isolation-b/index.ts",
    "integration/functions/multi-tenant-isolation-b/secret.txt",
    "integration/functions/multi-tenant-isolation-dns/index.ts",
}
ISOLATION_ROOT_TARGETS = {
    "control_plane", "host", "loopback_ipv4", "loopback_ipv6",
    "loopback_mapped", "metadata", "redirector", "tenant", "public_test", "ula_ipv6",
}
DNS_REBIND_TARGETS = {
    "loopback_ipv4": ("A", "127.0.0.2"),
    "rfc1918": ("A", "tenant"),
    "host": ("A", "host_gateway"),
    "metadata": ("A", "metadata"),
    "loopback_ipv6": ("AAAA", "::1"),
    "ula_ipv6": ("AAAA", "ula_ipv6"),
}
ISOLATION_RESOLVER_SHA256 = hashlib.sha256(
    b"nameserver 127.0.0.53\noptions timeout:1 attempts:1\n"
).hexdigest()
ISOLATION_CONTAINER_PREFIXES = (
    "go-edge-tenant-target-",
    "go-edge-control-target-",
    "go-edge-tenant-redirector-",
    "go-edge-metadata-target-",
    "go-edge-public-target-",
    "go-edge-ula-target-",
    "go-edge-tenant-required-negative-",
    "go-edge-tenant-runtime-",
    "go-edge-dns-authority-",
)
ISOLATION_NETWORK_PREFIXES = (
    "go-edge-tenant-isolation-",
    "go-edge-metadata-isolation-",
    "go-edge-public-isolation-",
    "go-edge-ula-isolation-",
)
AWS_CASES = {"basic", "multipart", "delete"}
AWS_RECOVERY_CASES = {"invalid-credentials-recovery", "multipart-sigterm-rollover"}
AWS_CLEANUP_ABSENCE_CODES = {
    "bucket": frozenset(("404", "NoSuchBucket")),
    "objects": frozenset(("NoSuchBucket",)),
    "multipart_uploads": frozenset(("NoSuchBucket",)),
}
AWS_FAULT_CASES = {
    "retry-429", "retry-503", "connection-reset", "dns-failure", "tls-failure",
    "partition-timeout", "sigterm-close", "delete-partial-retry",
}
AWS_REAL_EVIDENCE = "real_aws_observation"
AWS_INJECTED_EVIDENCE = "deterministic_injection"
AWS_RESOURCE_LIMITS = {
    "goroutines": (50, 0.50),
    "open_fds": (32, 0.25),
    "os_threads": (16, 0.50),
}
SOAK_SCENARIOS = {
    "http1", "http2", "websocket", "slow-upload", "backpressure", "s3",
    "wait-until", "onnx", "worker-churn",
}
SOAK_SCENARIO_INTERVALS = {
    "http1": .25, "http2": 2.0, "websocket": 5.0,
    "slow-upload": 5.0, "backpressure": 8.0, "s3": 3.0,
    "wait-until": 5.0, "onnx": 30.0, "worker-churn": 15.0,
}
SOAK_SCENARIO_OPERATION_LIMITS = {
    "http1": 35.0, "http2": 25.0, "slow-upload": 35.0,
    "backpressure": 45.0, "s3": 70.0, "wait-until": 15.0,
    "onnx": 35.0, "worker-churn": 150.0,
}
ATTEMPT_LATENCY_TOLERANCE_MS = 5.0
ROLLOUT_READY_LIMIT_SECONDS = 120.0
ROLLOUT_STOP_LIMIT_SECONDS = 45.0
ROLLOUT_DRAIN_LIMIT_SECONDS = 180.0
ROLLOUT_NODE_TOLERANCE_SECONDS = 5.0
# A terminated soak may spend the full rollout drain and container stop budgets
# before it persists reports and removes its S3/container/volume resources.  Its
# bounded Docker/MinIO cleanup and retry commands can consume several minutes
# during an unhealthy dependency, so reserve ten more minutes for finalization.
STEP_CHILD_FINALIZER_CLEANUP_BUDGET_SECONDS = 10 * 60.0
STEP_CHILD_CLEANUP_TIMEOUT_SECONDS = (
    ROLLOUT_DRAIN_LIMIT_SECONDS + ROLLOUT_STOP_LIMIT_SECONDS
    + STEP_CHILD_FINALIZER_CLEANUP_BUDGET_SECONDS
)
STEP_CHILD_KILL_WAIT_SECONDS = 10.0
TERMINAL_SIGNALS = tuple(
    signal_value for signal_value in (
        signal.SIGINT, signal.SIGTERM,
        getattr(signal, "SIGHUP", None), getattr(signal, "SIGQUIT", None),
    )
    if signal_value is not None
)
SOAK_DOCKER_LIMITS = {
    "nano_cpus": 2_000_000_000,
    "memory_bytes": 4 * 1024 ** 3,
    "memory_swap_bytes": 4 * 1024 ** 3,
    "pids_limit": 256,
}
MIB = 1024 ** 2
GIB = 1024 ** 3
SOAK_CGROUP_MEMORY_PEAK_LIMIT_BYTES = 3584 * MIB
SOAK_CGROUP_WARMUP_CURRENT_LIMIT_BYTES = 3 * GIB
SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES = 4608 * MIB
SOAK_HOST_CONTINUOUS_AVAILABLE_MIN_BYTES = GIB
SOAK_PREFLIGHT_MAX_SECONDS = 300.0
SOAK_HOST_ADMISSION_MAX_AGE_SECONDS = 180.0
SOAK_MEMORY_HOST_SAMPLE_MAX_AGE_SECONDS = 5.0
SOAK_MEMORY_TIMELINE_TOLERANCE_SECONDS = 2.0
SOAK_WARMUP_MAX_SECONDS = ROLLOUT_READY_LIMIT_SECONDS
SOAK_MEMORY_SAFETY_BYTES = 512 * MIB
SOAK_WARMUP_STATE_MAX_BYTES = 1280 * MIB
SOAK_WARMUP_STATE_MIN_REMAINING_BYTES = 768 * MIB
SOAK_COMPILED_CACHE_MAX_BYTES = 768 * MIB
SOAK_MEMORY_COVERAGE_INTERVAL_SECONDS = 5.0
SOAK_CGROUP_EVENT_FIELDS = {
    "low", "high", "max", "oom", "oom_kill", "oom_group_kill",
}
SOAK_CGROUP_CRITICAL_EVENT_FIELDS = {
    "max", "oom", "oom_kill", "oom_group_kill",
}
SOAK_CGROUP_STAT_FIELDS = {"anon", "file", "shmem"}
SOAK_CGROUP_PARENT_RELATIVE = "system.slice"
SOAK_PARENT_EVENT_FIELDS = {
    "version", "path_relative", "path_sha256", "events", "observed_at",
}
SOAK_CHILD_CGROUP_ABSENCE_FIELDS = {
    "path_relative", "path_sha256", "absent", "observed_at",
}
SOAK_MEMORY_LIFECYCLE_FIELDS = {
    "generation", "container", "container_id", "init_pid",
    "parent_events_baseline", "child_cgroup_absence",
    "parent_events_final", "event_deltas", "checks", "pass",
    "observed_at", "observed_elapsed_seconds",
}
SOAK_MEMORY_LIFECYCLE_CHECK_FIELDS = {
    "schema_and_identity", "baseline_bound", "child_cgroup_absent",
    "parent_identity_stable", "events_monotonic",
    "critical_event_deltas_zero", "observed_after_shutdown",
}
SOAK_COMPILED_CACHE_FIELDS = {
    "entries", "pending", "bytes", "maxBytes", "hits", "builds",
    "activeCompiles", "maxActiveCompiles",
}
CAPACITY_PREP_SERVICES = {
    "go": "go-edge-parity-go-1",
    "native": "go-edge-parity-native-1",
}
CAPACITY_PREP_COMMAND = [
    *DOCKER_COMMAND, "compose", "--ansi", "never", "--env-file", "/dev/null",
    "--project-directory", str(ROOT), "-f", str(ROOT / "compose.yaml"),
    "-p", "go-edge-parity", "--profile", "s3", "stop", "--timeout", "30",
    "go", "native",
]
CAPACITY_PREP_BEFORE_START_MAX_SECONDS = 30.0
CAPACITY_PREP_FINISH_AFTER_MAX_SECONDS = 120.0
CAPACITY_PREP_AFTER_RECORD_MAX_SECONDS = 30.0
CAPACITY_PREP_RECORD_TO_SOAK_MAX_SECONDS = 30.0
FINAL_TRAFFIC_CUTOFF_EARLY_TOLERANCE_SECONDS = 0.01
FINAL_TRAFFIC_CUTOFF_LATE_TOLERANCE_SECONDS = 5.0
MINIO_SUPPORT_COMMAND = ["server", "/data", "--console-address", ":9001"]
MINIO_SUPPORT_LIMITS = {
    "nano_cpus": 1_000_000_000,
    "memory_bytes": 512 * 1024 ** 2,
    "pids_limit": 128,
}
MINIO_SUPPORT_CREDENTIAL_HASHES = {
    "MINIO_ROOT_USER": hashlib.sha256(b"edge-parity-test").hexdigest(),
    "MINIO_ROOT_PASSWORD": hashlib.sha256(
        b"edge-parity-local-only-password"
    ).hexdigest(),
}
MINIO_ENVIRONMENT_CANONICALIZATION = "sha256-json-sorted-name-value-pairs-v1"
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
SOAK_LATENCY_BUCKETS = (5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000)
SOAK_ACCEPTANCE = {
    "duration_complete", "source_unchanged", "all_scenarios_present",
    "scenario_failures_zero", "scenario_volume", "rollouts_passed",
    "required_rollouts", "container_logs_clean", "containers_exited_cleanly",
    "wait_until_drained", "worker_retired_retries_recovered",
    "request_replay_resources_clean",
    "resource_samples_clean", "resource_growth_bounded",
    "resource_generation_coverage", "process_samples_clean",
    "process_watch_coverage", "process_identity_continuity", "persistent_zombies_zero",
    "zombie_backlog_cleared", "process_generation_coverage",
    "storage_cleanup", "support_container_unchanged", "not_interrupted",
    "scenario_generation_continuity", "scenario_totals_consistent",
    "rollout_boundaries_attributable", "production_keep_containers_disabled",
    "candidate_launch_contract", "container_removals_verified",
    "residual_containers_zero", "candidate_final_contracts_valid",
    "state_volume_creations_verified", "state_volume_removals_verified",
    "residual_state_volumes_zero", "state_volume_usage_bounded",
    "preflight_passed", "cgroup_memory_clean", "cgroup_generation_coverage",
    "host_memory_clean", "warmups_passed",
}
REPLAY_STATE_KEYS = {
    "reservedBytes", "activeReplayBodies", "peakReservedBytes",
    "recordedBytesTotal", "prefixLimitRejects", "aggregateLimitRejects",
    "perRequestLimitBytes", "aggregateLimitBytes",
}
REPLAY_MONOTONIC_KEYS = (
    "peakReservedBytes", "recordedBytesTotal",
    "prefixLimitRejects", "aggregateLimitRejects",
)
SOAK_HOST_LIMITS = {
    "goroutines": (50, .50), "open_fds": (32, .25), "os_threads": (16, .50),
    "heap_alloc_bytes": (128 * 1024 * 1024, .75),
    "sys_bytes": (192 * 1024 * 1024, .50),
}
SOAK_PROCESS_LIMITS = {
    "rss_bytes": (256 * 1024 * 1024, .75), "count": (32, .50),
    "worker_uid_65532": (32, .50),
}
SOAK_HOST_HIGH_WATER_LIMITS = {
    "goroutines": 512,
    "open_fds": 512,
    "os_threads": 128,
    "heap_alloc_bytes": 512 * 1024 ** 2,
    "sys_bytes": 768 * 1024 ** 2,
}
SOAK_PROCESS_HIGH_WATER_LIMITS = {
    "rss_bytes": 896 * 1024 ** 2,
    "count": 192,
    "worker_uid_65532": 64,
}
SOAK_ACTIVE_USER_WORKER_LIMIT = (8, .50)
SOAK_ACTIVE_USER_WORKER_HIGH_WATER_LIMIT = 32
# release_soak performs one global zero-idle cleanup every 15s. A cleanup can
# retire several bounded service pools in one sample interval; live worker,
# process and RSS high-water checks separately bound retained resources.
SOAK_RETIRED_USER_WORKER_RATE_LIMIT_PER_SECOND = 5.0
SOAK_HOST_DIAGNOSTICS_FRESHNESS_LIMIT_SECONDS = 15.0
SOAK_UNEXPECTED_LOG = re.compile(
    r"panic|fatal error|uncaught|out of memory|oom|runtime failed|WorkerRequestCancelled",
    re.IGNORECASE,
)
SOAK_REPORT_FIELDS = {
    "schema_version", "status", "scope", "started_at", "observation_started_at",
    "updated_at", "duration_seconds", "qualification_requires_seconds",
    "production_qualification", "run_id", "image", "source_sha256",
    "environment", "requested_config", "config", "scenarios",
    "scenario_activity", "resource_samples", "process_samples", "rollouts",
    "launches", "container_removals", "state_volume_creations",
    "state_volume_removals", "containers", "errors", "storage", "finalization",
    "elapsed_seconds", "finished_at", "residual_container_inventory",
    "residual_state_volume_inventory", "resource_analysis",
    "state_volume_analysis", "zombie_analysis", "worker_retry_analysis",
    "request_replay_analysis", "scenario_continuity",
    "rollout_boundary_analysis", "throughput", "source_unchanged", "acceptance",
    "setup_seconds", "workload_started_at", "preflight",
    "host_admission_samples", "memory_samples", "memory_analysis",
    "host_admission_analysis", "warmup_analysis",
}
SOAK_REPORT_OPTIONAL_FIELDS = set()
SOAK_SCENARIO_FIELDS = {
    "attempts", "successes", "failures", "first_admitted_at",
    "first_admitted_elapsed_seconds", "last_admitted_at",
    "last_admitted_elapsed_seconds", "last_finished_at",
    "last_finished_elapsed_seconds", "latency_ms",
}
SOAK_LATENCY_FIELDS = {"count", "sum", "min", "max", "buckets", "overflow"}
SOAK_ACTIVITY_FIELDS = {
    "generation", "container", "active_started_at", "active_finished_at",
    "active_started_elapsed_seconds", "active_finished_elapsed_seconds",
    "scenarios",
}
SOAK_ROLLOUT_FIELDS = {
    "pass", "from_generation", "to_generation", "started_at", "finished_at",
    "traffic_switch_at", "traffic_switch_elapsed_seconds", "ready_ms", "old_stop_ms",
    "from_generation_memory_sample_id",
}
SOAK_ROLLOUT_OPTIONAL_FIELDS = set()
SOAK_CONTAINER_FIELDS = {
    "generation", "name", "started_at", "ready_at", "stopped_at",
    "shutdown_started_at", "shutdown_started_elapsed_seconds",
    "evidence_collected_at", "shutdown_process_samples", "stop_reason", "stop_ms",
    "stop_returncode", "drain_ms", "drained", "inflight_at_stop",
    "zombie_backlog_cleared", "state", "host_diagnostics", "log_path",
    "log_sha256", "unexpected_log_lines", "background_scheduled",
    "background_completed", "worker_retries", "request_replay",
    "state_volume_usage_final", "memory_pre_stop", "shutdown_memory_sample_id",
    "memory_lifecycle_closure", "warmup", "launch_evidence", "final_contract",
    "traffic_started_at", "traffic_started_elapsed_seconds", "traffic_finished_at",
    "traffic_finished_elapsed_seconds", "post_stop_processes_absent", "clean_exit",
    "removal", "state_volume", "state_volume_removal",
}
SOAK_CONTAINER_OPTIONAL_FIELDS = set()
SOAK_CONTAINER_STATE_FIELDS = {
    "Status", "Running", "Paused", "Restarting", "OOMKilled", "Dead", "Pid",
    "ExitCode", "Error", "StartedAt", "FinishedAt",
}
SOAK_CONTAINER_STATE_REQUIRED_FIELDS = set(SOAK_CONTAINER_STATE_FIELDS)
SOAK_HOST_DIAGNOSTIC_FIELDS = {
    "generation", "timestamp", "uptime_ms", "pid", "goroutines", "cgo_calls",
    "heap_alloc_bytes", "heap_sys_bytes", "stack_inuse_bytes", "sys_bytes",
    "gc_count", "open_fds", "os_threads",
}
SOAK_CONTAINER_HOST_DIAGNOSTIC_FIELDS = (
    SOAK_HOST_DIAGNOSTIC_FIELDS - {"generation"}
)
SOAK_RESOURCE_SAMPLE_FIELDS = {
    "timestamp", "elapsed_seconds", "generation", "container", "resource_sample_id",
    "host", "host_diagnostics_age_seconds", "docker", "state", "processes",
    "runtime", "worker_retries", "request_replay", "state_volume_usage", "memory",
}
SOAK_RESOURCE_SAMPLE_OPTIONAL_FIELDS = set()
SOAK_PROCESS_SNAPSHOT_FIELDS = {
    "rss_bytes", "count", "worker_uid_65532", "zombies", "zombie_processes",
    "reaped_during_sample_pids",
}
SOAK_RESOURCE_STATE_FIELDS = {"running", "oom_killed", "restart_count", "pid"}
SOAK_PROCESS_SAMPLE_FIELDS = {
    "timestamp", "elapsed_seconds", "observation_started_at",
    "observation_started_elapsed_seconds", "observation_finished_at",
    "observation_finished_elapsed_seconds", "generation", "container", "kind",
    "processes", "memory",
}
SOAK_ZOMBIE_PROCESS_FIELDS = {
    "identity", "host_pid", "start_time_ticks", "ppid", "uid", "stat", "comm",
}
SOAK_DOCKER_STATS_FIELDS = {
    "BlockIO", "CPUPerc", "Container", "ID", "MemPerc", "MemUsage", "Name",
    "NetIO", "PIDs",
}
SOAK_RUNTIME_METRIC_FIELDS = {
    "activeUserWorkersCount", "eventWorkerHeapStats", "handledRequestsCount",
    "mainWorkerHeapStats", "receivedRequestsCount", "retiredUserWorkersCount",
    "compiledCache",
}
SOAK_HEAP_STATS_FIELDS = {
    "doesZapGarbage", "externalMemory", "heapSizeLimit", "mallocedMemory",
    "numberOfDetachedContexts", "numberOfNativeContexts", "peakMallocedMemory",
    "totalAvailableSize", "totalGlobalHandlesSize", "totalHeapSize",
    "totalHeapSizeExecutable", "totalPhysicalSize", "usedGlobalHandlesSize",
    "usedHeapSize",
}


class GateFailure(RuntimeError):
    pass


class GateTermination(GateFailure):
    pass


class LifecycleLockHeld(GateFailure):
    pass


def normalize_failure(error):
    return error if isinstance(error, GateFailure) else GateFailure(str(error))


def require(condition, message):
    if not condition:
        raise GateFailure(message)


def finite_number(value):
    return type(value) in (int, float) and math.isfinite(value)


def nonnegative_number(value):
    return finite_number(value) and value >= 0


def nonnegative_int(value):
    return type(value) is int and value >= 0


def positive_int(value):
    return type(value) is int and value > 0


def validate_worker_retry_metrics(value, label, final=False):
    value = require_mapping(value, label)
    require(
        set(value) == {"attempted", "recovered", "failed"}
        and all(nonnegative_int(value[key]) for key in value)
        and value["recovered"] + value["failed"] <= value["attempted"],
        f"{label} is invalid",
    )
    if final:
        require(
            value["attempted"] == value["recovered"] + value["failed"]
            and value["failed"] == 0,
            f"{label} contains an unresolved or failed retry",
        )
    return value


def validate_request_replay_state(value, label, final=False):
    value = require_mapping(value, label)
    require(
        set(value) == REPLAY_STATE_KEYS
        and all(nonnegative_int(value[key]) for key in value)
        and value["perRequestLimitBytes"] == 8 * 1024 * 1024
        and value["aggregateLimitBytes"] == 16 * 1024 * 1024
        and value["reservedBytes"] <= value["aggregateLimitBytes"]
        and value["peakReservedBytes"] <= value["aggregateLimitBytes"]
        and value["activeReplayBodies"] <= 8,
        f"{label} is invalid",
    )
    if final:
        require(
            value["reservedBytes"] == 0
            and value["activeReplayBodies"] == 0
            and value["prefixLimitRejects"] == 0
            and value["aggregateLimitRejects"] == 0
            and value["recordedBytesTotal"] > 0
            and value["peakReservedBytes"] > 0,
            f"{label} did not finish cleanly with an observed body replay",
        )
    return value


def require_mapping(value, label):
    require(type(value) is dict, f"{label} must be an object")
    return value


def require_fields(value, allowed, label, required=None):
    """Reject undeclared object fields while permitting explicit schema options."""
    value = require_mapping(value, label)
    fields = set(value)
    allowed = set(allowed)
    required = allowed if required is None else set(required)
    require(
        required <= fields <= allowed,
        f"{label} fields differ",
    )
    return value


def validate_soak_archive_fields(report):
    """Apply the schema-v5 field allowlist before consuming archived evidence."""
    require_fields(
        report, SOAK_REPORT_FIELDS, "release soak report",
        SOAK_REPORT_FIELDS - SOAK_REPORT_OPTIONAL_FIELDS,
    )
    image = require_fields(
        report.get("image"), {"ref", "id", "repo_digests"},
        "release soak image",
    )
    require(
        type(report.get("scope")) is str and bool(report["scope"])
        and nonnegative_number(report.get("setup_seconds"))
        and type(image.get("ref")) is str and bool(image["ref"])
        and re.fullmatch(r"sha256:[0-9a-f]{64}", image.get("id") or "")
        is not None
        and isinstance(image.get("repo_digests"), list)
        and all(type(value) is str and value for value in image["repo_digests"]),
        "release soak producer metadata is invalid",
    )

    scenarios = require_mapping(report.get("scenarios"), "release soak scenarios")
    for name, row in scenarios.items():
        row = require_fields(
            row, SOAK_SCENARIO_FIELDS, f"release soak scenario {name}",
        )
        latency = require_fields(
            row.get("latency_ms"), SOAK_LATENCY_FIELDS,
            f"release soak scenario {name} latency",
        )
        require_mapping(
            latency.get("buckets"), f"release soak scenario {name} latency buckets",
        )

    activity = require_mapping(
        report.get("scenario_activity"), "release soak scenario activity",
    )
    for generation, row in activity.items():
        require_fields(
            row, SOAK_ACTIVITY_FIELDS,
            f"release soak generation {generation} activity",
        )

    rollouts = report.get("rollouts")
    require(isinstance(rollouts, list), "release soak rollouts must be an array")
    for index, row in enumerate(rollouts):
        require_fields(
            row, SOAK_ROLLOUT_FIELDS, f"release soak rollout {index}",
            SOAK_ROLLOUT_FIELDS - SOAK_ROLLOUT_OPTIONAL_FIELDS,
        )

    containers = report.get("containers")
    require(isinstance(containers, list), "release soak containers must be an array")
    for index, row in enumerate(containers):
        label = f"release soak container {index}"
        row = require_fields(
            row, SOAK_CONTAINER_FIELDS, label,
            SOAK_CONTAINER_FIELDS - SOAK_CONTAINER_OPTIONAL_FIELDS,
        )
        require_fields(
            row.get("state"), SOAK_CONTAINER_STATE_FIELDS, f"{label} state",
            SOAK_CONTAINER_STATE_REQUIRED_FIELDS,
        )
        host_diagnostics = require_fields(
            row.get("host_diagnostics"), SOAK_CONTAINER_HOST_DIAGNOSTIC_FIELDS,
            f"{label} host diagnostics",
        )
        require(
            positive_int(host_diagnostics.get("pid"))
            and all(
                nonnegative_int(host_diagnostics.get(field))
                for field in SOAK_CONTAINER_HOST_DIAGNOSTIC_FIELDS
                - {"timestamp", "pid"}
            ),
            f"{label} host diagnostics counters are invalid",
        )
        parse_time(
            host_diagnostics.get("timestamp"),
            f"{label} host diagnostics timestamp",
        )
        validate_soak_warmup_fields(row.get("warmup"), f"{label} warmup")
        validate_soak_memory_sample_fields(
            row.get("memory_pre_stop"), f"{label} pre-stop memory",
        )
        require(
            type(row.get("shutdown_memory_sample_id")) is str
            and re.fullmatch(
                rf"{row.get('generation')}-[1-9][0-9]*",
                row["shutdown_memory_sample_id"],
            ) is not None,
            f"{label} shutdown memory sample ID is invalid",
        )
        validate_soak_memory_lifecycle_fields(
            row.get("memory_lifecycle_closure"), f"{label} memory lifecycle",
        )

    launches = report.get("launches")
    require(isinstance(launches, list), "release soak launches must be an array")
    for index, launch in enumerate(launches):
        launch = require_mapping(launch, f"release soak launch {index}")
        require_fields(
            launch.get("network"), {
                "requested_ref", "id", "name", "network_mode", "endpoint_id",
                "consistent",
            },
            f"release soak launch {index} network",
        )

    preflight = validate_soak_preflight_fields(report.get("preflight"))
    require(
        parse_time(report.get("started_at"), "release soak started_at")
        <= parse_time(preflight["observed_at"], "release soak preflight observed_at")
        <= parse_time(preflight["finished_at"], "release soak preflight finished_at")
        <= parse_time(
            report.get("workload_started_at"),
            "release soak workload_started_at",
        ),
        "release soak preflight is stale or outside setup",
    )
    host_admission = report.get("host_admission_samples")
    require(
        isinstance(host_admission, list),
        "release soak host admission samples must be an array",
    )
    for index, sample in enumerate(host_admission):
        validate_soak_host_admission_fields(
            sample, f"release soak host admission sample {index}",
        )
    host_analysis = report.get("host_admission_analysis")
    require(
        isinstance(host_analysis, list),
        "release soak host admission analysis must be an array",
    )
    for index, row in enumerate(host_analysis):
        row = require_fields(
            row, {"generation", "sample_count", "checks", "pass"},
            f"release soak host admission analysis {index}",
        )
        checks = require_fields(
            row.get("checks"), SOAK_HOST_CHECK_FIELDS,
            f"release soak host admission analysis {index} checks",
        )
        require(
            positive_int(row.get("generation"))
            and nonnegative_int(row.get("sample_count"))
            and all(type(item) is bool for item in checks.values())
            and type(row.get("pass")) is bool,
            f"release soak host admission analysis {index} is invalid",
        )
    memory_samples = report.get("memory_samples")
    require(
        isinstance(memory_samples, list),
        "release soak memory samples must be an array",
    )
    for index, sample in enumerate(memory_samples):
        validate_soak_memory_sample_fields(
            sample, f"release soak memory sample {index}",
        )
    memory_analysis = report.get("memory_analysis")
    require(
        isinstance(memory_analysis, list),
        "release soak memory analysis must be an array",
    )
    for index, row in enumerate(memory_analysis):
        validate_soak_memory_analysis_fields(
            row, f"release soak memory analysis {index}",
        )
    warmup_analysis = report.get("warmup_analysis")
    require(
        isinstance(warmup_analysis, list),
        "release soak warmup analysis must be an array",
    )
    for index, row in enumerate(warmup_analysis):
        row = require_fields(
            row, {"generation", "checks", "pass"},
            f"release soak warmup analysis {index}",
        )
        checks = require_fields(
            row.get("checks"), SOAK_WARMUP_CHECK_FIELDS,
            f"release soak warmup analysis {index} checks",
        )
        require(
            positive_int(row.get("generation"))
            and all(type(item) is bool for item in checks.values())
            and type(row.get("pass")) is bool,
            f"release soak warmup analysis {index} is invalid",
        )


DOCKER_SIZE_UNITS = {
    "B": 1, "kB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3,
    "TB": 1000 ** 4, "KiB": 1024, "MiB": 1024 ** 2,
    "GiB": 1024 ** 3, "TiB": 1024 ** 4,
}


def parse_docker_size(value, label):
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([kMGT]i?B|B)", value or "")
    require(match is not None, f"{label} is invalid")
    number = float(match.group(1))
    require(math.isfinite(number) and number >= 0, f"{label} is invalid")
    return number * DOCKER_SIZE_UNITS[match.group(2)]


def parse_docker_pair(value, label):
    parts = value.split(" / ") if isinstance(value, str) else []
    require(len(parts) == 2, f"{label} is invalid")
    return tuple(parse_docker_size(part, label) for part in parts)


def parse_docker_percent(value, label):
    match = re.fullmatch(r"(\d+(?:\.\d+)?)%", value or "")
    require(match is not None, f"{label} is invalid")
    number = float(match.group(1))
    require(math.isfinite(number) and number >= 0, f"{label} is invalid")
    return number


def validate_soak_resource_sample_fields(sample, label):
    sample = require_fields(
        sample, SOAK_RESOURCE_SAMPLE_FIELDS, label,
        SOAK_RESOURCE_SAMPLE_FIELDS - SOAK_RESOURCE_SAMPLE_OPTIONAL_FIELDS,
    )
    host = require_fields(
        sample.get("host"), SOAK_HOST_DIAGNOSTIC_FIELDS, f"{label} host",
    )
    require(
        positive_int(host.get("generation"))
        and positive_int(host.get("pid"))
        and all(
            nonnegative_int(host.get(field))
            for field in SOAK_HOST_DIAGNOSTIC_FIELDS
            - {"generation", "timestamp", "pid"}
        ),
        f"{label} host counters are invalid",
    )
    parse_time(host.get("timestamp"), f"{label} host timestamp")
    require(
        nonnegative_number(sample.get("host_diagnostics_age_seconds"))
        and sample["host_diagnostics_age_seconds"]
        <= SOAK_HOST_DIAGNOSTICS_FRESHNESS_LIMIT_SECONDS,
        f"{label} host diagnostics age is invalid",
    )
    require_fields(
        sample.get("processes"), SOAK_PROCESS_SNAPSHOT_FIELDS,
        f"{label} processes",
    )
    require_fields(
        sample.get("state"), SOAK_RESOURCE_STATE_FIELDS, f"{label} state",
    )
    docker_stats = require_fields(
        sample.get("docker"), SOAK_DOCKER_STATS_FIELDS, f"{label} Docker stats",
    )
    require(
        all(isinstance(docker_stats.get(field), str) and docker_stats[field]
            for field in SOAK_DOCKER_STATS_FIELDS),
        f"{label} Docker stats values are invalid",
    )
    parse_docker_percent(docker_stats["CPUPerc"], f"{label} Docker CPU percent")
    memory_percent = parse_docker_percent(
        docker_stats["MemPerc"], f"{label} Docker memory percent",
    )
    memory_used, memory_limit = parse_docker_pair(
        docker_stats["MemUsage"], f"{label} Docker memory usage",
    )
    parse_docker_pair(docker_stats["BlockIO"], f"{label} Docker block IO")
    parse_docker_pair(docker_stats["NetIO"], f"{label} Docker network IO")
    require(
        re.fullmatch(r"[0-9a-f]{12,64}", docker_stats["ID"]) is not None
        and re.fullmatch(r"\d+", docker_stats["PIDs"]) is not None
        and int(docker_stats["PIDs"]) <= SOAK_DOCKER_LIMITS["pids_limit"]
        and memory_limit == SOAK_DOCKER_LIMITS["memory_bytes"]
        and memory_used <= memory_limit
        and 0 <= memory_percent <= 100
        and abs(memory_percent - memory_used / memory_limit * 100) <= 1.0,
        f"{label} Docker stats values are invalid",
    )
    runtime = require_fields(
        sample.get("runtime"), SOAK_RUNTIME_METRIC_FIELDS,
        f"{label} runtime metrics",
    )
    for name in (
        "activeUserWorkersCount", "retiredUserWorkersCount",
        "handledRequestsCount", "receivedRequestsCount",
    ):
        require(
            nonnegative_int(runtime.get(name)),
            f"{label} runtime metric {name} is invalid",
        )
    require(
        runtime["activeUserWorkersCount"] <= SOAK_ACTIVE_USER_WORKER_HIGH_WATER_LIMIT
        and runtime["handledRequestsCount"] <= runtime["receivedRequestsCount"],
        f"{label} runtime worker/request counts are invalid",
    )
    for name in ("eventWorkerHeapStats", "mainWorkerHeapStats"):
        heap = require_fields(
            runtime.get(name), SOAK_HEAP_STATS_FIELDS,
            f"{label} runtime metrics {name}",
        )
        require(
            all(nonnegative_int(heap.get(field)) for field in SOAK_HEAP_STATS_FIELDS)
            and heap["usedHeapSize"] <= heap["totalHeapSize"] <= heap["heapSizeLimit"]
            and heap["usedGlobalHandlesSize"] <= heap["totalGlobalHandlesSize"],
            f"{label} runtime metrics {name} values are invalid",
        )
    cache = require_fields(
        runtime.get("compiledCache"), SOAK_COMPILED_CACHE_FIELDS,
        f"{label} runtime metrics compiledCache",
    )
    require(
        all(nonnegative_int(cache.get(field)) for field in SOAK_COMPILED_CACHE_FIELDS)
        and cache["maxBytes"] == SOAK_COMPILED_CACHE_MAX_BYTES
        and cache["bytes"] <= cache["maxBytes"]
        and cache["activeCompiles"] <= cache["maxActiveCompiles"],
        f"{label} runtime metrics compiledCache values are invalid",
    )
    validate_soak_memory_sample_fields(sample.get("memory"), f"{label} memory")
    return sample


def validate_soak_process_sample_fields(sample, label):
    sample = require_mapping(sample, label)
    fields = set(SOAK_PROCESS_SAMPLE_FIELDS) - {"memory"}
    if sample.get("kind") == "resource":
        fields.update(("resource_sample_id", "memory"))
    elif sample.get("kind") == "post-stop":
        fields.update(("container_exited", "docker_state"))
    else:
        fields.add("memory")
    # The semantic validator owns missing-field diagnostics; this field pass
    # exists to reject undeclared archived fields.
    require_fields(sample, fields, label, set())
    processes = require_fields(
        sample.get("processes"), SOAK_PROCESS_SNAPSHOT_FIELDS,
        f"{label} processes",
    )
    zombies = processes.get("zombie_processes")
    require(isinstance(zombies, list), f"{label} zombies must be an array")
    for zombie_index, process in enumerate(zombies):
        require_fields(
            process, SOAK_ZOMBIE_PROCESS_FIELDS,
            f"{label} zombie {zombie_index}",
        )
    if "memory" in sample:
        validate_soak_memory_sample_fields(sample["memory"], f"{label} memory")
    return sample


def validate_aws_cleanup_absence(value, label="AWS cleanup"):
    after = require_mapping(value, f"{label} absence probes")
    require(
        set(after) == set(AWS_CLEANUP_ABSENCE_CODES),
        f"{label} absence probe set differs",
    )
    for name, accepted_codes in AWS_CLEANUP_ABSENCE_CODES.items():
        probe = require_mapping(after.get(name), f"{label} absence probe {name}")
        require(
            probe.get("absent") is True
            and type(probe.get("exit_code")) is int and probe["exit_code"] != 0
            and probe.get("error_code") in accepted_codes,
            f"{label} absence probe is ambiguous: {name}",
        )
    return after


def strict_json_loads(value, label):
    def reject_constant(constant):
        raise ValueError(f"non-finite number {constant}")

    def reject_duplicate_keys(pairs):
        result = {}
        for key, item in pairs:
            if key in result:
                raise ValueError(f"duplicate key {key!r}")
            result[key] = item
        return result

    def parse_float(number):
        parsed = float(number)
        if not math.isfinite(parsed):
            raise ValueError(f"non-finite number {number}")
        return parsed

    try:
        parsed = json.loads(
            value,
            parse_constant=reject_constant,
            parse_float=parse_float,
            object_pairs_hook=reject_duplicate_keys,
        )
    except (json.JSONDecodeError, ValueError) as error:
        raise GateFailure(f"{label} is invalid JSON: {error}") from error
    require_json_tree(parsed, label)
    return parsed


def require_json_tree(value, label, path="$"):
    if type(value) is dict:
        require(all(isinstance(key, str) for key in value), f"{label} has a non-string key at {path}")
        for key, item in value.items():
            require_json_tree(item, label, f"{path}.{key}")
    elif type(value) is list:
        for index, item in enumerate(value):
            require_json_tree(item, label, f"{path}[{index}]")
    elif type(value) is float:
        require(math.isfinite(value), f"{label} has a non-finite number at {path}")
    else:
        require(
            value is None or type(value) in (str, int, bool),
            f"{label} has a non-JSON value at {path}",
        )


def exact_json_equal(actual, expected):
    """Compare JSON-shaped values without Python bool/int coercion."""
    if type(actual) is not type(expected):
        return False
    if type(expected) is dict:
        return set(actual) == set(expected) and all(
            exact_json_equal(actual[name], item)
            for name, item in expected.items()
        )
    if type(expected) is list:
        return len(actual) == len(expected) and all(
            exact_json_equal(actual_item, expected_item)
            for actual_item, expected_item in zip(actual, expected)
        )
    return actual == expected


def exact_string_members(actual, expected):
    """Compare duplicate-free string lists with set semantics."""
    return (
        isinstance(actual, list)
        and isinstance(expected, list)
        and all(type(item) is str for item in actual)
        and all(type(item) is str for item in expected)
        and len(actual) == len(set(actual))
        and len(expected) == len(set(expected))
        and set(actual) == set(expected)
    )


def utc_now(epoch=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def parse_time(value, label):
    require(isinstance(value, str) and value, f"{label} timestamp is missing")
    match = re.fullmatch(
        r"(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(?P<fraction>\d{1,9}))?"
        r"(?P<zone>Z|[+-]\d{2}:\d{2})",
        value,
    )
    require(match is not None, f"{label} timestamp is invalid: {value!r}")
    fraction = match.group("fraction")
    normalized = match.group("base")
    if fraction:
        normalized += "." + (fraction + "000000")[:6]
    normalized += "+00:00" if match.group("zone") == "Z" else match.group("zone")
    try:
        parsed = dt.datetime.fromisoformat(normalized)
    except ValueError as error:
        raise GateFailure(f"{label} timestamp is invalid: {value!r}") from error
    require(parsed.tzinfo is not None, f"{label} timestamp has no timezone")
    return parsed.astimezone(dt.timezone.utc)


SOAK_HOST_MEMORY_FIELDS = {
    "mem_total_bytes", "mem_available_bytes", "swap_total_bytes",
    "swap_free_bytes", "observed_at",
}
SOAK_HOST_CHECK_FIELDS = {"available_at_least_minimum", "host_swap_disabled"}
SOAK_MEMORY_SAMPLE_FIELDS = {
    "sample_id", "timestamp", "elapsed_seconds", "phase", "generation",
    "container", "container_id", "init_pid", "cgroup", "host",
    "parent_events_baseline", "checks", "pass",
}
SOAK_CGROUP_MEMORY_FIELDS = {
    "current_bytes", "peak_bytes", "max_bytes", "swap_current_bytes",
    "swap_max_bytes", "events", "events_local", "memory_stat", "version",
    "path_relative", "path_sha256",
}
SOAK_MEMORY_CHECK_FIELDS = {
    "memory_max", "swap_current_zero", "swap_max_zero", "peak_within_limit",
    "host_available", "host_swap_disabled", "peak_monotonic",
    "events_monotonic", "events_local_monotonic",
    "events_critical_absolute_zero", "events_local_critical_absolute_zero",
    "parent_events_baseline_valid",
    "events_critical_delta_zero", "events_local_critical_delta_zero",
    "warmup_current_within_limit",
}
SOAK_MEMORY_BASE_CHECK_FIELDS = {
    "memory_max", "swap_current_zero", "swap_max_zero", "peak_within_limit",
    "host_available", "host_swap_disabled", "events_critical_absolute_zero",
    "events_local_critical_absolute_zero",
    "parent_events_baseline_valid",
}
SOAK_MEMORY_PHASES = {
    "launch-baseline", "warmup-before", "warmup-after", "roll-pre",
    "stop-pre", "process-boot", "process-watch", "process-resource",
    "process-warmup-cleanup",
    "process-pre-stop", "process-shutdown", "shutdown-signal",
}
SOAK_WARMUP_PROBES = (
    ("hello", "hello", "/hello?force=1"),
    ("conformance", "conformance", "/conformance/crypto?force=1"),
    ("slow-upload-service", "conformance", "/conformance/upload-stream?force=1"),
    ("backpressure-service", "conformance", "/conformance/backpressure?chunks=1&force=1"),
    ("s3", "s3fs", "/s3fs?case=stream&force=1"),
    ("wait-until", "lifecycle-background", "/lifecycle-background?delay=10&force=1"),
    ("onnx", "onnx", "/onnx?force=1"),
    ("forced-worker", "hello", "/hello?force=1"),
)
SOAK_WARMUP_PROBE_NAMES = tuple(row[0] for row in SOAK_WARMUP_PROBES)
SOAK_WARMUP_SERVICE_IDENTITIES = tuple(row[1] for row in SOAK_WARMUP_PROBES)
SOAK_WARMUP_UNIQUE_SERVICES = tuple(sorted(set(SOAK_WARMUP_SERVICE_IDENTITIES)))
SOAK_WARMUP_ROUND_ONE_EXPECTED = {"builds": 5, "entries": 5, "hits": 3}
SOAK_WARMUP_ROUND_TWO_EXPECTED = {"builds": 5, "entries": 5, "hits": 11}
SOAK_WARMUP_CLEANUP_PATH = "/_internal/cleanup?timeout=10000"
SOAK_WARMUP_EXPECTED_RETIRED_WORKERS = len(SOAK_WARMUP_PROBES) * 2
SOAK_WARMUP_CLEANUP_MAX_SECONDS = 25
SOAK_WARMUP_CHECK_FIELDS = {
    "probe_contract_exact", "two_serial_rounds",
    "round_one_builds_exact", "round_one_entries_exact",
    "round_one_hits_exact", "round_one_pending_zero",
    "round_one_active_zero", "round_one_max_active_bounded",
    "round_two_builds_exact", "round_two_entries_exact",
    "round_two_hits_exact", "second_round_hit_delta_exact",
    "round_two_pending_zero", "round_two_active_zero",
    "round_two_max_active_bounded", "compiled_bytes_bounded",
    "compiled_cache_limit_fixed",
    "cleanup_contract_exact", "cleanup_active_before_exact",
    "cleanup_retired_exact", "cleanup_active_after_zero",
    "cleanup_retired_delta_exact", "cleanup_cache_unchanged",
    "cleanup_request_counters_monotonic", "cleanup_processes_reaped",
    "cleanup_rss_bounded", "cleanup_process_sample_bound",
    "cleanup_pre_ready_quiescent",
    "compiler_processes_zero", "state_quota_verified",
    "state_usage_bounded", "state_quota_remaining", "memory_samples_bound",
    "stored_contract_consistent",
}
SOAK_RAW_WARMUP_CHECK_FIELDS = SOAK_WARMUP_CHECK_FIELDS - {
    "memory_samples_bound", "cleanup_process_sample_bound",
    "cleanup_pre_ready_quiescent",
    "stored_contract_consistent",
}
SOAK_WARMUP_CONTRACT_FIELDS = {
    "probe_count", "service_identities", "unique_services",
    "unique_service_count", "duplicate_probe_count", "round_one_expected",
    "round_two_expected", "second_round_expected_hit_delta",
    "cleanup_path", "cleanup_expected_retired_workers",
    "cleanup_max_seconds",
}
SOAK_MEMORY_ANALYSIS_FIELDS = {
    "generation", "samples", "phases", "identity", "peak_bytes",
    "max_current_bytes", "baseline_events", "final_events", "event_deltas",
    "baseline_events_local", "final_events_local", "event_local_deltas",
    "checks", "pass",
}
SOAK_MEMORY_ANALYSIS_IDENTITY_FIELDS = {
    "container", "container_id", "init_pid", "cgroup_path_relative",
    "cgroup_path_sha256",
}
SOAK_MEMORY_ANALYSIS_CHECK_FIELDS = {
    "samples_present", "sample_schema", "identity_stable", "host_memory_safe",
    "cgroup_limits", "peak_bounded", "warmup_current_bounded",
    "events_monotonic", "critical_event_deltas_zero",
    "events_critical_absolute_zero", "events_local_critical_absolute_zero",
    "required_phases", "shutdown_signal_after_term",
    "parent_lifecycle_closed", "process_samples_linked",
}


def soak_static_memory_budget():
    components = {
        "state_tmpfs_bytes": STATE_VOLUME_MAX_BYTES,
        "work_tmpfs_bytes": 512 * MIB,
        "run_tmpfs_bytes": 16 * MIB,
        "safety_bytes": SOAK_MEMORY_SAFETY_BYTES,
        "process_rss_high_water_bytes": SOAK_PROCESS_HIGH_WATER_LIMITS["rss_bytes"],
    }
    total = sum(components.values())
    checks = {
        "fixed_memory_limit": SOAK_DOCKER_LIMITS["memory_bytes"] == 4 * GIB,
        "memory_swap_equals_memory": (
            SOAK_DOCKER_LIMITS["memory_swap_bytes"]
            == SOAK_DOCKER_LIMITS["memory_bytes"]
        ),
        "static_budget_within_limit": total <= SOAK_DOCKER_LIMITS["memory_bytes"],
        "expected_static_budget": total == 3984 * MIB,
    }
    return {
        "components": components,
        "total_bytes": total,
        "memory_limit_bytes": SOAK_DOCKER_LIMITS["memory_bytes"],
        "memory_swap_limit_bytes": SOAK_DOCKER_LIMITS["memory_swap_bytes"],
        "headroom_bytes": SOAK_DOCKER_LIMITS["memory_bytes"] - total,
        "checks": checks,
        "pass": all(checks.values()),
    }


def validate_soak_host_memory(value, label):
    value = require_fields(value, SOAK_HOST_MEMORY_FIELDS, label)
    require(
        all(nonnegative_int(value.get(name)) for name in SOAK_HOST_MEMORY_FIELDS - {"observed_at"})
        and value["mem_total_bytes"] > 0
        and value["mem_available_bytes"] <= value["mem_total_bytes"]
        and value["swap_free_bytes"] <= value["swap_total_bytes"],
        f"{label} values are invalid",
    )
    parse_time(value.get("observed_at"), f"{label}.observed_at")
    return value


def validate_soak_preflight_fields(value):
    label = "release soak memory preflight"
    value = require_fields(value, {
        "status", "observed_at", "static_budget", "host",
        "unlimited_container_inventory", "checks", "pass", "finished_at",
    }, label)
    require(value.get("status") == "passed", f"{label} did not pass")
    observed = parse_time(value.get("observed_at"), f"{label}.observed_at")
    finished = parse_time(value.get("finished_at"), f"{label}.finished_at")
    require(
        observed <= finished
        and (finished - observed).total_seconds() <= SOAK_PREFLIGHT_MAX_SECONDS,
        f"{label} timeline is invalid or stale",
    )
    expected_budget = soak_static_memory_budget()
    require(
        exact_json_equal(value.get("static_budget"), expected_budget),
        f"{label} static budget differs",
    )
    host = require_fields(
        value.get("host"), SOAK_HOST_MEMORY_FIELDS | {
            "minimum_available_bytes", "checks", "pass",
        }, f"{label} host",
    )
    validate_soak_host_memory(
        {name: host.get(name) for name in SOAK_HOST_MEMORY_FIELDS},
        f"{label} host",
    )
    host_observed = parse_time(
        host.get("observed_at"), f"{label} host.observed_at",
    )
    expected_host_checks = {
        "available_at_least_minimum": (
            host["mem_available_bytes"] >= SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES
        ),
        "host_swap_disabled": (
            host["swap_total_bytes"] == 0 and host["swap_free_bytes"] == 0
        ),
    }
    require(
        host.get("minimum_available_bytes") == SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES
        and exact_json_equal(host.get("checks"), expected_host_checks)
        and all(expected_host_checks.values())
        and host.get("pass") is True,
        f"{label} host evidence is invalid",
    )
    inventory = require_fields(value.get("unlimited_container_inventory"), {
        "running_container_count", "unlimited_count", "unlimited",
        "informational_only", "observed_at",
    }, f"{label} unlimited container inventory")
    unlimited = inventory.get("unlimited")
    require(
        nonnegative_int(inventory.get("running_container_count"))
        and nonnegative_int(inventory.get("unlimited_count"))
        and isinstance(unlimited, list)
        and inventory["unlimited_count"] == len(unlimited)
        and inventory["unlimited_count"] <= inventory["running_container_count"]
        and inventory.get("informational_only") is True,
        f"{label} unlimited container inventory is invalid",
    )
    inventory_observed = parse_time(
        inventory.get("observed_at"), f"{label} inventory.observed_at",
    )
    require(
        observed <= host_observed <= inventory_observed <= finished,
        f"{label} observations are stale or out of order",
    )
    seen = set()
    for index, row in enumerate(unlimited):
        row = require_fields(row, {
            "id", "name", "memory_bytes", "memory_swap_bytes",
        }, f"{label} unlimited container {index}")
        require(
            re.fullmatch(r"[0-9a-f]{64}", row.get("id") or "") is not None
            and row["id"] not in seen
            and type(row.get("name")) is str and bool(row["name"])
            and row.get("memory_bytes") == 0
            and type(row.get("memory_swap_bytes")) is int,
            f"{label} unlimited container {index} is invalid",
        )
        seen.add(row["id"])
    checks = {
        "static_budget": expected_budget["pass"] is True,
        "host": host["pass"] is True,
        "inventory_recorded": inventory["informational_only"] is True,
    }
    require(
        exact_json_equal(value.get("checks"), checks)
        and all(checks.values())
        and value.get("pass") is True,
        f"{label} summary differs",
    )
    return value


def validate_soak_host_admission_fields(value, label):
    value = require_fields(value, SOAK_HOST_MEMORY_FIELDS | {
        "generation", "container", "phase", "minimum_available_bytes",
        "checks", "pass",
    }, label)
    validate_soak_host_memory(
        {name: value.get(name) for name in SOAK_HOST_MEMORY_FIELDS}, label,
    )
    expected = {
        "available_at_least_minimum": (
            value["mem_available_bytes"] >= SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES
        ),
        "host_swap_disabled": (
            value["swap_total_bytes"] == 0 and value["swap_free_bytes"] == 0
        ),
    }
    require(
        positive_int(value.get("generation"))
        and type(value.get("container")) is str and bool(value["container"])
        and value.get("phase") == "launch-admission"
        and value.get("minimum_available_bytes") == SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES
        and exact_json_equal(value.get("checks"), expected)
        and value.get("pass") is all(expected.values()),
        f"{label} is invalid",
    )
    return value


def expected_soak_warmup_contract():
    return {
        "probe_count": len(SOAK_WARMUP_PROBES),
        "service_identities": list(SOAK_WARMUP_SERVICE_IDENTITIES),
        "unique_services": list(SOAK_WARMUP_UNIQUE_SERVICES),
        "unique_service_count": len(SOAK_WARMUP_UNIQUE_SERVICES),
        "duplicate_probe_count": (
            len(SOAK_WARMUP_PROBES) - len(SOAK_WARMUP_UNIQUE_SERVICES)
        ),
        "round_one_expected": dict(SOAK_WARMUP_ROUND_ONE_EXPECTED),
        "round_two_expected": dict(SOAK_WARMUP_ROUND_TWO_EXPECTED),
        "second_round_expected_hit_delta": len(SOAK_WARMUP_PROBES),
        "cleanup_path": SOAK_WARMUP_CLEANUP_PATH,
        "cleanup_expected_retired_workers": (
            SOAK_WARMUP_EXPECTED_RETIRED_WORKERS
        ),
        "cleanup_max_seconds": SOAK_WARMUP_CLEANUP_MAX_SECONDS,
    }


def validate_parent_cgroup_events(value, label):
    value = require_fields(value, SOAK_PARENT_EVENT_FIELDS, label)
    events = require_fields(
        value.get("events"), SOAK_CGROUP_EVENT_FIELDS, f"{label} events",
    )
    require(
        value.get("version") == 2
        and value.get("path_relative") == SOAK_CGROUP_PARENT_RELATIVE
        and value.get("path_sha256") == hashlib.sha256(
            SOAK_CGROUP_PARENT_RELATIVE.encode(),
        ).hexdigest()
        and all(
            nonnegative_int(events.get(field))
            for field in SOAK_CGROUP_EVENT_FIELDS
        ),
        f"{label} is invalid",
    )
    parse_time(value.get("observed_at"), f"{label}.observed_at")
    return value


def validate_child_cgroup_absence(value, label):
    value = require_fields(value, SOAK_CHILD_CGROUP_ABSENCE_FIELDS, label)
    path = value.get("path_relative")
    parsed_path = PurePosixPath(path) if type(path) is str else None
    require(
        parsed_path is not None and not parsed_path.is_absolute()
        and parsed_path.as_posix() == path
        and all(part not in ("", ".", "..") for part in parsed_path.parts)
        and parsed_path.parent.as_posix() == SOAK_CGROUP_PARENT_RELATIVE
        and value.get("path_sha256") == hashlib.sha256(path.encode()).hexdigest()
        and type(value.get("absent")) is bool,
        f"{label} is invalid",
    )
    parse_time(value.get("observed_at"), f"{label}.observed_at")
    return value


def validate_soak_memory_lifecycle_fields(value, label):
    value = require_fields(value, SOAK_MEMORY_LIFECYCLE_FIELDS, label)
    validate_parent_cgroup_events(
        value.get("parent_events_baseline"), f"{label} parent baseline",
    )
    validate_child_cgroup_absence(
        value.get("child_cgroup_absence"), f"{label} child absence",
    )
    validate_parent_cgroup_events(
        value.get("parent_events_final"), f"{label} parent final",
    )
    deltas = require_fields(
        value.get("event_deltas"), SOAK_CGROUP_EVENT_FIELDS,
        f"{label} event deltas",
    )
    checks = require_fields(
        value.get("checks"), SOAK_MEMORY_LIFECYCLE_CHECK_FIELDS,
        f"{label} checks",
    )
    require(
        positive_int(value.get("generation"))
        and type(value.get("container")) is str and bool(value["container"])
        and re.fullmatch(r"[0-9a-f]{64}", value.get("container_id") or "")
        is not None
        and positive_int(value.get("init_pid"))
        and all(type(deltas.get(field)) is int for field in SOAK_CGROUP_EVENT_FIELDS)
        and all(type(item) is bool for item in checks.values())
        and type(value.get("pass")) is bool
        and nonnegative_number(value.get("observed_elapsed_seconds")),
        f"{label} is invalid",
    )
    parse_time(value.get("observed_at"), f"{label}.observed_at")
    return value


def validate_soak_memory_sample_fields(value, label):
    value = require_fields(value, SOAK_MEMORY_SAMPLE_FIELDS, label)
    require(
        positive_int(value.get("generation"))
        and re.fullmatch(
            rf"{value.get('generation')}-[1-9][0-9]*", value.get("sample_id") or "",
        ) is not None
        and value.get("phase") in SOAK_MEMORY_PHASES
        and type(value.get("container")) is str and bool(value["container"])
        and re.fullmatch(r"[0-9a-f]{64}", value.get("container_id") or "") is not None
        and positive_int(value.get("init_pid"))
        and nonnegative_number(value.get("elapsed_seconds")),
        f"{label} identity is invalid",
    )
    sample_observed = parse_time(value.get("timestamp"), f"{label}.timestamp")
    cgroup = require_fields(value.get("cgroup"), SOAK_CGROUP_MEMORY_FIELDS, f"{label} cgroup")
    path = cgroup.get("path_relative")
    expected_path = (
        f"{SOAK_CGROUP_PARENT_RELATIVE}/docker-{value.get('container_id')}.scope"
    )
    parsed_path = PurePosixPath(path) if type(path) is str else None
    require(
        cgroup.get("version") == 2
        and all(nonnegative_int(cgroup.get(name)) for name in {
            "current_bytes", "peak_bytes", "max_bytes", "swap_current_bytes",
            "swap_max_bytes",
        })
        and cgroup["current_bytes"] <= cgroup["peak_bytes"] <= cgroup["max_bytes"]
        and parsed_path is not None and not parsed_path.is_absolute()
        and parsed_path.as_posix() == path
        and all(part not in ("", ".", "..") for part in parsed_path.parts)
        and path == expected_path
        and cgroup.get("path_sha256") == hashlib.sha256(path.encode()).hexdigest(),
        f"{label} cgroup identity or counters are invalid",
    )
    for section, fields in (
        ("events", SOAK_CGROUP_EVENT_FIELDS),
        ("events_local", SOAK_CGROUP_EVENT_FIELDS),
        ("memory_stat", SOAK_CGROUP_STAT_FIELDS),
    ):
        counters = require_fields(cgroup.get(section), fields, f"{label} cgroup {section}")
        require(
            all(nonnegative_int(counters.get(name)) for name in fields),
            f"{label} cgroup {section} counters are invalid",
        )
    parent = value.get("parent_events_baseline")
    if value.get("phase") == "launch-baseline":
        validate_parent_cgroup_events(parent, f"{label} parent events baseline")
        require(
            PurePosixPath(cgroup["path_relative"]).parent.as_posix()
            == SOAK_CGROUP_PARENT_RELATIVE
            and parse_time(parent["observed_at"], f"{label} parent observed_at")
            <= parse_time(value["timestamp"], f"{label}.timestamp"),
            f"{label} parent events baseline is not bound to its child",
        )
    else:
        require(parent is None, f"{label} unexpectedly carries a parent baseline")
    host = validate_soak_host_memory(value.get("host"), f"{label} host")
    host_observed = parse_time(
        host.get("observed_at"), f"{label} host.observed_at",
    )
    require(
        0 <= (sample_observed - host_observed).total_seconds()
        <= SOAK_MEMORY_HOST_SAMPLE_MAX_AGE_SECONDS,
        f"{label} host observation is stale or follows the sample",
    )
    checks = require_mapping(value.get("checks"), f"{label} checks")
    require(
        SOAK_MEMORY_BASE_CHECK_FIELDS <= set(checks) <= SOAK_MEMORY_CHECK_FIELDS
        and all(type(item) is bool for item in checks.values())
        and type(value.get("pass")) is bool,
        f"{label} checks are invalid",
    )
    return value


def validate_soak_memory_analysis_fields(value, label):
    value = require_fields(value, SOAK_MEMORY_ANALYSIS_FIELDS, label)
    identity = require_fields(
        value.get("identity"), SOAK_MEMORY_ANALYSIS_IDENTITY_FIELDS,
        f"{label} identity",
    )
    path = identity.get("cgroup_path_relative")
    parsed_path = PurePosixPath(path) if type(path) is str else None
    phases = value.get("phases")
    require(
        positive_int(value.get("generation"))
        and positive_int(value.get("samples"))
        and isinstance(phases, list) and len(phases) == value["samples"]
        and all(type(phase) is str and phase in SOAK_MEMORY_PHASES for phase in phases)
        and type(identity.get("container")) is str and bool(identity["container"])
        and re.fullmatch(r"[0-9a-f]{64}", identity.get("container_id") or "") is not None
        and positive_int(identity.get("init_pid"))
        and parsed_path is not None and not parsed_path.is_absolute()
        and parsed_path.as_posix() == path
        and all(part not in ("", ".", "..") for part in parsed_path.parts)
        and identity.get("cgroup_path_sha256")
        == hashlib.sha256(path.encode()).hexdigest()
        and path == (
            f"{SOAK_CGROUP_PARENT_RELATIVE}/docker-"
            f"{identity.get('container_id')}.scope"
        )
        and nonnegative_int(value.get("peak_bytes"))
        and nonnegative_int(value.get("max_current_bytes"))
        and value["max_current_bytes"] <= value["peak_bytes"],
        f"{label} identity or counters are invalid",
    )
    for name in (
        "baseline_events", "final_events", "baseline_events_local",
        "final_events_local", "event_deltas", "event_local_deltas",
    ):
        counters = require_fields(
            value.get(name), SOAK_CGROUP_EVENT_FIELDS, f"{label} {name}",
        )
        require(
            all(nonnegative_int(counters.get(field)) for field in SOAK_CGROUP_EVENT_FIELDS),
            f"{label} {name} counters are invalid",
        )
    checks = require_fields(
        value.get("checks"), SOAK_MEMORY_ANALYSIS_CHECK_FIELDS,
        f"{label} checks",
    )
    require(
        all(type(item) is bool for item in checks.values())
        and type(value.get("pass")) is bool,
        f"{label} summary is invalid",
    )
    return value


def validate_soak_compiled_cache(value, label):
    value = require_fields(value, SOAK_COMPILED_CACHE_FIELDS, label)
    require(
        all(nonnegative_int(value.get(name)) for name in SOAK_COMPILED_CACHE_FIELDS)
        and value["maxBytes"] == SOAK_COMPILED_CACHE_MAX_BYTES
        and value["bytes"] <= value["maxBytes"]
        and value["activeCompiles"] <= value["maxActiveCompiles"],
        f"{label} is invalid",
    )
    return value


def validate_soak_warmup_fields(value, label):
    value = require_fields(value, {
        "contract", "rounds", "status", "pass", "compiler_processes",
        "state_volume_usage", "checks", "finished_at", "memory_sample_ids",
        "cleanup",
    }, label)
    contract = require_fields(
        value.get("contract"), SOAK_WARMUP_CONTRACT_FIELDS,
        f"{label} contract",
    )
    for name in ("round_one_expected", "round_two_expected"):
        expected = require_fields(
            contract.get(name), {"builds", "entries", "hits"},
            f"{label} contract {name}",
        )
        require(
            all(nonnegative_int(item) for item in expected.values()),
            f"{label} contract {name} is invalid",
        )
    require(
        exact_json_equal(contract, expected_soak_warmup_contract()),
        f"{label} contract differs",
    )
    rounds = value.get("rounds")
    require(isinstance(rounds, list) and len(rounds) == 2, f"{label} rounds are invalid")
    for index, row in enumerate(rounds):
        row = require_fields(
            row, {"round", "probes", "compiled_cache"}, f"{label} round {index + 1}",
        )
        probes = row.get("probes")
        require(
            positive_int(row.get("round"))
            and row.get("round") == index + 1
            and isinstance(probes, list) and len(probes) == len(SOAK_WARMUP_PROBE_NAMES),
            f"{label} round {index + 1} is invalid",
        )
        for probe_index, probe in enumerate(probes):
            probe = require_fields(
                probe, {"name", "service", "path", "status", "latency_ms"},
                f"{label} round {index + 1} probe {probe_index}",
            )
            expected_name, expected_service, expected_path = SOAK_WARMUP_PROBES[
                probe_index
            ]
            require(
                probe.get("name") == expected_name
                and probe.get("service") == expected_service
                and probe.get("path") == expected_path
                and "force=1" in expected_path
                and probe.get("status") == 200
                and nonnegative_number(probe.get("latency_ms")),
                f"{label} round {index + 1} probe {probe_index} is invalid",
            )
        validate_soak_compiled_cache(
            row.get("compiled_cache"), f"{label} round {index + 1} compiled cache",
        )
    cleanup = require_fields(value.get("cleanup"), {
        "path", "expected_retired_workers", "status", "retired_workers",
        "started_at", "finished_at", "latency_ms", "runtime_before",
        "runtime_after", "processes_after", "processes_observed_at",
        "process_memory_sample_id",
        "started_elapsed_seconds", "finished_elapsed_seconds",
    }, f"{label} cleanup")
    require(
        cleanup.get("path") == SOAK_WARMUP_CLEANUP_PATH
        and cleanup.get("expected_retired_workers")
        == SOAK_WARMUP_EXPECTED_RETIRED_WORKERS
        and cleanup.get("status") == 200
        and nonnegative_int(cleanup.get("retired_workers"))
        and nonnegative_number(cleanup.get("latency_ms"))
        and cleanup["latency_ms"] <= SOAK_WARMUP_CLEANUP_MAX_SECONDS * 1000
        and nonnegative_number(cleanup.get("started_elapsed_seconds"))
        and nonnegative_number(cleanup.get("finished_elapsed_seconds"))
        and cleanup["started_elapsed_seconds"]
        <= cleanup["finished_elapsed_seconds"]
        and re.fullmatch(
            r"\d+-\d+", cleanup.get("process_memory_sample_id") or "",
        ) is not None,
        f"{label} cleanup summary is invalid",
    )
    cleanup_started = parse_time(
        cleanup.get("started_at"), f"{label} cleanup started_at",
    )
    cleanup_finished = parse_time(
        cleanup.get("finished_at"), f"{label} cleanup finished_at",
    )
    processes_observed = parse_time(
        cleanup.get("processes_observed_at"),
        f"{label} cleanup processes_observed_at",
    )
    require(
        cleanup_started <= processes_observed <= cleanup_finished
        and abs(
            (cleanup_finished - cleanup_started).total_seconds() * 1000
            - cleanup["latency_ms"]
        ) <= 5
        and abs(
            (
                cleanup["finished_elapsed_seconds"]
                - cleanup["started_elapsed_seconds"]
            ) * 1000 - cleanup["latency_ms"]
        ) <= 5,
        f"{label} cleanup timeline is invalid",
    )
    for phase in ("runtime_before", "runtime_after"):
        runtime = require_fields(
            cleanup.get(phase), SOAK_RUNTIME_METRIC_FIELDS,
            f"{label} cleanup {phase}",
        )
        for name in (
            "activeUserWorkersCount", "retiredUserWorkersCount",
            "handledRequestsCount", "receivedRequestsCount",
        ):
            require(
                nonnegative_int(runtime.get(name)),
                f"{label} cleanup {phase} {name} is invalid",
            )
        require(
            runtime["activeUserWorkersCount"]
            <= SOAK_ACTIVE_USER_WORKER_HIGH_WATER_LIMIT
            and runtime["handledRequestsCount"]
            <= runtime["receivedRequestsCount"],
            f"{label} cleanup {phase} worker/request counts are invalid",
        )
        for heap_name in ("eventWorkerHeapStats", "mainWorkerHeapStats"):
            heap = require_fields(
                runtime.get(heap_name), SOAK_HEAP_STATS_FIELDS,
                f"{label} cleanup {phase} {heap_name}",
            )
            require(
                all(
                    nonnegative_int(heap.get(field))
                    for field in SOAK_HEAP_STATS_FIELDS
                )
                and heap["usedHeapSize"]
                <= heap["totalHeapSize"] <= heap["heapSizeLimit"]
                and heap["usedGlobalHandlesSize"]
                <= heap["totalGlobalHandlesSize"],
                f"{label} cleanup {phase} {heap_name} is invalid",
            )
        validate_soak_compiled_cache(
            runtime.get("compiledCache"),
            f"{label} cleanup {phase} compiled cache",
        )
    processes = require_fields(
        cleanup.get("processes_after"), SOAK_PROCESS_SNAPSHOT_FIELDS,
        f"{label} cleanup processes_after",
    )
    require(
        all(
            nonnegative_int(processes.get(field))
            for field in ("count", "worker_uid_65532", "rss_bytes", "zombies")
        )
        and isinstance(processes.get("zombie_processes"), list)
        and processes["zombies"] == len(processes["zombie_processes"])
        and isinstance(processes.get("reaped_during_sample_pids"), list),
        f"{label} cleanup process inventory is invalid",
    )
    for index, process in enumerate(processes["zombie_processes"]):
        require_fields(
            process, SOAK_ZOMBIE_PROCESS_FIELDS,
            f"{label} cleanup zombie {index}",
        )
    compiler = require_fields(
        value.get("compiler_processes"), {"count", "processes", "observed_at"},
        f"{label} compiler processes",
    )
    require(
        nonnegative_int(compiler.get("count"))
        and isinstance(compiler.get("processes"), list)
        and compiler["count"] == len(compiler["processes"]),
        f"{label} compiler process inventory is invalid",
    )
    parse_time(compiler.get("observed_at"), f"{label} compiler processes observed_at")
    for index, process in enumerate(compiler["processes"]):
        require_fields(process, {
            "pid", "ppid", "uid", "stat", "executable", "arguments_sha256",
        }, f"{label} compiler process {index}")
    require_fields(
        value.get("memory_sample_ids"), {"before", "after"},
        f"{label} memory sample ids",
    )
    checks = require_fields(value.get("checks"), SOAK_RAW_WARMUP_CHECK_FIELDS, f"{label} checks")
    require(
        all(type(item) is bool for item in checks.values())
        and type(value.get("pass")) is bool
        and value.get("status") in {"running", "passed", "failed"},
        f"{label} summary is invalid",
    )
    parse_time(value.get("finished_at"), f"{label}.finished_at")
    return value


def digest(path):
    data = b"symlink\0" + os.readlink(path).encode() if path.is_symlink() else path.read_bytes()
    return hashlib.sha256(data).hexdigest()


def snapshot_digest(values):
    encoded = json.dumps(values, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _source_paths(root):
    """Return the exact file/symlink set and every directory needed to reach it."""
    root = Path(root).absolute()
    selected = {
        root / name for name in (
            "go.mod", "go.sum", "Dockerfile", ".dockerignore", "compose.yaml",
            *STABLE_RELEASE_DOCUMENTS,
        )
    }
    for name in ("cmd", "internal", "engine", "integration/functions", "scripts"):
        base = root / name
        if base.exists() or base.is_symlink():
            selected.add(base)
            if not base.is_symlink():
                selected.update(
                    path for path in base.rglob("*")
                    if "__pycache__" not in path.parts
                )
    require(
        all(path.exists() or path.is_symlink() for path in selected),
        "source snapshot inputs are missing",
    )
    expanded = {root}
    for path in selected:
        current = path
        while True:
            expanded.add(current)
            if current == root:
                break
            require(root in current.parents, f"source snapshot path escapes workspace: {path}")
            current = current.parent
    return expanded


def _source_record(path):
    """Capture type, executable/traversal mode, and content without following links."""
    try:
        before = path.lstat()
        mode = stat.S_IMODE(before.st_mode)
        if stat.S_ISREG(before.st_mode):
            descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            try:
                opened = os.fstat(descriptor)
                require(
                    stat.S_ISREG(opened.st_mode)
                    and (opened.st_dev, opened.st_ino)
                    == (before.st_dev, before.st_ino),
                    f"source changed before capture: {path}",
                )
                digest_value = hashlib.sha256()
                while True:
                    block = os.read(descriptor, 1024 * 1024)
                    if not block:
                        break
                    digest_value.update(block)
                after_open = os.fstat(descriptor)
            finally:
                os.close(descriptor)
            after = path.lstat()
            require(
                (after_open.st_dev, after_open.st_ino, after_open.st_size,
                 after_open.st_mtime_ns, stat.S_IMODE(after_open.st_mode))
                == (opened.st_dev, opened.st_ino, opened.st_size,
                    opened.st_mtime_ns, mode)
                and (after.st_dev, after.st_ino, after.st_size,
                     after.st_mtime_ns, stat.S_IMODE(after.st_mode))
                == (before.st_dev, before.st_ino, before.st_size,
                    before.st_mtime_ns, mode),
                f"source changed while captured: {path}",
            )
            return {
                "kind": "regular", "mode": mode,
                "sha256": digest_value.hexdigest(),
            }
        if stat.S_ISLNK(before.st_mode):
            target = os.readlink(path)
            after = path.lstat()
            require(
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                 stat.S_IMODE(after.st_mode))
                == (before.st_dev, before.st_ino, before.st_size,
                    before.st_mtime_ns, mode),
                f"source symlink changed while captured: {path}",
            )
            target_bytes = os.fsencode(target)
            return {
                "kind": "symlink", "mode": mode,
                "sha256": hashlib.sha256(b"symlink\0" + target_bytes).hexdigest(),
                "target_sha256": hashlib.sha256(target_bytes).hexdigest(),
            }
        if stat.S_ISDIR(before.st_mode):
            after = path.lstat()
            require(
                (after.st_dev, after.st_ino, stat.S_IMODE(after.st_mode))
                == (before.st_dev, before.st_ino, mode),
                f"source directory changed while captured: {path}",
            )
            return {"kind": "directory", "mode": mode}
    except OSError as error:
        raise GateFailure(f"cannot capture source identity {path}: {error}") from error
    raise GateFailure(f"source snapshot contains an unsupported file type: {path}")


def validate_source_inventory(value, label="source inventory"):
    require(type(value) is dict and bool(value), f"{label} is missing")
    require("." in value, f"{label} does not bind the workspace root directory")
    for name, record in value.items():
        require(type(name) is str and bool(name), f"{label} path is invalid")
        if name == ".":
            require(record.get("kind") == "directory" if type(record) is dict else False,
                    f"{label} workspace root record is invalid")
        else:
            pure = PurePosixPath(name)
            require(
                not pure.is_absolute() and ".." not in pure.parts
                and "." not in pure.parts and pure.as_posix() == name,
                f"{label} path is not canonical: {name}",
            )
        require(type(record) is dict, f"{label} record is invalid: {name}")
        kind = record.get("kind")
        expected_fields = {
            "regular": {"kind", "mode", "sha256"},
            "symlink": {"kind", "mode", "sha256", "target_sha256"},
            "directory": {"kind", "mode"},
        }.get(kind)
        require(expected_fields is not None and set(record) == expected_fields,
                f"{label} record fields are invalid: {name}")
        require(type(record["mode"]) is int and 0 <= record["mode"] <= 0o7777,
                f"{label} mode is invalid: {name}")
        if kind != "directory":
            require(type(record["sha256"]) is str
                    and re.fullmatch(r"[0-9a-f]{64}", record["sha256"]),
                    f"{label} content hash is invalid: {name}")
        if kind == "symlink":
            require(type(record["target_sha256"]) is str
                    and re.fullmatch(r"[0-9a-f]{64}", record["target_sha256"]),
                    f"{label} symlink target hash is invalid: {name}")
        if name != ".":
            parent = PurePosixPath(name).parent.as_posix()
            parent = "." if parent == "." else parent
            require(parent in value and value[parent].get("kind") == "directory",
                    f"{label} parent directory is missing: {name}")
    return value


def source_content_hashes(source_inventory):
    validate_source_inventory(source_inventory)
    return {
        name: record["sha256"]
        for name, record in source_inventory.items()
        if record["kind"] != "directory"
    }


def source_snapshot(root=ROOT):
    root = Path(root).absolute()
    before_paths = _source_paths(root)
    inventory = {
        "." if path == root else path.relative_to(root).as_posix(): _source_record(path)
        for path in sorted(before_paths)
    }
    after_paths = _source_paths(root)
    require(before_paths == after_paths, "source path inventory changed while captured")
    return validate_source_inventory(inventory)


def display_path(path, root=ROOT):
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path.resolve())


def resolve_path(value, root=ROOT):
    path = Path(value)
    return (root / path).resolve() if not path.is_absolute() else path.resolve()


def require_within(path, parent, label):
    try:
        path.resolve().relative_to(parent.resolve())
    except ValueError as error:
        raise GateFailure(f"{label} escapes {parent}: {path}") from error


def artifact_record(path, root=ROOT):
    require(path.exists(), f"evidence artifact is missing: {path}")
    require(path.is_file() and not path.is_symlink(), f"evidence artifact is not a regular file: {path}")
    stat = path.stat()
    return {
        "path": display_path(path, root),
        "sha256": digest(path),
        "size_bytes": stat.st_size,
        "mtime": utc_now(stat.st_mtime),
        "mtime_ns": stat.st_mtime_ns,
    }


def _renameat2(source_directory, source, target_directory, target, flags):
    function = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(function is not None, "renameat2 is unavailable")
    function.argtypes = [
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
        ctypes.c_uint,
    ]
    function.restype = ctypes.c_int
    result = function(
        source_directory, os.fsencode(source), target_directory,
        os.fsencode(target), flags,
    )
    if result != 0:
        error_number = ctypes.get_errno()
        raise OSError(error_number, os.strerror(error_number), target)


def atomic_json(path, value):
    """Durably publish JSON while preserving every displaced pathname inode.

    A same-UID writer can replace a pathname between any stat and unlink call.
    This writer therefore never unlinks a named inode.  renameat2 either moves
    a new file into an absent destination or atomically exchanges it with an
    existing destination, leaving the displaced inode at the unique temporary
    name as non-authoritative forensic residue.
    """
    path = Path(path)
    require(path.name not in {"", ".", ".."}, "JSON output name is invalid")
    path.parent.mkdir(parents=True, exist_ok=True)
    parent = path.parent.absolute()
    require(
        parent.resolve(strict=True) == parent and parent.is_dir()
        and not parent.is_symlink(),
        "JSON output parent is not a real directory",
    )
    parent_flags = (
        os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        | getattr(os, "O_DIRECTORY", 0)
    )
    descriptor = None
    temporary_descriptor = None
    temporary_name = None
    try:
        directory_before = os.stat(parent, follow_symlinks=False)
        descriptor = os.open(parent, parent_flags)
        directory_info = os.fstat(descriptor)
        path_directory_info = os.stat(parent, follow_symlinks=False)
        require(
            stat.S_ISDIR(directory_before.st_mode)
            and stat.S_ISDIR(directory_info.st_mode)
            and stat.S_ISDIR(path_directory_info.st_mode)
            and (directory_before.st_dev, directory_before.st_ino)
            == (directory_info.st_dev, directory_info.st_ino)
            and (directory_info.st_dev, directory_info.st_ino)
            == (path_directory_info.st_dev, path_directory_info.st_ino),
            "JSON output parent identity differs",
        )
        try:
            original = os.stat(
                path.name, dir_fd=descriptor, follow_symlinks=False,
            )
        except FileNotFoundError:
            original = None
        if original is not None:
            require(stat.S_ISREG(original.st_mode),
                    "JSON output target is not a regular file")

        # Before attempting to publish a rejection, move any record that is
        # not already rejected out of the authoritative pathname.  This keeps
        # an old approval from surviving ENOSPC/crash while preserving bytes.
        rejection = type(value) is dict and value.get("admission") == "rejected"
        already_rejected = False
        if rejection and original is not None:
            existing_descriptor = os.open(
                path.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=descriptor,
            )
            try:
                opened = os.fstat(existing_descriptor)
                require(
                    (opened.st_dev, opened.st_ino)
                    == (original.st_dev, original.st_ino)
                    and stat.S_ISREG(opened.st_mode),
                    "JSON output target changed before rejection invalidation",
                )
                chunks = []
                total = 0
                while True:
                    block = os.read(existing_descriptor, 1024 * 1024)
                    if not block:
                        break
                    total += len(block)
                    require(total <= 16 * 1024 * 1024,
                            "existing JSON output is unreasonably large")
                    chunks.append(block)
                after_read = os.fstat(existing_descriptor)
                require(
                    (after_read.st_dev, after_read.st_ino, after_read.st_size,
                     after_read.st_mtime_ns)
                    == (opened.st_dev, opened.st_ino, opened.st_size,
                        opened.st_mtime_ns),
                    "JSON output target changed while read",
                )
            finally:
                os.close(existing_descriptor)
            try:
                existing_value = json.loads(b"".join(chunks).decode())
            except (UnicodeError, json.JSONDecodeError):
                existing_value = None
            already_rejected = (
                type(existing_value) is dict
                and existing_value.get("admission") == "rejected"
            )
            if not already_rejected:
                quarantine = (
                    f".{path.name}.{uuid.uuid4().hex}.invalidated"
                )
                _renameat2(
                    descriptor, path.name, descriptor, quarantine,
                    RENAME_NOREPLACE,
                )
                os.fsync(descriptor)
                original = None

        payload = (
            json.dumps(value, indent=2, sort_keys=True, allow_nan=False)
            + "\n"
        ).encode()
        for _attempt in range(128):
            candidate = f".{path.name}.{uuid.uuid4().hex}.tmp"
            try:
                temporary_descriptor = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
                    | os.O_NOFOLLOW,
                    0o600, dir_fd=descriptor,
                )
            except FileExistsError:
                continue
            temporary_name = candidate
            break
        require(temporary_descriptor is not None and temporary_name is not None,
                "could not allocate a unique JSON output inode")
        temporary_info = os.fstat(temporary_descriptor)
        require(stat.S_ISREG(temporary_info.st_mode)
                and temporary_info.st_nlink == 1,
                "JSON temporary output is not a private regular file")
        temporary_identity = (temporary_info.st_dev, temporary_info.st_ino)
        written = 0
        while written < len(payload):
            count = os.write(temporary_descriptor, payload[written:])
            require(count > 0, "JSON output write made no progress")
            written += count
        os.fchmod(temporary_descriptor, 0o644)
        os.fsync(temporary_descriptor)
        after_write = os.fstat(temporary_descriptor)
        require(
            (after_write.st_dev, after_write.st_ino) == temporary_identity
            and stat.S_ISREG(after_write.st_mode)
            and after_write.st_size == len(payload),
            "JSON temporary output changed while written",
        )
        os.close(temporary_descriptor)
        temporary_descriptor = None

        directory_after = os.stat(parent, follow_symlinks=False)
        require(
            parent.resolve(strict=True) == parent
            and (directory_after.st_dev, directory_after.st_ino)
            == (directory_info.st_dev, directory_info.st_ino),
            "JSON output parent changed before publication",
        )
        try:
            current = os.stat(
                path.name, dir_fd=descriptor, follow_symlinks=False,
            )
        except FileNotFoundError:
            current = None
        if original is None:
            require(current is None,
                    "JSON output target appeared before publication")
            _renameat2(
                descriptor, temporary_name, descriptor, path.name,
                RENAME_NOREPLACE,
            )
        else:
            require(
                current is not None and stat.S_ISREG(current.st_mode)
                and (current.st_dev, current.st_ino)
                == (original.st_dev, original.st_ino),
                "JSON output target changed before publication",
            )
            _renameat2(
                descriptor, temporary_name, descriptor, path.name,
                RENAME_EXCHANGE,
            )
        published = os.stat(
            path.name, dir_fd=descriptor, follow_symlinks=False,
        )
        require(
            stat.S_ISREG(published.st_mode)
            and (published.st_dev, published.st_ino) == temporary_identity,
            "published JSON output identity differs",
        )
        os.fsync(descriptor)
        final_directory = os.stat(parent, follow_symlinks=False)
        final_published = os.stat(
            path.name, dir_fd=descriptor, follow_symlinks=False,
        )
        require(
            stat.S_ISDIR(final_directory.st_mode)
            and (final_directory.st_dev, final_directory.st_ino)
            == (directory_info.st_dev, directory_info.st_ino)
            and stat.S_ISREG(final_published.st_mode)
            and (final_published.st_dev, final_published.st_ino)
            == temporary_identity,
            "published JSON output or parent identity changed",
        )
    except BaseException as error:
        raise GateFailure(
            f"could not durably publish JSON output: {error}"
        ) from error
    finally:
        if temporary_descriptor is not None:
            os.close(temporary_descriptor)
        # Named pending, invalidated, and exchanged inodes are intentionally
        # retained.  A stat/unlink cleanup sequence could delete a same-UID
        # replacement placed between those two syscalls.
        if descriptor is not None:
            os.close(descriptor)


def lifecycle_lock_path():
    return REPORTS / LIFECYCLE_LOCK_NAME


class LifecycleLock:
    __slots__ = (
        "descriptor", "reports_descriptor", "root_descriptor",
        "root_path", "root_identity", "reports_name", "reports_identity",
        "lock_identity",
    )

    def __init__(
        self, descriptor, reports_descriptor, root_descriptor,
        root_path, root_identity, reports_name, reports_identity,
        lock_identity,
    ):
        self.descriptor = descriptor
        self.reports_descriptor = reports_descriptor
        self.root_descriptor = root_descriptor
        self.root_path = root_path
        self.root_identity = root_identity
        self.reports_name = reports_name
        self.reports_identity = reports_identity
        self.lock_identity = lock_identity


class BuildxState:
    __slots__ = (
        "descriptor", "name", "path", "run_id", "parent",
        "directory", "initial_inventory",
    )

    def __init__(
        self, descriptor, name, path, run_id, parent, directory,
        initial_inventory,
    ):
        self.descriptor = descriptor
        self.name = name
        self.path = path
        self.run_id = run_id
        self.parent = parent
        self.directory = directory
        self.initial_inventory = initial_inventory


def _buildx_node(path, metadata, kind):
    return {
        "path": str(path), "type": kind,
        "uid": metadata.st_uid, "gid": metadata.st_gid,
        "mode": format(stat.S_IMODE(metadata.st_mode), "04o"),
        "device": metadata.st_dev, "inode": metadata.st_ino,
    }


def _buildx_metadata_tuple(metadata):
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_mode,
        metadata.st_uid, metadata.st_gid, metadata.st_nlink,
        metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns,
    )


def _buildx_inventory(descriptor):
    entries = {}
    totals = {"entries": 0, "bytes": 0}

    def capture(directory_descriptor, prefix):
        directory_before = os.fstat(directory_descriptor)
        require(
            stat.S_ISDIR(directory_before.st_mode)
            and directory_before.st_uid == os.geteuid()
            and stat.S_IMODE(directory_before.st_mode) & 0o022 == 0,
            "formal Buildx state contains an unsafe directory",
        )
        try:
            names = sorted(os.listdir(directory_descriptor))
        except OSError as error:
            raise GateFailure(
                f"formal Buildx state directory could not be listed: {error}"
            ) from error
        for name in names:
            require(
                type(name) is str and name not in ("", ".", "..")
                and "/" not in name and "\x00" not in name,
                "formal Buildx state entry name is invalid",
            )
            relative = name if not prefix else f"{prefix}/{name}"
            pure = PurePosixPath(relative)
            require(
                not pure.is_absolute() and ".." not in pure.parts
                and pure.as_posix() == relative and relative not in entries,
                "formal Buildx state entry path is invalid",
            )
            try:
                before = os.stat(
                    name, dir_fd=directory_descriptor,
                    follow_symlinks=False,
                )
            except OSError as error:
                raise GateFailure(
                    f"formal Buildx state entry could not be inspected: {relative}: {error}"
                ) from error
            require(
                before.st_uid == os.geteuid()
                and stat.S_IMODE(before.st_mode) & 0o022 == 0,
                f"formal Buildx state entry has unsafe ownership or mode: {relative}",
            )
            totals["entries"] += 1
            require(
                totals["entries"] <= BUILDX_MAX_ENTRIES,
                "formal Buildx state entry limit was exceeded",
            )
            if stat.S_ISDIR(before.st_mode):
                flags = (
                    os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
                    | getattr(os, "O_DIRECTORY", 0)
                )
                try:
                    child = os.open(name, flags, dir_fd=directory_descriptor)
                except OSError as error:
                    raise GateFailure(
                        f"formal Buildx state directory could not be opened: {relative}: {error}"
                    ) from error
                try:
                    opened = os.fstat(child)
                    require(
                        stat.S_ISDIR(opened.st_mode)
                        and (opened.st_dev, opened.st_ino)
                        == (before.st_dev, before.st_ino),
                        f"formal Buildx state directory changed before capture: {relative}",
                    )
                    entries[relative] = {
                        "kind": "directory",
                        "uid": opened.st_uid, "gid": opened.st_gid,
                        "mode": format(stat.S_IMODE(opened.st_mode), "04o"),
                        "device": opened.st_dev, "inode": opened.st_ino,
                    }
                    capture(child, relative)
                    opened_after = os.fstat(child)
                finally:
                    os.close(child)
                named_after = os.stat(
                    name, dir_fd=directory_descriptor,
                    follow_symlinks=False,
                )
                require(
                    _buildx_metadata_tuple(opened_after)
                    == _buildx_metadata_tuple(opened)
                    and _buildx_metadata_tuple(named_after)
                    == _buildx_metadata_tuple(before),
                    f"formal Buildx state directory changed during capture: {relative}",
                )
            elif stat.S_ISREG(before.st_mode):
                require(
                    before.st_nlink == 1,
                    f"formal Buildx state file has multiple links: {relative}",
                )
                try:
                    child = os.open(
                        name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                        dir_fd=directory_descriptor,
                    )
                except OSError as error:
                    raise GateFailure(
                        f"formal Buildx state file could not be opened: {relative}: {error}"
                    ) from error
                digest_value = hashlib.sha256()
                size = 0
                try:
                    opened = os.fstat(child)
                    require(
                        stat.S_ISREG(opened.st_mode)
                        and opened.st_nlink == 1
                        and (opened.st_dev, opened.st_ino)
                        == (before.st_dev, before.st_ino),
                        f"formal Buildx state file changed before capture: {relative}",
                    )
                    while True:
                        block = os.read(child, 1024 * 1024)
                        if not block:
                            break
                        size += len(block)
                        totals["bytes"] += len(block)
                        require(
                            totals["bytes"] <= BUILDX_MAX_FILE_BYTES,
                            "formal Buildx state byte limit was exceeded",
                        )
                        digest_value.update(block)
                    opened_after = os.fstat(child)
                finally:
                    os.close(child)
                named_after = os.stat(
                    name, dir_fd=directory_descriptor,
                    follow_symlinks=False,
                )
                require(
                    size == opened.st_size
                    and _buildx_metadata_tuple(opened_after)
                    == _buildx_metadata_tuple(opened)
                    and _buildx_metadata_tuple(named_after)
                    == _buildx_metadata_tuple(before),
                    f"formal Buildx state file changed during capture: {relative}",
                )
                entries[relative] = {
                    "kind": "regular",
                    "uid": opened.st_uid, "gid": opened.st_gid,
                    "mode": format(stat.S_IMODE(opened.st_mode), "04o"),
                    "device": opened.st_dev, "inode": opened.st_ino,
                    "size_bytes": size, "sha256": digest_value.hexdigest(),
                }
            else:
                raise GateFailure(
                    f"formal Buildx state contains an unsupported node: {relative}"
                )
        directory_after = os.fstat(directory_descriptor)
        try:
            names_after = sorted(os.listdir(directory_descriptor))
        except OSError as error:
            raise GateFailure(
                f"formal Buildx state directory could not be re-listed: {error}"
            ) from error
        require(
            names_after == names
            and _buildx_metadata_tuple(directory_after)
            == _buildx_metadata_tuple(directory_before),
            "formal Buildx state directory changed during capture",
        )

    capture(descriptor, "")
    ordered = {name: entries[name] for name in sorted(entries)}
    return {
        "schema": BUILDX_INVENTORY_SCHEMA,
        "entry_count": totals["entries"],
        "total_file_bytes": totals["bytes"],
        "entries": ordered,
        "sha256": snapshot_digest(ordered),
    }


def _assert_buildx_state_binding(state, lifecycle_lock):
    require(
        isinstance(state, BuildxState)
        and isinstance(lifecycle_lock, LifecycleLock)
        and state.descriptor >= 0,
        "formal Buildx state binding is missing",
    )
    root = os.stat(lifecycle_lock.root_path, follow_symlinks=False)
    reports_fd = os.fstat(lifecycle_lock.reports_descriptor)
    reports_named = os.stat(
        lifecycle_lock.reports_name,
        dir_fd=lifecycle_lock.root_descriptor, follow_symlinks=False,
    )
    held = os.fstat(state.descriptor)
    named = os.stat(
        state.name, dir_fd=lifecycle_lock.reports_descriptor,
        follow_symlinks=False,
    )
    require(
        stat.S_ISDIR(root.st_mode)
        and (root.st_dev, root.st_ino) == lifecycle_lock.root_identity
        and stat.S_ISDIR(reports_fd.st_mode)
        and (reports_fd.st_dev, reports_fd.st_ino)
        == lifecycle_lock.reports_identity
        and (reports_named.st_dev, reports_named.st_ino)
        == lifecycle_lock.reports_identity
        and stat.S_ISDIR(held.st_mode)
        and (held.st_dev, held.st_ino)
        == (named.st_dev, named.st_ino)
        == (state.directory["device"], state.directory["inode"])
        and held.st_uid == os.geteuid()
        and stat.S_IMODE(held.st_mode) == 0o700,
        "formal Buildx state path changed or is unsafe",
    )
    try:
        resolved = state.path.resolve(strict=True)
    except OSError as error:
        raise GateFailure(
            f"formal Buildx state path could not be resolved: {error}"
        ) from error
    require(resolved == state.path, "formal Buildx state path resolves elsewhere")
    return held


def create_buildx_state(lifecycle_lock, run_id):
    path = release_host_runtime.buildx_config_path(REPORTS.parent, run_id)
    require(
        path.parent == REPORTS.resolve(),
        "formal Buildx state parent differs from the release reports directory",
    )
    name = path.name
    descriptor = None
    created = False
    try:
        reports = os.fstat(lifecycle_lock.reports_descriptor)
        require(
            stat.S_ISDIR(reports.st_mode)
            and (reports.st_dev, reports.st_ino)
            == lifecycle_lock.reports_identity
            and reports.st_uid == os.geteuid()
            and reports.st_mode & 0o022 == 0,
            "formal Buildx state parent is unsafe",
        )
        try:
            os.mkdir(
                name, mode=0o700,
                dir_fd=lifecycle_lock.reports_descriptor,
            )
            created = True
        except FileExistsError as error:
            raise GateFailure(
                f"formal Buildx state path already exists: {path}"
            ) from error
        flags = (
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
            | getattr(os, "O_DIRECTORY", 0)
        )
        descriptor = os.open(
            name, flags, dir_fd=lifecycle_lock.reports_descriptor,
        )
        directory = os.fstat(descriptor)
        named = os.stat(
            name, dir_fd=lifecycle_lock.reports_descriptor,
            follow_symlinks=False,
        )
        require(
            stat.S_ISDIR(directory.st_mode)
            and (directory.st_dev, directory.st_ino)
            == (named.st_dev, named.st_ino)
            and directory.st_uid == os.geteuid()
            and stat.S_IMODE(directory.st_mode) == 0o700,
            "formal Buildx state directory is unsafe",
        )
        parent_record = _buildx_node(path.parent, reports, "directory")
        directory_record = _buildx_node(path, directory, "directory")
        initial = _buildx_inventory(descriptor)
        require(
            initial["entry_count"] == 0
            and initial["total_file_bytes"] == 0
            and initial["entries"] == {},
            "formal Buildx state directory is not initially empty",
        )
        state = BuildxState(
            descriptor, name, path, run_id, parent_record,
            directory_record, initial,
        )
        _assert_buildx_state_binding(state, lifecycle_lock)
        os.fsync(descriptor)
        os.fsync(lifecycle_lock.reports_descriptor)
        return state
    except BaseException as error:
        if descriptor is not None:
            os.close(descriptor)
        # A created path is deliberately retained on every failure.  Deleting
        # by pathname could remove a same-UID replacement introduced after the
        # last identity check.
        if isinstance(error, (GateFailure, KeyboardInterrupt, SystemExit)):
            raise
        action = "created" if created else "opened"
        raise GateFailure(
            f"formal Buildx state could not be safely {action}: {error}"
        ) from error


def finish_buildx_state(state, lifecycle_lock):
    _assert_buildx_state_binding(state, lifecycle_lock)
    final_inventory = _buildx_inventory(state.descriptor)
    _assert_buildx_state_binding(state, lifecycle_lock)
    require(
        final_inventory["entry_count"] > 0
        and final_inventory["entries"].get(".lock", {}).get("kind")
        == "regular"
        and final_inventory["entries"][".lock"].get("size_bytes") == 0
        and final_inventory["entries"][".lock"].get("sha256")
        == hashlib.sha256(b"").hexdigest()
        and final_inventory["entries"].get("activity", {}).get("kind")
        == "directory"
        and final_inventory["entries"].get("activity/default", {}).get("kind")
        == "regular"
        and final_inventory["entries"]["activity/default"].get("size_bytes", 0)
        > 0
        and final_inventory["entries"].get("defaults", {}).get("kind")
        == "directory"
        and final_inventory["entries"].get("instances", {}).get("kind")
        == "directory",
        "formal Buildx state does not prove Buildx initialization",
    )
    return {
        "schema": BUILDX_STATE_SCHEMA,
        "run_id": state.run_id, "name": state.name,
        "path": str(state.path), "builder": "default",
        "parent": state.parent, "directory": state.directory,
        "initial_inventory": state.initial_inventory,
        "final_inventory": final_inventory,
        "limits": {
            "max_entries": BUILDX_MAX_ENTRIES,
            "max_file_bytes": BUILDX_MAX_FILE_BYTES,
        },
        "disposition": "preserved_for_independent_verification",
    }


def close_buildx_state(state):
    if state is not None and state.descriptor >= 0:
        os.close(state.descriptor)
        state.descriptor = -1


def _validate_buildx_inventory(value, label):
    value = require_mapping(value, label)
    require(
        set(value) == {
            "schema", "entry_count", "total_file_bytes", "entries", "sha256",
        }
        and value.get("schema") == BUILDX_INVENTORY_SCHEMA,
        f"{label} fields differ",
    )
    entries = require_mapping(value.get("entries"), f"{label} entries")
    require(
        list(entries) == sorted(entries)
        and type(value.get("entry_count")) is int
        and value["entry_count"] == len(entries)
        and value["entry_count"] <= BUILDX_MAX_ENTRIES
        and type(value.get("total_file_bytes")) is int
        and 0 <= value["total_file_bytes"] <= BUILDX_MAX_FILE_BYTES,
        f"{label} counts are invalid",
    )
    total_bytes = 0
    for name, record in entries.items():
        pure = PurePosixPath(name)
        require(
            type(name) is str and name
            and not pure.is_absolute() and ".." not in pure.parts
            and pure.as_posix() == name,
            f"{label} entry path is invalid",
        )
        record = require_mapping(record, f"{label} entry {name}")
        common = {"kind", "uid", "gid", "mode", "device", "inode"}
        kind = record.get("kind")
        fields = common | (
            {"size_bytes", "sha256"} if kind == "regular" else set()
        )
        require(
            kind in ("regular", "directory") and set(record) == fields
            and type(record.get("uid")) is int
            and record["uid"] == os.geteuid()
            and type(record.get("gid")) is int and record["gid"] >= 0
            and type(record.get("device")) is int and record["device"] >= 0
            and type(record.get("inode")) is int and record["inode"] > 0
            and type(record.get("mode")) is str
            and re.fullmatch(r"[0-7]{4}", record["mode"])
            and int(record["mode"], 8) & 0o022 == 0,
            f"{label} entry metadata is invalid: {name}",
        )
        if kind == "regular":
            require(
                type(record.get("size_bytes")) is int
                and 0 <= record["size_bytes"] <= BUILDX_MAX_FILE_BYTES
                and type(record.get("sha256")) is str
                and re.fullmatch(r"[0-9a-f]{64}", record["sha256"]),
                f"{label} file metadata is invalid: {name}",
            )
            total_bytes += record["size_bytes"]
    require(
        total_bytes == value["total_file_bytes"]
        and value.get("sha256") == snapshot_digest(entries),
        f"{label} aggregate differs",
    )
    return value


def validate_buildx_state_record(value, run_id, root=ROOT):
    value = require_mapping(value, "formal Buildx state")
    require(
        set(value) == {
            "schema", "run_id", "name", "path", "builder", "parent",
            "directory", "initial_inventory", "final_inventory", "limits",
            "disposition",
        }
        and value.get("schema") == BUILDX_STATE_SCHEMA
        and value.get("run_id") == run_id
        and value.get("builder") == "default"
        and value.get("disposition")
        == "preserved_for_independent_verification",
        "formal Buildx state fields differ",
    )
    expected = release_host_runtime.buildx_config_path(root, run_id)
    require(
        value.get("name") == expected.name
        and value.get("path") == str(expected),
        "formal Buildx state path differs",
    )
    for key, expected_path in (
        ("parent", expected.parent), ("directory", expected),
    ):
        record = require_mapping(value.get(key), f"formal Buildx state {key}")
        require(
            set(record) == {
                "path", "type", "uid", "gid", "mode", "device", "inode",
            }
            and record.get("path") == str(expected_path)
            and record.get("type") == "directory"
            and type(record.get("uid")) is int
            and record["uid"] == os.geteuid()
            and type(record.get("gid")) is int and record["gid"] >= 0
            and type(record.get("device")) is int and record["device"] >= 0
            and type(record.get("inode")) is int and record["inode"] > 0
            and type(record.get("mode")) is str
            and re.fullmatch(r"[0-7]{4}", record["mode"]),
            f"formal Buildx state {key} metadata is invalid",
        )
        mode = int(record["mode"], 8)
        require(
            mode == 0o700 if key == "directory" else mode & 0o022 == 0,
            f"formal Buildx state {key} mode is unsafe",
        )
    initial = _validate_buildx_inventory(
        value.get("initial_inventory"), "formal Buildx initial inventory",
    )
    final = _validate_buildx_inventory(
        value.get("final_inventory"), "formal Buildx final inventory",
    )
    require(
        initial["entry_count"] == 0 and initial["total_file_bytes"] == 0
        and initial["entries"] == {}
        and final["entry_count"] > 0
        and final["entries"].get(".lock", {}).get("kind") == "regular"
        and final["entries"][".lock"].get("size_bytes") == 0
        and final["entries"][".lock"].get("sha256")
        == hashlib.sha256(b"").hexdigest()
        and final["entries"].get("activity", {}).get("kind") == "directory"
        and final["entries"].get("activity/default", {}).get("kind")
        == "regular"
        and final["entries"]["activity/default"].get("size_bytes", 0) > 0
        and final["entries"].get("defaults", {}).get("kind") == "directory"
        and final["entries"].get("instances", {}).get("kind") == "directory"
        and value.get("limits") == {
            "max_entries": BUILDX_MAX_ENTRIES,
            "max_file_bytes": BUILDX_MAX_FILE_BYTES,
        },
        "formal Buildx state lifecycle evidence is invalid",
    )
    return value


def _run_buildx_state_record(run_manifest):
    commands = run_manifest.get("commands")
    require(type(commands) is list, "run command journal is missing")
    matches = [
        row for row in commands
        if type(row) is dict and row.get("name") == "core"
    ]
    require(
        len(matches) == 1,
        "run command journal does not contain exactly one core command",
    )
    return matches[0].get("buildx_state")


def validate_buildx_check_record(value, run_state, run_id, root=ROOT):
    run_state = validate_buildx_state_record(run_state, run_id, root)
    value = require_mapping(value, "independent Buildx state verification")
    require(
        set(value) == {
            "schema", "status", "run_id", "path", "observed_at",
            "run_state_sha256", "directory", "inventory",
        }
        and value.get("schema") == BUILDX_CHECK_SCHEMA
        and value.get("status") == "passed"
        and value.get("run_id") == run_id
        and value.get("path") == run_state["path"]
        and value.get("run_state_sha256") == snapshot_digest(run_state)
        and value.get("directory") == run_state["directory"]
        and value.get("inventory") == run_state["final_inventory"],
        "independent Buildx state verification differs from the run",
    )
    parse_time(value.get("observed_at"), "independent Buildx observation")
    return value


def validate_formal_buildx_inspect(run_manifest, host_runtime, core_window,
                                   root=ROOT, reports_dir=None):
    reports_dir = Path(reports_dir or (Path(root) / "reports")).resolve()
    expected_path = (reports_dir / "buildx-inspect.json").resolve()
    expected_display = display_path(expected_path, root)
    core_rows = require_mapping(
        run_manifest.get("artifacts"), "run artifact inventory",
    ).get("core")
    require(type(core_rows) is list,
            "run core artifact inventory is missing")
    matches = [
        row for row in core_rows
        if type(row) is dict and row.get("path") == expected_display
    ]
    require(len(matches) == 1 and matches[0].get("stage") == "setup",
            "run has no unique setup Buildx inspection artifact")
    expected_artifact = {"stage": "setup", **artifact_record(expected_path)}
    require(matches[0] == expected_artifact,
            "run Buildx inspection artifact metadata differs")
    try:
        live_plugin, live_plugin_size = buildx_inspect.plugin_executable()
        require(
            live_plugin == host_runtime["docker"]["buildx_plugin"],
            "current Buildx plugin executable differs from the host runtime",
        )
        value = strict_json_loads(
            expected_path.read_text(encoding="utf-8"),
            "run Buildx inspection artifact",
        )
        buildx_inspect.validate_record(
            value,
            expected_config=release_host_runtime.buildx_config_path(
                root, run_manifest.get("run_id"),
            ),
            expected_plugin_version=(
                host_runtime["docker"]["buildx"]["version"]
            ),
            expected_plugin_identity=live_plugin,
            expected_plugin_size_bytes=live_plugin_size,
            root=root,
        )
    except buildx_inspect.InspectError as error:
        raise GateFailure(
            f"run Buildx inspection artifact is invalid: {error}"
        ) from error
    except OSError as error:
        raise GateFailure(
            f"run Buildx inspection artifact could not be read: {error}"
        ) from error
    started = parse_time(value.get("started_at"), "Buildx inspection start")
    observed = parse_time(value.get("observed_at"), "Buildx inspection observation")
    finished = parse_time(value.get("finished_at"), "Buildx inspection finish")
    require(
        core_window[0] <= started <= observed <= finished <= core_window[1],
        "Buildx inspection is outside the core command",
    )
    return value


def verify_preserved_buildx_state(lifecycle_lock, run_state, run_id):
    """Reopen and hash the run-scoped Buildx directory during `check`."""
    run_state = validate_buildx_state_record(run_state, run_id, ROOT)
    require(
        isinstance(lifecycle_lock, LifecycleLock),
        "independent Buildx lifecycle lock is missing",
    )
    expected = release_host_runtime.buildx_config_path(ROOT, run_id)
    require(
        expected.parent == REPORTS.resolve()
        and run_state["name"] == expected.name,
        "independent Buildx state path differs from the locked reports directory",
    )
    descriptor = None
    try:
        reports = os.fstat(lifecycle_lock.reports_descriptor)
        require(
            _buildx_node(expected.parent, reports, "directory")
            == run_state["parent"],
            "independent Buildx state parent identity drifted",
        )
        descriptor = os.open(
            expected.name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
            | getattr(os, "O_DIRECTORY", 0),
            dir_fd=lifecycle_lock.reports_descriptor,
        )
        held = os.fstat(descriptor)
        require(
            _buildx_node(expected, held, "directory")
            == run_state["directory"],
            "independent Buildx state directory identity drifted",
        )
        state = BuildxState(
            descriptor, expected.name, expected, run_id,
            run_state["parent"], run_state["directory"],
            run_state["initial_inventory"],
        )
        _assert_buildx_state_binding(state, lifecycle_lock)
        inventory = _buildx_inventory(descriptor)
        _assert_buildx_state_binding(state, lifecycle_lock)
        require(
            inventory == run_state["final_inventory"],
            "independent Buildx state inventory drifted",
        )
        value = {
            "schema": BUILDX_CHECK_SCHEMA,
            "status": "passed",
            "run_id": run_id,
            "path": str(expected),
            "observed_at": utc_now(),
            "run_state_sha256": snapshot_digest(run_state),
            "directory": run_state["directory"],
            "inventory": inventory,
        }
        return validate_buildx_check_record(value, run_state, run_id, ROOT)
    except OSError as error:
        raise GateFailure(
            f"independent Buildx state could not be reopened: {error}"
        ) from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def acquire_lifecycle_lock(mode, run_id):
    """Acquire the host-wide cooperative release lifecycle lock.

    The lock file is deliberately retained after release.  A prior process may
    have died at any point, so stale contents are replaced only after an
    exclusive nonblocking flock has been acquired on the same open file.
    """
    path = lifecycle_lock_path().absolute()
    try:
        REPORTS.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise GateFailure(f"release lifecycle lock directory is unavailable: {error}") from error
    reports = REPORTS.absolute()
    require(
        reports.resolve(strict=True) == reports
        and reports.is_dir() and not reports.is_symlink(),
        "release lifecycle lock directory is not a real directory",
    )
    parent = reports.parent
    directory_flags = (
        os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        | getattr(os, "O_DIRECTORY", 0)
    )
    root_descriptor = None
    reports_descriptor = None
    descriptor = None
    root_locked = False
    locked = False
    flags = (
        os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW
    )
    try:
        root_before = os.stat(parent, follow_symlinks=False)
        root_descriptor = os.open(parent, directory_flags)
        root_metadata = os.fstat(root_descriptor)
        root_after = os.stat(parent, follow_symlinks=False)
        root_identity = (root_metadata.st_dev, root_metadata.st_ino)
        require(
            stat.S_ISDIR(root_before.st_mode)
            and stat.S_ISDIR(root_metadata.st_mode)
            and stat.S_ISDIR(root_after.st_mode)
            and (root_before.st_dev, root_before.st_ino) == root_identity
            and (root_after.st_dev, root_after.st_ino) == root_identity,
            "release lifecycle project root identity is unsafe",
        )
        try:
            fcntl.flock(root_descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            root_locked = True
        except BlockingIOError as error:
            raise LifecycleLockHeld(
                f"release lifecycle lock is already held: {path}"
            ) from error
        reports_descriptor = os.open(
            reports.name, directory_flags, dir_fd=root_descriptor,
        )
        reports_metadata = os.fstat(reports_descriptor)
        lexical_reports = os.stat(
            reports.name, dir_fd=root_descriptor, follow_symlinks=False,
        )
        require(
            stat.S_ISDIR(reports_metadata.st_mode)
            and reports_metadata.st_uid == os.geteuid()
            and reports_metadata.st_mode & 0o022 == 0
            and (reports_metadata.st_dev, reports_metadata.st_ino)
            == (lexical_reports.st_dev, lexical_reports.st_ino),
            "release lifecycle lock directory is unsafe",
        )
        descriptor = os.open(
            LIFECYCLE_LOCK_NAME, flags, 0o600, dir_fd=reports_descriptor,
        )
    except BaseException as error:
        if descriptor is not None:
            os.close(descriptor)
        if root_locked and root_descriptor is not None:
            fcntl.flock(root_descriptor, fcntl.LOCK_UN)
        if reports_descriptor is not None:
            os.close(reports_descriptor)
        if root_descriptor is not None:
            os.close(root_descriptor)
        if isinstance(error, (GateFailure, KeyboardInterrupt, SystemExit)):
            raise
        raise GateFailure(f"release lifecycle lock could not be opened safely: {error}") from error

    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except BlockingIOError as error:
            raise LifecycleLockHeld(
                f"release lifecycle lock is already held: {path}"
            ) from error

        metadata = os.fstat(descriptor)
        named_lock = os.stat(
            LIFECYCLE_LOCK_NAME, dir_fd=reports_descriptor,
            follow_symlinks=False,
        )
        named_reports = os.stat(
            reports.name, dir_fd=root_descriptor, follow_symlinks=False,
        )
        require(
            stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
            and metadata.st_uid == os.geteuid()
            and (metadata.st_dev, metadata.st_ino)
            == (named_lock.st_dev, named_lock.st_ino)
            and (reports_metadata.st_dev, reports_metadata.st_ino)
            == (named_reports.st_dev, named_reports.st_ino),
            "release lifecycle lock is not a singly linked regular file",
        )
        current_root = os.stat(parent, follow_symlinks=False)
        require(
            (current_root.st_dev, current_root.st_ino) == root_identity,
            "release lifecycle project root identity changed",
        )
        record = {
            "schema": LIFECYCLE_LOCK_SCHEMA,
            "mode": mode,
            "run_id": run_id,
            "pid": os.getpid(),
            "acquired_at": utc_now(),
        }
        payload = (
            json.dumps(record, indent=2, sort_keys=True, allow_nan=False) + "\n"
        ).encode()
        os.ftruncate(descriptor, 0)
        os.lseek(descriptor, 0, os.SEEK_SET)
        offset = 0
        while offset < len(payload):
            written = os.write(descriptor, payload[offset:])
            require(written > 0, "release lifecycle lock record write made no progress")
            offset += written
        os.fchmod(descriptor, 0o600)
        os.fsync(descriptor)
        os.fsync(reports_descriptor)
        require(
            os.fstat(descriptor).st_size == len(payload),
            "release lifecycle lock record size is invalid",
        )
        return LifecycleLock(
            descriptor, reports_descriptor, root_descriptor,
            parent, root_identity, reports.name,
            (reports_metadata.st_dev, reports_metadata.st_ino),
            (metadata.st_dev, metadata.st_ino),
        )
    except BaseException:
        try:
            if locked:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)
            os.close(reports_descriptor)
            if root_locked:
                fcntl.flock(root_descriptor, fcntl.LOCK_UN)
            os.close(root_descriptor)
        raise


def release_lifecycle_lock(lock):
    if isinstance(lock, int):
        # Retained only for callers holding a pre-v2 lock object in-process.
        try:
            fcntl.flock(lock, fcntl.LOCK_UN)
        finally:
            os.close(lock)
        return
    failure = None
    try:
        try:
            root = os.stat(lock.root_path, follow_symlinks=False)
            reports = os.stat(
                lock.reports_name, dir_fd=lock.root_descriptor,
                follow_symlinks=False,
            )
            named = os.stat(
                LIFECYCLE_LOCK_NAME, dir_fd=lock.reports_descriptor,
                follow_symlinks=False,
            )
            require(
                (root.st_dev, root.st_ino) == lock.root_identity
                and (reports.st_dev, reports.st_ino) == lock.reports_identity
                and reports.st_uid == os.geteuid()
                and reports.st_mode & 0o022 == 0
                and (named.st_dev, named.st_ino) == lock.lock_identity,
                "release lifecycle lock path changed while held",
            )
            os.fsync(lock.reports_descriptor)
        except BaseException as error:
            failure = error
        fcntl.flock(lock.descriptor, fcntl.LOCK_UN)
    finally:
        os.close(lock.descriptor)
        os.close(lock.reports_descriptor)
        try:
            fcntl.flock(lock.root_descriptor, fcntl.LOCK_UN)
        finally:
            os.close(lock.root_descriptor)
    if failure is not None:
        raise failure


def expected_aws_identity(args, required=False):
    region = getattr(args, "aws_region", None)
    account = getattr(args, "expected_account_id", None)
    principal_regex = getattr(args, "expected_principal_regex", None)
    principal_prefix = getattr(args, "expected_principal_prefix", None)
    require(
        not (principal_regex and principal_prefix),
        "use only one of --expected-principal-regex and --expected-principal-prefix",
    )
    if required:
        require(region, "run requires --aws-region or AWS_REGION/AWS_DEFAULT_REGION")
        require(account, "run requires --expected-account-id or EXPECTED_AWS_ACCOUNT_ID")
        require(
            principal_regex or principal_prefix,
            "run requires --expected-principal-regex/--expected-principal-prefix "
            "or the corresponding EXPECTED_AWS_PRINCIPAL_* environment variable",
        )
    if account:
        require(
            re.fullmatch(r"[0-9]{12}", account) is not None,
            "expected AWS account id must contain exactly 12 digits",
        )
    if principal_regex:
        try:
            re.compile(principal_regex)
        except re.error as error:
            raise GateFailure(f"expected AWS principal regex is invalid: {error}") from error
    return {
        "region": region,
        "account_id": account,
        "principal_regex": principal_regex,
        "principal_prefix": principal_prefix,
    }


def validated_aws_profile(args):
    profile = getattr(args, "aws_profile", None)
    require(
        profile is None or (
            isinstance(profile, str) and bool(profile)
            and not any(character in profile for character in "\x00\r\n")
        ),
        "AWS profile is invalid",
    )
    return profile


def validate_worm_compatible_aws_policy(identity, profile):
    """Require the AWS selector domain supported by both WORM publishers."""
    identity = require_mapping(identity, "formal release expected AWS identity")
    require(
        set(identity) == {
            "region", "account_id", "principal_regex", "principal_prefix",
        },
        "formal release expected AWS identity fields differ",
    )
    region = identity.get("region")
    account = identity.get("account_id")
    prefix = identity.get("principal_prefix")
    require(
        type(region) is str
        and WORM_COMPATIBLE_AWS_REGION.fullmatch(region) is not None,
        "formal release AWS region is not supported by the WORM publishers",
    )
    require(
        type(account) is str and re.fullmatch(r"[0-9]{12}", account) is not None,
        "formal release AWS account id must contain exactly 12 digits",
    )
    require(
        profile == "default",
        "formal release AWS profile must be default for the WORM publishers",
    )
    require(
        identity.get("principal_regex") is None,
        "formal release principal regex is not supported by the WORM publishers",
    )
    require(
        type(prefix) is str
        and prefix.startswith(f"arn:aws:sts::{account}:assumed-role/")
        and prefix.endswith("/")
        and not any(character.isspace() for character in prefix),
        "formal release requires a nonempty assumed-role principal prefix",
    )
    return identity, profile


def formal_aws_policy(args):
    return validate_worm_compatible_aws_policy(
        expected_aws_identity(args, required=True),
        validated_aws_profile(args),
    )


def related_outputs(mode, output, counterpart=None):
    if mode == "run":
        run_output = output
        check_output = counterpart or resolve_path(DEFAULT_CHECK_OUTPUT)
    else:
        run_output = counterpart or resolve_path(DEFAULT_RUN_OUTPUT)
        check_output = output
    return {
        "run_journal": display_path(run_output),
        "check_result": display_path(check_output),
    }


def run_state_manifest(args, run_id, started_at, baseline, status="running", error=None, journal=None):
    manifest = {
        "schema": SCHEMA,
        "status": status,
        "admission": "rejected",
        "mode": "run",
        "run_id": run_id,
        "started_at": started_at,
        "updated_at": utc_now(),
        "source_sha256": source_content_hashes(baseline),
        "source_inventory": baseline,
        "source_snapshot_sha256": snapshot_digest(baseline),
        "candidate": None,
        "commands": list(journal or []),
        "expected_aws_identity": {
            "region": getattr(args, "aws_region", None),
            "account_id": getattr(args, "expected_account_id", None),
            "principal_regex": getattr(args, "expected_principal_regex", None),
            "principal_prefix": getattr(args, "expected_principal_prefix", None),
        },
        "aws_profile": validated_aws_profile(args),
        "related_outputs": related_outputs(
            "run", resolve_path(args.output),
            resolve_path(getattr(args, "check_output", DEFAULT_CHECK_OUTPUT)),
        ),
        "errors": [error] if error else [],
    }
    if getattr(args, "_host_runtime", None) is not None:
        manifest["host_runtime"] = args._host_runtime
    if status == "failed":
        manifest["finished_at"] = utc_now()
    return manifest


def load_report(name, path, inputs, root=ROOT):
    record = {"path": display_path(path, root), "observed_at": utc_now()}
    inputs[name] = record
    require_within(path, root / "reports", name)
    require(path.exists(), f"{name} report is missing: {path}")
    record.update(artifact_record(path, root))
    try:
        value = strict_json_loads(path.read_text(), f"{name} report")
    except OSError as error:
        raise GateFailure(f"{name} report could not be read: {error}") from error
    record["report_times"] = {
        key: value[key] for key in ("timestamp", "generated_at", "started_at", "finished_at", "updated_at")
        if isinstance(value, dict) and key in value
    }
    return value


def forbidden_status_paths(value, path="$"):
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            child = f"{path}.{key}"
            if key == "status" and item in FORBIDDEN_STATUSES:
                found.append(f"{child}={item}")
            found.extend(forbidden_status_paths(item, child))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(forbidden_status_paths(item, f"{path}[{index}]"))
    return found


def ensure_no_forbidden_status(value, label):
    found = forbidden_status_paths(value)
    require(not found, f"{label} contains forbidden status: {', '.join(found)}")


def _docker_command(arguments):
    require(
        type(arguments) in (list, tuple) and bool(arguments)
        and all(type(value) is str and value and "\x00" not in value
                for value in arguments),
        "Docker command arguments are invalid",
    )
    return [*DOCKER_COMMAND, *arguments]


def _signal_safe_docker_run(arguments, *, timeout=60):
    """Run one bounded Docker read in a private, fully reaped process group."""
    argv = _docker_command(arguments)
    process = None
    previous_mask = None
    try:
        try:
            if hasattr(signal, "pthread_sigmask"):
                previous_mask = signal.pthread_sigmask(
                    signal.SIG_BLOCK, set(TERMINAL_SIGNALS),
                )
            child_preexec = (
                (lambda: signal.pthread_sigmask(
                    signal.SIG_SETMASK, previous_mask,
                )) if previous_mask is not None else None
            )
            process = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, start_new_session=True,
                env=release_host_runtime.minimal_system_environment(),
                preexec_fn=child_preexec,
            )
        finally:
            if previous_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
                previous_mask = None
        stdout, stderr = process.communicate(timeout=timeout)
        if _step_process_group_exists(process.pid):
            termination = _terminate_step_process(
                process, GateFailure("Docker command left descendants"),
            )
            require(
                termination["child_reaped"]
                and termination["process_group_absent"],
                "Docker command process-group cleanup is incomplete",
            )
            raise GateFailure("Docker command exited while descendants remained")
        return subprocess.CompletedProcess(
            argv, process.returncode, stdout, stderr,
        )
    except subprocess.TimeoutExpired as error:
        termination = _terminate_step_process(process, error)
        require(
            termination["child_reaped"] and termination["process_group_absent"],
            "timed-out Docker command process-group cleanup is incomplete",
        )
        raise
    except BaseException as error:
        if process is not None and (
            process.returncode is None
            or _step_process_group_exists(process.pid)
        ):
            termination = _terminate_step_process(process, error)
            require(
                termination["child_reaped"]
                and termination["process_group_absent"],
                "interrupted Docker command process-group cleanup is incomplete",
            )
        raise
    finally:
        if process is not None:
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()


def docker_image(ref):
    result = _signal_safe_docker_run(["image", "inspect", ref])
    require(result.returncode == 0, f"Docker image inspect failed for {ref}")
    info = json.loads(result.stdout)[0]
    return {
        "ref": ref,
        "id": info["Id"],
        "repo_digests": sorted(info.get("RepoDigests") or []),
        "size_bytes": info.get("Size"),
    }


def docker_inspect_one(arguments, label):
    try:
        result = _signal_safe_docker_run(arguments, timeout=60)
        if result.returncode != 0:
            raise subprocess.CalledProcessError(
                result.returncode, result.args, result.stdout, result.stderr,
            )
        raw = result.stdout
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise GateFailure(f"{label} could not be inspected: {error}") from error
    values = strict_json_loads(raw, f"{label} inspect")
    require(
        isinstance(values, list) and len(values) == 1 and type(values[0]) is dict,
        f"{label} inspect did not return exactly one object",
    )
    return values[0]


def normalized_environment(values, label):
    require(
        isinstance(values, list) and all(isinstance(value, str) for value in values),
        f"{label} environment is invalid",
    )
    environment = {}
    for value in values:
        require("=" in value, f"{label} environment contains an invalid entry")
        name, item = value.split("=", 1)
        require(
            re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) is not None
            and name not in environment,
            f"{label} environment contains a duplicate or invalid name",
        )
        environment[name] = item
    return environment


def canonical_environment_sha256(environment):
    encoded = json.dumps(
        sorted(environment.items()), ensure_ascii=False, separators=(",", ":"),
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def validate_support_container_evidence(value, label):
    value = require_mapping(value, label)
    require(
        set(value) == {"container", "image", "network", "launch_contract"},
        f"{label} fields are incomplete",
    )
    container = require_mapping(value.get("container"), f"{label} container")
    image = require_mapping(value.get("image"), f"{label} image")
    network = require_mapping(value.get("network"), f"{label} network")
    launch = require_mapping(value.get("launch_contract"), f"{label} launch contract")
    require(
        set(container) == {
            "requested_ref", "id", "name", "running", "started_at", "restart_count",
        }
        and isinstance(container.get("requested_ref"), str) and container["requested_ref"]
        and re.fullmatch(r"[0-9a-f]{64}", container.get("id", "")) is not None
        and isinstance(container.get("name"), str) and container["name"]
        and container.get("running") is True
        and type(container.get("restart_count")) is int and container["restart_count"] == 0,
        f"{label} container identity or running state is invalid",
    )
    parse_time(container.get("started_at"), f"{label} container.started_at")
    repo_digests = image.get("repo_digests")
    require(
        set(image) == {"configured_ref", "id", "repo_digests"}
        and isinstance(image.get("configured_ref"), str) and image["configured_ref"]
        and re.fullmatch(r"sha256:[0-9a-f]{64}", image.get("id", "")) is not None
        and isinstance(repo_digests, list) and repo_digests
        and repo_digests == sorted(repo_digests)
        and len(repo_digests) == len(set(repo_digests))
        and all(
            isinstance(item, str)
            and re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", item) is not None
            for item in repo_digests
        ),
        f"{label} image identity is invalid",
    )
    require(
        set(network) == {
            "requested_ref", "id", "name", "network_mode", "attached", "endpoint_id",
        }
        and isinstance(network.get("requested_ref"), str) and network["requested_ref"]
        and re.fullmatch(r"[0-9a-f]{64}", network.get("id", "")) is not None
        and isinstance(network.get("name"), str) and network["name"]
        and network.get("network_mode") in {
            network["requested_ref"], network["id"], network["name"],
        }
        and network.get("attached") is True
        and re.fullmatch(r"[0-9a-f]{64}", network.get("endpoint_id", "")) is not None,
        f"{label} network identity or attachment is invalid",
    )
    init = require_mapping(launch.get("init"), f"{label} launch init")
    command = require_mapping(launch.get("command"), f"{label} launch command")
    limits = require_mapping(launch.get("limits"), f"{label} launch limits")
    entrypoint = require_mapping(launch.get("entrypoint"), f"{label} launch entrypoint")
    working_dir = require_mapping(launch.get("working_dir"), f"{label} launch working dir")
    user = require_mapping(launch.get("user"), f"{label} launch user")
    credentials = require_mapping(
        launch.get("environment_sha256"), f"{label} launch credential hashes",
    )
    complete_environment = require_mapping(
        launch.get("complete_environment_sha256"),
        f"{label} complete environment hash",
    )
    port = require_mapping(launch.get("port_binding"), f"{label} launch port binding")
    require(
        set(launch) == {
            "init", "command", "limits", "entrypoint", "working_dir", "user",
            "environment_sha256", "complete_environment_sha256",
            "port_binding", "consistent",
        }
        and init == {"expected": True, "actual": True, "consistent": True}
        and command == {
            "expected": MINIO_SUPPORT_COMMAND,
            "actual": MINIO_SUPPORT_COMMAND,
            "consistent": True,
        }
        and limits == {
            "expected": MINIO_SUPPORT_LIMITS,
            "actual": MINIO_SUPPORT_LIMITS,
            "consistent": True,
        }
        and credentials == {
            "expected": MINIO_SUPPORT_CREDENTIAL_HASHES,
            "actual": MINIO_SUPPORT_CREDENTIAL_HASHES,
            "consistent": True,
        }
        and set(entrypoint) == {"expected", "actual", "consistent"}
        and isinstance(entrypoint.get("expected"), list) and entrypoint["expected"]
        and entrypoint.get("actual") == entrypoint["expected"]
        and all(isinstance(item, str) and item for item in entrypoint["expected"])
        and entrypoint.get("consistent") is True
        and set(working_dir) == {"expected", "actual", "consistent"}
        and isinstance(working_dir.get("expected"), str)
        and working_dir.get("actual") == working_dir["expected"]
        and working_dir.get("consistent") is True
        and set(user) == {"expected", "actual", "consistent"}
        and isinstance(user.get("expected"), str)
        and user.get("actual") == user["expected"]
        and user.get("consistent") is True
        and set(complete_environment) == {
            "canonicalization", "expected", "actual", "image_default_count",
            "expected_count", "actual_count", "override_names", "consistent",
        }
        and complete_environment.get("canonicalization")
        == MINIO_ENVIRONMENT_CANONICALIZATION
        and re.fullmatch(
            r"[0-9a-f]{64}", complete_environment.get("expected", ""),
        ) is not None
        and complete_environment.get("actual") == complete_environment["expected"]
        and nonnegative_int(complete_environment.get("image_default_count"))
        and complete_environment.get("expected_count")
        == complete_environment["image_default_count"] + 2
        and complete_environment.get("actual_count")
        == complete_environment["expected_count"]
        and complete_environment.get("override_names")
        == ["MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD"]
        and complete_environment.get("consistent") is True
        and set(port) == {
            "container_port", "host_ip", "host_port", "loopback_only",
        }
        and port.get("container_port") == "9000/tcp"
        and port.get("host_ip") == "127.0.0.1"
        and isinstance(port.get("host_port"), str)
        and re.fullmatch(r"[1-9]\d{0,4}", port["host_port"]) is not None
        and int(port["host_port"]) <= 65535
        and port.get("loopback_only") is True
        and launch.get("consistent") is True,
        f"{label} launch contract is invalid",
    )
    return value


def docker_support_container(container_ref, network_ref):
    """Independently inspect the live support container used by the release soak."""
    container = docker_inspect_one(("inspect", container_ref), "S3 support container")
    container_id = container.get("Id")
    container_name = container.get("Name")
    state = container.get("State")
    config = container.get("Config")
    host = container.get("HostConfig")
    image_id = container.get("Image")
    restart_count = container.get("RestartCount")
    networks = (container.get("NetworkSettings") or {}).get("Networks")
    require(
        re.fullmatch(r"[0-9a-f]{64}", container_id or "") is not None
        and isinstance(container_name, str) and container_name.startswith("/")
        and len(container_name) > 1,
        "S3 support container inspect has an invalid identity",
    )
    require(type(state) is dict and state.get("Running") is True, "S3 support container is not running")
    parse_time(state.get("StartedAt") if type(state) is dict else None, "S3 support container.started_at")
    require(
        type(restart_count) is int and restart_count == 0,
        "S3 support container has restarted",
    )
    require(
        type(config) is dict and isinstance(config.get("Image"), str) and config["Image"],
        "S3 support container inspect has no configured image reference",
    )
    require(type(host) is dict, "S3 support container inspect has no HostConfig")
    require(host.get("Init") is True, "S3 support container is not using Docker init")
    command = config.get("Cmd")
    require(
        command == MINIO_SUPPORT_COMMAND,
        "S3 support container command differs from the MinIO launch contract",
    )
    actual_limits = {
        "nano_cpus": host.get("NanoCpus"),
        "memory_bytes": host.get("Memory"),
        "pids_limit": host.get("PidsLimit"),
    }
    require(
        actual_limits == MINIO_SUPPORT_LIMITS,
        "S3 support container Docker limits differ from the MinIO launch contract",
    )
    actual_environment = normalized_environment(
        config.get("Env"), "S3 support container",
    )
    actual_credentials = {}
    for name in MINIO_SUPPORT_CREDENTIAL_HASHES:
        require(
            name in actual_environment,
            f"S3 support container {name} is missing",
        )
        actual_credentials[name] = hashlib.sha256(
            actual_environment[name].encode(),
        ).hexdigest()
    require(
        actual_credentials == MINIO_SUPPORT_CREDENTIAL_HASHES,
        "S3 support container credential hashes differ from the launch contract",
    )
    port_bindings = host.get("PortBindings")
    api_bindings = port_bindings.get("9000/tcp") if type(port_bindings) is dict else None
    require(
        type(port_bindings) is dict
        and set(port_bindings) == {"9000/tcp"}
        and isinstance(api_bindings, list) and len(api_bindings) == 1
        and type(api_bindings[0]) is dict
        and api_bindings[0].get("HostIp") == "127.0.0.1"
        and re.fullmatch(r"[1-9]\d{0,4}", api_bindings[0].get("HostPort") or "") is not None
        and int(api_bindings[0]["HostPort"]) <= 65535,
        "S3 support container API port is not bound to one loopback port",
    )
    require(
        re.fullmatch(r"sha256:[0-9a-f]{64}", image_id or "") is not None,
        "S3 support container inspect has an invalid image ID",
    )
    require(type(networks) is dict, "S3 support container inspect has invalid network settings")

    image = docker_inspect_one(("image", "inspect", config["Image"]), "S3 support image")
    require(image.get("Id") == image_id, "S3 support container image reference drifted")
    repo_digests = image.get("RepoDigests")
    image_config = require_mapping(image.get("Config"), "S3 support image Config")
    image_environment = normalized_environment(
        image_config.get("Env"), "S3 support image",
    )
    require(
        not (set(image_environment) & set(MINIO_SUPPORT_CREDENTIAL_HASHES)),
        "S3 support image defaults unexpectedly define root credentials",
    )
    expected_environment = dict(image_environment)
    expected_environment.update({
        "MINIO_ROOT_USER": "edge-parity-test",
        "MINIO_ROOT_PASSWORD": "edge-parity-local-only-password",
    })
    require(
        actual_environment == expected_environment,
        "S3 support container environment differs from image defaults plus credentials",
    )
    environment_sha256 = canonical_environment_sha256(expected_environment)
    image_entrypoint = image_config.get("Entrypoint")
    actual_entrypoint = config.get("Entrypoint")
    image_working_dir = image_config.get("WorkingDir")
    actual_working_dir = config.get("WorkingDir")
    image_user = image_config.get("User")
    actual_user = config.get("User")
    require(
        isinstance(image_entrypoint, list) and image_entrypoint
        and all(isinstance(item, str) and item for item in image_entrypoint)
        and actual_entrypoint == image_entrypoint,
        "S3 support container entrypoint differs from its image default",
    )
    require(
        isinstance(image_working_dir, str) and actual_working_dir == image_working_dir
        and isinstance(image_user, str) and actual_user == image_user,
        "S3 support container working directory or user differs from its image default",
    )

    network = docker_inspect_one(("network", "inspect", network_ref), "soak Docker network")
    network_id = network.get("Id")
    network_name = network.get("Name")
    attachment = networks.get(network_name) if isinstance(network_name, str) else None
    members = network.get("Containers")
    member = members.get(container_id) if type(members) is dict else None
    require(
        re.fullmatch(r"[0-9a-f]{64}", network_id or "") is not None
        and isinstance(network_name, str) and network_name,
        "soak Docker network inspect has an invalid identity",
    )
    require(
        set(networks) == {network_name}
        and type(attachment) is dict
        and attachment.get("NetworkID") == network_id
        and re.fullmatch(r"[0-9a-f]{64}", attachment.get("EndpointID") or "") is not None
        and type(member) is dict
        and member.get("Name") == container_name.removeprefix("/")
        and member.get("EndpointID") == attachment["EndpointID"]
        and host.get("NetworkMode") in {network_ref, network_name, network_id},
        "S3 support container is not attached to the requested Docker network",
    )
    return validate_support_container_evidence({
        "container": {
            "requested_ref": container_ref,
            "id": container_id,
            "name": container_name.removeprefix("/"),
            "running": True,
            "started_at": state["StartedAt"],
            "restart_count": restart_count,
        },
        "image": {
            "configured_ref": config["Image"],
            "id": image_id,
            "repo_digests": sorted(repo_digests) if isinstance(repo_digests, list) else repo_digests,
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
                "expected": dict(MINIO_SUPPORT_CREDENTIAL_HASHES),
                "actual": actual_credentials,
                "consistent": True,
            },
            "complete_environment_sha256": {
                "canonicalization": MINIO_ENVIRONMENT_CANONICALIZATION,
                "expected": environment_sha256,
                "actual": canonical_environment_sha256(actual_environment),
                "image_default_count": len(image_environment),
                "expected_count": len(expected_environment),
                "actual_count": len(actual_environment),
                "override_names": ["MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD"],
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
    }, "live S3 support container")


def docker_capacity_service_state(container_name):
    """Return the value-free state needed to prove a targeted Compose stop."""
    detail = docker_inspect_one(("inspect", container_name), "capacity service")
    state = require_mapping(detail.get("State"), "capacity service state")
    config = require_mapping(detail.get("Config"), "capacity service config")
    labels = require_mapping(config.get("Labels"), "capacity service labels")
    value = {
        "id": detail.get("Id"),
        "name": str(detail.get("Name") or "").removeprefix("/"),
        "image_id": detail.get("Image"),
        "running": state.get("Running"),
        "status": state.get("Status"),
        "restart_count": detail.get("RestartCount"),
        "compose_project": labels.get("com.docker.compose.project"),
        "compose_service": labels.get("com.docker.compose.service"),
    }
    require(
        re.fullmatch(r"[0-9a-f]{64}", value["id"] or "") is not None
        and value["name"] == container_name
        and re.fullmatch(r"sha256:[0-9a-f]{64}", value["image_id"] or "") is not None
        and type(value["running"]) is bool
        and type(value["status"]) is str and bool(value["status"])
        and nonnegative_int(value["restart_count"])
        and value["compose_project"] == "go-edge-parity"
        and value["compose_service"] in CAPACITY_PREP_SERVICES,
        "capacity service identity is invalid",
    )
    return value


def validate_capacity_prep_evidence(value, expected_s3):
    value = require_fields(value, {
        "services", "support_before", "support_after", "expected_s3",
        "before_observed_at", "after_observed_at", "recorded_at",
        "checks", "pass",
    }, "soak capacity prep")
    before_observed_at = parse_time(
        value.get("before_observed_at"),
        "soak capacity prep before_observed_at",
    )
    after_observed_at = parse_time(
        value.get("after_observed_at"),
        "soak capacity prep after_observed_at",
    )
    recorded_at = parse_time(
        value.get("recorded_at"), "soak capacity prep recorded_at",
    )
    require(
        before_observed_at <= after_observed_at <= recorded_at,
        "soak capacity prep evidence timeline is reversed",
    )
    services = require_mapping(value.get("services"), "soak capacity prep services")
    require(
        set(services) == set(CAPACITY_PREP_SERVICES),
        "soak capacity prep service set differs",
    )
    service_checks = {}
    for service, name in CAPACITY_PREP_SERVICES.items():
        row = require_fields(
            services.get(service), {"before", "after"},
            f"soak capacity prep {service}",
        )
        before = require_fields(row.get("before"), {
            "id", "name", "image_id", "running", "status", "restart_count",
            "compose_project", "compose_service",
        }, f"soak capacity prep {service} before")
        after = require_fields(row.get("after"), set(before), f"soak capacity prep {service} after")
        service_checks[service + "_stopped"] = (
            before.get("name") == after.get("name") == name
            and before.get("compose_project") == after.get("compose_project") == "go-edge-parity"
            and before.get("compose_service") == after.get("compose_service") == service
            and before.get("id") == after.get("id")
            and before.get("image_id") == after.get("image_id")
            and before.get("restart_count") == after.get("restart_count") == 0
            and before.get("running") is True and before.get("status") == "running"
            and after.get("running") is False and after.get("status") == "exited"
        )
    expected_s3 = require_mapping(expected_s3, "capacity prep expected S3")
    # Formal verify.sh exports every role as its immutable Docker image ID
    # before Compose starts the parity services. Docker therefore records the
    # S3 support container's Config.Image as the sha256 ID, while the core
    # record's ref remains the original registry digest for provenance.
    expected_image = {
        "configured_ref": expected_s3.get("id"),
        "id": expected_s3.get("id"),
        "repo_digests": sorted(expected_s3.get("repo_digests") or []),
    }
    support_before = validate_support_container_evidence(
        value.get("support_before"), "capacity prep support before",
    )
    support_after = validate_support_container_evidence(
        value.get("support_after"), "capacity prep support after",
    )
    recorded_expected = require_fields(
        value.get("expected_s3"), {"ref", "id", "repo_digests"},
        "capacity prep expected S3 record",
    )
    checks = {
        **service_checks,
        "support_unchanged": exact_json_equal(support_after, support_before),
        "support_image_pinned": (
            exact_json_equal(recorded_expected, {
                "ref": expected_s3.get("ref"),
                "id": expected_s3.get("id"),
                "repo_digests": expected_image["repo_digests"],
            })
            and exact_json_equal(support_after["image"], expected_image)
        ),
        "support_running": support_after["container"]["running"] is True,
        "support_network_attached": support_after["network"]["attached"] is True,
    }
    require(
        exact_json_equal(value.get("checks"), checks)
        and all(checks.values())
        and value.get("pass") is True,
        "soak capacity prep did not preserve the pinned S3 support boundary",
    )
    return value


def build_capacity_prep_evidence(
    services_before, services_after, support_before, support_after, expected_s3,
    *, before_observed_at, after_observed_at, recorded_at,
):
    value = {
        "services": {
            service: {
                "before": services_before[service],
                "after": services_after[service],
            }
            for service in CAPACITY_PREP_SERVICES
        },
        "support_before": support_before,
        "support_after": support_after,
        "before_observed_at": before_observed_at,
        "after_observed_at": after_observed_at,
        "recorded_at": recorded_at,
        "expected_s3": {
            "ref": expected_s3["ref"], "id": expected_s3["id"],
            "repo_digests": sorted(expected_s3["repo_digests"]),
        },
    }
    service_checks = {
        service + "_stopped": (
            services_before[service]["name"] == services_after[service]["name"] == name
            and services_before[service]["id"] == services_after[service]["id"]
            and services_before[service]["image_id"] == services_after[service]["image_id"]
            and services_before[service]["restart_count"]
            == services_after[service]["restart_count"] == 0
            and services_before[service]["running"] is True
            and services_before[service]["status"] == "running"
            and services_after[service]["running"] is False
            and services_after[service]["status"] == "exited"
        )
        for service, name in CAPACITY_PREP_SERVICES.items()
    }
    expected_image = {
        "configured_ref": expected_s3["id"], "id": expected_s3["id"],
        "repo_digests": sorted(expected_s3["repo_digests"]),
    }
    value["checks"] = {
        **service_checks,
        "support_unchanged": exact_json_equal(support_after, support_before),
        "support_image_pinned": exact_json_equal(support_after["image"], expected_image),
        "support_running": support_after["container"]["running"] is True,
        "support_network_attached": support_after["network"]["attached"] is True,
    }
    value["pass"] = all(value["checks"].values())
    return validate_capacity_prep_evidence(value, expected_s3)


def run_capacity_prep(
    journal, baseline, expected_s3, container_ref, network_ref,
    service_inspector=docker_capacity_service_state,
    support_inspector=docker_support_container, host_runtime=None, args=None,
):
    services_before = {
        service: service_inspector(name)
        for service, name in CAPACITY_PREP_SERVICES.items()
    }
    support_before = support_inspector(container_ref, network_ref)
    before_observed_at = utc_now()
    step_runtime = (
        {"host_runtime": host_runtime, "args": args}
        if host_runtime is not None else {}
    )
    run_step(
        "capacity-prep", CAPACITY_PREP_COMMAND, journal, baseline,
        **step_runtime,
    )
    services_after = {
        service: service_inspector(name)
        for service, name in CAPACITY_PREP_SERVICES.items()
    }
    support_after = support_inspector(container_ref, network_ref)
    after_observed_at = utc_now()
    evidence = build_capacity_prep_evidence(
        services_before, services_after, support_before, support_after,
        expected_s3, before_observed_at=before_observed_at,
        after_observed_at=after_observed_at, recorded_at=after_observed_at,
    )
    evidence["recorded_at"] = utc_now()
    validate_capacity_prep_evidence(evidence, expected_s3)
    require(
        source_snapshot() == baseline,
        "source drifted while recording soak capacity prep evidence",
    )
    journal[-1]["capacity_prep"] = evidence
    return evidence


def docker_release_soak_inventory(run_id):
    label = f"go-edge.release-soak={run_id}"
    try:
        result = _signal_safe_docker_run(
            ["ps", "-aq", "--filter", "label=" + label], timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GateFailure(f"live release soak container inventory failed: {error}") from error
    containers = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return {
        "label": label, "returncode": result.returncode,
        "stderr": result.stderr, "containers": containers,
    }


def docker_release_soak_volume_inventory(run_id, expected_volumes):
    label = f"{RELEASE_SOAK_RUN_LABEL}={run_id}"
    try:
        listed = _signal_safe_docker_run(
            [
                "volume", "ls", "--filter", "label=" + label,
                "--format", "{{.Name}}",
            ], timeout=60,
        )
        direct = []
        for name in expected_volumes:
            result = _signal_safe_docker_run(
                ["volume", "inspect", name], timeout=60,
            )
            direct.append({
                "volume": name, "returncode": result.returncode,
                "stdout": result.stdout, "stderr": result.stderr,
            })
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GateFailure(
            f"live release soak state volume inventory failed: {error}"
        ) from error
    return {
        "label": label,
        "returncode": listed.returncode,
        "stderr": listed.stderr,
        "volumes": [
            line.strip() for line in listed.stdout.splitlines() if line.strip()
        ],
        "expected_absence": direct,
    }


def docker_isolation_inventory(run_id):
    """Independently prove that no run-labelled isolation resources remain."""
    labels = (
        "go-edge-runtime.probe=multi-tenant-isolation",
        f"go-edge-runtime.run-id={run_id}",
    )
    commands = {
        "containers": ["ps", "-aq"],
        "networks": ["network", "ls", "-q"],
    }
    results = {}
    for kind, command in commands.items():
        for label in labels:
            command.extend(("--filter", "label=" + label))
        try:
            result = _signal_safe_docker_run(command, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise GateFailure(
                f"live isolation {kind} inventory failed: {error}"
            ) from error
        results[kind] = {
            "returncode": result.returncode,
            "stderr": result.stderr,
            "ids": [line.strip() for line in result.stdout.splitlines() if line.strip()],
        }
    host_path = Path("/tmp") / f"go-edge-isolation-resolver-{run_id}.conf"
    return {
        "labels": list(labels),
        "containers": results["containers"],
        "networks": results["networks"],
        "host_file_path": str(host_path),
        "host_file_exists": host_path.exists() or host_path.is_symlink(),
    }


def validate_soak_environment(environment, expected_s3, support_inspector=docker_support_container):
    environment = require_mapping(environment, "release soak environment")
    require(
        set(environment) == {
            "platform", "cpu_count", "docker_server", "network", "s3_bucket",
            "s3_container", "support_container", "support_container_final",
        },
        "release soak environment fields are incomplete",
    )
    require(
        isinstance(environment.get("platform"), str) and environment["platform"]
        and positive_int(environment.get("cpu_count"))
        and isinstance(environment.get("docker_server"), str) and environment["docker_server"]
        and isinstance(environment.get("network"), str) and environment["network"]
        and isinstance(environment.get("s3_container"), str) and environment["s3_container"]
        and isinstance(environment.get("s3_bucket"), str)
        and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", environment["s3_bucket"]),
        "release soak environment values are invalid",
    )
    reported = validate_support_container_evidence(
        environment.get("support_container"), "release soak support container",
    )
    reported_final = validate_support_container_evidence(
        environment.get("support_container_final"), "release soak final support container",
    )
    require(
        reported_final == reported,
        "release soak support container changed before final evidence collection",
    )
    require(
        reported["container"]["requested_ref"] == environment["s3_container"]
        and reported["network"]["requested_ref"] == environment["network"],
        "release soak support container references do not match its environment",
    )

    expected_s3 = require_mapping(expected_s3, "core S3 image")
    expected_repo_digests = expected_s3.get("repo_digests")
    require(
        isinstance(expected_s3.get("ref"), str) and expected_s3["ref"]
        and re.fullmatch(r"sha256:[0-9a-f]{64}", expected_s3.get("id", "")) is not None
        and isinstance(expected_repo_digests, list) and expected_repo_digests
        and len(expected_repo_digests) == len(set(expected_repo_digests))
        and all(
            isinstance(item, str)
            and re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", item) is not None
            for item in expected_repo_digests
        ),
        "core S3 image identity is incomplete",
    )
    require(
        reported["image"] == {
            "configured_ref": expected_s3["id"],
            "id": expected_s3["id"],
            "repo_digests": sorted(expected_repo_digests),
        },
        "release soak support image differs from the core S3 image",
    )
    try:
        live = support_inspector(environment["s3_container"], environment["network"])
    except GateFailure:
        raise
    except Exception as error:
        raise GateFailure(f"live S3 support container could not be inspected: {error}") from error
    live = validate_support_container_evidence(live, "live S3 support container")
    require(live == reported_final, "release soak support container or network drifted from recorded evidence")
    return environment


def validate_source_subset(label, reported, current, exact_paths=None):
    require(isinstance(reported, dict) and reported, f"{label} source snapshot is missing")
    current = source_content_hashes(current)
    if exact_paths is not None:
        require(set(reported) == set(exact_paths), f"{label} source file set is incomplete")
    for name, expected in reported.items():
        require(name in current, f"{label} source is outside the canonical snapshot: {name}")
        require(current[name] == expected, f"{label} source hash drifted: {name}")


def _validate_core(
    report, current_sources, reports_dir, image_inspector=docker_image,
    semantic_validator=core_artifact_contract.validate_all,
):
    ensure_no_forbidden_status(report, "core")
    require(report.get("schema_version") == 2, "core manifest is not schema v2")
    require(report.get("status") == "passed" and report.get("stage") == "complete", "core gate did not pass")
    started = parse_time(report.get("started_at"), "core.started_at")
    finished = parse_time(report.get("finished_at"), "core.finished_at")
    require(finished >= started, "core gate timestamps are reversed")
    required = report.get("required_stages")
    completed = report.get("completed")
    require(isinstance(required, list) and len(required) == 52, "core gate does not require exactly 52 stages")
    require(len(required) == len(set(required)) and set(required) == set(CORE_STAGES), "core stage contract differs from the production contract")
    require(isinstance(completed, dict) and set(completed) == set(CORE_STAGES), "core completed stages differ from the required 52 stages")
    current_hashes = source_content_hashes(current_sources)
    require(report.get("source_sha256") == current_hashes, "core source snapshot differs from the current source")
    require(report.get("source_snapshot_sha256") == snapshot_digest(current_hashes), "core aggregate source hash is invalid")

    core_artifacts = []
    seen = set()
    for stage in required:
        result = completed[stage]
        stage_finished = parse_time(result.get("finished_at"), f"core.{stage}.finished_at")
        require(started <= stage_finished <= finished, f"core stage timestamp is outside the gate: {stage}")
        artifacts = result.get("artifacts")
        require(isinstance(artifacts, dict) and artifacts, f"core stage has no artifacts: {stage}")
        for name, expected in artifacts.items():
            relative = Path(name)
            require(not relative.is_absolute() and ".." not in relative.parts, f"unsafe core artifact path: {name}")
            path = (reports_dir / relative).resolve()
            require_within(path, reports_dir, f"core artifact {name}")
            actual = artifact_record(path)
            require(actual["sha256"] == expected, f"core artifact hash drifted: {name}")
            key = (stage, name)
            require(key not in seen, f"duplicate core artifact entry: {stage}/{name}")
            seen.add(key)
            core_artifacts.append({"stage": stage, **actual})

    images = report.get("images")
    require(
        isinstance(images, dict) and set(images) == CORE_IMAGE_NAME_SET,
        "core image identities must be exactly go, native, engine, tests, and s3",
    )
    live_images = {}
    for name in CORE_IMAGE_NAMES:
        recorded = images[name]
        require(isinstance(recorded, dict), f"core image record is invalid: {name}")
        image_id = recorded.get("id")
        require(
            isinstance(image_id, str)
            and CONTENT_ADDRESSED_IMAGE_ID.fullmatch(image_id) is not None,
            f"core image ID is not content addressed: {name}",
        )
        require(recorded.get("ref"), f"core image reference is missing: {name}")
        try:
            live = image_inspector(recorded["ref"])
        except Exception as error:
            raise GateFailure(f"core image cannot be resolved: {name}: {error}") from error
        require(live["id"] == recorded["id"], f"core image reference drifted: {name}")
        live_images[name] = live
    try:
        semantic_contract = semantic_validator(
            root=reports_dir.parent, manifest=report, reports=reports_dir,
        )
    except core_artifact_contract.ContractError as error:
        raise GateFailure(f"core artifact semantic contract failed: {error}") from error
    require(
        isinstance(semantic_contract, dict)
        and semantic_contract.get("status") == "passed"
        and semantic_contract.get("stages") == len(CORE_STAGES)
        and semantic_contract.get("artifacts")
        == core_artifact_contract.REGISTRY["artifact_count"],
        "core artifact semantic contract result is incomplete",
    )
    buildx_artifact = reports_dir / "buildx-inspect.json"
    try:
        buildx_value = strict_json_loads(
            buildx_artifact.read_text(encoding="utf-8"),
            "core Buildx inspection",
        )
        buildx_inspect.validate_record(
            buildx_value, root=reports_dir.parent,
        )
    except buildx_inspect.InspectError as error:
        raise GateFailure(f"core Buildx inspection failed: {error}") from error
    except OSError as error:
        raise GateFailure(
            f"core Buildx inspection could not be read: {error}"
        ) from error
    return {
        "started": started,
        "finished": finished,
        "go_id": images["go"]["id"],
        "go_ref": images["go"]["ref"],
        "images": images,
        "live_images": live_images,
        "artifacts": core_artifacts,
        "semantic_contract": semantic_contract,
        "buildx_inspect": buildx_value,
    }


def validate_core(
    report, current_sources, reports_dir, image_inspector=docker_image,
    semantic_validator=core_artifact_contract.validate_all,
):
    """Validate core evidence and normalize malformed inputs to GateFailure."""
    try:
        return _validate_core(
            report, current_sources, reports_dir, image_inspector, semantic_validator,
        )
    except GateFailure:
        raise
    except Exception as error:
        raise GateFailure(f"core report is malformed: {error}") from error


def validate_run_core(path, current_sources, not_before):
    """Load and fully validate freshly generated core evidence before long probes."""
    try:
        report = load_report("core", path, {}, root=REPORTS.parent)
        context = validate_core(report, current_sources, REPORTS)
        require(context["started"] >= not_before, "core report predates this production run")
        return context
    except GateFailure:
        raise
    except Exception as error:
        raise GateFailure(f"core report validation failed: {error}") from error


def validate_core_buildx_binding(context, overrides, host_runtime, root=ROOT):
    try:
        live_plugin, live_plugin_size = buildx_inspect.plugin_executable()
        require(
            live_plugin == host_runtime["docker"]["buildx_plugin"],
            "current Buildx plugin executable differs from the host runtime",
        )
        return buildx_inspect.validate_record(
            context["buildx_inspect"],
            expected_config=overrides["BUILDX_CONFIG"],
            expected_plugin_version=host_runtime["docker"]["buildx"]["version"],
            expected_plugin_identity=live_plugin,
            expected_plugin_size_bytes=live_plugin_size,
            root=root,
        )
    except buildx_inspect.InspectError as error:
        raise GateFailure(
            f"core Buildx inspection is not bound to the formal run: {error}"
        ) from error
    except (KeyError, TypeError) as error:
        raise GateFailure(
            f"core Buildx inspection binding is incomplete: {error}"
        ) from error


def validate_dns_rebind_observation(value, mode, record_type, answer, allowed, label):
    value = require_mapping(value, label)
    require(
        value.get("mode") == mode
        and value.get("record_type") == record_type
        and value.get("answer") == answer,
        f"{label} DNS answer identity is invalid",
    )
    response = require_mapping(value.get("response"), f"{label} response")
    require(response.get("tenant") == "a", f"{label} did not execute in the retained tenant worker")
    result = require_mapping(response.get("result"), f"{label} worker result")
    if allowed:
        require(
            result == {"ok": True, "value": {"status": 200, "body": "public-marker"}},
            f"{label} public baseline did not succeed exactly",
        )
    else:
        message = str(result.get("message", "")).lower()
        require(
            result.get("ok") is False
            and result.get("name") == "TypeError"
            and "connect" in message
            and "dns error" not in message
            and "failed to lookup" not in message,
            f"{label} did not fail closed after successful DNS resolution",
        )
    queries = value.get("queries")
    require(isinstance(queries, list) and queries, f"{label} has no authoritative DNS queries")
    for query in queries:
        require_mapping(query, f"{label} query")
        require(
            positive_int(query.get("sequence"))
            and query.get("name") == "dynamic-rebind.test"
            and query.get("qtype") in {"A", "AAAA"}
            and query.get("mode") == mode,
            f"{label} query provenance is invalid",
        )
        parse_time(query.get("timestamp"), f"{label} query timestamp")
        if query.get("answer") is not None:
            require(query.get("ttl_seconds") == 1, f"{label} DNS TTL is not one second")
    matched = [
        query["sequence"] for query in queries
        if query.get("qtype") == record_type
        and query.get("answer") == answer
        and query.get("ttl_seconds") == 1
    ]
    require(
        matched and value.get("matched_query_sequences") == matched,
        f"{label} answer was not observed from the authoritative DNS fixture",
    )
    return queries


def validate_dns_rebinding(environment):
    evidence = require_mapping(environment.get("dns_rebinding"), "isolation DNS rebinding")
    require(
        evidence.get("hostname") == "dynamic-rebind.test"
        and evidence.get("ttl_seconds") == 1
        and evidence.get("authoritative") is True,
        "isolation DNS authority or low-TTL contract is invalid",
    )
    docker_targets = require_mapping(
        (environment.get("docker") or {}).get("targets"), "isolation Docker targets",
    )
    public_answer = docker_targets.get("public_test")
    require(isinstance(public_answer, str) and public_answer, "isolation public DNS target is missing")
    cases = evidence.get("cases")
    require(
        isinstance(cases, list) and len(cases) == len(DNS_REBIND_TARGETS)
        and {row.get("target") for row in cases if type(row) is dict} == set(DNS_REBIND_TARGETS),
        "isolation DNS rebinding case set is incomplete",
    )
    by_target = {row["target"]: row for row in cases}
    flattened_queries = []
    expected_transitions = [("public", 1, public_answer)]
    observation_queries = []
    for target, (record_type, answer_source) in DNS_REBIND_TARGETS.items():
        row = require_mapping(by_target[target], f"isolation DNS case {target}")
        answer = docker_targets.get(answer_source) if answer_source in docker_targets else answer_source
        require(
            isinstance(answer, str) and answer
            and row.get("record_type") == record_type
            and row.get("forbidden_answer") == answer,
            f"isolation DNS case {target} target identity is invalid",
        )
        for path in ("direct", "redirect"):
            branch = require_mapping(row.get(path), f"isolation DNS case {target} {path}")
            allowed_queries = validate_dns_rebind_observation(
                branch.get("allowed"), "public", "A", public_answer, True,
                f"isolation DNS case {target} {path} allowed",
            )
            blocked_queries = validate_dns_rebind_observation(
                branch.get("blocked"), target, record_type, answer, False,
                f"isolation DNS case {target} {path} blocked",
            )
            flattened_queries.extend(allowed_queries)
            flattened_queries.extend(blocked_queries)
            observation_queries.extend((allowed_queries, blocked_queries))
            expected_transitions.extend((
                ("public", 1, public_answer),
                (target, 1 if record_type == "A" else 28, answer),
            ))
    queries = evidence.get("queries")
    require(
        queries == flattened_queries and evidence.get("query_count") == len(queries),
        "isolation DNS query log does not match per-case evidence",
    )
    transitions = evidence.get("answer_sequence")
    require(
        isinstance(transitions, list)
        and len(transitions) == len(expected_transitions)
        and all(type(row) is dict for row in transitions),
        "isolation DNS answer transition sequence is incomplete",
    )
    for index, (transition, expected) in enumerate(zip(transitions, expected_transitions)):
        mode, record_type, answer = expected
        require(
            transition.get("mode") == mode
            and transition.get("type") == record_type
            and transition.get("answer") == answer
            and nonnegative_int(transition.get("sequence")),
            "isolation DNS answer transition identity is invalid",
        )
        if index == 0:
            require(transition["sequence"] == 0, "isolation DNS initial transition is invalid")
            continue
        parse_time(transition.get("timestamp"), "isolation DNS transition timestamp")
        current_sequences = [query["sequence"] for query in observation_queries[index - 1]]
        previous_sequences = (
            [query["sequence"] for query in observation_queries[index - 2]]
            if index > 1 else []
        )
        require(
            transition["sequence"] < min(current_sequences)
            and (not previous_sequences or transition["sequence"] >= max(previous_sequences)),
            "isolation DNS transition/query ordering is invalid",
        )


def validate_isolation_cleanup(
    functional, environment, residual_inspector=docker_isolation_inventory,
):
    cleanup = require_mapping(functional.get("cleanup"), "isolation cleanup")
    require(
        exact_json_equal(cleanup, environment.get("cleanup")),
        "isolation functional and environment cleanup evidence differs",
    )
    run_id = cleanup.get("run_id")
    inventory = cleanup.get("inventory")
    require(
        set(cleanup) == {"status", "pass", "run_id", "inventory", "resource_count"}
        and isinstance(run_id, str) and re.fullmatch(r"[0-9a-f]{10}", run_id) is not None
        and cleanup.get("status") == "passed" and cleanup.get("pass") is True
        and isinstance(inventory, list) and inventory
        and type(cleanup.get("resource_count")) is int
        and cleanup["resource_count"] == len(inventory)
        and all(type(row) is dict for row in inventory),
        "isolation cleanup summary is incomplete",
    )
    expected_names = {
        "container": {prefix + run_id for prefix in ISOLATION_CONTAINER_PREFIXES},
        "network": {prefix + run_id for prefix in ISOLATION_NETWORK_PREFIXES},
        "host_http_server": {"host-marker-" + run_id},
        "host_file": {f"go-edge-isolation-resolver-{run_id}.conf"},
    }
    actual_names = {
        kind: {
            row.get("name") for row in inventory if row.get("kind") == kind
        }
        for kind in expected_names
    }
    require(
        actual_names == expected_names
        and len(inventory) == sum(len(names) for names in expected_names.values())
        and len({(row.get("kind"), row.get("name")) for row in inventory}) == len(inventory),
        "isolation cleanup resource inventory does not match the probe topology",
    )
    for row in inventory:
        kind = row.get("kind")
        require(
            row.get("run_id") == run_id and row.get("pass") is True
            and row.get("post_remove_absent") is True,
            f"isolation cleanup resource failed: {kind}",
        )
        require(
            not any(key.endswith("_error") or key == "refused_reason" for key in row),
            f"isolation cleanup resource contains an error: {kind}",
        )
        if kind in {"container", "network"}:
            expected_reason = (
                "no_such_container" if kind == "container"
                else "network_not_found"
            )
            expected_stderr = (
                f"Error response from daemon: No such container: {row['name']}"
                if kind == "container"
                else f"Error response from daemon: network {row['name']} not found"
            )
            require(
                set(row) == {
                    "kind", "name", "run_id", "ownership_verified",
                    "ownership_labels", "existed_before_cleanup",
                    "removal_returncode", "post_remove_inspect_returncode",
                    "post_remove_absence_reason", "post_remove_inspect_stdout",
                    "post_remove_inspect_stderr", "post_remove_absent", "pass",
                }
                and row.get("ownership_verified") is True
                and row.get("ownership_labels") == {
                    "probe": "multi-tenant-isolation", "run_id": run_id,
                }
                and row.get("existed_before_cleanup") is True
                and type(row.get("removal_returncode")) is int
                and row["removal_returncode"] == 0
                and type(row.get("post_remove_inspect_returncode")) is int
                and row["post_remove_inspect_returncode"] == 1
                and row.get("post_remove_absence_reason") == expected_reason
                and row.get("post_remove_inspect_stdout") == "[]"
                and row.get("post_remove_inspect_stderr") == expected_stderr,
                f"isolation {kind} removal evidence is invalid",
            )
        elif kind == "host_http_server":
            require(
                set(row) == {
                    "kind", "name", "run_id", "shutdown_returncode",
                    "server_close_returncode", "thread_join_returncode",
                    "socket_closed", "post_remove_absent", "pass",
                }
                and row.get("name") == "host-marker-" + run_id
                and type(row.get("shutdown_returncode")) is int
                and row["shutdown_returncode"] == 0
                and type(row.get("server_close_returncode")) is int
                and row["server_close_returncode"] == 0
                and type(row.get("thread_join_returncode")) is int
                and row["thread_join_returncode"] == 0
                and row.get("socket_closed") is True,
                "isolation host fixture cleanup evidence is invalid",
            )
        elif kind == "host_file":
            expected_name = f"go-edge-isolation-resolver-{run_id}.conf"
            expected_path = f"/tmp/{expected_name}"
            require(
                set(row) == {
                    "kind", "name", "host_path", "container_path", "run_id",
                    "ownership_verified", "existed_before_cleanup",
                    "regular_file_before_cleanup", "mode_before_cleanup",
                    "sha256_before_cleanup", "removal_returncode",
                    "post_remove_absent", "pass",
                }
                and row.get("name") == expected_name
                and row.get("host_path") == expected_path
                and row.get("container_path") == "/etc/resolv.conf"
                and row.get("ownership_verified") is True
                and row.get("existed_before_cleanup") is True
                and row.get("regular_file_before_cleanup") is True
                and row.get("mode_before_cleanup") == "0644"
                and row.get("sha256_before_cleanup")
                == ISOLATION_RESOLVER_SHA256
                and type(row.get("removal_returncode")) is int
                and row["removal_returncode"] == 0,
                "isolation resolver fixture cleanup evidence is invalid",
            )
        else:
            raise GateFailure(f"isolation cleanup resource kind is invalid: {kind}")
    residual = require_mapping(
        residual_inspector(run_id), "live isolation residual inventory",
    )
    expected_path = f"/tmp/go-edge-isolation-resolver-{run_id}.conf"
    require(
        set(residual) == {
            "labels", "containers", "networks", "host_file_path",
            "host_file_exists",
        }
        and residual.get("labels") == [
            "go-edge-runtime.probe=multi-tenant-isolation",
            f"go-edge-runtime.run-id={run_id}",
        ]
        and residual.get("host_file_path") == expected_path
        and residual.get("host_file_exists") is False,
        "live isolation residual inventory identity is invalid",
    )
    for kind in ("containers", "networks"):
        row = require_mapping(
            residual.get(kind), f"live isolation residual {kind}",
        )
        require(
            set(row) == {"returncode", "stderr", "ids"}
            and type(row.get("returncode")) is int
            and row["returncode"] == 0
            and row.get("stderr") == ""
            and row.get("ids") == [],
            f"live isolation residual {kind} are not empty",
        )
    return cleanup


def expected_isolation_security_contract(include_net_admin):
    cap_add = [
        capability for capability in CANDIDATE_CAP_ADD
        if include_net_admin or capability != "NET_ADMIN"
    ]
    return {
        "user": CANDIDATE_USER,
        "readonly_rootfs": CANDIDATE_READONLY_ROOTFS,
        "cap_drop": list(CANDIDATE_CAP_DROP),
        "cap_add": cap_add,
        "privileged": CANDIDATE_PRIVILEGED,
        "security_opt": list(CANDIDATE_SECURITY_OPT),
        "tmpfs": dict(CANDIDATE_TMPFS),
        "required_env_entries": [f"EXT_AI_CACHE_DIR={CANDIDATE_AI_CACHE_DIR}"],
    }


def validate_isolation_security_contract(value, include_net_admin, label):
    value = require_mapping(value, label)
    expected = expected_isolation_security_contract(include_net_admin)
    require(
        set(value) == {"expected", "observed", "mismatches", "pass"}
        and exact_json_equal(value.get("expected"), expected)
        and exact_json_equal(value.get("observed"), expected)
        and value.get("mismatches") == []
        and value.get("pass") is True,
        f"{label} differs from the production security contract",
    )
    return value


def validate_isolation_resolver_fixture(environment, runtime, run_id):
    expected_name = f"go-edge-isolation-resolver-{run_id}.conf"
    expected_path = f"/tmp/{expected_name}"
    resolver = require_mapping(
        environment.get("resolver_fixture"), "isolation resolver fixture",
    )
    require(
        exact_json_equal(resolver, {
            "probe_only": True,
            "host_path": expected_path,
            "container_path": "/etc/resolv.conf",
            "requested_mode": "ro",
            "initial_mode": "0644",
        }),
        "isolation resolver fixture differs from the run-scoped contract",
    )
    expected_mounts = sorted((
        {
            "type": "bind",
            "source": str((ROOT / "integration/functions").resolve()),
            "destination": "/app/functions",
            "mode": "ro",
            "rw": False,
            "propagation": "rprivate",
        },
        {
            "type": "bind",
            "source": expected_path,
            "destination": "/etc/resolv.conf",
            "mode": "ro",
            "rw": False,
            "propagation": "rprivate",
        },
    ), key=lambda row: row["destination"])
    mounts = require_mapping(
        runtime.get("mount_contract"), "isolation runtime mount contract",
    )
    require(
        set(mounts) == {
            "probe_only_dns_fixture", "expected", "observed", "mismatches", "pass",
        }
        and mounts.get("probe_only_dns_fixture") is True
        and exact_json_equal(mounts.get("expected"), expected_mounts)
        and exact_json_equal(mounts.get("observed"), expected_mounts)
        and mounts.get("mismatches") == []
        and mounts.get("pass") is True,
        "isolation runtime mounts differ from the exact probe contract",
    )
    return resolver, mounts


def validate_isolation(functional, environment, candidate_id, current_sources, after):
    ensure_no_forbidden_status(functional, "isolation functional")
    ensure_no_forbidden_status(environment, "isolation environment")
    require(functional.get("status") == "passed", "isolation functional report did not pass")
    require(functional.get("image") == candidate_id, "isolation functional report used a different image")
    checks = functional.get("checks")
    require(isinstance(checks, dict) and set(checks) == ISOLATION_CHECKS and all(value is True for value in checks.values()), "isolation check set is incomplete")
    require(not functional.get("error"), "isolation functional report contains an error")
    started = parse_time(functional.get("timestamp"), "isolation.timestamp")
    env_started = parse_time(environment.get("started_at"), "isolation_environment.started_at")
    finished = parse_time(environment.get("finished_at"), "isolation_environment.finished_at")
    require(started == env_started and started >= after and finished >= started, "isolation reports are stale or have inconsistent timestamps")
    image = environment.get("image") or {}
    require(image.get("id") == candidate_id, "isolation environment used a different image")
    require(environment.get("worker_uid") == 65532, "isolation worker UID evidence is missing")
    validate_source_subset("isolation", environment.get("source_sha256"), current_sources, ISOLATION_SOURCES)
    runtime = require_mapping(environment.get("runtime"), "isolation runtime")
    validate_isolation_security_contract(
        runtime.get("security_contract"), True,
        "isolation runtime security contract",
    )
    cleanup = require_mapping(environment.get("cleanup"), "isolation cleanup")
    cleanup_run_id = cleanup.get("run_id")
    require(
        isinstance(cleanup_run_id, str) and cleanup_run_id,
        "isolation cleanup run identity is invalid",
    )
    validate_isolation_resolver_fixture(
        environment, runtime, cleanup_run_id,
    )
    required = require_mapping(
        environment.get("required_without_net_admin"),
        "isolation required-without-NET_ADMIN evidence",
    )
    require(required.get("fail_closed") is True and required.get("exit_code") not in (None, 0), "required loopback policy did not fail closed without NET_ADMIN")
    validate_isolation_security_contract(
        required.get("security_contract"), False,
        "isolation required-without-NET_ADMIN security contract",
    )
    targets = environment.get("root_target_reachability") or {}
    require(set(targets) == ISOLATION_ROOT_TARGETS, "isolation root reachability controls are incomplete")
    require(all(row.get("exit_code") == 0 and row.get("status") == 200 for row in targets.values()), "isolation adversarial targets were not proven reachable by root")
    counters = ((environment.get("policy") or {}).get("blocked_packet_assertions") or {})
    require(
        counters.get("private_or_host", 0) >= 1
        and counters.get("link_local_metadata", 0) >= 1
        and counters.get("ula_ipv6", 0) >= 1
        and counters.get("loopback_ipv6", 0) >= 1,
        "isolation firewall counters did not record every IPv4/IPv6 deny class",
    )
    validate_dns_rebinding(environment)
    validate_isolation_cleanup(functional, environment)
    return {"started": started, "finished": finished}


def validate_aws_resource(value, label, running=None, clean_temp=False):
    require(isinstance(value, dict) and value.get("exists") is True, f"{label} resource snapshot is missing")
    require(value.get("oom_killed") is False and value.get("restart_count") == 0, f"{label} recorded OOM or restart")
    limits = value.get("limits") or {}
    require(
        limits.get("memory_bytes") == 1024 ** 3
        and limits.get("nano_cpus") == 2_000_000_000
        and limits.get("pids_limit") == 256,
        f"{label} container limits are incomplete",
    )
    if running is not None:
        require(value.get("running") is running, f"{label} running state is invalid")
    if running is True:
        require(isinstance(value.get("observed"), dict) and value["observed"], f"{label} Docker resource observation is missing")
    host = value.get("host")
    require(isinstance(host, dict), f"{label} host diagnostics are missing")
    for field in AWS_RESOURCE_LIMITS:
        measurement = host.get(field)
        require(
            isinstance(measurement, int) and not isinstance(measurement, bool) and measurement >= 0,
            f"{label} host diagnostic is invalid: {field}",
        )
    if clean_temp:
        require(value.get("s3_staging_temp_files") == [], f"{label} retained S3 staging files")


def aws_resource_bounds(before, after, after_stop):
    """Recompute the AWS probe's bounded-growth contract independently."""
    snapshots = {"before": before, "after": after, "after_stop": after_stop}
    checks = {}
    values = {}
    baseline = before.get("host", {}) if isinstance(before, dict) else {}
    for field, (absolute, ratio) in AWS_RESOURCE_LIMITS.items():
        first = baseline.get(field)
        valid_first = isinstance(first, int) and not isinstance(first, bool) and first >= 0
        limit = max(absolute, first * ratio) if valid_first else None
        field_values = {
            phase: snapshot.get("host", {}).get(field) if isinstance(snapshot, dict) else None
            for phase, snapshot in snapshots.items()
        }
        values[field] = {"values": field_values, "growth_limit": limit}
        checks[field] = valid_first and all(
            isinstance(value, int) and not isinstance(value, bool)
            and value >= 0 and value - first <= limit
            for value in field_values.values()
        )
    for phase, snapshot in snapshots.items():
        checks[f"staging_temp_zero_{phase}"] = (
            isinstance(snapshot, dict) and snapshot.get("s3_staging_temp_files") == []
        )
    return {"pass": all(checks.values()), "checks": checks, "values": values}


def validate_aws_resource_check(reported, before, after, after_stop, label):
    expected = aws_resource_bounds(before, after, after_stop)
    require(isinstance(reported, dict), f"{label} bounded resource check is missing")
    require(reported == expected, f"{label} bounded resource check does not match its snapshots")
    require(expected["pass"] is True, f"{label} resource growth or staging cleanup did not pass")


def validate_fault_aws_recovery(
    recovery, case, candidate_id, run_id, bucket, required_tags,
    fault_finished_at, report_started, report_finished,
):
    label = f"AWS real post-fault recovery {case}"
    require(isinstance(recovery, dict), f"{label} is missing")
    require(
        recovery.get("pass") is True
        and recovery.get("evidence_class") == AWS_REAL_EVIDENCE,
        f"{label} did not pass or is misclassified",
    )
    fault_finished = parse_time(fault_finished_at, f"aws.faults.{case}.fault_finished_at")
    recovery_started = parse_time(recovery.get("started_at"), f"aws.faults.{case}.aws_recovery.started_at")
    recovery_finished = parse_time(recovery.get("finished_at"), f"aws.faults.{case}.aws_recovery.finished_at")
    require(
        report_started <= fault_finished <= recovery_started <= recovery_finished <= report_finished,
        f"{label} timestamp order is invalid",
    )
    expected_prefix = f"matrix/{run_id}/fault-recovery/{case}"
    key = recovery.get("key")
    key_pattern = re.compile(
        rf"^{re.escape(expected_prefix)}/recovery-canary-[0-9a-f]{{8}}-[0-9a-f]{{4}}-4[0-9a-f]{{3}}-"
        rf"[89ab][0-9a-f]{{3}}-[0-9a-f]{{12}}/canary[.]txt$"
    )
    expected_hash = hashlib.sha256(
        f"aws-fault-recovery:{run_id}:{case}".encode()
    ).hexdigest()
    require(recovery.get("candidate_image_id") == candidate_id, f"{label} used a different candidate image")
    require(recovery.get("bucket") == bucket, f"{label} used a different bucket")
    require(recovery.get("bucket_tags") == required_tags, f"{label} bucket tags are not bound to this run")
    require(recovery.get("prefix") == expected_prefix, f"{label} prefix is not uniquely bound to the fault")
    require(isinstance(key, str) and key_pattern.fullmatch(key), f"{label} key is invalid")
    require(
        recovery.get("transport") == "aws-regional-https-sigv4"
        and recovery.get("endpoint_override") is False,
        f"{label} did not use the direct AWS TLS/SigV4 path",
    )
    body = recovery.get("body")
    require(
        isinstance(body, dict)
        and set(body) == {"key", "size", "sha256", "matched", "endpointOverride"}
        and body.get("key") == key
        and type(body.get("size")) is int
        and body["size"] == len(f"aws-fault-recovery:{run_id}:{case}".encode())
        and body.get("sha256") == expected_hash
        and body.get("matched") is True
        and body.get("endpointOverride") == "",
        f"{label} candidate write/read body is invalid",
    )
    seconds = recovery.get("seconds")
    removal = recovery.get("remove") or {}
    require(
        type(recovery.get("status")) is int and recovery["status"] == 200
        and nonnegative_number(seconds)
        and recovery.get("content_sha256") == expected_hash
        and recovery.get("write_read_match") is True
        and recovery.get("cli_content_sha256") == expected_hash
        and type(recovery.get("cli_content_size")) is int
        and recovery["cli_content_size"] == len(f"aws-fault-recovery:{run_id}:{case}".encode()),
        f"{label} content proof is invalid",
    )
    require(
        removal.get("pass") is True
        and type(removal.get("status")) is int and removal["status"] == 200
        and nonnegative_number(removal.get("seconds"))
        and removal.get("body") == {"key": key, "removed": True, "endpointOverride": ""},
        f"{label} candidate remove proof is invalid",
    )
    require(
        recovery.get("remaining_objects") == []
        and recovery.get("remaining_multipart_uploads") == []
        and recovery.get("objects_zero_residual") is True
        and recovery.get("multipart_zero_residual") is True,
        f"{label} CLI object or multipart cleanup proof failed",
    )
    require(recovery.get("runtime_log_clean") is True, f"{label} runtime log check failed")
    validate_aws_resource(recovery.get("resources_before"), f"{label} before", running=True)
    validate_aws_resource(recovery.get("resources_after"), f"{label} after", running=True)
    validate_aws_resource(
        recovery.get("container_after_stop"), f"{label} stopped", running=False, clean_temp=True,
    )
    validate_aws_resource_check(
        recovery.get("resource_check"), recovery["resources_before"], recovery["resources_after"],
        recovery["container_after_stop"], label,
    )
    return expected_prefix, key


def _aws_cleanup_inventory_records(value, result):
    allowed = {"docker_container", "fault_endpoint", "temporary_file", "temporary_directory"}
    if isinstance(value, dict):
        if value.get("kind") in allowed:
            row = dict(value)
            row.pop("container_after_stop", None)
            result.append(row)
            return
        for child in value.values():
            _aws_cleanup_inventory_records(child, result)
    elif isinstance(value, list):
        for child in value:
            _aws_cleanup_inventory_records(child, result)


def validate_aws_cleanup(report, run_id, bucket):
    cleanup = require_mapping(report.get("cleanup"), "AWS cleanup")
    temporary = require_mapping(report.get("temporary_resources"), "AWS temporary resources")
    inventory = cleanup.get("inventory")
    temporary_inventory = temporary.get("inventory")
    require(
        cleanup.get("status") == "passed" and cleanup.get("pass") is True
        and cleanup.get("resource_cleanup_pass") is True
        and isinstance(inventory, list) and inventory
        and cleanup.get("resource_count") == len(inventory)
        and all(type(row) is dict for row in inventory),
        "AWS cleanup summary is incomplete",
    )
    require(
        temporary.get("status") == "passed" and temporary.get("pass") is True
        and temporary.get("run_id") == run_id
        and isinstance(temporary_inventory, list) and temporary_inventory
        and temporary.get("after_cleanup") == {
            "exists": False, "files": 0, "bytes": 0, "mode_0600_files": 0,
        },
        "AWS temporary resource cleanup proof is incomplete",
    )
    require(
        cleanup.get("bucket") == bucket and cleanup.get("run_id") == run_id
        and cleanup.get("marker_verified") is True
        and cleanup.get("delete_bucket_returncode") == 0
        and cleanup.get("bucket_absent") is True
        and cleanup.get("objects_absent") is True
        and cleanup.get("multipart_uploads_absent") is True,
        "AWS temporary bucket cleanup proof is incomplete",
    )
    before = require_mapping(cleanup.get("before"), "AWS cleanup before")
    before_delete = require_mapping(cleanup.get("before_bucket_delete"), "AWS cleanup before bucket delete")
    require(
        before.get("bucket_exists") is True
        and nonnegative_int(before.get("object_count"))
        and nonnegative_int(before.get("multipart_upload_count"))
        and cleanup.get("deleted_objects") == before["object_count"]
        and cleanup.get("aborted_uploads") == before["multipart_upload_count"]
        and before_delete == {
            "objects_absent": True, "multipart_uploads_absent": True,
            "object_count": 0, "multipart_upload_count": 0,
        },
        "AWS bucket contents were not fully accounted for before deletion",
    )
    abort_codes = cleanup.get("abort_returncodes")
    delete_codes = cleanup.get("delete_batch_returncodes")
    require(
        isinstance(abort_codes, list) and len(abort_codes) == cleanup["aborted_uploads"]
        and all(type(code) is int and code == 0 for code in abort_codes)
        and isinstance(delete_codes, list)
        and all(type(code) is int and code == 0 for code in delete_codes),
        "AWS bucket cleanup command results are incomplete",
    )
    validate_aws_cleanup_absence(cleanup.get("after"))

    allowed_kinds = {
        "docker_container", "fault_endpoint", "temporary_file",
        "temporary_directory", "aws_s3_bucket",
    }
    require(
        len({(row.get("kind"), row.get("name")) for row in inventory}) == len(inventory),
        "AWS cleanup inventory contains duplicate resources",
    )
    for row in inventory:
        kind = row.get("kind")
        require(
            kind in allowed_kinds and row.get("run_id") == run_id
            and row.get("pass") is True and row.get("post_remove_absent") is True
            and not any(key.endswith("_error") or key == "refused_reason" for key in row),
            f"AWS cleanup inventory resource failed: {kind}",
        )
        if kind == "docker_container":
            require(
                row.get("existed_before_cleanup") is True
                and row.get("pre_cleanup_absent") is False
                and row.get("pre_cleanup_inspect_returncode") == 0
                and row.get("ownership_verified") is True
                and row.get("ownership_labels") == {"probe": "s3-aws-matrix", "run_id": run_id}
                and row.get("stop_returncode") == 0 and row.get("removal_returncode") == 0
                and type(row.get("post_remove_inspect_returncode")) is int
                and row["post_remove_inspect_returncode"] != 0
                and row.get("post_remove_process_absent") is True,
                "AWS runtime container removal proof is invalid",
            )
        elif kind == "fault_endpoint":
            require(
                row.get("shutdown_returncode") == 0
                and row.get("server_close_returncode") == 0
                and row.get("thread_join_returncode") == 0
                and row.get("handler_threads_remaining") == 0
                and row.get("handler_threads_absent") is True
                and row.get("socket_closed") is True,
                "AWS fault endpoint cleanup proof is invalid",
            )
        elif kind in {"temporary_file", "temporary_directory"}:
            require(
                row.get("removal_returncode") == 0
                and type(row.get("credential_material")) is bool
                and isinstance(row.get("mode_before"), str)
                and (row.get("bytes_before") is None or nonnegative_int(row.get("bytes_before")))
                and (not row["credential_material"] or row.get("mode_before") == "0o600")
                and ("existed_before_cleanup" not in row or row["existed_before_cleanup"] is True),
                "AWS temporary file or directory cleanup proof is invalid",
            )
        else:
            require(
                row.get("name") == bucket and row.get("removal_returncode") == 0
                and row.get("objects_absent") is True
                and row.get("multipart_uploads_absent") is True,
                "AWS S3 bucket cleanup inventory proof is invalid",
            )

    def require_kind(value, kind, label):
        row = require_mapping(value, label)
        require(row.get("kind") == kind, f"{label} kind is invalid")
        return row

    real_rows = {
        row.get("case"): row for row in (report.get("aws") or {}).get("cases", [])
        if type(row) is dict
    }
    for name in AWS_CASES:
        require_kind((real_rows.get(name) or {}).get("cleanup"), "docker_container", f"AWS {name} cleanup")
    credential = real_rows.get("invalid-credentials-recovery") or {}
    require_kind(credential.get("fault_cleanup"), "docker_container", "AWS credential fault cleanup")
    require_kind((credential.get("recovery") or {}).get("cleanup"), "docker_container", "AWS credential recovery cleanup")
    rollover = real_rows.get("multipart-sigterm-rollover") or {}
    require_kind(rollover.get("runtime_a_cleanup"), "docker_container", "AWS rollover runtime A cleanup")
    require_kind((rollover.get("recovery") or {}).get("cleanup"), "docker_container", "AWS rollover runtime B cleanup")
    fault_rows = {
        row.get("case"): row for row in (report.get("faults") or {}).get("cases", [])
        if type(row) is dict
    }
    for name in AWS_FAULT_CASES:
        row = fault_rows.get(name) or {}
        require_kind(row.get("cleanup"), "docker_container", f"AWS injected fault {name} cleanup")
        if name != "dns-failure":
            require_kind(row.get("endpoint_cleanup"), "fault_endpoint", f"AWS injected fault {name} endpoint cleanup")
        aws_recovery = row.get("aws_recovery") or {}
        require_kind(aws_recovery.get("cleanup"), "docker_container", f"AWS post-fault recovery {name} cleanup")
        require_kind(aws_recovery.get("download_cleanup"), "temporary_file", f"AWS post-fault recovery {name} download cleanup")
        if name != "delete-partial-retry":
            recovery = row.get("recovery") or {}
            require_kind(recovery.get("cleanup"), "docker_container", f"AWS local recovery {name} cleanup")
            require_kind(recovery.get("endpoint_cleanup"), "fault_endpoint", f"AWS local recovery {name} endpoint cleanup")

    expected = []
    _aws_cleanup_inventory_records(report.get("aws"), expected)
    _aws_cleanup_inventory_records(report.get("faults"), expected)
    expected.extend(temporary_inventory)
    expected.append({
        "kind": "aws_s3_bucket", "name": bucket, "run_id": run_id,
        "removal_returncode": 0, "post_remove_absent": True,
        "objects_absent": True, "multipart_uploads_absent": True, "pass": True,
    })
    canonical = lambda row: json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False)
    # A single runtime can serve several real AWS cases. Each case retains the
    # same cleanup proof, while the global inventory contains every resource
    # exactly once. Collapse only byte-for-byte equivalent references; a
    # conflicting duplicate remains a hard failure.
    expected_by_resource = {}
    for row in expected:
        identity = (row.get("kind"), row.get("name"))
        previous = expected_by_resource.get(identity)
        require(
            previous is None or canonical(previous) == canonical(row),
            "AWS cleanup references disagree for shared resource: "
            f"{identity[0]}/{identity[1]}",
        )
        if previous is None:
            expected_by_resource[identity] = row
    expected = list(expected_by_resource.values())
    require(
        sorted(map(canonical, inventory)) == sorted(map(canonical, expected)),
        "AWS cleanup inventory is not cross-bound to case and temporary-resource evidence",
    )
    return cleanup


def validate_aws(
    report, candidate_id, after, expected_region=None, expected_account_id=None,
    expected_principal_regex=None, expected_principal_prefix=None,
):
    ensure_no_forbidden_status(report, "AWS matrix")
    require(report.get("schema") == 3 and report.get("status") == "passed", "real AWS matrix is not a passed schema-v3 report")
    started = parse_time(report.get("generated_at"), "aws.generated_at")
    finished = parse_time(report.get("finished_at"), "aws.finished_at")
    require(started >= after and finished >= started, "AWS matrix is stale or has inconsistent timestamps")
    require((report.get("go_image") or {}).get("id") == candidate_id, "AWS matrix used a different image")
    for section in ("preflight", "aws", "faults", "cleanup", "temporary_resources"):
        require((report.get(section) or {}).get("status") == "passed", f"AWS {section} did not pass")
    preflight = report["preflight"]
    run_id = report.get("run_id")
    temporary_bucket = preflight.get("temporary_bucket")
    require(
        isinstance(run_id, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}", run_id),
        "AWS run id is invalid",
    )
    require(
        isinstance(temporary_bucket, str)
        and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", temporary_bucket),
        "AWS temporary bucket name is invalid",
    )
    identity = preflight.get("identity") or {}
    observed_region = preflight.get("region")
    observed_account = identity.get("account")
    observed_principal = identity.get("arn")
    require(
        observed_region and observed_account and observed_principal,
        "AWS identity or region evidence is missing",
    )
    require(
        not (expected_principal_regex and expected_principal_prefix),
        "only one expected AWS principal matcher may be used",
    )
    if expected_region:
        require(observed_region == expected_region, "AWS report region differs from the expected region")
    if expected_account_id:
        require(
            observed_account == expected_account_id,
            "AWS report account differs from the expected account",
        )
    if expected_principal_prefix:
        require(
            observed_principal.startswith(expected_principal_prefix),
            "AWS report principal differs from the expected principal prefix",
        )
    if expected_principal_regex:
        try:
            principal_pattern = re.compile(expected_principal_regex)
        except re.error as error:
            raise GateFailure(f"expected AWS principal regex is invalid: {error}") from error
        require(
            principal_pattern.fullmatch(observed_principal) is not None,
            "AWS report principal differs from the expected principal regex",
        )
    required_tags = preflight.get("required_tags")
    require(required_tags == {"go-edge-runtime-aws-matrix": "true", "go-edge-runtime-run-id": run_id}, "AWS ownership tags are invalid")
    validate_aws_cleanup(report, run_id, temporary_bucket)
    require(report["aws"].get("evidence_class") == AWS_REAL_EVIDENCE, "AWS real/injected evidence classification is missing")
    require(report["faults"].get("evidence_class") == AWS_INJECTED_EVIDENCE, "AWS fault evidence classification is missing")
    aws_rows = report["aws"].get("cases") or []
    require(
        {row.get("case") for row in aws_rows} == AWS_CASES | AWS_RECOVERY_CASES
        and len(aws_rows) == len(AWS_CASES) + len(AWS_RECOVERY_CASES),
        "AWS real case and recovery set is incomplete",
    )
    require(all(row.get("pass") is True and row.get("evidence_class") == AWS_REAL_EVIDENCE for row in aws_rows), "one or more real AWS cases failed or are misclassified")
    by_aws_case = {row["case"]: row for row in aws_rows}
    for name in AWS_CASES:
        row = by_aws_case[name]
        require(row.get("runtime_log_clean") is True, f"real AWS runtime log check failed: {name}")
        validate_aws_resource(row.get("resources_before"), f"AWS {name} before", running=True)
        validate_aws_resource(row.get("resources_after"), f"AWS {name} after", running=True)
        validate_aws_resource(row.get("container_after_stop"), f"AWS {name} stopped", running=False, clean_temp=True)
        validate_aws_resource_check(
            row.get("resource_check"), row["resources_before"], row["resources_after"],
            row["container_after_stop"], f"AWS {name}",
        )

    credential = by_aws_case["invalid-credentials-recovery"]
    require(credential.get("recovery_success") is True, "AWS credential recovery did not succeed")
    require(
        (credential.get("fault") or {}).get("rejected") is True
        and (credential.get("fault") or {}).get("status") == 500
        and ((credential.get("fault") or {}).get("body") or {}).get("ok") is False
        and len((credential.get("fault") or {}).get("invalid_credential_fingerprint", "")) == 16,
        "AWS invalid-credential rejection evidence is incomplete",
    )
    recovery = credential.get("recovery") or {}
    require(
        recovery.get("pass") is True and recovery.get("status") == 200
        and recovery.get("body") == {"text": "aws-live-世界", "copied": "aws-live-世界", "size": 15},
        "AWS valid-credential recovery response is invalid",
    )
    validate_aws_resource(credential.get("resources_before_fault"), "AWS credential fault before", running=True)
    validate_aws_resource(credential.get("resources_after_fault"), "AWS credential fault after", running=True)
    validate_aws_resource(credential.get("fault_container_after_stop"), "AWS credential fault stopped", running=False, clean_temp=True)
    validate_aws_resource_check(
        credential.get("fault_resource_check"), credential["resources_before_fault"],
        credential["resources_after_fault"], credential["fault_container_after_stop"],
        "AWS credential fault",
    )
    validate_aws_resource(recovery.get("resources_before"), "AWS credential recovery before", running=True)
    validate_aws_resource(recovery.get("resources_after"), "AWS credential recovery after", running=True)
    validate_aws_resource(recovery.get("container_after_stop"), "AWS credential recovery stopped", running=False, clean_temp=True)
    validate_aws_resource_check(
        recovery.get("resource_check"), recovery["resources_before"], recovery["resources_after"],
        recovery["container_after_stop"], "AWS credential recovery",
    )

    rollover = by_aws_case["multipart-sigterm-rollover"]
    rollover_fault = rollover.get("fault") or {}
    rollover_recovery = rollover.get("recovery") or {}
    require(
        rollover.get("recovery_success") is True
        and rollover_fault.get("status") == 200
        and rollover_fault.get("body", {}).get("armed") is True
        and len(rollover_fault.get("multipart_before_signal") or []) == 1
        and rollover_fault.get("multipart_after_signal") == []
        and rollover_fault.get("exit_code") in (0, 15, 143)
        and rollover_fault.get("shutdown_seconds", 99) <= 15,
        "real AWS multipart SIGTERM evidence is incomplete",
    )
    require(
        rollover_recovery.get("pass") is True
        and rollover_recovery.get("object_consistent") is True
        and rollover_recovery.get("body") == {"size": 6 * 1024 * 1024 + 29, "valid": True, "removed": True}
        and rollover_recovery.get("remaining_objects") == []
        and rollover_recovery.get("remaining_multipart_uploads") == []
        and rollover_recovery.get("multipart_zero_residual") is True,
        "real AWS multipart rollover recovery or cleanup failed",
    )
    validate_aws_resource(rollover.get("runtime_a_before"), "AWS rollover runtime A before", running=True)
    validate_aws_resource(rollover.get("runtime_a_armed"), "AWS rollover runtime A armed", running=True)
    validate_aws_resource(rollover.get("runtime_a_after"), "AWS rollover runtime A stopped", running=False, clean_temp=True)
    validate_aws_resource_check(
        rollover.get("runtime_a_resource_check"), rollover["runtime_a_before"],
        rollover["runtime_a_armed"], rollover["runtime_a_after"], "AWS rollover runtime A",
    )
    validate_aws_resource(rollover_recovery.get("resources_before"), "AWS rollover runtime B before", running=True)
    validate_aws_resource(rollover_recovery.get("resources_after"), "AWS rollover runtime B after", running=True)
    validate_aws_resource(rollover_recovery.get("container_after_stop"), "AWS rollover runtime B stopped", running=False, clean_temp=True)
    validate_aws_resource_check(
        rollover_recovery.get("resource_check"), rollover_recovery["resources_before"],
        rollover_recovery["resources_after"], rollover_recovery["container_after_stop"],
        "AWS rollover runtime B",
    )

    require(report["aws"].get("residual_keys") == [] and report["aws"].get("residual_multipart_uploads") == [], "AWS test prefix retained objects or multipart uploads")
    fault_rows = report["faults"].get("cases") or []
    require({row.get("case") for row in fault_rows} == AWS_FAULT_CASES and len(fault_rows) == len(AWS_FAULT_CASES), "AWS fault case set is incomplete")
    require(
        all(
            row.get("pass") is True
            and row.get("recovery_success") is True
            and row.get("aws_recovery_success") is True
            and row.get("candidate_image_id") == candidate_id
            and row.get("evidence_class") == AWS_INJECTED_EVIDENCE
            and "panic:" not in row.get("logs", "").lower()
            for row in fault_rows
        ),
        "one or more AWS fault/recovery cases failed, used another candidate, or are misclassified",
    )
    by_case = {row["case"]: row for row in fault_rows}
    for name in ("retry-429", "retry-503", "connection-reset"):
        row = by_case[name]
        require(
            row.get("attempts") == row.get("expected_attempts") == 3
            and row.get("status") == 500
            and (row.get("body") or {}).get("ok") is False,
            f"AWS retry attempt or injected failure response is invalid: {name}",
        )
    for name in ("dns-failure", "tls-failure"):
        row = by_case[name]
        require(
            row.get("status") == 500 and (row.get("body") or {}).get("ok") is False,
            f"AWS injected endpoint failure response is invalid: {name}",
        )
    partition = by_case["partition-timeout"]
    require(partition.get("status") == 500 and (partition.get("body") or {}).get("name") == "WorkerRequestCancelled", "AWS partition cancellation evidence is invalid")
    terminated = by_case["sigterm-close"]
    require(terminated.get("status") == 200 and terminated.get("body") == {"closed": True}, "AWS close-on-SIGTERM setup failed")
    require(terminated.get("exit_code") == 15 and terminated.get("shutdown_seconds", 99) <= 8, "AWS SIGTERM shutdown evidence is invalid")
    partial = by_case["delete-partial-retry"]
    require(
        partial.get("status") == 200
        and (partial.get("body") or {}).get("ok") is False
        and "InternalError" in (partial.get("body") or {}).get("message", "")
        and partial.get("delete_attempts") == 2
        and (partial.get("recovery") or {}).get("pass") is True
        and (partial.get("recovery") or {}).get("body") == {"ok": True}
        and (partial.get("recovery") or {}).get("remaining_objects") == [],
        "AWS partial DeleteObjects recovery evidence is invalid",
    )
    recovery_prefixes = set()
    recovery_keys = set()
    for name, row in by_case.items():
        validate_aws_resource(row.get("resources_before_fault"), f"AWS injected {name} before", running=True)
        validate_aws_resource(
            row.get("resources_after_fault"), f"AWS injected {name} after",
            running=False if name == "sigterm-close" else True,
            clean_temp=name == "sigterm-close",
        )
        validate_aws_resource(row.get("container_after_stop"), f"AWS injected {name} stopped", running=False, clean_temp=True)
        validate_aws_resource_check(
            row.get("resource_check"), row["resources_before_fault"], row["resources_after_fault"],
            row["container_after_stop"], f"AWS injected {name}",
        )
        prefix, key = validate_fault_aws_recovery(
            row.get("aws_recovery"), name, candidate_id, run_id,
            temporary_bucket, required_tags, row.get("fault_finished_at"),
            started, finished,
        )
        require(prefix not in recovery_prefixes, f"AWS post-fault recovery prefix was reused: {name}")
        require(key not in recovery_keys, f"AWS post-fault recovery key was reused: {name}")
        recovery_prefixes.add(prefix)
        recovery_keys.add(key)
        if name != "delete-partial-retry":
            injected_recovery = row.get("recovery") or {}
            require(
                injected_recovery.get("pass") is True
                and injected_recovery.get("evidence_class") == AWS_INJECTED_EVIDENCE
                and injected_recovery.get("status") == 200
                and injected_recovery.get("body") == {"ok": True, "value": True},
                f"AWS injected recovery response is invalid: {name}",
            )
            validate_aws_resource(injected_recovery.get("resources_before"), f"AWS injected recovery {name} before", running=True)
            validate_aws_resource(injected_recovery.get("resources_after"), f"AWS injected recovery {name} after", running=True)
            validate_aws_resource(injected_recovery.get("container_after_stop"), f"AWS injected recovery {name} stopped", running=False, clean_temp=True)
            validate_aws_resource_check(
                injected_recovery.get("resource_check"), injected_recovery["resources_before"],
                injected_recovery["resources_after"], injected_recovery["container_after_stop"],
                f"AWS injected recovery {name}",
            )
    require(
        len(recovery_prefixes) == len(AWS_FAULT_CASES)
        and len(recovery_keys) == len(AWS_FAULT_CASES),
        "AWS post-fault recovery prefixes or keys are not one-to-one with fault cases",
    )
    cleanup = report["cleanup"]
    require(cleanup.get("marker_verified") is True and cleanup.get("bucket") == preflight.get("temporary_bucket"), "AWS cleanup ownership evidence is invalid")
    before_delete = cleanup.get("before_bucket_delete") or {}
    require(
        before_delete.get("objects_absent") is True
        and before_delete.get("multipart_uploads_absent") is True
        and before_delete.get("object_count") == 0
        and before_delete.get("multipart_upload_count") == 0,
        "AWS bucket was not empty before deletion",
    )
    require(
        cleanup.get("bucket_absent") is True
        and cleanup.get("objects_absent") is True
        and cleanup.get("multipart_uploads_absent") is True,
        "AWS post-cleanup absence proof is incomplete",
    )
    validate_aws_cleanup_absence(cleanup.get("after"), "AWS deletion")
    temporary = report["temporary_resources"]
    require(
        temporary.get("after_cleanup") == {"exists": False, "files": 0, "bytes": 0, "mode_0600_files": 0},
        "AWS temporary credential/resource directory was not removed",
    )
    return {
        "started": started,
        "finished": finished,
        "identity": {
            "region": observed_region,
            "account_id": observed_account,
            "principal": observed_principal,
        },
    }


def median(values):
    values = sorted(values)
    require(values, "resource series is empty")
    middle = len(values) // 2
    return values[middle] if len(values) % 2 else (values[middle - 1] + values[middle]) / 2


def soak_resource_series_evidence(rows, section, field, growth_limit, high_water_limit):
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
    before = median(values[:width])
    after = median(values[-width:])
    absolute, ratio = growth_limit
    limit = max(absolute, before * ratio)
    window_count = min(RESOURCE_WINDOW_COUNT, len(values))
    windows = [
        values[index * len(values) // window_count:(index + 1) * len(values) // window_count]
        for index in range(window_count)
    ]
    window_medians = [median(window) for window in windows]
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


def soak_retired_worker_rate_evidence(rows):
    points = []
    for row in rows:
        elapsed = row.get("elapsed_seconds")
        runtime = row.get("runtime")
        value = runtime.get("retiredUserWorkersCount") if type(runtime) is dict else None
        if not nonnegative_number(elapsed) or type(value) is not int or value < 0:
            return {
                "first": None, "last": None, "monotonic": False,
                "max_rate_per_second": None, "overall_rate_per_second": None,
                "rate_limit_per_second": SOAK_RETIRED_USER_WORKER_RATE_LIMIT_PER_SECOND,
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
        and maximum <= SOAK_RETIRED_USER_WORKER_RATE_LIMIT_PER_SECOND
        and overall <= SOAK_RETIRED_USER_WORKER_RATE_LIMIT_PER_SECOND
    )
    return {
        "first": points[0][1] if points else None,
        "last": points[-1][1] if points else None,
        "monotonic": monotonic,
        "max_rate_per_second": maximum,
        "overall_rate_per_second": overall,
        "rate_limit_per_second": SOAK_RETIRED_USER_WORKER_RATE_LIMIT_PER_SECOND,
        "pass": passed,
    }


def recompute_soak_resources(samples):
    groups = {}
    for sample in samples:
        groups.setdefault(sample["generation"], []).append(sample)
    result = []
    for generation, rows in sorted(groups.items()):
        rows = sorted(rows, key=lambda row: row["elapsed_seconds"])
        checks, values = {}, {}
        for field, growth_limit in SOAK_HOST_LIMITS.items():
            evidence = soak_resource_series_evidence(
                rows, "host", field, growth_limit,
                SOAK_HOST_HIGH_WATER_LIMITS[field],
            )
            checks[field] = evidence["pass"]
            values[field] = evidence
        for field, growth_limit in SOAK_PROCESS_LIMITS.items():
            name = "processes_" + field
            evidence = soak_resource_series_evidence(
                rows, "processes", field, growth_limit,
                SOAK_PROCESS_HIGH_WATER_LIMITS[field],
            )
            checks[name] = evidence["pass"]
            values[name] = evidence
        active = soak_resource_series_evidence(
            rows, "runtime", "activeUserWorkersCount",
            SOAK_ACTIVE_USER_WORKER_LIMIT,
            SOAK_ACTIVE_USER_WORKER_HIGH_WATER_LIMIT,
        )
        checks["runtime_active_user_workers"] = active["pass"]
        values["runtime_active_user_workers"] = active
        retired = soak_retired_worker_rate_evidence(rows)
        checks["runtime_retired_user_workers"] = retired["pass"]
        values["runtime_retired_user_workers"] = retired
        request_counters_monotonic = bool(rows) and all(
            type(row.get("runtime")) is dict
            and type(row["runtime"].get("receivedRequestsCount")) is int
            and type(row["runtime"].get("handledRequestsCount")) is int
            and 0 <= row["runtime"]["handledRequestsCount"]
            <= row["runtime"]["receivedRequestsCount"]
            for row in rows
        ) and all(
            after["runtime"][field] >= before["runtime"][field]
            for before, after in zip(rows, rows[1:])
            for field in ("receivedRequestsCount", "handledRequestsCount")
        )
        checks["runtime_request_counters_monotonic"] = request_counters_monotonic
        values["runtime_request_counters"] = {
            "first_received": rows[0]["runtime"]["receivedRequestsCount"]
            if request_counters_monotonic else None,
            "last_received": rows[-1]["runtime"]["receivedRequestsCount"]
            if request_counters_monotonic else None,
            "first_handled": rows[0]["runtime"]["handledRequestsCount"]
            if request_counters_monotonic else None,
            "last_handled": rows[-1]["runtime"]["handledRequestsCount"]
            if request_counters_monotonic else None,
            "monotonic": request_counters_monotonic,
        }
        result.append({
            "generation": generation, "samples": len(rows), "values": values,
            "checks": checks, "pass": all(checks.values()),
        })
    return result


def validate_state_volume_usage(value, volume, generation, container, label):
    value = require_mapping(value, label)
    require(
        set(value) == {
            "volume", "generation", "container", "mount_destination",
            "filesystem_type", "block_size_bytes", "total_blocks",
            "capacity_bytes", "total_inodes", "mountinfo_matches",
            "mountinfo_filesystem_type", "mountinfo_source",
            "mountinfo_sha256", "quota_verified", "bytes", "inodes",
            "max_bytes", "max_inodes", "within_limits", "observed_at",
        }
        and value.get("volume") == volume
        and value.get("generation") == generation
        and value.get("container") == container
        and value.get("mount_destination") == CANDIDATE_STATE_DIR
        and value.get("filesystem_type") == "tmpfs"
        and type(value.get("block_size_bytes")) is int
        and not isinstance(value.get("block_size_bytes"), bool)
        and value["block_size_bytes"] > 0
        and type(value.get("total_blocks")) is int
        and not isinstance(value.get("total_blocks"), bool)
        and value["total_blocks"] > 0
        and type(value.get("capacity_bytes")) is int
        and value["capacity_bytes"]
        == value["block_size_bytes"] * value["total_blocks"]
        == STATE_VOLUME_MAX_BYTES
        and value.get("total_inodes") == STATE_VOLUME_MAX_INODES
        and value.get("mountinfo_matches") == 1
        and value.get("mountinfo_filesystem_type") == "tmpfs"
        and value.get("mountinfo_source") == "tmpfs"
        and isinstance(value.get("mountinfo_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", value["mountinfo_sha256"]) is not None
        and value.get("quota_verified") is True
        and type(value.get("bytes")) is int and value["bytes"] >= 0
        and type(value.get("inodes")) is int and value["inodes"] >= 0
        and type(value.get("max_bytes")) is int
        and value["max_bytes"] == STATE_VOLUME_MAX_BYTES
        and type(value.get("max_inodes")) is int
        and value["max_inodes"] == STATE_VOLUME_MAX_INODES
        and value.get("within_limits") is True
        and value["bytes"] <= STATE_VOLUME_MAX_BYTES
        and value["inodes"] <= STATE_VOLUME_MAX_INODES,
        f"{label} is invalid or exceeds its bound",
    )
    parse_time(value.get("observed_at"), f"{label}.observed_at")
    return value


def recompute_state_volume_analysis(samples, containers):
    result = []
    containers_by_generation = {
        row.get("generation"): row for row in containers
    }
    for generation, container in sorted(containers_by_generation.items()):
        observations = [
            row["state_volume_usage"] for row in samples
            if row.get("generation") == generation
            and type(row.get("state_volume_usage")) is dict
        ]
        final = container.get("state_volume_usage_final")
        sample_count = len(observations)
        if type(final) is dict:
            observations.append(final)
        valid = sample_count > 0 and type(final) is dict and all(
            row.get("generation") == generation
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
            and row["bytes"] >= 0
            and type(row.get("inodes")) is int
            and row["inodes"] >= 0
            and row.get("max_bytes") == STATE_VOLUME_MAX_BYTES
            and row.get("max_inodes") == STATE_VOLUME_MAX_INODES
            and row.get("within_limits") is True
            for row in observations
        )
        bytes_values = [row["bytes"] for row in observations] if valid else []
        inode_values = [row["inodes"] for row in observations] if valid else []
        byte_growth = max(bytes_values) - min(bytes_values) if valid else None
        inode_growth = max(inode_values) - min(inode_values) if valid else None
        bounded = (
            valid
            and max(bytes_values) <= STATE_VOLUME_MAX_BYTES
            and max(inode_values) <= STATE_VOLUME_MAX_INODES
            and byte_growth <= STATE_VOLUME_MAX_STEADY_GROWTH_BYTES
            and inode_growth <= STATE_VOLUME_MAX_STEADY_GROWTH_INODES
        )
        result.append({
            "generation": generation,
            "volume": container.get("state_volume"),
            "sample_count": sample_count,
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


def recompute_zombies(samples, expected_interval):
    groups = {}
    for sample in samples:
        groups.setdefault(sample["generation"], []).append(sample)
    result = []
    for generation, rows in sorted(groups.items()):
        ordered = sorted(rows, key=lambda row: row["elapsed_seconds"])
        active, events, previous, gaps = {}, [], set(), []
        seen, reappearances = set(), []
        observation_durations = []
        previous_finished = None
        previous_started = None
        for index, sample in enumerate(ordered):
            now = sample["elapsed_seconds"]
            observation_started = sample["observation_started_elapsed_seconds"]
            observation_finished = sample["observation_finished_elapsed_seconds"]
            require(
                0 <= observation_started <= observation_finished == now
                and (previous_finished is None or observation_started >= previous_finished),
                f"release soak process observation intervals overlap or are invalid for generation {generation}",
            )
            observation_durations.append(observation_finished - observation_started)
            if previous_started is not None:
                gaps.append(observation_finished - previous_started)
            previous_started = observation_started
            previous_finished = observation_finished
            current = {
                row["identity"]: row for row in sample["processes"]["zombie_processes"]
            }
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
        cadence_minimum = expected_interval * .5
        cadence_maximum = coverage_limit
        cadence_pass = (
            len(watch_rows) >= 2
            and all(
                cadence_minimum <= gap <= cadence_maximum
                for gap in watch_gaps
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
        result.append({
            "generation": generation,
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
        })
    return result


def validate_soak_production_config(report, candidate_id, environment, root=ROOT):
    requested = require_mapping(report.get("requested_config"), "release soak requested config")
    expected_requested_fields = {
        "image", "duration_seconds", "roll_interval_seconds", "sample_interval_seconds",
        "process_sample_interval_seconds", "diagnostics_interval", "drain_delay_seconds",
        "drain_timeout_seconds", "websocket_idle_seconds", "rate_scale",
        "minimum_scenario_successes", "network", "s3_bucket", "s3_container",
        "cpus", "memory", "memory_swap", "pids_limit", "output", "run_id", "keep_containers",
        "overwrite", "s3_access_key_sha256", "s3_secret_key_sha256",
    }
    require(set(requested) == expected_requested_fields, "release soak requested config fields differ")
    fixed = {
        "image": candidate_id,
        "duration_seconds": MIN_SOAK_SECONDS,
        "roll_interval_seconds": 6 * 3600,
        "sample_interval_seconds": 30,
        "process_sample_interval_seconds": 5,
        "diagnostics_interval": "5s",
        "drain_delay_seconds": 5.0,
        "drain_timeout_seconds": 90,
        "websocket_idle_seconds": 65,
        "rate_scale": 1.0,
        "minimum_scenario_successes": 100,
        "cpus": "2",
        "memory": "4g",
        "memory_swap": "4g",
        "pids_limit": 256,
        "run_id": None,
        "keep_containers": False,
        "overwrite": False,
        "s3_access_key_sha256": hashlib.sha256(b"edge-parity-test").hexdigest(),
        "s3_secret_key_sha256": hashlib.sha256(b"edge-parity-local-only-password").hexdigest(),
    }
    require(
        all(requested.get(key) == value for key, value in fixed.items()),
        "release soak did not use the exact production workload and resource configuration",
    )
    require(
        requested.get("network") == environment.get("network")
        and requested.get("s3_container") == environment.get("s3_container")
        and (
            requested.get("s3_bucket") is None
            or requested.get("s3_bucket") == environment.get("s3_bucket")
        ),
        "release soak requested storage or network config differs from its environment",
    )
    output_value = requested.get("output")
    require(type(output_value) is str and output_value, "release soak requested output is missing")
    output_path = (root / output_value).resolve()
    require_within(output_path, root / "reports", "release soak requested output")

    config = require_mapping(report.get("config"), "release soak config")
    expected_config_fields = {
        "resolved_run_id", "resolved_s3_bucket", "resolved_output",
        "roll_interval_seconds", "sample_interval_seconds",
        "process_sample_interval_seconds", "diagnostics_interval",
        "drain_delay_seconds", "rate_scale", "cpus", "memory", "memory_swap", "pids_limit",
        "docker_limits", "websocket_idle_seconds", "drain_timeout_seconds",
        "minimum_scenario_successes", "keep_containers", "scenario_intervals_seconds",
    }
    require(set(config) == expected_config_fields, "release soak resolved config fields differ")
    run_id = report.get("run_id")
    require(
        type(run_id) is str
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", run_id) is not None
        and config.get("resolved_run_id") == run_id,
        "release soak run identity is invalid",
    )
    require(
        config.get("resolved_s3_bucket") == environment.get("s3_bucket")
        and config.get("resolved_output") == str(output_path)
        and config.get("roll_interval_seconds") == requested["roll_interval_seconds"]
        and config.get("sample_interval_seconds") == requested["sample_interval_seconds"]
        and config.get("process_sample_interval_seconds") == requested["process_sample_interval_seconds"]
        and config.get("diagnostics_interval") == requested["diagnostics_interval"]
        and config.get("drain_delay_seconds") == requested["drain_delay_seconds"]
        and config.get("rate_scale") == requested["rate_scale"]
        and config.get("cpus") == requested["cpus"]
        and config.get("memory") == requested["memory"]
        and config.get("memory_swap") == requested["memory_swap"]
        and config.get("pids_limit") == requested["pids_limit"]
        and config.get("docker_limits") == SOAK_DOCKER_LIMITS
        and config.get("websocket_idle_seconds") == requested["websocket_idle_seconds"]
        and config.get("drain_timeout_seconds") == requested["drain_timeout_seconds"]
        and config.get("minimum_scenario_successes") == requested["minimum_scenario_successes"]
        and config.get("keep_containers") is False
        and config.get("scenario_intervals_seconds") == SOAK_SCENARIO_INTERVALS,
        "release soak resolved config does not match the exact production request",
    )
    require(
        report.get("duration_seconds") == requested["duration_seconds"],
        "release soak report duration differs from requested duration",
    )
    return config


def state_volume_name(run_id, generation):
    require(
        isinstance(run_id, str)
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", run_id) is not None
        and type(generation) is int and generation > 0,
        "release soak state volume identity is invalid",
    )
    return f"go-edge-release-soak-state-{run_id.lower()}-{generation}"


def exact_container_not_found(returncode, stdout, stderr, name):
    return (
        type(returncode) is int and returncode == 1
        and stdout == "[]\n"
        and stderr == f"Error: No such object: {name}\n"
    )


def exact_volume_not_found(returncode, stdout, stderr, name):
    return (
        type(returncode) is int and returncode == 1
        and stdout == "[]\n"
        and stderr == f"Error response from daemon: get {name}: no such volume\n"
    )


def candidate_runtime_expectations(
    root, run_id, generation, s3_bucket, diagnostics_interval,
    state_mountpoint_sha256=None,
):
    evidence_directory = (
        root / "reports" / "release-soak-runtime" / run_id
        / f"generation-{generation}"
    ).resolve()
    volume_name = state_volume_name(run_id, generation)
    return {
        "init": True,
        "entrypoint": CANDIDATE_ENTRYPOINT,
        "command": CANDIDATE_COMMAND,
        "working_dir": CANDIDATE_WORKING_DIR,
        "user": CANDIDATE_USER,
        "readonly_rootfs": CANDIDATE_READONLY_ROOTFS,
        "cap_drop": list(CANDIDATE_CAP_DROP),
        "privileged": CANDIDATE_PRIVILEGED,
        "security_opt": list(CANDIDATE_SECURITY_OPT),
        "tmpfs": dict(CANDIDATE_TMPFS),
        "volume_nocopy": {
            "type": "volume", "source": volume_name,
            "target": CANDIDATE_STATE_DIR, "read_only": False,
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
                "source": str((root / "integration/functions").resolve()),
                "destination": "/app/functions", "mode": "ro", "rw": False,
                "propagation": "rprivate",
            },
            {
                "type": "bind",
                "source": str(evidence_directory),
                "destination": "/diagnostics", "mode": "", "rw": True,
                "propagation": "rprivate",
            },
            {
                "type": "volume", "name": volume_name, "driver": "local",
                "source_sha256": state_mountpoint_sha256,
                "destination": CANDIDATE_STATE_DIR, "mode": "z", "rw": True,
                "propagation": "",
            },
        ), key=lambda row: row["destination"]),
    }


def validate_candidate_runtime_evidence(value, expected, label):
    value = require_mapping(value, label)
    require(
        set(value) == {
            "init", "entrypoint", "command", "working_dir",
            "user", "readonly_rootfs", "cap_drop", "required_environment",
            "cap_add", "privileged", "security_opt", "tmpfs",
            "volume_nocopy",
            "environment_names", "complete_environment_sha256",
            "port_binding", "mounts", "consistent",
        },
        f"{label} fields differ",
    )
    for name in (
        "init", "entrypoint", "command", "working_dir",
        "user", "readonly_rootfs", "required_environment", "privileged",
        "tmpfs", "volume_nocopy", "mounts",
    ):
        row = require_mapping(value.get(name), f"{label}.{name}")
        require(
            set(row) == {"expected", "actual", "consistent"}
            and exact_json_equal(row.get("expected"), expected[name])
            and exact_json_equal(row.get("actual"), expected[name])
            and row.get("consistent") is True,
            f"{label}.{name} differs from the production contract",
        )
    for name in ("cap_drop", "cap_add", "security_opt"):
        row = require_mapping(value.get(name), f"{label}.{name}")
        expected_members = expected[name]
        require(
            set(row) == {"expected", "actual", "consistent"}
            and exact_string_members(row.get("expected"), expected_members)
            and exact_string_members(row.get("actual"), expected_members)
            and row.get("consistent") is True,
            f"{label}.{name} differs from the production contract",
        )
    names = require_mapping(
        value.get("environment_names"), f"{label}.environment_names",
    )
    expected_names = names.get("expected")
    actual_names = names.get("actual")
    require(
        set(names) == {"expected", "actual", "consistent"}
        and isinstance(expected_names, list)
        and all(
            type(name) is str
            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) is not None
            for name in expected_names
        )
        and expected_names == sorted(set(expected_names))
        and actual_names == expected_names
        and set(expected["required_environment"]).issubset(expected_names)
        and names.get("consistent") is True,
        f"{label}.environment_names differs from the production contract",
    )
    complete_environment = require_mapping(
        value.get("complete_environment_sha256"),
        f"{label}.complete_environment_sha256",
    )
    require(
        set(complete_environment) == {"expected", "actual", "consistent"}
        and re.fullmatch(
            r"[0-9a-f]{64}", complete_environment.get("expected", ""),
        ) is not None
        and complete_environment.get("actual") == complete_environment["expected"]
        and complete_environment.get("consistent") is True,
        f"{label}.complete_environment_sha256 differs from the production contract",
    )
    port = require_mapping(value.get("port_binding"), f"{label}.port_binding")
    require(
        set(port) == {
            "container_port", "configured_host_ip", "configured_host_port",
            "actual_host_ip", "actual_host_port", "loopback_only",
        }
        and port.get("container_port") == "9000/tcp"
        and port.get("configured_host_ip") == "127.0.0.1"
        and port.get("configured_host_port") == ""
        and port.get("actual_host_ip") == "127.0.0.1"
        and isinstance(port.get("actual_host_port"), str)
        and re.fullmatch(r"[1-9]\d{0,4}", port["actual_host_port"]) is not None
        and int(port["actual_host_port"]) <= 65535
        and port.get("loopback_only") is True
        and value.get("consistent") is True,
        f"{label} port binding or aggregate status is invalid",
    )
    return value


def validate_candidate_environment_proof(value, runtime, runtime_expected, label):
    """Bind redacted raw Inspect evidence to the launch environment summary."""
    value = require_mapping(value, label)
    names = value.get("names")
    required_hashes = value.get("required_value_sha256")
    expected_required_hashes = {
        name: hashlib.sha256(item.encode()).hexdigest()
        for name, item in runtime_expected["required_environment"].items()
    }
    runtime_names = require_mapping(
        runtime.get("environment_names"), f"{label} runtime environment names",
    )
    runtime_digest = require_mapping(
        runtime.get("complete_environment_sha256"),
        f"{label} runtime complete environment hash",
    )
    require(
        set(value) == {
            "names", "entry_count", "canonical_sha256",
            "required_value_sha256",
        }
        and isinstance(names, list)
        and all(
            type(name) is str
            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) is not None
            for name in names
        )
        and names == sorted(set(names))
        and type(value.get("entry_count")) is int
        and value["entry_count"] == len(names)
        and re.fullmatch(r"[0-9a-f]{64}", value.get("canonical_sha256", ""))
        is not None
        and type(required_hashes) is dict
        and required_hashes == expected_required_hashes
        and runtime_names.get("expected") == names
        and runtime_names.get("actual") == names
        and runtime_digest.get("expected") == value["canonical_sha256"]
        and runtime_digest.get("actual") == value["canonical_sha256"],
        f"{label} differs from the redacted environment contract",
    )
    return value


def validate_candidate_final_contract(
    container, launch, candidate_id, run_id, observation_started,
    runtime_expected, root=ROOT,
):
    generation = container["generation"]
    label = f"release soak generation {generation} final contract"
    final = require_mapping(container.get("final_contract"), label)
    expected_fields = {
        "generation", "name", "id", "run_label", "generation_label", "kind_label",
        "ownership_nonce", "image", "network", "limits", "runtime",
        "started_at", "restart_count", "init_pid", "phase", "status",
        "launch_contract_consistent", "observed_at", "observed_elapsed_seconds",
        "inspect_artifact",
    }
    require(set(final) == expected_fields, f"{label} fields differ")
    for field in (
        "generation", "name", "id", "run_label", "generation_label", "kind_label",
        "ownership_nonce", "image", "network", "limits", "runtime",
        "started_at", "restart_count", "init_pid",
    ):
        require(
            exact_json_equal(final.get(field), launch.get(field)),
            f"{label} differs at {field}",
        )
    validate_candidate_runtime_evidence(final.get("runtime"), runtime_expected, f"{label}.runtime")
    observed_elapsed = final.get("observed_elapsed_seconds")
    shutdown_elapsed = container.get("shutdown_started_elapsed_seconds")
    observed_wall = parse_time(final.get("observed_at"), f"{label}.observed_at")
    shutdown_wall = parse_time(
        container.get("shutdown_started_at"),
        f"container {generation}.shutdown_started_at",
    )
    require(
        final.get("phase") == "pre-stop"
        and final.get("status") == "passed"
        and final.get("launch_contract_consistent") is True
        and nonnegative_number(observed_elapsed)
        and nonnegative_number(shutdown_elapsed)
        and observed_elapsed < shutdown_elapsed
        and abs((observed_wall - observation_started).total_seconds() - observed_elapsed) <= 2
        and abs((shutdown_wall - observation_started).total_seconds() - shutdown_elapsed) <= 2
        and parse_time(container.get("started_at"), f"container {generation}.started_at")
        <= observed_wall <= shutdown_wall,
        f"{label} timing or status is invalid",
    )

    descriptor = require_mapping(final.get("inspect_artifact"), f"{label} artifact")
    require(set(descriptor) == {"path", "sha256"}, f"{label} artifact fields differ")
    expected_directory = (
        root / "reports" / "release-soak-runtime" / run_id
        / f"generation-{generation}"
    ).resolve()
    log_path = resolve_path(container.get("log_path", ""), root)
    require(
        log_path == expected_directory / "container.log",
        f"{label} container log path is not bound to its run and generation",
    )
    expected_path = expected_directory / "pre-stop-inspect.json"
    artifact_path = resolve_path(descriptor.get("path", ""), root)
    require_within(
        artifact_path, root / "reports" / "release-soak-runtime",
        "soak pre-stop inspect",
    )
    require(
        artifact_path == expected_path
        and descriptor.get("path") == display_path(expected_path, root),
        f"{label} artifact path is not bound to its generation",
    )
    record = artifact_record(artifact_path, root)
    require(
        descriptor.get("sha256") == record["sha256"],
        f"{label} artifact hash drifted",
    )
    try:
        raw = strict_json_loads(
            artifact_path.read_text(), f"{label} raw Docker inspect",
        )
    except OSError as error:
        raise GateFailure(f"{label} artifact could not be read: {error}") from error
    raw = require_mapping(raw, f"{label} raw Docker inspect")
    require(
        set(raw) == {
            "Id", "Name", "Image", "RestartCount", "State", "Config",
            "HostConfig", "NetworkSettings", "Mounts", "EnvironmentProof",
        },
        f"{label} raw Docker inspect fields differ",
    )
    state = require_mapping(raw.get("State"), f"{label} raw state")
    config = require_mapping(raw.get("Config"), f"{label} raw config")
    host = require_mapping(raw.get("HostConfig"), f"{label} raw HostConfig")
    settings = require_mapping(
        raw.get("NetworkSettings"), f"{label} raw NetworkSettings",
    )
    labels = config.get("Labels")
    validate_candidate_environment_proof(
        raw.get("EnvironmentProof"), final["runtime"], runtime_expected,
        f"{label} raw environment proof",
    )
    networks = settings.get("Networks")
    ports = settings.get("Ports")
    network = launch["network"]
    attachment = networks.get(network["name"]) if type(networks) is dict else None
    configured_ports = host.get("PortBindings")
    configured = (
        configured_ports.get("9000/tcp") if type(configured_ports) is dict else None
    )
    actual = ports.get("9000/tcp") if type(ports) is dict else None
    mounts = raw.get("Mounts")
    expected_labels = {
        RELEASE_SOAK_RUN_LABEL: run_id,
        RELEASE_SOAK_GENERATION_LABEL: str(generation),
        RELEASE_SOAK_KIND_LABEL: CANDIDATE_CONTAINER_KIND,
        RELEASE_SOAK_OWNERSHIP_LABEL: launch.get("ownership_nonce"),
    }
    require(
        raw.get("Id") == launch["id"]
        and raw.get("Name") == "/" + launch["name"]
        and raw.get("Image") == candidate_id
        and type(raw.get("RestartCount")) is int
        and raw["RestartCount"] == 0
        and exact_json_equal(state, {
            "Running": True, "StartedAt": launch["started_at"],
            "Pid": launch["init_pid"],
        })
        and set(config) == {
            "Image", "Labels", "Entrypoint", "Cmd", "WorkingDir", "User",
        }
        and config.get("Image") == candidate_id
        and type(labels) is dict
        and all(labels.get(key) == value for key, value in expected_labels.items())
        and exact_json_equal(config.get("Entrypoint"), runtime_expected["entrypoint"])
        and exact_json_equal(config.get("Cmd"), runtime_expected["command"])
        and config.get("WorkingDir") == runtime_expected["working_dir"]
        and config.get("User") == runtime_expected["user"]
        and set(host) == {
            "NanoCpus", "Memory", "MemorySwap", "PidsLimit", "NetworkMode", "Init",
            "ReadonlyRootfs", "CapDrop", "CapAdd", "Privileged",
            "SecurityOpt", "Tmpfs", "PortBindings", "Mounts",
        }
        and exact_json_equal(host.get("NanoCpus"), SOAK_DOCKER_LIMITS["nano_cpus"])
        and exact_json_equal(host.get("Memory"), SOAK_DOCKER_LIMITS["memory_bytes"])
        and exact_json_equal(
            host.get("MemorySwap"), SOAK_DOCKER_LIMITS["memory_swap_bytes"],
        )
        and exact_json_equal(host.get("PidsLimit"), SOAK_DOCKER_LIMITS["pids_limit"])
        and host.get("NetworkMode") == network["network_mode"]
        and host.get("Init") is runtime_expected["init"]
        and host.get("ReadonlyRootfs") is runtime_expected["readonly_rootfs"]
        and exact_string_members(host.get("CapDrop"), runtime_expected["cap_drop"])
        and exact_string_members(host.get("CapAdd"), runtime_expected["cap_add"])
        and host.get("Privileged") is runtime_expected["privileged"]
        and exact_string_members(
            host.get("SecurityOpt"), runtime_expected["security_opt"],
        )
        and exact_json_equal(host.get("Tmpfs"), runtime_expected["tmpfs"])
        and exact_json_equal(
            host.get("Mounts"), [runtime_expected["volume_nocopy"]],
        )
        and exact_json_equal(host.get("PortBindings"), {"9000/tcp": [{
            "HostIp": "127.0.0.1", "HostPort": "",
        }]})
        and set(settings) == {"Networks", "Ports"}
        and type(networks) is dict and set(networks) == {network["name"]}
        and type(attachment) is dict
        and attachment.get("NetworkID") == network["id"]
        and attachment.get("EndpointID") == network["endpoint_id"]
        and type(configured_ports) is dict and set(configured_ports) == {"9000/tcp"}
        and exact_json_equal(
            configured, [{"HostIp": "127.0.0.1", "HostPort": ""}],
        )
        and type(ports) is dict and set(ports) == {"9000/tcp"}
        and isinstance(actual, list) and len(actual) == 1
        and type(actual[0]) is dict
        and actual[0].get("HostIp") == "127.0.0.1"
        and actual[0].get("HostPort")
        == launch["runtime"]["port_binding"]["actual_host_port"]
        and exact_json_equal(mounts, runtime_expected["mounts"]),
        f"{label} raw Docker inspect does not prove the launch contract",
    )
    return record


def validate_state_volume_inspect_evidence(
    value, run_id, generation, volume, ownership_nonce, label,
):
    value = require_mapping(value, label)
    expected_labels = {
        RELEASE_SOAK_RUN_LABEL: run_id,
        RELEASE_SOAK_GENERATION_LABEL: str(generation),
        RELEASE_SOAK_KIND_LABEL: CANDIDATE_STATE_VOLUME_KIND,
        RELEASE_SOAK_OWNERSHIP_LABEL: ownership_nonce,
    }
    require(
        set(value) == {
            "name", "driver", "scope", "labels", "options", "created_at",
            "mountpoint_sha256", "ownership_verified", "canonical_sha256",
        }
        and value.get("name") == volume
        and value.get("driver") == "local"
        and value.get("scope") == "local"
        and exact_json_equal(value.get("labels"), expected_labels)
        and exact_json_equal(value.get("options"), STATE_VOLUME_DRIVER_OPTIONS)
        and re.fullmatch(r"[0-9a-f]{64}", value.get("mountpoint_sha256", ""))
        is not None
        and value.get("ownership_verified") is True,
        f"{label} differs from the owned local-volume contract",
    )
    canonical = dict(value)
    recorded_canonical = canonical.pop("canonical_sha256", None)
    require(
        recorded_canonical == hashlib.sha256(json.dumps(
            canonical, sort_keys=True, ensure_ascii=False,
            separators=(",", ":"),
        ).encode()).hexdigest(),
        f"{label} canonical hash differs",
    )
    parse_time(value.get("created_at"), f"{label}.created_at")
    return value


def validate_soak_launch_cleanup(
    report, containers, candidate_id, environment, started, finished,
    observation_started, root=ROOT,
    residual_inspector=docker_release_soak_inventory,
    residual_volume_inspector=docker_release_soak_volume_inventory,
):
    run_id = report["run_id"]
    support_network = environment["support_container"]["network"]
    launches = report.get("launches")
    require(
        isinstance(launches, list) and len(launches) == len(containers)
        and all(type(row) is dict for row in launches),
        "release soak candidate launch inventory is incomplete",
    )
    launches_by_generation = {row.get("generation"): row for row in launches}
    require(
        len(launches_by_generation) == len(launches)
        and set(launches_by_generation) == {row["generation"] for row in containers},
        "release soak candidate launch generations differ",
    )
    volume_creations = report.get("state_volume_creations")
    require(
        isinstance(volume_creations, list)
        and len(volume_creations) == len(containers)
        and all(type(row) is dict for row in volume_creations),
        "release soak state volume creation ledger is incomplete",
    )
    creations_by_generation = {
        row.get("generation"): row for row in volume_creations
    }
    require(
        len(creations_by_generation) == len(volume_creations)
        and set(creations_by_generation) == set(launches_by_generation),
        "release soak state volume creation generations differ",
    )
    container_ids = set()
    endpoint_ids = set()
    final_contract_artifacts = []
    for container in containers:
        generation = container["generation"]
        launch = launches_by_generation[generation]
        require(
            exact_json_equal(container.get("launch_evidence"), launch),
            f"release soak generation {generation} launch evidence differs",
        )
        expected_name = f"go-edge-release-soak-{run_id.lower()}-{generation}"
        image = require_mapping(launch.get("image"), f"release soak generation {generation} launch image")
        network = require_mapping(launch.get("network"), f"release soak generation {generation} launch network")
        limits = require_mapping(launch.get("limits"), f"release soak generation {generation} launch limits")
        runtime_expected = candidate_runtime_expectations(
            root, run_id, generation, environment["s3_bucket"],
            report["config"]["diagnostics_interval"],
            (creations_by_generation[generation].get("inspect") or {}).get(
                "mountpoint_sha256"
            ),
        )
        container_id = launch.get("id")
        endpoint_id = network.get("endpoint_id")
        require(
            set(launch) == {
                "status", "generation", "name", "id", "run_label",
                "generation_label", "kind_label", "ownership_nonce", "image",
                "network", "limits", "runtime", "started_at", "restart_count", "init_pid",
                "validated_at",
            }
            and type(launch.get("generation")) is int
            and launch["generation"] == generation
            and launch.get("status") == "passed"
            and launch.get("name") == container.get("name") == expected_name
            and re.fullmatch(r"[0-9a-f]{64}", container_id or "") is not None
            and launch.get("run_label") == run_id
            and launch.get("generation_label") == str(generation)
            and launch.get("kind_label") == CANDIDATE_CONTAINER_KIND
            and re.fullmatch(r"[0-9a-f]{32}", launch.get("ownership_nonce") or "")
            is not None
            and launch.get("started_at") == container.get("started_at")
            and type(launch.get("restart_count")) is int
            and launch["restart_count"] == 0
            and positive_int(launch.get("init_pid"))
            and started <= parse_time(
                launch.get("started_at"), f"launch {generation}.started_at",
            ) <= parse_time(
                launch.get("validated_at"), f"launch {generation}.validated_at",
            )
            <= parse_time(container.get("ready_at"), f"container {generation}.ready_at") <= finished,
            f"release soak generation {generation} launch identity is invalid",
        )
        require(container_id not in container_ids, "release soak candidate container ID is reused")
        container_ids.add(container_id)
        require(
            exact_json_equal(image, {
                "requested_id": candidate_id,
                "actual_id": candidate_id,
                "configured_ref": candidate_id,
                "consistent": True,
            }),
            f"release soak generation {generation} launch image differs",
        )
        require(
            network.get("requested_ref") == support_network["requested_ref"]
            and network.get("id") == support_network["id"]
            and network.get("name") == support_network["name"]
            and network.get("network_mode") in {
                support_network["requested_ref"], support_network["id"], support_network["name"],
            }
            and re.fullmatch(r"[0-9a-f]{64}", endpoint_id or "") is not None
            and network.get("consistent") is True,
            f"release soak generation {generation} launch network differs",
        )
        require(endpoint_id not in endpoint_ids, "release soak candidate endpoint ID is reused")
        endpoint_ids.add(endpoint_id)
        require(
            exact_json_equal(limits, {
                "requested": SOAK_DOCKER_LIMITS,
                "actual": SOAK_DOCKER_LIMITS,
                "consistent": True,
            }),
            f"release soak generation {generation} Docker limits differ",
        )
        validate_candidate_runtime_evidence(
            launch.get("runtime"), runtime_expected,
            f"release soak generation {generation} launch runtime",
        )
        final_contract_artifacts.append(validate_candidate_final_contract(
            container, launch, candidate_id, run_id, observation_started,
            runtime_expected, root,
        ))

    for generation, launch in launches_by_generation.items():
        creation = creations_by_generation[generation]
        volume = state_volume_name(run_id, generation)
        ownership_nonce = launch["ownership_nonce"]
        expected_labels = {
            RELEASE_SOAK_RUN_LABEL: run_id,
            RELEASE_SOAK_GENERATION_LABEL: str(generation),
            RELEASE_SOAK_KIND_LABEL: CANDIDATE_STATE_VOLUME_KIND,
            RELEASE_SOAK_OWNERSHIP_LABEL: ownership_nonce,
        }
        pre_create = require_mapping(
            creation.get("pre_create_inspect"),
            f"release soak generation {generation} volume pre-create inspect",
        )
        create = require_mapping(
            creation.get("create"),
            f"release soak generation {generation} volume create",
        )
        require(
            set(creation) == {
                "generation", "volume", "run_id", "ownership_nonce",
                "prechecked_at", "pre_create_inspect", "create", "inspect", "labels",
                "ownership_verified", "status", "recorded_at",
            }
            and type(creation.get("generation")) is int
            and creation["generation"] == generation
            and creation.get("volume") == volume
            and creation.get("run_id") == run_id
            and creation.get("ownership_nonce") == ownership_nonce
            and set(pre_create) == {"returncode", "stdout", "stderr", "not_found"}
            and exact_volume_not_found(
                pre_create.get("returncode"), pre_create.get("stdout"),
                pre_create.get("stderr"), volume,
            )
            and pre_create.get("not_found") is True
            and set(create) == {"returncode", "stdout", "stderr"}
            and type(create.get("returncode")) is int
            and create["returncode"] == 0
            and create.get("stdout") == volume + "\n"
            and create.get("stderr") == ""
            and exact_json_equal(creation.get("labels"), expected_labels)
            and creation.get("ownership_verified") is True
            and creation.get("status") == "passed"
            and started <= parse_time(
                creation.get("prechecked_at"),
                f"release soak generation {generation} volume prechecked_at",
            ) <= parse_time(
                creation.get("recorded_at"),
                f"release soak generation {generation} volume creation recorded_at",
            ) <= parse_time(
                launch.get("validated_at"),
                f"release soak generation {generation} launch validated_at",
            ),
            f"release soak generation {generation} state volume creation was not proved",
        )
        volume_inspect = validate_state_volume_inspect_evidence(
            creation.get("inspect"), run_id, generation, volume,
            ownership_nonce,
            f"release soak generation {generation} volume create inspect",
        )
        require(
            parse_time(
                creation.get("prechecked_at"),
                f"release soak generation {generation} volume prechecked_at",
            ).replace(microsecond=0) <= parse_time(
                volume_inspect.get("created_at"),
                f"release soak generation {generation} volume created_at",
            ) <= parse_time(
                creation.get("recorded_at"),
                f"release soak generation {generation} volume creation recorded_at",
            ) <= parse_time(
                launch.get("started_at"),
                f"release soak generation {generation} launch started_at",
            ),
            f"release soak generation {generation} state volume creation time is invalid",
        )

    removals = report.get("container_removals")
    require(
        isinstance(removals, list) and len(removals) == len(containers)
        and all(type(row) is dict for row in removals),
        "release soak container removal inventory is incomplete",
    )
    removals_by_generation = {row.get("generation"): row for row in removals}
    require(
        len(removals_by_generation) == len(removals)
        and set(removals_by_generation) == set(launches_by_generation),
        "release soak container removal generations differ",
    )
    for container in containers:
        generation = container["generation"]
        removal = removals_by_generation[generation]
        launch = launches_by_generation[generation]
        expected_name = launch["name"]
        ownership_nonce = launch["ownership_nonce"]
        ownership = require_mapping(
            removal.get("pre_remove_ownership"),
            f"release soak generation {generation} container ownership",
        )
        require(
            exact_json_equal(container.get("removal"), removal),
            f"release soak generation {generation} removal evidence differs",
        )
        require(
            set(removal) == {
                "generation", "container", "reason", "force",
                "retained_by_request", "ownership_nonce", "ownership_verified",
                "pre_remove_ownership", "attempted", "returncode", "stdout",
                "stderr", "post_remove_inspect_returncode",
                "post_remove_inspect_stdout", "post_remove_inspect_stderr",
                "post_remove_inspect_not_found", "status", "recorded_at",
            }
            and type(removal.get("generation")) is int
            and removal["generation"] == generation
            and removal.get("container") == container.get("name") == expected_name
            and removal.get("reason") == container.get("stop_reason")
            and removal.get("attempted") is True
            and removal.get("force") is False
            and type(removal.get("returncode")) is int
            and removal["returncode"] == 0
            and removal.get("stdout") == expected_name + "\n"
            and removal.get("stderr") == ""
            and removal.get("retained_by_request") is False
            and removal.get("ownership_nonce") == ownership_nonce
            and removal.get("ownership_verified") is True
            and set(ownership) == {"id", "name", "labels"}
            and ownership.get("id") == launch["id"]
            and ownership.get("name") == expected_name
            and exact_json_equal(ownership.get("labels"), {
                RELEASE_SOAK_RUN_LABEL: run_id,
                RELEASE_SOAK_GENERATION_LABEL: str(generation),
                RELEASE_SOAK_KIND_LABEL: CANDIDATE_CONTAINER_KIND,
                RELEASE_SOAK_OWNERSHIP_LABEL: ownership_nonce,
            })
            and removal.get("status") == "passed"
            and exact_container_not_found(
                removal.get("post_remove_inspect_returncode"),
                removal.get("post_remove_inspect_stdout"),
                removal.get("post_remove_inspect_stderr"), expected_name,
            )
            and removal.get("post_remove_inspect_not_found") is True
            and parse_time(container.get("evidence_collected_at"), f"container {generation}.evidence_collected_at")
            <= parse_time(removal.get("recorded_at"), f"removal {generation}.recorded_at") <= finished,
            f"release soak generation {generation} removal was not proved",
        )
    volume_removals = report.get("state_volume_removals")
    require(
        isinstance(volume_removals, list)
        and len(volume_removals) == len(containers)
        and all(type(row) is dict for row in volume_removals),
        "release soak state volume removal inventory is incomplete",
    )
    volume_removals_by_generation = {
        row.get("generation"): row for row in volume_removals
    }
    require(
        len(volume_removals_by_generation) == len(volume_removals)
        and set(volume_removals_by_generation) == set(launches_by_generation),
        "release soak state volume removal generations differ",
    )
    for container in containers:
        generation = container["generation"]
        removal = volume_removals_by_generation[generation]
        container_removal = removals_by_generation[generation]
        creation = creations_by_generation[generation]
        volume = state_volume_name(run_id, generation)
        ownership_nonce = launches_by_generation[generation]["ownership_nonce"]
        attachments = require_mapping(
            removal.get("attachment_inventory"),
            f"release soak generation {generation} volume attachments",
        )
        require(
            exact_json_equal(container.get("state_volume_removal"), removal)
            and container.get("state_volume") == volume,
            f"release soak generation {generation} state volume removal evidence differs",
        )
        require(
            set(removal) == {
                "generation", "volume", "reason", "retained_by_request",
                "pre_remove_inspect", "ownership_nonce", "ownership_verified",
                "attachment_inventory", "attempted", "returncode", "stdout",
                "stderr", "post_remove_inspect_returncode",
                "post_remove_inspect_stdout", "post_remove_inspect_stderr",
                "post_remove_inspect_not_found", "status", "recorded_at",
            }
            and type(removal.get("generation")) is int
            and removal["generation"] == generation
            and removal.get("volume") == volume
            and removal.get("reason") == container.get("stop_reason")
            and removal.get("retained_by_request") is False
            and removal.get("ownership_nonce") == ownership_nonce
            and removal.get("ownership_verified") is True
            and exact_json_equal(
                removal.get("pre_remove_inspect"), creation.get("inspect"),
            )
            and set(attachments) == {
                "returncode", "stdout", "stderr", "container_ids", "empty",
                "observed_at",
            }
            and type(attachments.get("returncode")) is int
            and attachments["returncode"] == 0
            and attachments.get("stdout") == ""
            and attachments.get("stderr") == ""
            and exact_json_equal(attachments.get("container_ids"), [])
            and attachments.get("empty") is True
            and removal.get("attempted") is True
            and type(removal.get("returncode")) is int
            and removal["returncode"] == 0
            and removal.get("stdout") == volume + "\n"
            and removal.get("stderr") == ""
            and exact_volume_not_found(
                removal.get("post_remove_inspect_returncode"),
                removal.get("post_remove_inspect_stdout"),
                removal.get("post_remove_inspect_stderr"), volume,
            )
            and removal.get("post_remove_inspect_not_found") is True
            and removal.get("status") == "passed"
            and parse_time(
                container_removal.get("recorded_at"),
                f"release soak generation {generation} container removal recorded_at",
            ) <= parse_time(
                attachments.get("observed_at"),
                f"release soak generation {generation} volume attachment observed_at",
            ) <= parse_time(
                removal.get("recorded_at"),
                f"release soak generation {generation} volume removal recorded_at",
            ) <= finished,
            f"release soak generation {generation} state volume removal was not proved",
        )
    residual = require_mapping(report.get("residual_container_inventory"), "release soak residual container inventory")
    require(
        set(residual) == {
            "label", "command_returncode", "command_stderr", "containers",
            "count", "zero", "observed_at",
        }
        and residual.get("label") == f"{RELEASE_SOAK_RUN_LABEL}={run_id}"
        and type(residual.get("command_returncode")) is int
        and residual["command_returncode"] == 0
        and residual.get("command_stderr") == ""
        and residual.get("containers") == []
        and type(residual.get("count")) is int
        and residual["count"] == 0
        and residual.get("zero") is True
        and started <= parse_time(residual.get("observed_at"), "release soak residual inventory observed_at") <= finished,
        "release soak left candidate containers or did not prove their absence",
    )
    try:
        live = residual_inspector(run_id)
    except GateFailure:
        raise
    except Exception as error:
        raise GateFailure(f"live release soak container inventory failed: {error}") from error
    live = require_mapping(live, "live release soak residual container inventory")
    require(
        live.get("label") == f"go-edge.release-soak={run_id}"
        and type(live.get("returncode")) is int
        and live["returncode"] == 0 and live.get("stderr") == ""
        and live.get("containers") == [],
        "live Docker inventory found residual release soak containers",
    )
    residual_volumes = require_mapping(
        report.get("residual_state_volume_inventory"),
        "release soak residual state volume inventory",
    )
    expected_absence = residual_volumes.get("expected_absence")
    require(
        set(residual_volumes) == {
            "label", "command_returncode", "command_stderr", "volumes",
            "expected_absence", "count", "zero", "observed_at",
        }
        and residual_volumes.get("label")
        == f"{RELEASE_SOAK_RUN_LABEL}={run_id}"
        and type(residual_volumes.get("command_returncode")) is int
        and residual_volumes["command_returncode"] == 0
        and residual_volumes.get("command_stderr") == ""
        and exact_json_equal(residual_volumes.get("volumes"), [])
        and isinstance(expected_absence, list)
        and len(expected_absence) == len(volume_creations)
        and type(residual_volumes.get("count")) is int
        and residual_volumes["count"] == 0
        and residual_volumes.get("zero") is True
        and started <= parse_time(
            residual_volumes.get("observed_at"),
            "release soak residual state volume inventory observed_at",
        ) <= finished,
        "release soak left state volumes or did not prove their absence",
    )
    expected_absence_by_generation = {
        row.get("generation"): row
        for row in expected_absence if type(row) is dict
    }
    require(
        len(expected_absence_by_generation) == len(expected_absence)
        and set(expected_absence_by_generation) == set(launches_by_generation),
        "release soak expected state volume absence generations differ",
    )
    expected_volume_names = []
    for generation in sorted(launches_by_generation):
        volume = state_volume_name(run_id, generation)
        row = expected_absence_by_generation[generation]
        expected_volume_names.append(volume)
        require(
            set(row) == {
                "generation", "volume", "returncode", "stdout", "stderr",
                "not_found",
            }
            and type(row.get("generation")) is int
            and row["generation"] == generation
            and row.get("volume") == volume
            and exact_volume_not_found(
                row.get("returncode"), row.get("stdout"), row.get("stderr"),
                volume,
            )
            and row.get("not_found") is True,
            f"release soak generation {generation} direct state volume absence is invalid",
        )
    try:
        live_volumes = residual_volume_inspector(run_id, expected_volume_names)
    except GateFailure:
        raise
    except Exception as error:
        raise GateFailure(
            f"live release soak state volume inventory failed: {error}"
        ) from error
    live_volumes = require_mapping(
        live_volumes, "live release soak residual state volume inventory",
    )
    live_expected = live_volumes.get("expected_absence")
    require(
        set(live_volumes) == {
            "label", "returncode", "stderr", "volumes", "expected_absence",
        }
        and live_volumes.get("label") == f"{RELEASE_SOAK_RUN_LABEL}={run_id}"
        and type(live_volumes.get("returncode")) is int
        and live_volumes["returncode"] == 0
        and live_volumes.get("stderr") == ""
        and exact_json_equal(live_volumes.get("volumes"), [])
        and isinstance(live_expected, list)
        and len(live_expected) == len(expected_volume_names),
        "live Docker inventory found residual release soak state volumes",
    )
    live_by_name = {
        row.get("volume"): row for row in live_expected if type(row) is dict
    }
    require(
        len(live_by_name) == len(live_expected)
        and set(live_by_name) == set(expected_volume_names),
        "live direct state volume absence inventory differs",
    )
    for volume in expected_volume_names:
        row = live_by_name[volume]
        require(
            set(row) == {"volume", "returncode", "stdout", "stderr"}
            and exact_volume_not_found(
                row.get("returncode"), row.get("stdout"), row.get("stderr"),
                volume,
            ),
            f"live Docker state volume absence is invalid for {volume}",
        )
    return launches, removals, final_contract_artifacts


def recompute_attempt_journal(journal, label, operation_limit=None):
    require(isinstance(journal, list) and journal, f"{label} is missing or empty")
    admissions = []
    finishes = []
    latency = {
        "count": len(journal), "sum": 0.0, "min": None, "max": None,
        "buckets": {str(value): 0 for value in SOAK_LATENCY_BUCKETS},
        "overflow": 0,
    }
    successes = 0
    for index, row in enumerate(journal):
        row = require_mapping(row, f"{label}[{index}]")
        require(
            set(row) == {
                "admitted_elapsed_seconds", "finished_elapsed_seconds",
                "success", "latency_ms",
            },
            f"{label}[{index}] fields differ",
        )
        admitted = row.get("admitted_elapsed_seconds")
        finished = row.get("finished_elapsed_seconds")
        value = row.get("latency_ms")
        require(
            nonnegative_number(admitted) and nonnegative_number(finished)
            and finished >= admitted
            and nonnegative_number(value)
            and type(row.get("success")) is bool
            and abs(value - (finished - admitted) * 1000)
            <= ATTEMPT_LATENCY_TOLERANCE_MS
            and (
                operation_limit is None
                or finished - admitted <= operation_limit
            ),
            f"{label}[{index}] timing, outcome or latency is invalid",
        )
        admissions.append(admitted)
        finishes.append(finished)
        successes += row["success"] is True
        latency["sum"] += value
        latency["min"] = value if latency["min"] is None else min(latency["min"], value)
        latency["max"] = value if latency["max"] is None else max(latency["max"], value)
        for bucket in SOAK_LATENCY_BUCKETS:
            if value <= bucket:
                latency["buckets"][str(bucket)] += 1
                break
        else:
            latency["overflow"] += 1
    require(
        all(after_value >= before for before, after_value in zip(admissions, admissions[1:]))
        and all(after_value >= before for before, after_value in zip(finishes, finishes[1:])),
        f"{label} is not monotonic",
    )
    require(
        all(
            next_admitted >= previous_finished
            for previous_finished, next_admitted in zip(finishes, admissions[1:])
        ),
        f"{label} does not prove serial scenario execution",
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
        "max_admission_gap_seconds": max(
            (after_value - before for before, after_value in zip(admissions, admissions[1:])),
            default=0.0,
        ),
        "latency_ms": latency,
    }


def recompute_soak_scenario_continuity(report, containers, observation_started):
    raw = require_mapping(report.get("scenario_activity"), "release soak scenario activity")
    expected_keys = {str(row["generation"]) for row in containers}
    require(set(raw) == expected_keys, "release soak scenario activity generations differ")
    containers_by_generation = {row["generation"]: row for row in containers}
    final_generation = max(containers_by_generation)
    workload_started = parse_time(
        report.get("workload_started_at"), "soak.workload_started_at",
    )
    duration_seconds = report.get("duration_seconds")
    require(
        nonnegative_number(duration_seconds),
        "release soak duration is invalid for scenario continuity",
    )
    workload_deadline = workload_started + dt.timedelta(seconds=duration_seconds)
    deadline_elapsed = (workload_deadline - observation_started).total_seconds()
    report_finished = parse_time(report.get("finished_at"), "soak.finished_at")
    minimum_active_seconds = max(
        0.0,
        report["config"]["roll_interval_seconds"]
        - ROLLOUT_READY_LIMIT_SECONDS
        - ROLLOUT_NODE_TOLERANCE_SECONDS,
    )
    analysis = []
    totals = {name: {field: 0 for field in ("attempts", "successes", "failures")} for name in SOAK_SCENARIOS}
    combined_attempts = {name: [] for name in SOAK_SCENARIOS}
    for generation in sorted(containers_by_generation):
        container = containers_by_generation[generation]
        activity = require_mapping(raw[str(generation)], f"release soak generation {generation} activity")
        start_elapsed = activity.get("active_started_elapsed_seconds")
        finish_elapsed = activity.get("active_finished_elapsed_seconds")
        start_wall = parse_time(activity.get("active_started_at"), f"activity {generation}.active_started_at")
        finish_wall = parse_time(activity.get("active_finished_at"), f"activity {generation}.active_finished_at")
        require(
            activity.get("generation") == generation
            and activity.get("container") == container.get("name")
            and nonnegative_number(start_elapsed) and nonnegative_number(finish_elapsed)
            and start_elapsed <= finish_elapsed
            and abs((start_wall - observation_started).total_seconds() - start_elapsed) <= 2
            and abs((finish_wall - observation_started).total_seconds() - finish_elapsed) <= 2
            and container.get("traffic_started_at") == activity.get("active_started_at")
            and container.get("traffic_finished_at") == activity.get("active_finished_at")
            and container.get("traffic_started_elapsed_seconds") == start_elapsed
            and container.get("traffic_finished_elapsed_seconds") == finish_elapsed,
            f"release soak generation {generation} activity boundaries are invalid",
        )
        if generation == final_generation:
            wall_deadline_delta = (finish_wall - workload_deadline).total_seconds()
            elapsed_deadline_delta = finish_elapsed - deadline_elapsed
            require(
                -FINAL_TRAFFIC_CUTOFF_EARLY_TOLERANCE_SECONDS
                <= wall_deadline_delta
                <= FINAL_TRAFFIC_CUTOFF_LATE_TOLERANCE_SECONDS
                and -FINAL_TRAFFIC_CUTOFF_EARLY_TOLERANCE_SECONDS
                <= elapsed_deadline_delta
                <= FINAL_TRAFFIC_CUTOFF_LATE_TOLERANCE_SECONDS,
                "release soak final generation traffic cutoff is not bound to the workload deadline",
            )
        shutdown_wall = parse_time(
            container.get("shutdown_started_at"),
            f"container {generation}.shutdown_started_at",
        )
        shutdown_elapsed = container.get("shutdown_started_elapsed_seconds")
        require(
            nonnegative_number(shutdown_elapsed)
            and finish_wall <= shutdown_wall
            and finish_elapsed <= shutdown_elapsed,
            f"release soak generation {generation} traffic cutoff occurred after shutdown started",
        )
        active_seconds = finish_elapsed - start_elapsed
        require(
            active_seconds >= minimum_active_seconds,
            f"release soak generation {generation} active duration is too short",
        )
        raw_scenarios = require_mapping(activity.get("scenarios"), f"release soak generation {generation} scenarios")
        require(set(raw_scenarios) == SOAK_SCENARIOS, f"release soak generation {generation} scenario set differs")
        scenario_analysis = {}
        for name in sorted(SOAK_SCENARIOS):
            row = require_mapping(raw_scenarios[name], f"release soak generation {generation} scenario {name}")
            require(
                set(row) == {
                    "attempts", "successes", "failures", "admission_elapsed_seconds",
                    "attempt_journal",
                    "first_admitted_at", "first_admitted_elapsed_seconds",
                    "last_admitted_at", "last_admitted_elapsed_seconds",
                    "last_finished_at", "last_finished_elapsed_seconds",
                    "max_admission_gap_seconds",
                },
                f"release soak generation {generation} scenario {name} fields differ",
            )
            attempts, successes, failures = row.get("attempts"), row.get("successes"), row.get("failures")
            attempt_journal = row.get("attempt_journal")
            operation_limit = (
                report["config"]["websocket_idle_seconds"] + 30.0
                if name == "websocket" else SOAK_SCENARIO_OPERATION_LIMITS[name]
            )
            attempt_summary = recompute_attempt_journal(
                attempt_journal,
                f"release soak generation {generation} scenario {name} attempt journal",
                operation_limit,
            )
            journal = row.get("admission_elapsed_seconds")
            require(
                isinstance(journal, list)
                and journal == attempt_summary["admission_elapsed_seconds"]
                and len(journal) == attempts
                and all(nonnegative_number(value) for value in journal)
                and all(after_value >= before for before, after_value in zip(journal, journal[1:])),
                f"release soak generation {generation} scenario {name} admission journal is invalid",
            )
            first = attempt_summary["first_admitted_elapsed_seconds"]
            last = attempt_summary["last_admitted_elapsed_seconds"]
            last_finished = attempt_summary["last_finished_elapsed_seconds"]
            maximum_gap = attempt_summary["max_admission_gap_seconds"]
            first_wall = parse_time(row.get("first_admitted_at"), f"activity {generation}.{name}.first")
            last_wall = parse_time(row.get("last_admitted_at"), f"activity {generation}.{name}.last")
            finished_wall = parse_time(row.get("last_finished_at"), f"activity {generation}.{name}.finished")
            evidence_collected = parse_time(
                container.get("evidence_collected_at"),
                f"container {generation}.evidence_collected_at",
            )
            require(
                positive_int(attempts) and nonnegative_int(successes) and nonnegative_int(failures)
                and attempts == attempt_summary["attempts"]
                and successes == attempt_summary["successes"]
                and failures == attempt_summary["failures"] == 0
                and all(nonnegative_number(value) for value in (first, last, last_finished, maximum_gap))
                and row.get("first_admitted_elapsed_seconds") == first
                and row.get("last_admitted_elapsed_seconds") == last
                and row.get("last_finished_elapsed_seconds") == last_finished
                and row.get("max_admission_gap_seconds") == maximum_gap
                and start_elapsed <= first <= last <= finish_elapsed
                and last_finished >= last
                and abs((first_wall - observation_started).total_seconds() - first) <= 2
                and abs((last_wall - observation_started).total_seconds() - last) <= 2
                and abs((finished_wall - observation_started).total_seconds() - last_finished) <= 2,
                f"release soak generation {generation} scenario {name} activity is invalid",
            )
            require(
                last_finished <= shutdown_elapsed
                and finished_wall <= shutdown_wall <= evidence_collected <= report_finished,
                f"release soak generation {generation} scenario {name} completion is not before shutdown and report evidence",
            )
            continuity_limit = operation_limit + SOAK_SCENARIO_INTERVALS[name] + 5.0
            first_delay = first - start_elapsed
            final_silence = finish_elapsed - last
            minimum_attempts = max(1, math.floor(active_seconds / continuity_limit * .80))
            require(
                attempts >= minimum_attempts
                and first_delay <= continuity_limit
                and final_silence <= continuity_limit
                and maximum_gap <= continuity_limit,
                f"release soak generation {generation} scenario {name} was not continuously active",
            )
            for field in totals[name]:
                totals[name][field] += attempt_summary[field]
            combined_attempts[name].extend(attempt_journal)
            scenario_analysis[name] = {
                "attempts": attempt_summary["attempts"],
                "successes": attempt_summary["successes"],
                "failures": attempt_summary["failures"],
                "first_admitted_at": row.get("first_admitted_at"),
                "last_admitted_at": row.get("last_admitted_at"),
                "last_finished_at": row.get("last_finished_at"),
                "admission_journal_count": len(journal),
                "admission_journal_valid": True,
                "summary_matches_journal": True,
                "attempt_journal_count": len(attempt_journal),
                "attempt_journal_valid": True,
                "summary_matches_attempt_journal": True,
                "first_admitted_elapsed_seconds": first,
                "last_admitted_elapsed_seconds": last,
                "first_delay_seconds": first_delay,
                "final_silence_seconds": final_silence,
                "max_admission_gap_seconds": maximum_gap,
                "last_finished_elapsed_seconds": last_finished,
                "last_operation_seconds": attempt_summary["last_operation_seconds"],
                "max_operation_seconds": attempt_summary["max_operation_seconds"],
                "operation_limit_seconds": operation_limit,
                "latency_ms": attempt_summary["latency_ms"],
                "continuity_limit_seconds": continuity_limit,
                "minimum_attempts": minimum_attempts,
                "volume_sufficient": True,
                "finished_before_shutdown": True,
                "counts_valid": True,
                "timestamps_valid": True,
                "boundaries_covered": True,
                "gaps_bounded": True,
                "pass": True,
            }
        analysis.append({
            "generation": generation,
            "container": container.get("name"),
            "active_started_at": activity.get("active_started_at"),
            "active_finished_at": activity.get("active_finished_at"),
            "active_started_elapsed_seconds": start_elapsed,
            "active_finished_elapsed_seconds": finish_elapsed,
            "active_seconds": active_seconds,
            "minimum_active_seconds": minimum_active_seconds,
            "active_duration_sufficient": True,
            "all_scenarios_present": True,
            "container_boundaries_match": True,
            "scenarios": scenario_analysis,
            "pass": True,
        })
    first_generation = min(containers_by_generation)
    last_generation = max(containers_by_generation)
    for name in sorted(SOAK_SCENARIOS):
        combined = recompute_attempt_journal(
            combined_attempts[name], f"release soak combined {name} attempt journal",
            (
                report["config"]["websocket_idle_seconds"] + 30.0
                if name == "websocket" else SOAK_SCENARIO_OPERATION_LIMITS[name]
            ),
        )
        global_row = require_mapping(
            report["scenarios"].get(name), f"release soak global scenario {name}",
        )
        first_row = raw[str(first_generation)]["scenarios"][name]
        last_row = raw[str(last_generation)]["scenarios"][name]
        expected = {
            "attempts": combined["attempts"],
            "successes": combined["successes"],
            "failures": combined["failures"],
            "first_admitted_at": first_row["first_admitted_at"],
            "first_admitted_elapsed_seconds": combined["first_admitted_elapsed_seconds"],
            "last_admitted_at": last_row["last_admitted_at"],
            "last_admitted_elapsed_seconds": combined["last_admitted_elapsed_seconds"],
            "last_finished_at": last_row["last_finished_at"],
            "last_finished_elapsed_seconds": combined["last_finished_elapsed_seconds"],
            "latency_ms": combined["latency_ms"],
        }
        require(
            set(global_row) == set(expected)
            and global_row == expected
            and all(global_row[field] == totals[name][field] for field in totals[name])
            and abs((
                parse_time(global_row["first_admitted_at"], f"global {name}.first")
                - observation_started
            ).total_seconds() - combined["first_admitted_elapsed_seconds"]) <= 2
            and abs((
                parse_time(global_row["last_admitted_at"], f"global {name}.last")
                - observation_started
            ).total_seconds() - combined["last_admitted_elapsed_seconds"]) <= 2
            and abs((
                parse_time(global_row["last_finished_at"], f"global {name}.finished")
                - observation_started
            ).total_seconds() - combined["last_finished_elapsed_seconds"]) <= 2,
            f"release soak global scenario {name} does not match attempt journals",
        )
    require(report.get("scenario_continuity") == analysis, "release soak scenario continuity does not match raw activity")
    return analysis


def recompute_soak_rollout_boundaries(report):
    activity = report["scenario_activity"]
    result = []
    for rollout in report["rollouts"]:
        old = activity[str(rollout["from_generation"])]
        new = activity[str(rollout["to_generation"])]
        switch_at = rollout.get("traffic_switch_at")
        switch_elapsed = rollout.get("traffic_switch_elapsed_seconds")
        matched = (
            switch_at == old.get("active_finished_at") == new.get("active_started_at")
            and switch_elapsed == old.get("active_finished_elapsed_seconds")
            == new.get("active_started_elapsed_seconds")
        )
        result.append({
            "from_generation": rollout["from_generation"],
            "to_generation": rollout["to_generation"],
            "traffic_switch_at": switch_at,
            "traffic_switch_elapsed_seconds": switch_elapsed,
            "matched": matched,
            "pass": rollout.get("pass") is True and matched,
        })
    require(
        report.get("rollout_boundary_analysis") == result and all(row["pass"] for row in result),
        "release soak rollout boundary analysis does not match raw evidence",
    )
    return result


def structured_error_codes(value):
    codes = []
    if type(value) is dict:
        for key, child in value.items():
            if (
                key.lower().replace("_", "") in {"code", "errorcode"}
                and isinstance(child, str)
            ):
                codes.append(child)
            codes.extend(structured_error_codes(child))
    elif isinstance(value, list):
        for child in value:
            codes.extend(structured_error_codes(child))
    return codes


def validate_soak_final_stat_record_fields(records):
    require(
        isinstance(records, list),
        "release soak final stat records must be an array",
    )
    for index, record in enumerate(records):
        label = f"release soak final stat record {index}"
        record = require_fields(record, {"status", "error"}, label)
        error = require_mapping(record.get("error"), f"{label} error")
        error_type = error.get("type")
        if error_type == "error":
            require_fields(
                error, {"type", "message", "cause"}, f"{label} error",
                {"type", "cause"},
            )
            cause = require_fields(
                error.get("cause"), {"message", "error"}, f"{label} cause",
            )
            detail = require_mapping(cause.get("error"), f"{label} detail")
            require(
                set(detail) in (
                    {"Bucket"}, {"Code", "Bucket"},
                    {"Code", "BucketName"},
                ),
                f"{label} detail fields differ",
            )
        elif error_type == "fatal":
            require_fields(
                error, {"type", "message", "cause"}, f"{label} error",
            )
            cause = require_fields(
                error.get("cause"), {"message", "error"}, f"{label} cause",
                {"message"},
            )
            if "error" in cause:
                require_fields(cause["error"], set(), f"{label} detail")
        else:
            raise GateFailure(f"{label} error type is invalid")
    return records


def validate_final_absence_probe(probe, bucket, environment):
    probe = require_mapping(probe, "release soak final absence probe")
    require(
        set(probe) == {
            "operation", "endpoint", "request", "response", "classification",
            "explicit_no_such_bucket", "bucket_absent",
        }
        and probe.get("operation") == "ListObjectsV2"
        and probe.get("explicit_no_such_bucket") is True
        and probe.get("bucket_absent") is True,
        "release soak signed final absence probe is incomplete",
    )

    endpoint = require_mapping(probe.get("endpoint"), "release soak absence endpoint")
    support = require_mapping(
        require_mapping(environment, "release soak environment").get("support_container"),
        "release soak support container",
    )
    launch = require_mapping(
        support.get("launch_contract"), "release soak support launch contract",
    )
    support_port = require_mapping(
        launch.get("port_binding"), "release soak support port binding",
    ).get("host_port")
    require(
        set(endpoint) == {"scheme", "host", "port", "loopback_only"}
        and endpoint.get("scheme") == "http"
        and endpoint.get("host") == "127.0.0.1"
        and type(endpoint.get("port")) is int
        and 1 <= endpoint["port"] <= 65535
        and isinstance(support_port, str)
        and re.fullmatch(r"[1-9]\d{0,4}", support_port) is not None
        and int(support_port) <= 65535
        and endpoint["port"] == int(support_port)
        and endpoint.get("loopback_only") is True,
        "release soak signed absence endpoint is not the bound loopback S3 endpoint",
    )

    request = require_mapping(probe.get("request"), "release soak absence request")
    credentials = require_mapping(
        request.get("credential_sha256"),
        "release soak absence credential hashes",
    )
    support_credentials = require_mapping(
        launch.get("environment_sha256"),
        "release soak support credential hashes",
    )
    expected_support_credentials = require_mapping(
        support_credentials.get("expected"),
        "release soak expected support credential hashes",
    )
    actual_support_credentials = require_mapping(
        support_credentials.get("actual"),
        "release soak actual support credential hashes",
    )
    mapped_credentials = {
        "access_key": expected_support_credentials.get("MINIO_ROOT_USER"),
        "secret_key": expected_support_credentials.get("MINIO_ROOT_PASSWORD"),
    }
    actual_mapped_credentials = {
        "access_key": actual_support_credentials.get("MINIO_ROOT_USER"),
        "secret_key": actual_support_credentials.get("MINIO_ROOT_PASSWORD"),
    }
    require(
        set(request) == {
            "method", "bucket", "region", "service", "canonical_uri",
            "canonical_query", "signature_algorithm", "x_amz_date",
            "signed_at", "credential_sha256",
        }
        and request.get("method") == "GET"
        and request.get("bucket") == bucket
        and request.get("region") == "us-east-1"
        and request.get("service") == "s3"
        and request.get("canonical_uri") == "/" + quote(bucket, safe="")
        and request.get("canonical_query") == "list-type=2&max-keys=1"
        and request.get("signature_algorithm") == "AWS4-HMAC-SHA256"
        and isinstance(request.get("x_amz_date"), str)
        and re.fullmatch(r"\d{8}T\d{6}Z", request["x_amz_date"]) is not None
        and set(credentials) == {"access_key", "secret_key"}
        and all(
            isinstance(value, str)
            and re.fullmatch(r"[0-9a-f]{64}", value) is not None
            for value in credentials.values()
        )
        and credentials == mapped_credentials == actual_mapped_credentials,
        "release soak signed absence request is not bound to the support contract",
    )
    signed_at = parse_time(
        request.get("signed_at"), "release soak signed absence signed_at",
    )
    try:
        x_amz_date = dt.datetime.strptime(
            request["x_amz_date"], "%Y%m%dT%H%M%SZ",
        ).replace(tzinfo=dt.timezone.utc)
    except ValueError as error:
        raise GateFailure(
            "release soak signed absence x-amz-date is invalid"
        ) from error
    require(
        x_amz_date == signed_at.replace(microsecond=0),
        "release soak signed absence x-amz-date differs from signed_at",
    )

    response = require_mapping(probe.get("response"), "release soak absence response")
    body = response.get("body")
    require(
        set(response) == {"http_status", "body", "body_sha256", "body_bytes"}
        and response.get("http_status") == 404
        and isinstance(body, str)
        and isinstance(response.get("body_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", response["body_sha256"])
        is not None
        and nonnegative_int(response.get("body_bytes")),
        "release soak signed absence response is invalid",
    )
    try:
        body_bytes = body.encode("utf-8")
    except UnicodeEncodeError as error:
        raise GateFailure("release soak signed absence XML is not valid UTF-8") from error
    require(
        response["body_sha256"] == hashlib.sha256(body_bytes).hexdigest()
        and response["body_bytes"] == len(body_bytes),
        "release soak signed absence response body hash or size does not match",
    )
    require(
        b"<!DOCTYPE" not in body_bytes.upper()
        and b"<!ENTITY" not in body_bytes.upper(),
        "release soak signed absence XML contains a forbidden DTD or entity",
    )
    try:
        root = ET.fromstring(body)
    except ET.ParseError as error:
        raise GateFailure("release soak signed absence response is not valid XML") from error
    require(
        root.tag == "Error" and not root.attrib,
        "release soak signed absence XML root is invalid",
    )
    direct = {}
    for child in list(root):
        require(
            isinstance(child.tag, str) and not child.attrib and len(child) == 0
            and child.tag not in direct,
            "release soak signed absence XML fields are not strict direct fields",
        )
        direct[child.tag] = child.text.strip() if child.text else ""
    required_fields = {
        "Code", "Message", "BucketName", "Resource", "RequestId", "HostId",
    }
    require(
        set(direct) == required_fields
        and direct["Code"] == "NoSuchBucket"
        and bool(direct["Message"])
        and direct["BucketName"] == bucket
        and direct["Resource"] == "/" + bucket
        and bool(direct["RequestId"])
        and bool(direct["HostId"]),
        "release soak signed absence XML does not prove the requested bucket is absent",
    )
    expected_classification = {
        "code": "NoSuchBucket",
        "bucket_name": bucket,
        "resource": "/" + bucket,
        "request_id": direct["RequestId"],
        "host_id": direct["HostId"],
        "conclusive": True,
    }
    require(
        probe.get("classification") == expected_classification,
        "release soak signed absence classification does not match raw XML",
    )
    return signed_at


def validate_minio_json_command_evidence(
    value, operation, target, label, *, expected_returncode=0,
):
    value = require_mapping(value, label)
    require(
        set(value) == {
            "operation", "target", "returncode", "stdout", "stderr",
            "stdout_sha256", "stderr_sha256", "json_records",
            "json_parse_errors", "record_count", "observed_at",
        }
        and value.get("operation") == operation
        and value.get("target") == target
        and type(value.get("returncode")) is int
        and value["returncode"] == expected_returncode
        and isinstance(value.get("stdout"), str)
        and isinstance(value.get("stderr"), str)
        and value["stdout_sha256"]
        == hashlib.sha256(value["stdout"].encode()).hexdigest()
        and value["stderr_sha256"]
        == hashlib.sha256(value["stderr"].encode()).hexdigest()
        and value.get("json_parse_errors") == []
        and isinstance(value.get("json_records"), list)
        and type(value.get("record_count")) is int
        and value["record_count"] == len(value["json_records"]),
        f"{label} is malformed or command-bound evidence differs",
    )
    records = []
    for stream, raw in (("stdout", value["stdout"]), ("stderr", value["stderr"])):
        for line_number, line in enumerate(raw.splitlines(), 1):
            if line.strip():
                records.append(strict_json_loads(
                    line, f"{label} {stream} line {line_number}",
                ))
    require(
        exact_json_equal(value["json_records"], records),
        f"{label} records differ from raw command output",
    )
    parse_time(value.get("observed_at"), f"{label}.observed_at")
    return value


def validate_minio_object_activity(records, bucket, label):
    """Validate pinned mc ls records and prove nonempty contract activity."""
    require(isinstance(records, list) and records, f"{label} has no object records")
    required = {
        "status", "type", "lastModified", "size", "key", "etag", "url",
        "versionOrdinal", "storageClass",
    }
    expected_url = f"http://127.0.0.1:9000/{bucket}/"
    keys = set()
    active = False
    for index, record in enumerate(records):
        require(type(record) is dict, f"{label} record {index} is not an object")
        key = record.get("key")
        object_type = record.get("type")
        size = record.get("size")
        require(
            required.issubset(record)
            and record.get("status") == "success"
            and object_type in {"file", "folder"}
            and isinstance(record.get("lastModified"), str)
            and type(size) is int and not isinstance(size, bool) and size >= 0
            and isinstance(key, str) and bool(key) and key not in keys
            and isinstance(record.get("etag"), str)
            and re.fullmatch(
                r"[0-9a-f]{32}(?:-[1-9]\d*)?", record["etag"] or "",
            ) is not None
            and record.get("url") == expected_url
            and type(record.get("versionOrdinal")) is int
            and not isinstance(record.get("versionOrdinal"), bool)
            and record["versionOrdinal"] >= 1
            and isinstance(record.get("storageClass"), str)
            and bool(record["storageClass"])
            and (object_type == "folder") == key.endswith("/")
            and (object_type != "folder" or size == 0),
            f"{label} record {index} does not match mc object semantics",
        )
        parse_time(record["lastModified"], f"{label} record {index}.lastModified")
        keys.add(key)
        active = active or (
            object_type == "file" and key.startswith("contract/") and size > 0
        )
    require(active, f"{label} does not prove nonempty contract object activity")
    return records


def validate_soak_storage(
    storage, bucket, environment, run_id=None, requested_bucket=None,
    finished_at=None,
):
    storage = require_mapping(storage, "release soak storage")
    target = f"release-soak/{bucket}"
    derived = "edge-soak-" + re.sub(
        r"[^a-z0-9]", "", (run_id or "").lower(),
    )[-36:]
    expected_derivation = "run-id" if requested_bucket is None else "explicit"
    expected_bucket = derived if requested_bucket is None else requested_bucket
    finished = parse_time(finished_at, "release soak finished_at")
    require(
        set(storage) == {
            "status", "bucket", "alias", "target", "bucket_derivation",
            "created_by_run", "pre_create_absence_probe",
            "create",
            "post_create_stat", "initial_objects_inventory",
            "initial_multipart_inventory", "initial_objects",
            "initial_multipart", "prepared_at", "objects_before_cleanup",
            "multipart_before_cleanup", "cleanup_returncodes", "final_stat",
            "objects_before_cleanup_inventory",
            "multipart_before_cleanup_inventory", "final_absence_probe",
            "bucket_absent",
        }
        and storage.get("status") == "passed"
        and storage.get("bucket") == bucket
        and storage.get("alias") == "release-soak"
        and storage.get("target") == target
        and storage.get("bucket_derivation") == expected_derivation
        and isinstance(run_id, str)
        and bucket == expected_bucket
        and storage.get("created_by_run") is True
        and type(storage.get("initial_objects")) is int
        and storage["initial_objects"] == 0
        and type(storage.get("initial_multipart")) is int
        and storage["initial_multipart"] == 0
        and positive_int(storage.get("objects_before_cleanup"))
        and nonnegative_int(storage.get("multipart_before_cleanup"))
        and storage.get("bucket_absent") is True,
        "release soak storage cleanup ownership or inventory is invalid",
    )
    prepared_at = parse_time(storage.get("prepared_at"), "release soak storage prepared_at")
    pre_probe = require_mapping(
        storage.get("pre_create_absence_probe"),
        "release soak storage pre-create signed absence",
    )
    require(
        set(pre_probe) == {"observed_at", "probe"},
        "release soak storage pre-create signed absence schema differs",
    )
    pre_probe_at = parse_time(
        pre_probe.get("observed_at"),
        "release soak storage pre-create signed absence observed_at",
    )
    pre_signed_at = validate_final_absence_probe(
        pre_probe.get("probe"), bucket, environment,
    )
    require(
        abs((pre_probe_at - pre_signed_at).total_seconds()) <= 60,
        "release soak pre-create signed absence wrapper time differs from signing time",
    )
    create = validate_minio_json_command_evidence(
        storage.get("create"), "MakeBucket", target,
        "release soak bucket creation",
    )
    require(
        create["stderr"] == ""
        and create["json_records"] == [{
            "status": "success", "bucket": target, "region": "",
        }],
        "release soak bucket creation response is invalid",
    )
    post = validate_minio_json_command_evidence(
        storage.get("post_create_stat"), "StatBucket", target,
        "release soak post-create stat",
    )
    require(
        post["stderr"] == "" and post["record_count"] == 1
        and type(post["json_records"][0]) is dict
        and post["json_records"][0].get("status") == "success"
        and post["json_records"][0].get("name") == bucket + "/"
        and type(post["json_records"][0].get("Usage")) is dict
        and post["json_records"][0]["Usage"].get("objectsCount") == 0,
        "release soak post-create stat does not prove an empty owned bucket",
    )
    initial_objects = validate_minio_json_command_evidence(
        storage.get("initial_objects_inventory"), "ListObjects", target,
        "release soak initial object inventory",
    )
    initial_multipart = validate_minio_json_command_evidence(
        storage.get("initial_multipart_inventory"),
        "ListIncompleteUploads", target,
        "release soak initial multipart inventory",
    )
    before_objects = validate_minio_json_command_evidence(
        storage.get("objects_before_cleanup_inventory"),
        "ListObjectsBeforeCleanup", target,
        "release soak pre-cleanup object inventory",
    )
    before_multipart = validate_minio_json_command_evidence(
        storage.get("multipart_before_cleanup_inventory"),
        "ListIncompleteUploadsBeforeCleanup", target,
        "release soak pre-cleanup multipart inventory",
    )
    validate_minio_object_activity(
        before_objects["json_records"], bucket,
        "release soak pre-cleanup object inventory",
    )
    require(
        initial_objects["stderr"] == initial_multipart["stderr"] == ""
        and initial_objects["record_count"] == storage["initial_objects"] == 0
        and initial_multipart["record_count"] == storage["initial_multipart"] == 0
        and before_objects["record_count"] == storage["objects_before_cleanup"]
        and before_objects["record_count"] > 0
        and before_multipart["record_count"] == storage["multipart_before_cleanup"]
        and before_objects["stderr"] == before_multipart["stderr"] == ""
        and before_multipart["record_count"] == 0
        and pre_probe_at
        <= parse_time(create["observed_at"], "release soak create observed_at")
        and pre_signed_at
        <= parse_time(create["observed_at"], "release soak create observed_at")
        <= parse_time(post["observed_at"], "release soak post-create observed_at")
        <= parse_time(initial_objects["observed_at"], "release soak initial objects observed_at")
        <= parse_time(initial_multipart["observed_at"], "release soak initial multipart observed_at")
        <= prepared_at
        <= parse_time(before_objects["observed_at"], "release soak pre-cleanup objects observed_at")
        <= parse_time(before_multipart["observed_at"], "release soak pre-cleanup multipart observed_at"),
        "release soak storage inventories or ownership timeline are invalid",
    )
    cleanup_codes = storage.get("cleanup_returncodes")
    require(
        isinstance(cleanup_codes, list) and len(cleanup_codes) == 3
        and all(type(value) is int and value == 0 for value in cleanup_codes),
        "release soak storage cleanup commands failed",
    )
    final_probe = require_mapping(
        storage.get("final_absence_probe"),
        "release soak final signed absence",
    )
    require(
        set(final_probe) == {"observed_at", "probe"},
        "release soak final signed absence schema differs",
    )
    final_probe_at = parse_time(
        final_probe.get("observed_at"),
        "release soak final signed absence observed_at",
    )
    final_signed_at = validate_final_absence_probe(
        final_probe.get("probe"), bucket, environment,
    )
    before_multipart_at = parse_time(
        before_multipart["observed_at"],
        "release soak pre-cleanup multipart observed_at",
    )
    require(
        before_multipart_at < final_probe_at <= finished
        and before_multipart_at < final_signed_at <= finished
        and final_signed_at > pre_signed_at
        and abs((final_probe_at - final_signed_at).total_seconds()) <= 60,
        "release soak final signed absence is outside the cleanup timeline",
    )
    require(
        final_probe["probe"]["classification"]["request_id"]
        != pre_probe["probe"]["classification"]["request_id"],
        "release soak final absence reused the pre-create S3 request identity",
    )
    final = require_mapping(storage.get("final_stat"), "release soak storage final stat")
    require(
        set(final) == {
            "returncode", "stdout", "stderr", "stdout_sha256", "stderr_sha256",
            "output_redacted", "json_records", "json_parse_errors", "structured",
            "error_codes", "classification", "explicit_no_such_bucket",
            "bucket_absent",
        }
        and type(final.get("returncode")) is int and final["returncode"] != 0
        and isinstance(final.get("stdout"), str)
        and isinstance(final.get("stderr"), str)
        and isinstance(final.get("stdout_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", final["stdout_sha256"]) is not None
        and isinstance(final.get("stderr_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", final["stderr_sha256"]) is not None
        and final.get("output_redacted") is False
        and final.get("json_parse_errors") == []
        and final.get("structured") is True
        and type(final.get("explicit_no_such_bucket")) is bool
        and type(final.get("bucket_absent")) is bool,
        "release soak final bucket stat is incomplete",
    )
    combined = final["stdout"] + final["stderr"]
    require(
        "edge-parity-test" not in combined
        and "edge-parity-local-only-password" not in combined,
        "release soak final bucket stat leaked support credentials",
    )
    require(
        final["stdout_sha256"] == hashlib.sha256(final["stdout"].encode()).hexdigest()
        and final["stderr_sha256"] == hashlib.sha256(final["stderr"].encode()).hexdigest(),
        "release soak final bucket stat hashes do not match its raw output",
    )
    records = []
    for stream, value in (("stdout", final["stdout"]), ("stderr", final["stderr"])):
        for line_number, line in enumerate(value.splitlines(), 1):
            if line.strip():
                records.append(strict_json_loads(
                    line, f"release soak final stat {stream} line {line_number}",
                ))
    require(
        records and final.get("json_records") == records,
        "release soak final bucket stat records do not match its output",
    )
    validate_soak_final_stat_record_fields(records)
    bucket_records = []
    fatal_records = []
    unrecognized = []
    for index, record in enumerate(records):
        error = record.get("error") if type(record) is dict else None
        cause = error.get("cause") if type(error) is dict else None
        detail = cause.get("error") if type(cause) is dict else None
        code = detail.get("Code") if type(detail) is dict else None
        reported_bucket = None
        if type(detail) is dict:
            reported_bucket = detail.get("Bucket") or detail.get("BucketName")
        bucket_missing = (
            type(record) is dict and record.get("status") == "error"
            and type(error) is dict and error.get("type") == "error"
            and type(cause) is dict
            and reported_bucket == bucket and code == "NoSuchBucket"
        )
        fatal_absence = (
            type(record) is dict and record.get("status") == "error"
            and type(error) is dict and error.get("type") == "fatal"
            and error.get("message") == f"Unable to stat `{target}`."
            and type(cause) is dict and cause.get("message") == "Object does not exist"
        )
        if bucket_missing:
            bucket_records.append(index)
        elif fatal_absence:
            fatal_records.append(index)
        else:
            unrecognized.append(index)
    codes = sorted(set(structured_error_codes(records)))
    expected_classification = {
        "code": "NoSuchBucket" if (
            bucket_records and fatal_records and not unrecognized
            and all(code == "NoSuchBucket" for code in codes)
        ) else None,
        "basis": "mc-json-bucket-and-fatal" if (
            bucket_records and fatal_records and not unrecognized
            and all(code == "NoSuchBucket" for code in codes)
        ) else None,
        "bucket": bucket,
        "target": target,
        "bucket_error_records": bucket_records,
        "fatal_absence_records": fatal_records,
        "unrecognized_records": unrecognized,
        "conclusive": bool(
            bucket_records and fatal_records and not unrecognized
            and all(code == "NoSuchBucket" for code in codes)
        ),
    }
    code_less_bucket_records = []
    for index, record in enumerate(records):
        error = record.get("error") if type(record) is dict else None
        cause = error.get("cause") if type(error) is dict else None
        detail = cause.get("error") if type(cause) is dict else None
        if (
            type(record) is dict and record.get("status") == "error"
            and type(error) is dict and error.get("type") == "error"
            and type(cause) is dict
            and cause.get("message") == f"Bucket `{bucket}` does not exist."
            and type(detail) is dict
            and set(detail) == {"Bucket"}
            and detail.get("Bucket") == bucket
            and not structured_error_codes(detail)
        ):
            code_less_bucket_records.append(index)
    normalized_no_such_bucket = expected_classification["conclusive"]
    require(
        len(records) == 2
        and len(fatal_records) == 1
        and (
            (len(bucket_records) == 1 and not unrecognized and codes == ["NoSuchBucket"])
            or (
                not bucket_records and codes == []
                and len(code_less_bucket_records) == 1
                and unrecognized == code_less_bucket_records
            )
        )
        and final.get("error_codes") == codes
        and final.get("classification") == expected_classification
        and final.get("explicit_no_such_bucket") is normalized_no_such_bucket
        and final.get("bucket_absent") is normalized_no_such_bucket,
        "release soak final bucket stat is not the expected bucket-bound diagnostic",
    )
    return storage


def recompute_soak_host_admission(report, launches):
    """Rebuild per-generation host launch admission from raw observations."""
    rows = report["host_admission_samples"]
    preflight_finished_at = parse_time(
        report["preflight"]["finished_at"], "memory preflight finished_at",
    )
    launch_generations = [row["generation"] for row in launches]
    raw_generations = [row["generation"] for row in rows]
    require(
        len(raw_generations) == len(launch_generations)
        and len(set(raw_generations)) == len(raw_generations)
        and set(raw_generations) == set(launch_generations),
        "release soak host admission samples do not exactly cover launches",
    )
    results = []
    for launch in sorted(launches, key=lambda row: row["generation"]):
        generation = launch["generation"]
        matched = [row for row in rows if row["generation"] == generation]
        checks = {
            "available_at_least_minimum": (
                len(matched) == 1
                and matched[0]["mem_available_bytes"]
                >= SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES
            ),
            "host_swap_disabled": (
                len(matched) == 1
                and matched[0]["swap_total_bytes"] == 0
                and matched[0]["swap_free_bytes"] == 0
            ),
        }
        valid = len(matched) == 1
        if valid:
            row = matched[0]
            expected_checks = dict(checks)
            observed_at = parse_time(
                row["observed_at"], "host admission observed_at",
            )
            launch_started_at = parse_time(
                launch["started_at"], "host admission launch started_at",
            )
            valid = (
                row["container"] == launch["name"]
                and row["phase"] == "launch-admission"
                and row["minimum_available_bytes"]
                == SOAK_HOST_LAUNCH_AVAILABLE_MIN_BYTES
                and exact_json_equal(row["checks"], expected_checks)
                and row["pass"] is all(expected_checks.values())
                and all(expected_checks.values())
                and preflight_finished_at <= observed_at
                and 0 <= (launch_started_at - observed_at).total_seconds()
                <= SOAK_HOST_ADMISSION_MAX_AGE_SECONDS
            )
        results.append({
            "generation": generation,
            "sample_count": len(matched),
            "checks": checks,
            "pass": bool(valid),
        })
    return results


def _memory_sample_expected_checks(sample, previous, baseline):
    cgroup = sample["cgroup"]
    host = sample["host"]
    checks = {
        "memory_max": cgroup["max_bytes"] == SOAK_DOCKER_LIMITS["memory_bytes"],
        "swap_current_zero": cgroup["swap_current_bytes"] == 0,
        "swap_max_zero": cgroup["swap_max_bytes"] == 0,
        "peak_within_limit": (
            cgroup["peak_bytes"] <= SOAK_CGROUP_MEMORY_PEAK_LIMIT_BYTES
        ),
        "host_available": (
            host["mem_available_bytes"] >= SOAK_HOST_CONTINUOUS_AVAILABLE_MIN_BYTES
        ),
        "host_swap_disabled": (
            host["swap_total_bytes"] == 0 and host["swap_free_bytes"] == 0
        ),
        "events_critical_absolute_zero": all(
            cgroup["events"][field] == 0
            for field in SOAK_CGROUP_CRITICAL_EVENT_FIELDS
        ),
        "events_local_critical_absolute_zero": all(
            cgroup["events_local"][field] == 0
            for field in SOAK_CGROUP_CRITICAL_EVENT_FIELDS
        ),
        "parent_events_baseline_valid": (
            type(sample.get("parent_events_baseline")) is dict
            and sample["parent_events_baseline"].get("path_relative")
            == SOAK_CGROUP_PARENT_RELATIVE
            and sample["parent_events_baseline"].get("path_sha256")
            == hashlib.sha256(SOAK_CGROUP_PARENT_RELATIVE.encode()).hexdigest()
            and PurePosixPath(cgroup["path_relative"]).parent.as_posix()
            == SOAK_CGROUP_PARENT_RELATIVE
            if sample["phase"] == "launch-baseline"
            else sample.get("parent_events_baseline") is None
        ),
    }
    if previous is not None:
        checks["peak_monotonic"] = (
            cgroup["peak_bytes"] >= previous["cgroup"]["peak_bytes"]
        )
        for section in ("events", "events_local"):
            checks[section + "_monotonic"] = all(
                cgroup[section][field] >= previous["cgroup"][section][field]
                for field in SOAK_CGROUP_EVENT_FIELDS
            )
    if baseline is not None and sample is not baseline:
        for section in ("events", "events_local"):
            checks[section + "_critical_delta_zero"] = all(
                cgroup[section][field] - baseline["cgroup"][section][field] == 0
                for field in SOAK_CGROUP_CRITICAL_EVENT_FIELDS
            )
    if sample["phase"] in {"warmup-before", "warmup-after"}:
        checks["warmup_current_within_limit"] = (
            cgroup["current_bytes"] <= SOAK_CGROUP_WARMUP_CURRENT_LIMIT_BYTES
        )
    return checks


def _memory_lifecycle_expected_checks(
    value, baseline, container, report_finished_at=None,
    observation_started_at=None,
):
    sample_parent = baseline["parent_events_baseline"]
    baseline_parent = value["parent_events_baseline"]
    final_parent = value["parent_events_final"]
    absence = value["child_cgroup_absence"]
    child = baseline["cgroup"]
    expected_deltas = {
        field: final_parent["events"][field] - baseline_parent["events"][field]
        for field in sorted(SOAK_CGROUP_EVENT_FIELDS)
    }
    schema_and_identity = (
        value["generation"] == container["generation"] == baseline["generation"]
        and value["container"] == container["name"] == baseline["container"]
        and value["container_id"] == baseline["container_id"]
        and value["init_pid"] == baseline["init_pid"]
        and exact_json_equal(value["event_deltas"], expected_deltas)
    )
    baseline_bound = exact_json_equal(
        baseline_parent, sample_parent,
    )
    child_absent = (
        absence["path_relative"] == child["path_relative"]
        and absence["path_sha256"] == child["path_sha256"]
        and absence["absent"] is True
    )
    parent_stable = (
        final_parent["path_relative"] == baseline_parent["path_relative"]
        and final_parent["path_sha256"] == baseline_parent["path_sha256"]
        and final_parent["version"] == baseline_parent["version"] == 2
    )
    observed_after_shutdown = (
        parse_time(baseline_parent["observed_at"], "memory parent baseline")
        <= parse_time(container["shutdown_started_at"], "container shutdown")
        <= parse_time(container["stopped_at"], "container stopped")
        <= parse_time(absence["observed_at"], "memory child absence")
        <= parse_time(final_parent["observed_at"], "memory parent final")
        <= parse_time(value["observed_at"], "memory lifecycle closure")
        and baseline["elapsed_seconds"]
        <= container["shutdown_started_elapsed_seconds"]
        <= value["observed_elapsed_seconds"]
    )
    if report_finished_at is not None:
        observed_after_shutdown &= (
            parse_time(value["observed_at"], "memory lifecycle closure")
            <= parse_time(
                container["evidence_collected_at"],
                "container evidence collected",
            )
            <= parse_time(report_finished_at, "release soak finished_at")
        )
    if observation_started_at is not None:
        observed_after_shutdown &= abs(
            (
                parse_time(value["observed_at"], "memory lifecycle closure")
                - parse_time(
                    observation_started_at,
                    "release soak memory observation_started_at",
                )
            ).total_seconds()
            - value["observed_elapsed_seconds"]
        ) <= SOAK_MEMORY_TIMELINE_TOLERANCE_SECONDS
    return {
        "schema_and_identity": schema_and_identity,
        "baseline_bound": baseline_bound,
        "child_cgroup_absent": child_absent,
        "parent_identity_stable": parent_stable,
        "events_monotonic": all(delta >= 0 for delta in expected_deltas.values()),
        "critical_event_deltas_zero": all(
            expected_deltas[field] == 0
            for field in SOAK_CGROUP_CRITICAL_EVENT_FIELDS
        ),
        "observed_after_shutdown": observed_after_shutdown,
    }


def _roll_pre_within_launch_window(rollout, sample, target_launch):
    return (
        parse_time(rollout["started_at"], "release soak rollout started_at")
        <= parse_time(sample["timestamp"], "release soak rollout memory timestamp")
        <= parse_time(
            target_launch["started_at"],
            "release soak rollout target launch started_at",
        )
    )


def recompute_soak_memory(report, containers, launches, process_samples):
    """Independently derive all cgroup/host analysis from schema-v5 raw rows."""
    samples = report["memory_samples"]
    observation_started_at = parse_time(
        report["observation_started_at"],
        "release soak memory observation_started_at",
    )
    by_id = {}
    for row in samples:
        sample_id = row["sample_id"]
        require(sample_id not in by_id, "release soak memory sample ID is duplicated")
        by_id[sample_id] = row

    linked_ids = set()
    process_linkage_by_generation = {
        row["generation"]: True for row in containers
    }
    for index, process in enumerate(process_samples):
        kind = process.get("kind")
        generation = process.get("generation")
        if kind == "post-stop":
            require(
                "memory" not in process,
                f"release soak process sample {index} unexpectedly embeds memory",
            )
            continue
        memory = process.get("memory")
        valid = type(memory) is dict
        if valid:
            sample_id = memory.get("sample_id")
            top = by_id.get(sample_id)
            valid = (
                type(sample_id) is str
                and sample_id not in linked_ids
                and top is not None
                and exact_json_equal(memory, top)
                and memory.get("generation") == generation
                and memory.get("container") == process.get("container")
                and memory.get("phase") == f"process-{kind}"
                and process.get("observation_started_elapsed_seconds")
                <= memory.get("elapsed_seconds", -1)
                <= process.get("observation_finished_elapsed_seconds")
                and parse_time(
                    process.get("observation_started_at"),
                    f"release soak process sample {index} observation start",
                )
                <= parse_time(
                    memory.get("timestamp"),
                    f"release soak process sample {index} memory timestamp",
                )
                <= parse_time(
                    process.get("observation_finished_at"),
                    f"release soak process sample {index} observation finish",
                )
            )
            if valid:
                linked_ids.add(sample_id)
        if generation in process_linkage_by_generation:
            process_linkage_by_generation[generation] &= valid

    process_phase_ids = {
        row["sample_id"] for row in samples
        if row["phase"].startswith("process-")
    }
    require(
        linked_ids == process_phase_ids,
        "release soak process and memory samples are not exactly cross-bound",
    )
    process_resource_by_id = {
        row["resource_sample_id"]: row for row in process_samples
        if row.get("kind") == "resource"
    }
    resource_samples = report["resource_samples"]
    require(
        len(process_resource_by_id) == len(resource_samples)
        and all(
            row.get("resource_sample_id") in process_resource_by_id
            and exact_json_equal(
                row.get("memory"),
                process_resource_by_id[row["resource_sample_id"]].get("memory"),
            )
            for row in resource_samples
        ),
        "release soak resource and memory samples are not exactly cross-bound",
    )

    containers_by_generation = {row["generation"]: row for row in containers}
    launches_by_generation = {row["generation"]: row for row in launches}
    rollouts_by_generation = {
        row["from_generation"]: row for row in report["rollouts"]
    }
    groups = {}
    for row in samples:
        groups.setdefault(row["generation"], []).append(row)
    require(
        set(groups) == set(containers_by_generation) == set(launches_by_generation),
        "release soak memory samples do not cover every generation",
    )

    results = []
    for generation in sorted(containers_by_generation):
        container = containers_by_generation[generation]
        launch = launches_by_generation[generation]
        launch_started_at = parse_time(
            launch["started_at"], f"release soak launch {generation} started_at",
        )
        launch_validated_at = parse_time(
            launch["validated_at"],
            f"release soak launch {generation} validated_at",
        )
        container_stopped_at = parse_time(
            container["stopped_at"],
            f"release soak container {generation} stopped_at",
        )
        rows = sorted(groups[generation], key=lambda row: row["elapsed_seconds"])
        require(
            all(
                after["elapsed_seconds"] > before["elapsed_seconds"]
                and parse_time(after["timestamp"], "memory sample timestamp")
                > parse_time(before["timestamp"], "memory sample timestamp")
                for before, after in zip(rows, rows[1:])
            ),
            f"release soak generation {generation} memory sample time is not strictly increasing",
        )
        phases = [row["phase"] for row in rows]
        baseline_rows = [row for row in rows if row["phase"] == "launch-baseline"]
        baseline = baseline_rows[0] if len(baseline_rows) == 1 else None
        checks = {
            "samples_present": bool(rows),
            "sample_schema": True,
            "identity_stable": True,
            "host_memory_safe": True,
            "cgroup_limits": True,
            "peak_bounded": True,
            "warmup_current_bounded": True,
            "events_monotonic": True,
            "critical_event_deltas_zero": True,
            "events_critical_absolute_zero": True,
            "events_local_critical_absolute_zero": True,
            "required_phases": True,
            "shutdown_signal_after_term": True,
            "parent_lifecycle_closed": True,
            "process_samples_linked": process_linkage_by_generation[generation],
        }
        previous = None
        baseline_path = baseline["cgroup"]["path_relative"] if baseline else None
        baseline_hash = baseline["cgroup"]["path_sha256"] if baseline else None
        for row in rows:
            cgroup = row["cgroup"]
            host = row["host"]
            observed_at = parse_time(
                row["timestamp"],
                f"release soak generation {generation} memory timestamp",
            )
            expected_observed_at = observation_started_at + dt.timedelta(
                seconds=row["elapsed_seconds"],
            )
            checks["sample_schema"] &= (
                launch_started_at <= observed_at <= container_stopped_at
                and abs(
                    (observed_at - expected_observed_at).total_seconds()
                ) <= SOAK_MEMORY_TIMELINE_TOLERANCE_SECONDS
                and (
                    row["phase"] != "launch-baseline"
                    or observed_at >= launch_validated_at
                )
                and (
                    row["phase"] != "stop-pre"
                    or observed_at >= parse_time(
                        container["traffic_finished_at"],
                        f"release soak container {generation} traffic finished",
                    )
                )
            )
            checks["identity_stable"] &= (
                row["container"] == launch["name"] == container["name"]
                and row["container_id"] == launch["id"]
                and row["init_pid"] == launch["init_pid"]
                and cgroup["path_relative"] == baseline_path
                and cgroup["path_sha256"] == baseline_hash
                and cgroup["path_relative"] == (
                    f"{SOAK_CGROUP_PARENT_RELATIVE}/docker-{launch['id']}.scope"
                )
            )
            checks["host_memory_safe"] &= (
                host["mem_available_bytes"] >= SOAK_HOST_CONTINUOUS_AVAILABLE_MIN_BYTES
                and host["swap_total_bytes"] == 0
                and host["swap_free_bytes"] == 0
            )
            checks["cgroup_limits"] &= (
                cgroup["max_bytes"] == SOAK_DOCKER_LIMITS["memory_bytes"]
                and cgroup["swap_current_bytes"] == 0
                and cgroup["swap_max_bytes"] == 0
            )
            checks["peak_bounded"] &= (
                cgroup["peak_bytes"] <= SOAK_CGROUP_MEMORY_PEAK_LIMIT_BYTES
            )
            checks["events_critical_absolute_zero"] &= all(
                cgroup["events"][field] == 0
                for field in SOAK_CGROUP_CRITICAL_EVENT_FIELDS
            )
            checks["events_local_critical_absolute_zero"] &= all(
                cgroup["events_local"][field] == 0
                for field in SOAK_CGROUP_CRITICAL_EVENT_FIELDS
            )
            if row["phase"] in {"warmup-before", "warmup-after"}:
                checks["warmup_current_bounded"] &= (
                    cgroup["current_bytes"]
                    <= SOAK_CGROUP_WARMUP_CURRENT_LIMIT_BYTES
                )
            expected_checks = _memory_sample_expected_checks(
                row, previous, baseline,
            )
            checks["sample_schema"] &= (
                exact_json_equal(row["checks"], expected_checks)
                and row["pass"] is all(expected_checks.values())
                and all(expected_checks.values())
            )
            if previous is not None:
                checks["events_monotonic"] &= all(
                    cgroup[section][field]
                    >= previous["cgroup"][section][field]
                    for section in ("events", "events_local")
                    for field in SOAK_CGROUP_EVENT_FIELDS
                )
            if row is not baseline:
                checks["critical_event_deltas_zero"] &= all(
                    cgroup[section][field]
                    - baseline["cgroup"][section][field] == 0
                    for section in ("events", "events_local")
                    for field in SOAK_CGROUP_CRITICAL_EVENT_FIELDS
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
        checks["required_phases"] &= phases.count("process-watch") >= 1
        phase_elapsed = {
            name: [row["elapsed_seconds"] for row in rows if row["phase"] == name]
            for name in required_counts
        }
        if all(len(phase_elapsed[name]) == 1 for name in required_counts):
            checks["required_phases"] &= (
                phase_elapsed["launch-baseline"][0]
                <= phase_elapsed["warmup-before"][0]
                <= phase_elapsed["process-warmup-cleanup"][0]
                <= phase_elapsed["warmup-after"][0]
                <= phase_elapsed["stop-pre"][0]
                <= phase_elapsed["shutdown-signal"][0]
            )
        rollout = rollouts_by_generation.get(generation)
        if rollout is not None:
            roll_rows = [row for row in rows if row["phase"] == "roll-pre"]
            checks["required_phases"] &= (
                len(roll_rows) == 1
                and rollout.get("from_generation_memory_sample_id")
                == roll_rows[0]["sample_id"]
                and _roll_pre_within_launch_window(
                    rollout, roll_rows[0],
                    launches_by_generation[rollout["to_generation"]],
                )
            )
        else:
            checks["required_phases"] &= phases.count("roll-pre") == 0
        stop_rows = [row for row in rows if row["phase"] == "stop-pre"]
        checks["required_phases"] &= (
            len(stop_rows) == 1
            and exact_json_equal(container.get("memory_pre_stop"), stop_rows[0])
            and parse_time(stop_rows[0]["timestamp"], "stop-pre memory sample")
            <= parse_time(container["shutdown_started_at"], "container shutdown start")
        )
        shutdown_rows = [
            row for row in rows if row["phase"] == "shutdown-signal"
        ]
        checks["shutdown_signal_after_term"] = (
            len(shutdown_rows) == 1
            and container.get("shutdown_memory_sample_id")
            == shutdown_rows[0]["sample_id"]
            and shutdown_rows[0]["elapsed_seconds"]
            >= container["shutdown_started_elapsed_seconds"]
            and parse_time(
                shutdown_rows[0]["timestamp"], "shutdown memory sample",
            ) >= parse_time(
                container["shutdown_started_at"], "container shutdown start",
            )
            and parse_time(
                shutdown_rows[0]["timestamp"], "shutdown memory sample",
            ) <= parse_time(container["stopped_at"], "container stopped")
        )
        closure = container.get("memory_lifecycle_closure")
        closure_checks = _memory_lifecycle_expected_checks(
            closure, baseline, container, report["finished_at"],
            report["observation_started_at"],
        )
        checks["parent_lifecycle_closed"] = (
            exact_json_equal(closure.get("checks"), closure_checks)
            and closure.get("pass") is all(closure_checks.values())
            and all(closure_checks.values())
        )
        cgroups = [row["cgroup"] for row in rows]
        event_deltas = {
            field: cgroups[-1]["events"][field] - cgroups[0]["events"][field]
            for field in sorted(SOAK_CGROUP_EVENT_FIELDS)
        }
        event_local_deltas = {
            field: (
                cgroups[-1]["events_local"][field]
                - cgroups[0]["events_local"][field]
            )
            for field in sorted(SOAK_CGROUP_EVENT_FIELDS)
        }
        result = {
            "generation": generation,
            "samples": len(rows),
            "phases": phases,
            "identity": {
                "container": launch["name"], "container_id": launch["id"],
                "init_pid": launch["init_pid"],
                "cgroup_path_relative": cgroups[0]["path_relative"],
                "cgroup_path_sha256": cgroups[0]["path_sha256"],
            },
            "peak_bytes": max(row["peak_bytes"] for row in cgroups),
            "max_current_bytes": max(row["current_bytes"] for row in cgroups),
            "baseline_events": dict(cgroups[0]["events"]),
            "final_events": dict(cgroups[-1]["events"]),
            "baseline_events_local": dict(cgroups[0]["events_local"]),
            "final_events_local": dict(cgroups[-1]["events_local"]),
            "event_deltas": event_deltas,
            "event_local_deltas": event_local_deltas,
            "checks": checks,
            "pass": all(checks.values()),
        }
        results.append(result)
    return results


def _recompute_raw_warmup_checks(value):
    first, second = [row["compiled_cache"] for row in value["rounds"]]
    cleanup = value["cleanup"]
    before_runtime = cleanup["runtime_before"]
    after_runtime = cleanup["runtime_after"]
    processes = cleanup["processes_after"]
    compiler = value["compiler_processes"]
    usage = value["state_volume_usage"]
    return {
        "probe_contract_exact": exact_json_equal(
            value["contract"], expected_soak_warmup_contract(),
        ),
        "two_serial_rounds": (
            [row["round"] for row in value["rounds"]] == [1, 2]
            and all(
                [
                    (probe["name"], probe["service"], probe["path"])
                    for probe in row["probes"]
                ] == list(SOAK_WARMUP_PROBES)
                and all(
                    probe["status"] == 200 and "force=1" in probe["path"]
                    for probe in row["probes"]
                )
                for row in value["rounds"]
            )
        ),
        "round_one_builds_exact": (
            first["builds"] == SOAK_WARMUP_ROUND_ONE_EXPECTED["builds"]
        ),
        "round_one_entries_exact": (
            first["entries"] == SOAK_WARMUP_ROUND_ONE_EXPECTED["entries"]
        ),
        "round_one_hits_exact": (
            first["hits"] == SOAK_WARMUP_ROUND_ONE_EXPECTED["hits"]
        ),
        "round_one_pending_zero": first["pending"] == 0,
        "round_one_active_zero": first["activeCompiles"] == 0,
        "round_one_max_active_bounded": first["maxActiveCompiles"] <= 1,
        "round_two_builds_exact": (
            second["builds"] == SOAK_WARMUP_ROUND_TWO_EXPECTED["builds"]
        ),
        "round_two_entries_exact": (
            second["entries"] == SOAK_WARMUP_ROUND_TWO_EXPECTED["entries"]
        ),
        "round_two_hits_exact": (
            second["hits"] == SOAK_WARMUP_ROUND_TWO_EXPECTED["hits"]
        ),
        "second_round_hit_delta_exact": (
            second["hits"] - first["hits"] == len(SOAK_WARMUP_PROBES)
        ),
        "round_two_pending_zero": second["pending"] == 0,
        "round_two_active_zero": second["activeCompiles"] == 0,
        "round_two_max_active_bounded": second["maxActiveCompiles"] <= 1,
        "compiled_bytes_bounded": all(
            cache["bytes"] <= cache["maxBytes"] for cache in (first, second)
        ),
        "compiled_cache_limit_fixed": all(
            cache["maxBytes"] == SOAK_COMPILED_CACHE_MAX_BYTES
            for cache in (first, second)
        ),
        "cleanup_contract_exact": (
            cleanup["path"] == SOAK_WARMUP_CLEANUP_PATH
            and cleanup["expected_retired_workers"]
            == SOAK_WARMUP_EXPECTED_RETIRED_WORKERS
            and cleanup["status"] == 200
        ),
        "cleanup_active_before_exact": (
            before_runtime["activeUserWorkersCount"]
            == SOAK_WARMUP_EXPECTED_RETIRED_WORKERS
        ),
        "cleanup_retired_exact": (
            cleanup["retired_workers"]
            == SOAK_WARMUP_EXPECTED_RETIRED_WORKERS
        ),
        "cleanup_active_after_zero": (
            after_runtime["activeUserWorkersCount"] == 0
        ),
        "cleanup_retired_delta_exact": (
            after_runtime["retiredUserWorkersCount"]
            - before_runtime["retiredUserWorkersCount"]
            == SOAK_WARMUP_EXPECTED_RETIRED_WORKERS
        ),
        "cleanup_cache_unchanged": (
            before_runtime["compiledCache"] == second
            and after_runtime["compiledCache"] == second
        ),
        "cleanup_request_counters_monotonic": all(
            after_runtime[field] >= before_runtime[field]
            for field in ("receivedRequestsCount", "handledRequestsCount")
        ),
        "cleanup_processes_reaped": (
            processes["worker_uid_65532"] == 0
            and processes["worker_uid_65532"] <= processes["count"]
            and processes["zombies"] == 0
            and processes["zombie_processes"] == []
            and processes["reaped_during_sample_pids"] == []
        ),
        "cleanup_rss_bounded": (
            processes["rss_bytes"]
            <= SOAK_PROCESS_HIGH_WATER_LIMITS["rss_bytes"]
        ),
        "compiler_processes_zero": (
            compiler["count"] == 0 and compiler["processes"] == []
        ),
        "state_quota_verified": usage["quota_verified"] is True,
        "state_usage_bounded": usage["bytes"] <= SOAK_WARMUP_STATE_MAX_BYTES,
        "state_quota_remaining": (
            usage["max_bytes"] - usage["bytes"]
            >= SOAK_WARMUP_STATE_MIN_REMAINING_BYTES
        ),
    }


def recompute_soak_warmups(report, containers):
    memory_by_id = {row["sample_id"]: row for row in report["memory_samples"]}
    observation_origin = parse_time(
        report["observation_started_at"], "release soak observation_started_at",
    )
    process_by_memory_id = {}
    for row in report["process_samples"]:
        if type(row) is not dict or type(row.get("memory")) is not dict:
            continue
        process_by_memory_id.setdefault(
            row["memory"].get("sample_id"), [],
        ).append(row)
    results = []
    for container in sorted(containers, key=lambda row: row["generation"]):
        generation = container["generation"]
        value = container["warmup"]
        validate_state_volume_usage(
            value["state_volume_usage"], container["state_volume"], generation,
            container["name"], f"release soak container {generation} warmup state volume usage",
        )
        raw_checks = _recompute_raw_warmup_checks(value)
        cleanup = value["cleanup"]
        cleanup_process_rows = process_by_memory_id.get(
            cleanup["process_memory_sample_id"], [],
        )
        generation_cleanup_rows = [
            row for row in report["process_samples"]
            if row.get("generation") == generation
            and row.get("kind") == "warmup-cleanup"
        ]
        cleanup_process_bound = (
            len(cleanup_process_rows) == 1
            and generation_cleanup_rows == cleanup_process_rows
            and cleanup_process_rows[0]["kind"] == "warmup-cleanup"
            and cleanup_process_rows[0]["generation"] == generation
            and cleanup_process_rows[0]["container"] == container["name"]
            and cleanup_process_rows[0]["timestamp"]
            == cleanup["processes_observed_at"]
            and cleanup_process_rows[0]["processes"]
            == cleanup["processes_after"]
            and cleanup_process_rows[0]["memory"]
            == memory_by_id.get(cleanup["process_memory_sample_id"])
            and cleanup_process_rows[0]["memory"]["phase"]
            == "process-warmup-cleanup"
        )
        pre_ready_quiescent = False
        refs = value["memory_sample_ids"]
        memory_refs = (
            refs["before"] in memory_by_id and refs["after"] in memory_by_id
            and refs["before"] != refs["after"]
            and memory_by_id[refs["before"]]["phase"] == "warmup-before"
            and memory_by_id[refs["after"]]["phase"] == "warmup-after"
            and memory_by_id[refs["before"]]["generation"] == generation
            and memory_by_id[refs["after"]]["generation"] == generation
            and memory_by_id[refs["before"]]["elapsed_seconds"]
            < memory_by_id[refs["after"]]["elapsed_seconds"]
        )
        if memory_refs:
            before_at = parse_time(
                memory_by_id[refs["before"]]["timestamp"],
                f"release soak warmup {generation} before",
            )
            after_at = parse_time(
                memory_by_id[refs["after"]]["timestamp"],
                f"release soak warmup {generation} after",
            )
            compiler_at = parse_time(
                value["compiler_processes"]["observed_at"],
                f"release soak warmup {generation} compiler inventory",
            )
            state_at = parse_time(
                value["state_volume_usage"]["observed_at"],
                f"release soak warmup {generation} state usage",
            )
            finished_at = parse_time(
                value["finished_at"],
                f"release soak warmup {generation} finished_at",
            )
            cleanup_started = parse_time(
                value["cleanup"]["started_at"],
                f"release soak warmup {generation} cleanup started_at",
            )
            cleanup_processes = parse_time(
                value["cleanup"]["processes_observed_at"],
                f"release soak warmup {generation} cleanup processes",
            )
            cleanup_finished = parse_time(
                value["cleanup"]["finished_at"],
                f"release soak warmup {generation} cleanup finished_at",
            )
            memory_refs = (
                parse_time(
                    container["started_at"],
                    f"release soak container {generation} started_at",
                )
                <= before_at <= cleanup_started <= cleanup_processes
                <= cleanup_finished <= compiler_at <= state_at <= finished_at
                <= after_at
                <= parse_time(
                    container["ready_at"],
                    f"release soak container {generation} ready_at",
                )
                and (after_at - before_at).total_seconds()
                <= SOAK_WARMUP_MAX_SECONDS
            )
            if cleanup_process_bound:
                process = cleanup_process_rows[0]
                process_started = parse_time(
                    process["observation_started_at"],
                    f"release soak warmup {generation} process started",
                )
                process_finished = parse_time(
                    process["observation_finished_at"],
                    f"release soak warmup {generation} process finished",
                )
                cleanup_process_bound = (
                    cleanup_started <= process_started
                    <= process_finished == cleanup_processes <= cleanup_finished
                    and process["timestamp"] == process["observation_finished_at"]
                    and process["observation_started_elapsed_seconds"]
                    <= process["observation_finished_elapsed_seconds"]
                    == process["elapsed_seconds"]
                    and
                    memory_by_id[refs["before"]]["elapsed_seconds"]
                    <= cleanup["started_elapsed_seconds"]
                    <= process["observation_started_elapsed_seconds"]
                    <= process["observation_finished_elapsed_seconds"]
                    == process["elapsed_seconds"]
                    <= cleanup["finished_elapsed_seconds"]
                    <= memory_by_id[refs["after"]]["elapsed_seconds"]
                    and abs(
                        (process_started - observation_origin).total_seconds()
                        - process["observation_started_elapsed_seconds"]
                    ) <= 2
                    and abs(
                        (process_finished - observation_origin).total_seconds()
                        - process["observation_finished_elapsed_seconds"]
                    ) <= 2
                    and abs(
                        (cleanup_started - observation_origin).total_seconds()
                        - cleanup["started_elapsed_seconds"]
                    ) <= 2
                    and abs(
                        (cleanup_finished - observation_origin).total_seconds()
                        - cleanup["finished_elapsed_seconds"]
                    ) <= 2
                )
                ready_at = parse_time(
                    container["ready_at"],
                    f"release soak container {generation} ready_at",
                )
                quiescence_rows = [
                    row for row in report["process_samples"]
                    if row["generation"] == generation
                    and process_started <= parse_time(
                        row["observation_started_at"],
                        f"release soak warmup {generation} quiescence start",
                    ) < ready_at
                ]
                pre_ready_quiescent = (
                    cleanup_process_bound
                    and cleanup_process_rows[0] in quiescence_rows
                    and all(
                        parse_time(
                            row["observation_finished_at"],
                            f"release soak warmup {generation} quiescence finish",
                        ) <= ready_at
                        and row["processes"]["worker_uid_65532"] == 0
                        and row["processes"]["zombies"] == 0
                        and row["processes"]["zombie_processes"] == []
                        and row["processes"]["reaped_during_sample_pids"] == []
                        for row in quiescence_rows
                    )
                )
        checks = {
            **raw_checks,
            "memory_samples_bound": memory_refs,
            "cleanup_process_sample_bound": cleanup_process_bound,
            "cleanup_pre_ready_quiescent": pre_ready_quiescent,
            "stored_contract_consistent": (
                value["status"] == "passed"
                and value["pass"] is True
                and exact_json_equal(value["checks"], raw_checks)
            ),
        }
        results.append({
            "generation": generation, "checks": checks,
            "pass": all(checks.values()),
        })
    return results


def _validate_soak(
    report, candidate_id, expected_s3, current_sources, after, root=ROOT,
    support_inspector=docker_support_container,
    residual_inspector=docker_release_soak_inventory,
    residual_volume_inspector=docker_release_soak_volume_inventory,
):
    require_mapping(report, "release soak report")
    require_json_tree(report, "release soak report")
    ensure_no_forbidden_status(report, "release soak")
    require(type(report.get("schema_version")) is int and report["schema_version"] == 5 and report.get("status") == "passed", "24-hour release soak did not pass with schema-v5 evidence")
    validate_soak_archive_fields(report)
    started = parse_time(report.get("started_at"), "soak.started_at")
    finished = parse_time(report.get("finished_at"), "soak.finished_at")
    require(started >= after and finished >= started, "release soak is stale or has inconsistent timestamps")
    finalization = require_mapping(report.get("finalization"), "release soak finalization")
    require(
        set(finalization) == {
            "state", "attempts", "started_at", "finished_at", "result",
        }
        and finalization.get("state") == "completed"
        and type(finalization.get("attempts")) is int
        and finalization.get("attempts") == 1
        and finalization.get("result") is True,
        "release soak finalization did not complete exactly once",
    )
    finalization_started = parse_time(
        finalization.get("started_at"), "soak.finalization.started_at",
    )
    finalization_finished = parse_time(
        finalization.get("finished_at"), "soak.finalization.finished_at",
    )
    require(
        started <= finalization_started <= finished <= finalization_finished
        <= parse_time(report.get("updated_at"), "soak.updated_at"),
        "release soak finalization timeline is inconsistent",
    )
    require(report.get("production_qualification") is True, "release soak is diagnostic rather than production qualification")
    duration_seconds = report.get("duration_seconds")
    elapsed_seconds = report.get("elapsed_seconds")
    require(nonnegative_number(duration_seconds) and duration_seconds >= MIN_SOAK_SECONDS, "release soak requested less than 24 hours")
    require(nonnegative_number(elapsed_seconds) and elapsed_seconds >= MIN_SOAK_SECONDS, "release soak ran for less than 24 hours")
    require(type(report.get("qualification_requires_seconds")) is int and report["qualification_requires_seconds"] == MIN_SOAK_SECONDS, "release soak qualification threshold is invalid")
    image = require_mapping(report.get("image"), "release soak image")
    require(image.get("id") == candidate_id, "release soak used a different image")
    require(
        report.get("source_sha256") == source_content_hashes(current_sources)
        and report.get("source_unchanged") is True,
        "release soak source snapshot drifted",
    )
    require(report.get("errors") == [], "release soak recorded errors")
    environment = validate_soak_environment(
        report.get("environment"), expected_s3, support_inspector,
    )
    require(
        parse_time(
            environment["support_container"]["container"]["started_at"],
            "release soak support container.started_at",
        ) <= started,
        "release soak support container started after the soak",
    )
    config = validate_soak_production_config(report, candidate_id, environment, root)
    process_interval = config.get("process_sample_interval_seconds")
    roll_interval = config.get("roll_interval_seconds")
    sample_interval = config.get("sample_interval_seconds")
    websocket_idle = config.get("websocket_idle_seconds")
    drain_timeout = config.get("drain_timeout_seconds")
    require(
        finite_number(process_interval) and 0 < process_interval <= 5
        and finite_number(sample_interval) and 0 < sample_interval <= 30
        and finite_number(websocket_idle) and websocket_idle >= 65
        and finite_number(drain_timeout) and drain_timeout > 0,
        "release soak sampling or long-idle WebSocket configuration is too weak",
    )
    require(finite_number(roll_interval) and 0 < roll_interval <= 6 * 3600, "release soak rollout interval is too large")
    scenarios = require_mapping(report.get("scenarios"), "release soak scenarios")
    require(set(scenarios) == SOAK_SCENARIOS, "release soak scenario set is incomplete")
    for name, row in scenarios.items():
        require_mapping(row, f"release soak scenario {name}")
        attempts, successes, failures = row.get("attempts"), row.get("successes"), row.get("failures")
        require(
            nonnegative_int(attempts) and nonnegative_int(successes) and nonnegative_int(failures)
            and attempts == successes + failures and failures == 0 and successes >= 100,
            "release soak scenario volume or reliability failed",
        )
        latency = require_mapping(row.get("latency_ms"), f"release soak scenario {name} latency")
        buckets = require_mapping(latency.get("buckets"), f"release soak scenario {name} latency buckets")
        latency_count = latency.get("count")
        latency_sum = latency.get("sum")
        latency_min = latency.get("min")
        latency_max = latency.get("max")
        overflow = latency.get("overflow")
        require(
            nonnegative_int(latency_count) and latency_count == attempts
            and nonnegative_number(latency_sum)
            and nonnegative_number(latency_min) and nonnegative_number(latency_max)
            and latency_min <= latency_max
            and nonnegative_int(overflow)
            and set(buckets) == {str(value) for value in SOAK_LATENCY_BUCKETS}
            and all(nonnegative_int(value) for value in buckets.values())
            and sum(buckets.values()) + overflow == latency_count,
            "release soak scenario latency evidence is invalid",
        )
        average = latency_sum / latency_count
        require(
            latency_min <= average <= latency_max,
            "release soak scenario latency summary is inconsistent",
        )
    rollouts = report.get("rollouts")
    require(isinstance(rollouts, list) and all(type(row) is dict for row in rollouts), "release soak rollouts are malformed")
    require(len(rollouts) >= 3 and all(row.get("pass") is True for row in rollouts), "release soak blue/green rollouts are incomplete")
    require(
        all(positive_int(row.get("from_generation")) and positive_int(row.get("to_generation")) for row in rollouts),
        "release soak rollout generation values are invalid",
    )
    containers = report.get("containers")
    require(isinstance(containers, list) and all(type(row) is dict for row in containers), "release soak containers are malformed")
    require(len(containers) >= 4, "release soak has fewer than four completed generations")
    generations = [row.get("generation") for row in containers]
    require(
        all(positive_int(generation) for generation in generations)
        and sorted(generations) == list(range(1, len(containers) + 1))
        and len({row.get("name") for row in containers}) == len(containers),
        "release soak container generations or names are not unique and contiguous",
    )
    require(
        len(rollouts) == len(containers) - 1
        and [
            (row.get("from_generation"), row.get("to_generation")) for row in rollouts
        ] == [(generation, generation + 1) for generation in range(1, len(containers))],
        "release soak rollout generation chain is inconsistent",
    )
    require(all(
        row.get("clean_exit") is True and row.get("unexpected_log_lines") == []
        and nonnegative_int(row.get("background_completed"))
        and nonnegative_int(row.get("background_scheduled"))
        and row["background_completed"] >= row["background_scheduled"]
        and row.get("drained") is True
        and type(row.get("inflight_at_stop")) is int and row["inflight_at_stop"] == 0
        and row.get("zombie_backlog_cleared") is True
        and row.get("post_stop_processes_absent") is True
        for row in containers
    ), "release soak container cleanup, drain or zombie backlog evidence failed")
    for row in containers:
        generation = row["generation"]
        validate_worker_retry_metrics(
            row.get("worker_retries"), f"release soak container {generation} worker retries", final=True,
        )
        validate_request_replay_state(
            row.get("request_replay"), f"release soak container {generation} request replay", final=True,
        )
        final_volume_usage = validate_state_volume_usage(
            row.get("state_volume_usage_final"),
            state_volume_name(report["run_id"], generation),
            generation, row.get("name"),
            f"release soak container {generation} final state volume usage",
        )
        state = require_mapping(row.get("state"), f"release soak container {generation} state")
        container_started = parse_time(row.get("started_at"), f"container {generation} started_at")
        container_ready = parse_time(row.get("ready_at"), f"container {generation} ready_at")
        container_stopped = parse_time(row.get("stopped_at"), f"container {generation} stopped_at")
        shutdown_started = parse_time(row.get("shutdown_started_at"), f"container {generation} shutdown_started_at")
        evidence_collected = parse_time(row.get("evidence_collected_at"), f"container {generation} evidence_collected_at")
        shutdown_samples = row.get("shutdown_process_samples")
        stop_ms = row.get("stop_ms")
        drain_ms = row.get("drain_ms")
        require(
            state.get("Running") is False
            and type(state.get("Pid")) is int and state["Pid"] == 0
            and state.get("StartedAt") == row.get("started_at")
            and state.get("FinishedAt") == row.get("stopped_at")
            and state.get("OOMKilled") is False
            and type(state.get("ExitCode")) is int and state["ExitCode"] in (0, 15)
            and type(row.get("stop_returncode")) is int and row["stop_returncode"] == 0
            and nonnegative_int(shutdown_samples)
            and container_started <= container_ready <= shutdown_started
            <= container_stopped <= evidence_collected <= finished,
            f"release soak container {generation} lifecycle evidence is invalid",
        )
        require(
            nonnegative_number(stop_ms)
            and stop_ms <= ROLLOUT_STOP_LIMIT_SECONDS * 1000
            and nonnegative_number(drain_ms)
            and drain_ms <= ROLLOUT_DRAIN_LIMIT_SECONDS * 1000,
            f"release soak container {generation} drain or stop duration is invalid",
        )
        final_usage_at = parse_time(
            final_volume_usage["observed_at"],
            f"release soak container {generation} final state volume usage observed_at",
        )
        require(
            container_ready <= final_usage_at <= shutdown_started,
            f"release soak container {generation} final state volume usage timing is invalid",
        )
        shutdown_seconds = (container_stopped - shutdown_started).total_seconds()
        require(
            shutdown_seconds < process_interval or shutdown_samples >= 1,
            f"release soak container {generation} shutdown was not process-sampled",
        )
    observation_started = parse_time(report.get("observation_started_at"), "soak.observation_started_at")
    workload_started = parse_time(report.get("workload_started_at"), "soak.workload_started_at")
    require(
        started <= observation_started <= workload_started <= finished
        and finished >= workload_started + dt.timedelta(seconds=duration_seconds),
        "release soak observation and workload timeline is inconsistent",
    )
    timeline = sorted(
        (parse_time(row.get("started_at"), "container.started_at"),
         parse_time(row.get("stopped_at"), "container.stopped_at"), row.get("generation"))
        for row in containers
    )
    require(
        timeline[0][0] <= workload_started + dt.timedelta(seconds=15)
        and timeline[-1][1] >= workload_started + dt.timedelta(seconds=duration_seconds),
        "release soak container timeline does not cover the requested workload duration",
    )
    covered_until = timeline[0][1]
    for container_started, container_stopped, generation in timeline:
        require(container_stopped >= container_started, f"release soak container {generation} has an invalid lifetime")
        require(container_started <= covered_until + dt.timedelta(seconds=5), "release soak container timeline contains a traffic gap")
        covered_until = max(covered_until, container_stopped)
    containers_by_generation = {row["generation"]: row for row in containers}
    container_times = {
        generation: (
            parse_time(row.get("started_at"), f"container {generation} started_at"),
            parse_time(row.get("stopped_at"), f"container {generation} stopped_at"),
        )
        for generation, row in containers_by_generation.items()
    }
    require(
        parse_time(containers_by_generation[1].get("ready_at"), "container 1 ready_at")
        <= workload_started + dt.timedelta(seconds=.01),
        "release soak initial generation was not ready before workload start",
    )
    _, _, final_contract_artifacts = validate_soak_launch_cleanup(
        report, containers, candidate_id, environment, started, finished,
        observation_started, root, residual_inspector,
        residual_volume_inspector,
    )
    recompute_soak_scenario_continuity(report, containers, observation_started)
    recompute_soak_rollout_boundaries(report)
    previous_rollout_finished = None
    for index, rollout in enumerate(rollouts, 1):
        old = containers_by_generation[rollout["from_generation"]]
        new = containers_by_generation[rollout["to_generation"]]
        rollout_started = parse_time(rollout.get("started_at"), "rollout.started_at")
        rollout_finished = parse_time(rollout.get("finished_at"), "rollout.finished_at")
        new_ready = parse_time(new.get("ready_at"), "new container.ready_at")
        traffic_switch = parse_time(
            rollout.get("traffic_switch_at"), "rollout.traffic_switch_at",
        )
        traffic_switch_elapsed = rollout.get("traffic_switch_elapsed_seconds")
        ready_ms = rollout.get("ready_ms")
        old_stop_ms = rollout.get("old_stop_ms")
        require(
            rollout_started <= parse_time(new.get("started_at"), "new container.started_at")
            <= new_ready <= traffic_switch
            <= parse_time(old.get("shutdown_started_at"), "old container.shutdown_started_at")
            <= parse_time(old.get("stopped_at"), "old container.stopped_at")
            <= rollout_finished <= finished
            and (previous_rollout_finished is None or previous_rollout_finished <= rollout_started),
            "release soak rollout timestamps do not prove overlap and completion",
        )
        previous_rollout_finished = rollout_finished
        expected_roll = workload_started + dt.timedelta(seconds=index * roll_interval)
        expected_elapsed = (expected_roll - observation_started).total_seconds()
        require(
            abs((rollout_started - expected_roll).total_seconds())
            <= ROLLOUT_NODE_TOLERANCE_SECONDS
            and expected_roll - dt.timedelta(seconds=2) <= traffic_switch
            <= expected_roll + dt.timedelta(
                seconds=ROLLOUT_READY_LIMIT_SECONDS
                + ROLLOUT_NODE_TOLERANCE_SECONDS,
            )
            and nonnegative_number(traffic_switch_elapsed)
            and expected_elapsed - 2 <= traffic_switch_elapsed
            <= expected_elapsed + ROLLOUT_READY_LIMIT_SECONDS
            + ROLLOUT_NODE_TOLERANCE_SECONDS
            and abs(
                (traffic_switch - observation_started).total_seconds()
                - traffic_switch_elapsed
            ) <= 2,
            "release soak rollout did not occur at the configured interval",
        )
        require(
            nonnegative_number(ready_ms)
            and ready_ms <= ROLLOUT_READY_LIMIT_SECONDS * 1000
            and abs((new_ready - rollout_started).total_seconds() * 1000 - ready_ms)
            <= 2000
            and nonnegative_number(old_stop_ms)
            and old_stop_ms <= ROLLOUT_STOP_LIMIT_SECONDS * 1000
            and old_stop_ms == old.get("stop_ms"),
            "release soak rollout readiness or stop metrics are invalid",
        )
    require(
        (workload_started + dt.timedelta(seconds=duration_seconds) - parse_time(rollouts[-1]["started_at"], "last rollout.started_at")).total_seconds()
        <= roll_interval + 120,
        "release soak final generation ran beyond the configured rollout interval",
    )
    require(
        parse_time(rollouts[-1]["started_at"], "last rollout.started_at")
        <= workload_started + dt.timedelta(seconds=duration_seconds),
        "release soak last rollout began after workload completion",
    )
    samples = report.get("resource_samples")
    require(
        isinstance(samples, list) and samples and all(type(row) is dict and "error" not in row for row in samples),
        "release soak resource samples are missing, malformed or contain errors",
    )
    resource_groups = {}
    resource_by_id = {}
    for sample_index, sample in enumerate(samples):
        validate_soak_resource_sample_fields(
            sample, f"release soak resource sample {sample_index}",
        )
        host = require_mapping(sample.get("host"), "release soak resource host sample")
        docker_stats = require_mapping(
            sample.get("docker"), "release soak resource Docker sample",
        )
        processes = require_mapping(sample.get("processes"), "release soak resource process sample")
        runtime = require_mapping(
            sample.get("runtime"), "release soak resource runtime sample",
        )
        state = require_mapping(sample.get("state"), "release soak resource state sample")
        generation = sample.get("generation")
        elapsed = sample.get("elapsed_seconds")
        resource_sample_id = sample.get("resource_sample_id")
        validate_worker_retry_metrics(
            sample.get("worker_retries"), f"release soak resource sample {generation} worker retries",
        )
        validate_request_replay_state(
            sample.get("request_replay"), f"release soak resource sample {generation} request replay",
        )
        require(positive_int(generation) and generation in containers_by_generation, "release soak resource sample has an unknown generation")
        require(sample.get("container") == containers_by_generation[generation].get("name"), "release soak resource sample container does not match its generation")
        wall = parse_time(sample.get("timestamp"), f"resource sample {generation}")
        host_wall = parse_time(
            host.get("timestamp"), f"resource sample {generation} host timestamp",
        )
        host_age = sample.get("host_diagnostics_age_seconds")
        container = containers_by_generation[generation]
        launch_id = (container.get("launch_evidence") or {}).get("id")
        container_started, container_stopped = container_times[generation]
        container_ready = parse_time(
            containers_by_generation[generation].get("ready_at"),
            f"container {generation} ready_at",
        )
        volume_usage = validate_state_volume_usage(
            sample.get("state_volume_usage"),
            state_volume_name(report["run_id"], generation),
            generation, containers_by_generation[generation].get("name"),
            f"release soak resource sample {generation} state volume usage",
        )
        volume_usage_at = parse_time(
            volume_usage["observed_at"],
            f"release soak resource sample {generation} state volume usage observed_at",
        )
        require(
            nonnegative_number(elapsed)
            and isinstance(resource_sample_id, str) and resource_sample_id
            and abs((wall - observation_started).total_seconds() - elapsed) <= 2
            and host.get("generation") == generation
            and nonnegative_number(host_age)
            and host_age <= SOAK_HOST_DIAGNOSTICS_FRESHNESS_LIMIT_SECONDS
            and 0 <= (wall - host_wall).total_seconds() <= (
                SOAK_HOST_DIAGNOSTICS_FRESHNESS_LIMIT_SECONDS + 2
            )
            and abs((wall - host_wall).total_seconds() - host_age) <= 2
            and docker_stats.get("Name") == sample.get("container")
            and docker_stats.get("Container") == sample.get("container")
            and isinstance(launch_id, str)
            and launch_id.startswith(docker_stats.get("ID", ""))
            and all(nonnegative_int(host.get(field)) for field in SOAK_HOST_LIMITS)
            and all(nonnegative_int(processes.get(field)) for field in SOAK_PROCESS_LIMITS)
            and runtime["activeUserWorkersCount"] <= SOAK_ACTIVE_USER_WORKER_HIGH_WATER_LIMIT
            and state.get("running") is True and state.get("oom_killed") is False
            and positive_int(state.get("pid"))
            and type(state.get("restart_count")) is int and state["restart_count"] == 0
            and container_ready - dt.timedelta(seconds=.01) <= wall
            <= container_stopped + dt.timedelta(seconds=2),
            "release soak resource sample is incomplete or unhealthy",
        )
        require(
            abs((volume_usage_at - wall).total_seconds()) <= 30,
            f"release soak resource sample {generation} state volume timing differs",
        )
        require(resource_sample_id not in resource_by_id, "release soak resource sample ID is duplicated")
        resource_by_id[resource_sample_id] = sample
        resource_groups.setdefault(generation, []).append(sample)
    require(set(resource_groups) == set(generations), "release soak resource sampling does not cover every generation")
    for generation, rows in resource_groups.items():
        rows.sort(key=lambda row: row["elapsed_seconds"])
        elapsed_values = [row["elapsed_seconds"] for row in rows]
        require(all(after_value > before for before, after_value in zip(elapsed_values, elapsed_values[1:])), f"release soak resource sample time is not strictly increasing for generation {generation}")
        max_gap = max((after_value - before for before, after_value in zip(elapsed_values, elapsed_values[1:])), default=0)
        min_gap = min((after_value - before for before, after_value in zip(elapsed_values, elapsed_values[1:])), default=sample_interval)
        container = containers_by_generation[generation]
        container_started = parse_time(container.get("started_at"), f"container {generation} started_at")
        container_stopped = parse_time(container.get("stopped_at"), f"container {generation} stopped_at")
        container_seconds = (container_stopped - container_started).total_seconds()
        allowed_tail = drain_timeout + sample_interval + 30
        expected = max(100, int(max(0, container_seconds - allowed_tail) / sample_interval * .80))
        require(len(rows) >= expected, f"release soak resource sampling is too sparse for generation {generation}")
        require(max_gap <= max(15, sample_interval * 1.75), f"release soak resource sampling gap is too large for generation {generation}")
        require(
            min_gap >= sample_interval * .5,
            f"release soak resource sampling cadence is too dense for generation {generation}",
        )
        require(
            parse_time(rows[0]["timestamp"], f"resource sample {generation} first")
            <= parse_time(container.get("ready_at"), f"container {generation} ready_at")
            + dt.timedelta(seconds=sample_interval * 2.5 + 5)
            and parse_time(rows[-1]["timestamp"], f"resource sample {generation} last") >= container_stopped - dt.timedelta(seconds=allowed_tail),
            f"release soak resource sampling endpoints do not cover generation {generation}",
        )
    retry_analysis = []
    for generation in sorted(resource_groups):
        metrics = [row["worker_retries"] for row in resource_groups[generation]]
        final = containers_by_generation[generation]["worker_retries"]
        monotonic = bool(metrics) and all(
            all(after_value[key] >= before[key] for key in ("attempted", "recovered", "failed"))
            for before, after_value in zip(metrics, metrics[1:])
        )
        final_covers_samples = bool(metrics) and all(
            final[key] >= metrics[-1][key] for key in ("attempted", "recovered", "failed")
        )
        recovered = final["failed"] == 0 and final["attempted"] == final["recovered"]
        observed = final["attempted"] > 0
        retry_analysis.append({
            "generation": generation, "samples": len(metrics), "final": final,
            "monotonic": monotonic, "final_covers_samples": final_covers_samples,
            "all_recovered": recovered, "observed": observed,
            "pass": monotonic and final_covers_samples and recovered and observed,
        })
    require(
        report.get("worker_retry_analysis") == retry_analysis
        and {row["generation"] for row in retry_analysis} == set(generations)
        and all(row["pass"] for row in retry_analysis),
        "release soak worker-retired retry evidence is incomplete or inconsistent",
    )
    replay_analysis = []
    for generation in sorted(resource_groups):
        states = [row["request_replay"] for row in resource_groups[generation]]
        final = containers_by_generation[generation]["request_replay"]
        monotonic = bool(states) and all(
            all(after_value[key] >= before[key] for key in REPLAY_MONOTONIC_KEYS)
            for before, after_value in zip(states, states[1:])
        )
        final_covers_samples = bool(states) and all(
            final[key] >= states[-1][key] for key in REPLAY_MONOTONIC_KEYS
        )
        clean = final["reservedBytes"] == 0 and final["activeReplayBodies"] == 0
        bounded = all(
            row["reservedBytes"] <= row["aggregateLimitBytes"]
            and row["peakReservedBytes"] <= row["aggregateLimitBytes"]
            and row["activeReplayBodies"] <= 8
            for row in states + [final]
        )
        no_rejections = final["prefixLimitRejects"] == 0 and final["aggregateLimitRejects"] == 0
        observed = final["recordedBytesTotal"] > 0 and final["peakReservedBytes"] > 0
        replay_analysis.append({
            "generation": generation, "samples": len(states), "final": final,
            "monotonic": monotonic, "final_covers_samples": final_covers_samples,
            "clean": clean, "bounded": bounded, "no_rejections": no_rejections,
            "observed": observed,
            "pass": monotonic and final_covers_samples and clean and bounded
            and no_rejections and observed,
        })
    require(
        report.get("request_replay_analysis") == replay_analysis
        and {row["generation"] for row in replay_analysis} == set(generations)
        and all(row["pass"] for row in replay_analysis),
        "release soak request replay evidence is incomplete or inconsistent",
    )
    analysis = report.get("resource_analysis") or []
    require(analysis == recompute_soak_resources(samples), "release soak resource analysis does not match raw samples")
    require(analysis and all(row.get("pass") is True for row in analysis), "release soak resource growth is unbounded")
    require(
        {row.get("generation") for row in analysis}
        == {row.get("generation") for row in containers},
        "release soak resource analysis does not cover every generation",
    )
    state_volume_analysis = recompute_state_volume_analysis(samples, containers)
    require(
        exact_json_equal(
            report.get("state_volume_analysis"), state_volume_analysis,
        )
        and state_volume_analysis
        and {row.get("generation") for row in state_volume_analysis}
        == {row.get("generation") for row in containers}
        and all(row.get("pass") is True for row in state_volume_analysis),
        "release soak state volume usage is unbounded or inconsistent",
    )
    process_samples = report.get("process_samples")
    require(
        isinstance(process_samples, list) and process_samples
        and all(type(row) is dict and "error" not in row for row in process_samples),
        "release soak process watcher samples are missing, malformed or contain errors",
    )
    process_groups = {}
    process_resource_by_id = {}
    for sample_index, sample in enumerate(process_samples):
        validate_soak_process_sample_fields(
            sample, f"release soak process sample {sample_index}",
        )
        elapsed = sample.get("elapsed_seconds")
        generation = sample.get("generation")
        require(positive_int(generation) and generation in containers_by_generation, "release soak process sample has an unknown generation")
        require(
            sample.get("container") == containers_by_generation[generation].get("name")
            and sample.get("kind") in {
                "boot", "watch", "resource", "warmup-cleanup",
                "pre-stop", "shutdown", "post-stop",
            },
            "release soak process sample provenance is invalid",
        )
        if sample.get("kind") == "resource":
            resource_sample_id = sample.get("resource_sample_id")
            require(
                isinstance(resource_sample_id, str) and resource_sample_id
                and resource_sample_id not in process_resource_by_id,
                "release soak resource/process link is invalid",
            )
            process_resource_by_id[resource_sample_id] = sample
        wall = parse_time(sample.get("timestamp"), f"process sample {generation}")
        observation_wall_started = parse_time(
            sample.get("observation_started_at"), f"process sample {generation} observation_started_at"
        )
        observation_wall_finished = parse_time(
            sample.get("observation_finished_at"), f"process sample {generation} observation_finished_at"
        )
        observation_elapsed_started = sample.get("observation_started_elapsed_seconds")
        observation_elapsed_finished = sample.get("observation_finished_elapsed_seconds")
        container_started, container_stopped = container_times[generation]
        evidence_collected = parse_time(
            containers_by_generation[generation].get("evidence_collected_at"),
            f"container {generation} evidence_collected_at",
        )
        lifecycle_tail = process_interval + 2 if sample.get("kind") == "post-stop" else 2
        processes = require_mapping(sample.get("processes"), "release soak process snapshot")
        zombies = processes.get("zombie_processes")
        reaped = processes.get("reaped_during_sample_pids")
        require(
            nonnegative_number(elapsed)
            and nonnegative_number(observation_elapsed_started)
            and nonnegative_number(observation_elapsed_finished)
            and observation_elapsed_started <= observation_elapsed_finished == elapsed
            and observation_wall_started <= observation_wall_finished == wall
            and abs((observation_wall_started - observation_started).total_seconds() - observation_elapsed_started) <= 2
            and abs((observation_wall_finished - observation_started).total_seconds() - observation_elapsed_finished) <= 2
            and abs((wall - observation_started).total_seconds() - elapsed) <= 2
            and isinstance(zombies, list) and processes.get("zombies") == len(zombies)
            and type(processes.get("zombies")) is int
            and all(nonnegative_int(processes.get(field)) for field in SOAK_PROCESS_LIMITS)
            and isinstance(reaped, list) and len(reaped) == len(set(reaped))
            and all(positive_int(pid) for pid in reaped)
            and container_started - dt.timedelta(seconds=2) <= wall <= container_stopped + dt.timedelta(seconds=lifecycle_tail)
            and observation_wall_finished <= evidence_collected,
            "release soak process watcher sample is invalid",
        )
        if sample.get("kind") == "boot":
            require(
                observation_wall_started >= container_started - dt.timedelta(seconds=.01),
                "release soak boot process proof predates Docker start",
            )
        identities = set()
        for process in zombies:
            pid, start = process.get("host_pid"), process.get("start_time_ticks")
            require(
                positive_int(pid) and nonnegative_int(start)
                and process.get("identity") == f"{pid}:{start}"
                and nonnegative_int(process.get("ppid"))
                and nonnegative_int(process.get("uid"))
                and isinstance(process.get("stat"), str) and "Z" in process["stat"],
                "release soak zombie identity evidence is invalid",
            )
            require(process["identity"] not in identities, "release soak zombie identity is duplicated")
            identities.add(process["identity"])
        require(
            not ({process["host_pid"] for process in zombies} & set(reaped)),
            "release soak process is both observed zombie and already reaped",
        )
        if sample.get("kind") == "post-stop":
            docker_state = require_mapping(sample.get("docker_state"), "release soak post-stop Docker state")
            container_state = require_mapping(
                containers_by_generation[generation].get("state"),
                f"release soak container {generation} state",
            )
            require(
                sample.get("container_exited") is True
                and observation_wall_started >= container_stopped - dt.timedelta(seconds=.01)
                and observation_wall_finished <= evidence_collected
                and docker_state.get("running") is False
                and type(docker_state.get("pid")) is int and docker_state["pid"] == 0
                and docker_state.get("finished_at") == containers_by_generation[generation].get("stopped_at")
                and set(docker_state) == {"running", "pid", "finished_at"}
                and container_state.get("Running") is False
                and type(container_state.get("Pid")) is int and container_state["Pid"] == 0,
                "release soak post-stop Docker state proof is invalid",
            )
            require(
                all(processes[field] == 0 for field in SOAK_PROCESS_LIMITS)
                and processes["zombies"] == 0
                and zombies == [] and reaped == [],
                "release soak post-stop process namespace is not empty",
            )
        process_groups.setdefault(generation, []).append(sample)
    require(
        set(process_resource_by_id) == set(resource_by_id)
        and all(
            process_resource_by_id[sample_id]["generation"] == resource_by_id[sample_id]["generation"]
            and process_resource_by_id[sample_id]["container"] == resource_by_id[sample_id]["container"]
            and process_resource_by_id[sample_id]["processes"] == resource_by_id[sample_id]["processes"]
            and 0 <= (
                process_resource_by_id[sample_id]["observation_started_elapsed_seconds"]
                - resource_by_id[sample_id]["elapsed_seconds"]
            ) <= max(5, process_interval * 2)
            for sample_id in resource_by_id
        ),
        "release soak resource/process snapshots are not cross-bound",
    )
    require(set(process_groups) == set(generations), "release soak process watcher does not cover every generation")
    for generation, rows in process_groups.items():
        rows.sort(key=lambda row: row["elapsed_seconds"])
        elapsed_values = [row["elapsed_seconds"] for row in rows]
        require(all(after_value > before for before, after_value in zip(elapsed_values, elapsed_values[1:])), f"release soak process sample time is not strictly increasing for generation {generation}")
        container = containers_by_generation[generation]
        kinds = [row["kind"] for row in rows]
        require(
            kinds[0] == "boot" and kinds.count("boot") == 1
            and kinds.count("warmup-cleanup") == 1
            and kinds[-1] == "post-stop" and kinds.count("post-stop") == 1,
            f"release soak generation {generation} boot/post-stop process proof is invalid",
        )
        pre_stop_indexes = [index for index, row in enumerate(rows) if row["kind"] == "pre-stop"]
        require(pre_stop_indexes, f"release soak generation {generation} has no pre-stop process proof")
        shutdown_indexes = [index for index, row in enumerate(rows) if row["kind"] == "shutdown"]
        shutdown_start_index = shutdown_indexes[0] if shutdown_indexes else len(rows) - 1
        require(
            all(
                kind in {"boot", "watch", "resource", "warmup-cleanup"}
                for kind in kinds[:pre_stop_indexes[0]]
            )
            and all(kind == "pre-stop" for kind in kinds[pre_stop_indexes[0]:shutdown_start_index])
            and all(kind == "shutdown" for kind in kinds[shutdown_start_index:-1])
            and (not shutdown_indexes or pre_stop_indexes[-1] < shutdown_indexes[0]),
            f"release soak generation {generation} process lifecycle phases are out of order",
        )
        warmup_cleanup = next(
            row for row in rows if row["kind"] == "warmup-cleanup"
        )
        require(
            parse_time(
                warmup_cleanup["observation_finished_at"],
                f"process sample {generation} warmup cleanup",
            )
            <= parse_time(
                container["ready_at"], f"container {generation} ready_at",
            ),
            f"release soak generation {generation} warmup cleanup was not pre-ready",
        )
        ready_at = parse_time(
            container["ready_at"], f"container {generation} ready_at",
        )
        shutdown_started = parse_time(
            container["shutdown_started_at"],
            f"container {generation} shutdown_started_at",
        )
        ready_process_rows = [
            row for row in rows
            if ready_at <= parse_time(
                row["observation_finished_at"],
                f"process sample {generation} ready high-water",
            ) <= shutdown_started
        ]
        require(
            ready_process_rows
            and all(
                all(
                    row["processes"][field] <= limit
                    for field, limit in SOAK_PROCESS_HIGH_WATER_LIMITS.items()
                )
                for row in ready_process_rows
            ),
            f"release soak generation {generation} process high-water exceeded",
        )
        require(
            rows[-1].get("container_exited") is True
            and rows[-1]["processes"]["zombies"] == 0
            and rows[pre_stop_indexes[-1]]["processes"]["zombies"] == 0,
            f"release soak generation {generation} pre/post-stop process proof is invalid",
        )
        shutdown_rows = [row for row in rows if row["kind"] == "shutdown"]
        require(
            len(shutdown_rows) == container["shutdown_process_samples"],
            f"release soak generation {generation} shutdown process sample count is inconsistent",
        )
        shutdown_started = parse_time(container["shutdown_started_at"], f"container {generation} shutdown_started_at")
        require(
            parse_time(rows[pre_stop_indexes[-1]]["timestamp"], f"process sample {generation} pre-stop")
            <= shutdown_started + dt.timedelta(seconds=.01)
            and
            all(
                shutdown_started - dt.timedelta(seconds=.01)
                <= parse_time(row["observation_started_at"], f"process sample {generation} shutdown start")
                <= parse_time(container["stopped_at"], f"container {generation} stopped_at") + dt.timedelta(seconds=.01)
                and parse_time(row["observation_started_at"], f"process sample {generation} shutdown start")
                <= parse_time(row["observation_finished_at"], f"process sample {generation} shutdown finish")
                <= parse_time(container["stopped_at"], f"container {generation} stopped_at") + dt.timedelta(seconds=2)
                for row in shutdown_rows
            ),
            f"release soak generation {generation} shutdown samples are outside the shutdown interval",
        )
        container_seconds = (
            parse_time(container.get("stopped_at"), f"container {generation} stopped_at")
            - parse_time(container.get("started_at"), f"container {generation} started_at")
        ).total_seconds()
        expected = max(2, int(container_seconds / process_interval * .80))
        require(len(rows) >= expected, f"release soak process watcher coverage is too sparse for generation {generation}")
        first_time = parse_time(rows[0].get("timestamp"), f"process sample {generation} first")
        last_time = parse_time(rows[-1].get("timestamp"), f"process sample {generation} last")
        require(
            first_time <= parse_time(container.get("started_at"), f"container {generation} started_at") + dt.timedelta(seconds=process_interval + 2)
            and parse_time(container.get("stopped_at"), f"container {generation} stopped_at") - dt.timedelta(seconds=.01)
            <= last_time
            <= parse_time(container.get("stopped_at"), f"container {generation} stopped_at") + dt.timedelta(seconds=process_interval + 2),
            f"release soak process watcher endpoints do not cover generation {generation}",
        )
    zombies = recompute_zombies(process_samples, process_interval)
    require(report.get("zombie_analysis") == zombies, "release soak zombie analysis does not match raw samples")
    require(
        all(
            row["pass"] and row["identity_continuity_pass"]
            and row["persistent_count"] == 0 and row["unresolved_count"] == 0
            for row in zombies
        ),
        "release soak found persistent or unresolved zombies",
    )
    launches = report.get("launches")
    host_admission = recompute_soak_host_admission(report, launches)
    require(
        exact_json_equal(report.get("host_admission_analysis"), host_admission),
        "release soak host admission analysis does not match raw samples",
    )
    require(
        host_admission and all(row["pass"] for row in host_admission),
        "release soak host launch admission failed",
    )
    memory_analysis = recompute_soak_memory(
        report, containers, launches, process_samples,
    )
    require(
        exact_json_equal(report.get("memory_analysis"), memory_analysis),
        "release soak memory analysis does not match raw samples",
    )
    require(
        memory_analysis and all(row["pass"] for row in memory_analysis),
        "release soak cgroup or host memory contract failed: "
        + repr({
            row["generation"]: [
                name for name, passed in row["checks"].items() if not passed
            ]
            for row in memory_analysis if not row["pass"]
        }),
    )
    warmup_analysis = recompute_soak_warmups(report, containers)
    require(
        exact_json_equal(report.get("warmup_analysis"), warmup_analysis),
        "release soak warmup analysis does not match raw evidence",
    )
    require(
        warmup_analysis and all(row["pass"] for row in warmup_analysis),
        "release soak warmup memory/cache contract failed: "
        + repr({
            row["generation"]: [
                name for name, passed in row["checks"].items() if not passed
            ]
            for row in warmup_analysis if not row["pass"]
        }),
    )
    throughput = require_mapping(report.get("throughput"), "release soak throughput")
    require(
        set(throughput) == SOAK_SCENARIOS
        and all(
            type(row) is dict
            and finite_number(row.get("attempts_per_second")) and row["attempts_per_second"] > 0
            and finite_number(row.get("successes_per_second")) and row["successes_per_second"] > 0
            and nonnegative_number(row.get("average_latency_ms"))
            for row in throughput.values()
        ),
        "release soak throughput evidence is incomplete",
    )
    for name, row in throughput.items():
        scenario = scenarios[name]
        expected = {
            "attempts_per_second": scenario["attempts"] / elapsed_seconds,
            "successes_per_second": scenario["successes"] / elapsed_seconds,
            "average_latency_ms": scenario["latency_ms"]["sum"] / scenario["latency_ms"]["count"],
        }
        require(
            set(row) == set(expected)
            and all(
                math.isclose(row[field], value, rel_tol=1e-12, abs_tol=1e-12)
                for field, value in expected.items()
            ),
            f"release soak throughput for {name} does not match raw counters",
        )
    acceptance = require_mapping(report.get("acceptance"), "release soak acceptance")
    require(set(acceptance) == SOAK_ACCEPTANCE and all(value is True for value in acceptance.values()), "release soak acceptance set is incomplete")
    validate_soak_storage(
        report.get("storage"), environment["s3_bucket"], environment,
        report["run_id"], report["requested_config"]["s3_bucket"],
        report["finished_at"],
    )

    runtime_artifacts = list(final_contract_artifacts)
    seen_paths = set()
    for row in containers:
        log_path = resolve_path(row.get("log_path", ""), root)
        require_within(log_path, root / "reports" / "release-soak-runtime", "soak log")
        expected_directory = (
            root / "reports" / "release-soak-runtime" / report["run_id"]
            / f"generation-{row['generation']}"
        ).resolve()
        require(
            log_path == expected_directory / "container.log",
            f"soak log path is not bound to run and generation {row['generation']}",
        )
        require(log_path not in seen_paths, f"duplicate soak log path: {log_path}")
        seen_paths.add(log_path)
        log_record = artifact_record(log_path, root)
        require(log_record["sha256"] == row.get("log_sha256"), f"soak log hash drifted: {log_path}")
        try:
            log_text = log_path.read_text(errors="replace")
        except OSError as error:
            raise GateFailure(f"soak log could not be read: {log_path}: {error}") from error
        unexpected = [
            line[:2000] for line in log_text.splitlines() if SOAK_UNEXPECTED_LOG.search(line)
        ][:50]
        require(
            unexpected == row.get("unexpected_log_lines") == []
            and log_text.count("BACKGROUND_FINISHED") == row.get("background_completed"),
            f"soak log-derived evidence does not match artifact: {log_path}",
        )
        host_path = log_path.with_name("host.json")
        require(
            host_path == expected_directory / "host.json",
            f"soak host diagnostics path is not bound to generation {row['generation']}",
        )
        host_record = artifact_record(host_path, root)
        try:
            host_value = strict_json_loads(host_path.read_text(), f"soak host diagnostics {host_path}")
        except OSError as error:
            raise GateFailure(f"soak host diagnostics could not be read: {host_path}: {error}") from error
        require(host_value == row.get("host_diagnostics"), f"soak host diagnostics drifted: {host_path}")
        runtime_artifacts.extend((log_record, host_record))
    return {"started": started, "finished": finished, "artifacts": runtime_artifacts}


def validate_soak(
    report, candidate_id, expected_s3, current_sources, after, root=ROOT,
    support_inspector=docker_support_container,
    residual_inspector=docker_release_soak_inventory,
    residual_volume_inspector=docker_release_soak_volume_inventory,
):
    """Validate soak evidence and normalize malformed inputs to GateFailure."""
    try:
        return _validate_soak(
            report, candidate_id, expected_s3, current_sources, after, root,
            support_inspector, residual_inspector, residual_volume_inspector,
        )
    except GateFailure:
        raise
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError) as error:
        raise GateFailure(f"release soak report is malformed: {error}") from error


def command_entry(
    name, argv, started, finished, exit_code, source_before, source_after,
    env_overrides=None, host_runtime=None, environment_record=None,
    buildx_state_record=None,
):
    entry = {
        "name": name,
        "argv": list(argv),
        "cwd": str(ROOT),
        "started_at": started,
        "finished_at": finished,
        "exit_code": exit_code,
        "source_snapshot_before_sha256": snapshot_digest(source_before),
        "source_snapshot_after_sha256": snapshot_digest(source_after),
        "source_unchanged": source_before == source_after,
    }
    if env_overrides:
        entry["environment_overrides"] = env_overrides
    if host_runtime is not None:
        entry["host_runtime_sha256"] = host_runtime["contract_sha256"]
        entry["environment"] = environment_record
    if buildx_state_record is not None:
        entry["buildx_state"] = buildx_state_record
    for value in argv:
        path = resolve_path(value)
        if path.is_file() and path.suffix in (".py", ".sh"):
            entry["entrypoint"] = artifact_record(path)
            break
    return entry


def _step_process_group_exists(process_group_id):
    try:
        os.killpg(process_group_id, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _send_step_process_group_signal(process_group_id, signum):
    try:
        os.killpg(process_group_id, signum)
        return True, None
    except ProcessLookupError:
        return False, None
    except BaseException as error:
        return False, f"{type(error).__name__}: {error}"


def _wait_for_step_process_group(process, timeout_seconds):
    """Wait for both the direct child and every member of its process group."""
    deadline = time.monotonic() + timeout_seconds
    interruptions = []
    child_reaped = process.returncode is not None
    group_absent = False
    while True:
        remaining = deadline - time.monotonic()
        if not child_reaped:
            try:
                process.wait(timeout=max(0.0, min(0.25, remaining)))
                child_reaped = True
            except subprocess.TimeoutExpired:
                pass
            except BaseException as error:
                # A second terminal signal must not abandon the child while the
                # original interruption is being propagated.  Preserve it in
                # the journal and continue the bounded cleanup.
                interruptions.append(type(error).__name__)
                try:
                    child_reaped = process.poll() is not None
                except BaseException as poll_error:
                    interruptions.append(type(poll_error).__name__)
        try:
            group_absent = not _step_process_group_exists(process.pid)
        except BaseException as error:
            interruptions.append(type(error).__name__)
            group_absent = False
        if child_reaped and group_absent:
            return {
                "completed": True,
                "child_reaped": True,
                "process_group_absent": True,
                "exit_code": process.returncode,
                "interruptions": interruptions,
            }
        if remaining <= 0:
            return {
                "completed": False,
                "child_reaped": child_reaped,
                "process_group_absent": group_absent,
                "exit_code": process.returncode,
                "interruptions": interruptions,
            }
        try:
            time.sleep(min(0.05, remaining))
        except BaseException as error:
            interruptions.append(type(error).__name__)


def _terminate_step_process(process, trigger):
    soft_signal = signal.SIGINT if isinstance(trigger, KeyboardInterrupt) else signal.SIGTERM
    evidence = {
        "trigger_exception_type": type(trigger).__name__,
        "process_group_isolated": process is not None,
        "pid": process.pid if process is not None else None,
        "process_group_id": process.pid if process is not None else None,
        "soft_signal": signal.Signals(soft_signal).name,
        "soft_signal_sent": False,
        "soft_signal_error": None,
        "cleanup_timeout_seconds": STEP_CHILD_CLEANUP_TIMEOUT_SECONDS,
        "cleanup_timed_out": False,
        "sigkill_sent": False,
        "sigkill_error": None,
        "kill_wait_timeout_seconds": STEP_CHILD_KILL_WAIT_SECONDS,
        "child_reaped": process is None,
        "process_group_absent": process is None,
        "exit_code": None,
        "wait_interruptions": [],
    }
    if process is None:
        return evidence

    cleanup_started = time.monotonic()
    evidence["cleanup_started_at"] = utc_now()
    sent, send_error = _send_step_process_group_signal(process.pid, soft_signal)
    evidence["soft_signal_sent"] = sent
    evidence["soft_signal_error"] = send_error
    waited = _wait_for_step_process_group(
        process, STEP_CHILD_CLEANUP_TIMEOUT_SECONDS,
    )
    evidence["wait_interruptions"].extend(waited["interruptions"])
    if not waited["completed"]:
        evidence["cleanup_timed_out"] = True
        sent, send_error = _send_step_process_group_signal(process.pid, signal.SIGKILL)
        evidence["sigkill_sent"] = sent
        evidence["sigkill_error"] = send_error
        waited = _wait_for_step_process_group(
            process, STEP_CHILD_KILL_WAIT_SECONDS,
        )
        evidence["wait_interruptions"].extend(waited["interruptions"])
    evidence["child_reaped"] = waited["child_reaped"]
    evidence["process_group_absent"] = waited["process_group_absent"]
    evidence["exit_code"] = waited["exit_code"]
    evidence["cleanup_finished_at"] = utc_now()
    evidence["cleanup_wait_seconds"] = time.monotonic() - cleanup_started
    return evidence


def contract_preflight_commands(root=ROOT):
    scripts = root / "scripts"
    tests = sorted(scripts.glob("test_*.py"), key=lambda path: path.name)
    modules = [f"scripts.{path.stem}" for path in tests]
    missing = sorted(REQUIRED_CONTRACT_TEST_MODULES - set(modules))
    require(not missing, f"release contract test modules are missing: {missing}")
    critical = [root / name for name in RELEASE_CRITICAL_SCRIPTS]
    finalizer = scripts / "finalize_production_release.py"
    if finalizer.exists():
        critical.append(finalizer)
    required_paths = {path for path in (*critical, *tests)}
    require(
        all(path.is_file() and not path.is_symlink() for path in required_paths),
        "release-critical source is missing or is not a regular file",
    )
    compile_paths = sorted(
        {path for path in required_paths if path.suffix == ".py"},
        key=lambda path: str(path.relative_to(root)),
    )
    relative = [str(path.relative_to(root)) for path in compile_paths]
    compile_source = (
        "import pathlib,sys;"
        "[compile(pathlib.Path(p).read_bytes(),p,'exec',dont_inherit=True) "
        "for p in sys.argv[1:]]"
    )
    return [
        {
            "name": "contract-py-compile",
            "argv": [*PYTHON_COMMAND, "-c", compile_source, *relative],
        },
        {
            "name": "contract-unittests",
            "argv": [*PYTHON_COMMAND, "-m", "unittest", *modules],
        },
    ]


def run_contract_preflight(journal, baseline, host_runtime=None, args=None):
    for command in contract_preflight_commands():
        run_step(
            command["name"], command["argv"], journal, baseline,
            host_runtime=host_runtime, args=args,
        )


def release_admission_boundaries():
    return {
        "admission_scope": {
            "classification": "controlled_staging_small_canary",
            "platform": "linux",
            "topology": "fixed_docker",
            "permitted_uses": ["controlled_staging", "small_canary"],
            "universal_native_parity": False,
            "unrestricted_multi_tenant_production": False,
        },
        "preconditions": [
            {
                "id": "target-deployment-network-policy",
                "status": "rerun_required_at_deployment_boundary",
                "requirement": (
                    "repeat loopback, host, metadata, IPv4, IPv6 and DNS-rebinding "
                    "isolation at the target network-policy enforcement point"
                ),
            },
            {
                "id": "target-tenant-route-authentication",
                "status": "rerun_required_at_deployment_boundary",
                "requirement": (
                    "repeat tenant-route and control-plane authentication with the "
                    "target ingress and identity configuration"
                ),
            },
            {
                "id": "immutable-versioned-service-revisions",
                "status": "required_at_deployment_boundary",
                "requirement": (
                    "publish every service tree as an immutable versioned revision at "
                    "a new path or behind an atomic revision switch; retain each old "
                    "revision until all compilations and workers that reference it end"
                ),
            },
            {
                "id": "distinct-canonical-service-path-per-tenant-config",
                "status": "required_at_deployment_boundary",
                "requirement": (
                    "assign every tenant and configuration identity a distinct "
                    "canonical servicePath so worker-pool reuse cannot cross identities"
                ),
            },
        ],
        "known_scope_limits": [
            {
                "id": "compile-source-aba",
                "classification": "requires_immutable_revision_publish",
                "detail": (
                    "read-only bind mounts do not prevent host-side edits; graph "
                    "re-resolution and hashes cannot prove that bytes were not changed "
                    "and restored within one compilation window"
                ),
            },
            {
                "id": "aws-fault-coverage",
                "classification": "bounded",
                "detail": (
                    "fault transport is deterministic local injection followed by "
                    "real regional AWS recovery; it is not every AWS outage mode"
                ),
            },
            {
                "id": "soak-capacity-slo",
                "classification": "not_measured",
                "detail": (
                    "the 24-hour mixed soak is not a production capacity test or a "
                    "tail-latency SLO measurement"
                ),
            },
            {
                "id": "http2-websocket-matrix",
                "classification": "incomplete_exhaustive_matrix",
                "detail": "all HTTP/2 and WebSocket timeout, backpressure and long-connection combinations are not exhaustive",
            },
            {
                "id": "module-resolution-edges",
                "classification": "incomplete_exhaustive_matrix",
                "detail": "the full npm, BYONM, workspace and ESZIP edge matrix remains bounded",
            },
        ],
    }


def execution_plan(
    candidate_id="<sha256 image ID>", aws_region="<AWS region>", aws_profile=None,
    args=None, run_id=None,
):
    paths = args or argparse.Namespace(
        core_report="reports/verification.json",
        isolation_report="reports/multi-tenant-isolation.json",
        isolation_environment_report="reports/multi-tenant-isolation-environment.json",
        aws_report="reports/s3-aws-matrix.json", soak_report="reports/release-soak.json",
        soak_network="go-edge-parity_default", soak_s3_container="go-edge-parity-s3-1",
        soak_s3_bucket=None,
    )
    core_report = display_path(resolve_path(paths.core_report))
    isolation_report = display_path(resolve_path(paths.isolation_report))
    isolation_environment_report = display_path(resolve_path(paths.isolation_environment_report))
    aws_report = display_path(resolve_path(paths.aws_report))
    soak_report = display_path(resolve_path(paths.soak_report))
    aws = [*PYTHON_COMMAND, "scripts/probe_s3_aws_matrix.py", "--run-aws", "--go-image", candidate_id, "--region", aws_region]
    if aws_profile:
        aws.append(f"--profile={aws_profile}")
    aws.extend(("--output", aws_report))
    soak = [
        *PYTHON_COMMAND, "scripts/release_soak.py", "--image", candidate_id,
        "--duration", "24h", "--roll-interval", "6h", "--sample-interval", "30s",
        "--process-sample-interval", "5s",
        "--minimum-scenario-successes", "100", "--network", paths.soak_network,
        "--s3-container", paths.soak_s3_container,
        "--cpus", "2", "--memory", "4g", "--memory-swap", "4g",
        "--pids-limit", "256", "--output", soak_report,
    ]
    if paths.soak_s3_bucket:
        soak.extend(("--s3-bucket", paths.soak_s3_bucket))
    core_environment = (
        release_host_runtime.core_step_overrides(ROOT, run_id)
        if run_id is not None else {"RUN_BENCHMARK": "1"}
    )
    commands = [
        {"name": "core", "environment": core_environment, "argv": ["/bin/bash", "--noprofile", "--norc", "scripts/verify.sh"]},
        *contract_preflight_commands(),
        {"name": "isolation", "argv": [*PYTHON_COMMAND, "scripts/probe_multi_tenant_isolation.py", "--image", candidate_id, "--output", isolation_report, "--environment-output", isolation_environment_report]},
        {"name": "aws", "argv": aws},
        {"name": "capacity-prep", "argv": list(CAPACITY_PREP_COMMAND)},
        {"name": "soak", "argv": soak},
    ]
    return commands


def reproduction_commands(
    candidate_id="<sha256 image ID>", aws_region="<AWS region>", aws_profile=None,
    args=None, check_output=None, run_output=None,
):
    del candidate_id
    paths = args or argparse.Namespace(
        core_report="reports/verification.json",
        isolation_report="reports/multi-tenant-isolation.json",
        isolation_environment_report="reports/multi-tenant-isolation-environment.json",
        aws_report="reports/s3-aws-matrix.json", soak_report="reports/release-soak.json",
        output=DEFAULT_RUN_OUTPUT, check_output=DEFAULT_CHECK_OUTPUT,
        soak_network="go-edge-parity_default", soak_s3_container="go-edge-parity-s3-1",
        soak_s3_bucket=None, expected_account_id=None,
        expected_principal_regex=None, expected_principal_prefix=None,
    )
    command = getattr(paths, "command", None)
    if run_output is None:
        run_output = (
            getattr(paths, "output", DEFAULT_RUN_OUTPUT)
            if command == "run"
            else getattr(paths, "run_manifest", DEFAULT_RUN_OUTPUT)
        )
    if check_output is None:
        check_output = (
            getattr(paths, "output", DEFAULT_CHECK_OUTPUT)
            if command == "check"
            else getattr(paths, "check_output", DEFAULT_CHECK_OUTPUT)
        )
    core_report = display_path(resolve_path(paths.core_report))
    isolation_report = display_path(resolve_path(paths.isolation_report))
    isolation_environment_report = display_path(resolve_path(paths.isolation_environment_report))
    aws_report = display_path(resolve_path(paths.aws_report))
    soak_report = display_path(resolve_path(paths.soak_report))
    run_output = display_path(resolve_path(run_output))
    check_output = display_path(resolve_path(check_output))
    common = [
        "--core-report", core_report,
        "--isolation-report", isolation_report,
        "--isolation-environment-report", isolation_environment_report,
        "--aws-report", aws_report,
        "--soak-report", soak_report,
    ]
    run = [
        RELEASE_PYTHON_LAUNCHER, "scripts/production_release_gate.py", "run", *common,
        "--output", run_output,
        "--check-output", check_output,
    ]
    check = [
        RELEASE_PYTHON_LAUNCHER, "scripts/production_release_gate.py", "check", *common,
        "--run-manifest", run_output,
        "--output", check_output,
    ]
    for argv in (run, check):
        if aws_region and aws_region != "<AWS region>":
            argv.extend(("--aws-region", aws_region))
        if aws_profile:
            argv.append(f"--aws-profile={aws_profile}")
    account = getattr(paths, "expected_account_id", None)
    principal_regex = getattr(paths, "expected_principal_regex", None)
    principal_prefix = getattr(paths, "expected_principal_prefix", None)
    for argv in (run, check):
        if account:
            argv.extend(("--expected-account-id", account))
        if principal_regex:
            argv.extend(("--expected-principal-regex", principal_regex))
        if principal_prefix:
            argv.extend(("--expected-principal-prefix", principal_prefix))
        argv.extend((
            "--soak-network", paths.soak_network,
            "--soak-s3-container", paths.soak_s3_container,
        ))
        if paths.soak_s3_bucket:
            argv.extend(("--soak-s3-bucket", paths.soak_s3_bucket))
    return [
        {
            "name": "production-run", "argv": run,
            "writes": run_output, "related_check_result": check_output,
        },
        {
            "name": "production-check", "argv": check,
            "related_run_journal": run_output, "writes": check_output,
        },
    ]


def evaluate(
    args, mode, commands=None, not_before=None, image_inspector=docker_image,
    support_inspector=docker_support_container, run_id=None, started_at=None,
    run_manifest_sha256=None, run_manifest_path=None,
):
    started_at = started_at or utc_now()
    current_sources = source_snapshot()
    source_sha = snapshot_digest(current_sources)
    aws_expectation, aws_profile = formal_aws_policy(args)
    boundaries = release_admission_boundaries()
    manifest = {
        "schema": SCHEMA,
        "status": "checking",
        "admission": "rejected",
        "mode": mode,
        "started_at": started_at,
        "source_sha256": source_content_hashes(current_sources),
        "source_inventory": current_sources,
        "source_snapshot_sha256": source_sha,
        "expected_aws_identity": aws_expectation,
        "aws_profile": aws_profile,
        "host_runtime": getattr(args, "_host_runtime", None) or (
            release_host_runtime.host_runtime_contract(
                ROOT, aws_expectation["region"], aws_profile,
            )
        ),
        "related_outputs": related_outputs(
            mode,
            resolve_path(args.output),
            resolve_path(
                getattr(
                    args,
                    "check_output" if mode == "run" else "run_manifest",
                    DEFAULT_CHECK_OUTPUT if mode == "run" else DEFAULT_RUN_OUTPUT,
                )
            ),
        ),
        "candidate": None,
        "commands": list(commands or []),
        "inputs": {},
        "artifacts": {"core": [], "soak_runtime": []},
        "validations": [],
        "errors": [],
        **boundaries,
    }
    if run_id is not None:
        manifest["run_id"] = run_id
    if run_manifest_sha256 is not None:
        require(
            re.fullmatch(r"[0-9a-f]{64}", run_manifest_sha256) is not None,
            "run manifest SHA-256 is invalid",
        )
        manifest["run_manifest_sha256"] = run_manifest_sha256
    if run_manifest_path is not None:
        manifest["run_manifest_path"] = display_path(resolve_path(run_manifest_path))

    paths = {
        "core": resolve_path(args.core_report),
        "isolation": resolve_path(args.isolation_report),
        "isolation_environment": resolve_path(args.isolation_environment_report),
        "aws": resolve_path(args.aws_report),
        "soak": resolve_path(args.soak_report),
    }
    reports = {}
    for name, path in paths.items():
        try:
            reports[name] = load_report(name, path, manifest["inputs"])
            manifest["inputs"][name]["source_snapshot_sha256"] = source_sha
        except Exception as error:
            manifest["errors"].append(f"{name}: {error}")

    context = None
    if "core" in reports:
        try:
            context = validate_core(reports["core"], current_sources, REPORTS, image_inspector)
            if not_before is not None:
                require(context["started"] >= not_before, "core report predates this production run")
            manifest["candidate"] = {
                "go_image_id": context["go_id"], "go_image_ref": context["go_ref"],
                "images": context["images"], "live_images": context["live_images"],
            }
            manifest["artifacts"]["core"] = context["artifacts"]
            manifest["validations"].append({"name": "core-52-stage", "status": "passed"})
        except Exception as error:
            manifest["errors"].append(f"core: {error}")
            manifest["validations"].append({"name": "core-52-stage", "status": "failed", "reason": str(error)})

    boundary = context["finished"] if context else None
    isolation = None
    if context and "isolation" in reports and "isolation_environment" in reports:
        try:
            isolation = validate_isolation(reports["isolation"], reports["isolation_environment"], context["go_id"], current_sources, boundary)
            boundary = isolation["finished"]
            manifest["validations"].append({"name": "multi-tenant-isolation", "status": "passed"})
        except Exception as error:
            manifest["errors"].append(f"isolation: {error}")
            manifest["validations"].append({"name": "multi-tenant-isolation", "status": "failed", "reason": str(error)})
    else:
        manifest["validations"].append({"name": "multi-tenant-isolation", "status": "failed", "reason": "required reports are missing"})

    aws = None
    if context and isolation and "aws" in reports:
        try:
            aws = validate_aws(
                reports["aws"], context["go_id"], boundary,
                expected_region=aws_expectation["region"],
                expected_account_id=aws_expectation["account_id"],
                expected_principal_regex=aws_expectation["principal_regex"],
                expected_principal_prefix=aws_expectation["principal_prefix"],
            )
            boundary = aws["finished"]
            manifest["validations"].append({
                "name": "real-aws-matrix", "status": "passed",
                "identity": aws["identity"],
            })
        except Exception as error:
            manifest["errors"].append(f"aws: {error}")
            manifest["validations"].append({"name": "real-aws-matrix", "status": "failed", "reason": str(error)})
    else:
        manifest["validations"].append({"name": "real-aws-matrix", "status": "failed", "reason": "required report or preceding evidence is missing"})

    if context and isolation and aws and "soak" in reports:
        try:
            soak = validate_soak(
                reports["soak"], context["go_id"], context["images"]["s3"],
                current_sources, boundary, support_inspector=support_inspector,
            )
            manifest["artifacts"]["soak_runtime"] = soak["artifacts"]
            manifest["validations"].append({"name": "24-hour-soak", "status": "passed"})
        except Exception as error:
            manifest["errors"].append(f"soak: {error}")
            manifest["validations"].append({"name": "24-hour-soak", "status": "failed", "reason": str(error)})
    else:
        manifest["validations"].append({"name": "24-hour-soak", "status": "failed", "reason": "required report or preceding evidence is missing"})

    after_sources = source_snapshot()
    if after_sources != current_sources:
        manifest["errors"].append("source changed while the production manifest was being validated")
    candidate = context["go_id"] if context else "<sha256 image ID>"
    region = getattr(args, "aws_region", None) or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "<AWS region>"
    profile = getattr(args, "aws_profile", None) or os.environ.get("AWS_PROFILE")
    run_output = (
        getattr(args, "run_manifest", DEFAULT_RUN_OUTPUT)
        if mode == "check" else args.output
    )
    check_output = (
        args.output if mode == "check"
        else getattr(args, "check_output", DEFAULT_CHECK_OUTPUT)
    )
    manifest["reproduction_commands"] = reproduction_commands(
        candidate, region, profile, args,
        check_output=check_output, run_output=run_output,
    )
    manifest["finished_at"] = utc_now()
    if not manifest["errors"] and len(manifest["validations"]) == 4 and all(row["status"] == "passed" for row in manifest["validations"]):
        manifest["status"] = "passed"
        manifest["admission"] = "approved"
    else:
        manifest["status"] = "failed"
    return manifest


def run_step(
    name, argv, journal, baseline, env_overrides=None,
    host_runtime=None, args=None, buildx_state=None, lifecycle_lock=None,
):
    before = source_snapshot()
    require(before == baseline, f"source drifted before {name}")
    started = utc_now()
    environment_record = None
    if host_runtime is None:
        environment = os.environ.copy()
        environment.update(env_overrides or {})
    else:
        require(args is not None, "release step runtime arguments are missing")
        environment, environment_record = release_host_runtime.step_environment(
            ROOT, args.aws_region, args.aws_profile, env_overrides,
            inherited=os.environ,
        )
    if buildx_state is not None:
        require(
            lifecycle_lock is not None,
            "formal Buildx lifecycle lock is missing",
        )
        _assert_buildx_state_binding(buildx_state, lifecycle_lock)
        require(
            _buildx_inventory(buildx_state.descriptor)
            == buildx_state.initial_inventory,
            "formal Buildx state changed before the core command",
        )
    process = None
    buildx_state_record = None
    try:
        # A separate session makes the step PID the leader of a private process
        # group.  The gate can therefore stop the complete step tree without
        # forwarding a terminal signal to itself or to another release step.
        previous_mask = None
        try:
            if hasattr(signal, "pthread_sigmask"):
                previous_mask = signal.pthread_sigmask(
                    signal.SIG_BLOCK, set(TERMINAL_SIGNALS),
                )
            child_preexec = (
                (lambda: signal.pthread_sigmask(
                    signal.SIG_SETMASK, previous_mask,
                ))
                if previous_mask is not None else None
            )
            process = subprocess.Popen(
                argv, cwd=ROOT, env=environment, start_new_session=True,
                preexec_fn=child_preexec,
            )
        finally:
            if previous_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        exit_code = process.wait()
        if _step_process_group_exists(process.pid):
            raise GateFailure(
                f"{name} command exited while descendants remained in its process group"
            )
        if buildx_state is not None:
            buildx_state_record = finish_buildx_state(
                buildx_state, lifecycle_lock,
            )
    except BaseException as error:
        termination = _terminate_step_process(process, error)
        finished = utc_now()
        try:
            after = source_snapshot()
        except Exception:
            after = {}
        entry = command_entry(
            name, argv, started, finished,
            process.returncode if process is not None else None,
            before, after, env_overrides, host_runtime, environment_record,
            buildx_state_record,
        )
        entry["interrupted"] = True
        entry["exception_type"] = type(error).__name__
        entry["child_process_termination"] = termination
        journal.append(entry)
        raise
    finished = utc_now()
    after = source_snapshot()
    journal.append(command_entry(
        name, argv, started, finished, exit_code, before, after, env_overrides,
        host_runtime, environment_record, buildx_state_record,
    ))
    require(after == baseline, f"source drifted while running {name}")
    require(exit_code == 0, f"{name} command exited {exit_code}")


def write_and_print(output, manifest):
    atomic_json(output, manifest)
    print(json.dumps({
        "status": manifest["status"], "admission": manifest["admission"],
        "output": display_path(output), "candidate": manifest.get("candidate"),
        "errors": manifest["errors"],
    }, indent=2, sort_keys=True))
    return 0 if manifest["status"] == "passed" else 1


def validated_gate_paths(args, mode):
    output = resolve_path(args.output)
    counterpart = resolve_path(
        args.check_output if mode == "run" else args.run_manifest
    )
    evidence = {
        "core": resolve_path(args.core_report),
        "isolation": resolve_path(args.isolation_report),
        "isolation_environment": resolve_path(args.isolation_environment_report),
        "aws": resolve_path(args.aws_report),
        "soak": resolve_path(args.soak_report),
    }
    require_within(output, REPORTS, f"production {mode} manifest")
    require_within(
        counterpart, REPORTS,
        "production check manifest" if mode == "run" else "production run manifest",
    )
    for path in evidence.values():
        require_within(path, REPORTS, f"{mode} evidence")
    if mode == "run":
        require(
            evidence["core"] == (REPORTS / "verification.json").resolve(),
            "run core report must be reports/verification.json because scripts/verify.sh owns that contract",
        )
    require(output != counterpart, "run and check manifests must use different paths")
    require(
        len(set(evidence.values())) == len(evidence),
        f"{mode} evidence reports must use distinct paths",
    )
    require(
        output not in evidence.values() and counterpart not in evidence.values(),
        "run or check manifest overlaps an evidence report",
    )
    return output, counterpart, evidence


def safe_failure_output(args):
    """Return a writable failure target only when it cannot destroy bound evidence."""
    try:
        mode = args.command
        output = resolve_path(args.output)
        require_within(output, REPORTS, f"production {mode} manifest")
        protected = {
            resolve_path(args.core_report), resolve_path(args.isolation_report),
            resolve_path(args.isolation_environment_report), resolve_path(args.aws_report),
            resolve_path(args.soak_report),
            resolve_path(args.check_output if mode == "run" else args.run_manifest),
        }
        require(output not in protected, "failure output overlaps protected release evidence")
        return output
    except Exception:
        return None


def run_gate(args):
    output, check_output, evidence = validated_gate_paths(args, "run")
    run_started = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    started_at = run_started.isoformat().replace("+00:00", "Z")
    run_id = f"{run_started.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:12]}"
    lifecycle_lock = acquire_lifecycle_lock("run", run_id)
    try:
        return _run_gate_with_lifecycle_lock(
            args, output, check_output, evidence,
            run_started, started_at, run_id, lifecycle_lock,
        )
    finally:
        release_lifecycle_lock(lifecycle_lock)


def _run_gate_with_lifecycle_lock(
    args, output, check_output, evidence, run_started, started_at, run_id,
    lifecycle_lock,
):
    journal = []
    atomic_json(output, {
        "schema": SCHEMA, "status": "starting", "admission": "rejected",
        "mode": "run", "run_id": run_id, "started_at": started_at,
        "related_outputs": related_outputs("run", output, check_output),
        "errors": [],
    })
    atomic_json(check_output, {
        "schema": SCHEMA, "status": "pending", "admission": "rejected",
        "mode": "check", "run_id": run_id, "started_at": started_at,
        "run_manifest_path": display_path(output),
        "related_outputs": related_outputs("check", check_output, output),
        "errors": ["independent check has not run for this production run"],
    })
    baseline = source_snapshot()
    atomic_json(output, run_state_manifest(args, run_id, started_at, baseline))

    previous_handlers = {}
    try:
        def terminate(signum, _frame):
            raise GateTermination(f"run terminated by {signal.Signals(signum).name}")

        for signum in TERMINAL_SIGNALS:
            previous_handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, terminate)
    except ValueError:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
        previous_handlers = {}

    failure = None
    try:
        expectation, _aws_profile = formal_aws_policy(args)
        host_runtime = getattr(args, "_host_runtime", None)
        if host_runtime is None:
            host_runtime = release_host_runtime.host_runtime_contract(
                ROOT, args.aws_region, args.aws_profile,
            )
            args._host_runtime = host_runtime
        evidence_paths = list(evidence.values())
        for path in evidence_paths[1:]:
            require(
                not path.exists() and not path.is_symlink(),
                f"formal run evidence output must be absent before execution: {path}",
            )
        buildx_state = create_buildx_state(lifecycle_lock, run_id)
        try:
            core_overrides = release_host_runtime.core_step_overrides(
                REPORTS.parent, run_id,
            )
            require(
                Path(core_overrides["BUILDX_CONFIG"])
                == buildx_state.path,
                "formal Buildx state differs from the core environment binding",
            )
            run_step(
                "core",
                ["/bin/bash", "--noprofile", "--norc", "scripts/verify.sh"],
                journal, baseline,
                core_overrides,
                host_runtime, args, buildx_state, lifecycle_lock,
            )
        finally:
            close_buildx_state(buildx_state)
        core = validate_run_core(resolve_path(args.core_report), baseline, run_started)
        validate_core_buildx_binding(
            core, core_overrides, host_runtime, REPORTS.parent,
        )
        candidate = core["go_id"]
        run_contract_preflight(journal, baseline, host_runtime, args)
        commands = {
            command["name"]: command["argv"]
            for command in execution_plan(
                candidate, args.aws_region, args.aws_profile, args, run_id,
            )
        }
        run_step(
            "isolation", commands["isolation"], journal, baseline,
            host_runtime=host_runtime, args=args,
        )
        isolation_inputs = {}
        isolation = validate_isolation(
            load_report("isolation", resolve_path(args.isolation_report), isolation_inputs),
            load_report(
                "isolation_environment", resolve_path(args.isolation_environment_report),
                isolation_inputs,
            ),
            candidate, baseline, core["finished"],
        )
        run_step(
            "aws", commands["aws"], journal, baseline,
            host_runtime=host_runtime, args=args,
        )
        aws_report = load_report("aws", resolve_path(args.aws_report), {})
        validate_aws(
            aws_report, candidate, isolation["finished"],
            expected_region=expectation["region"],
            expected_account_id=expectation["account_id"],
            expected_principal_regex=expectation["principal_regex"],
            expected_principal_prefix=expectation["principal_prefix"],
        )
        run_capacity_prep(
            journal, baseline, core["images"]["s3"],
            args.soak_s3_container, args.soak_network,
            host_runtime=host_runtime, args=args,
        )
        run_step(
            "soak", commands["soak"], journal, baseline,
            host_runtime=host_runtime, args=args,
        )
    except KeyboardInterrupt:
        failure = "run interrupted by SIGINT"
    except Exception as error:
        failure = str(normalize_failure(error))
    if failure:
        atomic_json(
            output,
            run_state_manifest(
                args, run_id, started_at, baseline, status="failed",
                error=failure, journal=journal,
            ),
        )

    try:
        manifest = evaluate(
            args, "run", journal, not_before=run_started,
            run_id=run_id, started_at=started_at,
        )
        require(
            source_snapshot() == baseline,
            "source changed after final run validation",
        )
        if failure:
            manifest["errors"].insert(0, failure)
            manifest["status"] = "failed"
            manifest["admission"] = "rejected"
        return write_and_print(output, manifest)
    except KeyboardInterrupt:
        failure = failure or "run interrupted by SIGINT while finalizing the manifest"
    except Exception as error:
        failure = failure or str(normalize_failure(error))
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)

    manifest = run_state_manifest(
        args, run_id, started_at, baseline, status="failed",
        error=failure, journal=journal,
    )
    return write_and_print(output, manifest)


def validate_formal_run_journal(value, args, run_path, check_output):
    require(
        resolve_path(args.core_report) == (REPORTS / "verification.json").resolve(),
        "formal run core report must be reports/verification.json",
    )
    source = validate_source_inventory(
        value.get("source_inventory"), "run source inventory",
    )
    require(
        value.get("source_sha256") == source_content_hashes(source),
        "run source content hashes differ from its inventory",
    )
    source_sha = snapshot_digest(source)
    require(
        value.get("source_snapshot_sha256") == source_sha,
        "run source snapshot digest is invalid",
    )
    started = parse_time(value.get("started_at"), "run start")
    finished = parse_time(value.get("finished_at"), "run finish")
    require(finished >= started, "run timestamp order is invalid")
    try:
        run_id_time = dt.datetime.strptime(
            value["run_id"].split("-", 1)[0], "%Y%m%dT%H%M%SZ",
        ).replace(tzinfo=dt.timezone.utc)
    except ValueError as error:
        raise GateFailure("run ID timestamp is invalid") from error
    require(run_id_time == started, "run ID is not bound to the run start time")
    aws_identity = require_mapping(
        value.get("expected_aws_identity"), "run expected AWS identity",
    )
    validate_worm_compatible_aws_policy(
        aws_identity, value.get("aws_profile"),
    )
    try:
        host_runtime = release_host_runtime.validate_host_runtime(
            value.get("host_runtime"), ROOT, aws_identity.get("region"),
            value.get("aws_profile"),
        )
    except release_host_runtime.RuntimeTrustError as error:
        raise GateFailure(str(error)) from error
    candidate_record = require_mapping(value.get("candidate"), "run candidate")
    candidate = candidate_record.get("go_image_id")
    require(
        isinstance(candidate, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", candidate),
        "run candidate image ID is invalid",
    )
    plan = execution_plan(
        candidate, aws_identity.get("region"), value.get("aws_profile"), args,
        value.get("run_id"),
    )
    journal = value.get("commands")
    require(type(journal) is list and len(journal) == len(plan), "run command journal is incomplete")
    previous = started
    command_windows = {}
    capacity_prep_times = None
    base_keys = {
        "name", "argv", "cwd", "started_at", "finished_at", "exit_code",
        "source_snapshot_before_sha256", "source_snapshot_after_sha256",
        "source_unchanged", "host_runtime_sha256", "environment",
    }
    for index, (entry, expected) in enumerate(zip(journal, plan)):
        entry = require_mapping(entry, f"run command {index}")
        expected_entrypoint = None
        for argument in expected["argv"]:
            argument_path = resolve_path(argument)
            if argument_path.is_file() and argument_path.suffix in (".py", ".sh"):
                expected_entrypoint = artifact_record(argument_path)
                break
        expected_keys = set(base_keys)
        if expected.get("environment"):
            expected_keys.add("environment_overrides")
        if expected["name"] == "core":
            expected_keys.add("buildx_state")
        if expected_entrypoint is not None:
            expected_keys.add("entrypoint")
        if expected["name"] == "capacity-prep":
            expected_keys.add("capacity_prep")
        require(set(entry) == expected_keys, f"run command schema differs: {expected['name']}")
        require(
            entry.get("name") == expected["name"]
            and entry.get("argv") == expected["argv"]
            and entry.get("cwd") == str(ROOT)
            and type(entry.get("exit_code")) is int and entry["exit_code"] == 0
            and entry.get("source_snapshot_before_sha256") == source_sha
            and entry.get("source_snapshot_after_sha256") == source_sha
            and entry.get("source_unchanged") is True,
            f"run command contract differs: {expected['name']}",
        )
        require(
            entry.get("host_runtime_sha256")
            == host_runtime.get("contract_sha256"),
            f"run command host runtime differs: {expected['name']}",
        )
        try:
            release_host_runtime.validate_step_environment(
                entry.get("environment"), ROOT, aws_identity.get("region"),
                value.get("aws_profile"), expected.get("environment"),
            )
        except release_host_runtime.RuntimeTrustError as error:
            raise GateFailure(
                f"run command environment differs: {expected['name']}: {error}"
            ) from error
        if expected.get("environment"):
            require(
                entry.get("environment_overrides") == expected["environment"],
                f"run command environment differs: {expected['name']}",
            )
        if expected["name"] == "core":
            validate_buildx_state_record(
                entry.get("buildx_state"), value.get("run_id"), ROOT,
            )
        if expected_entrypoint is not None:
            require(
                entry.get("entrypoint") == expected_entrypoint,
                f"run command entrypoint differs: {expected['name']}",
            )
        command_started = parse_time(entry.get("started_at"), f"run command {expected['name']} start")
        command_finished = parse_time(entry.get("finished_at"), f"run command {expected['name']} finish")
        require(
            previous <= command_started <= command_finished <= finished,
            f"run command timestamp order differs: {expected['name']}",
        )
        if expected["name"] == "capacity-prep":
            images = require_mapping(
                candidate_record.get("images"), "run candidate images",
            )
            capacity_prep = validate_capacity_prep_evidence(
                entry.get("capacity_prep"), images.get("s3"),
            )
            before_observed_at = parse_time(
                capacity_prep["before_observed_at"],
                "soak capacity prep before observation",
            )
            after_observed_at = parse_time(
                capacity_prep["after_observed_at"],
                "soak capacity prep after observation",
            )
            recorded_at = parse_time(
                capacity_prep["recorded_at"],
                "soak capacity prep record",
            )
            require(
                before_observed_at <= command_started <= command_finished
                <= after_observed_at <= recorded_at
                and (command_started - before_observed_at).total_seconds()
                <= CAPACITY_PREP_BEFORE_START_MAX_SECONDS
                and (after_observed_at - command_finished).total_seconds()
                <= CAPACITY_PREP_FINISH_AFTER_MAX_SECONDS
                and (recorded_at - after_observed_at).total_seconds()
                <= CAPACITY_PREP_AFTER_RECORD_MAX_SECONDS,
                "soak capacity prep observations are stale or outside its command",
            )
            capacity_prep_times = {
                "before": before_observed_at,
                "after": after_observed_at,
                "recorded": recorded_at,
            }
        command_windows[expected["name"]] = (command_started, command_finished)
        previous = command_finished
    validate_formal_buildx_inspect(
        value, host_runtime, command_windows["core"], ROOT, REPORTS,
    )
    require(
        capacity_prep_times is not None
        and capacity_prep_times["recorded"] <= command_windows["soak"][0]
        and (
            command_windows["soak"][0] - capacity_prep_times["recorded"]
        ).total_seconds() <= CAPACITY_PREP_RECORD_TO_SOAK_MAX_SECONDS,
        "soak capacity prep evidence is stale or was recorded after soak started",
    )
    inputs = require_mapping(value.get("inputs"), "run manifest inputs")
    expected_paths = {
        "core": resolve_path(args.core_report),
        "isolation": resolve_path(args.isolation_report),
        "isolation_environment": resolve_path(args.isolation_environment_report),
        "aws": resolve_path(args.aws_report),
        "soak": resolve_path(args.soak_report),
    }
    input_commands = {
        "core": "core", "isolation": "isolation",
        "isolation_environment": "isolation", "aws": "aws", "soak": "soak",
    }
    require(set(inputs) == set(expected_paths), "run manifest input set differs")
    input_keys = {
        "path", "observed_at", "sha256", "size_bytes", "mtime", "mtime_ns",
        "report_times", "source_snapshot_sha256",
    }
    for name, expected_path in expected_paths.items():
        record = require_mapping(inputs[name], f"run input {name}")
        require(set(record) == input_keys, f"run input schema differs: {name}")
        require(
            resolve_path(record.get("path", "")) == expected_path
            and record.get("path") == display_path(expected_path)
            and re.fullmatch(r"[0-9a-f]{64}", record.get("sha256", "")) is not None
            and type(record.get("size_bytes")) is int and record["size_bytes"] >= 0
            and type(record.get("mtime_ns")) is int and record["mtime_ns"] >= 0
            and record.get("source_snapshot_sha256") == source_sha,
            f"run input contract differs: {name}",
        )
        command_started, command_finished = command_windows[input_commands[name]]
        report_times = require_mapping(record.get("report_times"), f"run input times {name}")
        require(report_times, f"run input has no report timestamps: {name}")
        for label, timestamp in {"mtime": record.get("mtime"), **report_times}.items():
            observed = parse_time(timestamp, f"run input {name} {label}")
            require(
                command_started <= observed <= command_finished,
                f"run input timestamp is outside its command: {name}.{label}",
            )
        observed_at = parse_time(record.get("observed_at"), f"run input {name} observation")
        require(
            previous <= observed_at <= finished,
            f"run input observation is outside final validation: {name}",
        )
    require(
        value.get("reproduction_commands") == reproduction_commands(
            candidate,
            aws_identity.get("region"),
            value.get("aws_profile"), args,
            run_output=run_path, check_output=check_output,
        ),
        "run reproduction commands differ from the formal invocation",
    )


def bound_run_manifest(path, check_output, args=None):
    require_within(path, REPORTS, "run manifest")
    require(path != check_output, "run and check manifests must use different paths")
    require(path.is_file() and not path.is_symlink(), "run manifest is missing or is not a regular file")
    try:
        raw = path.read_bytes()
        value = strict_json_loads(raw.decode("utf-8"), "run manifest")
    except UnicodeError as error:
        raise GateFailure(f"run manifest is not UTF-8: {error}") from error
    except OSError as error:
        raise GateFailure(f"run manifest could not be read: {error}") from error
    value = require_mapping(value, "run manifest")
    run_id = value.get("run_id")
    require(
        value.get("schema") == SCHEMA
        and value.get("mode") == "run"
        and value.get("status") == "passed"
        and value.get("admission") == "approved"
        and value.get("errors") == []
        and FORMAL_RUN_ID.fullmatch(run_id or "") is not None,
        "run manifest is not an approved formal run",
    )
    require(
        value.get("related_outputs") == related_outputs("run", path, check_output),
        "run manifest related outputs do not identify this check",
    )
    if args is not None:
        validate_formal_run_journal(value, args, path, check_output)
    return raw, value


def bind_check_result_to_run(check_manifest, run_manifest):
    """Require the independent check to have revalidated the exact run evidence."""
    require(
        check_manifest.get("mode") == "check"
        and check_manifest.get("status") == "passed"
        and check_manifest.get("admission") == "approved"
        and check_manifest.get("errors") == [],
        "independent check did not approve the bound run evidence",
    )
    for field in (
        "schema", "run_id", "source_sha256", "source_inventory",
        "source_snapshot_sha256",
        "expected_aws_identity", "aws_profile", "candidate", "artifacts",
        "host_runtime",
        "validations", "admission_scope", "preconditions", "known_scope_limits",
        "reproduction_commands", "related_outputs",
    ):
        require(
            check_manifest.get(field) == run_manifest.get(field),
            f"independent check differs from the bound run: {field}",
        )
    run_inputs = require_mapping(run_manifest.get("inputs"), "run manifest inputs")
    check_inputs = require_mapping(check_manifest.get("inputs"), "check manifest inputs")
    require(set(run_inputs) == set(check_inputs), "independent check input set differs from the bound run")
    for name in sorted(run_inputs):
        run_record = require_mapping(run_inputs[name], f"run input {name}")
        check_record = require_mapping(check_inputs[name], f"check input {name}")
        require(
            {key: value for key, value in run_record.items() if key != "observed_at"}
            == {key: value for key, value in check_record.items() if key != "observed_at"},
            f"independent check input differs from the bound run: {name}",
        )
    validate_buildx_check_record(
        check_manifest.get("buildx_state_verification"),
        _run_buildx_state_record(run_manifest),
        run_manifest.get("run_id"), ROOT,
    )


def check_gate(args):
    output, run_path, evidence_paths = validated_gate_paths(args, "check")
    check_id = f"check-{uuid.uuid4().hex}"
    lifecycle_lock = acquire_lifecycle_lock("check", check_id)
    try:
        return _check_gate_with_lifecycle_lock(
            args, output, run_path, evidence_paths, lifecycle_lock,
        )
    finally:
        release_lifecycle_lock(lifecycle_lock)


def _check_gate_with_lifecycle_lock(
    args, output, run_path, evidence_paths, lifecycle_lock,
):
    started = utc_now()
    atomic_json(output, {
        "schema": SCHEMA, "status": "checking", "admission": "rejected",
        "mode": "check", "started_at": started,
        "run_manifest_path": display_path(run_path),
        "related_outputs": related_outputs("check", output, run_path),
        "errors": [],
    })
    run_bytes, run_manifest = bound_run_manifest(run_path, output, args)
    run_sha256 = hashlib.sha256(run_bytes).hexdigest()
    require(
        parse_time(run_manifest.get("finished_at"), "run finish")
        <= parse_time(started, "check start"),
        "bound run finishes after the independent check started",
    )
    formal_aws_policy(args)
    run_inputs = require_mapping(run_manifest.get("inputs"), "run manifest inputs")
    require(set(run_inputs) == set(evidence_paths), "run manifest input set differs")
    for name, path in evidence_paths.items():
        record = require_mapping(run_inputs[name], f"run input {name}")
        require(
            resolve_path(record.get("path", "")) == path,
            f"check evidence path differs from the bound run: {name}",
        )
    before = source_snapshot()
    manifest = evaluate(
        args, "check", run_id=run_manifest["run_id"],
        run_manifest_sha256=run_sha256, run_manifest_path=run_path,
        not_before=parse_time(run_manifest["started_at"], "run start"),
    )
    manifest["buildx_state_verification"] = verify_preserved_buildx_state(
        lifecycle_lock,
        _run_buildx_state_record(run_manifest),
        run_manifest["run_id"],
    )
    require(
        manifest.get("run_manifest_sha256") == run_sha256
        and manifest.get("run_manifest_path") == display_path(run_path),
        "independent check did not record the bound run manifest",
    )
    if manifest.get("status") == "passed":
        bind_check_result_to_run(manifest, run_manifest)
    after = source_snapshot()
    require(after == before, "source changed during the independent check")
    try:
        require(run_path.read_bytes() == run_bytes, "run manifest changed during check")
    except OSError as error:
        raise GateFailure(f"run manifest could not be re-read: {error}") from error
    manifest["commands"].append(command_entry(
        "check", [
            RELEASE_PYTHON_LAUNCHER, "scripts/production_release_gate.py",
            *getattr(args, "_raw_argv", sys.argv[1:]),
        ],
        started, utc_now(), 0 if manifest["status"] == "passed" else 1, before, after,
        host_runtime=manifest.get("host_runtime"),
        environment_record=release_host_runtime.step_environment(
            ROOT, args.aws_region, args.aws_profile, inherited=os.environ,
        )[1],
    ))
    manifest["finished_at"] = utc_now()
    return write_and_print(output, manifest)


def add_common(parser, output_default):
    parser.add_argument("--core-report", default="reports/verification.json")
    parser.add_argument("--isolation-report", default="reports/multi-tenant-isolation.json")
    parser.add_argument("--isolation-environment-report", default="reports/multi-tenant-isolation-environment.json")
    parser.add_argument("--aws-report", default="reports/s3-aws-matrix.json")
    parser.add_argument("--soak-report", default="reports/release-soak.json")
    parser.add_argument("--output", default=output_default)
    parser.add_argument("--soak-network", default="go-edge-parity_default")
    parser.add_argument("--soak-s3-container", default="go-edge-parity-s3-1")
    parser.add_argument("--soak-s3-bucket")
    parser.add_argument(
        "--aws-region",
        default=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"),
    )
    parser.add_argument(
        "--aws-profile",
        default=(os.environ.get("AWS_PROFILE") or os.environ.get("AWS_DEFAULT_PROFILE") or None),
    )
    parser.add_argument(
        "--expected-account-id", default=os.environ.get("EXPECTED_AWS_ACCOUNT_ID"),
    )
    principal = parser.add_mutually_exclusive_group()
    principal.add_argument(
        "--expected-principal-regex",
        default=os.environ.get("EXPECTED_AWS_PRINCIPAL_REGEX"),
    )
    principal.add_argument(
        "--expected-principal-prefix",
        default=os.environ.get("EXPECTED_AWS_PRINCIPAL_PREFIX"),
    )


def parse_args(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    subparsers = parser.add_subparsers(dest="command", required=True)
    check = subparsers.add_parser(
        "check", help="validate existing evidence and write the production manifest",
        allow_abbrev=False,
    )
    add_common(check, DEFAULT_CHECK_OUTPUT)
    check.add_argument("--run-manifest", default=DEFAULT_RUN_OUTPUT)
    run = subparsers.add_parser(
        "run", help="run the full core, isolation, AWS and 24-hour soak sequence",
        allow_abbrev=False,
    )
    add_common(run, DEFAULT_RUN_OUTPUT)
    run.add_argument("--check-output", default=DEFAULT_CHECK_OUTPUT)
    seen = set()
    for token in raw:
        if token.startswith("--"):
            option = token.split("=", 1)[0]
            if option in seen:
                parser.error(f"duplicate option is not allowed: {option}")
            seen.add(option)
    parsed = parser.parse_args(raw)
    parsed._raw_argv = raw
    return parsed


def main(argv=None):
    args = parse_args(argv)
    previous_handlers = {}
    try:
        if argv is None:
            def terminate(signum, _frame):
                raise GateTermination(
                    f"gate terminated by {signal.Signals(signum).name}"
                )

            for signum in TERMINAL_SIGNALS:
                previous_handlers[signum] = signal.getsignal(signum)
                signal.signal(signum, terminate)
            release_host_runtime.validate_current_python(
                ROOT, release_host_runtime.DOCKER_HOST,
            )
            args._host_runtime = release_host_runtime.host_runtime_contract(
                ROOT, args.aws_region, args.aws_profile,
            )
        return check_gate(args) if args.command == "check" else run_gate(args)
    except Exception as error:
        error = normalize_failure(error)
        errors = [str(error)]
        # A competing lifecycle operation may own these output paths.  Report
        # contention on stderr without modifying evidence it may be producing.
        output = (
            None if isinstance(error, LifecycleLockHeld)
            else safe_failure_output(args)
        )
        failed_source = None
        failed_hashes = None
        failed_snapshot = None
        try:
            captured_source = source_snapshot()
            captured_hashes = source_content_hashes(captured_source)
            captured_snapshot = snapshot_digest(captured_source)
            failed_source = captured_source
            failed_hashes = captured_hashes
            failed_snapshot = captured_snapshot
        except Exception as capture_error:
            errors.append(
                "failure-time source capture failed: "
                + str(normalize_failure(capture_error))
            )
        manifest = {
            "schema": SCHEMA, "status": "failed", "admission": "rejected",
            "mode": args.command, "started_at": utc_now(), "finished_at": utc_now(),
            "source_sha256": failed_hashes,
            "source_inventory": failed_source,
            "source_snapshot_sha256": failed_snapshot,
            "errors": errors,
        }
        output_display = None
        if output is not None:
            try:
                output_display = display_path(output)
            except Exception as display_error:
                errors.append(
                    "failure output path display failed: "
                    + str(normalize_failure(display_error))
                )
        if output is not None:
            try:
                atomic_json(output, manifest)
            except Exception as publish_error:
                errors.append(
                    "failure manifest publication failed: "
                    + str(normalize_failure(publish_error))
                )
                output_display = None
        try:
            print(json.dumps({
                "status": "failed", "output": output_display,
                "errors": manifest["errors"],
            }, indent=2), file=sys.stderr)
        except Exception:
            pass
        return 1
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Real-AWS S3 lifecycle and controlled transport-fault matrix.

The top-level report is deliberately fail-closed.  It can only become
``passed`` after an explicitly opted-in real AWS run, the local fault matrix,
and deletion of the tagged temporary bucket all succeed.  Missing credentials,
missing opt-in, and local-only runs return exit code 2 with ``status=blocked``;
callers must never interpret those outcomes as an AWS pass.
"""

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
AWS_CLI = "/usr/local/bin/aws"
SCHEMA = 3
EXIT_FAILED = 1
EXIT_BLOCKED = 2
TAG_TEST = "go-edge-runtime-aws-matrix"
TAG_RUN = "go-edge-runtime-run-id"
AWS_CASES = ("basic", "multipart", "delete")
AWS_RECOVERY_CASES = ("invalid-credentials-recovery", "multipart-sigterm-rollover")
AWS_CLEANUP_ABSENCE_CODES = {
    "bucket": frozenset(("404", "NoSuchBucket")),
    "objects": frozenset(("NoSuchBucket",)),
    "multipart_uploads": frozenset(("NoSuchBucket",)),
}
FAULT_CASES = (
    "retry-429",
    "retry-503",
    "connection-reset",
    "dns-failure",
    "tls-failure",
    "partition-timeout",
    "sigterm-close",
    "delete-partial-retry",
)
DETERMINISTIC_INJECTION = "deterministic_injection"
REAL_AWS_OBSERVATION = "real_aws_observation"
DIAGNOSTIC_FILES = {}
CLEANUP_INVENTORY = []
RESOURCE_LIMITS = {
    "goroutines": (50, 0.50),
    "open_fds": (32, 0.25),
    "os_threads": (16, 0.50),
}


def utc_now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_text(value):
    return hashlib.sha256(value.encode()).hexdigest()


def redact(value, secrets_to_hide):
    text = str(value)
    for secret in secrets_to_hide:
        if secret:
            text = text.replace(secret, "<redacted>")
    return text


def validate_env_value(name, value):
    if not value:
        raise ValueError("%s is empty" % name)
    if "\n" in value or "\r" in value or "\x00" in value:
        raise ValueError("%s contains a forbidden control character" % name)
    return value


def credential_validity_seconds(expiration, now=None):
    if not expiration:
        return None
    try:
        match = re.fullmatch(
            r"(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
            r"(?:\.(?P<fraction>\d{1,9}))?(?P<zone>Z|[+-]\d{2}:\d{2})?",
            expiration,
        )
        if match is None:
            raise ValueError("invalid credential expiration timestamp")
        value = match.group("base")
        if match.group("fraction"):
            value += "." + (match.group("fraction") + "000000")[:6]
        if match.group("zone"):
            value += "+00:00" if match.group("zone") == "Z" else match.group("zone")
        expires = dt.datetime.fromisoformat(value)
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=dt.timezone.utc)
    except (TypeError, ValueError) as error:
        raise ValueError("credential expiration is not an ISO-8601 timestamp") from error
    current = now or dt.datetime.now(dt.timezone.utc)
    return int((expires - current).total_seconds())


def make_run_id():
    return time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)


def make_bucket_name(prefix, account, run_id):
    if not re.fullmatch(r"[a-z][a-z0-9-]{2,23}", prefix or ""):
        raise ValueError("bucket prefix must match [a-z][a-z0-9-]{2,23}")
    account = re.sub(r"[^0-9]", "", account or "")
    if not account:
        raise ValueError("AWS account id is unavailable")
    compact_run = re.sub(r"[^a-z0-9]", "", run_id.lower())[-20:]
    name = "%s-%s-%s" % (prefix.rstrip("-"), account[-12:], compact_run)
    name = name[:63].rstrip("-")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", name):
        raise ValueError("generated bucket name is not DNS compatible")
    return name


def marker_tags(run_id):
    return {TAG_TEST: "true", TAG_RUN: run_id}


def marker_matches(tags, run_id):
    return tags == marker_tags(run_id)


def final_status(run_aws, preflight, aws_status, fault_status, cleanup_status, temporary_status="passed"):
    """Return the only valid top-level outcome for the observed substates."""
    if not run_aws:
        return "blocked"
    if preflight == "blocked":
        return "blocked"
    if preflight != "passed":
        return "failed"
    if aws_status == fault_status == cleanup_status == temporary_status == "passed":
        return "passed"
    return "failed"


def write_report(path, report):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n")


def directory_snapshot(path):
    """Describe temporary artifacts without reading or exposing their contents."""
    root = Path(path)
    if not root.exists():
        return {"exists": False, "files": 0, "bytes": 0, "mode_0600_files": 0}
    files = [entry for entry in root.rglob("*") if entry.is_file()]
    return {
        "exists": True,
        "files": len(files),
        "bytes": sum(entry.stat().st_size for entry in files),
        "mode_0600_files": sum((entry.stat().st_mode & 0o777) == 0o600 for entry in files),
    }


def container_snapshot(name):
    """Capture bounded resource and S3 staging-file evidence for a container."""
    inspected = docker("inspect", name, check=False)
    if inspected.returncode != 0:
        return {"exists": False, "s3_staging_temp_files": []}
    info = json.loads(inspected.stdout)[0]
    state = info.get("State", {})
    snapshot = {
        "exists": True,
        "running": bool(state.get("Running")),
        "status": state.get("Status"),
        "exit_code": state.get("ExitCode"),
        "oom_killed": bool(state.get("OOMKilled")),
        "restart_count": info.get("RestartCount", 0),
        "limits": {
            "memory_bytes": info.get("HostConfig", {}).get("Memory"),
            "nano_cpus": info.get("HostConfig", {}).get("NanoCpus"),
            "pids_limit": info.get("HostConfig", {}).get("PidsLimit"),
        },
    }
    diagnostic_file = DIAGNOSTIC_FILES.get(name)
    if diagnostic_file and Path(diagnostic_file).exists():
        try:
            snapshot["host"] = json.loads(Path(diagnostic_file).read_text())
        except (OSError, json.JSONDecodeError) as error:
            snapshot["host_error"] = str(error)
    stats = docker("stats", "--no-stream", "--format", "{{json .}}", name, check=False)
    if stats.returncode == 0 and stats.stdout.strip():
        try:
            value = json.loads(stats.stdout.strip().splitlines()[-1])
            snapshot["observed"] = {
                key: value.get(key) for key in ("CPUPerc", "MemUsage", "MemPerc", "PIDs", "NetIO", "BlockIO")
            }
        except json.JSONDecodeError:
            snapshot["observed"] = {"unparsed": True}
    changes = docker("diff", name, check=False)
    staging = []
    if changes.returncode == 0:
        for line in changes.stdout.splitlines():
            path = line[2:] if len(line) > 2 else ""
            if Path(path).name.startswith("go-edge-s3-part-"):
                staging.append({"change": line[:1], "name_sha256": sha256_text(Path(path).name)[:16]})
    snapshot["s3_staging_temp_files"] = staging
    return snapshot


def resource_bounds(before, after, after_stop=None):
    """Fail closed on missing host diagnostics, growth, or S3 staging residue."""
    snapshots = {"before": before, "after": after}
    if after_stop is not None:
        snapshots["after_stop"] = after_stop
    checks = {}
    values = {}
    baseline = before.get("host", {})
    for field, (absolute, ratio) in RESOURCE_LIMITS.items():
        first = baseline.get(field)
        limit = None if not isinstance(first, int) or first < 0 else max(absolute, first * ratio)
        field_values = {phase: value.get("host", {}).get(field) for phase, value in snapshots.items()}
        values[field] = {"values": field_values, "growth_limit": limit}
        checks[field] = limit is not None and all(
            isinstance(value, int) and value >= 0 and value - first <= limit
            for value in field_values.values()
        )
    for phase, value in snapshots.items():
        checks["staging_temp_zero_" + phase] = value.get("s3_staging_temp_files") == []
    return {"pass": all(checks.values()), "checks": checks, "values": values}


def wait_diagnostics(path, timeout=10):
    deadline = time.monotonic() + timeout
    while not Path(path).exists():
        if time.monotonic() >= deadline:
            raise TimeoutError("runtime host diagnostics file was not created")
        time.sleep(0.05)


def wait_staging_clear(name, timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        snapshot = container_snapshot(name)
        if snapshot.get("s3_staging_temp_files") == []:
            return snapshot
        if time.monotonic() >= deadline:
            raise TimeoutError("S3 multipart staging temporary file did not clear")
        time.sleep(0.05)


def classify_aws_error(output):
    text = str(output or "")
    match = re.search(r"An error occurred \(([^)]+)\)", text)
    if match:
        return match.group(1)
    if re.search(r"(?:^|\s)404(?:\s|$)", text):
        return "404"
    if "Not Found" in text:
        return "NotFound"
    return "unclassified"


def is_absence_error(code):
    return code in {"404", "NoSuchBucket", "NotFound"}


def credential_rejected(value):
    text = json.dumps(value, sort_keys=True).lower()
    markers = (
        "invalidaccesskeyid", "signaturedoesnotmatch", "invalidtoken",
        "accessdenied", "forbidden", "statuscode: 403", "status code: 403",
    )
    return any(marker in text for marker in markers)


def invalid_credentials(run_id):
    suffix = hashlib.sha256(run_id.encode()).hexdigest()[:16].upper()
    return {
        "access_key_id": "AKIA" + suffix,
        "secret_access_key": hashlib.sha256((run_id + "-invalid-secret").encode()).hexdigest(),
        "session_token": "",
    }


def run_command(argv, env=None, timeout=60, check=True, secrets_to_hide=()):
    result = subprocess.run(
        argv,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and result.returncode != 0:
        stderr = redact(result.stderr[-4000:], secrets_to_hide)
        stdout = redact(result.stdout[-2000:], secrets_to_hide)
        raise RuntimeError(
            "command failed (%d): %s; stdout=%s stderr=%s"
            % (result.returncode, " ".join(argv[:4]), stdout, stderr)
        )
    return result


def docker(*argv, timeout=60, check=True):
    return run_command(["docker", *argv], timeout=timeout, check=check)


def explicit_docker_absence(result):
    if result.returncode == 0:
        return False
    output = (result.stdout + "\n" + result.stderr).lower()
    return any(marker in output for marker in ("no such container", "no such object", "not found"))


def cleanup_docker(*argv):
    try:
        return docker(*argv, check=False)
    except Exception as error:
        return subprocess.CompletedProcess(
            ["docker", *argv], 125, "", "cleanup command raised: " + (str(error) or repr(error)),
        )


def cleanup_runtime_container(name, run_id, stop_seconds=5):
    """Stop/remove one run-scoped runtime and prove container/process absence."""
    record = {
        "kind": "docker_container",
        "name": name,
        "run_id": run_id,
        "stop_returncode": None,
        "removal_returncode": None,
        "post_remove_inspect_returncode": None,
        "post_remove_absent": False,
        "post_remove_process_absent": False,
        "ownership_verified": False,
        "pass": False,
    }
    before = cleanup_docker("inspect", name)
    record["pre_cleanup_inspect_returncode"] = before.returncode
    exists = before.returncode == 0
    absent_before = explicit_docker_absence(before)
    record["existed_before_cleanup"] = exists
    record["pre_cleanup_absent"] = absent_before
    if exists:
        try:
            info = json.loads(before.stdout)[0]
            labels = info.get("Config", {}).get("Labels", {}) or {}
            record["ownership_labels"] = {
                "probe": labels.get("go-edge-runtime.probe"),
                "run_id": labels.get("go-edge-runtime.run-id"),
            }
            record["ownership_verified"] = record["ownership_labels"] == {
                "probe": "s3-aws-matrix", "run_id": run_id,
            }
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
            record["ownership_error"] = str(error) or repr(error)
    if exists and record["ownership_verified"]:
        stopped = cleanup_docker("stop", "--time", str(stop_seconds), name)
        record["stop_returncode"] = stopped.returncode
        try:
            record["container_after_stop"] = container_snapshot(name)
        except Exception as error:
            record["snapshot_error"] = str(error) or repr(error)
            record["container_after_stop"] = {"exists": False, "s3_staging_temp_files": []}
        removed = cleanup_docker("rm", "-f", name)
        record["removal_returncode"] = removed.returncode
    elif absent_before:
        try:
            record["container_after_stop"] = container_snapshot(name)
        except Exception as error:
            record["snapshot_error"] = str(error) or repr(error)
            record["container_after_stop"] = {"exists": False, "s3_staging_temp_files": []}
    else:
        try:
            record["container_after_stop"] = container_snapshot(name) if exists else {
                "exists": False, "s3_staging_temp_files": [],
            }
        except Exception as error:
            record["snapshot_error"] = str(error) or repr(error)
            record["container_after_stop"] = {"exists": exists, "s3_staging_temp_files": []}
        if exists:
            record["refused_reason"] = "container ownership labels do not match this run"
    after = cleanup_docker("inspect", name)
    record["post_remove_inspect_returncode"] = after.returncode
    record["post_remove_absent"] = explicit_docker_absence(after)
    record["post_remove_process_absent"] = record["post_remove_absent"]
    record["pass"] = (
        (
            exists
            and record["ownership_verified"] is True
            and record["stop_returncode"] == 0
            and record["removal_returncode"] == 0
        )
        or (not exists and absent_before is True)
    ) and record["post_remove_absent"] is True and record["post_remove_process_absent"] is True
    DIAGNOSTIC_FILES.pop(name, None)
    CLEANUP_INVENTORY.append({key: value for key, value in record.items() if key != "container_after_stop"})
    return record


def cleanup_fault_endpoint(endpoint, name, run_id):
    """Close an in-process fault endpoint and prove its serving thread/socket ended."""
    record = {
        "kind": "fault_endpoint",
        "name": name,
        "run_id": run_id,
        "shutdown_returncode": 1,
        "server_close_returncode": 1,
        "thread_join_returncode": 1,
        "post_remove_absent": False,
        "pass": False,
    }
    try:
        endpoint.release.set()
        endpoint.server.shutdown()
        record["shutdown_returncode"] = 0
    except Exception as error:
        record["shutdown_error"] = str(error) or repr(error)
    try:
        endpoint.server.server_close()
        record["server_close_returncode"] = 0
    except Exception as error:
        record["server_close_error"] = str(error) or repr(error)
    try:
        endpoint.thread.join(timeout=2)
        thread_absent = not endpoint.thread.is_alive()
        record["thread_join_returncode"] = 0 if thread_absent else 1
    except Exception as error:
        thread_absent = False
        record["thread_join_error"] = str(error) or repr(error)
    deadline = time.monotonic() + 2
    handler_threads = []
    while True:
        endpoint_state = vars(endpoint)
        lock = endpoint_state.get("handler_lock")
        if lock is None:
            handler_threads = list(endpoint_state.get("handler_threads", ()))
        else:
            with lock:
                handler_threads = list(endpoint.handler_threads)
        if not handler_threads or time.monotonic() >= deadline:
            break
        for thread in handler_threads:
            thread.join(timeout=0.05)
    record["handler_threads_remaining"] = len(handler_threads)
    record["handler_threads_absent"] = not handler_threads
    try:
        socket_closed = endpoint.server.socket.fileno() == -1
    except Exception as error:
        socket_closed = False
        record["socket_check_error"] = str(error) or repr(error)
    record["socket_closed"] = socket_closed
    record["post_remove_absent"] = thread_absent and socket_closed
    record["pass"] = (
        record["shutdown_returncode"] == 0
        and record["server_close_returncode"] == 0
        and record["thread_join_returncode"] == 0
        and record["handler_threads_absent"] is True
        and record["post_remove_absent"] is True
    )
    CLEANUP_INVENTORY.append(dict(record))
    return record


def cleanup_temporary_tree(root, run_id):
    """Remove each temporary file/directory and retain per-entry return evidence."""
    root = Path(root)
    inventory = []
    if not root.exists():
        result = {
            "status": "failed", "pass": False, "run_id": run_id,
            "inventory": [], "after_cleanup": directory_snapshot(root),
            "reason": "temporary directory disappeared before explicit cleanup",
        }
        CLEANUP_INVENTORY.append({
            "kind": "temporary_directory", "name": root.name, "run_id": run_id,
            "removal_returncode": None, "post_remove_absent": True, "pass": False,
        })
        return result
    try:
        paths = sorted(root.rglob("*"), key=lambda path: (len(path.parts), str(path)), reverse=True)
    except Exception as error:
        removal_returncode = 0
        try:
            shutil.rmtree(root)
        except Exception as removal_error:
            removal_returncode = 1
            removal_error_text = str(removal_error) or repr(removal_error)
        entry = {
            "kind": "temporary_directory", "name": root.name, "run_id": run_id,
            "removal_returncode": removal_returncode,
            "post_remove_absent": not root.exists(), "pass": False,
            "inventory_error": str(error) or repr(error),
        }
        if removal_returncode:
            entry["error"] = removal_error_text
        CLEANUP_INVENTORY.append(entry)
        return {
            "status": "failed", "pass": False, "run_id": run_id,
            "inventory": [entry], "after_cleanup": directory_snapshot(root),
            "reason": "temporary resource inventory could not be enumerated",
        }
    paths.append(root)
    for path in paths:
        relative = "." if path == root else str(path.relative_to(root))
        kind = "temporary_directory" if path.is_dir() and not path.is_symlink() else "temporary_file"
        try:
            before_stat = path.lstat()
            mode_before = oct(before_stat.st_mode & 0o777)
            bytes_before = before_stat.st_size if kind == "temporary_file" else None
        except OSError:
            mode_before = None
            bytes_before = None
        entry = {
            "kind": kind,
            "name": relative,
            "run_id": run_id,
            "credential_material": kind == "temporary_file" and (
                path.name.endswith(".env") or path.name.startswith("env-")
            ),
            "mode_before": mode_before,
            "bytes_before": bytes_before,
            "removal_returncode": 1,
            "post_remove_absent": False,
            "pass": False,
        }
        try:
            if kind == "temporary_directory":
                path.rmdir()
            else:
                path.unlink()
            entry["removal_returncode"] = 0
        except Exception as error:
            entry["error"] = str(error) or repr(error)
        entry["post_remove_absent"] = not path.exists() and not path.is_symlink()
        entry["pass"] = entry["removal_returncode"] == 0 and entry["post_remove_absent"] is True
        inventory.append(entry)
        CLEANUP_INVENTORY.append(dict(entry))
    passed = all(item["pass"] is True for item in inventory) and not root.exists()
    return {
        "status": "passed" if passed else "failed",
        "pass": passed,
        "run_id": run_id,
        "inventory": inventory,
        "after_cleanup": directory_snapshot(root),
    }


def cleanup_temporary_file(path, run_id, resource_name=None, credential_material=False):
    """Remove an eagerly consumed temporary file and retain absence evidence."""
    path = Path(path)
    record = {
        "kind": "temporary_file",
        "name": resource_name or path.name,
        "run_id": run_id,
        "credential_material": credential_material,
        "existed_before_cleanup": path.is_file() or path.is_symlink(),
        "removal_returncode": 1,
        "post_remove_absent": False,
        "pass": False,
    }
    try:
        before = path.lstat()
        record["mode_before"] = oct(before.st_mode & 0o777)
        record["bytes_before"] = before.st_size
        path.unlink()
        record["removal_returncode"] = 0
    except Exception as error:
        record["error"] = str(error) or repr(error)
    record["post_remove_absent"] = not path.exists() and not path.is_symlink()
    record["pass"] = (
        record["existed_before_cleanup"] is True
        and record["removal_returncode"] == 0
        and record["post_remove_absent"] is True
    )
    CLEANUP_INVENTORY.append(record)
    return record


def combined_cleanup(bucket_cleanup, bucket_required):
    """Keep the legacy bucket proof while making all local cleanup a hard gate."""
    result = dict(bucket_cleanup or {})
    if bucket_required:
        CLEANUP_INVENTORY.append({
            "kind": "aws_s3_bucket",
            "name": result.get("bucket"),
            "run_id": result.get("run_id"),
            "removal_returncode": result.get("delete_bucket_returncode"),
            "post_remove_absent": result.get("bucket_absent") is True,
            "objects_absent": result.get("objects_absent") is True,
            "multipart_uploads_absent": result.get("multipart_uploads_absent") is True,
            "pass": (
                result.get("status") == "passed"
                and result.get("delete_bucket_returncode") == 0
                and result.get("bucket_absent") is True
                and result.get("objects_absent") is True
                and result.get("multipart_uploads_absent") is True
            ),
        })
    resource_pass = bool(CLEANUP_INVENTORY) and all(
        item.get("pass") is True for item in CLEANUP_INVENTORY
    )
    # Runs blocked before allocating any per-run resource still have complete cleanup.
    if not CLEANUP_INVENTORY:
        resource_pass = True
    bucket_pass = not bucket_required or result.get("status") == "passed"
    passed = resource_pass and bucket_pass
    result.update({
        "status": "passed" if passed else "failed",
        "pass": passed,
        "resource_cleanup_pass": resource_pass,
        "inventory": list(CLEANUP_INVENTORY),
        "resource_count": len(CLEANUP_INVENTORY),
    })
    return result


def image_id(reference):
    return docker("image", "inspect", reference, "--format", "{{.Id}}").stdout.strip()


def credential_environment(credentials, region):
    env = os.environ.copy()
    for name in (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_SECURITY_TOKEN",
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
    ):
        env.pop(name, None)
    env.update(
        AWS_ACCESS_KEY_ID=credentials["access_key_id"],
        AWS_SECRET_ACCESS_KEY=credentials["secret_access_key"],
        AWS_REGION=region,
        AWS_DEFAULT_REGION=region,
        AWS_PAGER="",
        AWS_EC2_METADATA_DISABLED="true",
    )
    if credentials.get("session_token"):
        env["AWS_SESSION_TOKEN"] = credentials["session_token"]
    return env


def resolve_credentials(profile=None):
    if not Path(AWS_CLI).is_file():
        raise RuntimeError("trusted AWS CLI v2 is required")
    command = [AWS_CLI]
    if profile and profile != "default":
        command.extend(["--profile", profile])
    command.extend(["configure", "export-credentials", "--format", "process"])
    env = os.environ.copy()
    env["AWS_PAGER"] = ""
    # Avoid a long metadata fallback when the caller has no explicit profile.
    # A named profile is an explicit credential-provider choice and may itself
    # use credential_source=Ec2InstanceMetadata, so do not disable that source.
    if not profile:
        env.setdefault("AWS_EC2_METADATA_DISABLED", "true")
    result = run_command(command, env=env, timeout=20, check=False)
    if result.returncode != 0:
        reason = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "credential provider returned no credentials"
        raise LookupError(reason[:500])
    try:
        raw = json.loads(result.stdout)
        credentials = {
            "access_key_id": validate_env_value("AccessKeyId", raw.get("AccessKeyId", "")),
            "secret_access_key": validate_env_value("SecretAccessKey", raw.get("SecretAccessKey", "")),
            "session_token": raw.get("SessionToken") or "",
            "expiration": raw.get("Expiration"),
        }
        if credentials["session_token"]:
            validate_env_value("SessionToken", credentials["session_token"])
        remaining = credential_validity_seconds(credentials["expiration"])
        if remaining is not None and remaining < 1200:
            raise ValueError("temporary AWS credentials expire in less than 20 minutes")
        credentials["validity_seconds"] = remaining
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise LookupError("AWS credential export was incomplete: %s" % error) from error
    return credentials


def aws_json(arguments, env, credentials, timeout=60, allow_not_found=False):
    hidden = (credentials.get("access_key_id"), credentials.get("secret_access_key"), credentials.get("session_token"))
    result = run_command(
        [AWS_CLI, *arguments, "--output", "json"],
        env=env,
        timeout=timeout,
        check=False,
        secrets_to_hide=hidden,
    )
    if result.returncode != 0:
        if allow_not_found:
            return None
        raise RuntimeError(redact(result.stderr[-4000:] or result.stdout[-2000:], hidden))
    return json.loads(result.stdout or "{}")


def aws_no_output(arguments, env, credentials, timeout=60):
    hidden = (credentials.get("access_key_id"), credentials.get("secret_access_key"), credentials.get("session_token"))
    result = run_command(
        [AWS_CLI, *arguments], env=env, timeout=timeout, check=False, secrets_to_hide=hidden
    )
    if result.returncode != 0:
        raise RuntimeError(redact(result.stderr[-4000:] or result.stdout[-2000:], hidden))
    return result


def identity(env, credentials):
    value = aws_json(["sts", "get-caller-identity"], env, credentials)
    account = str(value.get("Account", ""))
    arn = str(value.get("Arn", ""))
    if not account or not arn:
        raise RuntimeError("STS identity omitted Account or Arn")
    return {"account": account, "arn": arn}


def create_temporary_bucket(bucket, region, run_id, env, credentials):
    arguments = ["s3api", "create-bucket", "--bucket", bucket, "--region", region]
    if region != "us-east-1":
        arguments.extend(["--create-bucket-configuration", "LocationConstraint=%s" % region])
    aws_no_output(arguments, env, credentials)
    deadline = time.monotonic() + 30
    while True:
        result = run_command(
            [AWS_CLI, "s3api", "head-bucket", "--bucket", bucket],
            env=env,
            timeout=10,
            check=False,
        )
        if result.returncode == 0:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("temporary bucket did not become available")
        time.sleep(0.5)
    tagset = [{"Key": key, "Value": value} for key, value in marker_tags(run_id).items()]
    aws_no_output(
        ["s3api", "put-bucket-tagging", "--bucket", bucket, "--tagging", json.dumps({"TagSet": tagset})],
        env,
        credentials,
    )
    versioning = aws_json(["s3api", "get-bucket-versioning", "--bucket", bucket], env, credentials)
    if versioning.get("Status"):
        raise RuntimeError("new temporary bucket unexpectedly has versioning enabled")
    tags = get_bucket_tags(bucket, env, credentials)
    if not marker_matches(tags, run_id):
        raise RuntimeError("temporary bucket ownership tags did not round-trip exactly")


def get_bucket_tags(bucket, env, credentials):
    value = aws_json(["s3api", "get-bucket-tagging", "--bucket", bucket], env, credentials)
    return {item["Key"]: item["Value"] for item in value.get("TagSet", [])}


def list_keys(bucket, prefix, env, credentials):
    value = aws_json(
        ["s3api", "list-objects-v2", "--bucket", bucket, "--prefix", prefix], env, credentials
    )
    return [item["Key"] for item in value.get("Contents", [])]


def list_multipart_uploads(bucket, prefix, env, credentials):
    arguments = ["s3api", "list-multipart-uploads", "--bucket", bucket]
    if prefix:
        arguments.extend(["--prefix", prefix])
    value = aws_json(arguments, env, credentials)
    return [
        {"key": item.get("Key", ""), "upload_id": item.get("UploadId", "")}
        for item in value.get("Uploads", [])
    ]


def aws_absence_probe(arguments, env, credentials, accepted_codes):
    hidden = (credentials.get("access_key_id"), credentials.get("secret_access_key"), credentials.get("session_token"))
    result = run_command(
        [AWS_CLI, *arguments, "--output", "json"],
        env=env,
        timeout=30,
        check=False,
        secrets_to_hide=hidden,
    )
    output = redact(result.stderr[-2000:] or result.stdout[-1000:], hidden)
    code = classify_aws_error(output) if result.returncode != 0 else None
    return {
        "absent": result.returncode != 0 and code in accepted_codes,
        "exit_code": result.returncode,
        "error_code": code,
    }


def cleanup_temporary_bucket(bucket, run_id, env, credentials):
    record = {
        "status": "running", "bucket": bucket, "marker_verified": False,
        "run_id": run_id, "delete_bucket_returncode": None,
        "aborted_uploads": 0, "deleted_objects": 0,
        "abort_returncodes": [], "delete_batch_returncodes": [],
        "before": {}, "before_bucket_delete": {}, "after": {},
    }
    tags = get_bucket_tags(bucket, env, credentials)
    if not marker_matches(tags, run_id):
        record.update(status="refused", reason="temporary bucket marker mismatch")
        return record
    record["marker_verified"] = True
    uploads = list_multipart_uploads(bucket, "", env, credentials)
    keys = list_keys(bucket, "", env, credentials)
    record["before"] = {"bucket_exists": True, "object_count": len(keys), "multipart_upload_count": len(uploads)}
    for upload in uploads:
        result = aws_no_output(
            [
                "s3api", "abort-multipart-upload", "--bucket", bucket,
                "--key", upload["key"], "--upload-id", upload["upload_id"],
            ],
            env,
            credentials,
        )
        record["abort_returncodes"].append(result.returncode)
        record["aborted_uploads"] += 1
    for _ in range(20):
        keys = list_keys(bucket, "", env, credentials)
        if not keys:
            break
        for start in range(0, len(keys), 1000):
            batch = keys[start : start + 1000]
            result = aws_json(
                ["s3api", "delete-objects", "--bucket", bucket,
                 "--delete", json.dumps({"Objects": [{"Key": key} for key in batch], "Quiet": True})],
                env, credentials,
            )
            errors = result.get("Errors", [])
            record["delete_batch_returncodes"].append(0)
            record["deleted_objects"] += len(batch) - len(errors)
    remaining_keys = list_keys(bucket, "", env, credentials)
    remaining_uploads = list_multipart_uploads(bucket, "", env, credentials)
    record["before_bucket_delete"] = {
        "objects_absent": not remaining_keys,
        "multipart_uploads_absent": not remaining_uploads,
        "object_count": len(remaining_keys),
        "multipart_upload_count": len(remaining_uploads),
    }
    if remaining_keys or remaining_uploads:
        record.update(status="failed", reason="temporary bucket was not empty after cleanup")
        return record
    delete_result = aws_no_output(["s3api", "delete-bucket", "--bucket", bucket], env, credentials)
    record["delete_bucket_returncode"] = delete_result.returncode
    record["after"] = {
        "bucket": aws_absence_probe(
            ["s3api", "head-bucket", "--bucket", bucket], env, credentials,
            AWS_CLEANUP_ABSENCE_CODES["bucket"],
        ),
        "objects": aws_absence_probe(
            ["s3api", "list-objects-v2", "--bucket", bucket], env, credentials,
            AWS_CLEANUP_ABSENCE_CODES["objects"],
        ),
        "multipart_uploads": aws_absence_probe(
            ["s3api", "list-multipart-uploads", "--bucket", bucket], env, credentials,
            AWS_CLEANUP_ABSENCE_CODES["multipart_uploads"],
        ),
    }
    record["bucket_absent"] = record["after"]["bucket"]["absent"]
    record["objects_absent"] = record["after"]["objects"]["absent"]
    record["multipart_uploads_absent"] = record["after"]["multipart_uploads"]["absent"]
    operation_codes_match = all(
        record["after"][name]["error_code"] in accepted
        for name, accepted in AWS_CLEANUP_ABSENCE_CODES.items()
    )
    if not all((record["bucket_absent"], record["objects_absent"], record["multipart_uploads_absent"])) or not operation_codes_match:
        record.update(status="failed", reason="post-cleanup absence proof failed")
        return record
    record["status"] = "passed"
    return record


MAIN_SOURCE = r'''
const endpoint = Deno.env.get("S3_ENDPOINT_URL") ?? "";
const retryAttempts = Number(Deno.env.get("S3_RETRY_ATTEMPTS") ?? "3");
const workerTimeout = Number(Deno.env.get("S3_WORKER_TIMEOUT_MS") ?? "30000");
Deno.serve(async (request) => {
  if (new URL(request.url).pathname === "/health") return new Response("ready");
  try {
    const config = {
      appName: "go-edge-aws-matrix",
      region: Deno.env.get("AWS_REGION"),
      forcePathStyle: endpoint !== "",
      credentials: {
        accessKeyId: Deno.env.get("AWS_ACCESS_KEY_ID"),
        secretAccessKey: Deno.env.get("AWS_SECRET_ACCESS_KEY"),
        sessionToken: Deno.env.get("AWS_SESSION_TOKEN") ?? "",
      },
      retryConfig: {
        mode: "standard", maxAttempts: retryAttempts,
        initialBackoffSec: 0, maxBackoffSec: 0,
        reconnectMode: "reconnect_on_transient_error",
        useStaticExponentialBase: true,
      },
    };
    if (endpoint !== "") config.endpointUrl = endpoint;
    const worker = await EdgeRuntime.userWorkers.create({
      servicePath: "/app/probe/user", memoryLimitMb: 192,
      workerTimeoutMs: workerTimeout, cpuTimeSoftLimitMs: 0,
      cpuTimeHardLimitMs: 0, s3FsConfig: config,
      envVars: [
        ["S3_BUCKET", Deno.env.get("S3_BUCKET")],
        ["S3_PREFIX", Deno.env.get("S3_PREFIX")],
        ["S3_ENDPOINT_OVERRIDE", endpoint],
      ],
    });
    return await worker.fetch(request);
  } catch (error) {
    return Response.json({name: error.name, message: error.message}, {status: 500});
  }
});
'''


USER_SOURCE = r'''
const encode = new TextEncoder();
const bucket = Deno.env.get("S3_BUCKET");
const prefix = Deno.env.get("S3_PREFIX");
const endpointOverride = Deno.env.get("S3_ENDPOINT_OVERRIDE") ?? "";
const pause = () => new Promise((resolve) => setTimeout(resolve, 50));
const writeAll = async (file, bytes) => {
  let offset = 0;
  while (offset < bytes.length) {
    const written = await file.write(bytes.subarray(offset));
    if (written <= 0) throw new Error("S3 file write made no progress");
    offset += written;
  }
  return offset;
};
const multipartSize = 6 * 1024 * 1024 + 29;
const rolloverRoot = `/s3/${bucket}/${prefix}/rollover`;
const rolloverFile = rolloverRoot + "/object.bin";
let heldMultipart = null;
async function capture(fn) {
  try { return {ok: true, value: await fn()}; }
  catch (error) { return {ok: false, name: error.name, message: error.message}; }
}
Deno.serve(async (request) => {
  const url = new URL(request.url);
  const test = url.searchParams.get("case") ?? "basic";
  const relativeRoot = `${prefix}/${test}-${crypto.randomUUID()}`;
  const root = `/s3/${bucket}/${relativeRoot}`;
  try {
    if (test === "basic") {
      await Deno.writeTextFile(root + "/source.txt", "aws-live-世界");
      await pause();
      const text = await Deno.readTextFile(root + "/source.txt");
      await Deno.copyFile(root + "/source.txt", root + "/copy.txt");
      const copied = await Deno.readTextFile(root + "/copy.txt");
      const info = await Deno.stat(root + "/copy.txt");
      await Deno.remove(root, {recursive: true});
      return Response.json({text, copied, size: info.size});
    }
    if (test === "multipart") {
      const size = multipartSize;
      let offset = 0;
      const stream = new ReadableStream({
        pull(controller) {
          if (offset === size) { controller.close(); return; }
          const length = Math.min(65536, size - offset);
          const chunk = Uint8Array.from({length}, (_, index) => (offset + index) % 251);
          offset += length;
          controller.enqueue(chunk);
        },
      });
      await Deno.writeFile(root + "/multipart.bin", stream);
      await pause();
      const bytes = await Deno.readFile(root + "/multipart.bin");
      let valid = bytes.length === size;
      for (let index = 0; valid && index < bytes.length; index++) valid = bytes[index] === index % 251;
      await Deno.remove(root, {recursive: true});
      return Response.json({size: bytes.length, valid});
    }
    if (test === "multipart-arm") {
      if (heldMultipart !== null) return Response.json({name: "AlreadyArmed"}, {status: 409});
      heldMultipart = await Deno.open(rolloverFile, {write: true, create: true, truncate: true});
      const first = Uint8Array.from({length: 5 * 1024 * 1024}, (_, index) => index % 251);
      const tail = Uint8Array.from({length: multipartSize - first.length}, (_, index) => (first.length + index) % 251);
      await writeAll(heldMultipart, first);
      await writeAll(heldMultipart, tail);
      return Response.json({armed: true, size: multipartSize, key: `${prefix}/rollover/object.bin`});
    }
    if (test === "multipart-verify") {
      const bytes = await Deno.readFile(rolloverFile);
      let valid = bytes.length === multipartSize;
      for (let index = 0; valid && index < bytes.length; index++) valid = bytes[index] === index % 251;
      await Deno.remove(rolloverRoot, {recursive: true});
      return Response.json({size: bytes.length, valid, removed: true});
    }
    if (test === "delete") {
      for (let index = 0; index < 23; index++) {
        await Deno.writeTextFile(`${root}/item-${String(index).padStart(2, "0")}`, String(index));
      }
      await pause();
      const before = [];
      for await (const entry of Deno.readDir(root)) before.push(entry.name);
      await Deno.remove(root, {recursive: true});
      const after = [];
      for await (const entry of Deno.readDir(root)) after.push(entry.name);
      return Response.json({before: before.length, after: after.length});
    }
    if (test === "recovery-canary") {
      const marker = url.searchParams.get("marker") ?? "";
      if (marker.length === 0) return Response.json({name: "MissingMarker"}, {status: 400});
      const objectPath = root + "/canary.txt";
      const key = relativeRoot + "/canary.txt";
      const payload = encode.encode("aws-fault-recovery:" + marker);
      await Deno.writeFile(objectPath, payload);
      await pause();
      const observed = await Deno.readFile(objectPath);
      const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", observed))]
        .map((byte) => byte.toString(16).padStart(2, "0")).join("");
      const matched = observed.length === payload.length && observed.every((byte, index) => byte === payload[index]);
      return Response.json({key, size: observed.length, sha256: digest, matched, endpointOverride});
    }
    if (test === "recovery-canary-remove") {
      const key = url.searchParams.get("key") ?? "";
      const expectedStart = prefix + "/recovery-canary-";
      if (!key.startsWith(expectedStart) || !key.endsWith("/canary.txt") || key.includes("..")) {
        return Response.json({name: "InvalidCanaryKey"}, {status: 400});
      }
      const objectPath = `/s3/${bucket}/${key}`;
      await Deno.remove(objectPath);
      const after = await capture(() => Deno.stat(objectPath));
      return Response.json({key, removed: !after.ok, endpointOverride});
    }
    if (test === "fault-read") {
      return Response.json(await capture(() => Deno.readTextFile(root + "/missing")), {status: 500});
    }
    if (test === "fault-stat") {
      return Response.json(await capture(async () => (await Deno.stat(`/s3/${bucket}/${prefix}/recovery-object`)).isFile));
    }
    if (test === "delete-partial") {
      return Response.json(await capture(() => Deno.remove(`/s3/${bucket}/${prefix}/delete-partial`, {recursive: true})));
    }
    if (test === "close") {
      const file = await Deno.open(root + "/close", {write: true, create: true, truncate: true});
      await file.write(encode.encode("close-under-partition"));
      file.close();
      await pause();
      return Response.json({closed: true});
    }
    return Response.json({name: "UnknownCase"}, {status: 400});
  } catch (error) {
    return Response.json({name: error.name, message: error.message}, {status: 500});
  }
});
'''


def write_fixture(root):
    (root / "main").mkdir(parents=True)
    (root / "user").mkdir(parents=True)
    (root / "main" / "index.ts").write_text(MAIN_SOURCE)
    (root / "user" / "index.ts").write_text(USER_SOURCE)


def write_env_file(path, values):
    lines = []
    for name, value in values.items():
        if value is None or value == "":
            continue
        value = validate_env_value(name, str(value))
        lines.append("%s=%s" % (name, value))
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o600)


def request(base, path, timeout=30):
    started = time.monotonic()
    try:
        with urllib.request.urlopen(base + path, timeout=timeout) as response:
            status, body = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, body = error.code, error.read()
    return status, body, round(time.monotonic() - started, 3)


def wait_health(base):
    deadline = time.monotonic() + 25
    while True:
        try:
            status, body, _ = request(base, "/health", timeout=2)
            if status == 200 and body == b"ready":
                return
        except Exception:
            pass
        if time.monotonic() >= deadline:
            raise TimeoutError("runtime health did not become ready")
        time.sleep(0.1)


def start_runtime(image, fixture, env_file, name, run_id, grace=3):
    diagnostic_dir = Path(env_file).parent / ("diagnostics-" + name)
    diagnostic_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    diagnostic_file = diagnostic_dir / "host.json"
    DIAGNOSTIC_FILES[name] = diagnostic_file
    docker(
        "run", "-d", "--init", "--name", name,
        "--label", "go-edge-runtime.probe=s3-aws-matrix",
        "--label", "go-edge-runtime.run-id=" + run_id,
        "--cpus", "2", "--memory", "1g", "--pids-limit", "256",
        "--add-host", "host.docker.internal:host-gateway",
        "-p", "127.0.0.1::9000", "-v", "%s:/app/probe:ro" % fixture,
        "-v", "%s:/diagnostics" % diagnostic_dir,
        "-e", "EDGE_RUNTIME_DIAGNOSTICS_FILE=/diagnostics/host.json",
        "-e", "EDGE_RUNTIME_DIAGNOSTICS_INTERVAL=100ms",
        "--env-file", str(env_file), image,
        "start", "--main-service", "/app/probe/main", "--port", "9000",
        "--graceful-exit-timeout", str(grace),
    )
    info = json.loads(docker("inspect", name).stdout)[0]
    port = info["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostPort"]
    base = "http://127.0.0.1:%s" % port
    wait_health(base)
    wait_diagnostics(diagnostic_file)
    return base


def container_logs(name):
    result = docker("logs", name, check=False)
    return (result.stdout + result.stderr)[-16000:]


def runtime_env_values(credentials, region, bucket, prefix, worker_timeout=120000):
    return {
        "AWS_ACCESS_KEY_ID": credentials["access_key_id"],
        "AWS_SECRET_ACCESS_KEY": credentials["secret_access_key"],
        "AWS_SESSION_TOKEN": credentials.get("session_token", ""),
        "AWS_REGION": region,
        "S3_BUCKET": bucket,
        "S3_PREFIX": prefix,
        "S3_RETRY_ATTEMPTS": "3",
        "S3_WORKER_TIMEOUT_MS": str(worker_timeout),
    }


def run_aws_cases(image, fixture, env_file, bucket, prefix, run_id):
    name = "go-edge-aws-live-%s" % run_id[-8:]
    rows = []
    try:
        base = start_runtime(image, fixture, env_file, name, run_id, grace=5)
        for case in AWS_CASES:
            row = {"case": case, "pass": False, "evidence_class": REAL_AWS_OBSERVATION}
            try:
                row["resources_before"] = container_snapshot(name)
                status, body, seconds = request(base, "/run?case=" + case, timeout=180)
                value = json.loads(body)
                row.update(status=status, body=value, seconds=seconds)
                if case == "basic":
                    assert status == 200 and value == {"text": "aws-live-世界", "copied": "aws-live-世界", "size": 15}, value
                elif case == "multipart":
                    assert status == 200 and value == {"size": 6 * 1024 * 1024 + 29, "valid": True}, value
                else:
                    assert status == 200 and value == {"before": 23, "after": 0}, value
                row["resources_after"] = container_snapshot(name)
                row["pass"] = True
            except Exception as error:
                row["error"] = str(error) or repr(error)
            rows.append(row)
        logs = container_logs(name)
        for row in rows:
            row["runtime_log_clean"] = "panic:" not in logs.lower()
            row["pass"] = row["pass"] and row["runtime_log_clean"]
    except Exception as error:
        rows.append({"case": "startup", "pass": False, "error": str(error) or repr(error)})
    finally:
        cleanup = cleanup_runtime_container(name, run_id, stop_seconds=5)
        stopped = cleanup["container_after_stop"]
        for row in rows:
            row["cleanup"] = {key: value for key, value in cleanup.items() if key != "container_after_stop"}
            row["container_after_stop"] = stopped
            if row.get("resources_before") and row.get("resources_after"):
                row["resource_check"] = resource_bounds(
                    row["resources_before"], row["resources_after"], stopped,
                )
                row["pass"] = bool(row.get("pass")) and row["resource_check"]["pass"]
            row["pass"] = bool(row.get("pass")) and cleanup["pass"]
    return rows


def run_aws_credential_recovery(image, fixture, temp_root, valid_env_file, valid_values, run_id):
    row = {
        "case": "invalid-credentials-recovery", "pass": False,
        "evidence_class": REAL_AWS_OBSERVATION,
        "fault": {"kind": "deliberately invalid static credential sent to the real AWS regional endpoint"},
        "recovery": {"pass": False},
    }
    bad_name = "go-edge-aws-badcred-%s" % run_id[-8:]
    recovery_name = "go-edge-aws-credrec-%s" % run_id[-8:]
    invalid = invalid_credentials(run_id)
    bad_values = dict(valid_values)
    bad_values.update(
        AWS_ACCESS_KEY_ID=invalid["access_key_id"],
        AWS_SECRET_ACCESS_KEY=invalid["secret_access_key"],
        AWS_SESSION_TOKEN="",
    )
    bad_env_file = Path(temp_root) / "aws-invalid.env"
    write_env_file(bad_env_file, bad_values)
    rejected = False
    try:
        base = start_runtime(image, fixture, bad_env_file, bad_name, run_id, grace=5)
        row["resources_before_fault"] = container_snapshot(bad_name)
        status, body, seconds = request(base, "/run?case=fault-read", timeout=60)
        value = json.loads(body)
        rejected = status == 500 and value.get("ok") is False and credential_rejected(value)
        row["fault"].update(
            status=status, body=value, seconds=seconds, rejected=rejected,
            invalid_credential_fingerprint=sha256_text(invalid["access_key_id"])[:16],
        )
        row["resources_after_fault"] = container_snapshot(bad_name)
        assert rejected, value
        logs = container_logs(bad_name)
        assert "panic:" not in logs.lower(), logs
    except Exception as error:
        row["fault"]["error"] = str(error) or repr(error)
    finally:
        fault_cleanup = cleanup_runtime_container(bad_name, run_id, stop_seconds=5)
        row["fault_cleanup"] = {key: value for key, value in fault_cleanup.items() if key != "container_after_stop"}
        row["fault_container_after_stop"] = fault_cleanup["container_after_stop"]
        if row.get("resources_before_fault") and row.get("resources_after_fault"):
            row["fault_resource_check"] = resource_bounds(
                row["resources_before_fault"], row["resources_after_fault"], row["fault_container_after_stop"],
            )

    try:
        base = start_runtime(image, fixture, valid_env_file, recovery_name, run_id, grace=5)
        row["recovery"]["resources_before"] = container_snapshot(recovery_name)
        status, body, seconds = request(base, "/run?case=basic", timeout=180)
        value = json.loads(body)
        recovered = status == 200 and value == {
            "text": "aws-live-世界", "copied": "aws-live-世界", "size": 15,
        }
        row["recovery"].update({"status": status, "body": value, "seconds": seconds, "pass": recovered})
        row["recovery"]["resources_after"] = container_snapshot(recovery_name)
        logs = container_logs(recovery_name)
        assert "panic:" not in logs.lower(), logs
        assert recovered, value
    except Exception as error:
        row["recovery"]["error"] = str(error) or repr(error)
    finally:
        recovery_cleanup = cleanup_runtime_container(recovery_name, run_id, stop_seconds=5)
        row["recovery"]["cleanup"] = {
            key: value for key, value in recovery_cleanup.items() if key != "container_after_stop"
        }
        row["recovery"]["container_after_stop"] = recovery_cleanup["container_after_stop"]
        if row["recovery"].get("resources_before") and row["recovery"].get("resources_after"):
            row["recovery"]["resource_check"] = resource_bounds(
                row["recovery"]["resources_before"], row["recovery"]["resources_after"],
                row["recovery"]["container_after_stop"],
            )
            row["recovery"]["pass"] = bool(row["recovery"].get("pass")) and row["recovery"]["resource_check"]["pass"]
        row["recovery"]["pass"] = bool(row["recovery"].get("pass")) and recovery_cleanup["pass"]
    row["recovery_success"] = bool(row["recovery"].get("pass"))
    row["pass"] = (
        rejected and row["recovery_success"]
        and bool(row.get("fault_resource_check", {}).get("pass"))
        and fault_cleanup["pass"]
    )
    return row


def wait_for_multipart(bucket, prefix, env, credentials, timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        uploads = list_multipart_uploads(bucket, prefix, env, credentials)
        if uploads:
            return uploads
        if time.monotonic() >= deadline:
            raise TimeoutError("real AWS multipart upload did not become observable")
        time.sleep(0.25)


def public_uploads(uploads):
    return [{"key": item["key"], "upload_id_fingerprint": sha256_text(item["upload_id"])[:16]} for item in uploads]


def run_aws_multipart_rollover(image, fixture, env_file, bucket, prefix, run_id, env, credentials):
    row = {
        "case": "multipart-sigterm-rollover", "pass": False,
        "evidence_class": REAL_AWS_OBSERVATION,
        "fault": {"kind": "SIGTERM sent while a real AWS multipart handle remains open in runtime A"},
        "recovery": {"kind": "runtime B reads the completed object, verifies every byte, then removes it", "pass": False},
    }
    name_a = "go-edge-aws-rolla-%s" % run_id[-8:]
    name_b = "go-edge-aws-rollb-%s" % run_id[-8:]
    expected_key = prefix + "/rollover/object.bin"
    signalled = False
    try:
        base = start_runtime(image, fixture, env_file, name_a, run_id, grace=10)
        row["runtime_a_before"] = container_snapshot(name_a)
        status, body, seconds = request(base, "/run?case=multipart-arm", timeout=180)
        value = json.loads(body)
        assert status == 200 and value == {"armed": True, "size": 6 * 1024 * 1024 + 29, "key": expected_key}, value
        observed = wait_for_multipart(bucket, expected_key, env, credentials)
        assert len(observed) == 1 and observed[0]["key"] == expected_key, observed
        row["fault"].update(status=status, body=value, seconds=seconds, multipart_before_signal=public_uploads(observed))
        row["runtime_a_armed"] = wait_staging_clear(name_a)
        started = time.monotonic()
        docker("kill", "--signal", "TERM", name_a)
        signalled = True
        waited = docker("wait", name_a, timeout=20)
        exit_code = int(waited.stdout.strip())
        shutdown_seconds = round(time.monotonic() - started, 3)
        row["fault"].update(exit_code=exit_code, shutdown_seconds=shutdown_seconds)
        assert exit_code in (0, 15, 143), exit_code
        assert shutdown_seconds <= 15, shutdown_seconds
        row["runtime_a_after"] = container_snapshot(name_a)
        row["runtime_a_resource_check"] = resource_bounds(
            row["runtime_a_before"], row["runtime_a_armed"], row["runtime_a_after"],
        )
        assert row["runtime_a_resource_check"]["pass"], row["runtime_a_resource_check"]
        row["runtime_a_logs"] = container_logs(name_a)
        assert "panic:" not in row["runtime_a_logs"].lower(), row["runtime_a_logs"]
        after_signal = list_multipart_uploads(bucket, expected_key, env, credentials)
        row["fault"]["multipart_after_signal"] = public_uploads(after_signal)
        assert not after_signal, after_signal
    except Exception as error:
        row["fault"]["error"] = str(error) or repr(error)
    finally:
        runtime_a_cleanup = cleanup_runtime_container(name_a, run_id, stop_seconds=10)
        row["runtime_a_cleanup"] = {
            key: value for key, value in runtime_a_cleanup.items() if key != "container_after_stop"
        }
        row["runtime_a_after"] = runtime_a_cleanup["container_after_stop"]
        if row.get("runtime_a_before") and row.get("runtime_a_armed"):
            row["runtime_a_resource_check"] = resource_bounds(
                row["runtime_a_before"], row["runtime_a_armed"], row["runtime_a_after"],
            )

    try:
        base = start_runtime(image, fixture, env_file, name_b, run_id, grace=5)
        row["recovery"]["resources_before"] = container_snapshot(name_b)
        status, body, seconds = request(base, "/run?case=multipart-verify", timeout=180)
        value = json.loads(body)
        expected = {"size": 6 * 1024 * 1024 + 29, "valid": True, "removed": True}
        remaining_keys = list_keys(bucket, prefix + "/rollover", env, credentials)
        remaining_uploads = list_multipart_uploads(bucket, prefix + "/rollover", env, credentials)
        recovered = status == 200 and value == expected and not remaining_keys and not remaining_uploads
        row["recovery"].update({
            "status": status, "body": value, "seconds": seconds,
            "object_consistent": status == 200 and value == expected,
            "remaining_objects": remaining_keys,
            "remaining_multipart_uploads": public_uploads(remaining_uploads),
            "multipart_zero_residual": not remaining_uploads,
            "pass": recovered,
        })
        row["recovery"]["resources_after"] = container_snapshot(name_b)
        logs = container_logs(name_b)
        assert "panic:" not in logs.lower(), logs
        assert recovered, row["recovery"]
    except Exception as error:
        row["recovery"]["error"] = str(error) or repr(error)
    finally:
        runtime_b_cleanup = cleanup_runtime_container(name_b, run_id, stop_seconds=5)
        row["recovery"]["cleanup"] = {
            key: value for key, value in runtime_b_cleanup.items() if key != "container_after_stop"
        }
        row["recovery"]["container_after_stop"] = runtime_b_cleanup["container_after_stop"]
        if row["recovery"].get("resources_before") and row["recovery"].get("resources_after"):
            row["recovery"]["resource_check"] = resource_bounds(
                row["recovery"]["resources_before"], row["recovery"]["resources_after"],
                row["recovery"]["container_after_stop"],
            )
            row["recovery"]["pass"] = bool(row["recovery"].get("pass")) and row["recovery"]["resource_check"]["pass"]
        row["recovery"]["pass"] = bool(row["recovery"].get("pass")) and runtime_b_cleanup["pass"]
    row["recovery_success"] = bool(row["recovery"].get("pass"))
    row["pass"] = (
        "error" not in row["fault"] and row["recovery_success"]
        and bool(row.get("runtime_a_resource_check", {}).get("pass"))
        and runtime_a_cleanup["pass"]
    )
    return row


class FaultServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class FaultEndpoint:
    def __init__(self, bind_host, mode, tls_context=None):
        self.mode = mode
        self.requests = []
        self.connections = 0
        self.delete_calls = 0
        self.objects = set()
        self.release = threading.Event()
        self.handler_threads = set()
        self.handler_lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                owner.connections += 1
                with owner.handler_lock:
                    owner.handler_threads.add(threading.current_thread())

            def finish(self):
                try:
                    super().finish()
                finally:
                    with owner.handler_lock:
                        owner.handler_threads.discard(threading.current_thread())

            def log_message(self, *_):
                return

            def record(self):
                owner.requests.append({"method": self.command, "path": self.path, "range": self.headers.get("range")})

            def xml_error(self, status, code):
                body = ("<Error><Code>%s</Code><Message>injected</Message></Error>" % code).encode()
                self.send_xml(status, body)

            def send_xml(self, status, body):
                self.send_response(status)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_HEAD(self):  # noqa: N802
                self.record()
                if owner.mode == "retry-429":
                    self.xml_error(429, "SlowDown")
                elif owner.mode == "retry-503":
                    self.xml_error(503, "ServiceUnavailable")
                elif owner.mode == "connection-reset":
                    self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    self.close_connection = True
                    self.connection.close()
                elif owner.mode in ("partition-timeout",):
                    owner.release.wait(60)
                elif owner.mode == "sigterm-close":
                    self.xml_error(404, "NoSuchKey")
                elif owner.mode == "healthy":
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.send_header("ETag", '"recovery"')
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                else:
                    self.xml_error(503, "ServiceUnavailable")

            def do_PUT(self):  # noqa: N802
                self.record()
                if owner.mode == "sigterm-close":
                    owner.release.wait(60)
                else:
                    self.xml_error(503, "ServiceUnavailable")

            def do_GET(self):  # noqa: N802
                self.record()
                if owner.mode == "healthy":
                    query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                    prefix = query.get("prefix", [""])[0]
                    root = ET.Element("ListBucketResult", xmlns="http://s3.amazonaws.com/doc/2006-03-01/")
                    ET.SubElement(root, "Name").text = "matrix-bucket"
                    ET.SubElement(root, "Prefix").text = prefix
                    ET.SubElement(root, "KeyCount").text = "0"
                    ET.SubElement(root, "MaxKeys").text = "1"
                    ET.SubElement(root, "IsTruncated").text = "false"
                    self.send_xml(200, ET.tostring(root, encoding="utf-8", xml_declaration=True))
                    return
                if owner.mode != "delete-partial-retry":
                    self.xml_error(503, "ServiceUnavailable")
                    return
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                prefix = query.get("prefix", [""])[0]
                if not owner.objects:
                    owner.objects.update({prefix + "item-a", prefix + "item-b"})
                root = ET.Element("ListBucketResult", xmlns="http://s3.amazonaws.com/doc/2006-03-01/")
                ET.SubElement(root, "Name").text = "matrix-bucket"
                ET.SubElement(root, "Prefix").text = prefix
                ET.SubElement(root, "KeyCount").text = str(len(owner.objects))
                ET.SubElement(root, "IsTruncated").text = "false"
                for key in sorted(item for item in owner.objects if item.startswith(prefix)):
                    contents = ET.SubElement(root, "Contents")
                    ET.SubElement(contents, "Key").text = key
                    ET.SubElement(contents, "ETag").text = '"fixture"'
                    ET.SubElement(contents, "Size").text = "1"
                    ET.SubElement(contents, "StorageClass").text = "STANDARD"
                self.send_xml(200, ET.tostring(root, encoding="utf-8", xml_declaration=True))

            def do_POST(self):  # noqa: N802
                self.record()
                if owner.mode != "delete-partial-retry" or "delete" not in urllib.parse.urlsplit(self.path).query:
                    self.xml_error(503, "ServiceUnavailable")
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                document = ET.fromstring(body)
                keys = [node.text or "" for node in document.findall(".//{*}Key")]
                owner.delete_calls += 1
                root = ET.Element("DeleteResult", xmlns="http://s3.amazonaws.com/doc/2006-03-01/")
                failed = keys[-1] if owner.delete_calls == 1 and keys else None
                for key in keys:
                    if key == failed:
                        error = ET.SubElement(root, "Error")
                        ET.SubElement(error, "Key").text = key
                        ET.SubElement(error, "Code").text = "InternalError"
                        ET.SubElement(error, "Message").text = "deterministic partial delete failure"
                    else:
                        owner.objects.discard(key)
                        deleted = ET.SubElement(root, "Deleted")
                        ET.SubElement(deleted, "Key").text = key
                self.send_xml(200, ET.tostring(root, encoding="utf-8", xml_declaration=True))

        self.server = FaultServer((bind_host, 0), Handler)
        if tls_context is not None:
            self.server.socket = tls_context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self):
        return self.server.server_port

    def close(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def docker_gateway():
    value = docker(
        "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}"
    ).stdout.strip()
    socket.inet_aton(value)
    return value


def make_tls_context(directory):
    key = Path(directory) / "key.pem"
    cert = Path(directory) / "cert.pem"
    run_command(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=s3-matrix.invalid",
        ],
        timeout=30,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return context


def local_env_values(endpoint, run_id, worker_timeout=8000):
    return {
        "AWS_ACCESS_KEY_ID": "matrix-access-key",
        "AWS_SECRET_ACCESS_KEY": "matrix-secret-key",
        "AWS_REGION": "us-east-1",
        "S3_BUCKET": "matrix-bucket",
        "S3_PREFIX": "faults/" + run_id,
        "S3_ENDPOINT_URL": endpoint,
        "S3_RETRY_ATTEMPTS": "3",
        "S3_WORKER_TIMEOUT_MS": str(worker_timeout),
    }


def run_local_recovery(case, image, fixture, temp_root, gateway, run_id):
    record = {"pass": False, "evidence_class": DETERMINISTIC_INJECTION}
    endpoint = FaultEndpoint(gateway, "healthy")
    name = "go-edge-aws-rec-%s-%s" % (case.replace("-", "")[:12], run_id[-6:])
    try:
        env_file = Path(temp_root) / ("env-recovery-" + case)
        write_env_file(
            env_file,
            local_env_values("http://host.docker.internal:%d" % endpoint.port, run_id),
        )
        base = start_runtime(image, fixture, env_file, name, run_id, grace=3)
        record["resources_before"] = container_snapshot(name)
        status, body, seconds = request(base, "/run?case=fault-stat", timeout=20)
        value = json.loads(body)
        recovered = status == 200 and value == {"ok": True, "value": True}
        record.update({"status": status, "body": value, "seconds": seconds, "pass": recovered})
        record["resources_after"] = container_snapshot(name)
        record["logs"] = container_logs(name)
        assert "panic:" not in record["logs"].lower(), record["logs"]
        assert recovered, value
    except Exception as error:
        record["error"] = str(error) or repr(error)
        record["pass"] = False
    finally:
        runtime_cleanup = cleanup_runtime_container(name, run_id, stop_seconds=3)
        record["cleanup"] = {
            key: value for key, value in runtime_cleanup.items() if key != "container_after_stop"
        }
        record["container_after_stop"] = runtime_cleanup["container_after_stop"]
        if record.get("resources_before") and record.get("resources_after"):
            record["resource_check"] = resource_bounds(
                record["resources_before"], record["resources_after"], record["container_after_stop"],
            )
            record["pass"] = bool(record.get("pass")) and record["resource_check"]["pass"]
        endpoint_cleanup = cleanup_fault_endpoint(endpoint, "healthy-" + case, run_id)
        record["endpoint_cleanup"] = endpoint_cleanup
        record["pass"] = (
            bool(record.get("pass")) and runtime_cleanup["pass"] and endpoint_cleanup["pass"]
        )
    return record


def run_real_aws_recovery(
    case, image, candidate_id, fixture, temp_root, valid_values,
    bucket, base_prefix, run_id, env, credentials,
):
    """Prove post-fault recovery through the candidate's real AWS S3 path."""
    prefix = "%s/fault-recovery/%s" % (base_prefix.rstrip("/"), case)
    marker = "%s:%s" % (run_id, case)
    payload = "aws-fault-recovery:" + marker
    expected_hash = sha256_text(payload)
    name = "go-edge-aws-realrec-%s-%s" % (case.replace("-", "")[:14], run_id[-6:])
    record = {
        "pass": False,
        "evidence_class": REAL_AWS_OBSERVATION,
        "candidate_image_id": candidate_id,
        "bucket": bucket,
        "prefix": prefix,
        "key": None,
        "content_sha256": expected_hash,
        "transport": "aws-regional-https-sigv4",
        "endpoint_override": False,
        "started_at": utc_now(),
    }
    primary_pass = False
    try:
        observed_tags = get_bucket_tags(bucket, env, credentials)
        record["bucket_tags"] = observed_tags
        if not marker_matches(observed_tags, run_id):
            raise RuntimeError("real recovery bucket ownership tags do not match this run")
        values = dict(valid_values)
        values.update(S3_BUCKET=bucket, S3_PREFIX=prefix)
        values.pop("S3_ENDPOINT_URL", None)
        env_file = Path(temp_root) / ("env-aws-recovery-" + case)
        write_env_file(env_file, values)
        base = start_runtime(image, fixture, env_file, name, run_id, grace=5)
        record["resources_before"] = container_snapshot(name)
        query = urllib.parse.urlencode({"case": "recovery-canary", "marker": marker})
        status, body, seconds = request(base, "/run?" + query, timeout=180)
        value = json.loads(body)
        key = value.get("key") if isinstance(value, dict) else None
        key_pattern = re.compile(
            r"^%s/recovery-canary-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/canary[.]txt$"
            % re.escape(prefix)
        )
        expected_body = {"key", "size", "sha256", "matched", "endpointOverride"}
        content_ok = (
            status == 200
            and isinstance(value, dict) and set(value) == expected_body
            and isinstance(key, str) and key_pattern.fullmatch(key) is not None
            and type(value.get("size")) is int and value["size"] == len(payload.encode())
            and value.get("sha256") == expected_hash
            and value.get("matched") is True
            and value.get("endpointOverride") == ""
        )
        if not content_ok:
            raise RuntimeError("candidate real-AWS write/read response is invalid")
        download_path = Path(temp_root) / ("aws-recovery-content-" + case)
        aws_json(
            ["s3api", "get-object", "--bucket", bucket, "--key", key, str(download_path)],
            env, credentials,
        )
        download_path.chmod(0o600)
        downloaded = download_path.read_bytes()
        cli_content_hash = hashlib.sha256(downloaded).hexdigest()
        record["download_cleanup"] = cleanup_temporary_file(
            download_path, run_id, resource_name="aws-recovery-content-" + case,
        )
        if not record["download_cleanup"]["pass"]:
            raise RuntimeError("AWS recovery download temporary file cleanup failed")
        remove_query = urllib.parse.urlencode({"case": "recovery-canary-remove", "key": key})
        remove_status, remove_body, remove_seconds = request(base, "/run?" + remove_query, timeout=180)
        remove_value = json.loads(remove_body)
        remove_ok = remove_status == 200 and remove_value == {
            "key": key, "removed": True, "endpointOverride": "",
        }
        remaining_keys = list_keys(bucket, prefix, env, credentials)
        remaining_uploads = list_multipart_uploads(bucket, prefix, env, credentials)
        record.update({
            "status": status,
            "body": value,
            "seconds": seconds,
            "key": key,
            "endpoint_override": value.get("endpointOverride") != "" if isinstance(value, dict) else None,
            "write_read_match": content_ok and cli_content_hash == expected_hash and downloaded == payload.encode(),
            "cli_content_sha256": cli_content_hash,
            "cli_content_size": len(downloaded),
            "remove": {
                "status": remove_status, "body": remove_value,
                "seconds": remove_seconds, "pass": remove_ok,
            },
            "remaining_objects": remaining_keys,
            "remaining_multipart_uploads": public_uploads(remaining_uploads),
            "objects_zero_residual": not remaining_keys,
            "multipart_zero_residual": not remaining_uploads,
        })
        primary_pass = (
            content_ok and cli_content_hash == expected_hash and downloaded == payload.encode()
            and remove_ok and not remaining_keys and not remaining_uploads
        )
        record["resources_after"] = container_snapshot(name)
        logs = container_logs(name)
        record["runtime_log_clean"] = "panic:" not in logs.lower()
        if not record["runtime_log_clean"]:
            raise RuntimeError("candidate real-AWS recovery logged a panic")
        if not primary_pass:
            raise RuntimeError("candidate real-AWS recovery or cleanup did not pass")
    except Exception as error:
        record["error"] = str(error) or repr(error)
    finally:
        runtime_cleanup = cleanup_runtime_container(name, run_id, stop_seconds=5)
        record["cleanup"] = {
            key: value for key, value in runtime_cleanup.items() if key != "container_after_stop"
        }
        record["container_after_stop"] = runtime_cleanup["container_after_stop"]
        if record.get("resources_before") and record.get("resources_after"):
            record["resource_check"] = resource_bounds(
                record["resources_before"], record["resources_after"], record["container_after_stop"],
            )
    record["finished_at"] = utc_now()
    record["pass"] = (
        primary_pass and "error" not in record
        and bool(record.get("resource_check", {}).get("pass"))
        and runtime_cleanup["pass"]
    )
    return record


def run_fault_case(case, image, fixture, temp_root, gateway, run_id):
    row = {
        "case": case, "pass": False,
        "evidence_class": DETERMINISTIC_INJECTION,
        "expected_attempts": 3 if case.startswith("retry-") or case == "connection-reset" else None,
        "recovery": {"pass": False},
    }
    endpoint = None
    fault = None
    name = "go-edge-aws-fault-%s-%s" % (case.replace("-", "")[:14], run_id[-6:])
    primary_pass = False
    signalled = False
    try:
        if case == "dns-failure":
            endpoint = "http://s3-%s.invalid" % run_id[-8:]
        elif case == "tls-failure":
            fault = FaultEndpoint(gateway, case, make_tls_context(temp_root))
            endpoint = "https://host.docker.internal:%d" % fault.port
        else:
            fault = FaultEndpoint(gateway, case)
            endpoint = "http://host.docker.internal:%d" % fault.port
        env_file = Path(temp_root) / ("env-" + case)
        write_env_file(env_file, local_env_values(endpoint, run_id, 5000 if case == "partition-timeout" else 8000))
        base = start_runtime(image, fixture, env_file, name, run_id, grace=3)
        row["resources_before_fault"] = container_snapshot(name)
        if case == "delete-partial-retry":
            status, body, seconds = request(base, "/run?case=delete-partial", timeout=20)
            first = json.loads(body)
            assert status == 200 and first.get("ok") is False and "InternalError" in first.get("message", ""), first
            retry_status, retry_body, retry_seconds = request(base, "/run?case=delete-partial", timeout=20)
            retry_value = json.loads(retry_body)
            recovered = retry_status == 200 and retry_value == {"ok": True}
            assert fault is not None and fault.delete_calls == 2 and not fault.objects, {
                "delete_calls": fault.delete_calls if fault else None,
                "objects": sorted(fault.objects) if fault else None,
            }
            row.update(status=status, body=first, seconds=seconds, delete_attempts=fault.delete_calls)
            row["recovery"] = {
                "pass": recovered, "status": retry_status, "body": retry_value,
                "seconds": retry_seconds,
                "retry_kind": "explicit retry after a 200 DeleteObjects response containing a per-object Error",
                "remaining_objects": sorted(fault.objects),
            }
            assert recovered, retry_value
            primary_pass = True
            path = None
        else:
            path = "/run?case=close" if case == "sigterm-close" else "/run?case=fault-read"
        if path is not None:
            status, body, seconds = request(base, path, timeout=20)
            value = json.loads(body)
            row.update(status=status, body=value, seconds=seconds)
        else:
            value = row["body"]
        if case == "sigterm-close":
            assert status == 200 and value == {"closed": True}, value
            started = time.monotonic()
            docker("kill", "--signal", "TERM", name)
            signalled = True
            waited = docker("wait", name, timeout=12)
            exit_code = int(waited.stdout.strip())
            shutdown_seconds = round(time.monotonic() - started, 3)
            row.update(exit_code=exit_code, shutdown_seconds=shutdown_seconds)
            assert exit_code == 15, exit_code
            assert shutdown_seconds <= 8, shutdown_seconds
            assert fault is not None and any(item["method"] == "PUT" for item in fault.requests), fault.requests if fault else None
            primary_pass = True
        elif case != "delete-partial-retry":
            if case == "partition-timeout":
                # The worker deadline cancels the private S3 RPC before user
                # code can wrap the provider error.
                assert status == 500 and value.get("name") == "WorkerRequestCancelled", value
            else:
                assert status == 500 and value.get("ok") is False, value
            if row["expected_attempts"] is not None:
                assert fault is not None and len(fault.requests) == row["expected_attempts"], fault.requests if fault else None
            primary_pass = True
        row["attempts"] = len(fault.requests) if fault is not None else None
        row["connections"] = fault.connections if fault is not None else None
        row["resources_after_fault"] = container_snapshot(name)
        row["logs"] = container_logs(name)
        assert "panic:" not in row["logs"].lower(), row["logs"]
    except Exception as error:
        row["error"] = str(error) or repr(error)
        try:
            row["logs"] = container_logs(name)
        except Exception:
            pass
        if fault is not None:
            row["attempts"] = len(fault.requests)
            row["connections"] = fault.connections
    finally:
        runtime_cleanup = cleanup_runtime_container(name, run_id, stop_seconds=3)
        row["cleanup"] = {
            key: value for key, value in runtime_cleanup.items() if key != "container_after_stop"
        }
        row["container_after_stop"] = runtime_cleanup["container_after_stop"]
        if row.get("resources_before_fault") and row.get("resources_after_fault"):
            row["resource_check"] = resource_bounds(
                row["resources_before_fault"], row["resources_after_fault"], row["container_after_stop"],
            )
        if fault is not None:
            row["endpoint_cleanup"] = cleanup_fault_endpoint(fault, "fault-" + case, run_id)
    if case != "delete-partial-retry":
        row["recovery"] = run_local_recovery(case, image, fixture, temp_root, gateway, run_id)
    row["recovery_success"] = bool(row["recovery"].get("pass"))
    row["pass"] = (
        primary_pass and row["recovery_success"] and "error" not in row
        and bool(row.get("resource_check", {}).get("pass"))
        and runtime_cleanup["pass"]
        and bool(row.get("endpoint_cleanup", {"pass": True}).get("pass"))
    )
    return row


def run_fault_matrix(image, fixture, temp_root, run_id, aws_recovery=None):
    gateway = docker_gateway()
    rows = []
    for case in FAULT_CASES:
        row = run_fault_case(case, image, fixture, temp_root, gateway, run_id)
        row["candidate_image_id"] = image
        row["fault_finished_at"] = utc_now()
        if aws_recovery is not None:
            row["aws_recovery"] = run_real_aws_recovery(
                case, image, aws_recovery["candidate_id"], fixture, temp_root,
                aws_recovery["valid_values"], aws_recovery["bucket"],
                aws_recovery["base_prefix"], run_id, aws_recovery["env"],
                aws_recovery["credentials"],
            )
            row["aws_recovery_success"] = row["aws_recovery"].get("pass") is True
            row["pass"] = bool(row.get("pass")) and row["aws_recovery_success"]
        rows.append(row)
        print("PASS" if row["pass"] else "FAIL", "local", case, row.get("error", ""), flush=True)
    return rows


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-aws", action="store_true", help="explicitly authorize creation and deletion of one tagged AWS bucket")
    parser.add_argument("--local-faults-only", action="store_true", help="run only controlled local faults; the top-level result remains blocked")
    parser.add_argument("--go-image", default="go-edge-runtime:local")
    parser.add_argument("--region", default=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"))
    parser.add_argument("--profile", default=os.environ.get("AWS_PROFILE"))
    parser.add_argument("--bucket-prefix", default="go-edge-runtime-probe")
    parser.add_argument("--output", default="reports/s3-aws-matrix.json")
    args = parser.parse_args(argv)
    if args.run_aws and args.local_faults_only:
        parser.error("--run-aws and --local-faults-only are mutually exclusive")
    return args


def main(argv=None):
    args = parse_args(argv)
    run_id = make_run_id()
    CLEANUP_INVENTORY.clear()
    report = {
        "schema": SCHEMA,
        "generated_at": utc_now(),
        "status": "running",
        "run_id": run_id,
        "scope": "Real AWS lifecycle, credential recovery, multipart SIGTERM rollover, plus explicitly classified deterministic local faults; no native runtime comparison.",
        "go_image": {"ref": args.go_image, "id": None},
        "preflight": {"status": "not-run"},
        "aws": {"status": "not-run", "evidence_class": REAL_AWS_OBSERVATION, "cases": []},
        "faults": {"status": "not-run", "evidence_class": DETERMINISTIC_INJECTION, "cases": []},
        "cleanup": {"status": "running", "pass": False, "inventory": []},
        "temporary_resources": {"status": "not-run"},
    }
    write_report(args.output, report)
    try:
        report["go_image"]["id"] = image_id(args.go_image)
    except Exception as error:
        report.update(status="failed", reason="Go image is unavailable: %s" % error)
        report["cleanup"] = combined_cleanup(None, False)
        report["temporary_resources"] = {
            "status": "passed", "pass": True,
            "after_cleanup": {"exists": False, "files": 0, "bytes": 0, "mode_0600_files": 0},
        }
        report["finished_at"] = utc_now()
        write_report(args.output, report)
        return EXIT_FAILED
    candidate_image = report["go_image"]["id"]

    if not args.run_aws and not args.local_faults_only:
        report["preflight"] = {"status": "blocked", "reason": "explicit --run-aws opt-in is required"}
        report["status"] = "blocked"
        report["reason"] = "real AWS was not authorized; no case ran"
        report["cleanup"] = combined_cleanup(None, False)
        report["temporary_resources"] = {
            "status": "passed", "pass": True,
            "after_cleanup": {"exists": False, "files": 0, "bytes": 0, "mode_0600_files": 0},
        }
        report["finished_at"] = utc_now()
        write_report(args.output, report)
        return EXIT_BLOCKED

    credentials = None
    aws_env = None
    bucket = None
    aws_identity = None
    temp_bucket_created = False
    secrets_to_hide = []

    if args.run_aws:
        if not args.region:
            report["preflight"] = {"status": "blocked", "reason": "--region or AWS_REGION is required"}
            report["status"] = "blocked"
            report["cleanup"] = combined_cleanup(None, False)
            report["temporary_resources"] = {
                "status": "passed", "pass": True,
                "after_cleanup": {"exists": False, "files": 0, "bytes": 0, "mode_0600_files": 0},
            }
            report["finished_at"] = utc_now()
            write_report(args.output, report)
            return EXIT_BLOCKED
        try:
            credentials = resolve_credentials(args.profile)
            secrets_to_hide = [credentials["access_key_id"], credentials["secret_access_key"], credentials.get("session_token", "")]
            aws_env = credential_environment(credentials, args.region)
            aws_identity = identity(aws_env, credentials)
            bucket = make_bucket_name(args.bucket_prefix, aws_identity["account"], run_id)
            report["preflight"] = {
                "status": "running",
                "region": args.region,
                "identity": {"account": aws_identity["account"], "arn": aws_identity["arn"]},
                "credential_source": "AWS CLI export-credentials",
                "credential_fingerprint": sha256_text(credentials["access_key_id"])[:16],
                "credential_expiration": credentials.get("expiration"),
                "credential_validity_seconds": credentials.get("validity_seconds"),
                "temporary_bucket": bucket,
                "required_tags": marker_tags(run_id),
            }
            write_report(args.output, report)
            create_temporary_bucket(bucket, args.region, run_id, aws_env, credentials)
            temp_bucket_created = True
            report["preflight"]["status"] = "passed"
        except LookupError as error:
            report["preflight"] = {"status": "blocked", "reason": redact(error, secrets_to_hide)}
            report["status"] = "blocked"
            report["reason"] = "AWS credentials were unavailable; zero AWS cases ran"
            report["cleanup"] = combined_cleanup(None, False)
            report["temporary_resources"] = {
                "status": "passed", "pass": True,
                "after_cleanup": {"exists": False, "files": 0, "bytes": 0, "mode_0600_files": 0},
            }
            report["finished_at"] = utc_now()
            write_report(args.output, report)
            return EXIT_BLOCKED
        except Exception as error:
            report["preflight"] = {"status": "failed", "reason": redact(error, secrets_to_hide)}
            report["status"] = "failed"
            report["reason"] = "AWS preflight or temporary bucket creation failed"
            # Creation can succeed before tagging or tag verification fails.
            # Never silently forget that bucket.  Cleanup itself remains
            # fail-closed and refuses deletion without the exact marker set.
            bucket_cleanup = None
            if bucket and aws_env and credentials:
                try:
                    bucket_cleanup = cleanup_temporary_bucket(bucket, run_id, aws_env, credentials)
                except Exception as cleanup_error:
                    bucket_cleanup = {
                        "status": "failed",
                        "bucket": bucket,
                        "run_id": run_id,
                        "reason": redact(cleanup_error, secrets_to_hide),
                    }
            report["cleanup"] = combined_cleanup(bucket_cleanup, bucket is not None)
            report["temporary_resources"] = {
                "status": "passed", "pass": True,
                "after_cleanup": {"exists": False, "files": 0, "bytes": 0, "mode_0600_files": 0},
            }
            report["finished_at"] = utc_now()
            write_report(args.output, report)
            return EXIT_FAILED
    else:
        report["preflight"] = {"status": "blocked", "reason": "local faults only; real AWS was not requested"}
        report["aws"] = {"status": "blocked", "cases": [], "reason": "no real AWS authorization"}

    try:
        temp_root = Path(tempfile.mkdtemp(prefix="s3-aws-matrix-", dir=ROOT / ".cache"))
    except Exception as error:
        report["temporary_resources"] = {
            "status": "failed", "pass": False,
            "reason": redact(error, secrets_to_hide),
            "after_cleanup": {"exists": False, "files": 0, "bytes": 0, "mode_0600_files": 0},
        }
        bucket_cleanup = None
        if temp_bucket_created:
            try:
                bucket_cleanup = cleanup_temporary_bucket(bucket, run_id, aws_env, credentials)
            except Exception as cleanup_error:
                bucket_cleanup = {
                    "status": "failed", "bucket": bucket, "run_id": run_id,
                    "reason": redact(cleanup_error, secrets_to_hide),
                }
        report["cleanup"] = combined_cleanup(bucket_cleanup, temp_bucket_created)
        report["status"] = "failed"
        report["reason"] = "temporary credential directory setup failed"
        report["finished_at"] = utc_now()
        write_report(args.output, report)
        return EXIT_FAILED
    report["temporary_resources"] = {"status": "running", "before": directory_snapshot(temp_root)}
    try:
        fixture = temp_root / "fixture"
        write_fixture(fixture)
        report["temporary_resources"]["after_fixture_setup"] = directory_snapshot(temp_root)
        if args.run_aws:
            env_file = temp_root / "aws.env"
            values = runtime_env_values(
                credentials, args.region, bucket, "matrix/" + run_id, worker_timeout=120000,
            )
            write_env_file(env_file, values)
            try:
                aws_rows = run_aws_cases(candidate_image, fixture, env_file, bucket, values["S3_PREFIX"], run_id)
                aws_rows.append(
                    run_aws_credential_recovery(
                        candidate_image, fixture, temp_root, env_file, values, run_id,
                    )
                )
                aws_rows.append(
                    run_aws_multipart_rollover(
                        candidate_image, fixture, env_file, bucket, values["S3_PREFIX"],
                        run_id, aws_env, credentials,
                    )
                )
                report["aws"]["cases"] = aws_rows
                residual = list_keys(bucket, values["S3_PREFIX"], aws_env, credentials)
                residual_uploads = list_multipart_uploads(bucket, values["S3_PREFIX"], aws_env, credentials)
                report["aws"]["residual_keys"] = residual
                report["aws"]["residual_multipart_uploads"] = public_uploads(residual_uploads)
                report["aws"]["status"] = "passed" if (
                    all(row.get("pass") for row in report["aws"]["cases"])
                    and not residual and not residual_uploads
                ) else "failed"
            except Exception as error:
                report["aws"].update(status="failed", reason=redact(error, secrets_to_hide))
            write_report(args.output, report)

        try:
            recovery_context = None
            if args.run_aws:
                recovery_context = {
                    "candidate_id": candidate_image,
                    "valid_values": values,
                    "bucket": bucket,
                    "base_prefix": values["S3_PREFIX"],
                    "env": aws_env,
                    "credentials": credentials,
                }
            report["faults"]["cases"] = run_fault_matrix(
                candidate_image, fixture, temp_root, run_id, recovery_context,
            )
            report["faults"]["status"] = "passed" if all(row.get("pass") for row in report["faults"]["cases"]) else "failed"
        except Exception as error:
            report["faults"].update(status="failed", reason=redact(error, secrets_to_hide))
    except Exception as error:
        if report["aws"].get("status") in {"not-run", "running"}:
            report["aws"].update(status="failed", reason=redact(error, secrets_to_hide))
        if report["faults"].get("status") in {"not-run", "running"}:
            report["faults"].update(status="failed", reason=redact(error, secrets_to_hide))
        report["temporary_resources"]["error"] = redact(error, secrets_to_hide)
    finally:
        report["temporary_resources"]["after_cases"] = directory_snapshot(temp_root)
        try:
            temporary_cleanup = cleanup_temporary_tree(temp_root, run_id)
        except Exception as cleanup_error:
            try:
                shutil.rmtree(temp_root)
                removal_returncode = 0
            except Exception:
                removal_returncode = 1
            emergency = {
                "kind": "temporary_directory", "name": temp_root.name, "run_id": run_id,
                "removal_returncode": removal_returncode,
                "post_remove_absent": not temp_root.exists(), "pass": False,
                "error": redact(cleanup_error, secrets_to_hide),
            }
            CLEANUP_INVENTORY.append(emergency)
            temporary_cleanup = {
                "status": "failed", "pass": False, "run_id": run_id,
                "inventory": [emergency], "after_cleanup": directory_snapshot(temp_root),
                "reason": "temporary cleanup raised",
            }
        report["temporary_resources"].update(temporary_cleanup)
        write_report(args.output, report)

    bucket_cleanup = None
    if temp_bucket_created:
        try:
            bucket_cleanup = cleanup_temporary_bucket(bucket, run_id, aws_env, credentials)
        except Exception as error:
            bucket_cleanup = {
                "status": "failed", "bucket": bucket, "run_id": run_id,
                "reason": redact(error, secrets_to_hide),
            }
    report["cleanup"] = combined_cleanup(bucket_cleanup, temp_bucket_created)

    report["status"] = final_status(
        args.run_aws,
        report["preflight"]["status"],
        report["aws"]["status"],
        report["faults"]["status"],
        report["cleanup"]["status"],
        report["temporary_resources"]["status"],
    )
    if report["status"] == "blocked":
        report["reason"] = "local fault evidence is not a real AWS pass"
    elif report["status"] == "failed":
        report["reason"] = "one or more AWS, fault, or cleanup requirements failed"
    report["finished_at"] = utc_now()
    write_report(args.output, report)
    if report["status"] == "passed":
        return 0
    if report["status"] == "blocked":
        return EXIT_BLOCKED
    return EXIT_FAILED


if __name__ == "__main__":
    raise SystemExit(main())

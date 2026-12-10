#!/usr/bin/env python3
"""Paired resource contracts; native interruption defects are reported separately."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import hashlib
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "integration/functions/resources"
NATIVE = release_image("native")
CANCELLED = {"error": "WorkerRequestCancelled", "message": "request has been cancelled by supervisor"}
PBKDF2 = hashlib.pbkdf2_hmac("sha256", b"resource-probe", bytes([1, 2, 3, 4]), 1000000).hex()


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT).strip()


def get(url, timeout):
    try:
        response = urllib.request.urlopen(url, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, response.read().decode()


def parse_events(logs):
    events = []
    for line in logs.splitlines():
        message = re.search(r'message=("(?:[^"\\]|\\.)*")', line)
        if message:
            line = json.loads(message.group(1))
        if line.startswith("RESOURCE_EVENT "):
            events.append(json.loads(line[len("RESOURCE_EVENT "):]))
    return events


def check(row):
    mode, policy = row["mode"], row["policy"]
    events = row["events"]
    assert sum(e["type"] == "Boot" for e in events) == 1, events
    assert events[0]["type"] == "Boot", events
    terminal = [e for e in events if e["type"] != "Boot"]
    for event in terminal:
        if event["type"] == "Shutdown":
            memory = event["memory_used"]
            assert set(memory) == {"total", "heap", "external", "mem_check_captured"}, memory
            assert all(isinstance(memory[k], int) and memory[k] >= 0 for k in ("total", "heap", "external")), memory
            assert memory["total"] == memory["heap"] + memory["external"], memory
            captured = memory["mem_check_captured"]
            assert set(captured) == {"current", "exceeded"} and isinstance(captured["exceeded"], bool), captured
            stats = captured["current"]
            expected = {"totalHeapSize", "totalHeapSizeExecutable", "totalPhysicalSize", "totalAvailableSize", "totalGlobalHandlesSize", "usedGlobalHandlesSize", "usedHeapSize", "mallocedMemory", "externalMemory", "peakMallocedMemory"}
            assert set(stats) == expected and all(isinstance(v, int) and v >= 0 for v in stats.values()), stats
            assert stats["totalHeapSize"] >= stats["usedHeapSize"] > 0, stats
            assert stats["totalGlobalHandlesSize"] >= stats["usedGlobalHandlesSize"], stats
            if captured["exceeded"]:
                assert stats["usedHeapSize"] + stats["externalMemory"] >= 64*1024*1024, captured
    if mode == "async-throw":
        assert (row["status"], row["body"]) == (200, "queued"), row["body"]
        assert len(terminal) == 1 and terminal[0]["type"] == "UncaughtException", terminal
        assert "resource-async-failure" in terminal[0]["exception"], terminal
        assert 20 <= terminal[0]["cpu_time_used"] < 150, terminal
        return
    if mode in ("allocate", "idle", "crypto", "private-capabilities"):
        assert row["status"] == 200, row["body"]
        if mode == "private-capabilities":
            assert json.loads(row["body"]) == {"background":"undefined", "control":"undefined", "descriptor":None}, row["body"]
        elif mode == "allocate":
            assert json.loads(row["body"]) == {"error": "RangeError"}, row["body"]
        else:
            assert row["body"] == (PBKDF2 if mode == "crypto" else "ok"), row["body"]
        expected = [("Shutdown", "EarlyDrop")] if policy == "oneshot" else []
        assert [(e["type"], e.get("reason")) for e in terminal] == expected, terminal
        return
    if mode == "zero-soft-boot" and row["runtime"] == "go":
        # The Go supervisor keeps the nonzero hard CPU budget active even when
        # the soft limit is zero. A top-level busy loop can therefore retire
        # before the probe request is dispatched; when it does, the HTTP
        # surface is WorkerAlreadyRetired rather than WorkerRequestCancelled.
        try:
            body = json.loads(row["body"])
        except (TypeError, json.JSONDecodeError):
            body = None
        if row["status"] == 503 and body == {
            "error": "WorkerAlreadyRetired",
            "message": "request cannot be handled because the worker has already retired",
        }:
            assert len(terminal) == 1, terminal
            assert (terminal[0]["type"], terminal[0].get("reason")) == ("Shutdown", "CPUTime"), terminal
            row["difference"] = "Go may enforce the nonzero hard CPU budget during boot before request dispatch"
            return
    native_response_variant = (row["runtime"] == "native" and row["status"] == 503
                               and row["body"] == "" and "connection aborted (uri:" in row["logs"])
    if native_response_variant:
        # Native server.rs checks a cancellation token after receiving the main
        # response. This race can replace the fixture's 500 JSON with empty 503.
        # Keep resource assertions below; move BOTH observations to differences.
        row["observed_native_response_variant"] = "cancelled connection replaced the main response with empty HTTP 503"
    else:
        assert row["status"] == 500 and json.loads(row["body"]) == CANCELLED, row["body"]
    assert len(terminal) == 1, terminal
    event = terminal[0]
    reason = "Memory" if mode == "heap" else "CPUTime"
    if mode == "zero-soft-boot" and row["runtime"] == "native":
        reason = "WallClockTime"
    native_interrupt = row["runtime"] == "native" and mode in ("cpu", "heap") and policy != "per_worker"
    if native_interrupt and event["type"] == "UncaughtException":
        assert event["exception"] == "event loop error: Uncaught null", event
        row["observed_native_defect"] = "interrupt classified as an uncaught exception"
    else:
        assert (event["type"], event.get("reason")) == ("Shutdown", reason), event
    assert isinstance(event["cpu_time_used"], int) and event["cpu_time_used"] >= 0, event
    ranges = {"continuous": (250, 450), "yielded": (130, 270), "later-alarm": (70, 220)}
    if mode in ranges:
        row["expected_cpu_range_ms"] = ranges[mode]
        assert ranges[mode][0] <= event["cpu_time_used"] <= ranges[mode][1], event
    if mode == "zero-soft-boot":
        row["expected_reason"] = reason
        row["difference"] = "Native disarms a zero-soft POSIX timer; Go enforces the nonzero hard budget"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--go-image", default=release_image("go"))
    parser.add_argument("--output", default="reports/resource-functional.json")
    parser.add_argument("--differences-output", default="reports/resource-differences.json")
    parser.add_argument("--environment-output", default="reports/resource-environment.json")
    args = parser.parse_args()
    images = {"native": docker("image", "inspect", NATIVE, "--format", "{{.Id}}"),
              "go": docker("image", "inspect", args.go_image, "--format", "{{.Id}}")}
    sources = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
               for p in sorted(FIXTURES.rglob("*")) if p.is_file()}
    sources[str(Path(__file__).relative_to(ROOT))] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    environment = {"started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "scope": "Functional resource contracts; not a throughput or latency benchmark",
                   "images": images, "image_refs": {"native": NATIVE, "go": args.go_image},
                   "source_sha256": sources, "cpus": 2, "memory_bytes": 1073741824, "pids_limit": 256,
                   "worker_memory_mib": 64, "function_sources": "Read-only bind mount, identical for both runtimes"}
    output, differences = [], []
    cases = [("basic", policy, mode) for policy in ("per_worker", "per_request", "oneshot")
             for mode in ("allocate", "idle", "crypto", "cpu", "heap", "boot-cpu")]
    cases += [("cpu", "per_worker", mode) for mode in ("continuous", "yielded", "later-alarm")]
    cases += [("basic", "per_worker", "zero-soft-boot")]
    cases += [("basic", "per_worker", "private-capabilities")]
    cases += [("basic", policy, "async-throw") for policy in ("per_worker", "per_request")]
    for fixture, policy, mode in cases:
        for runtime, image in images.items():
            name = f"go-edge-resources-{runtime}-{mode}-{os.getpid()}"
            is_difference = mode == "zero-soft-boot" or (policy != "per_worker" and mode in ("cpu", "heap"))
            row = {"runtime": runtime, "image": image, "policy": policy, "mode": mode, "pass": False}
            try:
                docker("run", "-d", "--name", name, "--cpus", "2", "--memory", "1g", "--pids-limit", "256",
                       "-p", "127.0.0.1::9000", "-v", str(FIXTURES / fixture) + ":/app/resource:ro", image,
                       "start", "--main-service", "/app/resource/main", "--event-worker", "/app/resource/events",
                       "--policy", policy)
                info = json.loads(docker("inspect", name))[0]
                base = "http://127.0.0.1:" + info["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostPort"]
                deadline = time.monotonic() + 15
                while True:
                    try:
                        assert get(base + "/health", 1) == (200, "resource-ready")
                        break
                    except Exception:
                        if time.monotonic() > deadline:
                            raise
                        time.sleep(.1)
                row["status"], row["body"] = get(base + "/" + mode, 15)
                # Terminal delivery is asynchronous. Positive reusable workers
                # must remain alive over the same bounded observation window.
                deadline = time.monotonic() + 2
                while True:
                    row["logs"] = docker("logs", name)
                    row["events"] = parse_events(row["logs"])
                    terminal = any(e["type"] != "Boot" for e in row["events"])
                    positive = mode in ("allocate", "idle", "crypto", "private-capabilities") and policy != "oneshot"
                    if (terminal and not positive) or time.monotonic() >= deadline:
                        break
                    time.sleep(.1)
                check(row)
                row["pass"] = True
            except Exception as error:
                row["error"] = str(error) or repr(error)
                try:
                    row["logs"] = docker("logs", name)
                except Exception:
                    pass
            finally:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            paired_variant = next((r for r in differences if r["runtime"] == "native"
                                   and r["policy"] == policy and r["mode"] == mode
                                   and r.get("observed_native_response_variant")), None)
            if row.get("observed_native_response_variant") or paired_variant:
                is_difference = True
                row["equivalence_exclusion"] = "Native cancellation response varies between 500 JSON and empty 503; this pair is not HTTP-equivalent evidence"
            (differences if is_difference else output).append(row)
            for path, data in ((args.output, output), (args.differences_output, differences), (args.environment_output, environment)):
                destination = ROOT / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(json.dumps(data, indent=2) + "\n")
            print("PASS" if row["pass"] else "FAIL", "difference" if is_difference else "contract", runtime, policy, mode, row.get("error", ""), flush=True)
    environment["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (ROOT / args.environment_output).write_text(json.dumps(environment, indent=2) + "\n")
    return 0 if all(r["pass"] for r in output + differences) else 1


if __name__ == "__main__":
    raise SystemExit(main())

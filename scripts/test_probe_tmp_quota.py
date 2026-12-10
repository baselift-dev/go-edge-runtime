#!/usr/bin/env python3
"""Unit contracts for the fixed tmp-quota matrix; no Docker is started."""

import json
import re
import socket
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe_tmp_quota as quota  # noqa: E402


NATIVE_IMAGE = "sha256:" + "a" * 64
GO_IMAGE = "sha256:" + "b" * 64
IMAGES = {"native": NATIVE_IMAGE, "go": GO_IMAGE}


def command(stdout=b"", rc=0, *, outcome="completed", elapsed=0.001, error_type=None):
    return quota.CommandResult(outcome, rc, stdout, b"", elapsed, error_type)


class Clock:
    def __init__(self):
        self.value = 0.0

    def __call__(self):
        return self.value

    def advance(self, value):
        self.value += value

    def sleep(self, value):
        self.advance(value)


class FakeDocker:
    def __init__(self, clock):
        self.clock = clock
        self.next_id = 1
        self.live = {}
        self.names = {}
        self.port_to_id = {}
        self.launches = []
        self.request_calls = []
        self.copy_faults = {}
        self.duplicate_orders = set()
        self.resource_drift_orders = set()
        self.restart_orders = set()
        self.rm_timeout_orders = set()
        self.rm_failure_orders = set()
        self.slow_rm_orders = set()
        self.residual_orders = set()
        self.daemon_calls = 0
        self.fail_daemon_calls = set()
        self.label_calls = 0
        self.ghost_label_calls = set()
        self.advance_on_copy_order = {}
        self.last_id = None

    @staticmethod
    def copy_order(name):
        match = re.search(r"-copy-(\d{3})$", name)
        return int(match.group(1)) if match else None

    def resolve_image(self, reference):
        return command(reference.encode())

    def launch(self, name, labels, fixture, image):
        order = self.copy_order(name)
        self.launches.append({"name": name, "labels": dict(labels), "image": image})
        if order in self.advance_on_copy_order:
            self.clock.advance(self.advance_on_copy_order[order])
        if order in self.duplicate_orders and self.last_id is not None:
            container_id = self.last_id
        else:
            container_id = f"{self.next_id:064x}"
            self.next_id += 1
        self.last_id = container_id
        port = str(20000 + len(self.launches))
        value = {
            "Id": container_id,
            "Image": image,
            "Name": "/" + name,
            "Config": {"Image": image, "Labels": dict(labels)},
            "HostConfig": {
                "NanoCpus": quota.NANO_CPUS,
                "Memory": quota.MEMORY_BYTES,
                "PidsLimit": quota.PIDS_LIMIT,
            },
            "Mounts": [{
                "Type": "bind", "Source": str(fixture.resolve()),
                "Destination": "/app/probe", "RW": False,
            }],
            "NetworkSettings": {"Ports": {"9000/tcp": [{"HostPort": port}]}},
            "State": {
                "Status": "running", "Running": True, "ExitCode": 0,
                "OOMKilled": False, "Error": "",
            },
            "RestartCount": 1 if order in self.restart_orders else 0,
        }
        if order in self.resource_drift_orders:
            value["HostConfig"]["Memory"] += 1
        self.live[container_id] = value
        self.names[name] = container_id
        self.port_to_id[port] = container_id
        return command((container_id + "\n").encode())

    def lookup(self, target):
        container_id = target if target in self.live else self.names.get(target)
        return container_id, self.live.get(container_id)

    def inspect(self, target):
        _, value = self.lookup(target)
        return command(json.dumps([value]).encode()) if value is not None else command(b"", rc=1)

    def logs(self, target):
        _, value = self.lookup(target)
        return command(b"probe log\n") if value is not None else command(b"", rc=1)

    def remove(self, target):
        container_id, value = self.lookup(target)
        if value is None:
            return command(b"", rc=1)
        order = self.copy_order(value["Name"].lstrip("/"))
        if order in self.residual_orders:
            return command((container_id + "\n").encode())
        self.live.pop(container_id, None)
        self.names.pop(value["Name"].lstrip("/"), None)
        if order in self.rm_timeout_orders:
            return command(outcome="timeout", rc=None, elapsed=10.0, error_type="CommandTimeout")
        if order in self.rm_failure_orders:
            return command(rc=1)
        if order in self.slow_rm_orders:
            return command((container_id + "\n").encode(), elapsed=10.001)
        return command((container_id + "\n").encode())

    def inspect_absence(self, target):
        return self.inspect(target)

    def label_absence(self, labels):
        self.label_calls += 1
        if self.label_calls in self.ghost_label_calls:
            return command(("f" * 64 + "\n").encode())
        ids = []
        for container_id, value in self.live.items():
            actual = value["Config"]["Labels"]
            if all(actual.get(key) == expected for key, expected in labels.items()):
                ids.append(container_id)
        return command((("\n".join(ids) + "\n") if ids else "").encode())

    def daemon_probe(self):
        self.daemon_calls += 1
        if self.daemon_calls in self.fail_daemon_calls:
            return command(b"", rc=1)
        return command(b"27.0.0\n")

    def requester(self, url, timeout):
        port = url.split(":", 2)[2].split("/", 1)[0]
        path = "/" + url.split("/", 3)[3]
        value = self.live[self.port_to_id[port]]
        name = value["Name"].lstrip("/")
        if path == "/health":
            return 200, "ready"
        mode = path.lstrip("/")
        runtime = "native" if value["Image"] == NATIVE_IMAGE else "go"
        order = self.copy_order(name)
        if order is not None:
            self.request_calls.append(order)
            fault = self.copy_faults.get(order)
            if fault == "timeout":
                raise socket.timeout("injected")
            if fault == "transport":
                raise ConnectionResetError("injected")
            if fault == "http":
                return 500, "{}"
            if fault == "invalid-json":
                return 200, "{" 
            if fault == "request-deadline":
                self.clock.advance(quota.REQUEST_DEADLINE_SECONDS + 0.001)
        result = quota.expected_result(runtime, mode)
        if order is not None and self.copy_faults.get(order) == "bool-as-int":
            result = dict(result)
            result["copies"] = True
        return 200, json.dumps(result)


def execute(configure=None):
    clock = Clock()
    docker = FakeDocker(clock)
    if configure is not None:
        configure(docker, clock)
    runner = quota.MatrixRunner(
        docker=docker, requester=docker.requester,
        monotonic=clock, sleep=clock.sleep,
    )
    report, state = runner.execute(images=IMAGES, run_id="unit-run")
    return report, state, docker


class ScheduleAndSuccessTests(unittest.TestCase):
    def test_fixed_30_by_2_pair_order_has_no_supplemental_samples(self):
        report, state, docker = execute()
        self.assertTrue(state["pass"])
        self.assertEqual(set(report), {
            "schema_version", "policy", "equivalent", "differences", "copy_concurrent",
        })
        self.assertEqual(len(report["equivalent"]), 4)
        self.assertEqual(len(report["differences"]), 14)
        trials = report["copy_concurrent"]["trials"]
        self.assertEqual(len(trials), 60)
        self.assertEqual([row["execution_order"] for row in trials], list(range(1, 61)))
        self.assertEqual(
            [(row["attempt"], row["runtime"]) for row in trials[:8]],
            [(1, "native"), (1, "go"), (2, "go"), (2, "native"),
             (3, "native"), (3, "go"), (4, "go"), (4, "native")],
        )
        for runtime in quota.RUNTIMES:
            self.assertEqual(
                [row["attempt"] for row in trials if row["runtime"] == runtime],
                list(range(1, 31)),
            )
        self.assertEqual(len(docker.launches), 78)
        self.assertEqual(docker.request_calls, list(range(1, 61)))
        self.assertEqual(len({row["container_name"] for row in trials}), 60)
        self.assertEqual(len({row["container_id"] for row in trials}), 60)
        self.assertEqual(report["copy_concurrent"]["classification"]["exact_success"], 60)
        self.assertEqual(report["copy_concurrent"]["summary"]["request_retries"], 0)
        self.assertTrue(report["copy_concurrent"]["pass"])

    def test_trial_records_full_identity_resources_labels_logs_and_cleanup(self):
        report, _, _ = execute()
        row = report["copy_concurrent"]["trials"][0]
        self.assertEqual(set(row), {
            "execution_order", "attempt", "runtime", "mode", "image", "pass",
            "container_name", "container_id", "labels", "actual", "readiness",
            "request", "post_state", "logs_sha256", "logs", "cleanup",
        })
        self.assertEqual(row["labels"], quota.trial_labels("unit-run", quota.copy_schedule()[0]))
        self.assertRegex(row["container_id"], r"^[0-9a-f]{64}$")
        self.assertTrue(row["actual"]["pass"])
        self.assertEqual(row["actual"]["restart_count"], 0)
        self.assertEqual(row["actual"]["resources"], {
            "nano_cpus": quota.NANO_CPUS,
            "memory_bytes": quota.MEMORY_BYTES,
            "pids_limit": quota.PIDS_LIMIT,
        })
        self.assertEqual(row["post_state"]["observed"]["restart_count"], 0)
        self.assertEqual(
            row["logs_sha256"],
            __import__("hashlib").sha256(row["logs"]["content"].encode()).hexdigest(),
        )
        self.assertEqual(row["cleanup"]["rm"]["rc"], 0)
        self.assertEqual(row["cleanup"]["inspect_absence"]["outcome"], "absent")
        self.assertEqual(row["cleanup"]["label_absence"]["container_ids"], [])
        self.assertEqual(row["cleanup"]["daemon"]["outcome"], "reachable")


class FailClosedTests(unittest.TestCase):
    def assert_fault(self, order, fault, outcome):
        report, state, docker = execute(
            lambda fake, _clock: fake.copy_faults.update({order: fault})
        )
        trials = report["copy_concurrent"]["trials"]
        self.assertEqual(len(trials), 60)
        self.assertEqual(len(docker.request_calls), 60)
        self.assertEqual(trials[order - 1]["request"]["outcome"], outcome)
        self.assertFalse(trials[order - 1]["pass"])
        self.assertFalse(report["copy_concurrent"]["pass"])
        self.assertFalse(state["pass"])
        return report

    def test_native_and_go_timeouts_fail_without_triggered_resampling(self):
        for order in (1, 2):
            with self.subTest(order=order):
                report = self.assert_fault(order, "timeout", "timeout")
                self.assertEqual(report["copy_concurrent"]["classification"]["timeout"], 1)
                self.assertEqual(report["copy_concurrent"]["summary"]["executed_trials"], 60)

    def test_http_transport_and_invalid_json_are_distinct_failures(self):
        for fault, outcome in (
            ("http", "http_error"),
            ("transport", "transport_error"),
            ("invalid-json", "invalid_json"),
        ):
            with self.subTest(fault=fault):
                report = self.assert_fault(3, fault, outcome)
                self.assertEqual(report["copy_concurrent"]["classification"][outcome], 1)

    def test_boolean_cannot_impersonate_integer(self):
        self.assertFalse(quota.strict_equal(True, 1))
        self.assertFalse(quota.strict_equal({"copies": True}, {"copies": 1}))
        report = self.assert_fault(2, "bool-as-int", "contract_mismatch")
        self.assertEqual(report["copy_concurrent"]["classification"]["contract_mismatch"], 1)

    def test_response_that_returns_after_deadline_is_a_timeout(self):
        report = self.assert_fault(4, "request-deadline", "timeout")
        row = report["copy_concurrent"]["trials"][3]
        self.assertGreater(row["request"]["elapsed_seconds"], quota.REQUEST_DEADLINE_SECONDS)
        self.assertEqual(row["request"]["error_type"], "RequestDeadlineExceeded")

    def test_duplicate_id_resource_drift_and_restart_are_rejected(self):
        configurations = (
            lambda fake, _clock: fake.duplicate_orders.add(2),
            lambda fake, _clock: fake.resource_drift_orders.add(1),
            lambda fake, _clock: fake.restart_orders.add(1),
        )
        for index, configure in enumerate(configurations):
            with self.subTest(case=index):
                report, state, _ = execute(configure)
                trials = report["copy_concurrent"]["trials"]
                self.assertFalse(report["copy_concurrent"]["pass"])
                self.assertFalse(state["pass"])
                self.assertFalse(trials[index == 0]["pass"])

    def test_rm_timeout_rm_error_residual_and_daemon_failure_stop_new_trials(self):
        configurations = (
            lambda fake, _clock: fake.rm_timeout_orders.add(1),
            lambda fake, _clock: fake.rm_failure_orders.add(1),
            lambda fake, _clock: fake.slow_rm_orders.add(1),
            lambda fake, _clock: fake.residual_orders.add(1),
            lambda fake, _clock: fake.fail_daemon_calls.add(20),
        )
        for index, configure in enumerate(configurations):
            with self.subTest(case=index):
                report, state, docker = execute(configure)
                trials = report["copy_concurrent"]["trials"]
                self.assertEqual(len(trials), 60)
                self.assertFalse(trials[0]["cleanup"]["pass"])
                self.assertTrue(trials[1]["request"]["outcome"].startswith("not_run_"))
                self.assertLess(len(docker.request_calls), 60)
                self.assertFalse(report["copy_concurrent"]["pass"])
                self.assertFalse(state["pass"])

    def test_final_global_label_residual_fails_even_after_60_exact_requests(self):
        report, state, docker = execute(
            lambda fake, _clock: fake.ghost_label_calls.add(80)
        )
        self.assertEqual(len(docker.request_calls), 60)
        self.assertFalse(report["copy_concurrent"]["global_cleanup"]["pass"])
        self.assertFalse(report["copy_concurrent"]["pass"])
        self.assertFalse(state["pass"])

    def test_matrix_deadline_records_entire_fixed_plan_and_stops_launching(self):
        report, state, docker = execute(
            lambda fake, _clock: fake.advance_on_copy_order.update({1: 901})
        )
        trials = report["copy_concurrent"]["trials"]
        self.assertEqual(len(trials), 60)
        self.assertEqual(len(docker.request_calls), 1)
        self.assertEqual(trials[0]["request"]["outcome"], "exact_success")
        self.assertEqual(trials[1]["request"]["outcome"], "not_run_matrix_deadline")
        self.assertTrue(state["matrix"]["deadline_exceeded"])
        self.assertGreater(report["copy_concurrent"]["total_elapsed_seconds"], 900)
        self.assertFalse(report["copy_concurrent"]["pass"])


if __name__ == "__main__":
    unittest.main()

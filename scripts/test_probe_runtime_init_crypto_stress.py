#!/usr/bin/env python3
"""Regression tests for the WebCrypto init-boundary contract and stress gate."""

import copy
import datetime as dt
import hashlib
import json
import signal
import subprocess
import unittest
import uuid
from unittest import mock

from scripts import core_artifact_contract as artifact_contract
from scripts import probe_runtime_init_crypto_stress as stress
from scripts import runtime_init_contract as runtime_contract


class RuntimeInitContractTests(unittest.TestCase):
    IMAGE = "sha256:" + "1" * 64

    def test_matrix_and_webcrypto_surface_are_exact(self):
        self.assertEqual(len(runtime_contract.MODES), 14)
        surface = runtime_contract.TAILS["crypto-surface"][0][1]
        self.assertEqual(len(surface), 12)
        self.assertEqual(
            [row[0] for row in surface],
            [
                "decrypt", "deriveBits", "deriveKey", "digest", "encrypt",
                "exportKey", "generateKey", "importKey", "sign", "unwrapKey",
                "verify", "wrapKey",
            ],
        )

    def test_native_defect_is_narrow_and_go_remains_strict(self):
        wanted = runtime_contract.expected("crypto")
        defect = copy.deepcopy(wanted)
        defect[-1][1] = "asset"
        self.assertEqual(
            runtime_contract.evaluate("native", "crypto", defect),
            (True, runtime_contract.NATIVE_WEBCRYPTO_VARIATION),
        )
        self.assertEqual(
            runtime_contract.evaluate("go", "crypto", defect), (False, None)
        )
        self.assertEqual(
            runtime_contract.evaluate("native", "crypto-request", defect),
            (False, None),
        )

    def functional_rows(self):
        return [{
            "runtime": runtime,
            "mode": mode,
            "image": self.IMAGE,
            "native_variation": None,
            "pass": True,
            "status": 200,
            "result": copy.deepcopy(runtime_contract.expected(mode, runtime)),
            "expected": copy.deepcopy(runtime_contract.expected(mode, runtime)),
        } for runtime in ("native", "go") for mode in runtime_contract.MODES]

    def test_functional_validator_recomputes_canonical_expected_values(self):
        rows = self.functional_rows()
        artifact_contract.validate_runtime_init_functional(
            rows, {"images": {}}, "runtime-init-functional.json"
        )
        go_crypto = next(
            row for row in rows
            if row["runtime"] == "go" and row["mode"] == "crypto"
        )
        go_crypto["expected"][-1][1] = "asset"
        go_crypto["result"][-1][1] = "asset"
        with self.assertRaisesRegex(
            artifact_contract.ContractError, "canonical expected result"
        ):
            artifact_contract.validate_runtime_init_functional(
                rows, {"images": {}}, "runtime-init-functional.json"
            )


class CryptoStressContractTests(unittest.TestCase):
    IMAGE = "sha256:" + "1" * 64
    RUN_ID = "20261010T040000Z-abcdef123456"
    PRODUCER_PID = 123
    BASE_NS = int(dt.datetime(2026, 10, 10, 4, tzinfo=dt.timezone.utc).timestamp()) * 1_000_000_000

    def stamp(self, offset):
        value = self.BASE_NS + offset
        seconds, nanos = divmod(value, 1_000_000_000)
        rendered = dt.datetime.fromtimestamp(seconds, dt.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S"
        )
        return rendered + f".{nanos:09d}Z", value

    def label_command(self, filters, ids=()):
        values = list(ids)
        return {
            "filters": list(filters),
            "returncode": 0,
            "stdout": "".join(value + "\n" for value in values),
            "stderr": "",
            "error": None,
            "timeout_seconds": 30,
            "container_ids": values,
            "pass": True,
        }

    def command_record(self, stdout, target=None):
        value = {
            "returncode": 0,
            "stdout": stdout,
            "stderr": "",
            "error": None,
            "timeout_seconds": 30,
            "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
        }
        if target is not None:
            value = {"target": target, **value}
        return value

    def raw_inspect(self, container, name, batch, host_pid, host_port):
        return {
            "Id": container,
            "Name": "/" + name,
            "Image": self.IMAGE,
            "RestartCount": 0,
            "Config": {
                "Image": self.IMAGE,
                "Cmd": [
                    "start", "--main-service",
                    "/app/functions/runtime-init/main",
                ],
                "Labels": {
                    stress.PROBE_LABEL_KEY: stress.PROBE_LABEL_VALUE,
                    stress.RUN_LABEL_KEY: self.RUN_ID,
                    stress.BATCH_LABEL_KEY: str(batch),
                },
                "Env": ["EDGE_RUNTIME_LOOPBACK_POLICY=required"],
            },
            "HostConfig": {
                "Init": True,
                "NanoCpus": 2_000_000_000,
                "Memory": 1024 * 1024 * 1024,
                "PidsLimit": 256,
                "CapAdd": ["NET_ADMIN"],
            },
            "Mounts": [{
                "Type": "bind",
                "Source": str(stress.FUNCTIONS_MOUNT),
                "Destination": "/app/functions",
                "Mode": "ro",
                "RW": False,
            }],
            "NetworkSettings": {"Ports": {"9000/tcp": [{
                "HostIp": "127.0.0.1", "HostPort": str(host_port),
            }]}},
            "State": {
                "Running": True,
                "OOMKilled": False,
                "Restarting": False,
                "Pid": host_pid,
                "ExitCode": 0,
                "Error": "",
            },
        }

    def inspect_command(self, container, name, batch, host_pid, host_port):
        stdout = json.dumps([
            self.raw_inspect(container, name, batch, host_pid, host_port)
        ])
        return self.command_record(stdout, container)

    def inventory(self, offset, ids=()):
        observed_at, observed_at_ns = self.stamp(offset)
        values = list(ids)
        return {
            "label": stress.LABEL_PROBE,
            "observed_at": observed_at,
            "observed_at_ns": observed_at_ns,
            "command": self.label_command([stress.LABEL_PROBE], values),
            "container_ids": values,
        }

    def stable_sweep(self, scope, filters, first_offset):
        observations = []
        for attempt in range(1, stress.SWEEP_REQUIRED_EMPTY_OBSERVATIONS + 1):
            observed_at, observed_at_ns = self.stamp(
                first_offset + (attempt - 1) * 100_000_000
            )
            observations.append({
                "attempt": attempt,
                "observed_at": observed_at,
                "observed_at_ns": observed_at_ns,
                "inventory": self.label_command(filters),
            })
        return {
            "scope": scope,
            "filters": list(filters),
            "max_observations": stress.SWEEP_MAX_OBSERVATIONS,
            "required_empty_observations": stress.SWEEP_REQUIRED_EMPTY_OBSERVATIONS,
            "minimum_span_ns": stress.SWEEP_MIN_SPAN_NS,
            "observations": observations,
            "cleanup_verification": None,
            "residue_container_ids": [],
            "residue_cleanups": [],
            "residue_found": False,
            "stable_empty": True,
            "cleanup_succeeded": True,
            "pass": True,
        }

    def absence(self, target_type, target):
        return {
            "target_type": target_type,
            "target": target,
            "returncode": 1,
            "stdout": "",
            "stderr": f"Error: No such object: {target}\n",
            "error": None,
            "timeout_seconds": 30,
            "error_kind": "no-such-container",
            "absent": True,
        }

    def report(self):
        wanted = runtime_contract.expected("crypto")
        batches = []
        trials = []
        for number in range(1, 17):
            base = number * 2_000_000
            container = f"{number:064x}"
            name = f"go-edge-init-crypto-{self.PRODUCER_PID}-abcdef123456-{number:02d}"
            host_pid = 1000 + number
            started_at, started_at_ns = self.stamp(base)
            inspect_at, inspect_at_ns = self.stamp(base + 100)
            samples = []
            ready_at, ready_at_ns = self.stamp(base + 200)
            samples.append({
                "observed_at": ready_at,
                "observed_at_ns": ready_at_ns,
                "phase": "readiness",
                "trial": None,
                "host_pid": host_pid,
                "state_inspect": self.inspect_command(
                    container, name, number, host_pid, 30000 + number
                ),
                "top_returncode": 0,
                "top_stdout": "PID\n" + "\n".join(
                    str(host_pid + value) for value in range(5)
                ) + "\n",
                "top_stderr": "",
                "top_error": None,
                "top_timeout_seconds": 30,
                "process_count_source": "docker top -eo pid",
                "process_pids": [host_pid + value for value in range(5)],
                "process_count": 5,
                "running": True,
                "oom_killed": False,
                "restarting": False,
                "restart_count": 0,
            })
            first_trial = ((number - 1) * 8) + 1
            for offset in range(8):
                trial_number = first_trial + offset
                nonce = f"{self.RUN_ID}-trial-{trial_number:03d}"
                instance = str(uuid.UUID(int=trial_number, version=4))
                trial_started, trial_started_ns = self.stamp(base + 300 + offset * 100)
                trial_finished, trial_finished_ns = self.stamp(base + 320 + offset * 100)
                result = copy.deepcopy(wanted) + [
                    ["trial-nonce", nonce], ["instance-id", instance],
                ]
                body = json.dumps(result)
                trials.append({
                    "trial": trial_number,
                    "batch": number,
                    "nonce": nonce,
                    "instance_id": instance,
                    "image": self.IMAGE,
                    "started_at": trial_started,
                    "started_at_ns": trial_started_ns,
                    "finished_at": trial_finished,
                    "finished_at_ns": trial_finished_ns,
                    "request_url": (
                        f"http://127.0.0.1:{30000 + number}/crypto?trial={nonce}"
                    ),
                    "status": 200,
                    "body": body,
                    "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
                    "result": result,
                    "expected": copy.deepcopy(wanted),
                    "pass": True,
                })
                sample_at, sample_at_ns = self.stamp(base + 350 + offset * 100)
                process_count = 5 + ((offset + 1) % 3)
                process_pids = [host_pid + value for value in range(process_count)]
                samples.append({
                    "observed_at": sample_at,
                    "observed_at_ns": sample_at_ns,
                    "phase": "trial",
                    "trial": trial_number,
                    "host_pid": host_pid,
                    "state_inspect": self.inspect_command(
                        container, name, number, host_pid, 30000 + number
                    ),
                    "top_returncode": 0,
                    "top_stdout": "PID\n" + "\n".join(
                        str(value) for value in process_pids
                    ) + "\n",
                    "top_stderr": "",
                    "top_error": None,
                    "top_timeout_seconds": 30,
                    "process_count_source": "docker top -eo pid",
                    "process_pids": process_pids,
                    "process_count": process_count,
                    "running": True,
                    "oom_killed": False,
                    "restarting": False,
                    "restart_count": 0,
                })
            final_at, final_at_ns = self.stamp(base + 1100)
            cleanup_at, cleanup_at_ns = self.stamp(base + 1200)
            finished_at, finished_at_ns = self.stamp(base + 1300)
            batches.append({
                "batch": number,
                "run_id": self.RUN_ID,
                "producer_pid": self.PRODUCER_PID,
                "name": name,
                "first_trial": first_trial,
                "scheduled_trials": 8,
                "started_at": started_at,
                "started_at_ns": started_at_ns,
                "finished_at": finished_at,
                "finished_at_ns": finished_at_ns,
                "container_id": container,
                "image": self.IMAGE,
                "launch": self.command_record(container + "\n"),
                "launch_recovery": {
                    "attempted": False,
                    "attempts": [],
                    "container_id": None,
                    "pass": True,
                },
                "inspect": {
                    "observed_at": inspect_at,
                    "observed_at_ns": inspect_at_ns,
                    "inspect_command": self.inspect_command(
                        container, name, number, host_pid, 30000 + number
                    ),
                    "container_id": container,
                    "name": "/" + name,
                    "image_id": self.IMAGE,
                    "config_image": self.IMAGE,
                    "command": [
                        "start", "--main-service",
                        "/app/functions/runtime-init/main",
                    ],
                    "init": True,
                    "labels": {
                        stress.PROBE_LABEL_KEY: stress.PROBE_LABEL_VALUE,
                        stress.RUN_LABEL_KEY: self.RUN_ID,
                        stress.BATCH_LABEL_KEY: str(number),
                    },
                    "environment": {"EDGE_RUNTIME_LOOPBACK_POLICY": "required"},
                    "mount": {
                        "type": "bind",
                        "source": str(stress.FUNCTIONS_MOUNT),
                        "destination": "/app/functions",
                        "mode": "ro",
                        "rw": False,
                    },
                    "port": {
                        "container_port": "9000/tcp",
                        "host_ip": "127.0.0.1",
                        "host_port": str(30000 + number),
                    },
                    "limits": {
                        "nano_cpus": 2_000_000_000,
                        "memory_bytes": 1024 * 1024 * 1024,
                        "pids_limit": 256,
                        "cap_add": ["NET_ADMIN"],
                    },
                    "state": {
                        "running": True,
                        "oom_killed": False,
                        "restarting": False,
                        "pid": host_pid,
                        "exit_code": 0,
                        "error": "",
                        "restart_count": 0,
                    },
                },
                "readiness_attempts": 1,
                "pid_samples": samples,
                "final_state": {
                    "observed_at": final_at,
                    "observed_at_ns": final_at_ns,
                    "inspect_command": self.inspect_command(
                        container, name, number, host_pid, 30000 + number
                    ),
                    "running": True,
                    "oom_killed": False,
                    "restarting": False,
                    "pid": host_pid,
                    "exit_code": 0,
                    "error": "",
                    "restart_count": 0,
                },
                "logs": "\0",
                "logs_stdout": "",
                "logs_stderr": "",
                "logs_returncode": 0,
                "logs_error": None,
                "logs_timeout_seconds": 30,
                "logs_sha256": hashlib.sha256(b"\0").hexdigest(),
                "unexpected_log_lines": [],
                "cleanup": {
                    "target_container_id": container,
                    "target_name": name,
                    "rm_returncode": 0,
                    "rm_stdout": container + "\n",
                    "rm_stderr": "",
                    "rm_error": None,
                    "rm_timeout_seconds": 30,
                    "id_absence": self.absence("container-id", container),
                    "name_absence": self.absence("container-name", name),
                    "label_absence": self.label_command([
                        stress.LABEL_PROBE,
                        stress.RUN_LABEL_KEY + "=" + self.RUN_ID,
                        stress.BATCH_LABEL_KEY + "=" + str(number),
                    ]),
                    "finished_at": cleanup_at,
                    "finished_at_ns": cleanup_at_ns,
                    "pass": True,
                },
                "pass": True,
            })
        started_at, started_at_ns = self.stamp(0)
        finished_at, finished_at_ns = self.stamp(4_200_000_000)
        run_filters = [
            stress.LABEL_PROBE,
            stress.RUN_LABEL_KEY + "=" + self.RUN_ID,
        ]
        return {
            "schema": "go-edge-runtime-init-crypto-stress-v3",
            "status": "passed",
            "run_id": self.RUN_ID,
            "producer_pid": self.PRODUCER_PID,
            "interrupted_by": None,
            "started_at": started_at,
            "started_at_ns": started_at_ns,
            "finished_at": finished_at,
            "finished_at_ns": finished_at_ns,
            "image": self.IMAGE,
            "image_inspect": self.command_record(
                json.dumps([{"Id": self.IMAGE}])
            ),
            "policy": {
                "trials": 128,
                "batch_size": 8,
                "batches": 16,
                "pid_samples_per_batch": 9,
                "cpus": 2,
                "memory_bytes": 1024 * 1024 * 1024,
                "pids_limit": 256,
                "readiness_deadline_seconds": 15,
                "request_timeout_seconds": 30,
                "command_timeout_seconds": 30,
                "recovery_attempts": 20,
                "recovery_interval_milliseconds": 100,
                "sweep_max_observations": 40,
                "sweep_required_empty_observations": 20,
                "sweep_minimum_span_ns": 1_800_000_000,
                "process_count_source": "docker top -eo pid",
                "loopback_policy": "required",
                "container_init": True,
                "probe_label": stress.LABEL_PROBE,
            },
            "source_sha256": {},
            "initial_inventory": self.inventory(10),
            "initial_residue_cleanup": [],
            "batches": batches,
            "trials": trials,
            "summary": {
                "scheduled": 128,
                "executed": 128,
                "passed": 128,
                "failed": 0,
                "asset_after_await": 0,
                "unique_nonces": 128,
                "unique_instances": 128,
                "pid_samples": 144,
                "pid_high_water": 7,
                "unexpected_log_lines": 0,
            },
            "final_sweep": self.stable_sweep("run", run_filters, 100_000_000),
            "final_inventory": self.stable_sweep(
                "global", [stress.LABEL_PROBE], 2_100_000_000
            ),
        }

    def manifest(self):
        return {"images": {"go": {"id": self.IMAGE}}}

    def validate(self, report):
        artifact_contract.validate_runtime_init_crypto_stress(
            report, self.manifest(), "runtime-init-crypto-stress.json"
        )

    def test_exact_128_trial_fresh_batch_contract_passes(self):
        report = self.report()
        self.validate(report)
        self.assertTrue(stress.report_time_evidence_passes(report))
        self.assertEqual(
            sorted(report),
            artifact_contract.REGISTRY["artifacts"][
                "runtime-init-crypto-stress.json"
            ]["top_keys"],
        )
        self.assertEqual(stress.summarize(report), report["summary"])
        self.assertEqual(stress.TRIALS, 128)
        self.assertEqual(stress.BATCH_SIZE, 8)
        self.assertLessEqual(stress.BATCH_SIZE, 10)
        registry = artifact_contract.REGISTRY["artifacts"][
            "runtime-init-crypto-stress.json"
        ]
        self.assertEqual(registry["schema_version"], 3)
        self.assertEqual(
            registry["stable_inventory_min_span_ns"], stress.SWEEP_MIN_SPAN_NS
        )

    def test_producer_time_gate_matches_strict_batch_and_sweep_order(self):
        report = self.report()
        self.assertTrue(stress.report_time_evidence_passes(report))
        report["batches"][1].update({
            "started_at": report["batches"][0]["finished_at"],
            "started_at_ns": report["batches"][0]["finished_at_ns"],
        })
        self.assertFalse(stress.report_time_evidence_passes(report))

        report = self.report()
        observation = report["final_sweep"]["observations"][1]
        previous = report["final_sweep"]["observations"][0]
        observation.update({
            "observed_at": previous["observed_at"],
            "observed_at_ns": previous["observed_at_ns"],
        })
        self.assertFalse(stress.report_time_evidence_passes(report))

    def test_validator_enforces_v3_stable_sweep_schema_and_time_window(self):
        def shorten_window(value):
            first = value["final_sweep"]["observations"][0]["observed_at_ns"]
            for index, observation in enumerate(
                value["final_sweep"]["observations"]
            ):
                observed_at_ns = first + index * 90_000_000
                observation.update({
                    "observed_at": stress.render_event_time(observed_at_ns),
                    "observed_at_ns": observed_at_ns,
                })

        cases = (
            (
                lambda value: value.__setitem__(
                    "schema", "go-edge-runtime-init-crypto-stress-v2"
                ),
                "schema/status",
            ),
            (
                lambda value: value["final_sweep"].__setitem__(
                    "max_observations", True
                ),
                "observation bound",
            ),
            (shorten_window, "observation span"),
            (
                lambda value: value["final_inventory"].__setitem__(
                    "cleanup_verification", {}
                ),
                "unexpected cleanup verification",
            ),
            (
                lambda value: value["final_sweep"][
                    "residue_container_ids"
                ].append("a" * 64),
                "residue",
            ),
        )
        for mutate, message in cases:
            with self.subTest(message=message):
                report = self.report()
                mutate(report)
                with self.assertRaisesRegex(
                    artifact_contract.ContractError, message
                ):
                    self.validate(report)

    def test_asset_after_await_is_rejected_even_with_forged_summary(self):
        report = self.report()
        row = report["trials"][63]
        row["result"][len(runtime_contract.expected("crypto")) - 1][1] = "asset"
        row["body"] = json.dumps(row["result"])
        row["body_sha256"] = hashlib.sha256(row["body"].encode()).hexdigest()
        row["pass"] = False
        report["summary"].update({"passed": 127, "failed": 1, "asset_after_await": 1})
        with self.assertRaisesRegex(
            artifact_contract.ContractError, "boundary result"
        ):
            self.validate(report)

    def test_reused_instance_is_rejected_even_with_forged_summary(self):
        report = self.report()
        repeated = report["trials"][0]["instance_id"]
        report["trials"][1]["instance_id"] = repeated
        report["trials"][1]["result"][-1][1] = repeated
        report["summary"]["unique_instances"] = 127
        with self.assertRaisesRegex(
            artifact_contract.ContractError, "duplicate/invalid instance UUID"
        ):
            self.validate(report)

    def test_wrong_or_reused_nonce_is_rejected(self):
        report = self.report()
        repeated = report["trials"][0]["nonce"]
        report["trials"][1]["nonce"] = repeated
        report["trials"][1]["result"][-2][1] = repeated
        report["summary"]["unique_nonces"] = 127
        with self.assertRaisesRegex(
            artifact_contract.ContractError, "identity/nonce"
        ):
            self.validate(report)

    def test_old_probe_residue_is_rejected_even_with_consistent_inventory(self):
        report = self.report()
        old = "f" * 64
        report["initial_inventory"] = self.inventory(10, [old])
        with self.assertRaisesRegex(artifact_contract.ContractError, "initial residue"):
            self.validate(report)

    def test_abnormal_log_is_rejected_even_when_hash_is_synchronized(self):
        report = self.report()
        text = "fatal error: runtime crash\n"
        batch = report["batches"][0]
        batch["logs_stdout"] = text
        batch["logs"] = text + "\0"
        batch["logs_sha256"] = hashlib.sha256(batch["logs"].encode()).hexdigest()
        with self.assertRaisesRegex(
            artifact_contract.ContractError, "unexpected log lines"
        ):
            self.validate(report)

    def test_name_and_time_order_mismatches_are_rejected(self):
        for mutate, message in (
            (
                lambda value: value["batches"][0].__setitem__(
                    "name", "go-edge-init-crypto-999-abcdef123456-01"
                ),
                "name binding",
            ),
            (
                lambda value: value["batches"][1].update({
                    "started_at": value["batches"][0]["finished_at"],
                    "started_at_ns": value["batches"][0]["finished_at_ns"],
                }),
                "ordered time window",
            ),
        ):
            with self.subTest(message=message):
                report = self.report()
                mutate(report)
                with self.assertRaisesRegex(artifact_contract.ContractError, message):
                    self.validate(report)

    def test_oom_log_failure_and_pid_summary_forgery_are_rejected(self):
        for mutate, message in (
            (
                lambda value: value["batches"][0]["final_state"].__setitem__(
                    "oom_killed", True
                ),
                "running/OOM/restarting",
            ),
            (
                lambda value: value["batches"][0].__setitem__(
                    "logs_returncode", 1
                ),
                "logs command result",
            ),
            (
                lambda value: value["summary"].__setitem__("pid_high_water", 1),
                "summary recomputation",
            ),
        ):
            with self.subTest(message=message):
                report = self.report()
                mutate(report)
                with self.assertRaisesRegex(artifact_contract.ContractError, message):
                    self.validate(report)

    def test_raw_docker_top_evidence_is_recomputed(self):
        report = self.report()
        sample = report["batches"][0]["pid_samples"][0]
        sample["top_stdout"] += "999999\n"
        with self.assertRaisesRegex(
            artifact_contract.ContractError, "raw PID binding"
        ):
            self.validate(report)

    def test_cleanup_residue_and_log_hash_drift_are_rejected(self):
        for mutate, message in (
            (
                lambda value: value["batches"][0]["cleanup"]["label_absence"][
                    "container_ids"
                ].append("a" * 64),
                "ID binding",
            ),
            (
                lambda value: value["batches"][0].__setitem__(
                    "logs_sha256", "0" * 64
                ),
                "logs hash",
            ),
        ):
            with self.subTest(message=message):
                report = self.report()
                mutate(report)
                with self.assertRaisesRegex(artifact_contract.ContractError, message):
                    self.validate(report)

    def test_cleanup_target_and_typed_absence_are_bound(self):
        for mutate, message in (
            (
                lambda value: value["batches"][0]["cleanup"].__setitem__(
                    "target_container_id", "e" * 64
                ),
                "cleanup target",
            ),
            (
                lambda value: value["batches"][0]["cleanup"]["id_absence"].update({
                    "stderr": "permission denied\n", "error_kind": None,
                }),
                "typed absence",
            ),
            (
                lambda value: value["batches"][0]["cleanup"]["id_absence"].update({
                    "stdout": "[]\n",
                    "stderr": (
                        "permission denied\nError: No such object: "
                        + value["batches"][0]["container_id"] + "\n"
                    ),
                }),
                "typed absence",
            ),
        ):
            with self.subTest(message=message):
                report = self.report()
                mutate(report)
                with self.assertRaisesRegex(artifact_contract.ContractError, message):
                    self.validate(report)

    def test_inspect_init_and_final_inventory_command_are_enforced(self):
        for mutate, message in (
            (
                lambda value: value["batches"][0]["inspect"].__setitem__(
                    "init", False
                ),
                "command/init",
            ),
            (
                lambda value: value["final_inventory"]["observations"][0][
                    "inventory"
                ].update({"returncode": 1, "pass": False}),
                "command result",
            ),
        ):
            with self.subTest(message=message):
                report = self.report()
                mutate(report)
                with self.assertRaisesRegex(artifact_contract.ContractError, message):
                    self.validate(report)

    def test_probe_inventory_requests_full_ids_and_binds_raw_output(self):
        container = "a" * 64
        observed = []

        def command(*arguments):
            observed.append(arguments)
            return stress.CommandResult(
                0, container + "\n", "", None, 30
            )

        with mock.patch.object(stress, "run", side_effect=command):
            evidence = stress.label_inventory(stress.LABEL_PROBE)
        self.assertEqual(
            observed,
            [("ps", "-aq", "--no-trunc", "--filter", "label=" + stress.LABEL_PROBE)],
        )
        self.assertTrue(evidence["pass"])
        self.assertEqual(evidence["container_ids"], [container])

    def test_probe_typed_absence_rejects_unrelated_nonzero_errors(self):
        target = "a" * 64
        denied = stress.CommandResult(1, "", "permission denied\n", None, 30)
        missing = stress.CommandResult(
            1, "[]\n", f"Error: No such object: {target}\n", None, 30
        )
        with mock.patch.object(stress, "run", return_value=denied):
            self.assertFalse(stress.typed_absence("container-id", target)["absent"])
        with mock.patch.object(stress, "run", return_value=missing):
            evidence = stress.typed_absence("container-id", target)
        self.assertTrue(evidence["absent"])
        self.assertEqual(evidence["error_kind"], "no-such-container")
        for forged in (
            stress.CommandResult(
                1, "invented\n", f"Error: No such object: {target}\n", None, 30,
            ),
            stress.CommandResult(
                1, "[]\n",
                (
                    "permission denied\n"
                    f"Error: No such object: {target}\n"
                ),
                None, 30,
            ),
        ):
            with self.subTest(forged=forged), mock.patch.object(
                stress, "run", return_value=forged
            ):
                self.assertFalse(
                    stress.typed_absence("container-id", target)["absent"]
                )

    def test_contract_accepts_current_docker_empty_inspect_array_only(self):
        report = self.report()
        for batch in report["batches"]:
            for key in ("id_absence", "name_absence"):
                batch["cleanup"][key]["stdout"] = "[]\n"
        self.validate(report)
        report["batches"][0]["cleanup"]["id_absence"]["stdout"] = "[{}]\n"
        with self.assertRaisesRegex(
            artifact_contract.ContractError, "command streams"
        ):
            self.validate(report)

    def test_integer_fields_reject_bool_substitutions(self):
        cases = (
            (
                lambda value: value["batches"][0].__setitem__("batch", True),
                "schedule",
            ),
            (
                lambda value: value["batches"][0]["launch"].__setitem__(
                    "returncode", True
                ),
                "return code",
            ),
            (
                lambda value: value["batches"][0]["pid_samples"][0].__setitem__(
                    "restart_count", False
                ),
                "health",
            ),
            (
                lambda value: value["summary"].__setitem__("scheduled", True),
                "summary recomputation",
            ),
        )
        for mutate, message in cases:
            with self.subTest(message=message):
                report = self.report()
                mutate(report)
                with self.assertRaisesRegex(artifact_contract.ContractError, message):
                    self.validate(report)

    def test_timeout_and_recovery_evidence_are_release_gated(self):
        cases = (
            (
                lambda value: value["batches"][0]["launch"].update({
                    "returncode": None, "error": "CommandTimeout",
                }),
                "return code",
            ),
            (
                lambda value: value["batches"][0].update({
                    "logs_error": "CommandTimeout", "logs_returncode": None,
                }),
                "logs command result",
            ),
            (
                lambda value: value["batches"][0]["launch_recovery"].update({
                    "attempted": True,
                }),
                "unexpected launch recovery",
            ),
            (
                lambda value: value["final_sweep"]["observations"][0][
                    "inventory"
                ].update({"error": "CommandTimeout", "returncode": None}),
                "command result",
            ),
        )
        for mutate, message in cases:
            with self.subTest(message=message):
                report = self.report()
                mutate(report)
                with self.assertRaisesRegex(artifact_contract.ContractError, message):
                    self.validate(report)

    def test_log_patterns_and_cross_stream_repartition_are_rejected(self):
        for text in (
            "thread panicked at src/main.rs:7",
            "Uncaught TypeError: bad worker",
            "uncaughtException in worker",
            "runtime failed while starting",
            "worker bootstrap failure",
            "failed to boot worker",
        ):
            with self.subTest(text=text):
                self.assertTrue(stress.unexpected_log_lines(text + "\n", ""))
        report = self.report()
        batch = report["batches"][0]
        batch["logs_stdout"] = "panic"
        batch["logs_stderr"] = "ked at src/lib.rs:9\n"
        batch["logs"] = batch["logs_stdout"] + "\0" + batch["logs_stderr"]
        batch["logs_sha256"] = hashlib.sha256(batch["logs"].encode()).hexdigest()
        with self.assertRaisesRegex(
            artifact_contract.ContractError, "unexpected log lines"
        ):
            self.validate(report)

    def test_raw_inspect_evidence_cannot_be_rehashed_around_identity(self):
        report = self.report()
        command = report["batches"][0]["inspect"]["inspect_command"]
        raw = json.loads(command["stdout"])
        raw[0]["Name"] = "/forged"
        command["stdout"] = json.dumps(raw)
        command["stdout_sha256"] = hashlib.sha256(
            command["stdout"].encode()
        ).hexdigest()
        with self.assertRaisesRegex(
            artifact_contract.ContractError, "raw identity binding"
        ):
            self.validate(report)

    def test_run_reports_subprocess_timeout_without_raising(self):
        timeout = subprocess.TimeoutExpired(
            ["docker", "ps"], 30, output="partial", stderr="slow"
        )
        with mock.patch.object(stress.subprocess, "run", side_effect=timeout):
            result = stress.run("ps")
        self.assertIsNone(result.returncode)
        self.assertEqual(result.error, "CommandTimeout")
        self.assertEqual(result.timeout_seconds, 30)
        self.assertEqual(result.stdout, "partial")
        self.assertEqual(result.stderr, "slow")

    def test_event_time_is_monotonic_when_wall_or_monotonic_samples_repeat(self):
        saved = (
            stress._EVENT_WALL_BASE_NS,
            stress._EVENT_MONOTONIC_BASE_NS,
            stress._LAST_EVENT_NS,
        )
        try:
            stress._EVENT_WALL_BASE_NS = None
            stress._EVENT_MONOTONIC_BASE_NS = None
            stress._LAST_EVENT_NS = None
            with mock.patch.object(
                stress.time, "time_ns", return_value=1_000
            ), mock.patch.object(
                stress.time, "monotonic_ns", side_effect=[100, 100, 99]
            ):
                values = [stress.event_time()[1] for _ in range(3)]
            self.assertEqual(values, [1_000, 1_001, 1_002])
        finally:
            (
                stress._EVENT_WALL_BASE_NS,
                stress._EVENT_MONOTONIC_BASE_NS,
                stress._LAST_EVENT_NS,
            ) = saved

    def test_image_and_container_inspect_reject_noncanonical_success(self):
        image_stdout = json.dumps([{"Id": self.IMAGE}])
        cases = (
            stress.CommandResult(False, image_stdout, "", None, 30),
            stress.CommandResult(0, image_stdout, "warning\n", None, 30),
            stress.CommandResult(
                0, json.dumps([{"Id": self.IMAGE}, {"Id": self.IMAGE}]),
                "", None, 30,
            ),
            stress.CommandResult(
                0, '[{"Id":"' + self.IMAGE + '","Id":"' + self.IMAGE + '"}]',
                "", None, 30,
            ),
        )
        for result in cases:
            with self.subTest(result=result), mock.patch.object(
                stress, "run", return_value=result
            ):
                with self.assertRaises(RuntimeError):
                    stress.inspect_image(self.IMAGE)

        container = "a" * 64
        raw = self.raw_inspect(container, "bound-name", 1, 1234, 30123)
        with mock.patch.object(
            stress, "run", return_value=stress.CommandResult(
                0, json.dumps([raw]), "warning\n", None, 30
            )
        ), self.assertRaises(RuntimeError):
            stress.inspect_container(container)

    def test_inspect_evidence_rejects_boolean_integer_aliases(self):
        container = "a" * 64
        name = f"go-edge-init-crypto-{self.PRODUCER_PID}-abcdef123456-01"
        mutations = (
            lambda raw: raw["HostConfig"].__setitem__("Init", 1),
            lambda raw: raw["Mounts"][0].__setitem__("RW", 0),
            lambda raw: raw["State"].__setitem__("Running", 1),
            lambda raw: raw["NetworkSettings"]["Ports"]["9000/tcp"][0].__setitem__(
                "HostPort", "030123"
            ),
        )
        for mutate in mutations:
            raw = self.raw_inspect(container, name, 1, 1234, 30123)
            mutate(raw)
            with self.subTest(raw=raw), self.assertRaises(RuntimeError):
                stress.inspect_evidence(
                    raw, {"target": container}, container, name,
                    self.IMAGE, self.RUN_ID, 1,
                )

    def test_pid_sample_rejects_noncanonical_top_and_raw_state(self):
        container = "a" * 64
        name = "bound-name"
        base = self.raw_inspect(container, name, 1, 1234, 30123)
        initial_state = stress.state_snapshot(base)
        cases = (
            (copy.deepcopy(base), "PID\n1234\n", "warning\n"),
            (copy.deepcopy(base), "PID\n1234\n1234\n", ""),
            (copy.deepcopy(base), "PID\n9999\n", ""),
            (copy.deepcopy(base), "PID\n1234\n", ""),
        )
        cases[-1][0]["State"]["Error"] = "worker failed"
        for raw, stdout, stderr in cases:
            with self.subTest(stdout=stdout, stderr=stderr, state=raw["State"]), mock.patch.object(
                stress, "inspect_container", return_value=(raw, {"target": container})
            ), mock.patch.object(
                stress, "run", return_value=stress.CommandResult(
                    0, stdout, stderr, None, 30
                )
            ), self.assertRaises(RuntimeError):
                stress.pid_sample(
                    container, "readiness", None, initial_state
                )

    def test_cleanup_rejects_success_with_stderr(self):
        container = "a" * 64
        absence = {"absent": True}
        remaining = self.label_command([
            stress.LABEL_PROBE,
            stress.RUN_LABEL_KEY + "=" + self.RUN_ID,
            stress.BATCH_LABEL_KEY + "=1",
        ])
        with mock.patch.object(
            stress, "run", return_value=stress.CommandResult(
                0, container + "\n", "warning\n", None, 30
            )
        ), mock.patch.object(
            stress, "typed_absence", return_value=absence
        ), mock.patch.object(
            stress, "label_inventory", return_value=remaining
        ):
            evidence = stress.cleanup(
                container, "bound-name",
                stress.RUN_LABEL_KEY + "=" + self.RUN_ID,
                stress.BATCH_LABEL_KEY + "=1",
            )
        self.assertFalse(evidence["pass"])

    def test_launch_recovery_requires_matching_name_and_stable_labels(self):
        container = "a" * 64
        name = "bound-name"
        run_label = stress.RUN_LABEL_KEY + "=" + self.RUN_ID
        batch_label = stress.BATCH_LABEL_KEY + "=1"
        raw = self.raw_inspect(container, name, 1, 1234, 30123)
        raw["Name"] = "/" + name
        name_result = stress.CommandResult(
            0, json.dumps([raw]), "", None, 30
        )
        list_result = stress.CommandResult(0, "", "", None, 30)
        with mock.patch.object(
            stress, "run", side_effect=[name_result, list_result]
        ):
            evidence = stress.recover_container_id(name, run_label, batch_label)
        self.assertTrue(evidence["pass"])
        self.assertEqual(evidence["container_id"], container)

        raw["Config"]["Labels"][stress.RUN_LABEL_KEY] = "another-run"
        mismatched = stress.CommandResult(
            0, json.dumps([raw]), "", None, 30
        )
        with mock.patch.object(stress, "RECOVERY_ATTEMPTS", 1), mock.patch.object(
            stress, "run", side_effect=[mismatched, list_result]
        ), mock.patch.object(stress.time, "sleep"):
            evidence = stress.recover_container_id(name, run_label, batch_label)
        self.assertFalse(evidence["pass"])
        self.assertIsNone(evidence["container_id"])

    def test_uncertain_launch_is_recovered_by_labels_and_cleaned_by_full_id(self):
        container = "a" * 64
        producer_pid = 123
        batch_number = 1
        token = self.RUN_ID.rsplit("-", 1)[1]
        name = f"go-edge-init-crypto-{producer_pid}-{token}-{batch_number:02d}"
        raw = self.raw_inspect(container, name, batch_number, 1234, 30123)
        missing_id = stress.CommandResult(
            1, "[]\n", f"Error: No such object: {container}\n", None, 30
        )
        missing_name = stress.CommandResult(
            1, "[]\n", f"Error: No such object: {name}\n", None, 30
        )
        outcomes = [
            stress.CommandResult(None, "", "", "CommandTimeout", 30),
            stress.CommandResult(0, json.dumps([raw]), "", None, 30),
            stress.CommandResult(0, container + "\n", "", None, 30),
            stress.CommandResult(0, "", "", None, 30),
            stress.CommandResult(0, container + "\n", "", None, 30),
            missing_id,
            missing_name,
            stress.CommandResult(0, "", "", None, 30),
        ]
        prior_active = dict(stress.ACTIVE_CONTAINERS)
        try:
            stress.ACTIVE_CONTAINERS.clear()
            with mock.patch.object(stress, "run", side_effect=outcomes) as command:
                batch, trials = stress.run_batch(
                    self.IMAGE, self.RUN_ID, producer_pid, batch_number, 1, 8
                )
            self.assertEqual(command.call_count, len(outcomes))
            self.assertEqual(trials, [])
            self.assertEqual(batch["container_id"], container)
            self.assertTrue(batch["launch_recovery"]["pass"])
            self.assertTrue(batch["cleanup"]["pass"])
            self.assertFalse(batch["pass"])
            self.assertEqual(stress.ACTIVE_CONTAINERS, {})
        finally:
            stress.ACTIVE_CONTAINERS.clear()
            stress.ACTIVE_CONTAINERS.update(prior_active)

    def test_run_batch_never_passes_unhealthy_or_pid_drifted_runtime_evidence(self):
        container = "a" * 64
        initial_pid = 1234
        healthy_state = {
            "Running": True,
            "OOMKilled": False,
            "Restarting": False,
            "Pid": initial_pid,
            "ExitCode": 0,
            "Error": "",
        }

        def execute(final_changes=None, restart_count=0, sample_pid=None):
            final_state = copy.deepcopy(healthy_state)
            final_state.update(final_changes or {})
            final_raw = {"State": final_state, "RestartCount": restart_count}
            def inspect_evidence(*_arguments):
                observed_at, observed_at_ns = stress.event_time()
                return {
                    "observed_at": observed_at,
                    "observed_at_ns": observed_at_ns,
                    "port": {"host_port": "30123"},
                    "state": {"pid": initial_pid},
                }

            def sample_evidence(*_arguments):
                observed_at, observed_at_ns = stress.event_time()
                return {
                    "observed_at": observed_at,
                    "observed_at_ns": observed_at_ns,
                    "host_pid": initial_pid if sample_pid is None else sample_pid,
                    "running": True,
                    "oom_killed": False,
                    "restarting": False,
                    "restart_count": 0,
                }

            def cleanup_evidence(*_arguments):
                finished_at, finished_at_ns = stress.event_time()
                return {
                    "finished_at": finished_at,
                    "finished_at_ns": finished_at_ns,
                    "pass": True,
                }

            def request(url, _timeout):
                if url.endswith("/health"):
                    return 200, "ready"
                nonce = url.rsplit("=", 1)[1]
                result = copy.deepcopy(runtime_contract.expected("crypto")) + [
                    ["trial-nonce", nonce], ["instance-id", str(uuid.uuid4())],
                ]
                return 200, json.dumps(result)

            commands = [
                stress.CommandResult(0, container + "\n", "", None, 30),
                stress.CommandResult(0, "", "", None, 30),
            ]
            with mock.patch.object(stress, "run", side_effect=commands), mock.patch.object(
                stress, "inspect_container",
                side_effect=[({}, {"target": container}), (final_raw, {"target": container})],
            ), mock.patch.object(
                stress, "inspect_evidence", side_effect=inspect_evidence,
            ), mock.patch.object(
                stress, "pid_sample", side_effect=sample_evidence,
            ), mock.patch.object(
                stress, "get", side_effect=request,
            ), mock.patch.object(
                stress, "cleanup", side_effect=cleanup_evidence,
            ), mock.patch("builtins.print"):
                return stress.run_batch(
                    self.IMAGE, self.RUN_ID, self.PRODUCER_PID, 1, 1, 1
                )[0]

        prior_signal = stress.INTERRUPTED_BY
        prior_active = dict(stress.ACTIVE_CONTAINERS)
        try:
            stress.INTERRUPTED_BY = None
            stress.ACTIVE_CONTAINERS.clear()
            healthy = execute()
            self.assertTrue(healthy["pass"], healthy)
            cases = (
                ({"OOMKilled": True}, 0, None, "oom"),
                ({"Restarting": True}, 0, None, "restarting"),
                ({}, 1, None, "restart-count"),
                ({"ExitCode": 1}, 0, None, "exit-code"),
                ({"Error": "worker failed"}, 0, None, "state-error"),
                ({"Pid": initial_pid + 1}, 0, None, "final-pid-drift"),
                ({}, 0, initial_pid + 1, "sample-pid-drift"),
            )
            for changes, restart_count, sample_pid, label in cases:
                with self.subTest(label=label):
                    self.assertFalse(
                        execute(changes, restart_count, sample_pid)["pass"]
                    )
        finally:
            stress.INTERRUPTED_BY = prior_signal
            stress.ACTIVE_CONTAINERS.clear()
            stress.ACTIVE_CONTAINERS.update(prior_active)

    def test_final_sweep_cleans_boundary_residue_then_observes_full_empty_window(self):
        container = "a" * 64
        run_label = stress.RUN_LABEL_KEY + "=" + self.RUN_ID

        def inventory(ids=()):
            return self.label_command([stress.LABEL_PROBE, run_label], ids)

        outcomes = (
            [inventory() for _ in range(stress.RECOVERY_ATTEMPTS - 1)]
            + [inventory([container])]
            + [inventory() for _ in range(stress.RECOVERY_ATTEMPTS)]
        )
        counter = 0

        def timestamp():
            nonlocal counter
            value = self.stamp(counter * 100_000_000)
            counter += 1
            return value

        cleanup_evidence = {
            "target_container_id": container,
            "pass": True,
        }
        with mock.patch.object(
            stress, "label_inventory", side_effect=outcomes
        ), mock.patch.object(
            stress, "cleanup_initial_residue", return_value=cleanup_evidence
        ) as cleanup_command, mock.patch.object(
            stress, "event_time", side_effect=timestamp
        ), mock.patch.object(stress.time, "sleep"):
            evidence = stress.final_sweep(self.RUN_ID)
        cleanup_command.assert_called_once_with(container)
        self.assertEqual(len(evidence["observations"]), 40)
        self.assertEqual(evidence["residue_container_ids"], [container])
        self.assertEqual(evidence["residue_cleanups"], [cleanup_evidence])
        self.assertTrue(evidence["stable_empty"])
        self.assertTrue(evidence["cleanup_succeeded"])
        self.assertIsNone(evidence["cleanup_verification"])
        self.assertFalse(evidence["pass"])

    def test_empty_bounded_sweep_produces_release_valid_time_evidence(self):
        run_label = stress.RUN_LABEL_KEY + "=" + self.RUN_ID
        filters = [stress.LABEL_PROBE, run_label]
        empty = [
            self.label_command(filters)
            for _ in range(stress.SWEEP_REQUIRED_EMPTY_OBSERVATIONS)
        ]
        counter = 0

        def timestamp():
            nonlocal counter
            value = self.stamp(counter * 100_000_000)
            counter += 1
            return value

        with mock.patch.object(
            stress, "label_inventory", side_effect=empty
        ), mock.patch.object(
            stress, "event_time", side_effect=timestamp
        ), mock.patch.object(stress.time, "sleep"):
            evidence = stress.final_sweep(self.RUN_ID)
        self.assertTrue(evidence["pass"])
        self.assertEqual(
            stress.passed_sweep_time_bounds(
                evidence, "run", filters
            ),
            (self.BASE_NS, self.BASE_NS + 1_900_000_000),
        )

    def test_final_global_sweep_cleans_residue_in_last_bounded_observation(self):
        container = "b" * 64
        late_container = "c" * 64

        def inventory(ids=()):
            return self.label_command([stress.LABEL_PROBE], ids)

        outcomes = (
            [inventory() for _ in range(stress.SWEEP_MAX_OBSERVATIONS - 1)]
            + [inventory([container]), inventory([late_container])]
            + [inventory() for _ in range(stress.SWEEP_REQUIRED_EMPTY_OBSERVATIONS)]
        )
        counter = 0

        def timestamp():
            nonlocal counter
            offset = (
                counter if counter < stress.SWEEP_MAX_OBSERVATIONS
                else stress.SWEEP_MAX_OBSERVATIONS
                + (counter - stress.SWEEP_MAX_OBSERVATIONS) * 100_000_000
            )
            value = self.stamp(offset)
            counter += 1
            return value

        cleanup_evidence = {
            "target_container_id": container, "pass": True,
        }
        late_cleanup_evidence = {
            "target_container_id": late_container, "pass": True,
        }
        with mock.patch.object(
            stress, "label_inventory", side_effect=outcomes
        ), mock.patch.object(
            stress, "cleanup_initial_residue",
            side_effect=[cleanup_evidence, late_cleanup_evidence]
        ) as cleanup_command, mock.patch.object(
            stress, "event_time", side_effect=timestamp
        ), mock.patch.object(stress.time, "sleep"):
            evidence = stress.final_global_sweep()
        self.assertEqual(
            cleanup_command.call_args_list,
            [mock.call(container), mock.call(late_container)],
        )
        self.assertEqual(len(evidence["observations"]), 40)
        self.assertEqual(
            evidence["residue_container_ids"], [container, late_container]
        )
        verification = evidence["cleanup_verification"]
        self.assertEqual(len(verification["observations"]), 21)
        self.assertEqual(
            verification["observations"][0]["inventory"]["container_ids"],
            [late_container],
        )
        empty_observations = verification["observations"][1:]
        self.assertEqual(
            len(empty_observations), stress.SWEEP_REQUIRED_EMPTY_OBSERVATIONS
        )
        self.assertTrue(all(
            item["inventory"]["container_ids"] == []
            for item in empty_observations
        ))
        self.assertGreaterEqual(
            empty_observations[-1]["observed_at_ns"]
            - empty_observations[0]["observed_at_ns"],
            stress.SWEEP_MIN_SPAN_NS,
        )
        self.assertTrue(verification["stable_empty"])
        self.assertTrue(verification["cleanup_succeeded"])
        self.assertTrue(verification["pass"])
        self.assertFalse(evidence["stable_empty"])
        self.assertFalse(evidence["pass"])

    def test_probe_crypto_parser_requires_nonce_and_uuid4(self):
        nonce = self.RUN_ID + "-trial-001"
        wanted = copy.deepcopy(runtime_contract.expected("crypto"))
        instance = str(uuid.uuid4())
        result = wanted + [["trial-nonce", nonce], ["instance-id", instance]]
        self.assertEqual(stress.crypto_result(result, nonce), instance)
        result[-2][1] = nonce + "-wrong"
        self.assertIsNone(stress.crypto_result(result, nonce))

    def test_sigterm_best_effort_cleanup_targets_captured_container_id(self):
        container = "a" * 64
        prior_signal = stress.INTERRUPTED_BY
        prior_active = dict(stress.ACTIVE_CONTAINERS)
        try:
            stress.INTERRUPTED_BY = None
            stress.ACTIVE_CONTAINERS.clear()
            stress.ACTIVE_CONTAINERS[container] = "bound-name"
            with mock.patch.object(stress, "run") as command:
                stress.handle_signal(signal.SIGTERM, None)
            command.assert_called_once_with("rm", "-f", container)
            self.assertEqual(stress.INTERRUPTED_BY, "SIGTERM")
        finally:
            stress.INTERRUPTED_BY = prior_signal
            stress.ACTIVE_CONTAINERS.clear()
            stress.ACTIVE_CONTAINERS.update(prior_active)


if __name__ == "__main__":
    unittest.main()

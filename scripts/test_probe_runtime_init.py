#!/usr/bin/env python3
import json
import hashlib
from pathlib import Path
import signal
import tempfile
import time
import unittest
from unittest import mock

from scripts import core_artifact_contract as contract
from scripts import probe_runtime_init as p


class RuntimeInitProbeEvidenceTests(unittest.TestCase):
    def advancing_event_time(self, step_ns=100_000_000):
        clock = [time.time_ns()]

        def advance():
            clock[0] += step_ns
            seconds, nanos = divmod(clock[0], 1_000_000_000)
            rendered = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds))
            return f"{rendered}.{nanos:09d}Z", clock[0]

        return advance

    def inspect_command_value(self, value, container_id):
        stdout = json.dumps([value]) + "\n"
        stderr = ""
        return {
            "command": ["docker", "container", "inspect", container_id],
            "returncode": 0,
            "stdout": stdout,
            "stderr": stderr,
            "error": None,
            "sha256": hashlib.sha256((stdout + "\0" + stderr).encode()).hexdigest(),
        }

    def inspect_value(self, runtime="go"):
        container_id = "a" * 64
        image = "sha256:" + "b" * 64
        name = f"go-edge-runtime-init-{runtime}-1234-abcdef123456"
        labels = {
            p.PROBE_LABEL_KEY: p.PROBE_LABEL_VALUE,
            p.RUN_LABEL_KEY: "20261010T040000Z-abcdef123456",
            p.RUNTIME_LABEL_KEY: runtime,
        }
        go = runtime == "go"
        value = {
            "Id": container_id,
            "Name": "/" + name,
            "Image": image,
            "RestartCount": 0,
            "Config": {
                "Image": image,
                "Labels": labels,
                "Cmd": p.MAIN_COMMAND,
                "Env": (
                    ["PATH=/usr/bin", "EDGE_RUNTIME_LOOPBACK_POLICY=required"]
                    if go else ["PATH=/usr/bin"]
                ),
            },
            "HostConfig": {
                "Init": True,
                "NanoCpus": p.NANO_CPUS,
                "Memory": p.MEMORY_BYTES,
                "PidsLimit": p.PIDS_LIMIT,
                "CapAdd": ["NET_ADMIN"] if go else None,
            },
            "Mounts": [{
                "Type": "bind",
                "Source": str(p.FIXTURE.parent.resolve()),
                "Destination": "/app/functions",
                "Mode": "ro",
                "RW": False,
                "Propagation": "rprivate",
            }],
            "NetworkSettings": {"Ports": {"9000/tcp": [{
                "HostIp": "127.0.0.1", "HostPort": "49152",
            }]}},
            "State": {
                "Status": "running", "Running": True, "Restarting": False,
                "Dead": False, "OOMKilled": False, "Pid": 123,
                "ExitCode": 0, "Error": "",
            },
        }
        return value, container_id, name, image, labels

    def test_inspect_evidence_binds_command_environment_capability_and_state(self):
        value, container_id, name, image, labels = self.inspect_value()
        evidence = p.inspect_evidence(
            value, runtime="go", container_id=container_id, name=name,
            image=image, labels=labels,
            inspect_command=self.inspect_command_value(value, container_id),
        )
        self.assertTrue(evidence["pass"])
        self.assertEqual(evidence["command"], p.MAIN_COMMAND)
        self.assertEqual(evidence["environment"], p.LOOPBACK_ENVIRONMENT)
        self.assertEqual(evidence["limits"]["cap_add"], ["NET_ADMIN"])
        for mutate, mismatch in (
            (lambda item: item["Config"].__setitem__("Cmd", ["start"]), "command"),
            (lambda item: item["Config"].__setitem__("Env", []), "environment"),
            (lambda item: item["HostConfig"].__setitem__("CapAdd", []), "limits"),
            (lambda item: item["State"].__setitem__("OOMKilled", True), "state"),
        ):
            with self.subTest(mismatch=mismatch):
                changed, cid, cname, cimage, clabels = self.inspect_value()
                mutate(changed)
                got = p.inspect_evidence(
                    changed, runtime="go", container_id=cid, name=cname,
                    image=cimage, labels=clabels,
                    inspect_command=self.inspect_command_value(changed, cid),
                )
                self.assertFalse(got["pass"])
                self.assertIn(mismatch, got["mismatches"])

    def test_launch_arguments_apply_production_loopback_policy_only_to_go(self):
        labels = {
            p.PROBE_LABEL_KEY: p.PROBE_LABEL_VALUE,
            p.RUN_LABEL_KEY: "20261010T040000Z-abcdef123456",
            p.RUNTIME_LABEL_KEY: "go",
        }
        go = p.launch_arguments("go", "go-name", labels, "sha256:" + "1" * 64)
        native = p.launch_arguments(
            "native", "native-name", {**labels, p.RUNTIME_LABEL_KEY: "native"},
            "sha256:" + "2" * 64,
        )
        self.assertIn("--init", go)
        self.assertEqual(go[go.index("--cap-add") + 1], "NET_ADMIN")
        self.assertEqual(
            go[go.index("-e") + 1], "EDGE_RUNTIME_LOOPBACK_POLICY=required"
        )
        self.assertNotIn("--cap-add", native)
        self.assertNotIn("-e", native)

    def test_unexpected_log_matcher_rejects_runtime_failures(self):
        self.assertEqual(p.unexpected_log_lines("ready\n", ""), [])
        for line in (
            "panic: bad", "thread 'main' panicked at src/main.rs",
            "fatal error: crash", "out of memory", "oomkill", "oom-killed",
            "oom killed", "segmentation fault",
            "UncaughtException: custom rejection", "runtime failed during boot",
            "worker boot error", "worker bootstrap failure",
            "failed to bootstrap runtime",
        ):
            with self.subTest(line=line):
                self.assertEqual(
                    p.unexpected_log_lines("", line + "\n"),
                    [
                        "stderr:" + line,
                        "stdout+stderr:" + line,
                        "stderr+stdout:" + line,
                    ],
                )

    def test_unexpected_log_matcher_rejects_cross_stream_repartition(self):
        self.assertEqual(
            p.unexpected_log_lines("pan", "icked at worker.rs:1\n"),
            ["stdout+stderr:panicked at worker.rs:1"],
        )

    def test_log_findings_match_validator_for_all_stream_partitions(self):
        samples = (
            ("ready\n", ""),
            ("oom", "kill\n"),
            ("worker boot ", "failure\n"),
            ("Uncaught", "Exception: rejected\n"),
            ("runtime fai", "led\n"),
        )
        for stdout, stderr in samples:
            with self.subTest(stdout=stdout, stderr=stderr):
                self.assertEqual(
                    p.unexpected_log_lines(stdout, stderr),
                    contract.runtime_init_log_findings(stdout, stderr),
                )

    def test_raw_inspect_evidence_preserves_exact_streams_and_hash(self):
        value, container_id, _name, _image, _labels = self.inspect_value()
        stdout = json.dumps([value]) + "\n"
        with mock.patch.object(
            p, "command", return_value=p.CommandResult(0, stdout, "", None),
        ):
            parsed, evidence = p.parse_inspect(container_id)
        self.assertEqual(parsed, value)
        self.assertEqual(
            evidence["command"], ["docker", "container", "inspect", container_id]
        )
        self.assertEqual(evidence["stdout"], stdout)
        self.assertEqual(
            evidence["sha256"], hashlib.sha256((stdout + "\0").encode()).hexdigest()
        )

    def test_absence_accepts_only_exact_docker_allowlist(self):
        target = "a" * 64
        for stdout in ("", "[]\n"):
            good = p.CommandResult(
                1, stdout,
                "Error response from daemon: No such container: " + target + "\n",
                None,
            )
            with mock.patch.object(p, "command", return_value=good):
                evidence = p.absence_evidence("container-id", target)
            self.assertTrue(evidence["pass"])
            self.assertEqual(evidence["error_type"], "NoSuchContainer")
        bad_results = (
            p.CommandResult(2, "[]\n", "Error: No such container: " + target + "\n", None),
            p.CommandResult(1, "[]\nextra\n", "Error: No such container: " + target + "\n", None),
            p.CommandResult(
                1, "[]\n",
                "Error: No such container: " + target + "\npermission denied\n",
                None,
            ),
            p.CommandResult(
                1, "[]\n",
                "Error response from daemon: No such container: " + "b" * 64 + "\n",
                None,
            ),
        )
        for result in bad_results:
            with self.subTest(result=result), mock.patch.object(
                p, "command", return_value=result
            ):
                self.assertFalse(p.absence_evidence("container-id", target)["pass"])

    def test_cleanup_removes_exact_captured_full_id_and_checks_absence(self):
        container_id = "a" * 64
        name = "go-edge-runtime-init-go-1234-abcdef123456"
        labels = {p.PROBE_LABEL_KEY: p.PROBE_LABEL_VALUE}
        calls = []

        def fake(*arguments, timeout=p.COMMAND_TIMEOUT_SECONDS):
            del timeout
            calls.append(arguments)
            if arguments[:2] == ("rm", "-f"):
                return p.CommandResult(0, container_id + "\n", "", None)
            if arguments[:2] == ("container", "inspect"):
                target = arguments[2]
                return p.CommandResult(
                    1, "[]\n",
                    "Error response from daemon: No such container: " + target + "\n",
                    None,
                )
            if arguments[:3] == ("ps", "-aq", "--no-trunc"):
                return p.CommandResult(0, "", "", None)
            raise AssertionError(arguments)

        with mock.patch.object(p, "command", side_effect=fake):
            evidence = p.cleanup_container(container_id, name, labels)
        self.assertTrue(evidence["pass"])
        self.assertEqual(evidence["rm"]["stdout"], container_id + "\n")
        self.assertEqual(calls[0], ("rm", "-f", container_id))

    def test_stable_inventory_cleans_initial_residue_but_fails_gate(self):
        container_id = "c" * 64
        name = "stale-runtime-init"
        labels = p.GLOBAL_LABELS
        active = {container_id: name}

        def fake(*arguments, timeout=p.COMMAND_TIMEOUT_SECONDS):
            del timeout
            if arguments[:3] == ("ps", "-aq", "--no-trunc"):
                stdout = "".join(item + "\n" for item in active)
                return p.CommandResult(0, stdout, "", None)
            if arguments[:2] == ("container", "inspect"):
                target = arguments[2]
                if target in active or target in active.values():
                    cid = target if target in active else next(
                        key for key, value in active.items() if value == target
                    )
                    info = {"Id": cid, "Name": "/" + active[cid]}
                    return p.CommandResult(0, json.dumps([info]) + "\n", "", None)
                return p.CommandResult(
                    1, "[]\n",
                    "Error response from daemon: No such container: " + target + "\n",
                    None,
                )
            if arguments[:2] == ("rm", "-f"):
                cid = arguments[2]
                active.pop(cid, None)
                return p.CommandResult(0, cid + "\n", "", None)
            raise AssertionError(arguments)

        with mock.patch.object(p, "command", side_effect=fake), \
             mock.patch.object(p.time, "sleep"), \
             mock.patch.object(p, "event_time", side_effect=self.advancing_event_time()):
            evidence = p.stabilize_inventory(labels)
        self.assertTrue(evidence["residue_found"])
        self.assertFalse(evidence["pass"])
        self.assertTrue(evidence["cleanup_succeeded"])
        self.assertEqual(evidence["residue_container_ids"], [container_id])
        self.assertEqual(evidence["residue_cleanups"][0]["rm"]["target"], container_id)
        self.assertEqual(active, {})
        self.assertEqual(len(evidence["observations"]), 21)
        self.assertGreaterEqual(evidence["observed_span_ns"], p.INVENTORY_MIN_SPAN_NS)

    def test_stable_inventory_rejects_forged_short_observation_window(self):
        with mock.patch.object(
            p, "command", return_value=p.CommandResult(0, "", "", None)
        ), mock.patch.object(p.time, "sleep"), mock.patch.object(
            p, "event_time", side_effect=self.advancing_event_time(step_ns=1_000_000)
        ):
            evidence = p.stabilize_inventory(p.GLOBAL_LABELS)
        self.assertEqual(len(evidence["observations"]), 21)
        self.assertEqual(evidence["observed_span_ns"], 20_000_000)
        self.assertFalse(evidence["stable_empty"])
        self.assertFalse(evidence["pass"])

    def test_launch_timeout_race_recovers_by_name_then_full_id(self):
        container_id = "d" * 64
        image = "sha256:" + "1" * 64
        active = {}
        removed_targets = []

        def fake(*arguments, timeout=p.COMMAND_TIMEOUT_SECONDS):
            del timeout
            if arguments[0] == "run":
                name = arguments[arguments.index("--name") + 1]
                labels = {}
                for index, value in enumerate(arguments):
                    if value == "--label":
                        key, item = arguments[index + 1].split("=", 1)
                        labels[key] = item
                active[container_id] = {"name": name, "labels": labels}
                return p.CommandResult(None, "", "client timed out\n", "CommandTimeout")
            if arguments[:2] == ("container", "inspect"):
                target = arguments[2]
                for cid, item in active.items():
                    if target in (cid, item["name"]):
                        return p.CommandResult(
                            0, json.dumps([{
                                "Id": cid, "Name": "/" + item["name"],
                                "Image": image,
                                "Config": {
                                    "Image": image, "Labels": item["labels"],
                                    "Cmd": p.MAIN_COMMAND,
                                    "Env": ["EDGE_RUNTIME_LOOPBACK_POLICY=required"],
                                },
                            }]) + "\n",
                            "", None,
                        )
                return p.CommandResult(
                    1, "[]\n",
                    "Error response from daemon: No such container: " + target + "\n",
                    None,
                )
            if arguments[:2] == ("rm", "-f"):
                target = arguments[2]
                removed_targets.append(target)
                active.pop(target, None)
                return p.CommandResult(0, target + "\n", "", None)
            if arguments[:3] == ("ps", "-aq", "--no-trunc"):
                return p.CommandResult(0, "".join(active) + ("\n" if active else ""), "", None)
            raise AssertionError(arguments)

        with mock.patch.object(p, "command", side_effect=fake), \
             mock.patch.object(p.time, "sleep"), \
             mock.patch.object(p, "event_time", side_effect=self.advancing_event_time()), \
             mock.patch("builtins.print"):
            row, functional = p.probe_runtime(
                "go", image,
                "20261010T040000Z-abcdef123456", 1234,
            )
        self.assertFalse(row["pass"])
        self.assertIn("launch failed", row["error"])
        self.assertEqual(functional, [])
        self.assertEqual(row["recovery"]["name_probe"]["outcome"], "present-owned")
        self.assertTrue(row["recovery"]["name_probe"]["owned"])
        self.assertEqual(row["recovery"]["name_cleanup"]["container_id"], container_id)
        self.assertTrue(row["recovery"]["pass"])
        self.assertEqual(removed_targets, [container_id])
        self.assertEqual(active, {})

    def test_launch_recovery_never_removes_unowned_same_name_container(self):
        container_id = "e" * 64
        image = "sha256:" + "1" * 64
        run_id = "20261010T040000Z-abcdef123456"
        runtime = "go"
        name = "go-edge-runtime-init-go-1234-abcdef123456"
        labels = {
            p.PROBE_LABEL_KEY: p.PROBE_LABEL_VALUE,
            p.RUN_LABEL_KEY: run_id,
            p.RUNTIME_LABEL_KEY: runtime,
        }
        removed_targets = []

        def fake(*arguments, timeout=p.COMMAND_TIMEOUT_SECONDS):
            del timeout
            if arguments[:2] == ("container", "inspect"):
                return p.CommandResult(0, json.dumps([{
                    "Id": container_id, "Name": "/" + name, "Image": image,
                    "Config": {
                        "Image": image,
                        "Labels": {p.PROBE_LABEL_KEY: "some-other-probe"},
                        "Cmd": p.MAIN_COMMAND,
                        "Env": ["EDGE_RUNTIME_LOOPBACK_POLICY=required"],
                    },
                }]) + "\n", "", None)
            if arguments[:2] == ("rm", "-f"):
                removed_targets.append(arguments[2])
                return p.CommandResult(0, arguments[2] + "\n", "", None)
            if arguments[:3] == ("ps", "-aq", "--no-trunc"):
                return p.CommandResult(0, "", "", None)
            raise AssertionError(arguments)

        with mock.patch.object(p, "command", side_effect=fake), \
             mock.patch.object(p.time, "sleep"), \
             mock.patch.object(p, "event_time", side_effect=self.advancing_event_time()):
            evidence = p.recovery_evidence(name, labels, image, runtime)
        self.assertFalse(evidence["pass"])
        self.assertEqual(evidence["name_probe"]["outcome"], "present-unowned")
        self.assertFalse(evidence["name_probe"]["owned"])
        self.assertIn("labels", evidence["name_probe"]["ownership_mismatches"])
        self.assertIsNone(evidence["name_cleanup"])
        self.assertEqual(removed_targets, [])

    def test_signal_handler_raises_once_and_records_signal(self):
        p._signals.clear()
        with self.assertRaises(p.ProbeInterrupted):
            p._signal_handler(signal.SIGTERM, None)
        self.assertEqual(p._signals, ["SIGTERM"])
        p._signal_handler(signal.SIGTERM, None)
        self.assertEqual(p._signals, ["SIGTERM"])
        p._signals.clear()

    def test_signal_handler_swap_blocks_both_signals_until_replaced(self):
        previous_mask = {signal.SIGUSR1}
        handlers = {signum: p._cleanup_signal_handler for signum in p.HANDLED_SIGNALS}
        with mock.patch.object(
            p.signal, "pthread_sigmask", side_effect=[previous_mask, previous_mask]
        ) as masks, mock.patch.object(p.signal, "signal") as replace:
            p._replace_signal_handlers(handlers)
        self.assertEqual(
            masks.call_args_list,
            [
                mock.call(signal.SIG_BLOCK, p.HANDLED_SIGNALS),
                mock.call(signal.SIG_SETMASK, previous_mask),
            ],
        )
        self.assertEqual(
            replace.call_args_list,
            [mock.call(signum, handlers[signum]) for signum in p.HANDLED_SIGNALS],
        )

    def test_final_snapshot_rewrites_green_verdict_when_signal_arrives(self):
        p._signals.clear()
        functional = [{"pass": True} for _ in range(len(p.MODES) * 2)]
        environment = {
            "signals": p._signals,
            "error": None,
            "initial_inventory": {"pass": True},
            "containers": [{"pass": True}, {"pass": True}],
            "cleanup": {"pass": True},
            "pass": False,
        }
        functional_path = Path("functional.json")
        environment_path = Path("environment.json")
        saved_environments = []
        injected = [False]

        def write(path, value):
            if path == environment_path and not injected[0]:
                injected[0] = True
                p._cleanup_signal_handler(signal.SIGTERM, None)
            if path == environment_path:
                saved_environments.append(json.loads(json.dumps(value)))

        with mock.patch.object(p, "write_json", side_effect=write), \
             mock.patch.object(p.signal, "pthread_sigmask", return_value=set()), \
             mock.patch.object(p.signal, "sigpending", return_value=set()):
            p._write_final_evidence(
                functional_path, environment_path, functional, environment
            )
        self.assertTrue(saved_environments[0]["pass"])
        self.assertFalse(saved_environments[-1]["pass"])
        self.assertEqual(saved_environments[-1]["signals"], ["SIGTERM"])
        self.assertIn("SIGTERM", saved_environments[-1]["error"])
        p._signals.clear()

    def test_finally_signal_still_writes_failure_artifacts_and_restores_handlers(self):
        p._signals.clear()
        stable = {"pass": True, "residue_found": False}
        replacements = []
        raised = [False]

        def replace(handlers):
            replacements.append(handlers)
            if (
                set(handlers.values()) == {p._cleanup_signal_handler}
                and not raised[0]
            ):
                raised[0] = True
                p._record_signal(signal.SIGTERM)
                raise p.ProbeInterrupted("received SIGTERM")

        def probe(runtime, _image, _run_id, _producer_pid):
            return {"runtime": runtime, "pass": True, "error": None}, [
                {"runtime": runtime, "mode": mode, "pass": True}
                for mode in p.MODES
            ]

        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.object(p, "_replace_signal_handlers", side_effect=replace), \
             mock.patch.object(p, "resolve_image", side_effect=[
                 "sha256:" + "1" * 64, "sha256:" + "2" * 64,
             ]), \
             mock.patch.object(p, "release_image", side_effect=["native", "go"]), \
             mock.patch.object(p, "stabilize_inventory", return_value=stable), \
             mock.patch.object(p, "probe_runtime", side_effect=probe), \
             mock.patch.object(p.signal, "pthread_sigmask", return_value=set()), \
             mock.patch.object(p.signal, "sigpending", return_value=set()), \
             mock.patch.object(p, "event_time", side_effect=self.advancing_event_time()):
            functional_path = Path(directory) / "functional.json"
            environment_path = Path(directory) / "environment.json"
            result = p.main([
                "--go-image", "go", "--output", str(functional_path),
                "--environment-output", str(environment_path),
            ])
            environment = json.loads(environment_path.read_text())
            functional_written = functional_path.exists()
        self.assertEqual(result, 1)
        self.assertFalse(environment["pass"])
        self.assertEqual(environment["signals"], ["SIGTERM"])
        self.assertTrue(functional_written)
        self.assertGreaterEqual(len(replacements), 4)
        p._signals.clear()

    def test_main_emits_contract_valid_self_contained_evidence_without_docker(self):
        image_ids = {
            "native": "sha256:" + "1" * 64,
            "go": "sha256:" + "2" * 64,
        }
        references = {"native": "native-ref", "go": "go-ref"}
        active = {}
        removed = set()
        ports = {"native": "49151", "go": "49152"}
        run_calls = []

        def info(row):
            go = row["runtime"] == "go"
            return {
                "Id": row["id"], "Name": "/" + row["name"],
                "Image": row["image"], "RestartCount": 0,
                "Config": {
                    "Image": row["image"], "Labels": row["labels"],
                    "Cmd": p.MAIN_COMMAND,
                    "Env": (
                        ["PATH=/usr/bin", "EDGE_RUNTIME_LOOPBACK_POLICY=required"]
                        if go else ["PATH=/usr/bin"]
                    ),
                },
                "HostConfig": {
                    "Init": True, "NanoCpus": p.NANO_CPUS,
                    "Memory": p.MEMORY_BYTES, "PidsLimit": p.PIDS_LIMIT,
                    "CapAdd": ["NET_ADMIN"] if go else None,
                },
                "Mounts": [{
                    "Type": "bind", "Source": str(p.FIXTURE.parent.resolve()),
                    "Destination": "/app/functions", "Mode": "ro",
                    "RW": False, "Propagation": "rprivate",
                }],
                "NetworkSettings": {"Ports": {"9000/tcp": [{
                    "HostIp": "127.0.0.1", "HostPort": ports[row["runtime"]],
                }]}},
                "State": {
                    "Status": "running", "Running": True,
                    "Restarting": False, "Dead": False, "OOMKilled": False,
                    "Pid": 100 + (1 if row["runtime"] == "native" else 2),
                    "ExitCode": 0, "Error": "",
                },
            }

        def find(target):
            for row in active.values():
                if target in (row["id"], row["name"]) and row["id"] not in removed:
                    return row
            return None

        def fake_command(*arguments, timeout=p.COMMAND_TIMEOUT_SECONDS):
            del timeout
            if arguments[0] == "run":
                run_calls.append(arguments)
                name = arguments[arguments.index("--name") + 1]
                labels = {}
                for index, value in enumerate(arguments):
                    if value == "--label":
                        key, item = arguments[index + 1].split("=", 1)
                        labels[key] = item
                runtime = labels[p.RUNTIME_LABEL_KEY]
                container_id = ("a" if runtime == "native" else "b") * 64
                active[container_id] = {
                    "id": container_id, "name": name, "labels": labels,
                    "runtime": runtime, "image": image_ids[runtime],
                }
                return p.CommandResult(0, container_id + "\n", "", None)
            if arguments[:2] == ("container", "inspect"):
                target = arguments[2]
                row = find(target)
                if row is None:
                    return p.CommandResult(
                        1, "[]\n",
                        "Error response from daemon: No such container: " + target + "\n",
                        None,
                    )
                return p.CommandResult(0, json.dumps([info(row)]) + "\n", "", None)
            if arguments[0] == "logs":
                return p.CommandResult(0, "runtime-init ready\n", "", None)
            if arguments[:2] == ("rm", "-f"):
                target = arguments[2]
                row = find(target)
                if row is None:
                    return p.CommandResult(1, "", "missing", None)
                removed.add(row["id"])
                return p.CommandResult(0, row["id"] + "\n", "", None)
            if arguments[:3] == ("ps", "-aq", "--no-trunc"):
                filters = [
                    arguments[index + 1][len("label="):]
                    for index, value in enumerate(arguments) if value == "--filter"
                ]
                ids = []
                for row in active.values():
                    if row["id"] in removed:
                        continue
                    if all(
                        row["labels"].get(item.split("=", 1)[0])
                        == item.split("=", 1)[1]
                        for item in filters
                    ):
                        ids.append(row["id"])
                return p.CommandResult(
                    0, "".join(item + "\n" for item in sorted(ids)), "", None
                )
            raise AssertionError(arguments)

        def fake_get(url, _timeout):
            if url.endswith("/health"):
                return 200, "ready"
            runtime = "native" if ":49151/" in url else "go"
            mode = url.rsplit("/", 1)[-1]
            return 200, json.dumps(p.expected(mode, runtime))

        def fake_release(role):
            return references[role]

        def fake_resolve(reference):
            runtime = "native" if reference == references["native"] else "go"
            return image_ids[runtime]

        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.object(p, "command", side_effect=fake_command), \
             mock.patch.object(p, "get", side_effect=fake_get), \
             mock.patch.object(p, "release_image", side_effect=fake_release), \
             mock.patch.object(p, "resolve_image", side_effect=fake_resolve), \
             mock.patch.object(p.time, "sleep"), \
             mock.patch.object(p, "event_time", side_effect=self.advancing_event_time()), \
             mock.patch("builtins.print"):
            functional_path = Path(directory) / "functional.json"
            environment_path = Path(directory) / "environment.json"
            result = p.main([
                "--go-image", references["go"],
                "--output", str(functional_path),
                "--environment-output", str(environment_path),
            ])
            functional = json.loads(functional_path.read_text())
            environment = json.loads(environment_path.read_text())
        self.assertEqual(result, 0)
        self.assertTrue(environment["pass"])
        self.assertEqual(environment["schema_version"], 4)
        self.assertEqual(len(environment["initial_inventory"]["observations"]), 21)
        self.assertEqual(len(environment["cleanup"]["observations"]), 21)
        self.assertEqual(len(environment["containers"]), 2)
        self.assertEqual(
            environment["containers"][0]["inspect"]["state"]["pid"],
            environment["containers"][0]["final_state"]["pid"],
        )
        self.assertIn("inspect_command", environment["containers"][0]["inspect"])
        self.assertIn("inspect_command", environment["containers"][0]["final_state"])
        self.assertNotIn("--cap-add", run_calls[0])
        self.assertIn("--cap-add", run_calls[1])
        manifest = {"images": {
            runtime: {"id": image_ids[runtime]} for runtime in ("native", "go")
        }}
        contract.validate_runtime_init_environment(environment, manifest, "synthetic")
        contract.validate_runtime_init_functional(
            functional, manifest, "synthetic-functional"
        )


if __name__ == "__main__":
    unittest.main()

import copy
import unittest
from pathlib import Path
from unittest import mock

from scripts import core_artifact_contract as artifact_contract
from scripts import probe_cleanup as cleanup_probe


MARKER = "early termination has been triggered: isolate: fixture"


def zero_response(
    runtime,
    count=0,
    initial_same=False,
    final_same=False,
    observations=None,
    log_observed_ms=None,
    final_identity_observed_ms=None,
):
    if observations is None:
        observations = 2 if runtime == "native" else 1
    if log_observed_ms is None and runtime == "native":
        log_observed_ms = 0.5
    if final_identity_observed_ms is None:
        final_identity_observed_ms = 1.0 if runtime == "native" else 0.0
    return {
        "cleanup": {"count": count, "elapsedMs": 1.0},
        "identity": {"same": initial_same},
        "retirement": {
            "finalIdentity": {"same": final_same},
            "observations": observations,
            "terminationLogObservedMs": log_observed_ms,
            "finalIdentityObservedMs": final_identity_observed_ms,
        },
    }


def contract_rows(native_initial_same=True):
    rows = []
    for runtime in ("native", "go"):
        for case, policy in cleanup_probe.CASES:
            difference = None
            logs = ""
            if case == "reserved":
                response = {
                    "cleanup": {"count": 0, "elapsedMs": 1.0},
                    "state": {"completed": False},
                }
            elif case == "background":
                response = {
                    "cleanup": {"count": 0, "elapsedMs": 1.0},
                    "identity": {"same": True},
                    "state": {"completed": True},
                    "afterBackground": {"count": 1, "elapsedMs": 1.0},
                }
            elif case == "zero-deadline":
                initial_same = runtime == "native" and native_initial_same
                response = zero_response(runtime, initial_same=initial_same)
                if runtime == "native":
                    logs = MARKER
                    if initial_same:
                        difference = cleanup_probe.NATIVE_ZERO_DEADLINE_DIFFERENCE
            else:
                response = {
                    "cleanup": {"count": 1, "elapsedMs": 1.0},
                    "identity": {"same": False},
                }
            rows.append(
                {
                    "runtime": runtime,
                    "case": case,
                    "policy": policy,
                    "response": response,
                    "logs": logs,
                    "pass": True,
                    "compatibility_difference": difference,
                }
            )
    return rows


class CleanupContractTests(unittest.TestCase):
    def assert_contract(self, runtime, response, logs=""):
        return cleanup_probe.cleanup_contract(runtime, "zero-deadline", response, logs)

    def test_go_requires_immediate_replacement(self):
        valid = zero_response("go")
        self.assertEqual(self.assert_contract("go", valid), (True, None))
        for mutation in (
            zero_response("go", initial_same=True),
            zero_response("go", observations=2),
            zero_response("go", final_same=True),
        ):
            with self.subTest(mutation=mutation):
                self.assertEqual(self.assert_contract("go", mutation), (False, None))

    def test_native_accepts_only_bounded_causal_race(self):
        immediate = zero_response("native", count=1)
        self.assertEqual(self.assert_contract("native", immediate, MARKER), (True, None))
        timed_out_but_replaced = zero_response("native", count=0)
        self.assertEqual(
            self.assert_contract("native", timed_out_but_replaced, MARKER),
            (True, None),
        )
        transient = zero_response("native", count=0, initial_same=True)
        self.assertEqual(
            self.assert_contract("native", transient, MARKER),
            (True, cleanup_probe.NATIVE_ZERO_DEADLINE_DIFFERENCE),
        )

    def test_native_race_mutations_are_rejected(self):
        mutations = (
            (zero_response("native", count=1, initial_same=True), MARKER),
            (zero_response("native", count=0, initial_same=True), ""),
            (zero_response("native", count=0, initial_same=True, final_same=True), MARKER),
            (zero_response("native", count=0, initial_same=True, observations=1), MARKER),
            (
                zero_response(
                    "native", count=0, initial_same=True,
                    final_identity_observed_ms=3000.1,
                ),
                MARKER,
            ),
            (
                zero_response(
                    "native", count=0, initial_same=True,
                    log_observed_ms=2.0, final_identity_observed_ms=1.0,
                ),
                MARKER,
            ),
            (zero_response("native", count=2), MARKER),
        )
        for response, logs in mutations:
            with self.subTest(response=response, logs=logs):
                self.assertEqual(
                    self.assert_contract("native", response, logs),
                    (False, None),
                )

    def test_native_observes_log_before_final_identity(self):
        calls = []

        def observe_log(name, marker):
            calls.append(("log", name, marker))
            return MARKER

        def observe_identity(base, path, timeout=15):
            calls.append(("identity", base, path, timeout))
            return {"same": False}

        with (
            mock.patch.object(cleanup_probe, "wait_for_log", side_effect=observe_log),
            mock.patch.object(cleanup_probe, "request", side_effect=observe_identity),
        ):
            retirement, logs = cleanup_probe.observe_zero_deadline_retirement(
                "native", "container", "http://runtime", {"same": True}
            )
        self.assertEqual([item[0] for item in calls], ["log", "identity"])
        self.assertEqual(logs, MARKER)
        self.assertEqual(retirement["finalIdentity"], {"same": False})
        self.assertLessEqual(
            retirement["terminationLogObservedMs"],
            retirement["finalIdentityObservedMs"],
        )

    def test_artifact_validator_independently_recomputes_race(self):
        rows = contract_rows(native_initial_same=True)
        artifact_contract.validate_custom(
            "cleanup-functional.json", rows, {"images": {}}, Path(".")
        )
        mutations = []
        missing_difference = copy.deepcopy(rows)
        missing_difference[3]["compatibility_difference"] = None
        mutations.append(missing_difference)
        missing_log = copy.deepcopy(rows)
        missing_log[3]["logs"] = ""
        mutations.append(missing_log)
        no_convergence = copy.deepcopy(rows)
        no_convergence[3]["response"]["retirement"]["finalIdentity"] = {"same": True}
        mutations.append(no_convergence)
        go_relaxed = copy.deepcopy(rows)
        go_zero = next(
            row for row in go_relaxed
            if row["runtime"] == "go" and row["case"] == "zero-deadline"
        )
        go_zero["response"]["identity"] = {"same": True}
        mutations.append(go_relaxed)
        wrong_observations = copy.deepcopy(rows)
        wrong_observations[3]["response"]["retirement"]["observations"] = 1
        mutations.append(wrong_observations)
        acknowledged_but_same = copy.deepcopy(rows)
        acknowledged_but_same[3]["response"]["cleanup"]["count"] = 1
        mutations.append(acknowledged_but_same)
        late_final = copy.deepcopy(rows)
        late_final[3]["response"]["retirement"]["finalIdentityObservedMs"] = 3000.1
        mutations.append(late_final)
        reversed_observation = copy.deepcopy(rows)
        reversed_observation[3]["response"]["retirement"].update(
            {"terminationLogObservedMs": 2.0, "finalIdentityObservedMs": 1.0}
        )
        mutations.append(reversed_observation)
        nested_shape = copy.deepcopy(rows)
        nested_shape[3]["response"]["retirement"]["invented"] = True
        mutations.append(nested_shape)
        for mutated in mutations:
            with self.subTest(rows=mutated):
                with self.assertRaises(artifact_contract.ContractError):
                    artifact_contract.validate_custom(
                        "cleanup-functional.json", mutated, {"images": {}}, Path(".")
                    )


if __name__ == "__main__":
    unittest.main()

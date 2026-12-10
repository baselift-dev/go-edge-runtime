import json
import unittest
from pathlib import Path

from scripts import core_artifact_contract as artifact_contract
from scripts import probe_lifecycle as lifecycle


def response(status=500, body=None, served_by=None):
    if body is None:
        body = lifecycle.CANCELLED
    if not isinstance(body, str):
        body = json.dumps(body, separators=(",", ":"))
    return {"status": status, "body": body, "x_served_by": served_by}


class LifecycleCPUResponseContractTests(unittest.TestCase):
    def test_structured_500_is_required_for_go(self):
        valid, difference = lifecycle.cpu_response_contract("go", response(), "")
        self.assertTrue(valid)
        self.assertIsNone(difference)
        for value in (
            response(status=503, body="", served_by="base/server"),
            response(body={"name": "WorkerRequestCancelled"}),
            response(served_by="base/server"),
        ):
            with self.subTest(response=value):
                self.assertEqual(
                    lifecycle.cpu_response_contract(
                        "go", value, "connection aborted (uri: test)"
                    ),
                    (False, None),
                )

    def test_native_accepts_only_the_typed_empty_503_race(self):
        value = response(status=503, body="", served_by="base/server")
        valid, difference = lifecycle.cpu_response_contract(
            "native", value, "connection aborted (uri: test)"
        )
        self.assertTrue(valid)
        self.assertEqual(difference, lifecycle.NATIVE_EMPTY_503_DIFFERENCE)
        mutations = (
            response(status=503, body="", served_by=None),
            response(status=503, body="unexpected", served_by="base/server"),
            response(status=503, body="", served_by="other/server"),
        )
        for mutated in mutations:
            with self.subTest(response=mutated):
                self.assertEqual(
                    lifecycle.cpu_response_contract(
                        "native", mutated, "connection aborted (uri: test)"
                    ),
                    (False, None),
                )
        self.assertEqual(
            lifecycle.cpu_response_contract("native", value, ""),
            (False, None),
        )

    def contract_rows(self, native_response, native_difference=None):
        rows = []
        for runtime in ("native", "go"):
            for mode in ("cpu", "shutdown", "background"):
                rows.append(
                    {
                        "runtime": runtime,
                        "mode": mode,
                        "response": (
                            native_response
                            if (runtime, mode) == ("native", "cpu")
                            else response()
                            if mode == "cpu"
                            else response(status=200, body="ok")
                        ),
                        "logs": (
                            "connection aborted (uri: test)"
                            if (runtime, mode) == ("native", "cpu")
                            else ""
                        ),
                        "compatibility_difference": (
                            native_difference
                            if (runtime, mode) == ("native", "cpu")
                            else None
                        ),
                    }
                )
        return rows

    def test_artifact_validator_independently_recomputes_native_variant(self):
        native_503 = response(status=503, body="", served_by="base/server")
        artifact_contract.validate_custom(
            "lifecycle-functional.json",
            self.contract_rows(
                native_503, lifecycle.NATIVE_EMPTY_503_DIFFERENCE,
            ),
            {"images": {}},
            Path("."),
        )
        for rows in (
            self.contract_rows(native_503, None),
            self.contract_rows(
                response(status=503, body="", served_by="other/server"),
                lifecycle.NATIVE_EMPTY_503_DIFFERENCE,
            ),
        ):
            with self.subTest(rows=rows):
                with self.assertRaises(artifact_contract.ContractError):
                    artifact_contract.validate_custom(
                        "lifecycle-functional.json", rows, {"images": {}}, Path("."),
                    )


if __name__ == "__main__":
    unittest.main()

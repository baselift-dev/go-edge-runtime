#!/usr/bin/env python3
"""Unit tests for immutable engine-test command construction."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_engine_tests as runner  # noqa: E402


class EngineTestCommandTests(unittest.TestCase):
    IMAGE_ID = "sha256:" + "a" * 64

    def test_tag_is_resolved_once_and_command_uses_only_immutable_id(self):
        calls = []

        def inspect(reference):
            calls.append(reference)
            return {"ref": reference, "id": self.IMAGE_ID, "repo_digests": []}

        image = runner.resolve_test_image("tests:local", inspector=inspect)
        with tempfile.TemporaryDirectory() as temporary:
            command = runner.engine_test_command(
                image["id"], Path(temporary) / "reports",
            )
        self.assertEqual(calls, ["tests:local"])
        self.assertEqual(command[-7], runner.TEST_GO_WRAPPER_PATH)
        self.assertEqual(command[-6], self.IMAGE_ID)
        self.assertNotIn("tests:local", command)
        offset = command.index("--entrypoint")
        self.assertEqual(
            command[offset:offset + 3],
            ["--entrypoint", "/usr/local/go/bin/go", self.IMAGE_ID],
        )

    def test_content_addressed_parameter_is_accepted(self):
        image = runner.resolve_test_image(
            self.IMAGE_ID,
            inspector=lambda reference: {"ref": reference, "id": reference},
        )
        self.assertEqual(image["id"], self.IMAGE_ID)
        self.assertIn(self.IMAGE_ID, runner.engine_test_command(self.IMAGE_ID))

    def test_non_content_addressed_inspection_result_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "complete immutable ID"):
            runner.resolve_test_image(
                "tests:local",
                inspector=lambda reference: {"ref": reference, "id": "tests:local"},
            )
        with self.assertRaisesRegex(ValueError, "complete immutable image ID"):
            runner.engine_test_command("tests:local")

    def test_default_image_comes_from_release_image_resolver(self):
        with mock.patch.object(runner, "release_image", return_value=self.IMAGE_ID) as resolver:
            args = runner.argument_parser().parse_args([])
        resolver.assert_called_once_with("tests")
        self.assertEqual(args.image, self.IMAGE_ID)


if __name__ == "__main__":
    unittest.main()

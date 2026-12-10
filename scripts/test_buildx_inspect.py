#!/usr/bin/env python3

import copy
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import buildx_inspect


INSPECT_STDOUT = """Name:   default
Driver: docker

Nodes:
Name:             default
Endpoint:         default
Status:           running
BuildKit version: v0.12.5
Platforms:        linux/amd64, linux/amd64/v2, linux/386
Labels:
 org.mobyproject.buildkit.worker.moby.host-gateway-ip: 10.0.0.1
"""
INSPECT_STDOUT_WITH_LAST_ACTIVITY = INSPECT_STDOUT.replace(
    "Driver: docker\n\nNodes:",
    "Driver: docker\nLast Activity: 2026-10-10 15:23:53 +0000 UTC\n\nNodes:",
)
VERSION_STDOUT = (
    "github.com/docker/buildx v0.35.0 "
    "a319e5b15052cf6557ceb666eb8ff6e32380b782\n"
)


class BuildxInspectTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "reports").mkdir()
        self.run_id = "20260101T000000Z-012345abcdef"
        self.config = buildx_inspect.buildx_config_path(self.root, self.run_id)
        self.config.mkdir(mode=0o700)
        self.environment = {
            "HOME": buildx_inspect.DOCKER_CONFIG,
            "DOCKER_CONFIG": buildx_inspect.DOCKER_CONFIG,
            "DOCKER_HOST": buildx_inspect.DOCKER_HOST,
            "BUILDX_CONFIG": str(self.config),
            "BUILDX_BUILDER": buildx_inspect.BUILDER,
        }

    def tearDown(self):
        self.temporary.cleanup()

    @staticmethod
    def runner(argv, _environment):
        if argv[-2:] == ["buildx", "version"]:
            return subprocess.CompletedProcess(argv, 0, VERSION_STDOUT, "")
        if argv[-3:] == ["buildx", "inspect", "default"]:
            return subprocess.CompletedProcess(argv, 0, INSPECT_STDOUT, "")
        raise AssertionError(argv)

    def record(self):
        return buildx_inspect.collect(
            environment=self.environment, runner=self.runner, root=self.root,
        )

    def test_collects_and_validates_exact_builder_evidence(self):
        value = self.record()
        self.assertEqual(value["run_id"], self.run_id)
        self.assertEqual(value["requested"]["config_path"], str(self.config))
        self.assertEqual(value["plugin"]["version"], "v0.35.0")
        self.assertEqual(value["plugin"]["version_stdout"], VERSION_STDOUT)
        self.assertEqual(value["plugin"]["version_stderr"], "")
        self.assertEqual(
            value["plugin"]["version_stdout_sha256"],
            buildx_inspect.sha256_text(VERSION_STDOUT),
        )
        self.assertEqual(
            value["plugin"]["version_stderr_sha256"],
            buildx_inspect.sha256_text(""),
        )
        identity, size_bytes = buildx_inspect.plugin_executable()
        self.assertEqual(value["plugin"]["executable"], identity)
        self.assertEqual(value["plugin"]["executable_size_bytes"], size_bytes)
        self.assertEqual(value["parsed"]["nodes"][0]["status"], "running")
        self.assertIs(
            buildx_inspect.validate_record(
                value, expected_config=self.config,
                expected_plugin_version="v0.35.0", root=self.root,
                expected_plugin_identity=identity,
                expected_plugin_size_bytes=size_bytes,
            ),
            value,
        )

    def test_config_suffix_is_domain_derived(self):
        expected = hashlib.sha256(
            ("go-edge-release-buildx-v1\0" + self.run_id).encode()
        ).hexdigest()
        self.assertEqual(self.config.name.rsplit("-", 1)[1], expected)
        forged = self.root / "reports" / (
            f".go-edge-buildx-{self.run_id}-" + "0" * 64
        )
        with self.assertRaisesRegex(
            buildx_inspect.InspectError, "derivation differs",
        ):
            buildx_inspect.validate_config_path(str(forged), self.root)

    def test_rejects_output_and_identity_tamper(self):
        original = self.record()
        expected_identity = original["plugin"]["executable"]
        expected_size = original["plugin"]["executable_size_bytes"]
        cases = (
            ("stdout", lambda value: value.__setitem__(
                "stdout", value["stdout"].replace("Status:           running",
                                                  "Status:           stopped"))),
            ("parsed", lambda value: value["parsed"].__setitem__("driver", "remote")),
            ("plugin", lambda value: value["plugin"].__setitem__("version", "v9")),
            ("version-stderr", lambda value: value["plugin"].__setitem__(
                "version_stderr", "warning\n")),
            ("version-stdout-hash", lambda value: value["plugin"].__setitem__(
                "version_stdout_sha256", "0" * 64)),
            ("executable-hash", lambda value: value["plugin"]["executable"][
                "target"].__setitem__("sha256", "0" * 64)),
            ("executable-size", lambda value: value["plugin"].__setitem__(
                "executable_size_bytes",
                value["plugin"]["executable_size_bytes"] + 1)),
            ("exit", lambda value: value["exit_codes"].__setitem__("inspect", 1)),
            ("command", lambda value: value["commands"]["inspect"].append("--bootstrap")),
            ("schema-v1", lambda value: value.__setitem__(
                "schema", "go-edge-buildx-inspect-v1")),
        )
        for label, mutate in cases:
            with self.subTest(label=label):
                value = copy.deepcopy(original)
                mutate(value)
                with self.assertRaises(buildx_inspect.InspectError):
                    buildx_inspect.validate_record(
                        value, expected_config=self.config,
                        expected_plugin_version="v0.35.0", root=self.root,
                        expected_plugin_identity=expected_identity,
                        expected_plugin_size_bytes=expected_size,
                    )

    def test_rejects_failed_commands_and_nonempty_stderr(self):
        def failed(argv, _environment):
            return subprocess.CompletedProcess(argv, 1, "", "failed")

        with self.assertRaisesRegex(buildx_inspect.InspectError, "version exited"):
            buildx_inspect.collect(
                environment=self.environment, runner=failed, root=self.root,
            )

        def warning(argv, _environment):
            if argv[-2:] == ["buildx", "version"]:
                return subprocess.CompletedProcess(
                    argv, 0, VERSION_STDOUT, "version warning\n",
                )
            return subprocess.CompletedProcess(argv, 0, INSPECT_STDOUT, "")

        with self.assertRaisesRegex(
            buildx_inspect.InspectError, "version stderr is not empty",
        ):
            buildx_inspect.collect(
                environment=self.environment, runner=warning, root=self.root,
            )
        value = self.record()
        value["stderr"] = "warning\n"
        value["stderr_sha256"] = buildx_inspect.sha256_text(value["stderr"])
        with self.assertRaisesRegex(buildx_inspect.InspectError, "stderr"):
            buildx_inspect.validate_record(value, root=self.root)

    def test_rejects_multiple_nodes_or_nonrunning_builder(self):
        duplicate = INSPECT_STDOUT + (
            "Name:             second\nEndpoint:         second\n"
            "Status:           running\nBuildKit version: v0.12.5\n"
            "Platforms:        linux/amd64\n"
        )
        with self.assertRaisesRegex(buildx_inspect.InspectError, "exactly one node"):
            buildx_inspect.parse_inspect(duplicate)
        value = self.record()
        value["stdout"] = value["stdout"].replace(
            "Status:           running", "Status:           stopped",
        )
        value["stdout_sha256"] = buildx_inspect.sha256_text(value["stdout"])
        value["parsed"] = buildx_inspect.parse_inspect(value["stdout"])
        with self.assertRaisesRegex(buildx_inspect.InspectError, "required running"):
            buildx_inspect.validate_record(value, root=self.root)

    def test_accepts_buildx_last_activity_header_and_rejects_forged_header(self):
        parsed = buildx_inspect.parse_inspect(INSPECT_STDOUT_WITH_LAST_ACTIVITY)
        self.assertEqual(parsed["driver"], "docker")
        tabbed = INSPECT_STDOUT_WITH_LAST_ACTIVITY.replace(
            "Last Activity: 2026", "Last Activity:\t2026",
        )
        self.assertEqual(buildx_inspect.parse_inspect(tabbed)["driver"], "docker")
        for line in (
            "Last Activity: forged",
            "Unexpected: header",
            "Last Activity: 2026-10-10 15:23:53 +0100 CET",
            "Last Activity: 2026-99-99 99:99:99 +9999 UTC",
            "Last Activity: 2026-10-10 15:23:53 +0000 UTC\nLast Activity: 2026-10-10 15:23:54 +0000 UTC",
        ):
            with self.subTest(line=line):
                forged = INSPECT_STDOUT.replace(
                    "Driver: docker\n\nNodes:",
                    "Driver: docker\n" + line + "\n\nNodes:",
                )
                with self.assertRaises(buildx_inspect.InspectError):
                    buildx_inspect.parse_inspect(forged)
        without_separator = INSPECT_STDOUT.replace(
            "Driver: docker\n\nNodes:",
            "Driver: docker\nLast Activity: 2026-10-10 15:23:53 +0000 UTC\nNodes:",
        )
        with self.assertRaises(buildx_inspect.InspectError):
            buildx_inspect.parse_inspect(without_separator)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for the immutable engine image attestation gate."""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import types
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts" / "engine_image_attestation.py"


def load_module():
    spec = importlib.util.spec_from_file_location("engine_image_attestation", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


a = load_module()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tar_bytes(entries):
    """entries are (name, bytes, tar type, link name)."""
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, data, kind, linkname in entries:
            member = tarfile.TarInfo(name)
            member.type = kind
            member.linkname = linkname
            if kind == tarfile.REGTYPE:
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
            else:
                archive.addfile(member)
    return output.getvalue()


def engine_zip(denort=b"denort fixture"):
    output = io.BytesIO()
    info = zipfile.ZipInfo("denort", date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100755 << 16
    with zipfile.ZipFile(output, "w", compresslevel=6) as archive:
        archive.writestr(info, denort)
    return output.getvalue(), denort


class FakeDocker:
    def __init__(self, files, attestation):
        self.files = files
        self.attestation = attestation
        self.created = []
        self.copied = []
        self.probed = []

    @contextlib.contextmanager
    def created_container(self, image_id):
        self.created.append(image_id)
        yield image_id

    def copy_regular_file(self, container_id, container_path, destination):
        self.copied.append((container_id, container_path))
        Path(destination).write_bytes(self.files[(container_id, container_path)])

    def runtime_attestation(self, image_id, entrypoint):
        self.probed.append((image_id, entrypoint))
        return copy.deepcopy(self.attestation)

    def image_environment(self, image_id):
        return copy.deepcopy(a.TEST_REQUIRED_ENVIRONMENT)


class Fixture:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.image_ids = {
            "engine": "sha256:" + "1" * 64,
            "go": "sha256:" + "2" * 64,
            "tests": "sha256:" + "3" * 64,
        }
        self.archive, self.denort = engine_zip()
        self.cli = b"deno cli fixture"
        self.runtime = b"same linked Go runtime fixture"
        self.manifest = {
            "schema": 1,
            "engine": "deno",
            "version": a.ENGINE_VERSION,
            "target": "x86_64-unknown-linux-gnu",
            "capabilities": copy.deepcopy(a.REQUIRED_CAPABILITIES),
            "archive": "denort-x86_64-unknown-linux-gnu.zip",
            "archive_sha256": sha(self.archive),
            "denort_sha256": sha(self.denort),
            "deno_cli_sha256": sha(self.cli),
            "source_tar_sha256": "4" * 64,
            "patch_sha256": "5" * 64,
            "native_frame_patch_sha256": "7" * 64,
            "toolchain_image": "sha256:" + "6" * 64,
            "build_inputs_sha256": {
                "engine/deno-inspector.patch": "5" * 64,
                "engine/deno-native-frame.patch": "7" * 64,
            },
            "build_flags": {
                "release_lto": False,
                "codegen_units": 16,
                "incremental": False,
                "jobs": 2,
            },
        }
        self.manifest_raw = (json.dumps(self.manifest, indent=2) + "\n").encode()
        self.attestation = {
            "schema": a.PIN_SCHEMA,
            "engine": "deno",
            "version": a.ENGINE_VERSION,
            "target": self.manifest["target"],
            "archive_sha256": self.manifest["archive_sha256"],
            "deno_cli_sha256": self.manifest["deno_cli_sha256"],
            "required_capabilities": copy.deepcopy(a.REQUIRED_CAPABILITIES),
        }
        self.verification = self.directory / "verification.json"
        self.build_manifest = self.directory / "engine-build-manifest.json"
        self.verification.write_text(json.dumps({
            "schema_version": 1,
            "source_snapshot_sha256": "8" * 64,
            "images": {
                role: {"id": image_id, "ref": role + ":local"}
                for role, image_id in self.image_ids.items()
            },
        }) + "\n")
        self.build_manifest.write_bytes(self.manifest_raw)
        files = {}
        archive_path = a.ENGINE_DIRECTORY + "/" + self.manifest["archive"]
        for image_id in self.image_ids.values():
            files[(image_id, a.MANIFEST_PATH)] = self.manifest_raw
            files[(image_id, archive_path)] = self.archive
            files[(image_id, a.CLI_PATH)] = self.cli
        files[(self.image_ids["go"], a.PROD_RUNTIME_PATH)] = self.runtime
        files[(self.image_ids["tests"], a.TEST_RUNTIME_PATH)] = self.runtime
        files[(self.image_ids["tests"], a.TEST_GO_WRAPPER_PATH)] = a.GO_WRAPPER_SOURCE.read_bytes()
        files[(self.image_ids["tests"], a.TEST_GO_REAL_PATH)] = b"real Go binary fixture"
        self.docker = FakeDocker(files, self.attestation)


class StrictJSONTests(unittest.TestCase):
    def test_duplicate_keys_are_rejected(self):
        with self.assertRaisesRegex(a.AttestationError, "duplicate JSON key"):
            a.strict_json_bytes(b'{"status":"passed","status":"failed"}', "fixture")

    def test_non_finite_numbers_are_rejected(self):
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e9999"):
            with self.subTest(token=token):
                with self.assertRaisesRegex(a.AttestationError, "non-finite"):
                    a.strict_json_bytes(b'{"value":' + token + b"}", "fixture")

    def test_invalid_utf8_is_rejected(self):
        with self.assertRaisesRegex(a.AttestationError, "cannot parse"):
            a.strict_json_bytes(b'{"value":"\xff"}', "fixture")

    def test_regular_reader_rejects_a_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            target = directory / "target"
            link = directory / "link"
            target.write_bytes(b"evidence")
            link.symlink_to(target.name)
            with self.assertRaisesRegex(a.AttestationError, "without following symlinks"):
                a.read_regular_bytes(link, "fixture")

    def test_regular_reader_rejects_same_fd_metadata_drift(self):
        with tempfile.NamedTemporaryFile() as fixture:
            fixture.write(b"evidence")
            fixture.flush()
            current = os.stat(fixture.name)
            changed = types.SimpleNamespace(
                st_dev=current.st_dev,
                st_ino=current.st_ino,
                st_mode=current.st_mode,
                st_size=current.st_size,
                st_mtime_ns=current.st_mtime_ns + 1,
                st_ctime_ns=current.st_ctime_ns,
            )
            with mock.patch.object(a.os, "fstat", side_effect=[current, changed]):
                with self.assertRaisesRegex(a.AttestationError, "changed while it was read"):
                    a.read_regular_bytes(fixture.name, "fixture")


class StrictTarTests(unittest.TestCase):
    def extract(self, payload, expected="target"):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        source = Path(temporary.name) / "copy.tar"
        destination = Path(temporary.name) / "captured"
        source.write_bytes(payload)
        a.extract_single_regular_file(source, destination, expected, "fixture tar")
        return destination.read_bytes()

    def test_one_regular_file_is_accepted(self):
        payload = tar_bytes([("target", b"contents", tarfile.REGTYPE, "")])
        self.assertEqual(self.extract(payload), b"contents")

    def test_traversal_member_is_rejected(self):
        payload = tar_bytes([("../target", b"contents", tarfile.REGTYPE, "")])
        with self.assertRaisesRegex(a.AttestationError, "escapes"):
            self.extract(payload)

    def test_symlink_member_is_rejected(self):
        payload = tar_bytes([("target", b"", tarfile.SYMTYPE, "/etc/passwd")])
        with self.assertRaisesRegex(a.AttestationError, "regular file"):
            self.extract(payload)

    def test_hardlink_member_is_rejected(self):
        payload = tar_bytes([("target", b"", tarfile.LNKTYPE, "elsewhere")])
        with self.assertRaisesRegex(a.AttestationError, "regular file"):
            self.extract(payload)

    def test_multiple_members_are_rejected(self):
        payload = tar_bytes([
            ("target", b"one", tarfile.REGTYPE, ""),
            ("extra", b"two", tarfile.REGTYPE, ""),
        ])
        with self.assertRaisesRegex(a.AttestationError, "exactly one"):
            self.extract(payload)

    def test_concatenated_tar_payload_is_rejected(self):
        first = tar_bytes([("target", b"one", tarfile.REGTYPE, "")])
        second = tar_bytes([("hidden", b"two", tarfile.REGTYPE, "")])
        with self.assertRaisesRegex(a.AttestationError, "non-zero data"):
            self.extract(first + second)


class StrictZipTests(unittest.TestCase):
    def test_exact_denort_is_hashed(self):
        payload, denort = engine_zip(b"binary")
        with tempfile.NamedTemporaryFile() as file:
            file.write(payload)
            file.flush()
            self.assertEqual(a.inspect_denort_zip(file.name)["sha256"], sha(denort))

    def test_multiple_zip_members_are_rejected(self):
        with tempfile.NamedTemporaryFile() as file:
            with zipfile.ZipFile(file, "w") as archive:
                archive.writestr("denort", b"one")
                archive.writestr("extra", b"two")
            file.flush()
            with self.assertRaisesRegex(a.AttestationError, "exactly denort"):
                a.inspect_denort_zip(file.name)

    def test_zip_symlink_is_rejected(self):
        with tempfile.NamedTemporaryFile() as file:
            info = zipfile.ZipInfo("denort")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(file, "w") as archive:
                archive.writestr(info, b"target")
            file.flush()
            with self.assertRaisesRegex(a.AttestationError, "symlink"):
                a.inspect_denort_zip(file.name)


class DockerCommandTests(unittest.TestCase):
    IMAGE_ID = "sha256:" + "a" * 64

    def test_runtime_probe_has_exact_isolation_and_immutable_image(self):
        command = a.runtime_probe_command(self.IMAGE_ID, a.PROD_RUNTIME_PATH)
        self.assertEqual(command[:4], ["docker", "run", "--pull", "never"])
        self.assertNotIn("--rm", command)
        for pair in (
            ["--network", "none"], ["--cap-drop", "ALL"],
            ["--pids-limit", "32"], ["--memory", "64m"],
            ["--cpus", "1"],
            ["--log-driver", "none"],
            ["--security-opt", "no-new-privileges"],
            ["--entrypoint", a.PROD_RUNTIME_PATH],
        ):
            offset = command.index(pair[0])
            self.assertEqual(command[offset:offset + 2], pair)
        self.assertIn("--read-only", command)
        self.assertIn("--name", command)
        self.assertEqual(a.PROBE_CONTRACT["security_options"], ["no-new-privileges"])
        self.assertEqual(a.PROBE_CONTRACT["cpus"], "1")
        self.assertEqual(command[-2:], [self.IMAGE_ID, "__engine-build-attestation"])
        self.assertNotIn("go-edge-runtime:local", command)

    def test_runtime_probe_enforces_timeout_stderr_and_output_limit(self):
        valid = {
            "schema": a.PIN_SCHEMA,
            "engine": "deno",
            "version": a.ENGINE_VERSION,
            "target": "x86_64-unknown-linux-gnu",
            "archive_sha256": "1" * 64,
            "deno_cli_sha256": "2" * 64,
            "required_capabilities": copy.deepcopy(a.REQUIRED_CAPABILITIES),
        }
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            return subprocess.CompletedProcess(command, 0, json.dumps(valid).encode(), b"")

        value = a.DockerClient(runner=runner).runtime_attestation(self.IMAGE_ID, a.PROD_RUNTIME_PATH)
        self.assertEqual(value, valid)
        self.assertEqual(calls[0][1]["timeout"], 10)

        def stderr_runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, json.dumps(valid).encode(), b"warning")

        with self.assertRaisesRegex(a.AttestationError, "stderr"):
            a.DockerClient(runner=stderr_runner).runtime_attestation(self.IMAGE_ID, a.PROD_RUNTIME_PATH)

        def large_runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, b" " * 4096, b"")

        with self.assertRaisesRegex(a.AttestationError, "1..4095"):
            a.DockerClient(runner=large_runner).runtime_attestation(self.IMAGE_ID, a.PROD_RUNTIME_PATH)

    def test_runtime_probe_timeout_force_removes_named_container(self):
        calls = []

        def runner(command, **kwargs):
            calls.append(list(command))
            if command[:2] == ["docker", "run"]:
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])
            if command[:3] == ["docker", "rm", "-f"]:
                return subprocess.CompletedProcess(command, 0, b"", b"")
            raise AssertionError(command)

        with self.assertRaisesRegex(a.AttestationError, "timed out"):
            a.DockerClient(runner=runner).runtime_attestation(
                self.IMAGE_ID, a.PROD_RUNTIME_PATH,
            )
        self.assertEqual(calls[-1][:3], ["docker", "rm", "-f"])
        name_offset = calls[0].index("--name")
        self.assertEqual(calls[-1][-1], calls[0][name_offset + 1])

    def test_runtime_probe_rejects_duplicate_json_and_extra_fields(self):
        duplicate = b'{"schema":"one","schema":"two"}'

        def duplicate_runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, duplicate, b"")

        with self.assertRaisesRegex(a.AttestationError, "duplicate JSON key"):
            a.DockerClient(runner=duplicate_runner).runtime_attestation(self.IMAGE_ID, a.PROD_RUNTIME_PATH)

        value = {
            "schema": a.PIN_SCHEMA,
            "engine": "deno",
            "version": a.ENGINE_VERSION,
            "target": "x86_64-unknown-linux-gnu",
            "archive_sha256": "1" * 64,
            "deno_cli_sha256": "2" * 64,
            "required_capabilities": copy.deepcopy(a.REQUIRED_CAPABILITIES),
            "extra": True,
        }

        def extra_runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, json.dumps(value).encode(), b"")

        with self.assertRaisesRegex(a.AttestationError, "fields differ"):
            a.DockerClient(runner=extra_runner).runtime_attestation(self.IMAGE_ID, a.PROD_RUNTIME_PATH)

    def test_test_image_environment_is_inspected_by_immutable_id(self):
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            return subprocess.CompletedProcess(
                command, 0,
                json.dumps([
                    "PATH=/usr/bin",
                    *[name + "=" + value for name, value in a.TEST_REQUIRED_ENVIRONMENT.items()],
                ]).encode(),
                b"",
            )

        result = a.DockerClient(runner=runner).image_environment(self.IMAGE_ID)
        self.assertEqual(result, a.TEST_REQUIRED_ENVIRONMENT)
        self.assertEqual(calls[0][0][:3], ["docker", "image", "inspect"])
        self.assertEqual(calls[0][0][3], self.IMAGE_ID)
        self.assertEqual(calls[0][1]["timeout"], 10)

        def wrong_runner(command, **kwargs):
            return subprocess.CompletedProcess(
                command, 0,
                json.dumps(["GO_EDGE_REAL_GO=/wrong", "GO_EDGE_REAL_GO=" + a.TEST_GO_REAL_PATH]).encode(),
                b"",
            )

        with self.assertRaisesRegex(a.AttestationError, "missing, duplicated, or incorrect"):
            a.DockerClient(runner=wrong_runner).image_environment(self.IMAGE_ID)

        for missing in a.TEST_REQUIRED_ENVIRONMENT:
            with self.subTest(missing=missing):
                def missing_runner(command, **kwargs):
                    values = [
                        name + "=" + value
                        for name, value in a.TEST_REQUIRED_ENVIRONMENT.items()
                        if name != missing
                    ]
                    return subprocess.CompletedProcess(
                        command, 0, json.dumps(values).encode(), b"",
                    )

                with self.assertRaisesRegex(a.AttestationError, missing):
                    a.DockerClient(runner=missing_runner).image_environment(self.IMAGE_ID)

    def test_created_container_is_never_started_and_cp_tar_is_checked(self):
        copied = tar_bytes([("fixture", b"captured", tarfile.REGTYPE, "")])
        calls = []

        def runner(command, **kwargs):
            calls.append((list(command), kwargs.get("timeout")))
            if command[:2] == ["docker", "create"]:
                return subprocess.CompletedProcess(command, 0, b"b" * 64 + b"\n", b"")
            if command[:2] == ["docker", "cp"]:
                kwargs["stdout"].write(copied)
                return subprocess.CompletedProcess(command, 0, None, b"")
            if command[:3] == ["docker", "rm", "-f"]:
                return subprocess.CompletedProcess(command, 0, b"", b"")
            raise AssertionError(command)

        client = a.DockerClient(runner=runner)
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "result"
            with client.created_container(self.IMAGE_ID) as container_id:
                client.copy_regular_file(container_id, "/path/fixture", destination)
            self.assertEqual(destination.read_bytes(), b"captured")
        commands = [call[0] for call in calls]
        self.assertEqual([command[1] for command in commands], ["create", "cp", "rm"])
        self.assertTrue(all("start" not in command and "exec" not in command for command in commands))
        create = commands[0]
        self.assertEqual(create[-2:], [self.IMAGE_ID, a.NEVER_STARTED_COMMAND])
        self.assertIn("--pull=never", create)
        self.assertIn("--read-only", create)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.fixture = Fixture(self.temporary.name)

    def collect(self):
        return a.collect_evidence(
            self.fixture.verification,
            self.fixture.build_manifest,
            docker=self.fixture.docker,
        )

    def test_collect_captures_all_three_images_and_cross_relations(self):
        evidence = self.collect()
        self.assertTrue(all(evidence["relationships"].values()))
        self.assertEqual(set(evidence["images"]), {"engine", "go", "tests"})
        self.assertEqual(
            set(evidence["images"]["tests"]["files"]),
            {"engine_manifest", "engine_archive", "archive_denort", "deno_cli", "runtime", "go_wrapper", "go_real"},
        )
        self.assertEqual(self.fixture.docker.created, list(self.fixture.image_ids.values()))
        self.assertEqual(self.fixture.docker.probed, [
            (self.fixture.image_ids["go"], a.PROD_RUNTIME_PATH),
            (self.fixture.image_ids["tests"], a.TEST_RUNTIME_PATH),
        ])

    def test_archive_relationship_mutation_is_rejected(self):
        evidence = self.collect()
        evidence["images"]["go"]["files"]["engine_archive"]["sha256"] = "f" * 64
        evidence["relationships"] = a.relationship_values(evidence)
        with self.assertRaisesRegex(a.AttestationError, "archives_match_manifest"):
            a.validate_evidence(evidence)

    def test_manifest_build_flag_types_are_exact(self):
        for name, replacement in (
            ("release_lto", 0),
            ("codegen_units", 16.0),
            ("incremental", 0),
            ("jobs", 2.0),
        ):
            with self.subTest(name=name):
                manifest = copy.deepcopy(self.fixture.manifest)
                manifest["build_flags"][name] = replacement
                with self.assertRaisesRegex(a.AttestationError, name):
                    a.validate_engine_manifest(manifest)

    def test_native_frame_patch_must_match_build_inputs(self):
        manifest = copy.deepcopy(self.fixture.manifest)
        manifest["native_frame_patch_sha256"] = "0" * 64
        with self.assertRaisesRegex(a.AttestationError, "native frame patch hash"):
            a.validate_engine_manifest(manifest)

    def test_runtime_pin_mutation_is_rejected(self):
        evidence = self.collect()
        evidence["images"]["tests"]["runtime_attestation"]["archive_sha256"] = "e" * 64
        evidence["relationships"] = a.relationship_values(evidence)
        with self.assertRaisesRegex(a.AttestationError, "runtime_attestations_identical"):
            a.validate_evidence(evidence)

    def test_test_wrapper_hash_mutation_is_rejected(self):
        evidence = self.collect()
        evidence["images"]["tests"]["files"]["go_wrapper"]["sha256"] = "c" * 64
        evidence["relationships"] = a.relationship_values(evidence)
        with self.assertRaisesRegex(a.AttestationError, "test_go_wrapper_matches_source"):
            a.validate_evidence(evidence)

    def test_recorded_relationship_cannot_be_forged(self):
        evidence = self.collect()
        evidence["relationships"]["manifests_identical"] = False
        with self.assertRaisesRegex(a.AttestationError, "do not match"):
            a.validate_evidence(evidence)

    def test_self_consistent_manifest_relabel_is_rejected_by_runtime_pins(self):
        evidence = self.collect()
        replacement = "d" * 64
        evidence["manifest"]["archive_sha256"] = replacement
        for role in a.IMAGE_ROLES:
            evidence["images"][role]["files"]["engine_archive"]["sha256"] = replacement
        evidence["relationships"] = a.relationship_values(evidence)
        with self.assertRaisesRegex(a.AttestationError, "runtime_pins_match_manifest"):
            a.validate_evidence(evidence)

    def test_verify_ignores_collection_time_and_compares_stable_evidence(self):
        expected = Path(self.temporary.name) / "expected.json"
        checked = Path(self.temporary.name) / "checked.json"
        self.assertEqual(a.execute(
            "collect", self.fixture.verification, self.fixture.build_manifest,
            expected, docker=self.fixture.docker,
        ), 0)
        value = json.loads(expected.read_text())
        value["recorded_at"] = "2000-01-01T00:00:00Z"
        expected.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
        self.assertEqual(a.execute(
            "verify", self.fixture.verification, self.fixture.build_manifest,
            checked, expected_path=expected, docker=self.fixture.docker,
        ), 0)
        self.assertEqual(json.loads(checked.read_text())["status"], "passed")

    def test_verify_ignores_verification_journal_checkpoint_changes(self):
        expected = Path(self.temporary.name) / "expected.json"
        checked = Path(self.temporary.name) / "checked.json"
        self.assertEqual(a.execute(
            "collect", self.fixture.verification, self.fixture.build_manifest,
            expected, docker=self.fixture.docker,
        ), 0)
        verification = json.loads(self.fixture.verification.read_text())
        verification["stage"] = "later-release-stage"
        verification["updated_at"] = "2030-01-01T00:00:00Z"
        self.fixture.verification.write_text(json.dumps(verification, indent=2) + "\n")
        self.assertEqual(a.execute(
            "verify", self.fixture.verification, self.fixture.build_manifest,
            checked, expected_path=expected, docker=self.fixture.docker,
        ), 0)
        result = json.loads(checked.read_text())
        self.assertEqual(result["status"], "passed")
        self.assertNotEqual(
            result["evidence"]["source"]["verification_sha256"],
            json.loads(expected.read_text())["evidence"]["source"]["verification_sha256"],
        )

    def test_verify_rejects_live_verification_image_id_drift(self):
        expected = Path(self.temporary.name) / "expected.json"
        checked = Path(self.temporary.name) / "checked.json"
        self.assertEqual(a.execute(
            "collect", self.fixture.verification, self.fixture.build_manifest,
            expected, docker=self.fixture.docker,
        ), 0)
        old_id = self.fixture.image_ids["go"]
        new_id = "sha256:" + "7" * 64
        verification = json.loads(self.fixture.verification.read_text())
        verification["images"]["go"]["id"] = new_id
        self.fixture.verification.write_text(json.dumps(verification) + "\n")
        for (image_id, path), contents in list(self.fixture.docker.files.items()):
            if image_id == old_id:
                self.fixture.docker.files[(new_id, path)] = contents
        self.assertEqual(a.execute(
            "verify", self.fixture.verification, self.fixture.build_manifest,
            checked, expected_path=expected, docker=self.fixture.docker,
        ), 1)
        result = json.loads(checked.read_text())
        self.assertEqual(result["status"], "failed")
        self.assertRegex(result["errors"][0], r"evidence\.images\.go\.id differs")

    def test_verify_rejects_live_verification_image_record_drift(self):
        expected = Path(self.temporary.name) / "expected.json"
        checked = Path(self.temporary.name) / "checked.json"
        self.assertEqual(a.execute(
            "collect", self.fixture.verification, self.fixture.build_manifest,
            expected, docker=self.fixture.docker,
        ), 0)
        verification = json.loads(self.fixture.verification.read_text())
        verification["images"]["go"]["ref"] = "retagged:after-collection"
        self.fixture.verification.write_text(json.dumps(verification) + "\n")
        self.assertEqual(a.execute(
            "verify", self.fixture.verification, self.fixture.build_manifest,
            checked, expected_path=expected, docker=self.fixture.docker,
        ), 1)
        result = json.loads(checked.read_text())
        self.assertEqual(result["status"], "failed")
        self.assertRegex(
            result["errors"][0],
            r"evidence\.source\.verification_image_records_sha256 differs",
        )

    def test_failure_atomically_replaces_stale_success_with_errors(self):
        output = Path(self.temporary.name) / "result.json"
        output.write_text('{"status":"passed"}\n')

        class FailingDocker:
            @contextlib.contextmanager
            def created_container(self, image_id):
                raise a.AttestationError("synthetic Docker failure")
                yield image_id

        self.assertEqual(a.execute(
            "collect", self.fixture.verification, self.fixture.build_manifest,
            output, docker=FailingDocker(),
        ), 1)
        result = json.loads(output.read_text())
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["evidence"], None)
        self.assertEqual(result["errors"], ["synthetic Docker failure"])


if __name__ == "__main__":
    unittest.main()

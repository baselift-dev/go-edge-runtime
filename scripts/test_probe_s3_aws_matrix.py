#!/usr/bin/env python3
"""Safety-contract tests for probe_s3_aws_matrix.py; no AWS calls."""

import sys
import tempfile
import unittest
import datetime as dt
import json
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe_s3_aws_matrix as matrix  # noqa: E402


class AWSMatrixSafetyTests(unittest.TestCase):
    def test_rollover_fixture_retries_partial_file_writes(self):
        self.assertIn("await writeAll(heldMultipart, first)", matrix.USER_SOURCE)
        self.assertIn("await writeAll(heldMultipart, tail)", matrix.USER_SOURCE)
        self.assertIn('if (written <= 0) throw new Error("S3 file write made no progress")', matrix.USER_SOURCE)
        self.assertNotIn("await heldMultipart.write(", matrix.USER_SOURCE)

    def test_recovery_fixture_writes_reads_hashes_and_removes_one_object(self):
        self.assertIn('if (test === "recovery-canary")', matrix.USER_SOURCE)
        self.assertIn("await Deno.writeFile(objectPath, payload)", matrix.USER_SOURCE)
        self.assertIn("await Deno.readFile(objectPath)", matrix.USER_SOURCE)
        self.assertIn('crypto.subtle.digest("SHA-256", observed)', matrix.USER_SOURCE)
        self.assertIn("await Deno.remove(objectPath)", matrix.USER_SOURCE)
        self.assertIn('if (test === "recovery-canary-remove")', matrix.USER_SOURCE)

    def test_explicit_profile_may_use_its_configured_metadata_source(self):
        exported = json.dumps({
            "Version": 1,
            "AccessKeyId": "access",
            "SecretAccessKey": "secret",
            "SessionToken": "token",
        })
        completed = mock.Mock(returncode=0, stdout=exported, stderr="")
        with (
            mock.patch.dict(matrix.os.environ, {}, clear=True),
            mock.patch.object(matrix, "run_command", return_value=completed) as run,
        ):
            credentials = matrix.resolve_credentials("production-role")
        command = run.call_args.args[0]
        child_env = run.call_args.kwargs["env"]
        self.assertEqual(
            command[:3], [matrix.AWS_CLI, "--profile", "production-role"],
        )
        self.assertNotIn("AWS_EC2_METADATA_DISABLED", child_env)
        self.assertEqual(credentials["access_key_id"], "access")

    def test_implicit_credential_probe_disables_metadata_fallback(self):
        exported = json.dumps({
            "Version": 1,
            "AccessKeyId": "access",
            "SecretAccessKey": "secret",
        })
        completed = mock.Mock(returncode=0, stdout=exported, stderr="")
        with (
            mock.patch.dict(matrix.os.environ, {}, clear=True),
            mock.patch.object(matrix, "run_command", return_value=completed) as run,
        ):
            matrix.resolve_credentials()
        child_env = run.call_args.kwargs["env"]
        self.assertEqual(child_env["AWS_EC2_METADATA_DISABLED"], "true")

    def test_top_level_pass_requires_every_real_aws_stage(self):
        self.assertEqual(matrix.final_status(True, "passed", "passed", "passed", "passed"), "passed")
        self.assertEqual(matrix.final_status(False, "passed", "passed", "passed", "passed"), "blocked")
        self.assertEqual(matrix.final_status(True, "blocked", "not-run", "passed", "not-run"), "blocked")
        for missing in ("aws", "fault", "cleanup"):
            states = {"aws": "passed", "fault": "passed", "cleanup": "passed"}
            states[missing] = "skipped"
            self.assertEqual(
                matrix.final_status(True, "passed", states["aws"], states["fault"], states["cleanup"]),
                "failed",
            )
        self.assertEqual(
            matrix.final_status(True, "passed", "passed", "passed", "passed", "failed"),
            "failed",
        )

    def test_temporary_bucket_name_is_scoped_and_dns_safe(self):
        name = matrix.make_bucket_name("go-edge-runtime-probe", "123456789012", "20261008-abcdef12")
        self.assertLessEqual(len(name), 63)
        self.assertRegex(name, r"^[a-z0-9][a-z0-9-]+[a-z0-9]$")
        self.assertIn("123456789012", name)
        with self.assertRaises(ValueError):
            matrix.make_bucket_name("BAD_prefix", "123456789012", "run")

    def test_cleanup_marker_must_match_exact_run(self):
        tags = matrix.marker_tags("run-a")
        self.assertTrue(matrix.marker_matches(tags, "run-a"))
        self.assertFalse(matrix.marker_matches(tags, "run-b"))
        extra = dict(tags, unexpected="value")
        self.assertFalse(matrix.marker_matches(extra, "run-a"))

    def test_env_values_reject_multiline_credentials(self):
        self.assertEqual(matrix.validate_env_value("key", "one-line"), "one-line")
        for value in ("", "line\nbreak", "line\rbreak", "nul\x00byte"):
            with self.assertRaises(ValueError):
                matrix.validate_env_value("secret", value)

    def test_redaction_removes_all_credential_material(self):
        output = matrix.redact("access SECRET token TOKEN", ["SECRET", "TOKEN"])
        self.assertNotIn("SECRET", output)
        self.assertNotIn("TOKEN", output)
        self.assertEqual(output.count("<redacted>"), 2)

    def test_credential_expiration_is_bounded(self):
        now = dt.datetime(2026, 10, 8, tzinfo=dt.timezone.utc)
        self.assertIsNone(matrix.credential_validity_seconds(None, now))
        self.assertEqual(
            matrix.credential_validity_seconds("2026-10-08T00:30:00Z", now),
            1800,
        )
        with self.assertRaises(ValueError):
            matrix.credential_validity_seconds("tomorrow", now)

    def test_credential_expiration_accepts_rfc3339_nano_one_to_nine_digits(self):
        now = dt.datetime(2026, 10, 8, tzinfo=dt.timezone.utc)
        for width in range(1, 10):
            fraction = "1" * width
            with self.subTest(width=width):
                self.assertEqual(
                    matrix.credential_validity_seconds(
                        f"2026-10-08T00:30:00.{fraction}Z", now,
                    ),
                    1800,
                )
        with self.assertRaisesRegex(ValueError, "not an ISO-8601 timestamp"):
            matrix.credential_validity_seconds(
                "2026-10-08T00:30:00.1234567890Z", now,
            )
        self.assertEqual(
            matrix.credential_validity_seconds(
                "2026-10-08T00:30:00.123456789", now,
            ),
            1800,
        )
        self.assertEqual(
            matrix.credential_validity_seconds(
                "2026-10-08T01:30:00.123456789+01:00", now,
            ),
            1800,
        )

    def test_real_and_injected_cases_are_explicitly_separate(self):
        self.assertEqual(
            set(matrix.AWS_RECOVERY_CASES),
            {"invalid-credentials-recovery", "multipart-sigterm-rollover"},
        )
        self.assertIn("delete-partial-retry", matrix.FAULT_CASES)
        self.assertNotIn("delete-partial-retry", matrix.AWS_RECOVERY_CASES)
        self.assertNotEqual(matrix.DETERMINISTIC_INJECTION, matrix.REAL_AWS_OBSERVATION)

    def test_invalid_credentials_are_deterministic_and_recognized(self):
        first = matrix.invalid_credentials("run-a")
        second = matrix.invalid_credentials("run-a")
        self.assertEqual(first, second)
        self.assertRegex(first["access_key_id"], r"^AKIA[A-F0-9]{16}$")
        self.assertTrue(matrix.credential_rejected({"message": "InvalidAccessKeyId"}))
        self.assertTrue(matrix.credential_rejected({"message": "http response error StatusCode: 403"}))
        self.assertFalse(matrix.credential_rejected({"message": "NoSuchKey"}))

    def test_absence_requires_an_explicit_not_found_error(self):
        self.assertEqual(matrix.classify_aws_error("An error occurred (NoSuchBucket) when calling ListObjects"), "NoSuchBucket")
        self.assertEqual(matrix.classify_aws_error("An error occurred (AccessDenied) when calling HeadBucket"), "AccessDenied")
        self.assertTrue(matrix.is_absence_error("NoSuchBucket"))
        self.assertTrue(matrix.is_absence_error("404"))
        self.assertFalse(matrix.is_absence_error("AccessDenied"))
        self.assertFalse(matrix.is_absence_error("unclassified"))

    def test_directory_snapshot_proves_temporary_file_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            secret = root / "aws.env"
            secret.write_text("secret")
            secret.chmod(0o600)
            before = matrix.directory_snapshot(root)
            self.assertEqual(before["files"], 1)
            self.assertEqual(before["mode_0600_files"], 1)
        after = matrix.directory_snapshot(root)
        self.assertEqual(after, {"exists": False, "files": 0, "bytes": 0, "mode_0600_files": 0})

    def test_runtime_cleanup_requires_remove_returncode_and_explicit_absence(self):
        before = mock.Mock(returncode=0, stdout=json.dumps([{"Config": {"Labels": {
            "go-edge-runtime.probe": "s3-aws-matrix", "go-edge-runtime.run-id": "run-1",
        }}}]), stderr="")
        stopped = mock.Mock(returncode=0, stdout="runtime\n", stderr="")
        removed = mock.Mock(returncode=0, stdout="runtime\n", stderr="")
        absent = mock.Mock(returncode=1, stdout="", stderr="Error: No such container: runtime")
        snapshot = {"exists": True, "running": False}
        matrix.CLEANUP_INVENTORY.clear()
        with (
            mock.patch.object(matrix, "docker", side_effect=[before, stopped, removed, absent]),
            mock.patch.object(matrix, "container_snapshot", return_value=snapshot),
        ):
            cleanup = matrix.cleanup_runtime_container("runtime", "run-1")
        self.assertTrue(cleanup["pass"])
        self.assertEqual(cleanup["removal_returncode"], 0)
        self.assertTrue(cleanup["post_remove_absent"])
        self.assertTrue(cleanup["post_remove_process_absent"])

    def test_runtime_cleanup_mutations_fail_closed(self):
        before = mock.Mock(returncode=0, stdout=json.dumps([{"Config": {"Labels": {
            "go-edge-runtime.probe": "s3-aws-matrix", "go-edge-runtime.run-id": "run-1",
        }}}]), stderr="")
        stopped = mock.Mock(returncode=0, stdout="runtime\n", stderr="")
        remove_failed = mock.Mock(returncode=1, stdout="", stderr="busy")
        absent = mock.Mock(returncode=1, stdout="", stderr="No such container")
        matrix.CLEANUP_INVENTORY.clear()
        with (
            mock.patch.object(matrix, "docker", side_effect=[before, stopped, remove_failed, absent]),
            mock.patch.object(matrix, "container_snapshot", return_value={"exists": True}),
        ):
            cleanup = matrix.cleanup_runtime_container("runtime", "run-1")
        self.assertFalse(cleanup["pass"])
        self.assertEqual(cleanup["removal_returncode"], 1)

    def test_runtime_cleanup_refuses_a_name_collision_from_another_run(self):
        foreign = mock.Mock(returncode=0, stdout=json.dumps([{"Config": {"Labels": {
            "go-edge-runtime.probe": "s3-aws-matrix", "go-edge-runtime.run-id": "other-run",
        }}}]), stderr="")
        still_present = mock.Mock(returncode=0, stdout=foreign.stdout, stderr="")
        matrix.CLEANUP_INVENTORY.clear()
        with (
            mock.patch.object(matrix, "docker", side_effect=[foreign, still_present]) as docker,
            mock.patch.object(matrix, "container_snapshot", return_value={"exists": True}),
        ):
            cleanup = matrix.cleanup_runtime_container("runtime", "run-1")
        self.assertFalse(cleanup["pass"])
        self.assertFalse(cleanup["ownership_verified"])
        self.assertIsNone(cleanup["removal_returncode"])
        self.assertEqual(docker.call_count, 2)

    def test_fault_endpoint_thread_and_socket_cleanup_are_hard_requirements(self):
        class Release:
            def set(self):
                return None

        class Socket:
            def __init__(self, descriptor):
                self.descriptor = descriptor

            def fileno(self):
                return self.descriptor

        class Server:
            def __init__(self, descriptor):
                self.socket = Socket(descriptor)

            def shutdown(self):
                return None

            def server_close(self):
                return None

        class Thread:
            def __init__(self, alive):
                self.alive = alive

            def join(self, timeout):
                self.timeout = timeout

            def is_alive(self):
                return self.alive

        def endpoint(descriptor=-1, alive=False):
            return mock.Mock(release=Release(), server=Server(descriptor), thread=Thread(alive))

        matrix.CLEANUP_INVENTORY.clear()
        self.assertTrue(matrix.cleanup_fault_endpoint(endpoint(), "fault", "run-1")["pass"])
        self.assertFalse(matrix.cleanup_fault_endpoint(endpoint(descriptor=3), "fault", "run-1")["pass"])
        self.assertFalse(matrix.cleanup_fault_endpoint(endpoint(alive=True), "fault", "run-1")["pass"])

    def test_temporary_tree_records_each_file_and_directory_removal(self):
        with tempfile.TemporaryDirectory() as parent:
            root = Path(parent) / "s3-aws-matrix-run"
            diagnostic = root / "diagnostics-runtime"
            diagnostic.mkdir(parents=True)
            credential = root / "aws.env"
            credential.write_text("secret")
            credential.chmod(0o600)
            (diagnostic / "host.json").write_text("{}")
            matrix.CLEANUP_INVENTORY.clear()
            cleanup = matrix.cleanup_temporary_tree(root, "run-1")
        self.assertTrue(cleanup["pass"])
        self.assertFalse(cleanup["after_cleanup"]["exists"])
        by_name = {row["name"]: row for row in cleanup["inventory"]}
        self.assertTrue(by_name["aws.env"]["credential_material"])
        self.assertEqual(by_name["aws.env"]["mode_before"], "0o600")
        self.assertTrue(all(row["removal_returncode"] == 0 for row in cleanup["inventory"]))
        self.assertTrue(all(row["post_remove_absent"] is True for row in cleanup["inventory"]))

    def test_eager_temporary_file_cleanup_records_return_and_absence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "download"
            path.write_bytes(b"payload")
            path.chmod(0o600)
            matrix.CLEANUP_INVENTORY.clear()
            cleanup = matrix.cleanup_temporary_file(path, "run-1", "aws-recovery-content")
            self.assertTrue(cleanup["pass"])
            self.assertEqual(cleanup["removal_returncode"], 0)
            self.assertTrue(cleanup["post_remove_absent"])
            self.assertEqual(cleanup["mode_before"], "0o600")
            self.assertFalse(path.exists())

    def test_combined_cleanup_rejects_any_inventory_or_bucket_mutation(self):
        bucket = {
            "status": "passed", "bucket": "bucket", "run_id": "run-1",
            "delete_bucket_returncode": 0, "bucket_absent": True,
            "objects_absent": True, "multipart_uploads_absent": True,
        }
        matrix.CLEANUP_INVENTORY[:] = [{
            "kind": "docker_container", "name": "runtime", "pass": True,
            "removal_returncode": 0, "post_remove_absent": True,
        }]
        self.assertTrue(matrix.combined_cleanup(bucket, True)["pass"])
        mutations = (
            dict(bucket, delete_bucket_returncode=1),
            dict(bucket, bucket_absent=False),
            dict(bucket, objects_absent=False),
            dict(bucket, multipart_uploads_absent=False),
        )
        for mutation in mutations:
            matrix.CLEANUP_INVENTORY[:] = [{"kind": "docker_container", "pass": True}]
            self.assertFalse(matrix.combined_cleanup(mutation, True)["pass"])
        matrix.CLEANUP_INVENTORY[:] = [{"kind": "docker_container", "pass": False}]
        self.assertFalse(matrix.combined_cleanup(bucket, True)["pass"])

    def test_resource_bounds_are_fail_closed(self):
        def snapshot(goroutines, fds, threads, staging=None):
            return {
                "host": {"goroutines": goroutines, "open_fds": fds, "os_threads": threads},
                "s3_staging_temp_files": [] if staging is None else staging,
            }
        bounded = matrix.resource_bounds(snapshot(10, 10, 8), snapshot(25, 18, 12), snapshot(20, 15, 10))
        self.assertTrue(bounded["pass"])
        self.assertEqual(bounded["values"]["open_fds"]["growth_limit"], 32)
        self.assertFalse(matrix.resource_bounds({}, snapshot(1, 1, 1))["pass"])
        self.assertFalse(matrix.resource_bounds(snapshot(10, 10, 8), snapshot(61, 10, 8))["pass"])
        self.assertFalse(
            matrix.resource_bounds(snapshot(10, 10, 8), snapshot(10, 10, 8, [{"change": "A"}]))["pass"]
        )

    def test_real_post_fault_recovery_is_bound_and_leaves_no_residue(self):
        case = "retry-429"
        run_id = "run-1"
        bucket = "tagged-bucket"
        prefix = "matrix/run-1/fault-recovery/retry-429"
        key = prefix + "/recovery-canary-123e4567-e89b-42d3-a456-426614174000/canary.txt"
        payload = b"aws-fault-recovery:run-1:retry-429"
        body = {
            "key": key, "size": len(payload),
            "sha256": matrix.hashlib.sha256(payload).hexdigest(),
            "matched": True, "endpointOverride": "",
        }
        removed = {"key": key, "removed": True, "endpointOverride": ""}
        credentials = {"access_key_id": "a", "secret_access_key": "b", "session_token": ""}
        values = matrix.runtime_env_values(credentials, "us-east-1", bucket, "matrix/run-1")
        snapshot = {
            "host": {"goroutines": 10, "open_fds": 10, "os_threads": 5},
            "s3_staging_temp_files": [],
        }
        def download(arguments, *_args, **_kwargs):
            Path(arguments[-1]).write_bytes(payload)
            return {}
        with tempfile.TemporaryDirectory() as directory:
            with (
                mock.patch.object(matrix, "get_bucket_tags", return_value=matrix.marker_tags(run_id)),
                mock.patch.object(matrix, "start_runtime", return_value="http://runtime"),
                mock.patch.object(matrix, "request", side_effect=[
                    (200, json.dumps(body).encode(), 0.5),
                    (200, json.dumps(removed).encode(), 0.2),
                ]),
                mock.patch.object(matrix, "aws_json", side_effect=download),
                mock.patch.object(matrix, "list_keys", return_value=[]),
                mock.patch.object(matrix, "list_multipart_uploads", return_value=[]),
                mock.patch.object(matrix, "container_snapshot", return_value=snapshot),
                mock.patch.object(matrix, "container_logs", return_value=""),
                mock.patch.object(
                    matrix, "cleanup_runtime_container",
                    return_value={
                        "pass": True, "container_after_stop": snapshot,
                        "kind": "docker_container", "name": "runtime",
                        "removal_returncode": 0, "post_remove_absent": True,
                    },
                ),
                mock.patch.object(matrix, "docker"),
            ):
                result = matrix.run_real_aws_recovery(
                    case, "sha256:" + "a" * 64, "sha256:" + "a" * 64,
                    Path(directory) / "fixture", Path(directory), values,
                    bucket, "matrix/run-1", run_id, {}, credentials,
                )
                env_text = (Path(directory) / ("env-aws-recovery-" + case)).read_text()
        self.assertTrue(result["pass"])
        self.assertEqual(result["bucket_tags"], matrix.marker_tags(run_id))
        self.assertEqual(result["prefix"], prefix)
        self.assertEqual(result["key"], key)
        self.assertEqual(result["remaining_objects"], [])
        self.assertEqual(result["remaining_multipart_uploads"], [])
        self.assertNotIn("S3_ENDPOINT_URL", env_text)
        self.assertIn("S3_PREFIX=" + prefix, env_text)

    def test_controlled_delete_returns_partial_error_then_recovers(self):
        endpoint = matrix.FaultEndpoint("127.0.0.1", "delete-partial-retry")
        try:
            base = "http://127.0.0.1:%d/matrix-bucket" % endpoint.port
            with urllib.request.urlopen(base + "?list-type=2&prefix=prefix%2F", timeout=2) as response:
                listing = response.read()
            self.assertIn(b"prefix/item-a", listing)
            payload = b"<Delete><Object><Key>prefix/item-a</Key></Object><Object><Key>prefix/item-b</Key></Object></Delete>"
            request = urllib.request.Request(base + "?delete", data=payload, method="POST")
            with urllib.request.urlopen(request, timeout=2) as response:
                first = response.read()
            self.assertIn(b"<Error>", first)
            with urllib.request.urlopen(request, timeout=2) as response:
                second = response.read()
            self.assertNotIn(b"<Error>", second)
            self.assertEqual(endpoint.delete_calls, 2)
            self.assertEqual(endpoint.objects, set())
        finally:
            endpoint.close()

    def test_cleanup_proves_bucket_object_and_multipart_absence(self):
        credentials = {"access_key_id": "a", "secret_access_key": "b", "session_token": ""}
        absence = {"absent": True, "exit_code": 255, "error_code": "NoSuchBucket"}
        with (
            mock.patch.object(matrix, "get_bucket_tags", return_value=matrix.marker_tags("run")),
            mock.patch.object(
                matrix,
                "list_multipart_uploads",
                side_effect=[
                    [{"key": "prefix/object", "upload_id": "upload"}],
                    [],
                ],
            ),
            mock.patch.object(matrix, "list_keys", side_effect=[["prefix/object"], ["prefix/object"], [], []]),
            mock.patch.object(matrix, "aws_json", return_value={}),
            mock.patch.object(matrix, "aws_no_output", return_value=mock.Mock(returncode=0)),
            mock.patch.object(matrix, "aws_absence_probe", return_value=absence),
        ):
            result = matrix.cleanup_temporary_bucket("bucket", "run", {}, credentials)
        self.assertEqual(result["status"], "passed")
        self.assertTrue(result["bucket_absent"])
        self.assertTrue(result["objects_absent"])
        self.assertTrue(result["multipart_uploads_absent"])
        self.assertEqual(result["delete_bucket_returncode"], 0)
        self.assertTrue(result["before_bucket_delete"]["objects_absent"])
        self.assertTrue(result["before_bucket_delete"]["multipart_uploads_absent"])

    def test_cleanup_does_not_treat_access_denied_as_absence(self):
        credentials = {"access_key_id": "a", "secret_access_key": "b", "session_token": ""}
        denied = {"absent": False, "exit_code": 255, "error_code": "AccessDenied"}
        with (
            mock.patch.object(matrix, "get_bucket_tags", return_value=matrix.marker_tags("run")),
            mock.patch.object(matrix, "list_multipart_uploads", side_effect=[[], []]),
            mock.patch.object(matrix, "list_keys", side_effect=[[], [], []]),
            mock.patch.object(matrix, "aws_no_output", return_value=mock.Mock(returncode=0)),
            mock.patch.object(matrix, "aws_absence_probe", return_value=denied),
        ):
            result = matrix.cleanup_temporary_bucket("bucket", "run", {}, credentials)
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["bucket_absent"])

    def test_cleanup_requires_no_such_bucket_for_data_list_operations(self):
        credentials = {"access_key_id": "a", "secret_access_key": "b", "session_token": ""}
        ambiguous = [
            {"absent": True, "exit_code": 255, "error_code": "404"},
            {"absent": True, "exit_code": 255, "error_code": "404"},
            {"absent": True, "exit_code": 255, "error_code": "NoSuchBucket"},
        ]
        with (
            mock.patch.object(matrix, "get_bucket_tags", return_value=matrix.marker_tags("run")),
            mock.patch.object(matrix, "list_multipart_uploads", side_effect=[[], []]),
            mock.patch.object(matrix, "list_keys", side_effect=[[], [], []]),
            mock.patch.object(matrix, "aws_no_output", return_value=mock.Mock(returncode=0)),
            mock.patch.object(matrix, "aws_absence_probe", side_effect=ambiguous),
        ):
            result = matrix.cleanup_temporary_bucket("bucket", "run", {}, credentials)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["reason"], "post-cleanup absence proof failed")


if __name__ == "__main__":
    unittest.main()

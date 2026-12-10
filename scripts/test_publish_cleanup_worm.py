import base64
import copy
import datetime as dt
import errno
import hashlib
import json
import os
import signal
import tempfile
import unittest
import weakref
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts import publish_cleanup_worm as publisher
from scripts import publish_release_worm as release_worm
from scripts import test_release_cleanup_sidecar as sidecar_fixture


RUN_ID = "20261010T120000Z-abcdef123456"
ACCOUNT = "123456789012"
PREFIX = f"arn:aws:sts::{ACCOUNT}:assumed-role/release/"
UPLOADER = PREFIX + "publisher"
CANDIDATE = "sha256:" + "a" * 64
PAIR = "b" * 64
SHA256SUMS = "c" * 64
ARCHIVE = "d" * 64
OFFLINE = "e" * 64
PRIMARY_OBJECT = "f" * 64
BUCKET = "release-worm"
KEY = f"cleanup/{RUN_ID}/evidence.pax"
REGION = "us-east-1"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_bytes(value) -> bytes:
    return json.dumps(value, indent=2, sort_keys=True).encode() + b"\n"


def utc(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z",
    )


def stream(value: str) -> dict:
    raw = value.encode()
    return {
        "encoding": "utf-8", "text": value, "bytes": len(raw),
        "sha256": sha(raw),
    }


def command_row(argv, *, value=None, stdout=None, stderr="", exit_code=0,
                timed_out=False):
    if stdout is None:
        stdout = "" if value is None else json.dumps(value, sort_keys=True) + "\n"
    return {
        "argv": list(argv), "started_at_ns": 1, "finished_at_ns": 2,
        "exit_code": exit_code, "timed_out": timed_out,
        "stdout": stream(stdout), "stderr": stream(stderr),
        "combined_nul_sha256": sha(stdout.encode() + b"\0" + stderr.encode()),
        "inherited_file_descriptor_count": 0, "process_cleanup": {},
    }


def option(argv, name):
    return argv[argv.index(name) + 1]


class FakeAWS:
    def __init__(self):
        self.calls = []
        self.objects = {}
        self.version_counter = 0
        self.put_count = 0
        self.list_count = 0
        self.fresh_412 = False
        self.race_412 = False
        self.timeout_without_commit = False
        self.fail_next_online_head = False
        self.primary_receipt = None
        self.primary_head_count = 0
        self.fail_primary_head = False
        self.drift_primary_second_head = False
        self.primary_missing = False
        self.primary_timeout = False
        self.primary_wrong_version = False
        self.primary_retention_drift = False
        self.truncated = False
        self.extra_delete_marker = False
        self.current_arn = UPLOADER
        self.on_put = None
        self.on_primary_head = None
        self.on_list_versions = None

    def __call__(self, argv, _timeout, pass_fds=()):
        argv = list(argv)
        self.calls.append(argv)
        operation = argv[2] if len(argv) > 2 else ""
        if operation == "get-caller-identity":
            return command_row(argv, value={
                "Account": ACCOUNT, "Arn": self.current_arn, "UserId": "u",
            })
        if operation == "head-bucket":
            return command_row(argv, value={
                "AccessPointAlias": False,
                "BucketArn": f"arn:aws:s3:::{BUCKET}",
                "BucketRegion": REGION,
            })
        if operation == "get-bucket-location":
            return command_row(argv, value={"LocationConstraint": None})
        if operation == "get-bucket-versioning":
            return command_row(argv, value={"Status": "Enabled"})
        if operation == "get-bucket-ownership-controls":
            return command_row(argv, value={
                "OwnershipControls": {
                    "Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}],
                },
            })
        if operation == "get-object-lock-configuration":
            return command_row(argv, value={
                "ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"},
            })
        if operation == "put-object":
            self.put_count += 1
            if self.fresh_412 or (self.objects and not self.race_412):
                return command_row(
                    argv, stdout="",
                    stderr=("An error occurred (PreconditionFailed) when calling "
                            "the PutObject operation: condition failed\n"),
                    exit_code=254,
                )
            if self.timeout_without_commit:
                return command_row(argv, stdout="", timed_out=True, exit_code=None)
            descriptor = pass_fds[0]
            size = os.fstat(descriptor).st_size
            data = os.pread(descriptor, size, 0)
            expected = base64.b64encode(hashlib.sha256(data).digest()).decode()
            if option(argv, "--checksum-sha256") != expected:
                return command_row(argv, stdout="", stderr="bad checksum\n", exit_code=2)
            self.version_counter += 1
            version = f"cleanup-version-{self.version_counter}"
            self.objects[version] = {
                "VersionId": version, "ContentLength": len(data),
                "ChecksumSHA256": expected, "ChecksumType": "FULL_OBJECT",
                "Metadata": json.loads(option(argv, "--metadata")),
                "ObjectLockMode": "COMPLIANCE",
                "ObjectLockRetainUntilDate": option(
                    argv, "--object-lock-retain-until-date",
                ),
            }
            if self.on_put is not None:
                self.on_put()
            if self.race_412:
                self.race_412 = False
                return command_row(
                    argv, stdout="",
                    stderr=("An error occurred (PreconditionFailed) when calling "
                            "the PutObject operation: condition failed\n"),
                    exit_code=254,
                )
            return command_row(argv, value={
                "VersionId": version, "ChecksumSHA256": expected,
            })
        if operation == "list-object-versions":
            self.list_count += 1
            if self.on_list_versions is not None:
                self.on_list_versions(self.list_count)
            versions = [
                {"Key": KEY, "VersionId": version}
                for version in self.objects
            ]
            markers = ([{"Key": KEY, "VersionId": "delete-version"}]
                       if self.extra_delete_marker else [])
            return command_row(argv, value={
                "Versions": versions, "DeleteMarkers": markers,
                "IsTruncated": self.truncated,
            })
        if operation == "head-object":
            version = option(argv, "--version-id")
            key = option(argv, "--key")
            if (self.primary_receipt is not None
                    and key == self.primary_receipt["key"]
                    and version == self.primary_receipt["version_id"]):
                self.primary_head_count += 1
                if self.on_primary_head is not None:
                    self.on_primary_head(self.primary_head_count)
                if self.primary_missing:
                    return command_row(
                        argv, stdout="", stderr="NoSuchVersion\n", exit_code=254,
                    )
                if self.primary_timeout:
                    return command_row(
                        argv, stdout="", timed_out=True, exit_code=None,
                    )
                value = {
                    "VersionId": version,
                    "ContentLength": self.primary_receipt["object_size_bytes"],
                    "ChecksumSHA256": base64.b64encode(bytes.fromhex(
                        self.primary_receipt["object_sha256"],
                    )).decode(),
                    "ChecksumType": "FULL_OBJECT",
                    "Metadata": copy.deepcopy(self.primary_receipt["metadata"]),
                    "ObjectLockMode": "COMPLIANCE",
                    "ObjectLockRetainUntilDate": self.primary_receipt[
                        "retention_until"
                    ],
                }
                if self.fail_primary_head:
                    value["ChecksumSHA256"] = base64.b64encode(b"x" * 32).decode()
                if self.primary_wrong_version:
                    value["VersionId"] = "wrong-primary-version"
                if self.drift_primary_second_head and self.primary_head_count >= 2:
                    value["Metadata"]["run-id"] = "drift"
            else:
                value = copy.deepcopy(self.objects[version])
            if self.fail_next_online_head and not (
                self.primary_receipt is not None
                and key == self.primary_receipt["key"]
            ):
                self.fail_next_online_head = False
                value["ChecksumSHA256"] = base64.b64encode(b"x" * 32).decode()
            return command_row(argv, value=value)
        if operation == "get-object-retention":
            version = option(argv, "--version-id")
            key = option(argv, "--key")
            if (self.primary_receipt is not None
                    and key == self.primary_receipt["key"]
                    and version == self.primary_receipt["version_id"]):
                retention_until = self.primary_receipt["retention_until"]
                if self.primary_retention_drift:
                    retention_until = "2030-01-01T00:00:00Z"
            else:
                retention_until = self.objects[version][
                    "ObjectLockRetainUntilDate"
                ]
            return command_row(argv, value={"Retention": {
                "Mode": "COMPLIANCE",
                "RetainUntilDate": retention_until,
            }})
        return command_row(argv, stdout="", stderr="unknown fake AWS operation\n",
                           exit_code=2)


class CleanupPublisherFixture:
    def __init__(self, root: Path):
        del root
        self.sidecar_case = sidecar_fixture.ReleaseCleanupSidecarTests(
            methodName="test_pass_uses_only_exact_captured_resource_commands",
        )
        self.sidecar_case.setUp()
        self._cleanup_finalizer = weakref.finalize(
            self, self.sidecar_case.doCleanups,
        )
        report, _executor = self.sidecar_case.run_case()
        if report.get("pass") is not True:
            raise AssertionError(f"sidecar fixture did not pass: {report['errors']}")
        self.root = self.sidecar_case.root
        self.cleanup = self.sidecar_case.output
        self.primary = self.sidecar_case.trust_path
        self.output_dir = self.root / "worm-output"
        self.output_dir.mkdir(mode=0o700)
        self.bundle = self.output_dir / "cleanup.pax"
        self.receipt = self.output_dir / "cleanup-receipt.json"
        self.primary_receipt = json.loads(self.primary.read_text())
        primary_intent_path = self.primary.with_name(
            self.primary.name + ".intent.json",
        )
        self.primary_intent = json.loads(primary_intent_path.read_text())
        self.report = report

    def close(self):
        self._cleanup_finalizer()

    def rechecksum(self):
        checksum = self.cleanup / "SHA256SUMS"
        if checksum.exists():
            checksum.chmod(0o644)
        rows = []
        for path in sorted(self.cleanup.rglob("*")):
            if path.is_file() and path.name != "SHA256SUMS":
                rows.append((sha(path.read_bytes()), path.relative_to(self.cleanup).as_posix()))
        checksum.write_bytes("".join(
            f"{digest}  {name}\n" for digest, name in rows
        ).encode())
        for path in self.cleanup.rglob("*"):
            path.chmod(0o555 if path.is_dir() else 0o444)
        self.cleanup.chmod(0o555)

    def mutate_report(self, callback):
        self.cleanup.chmod(0o755)
        path = self.cleanup / "cleanup-report.json"
        path.chmod(0o644)
        value = json.loads(path.read_text())
        callback(value)
        path.write_bytes(json_bytes(value))
        self.rechecksum()

    def mutate_report_transaction(self, callback):
        self.cleanup.chmod(0o755)
        report_path = self.cleanup / "cleanup-report.json"
        transaction_path = self.cleanup / "transaction.json"
        report_path.chmod(0o644)
        transaction_path.chmod(0o644)
        report = json.loads(report_path.read_text())
        transaction = json.loads(transaction_path.read_text())
        callback(report, transaction)
        report_path.write_bytes(json_bytes(report))
        transaction_path.write_bytes(json_bytes(transaction))
        self.report = report
        self.rechecksum()


class PublishCleanupWormTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.fixture = CleanupPublisherFixture(Path(self.temporary.name))
        self.addCleanup(self.fixture.close)
        self.aws = FakeAWS()
        self.aws.primary_receipt = self.fixture.primary_receipt
        cli = SimpleNamespace(path=Path("/usr/local/bin/aws"), sha256="6" * 64)
        ca = SimpleNamespace(
            path=Path("/etc/pki/tls/certs/ca-bundle.crt"), sha256="7" * 64,
        )
        patcher = mock.patch.object(
            publisher.release_worm, "trusted_aws_runtime", return_value=(cli, ca),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def publish(self, *, resume=False, retention_days=366,
                audit_retention_days=365, aws=None, phase_changed=None,
                bucket=BUCKET, key=KEY):
        selected_aws = aws or self.aws
        if isinstance(selected_aws, FakeAWS):
            selected_aws.primary_receipt = self.fixture.primary_receipt
        return publisher.publish(
            self.fixture.cleanup, self.fixture.primary,
            self.fixture.bundle, self.fixture.receipt,
            bucket=bucket, key=key, region=REGION, profile="default",
            retention_days=retention_days,
            audit_retention_days=audit_retention_days,
            resume=resume, execute=selected_aws,
            phase_changed=phase_changed,
        )

    def test_success_binds_sources_primary_intents_and_exact_put(self):
        events = []
        original_write = publisher.write_json_no_clobber

        def observed_write(binding, value, label):
            events.append(label)
            return original_write(binding, value, label)

        original_execute = self.aws

        def observed_execute(argv, timeout, pass_fds=()):
            if "get-caller-identity" in argv:
                events.append("sts")
            if "put-object" in argv:
                events.append("put")
            return original_execute(argv, timeout, pass_fds=pass_fds)

        with mock.patch.object(
            publisher, "write_json_no_clobber", side_effect=observed_write,
        ):
            receipt = self.publish(aws=observed_execute)
        publisher.validate_receipt_shape(receipt)
        self.assertLess(events.index("sts"), events.index("intent"))
        self.assertLess(events.index("intent"), events.index("put"))
        self.assertEqual(receipt["principal_arn"], UPLOADER)
        self.assertEqual(
            receipt["primary_trust_intent_sha256"],
            self.fixture.primary_receipt["publish_intent_sha256"],
        )
        bucket_path = self.fixture.primary.with_name(
            self.fixture.primary.name + ".bucket-create.json",
        )
        self.assertEqual(
            receipt["primary_bucket_create_intent_sha256"],
            sha(bucket_path.read_bytes()),
        )
        for path in (
            self.fixture.bundle, self.fixture.receipt,
            self.fixture.receipt.with_name(self.fixture.receipt.name + ".intent.json"),
        ):
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
        put = next(argv for argv in self.aws.calls if "put-object" in argv)
        self.assertEqual(put[0], "/usr/local/bin/aws")
        self.assertEqual(option(put, "--if-none-match"), "*")
        self.assertEqual(option(put, "--expected-bucket-owner"), ACCOUNT)
        metadata = json.loads(option(put, "--metadata"))
        self.assertEqual(metadata, receipt["metadata"])
        self.assertEqual(metadata["uploader-principal-arn"], UPLOADER)

    def test_formal_cleanup_publisher_main_revalidates_python_runtime(self):
        args = SimpleNamespace(
            cleanup_root=str(self.fixture.cleanup),
            primary_trust_receipt=str(self.fixture.primary),
            bundle_output=str(self.fixture.bundle),
            output_receipt=str(self.fixture.receipt), bucket=BUCKET, key=KEY,
            region=REGION, profile="default", retention_days=366,
            audit_retention_days=365, resume=False,
        )
        parsed = SimpleNamespace(parse_args=lambda _argv: args)
        receipt = {
            "run_id": RUN_ID, "storage_uri": f"s3://{BUCKET}/{KEY}",
            "version_id": "cleanup-version-1",
        }
        with mock.patch.object(publisher, "parser", return_value=parsed), \
             mock.patch.object(
                 publisher.release_host_runtime, "validate_current_python",
                 return_value=True,
             ) as validate, \
             mock.patch.object(publisher, "publish", return_value=receipt), \
             mock.patch("builtins.print"):
            self.assertEqual(publisher.main(), 0)
        validate.assert_called_once_with(
            Path(publisher.__file__).resolve().parents[1],
            expected_docker_host=publisher.release_host_runtime.DOCKER_HOST,
        )

    def test_primary_exact_version_failure_prevents_cleanup_upload(self):
        self.aws.fail_primary_head = True
        with self.assertRaisesRegex(
            publisher.CleanupWormError,
            "primary WORM exact-version online verification failed",
        ):
            self.publish()
        self.assertEqual(self.aws.put_count, 0)

    def test_primary_absence_timeout_version_and_retention_fail_before_upload(self):
        for flag in (
            "primary_missing", "primary_timeout", "primary_wrong_version",
            "primary_retention_drift",
        ):
            with self.subTest(flag=flag):
                aws = FakeAWS()
                aws.primary_receipt = self.fixture.primary_receipt
                setattr(aws, flag, True)
                with self.assertRaisesRegex(
                    publisher.CleanupWormError,
                    "primary WORM exact-version online verification failed",
                ):
                    self.publish(aws=aws)
                self.assertEqual(aws.put_count, 0)
                self.fixture.bundle.unlink(missing_ok=True)

    def test_primary_online_drift_before_commit_prevents_cleanup_upload(self):
        self.aws.drift_primary_second_head = True
        with self.assertRaisesRegex(
            publisher.CleanupWormError,
            "primary WORM exact-version online verification failed|online identity drifted",
        ):
            self.publish()
        self.assertEqual(self.aws.put_count, 0)
        self.assertGreaterEqual(self.aws.primary_head_count, 2)

    def test_primary_remaining_retention_is_checked_initially_and_precommit(self):
        original = publisher.require_primary_remaining_retention
        with mock.patch.object(
            publisher, "require_primary_remaining_retention", wraps=original,
        ) as checked:
            self.publish()
        self.assertEqual(
            [call.args[1] for call in checked.call_args_list],
            ["initial", "precommit"],
        )

        receipt = copy.deepcopy(self.fixture.primary_receipt)
        now = dt.datetime.now(dt.timezone.utc)
        receipt["retention_until"] = utc(
            now + dt.timedelta(
                days=receipt["audit_retention_days"],
                seconds=receipt["cleanup_max_seconds"] - 1,
            ),
        )
        with self.assertRaisesRegex(
            publisher.CleanupWormError, "remaining retention",
        ):
            publisher.require_primary_remaining_retention(receipt, "boundary")

    def test_signal_during_second_primary_head_never_uploads_or_receipts(self):
        for signum in publisher.HANDLED_SIGNALS:
            with self.subTest(signal=signal.Signals(signum).name), \
                    tempfile.TemporaryDirectory() as directory:
                fixture = CleanupPublisherFixture(Path(directory))
                self.addCleanup(fixture.close)
                aws = FakeAWS()
                aws.primary_receipt = fixture.primary_receipt

                def send_on_second(count):
                    if count == 2:
                        os.kill(os.getpid(), signum)

                aws.on_primary_head = send_on_second
                old = signal.getsignal(signum)

                def interrupted(received, _frame):
                    raise publisher.CleanupWormInterrupted(
                        f"received {signal.Signals(received).name}",
                    )

                signal.signal(signum, interrupted)
                phases = []
                try:
                    with self.assertRaises(publisher.CleanupWormInterrupted):
                        publisher.publish(
                            fixture.cleanup, fixture.primary,
                            fixture.bundle, fixture.receipt,
                            bucket=BUCKET, key=KEY, region=REGION,
                            profile="default", retention_days=366,
                            audit_retention_days=365, execute=aws,
                            phase_changed=phases.append,
                        )
                finally:
                    signal.signal(signum, old)
                self.assertEqual(aws.put_count, 0)
                self.assertFalse(fixture.receipt.exists())
                self.assertEqual(phases, [])

    def test_resume_empty_history_signal_never_uploads_or_receipts(self):
        for signum in publisher.HANDLED_SIGNALS:
            with self.subTest(signal=signal.Signals(signum).name), \
                    tempfile.TemporaryDirectory() as directory:
                fixture = CleanupPublisherFixture(Path(directory))
                self.addCleanup(fixture.close)
                publisher.cleanup_worm_bundle.build_bundle(
                    fixture.cleanup, fixture.primary, fixture.bundle,
                )
                aws = FakeAWS()
                aws.primary_receipt = fixture.primary_receipt

                def send_during_recovery(_count):
                    os.kill(os.getpid(), signum)

                aws.on_list_versions = send_during_recovery
                old = signal.getsignal(signum)

                def interrupted(received, _frame):
                    raise publisher.CleanupWormInterrupted(
                        f"received {signal.Signals(received).name}",
                    )

                signal.signal(signum, interrupted)
                phases = []
                try:
                    with self.assertRaises(publisher.CleanupWormInterrupted):
                        publisher.publish(
                            fixture.cleanup, fixture.primary,
                            fixture.bundle, fixture.receipt,
                            bucket=BUCKET, key=KEY, region=REGION,
                            profile="default", retention_days=366,
                            audit_retention_days=365, resume=True,
                            execute=aws, phase_changed=phases.append,
                        )
                finally:
                    signal.signal(signum, old)
                self.assertEqual(aws.put_count, 0)
                self.assertFalse(fixture.receipt.exists())
                self.assertEqual(phases, [])

    def test_signal_in_commit_callback_prevents_first_put(self):
        for signum in publisher.HANDLED_SIGNALS:
            with self.subTest(signal=signal.Signals(signum).name), \
                    tempfile.TemporaryDirectory() as directory:
                fixture = CleanupPublisherFixture(Path(directory))
                self.addCleanup(fixture.close)
                aws = FakeAWS()
                aws.primary_receipt = fixture.primary_receipt
                old = signal.getsignal(signum)

                def interrupted(received, _frame):
                    raise publisher.CleanupWormInterrupted(
                        f"received {signal.Signals(received).name}",
                    )

                def phase_changed(value):
                    if value == "commit":
                        os.kill(os.getpid(), signum)

                signal.signal(signum, interrupted)
                try:
                    with self.assertRaises(publisher.CleanupWormInterrupted):
                        publisher.publish(
                            fixture.cleanup, fixture.primary,
                            fixture.bundle, fixture.receipt,
                            bucket=BUCKET, key=KEY, region=REGION,
                            profile="default", retention_days=366,
                            audit_retention_days=365, execute=aws,
                            phase_changed=phase_changed,
                        )
                finally:
                    signal.signal(signum, old)
                self.assertEqual(aws.put_count, 0)
                self.assertFalse(fixture.receipt.exists())

    def test_post_put_signals_persist_receipt_then_require_explicit_resume(self):
        original_publish = publisher.publish
        for signum in publisher.HANDLED_SIGNALS:
            with self.subTest(signal=signal.Signals(signum).name), \
                    tempfile.TemporaryDirectory() as directory:
                fixture = CleanupPublisherFixture(Path(directory))
                self.addCleanup(fixture.close)
                aws = FakeAWS()
                aws.primary_receipt = fixture.primary_receipt

                def send_after_put():
                    os.kill(os.getpid(), signum)

                aws.on_put = send_after_put

                def invoke(*args, **kwargs):
                    return original_publish(*args, **kwargs, execute=aws)

                arguments = [
                    "--cleanup-root", str(fixture.cleanup),
                    "--primary-trust-receipt", str(fixture.primary),
                    "--bundle-output", str(fixture.bundle),
                    "--output-receipt", str(fixture.receipt),
                    "--bucket", BUCKET, "--key", KEY,
                    "--region", REGION, "--profile", "default",
                    "--retention-days", "366",
                    "--audit-retention-days", "365",
                ]
                with mock.patch.object(
                    publisher, "publish", side_effect=invoke,
                ), mock.patch("builtins.print") as printed:
                    first = publisher.main(arguments)
                self.assertEqual(first, 1)
                interrupted = json.loads(printed.call_args.args[0])
                self.assertEqual(interrupted["status"], "interrupted")
                self.assertTrue(interrupted["receipt_persisted"])
                self.assertEqual(
                    interrupted["deferred_signals"],
                    [signal.Signals(signum).name],
                )
                self.assertEqual(aws.put_count, 1)
                self.assertTrue(fixture.receipt.exists())
                persisted = publisher.validate_receipt_shape(
                    json.loads(fixture.receipt.read_text()),
                )
                self.assertEqual(persisted["version_id"], "cleanup-version-1")

                aws.on_put = None
                with mock.patch.object(
                    publisher, "publish", side_effect=invoke,
                ), mock.patch("builtins.print"):
                    resumed = publisher.main(arguments + ["--resume"])
                self.assertEqual(resumed, 0)
                self.assertEqual(aws.put_count, 1)

    def test_fresh_intent_requires_anonymous_publication_before_put(self):
        real_open = os.open
        tmpfile_opens = 0

        def no_tmpfile(path, flags, *args, **kwargs):
            nonlocal tmpfile_opens
            temporary = getattr(os, "O_TMPFILE", 0)
            if temporary and flags & temporary == temporary:
                tmpfile_opens += 1
                if tmpfile_opens == 2:
                    raise OSError(
                        errno.EOPNOTSUPP, "injected intent O_TMPFILE failure",
                    )
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(
            publisher.os, "open", side_effect=no_tmpfile,
        ), self.assertRaisesRegex(
            publisher.CleanupWormError, "intent failed before publication",
        ):
            self.publish()
        self.assertEqual(self.aws.put_count, 0)
        self.assertFalse(self.fixture.receipt.exists())

    def test_post_put_receipt_link_failure_has_no_false_pass_and_recovers(self):
        original_link = publisher.link_anonymous

        def fail_receipt_link(descriptor, parent_descriptor, name):
            if self.aws.put_count:
                raise OSError(errno.EOPNOTSUPP, "injected receipt link failure")
            return original_link(descriptor, parent_descriptor, name)

        with mock.patch.object(
            publisher, "link_anonymous", side_effect=fail_receipt_link,
        ), self.assertRaisesRegex(
            publisher.CleanupWormError, "anonymous publication is unavailable",
        ):
            self.publish()
        self.assertEqual(self.aws.put_count, 1)
        self.assertFalse(self.fixture.receipt.exists())

        receipt = self.publish(resume=True)
        self.assertEqual(receipt["version_id"], "cleanup-version-1")
        self.assertEqual(self.aws.put_count, 1)
        self.assertTrue(self.fixture.receipt.exists())

    def test_post_put_receipt_write_crash_has_no_partial_and_resume_recovers(self):
        original_write_all = publisher.write_all
        real_write = os.write
        fail_receipt = {"active": False}

        def arm_failure():
            fail_receipt["active"] = True

        def crash_write(descriptor, data):
            if fail_receipt["active"]:
                real_write(descriptor, data[:max(1, len(data) // 2)])
                raise OSError("injected receipt write crash")
            return original_write_all(descriptor, data)

        self.aws.on_put = arm_failure
        with mock.patch.object(
            publisher, "write_all", side_effect=crash_write,
        ), self.assertRaisesRegex(
            publisher.CleanupWormError, "before publication",
        ):
            self.publish()
        self.assertEqual(self.aws.put_count, 1)
        self.assertFalse(self.fixture.receipt.exists())

        self.aws.on_put = None
        fail_receipt["active"] = False
        receipt = self.publish(resume=True)
        self.assertEqual(receipt["version_id"], "cleanup-version-1")
        self.assertEqual(self.aws.put_count, 1)
        self.assertTrue(self.fixture.receipt.exists())

    def test_cleanup_bool_as_int_and_primary_intent_tamper_fail_before_aws(self):
        self.fixture.mutate_report(
            lambda report: report["evidence"]["archive-manifest.json"].__setitem__(
                "size_bytes", True,
            ),
        )
        with self.assertRaises(publisher.CleanupWormError):
            self.publish()
        self.assertEqual(self.aws.calls, [])

        with tempfile.TemporaryDirectory() as directory:
            fixture = CleanupPublisherFixture(Path(directory))
            intent = fixture.primary.with_name(fixture.primary.name + ".intent.json")
            intent.chmod(0o644)
            intent.write_bytes(intent.read_bytes() + b" ")
            intent.chmod(0o444)
            with self.assertRaises(publisher.CleanupWormError):
                publisher.publish(
                    fixture.cleanup, fixture.primary, fixture.bundle, fixture.receipt,
                    bucket=BUCKET, key=KEY, region=REGION, profile="default",
                    retention_days=366, audit_retention_days=365,
                    execute=self.aws,
                )
            self.assertEqual(self.aws.calls, [])

    def test_shallow_transaction_is_rejected_before_aws(self):
        self.fixture.cleanup.chmod(0o755)
        transaction = self.fixture.cleanup / "transaction.json"
        transaction.chmod(0o644)
        transaction.write_bytes(b'{"phase":"committed"}\n')
        self.fixture.rechecksum()
        with self.assertRaisesRegex(
            publisher.CleanupWormError, "transaction fields differ",
        ):
            self.publish()
        self.assertEqual(self.aws.calls, [])

    def test_typed_absence_and_wal_tamper_are_rejected_before_aws(self):
        container_id = next(iter(
            self.fixture.report["cleanup"]["operations"]["containers"],
        ))

        def tamper_absence(report, transaction):
            absence = report["cleanup"]["operations"]["containers"][
                container_id
            ]["id_absence"]
            absence["command"]["exit_code"] = True
            transaction["cleanup_result"] = copy.deepcopy(report["cleanup"])
            for event in transaction["events"]:
                payload = event["payload"]
                if (event["phase"] == "outcome"
                        and payload.get("resource") == "container"
                        and payload.get("operation") == "remove"
                        and payload.get("id") == container_id):
                    payload["id_absence"] = copy.deepcopy(absence)

        self.fixture.mutate_report_transaction(tamper_absence)
        with self.assertRaises(publisher.CleanupWormError):
            self.publish()
        self.assertEqual(self.aws.calls, [])

        with tempfile.TemporaryDirectory() as directory:
            fixture = CleanupPublisherFixture(Path(directory))
            self.addCleanup(fixture.close)

            def tamper_wal(_report, transaction):
                transaction["events"][0]["sequence"] = True

            fixture.mutate_report_transaction(tamper_wal)
            with self.assertRaisesRegex(
                publisher.CleanupWormError, "WAL event differs",
            ):
                publisher.publish(
                    fixture.cleanup, fixture.primary, fixture.bundle, fixture.receipt,
                    bucket=BUCKET, key=KEY, region=REGION, profile="default",
                    retention_days=366, audit_retention_days=365,
                    execute=self.aws,
                )
        self.assertEqual(self.aws.calls, [])

    def test_bucket_key_and_retention_must_match_primary_and_run(self):
        cases = (
            {"bucket": "different-valid-worm-bucket"},
            {"key": "cleanup/different-run/evidence.pax"},
            {"retention_days": 367},
            {"retention_days": 367, "audit_retention_days": 366},
        )
        for options in cases:
            with self.subTest(options=options), self.assertRaises(
                publisher.CleanupWormError,
            ):
                self.publish(**options)
            self.assertEqual(self.aws.calls, [])

    def test_sidecar_deadline_audit_budget_must_match_primary(self):
        def mutate(report, transaction):
            report["deadline"]["audit_retention_seconds"] = 364 * 86400
            transaction["deadline"] = copy.deepcopy(report["deadline"])

        self.fixture.mutate_report_transaction(mutate)
        with self.assertRaisesRegex(
            publisher.CleanupWormError, "deadline or audit retention",
        ):
            self.publish()
        self.assertEqual(self.aws.calls, [])

    def test_archived_source_tamper_is_rejected_before_aws(self):
        self.fixture.cleanup.chmod(0o755)
        evidence_dir = self.fixture.cleanup / "evidence"
        evidence_dir.chmod(0o755)
        run_path = evidence_dir / "production-release-run.json"
        run_path.chmod(0o644)
        run = json.loads(run_path.read_text())
        run["source_sha256"]["scripts/publish_cleanup_worm.py"] = "0" * 64
        run_raw = json_bytes(run)
        run_path.write_bytes(run_raw)

        def bind_tamper(report, _transaction):
            record = report["evidence"]["production-release-run.json"]
            record["sha256"] = sha(run_raw)
            record["size_bytes"] = len(run_raw)

        self.fixture.mutate_report_transaction(bind_tamper)
        with self.assertRaisesRegex(
            publisher.CleanupWormError,
            "differs from archived release|not identity-bound",
        ):
            self.publish()
        self.assertEqual(self.aws.calls, [])

    def test_running_source_inventory_rejects_symlink_selector(self):
        target = Path(publisher.__file__).resolve()
        selector = self.fixture.root / "publisher-selector.py"
        selector.symlink_to(target)
        modules = dict(publisher.RUNNING_SOURCE_MODULES)
        modules["scripts/publish_cleanup_worm.py"] = lambda: selector
        with mock.patch.object(
            publisher, "RUNNING_SOURCE_MODULES", modules,
        ), self.assertRaisesRegex(
            publisher.CleanupWormError, "is not a regular file",
        ):
            publisher.running_source_inventory()

    def test_each_copied_cleanup_evidence_tamper_is_rejected_before_aws(self):
        names = sorted(sidecar_fixture.cleanup.REQUIRED_CLEANUP_EVIDENCE)
        for name in names:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                fixture = CleanupPublisherFixture(Path(directory))
                self.addCleanup(fixture.close)
                evidence_path = fixture.cleanup / "evidence" / name
                fixture.cleanup.chmod(0o755)
                evidence_path.parent.chmod(0o755)
                evidence_path.chmod(0o644)
                tampered = b"{}\n"
                evidence_path.write_bytes(tampered)

                def bind_bytes(report):
                    report["evidence"][name]["sha256"] = sha(tampered)
                    report["evidence"][name]["size_bytes"] = len(tampered)

                fixture.mutate_report(bind_bytes)
                aws = FakeAWS()
                aws.primary_receipt = fixture.primary_receipt
                with self.assertRaises(publisher.CleanupWormError):
                    publisher.publish(
                        fixture.cleanup, fixture.primary,
                        fixture.bundle, fixture.receipt,
                        bucket=BUCKET, key=KEY, region=REGION,
                        profile="default", retention_days=366,
                        audit_retention_days=365, execute=aws,
                    )
                self.assertEqual(aws.calls, [])

    def test_fresh_412_never_recovers_or_adopts(self):
        self.aws.fresh_412 = True
        with self.assertRaisesRegex(publisher.CleanupWormError, "adoption is forbidden"):
            self.publish()
        self.assertEqual(self.aws.put_count, 1)
        self.assertEqual(self.aws.list_count, 1)
        self.assertFalse(self.fixture.receipt.exists())

    def test_fresh_requires_empty_exact_key_history_before_put(self):
        self.aws.objects["older-version"] = {"VersionId": "older-version"}
        with self.assertRaisesRegex(publisher.CleanupWormError, "already has object history"):
            self.publish()
        self.assertEqual(self.aws.put_count, 0)
        self.assertEqual(self.aws.list_count, 1)
        self.assertFalse(self.fixture.receipt.exists())

    def test_failed_online_check_resumes_hidden_version_without_second_put(self):
        self.aws.fail_next_online_head = True
        with self.assertRaises(publisher.CleanupWormError):
            self.publish()
        self.assertEqual(self.aws.put_count, 1)
        self.assertFalse(self.fixture.receipt.exists())
        self.aws.current_arn = PREFIX + "resumed-session"
        receipt = self.publish(resume=True)
        self.assertEqual(self.aws.put_count, 1)
        self.assertGreaterEqual(self.aws.list_count, 1)
        self.assertEqual(receipt["principal_arn"], UPLOADER)

    def test_delete_marker_blocks_first_receipt_issuance(self):
        self.aws.fail_next_online_head = True
        with self.assertRaises(publisher.CleanupWormError):
            self.publish()
        self.aws.extra_delete_marker = True
        with self.assertRaisesRegex(publisher.CleanupWormError, "no delete marker"):
            self.publish(resume=True)
        self.assertEqual(self.aws.put_count, 1)
        self.assertFalse(self.fixture.receipt.exists())

    def test_resume_output_state_matrix(self):
        # Empty resume is deliberately rejected: a pre-bundle interruption is
        # retried as a fresh publication and cannot adopt remote state.
        with self.assertRaisesRegex(publisher.CleanupWormError, "has no deterministic"):
            self.publish(resume=True)
        self.assertEqual(self.aws.calls, [])

        # Bundle-only is the durable state after bundle publication and before
        # intent publication. Resume creates the intent and completes once.
        publisher.cleanup_worm_bundle.build_bundle(
            self.fixture.cleanup, self.fixture.primary, self.fixture.bundle,
        )
        receipt = self.publish(resume=True)
        self.assertEqual(receipt["status"], "passed")
        self.assertEqual(self.aws.put_count, 1)

        # Bundle+intent+receipt is idempotent and does not mutate remote state.
        puts = self.aws.put_count
        raw = self.fixture.receipt.read_bytes()
        self.publish(resume=True)
        self.assertEqual(self.aws.put_count, puts)
        self.assertEqual(self.fixture.receipt.read_bytes(), raw)

    def test_resume_rejects_intent_or_receipt_without_required_predecessors(self):
        intent = self.fixture.receipt.with_name(
            self.fixture.receipt.name + ".intent.json",
        )
        intent.write_bytes(b"{}\n")
        intent.chmod(0o444)
        with self.assertRaises(publisher.CleanupWormError):
            self.publish(resume=True)
        intent.unlink()
        publisher.cleanup_worm_bundle.build_bundle(
            self.fixture.cleanup, self.fixture.primary, self.fixture.bundle,
        )
        self.fixture.receipt.write_bytes(b"{}\n")
        self.fixture.receipt.chmod(0o444)
        with self.assertRaisesRegex(publisher.CleanupWormError, "no durable intent"):
            self.publish(resume=True)
        self.assertEqual(self.aws.calls, [])

    def test_resume_412_race_recovers_exact_new_version(self):
        publisher.cleanup_worm_bundle.build_bundle(
            self.fixture.cleanup, self.fixture.primary, self.fixture.bundle,
        )
        self.aws.race_412 = True
        receipt = self.publish(resume=True)
        self.assertEqual(receipt["version_id"], "cleanup-version-1")
        self.assertEqual(self.aws.put_count, 1)
        self.assertGreaterEqual(self.aws.list_count, 2)

    def test_multiple_matching_or_oversized_history_fails_closed(self):
        for mutation in ("duplicate-match", "too-many"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                self.fixture = CleanupPublisherFixture(Path(directory))
                self.aws = FakeAWS()
                self.aws.fail_next_online_head = True
                with self.assertRaises(publisher.CleanupWormError):
                    self.publish()
                first = copy.deepcopy(next(iter(self.aws.objects.values())))
                if mutation == "duplicate-match":
                    second = copy.deepcopy(first)
                    second["VersionId"] = "duplicate-version"
                    self.aws.objects["duplicate-version"] = second
                else:
                    for index in range(33):
                        item = copy.deepcopy(first)
                        item["VersionId"] = f"history-{index}"
                        self.aws.objects[item["VersionId"]] = item
                with self.assertRaises(publisher.CleanupWormError):
                    self.publish(resume=True)
                self.assertEqual(self.aws.put_count, 1)
                self.assertFalse(self.fixture.receipt.exists())

    def test_resume_wrong_nonce_and_truncated_history_fail_closed(self):
        for mutation in ("nonce", "truncated", "bool-as-int-truncated"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                self.fixture = CleanupPublisherFixture(Path(directory))
                self.aws = FakeAWS()
                self.aws.fail_next_online_head = True
                with self.assertRaises(publisher.CleanupWormError):
                    self.publish()
                if mutation == "nonce":
                    next(iter(self.aws.objects.values()))["Metadata"][
                        "publish-attempt-id"
                    ] = "9" * 64
                elif mutation == "truncated":
                    self.aws.truncated = True
                else:
                    self.aws.truncated = 0
                with self.assertRaises(publisher.CleanupWormError):
                    self.publish(resume=True)
                self.assertEqual(self.aws.put_count, 1)
                self.assertFalse(self.fixture.receipt.exists())

    def test_timeout_without_commit_reports_domain_failure(self):
        self.aws.timeout_without_commit = True
        with self.assertRaisesRegex(
            publisher.CleanupWormError, "no exact intent-bound immutable version",
        ):
            self.publish()
        self.assertGreaterEqual(self.aws.list_count, 1)
        self.assertFalse(self.fixture.receipt.exists())

    def test_existing_receipt_resume_is_idempotent_and_preserves_bytes(self):
        first = self.publish()
        before = self.fixture.receipt.read_bytes()
        recorded = first["recorded_at"]
        puts = self.aws.put_count
        lists = self.aws.list_count
        self.aws.current_arn = PREFIX + "auditor-session"
        second = self.publish(resume=True)
        self.assertEqual(second["recorded_at"], recorded)
        self.assertEqual(self.fixture.receipt.read_bytes(), before)
        self.assertEqual(self.aws.put_count, puts)
        self.assertEqual(self.aws.list_count, lists)

    def test_output_state_race_is_rejected_before_aws(self):
        for selected in (0, 1, 2):
            with self.subTest(selected=selected), tempfile.TemporaryDirectory() as directory:
                self.fixture = CleanupPublisherFixture(Path(directory))
                self.aws = FakeAWS()
                original = publisher.validate_output_paths

                def raced(*args, **kwargs):
                    result = original(*args, **kwargs)
                    result[selected].write_bytes(b"racing output")
                    return result

                with mock.patch.object(
                    publisher, "validate_output_paths", side_effect=raced,
                ), self.assertRaises(publisher.CleanupWormError):
                    self.publish()
                self.assertEqual(self.aws.calls, [])

    def test_commit_boundary_intent_replacement_recovers_without_second_put(self):
        def phase(value):
            if value == "commit":
                intent = self.fixture.receipt.with_name(
                    self.fixture.receipt.name + ".intent.json",
                )
                replacement = intent.with_name(intent.name + ".replacement")
                replacement.write_bytes(intent.read_bytes())
                replacement.chmod(0o444)
                os.replace(replacement, intent)

        with self.assertRaises(publisher.CleanupWormError):
            self.publish(phase_changed=phase)
        self.assertEqual(self.aws.put_count, 1)
        self.assertFalse(self.fixture.receipt.exists())
        receipt = self.publish(resume=True)
        self.assertEqual(receipt["version_id"], "cleanup-version-1")
        self.assertEqual(self.aws.put_count, 1)

    def test_postcommit_intent_replacement_prevents_local_receipt(self):
        intent = self.fixture.receipt.with_name(
            self.fixture.receipt.name + ".intent.json",
        )

        def replace_intent():
            replacement = intent.with_name(intent.name + ".replacement")
            replacement.write_bytes(intent.read_bytes())
            replacement.chmod(0o444)
            os.replace(replacement, intent)

        self.aws.on_put = replace_intent
        with self.assertRaises(publisher.CleanupWormError):
            self.publish()
        self.assertEqual(self.aws.put_count, 1)
        self.assertFalse(self.fixture.receipt.exists())

    def test_out_of_policy_resume_session_is_rejected(self):
        self.aws.fail_next_online_head = True
        with self.assertRaises(publisher.CleanupWormError):
            self.publish()
        self.aws.current_arn = f"arn:aws:sts::{ACCOUNT}:assumed-role/other/session"
        with self.assertRaisesRegex(publisher.CleanupWormError, "outside archived"):
            self.publish(resume=True)
        self.assertEqual(self.aws.put_count, 1)

    def test_retention_equality_and_below_minimum_are_rejected(self):
        for retention, audit in ((365, 365), (366, 366), (366, 364)):
            with self.subTest(retention=retention, audit=audit):
                with self.assertRaises(publisher.CleanupWormError):
                    self.publish(
                        retention_days=retention,
                        audit_retention_days=audit,
                    )
                self.assertEqual(self.aws.calls, [])

    def test_write_failure_preserves_published_residue(self):
        target = publisher.prepare_output(
            self.fixture.output_dir / "residue.json", "test residue",
        )
        real_fsync = os.fsync

        def fail_parent(descriptor):
            if descriptor == target.parent_descriptor:
                raise OSError("injected parent fsync failure")
            return real_fsync(descriptor)

        try:
            with mock.patch.object(publisher.os, "fsync", side_effect=fail_parent), \
                 self.assertRaisesRegex(publisher.CleanupWormError, "residue"):
                publisher.write_json_no_clobber(target, {"pass": True}, "test")
            self.assertTrue(target.path.exists())
            self.assertEqual(target.path.stat().st_mode & 0o777, 0o444)
        finally:
            target.close()

    def test_corrupt_same_length_write_is_detected_before_commit(self):
        target = publisher.prepare_output(
            self.fixture.output_dir / "corrupt.json", "corrupt output",
        )
        real_write = os.write

        def corrupt_write(descriptor, data):
            forged = (b"X" + data[1:]) if data else data
            offset = 0
            while offset < len(forged):
                offset += real_write(descriptor, forged[offset:])

        try:
            with mock.patch.object(
                publisher, "write_all", side_effect=corrupt_write,
            ), self.assertRaises(publisher.CleanupWormError):
                publisher.write_json_no_clobber(target, {"pass": True}, "corrupt")
            if target.path.exists():
                self.assertNotEqual(
                    target.path.read_bytes(),
                    json.dumps({"pass": True}, indent=2, sort_keys=True).encode() + b"\n",
                )
        finally:
            target.close()

    def test_post_link_replacement_is_detected_and_never_unlinked(self):
        target = publisher.prepare_output(
            self.fixture.output_dir / "raced.json", "raced output",
        )
        expected = json.dumps(
            {"pass": True}, indent=2, sort_keys=True, allow_nan=False,
        ).encode() + b"\n"
        rival = b"R" * len(expected)
        real_fsync = os.fsync
        replaced = False

        def replace_after_link(descriptor):
            nonlocal replaced
            result = real_fsync(descriptor)
            if descriptor == target.parent_descriptor and not replaced:
                replaced = True
                replacement = target.path.with_name(target.path.name + ".rival")
                replacement.write_bytes(rival)
                replacement.chmod(0o444)
                os.replace(replacement, target.path)
            return result

        try:
            with mock.patch.object(
                publisher.os, "fsync", side_effect=replace_after_link,
            ), self.assertRaisesRegex(publisher.CleanupWormError, "residue"):
                publisher.write_json_no_clobber(target, {"pass": True}, "raced")
            self.assertTrue(replaced)
            self.assertEqual(target.path.read_bytes(), rival)
        finally:
            target.close()


if __name__ == "__main__":
    unittest.main()

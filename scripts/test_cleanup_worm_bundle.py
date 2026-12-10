import hashlib
import errno
import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import cleanup_worm_bundle as bundle


RUN_ID = "20261010T120000Z-abcdef123456"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fixture(root: Path) -> tuple[Path, Path]:
    cleanup = root / "reports" / "release-cleanup" / RUN_ID
    evidence = cleanup / "evidence"
    evidence.mkdir(parents=True)
    files = {
        "cleanup-report.json": b'{"pass":true,"status":"passed"}\n',
        "transaction.json": b'{"phase":"finalizing"}\n',
        "evidence/external-trust-receipt.json": b'{"schema":"primary"}\n',
        "evidence/other.json": b'{"evidence":true}\n',
    }
    for name, data in files.items():
        path = cleanup / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    checksums = "".join(
        f"{sha(data)}  {name}\n" for name, data in sorted(files.items())
    ).encode()
    (cleanup / "SHA256SUMS").write_bytes(checksums)
    primary = root / "primary-receipt.json"
    primary.write_bytes(files["evidence/external-trust-receipt.json"])
    primary_intent = primary.with_name(primary.name + ".intent.json")
    primary_intent.write_bytes(b'{"schema":"primary-intent"}\n')
    primary_bucket = primary.with_name(primary.name + ".bucket-create.json")
    primary_bucket.write_bytes(b'{"schema":"bucket-create-intent"}\n')
    for path in cleanup.rglob("*"):
        path.chmod(0o555 if path.is_dir() else 0o444)
    cleanup.chmod(0o555)
    primary.chmod(0o444)
    primary_intent.chmod(0o444)
    primary_bucket.chmod(0o444)
    return cleanup, primary


class CleanupWormBundleTests(unittest.TestCase):
    def test_bundle_is_deterministic_recoverable_and_hash_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cleanup, primary = fixture(root)
            first = root / "first.pax"
            second = root / "second.pax"
            one = bundle.build_bundle(cleanup, primary, first)
            two = bundle.build_bundle(cleanup, primary, second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertEqual(one["sha256"], two["sha256"])
            self.assertEqual(one["size_bytes"], len(first.read_bytes()))
            self.assertEqual(first.stat().st_mode & 0o777, 0o444)
            self.assertEqual(one["schema"], bundle.SCHEMA)
            self.assertEqual(
                one["primary_trust_receipt_sha256"], sha(primary.read_bytes()),
            )
            primary_intent = primary.with_name(primary.name + ".intent.json")
            self.assertEqual(
                one["primary_trust_intent_sha256"], sha(primary_intent.read_bytes()),
            )
            primary_bucket = primary.with_name(primary.name + ".bucket-create.json")
            self.assertEqual(
                one["primary_bucket_create_intent_sha256"],
                sha(primary_bucket.read_bytes()),
            )
            with tarfile.open(first, "r:") as archive:
                infos = archive.getmembers()
                names = [info.name for info in infos]
                self.assertEqual(names, sorted(names))
                self.assertIn(bundle.PRIMARY_RECEIPT_MEMBER, names)
                self.assertIn(bundle.PRIMARY_INTENT_MEMBER, names)
                self.assertIn(bundle.PRIMARY_BUCKET_CREATE_INTENT_MEMBER, names)
                self.assertIn("cleanup/SHA256SUMS", names)
                for info in infos:
                    self.assertTrue(info.isfile())
                    self.assertEqual(info.mode, 0o444)
                    self.assertEqual((info.uid, info.gid, info.mtime), (0, 0, 0))
                    self.assertEqual((info.uname, info.gname), ("", ""))
                extracted = archive.extractfile(bundle.PRIMARY_RECEIPT_MEMBER)
                self.assertIsNotNone(extracted)
                self.assertEqual(extracted.read(), primary.read_bytes())
                extracted_intent = archive.extractfile(bundle.PRIMARY_INTENT_MEMBER)
                self.assertIsNotNone(extracted_intent)
                self.assertEqual(extracted_intent.read(), primary_intent.read_bytes())
                extracted_bucket = archive.extractfile(
                    bundle.PRIMARY_BUCKET_CREATE_INTENT_MEMBER,
                )
                self.assertIsNotNone(extracted_bucket)
                self.assertEqual(extracted_bucket.read(), primary_bucket.read_bytes())

    def test_primary_intent_is_required_and_read_only(self):
        for mode in ("missing", "writable"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cleanup, primary = fixture(root)
                intent = primary.with_name(primary.name + ".intent.json")
                if mode == "missing":
                    intent.unlink()
                else:
                    intent.chmod(0o644)
                with self.assertRaises(bundle.CleanupBundleError):
                    bundle.build_bundle(cleanup, primary)

    def test_primary_bucket_create_intent_is_required_and_read_only(self):
        for mode in ("missing", "writable"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cleanup, primary = fixture(root)
                intent = primary.with_name(primary.name + ".bucket-create.json")
                if mode == "missing":
                    intent.unlink()
                else:
                    intent.chmod(0o644)
                with self.assertRaises(bundle.CleanupBundleError):
                    bundle.build_bundle(cleanup, primary)

    def test_hash_only_recomputation_creates_no_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cleanup, primary = fixture(root)
            result = bundle.build_bundle(cleanup, primary)
            self.assertIsNone(result["output"])
            self.assertGreater(result["size_bytes"], 0)
            self.assertEqual(list(root.glob("*.pax")), [])

    def test_checksum_tamper_and_unlisted_file_are_rejected(self):
        for mode in ("tamper", "unlisted"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cleanup, primary = fixture(root)
                cleanup.chmod(0o755)
                if mode == "tamper":
                    target = cleanup / "transaction.json"
                    target.chmod(0o644)
                    target.write_bytes(b'{"phase":"forged"}\n')
                    target.chmod(0o444)
                else:
                    target = cleanup / "extra"
                    target.write_bytes(b"extra")
                    target.chmod(0o444)
                cleanup.chmod(0o555)
                with self.assertRaises(bundle.CleanupBundleError):
                    bundle.build_bundle(cleanup, primary)

    def test_symlink_and_writable_mode_are_rejected(self):
        for mode in ("symlink", "writable"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cleanup, primary = fixture(root)
                cleanup.chmod(0o755)
                if mode == "symlink":
                    link = cleanup / "linked"
                    link.symlink_to(cleanup / "transaction.json")
                else:
                    (cleanup / "transaction.json").chmod(0o644)
                cleanup.chmod(0o555)
                with self.assertRaises(bundle.CleanupBundleError):
                    bundle.build_bundle(cleanup, primary)

    def test_existing_output_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cleanup, primary = fixture(root)
            output = root / "bundle.pax"
            output.write_bytes(b"unrelated")
            with self.assertRaisesRegex(
                bundle.CleanupBundleError, "already exists",
            ):
                bundle.build_bundle(cleanup, primary, output)
            self.assertEqual(output.read_bytes(), b"unrelated")

    def test_output_overlap_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cleanup, primary = fixture(root)
            cleanup.chmod(0o755)
            with self.assertRaisesRegex(bundle.CleanupBundleError, "overlaps"):
                bundle.build_bundle(cleanup, primary, cleanup / "bundle.pax")

    def test_prepublication_failure_leaves_no_named_residue(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cleanup, primary = fixture(root)
            output = root / "failed.pax"
            with mock.patch.object(
                bundle.tarfile, "open", side_effect=RuntimeError("injected"),
            ), self.assertRaisesRegex(
                bundle.CleanupBundleError, "failed before publication",
            ):
                bundle.build_bundle(cleanup, primary, output)
            self.assertFalse(output.exists())

    def test_interruption_leaves_no_named_residue(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cleanup, primary = fixture(root)
            output = root / "interrupted.pax"
            with mock.patch.object(
                bundle.tarfile, "open", side_effect=KeyboardInterrupt(),
            ), self.assertRaisesRegex(
                bundle.CleanupBundleError, "failed before publication",
            ):
                bundle.build_bundle(cleanup, primary, output)
            self.assertFalse(output.exists())

    def test_link_collision_preserves_unknown_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cleanup, primary = fixture(root)
            output = root / "collision.pax"

            def collide(_descriptor, _parent_descriptor, _name):
                output.write_bytes(b"unrelated")
                raise FileExistsError(errno.EEXIST, "exists", output.name)

            with mock.patch.object(bundle, "link_anonymous", side_effect=collide), \
                 self.assertRaisesRegex(
                     bundle.CleanupBundleError, "appeared during publication",
                 ):
                bundle.build_bundle(cleanup, primary, output)
            self.assertEqual(output.read_bytes(), b"unrelated")

    def test_postlink_failure_preserves_committed_residue(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cleanup, primary = fixture(root)
            output = root / "postlink.pax"
            original = bundle.verify_archive
            calls = {"count": 0}

            def fail_second(*args, **kwargs):
                calls["count"] += 1
                if calls["count"] == 2:
                    raise bundle.CleanupBundleError("injected post-link failure")
                return original(*args, **kwargs)

            with mock.patch.object(bundle, "verify_archive", side_effect=fail_second), \
                 self.assertRaisesRegex(
                     bundle.CleanupBundleError, "residue was preserved",
                 ):
                bundle.build_bundle(cleanup, primary, output)
            self.assertTrue(output.is_file())
            self.assertEqual(output.stat().st_mode & 0o777, 0o444)

    def test_same_inode_same_size_tamper_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cleanup, primary = fixture(root)
            target = cleanup / "transaction.json"
            original = target.read_bytes()
            metadata = target.stat()
            output = root / "tampered.pax"
            original_addfile = tarfile.TarFile.addfile
            changed = False

            def addfile(archive, info, fileobj=None):
                nonlocal changed
                result = original_addfile(archive, info, fileobj)
                if not changed and info.name == "cleanup/transaction.json":
                    changed = True
                    forged = b"X" * len(original)
                    target.chmod(0o644)
                    target.write_bytes(forged)
                    os.utime(target, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
                    target.chmod(0o444)
                return result

            with mock.patch.object(tarfile.TarFile, "addfile", addfile), \
                 self.assertRaisesRegex(
                     bundle.CleanupBundleError, "member bytes changed",
                ):
                bundle.build_bundle(cleanup, primary, output)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()

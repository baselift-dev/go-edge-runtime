import hashlib
import io
import os
import stat
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import release_worm_bundle as bundle


def sha(data):
    if isinstance(data, Path):
        data = data.read_bytes()
    return hashlib.sha256(data).hexdigest()


class ReleaseWormBundleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.release = self.root / "release"
        (self.release / "images").mkdir(parents=True)
        (self.release / "archive-manifest.json").write_bytes(b'{"schema":"fixture"}\n')
        (self.release / "images" / "go.image.tar.gz").write_bytes(
            b"image-archive\x00bytes" * 257
        )
        rows = []
        for path in sorted(self.release.rglob("*")):
            if path.is_file():
                rows.append(
                    f"{sha(path)}  {path.relative_to(self.release).as_posix()}\n"
                )
        (self.release / "SHA256SUMS").write_text("".join(rows))
        self.offline = self.root / "offline.json"
        self.offline.write_bytes(b'{"schema":"offline","pass":true}\n')

    def test_bundle_is_deterministic_and_recoverable(self):
        first_path = self.root / "first.tar"
        second_path = self.root / "second.tar"
        first = bundle.build_bundle(self.release, self.offline, first_path)
        second = bundle.build_bundle(self.release, self.offline, second_path)
        hashed_only = bundle.build_bundle(self.release, self.offline)
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertEqual(first["sha256"], hashed_only["sha256"])
        self.assertEqual(first["size_bytes"], second["size_bytes"])
        self.assertEqual(first["size_bytes"], first_path.stat().st_size)
        self.assertEqual(first_path.read_bytes(), second_path.read_bytes())
        self.assertEqual(first_path.stat().st_mode & 0o777, 0o444)
        self.assertEqual(first["size_bytes"] % 10240, 0)
        with tarfile.open(first_path, "r:") as archive:
            members = archive.getmembers()
            self.assertEqual(
                [member.name for member in members],
                [
                    "offline/offline-smoke-report.json",
                    "release/SHA256SUMS",
                    "release/archive-manifest.json",
                    "release/images/go.image.tar.gz",
                ],
            )
            for member in members:
                self.assertTrue(member.isfile())
                self.assertEqual(member.mode, 0o444)
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)
                self.assertEqual(member.mtime, 0)
                self.assertEqual(member.uname, "")
                self.assertEqual(member.gname, "")
            offline = archive.extractfile("offline/offline-smoke-report.json")
            self.assertEqual(offline.read(), self.offline.read_bytes())

    def test_exact_tar_size_limit_boundary(self):
        boundary_payload = (
            bundle.MAX_BUNDLE_SIZE_BYTES
            - tarfile.BLOCKSIZE
            - tarfile.BLOCKSIZE * 2
        )
        member = bundle.OpenMember(
            name="release/boundary", descriptor=-1, digest="0" * 64,
            size=boundary_payload, identity=(0, 0, boundary_payload, 0),
        )
        self.assertEqual(
            bundle.bundle_tar_size([member]), bundle.MAX_BUNDLE_SIZE_BYTES,
        )

        member.size += 1
        self.assertGreater(
            bundle.bundle_tar_size([member]), bundle.MAX_BUNDLE_SIZE_BYTES,
        )

    def test_tar_size_preflight_includes_pax_long_path_headers(self):
        long_path = (
            self.release / ("directory-" + "a" * 92)
            / ("artifact-" + "b" * 92)
        )
        long_path.parent.mkdir()
        long_path.write_bytes(b"long-path-content")
        rows = []
        for path in sorted(self.release.rglob("*")):
            if path.is_file() and path.name != "SHA256SUMS":
                rows.append(
                    f"{sha(path)}  {path.relative_to(self.release).as_posix()}\n"
                )
        (self.release / "SHA256SUMS").write_text("".join(rows))

        output = self.root / "long-path.tar"
        result = bundle.build_bundle(self.release, self.offline, output)
        self.assertEqual(result["size_bytes"], output.stat().st_size)
        with tarfile.open(output, "r:") as archive:
            archived = archive.getmember(
                "release/" + long_path.relative_to(self.release).as_posix(),
            )
            self.assertEqual(archived.size, len(b"long-path-content"))

    def test_oversized_bundle_is_rejected_before_output_creation(self):
        output = self.root / "must-not-be-created" / "oversized.tar"
        with mock.patch.object(
            bundle, "bundle_tar_size",
            return_value=bundle.MAX_BUNDLE_SIZE_BYTES + tarfile.RECORDSIZE,
        ):
            with self.assertRaisesRegex(bundle.BundleError, "5 GiB"):
                bundle.build_bundle(self.release, self.offline, output)
        self.assertFalse(output.exists())
        self.assertFalse(output.parent.exists())

    def test_hash_only_recomputation_does_not_create_a_temporary_archive(self):
        with mock.patch.object(
            tempfile, "TemporaryFile",
            side_effect=AssertionError("hash-only mode must not allocate a tar"),
        ), mock.patch.object(
                bundle, "_verify_bundle_archive",
                side_effect=AssertionError("hash-only mode must not reopen a tar"),
        ):
            result = bundle.build_bundle(self.release, self.offline)
        self.assertIsNone(result["output"])
        self.assertGreater(result["size_bytes"], 0)

    def test_cleanup_refuses_replaced_name_and_reports_created_residue(self):
        output = self.root / "swapped.tar"
        alias = self.root / "builder-inode.tar"
        replacement = b"UNRELATED-REPLACEMENT"
        created_identity = None

        original_link = os.link

        def link_swap_name_then_fail(
            source, destination, *, src_dir_fd=None, dst_dir_fd=None,
            follow_symlinks=True,
        ):
            nonlocal created_identity
            original_link(
                source, destination, src_dir_fd=src_dir_fd,
                dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks,
            )
            metadata = output.stat()
            created_identity = (metadata.st_dev, metadata.st_ino)
            output.rename(alias)
            output.write_bytes(replacement)
            raise bundle.BundleError("injected post-link failure")

        with mock.patch.object(
            bundle.os, "link", side_effect=link_swap_name_then_fail,
        ):
            with self.assertRaisesRegex(
                bundle.BundleError,
                "identity drift.*did not unlink.*residue=yes",
            ):
                bundle.build_bundle(self.release, self.offline, output)

        self.assertEqual(output.read_bytes(), replacement)
        self.assertTrue(alias.is_file())
        self.assertEqual(
            (alias.stat().st_dev, alias.stat().st_ino), created_identity,
        )

    def test_cleanup_has_no_stat_to_unlink_basename_window(self):
        output = self.root / "cleanup-race.tar"
        alias = self.root / "cleanup-race-created-inode.tar"
        replacement = b"REPLACEMENT-AFTER-STALE-STAT"
        original_stat_output = bundle._stat_output_at
        original_link = os.link
        failure_started = False
        swapped_after_stat = False

        def link_then_fail(
            source, destination, *, src_dir_fd=None, dst_dir_fd=None,
            follow_symlinks=True,
        ):
            nonlocal failure_started
            original_link(
                source, destination, src_dir_fd=src_dir_fd,
                dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks,
            )
            failure_started = True
            raise bundle.BundleError("injected post-link failure")

        def stat_then_swap(parent_descriptor, name):
            nonlocal swapped_after_stat
            metadata = original_stat_output(parent_descriptor, name)
            if failure_started and not swapped_after_stat:
                swapped_after_stat = True
                output.rename(alias)
                output.write_bytes(replacement)
            return metadata

        with mock.patch.object(
            bundle.os, "link", side_effect=link_then_fail,
        ), mock.patch.object(
            bundle, "_stat_output_at", side_effect=stat_then_swap,
        ), mock.patch.object(
            bundle.os, "unlink",
            side_effect=AssertionError("failed output names must never be unlinked"),
        ) as unlink:
            with self.assertRaisesRegex(
                bundle.BundleError,
                "did not unlink the final output name.*residue=yes",
            ):
                bundle.build_bundle(self.release, self.offline, output)
            unlink.assert_not_called()

        self.assertTrue(swapped_after_stat)
        self.assertEqual(output.read_bytes(), replacement)
        self.assertTrue(alias.is_file())

    def test_write_failure_never_publishes_final_name(self):
        output = self.root / "write-failure.tar"

        def fail_during_write(*_args, **_kwargs):
            self.assertFalse(output.exists())
            raise OSError("injected anonymous write failure")

        with mock.patch.object(
            bundle.tarfile, "copyfileobj",
            side_effect=fail_during_write,
        ):
            with self.assertRaisesRegex(OSError, "anonymous write failure"):
                bundle.build_bundle(self.release, self.offline, output)
        self.assertFalse(output.exists())

    def test_fsync_failure_never_publishes_final_name(self):
        original_fsync = os.fsync
        for failure_index in (1, 2):
            with self.subTest(anonymous_fsync=failure_index):
                output = self.root / f"fsync-failure-{failure_index}.tar"
                anonymous_fsyncs = 0

                def fail_anonymous_file_fsync(descriptor):
                    nonlocal anonymous_fsyncs
                    metadata = os.fstat(descriptor)
                    if stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 0:
                        anonymous_fsyncs += 1
                        if anonymous_fsyncs == failure_index:
                            self.assertFalse(output.exists())
                            raise OSError("injected anonymous fsync failure")
                    return original_fsync(descriptor)

                with mock.patch.object(
                    bundle.os, "fsync", side_effect=fail_anonymous_file_fsync,
                ):
                    with self.assertRaisesRegex(OSError, "anonymous fsync failure"):
                        bundle.build_bundle(self.release, self.offline, output)
                self.assertEqual(anonymous_fsyncs, failure_index)
                self.assertFalse(output.exists())

    def test_link_failure_never_publishes_final_name(self):
        output = self.root / "link-failure.tar"

        def fail_before_link(*_args, **_kwargs):
            self.assertFalse(output.exists())
            raise OSError("injected link failure")

        with mock.patch.object(
            bundle.os, "link", side_effect=fail_before_link,
        ):
            with self.assertRaisesRegex(OSError, "injected link failure"):
                bundle.build_bundle(self.release, self.offline, output)
        self.assertFalse(output.exists())

    def test_atomic_link_refuses_racing_existing_final_name(self):
        output = self.root / "racing-existing.tar"
        replacement = b"CONCURRENT-FINAL-NAME"
        original_link = os.link

        def create_name_before_link(
            source, destination, *, src_dir_fd=None, dst_dir_fd=None,
            follow_symlinks=True,
        ):
            output.write_bytes(replacement)
            return original_link(
                source, destination, src_dir_fd=src_dir_fd,
                dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks,
            )

        with mock.patch.object(
            bundle.os, "link", side_effect=create_name_before_link,
        ):
            with self.assertRaisesRegex(
                bundle.BundleError, "output already exists.*identity drift",
            ):
                bundle.build_bundle(self.release, self.offline, output)
        self.assertEqual(output.read_bytes(), replacement)

    def test_post_link_failure_retains_complete_final_name(self):
        output = self.root / "post-link-failure.tar"
        original_link = os.link

        def link_then_fail(
            source, destination, *, src_dir_fd=None, dst_dir_fd=None,
            follow_symlinks=True,
        ):
            original_link(
                source, destination, src_dir_fd=src_dir_fd,
                dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks,
            )
            self.assertTrue(output.is_file())
            self.assertEqual(output.stat().st_mode & 0o777, 0o444)
            raise OSError("injected post-link failure")

        with mock.patch.object(bundle.os, "link", side_effect=link_then_fail):
            with self.assertRaisesRegex(
                bundle.BundleError, "post-link failure.*residue=yes",
            ):
                bundle.build_bundle(self.release, self.offline, output)

        self.assertTrue(output.is_file())
        self.assertEqual(output.stat().st_mode & 0o777, 0o444)
        with tarfile.open(output, "r:") as archive:
            self.assertIn("release/SHA256SUMS", archive.getnames())

    def test_parent_rename_and_symlink_swap_during_bind_is_rejected(self):
        parent = self.root / "bound-parent"
        parent.mkdir(mode=0o700)
        moved_parent = self.root / "moved-parent"
        attacker_parent = self.root / "attacker-parent"
        attacker_parent.mkdir(mode=0o700)
        output = parent / "bundle.tar"
        original_open = os.open
        attacked = False

        def open_with_parent_swap(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal attacked
            if (
                not attacked
                and dir_fd is None
                and flags & getattr(os, "O_DIRECTORY", 0)
                and Path(path) == parent.resolve()
            ):
                attacked = True
                parent.rename(moved_parent)
                parent.symlink_to(attacker_parent, target_is_directory=True)
            return original_open(path, flags, mode, dir_fd=dir_fd)

        with mock.patch.object(bundle.os, "open", side_effect=open_with_parent_swap):
            with self.assertRaisesRegex(
                bundle.BundleError, "bind WORM bundle output parent",
            ):
                bundle.build_bundle(self.release, self.offline, output)

        self.assertTrue(attacked)
        self.assertFalse((moved_parent / output.name).exists())
        self.assertFalse((attacker_parent / output.name).exists())

    def test_checksum_tamper_is_rejected_and_partial_output_removed(self):
        path = self.release / "archive-manifest.json"
        path.write_bytes(path.read_bytes() + b"tamper")
        output = self.root / "failed.tar"
        with self.assertRaisesRegex(bundle.BundleError, "checksum differs"):
            bundle.build_bundle(self.release, self.offline, output)
        self.assertFalse(output.exists())

    def test_unlisted_file_is_rejected(self):
        (self.release / "unlisted").write_text("unexpected")
        with self.assertRaisesRegex(bundle.BundleError, "inventory differs"):
            bundle.build_bundle(self.release, self.offline)

    def test_symlink_is_rejected(self):
        os.symlink("archive-manifest.json", self.release / "linked")
        with self.assertRaisesRegex(bundle.BundleError, "symlink"):
            bundle.build_bundle(self.release, self.offline)

    def test_existing_output_is_never_replaced(self):
        output = self.root / "existing.tar"
        output.write_bytes(b"keep")
        with self.assertRaisesRegex(bundle.BundleError, "already exists"):
            bundle.build_bundle(self.release, self.offline, output)
        self.assertEqual(output.read_bytes(), b"keep")

    def test_output_inside_finalized_release_is_rejected(self):
        with self.assertRaisesRegex(bundle.BundleError, "outside"):
            bundle.build_bundle(
                self.release, self.offline, self.release / "late-bundle.tar",
            )

    def test_unsafe_checksum_path_is_rejected(self):
        checksum = self.release / "SHA256SUMS"
        checksum.write_text(f"{'0' * 64}  ../escape\n")
        with self.assertRaisesRegex(bundle.BundleError, "unsafe"):
            bundle.build_bundle(self.release, self.offline)

    def test_same_inode_tamper_during_tar_read_is_rejected(self):
        target = self.release / "archive-manifest.json"
        original = target.read_bytes()
        tampered = b"X" * len(original)
        metadata = target.stat()
        original_copy = tarfile.copyfileobj
        attacked = False

        def copy_with_same_inode_tamper(
            source, destination, length=None, exception=OSError, bufsize=None,
        ):
            nonlocal attacked
            source_metadata = os.fstat(source.fileno())
            if not attacked and (
                source_metadata.st_dev == metadata.st_dev
                and source_metadata.st_ino == metadata.st_ino
            ):
                attacked = True
                with target.open("r+b", buffering=0) as changed:
                    changed.write(tampered)
                    changed.flush()
                    os.fsync(changed.fileno())
                os.utime(
                    target,
                    ns=(metadata.st_atime_ns, metadata.st_mtime_ns),
                    follow_symlinks=False,
                )
                try:
                    return original_copy(
                        source, destination, length, exception, bufsize,
                    )
                finally:
                    with target.open("r+b", buffering=0) as restored:
                        restored.write(original)
                        restored.flush()
                        os.fsync(restored.fileno())
                    os.utime(
                        target,
                        ns=(metadata.st_atime_ns, metadata.st_mtime_ns),
                        follow_symlinks=False,
                    )
            return original_copy(source, destination, length, exception, bufsize)

        output = self.root / "tampered.tar"
        with mock.patch.object(
            bundle.tarfile, "copyfileobj", side_effect=copy_with_same_inode_tamper,
        ):
            with self.assertRaisesRegex(
                bundle.BundleError, "bytes read for tar differ",
            ):
                bundle.build_bundle(self.release, self.offline, output)

        self.assertTrue(attacked)
        self.assertEqual(target.read_bytes(), original)
        self.assertEqual(target.stat().st_ino, metadata.st_ino)
        self.assertEqual(target.stat().st_mtime_ns, metadata.st_mtime_ns)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()

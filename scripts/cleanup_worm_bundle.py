#!/usr/bin/env python3
"""Build a deterministic recovery bundle from a completed cleanup sidecar."""

from __future__ import annotations

import hashlib
import ctypes
import errno
import os
import re
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO


SCHEMA = "go-edge-cleanup-worm-bundle-v1"
FORMAT = "pax-uncompressed"
PRIMARY_RECEIPT_MEMBER = "trust/primary-external-worm-receipt.json"
PRIMARY_INTENT_MEMBER = PRIMARY_RECEIPT_MEMBER + ".intent.json"
PRIMARY_BUCKET_CREATE_INTENT_MEMBER = (
    PRIMARY_RECEIPT_MEMBER + ".bucket-create.json"
)
MAX_BUNDLE_SIZE_BYTES = 5 * 1024 ** 3
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
AT_EMPTY_PATH = 0x1000


class CleanupBundleError(RuntimeError):
    pass


def require(condition: Any, message: str) -> None:
    if not condition:
        raise CleanupBundleError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_relative(value: Any, label: str) -> Path:
    require(type(value) is str and bool(value), f"{label} path is missing")
    require(
        not any(character in value for character in ("\x00", "\r", "\n", "\\")),
        f"{label} path contains unsafe characters",
    )
    pure = PurePosixPath(value)
    require(
        not pure.is_absolute() and ".." not in pure.parts and "." not in pure.parts
        and pure.as_posix() == value,
        f"{label} path is unsafe: {value}",
    )
    return Path(value)


def hash_fd(descriptor: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    previous = os.lseek(descriptor, 0, os.SEEK_CUR)
    try:
        os.lseek(descriptor, 0, os.SEEK_SET)
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            digest.update(block)
            size += len(block)
    finally:
        os.lseek(descriptor, previous, os.SEEK_SET)
    return digest.hexdigest(), size


def read_regular(path: Path, label: str) -> tuple[bytes, dict[str, Any]]:
    descriptor: int | None = None
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode), f"{label} is not a regular file")
        chunks: list[bytes] = []
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            chunks.append(block)
        after = os.fstat(descriptor)
        data = b"".join(chunks)
        require(
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            and len(data) == before.st_size,
            f"{label} changed while read",
        )
        return data, {
            "sha256": sha256_bytes(data), "size_bytes": len(data),
            "mode": stat.S_IMODE(after.st_mode),
        }
    except OSError as error:
        raise CleanupBundleError(f"cannot read {label}: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def parse_checksums(cleanup_root: Path) -> tuple[dict[str, str], bytes]:
    cleanup_root = Path(cleanup_root)
    try:
        root_metadata = cleanup_root.lstat()
    except OSError as error:
        raise CleanupBundleError(f"cannot inspect cleanup root: {error}") from error
    require(stat.S_ISDIR(root_metadata.st_mode) and not cleanup_root.is_symlink(),
            "cleanup root is not a regular directory")
    require(stat.S_IMODE(root_metadata.st_mode) == 0o555,
            "cleanup root mode is not 0555")
    checksum_raw, checksum_record = read_regular(
        cleanup_root / "SHA256SUMS", "cleanup SHA256SUMS",
    )
    require(checksum_record["mode"] == 0o444,
            "cleanup SHA256SUMS mode is not 0444")
    try:
        text = checksum_raw.decode("utf-8")
    except UnicodeError as error:
        raise CleanupBundleError("cleanup SHA256SUMS is not UTF-8") from error
    require(text.endswith("\n"), "cleanup SHA256SUMS has no final newline")
    rows: dict[str, str] = {}
    for index, line in enumerate(text.splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, f"invalid cleanup SHA256SUMS row {index}")
        digest, raw_name = match.groups()
        name = safe_relative(raw_name, f"cleanup SHA256SUMS row {index}").as_posix()
        require(name != "SHA256SUMS" and name not in rows,
                f"duplicate cleanup checksum path: {name}")
        rows[name] = digest
    require(rows and list(rows) == sorted(rows),
            "cleanup SHA256SUMS is empty or unsorted")

    actual: set[str] = set()
    for path in cleanup_root.rglob("*"):
        try:
            metadata = path.lstat()
        except OSError as error:
            raise CleanupBundleError(f"cannot inspect cleanup member {path}: {error}") from error
        require(not stat.S_ISLNK(metadata.st_mode),
                f"cleanup root contains a symlink: {path}")
        if stat.S_ISREG(metadata.st_mode):
            name = path.relative_to(cleanup_root).as_posix()
            if name != "SHA256SUMS":
                actual.add(name)
            require(stat.S_IMODE(metadata.st_mode) == 0o444,
                    f"cleanup member mode is not 0444: {name}")
        else:
            require(stat.S_ISDIR(metadata.st_mode),
                    f"cleanup root has a non-file entry: {path}")
            require(stat.S_IMODE(metadata.st_mode) == 0o555,
                    f"cleanup directory mode is not 0555: {path}")
    require(set(rows) == actual, "cleanup SHA256SUMS inventory differs")
    return rows, checksum_raw


@dataclass
class OpenMember:
    name: str
    descriptor: int
    sha256: str
    size_bytes: int
    identity: tuple[int, int, int, int]

    def close(self) -> None:
        if self.descriptor >= 0:
            os.close(self.descriptor)
            self.descriptor = -1


def open_member(
    path: Path, name: str, expected_sha256: str | None,
    *, required_mode: int = 0o444,
) -> OpenMember:
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as error:
        raise CleanupBundleError(f"cannot open cleanup bundle member {name}: {error}") from error
    try:
        metadata = os.fstat(descriptor)
        require(stat.S_ISREG(metadata.st_mode),
                f"cleanup bundle member is not regular: {name}")
        require(stat.S_IMODE(metadata.st_mode) == required_mode,
                f"cleanup bundle member mode differs: {name}")
        digest, size = hash_fd(descriptor)
        require(size == metadata.st_size,
                f"cleanup bundle member size changed: {name}")
        if expected_sha256 is not None:
            require(digest == expected_sha256,
                    f"cleanup bundle member checksum differs: {name}")
        os.lseek(descriptor, 0, os.SEEK_SET)
        return OpenMember(
            name=name, descriptor=descriptor, sha256=digest, size_bytes=size,
            identity=(metadata.st_dev, metadata.st_ino, metadata.st_size,
                      metadata.st_mtime_ns),
        )
    except BaseException:
        os.close(descriptor)
        raise


class HashingWriter:
    def __init__(self, stream: BinaryIO | None):
        self.stream = stream
        self.digest = hashlib.sha256()
        self.size = 0

    def write(self, data: bytes) -> int:
        require(type(data) is bytes, "cleanup tar writer received non-bytes")
        if self.stream is not None:
            written = self.stream.write(data)
            require(written == len(data), "short write while creating cleanup bundle")
        self.digest.update(data)
        self.size += len(data)
        return len(data)

    def flush(self) -> None:
        if self.stream is not None:
            self.stream.flush()


class HashingReader:
    def __init__(self, stream: BinaryIO):
        self.stream = stream
        self.digest = hashlib.sha256()
        self.size = 0

    def read(self, size: int = -1) -> bytes:
        data = self.stream.read(size)
        require(type(data) is bytes, "cleanup tar reader received non-bytes")
        self.digest.update(data)
        self.size += len(data)
        return data

    def drain(self) -> None:
        while self.read(1024 * 1024):
            pass


def member_info(member: OpenMember) -> tarfile.TarInfo:
    info = tarfile.TarInfo(member.name)
    info.type = tarfile.REGTYPE
    info.mode = 0o444
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mtime = 0
    info.size = member.size_bytes
    info.pax_headers = {}
    return info


def round_up(value: int, block: int) -> int:
    return ((value + block - 1) // block) * block


def tar_size(members: list[OpenMember]) -> int:
    offset = 0
    for member in members:
        header = member_info(member).tobuf(
            tarfile.PAX_FORMAT, tarfile.ENCODING, "surrogateescape",
        )
        require(header and len(header) % tarfile.BLOCKSIZE == 0,
                f"cleanup bundle header is invalid: {member.name}")
        offset += len(header) + round_up(member.size_bytes, tarfile.BLOCKSIZE)
    return round_up(
        offset + 2 * tarfile.BLOCKSIZE, tarfile.RECORDSIZE,
    )


@dataclass
class OutputBinding:
    path: Path
    parent_descriptor: int
    parent_identity: tuple[int, int]

    def verify_parent(self) -> None:
        descriptor = os.fstat(self.parent_descriptor)
        current = os.stat(self.path.parent, follow_symlinks=False)
        require(
            stat.S_ISDIR(descriptor.st_mode) and stat.S_ISDIR(current.st_mode)
            and (descriptor.st_dev, descriptor.st_ino) == self.parent_identity
            == (current.st_dev, current.st_ino)
            and self.path.parent.resolve(strict=True) == self.path.parent,
            "cleanup bundle output parent changed",
        )

    def close(self) -> None:
        if self.parent_descriptor >= 0:
            os.close(self.parent_descriptor)
            self.parent_descriptor = -1


def bind_output(path: Path) -> OutputBinding:
    path = Path(path)
    require(path.name not in ("", ".", ".."),
            "cleanup bundle output name is invalid")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent = path.parent.resolve(strict=True)
    require(parent == path.parent and not path.parent.is_symlink(),
            "cleanup bundle output parent is unsafe")
    descriptor = os.open(
        parent,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        metadata = os.fstat(descriptor)
        require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.geteuid()
                and metadata.st_mode & 0o022 == 0,
                "cleanup bundle output parent ownership or mode is unsafe")
        binding = OutputBinding(
            path=parent / path.name, parent_descriptor=descriptor,
            parent_identity=(metadata.st_dev, metadata.st_ino),
        )
        descriptor = -1
        binding.verify_parent()
        return binding
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def stat_at(binding: OutputBinding) -> os.stat_result | None:
    try:
        return os.stat(
            binding.path.name, dir_fd=binding.parent_descriptor,
            follow_symlinks=False,
        )
    except FileNotFoundError:
        return None


def link_anonymous(
    descriptor: int, parent_descriptor: int, name: str,
) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    linkat = libc.linkat
    linkat.argtypes = [
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
        ctypes.c_int,
    ]
    linkat.restype = ctypes.c_int
    result = linkat(
        descriptor, ctypes.c_char_p(b""), parent_descriptor,
        ctypes.c_char_p(os.fsencode(name)), AT_EMPTY_PATH,
    )
    if result != 0:
        value = ctypes.get_errno()
        if value not in {errno.ENOENT, errno.EPERM}:
            raise OSError(value, os.strerror(value), name)
        # Unprivileged Linux may deny AT_EMPTY_PATH without
        # CAP_DAC_READ_SEARCH.  Linking the already-open descriptor through
        # procfs keeps the same anonymous inode and retains link(2)'s atomic
        # no-clobber semantics.
        os.link(
            f"/proc/self/fd/{descriptor}", name,
            dst_dir_fd=parent_descriptor, follow_symlinks=True,
        )


def verify_archive(
    descriptor: int, members: list[OpenMember],
    expected_sha256: str, expected_size: int,
) -> None:
    expected_names = [member.name for member in members]
    expected = {member.name: member for member in members}
    observed: list[str] = []
    os.lseek(descriptor, 0, os.SEEK_SET)
    with os.fdopen(os.dup(descriptor), "rb", buffering=0) as raw:
        reader = HashingReader(raw)
        try:
            with tarfile.open(fileobj=reader, mode="r|", format=tarfile.PAX_FORMAT) as archive:
                for info in archive:
                    name = safe_relative(info.name, "archived cleanup member").as_posix()
                    require(name == info.name and name not in observed,
                            f"archived cleanup member is unsafe or duplicate: {name}")
                    observed.append(name)
                    require(
                        len(observed) <= len(expected_names)
                        and name == expected_names[len(observed) - 1],
                        f"archived cleanup inventory or order differs: {name}",
                    )
                    source = expected[name]
                    require(info.isfile() and info.type == tarfile.REGTYPE
                            and info.size == source.size_bytes,
                            f"archived cleanup member type or size differs: {name}")
                    require(info.mode == 0o444 and info.uid == 0 and info.gid == 0
                            and info.uname == "" and info.gname == ""
                            and info.mtime == 0 and info.linkname == "",
                            f"archived cleanup member metadata differs: {name}")
                    extracted = archive.extractfile(info)
                    require(extracted is not None,
                            f"cannot read archived cleanup member: {name}")
                    digest = hashlib.sha256()
                    size = 0
                    while True:
                        block = extracted.read(1024 * 1024)
                        if not block:
                            break
                        digest.update(block)
                        size += len(block)
                    require(size == source.size_bytes
                            and digest.hexdigest() == source.sha256,
                            f"archived cleanup member bytes differ: {name}")
        except (tarfile.TarError, EOFError, OSError) as error:
            raise CleanupBundleError(f"cleanup bundle is not a valid tar: {error}") from error
        reader.drain()
        require(reader.size == expected_size
                and reader.digest.hexdigest() == expected_sha256,
                "cleanup bundle validation stream differs")
    stored_sha256, stored_size = hash_fd(descriptor)
    require(observed == expected_names and stored_size == expected_size
            and stored_sha256 == expected_sha256,
            "stored cleanup bundle differs")


def build_bundle(
    cleanup_root: Path, primary_receipt: Path, output: Path | None = None,
) -> dict[str, Any]:
    """Build or hash the exact deterministic cleanup recovery bundle."""
    cleanup_root = Path(cleanup_root)
    primary_receipt = Path(primary_receipt)
    primary_intent = primary_receipt.with_name(primary_receipt.name + ".intent.json")
    primary_bucket_create_intent = primary_receipt.with_name(
        primary_receipt.name + ".bucket-create.json",
    )
    if output is not None:
        raw_output = Path(output)
        for source, label in (
            (cleanup_root, "cleanup root"), (primary_receipt, "primary receipt"),
            (primary_intent, "primary publish intent"),
            (primary_bucket_create_intent, "primary bucket create intent"),
        ):
            try:
                raw_output.resolve().relative_to(source.resolve())
            except ValueError:
                pass
            else:
                raise CleanupBundleError(
                    f"cleanup bundle output overlaps the {label}",
                )
        require(raw_output.resolve() != primary_receipt.resolve(),
                "cleanup bundle output overlaps the primary receipt")

    rows, checksum_raw = parse_checksums(cleanup_root)
    primary_raw, primary_record = read_regular(
        primary_receipt, "primary WORM receipt",
    )
    require(primary_record["mode"] == 0o444,
            "primary WORM receipt mode is not 0444")
    primary_intent_raw, primary_intent_record = read_regular(
        primary_intent, "primary WORM publish intent",
    )
    require(primary_intent_record["mode"] == 0o444,
            "primary WORM publish intent mode is not 0444")
    primary_bucket_raw, primary_bucket_record = read_regular(
        primary_bucket_create_intent, "primary WORM bucket create intent",
    )
    require(primary_bucket_record["mode"] == 0o444,
            "primary WORM bucket create intent mode is not 0444")
    members: list[OpenMember] = []
    binding: OutputBinding | None = None
    output_descriptor: int | None = None
    created_identity: tuple[int, int] | None = None
    published = False
    output_stream: BinaryIO | None = None
    try:
        for name, expected in rows.items():
            members.append(open_member(
                cleanup_root / safe_relative(name, "cleanup member"),
                f"cleanup/{name}", expected,
            ))
        members.append(open_member(
            cleanup_root / "SHA256SUMS", "cleanup/SHA256SUMS",
            sha256_bytes(checksum_raw),
        ))
        members.append(open_member(
            primary_receipt, PRIMARY_RECEIPT_MEMBER,
            sha256_bytes(primary_raw),
        ))
        members.append(open_member(
            primary_intent, PRIMARY_INTENT_MEMBER,
            sha256_bytes(primary_intent_raw),
        ))
        members.append(open_member(
            primary_bucket_create_intent, PRIMARY_BUCKET_CREATE_INTENT_MEMBER,
            sha256_bytes(primary_bucket_raw),
        ))
        members.sort(key=lambda member: member.name)
        require(len(members) == len({member.name for member in members}),
                "cleanup bundle member inventory has duplicates")
        expected_size = tar_size(members)
        require(expected_size <= MAX_BUNDLE_SIZE_BYTES,
                "cleanup bundle exceeds the 5 GiB PutObject limit")

        if output is not None:
            binding = bind_output(Path(output))
            binding.verify_parent()
            require(stat_at(binding) is None,
                    f"cleanup bundle output already exists: {binding.path}")
            temporary_flag = getattr(os, "O_TMPFILE", 0)
            require(temporary_flag != 0,
                    "O_TMPFILE is required for crash-safe cleanup bundle creation")
            output_descriptor = os.open(
                ".", os.O_RDWR | temporary_flag | getattr(os, "O_CLOEXEC", 0),
                0o400, dir_fd=binding.parent_descriptor,
            )
            created = os.fstat(output_descriptor)
            require(stat.S_ISREG(created.st_mode)
                    and created.st_uid == os.geteuid()
                    and created.st_nlink == 0,
                    "anonymous cleanup bundle identity is unsafe")
            created_identity = (created.st_dev, created.st_ino)
            require(stat_at(binding) is None,
                    "cleanup bundle output appeared during preparation")
            output_stream = os.fdopen(os.dup(output_descriptor), "wb", buffering=0)

        writer = HashingWriter(output_stream)
        try:
            with tarfile.open(
                fileobj=writer, mode="w|", format=tarfile.PAX_FORMAT,
                pax_headers={},
            ) as archive:
                for member in members:
                    os.lseek(member.descriptor, 0, os.SEEK_SET)
                    with os.fdopen(os.dup(member.descriptor), "rb", buffering=0) as source:
                        observed = HashingReader(source)
                        archive.addfile(member_info(member), observed)
                        require(observed.size == member.size_bytes
                                and observed.digest.hexdigest() == member.sha256,
                                f"cleanup member changed while archived: {member.name}")
                    metadata = os.fstat(member.descriptor)
                    require(member.identity == (
                        metadata.st_dev, metadata.st_ino, metadata.st_size,
                        metadata.st_mtime_ns,
                    ), f"cleanup member identity changed: {member.name}")
                    digest, size = hash_fd(member.descriptor)
                    require(digest == member.sha256 and size == member.size_bytes,
                            f"cleanup member bytes changed: {member.name}")
        finally:
            writer.flush()
            if output_stream is not None:
                output_stream.close()
                output_stream = None
        require(writer.size == expected_size,
                "cleanup bundle size differs from tar preflight")

        if output_descriptor is not None and binding is not None:
            os.fsync(output_descriptor)
            verify_archive(
                output_descriptor, members, writer.digest.hexdigest(), writer.size,
            )
            binding.verify_parent()
            current = os.fstat(output_descriptor)
            require(created_identity is not None
                    and (current.st_dev, current.st_ino) == created_identity
                    and current.st_nlink == 0
                    and stat_at(binding) is None,
                    "completed anonymous cleanup bundle identity drift")
            os.fchmod(output_descriptor, 0o444)
            os.fsync(output_descriptor)
            try:
                link_anonymous(
                    output_descriptor, binding.parent_descriptor,
                    binding.path.name,
                )
            except OSError as error:
                if error.errno == errno.EEXIST:
                    raise CleanupBundleError(
                        "cleanup bundle output appeared during publication",
                    ) from error
                raise CleanupBundleError(
                    f"cannot publish anonymous cleanup bundle: {error}",
                ) from error
            published = True
            os.fsync(binding.parent_descriptor)
            binding.verify_parent()
            named_descriptor = os.open(
                binding.path.name,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=binding.parent_descriptor,
            )
            try:
                named = os.fstat(named_descriptor)
                current = os.fstat(output_descriptor)
                require(stat.S_ISREG(named.st_mode)
                        and stat.S_IMODE(named.st_mode) == 0o444
                        and named.st_nlink == 1 and current.st_nlink == 1
                        and (named.st_dev, named.st_ino) == created_identity
                        == (current.st_dev, current.st_ino),
                        "published cleanup bundle identity differs")
                verify_archive(
                    named_descriptor, members,
                    writer.digest.hexdigest(), writer.size,
                )
            finally:
                os.close(named_descriptor)

        return {
            "schema": SCHEMA, "format": FORMAT,
            "sha256": writer.digest.hexdigest(), "size_bytes": writer.size,
            "cleanup_sha256sums_sha256": sha256_bytes(checksum_raw),
            "primary_trust_receipt_sha256": primary_record["sha256"],
            "primary_trust_intent_sha256": primary_intent_record["sha256"],
            "primary_bucket_create_intent_sha256": primary_bucket_record["sha256"],
            "members": [
                {"name": member.name, "sha256": member.sha256,
                 "size_bytes": member.size_bytes}
                for member in members
            ],
            "output": str(binding.path) if binding is not None else None,
        }
    except BaseException as error:
        # The anonymous inode disappears on close before linkat.  Once linked,
        # never stat-then-unlink a final name because a same-UID replacement
        # race could delete an unknown file; retain any post-commit residue.
        if published:
            raise CleanupBundleError(
                f"cleanup bundle build failed ({error}); the created output "
                "residue was preserved because conditional unlink is unsafe",
            ) from error
        if isinstance(error, CleanupBundleError):
            raise
        raise CleanupBundleError(
            f"cleanup bundle build failed before publication: {error}",
        ) from error
    finally:
        if output_stream is not None:
            output_stream.close()
        if output_descriptor is not None:
            os.close(output_descriptor)
        if binding is not None:
            binding.close()
        for member in members:
            member.close()

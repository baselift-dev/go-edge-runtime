#!/usr/bin/env python3
"""Build the deterministic recovery bundle stored in external WORM storage."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO


SHA256 = re.compile(r"[0-9a-f]{64}\Z")
OFFLINE_MEMBER = "offline/offline-smoke-report.json"
MAX_BUNDLE_SIZE_BYTES = 5 * 1024 ** 3


class BundleError(RuntimeError):
    pass


def require(condition: Any, message: str) -> None:
    if not condition:
        raise BundleError(message)


def safe_relative(value: str, label: str) -> Path:
    require(type(value) is str and bool(value), f"{label} path is missing")
    require(
        not any(character in value for character in ("\x00", "\r", "\n", "\\")),
        f"{label} path contains unsafe characters",
    )
    path = Path(value)
    pure = PurePosixPath(value)
    require(
        not path.is_absolute() and not pure.is_absolute()
        and ".." not in pure.parts and "." not in pure.parts
        and pure.as_posix() == value,
        f"{label} path is unsafe: {value}",
    )
    return path


def parse_checksums(release_root: Path) -> tuple[dict[str, str], bytes]:
    release_root = Path(release_root)
    require(release_root.is_dir() and not release_root.is_symlink(),
            "release root is not a regular directory path")
    checksum_path = release_root / "SHA256SUMS"
    require(checksum_path.is_file() and not checksum_path.is_symlink(),
            "release SHA256SUMS is not a regular file")
    raw = checksum_path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeError as error:
        raise BundleError("release SHA256SUMS is not UTF-8") from error
    require(text.endswith("\n"), "release SHA256SUMS has no final newline")
    rows: dict[str, str] = {}
    for index, line in enumerate(text.splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, f"invalid release SHA256SUMS row {index}")
        digest, raw_name = match.groups()
        name = safe_relative(raw_name, f"release SHA256SUMS row {index}").as_posix()
        require(name != "SHA256SUMS" and name not in rows,
                f"duplicate release checksum path: {name}")
        rows[name] = digest
    require(rows and list(rows) == sorted(rows),
            "release SHA256SUMS is empty or unsorted")

    actual: set[str] = set()
    for path in release_root.rglob("*"):
        require(not path.is_symlink(), f"release contains a symlink: {path}")
        if path.is_file():
            name = path.relative_to(release_root).as_posix()
            if name != "SHA256SUMS":
                actual.add(name)
        else:
            require(path.is_dir(), f"release contains a non-file entry: {path}")
    require(set(rows) == actual, "release SHA256SUMS inventory differs")
    return rows, raw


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


@dataclass
class OpenMember:
    name: str
    descriptor: int
    digest: str
    size: int
    identity: tuple[int, int, int, int]

    def close(self) -> None:
        if self.descriptor >= 0:
            os.close(self.descriptor)
            self.descriptor = -1


def open_member(path: Path, name: str, expected_digest: str | None) -> OpenMember:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise BundleError(f"cannot open bundle member {name}: {error}") from error
    try:
        metadata = os.fstat(descriptor)
        require(stat.S_ISREG(metadata.st_mode), f"bundle member is not regular: {name}")
        digest, size = hash_fd(descriptor)
        require(size == metadata.st_size, f"bundle member size changed: {name}")
        if expected_digest is not None:
            require(digest == expected_digest, f"bundle member checksum differs: {name}")
        os.lseek(descriptor, 0, os.SEEK_SET)
        return OpenMember(
            name=name, descriptor=descriptor, digest=digest, size=size,
            identity=(metadata.st_dev, metadata.st_ino, metadata.st_size,
                      metadata.st_mtime_ns),
        )
    except BaseException:
        os.close(descriptor)
        raise


class HashingWriter:
    def __init__(self, stream: BinaryIO | None = None):
        self.stream = stream
        self.digest = hashlib.sha256()
        self.size = 0

    def write(self, data: bytes) -> int:
        require(type(data) is bytes, "tar writer received non-bytes")
        if self.stream is not None:
            written = self.stream.write(data)
            require(written == len(data), "short write while creating WORM bundle")
        self.digest.update(data)
        self.size += len(data)
        return len(data)

    def flush(self) -> None:
        if self.stream is not None:
            self.stream.flush()


class HashingReader:
    """Hash the exact bytes returned to a tar reader."""

    def __init__(self, stream: BinaryIO):
        self.stream = stream
        self.digest = hashlib.sha256()
        self.size = 0

    def read(self, size: int = -1) -> bytes:
        data = self.stream.read(size)
        require(type(data) is bytes, "tar reader received non-bytes")
        self.digest.update(data)
        self.size += len(data)
        return data

    def fileno(self) -> int:
        return self.stream.fileno()

    def drain(self) -> None:
        while self.read(1024 * 1024):
            pass

    def hexdigest(self) -> str:
        return self.digest.hexdigest()


def _member_info(member: OpenMember) -> tarfile.TarInfo:
    info = tarfile.TarInfo(member.name)
    info.type = tarfile.REGTYPE
    info.mode = 0o444
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mtime = 0
    info.size = member.size
    info.pax_headers = {}
    return info


def _round_up(value: int, block_size: int) -> int:
    require(type(value) is int and value >= 0, "tar size is invalid")
    require(type(block_size) is int and block_size > 0,
            "tar block size is invalid")
    return ((value + block_size - 1) // block_size) * block_size


def bundle_tar_size(members: list[OpenMember]) -> int:
    """Return the exact size tarfile will emit for the deterministic bundle."""
    offset = 0
    for member in members:
        require(type(member.size) is int and member.size >= 0,
                f"bundle member size is invalid: {member.name}")
        header = _member_info(member).tobuf(
            tarfile.PAX_FORMAT, tarfile.ENCODING, "surrogateescape",
        )
        require(len(header) > 0 and len(header) % tarfile.BLOCKSIZE == 0,
                f"bundle member tar header is invalid: {member.name}")
        offset += len(header)
        offset += _round_up(member.size, tarfile.BLOCKSIZE)
    offset += tarfile.BLOCKSIZE * 2
    return _round_up(offset, tarfile.RECORDSIZE)


def _file_identity(metadata: os.stat_result) -> tuple[int, int, int]:
    return metadata.st_dev, metadata.st_ino, metadata.st_nlink


def _inode_identity(metadata: os.stat_result) -> tuple[int, int]:
    return metadata.st_dev, metadata.st_ino


def _directory_identity(metadata: os.stat_result) -> tuple[int, int]:
    return _inode_identity(metadata)


def _verify_parent_binding(
    raw_parent: Path,
    resolved_parent: Path,
    expected_identity: tuple[int, int],
) -> None:
    try:
        raw_metadata = os.stat(raw_parent, follow_symlinks=True)
        resolved_metadata = os.stat(resolved_parent, follow_symlinks=False)
    except OSError as error:
        raise BundleError(f"WORM bundle output parent identity drift: {error}") from error
    require(
        stat.S_ISDIR(raw_metadata.st_mode)
        and stat.S_ISDIR(resolved_metadata.st_mode)
        and _directory_identity(raw_metadata) == expected_identity
        and _directory_identity(resolved_metadata) == expected_identity
        and raw_metadata.st_uid == os.geteuid()
        and stat.S_IMODE(raw_metadata.st_mode) & 0o022 == 0,
        "WORM bundle output parent identity drift",
    )


def _bind_output_parent(
    raw_parent: Path,
) -> tuple[int, Path, tuple[int, int]]:
    raw_parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        initial_metadata = os.stat(raw_parent, follow_symlinks=True)
        resolved_parent = raw_parent.resolve(strict=True)
        resolved_metadata = os.stat(resolved_parent, follow_symlinks=False)
    except OSError as error:
        raise BundleError(f"cannot resolve WORM bundle output parent: {error}") from error
    identity = _directory_identity(initial_metadata)
    require(
        stat.S_ISDIR(initial_metadata.st_mode)
        and stat.S_ISDIR(resolved_metadata.st_mode)
        and _directory_identity(resolved_metadata) == identity
        and initial_metadata.st_uid == os.geteuid()
        and stat.S_IMODE(initial_metadata.st_mode) & 0o022 == 0,
        "WORM bundle output parent identity or permissions are unsafe",
    )
    flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(resolved_parent, flags)
    except OSError as error:
        raise BundleError(f"cannot bind WORM bundle output parent: {error}") from error
    try:
        opened_metadata = os.fstat(descriptor)
        require(
            stat.S_ISDIR(opened_metadata.st_mode)
            and _directory_identity(opened_metadata) == identity,
            "WORM bundle output parent changed before binding",
        )
        _verify_parent_binding(raw_parent, resolved_parent, identity)
        return descriptor, resolved_parent, identity
    except BaseException:
        os.close(descriptor)
        raise


def _stat_output_at(parent_descriptor: int, name: str) -> os.stat_result | None:
    try:
        return os.stat(
            name, dir_fd=parent_descriptor, follow_symlinks=False,
        )
    except FileNotFoundError:
        return None


def _cleanup_created_output(
    parent_descriptor: int,
    output_descriptor: int,
    name: str,
    created_identity: tuple[int, int],
) -> str | None:
    """Report a retained failed output without unlinking its final name.

    POSIX has no portable identity-conditional unlink.  Even a matching
    fstatat result can be replaced before unlinkat, so a linked output is
    deliberately residue-preserving and must be handled by a later audited
    cleanup step.  An unlinked O_TMPFILE inode disappears when this function's
    final descriptor closes and never exposes the final output name.
    """
    try:
        descriptor_metadata = os.fstat(output_descriptor)
        current_metadata = _stat_output_at(parent_descriptor, name)
    except OSError as error:
        return (
            "fail-closed cleanup did not unlink the final output name; "
            f"identity check failed ({error}); created inode residue is possible"
        )
    descriptor_identity = _inode_identity(descriptor_metadata)
    if descriptor_identity != created_identity:
        return (
            "fail-closed cleanup did not unlink the final output name; "
            "temporary output descriptor identity drifted; created inode "
            "residue is possible"
        )
    if descriptor_metadata.st_nlink == 0 and current_metadata is None:
        # Closing the final descriptor atomically destroys an unlinked
        # O_TMPFILE inode.  No pathname cleanup is needed or permitted.
        return None
    if (
        current_metadata is None
        or not stat.S_ISREG(current_metadata.st_mode)
        or _inode_identity(current_metadata) != created_identity
    ):
        current = (
            "missing" if current_metadata is None
            else f"dev={current_metadata.st_dev},ino={current_metadata.st_ino},"
                 f"nlink={current_metadata.st_nlink}"
        )
        return (
            "fail-closed cleanup: output identity drift; did not unlink the "
            "final output name or unknown entry; "
            f"created dev={created_identity[0]},ino={created_identity[1]},"
            f"nlink={descriptor_metadata.st_nlink}; current={current}; "
            f"created inode residue={'yes' if descriptor_metadata.st_nlink else 'no'}"
        )
    return (
        "fail-closed cleanup retained the created output and did not unlink "
        "the final output name; "
        f"created dev={created_identity[0]},ino={created_identity[1]},"
        f"nlink={descriptor_metadata.st_nlink}; created inode "
        f"residue={'yes' if descriptor_metadata.st_nlink else 'no'}"
    )


def _verify_bundle_archive(
    descriptor: int,
    members: list[OpenMember],
    checksum_raw: bytes,
    expected_digest: str,
    expected_size: int,
) -> None:
    """Re-read and strictly validate the exact completed tar bytes.

    The streaming reader hashes bytes as tarfile consumes them.  Draining its
    remainder binds tar padding too, while the final descriptor hash proves the
    stored bytes still equal both the writer stream and the validation stream.
    """
    expected_names = [member.name for member in members]
    require(expected_names == sorted(expected_names),
            "WORM bundle expected member inventory is unsorted")
    require(len(expected_names) == len(set(expected_names)),
            "WORM bundle expected member inventory has duplicates")
    expected_by_name = {member.name: member for member in members}
    observed_names: list[str] = []
    observed_checksums: bytes | None = None

    os.lseek(descriptor, 0, os.SEEK_SET)
    with os.fdopen(os.dup(descriptor), "rb", buffering=0, closefd=True) as raw:
        reader = HashingReader(raw)
        try:
            with tarfile.open(fileobj=reader, mode="r|", format=tarfile.PAX_FORMAT) as archive:
                for info in archive:
                    name = safe_relative(info.name, "archived WORM member").as_posix()
                    require(name == info.name,
                            f"archived WORM member path is non-canonical: {info.name}")
                    require(name not in observed_names,
                            f"archived WORM bundle has duplicate member: {name}")
                    observed_names.append(name)
                    require(
                        len(observed_names) <= len(expected_names)
                        and name == expected_names[len(observed_names) - 1],
                        f"archived WORM member inventory or order differs: {name}",
                    )
                    expected = expected_by_name[name]
                    require(info.type == tarfile.REGTYPE and info.isfile(),
                            f"archived WORM member is not regular: {name}")
                    require(info.size == expected.size,
                            f"archived WORM member size differs: {name}")
                    require(
                        info.mode == 0o444 and info.uid == 0 and info.gid == 0
                        and info.uname == "" and info.gname == ""
                        and info.mtime == 0 and info.linkname == "",
                        f"archived WORM member metadata differs: {name}",
                    )
                    extracted = archive.extractfile(info)
                    require(extracted is not None,
                            f"cannot read archived WORM member: {name}")
                    digest = hashlib.sha256()
                    size = 0
                    captured = bytearray() if name == "release/SHA256SUMS" else None
                    while True:
                        block = extracted.read(1024 * 1024)
                        require(type(block) is bytes,
                                f"archived WORM member returned non-bytes: {name}")
                        if not block:
                            break
                        digest.update(block)
                        size += len(block)
                        if captured is not None:
                            captured.extend(block)
                    require(size == expected.size,
                            f"archived WORM member content size differs: {name}")
                    require(digest.hexdigest() == expected.digest,
                            f"archived WORM member checksum differs: {name}")
                    if captured is not None:
                        observed_checksums = bytes(captured)
        except (tarfile.TarError, EOFError, OSError) as error:
            raise BundleError(f"completed WORM bundle is not a valid tar: {error}") from error
        reader.drain()
        require(reader.size == expected_size,
                "completed WORM bundle validation stream size differs")
        require(reader.hexdigest() == expected_digest,
                "completed WORM bundle validation stream checksum differs")

    require(observed_names == expected_names,
            "archived WORM member inventory or order differs")
    require(observed_checksums == checksum_raw,
            "archived release SHA256SUMS content differs")
    stored_digest, stored_size = hash_fd(descriptor)
    require(stored_size == expected_size,
            "completed WORM bundle stored size differs")
    require(stored_digest == expected_digest,
            "completed WORM bundle stored checksum differs")


def build_bundle(
    release_root: Path, offline_report: Path, output: Path | None = None,
) -> dict[str, Any]:
    """Create or recompute the exact uncompressed PAX recovery tar.

    When *output* is ``None`` the tar output is hashed and discarded while each
    actual source read is independently hashed and checked.  A retained output
    is additionally reopened and strictly validated member by member.
    """
    release_root = Path(release_root)
    offline_report = Path(offline_report)
    if output is not None:
        raw_output = Path(output)
        try:
            raw_output.resolve().relative_to(release_root.resolve())
        except ValueError:
            pass
        else:
            raise BundleError("WORM bundle output must be outside the finalized release")
        require(
            raw_output.resolve() != offline_report.resolve(),
            "WORM bundle output overlaps the offline report",
        )
    rows, checksum_raw = parse_checksums(release_root)
    members: list[OpenMember] = []
    output_descriptor: int | None = None
    output_parent_descriptor: int | None = None
    output_path: Path | None = None
    output_name: str | None = None
    output_identity: tuple[int, int] | None = None
    output_was_created = False
    raw_output_parent: Path | None = None
    output_parent_identity: tuple[int, int] | None = None
    stream: BinaryIO | None = None
    try:
        for name, expected in rows.items():
            members.append(open_member(
                release_root / safe_relative(name, "release member"),
                f"release/{name}", expected,
            ))
        members.append(open_member(
            release_root / "SHA256SUMS", "release/SHA256SUMS",
            hashlib.sha256(checksum_raw).hexdigest(),
        ))
        members.append(open_member(
            offline_report, OFFLINE_MEMBER, None,
        ))
        members.sort(key=lambda member: member.name)
        require(
            len(members) == len({member.name for member in members}),
            "WORM bundle has duplicate member names",
        )
        expected_tar_size = bundle_tar_size(members)
        require(
            expected_tar_size <= MAX_BUNDLE_SIZE_BYTES,
            "WORM bundle exceeds the 5 GiB atomic PutObject size limit",
        )

        if output is not None:
            raw_output = Path(output)
            raw_output_parent = raw_output.parent
            output_name = raw_output.name
            require(output_name not in ("", ".", ".."),
                    "WORM bundle output name is invalid")
            (
                output_parent_descriptor,
                resolved_parent,
                output_parent_identity,
            ) = _bind_output_parent(raw_output_parent)
            output_path = resolved_parent / output_name
            try:
                output_path.relative_to(release_root.resolve())
            except ValueError:
                pass
            else:
                raise BundleError(
                    "WORM bundle output must be outside the finalized release",
                )
            require(
                output_path != offline_report.resolve(),
                "WORM bundle output overlaps the offline report",
            )
            require(
                _stat_output_at(output_parent_descriptor, output_name) is None,
                f"WORM bundle output already exists: {output_path}",
            )
            temporary_flag = getattr(os, "O_TMPFILE", 0)
            require(temporary_flag != 0,
                    "O_TMPFILE is required for crash-safe WORM bundle creation")
            flags = (
                os.O_RDWR | temporary_flag | getattr(os, "O_CLOEXEC", 0)
            )
            output_descriptor = os.open(
                ".", flags, 0o400, dir_fd=output_parent_descriptor,
            )
            output_was_created = True
            output_metadata = os.fstat(output_descriptor)
            output_identity = _inode_identity(output_metadata)
            require(
                stat.S_ISREG(output_metadata.st_mode)
                and output_metadata.st_uid == os.geteuid()
                and output_metadata.st_nlink == 0
                and _stat_output_at(
                    output_parent_descriptor, output_name,
                ) is None,
                "anonymous WORM bundle output identity is unsafe",
            )
            _verify_parent_binding(
                raw_output_parent, resolved_parent, output_parent_identity,
            )
            stream = os.fdopen(
                os.dup(output_descriptor), "wb", buffering=0, closefd=True,
            )

        writer = HashingWriter(stream)
        try:
            with tarfile.open(
                fileobj=writer, mode="w|", format=tarfile.PAX_FORMAT,
                pax_headers={},
            ) as archive:
                for member in members:
                    os.lseek(member.descriptor, 0, os.SEEK_SET)
                    with os.fdopen(
                        os.dup(member.descriptor), "rb", buffering=0, closefd=True,
                    ) as source:
                        observed_reader = HashingReader(source)
                        archive.addfile(_member_info(member), observed_reader)
                        require(
                            observed_reader.size == member.size
                            and observed_reader.hexdigest() == member.digest,
                            f"bundle member bytes read for tar differ: {member.name}",
                        )
                    observed = os.fstat(member.descriptor)
                    require(
                        member.identity == (
                            observed.st_dev, observed.st_ino, observed.st_size,
                            observed.st_mtime_ns,
                        ),
                        f"bundle member changed while archived: {member.name}",
                    )
                    digest, size = hash_fd(member.descriptor)
                    require(
                        digest == member.digest and size == member.size,
                        f"bundle member bytes changed while archived: {member.name}",
                    )
        finally:
            try:
                writer.flush()
            finally:
                if stream is not None:
                    stream.close()

        require(
            writer.size == expected_tar_size,
            "generated WORM bundle size differs from its tar preflight",
        )

        if output_descriptor is not None:
            os.fsync(output_descriptor)
            _verify_bundle_archive(
                output_descriptor, members, checksum_raw,
                writer.digest.hexdigest(), writer.size,
            )
            descriptor_metadata = os.fstat(output_descriptor)
            named_metadata = _stat_output_at(
                output_parent_descriptor, output_name,
            )
            require(
                output_identity is not None
                and _inode_identity(descriptor_metadata) == output_identity
                and descriptor_metadata.st_uid == os.geteuid()
                and descriptor_metadata.st_nlink == 0
                and named_metadata is None,
                "completed anonymous WORM bundle output identity drift",
            )
            _verify_parent_binding(
                raw_output_parent, output_path.parent, output_parent_identity,
            )
            os.fchmod(output_descriptor, 0o444)
            os.fsync(output_descriptor)
            descriptor_metadata = os.fstat(output_descriptor)
            named_metadata = _stat_output_at(
                output_parent_descriptor, output_name,
            )
            require(
                _inode_identity(descriptor_metadata) == output_identity
                and descriptor_metadata.st_uid == os.geteuid()
                and descriptor_metadata.st_nlink == 0
                and descriptor_metadata.st_size == writer.size
                and stat.S_IMODE(descriptor_metadata.st_mode) == 0o444
                and named_metadata is None,
                "ready anonymous WORM bundle identity or size differs",
            )
            _verify_parent_binding(
                raw_output_parent, output_path.parent, output_parent_identity,
            )
            try:
                os.link(
                    f"/proc/self/fd/{output_descriptor}", output_name,
                    dst_dir_fd=output_parent_descriptor,
                    follow_symlinks=True,
                )
            except FileExistsError as error:
                raise BundleError(
                    f"WORM bundle output already exists: {output_path}",
                ) from error
            descriptor_metadata = os.fstat(output_descriptor)
            named_metadata = _stat_output_at(
                output_parent_descriptor, output_name,
            )
            require(
                _inode_identity(descriptor_metadata) == output_identity
                and descriptor_metadata.st_uid == os.geteuid()
                and descriptor_metadata.st_nlink == 1
                and named_metadata is not None
                and stat.S_ISREG(named_metadata.st_mode)
                and named_metadata.st_uid == os.geteuid()
                and _inode_identity(named_metadata) == output_identity
                and named_metadata.st_nlink == 1
                and named_metadata.st_size == writer.size
                and stat.S_IMODE(named_metadata.st_mode) == 0o444,
                "published WORM bundle identity or size differs",
            )
            os.fsync(output_parent_descriptor)
            _verify_parent_binding(
                raw_output_parent, output_path.parent, output_parent_identity,
            )
            descriptor_metadata = os.fstat(output_descriptor)
            named_metadata = _stat_output_at(
                output_parent_descriptor, output_name,
            )
            require(
                _inode_identity(descriptor_metadata) == output_identity
                and descriptor_metadata.st_uid == os.geteuid()
                and descriptor_metadata.st_nlink == 1
                and named_metadata is not None
                and stat.S_ISREG(named_metadata.st_mode)
                and named_metadata.st_uid == os.geteuid()
                and _inode_identity(named_metadata) == output_identity
                and named_metadata.st_nlink == 1
                and named_metadata.st_size == writer.size
                and stat.S_IMODE(named_metadata.st_mode) == 0o444,
                "durable WORM bundle output identity or size differs",
            )
            os.close(output_descriptor)
            output_descriptor = None
            os.close(output_parent_descriptor)
            output_parent_descriptor = None

        return {
            "schema": "go-edge-external-worm-bundle-v1",
            "format": "pax-uncompressed",
            "sha256": writer.digest.hexdigest(),
            "size_bytes": writer.size,
            "sha256sums_sha256": hashlib.sha256(checksum_raw).hexdigest(),
            "offline_smoke_sha256": members[
                next(index for index, member in enumerate(members)
                     if member.name == OFFLINE_MEMBER)
            ].digest,
            "members": [
                {"name": member.name, "sha256": member.digest,
                 "size_bytes": member.size}
                for member in members
            ],
            "output": str(output_path) if output_path is not None else None,
        }
    except BaseException as error:
        cleanup_issue: str | None = None
        if (
            output_parent_descriptor is not None
            and output_descriptor is not None
            and output_name is not None
            and output_identity is not None
        ):
            cleanup_issue = _cleanup_created_output(
                output_parent_descriptor, output_descriptor,
                output_name, output_identity,
            )
        elif output_was_created:
            cleanup_issue = (
                "created output identity is unavailable; refused to unlink; "
                "created inode residue is possible"
            )
        if output_descriptor is not None:
            os.close(output_descriptor)
            output_descriptor = None
        if output_parent_descriptor is not None:
            os.close(output_parent_descriptor)
            output_parent_descriptor = None
        if cleanup_issue is not None:
            raise BundleError(
                f"WORM bundle build failed ({error}); cleanup safety: "
                f"{cleanup_issue}",
            ) from error
        raise
    finally:
        if output_descriptor is not None:
            os.close(output_descriptor)
        if output_parent_descriptor is not None:
            os.close(output_parent_descriptor)
        for member in members:
            member.close()

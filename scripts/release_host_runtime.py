#!/usr/bin/env python3
"""Deterministic host/Python/Docker trust contract for a formal release."""

import hashlib
import json
import os
import pwd
import re
import signal
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


SCHEMA = "go-edge-release-host-runtime-v3"
ENVIRONMENT_SCHEMA = "go-edge-release-step-environment-v1"
PYTHON_POLICY = "go-edge-release-python-v1"
PYTHON_SELECTOR = Path("/usr/bin/python3")
ENV_CLI = Path("/usr/bin/env")
BASH_CLI = Path("/bin/bash")
DOCKER_CLI = Path("/usr/bin/docker")
COMPOSE_PLUGIN = Path("/usr/libexec/docker/cli-plugins/docker-compose")
BUILDX_PLUGIN = Path("/usr/libexec/docker/cli-plugins/docker-buildx")
DOCKER_CONFIG = Path("/usr/share/empty")
DOCKER_SOCKET = Path("/var/run/docker.sock")
DOCKER_HOST = "unix:///var/run/docker.sock"
AWS_CLI = Path("/usr/local/bin/aws")
AWS_CLI_ALIAS = Path("/usr/bin/aws")
AWS_CA_BUNDLE = Path("/etc/pki/tls/cert.pem")
REQUIRED_HOST_TOOLS = {
    name: Path("/usr/bin") / name for name in (
        "cp", "curl", "dirname", "find", "flock", "git", "go", "gzip", "id",
        "mkdir", "mv", "openssl", "readlink", "rm", "sha256sum", "stat", "tar",
        "tee", "uname",
    )
}
FIXED_PATH = "/usr/bin:/usr/local/bin:/bin:/usr/sbin:/usr/local/sbin"
LAUNCHER_RELATIVE = "scripts/release_python.sh"
LAUNCHER_SOURCE_RELATIVE = "scripts/release_python_launcher.go"
LAUNCHER_BUILD_FLAGS = (
    "-trimpath", "-buildvcs=false", "-ldflags=-buildid=",
)
LAUNCHER_ARGV = [
    str(PYTHON_SELECTOR), "-S", "-B", "-s", "-X",
    "pycache_prefix=/dev/null",
]
ALLOWED_STEP_OVERRIDES = frozenset((
    "RUN_BENCHMARK", "BUILDX_CONFIG", "BUILDX_BUILDER",
))
FORMAL_RUN_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\Z")
BUILDX_STATE_PREFIX = ".go-edge-buildx-"
FORBIDDEN_EXACT = frozenset({
    "DOCKER_CONTEXT", "DOCKER_CERT_PATH", "DOCKER_TLS", "DOCKER_TLS_VERIFY",
    "DOCKER_API_VERSION", "DOCKER_CLI_HINTS", "DOCKER_CUSTOM_HEADERS",
    "DOCKER_DEFAULT_PLATFORM", "DOCKER_HIDE_LEGACY_COMMANDS",
    "DOCKER_SCAN_SUGGEST", "DOCKER_CONTENT_TRUST",
    "DOCKER_CONTENT_TRUST_SERVER", "DOCKER_CLI_PLUGIN_EXTRA_DIRS",
    "DOCKER_BUILDKIT",
    "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONINSPECT",
    "PYTHONWARNINGS", "PYTHONBREAKPOINT", "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "AWS_ENDPOINT_URL", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_EC2_METADATA_DISABLED",
})
FORBIDDEN_PREFIXES = (
    "BUILDKIT_", "BUILDX_", "COMPOSE_", "LD_", "XDG_",
    "AWS_ENDPOINT_URL_",
)
PROXY_NAMES = frozenset({
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
})
PASSTHROUGH_NAMES = frozenset()
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_LAUNCHER_REBUILD_CACHE = {}


class RuntimeTrustError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise RuntimeTrustError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest_json(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def sha256_file(path):
    before = path.stat()
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    after = path.stat()
    require(
        (before.st_dev, before.st_ino, before.st_mode, before.st_uid,
         before.st_gid, before.st_size, before.st_mtime_ns)
        == (after.st_dev, after.st_ino, after.st_mode, after.st_uid,
            after.st_gid, after.st_size, after.st_mtime_ns),
        f"trusted file changed while being read: {path}",
    )
    return digest.hexdigest()


def _node(path, follow=True):
    info = path.stat() if follow else path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISREG(info.st_mode):
        kind = "regular"
    elif stat.S_ISDIR(info.st_mode):
        kind = "directory"
    elif stat.S_ISLNK(info.st_mode):
        kind = "symlink"
    elif stat.S_ISSOCK(info.st_mode):
        kind = "socket"
    else:
        kind = "other"
    value = {
        "path": str(path), "type": kind, "uid": info.st_uid,
        "gid": info.st_gid, "mode": format(mode, "04o"),
        "device": info.st_dev, "inode": info.st_ino,
    }
    if kind == "symlink":
        value["target"] = os.readlink(str(path))
    return value


def trusted_executable(path, label):
    path = Path(path)
    try:
        selector = _node(path, follow=False)
        resolved = path.resolve(strict=True)
        target = _node(resolved)
    except OSError as error:
        raise RuntimeTrustError(f"{label} could not be inspected: {error}") from error
    require(selector["type"] in ("regular", "symlink"), f"{label} selector is invalid")
    require(selector["uid"] == 0, f"{label} selector is not root-owned")
    if selector["type"] == "regular":
        require(int(selector["mode"], 8) & 0o022 == 0, f"{label} selector is writable by group or other")
    require(target["type"] == "regular", f"{label} target is not a regular file")
    require(target["uid"] == 0, f"{label} target is not root-owned")
    target_mode = int(target["mode"], 8)
    require(target_mode & 0o111 != 0, f"{label} target is not executable")
    require(target_mode & 0o022 == 0, f"{label} target is writable by group or other")
    parent_chains = _trusted_parent_chains(path, resolved, label)
    digest = sha256_file(resolved)
    try:
        selector_after = _node(path, follow=False)
        resolved_after = path.resolve(strict=True)
        target_after = _node(resolved_after)
    except OSError as error:
        raise RuntimeTrustError(
            f"{label} changed while it was inspected: {error}"
        ) from error
    require(
        selector_after == selector and resolved_after == resolved
        and target_after == target
        and _trusted_parent_chains(path, resolved_after, label) == parent_chains,
        f"{label} changed while it was inspected",
    )
    target["sha256"] = digest
    return {
        "path": str(path), "resolved_path": str(resolved),
        "selector": selector, "target": target,
    }


def trusted_file(path, label):
    path = Path(path)
    try:
        selector = _node(path, follow=False)
        resolved = path.resolve(strict=True)
        target = _node(resolved)
    except OSError as error:
        raise RuntimeTrustError(f"{label} could not be inspected: {error}") from error
    require(selector["type"] in ("regular", "symlink"), f"{label} selector is invalid")
    require(selector["uid"] == 0, f"{label} selector is not root-owned")
    if selector["type"] == "regular":
        require(int(selector["mode"], 8) & 0o022 == 0, f"{label} selector is writable")
    require(target["type"] == "regular" and target["uid"] == 0, f"{label} target is not a root-owned regular file")
    require(int(target["mode"], 8) & 0o022 == 0, f"{label} target is writable")
    parent_chains = _trusted_parent_chains(path, resolved, label)
    digest = sha256_file(resolved)
    try:
        selector_after = _node(path, follow=False)
        resolved_after = path.resolve(strict=True)
        target_after = _node(resolved_after)
    except OSError as error:
        raise RuntimeTrustError(
            f"{label} changed while it was inspected: {error}"
        ) from error
    require(
        selector_after == selector and resolved_after == resolved
        and target_after == target
        and _trusted_parent_chains(path, resolved_after, label) == parent_chains,
        f"{label} changed while it was inspected",
    )
    target["sha256"] = digest
    return {
        "path": str(path), "resolved_path": str(resolved),
        "selector": selector, "target": target,
    }


def _parents(path):
    path = Path(path).absolute()
    values = []
    current = Path("/")
    for part in path.parent.parts[1:]:
        current /= part
        values.append(_node(current, follow=False))
    return values


def _trusted_parent_chains(path, resolved, label):
    seen = set()
    values = []
    for node in _parents(path) + _parents(resolved):
        key = (node["device"], node["inode"], node["path"])
        if key in seen:
            continue
        seen.add(key)
        values.append(node)
        require(node["uid"] == 0, f"{label} parent is not root-owned: {node['path']}")
        if node["type"] != "symlink":
            require(node["type"] == "directory", f"{label} parent is not a directory: {node['path']}")
            require(int(node["mode"], 8) & 0o022 == 0, f"{label} parent is writable: {node['path']}")
    return values


def project_launcher(root):
    root = Path(root).resolve()
    path = root / LAUNCHER_RELATIVE
    source_path = root / LAUNCHER_SOURCE_RELATIVE
    try:
        lexical = _node(path, follow=False)
        resolved = path.resolve(strict=True)
        source_lexical = _node(source_path, follow=False)
        source_resolved = source_path.resolve(strict=True)
    except OSError as error:
        raise RuntimeTrustError(f"release Python launcher could not be inspected: {error}") from error
    require(lexical["type"] == "regular" and resolved == path, "release Python launcher is missing, symlinked, or displaced")
    require(
        source_lexical["type"] == "regular" and source_resolved == source_path,
        "release Python launcher source is missing, symlinked, or displaced",
    )
    info = _node(path)
    require(int(info["mode"], 8) & 0o111 != 0, "release Python launcher is not executable")
    require(
        int(info["mode"], 8) & 0o022 == 0,
        "release Python launcher is writable by group or other",
    )
    source_info = _node(source_path)
    require(
        int(source_info["mode"], 8) & 0o022 == 0,
        "release Python launcher source is writable by group or other",
    )
    digest = sha256_file(path)
    source_digest = sha256_file(source_path)
    elf = static_elf_attestation(path)
    expected_machine = {"x86_64": 62, "aarch64": 183}.get(
        os.uname().machine,
    )
    require(
        expected_machine is not None and elf["machine"] == expected_machine,
        "release Python launcher ELF machine differs from the current host",
    )
    try:
        lexical_after = _node(path, follow=False)
        resolved_after = path.resolve(strict=True)
        info_after = _node(path)
        source_lexical_after = _node(source_path, follow=False)
        source_resolved_after = source_path.resolve(strict=True)
        source_info_after = _node(source_path)
    except OSError as error:
        raise RuntimeTrustError(
            f"release Python launcher changed while inspected: {error}"
        ) from error
    require(
        lexical_after == lexical and resolved_after == resolved
        and info_after == info
        and source_lexical_after == source_lexical
        and source_resolved_after == source_resolved
        and source_info_after == source_info,
        "release Python launcher changed while inspected",
    )
    info["sha256"] = digest
    info["path"] = LAUNCHER_RELATIVE
    info["static_elf"] = elf
    source_info["sha256"] = source_digest
    source_info["path"] = LAUNCHER_SOURCE_RELATIVE
    info["source"] = source_info
    return info


def static_elf_attestation(path):
    """Prove the launcher is ELF64 and has no interpreter or dependencies."""
    path = Path(path)
    try:
        before = path.stat()
        data = path.read_bytes()
        after = path.stat()
    except OSError as error:
        raise RuntimeTrustError(
            f"release Python launcher ELF could not be read: {error}"
        ) from error
    require(
        (before.st_dev, before.st_ino, before.st_mode, before.st_size,
         before.st_mtime_ns)
        == (after.st_dev, after.st_ino, after.st_mode, after.st_size,
            after.st_mtime_ns),
        "release Python launcher changed during ELF inspection",
    )
    require(
        len(data) >= 64 and data[:4] == b"\x7fELF"
        and data[4] == 2 and data[5] in (1, 2),
        "release Python launcher is not a supported ELF64 binary",
    )
    endian = "<" if data[5] == 1 else ">"
    try:
        header = struct.unpack(endian + "16sHHIQQQIHHHHHH", data[:64])
    except struct.error as error:
        raise RuntimeTrustError("release Python launcher ELF header is invalid") from error
    machine = header[2]
    program_offset, program_size, program_count = header[5], header[9], header[10]
    require(
        program_size == 56 and 0 < program_count <= 128
        and program_offset >= 64
        and program_offset + program_size * program_count <= len(data),
        "release Python launcher program headers are invalid",
    )
    has_interpreter = False
    has_dynamic = False
    has_needed = False
    for index in range(program_count):
        offset = program_offset + index * program_size
        try:
            row = struct.unpack(endian + "IIQQQQQQ", data[offset:offset + 56])
        except struct.error as error:
            raise RuntimeTrustError(
                "release Python launcher program header is invalid"
            ) from error
        segment_type, _flags, file_offset = row[:3]
        file_size = row[5]
        if segment_type == 3:  # PT_INTERP
            has_interpreter = True
        if segment_type == 2:  # PT_DYNAMIC
            has_dynamic = True
            require(
                file_offset + file_size <= len(data) and file_size % 16 == 0,
                "release Python launcher dynamic section is invalid",
            )
            for position in range(file_offset, file_offset + file_size, 16):
                tag, _value = struct.unpack(
                    endian + "qQ", data[position:position + 16],
                )
                if tag == 1:  # DT_NEEDED
                    has_needed = True
                if tag == 0:  # DT_NULL
                    break
    require(
        not has_interpreter and not has_dynamic and not has_needed,
        "release Python launcher is dynamically linked",
    )
    return {
        "class": "ELF64", "endianness": (
            "little" if data[5] == 1 else "big"
        ),
        "machine": machine, "program_headers": program_count,
        "pt_interp": False, "pt_dynamic": False, "dt_needed": False,
    }


def _path_chain(paths):
    return [_node(Path(path), follow=False) for path in paths]


def _docker_socket_path(docker_host):
    require(
        type(docker_host) is str and docker_host.startswith("unix:///")
        and "\x00" not in docker_host and "\n" not in docker_host
        and "\r" not in docker_host,
        "Docker host must be an absolute Unix socket",
    )
    raw_path = docker_host[len("unix://"):]
    path = Path(raw_path)
    require(
        path.is_absolute() and ".." not in path.parts
        and str(path) == raw_path and path != Path("/"),
        "Docker socket path is invalid",
    )
    return path


def trusted_docker_endpoint(docker_host=DOCKER_HOST):
    config = DOCKER_CONFIG.resolve(strict=True)
    config_node = _node(config)
    require(config == DOCKER_CONFIG, "Docker config directory resolves elsewhere")
    require(config_node["type"] == "directory", "Docker config is not a directory")
    require(config_node["uid"] == 0, "Docker config is not root-owned")
    require(int(config_node["mode"], 8) & 0o022 == 0, "Docker config is writable")
    require(list(config.iterdir()) == [], "Docker config directory is not empty")
    socket_path = _docker_socket_path(docker_host)
    socket_resolved = socket_path.resolve(strict=True)
    socket_node = _node(socket_resolved)
    require(socket_node["type"] == "socket", "Docker endpoint is not a Unix socket")
    require(socket_node["uid"] == 0, "Docker endpoint is not root-owned")
    require(int(socket_node["mode"], 8) & 0o002 == 0, "Docker endpoint is world-writable")
    lexical_paths = [Path("/")]
    current = Path("/")
    for part in socket_path.parts[1:]:
        current /= part
        lexical_paths.append(current)
    resolved_paths = [Path("/")]
    current = Path("/")
    for part in socket_resolved.parts[1:]:
        current /= part
        resolved_paths.append(current)
    lexical_chain = _path_chain(lexical_paths)
    resolved_chain = _path_chain(resolved_paths)
    for node in lexical_chain[:-1] + resolved_chain[:-1]:
        require(node["uid"] in (0, os.getuid()), f"Docker socket parent owner is untrusted: {node['path']}")
        if node["type"] != "symlink":
            mode = int(node["mode"], 8)
            require(
                mode & 0o022 == 0 or (node["uid"] == 0 and mode & 0o1000),
                f"Docker socket parent is replaceable: {node['path']}",
            )
    try:
        config_node_after = _node(config)
        config_entries_after = list(config.iterdir())
        socket_resolved_after = socket_path.resolve(strict=True)
        socket_node_after = _node(socket_resolved_after)
        lexical_chain_after = _path_chain(lexical_paths)
        resolved_chain_after = _path_chain(resolved_paths)
    except OSError as error:
        raise RuntimeTrustError(
            f"Docker endpoint changed while inspected: {error}"
        ) from error
    require(
        config_node_after == config_node and config_entries_after == []
        and socket_resolved_after == socket_resolved
        and socket_node_after == socket_node
        and lexical_chain_after == lexical_chain
        and resolved_chain_after == resolved_chain,
        "Docker endpoint changed while inspected",
    )
    return {
        "host": docker_host,
        "config": {**config_node, "path": str(DOCKER_CONFIG), "entries": []},
        "socket": {
            **socket_node, "path": str(socket_path),
            "resolved_path": str(socket_resolved),
            "lexical_chain": lexical_chain, "resolved_chain": resolved_chain,
        },
    }


def docker_argv(*arguments, docker_host=DOCKER_HOST):
    return [
        str(DOCKER_CLI), "--host", docker_host, "--config",
        str(DOCKER_CONFIG), *arguments,
    ]


def _process_group_present(process_group):
    try:
        os.killpg(process_group, 0)
    except ProcessLookupError:
        return False
    return True


def _terminate_process_group(process, label):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired as error:
            raise RuntimeTrustError(
                f"{label} process group survived SIGKILL deadline"
            ) from error
    if _process_group_present(process.pid):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 5
        while (_process_group_present(process.pid)
               and time.monotonic() < deadline):
            time.sleep(0.02)
    require(
        process.returncode is not None
        and not _process_group_present(process.pid),
        f"{label} process-group cleanup is incomplete",
    )


def _signal_safe_run(argv, timeout, environment, label):
    handled = {
        signum for signum in (
            signal.SIGINT, signal.SIGTERM,
            getattr(signal, "SIGHUP", None), getattr(signal, "SIGQUIT", None),
        ) if signum is not None
    }
    process = None
    previous_mask = None
    try:
        try:
            if hasattr(signal, "pthread_sigmask"):
                previous_mask = signal.pthread_sigmask(
                    signal.SIG_BLOCK, handled,
                )
            child_preexec = (
                (lambda: signal.pthread_sigmask(
                    signal.SIG_SETMASK, previous_mask,
                )) if previous_mask is not None else None
            )
            process = subprocess.Popen(
                argv, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True,
                env=environment, preexec_fn=child_preexec,
            )
        finally:
            if previous_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
                previous_mask = None
        stdout, stderr = process.communicate(timeout=timeout)
        if _process_group_present(process.pid):
            _terminate_process_group(process, label)
            raise RuntimeTrustError(f"{label} left descendants after exit")
        return subprocess.CompletedProcess(
            argv, process.returncode, stdout, stderr,
        )
    except subprocess.TimeoutExpired:
        require(process is not None, f"{label} was not started")
        _terminate_process_group(process, label)
        raise
    except BaseException:
        if process is not None and (
            process.returncode is None
            or _process_group_present(process.pid)
        ):
            _terminate_process_group(process, label)
        raise
    finally:
        if process is not None:
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()


def launcher_rebuild_attestation(root, launcher=None):
    """Rebuild the static launcher in isolation and require byte equality."""
    root = Path(root).resolve()
    launcher = project_launcher(root) if launcher is None else launcher
    source = root / LAUNCHER_SOURCE_RELATIVE
    binary = root / LAUNCHER_RELATIVE
    architecture = {"x86_64": "amd64", "aarch64": "arm64"}.get(
        os.uname().machine,
    )
    require(architecture is not None, "release launcher host architecture is unsupported")
    expected_machine = {"amd64": 62, "arm64": 183}[architecture]
    require(
        launcher["static_elf"]["machine"] == expected_machine,
        "release launcher ELF machine differs from GOARCH",
    )
    go = trusted_executable(REQUIRED_HOST_TOOLS["go"], "Go compiler")
    account = pwd.getpwuid(os.geteuid()).pw_name
    cache_key = (
        launcher["sha256"], launcher["source"]["sha256"],
        go["target"]["sha256"], architecture, account,
    )
    cached = _LAUNCHER_REBUILD_CACHE.get(cache_key)
    if cached is not None:
        return json.loads(json.dumps(cached))
    with tempfile.TemporaryDirectory(
        prefix="go-edge-release-launcher-build-",
    ) as directory:
        temporary = Path(directory)
        cache = temporary / "cache"
        scratch = temporary / "tmp"
        cache.mkdir(mode=0o700)
        scratch.mkdir(mode=0o700)
        output = temporary / "release_python.sh"
        environment = {
            "PATH": FIXED_PATH, "HOME": str(DOCKER_CONFIG),
            "USER": account, "LOGNAME": account,
            "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
            "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": architecture,
            "GOENV": "off", "GOTOOLCHAIN": "local",
            "GOCACHE": str(cache), "TMPDIR": str(scratch),
        }
        argv = [
            str(REQUIRED_HOST_TOOLS["go"]), "build", *LAUNCHER_BUILD_FLAGS,
            "-o", str(output), str(source),
        ]
        result = _signal_safe_run(
            argv, 180, environment, "release launcher reproducible build",
        )
        require(
            result.returncode == 0 and result.stdout == ""
            and result.stderr == "",
            "release launcher reproducible build failed: "
            + (result.stderr or result.stdout)[:500],
        )
        rebuilt_elf = static_elf_attestation(output)
        require(
            rebuilt_elf["machine"] == expected_machine,
            "rebuilt release launcher ELF machine differs from GOARCH",
        )
        rebuilt_sha256 = sha256_file(output)
        require(
            rebuilt_sha256 == launcher["sha256"]
            and output.read_bytes() == binary.read_bytes(),
            "release launcher reproducible build differs from checked-in binary",
        )
        version = _signal_safe_run(
            [str(REQUIRED_HOST_TOOLS["go"]), "version"], 30,
            environment, "Go compiler version",
        )
        require(
            version.returncode == 0 and version.stderr == ""
            and version.stdout.endswith("\n")
            and version.stdout.count("\n") == 1,
            "Go compiler version output differs",
        )
    value = {
        "source_path": LAUNCHER_SOURCE_RELATIVE,
        "source_sha256": launcher["source"]["sha256"],
        "binary_path": LAUNCHER_RELATIVE,
        "binary_sha256": launcher["sha256"],
        "static_elf": rebuilt_elf,
        "goarch": architecture,
        "expected_elf_machine": expected_machine,
        "byte_equal": True,
        "go": go,
        "go_version": version.stdout.strip(),
        "build_argv": [
            str(REQUIRED_HOST_TOOLS["go"]), "build", *LAUNCHER_BUILD_FLAGS,
            "-o", "<temporary>/release_python.sh",
            LAUNCHER_SOURCE_RELATIVE,
        ],
        "build_environment": {
            "PATH": FIXED_PATH, "HOME": str(DOCKER_CONFIG),
            "USER": account, "LOGNAME": account,
            "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
            "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": architecture,
            "GOENV": "off", "GOTOOLCHAIN": "local",
            "GOCACHE": "<temporary>/cache", "TMPDIR": "<temporary>/tmp",
        },
    }
    _LAUNCHER_REBUILD_CACHE[cache_key] = value
    return json.loads(json.dumps(value))


def _docker_json(arguments, label, runner=None, docker_host=DOCKER_HOST):
    try:
        argv = docker_argv(*arguments, docker_host=docker_host)
        environment = minimal_system_environment(docker_host)
        if runner is None:
            result = _signal_safe_run(argv, 60, environment, label)
        else:
            result = runner(
                argv, text=True, capture_output=True, timeout=60,
                check=False, env=environment,
            )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeTrustError(f"{label} failed: {error}") from error
    require(result.returncode == 0, f"{label} failed: {result.stderr.strip()[:500]}")
    try:
        value = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError) as error:
        raise RuntimeTrustError(f"{label} returned invalid JSON") from error
    require(type(value) is dict, f"{label} did not return an object")
    return value


def minimal_system_environment(docker_host=DOCKER_HOST):
    account = pwd.getpwuid(os.getuid())
    return {
        "PATH": FIXED_PATH, "HOME": str(DOCKER_CONFIG), "USER": account.pw_name,
        "LOGNAME": account.pw_name, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "TZ": "UTC", "DOCKER_HOST": docker_host,
        "DOCKER_CONFIG": str(DOCKER_CONFIG),
    }


def docker_runtime(runner=None, docker_host=DOCKER_HOST):
    cli = trusted_executable(DOCKER_CLI, "Docker CLI")
    compose = trusted_executable(COMPOSE_PLUGIN, "Docker Compose plugin")
    buildx_plugin = trusted_executable(BUILDX_PLUGIN, "Docker Buildx plugin")
    endpoint = trusted_docker_endpoint(docker_host)
    resolved = shutil.which("docker", path=FIXED_PATH)
    require(resolved == str(DOCKER_CLI), "fixed PATH does not resolve docker to /usr/bin/docker")
    require(Path(resolved).resolve() == DOCKER_CLI.resolve(), "docker resolution target differs")
    info = _docker_json(("info", "--format", "{{json .}}"), "docker info", runner, docker_host)
    version = _docker_json(("version", "--format", "{{json .}}"), "docker version", runner, docker_host)
    client_info = info.get("ClientInfo")
    require(type(client_info) is dict, "docker info ClientInfo is missing")
    plugins = client_info.get("Plugins")
    require(type(plugins) is list, "docker info plugin inventory is missing")
    compose_plugins = [row for row in plugins if type(row) is dict and row.get("Name") == "compose"]
    require(len(compose_plugins) == 1, "docker info must expose exactly one Compose plugin")
    plugin = compose_plugins[0]
    require(plugin.get("Path") == str(COMPOSE_PLUGIN), "Docker Compose plugin path differs")
    require(Path(plugin["Path"]).resolve() == COMPOSE_PLUGIN.resolve(), "Docker Compose plugin resolves elsewhere")
    require(type(plugin.get("Version")) is str and plugin["Version"], "Docker Compose plugin version is missing")
    buildx_plugins = [
        row for row in plugins
        if type(row) is dict and row.get("Name") == "buildx"
    ]
    require(
        len(buildx_plugins) == 1,
        "docker info must expose exactly one Buildx plugin",
    )
    buildx = buildx_plugins[0]
    require(
        buildx.get("Path") == str(BUILDX_PLUGIN),
        "Docker Buildx plugin path differs",
    )
    require(
        Path(buildx["Path"]).resolve() == BUILDX_PLUGIN.resolve(),
        "Docker Buildx plugin resolves elsewhere",
    )
    require(
        type(buildx.get("Version")) is str and buildx["Version"],
        "Docker Buildx plugin version is missing",
    )
    client = version.get("Client")
    server = version.get("Server")
    require(type(client) is dict and type(server) is dict, "docker version client/server is missing")
    require(client.get("Context") == "default", "Docker CLI context is not default")
    require(info.get("ServerVersion") == server.get("Version"), "Docker server version differs")
    require(client_info.get("Version") == client.get("Version"), "Docker client version differs")
    require(
        trusted_executable(DOCKER_CLI, "Docker CLI") == cli
        and trusted_executable(
            COMPOSE_PLUGIN, "Docker Compose plugin",
        ) == compose
        and trusted_executable(
            BUILDX_PLUGIN, "Docker Buildx plugin",
        ) == buildx_plugin
        and trusted_docker_endpoint(docker_host) == endpoint,
        "Docker runtime changed while it was inspected",
    )
    return {
        "cli": cli, "compose_plugin": compose,
        "buildx_plugin": buildx_plugin, "endpoint": endpoint,
        "resolution": {
            "path": FIXED_PATH, "which": resolved,
            "realpath": str(Path(resolved).resolve()),
            "device": cli["target"]["device"], "inode": cli["target"]["inode"],
            "sha256": cli["target"]["sha256"],
        },
        "client": {
            key: client.get(key) for key in (
                "Version", "ApiVersion", "DefaultAPIVersion", "GitCommit",
                "GoVersion", "Os", "Arch", "Context",
            )
        },
        "daemon": {
            "id": info.get("ID"), "name": info.get("Name"),
            "server_version": server.get("Version"),
            "api_version": server.get("ApiVersion"),
            "minimum_api_version": server.get("MinAPIVersion"),
            "git_commit": server.get("GitCommit"), "os": server.get("Os"),
            "architecture": server.get("Arch"),
        },
        "compose": {
            "path": plugin.get("Path"), "version": plugin.get("Version"),
            "schema_version": plugin.get("SchemaVersion"),
            "vendor": plugin.get("Vendor"),
        },
        "buildx": {
            "path": buildx.get("Path"), "version": buildx.get("Version"),
            "schema_version": buildx.get("SchemaVersion"),
            "vendor": buildx.get("Vendor"),
        },
    }


def aws_runtime():
    cli = trusted_executable(AWS_CLI, "AWS CLI")
    alias = trusted_executable(AWS_CLI_ALIAS, "AWS CLI alias")
    require(
        alias["resolved_path"] == cli["resolved_path"]
        and alias["target"]["sha256"] == cli["target"]["sha256"],
        "AWS CLI alias resolves to a different executable",
    )
    ca = trusted_file(AWS_CA_BUNDLE, "AWS CA bundle")
    return {
        "cli": cli, "path_alias_evidence": alias, "ca_bundle": ca,
        "invocation_path": str(AWS_CLI),
        "environment": {
            "AWS_CA_BUNDLE": str(AWS_CA_BUNDLE),
            "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
            "AWS_CLI_AUTO_PROMPT": "off", "AWS_PAGER": "",
            "credential_provider": "default-chain-instance-role",
        },
    }


def base_environment(root, region, profile, docker_host=DOCKER_HOST):
    require(type(region) is str and region, "release AWS region is missing")
    require(profile == "default", "release AWS profile must be default")
    account = pwd.getpwuid(os.getuid())
    launcher = project_launcher(root)
    return {
        "PATH": FIXED_PATH, "HOME": str(DOCKER_CONFIG), "USER": account.pw_name,
        "LOGNAME": account.pw_name, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "TZ": "UTC", "DOCKER_HOST": docker_host,
        "DOCKER_CONFIG": str(DOCKER_CONFIG),
        "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPYCACHEPREFIX": "/dev/null",
        "PYTHONNOUSERSITE": "1", "GO_EDGE_RELEASE_PYTHON_POLICY": PYTHON_POLICY,
        "GO_EDGE_RELEASE_PYTHON_LAUNCHER": str((Path(root) / LAUNCHER_RELATIVE).resolve()),
        "GO_EDGE_RELEASE_PYTHON_LAUNCHER_SHA256": launcher["sha256"],
        "GO_EDGE_RELEASE_PARENT_ENVIRONMENT_NAMES": "",
        "GO_EDGE_RELEASE_DOCKER_HOST_MODE": (
            "default" if docker_host == DOCKER_HOST else "explicit"
        ),
        "AWS_PAGER": "", "AWS_CA_BUNDLE": str(AWS_CA_BUNDLE),
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
        "AWS_CLI_AUTO_PROMPT": "off",
    }


def environment_policy(root, region, profile, docker_host=DOCKER_HOST):
    base = base_environment(root, region, profile, docker_host)
    without_parent_marker = dict(base)
    without_parent_marker.pop("GO_EDGE_RELEASE_PARENT_ENVIRONMENT_NAMES")
    return {
        "schema": "go-edge-release-environment-policy-v1",
        "fixed_environment": without_parent_marker,
        "fixed_environment_sha256": digest_json(without_parent_marker),
        "allowed_step_overrides": sorted(ALLOWED_STEP_OVERRIDES),
        "cleared_exact": sorted(FORBIDDEN_EXACT),
        "cleared_prefixes": list(FORBIDDEN_PREFIXES),
        "cleared_proxy_names_casefolded": sorted(PROXY_NAMES),
        "passthrough_across_python_launcher": sorted(PASSTHROUGH_NAMES),
    }


def buildx_config_path(root, run_id):
    """Return the only writable Buildx state path accepted for a formal run."""
    require(
        type(run_id) is str and FORMAL_RUN_ID.fullmatch(run_id),
        "formal Buildx run ID is invalid",
    )
    suffix = hashlib.sha256(
        ("go-edge-release-buildx-v1\0" + run_id).encode(),
    ).hexdigest()
    reports = Path(root).resolve() / "reports"
    return reports / f"{BUILDX_STATE_PREFIX}{run_id}-{suffix}"


def core_step_overrides(root, run_id):
    return {
        "RUN_BENCHMARK": "1",
        "BUILDX_CONFIG": str(buildx_config_path(root, run_id)),
        "BUILDX_BUILDER": "default",
    }


def validate_step_overrides(root, overrides):
    overrides = dict(overrides or {})
    require(
        set(overrides) <= ALLOWED_STEP_OVERRIDES,
        "release step environment override is not allowed",
    )
    require(
        all(type(value) is str and "\x00" not in value for value in overrides.values()),
        "release step environment override is invalid",
    )
    buildx_names = {"BUILDX_CONFIG", "BUILDX_BUILDER"}
    present = set(overrides) & buildx_names
    require(
        not present or present == buildx_names,
        "formal Buildx environment override is incomplete",
    )
    if present:
        require(
            overrides["BUILDX_BUILDER"] == "default",
            "formal Buildx builder must be default",
        )
        path = Path(overrides["BUILDX_CONFIG"])
        reports = Path(root).resolve() / "reports"
        require(
            path.is_absolute() and path.parent == reports
            and path.name.startswith(BUILDX_STATE_PREFIX),
            "formal Buildx config path is invalid",
        )
        encoded = path.name[len(BUILDX_STATE_PREFIX):]
        require(
            len(encoded) > 65 and encoded[-65] == "-",
            "formal Buildx config path is invalid",
        )
        run_id, suffix = encoded[:-65], encoded[-64:]
        require(
            re.fullmatch(r"[0-9a-f]{64}", suffix) is not None
            and path == buildx_config_path(root, run_id),
            "formal Buildx config path is invalid",
        )
    return overrides


def _parent_names(environment):
    values = sorted(set(environment))
    require(all(ENV_NAME.fullmatch(name) for name in values), "launcher parent environment name inventory is invalid")
    return values


def step_environment(root, region, profile, overrides=None, inherited=None):
    inherited = dict(os.environ if inherited is None else inherited)
    overrides = validate_step_overrides(root, overrides)
    effective = base_environment(root, region, profile)
    parent_names = _parent_names(inherited)
    effective.update(overrides)
    removed = sorted(set(parent_names) - set(effective))
    overridden = sorted(name for name in parent_names if name in effective)
    journal = {
        "schema": ENVIRONMENT_SCHEMA,
        "effective": effective,
        "effective_sha256": digest_json(effective),
        "overrides": overrides,
        "removed_from_parent": removed,
        "overridden_from_parent": overridden,
        "parent_environment_names": parent_names,
        "parent_environment_names_sha256": digest_json(parent_names),
    }
    return effective, journal


def validate_step_environment(record, root, region, profile, overrides=None):
    require(type(record) is dict and set(record) == {
        "schema", "effective", "effective_sha256", "overrides",
        "removed_from_parent", "overridden_from_parent",
        "parent_environment_names", "parent_environment_names_sha256",
    }, "release step environment fields differ")
    require(record.get("schema") == ENVIRONMENT_SCHEMA, "release step environment schema differs")
    parent_names = record.get("parent_environment_names")
    require(type(parent_names) is list and parent_names == sorted(set(parent_names)), "release step parent environment names differ")
    require(all(type(name) is str and ENV_NAME.fullmatch(name) for name in parent_names), "release step parent environment name is invalid")
    overrides = validate_step_overrides(root, overrides)
    expected = base_environment(root, region, profile)
    expected.update(overrides)
    expected_record = {
        "schema": ENVIRONMENT_SCHEMA,
        "effective": expected,
        "effective_sha256": digest_json(expected),
        "overrides": overrides,
        "removed_from_parent": sorted(set(parent_names) - set(expected)),
        "overridden_from_parent": sorted(set(parent_names) & set(expected)),
        "parent_environment_names": parent_names,
        "parent_environment_names_sha256": digest_json(parent_names),
    }
    require(record == expected_record, "release step environment contract differs")
    return expected


def host_runtime_contract(
    root, region, profile, docker_runner=None,
    docker_host=DOCKER_HOST,
):
    root = Path(root).resolve()
    python = trusted_executable(PYTHON_SELECTOR, "Python interpreter")
    launcher = project_launcher(root)
    value = {
        "schema": SCHEMA,
        "python": {
            "interpreter": python, "launcher": launcher,
            "launcher_rebuild": launcher_rebuild_attestation(root, launcher),
            "environment_cli": trusted_executable(ENV_CLI, "environment launcher"),
            "shell": trusted_executable(BASH_CLI, "release shell"),
            "argv_prefix": list(LAUNCHER_ARGV),
            "flags": {
                "no_site": True, "no_user_site": True,
                "dont_write_bytecode": True,
                "pycache_prefix": "/dev/null",
            },
        },
        "docker": docker_runtime(docker_runner, docker_host),
        "aws": aws_runtime(),
        "host_tools": {
            name: trusted_executable(path, f"host tool {name}")
            for name, path in sorted(REQUIRED_HOST_TOOLS.items())
        },
        "environment_policy": environment_policy(
            root, region, profile, docker_host,
        ),
    }
    value["contract_sha256"] = digest_json(value)
    return value


def validate_host_runtime(
    value, root, region, profile, docker_runner=None,
    docker_host=DOCKER_HOST,
):
    require(type(value) is dict, "host runtime contract is missing")
    expected = host_runtime_contract(
        root, region, profile, docker_runner, docker_host,
    )
    require(value == expected, "host runtime contract differs from the current trusted runtime")
    return expected


def validate_current_python(root, expected_docker_host=None):
    root = Path(root).resolve()
    launcher = project_launcher(root)
    launcher_rebuild_attestation(root, launcher)
    expected_launcher = str((root / LAUNCHER_RELATIVE).resolve())
    require(os.environ.get("GO_EDGE_RELEASE_PYTHON_POLICY") == PYTHON_POLICY, "formal release must use scripts/release_python.sh")
    require(os.environ.get("GO_EDGE_RELEASE_PYTHON_LAUNCHER") == expected_launcher, "release Python launcher path differs")
    require(os.environ.get("GO_EDGE_RELEASE_PYTHON_LAUNCHER_SHA256") == launcher["sha256"], "release Python launcher hash differs")
    require(Path(sys.executable).resolve() == PYTHON_SELECTOR.resolve(), "release Python interpreter differs")
    require(sys.flags.no_site == 1 and sys.flags.no_user_site == 1, "release Python site isolation is disabled")
    require(sys.flags.dont_write_bytecode == 1, "release Python bytecode writes are enabled")
    require(sys.pycache_prefix == "/dev/null", "release Python bytecode read prefix differs")
    require(sys._xoptions.get("pycache_prefix") == "/dev/null", "release Python -X pycache_prefix is missing")
    docker_host = os.environ.get("DOCKER_HOST")
    if expected_docker_host is not None:
        require(
            docker_host == expected_docker_host,
            "release Docker host differs from the required endpoint",
        )
    trusted_docker_endpoint(docker_host)
    required = base_environment(
        root, "placeholder", "default", docker_host=docker_host,
    )
    for name in (
        "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TZ",
        "DOCKER_HOST", "DOCKER_CONFIG", "PYTHONDONTWRITEBYTECODE",
        "PYTHONPYCACHEPREFIX", "PYTHONNOUSERSITE",
    ):
        require(os.environ.get(name) == required[name], f"release environment differs: {name}")
    require(set(os.environ) == set(required), "release launcher environment is not the exact allowlist")
    for name in os.environ:
        folded = name.casefold()
        require(name not in FORBIDDEN_EXACT, f"forbidden release environment variable is present: {name}")
        require(not any(name.startswith(prefix) for prefix in FORBIDDEN_PREFIXES), f"forbidden release environment prefix is present: {name}")
        require(folded not in PROXY_NAMES, f"proxy environment variable is present: {name}")
    return True

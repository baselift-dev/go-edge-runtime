#!/usr/bin/env python3
"""Record and validate the per-run Docker Buildx builder inspection."""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
DEFAULT_OUTPUT = REPORTS / "buildx-inspect.json"
SCHEMA = "go-edge-buildx-inspect-v2"
DOCKER = "/usr/bin/docker"
DOCKER_HOST = "unix:///var/run/docker.sock"
DOCKER_CONFIG = "/usr/share/empty"
BUILDX_PLUGIN = Path("/usr/libexec/docker/cli-plugins/docker-buildx")
BUILDER = "default"
STATE_NAME = re.compile(
    r"\.go-edge-buildx-(?P<run_id>\d{8}T\d{6}Z-[0-9a-f]{12})-"
    r"(?P<suffix>[0-9a-f]{64})\Z"
)
VERSION = re.compile(
    r"github\.com/docker/buildx\s+(?P<version>v[^\s]+)\s+"
    r"(?P<commit>[0-9a-f]{7,64})\s*\Z"
)
# Buildx v0.35 emits this optional, state-dependent line after a builder has
# done work.  Keep the parsed contract stable while accepting only the exact
# header form emitted by Buildx; arbitrary header injection remains rejected.
LAST_ACTIVITY = re.compile(
    r"Last Activity:[ \t][0-9]{4}-[0-9]{2}-[0-9]{2} "
    r"[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4} UTC\Z"
)
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
MAX_OUTPUT_BYTES = 1024 * 1024


class InspectError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise InspectError(message)


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_text(value):
    return hashlib.sha256(value.encode()).hexdigest()


def valid_last_activity(value):
    if not LAST_ACTIVITY.fullmatch(value):
        return False
    try:
        time.strptime(
            value[len("Last Activity:"):].lstrip(" \t"),
            "%Y-%m-%d %H:%M:%S %z UTC",
        )
    except ValueError:
        return False
    return True


def _node(path, follow=True):
    path = Path(path)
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


def _sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def plugin_executable(path=BUILDX_PLUGIN):
    """Return the exact release-host identity plus stable size of Buildx."""
    path = Path(path)
    try:
        selector = _node(path, follow=False)
        resolved = path.resolve(strict=True)
        target = _node(resolved)
        size_bytes = resolved.stat().st_size
    except OSError as error:
        raise InspectError(
            f"Buildx plugin executable could not be inspected: {error}"
        ) from error
    require(path.is_absolute() and resolved == path,
            "Buildx plugin executable path is not canonical")
    require(selector["type"] == "regular" and target["type"] == "regular",
            "Buildx plugin executable is not a non-symlink regular file")
    require(selector["uid"] == 0 and target["uid"] == 0,
            "Buildx plugin executable is not root-owned")
    mode = int(target["mode"], 8)
    require(mode & 0o111 != 0 and mode & 0o022 == 0,
            "Buildx plugin executable mode is not trusted")
    require(type(size_bytes) is int and size_bytes > 0,
            "Buildx plugin executable size is invalid")
    digest = _sha256_file(resolved)
    try:
        selector_after = _node(path, follow=False)
        resolved_after = path.resolve(strict=True)
        target_after = _node(resolved_after)
        size_after = resolved_after.stat().st_size
    except OSError as error:
        raise InspectError(
            f"Buildx plugin executable changed while inspected: {error}"
        ) from error
    require(
        selector_after == selector and resolved_after == resolved
        and target_after == target and size_after == size_bytes,
        "Buildx plugin executable changed while inspected",
    )
    target["sha256"] = digest
    return ({
        "path": str(path), "resolved_path": str(resolved),
        "selector": selector, "target": target,
    }, size_bytes)


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )


def buildx_config_path(root, run_id):
    suffix = hashlib.sha256(
        ("go-edge-release-buildx-v1\0" + run_id).encode()
    ).hexdigest()
    return Path(root).resolve() / "reports" / f".go-edge-buildx-{run_id}-{suffix}"


def validate_config_path(value, root=ROOT):
    require(type(value) is str and value.startswith("/"),
            "Buildx config path is not absolute")
    path = Path(value)
    match = STATE_NAME.fullmatch(path.name)
    require(match is not None, "Buildx config path name is invalid")
    expected = buildx_config_path(root, match.group("run_id"))
    require(path == expected, "Buildx config path derivation differs")
    return path, match.group("run_id")


def _single_value(lines, key, label):
    prefix = key + ":"
    values = [line[len(prefix):].strip() for line in lines
              if line.startswith(prefix)]
    require(len(values) == 1 and values[0], f"{label} {key} is missing or duplicated")
    return values[0]


def parse_inspect(stdout):
    require(type(stdout) is str and 0 < len(stdout.encode()) <= MAX_OUTPUT_BYTES,
            "Buildx inspect stdout is empty or too large")
    require("\x00" not in stdout and "\r" not in stdout,
            "Buildx inspect stdout contains unsupported bytes")
    lines = stdout.splitlines()
    node_markers = [index for index, line in enumerate(lines) if line == "Nodes:"]
    require(len(node_markers) == 1 and node_markers[0] >= 2
            and len(lines) >= 9,
            "Buildx inspect output layout differs")
    marker = node_markers[0]
    require(lines[0].startswith("Name:") and lines[1].startswith("Driver:"),
            "Buildx inspect header differs")
    header_separators = lines[2:marker]
    require(
        header_separators == [""]
        or (
            len(header_separators) == 2
            and valid_last_activity(header_separators[0])
            and header_separators[1] == ""
        ),
        "Buildx inspect header separator differs",
    )
    header = {
        "name": _single_value(lines[:marker], "Name", "Buildx inspect header"),
        "driver": _single_value(lines[:marker], "Driver", "Buildx inspect header"),
    }
    node_lines = lines[marker + 1:]
    node_starts = [index for index, line in enumerate(node_lines)
                   if line.startswith("Name:")]
    require(node_starts == [0], "Buildx inspect must report exactly one node")
    platforms = [
        value.strip()
        for value in _single_value(
            node_lines, "Platforms", "Buildx inspect node",
        ).split(",")
    ]
    require(platforms and all(platforms) and len(platforms) == len(set(platforms)),
            "Buildx inspect platforms are invalid")
    node = {
        "name": _single_value(node_lines, "Name", "Buildx inspect node"),
        "endpoint": _single_value(node_lines, "Endpoint", "Buildx inspect node"),
        "status": _single_value(node_lines, "Status", "Buildx inspect node"),
        "buildkit_version": _single_value(
            node_lines, "BuildKit version", "Buildx inspect node",
        ),
        "platforms": platforms,
    }
    return {**header, "nodes": [node]}


def parse_version(stdout):
    require(type(stdout) is str and 0 < len(stdout.encode()) <= MAX_OUTPUT_BYTES,
            "Buildx version stdout is empty or too large")
    match = VERSION.fullmatch(stdout)
    require(match is not None, "Buildx version output differs")
    return {
        "version": match.group("version"),
        "commit": match.group("commit"),
        "raw": stdout,
        "raw_sha256": sha256_text(stdout),
    }


def commands():
    prefix = [DOCKER, "--host", DOCKER_HOST, "--config", DOCKER_CONFIG]
    return {
        "version": [*prefix, "buildx", "version"],
        "inspect": [*prefix, "buildx", "inspect", BUILDER],
    }


def _run(argv, environment):
    try:
        return subprocess.run(
            argv, env=environment, text=True, capture_output=True,
            timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise InspectError(f"Buildx command could not complete: {error}") from error


def collect(environment=None, runner=None, root=ROOT):
    environment = dict(os.environ if environment is None else environment)
    config = environment.get("BUILDX_CONFIG")
    config_path, run_id = validate_config_path(config, root)
    require(environment.get("BUILDX_BUILDER") == BUILDER,
            "Buildx builder differs")
    require(environment.get("DOCKER_HOST") == DOCKER_HOST,
            "Docker host differs")
    require(environment.get("DOCKER_CONFIG") == DOCKER_CONFIG,
            "Docker config differs")
    require(environment.get("HOME") == DOCKER_CONFIG,
            "Buildx HOME differs")
    try:
        resolved = config_path.resolve(strict=True)
        info = config_path.stat()
    except OSError as error:
        raise InspectError(f"Buildx config could not be inspected: {error}") from error
    require(resolved == config_path and config_path.is_dir()
            and not config_path.is_symlink(),
            "Buildx config path resolves elsewhere")
    require(info.st_uid == os.geteuid() and info.st_mode & 0o777 == 0o700,
            "Buildx config ownership or mode differs")

    started_at = now()
    executable, executable_size_bytes = plugin_executable()
    run = runner or _run
    argv = commands()
    version = run(argv["version"], environment)
    require(version.returncode == 0,
            f"Buildx version exited {version.returncode}: {version.stderr.strip()}")
    require(type(version.stdout) is str and type(version.stderr) is str
            and version.stderr == "",
            "Buildx version stderr is not empty")
    inspect = run(argv["inspect"], environment)
    require(inspect.returncode == 0,
            f"Buildx inspect exited {inspect.returncode}: {inspect.stderr.strip()}")
    require(type(inspect.stdout) is str and type(inspect.stderr) is str
            and inspect.stderr == "",
            "Buildx inspect stderr is not empty")
    executable_after, size_after = plugin_executable()
    require(executable_after == executable
            and size_after == executable_size_bytes,
            "Buildx plugin executable changed while commands ran")
    finished_at = now()
    parsed_version = parse_version(version.stdout)
    parsed_version.update({
        "version_stdout": version.stdout,
        "version_stderr": version.stderr,
        "version_stdout_sha256": sha256_text(version.stdout),
        "version_stderr_sha256": sha256_text(version.stderr),
        "executable": executable,
        "executable_size_bytes": executable_size_bytes,
    })
    parsed = parse_inspect(inspect.stdout)
    record = {
        "schema": SCHEMA,
        "status": "passed",
        "started_at": started_at,
        "finished_at": finished_at,
        "observed_at": finished_at,
        "run_id": run_id,
        "requested": {
            "builder": BUILDER,
            "config_path": str(config_path),
            "docker_host": DOCKER_HOST,
            "docker_config": DOCKER_CONFIG,
        },
        "commands": argv,
        "exit_codes": {"version": version.returncode, "inspect": inspect.returncode},
        "plugin": parsed_version,
        "stdout": inspect.stdout,
        "stderr": inspect.stderr,
        "stdout_sha256": sha256_text(inspect.stdout),
        "stderr_sha256": sha256_text(inspect.stderr),
        "parsed": parsed,
    }
    return validate_record(
        record, expected_config=config_path,
        expected_plugin_identity=executable,
        expected_plugin_size_bytes=executable_size_bytes,
        root=root,
    )


def validate_record(value, expected_config=None, expected_plugin_version=None,
                    expected_plugin_identity=None,
                    expected_plugin_size_bytes=None, root=ROOT):
    require(type(value) is dict and set(value) == {
        "schema", "status", "started_at", "finished_at", "observed_at",
        "run_id", "requested", "commands", "exit_codes", "plugin",
        "stdout", "stderr", "stdout_sha256", "stderr_sha256", "parsed",
    }, "Buildx inspect record fields differ")
    require(value["schema"] == SCHEMA and value["status"] == "passed",
            "Buildx inspect record did not pass")
    requested = value["requested"]
    require(type(requested) is dict and requested == {
        "builder": BUILDER,
        "config_path": requested.get("config_path"),
        "docker_host": DOCKER_HOST,
        "docker_config": DOCKER_CONFIG,
    }, "Buildx inspect request differs")
    config_path, run_id = validate_config_path(requested["config_path"], root)
    require(value["run_id"] == run_id,
            "Buildx inspect run ID differs from its config path")
    if expected_config is not None:
        require(config_path == Path(expected_config),
                "Buildx inspect config differs from the formal run")
    require(value["commands"] == commands(),
            "Buildx inspect command differs")
    require(value["exit_codes"] == {"version": 0, "inspect": 0},
            "Buildx inspect command did not pass")
    stdout = value["stdout"]
    stderr = value["stderr"]
    require(type(stdout) is str and type(stderr) is str and stderr == "",
            "Buildx inspect output types or stderr differ")
    require(value["stdout_sha256"] == sha256_text(stdout)
            and value["stderr_sha256"] == sha256_text(stderr)
            and SHA256.fullmatch(value["stdout_sha256"] or "") is not None,
            "Buildx inspect output digest differs")
    plugin = value["plugin"]
    require(type(plugin) is dict and set(plugin) == {
        "version", "commit", "raw", "raw_sha256",
        "version_stdout", "version_stderr",
        "version_stdout_sha256", "version_stderr_sha256",
        "executable", "executable_size_bytes",
    }, "Buildx plugin evidence fields differ")
    parsed_plugin = parse_version(plugin["raw"])
    require(
        {key: plugin[key] for key in parsed_plugin} == parsed_plugin
        and plugin["raw"] == plugin["version_stdout"]
        and plugin["raw_sha256"] == plugin["version_stdout_sha256"]
        and type(plugin["version_stderr"]) is str
        and plugin["version_stderr"] == ""
        and plugin["version_stdout_sha256"]
        == sha256_text(plugin["version_stdout"])
        and plugin["version_stderr_sha256"]
        == sha256_text(plugin["version_stderr"]),
            "Buildx plugin version evidence differs")
    executable = plugin["executable"]
    require(type(executable) is dict and set(executable) == {
        "path", "resolved_path", "selector", "target",
    }, "Buildx plugin executable identity fields differ")
    node_fields = {"path", "type", "uid", "gid", "mode", "device", "inode"}
    selector = executable["selector"]
    target = executable["target"]
    require(type(selector) is dict and set(selector) == node_fields
            and type(target) is dict
            and set(target) == node_fields | {"sha256"},
            "Buildx plugin executable metadata fields differ")
    common = {
        key: target[key] for key in node_fields
    }
    require(
        executable["path"] == str(BUILDX_PLUGIN)
        and executable["resolved_path"] == str(BUILDX_PLUGIN)
        and selector == common
        and selector["path"] == str(BUILDX_PLUGIN)
        and selector["type"] == "regular"
        and selector["uid"] == 0
        and type(selector["gid"]) is int and selector["gid"] >= 0
        and type(selector["device"]) is int and selector["device"] >= 0
        and type(selector["inode"]) is int and selector["inode"] > 0
        and type(selector["mode"]) is str
        and re.fullmatch(r"[0-7]{4}", selector["mode"]) is not None
        and int(selector["mode"], 8) & 0o111 != 0
        and int(selector["mode"], 8) & 0o022 == 0
        and type(target["sha256"]) is str
        and SHA256.fullmatch(target["sha256"]) is not None
        and type(plugin["executable_size_bytes"]) is int
        and plugin["executable_size_bytes"] > 0,
        "Buildx plugin executable identity differs",
    )
    if expected_plugin_version is not None:
        require(plugin["version"] == expected_plugin_version,
                "Buildx plugin version differs from the host runtime")
    if expected_plugin_identity is not None:
        require(executable == expected_plugin_identity,
                "Buildx plugin executable differs from the host runtime")
    if expected_plugin_size_bytes is not None:
        require(plugin["executable_size_bytes"] == expected_plugin_size_bytes,
                "Buildx plugin executable size differs from the host runtime")
    parsed = parse_inspect(stdout)
    require(value["parsed"] == parsed,
            "Buildx parsed inspection differs from stdout")
    require(parsed == {
        "name": BUILDER,
        "driver": "docker",
        "nodes": [{
            "name": BUILDER,
            "endpoint": "default",
            "status": "running",
            "buildkit_version": parsed["nodes"][0]["buildkit_version"],
            "platforms": parsed["nodes"][0]["platforms"],
        }],
    } and parsed["nodes"][0]["buildkit_version"]
            and "linux/amd64" in parsed["nodes"][0]["platforms"],
            "Buildx inspected builder is not the required running default builder")
    for field in ("started_at", "finished_at", "observed_at"):
        require(type(value[field]) is str and value[field],
                f"Buildx inspect {field} is missing")
    require(value["started_at"] <= value["observed_at"] <= value["finished_at"],
            "Buildx inspect timestamps are reversed")
    return value


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    payload = json.dumps(value, indent=2, sort_keys=True) + "\n"
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    args = parser.parse_args(argv)
    output = Path(args.output)
    require(output.resolve().parent == REPORTS.resolve(),
            "Buildx inspect output must be a direct reports child")
    value = collect()
    atomic_json(output, value)
    print(json.dumps({
        "status": value["status"], "output": str(output),
        "run_id": value["run_id"], "plugin": value["plugin"]["version"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except InspectError as error:
        raise SystemExit(str(error)) from error

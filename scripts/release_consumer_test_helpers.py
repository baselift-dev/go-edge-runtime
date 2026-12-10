"""Synthetic portable producer contracts shared by release consumer tests."""

import copy
from pathlib import PurePosixPath

from scripts import finalize_production_release as finalizer
from scripts import release_host_runtime


def portable_host_runtime(root, source_sha256, buildx_executable, account="producer"):
    root = PurePosixPath(str(root))
    fixed = {
        "PATH": release_host_runtime.FIXED_PATH,
        "HOME": str(release_host_runtime.DOCKER_CONFIG),
        "USER": account, "LOGNAME": account,
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
        "DOCKER_HOST": release_host_runtime.DOCKER_HOST,
        "DOCKER_CONFIG": str(release_host_runtime.DOCKER_CONFIG),
        "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPYCACHEPREFIX": "/dev/null",
        "PYTHONNOUSERSITE": "1",
        "GO_EDGE_RELEASE_PYTHON_POLICY": release_host_runtime.PYTHON_POLICY,
        "GO_EDGE_RELEASE_PYTHON_LAUNCHER": (
            root / release_host_runtime.LAUNCHER_RELATIVE
        ).as_posix(),
        "GO_EDGE_RELEASE_PYTHON_LAUNCHER_SHA256": source_sha256[
            release_host_runtime.LAUNCHER_RELATIVE
        ],
        "GO_EDGE_RELEASE_DOCKER_HOST_MODE": "default",
        "AWS_PAGER": "", "AWS_CA_BUNDLE": str(release_host_runtime.AWS_CA_BUNDLE),
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
        "AWS_CLI_AUTO_PROMPT": "off",
    }
    policy = {
        "schema": "go-edge-release-environment-policy-v1",
        "fixed_environment": fixed,
        "fixed_environment_sha256": release_host_runtime.digest_json(fixed),
        "allowed_step_overrides": sorted(
            release_host_runtime.ALLOWED_STEP_OVERRIDES
        ),
        "cleared_exact": sorted(release_host_runtime.FORBIDDEN_EXACT),
        "cleared_prefixes": list(release_host_runtime.FORBIDDEN_PREFIXES),
        "cleared_proxy_names_casefolded": sorted(
            release_host_runtime.PROXY_NAMES
        ),
        "passthrough_across_python_launcher": sorted(
            release_host_runtime.PASSTHROUGH_NAMES
        ),
    }
    launcher = {
        "path": release_host_runtime.LAUNCHER_RELATIVE,
        "sha256": source_sha256[release_host_runtime.LAUNCHER_RELATIVE],
        "source": {
            "path": release_host_runtime.LAUNCHER_SOURCE_RELATIVE,
            "sha256": source_sha256[
                release_host_runtime.LAUNCHER_SOURCE_RELATIVE
            ],
        },
    }
    value = {
        "schema": release_host_runtime.SCHEMA,
        "python": {
            "interpreter": {}, "launcher": launcher, "launcher_rebuild": {},
            "environment_cli": {}, "shell": {},
            "argv_prefix": list(release_host_runtime.LAUNCHER_ARGV),
            "flags": {
                "no_site": True, "no_user_site": True,
                "dont_write_bytecode": True, "pycache_prefix": "/dev/null",
            },
        },
        "docker": {
            "cli": {}, "compose_plugin": {},
            "buildx_plugin": copy.deepcopy(buildx_executable),
            "endpoint": {}, "resolution": {}, "client": {}, "daemon": {},
            "compose": {},
            "buildx": {
                "path": "/usr/libexec/docker/cli-plugins/docker-buildx",
                "version": "v0.20.1", "schema_version": "0.1.0",
                "vendor": "Docker Inc.",
            },
        },
        "aws": {
            "cli": {}, "path_alias_evidence": {}, "ca_bundle": {},
            "invocation_path": str(release_host_runtime.AWS_CLI),
            "environment": {},
        },
        "host_tools": {
            name: {} for name in release_host_runtime.REQUIRED_HOST_TOOLS
        },
        "environment_policy": policy,
    }
    value["contract_sha256"] = release_host_runtime.digest_json(value)
    return value


def step_environment(host_runtime, overrides, parent_names=()):
    parent_names = sorted(set(parent_names))
    effective = dict(host_runtime["environment_policy"]["fixed_environment"])
    effective["GO_EDGE_RELEASE_PARENT_ENVIRONMENT_NAMES"] = ""
    effective.update(overrides)
    return {
        "schema": release_host_runtime.ENVIRONMENT_SCHEMA,
        "effective": effective,
        "effective_sha256": release_host_runtime.digest_json(effective),
        "overrides": copy.deepcopy(overrides),
        "removed_from_parent": sorted(set(parent_names) - set(effective)),
        "overridden_from_parent": sorted(set(parent_names) & set(effective)),
        "parent_environment_names": parent_names,
        "parent_environment_names_sha256": release_host_runtime.digest_json(
            parent_names
        ),
    }


def core_command(
    root, state, source_snapshot_sha256, source_sha256, host_runtime,
    *, started_at, finished_at,
):
    overrides = {
        "RUN_BENCHMARK": "1", "BUILDX_CONFIG": state["path"],
        "BUILDX_BUILDER": "default",
    }
    return {
        "name": "core",
        "argv": [
            "/bin/bash", "--noprofile", "--norc", "scripts/verify.sh",
        ],
        "cwd": str(root), "started_at": started_at, "finished_at": finished_at,
        "exit_code": 0,
        "source_snapshot_before_sha256": source_snapshot_sha256,
        "source_snapshot_after_sha256": source_snapshot_sha256,
        "source_unchanged": True,
        "host_runtime_sha256": host_runtime["contract_sha256"],
        "environment": step_environment(host_runtime, overrides),
        "environment_overrides": overrides,
        "buildx_state": state,
        "entrypoint": {
            "path": "scripts/verify.sh",
            "sha256": source_sha256["scripts/verify.sh"],
            "size_bytes": 1, "mtime": "2026-10-10T00:00:00Z",
            "mtime_ns": 1,
        },
    }

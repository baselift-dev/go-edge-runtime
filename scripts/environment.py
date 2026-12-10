#!/usr/bin/env python3
"""Record exact source content and image IDs without recording environments."""

import json
import os
import platform
import re
import subprocess
import time
from pathlib import Path

try:
    from scripts.release_images import image as release_image
    from scripts.verification_manifest import sources
except ModuleNotFoundError:
    from release_images import image as release_image
    from verification_manifest import sources


ROOT = Path(__file__).resolve().parents[1]
ROLE_ALIASES = {
    "native": "supabase/edge-runtime:v1.76.2",
    "go": "go-edge-runtime:local",
    "tests": "go-edge-runtime-tests:local",
    "engine": "go-edge-deno-engine:2.1.4-resources-v5",
    "s3": "quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z",
}
DENO_ALIAS = "denoland/deno:2.1.4"
DENO_REPO_DIGEST = "denoland/deno@sha256:3bf75873714baa410dcf7fabaf76d806d20f0ac8a7579df11577b4ed97416e34"
COMPOSE_ROLES = ("go", "native", "s3")
FORBIDDEN_COMPOSE_ENVIRONMENT = frozenset({
    "COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "COMPOSE_PROFILES",
    "COMPOSE_PATH_SEPARATOR", "COMPOSE_ENV_FILES", "COMPOSE_DISABLE_ENV_FILE",
    "COMPOSE_PROJECT_DIR",
})
DOCKER_COMMAND = (
    "/usr/bin/docker", "--host", "unix:///var/run/docker.sock",
    "--config", "/usr/share/empty",
)
COMPOSE_COMMAND = (
    *DOCKER_COMMAND, "compose", "--project-directory", str(ROOT),
    "--env-file", "/dev/null", "-f", str(ROOT / "compose.yaml"),
    "-p", "go-edge-parity",
)
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
CONTAINER_ID = re.compile(r"[0-9a-f]{64}\Z")


def command(args):
    return subprocess.check_output(args, text=True).strip()


def reject_compose_environment(environ=None):
    environ = os.environ if environ is None else environ
    present = sorted(FORBIDDEN_COMPOSE_ENVIRONMENT.intersection(environ))
    if present:
        raise RuntimeError("environment snapshot rejects external Compose overrides: " + ", ".join(present))


def inspect_one(args, label):
    value = json.loads(command(args))
    if type(value) is not list or len(value) != 1 or type(value[0]) is not dict:
        raise RuntimeError(f"{label} inspect did not return exactly one object")
    return value[0]


def image_record(reference, label):
    info = inspect_one([*DOCKER_COMMAND, "image", "inspect", reference], label)
    record = {
        "id": info.get("Id"),
        "digests": info.get("RepoDigests") or [],
        "size_bytes": info.get("Size"),
    }
    if type(record["id"]) is not str or IMAGE_ID.fullmatch(record["id"]) is None:
        raise RuntimeError(f"{label} image inspect returned an invalid ID")
    return record


def compose_binding(service, expected_image):
    container = command([*COMPOSE_COMMAND, "--profile", "s3", "ps", "-q", service])
    if CONTAINER_ID.fullmatch(container) is None:
        raise RuntimeError(f"compose service {service} did not resolve to one full container ID")
    info = inspect_one([*DOCKER_COMMAND, "container", "inspect", container], f"compose {service}")
    if info.get("Id") != container or info.get("Image") != expected_image:
        raise RuntimeError(f"compose service {service} image binding drifted")
    return {"container_id": container, "image_id": info["Image"]}


def build_environment():
    reject_compose_environment()
    native = ROOT.parent / "edge-runtime"
    role_records = {
        role: image_record(release_image(role), f"release role {role}")
        for role in ROLE_ALIASES
    }
    role_ids = {role: record["id"] for role, record in role_records.items()}
    image_records = {
        alias: role_records[role]
        for role, alias in ROLE_ALIASES.items()
    }
    image_records[DENO_ALIAS] = image_record(DENO_REPO_DIGEST, "pinned Deno")
    data = {
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "native_source": {
            "path": str(native),
            "head": command(["git", "-C", str(native), "rev-parse", "HEAD"]),
            "describe": command(["git", "-C", str(native), "describe", "--tags", "--always"]),
            "dirty": bool(command(["git", "-C", str(native), "status", "--porcelain"])),
        },
        "host": {
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "go": command([
                *DOCKER_COMMAND, "run", "--rm", "--entrypoint", "/usr/local/go/bin/go",
                role_ids["tests"], "version",
            ]),
            "docker": command([*DOCKER_COMMAND, "version", "--format", "{{.Server.Version}}"]),
            "other_running_containers": len([
                name for name in command([*DOCKER_COMMAND, "ps", "--format", "{{.Names}}"]).splitlines()
                if not name.startswith("go-edge-")
            ]),
        },
        "images": image_records,
        "compose": {
            role: compose_binding(role, role_ids[role])
            for role in COMPOSE_ROLES
        },
        # Use the verification manifest's canonical, symlink-aware inventory.
        # The semantic gate requires this mapping to match the manifest exactly.
        "source_sha256": sources(),
    }
    return data


def main():
    output = ROOT / "reports/environment.json"
    output.write_text(json.dumps(build_environment(), indent=2) + "\n")


if __name__ == "__main__":
    main()

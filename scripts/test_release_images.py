#!/usr/bin/env python3
"""Unit tests for immutable formal image resolution."""

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid
from unittest import mock
from types import SimpleNamespace

from scripts import release_host_runtime as runtime
from scripts import release_images as images


class ReleaseImagesTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "verification.json"
        self.sources = {"Dockerfile": "a" * 64, "scripts/release_images.py": "b" * 64}
        self.records = {
            role: {
                "ref": f"mutable.example/{role}:retagged",
                "id": "sha256:" + digit * 64,
                "repo_digests": [],
                "size_bytes": 100 + index,
            }
            for index, (role, digit) in enumerate(zip(images.ROLES, "12345"))
        }
        self.manifest = {
            "schema_version": 2,
            "status": "running",
            "source_sha256": self.sources,
            "source_snapshot_sha256": images.verification_manifest.snapshot_digest(self.sources),
            "images": self.records,
        }
        self.write()

    def write(self):
        self.path.write_text(json.dumps(self.manifest, indent=2, sort_keys=True) + "\n")

    def environment(self, **extra):
        value = {images.MANIFEST_ENV: str(self.path)}
        value.update(extra)
        return value

    def load(self, environment=None):
        return images.load_release_images(
            None, current_sources=self.sources,
            environ=environment or self.environment(),
        )

    def test_formal_manifest_returns_only_full_ids_despite_retagged_refs(self):
        before = hashlib.sha256(self.path.read_bytes()).hexdigest()
        result = self.load()
        self.assertEqual(result, {role: self.records[role]["id"] for role in images.ROLES})
        self.assertTrue(all(images.IMAGE_ID.fullmatch(value) for value in result.values()))
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).hexdigest(), before)

    def test_role_set_is_exact(self):
        for mutate in (
            lambda value: value.pop("s3"),
            lambda value: value.__setitem__("extra", copy.deepcopy(value["go"])),
        ):
            with self.subTest(mutate=mutate):
                manifest = copy.deepcopy(self.manifest)
                mutate(manifest["images"])
                self.path.write_text(json.dumps(manifest))
                with self.assertRaisesRegex(images.ReleaseImageError, "roles must be exactly"):
                    self.load()

    def test_malformed_and_duplicate_ids_fail_closed(self):
        for mutate, message in (
            (lambda value: value["go"].__setitem__("id", "go-edge-runtime:local"), "immutable full ID"),
            (lambda value: value["tests"].__setitem__("id", value["go"]["id"]), "must be distinct"),
        ):
            with self.subTest(message=message):
                manifest = copy.deepcopy(self.manifest)
                mutate(manifest["images"])
                self.path.write_text(json.dumps(manifest))
                with self.assertRaisesRegex(images.ReleaseImageError, message):
                    self.load()

    def test_source_file_and_aggregate_drift_fail_closed(self):
        with self.assertRaisesRegex(images.ReleaseImageError, "source snapshot drifted"):
            images.load_release_images(
                self.path, current_sources={"Dockerfile": "f" * 64},
                environ={},
            )
        manifest = copy.deepcopy(self.manifest)
        manifest["source_snapshot_sha256"] = "f" * 64
        self.path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(images.ReleaseImageError, "aggregate source snapshot drifted"):
            self.load()

    def test_formal_environment_override_must_be_same_full_id(self):
        variable = images.ROLE_ENV["go"]
        for override, message in (
            ("go-edge-runtime:retagged", "not an immutable ID"),
            ("sha256:" + "f" * 64, "differs from the manifest"),
        ):
            with self.subTest(override=override):
                with self.assertRaisesRegex(images.ReleaseImageError, message):
                    self.load(self.environment(**{variable: override}))
        self.assertEqual(
            self.load(self.environment(**{variable: self.records["go"]["id"]}))["go"],
            self.records["go"]["id"],
        )

    def test_duplicate_keys_and_nonfinite_json_are_rejected(self):
        for raw, message in (
            (b'{"schema_version":2,"schema_version":2}', "duplicate key"),
            (b'{"schema_version":2,"value":NaN}', "non-finite"),
        ):
            with self.subTest(raw=raw):
                self.path.write_bytes(raw)
                with self.assertRaisesRegex(images.ReleaseImageError, message):
                    images.load_release_images(self.path, current_sources=self.sources, environ={})

    def test_symlink_and_same_size_read_mutation_fail_closed(self):
        link = self.path.with_name("verification-link.json")
        link.symlink_to(self.path)
        with self.assertRaisesRegex(images.ReleaseImageError, "cannot read"):
            images.load_release_images(link, current_sources=self.sources, environ={})

        before = os.stat(self.path)
        changed = SimpleNamespace(**{
            field: getattr(before, field)
            for field in ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
        })
        changed.st_mtime_ns += 1
        with mock.patch.object(images.os, "fstat", side_effect=(before, changed)):
            with self.assertRaisesRegex(images.ReleaseImageError, "changed while reading"):
                images.load_release_images(self.path, current_sources=self.sources, environ={})

    def test_repo_digest_list_is_typed_unique_and_content_addressed(self):
        for digests in (
            ["example/go@sha256:" + "a" * 64] * 2,
            [1],
            ["example/go:latest"],
        ):
            with self.subTest(digests=digests):
                manifest = copy.deepcopy(self.manifest)
                manifest["images"]["go"]["repo_digests"] = digests
                self.path.write_text(json.dumps(manifest))
                with self.assertRaisesRegex(images.ReleaseImageError, "repo digests are invalid"):
                    self.load()

    def test_development_mode_alone_allows_tag_fallback(self):
        self.assertEqual(images.image("go", environ={}), "go-edge-runtime:local")
        self.assertEqual(
            images.image("go", environ={images.ROLE_ENV["go"]: "development:retagged"}),
            "development:retagged",
        )

    def test_formal_image_ignores_development_fallback_and_uses_recorded_id(self):
        with mock.patch.object(images.verification_manifest, "sources", return_value=self.sources):
            self.assertEqual(
                images.image(
                    "go", "go-edge-runtime:retagged",
                    environ=self.environment(),
                ),
                self.records["go"]["id"],
            )


class FormalLaunchStaticContractTests(unittest.TestCase):
    def test_compose_exposes_release_image_overrides(self):
        compose = (images.ROOT / "compose.yaml").read_text()
        for variable in ("GO_EDGE_GO_IMAGE", "GO_EDGE_NATIVE_IMAGE", "GO_EDGE_S3_IMAGE"):
            self.assertIn("${" + variable + ":-", compose)

    def test_release_helper_is_registered_for_production_preflight(self):
        gate = (images.ROOT / "scripts" / "production_release_gate.py").read_text()
        self.assertIn('"scripts.test_release_images"', gate)
        self.assertIn('"scripts/release_images.py"', gate)

    def test_verify_has_one_build_boundary_and_no_build_or_tag_after_it(self):
        verify = (images.ROOT / "scripts" / "verify.sh").read_text()
        marker = "# This is the build boundary."
        self.assertEqual(verify.count(marker), 1)
        formal = verify.split(marker, 1)[1]
        for forbidden in (
            "docker build", "docker compose build", "--build",
            "go-edge-runtime:local", "go-edge-runtime-tests:local",
            "go-edge-deno-engine:2.1.4-resources-v5",
            "supabase/edge-runtime:v1.76.2",
            "quay.io/minio/minio:RELEASE.2025-09-07",
        ):
            self.assertNotIn(forbidden, formal)
        self.assertIn("up -d --no-build --pull never --force-recreate", formal)
        self.assertGreaterEqual(formal.count("assert_compose_image go"), 2)
        self.assertIn("--entrypoint /usr/local/go/bin/go", formal)

    def test_verify_pins_manifest_compose_file_project_directory_and_env_file(self):
        verify = (images.ROOT / "scripts" / "verify.sh").read_text()
        self.assertIn('export GO_EDGE_RELEASE_IMAGE_MANIFEST="$PWD/reports/verification.json"', verify)
        self.assertIn('release_compose() {', verify)
        self.assertEqual(verify.count('"${docker_cli[@]}" compose'), 1)
        for required in (
            '--project-directory "$PWD"', '--env-file /dev/null',
            '-f "$PWD/compose.yaml"', '-p go-edge-parity',
            'release_compose build go',
            'release_compose --profile s3 down --remove-orphans --volumes',
            'release_compose --profile s3 up -d --no-build --pull never --force-recreate',
        ):
            self.assertIn(required, verify)
        formal = verify.split("# This is the build boundary.", 1)[1]
        self.assertLess(
            formal.index("release_compose --profile s3 down --remove-orphans --volumes"),
            formal.index('"${release_python[@]}" scripts/engine_image_attestation.py collect'),
        )
        self.assertLess(
            formal.index("release_compose --profile s3 down --remove-orphans --volumes"),
            formal.index("release_compose --profile s3 up -d --no-build --pull never --force-recreate"),
        )

    def test_verify_rejects_manifest_and_compose_environment_overrides_before_work(self):
        verify = images.ROOT / "scripts" / "verify.sh"
        forbidden = (
            "VERIFICATION_MANIFEST_PATH", "COMPOSE_FILE", "COMPOSE_PROJECT_NAME",
            "COMPOSE_PROFILES", "COMPOSE_PATH_SEPARATOR", "COMPOSE_ENV_FILES",
            "COMPOSE_DISABLE_ENV_FILE", "COMPOSE_PROJECT_DIR",
        )
        base = {key: value for key, value in os.environ.items() if key not in forbidden}
        run_id = f"20260101T000000Z-{uuid.uuid4().hex[:12]}"
        buildx = runtime.buildx_config_path(images.ROOT, run_id)
        buildx.mkdir(mode=0o700)
        try:
            base.update({
                "BUILDX_CONFIG": str(buildx),
                "BUILDX_BUILDER": "default",
            })
            for variable in forbidden:
                with self.subTest(variable=variable):
                    result = subprocess.run(
                        ["bash", str(verify)], cwd=images.ROOT,
                        env={**base, variable: "malicious-override"},
                        text=True, capture_output=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(variable, result.stderr)
        finally:
            buildx.rmdir()

    def test_verify_rejects_unbound_buildx_and_buildkit_state_before_work(self):
        verify = images.ROOT / "scripts" / "verify.sh"
        run_id = f"20260101T000000Z-{uuid.uuid4().hex[:12]}"
        buildx = runtime.buildx_config_path(images.ROOT, run_id)
        buildx.mkdir(mode=0o700)
        base = os.environ.copy()
        base.update({
            "BUILDX_CONFIG": str(buildx), "BUILDX_BUILDER": "default",
        })
        cases = (
            ({"BUILDX_BUILDER": "remote"}, "environment contract"),
            ({"BUILDX_CONFIG": "/tmp/attacker"}, "Buildx state contract"),
            ({"BUILDKIT_HOST": "tcp://attacker"}, "BUILDKIT_HOST"),
            ({"BUILDX_EXPERIMENTAL": "1"}, "BUILDX_EXPERIMENTAL"),
            ({"DOCKER_BUILDKIT": "0"}, "DOCKER_BUILDKIT"),
        )
        try:
            for extra, message in cases:
                with self.subTest(extra=extra):
                    result = subprocess.run(
                        ["bash", str(verify)], cwd=images.ROOT,
                        env={**base, **extra}, text=True,
                        capture_output=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(message, result.stderr)

            (buildx / "preseeded").write_text("attacker\n")
            result = subprocess.run(
                ["bash", str(verify)], cwd=images.ROOT, env=base,
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("Buildx state contract", result.stderr)

            forged = buildx.with_name(
                buildx.name.rsplit("-", 1)[0] + "-" + "0" * 64
            )
            forged.mkdir(mode=0o700)
            try:
                result = subprocess.run(
                    ["/bin/bash", str(verify)], cwd=images.ROOT,
                    env={**base, "BUILDX_CONFIG": str(forged)},
                    text=True, capture_output=True, timeout=10,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("Buildx state contract", result.stderr)
            finally:
                forged.rmdir()
        finally:
            preseeded = buildx / "preseeded"
            if preseeded.exists():
                preseeded.unlink()
            buildx.rmdir()

        engine = (images.ROOT / "scripts" / "build_engine.sh").read_text()
        self.assertIn("formal engine build Buildx state contract is invalid", engine)
        engine_run_id = f"20260101T000000Z-{uuid.uuid4().hex[:12]}"
        engine_buildx = runtime.buildx_config_path(images.ROOT, engine_run_id)
        engine_buildx.mkdir(mode=0o700)
        engine_base = {
            key: value for key, value in os.environ.items()
            if not key.startswith("BUILDX_") and not key.startswith("BUILDKIT_")
            and key != "DOCKER_BUILDKIT"
        }
        engine_base.update({
            "PATH": runtime.FIXED_PATH,
            "HOME": "/usr/share/empty",
            "DOCKER_HOST": runtime.DOCKER_HOST,
            "DOCKER_CONFIG": "/usr/share/empty",
            "BUILDX_CONFIG": str(engine_buildx),
            "BUILDX_BUILDER": "default",
        })
        try:
            for extra, message in (
                ({"BUILDKIT_HOST": "tcp://attacker"}, "BUILDKIT_HOST"),
                ({"BUILDX_EXPERIMENTAL": "1"}, "BUILDX_EXPERIMENTAL"),
                ({"DOCKER_BUILDKIT": "0"}, "DOCKER_BUILDKIT"),
            ):
                with self.subTest(engine_extra=extra):
                    result = subprocess.run(
                        ["bash", str(images.ROOT / "scripts" / "build_engine.sh")],
                        cwd=images.ROOT, env={**engine_base, **extra},
                        text=True, capture_output=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(message, result.stderr)

            engine_buildx.chmod(0o755)
            result = subprocess.run(
                ["bash", str(images.ROOT / "scripts" / "build_engine.sh")],
                cwd=images.ROOT, env=engine_base,
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("Buildx state contract", result.stderr)
            engine_buildx.chmod(0o700)

            (engine_buildx / "preseeded").write_text("attacker\n")
            result = subprocess.run(
                ["/bin/bash", str(images.ROOT / "scripts" / "build_engine.sh")],
                cwd=images.ROOT, env=engine_base,
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("Buildx state contract", result.stderr)
            (engine_buildx / "preseeded").unlink()

            forged = engine_buildx.with_name(
                engine_buildx.name.rsplit("-", 1)[0] + "-" + "0" * 64
            )
            forged.mkdir(mode=0o700)
            try:
                result = subprocess.run(
                    ["/bin/bash", str(images.ROOT / "scripts" / "build_engine.sh")],
                    cwd=images.ROOT,
                    env={**engine_base, "BUILDX_CONFIG": str(forged)},
                    text=True, capture_output=True, timeout=10,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("Buildx state contract", result.stderr)
            finally:
                forged.rmdir()

            with tempfile.TemporaryDirectory() as sentinel_directory:
                sentinel = Path(sentinel_directory)
                marker = sentinel / "executed"
                for name in ("dirname", "sha256sum", "mkdir", "flock"):
                    tool = sentinel / name
                    tool.write_text(
                        "#!/bin/sh\nprintf invoked > " + str(marker)
                        + "\nexit 99\n"
                    )
                    tool.chmod(0o755)
                result = subprocess.run(
                    ["/bin/bash", str(images.ROOT / "scripts" / "build_engine.sh")],
                    cwd=images.ROOT,
                    env={
                        **engine_base,
                        "PATH": str(sentinel) + ":" + runtime.FIXED_PATH,
                    },
                    text=True, capture_output=True, timeout=10,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("environment contract", result.stderr)
                self.assertFalse(marker.exists())
        finally:
            preseeded = engine_buildx / "preseeded"
            if preseeded.exists():
                preseeded.unlink()
            engine_buildx.chmod(0o700)
            engine_buildx.rmdir()

    def test_optional_benchmark_uses_the_same_pinned_compose_command(self):
        benchmark = (images.ROOT / "scripts" / "benchmark.py").read_text()
        self.assertIn("COMPOSE_COMMAND", benchmark)
        self.assertIn("reject_compose_environment()", benchmark)
        self.assertIn("subprocess.run([*COMPOSE_COMMAND,'restart','go','native']", benchmark)
        self.assertNotIn("['docker','compose','restart'", benchmark)


if __name__ == "__main__":
    unittest.main(verbosity=2)

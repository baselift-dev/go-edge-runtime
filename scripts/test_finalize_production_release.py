import copy
import hashlib
import io
import json
import os
import signal
import shutil
import subprocess
import tarfile
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts import buildx_inspect
from scripts import finalize_production_release as finalizer


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RFC3339NanoParsingTests(unittest.TestCase):
    def test_report_time_accepts_one_to_nine_digits_and_rejects_ten(self):
        for width in range(1, 10):
            fraction = "1" * width
            with self.subTest(width=width):
                parsed = finalizer.parse_report_time(
                    f"2026-01-01T00:00:02.{fraction}Z", "report",
                )
                expected = (fraction + "000000")[:6]
                self.assertEqual(
                    parsed.isoformat(),
                    f"2026-01-01T00:00:02.{expected}+00:00",
                )
        with self.assertRaisesRegex(finalizer.FinalizeError, "timestamp is invalid"):
            finalizer.parse_report_time(
                "2026-01-01T00:00:02.1234567890Z", "report",
            )
        self.assertEqual(
            finalizer.parse_report_time(
                "2026-01-01T01:00:02.123456789+01:00", "report",
            ).isoformat(),
            "2026-01-01T00:00:02.123456+00:00",
        )

    def test_buildx_parser_accepts_state_dependent_last_activity_header(self):
        value = (
            "Name:   default\nDriver: docker\n"
            "Last Activity: 2026-10-10 15:23:53 +0000 UTC\n\nNodes:\n"
            "Name:             default\nEndpoint:         default\n"
            "Status:           running\nBuildKit version: v0.12.5\n"
            "Platforms:        linux/amd64, linux/386\n"
        )
        parsed = finalizer.parse_buildx_inspect_output(value)
        self.assertEqual(parsed["name"], "default")
        tabbed = value.replace(
            "Last Activity: 2026", "Last Activity:\t2026",
        )
        self.assertEqual(
            finalizer.parse_buildx_inspect_output(tabbed)["name"], "default",
        )
        for bad in (
            value.replace(
                "Last Activity: 2026-10-10 15:23:53 +0000 UTC",
                "Last Activity: forged",
            ),
            value.replace(
                "Last Activity: 2026-10-10 15:23:53 +0000 UTC\n\nNodes:",
                "Last Activity: 2026-10-10 15:23:53 +0000 UTC\nNodes:",
            ),
        ):
            with self.assertRaises(finalizer.FinalizeError):
                finalizer.parse_buildx_inspect_output(bad)


class FinalizeProductionReleaseTests(unittest.TestCase):
    def test_independent_buildx_path_derivation_matches_fixed_vector(self):
        run_id = "20260101T000000Z-012345abcdef"
        expected = (
            self.root / "reports"
            / ".go-edge-buildx-20260101T000000Z-012345abcdef-"
            "235828d9cb0d3720027a9272b396fda24646b1260067afde7d2e19edca335fd2"
        )
        self.assertEqual(
            finalizer.buildx_config_path(self.root, run_id), expected,
        )
        self.assertEqual(finalizer.core_step_overrides(self.root, run_id), {
            "RUN_BENCHMARK": "1",
            "BUILDX_CONFIG": str(expected),
            "BUILDX_BUILDER": "default",
        })
        with mock.patch.object(
            finalizer.release_host_runtime, "buildx_config_path",
            side_effect=AssertionError("shared producer helper must not run"),
        ):
            self.assertEqual(
                finalizer.buildx_config_path(self.root, run_id), expected,
            )
            self.assertEqual(
                finalizer.core_step_overrides(self.root, run_id)["BUILDX_CONFIG"],
                str(expected),
            )

    def add_image_fixture(self, name, index):
        layer = (f"layer fixture for {name} {index}\n").encode()
        layer_digest = hashlib.sha256(layer).hexdigest()
        config = finalizer.canonical({
            "name": name,
            "index": index,
            "rootfs": {
                "type": "layers",
                "diff_ids": ["sha256:" + layer_digest],
            },
        }).encode()
        image_id = "sha256:" + hashlib.sha256(config).hexdigest()
        self.image_configs[image_id] = config
        self.image_layers[image_id] = [
            (f"layers/{layer_digest}/layer.tar", layer),
        ]
        return image_id

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.cleanup)
        self.root = Path(self.temporary.name)
        self.run_id = "20260101T000000Z-abcdef123456"
        (self.root / "reports").mkdir()
        (self.root / "docs").mkdir()
        (self.root / "go.mod").write_text("module example.test/release\n")
        (self.root / "go.sum").write_text("")
        (self.root / "Dockerfile").write_text("FROM scratch\n")
        (self.root / ".dockerignore").write_text("reports\n")
        (self.root / "compose.yaml").write_text("services: {}\n")
        script_names = set(finalizer.RELEASE_CRITICAL_SCRIPTS)
        script_names.add("scripts/verify.sh")
        script_names.add(finalizer.RELEASE_PYTHON_LAUNCHER)
        script_names.add(finalizer.GO_ENGINE_WRAPPER_PATH)
        script_names.update(
            module.replace(".", "/") + ".py"
            for module in finalizer.REQUIRED_CONTRACT_TEST_MODULES
        )
        for name in sorted(script_names):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if name in {
                finalizer.RELEASE_PYTHON_LAUNCHER,
                finalizer.release_host_runtime.LAUNCHER_SOURCE_RELATIVE,
            }:
                source = Path(finalizer.__file__).resolve().parents[1] / name
                shutil.copyfile(source, path)
            else:
                path.write_text(f"# fixture for {name}\n")
            if name == finalizer.RELEASE_PYTHON_LAUNCHER:
                path.chmod(0o755)
            else:
                path.chmod(0o644)
        stable_documents = sorted(finalizer.REQUIRED_STABLE_DOCUMENTS)
        for name in stable_documents:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text((f"stable release contract: {name}\n" * 5))
        release_documents = self.root / "reports" / "release-documents" / self.run_id
        release_documents.mkdir(parents=True)
        self.release_documents = release_documents
        for name in sorted(finalizer.REQUIRED_RUN_DOCUMENTS):
            (release_documents / name).write_text(f"{name} for {self.run_id}\n")
        self.documents = stable_documents + [
            str((release_documents / name).relative_to(self.root))
            for name in sorted(finalizer.REQUIRED_RUN_DOCUMENTS)
        ]
        input_report_times = {
            "core": "2026-01-01T00:00:02Z",
            "isolation": "2026-01-01T00:00:05Z",
            "isolation_environment": "2026-01-01T00:00:05Z",
            "aws": "2026-01-01T00:00:06Z",
            "soak": "2026-01-01T00:00:07Z",
        }

        def set_report_mtime(path, value):
            parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc,
            )
            nanoseconds = int(parsed.timestamp()) * 1_000_000_000
            os.utime(path, ns=(nanoseconds, nanoseconds))

        input_paths = {}
        for name in ("core", "isolation", "isolation_environment", "aws"):
            path = self.root / "reports" / f"{name}.json"
            path.write_text(json.dumps({
                "name": name,
                "status": "passed",
                "finished_at": input_report_times[name],
            }) + "\n")
            set_report_mtime(path, input_report_times[name])
            input_paths[name] = path
        soak_path = self.root / "reports" / "soak.json"
        soak_path.write_text(json.dumps({
            "name": "soak",
            "status": "passed",
            "finished_at": input_report_times["soak"],
            "requested_config": {
                "image": None,
                "duration_seconds": 86400,
                "roll_interval_seconds": 21600,
                "sample_interval_seconds": 30,
                "process_sample_interval_seconds": 5,
                "diagnostics_interval": "5s",
                "drain_delay_seconds": 5.0,
                "drain_timeout_seconds": 90,
                "websocket_idle_seconds": 65,
                "rate_scale": 1.0,
                "minimum_scenario_successes": 100,
                "network": "custom-soak-network",
                "s3_bucket": "custom-soak-bucket",
                "s3_container": "custom-minio",
                "cpus": "2",
                "memory": "4g",
                "memory_swap": "4g",
                "pids_limit": 256,
                "output": "reports/soak.json",
                "run_id": None,
                "keep_containers": False,
                "overwrite": False,
                "s3_access_key_sha256": finalizer.sha256_bytes(b"edge-parity-test"),
                "s3_secret_key_sha256": finalizer.sha256_bytes(
                    b"edge-parity-local-only-password"
                ),
            },
        }) + "\n")
        set_report_mtime(soak_path, input_report_times["soak"])
        input_paths["soak"] = soak_path
        self.image_configs = {}
        self.image_layers = {}
        builder_id = self.add_image_fixture("engine-builder", 0)
        engine = self.root / "reports" / "engine-build-manifest.json"
        self.engine_manifest = {
            "schema": 1,
            "engine": "deno",
            "version": "2.1.4",
            "target": "x86_64-unknown-linux-gnu",
            "capabilities": copy.deepcopy(
                finalizer.engine_image_attestation.REQUIRED_CAPABILITIES
            ),
            "archive": "denort-x86_64-unknown-linux-gnu.zip",
            "archive_sha256": "a" * 64,
            "denort_sha256": "b" * 64,
            "deno_cli_sha256": "c" * 64,
            "source_tar_sha256": "d" * 64,
            "patch_sha256": "e" * 64,
            "native_frame_patch_sha256": "f" * 64,
            "toolchain_image": builder_id,
            "build_inputs_sha256": {
                "engine/deno-inspector.patch": "e" * 64,
                "engine/deno-native-frame.patch": "f" * 64,
            },
            "build_flags": {
                "release_lto": False,
                "codegen_units": 16,
                "incremental": False,
                "jobs": 2,
            },
        }
        engine.write_text(json.dumps(self.engine_manifest, indent=2) + "\n")
        runtime = self.root / "reports" / "runtime.log"
        runtime.write_text("clean runtime log\n")
        images = {}
        for index, name in enumerate(("go", "native", "engine", "tests", "s3"), 1):
            remote = name in {"native", "s3"}
            image_id = self.add_image_fixture(name, index)
            images[name] = {
                "ref": f"example/{name}:pinned",
                "id": image_id,
                "repo_digests": [f"example/{name}@{image_id}"] if remote else [],
                "size_bytes": index,
            }
        self.images = images
        source_inventory = finalizer.canonical_source_inventory(self.root)
        source = finalizer.source_content_hashes(source_inventory)
        source_snapshot = finalizer.snapshot_digest(source_inventory)
        self.host_runtime = finalizer.release_host_runtime.host_runtime_contract(
            self.root, "us-east-1", "default",
        )
        core_path = input_paths["core"]
        core_path.write_text(json.dumps({
            "name": "core",
            "status": "passed",
            "finished_at": input_report_times["core"],
            "source_snapshot_sha256": source_snapshot,
            "images": images,
        }, indent=2) + "\n")
        set_report_mtime(core_path, input_report_times["core"])

        attestation_module = finalizer.engine_image_attestation
        manifest_sha = digest(engine)
        wrapper_sha = source[finalizer.GO_ENGINE_WRAPPER_PATH]

        def captured_file(path, value, size=1):
            return {"path": path, "sha256": value, "size_bytes": size}

        pins = {
            "schema": attestation_module.PIN_SCHEMA,
            "engine": "deno",
            "version": "2.1.4",
            "target": self.engine_manifest["target"],
            "archive_sha256": self.engine_manifest["archive_sha256"],
            "deno_cli_sha256": self.engine_manifest["deno_cli_sha256"],
            "required_capabilities": copy.deepcopy(
                self.engine_manifest["capabilities"]
            ),
        }
        archive_path = (
            attestation_module.ENGINE_DIRECTORY + "/"
            + self.engine_manifest["archive"]
        )
        attested_images = {}
        runtime_sha = "f" * 64
        for role in attestation_module.IMAGE_ROLES:
            files = {
                "engine_manifest": captured_file(
                    attestation_module.MANIFEST_PATH, manifest_sha,
                    engine.stat().st_size,
                ),
                "engine_archive": captured_file(
                    archive_path, self.engine_manifest["archive_sha256"],
                ),
                "archive_denort": {
                    "member": "denort",
                    "sha256": self.engine_manifest["denort_sha256"],
                    "size_bytes": 1,
                },
                "deno_cli": captured_file(
                    attestation_module.CLI_PATH,
                    self.engine_manifest["deno_cli_sha256"],
                ),
            }
            row = {"id": images[role]["id"], "files": files}
            if role == "go":
                files["runtime"] = captured_file(
                    attestation_module.PROD_RUNTIME_PATH, runtime_sha,
                )
                row["runtime_attestation"] = copy.deepcopy(pins)
            elif role == "tests":
                files["runtime"] = captured_file(
                    attestation_module.TEST_RUNTIME_PATH, runtime_sha,
                )
                files["go_wrapper"] = captured_file(
                    attestation_module.TEST_GO_WRAPPER_PATH, wrapper_sha,
                )
                files["go_real"] = captured_file(
                    attestation_module.TEST_GO_REAL_PATH, "9" * 64,
                )
                row["runtime_attestation"] = copy.deepcopy(pins)
                row["environment"] = {
                    **attestation_module.TEST_REQUIRED_ENVIRONMENT,
                }
            attested_images[role] = row
        evidence = {
            "source": {
                "verification_path": str(core_path.relative_to(self.root)),
                "verification_sha256": digest(core_path),
                "verification_source_snapshot_sha256": source_snapshot,
                "verification_image_records_sha256": (
                    attestation_module.canonical_sha256({
                        role: images[role]
                        for role in attestation_module.IMAGE_ROLES
                    })
                ),
                "engine_build_manifest_path": (
                    finalizer.ENGINE_BUILD_MANIFEST_PATH
                ),
                "engine_build_manifest_sha256": manifest_sha,
                "go_wrapper_source_path": finalizer.GO_ENGINE_WRAPPER_PATH,
                "go_wrapper_source_sha256": wrapper_sha,
            },
            "manifest": copy.deepcopy(self.engine_manifest),
            "images": attested_images,
            "runtime_probe_contract": copy.deepcopy(
                attestation_module.PROBE_CONTRACT
            ),
            "relationships": {},
        }
        evidence["relationships"] = attestation_module.relationship_values(evidence)
        attestation_module.validate_evidence(evidence)
        self.attestation_path = (
            self.root / finalizer.ENGINE_IMAGE_ATTESTATION_PATH
        )
        self.attestation_path.write_text(json.dumps({
            "schema": attestation_module.REPORT_SCHEMA,
            "command": "collect",
            "status": "passed",
            "recorded_at": "2026-01-01T00:00:03Z",
            "expected": None,
            "evidence": evidence,
            "errors": [],
        }, indent=2, sort_keys=True) + "\n")
        buildx_stdout = (
            "Name:   default\nDriver: docker\n\nNodes:\n"
            "Name:             default\nEndpoint:         default\n"
            "Status:           running\nBuildKit version: v0.12.5\n"
            "Platforms:        linux/amd64, linux/386\n"
        )
        plugin_version = self.host_runtime["docker"]["buildx"]["version"]
        plugin_raw = (
            f"github.com/docker/buildx {plugin_version} 012345abcdef\n"
        )
        plugin_identity, plugin_size = buildx_inspect.plugin_executable()
        self.assertEqual(
            plugin_identity,
            self.host_runtime["docker"]["buildx_plugin"],
        )
        buildx_path = self.root / "reports" / "buildx-inspect.json"
        buildx_value = {
            "schema": buildx_inspect.SCHEMA,
            "status": "passed",
            "started_at": "2026-01-01T00:00:01Z",
            "finished_at": "2026-01-01T00:00:02Z",
            "observed_at": "2026-01-01T00:00:02Z",
            "run_id": self.run_id,
            "requested": {
                "builder": "default",
                "config_path": str(
                    buildx_inspect.buildx_config_path(self.root, self.run_id)
                ),
                "docker_host": buildx_inspect.DOCKER_HOST,
                "docker_config": buildx_inspect.DOCKER_CONFIG,
            },
            "commands": buildx_inspect.commands(),
            "exit_codes": {"version": 0, "inspect": 0},
            "plugin": {
                "version": plugin_version,
                "commit": "012345abcdef",
                "raw": plugin_raw,
                "raw_sha256": buildx_inspect.sha256_text(plugin_raw),
                "version_stdout": plugin_raw,
                "version_stderr": "",
                "version_stdout_sha256": (
                    buildx_inspect.sha256_text(plugin_raw)
                ),
                "version_stderr_sha256": buildx_inspect.sha256_text(""),
                "executable": plugin_identity,
                "executable_size_bytes": plugin_size,
            },
            "stdout": buildx_stdout,
            "stderr": "",
            "stdout_sha256": buildx_inspect.sha256_text(buildx_stdout),
            "stderr_sha256": buildx_inspect.sha256_text(""),
            "parsed": buildx_inspect.parse_inspect(buildx_stdout),
        }
        buildx_inspect.validate_record(
            buildx_value,
            expected_config=buildx_value["requested"]["config_path"],
            expected_plugin_version=plugin_version,
            expected_plugin_identity=plugin_identity,
            expected_plugin_size_bytes=plugin_size,
            root=self.root,
        )
        buildx_path.write_text(
            json.dumps(buildx_value, indent=2, sort_keys=True) + "\n"
        )
        set_report_mtime(buildx_path, "2026-01-01T00:00:02Z")
        inputs = {
            name: {
                "path": str(path.relative_to(self.root)),
                "sha256": digest(path),
                "size_bytes": path.stat().st_size,
                "mtime": input_report_times[name],
                "mtime_ns": path.stat().st_mtime_ns,
                "report_times": {"finished_at": input_report_times[name]},
                "observed_at": "2026-01-01T00:00:08Z",
                "source_snapshot_sha256": source_snapshot,
            }
            for name, path in input_paths.items()
        }
        def artifact_record(path, stage=None):
            row = finalizer.command_artifact(path, self.root)
            if stage is not None:
                row = {"stage": stage, **row}
            return row

        artifacts = {
            "core": [
                artifact_record(buildx_path, "setup"),
                artifact_record(engine, "setup"),
                artifact_record(self.attestation_path, "setup"),
            ],
            "soak_runtime": [artifact_record(runtime)],
        }
        common = {
            "schema": finalizer.RELEASE_SCHEMA,
            "status": "passed",
            "admission": "approved",
            "errors": [],
            "source_sha256": source,
            "source_inventory": source_inventory,
            "source_snapshot_sha256": source_snapshot,
            "candidate": {
                "go_image_id": images["go"]["id"],
                "go_image_ref": images["go"]["ref"],
                "images": images,
                "live_images": copy.deepcopy(images),
            },
            "inputs": inputs,
            "artifacts": artifacts,
            "validations": [
                {"name": "core-52-stage", "status": "passed"},
                {"name": "multi-tenant-isolation", "status": "passed"},
                {
                    "name": "real-aws-matrix", "status": "passed",
                    "identity": {
                        "region": "us-east-1",
                        "account_id": "123456789012",
                        "principal": (
                            "arn:aws:sts::123456789012:assumed-role/release/session"
                        ),
                    },
                },
                {"name": "24-hour-soak", "status": "passed"},
            ],
            "expected_aws_identity": {
                "region": "us-east-1",
                "account_id": "123456789012",
                "principal_prefix": "arn:aws:sts::123456789012:assumed-role/release/",
                "principal_regex": None,
            },
            "aws_profile": "default",
            "host_runtime": self.host_runtime,
            "admission_scope": copy.deepcopy(finalizer.ADMISSION_SCOPE),
            "preconditions": [
                {
                    "id": name, "status": status,
                    "requirement": f"producer requirement for {name}",
                }
                for name, status in finalizer.PRECONDITION_STATUSES.items()
            ],
            "known_scope_limits": [
                {
                    "id": name, "classification": classification,
                    "detail": f"producer scope detail for {name}",
                }
                for name, classification in finalizer.KNOWN_LIMIT_CLASSIFICATIONS.items()
            ],
            "commands": [],
        }
        self.run = copy.deepcopy(common)
        self.run["mode"] = "run"
        self.run["run_id"] = self.run_id
        self.run["started_at"] = "2026-01-01T00:00:00Z"
        self.run["finished_at"] = "2026-01-01T00:00:10Z"
        self.check = copy.deepcopy(common)
        self.check["mode"] = "check"
        self.check["started_at"] = "2026-01-01T00:00:12Z"
        self.check["finished_at"] = "2026-01-01T00:00:14Z"
        for row in self.check["inputs"].values():
            row["observed_at"] = "2026-01-01T00:00:12Z"
        self.run_path = self.root / "reports" / "production-release.json"
        self.check_path = self.root / "reports" / "production-release-check.json"
        related = {
            "run_journal": str(self.run_path.relative_to(self.root)),
            "check_result": str(self.check_path.relative_to(self.root)),
        }
        self.run["related_outputs"] = related
        self.check["related_outputs"] = related
        self.run["candidate"]["go_image_id"] = images["go"]["id"]
        soak_value = json.loads(soak_path.read_text())
        soak_value["requested_config"]["image"] = images["go"]["id"]
        soak_path.write_text(json.dumps(soak_value) + "\n")
        set_report_mtime(soak_path, input_report_times["soak"])
        for manifest in (self.run, self.check):
            manifest["inputs"]["soak"].update({
                "sha256": digest(soak_path),
                "size_bytes": soak_path.stat().st_size,
                "mtime_ns": soak_path.stat().st_mtime_ns,
            })
        self.refresh_command_contract()
        self.write_manifests()

    def support_container_evidence(self):
        s3 = self.images["s3"]
        complete_environment = "8" * 64
        return {
            "container": {
                "requested_ref": "custom-minio", "id": "1" * 64,
                "name": "custom-minio", "running": True,
                "started_at": "2025-12-31T23:59:00.123456789Z",
                "restart_count": 0,
            },
            "image": {
                # The formal Compose override is the immutable image ID;
                # s3["ref"] remains the registry provenance record.
                "configured_ref": s3["id"], "id": s3["id"],
                "repo_digests": copy.deepcopy(s3["repo_digests"]),
            },
            "network": {
                "requested_ref": "custom-soak-network", "id": "2" * 64,
                "name": "custom-soak-network",
                "network_mode": "custom-soak-network", "attached": True,
                "endpoint_id": "3" * 64,
            },
            "launch_contract": {
                "init": {"expected": True, "actual": True, "consistent": True},
                "command": {
                    "expected": copy.deepcopy(finalizer.MINIO_SUPPORT_COMMAND),
                    "actual": copy.deepcopy(finalizer.MINIO_SUPPORT_COMMAND),
                    "consistent": True,
                },
                "limits": {
                    "expected": copy.deepcopy(finalizer.MINIO_SUPPORT_LIMITS),
                    "actual": copy.deepcopy(finalizer.MINIO_SUPPORT_LIMITS),
                    "consistent": True,
                },
                "entrypoint": {
                    "expected": ["/usr/bin/docker-entrypoint.sh"],
                    "actual": ["/usr/bin/docker-entrypoint.sh"],
                    "consistent": True,
                },
                "working_dir": {
                    "expected": "/", "actual": "/", "consistent": True,
                },
                "user": {
                    "expected": "", "actual": "", "consistent": True,
                },
                "environment_sha256": {
                    "expected": copy.deepcopy(finalizer.MINIO_SUPPORT_CREDENTIAL_HASHES),
                    "actual": copy.deepcopy(finalizer.MINIO_SUPPORT_CREDENTIAL_HASHES),
                    "consistent": True,
                },
                "complete_environment_sha256": {
                    "canonicalization": (
                        finalizer.MINIO_ENVIRONMENT_CANONICALIZATION
                    ),
                    "expected": complete_environment,
                    "actual": complete_environment,
                    "image_default_count": 4,
                    "expected_count": 6,
                    "actual_count": 6,
                    "override_names": ["MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD"],
                    "consistent": True,
                },
                "port_binding": {
                    "container_port": "9000/tcp", "host_ip": "127.0.0.1",
                    "host_port": "19000", "loopback_only": True,
                },
                "consistent": True,
            },
        }

    def capacity_prep_evidence(self):
        services = {}
        checks = {}
        for index, (service, name) in enumerate(
            finalizer.CAPACITY_PREP_SERVICES.items(), 4
        ):
            before = {
                "id": str(index) * 64,
                "name": name,
                "image_id": self.images[service]["id"],
                "running": True,
                "status": "running",
                "restart_count": 0,
                "compose_project": "go-edge-parity",
                "compose_service": service,
            }
            after = copy.deepcopy(before)
            after.update({"running": False, "status": "exited"})
            services[service] = {"before": before, "after": after}
            checks[f"{service}_stopped"] = True
        support = self.support_container_evidence()
        checks.update({
            "support_unchanged": True,
            "support_image_pinned": True,
            "support_running": True,
            "support_network_attached": True,
        })
        s3 = self.images["s3"]
        return {
            "services": services,
            "support_before": copy.deepcopy(support),
            "support_after": copy.deepcopy(support),
            "expected_s3": {
                "ref": s3["ref"], "id": s3["id"],
                "repo_digests": copy.deepcopy(s3["repo_digests"]),
            },
            "before_observed_at": "2026-01-01T00:00:06Z",
            "after_observed_at": "2026-01-01T00:00:07Z",
            "recorded_at": "2026-01-01T00:00:07Z",
            "checks": checks,
            "pass": True,
        }

    def command_row(self, spec, started_at, finished_at):
        row = {
            "name": spec["name"],
            "argv": list(spec["argv"]),
            "cwd": str(self.root.resolve()),
            "started_at": started_at,
            "finished_at": finished_at,
            "exit_code": 0,
            "source_snapshot_before_sha256": self.run["source_snapshot_sha256"],
            "source_snapshot_after_sha256": self.run["source_snapshot_sha256"],
            "source_unchanged": True,
            "host_runtime_sha256": self.run["host_runtime"]["contract_sha256"],
            "environment": finalizer.release_host_runtime.step_environment(
                self.root, "us-east-1", "default",
                spec.get("environment_overrides"), inherited={},
            )[1],
        }
        if spec.get("environment_overrides") is not None:
            row["environment_overrides"] = copy.deepcopy(spec["environment_overrides"])
        if spec["name"] == "core":
            path = finalizer.buildx_config_path(
                self.root, self.run["run_id"],
            )
            entries = {
                ".lock": {
                    "kind": "regular", "uid": os.geteuid(),
                    "gid": os.getegid(), "mode": "0600", "device": 1,
                    "inode": 3, "size_bytes": 0,
                    "sha256": hashlib.sha256(b"").hexdigest(),
                },
                "activity": {
                    "kind": "directory", "uid": os.geteuid(),
                    "gid": os.getegid(), "mode": "0700", "device": 1,
                    "inode": 4,
                },
                "activity/default": {
                    "kind": "regular", "uid": os.geteuid(),
                    "gid": os.getegid(), "mode": "0600", "device": 1,
                    "inode": 5, "size_bytes": 20,
                    "sha256": hashlib.sha256(
                        b"2026-01-01T00:00:00Z"
                    ).hexdigest(),
                },
                "defaults": {
                    "kind": "directory", "uid": os.geteuid(),
                    "gid": os.getegid(), "mode": "0700", "device": 1,
                    "inode": 6,
                },
                "instances": {
                    "kind": "directory", "uid": os.geteuid(),
                    "gid": os.getegid(), "mode": "0700", "device": 1,
                    "inode": 7,
                },
            }
            empty = {
                "schema": finalizer.BUILDX_INVENTORY_SCHEMA,
                "entry_count": 0, "total_file_bytes": 0, "entries": {},
                "sha256": hashlib.sha256(
                    finalizer.canonical({}).encode(),
                ).hexdigest(),
            }
            final = {
                "schema": finalizer.BUILDX_INVENTORY_SCHEMA,
                "entry_count": len(entries), "total_file_bytes": 20,
                "entries": entries,
                "sha256": hashlib.sha256(
                    finalizer.canonical(entries).encode(),
                ).hexdigest(),
            }
            row["buildx_state"] = {
                "schema": finalizer.BUILDX_STATE_SCHEMA,
                "run_id": self.run["run_id"], "name": path.name,
                "path": str(path), "builder": "default",
                "parent": {
                    "path": str(path.parent), "type": "directory",
                    "uid": os.geteuid(), "gid": os.getegid(), "mode": "0755",
                    "device": 1, "inode": 1,
                },
                "directory": {
                    "path": str(path), "type": "directory",
                    "uid": os.geteuid(), "gid": os.getegid(), "mode": "0700",
                    "device": 1, "inode": 2,
                },
                "initial_inventory": empty, "final_inventory": final,
                "limits": {
                    "max_entries": finalizer.BUILDX_MAX_ENTRIES,
                    "max_file_bytes": finalizer.BUILDX_MAX_FILE_BYTES,
                },
                "disposition": "preserved_for_independent_verification",
            }
        entrypoint = finalizer.command_entrypoint(spec["argv"], self.root)
        if entrypoint is not None:
            row["entrypoint"] = entrypoint
        if spec["name"] == "capacity-prep":
            row["capacity_prep"] = self.capacity_prep_evidence()
        return row

    def refresh_command_contract(self):
        specs, reproduction, _ = finalizer.expected_release_commands(
            self.run, self.run_path, self.check_path, self.root,
        )
        self.run["reproduction_commands"] = copy.deepcopy(reproduction)
        self.check["reproduction_commands"] = copy.deepcopy(reproduction)
        self.run["commands"] = [
            self.command_row(
                spec,
                f"2026-01-01T00:00:0{index}Z",
                f"2026-01-01T00:00:0{index + 1}Z",
            )
            for index, spec in enumerate(specs, 1)
        ]
        buildx_state = self.run["commands"][0]["buildx_state"]
        self.check["buildx_state_verification"] = {
            "schema": finalizer.BUILDX_CHECK_SCHEMA,
            "status": "passed",
            "run_id": self.run["run_id"],
            "path": buildx_state["path"],
            "observed_at": "2026-01-01T00:00:12Z",
            "run_state_sha256": hashlib.sha256(
                finalizer.canonical(buildx_state).encode(),
            ).hexdigest(),
            "directory": copy.deepcopy(buildx_state["directory"]),
            "inventory": copy.deepcopy(buildx_state["final_inventory"]),
        }
        self.check["commands"] = [self.command_row(
            {"name": "check", "argv": reproduction[-1]["argv"]},
            "2026-01-01T00:00:11Z", "2026-01-01T00:00:13Z",
        )]

    def rebind_input(self, name):
        path = self.root / self.run["inputs"][name]["path"]
        stat = path.stat()
        value = json.loads(path.read_text())
        report_times = {
            key: value[key] for key in finalizer.REPORT_TIME_FIELDS if key in value
        }
        for manifest in (self.run, self.check):
            manifest["inputs"][name].update({
                "sha256": digest(path),
                "size_bytes": stat.st_size,
                "mtime": finalizer.command_artifact(path, self.root)["mtime"],
                "mtime_ns": stat.st_mtime_ns,
                "report_times": report_times,
            })

    def cleanup(self):
        root = Path(self.temporary.name)
        if root.exists():
            for path in root.rglob("*"):
                try:
                    path.chmod(0o700 if path.is_dir() else 0o600)
                except OSError:
                    pass
            try:
                root.chmod(0o700)
            except OSError:
                pass
        self.temporary.cleanup()

    def write_manifests(self, bind_check=True):
        self.run_path.write_text(json.dumps(self.run) + "\n")
        run_hash = digest(self.run_path)
        if bind_check:
            self.check["run_id"] = self.run.get("run_id")
            self.check["run_manifest_path"] = str(self.run_path.relative_to(self.root))
            self.check["run_manifest_sha256"] = run_hash
        self.check_path.write_text(json.dumps(self.check) + "\n")
        check_hash = digest(self.check_path)
        candidate = self.run["candidate"]["go_image_id"]
        source = self.run["source_snapshot_sha256"]
        (self.release_documents / "ADMISSION.md").write_text(
            f"run {self.run_id}\ncandidate {candidate}\nrun manifest {run_hash}\n"
            f"check manifest {check_hash}\ncontrolled_staging_small_canary\n"
            "AWS identity boundary; deployment-boundary reruns; immutable versioned "
            "revision retained for compile and Worker lifetimes; distinct canonical "
            "servicePath per tenant config; approver release-owner; rollback trigger.\n"
        )
        (self.release_documents / "RISKS.md").write_text(
            "Accepted native compatibility differences and fixed native bugs: HTTP/2 "
            "and WebSocket combinations; npm, BYONM, workspace, and ESZIP boundaries; "
            "AWS scope; loopback and network-policy requirement; accepted performance "
            "differences; compile-source ABA risk; operational owners release/SRE.\n"
        )
        (self.release_documents / "REPRODUCTION.md").write_text(
            f"run {self.run_id}\ncandidate {candidate}\nsource {source}\n"
            "Exact commands: production_release_gate.py run; production_release_gate.py "
            "check; finalize_production_release.py. Environment policy and report "
            "locations are recorded. Verify with sha256sum -c; docker image load; "
            "offline smoke; external trust receipt location; final cleanup procedure.\n"
        )

    def rebind_artifact(self, relative):
        path = self.root / relative
        for manifest in (self.run, self.check):
            rows = [
                row for group in manifest["artifacts"].values()
                for row in group if row.get("path") == relative
            ]
            self.assertEqual(len(rows), 1)
            rows[0]["sha256"] = digest(path)
            rows[0]["size_bytes"] = path.stat().st_size
            rows[0]["mtime"] = finalizer.command_artifact(path, self.root)["mtime"]
            rows[0]["mtime_ns"] = path.stat().st_mtime_ns

    @staticmethod
    def inspector(image_id):
        return {"Id": image_id, "RepoDigests": [], "Size": 1}

    def write_docker_archive(
        self, image_id, path, *, manifest_layers=None, included_layers=None,
        config=None,
    ):
        config = self.image_configs[image_id] if config is None else config
        digest_value = image_id.removeprefix("sha256:")
        config_name = "blobs/sha256/" + digest_value
        layers = self.image_layers[image_id]
        manifest_layers = (
            [name for name, _contents in layers]
            if manifest_layers is None else manifest_layers
        )
        included_layers = layers if included_layers is None else included_layers
        manifest = json.dumps([{
            "Config": config_name,
            "RepoTags": [],
            "Layers": manifest_layers,
        }]).encode()
        with tarfile.open(path, "w:gz") as archive:
            for name, data in (
                (config_name, config), *included_layers, ("manifest.json", manifest),
            ):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mtime = 0
                archive.addfile(info, io.BytesIO(data))

    def saver(self, image_id, path):
        self.write_docker_archive(image_id, path)

    @staticmethod
    def semantic_revalidator(**context):
        result = copy.deepcopy(context["check"])
        result.pop("buildx_state_verification", None)
        now = finalizer.utc()
        result.update({"started_at": now, "finished_at": now, "commands": []})
        for record in result["inputs"].values():
            record["observed_at"] = now
        return result

    def finalize(self, name="archive"):
        return finalizer.finalize(
            self.run_path,
            self.check_path,
            self.root / "reports" / "releases" / name,
            self.documents,
            root=self.root,
            inspector=self.inspector,
            saver=self.saver,
            semantic_revalidator=self.semantic_revalidator,
        )

    def test_independent_buildx_artifact_rejects_v1_stream_and_binary_tamper(self):
        path = self.root / finalizer.BUILDX_INSPECT_PATH
        original = json.loads(path.read_text())
        core_window = (
            finalizer.parse_release_time(
                "2026-01-01T00:00:00Z", "core start",
            ),
            finalizer.parse_release_time(
                "2026-01-01T00:00:04Z", "core finish",
            ),
        )
        finalizer.validate_buildx_inspect_artifact(
            self.run, core_window, self.root,
        )
        cases = (
            ("schema-v1", lambda value: value.__setitem__(
                "schema", "go-edge-buildx-inspect-v1")),
            ("version-stderr", lambda value: (
                value["plugin"].__setitem__("version_stderr", "warning\n"),
                value["plugin"].__setitem__(
                    "version_stderr_sha256",
                    finalizer.sha256_bytes(b"warning\n"),
                ),
            )),
            ("executable-hash", lambda value: value["plugin"][
                "executable"]["target"].__setitem__("sha256", "0" * 64)),
            ("executable-type", lambda value: value["plugin"][
                "executable"]["selector"].__setitem__("type", "symlink")),
            ("executable-size", lambda value: value["plugin"].__setitem__(
                "executable_size_bytes",
                value["plugin"]["executable_size_bytes"] + 1,
            )),
        )
        for label, mutate in cases:
            with self.subTest(label=label):
                changed = copy.deepcopy(original)
                mutate(changed)
                path.write_text(json.dumps(changed, sort_keys=True) + "\n")
                self.rebind_artifact(finalizer.BUILDX_INSPECT_PATH)
                with self.assertRaises(finalizer.FinalizeError):
                    finalizer.validate_buildx_inspect_artifact(
                        self.run, core_window, self.root,
                    )
        path.write_text(json.dumps(original, indent=2, sort_keys=True) + "\n")
        self.rebind_artifact(finalizer.BUILDX_INSPECT_PATH)

    def test_builds_and_verifies_read_only_archive(self):
        self.assertEqual(
            [row["name"] for row in self.run["reproduction_commands"]],
            ["production-run", "production-check"],
        )
        result = self.finalize()
        archive = Path(result["archive"])
        self.assertEqual(result["status"], "passed")
        self.assertEqual(archive.stat().st_mode & 0o777, 0o555)
        self.assertEqual((archive / "SHA256SUMS").stat().st_mode & 0o777, 0o444)
        rows = (archive / "SHA256SUMS").read_text().splitlines()
        self.assertGreater(len(rows), 8)
        for row in rows:
            expected, name = row.split("  ", 1)
            self.assertEqual(digest(archive / name), expected)
        with tarfile.open(archive / "source" / "source.tar") as source:
            members = source.getmembers()
            self.assertEqual(
                [member.name for member in members],
                [
                    "source" if name == "." else "source/" + name
                    for name in sorted(self.run["source_inventory"])
                ],
            )
            for member, name in zip(
                members, sorted(self.run["source_inventory"]),
            ):
                record = self.run["source_inventory"][name]
                self.assertEqual(member.mode, record["mode"])
                self.assertEqual(member.isdir(), record["kind"] == "directory")
        metadata = json.loads((archive / "archive-manifest.json").read_text())
        self.assertEqual(metadata["schema"], "go-edge-production-archive-v2")
        self.assertIn("archive", metadata["images"]["go"])
        self.assertIn("archive", metadata["images"]["native"])
        self.assertIn("archive", metadata["images"]["engine-builder"])
        self.assertEqual(metadata["source"]["path"], "source/source.tar")
        self.assertTrue((archive / metadata["source"]["path"]).is_file())
        self.assertTrue(
            finalizer.REQUIRED_STABLE_DOCUMENTS
            <= set(self.run["source_sha256"])
        )
        documents = {
            row["source_path"]: row for row in metadata["documents"]
        }
        for name in finalizer.REQUIRED_STABLE_DOCUMENTS:
            self.assertEqual(
                documents[name]["sha256"], self.run["source_sha256"][name],
            )
            self.assertEqual(
                digest(archive / documents[name]["archive_path"]),
                self.run["source_sha256"][name],
            )
        pair = metadata["release_pair"]
        self.assertEqual(metadata["run_id"], self.run["run_id"])
        self.assertEqual(pair["run_id"], self.run["run_id"])
        self.assertEqual(
            pair["run_manifest_sha256"],
            digest(archive / "manifests" / "production-release-run.json"),
        )
        self.assertEqual(
            pair["check_manifest_sha256"],
            digest(archive / "manifests" / "production-release-check.json"),
        )
        expected_pair = dict(pair)
        pair_sha256 = expected_pair.pop("pair_sha256")
        self.assertEqual(
            pair_sha256,
            finalizer.sha256_bytes(finalizer.canonical(expected_pair).encode()),
        )
        self.assertEqual(result["release_pair_sha256"], pair_sha256)
        engine_attestation = metadata["engine_image_attestation"]
        self.assertEqual(
            engine_attestation["schema"],
            finalizer.ARCHIVE_ENGINE_ATTESTATION_SCHEMA,
        )
        relationship = copy.deepcopy(engine_attestation)
        relationship_sha = relationship.pop("relationship_sha256")
        self.assertEqual(
            relationship_sha,
            finalizer.sha256_bytes(finalizer.canonical(relationship).encode()),
        )
        for role in finalizer.engine_image_attestation.IMAGE_ROLES:
            self.assertEqual(
                engine_attestation["images"][role]["id"],
                self.run["candidate"]["images"][role]["id"],
            )
            self.assertEqual(
                engine_attestation["images"][role]["docker_archive_sha256"],
                metadata["images"][role]["archive_sha256"],
            )
        self.assertEqual(
            engine_attestation["engine_builder"]["id"],
            self.engine_manifest["toolchain_image"],
        )
        self.assertEqual(
            engine_attestation["engine_builder"]["build_manifest_sha256"],
            engine_attestation["evidence"]["engine_build_manifest"]["sha256"],
        )
        self.assertEqual(
            engine_attestation["wrapper"]["required_environment"],
            finalizer.engine_image_attestation.TEST_REQUIRED_ENVIRONMENT,
        )

    def test_default_semantic_revalidator_invokes_gate_check_evaluation(self):
        calls = {}

        def parse_args(argv):
            calls["argv"] = list(argv)
            return SimpleNamespace(command="check")

        def evaluate(args, mode, **kwargs):
            calls["args"] = args
            calls["mode"] = mode
            calls["kwargs"] = kwargs
            return self.semantic_revalidator(check=self.check)

        gate = SimpleNamespace(
            ROOT=self.root, parse_args=parse_args, evaluate=evaluate,
        )
        original_loader = finalizer.load_production_release_gate
        finalizer.load_production_release_gate = lambda: gate
        try:
            result = finalizer.finalize(
                self.run_path,
                self.check_path,
                self.root / "reports" / "releases" / "default-semantic",
                self.documents,
                root=self.root,
                inspector=self.inspector,
                saver=self.saver,
            )
        finally:
            finalizer.load_production_release_gate = original_loader

        self.assertEqual(result["status"], "passed")
        self.assertEqual(calls["argv"], self.check["commands"][0]["argv"][2:])
        self.assertEqual(calls["mode"], "check")
        self.assertEqual(calls["kwargs"]["run_id"], self.run["run_id"])
        self.assertEqual(
            calls["kwargs"]["run_manifest_sha256"], digest(self.run_path),
        )
        self.assertEqual(calls["kwargs"]["run_manifest_path"], self.run_path)
        self.assertEqual(
            calls["kwargs"]["not_before"],
            datetime(2026, 1, 1, tzinfo=timezone.utc),
        )

    def test_semantic_revalidation_rejects_manifest_recomputation(self):
        honest_limits = copy.deepcopy(self.check["known_scope_limits"])
        for manifest in (self.run, self.check):
            manifest["known_scope_limits"][0]["detail"] = "forged acceptance"
        self.write_manifests()

        def semantic_revalidator(**context):
            fresh = self.semantic_revalidator(**context)
            fresh["known_scope_limits"] = copy.deepcopy(honest_limits)
            return fresh

        with self.assertRaisesRegex(
            finalizer.FinalizeError,
            "fresh semantic check differs from the run manifest: known_scope_limits",
        ):
            finalizer.finalize(
                self.run_path,
                self.check_path,
                self.root / "reports" / "releases" / "semantic-manifest-forgery",
                self.documents,
                root=self.root,
                inspector=self.inspector,
                saver=self.saver,
                semantic_revalidator=semantic_revalidator,
            )

    def test_semantic_revalidation_rejects_rebound_forged_evidence(self):
        path = self.root / self.run["inputs"]["isolation"]["path"]
        mtime_ns = path.stat().st_mtime_ns
        value = json.loads(path.read_text())
        value.update({"status": "failed", "forged_semantics": True})
        path.write_text(json.dumps(value) + "\n")
        os.utime(path, ns=(mtime_ns, mtime_ns))
        self.rebind_input("isolation")
        self.write_manifests()

        def semantic_revalidator(**context):
            fresh = self.semantic_revalidator(**context)
            fresh.update({
                "status": "failed",
                "admission": "rejected",
                "errors": ["isolation: forged report did not pass validation"],
            })
            return fresh

        with self.assertRaisesRegex(
            finalizer.FinalizeError,
            "fresh semantic check did not approve the release evidence",
        ):
            finalizer.finalize(
                self.run_path,
                self.check_path,
                self.root / "reports" / "releases" / "semantic-evidence-forgery",
                self.documents,
                root=self.root,
                inspector=self.inspector,
                saver=self.saver,
                semantic_revalidator=semantic_revalidator,
            )

    def test_semantic_revalidation_rejects_replayed_or_future_result(self):
        for label, timestamp in (
            ("replayed", "2026-01-01T00:00:15Z"),
            ("future", "2099-01-01T00:00:00Z"),
        ):
            with self.subTest(label=label):
                def semantic_revalidator(**context):
                    fresh = self.semantic_revalidator(**context)
                    fresh.update({
                        "started_at": timestamp,
                        "finished_at": timestamp,
                    })
                    for record in fresh["inputs"].values():
                        record["observed_at"] = timestamp
                    return fresh

                with self.assertRaisesRegex(
                    finalizer.FinalizeError,
                    "fresh semantic check timeline is outside",
                ):
                    finalizer.finalize(
                        self.run_path,
                        self.check_path,
                        self.root / "reports" / "releases" / f"semantic-{label}",
                        self.documents,
                        root=self.root,
                        inspector=self.inspector,
                        saver=self.saver,
                        semantic_revalidator=semantic_revalidator,
                    )

    def test_schema_v5_command_and_preflight_contract_is_exact(self):
        specs, _reproduction, _context = finalizer.expected_release_commands(
            self.run, self.run_path, self.check_path, self.root,
        )
        self.assertEqual(
            tuple(row["name"] for row in specs),
            (
                "core", "contract-py-compile", "contract-unittests",
                "isolation", "aws", "capacity-prep", "soak",
            ),
        )
        compile_argv = specs[1]["argv"]
        unittest_argv = specs[2]["argv"]
        for path in (
            "scripts/probe_tmp_quota.py", "scripts/release_images.py",
            "scripts/test_probe_tmp_quota.py",
        ):
            self.assertIn(path, compile_argv)
        for module in (
            "scripts.test_probe_tmp_quota", "scripts.test_release_images",
            "scripts.test_verification_manifest",
        ):
            self.assertIn(module, unittest_argv)
        self.assertEqual(specs[5]["argv"], finalizer.capacity_prep_command(self.root))
        self.assertEqual(
            specs[6]["argv"],
            [
                *finalizer.PYTHON_COMMAND, "scripts/release_soak.py", "--image",
                self.images["go"]["id"], "--duration", "24h",
                "--roll-interval", "6h", "--sample-interval", "30s",
                "--process-sample-interval", "5s",
                "--minimum-scenario-successes", "100", "--network",
                "custom-soak-network", "--s3-container", "custom-minio",
                "--cpus", "2", "--memory", "4g", "--memory-swap", "4g",
                "--pids-limit", "256", "--output", "reports/soak.json",
                "--s3-bucket", "custom-soak-bucket",
            ],
        )

    def test_rejects_capacity_prep_schema_and_evidence_mutations(self):
        position = next(
            index for index, row in enumerate(self.run["commands"])
            if row["name"] == "capacity-prep"
        )
        original = copy.deepcopy(self.run["commands"][position])
        cases = (
            (
                "missing-evidence",
                lambda row: row.pop("capacity_prep"),
                "fields differ",
            ),
            (
                "missing-observation",
                lambda row: row["capacity_prep"].pop("before_observed_at"),
                "fields differ",
            ),
            (
                "extra-observation",
                lambda row: row["capacity_prep"].__setitem__("forged", True),
                "fields differ",
            ),
            (
                "invalid-observation",
                lambda row: row["capacity_prep"].__setitem__(
                    "recorded_at", "invalid",
                ),
                "timestamp is invalid",
            ),
            (
                "reversed-observations",
                lambda row: row["capacity_prep"].update({
                    "after_observed_at": "2026-01-01T00:00:05Z",
                }),
                "timeline is reversed",
            ),
            (
                "before-observation-stale",
                lambda row: row["capacity_prep"].update({
                    "before_observed_at": "2025-12-31T23:59:00Z",
                }),
                "stale or outside its command",
            ),
            (
                "before-observation-future",
                lambda row: row["capacity_prep"].update({
                    "before_observed_at": "2026-01-01T00:00:07Z",
                }),
                "stale or outside its command",
            ),
            (
                "after-observation-stale",
                lambda row: row["capacity_prep"].update({
                    "after_observed_at": "2026-01-01T00:02:08Z",
                    "recorded_at": "2026-01-01T00:02:08Z",
                }),
                "stale or outside its command",
            ),
            (
                "record-observation-stale",
                lambda row: row["capacity_prep"].update({
                    "recorded_at": "2026-01-01T00:00:38Z",
                }),
                "stale or outside its command",
            ),
            (
                "argv",
                lambda row: row["argv"].append("--forged"),
                "argv differs",
            ),
            (
                "timeline",
                lambda row: row.__setitem__(
                    "started_at", "2026-01-01T00:00:04Z",
                ),
                "command timeline is inconsistent: capacity-prep",
            ),
            (
                "service-not-stopped",
                lambda row: row["capacity_prep"]["services"]["go"]["after"].update(
                    {"running": True, "status": "running"}
                ),
                "pinned S3 support boundary",
            ),
            (
                "support-drift",
                lambda row: row["capacity_prep"]["support_after"]["network"].update(
                    {"endpoint_id": "9" * 64}
                ),
                "pinned S3 support boundary",
            ),
            (
                "support-configured-registry-ref",
                lambda row: row["capacity_prep"]["support_after"]["image"].update(
                    {"configured_ref": self.images["s3"]["ref"]}
                ),
                "pinned S3 support boundary",
            ),
            (
                "support-configured-mutable-ref",
                lambda row: row["capacity_prep"]["support_after"]["image"].update(
                    {"configured_ref": "quay.io/minio/minio:latest"}
                ),
                "pinned S3 support boundary",
            ),
            (
                "expected-image",
                lambda row: row["capacity_prep"]["expected_s3"].update(
                    {"id": "sha256:" + "9" * 64}
                ),
                "pinned S3 support boundary",
            ),
            (
                "self-reported-check",
                lambda row: row["capacity_prep"]["checks"].update(
                    {"support_unchanged": False}
                ),
                "pinned S3 support boundary",
            ),
        )
        for index, (label, mutate, message) in enumerate(cases):
            with self.subTest(label=label):
                self.run["commands"][position] = copy.deepcopy(original)
                mutate(self.run["commands"][position])
                self.write_manifests()
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    self.finalize(f"capacity-prep-mutation-{index}")
        self.run["commands"][position] = original

    def test_rejects_capacity_prep_record_too_early_or_after_soak(self):
        capacity = next(
            row for row in self.run["commands"] if row["name"] == "capacity-prep"
        )
        soak = next(row for row in self.run["commands"] if row["name"] == "soak")

        capacity["capacity_prep"]["recorded_at"] = "2026-01-01T00:00:08Z"
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "after soak started"):
            self.finalize("capacity-record-after-soak")

        capacity["capacity_prep"]["recorded_at"] = "2026-01-01T00:00:07Z"
        soak.update({
            "started_at": "2026-01-01T00:00:38Z",
            "finished_at": "2026-01-01T00:00:39Z",
        })
        self.run["finished_at"] = "2026-01-01T00:00:40Z"
        self.check["started_at"] = "2026-01-01T00:00:41Z"
        self.check["finished_at"] = "2026-01-01T00:00:44Z"
        self.check["commands"][0].update({
            "started_at": "2026-01-01T00:00:41Z",
            "finished_at": "2026-01-01T00:00:43Z",
        })
        self.check["buildx_state_verification"]["observed_at"] = (
            "2026-01-01T00:00:42Z"
        )
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "recorded too early"):
            self.finalize("capacity-record-too-early")

    def test_rejects_fixed_soak_limit_mutations(self):
        path = self.root / self.run["inputs"]["soak"]["path"]
        original = path.read_bytes()
        original_mtime_ns = path.stat().st_mtime_ns
        for field, value in (
            ("cpus", "3"), ("memory", "1g"), ("memory_swap", "8g"),
            ("pids_limit", 255),
        ):
            with self.subTest(field=field):
                path.write_bytes(original)
                os.utime(path, ns=(original_mtime_ns, original_mtime_ns))
                report = json.loads(path.read_text())
                report["requested_config"][field] = value
                path.write_text(json.dumps(report) + "\n")
                os.utime(path, ns=(original_mtime_ns, original_mtime_ns))
                self.rebind_input("soak")
                with self.assertRaisesRegex(
                    finalizer.FinalizeError, "production command contract",
                ):
                    finalizer.bound_soak_request(
                        self.run, self.images["go"]["id"], self.root,
                    )

    def test_rejects_exact_manifest_candidate_validation_and_policy_mutations(self):
        original_run = copy.deepcopy(self.run)
        original_check = copy.deepcopy(self.check)

        def both(mutate):
            mutate(self.run)
            mutate(self.check)

        cases = (
            (
                "run-top-level",
                lambda: both(lambda value: value.__setitem__("forged", True)),
                "run manifest fields differ",
            ),
            (
                "candidate-schema",
                lambda: both(
                    lambda value: value["candidate"].__setitem__("forged", True)
                ),
                "candidate record fields differ",
            ),
            (
                "image-schema",
                lambda: both(
                    lambda value: value["candidate"]["images"]["go"].__setitem__(
                        "forged", True,
                    )
                ),
                "candidate image go fields differ",
            ),
            (
                "live-image-drift",
                lambda: both(
                    lambda value: value["candidate"]["live_images"]["go"].__setitem__(
                        "size_bytes", 999,
                    )
                ),
                "live image record differs",
            ),
            (
                "validation-schema",
                lambda: both(
                    lambda value: value["validations"][0].__setitem__("reason", "none")
                ),
                "validation core-52-stage fields differ",
            ),
            (
                "aws-validation-identity",
                lambda: both(
                    lambda value: value["validations"][2]["identity"].__setitem__(
                        "principal", "arn:aws:sts::123456789012:assumed-role/other/session",
                    )
                ),
                "validation principal differs",
            ),
            (
                "aws-policy-schema",
                lambda: both(
                    lambda value: value["expected_aws_identity"].__setitem__(
                        "forged", True,
                    )
                ),
                "expected AWS identity fields differ",
            ),
            (
                "precondition-status",
                lambda: both(
                    lambda value: value["preconditions"][2].__setitem__(
                        "status", "rerun_required_at_deployment_boundary",
                    )
                ),
                "deployment precondition differs",
            ),
            (
                "known-limit-classification",
                lambda: both(
                    lambda value: value["known_scope_limits"][0].__setitem__(
                        "classification", "bounded",
                    )
                ),
                "known-limit classification differs",
            ),
            (
                "admission-scope-schema",
                lambda: both(
                    lambda value: value["admission_scope"].__setitem__(
                        "forged", True,
                    )
                ),
                "admission scope differs",
            ),
        )
        for index, (label, mutate, message) in enumerate(cases):
            with self.subTest(label=label):
                self.run = copy.deepcopy(original_run)
                self.check = copy.deepcopy(original_check)
                mutate()
                self.write_manifests()
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    self.finalize(f"exact-schema-mutation-{index}")
        self.run = original_run
        self.check = original_check

    def test_rejects_artifact_schema_metadata_and_duplicate_path_mutations(self):
        original_run = copy.deepcopy(self.run)
        original_check = copy.deepcopy(self.check)

        def mutate_both(mutate):
            mutate(self.run["artifacts"])
            mutate(self.check["artifacts"])

        cases = (
            (
                "duplicate-same-hash",
                lambda: mutate_both(
                    lambda value: value["soak_runtime"].append(
                        copy.deepcopy(value["soak_runtime"][0])
                    )
                ),
                "duplicate evidence path",
            ),
            (
                "mtime",
                lambda: mutate_both(
                    lambda value: value["core"][0].__setitem__(
                        "mtime", "2025-01-01T00:00:00Z",
                    )
                ),
                "bytes or metadata drifted",
            ),
            (
                "missing-field",
                lambda: mutate_both(
                    lambda value: value["soak_runtime"][0].pop("mtime_ns")
                ),
                "fields differ",
            ),
        )
        for index, (label, mutate, message) in enumerate(cases):
            with self.subTest(label=label):
                self.run = copy.deepcopy(original_run)
                self.check = copy.deepcopy(original_check)
                mutate()
                self.write_manifests()
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    self.finalize(f"artifact-mutation-{index}")
        self.run = original_run
        self.check = original_check

    def test_rejects_each_run_document_without_mandatory_content(self):
        for index, name in enumerate(sorted(finalizer.REQUIRED_RUN_DOCUMENTS)):
            with self.subTest(name=name):
                self.write_manifests()
                (self.release_documents / name).write_text("x" * 200 + "\n")
                with self.assertRaisesRegex(
                    finalizer.FinalizeError, "missing bound content",
                ):
                    self.finalize(f"document-content-{index}")

    def test_stable_documents_are_source_snapshot_bound(self):
        path = self.root / "docs" / "PRODUCTION_RELEASE_GATE.md"
        path.write_text(path.read_text() + "drift\n")
        with self.assertRaisesRegex(finalizer.FinalizeError, "source inventory differs"):
            self.finalize("stable-document-drift")

    def test_rejects_missing_exact_engine_image_attestation_evidence(self):
        alias_relative = "reports/alternate/engine-image-attestation.json"
        alias = self.root / alias_relative
        alias.parent.mkdir(parents=True)
        alias.write_bytes(self.attestation_path.read_bytes())
        for manifest in (self.run, self.check):
            manifest["artifacts"]["core"] = [
                row for row in manifest["artifacts"]["core"]
                if row["path"] != finalizer.ENGINE_IMAGE_ATTESTATION_PATH
            ]
            manifest["artifacts"]["core"].append({
                "stage": "setup",
                "path": alias_relative,
                "sha256": digest(alias),
                "size_bytes": alias.stat().st_size,
                "mtime": finalizer.command_artifact(alias, self.root)["mtime"],
                "mtime_ns": alias.stat().st_mtime_ns,
            })
        self.write_manifests()
        with self.assertRaisesRegex(
            finalizer.FinalizeError,
            "engine image attestation is absent from exact evidence path",
        ):
            self.finalize("missing-engine-attestation")

    def test_rejects_engine_image_attestation_role_drift(self):
        value = json.loads(self.attestation_path.read_text())
        value["evidence"]["images"]["go"]["id"] = "sha256:" + "7" * 64
        self.attestation_path.write_text(json.dumps(value, indent=2) + "\n")
        self.rebind_artifact(finalizer.ENGINE_IMAGE_ATTESTATION_PATH)
        self.write_manifests()
        with self.assertRaisesRegex(
            finalizer.FinalizeError,
            "role ID differs from release candidate: go",
        ):
            self.finalize("engine-attestation-role-drift")

    def test_rejects_engine_builder_identity_drift(self):
        value = json.loads(
            (self.root / finalizer.ENGINE_BUILD_MANIFEST_PATH).read_text()
        )
        value["toolchain_image"] = "sha256:" + "7" * 64
        (self.root / finalizer.ENGINE_BUILD_MANIFEST_PATH).write_text(
            json.dumps(value, indent=2) + "\n"
        )
        self.rebind_artifact(finalizer.ENGINE_BUILD_MANIFEST_PATH)
        self.write_manifests()
        with self.assertRaisesRegex(
            finalizer.FinalizeError,
            "engine builder ID drifted",
        ):
            self.finalize("engine-builder-drift")

    def test_rejects_engine_attestation_canonical_hash_mutation(self):
        result = self.finalize("canonical-engine-attestation")
        metadata = json.loads(
            (Path(result["archive"]) / "archive-manifest.json").read_text()
        )
        relationship = metadata["engine_image_attestation"]
        relationship["relationship_sha256"] = "0" * 64
        with self.assertRaisesRegex(
            finalizer.FinalizeError,
            "relationship canonical hash differs",
        ):
            finalizer.validate_engine_image_attestation_archive_record(
                relationship
            )

    def test_archive_engine_relationships_survive_canonical_rehash(self):
        result = self.finalize("engine-relationship-mutations")
        metadata = json.loads(
            (Path(result["archive"]) / "archive-manifest.json").read_text()
        )
        original = metadata["engine_image_attestation"]

        def validate_mutation(mutate, message):
            value = copy.deepcopy(original)
            mutate(value)
            canonical = copy.deepcopy(value)
            canonical.pop("relationship_sha256")
            value["relationship_sha256"] = finalizer.sha256_bytes(
                finalizer.canonical(canonical).encode()
            )
            with self.assertRaisesRegex(finalizer.FinalizeError, message):
                finalizer.validate_engine_image_attestation_archive_record(value)

        mutations = (
            (
                lambda value: value["images"]["tests"]["engine_files_sha256"].__setitem__(
                    "engine_archive", "1" * 64,
                ),
                "engine file hashes differ",
            ),
            (
                lambda value: [
                    value["images"][role]["engine_files_sha256"].__setitem__(
                        "engine_manifest", "6" * 64,
                    )
                    for role in finalizer.engine_image_attestation.IMAGE_ROLES
                ],
                "engine manifest hash differs from build manifest evidence",
            ),
            (
                lambda value: value["images"]["tests"].__setitem__(
                    "runtime_sha256", "2" * 64,
                ),
                "runtime hashes differ",
            ),
            (
                lambda value: value["images"]["tests"].__setitem__(
                    "runtime_pins_sha256", "3" * 64,
                ),
                "runtime pin hashes differ",
            ),
            (
                lambda value: value["engine_builder"].__setitem__(
                    "id", "sha256:" + "4" * 64,
                ),
                "builder differs from build manifest evidence",
            ),
            (
                lambda value: value.__setitem__(
                    "source_snapshot_sha256", "5" * 64,
                ),
                "source snapshot binding differs",
            ),
        )
        for mutate, message in mutations:
            with self.subTest(message=message):
                validate_mutation(mutate, message)

    def test_rejects_missing_or_mismatched_formal_run_id(self):
        for value, message in (
            (None, "formal run ID"),
            ("20260101T000001Z-abcdef123456", "timestamp differs"),
        ):
            with self.subTest(value=value):
                self.run["run_id"] = value
                self.write_manifests()
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    self.finalize("bad-run-id-" + (value or "missing"))
                self.run["run_id"] = "20260101T000000Z-abcdef123456"

    def test_rejects_run_check_timeline_reversal(self):
        self.check["started_at"] = "2026-01-01T00:00:09Z"
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "manifest timeline"):
            self.finalize("timeline-reversal")

    def test_rejects_check_input_observation_timeline_mutations(self):
        cases = (
            (
                "past",
                lambda: self.check["inputs"]["core"].__setitem__(
                    "observed_at", "2026-01-01T00:00:10Z",
                ),
                "outside the check command",
            ),
            (
                "future",
                lambda: self.check["inputs"]["soak"].__setitem__(
                    "observed_at", "2026-01-01T00:00:14Z",
                ),
                "outside the check command",
            ),
            (
                "invalid",
                lambda: self.check["inputs"]["aws"].__setitem__(
                    "observed_at", "invalid",
                ),
                "timestamp is invalid",
            ),
            (
                "out-of-order",
                lambda: (
                    self.check["inputs"]["core"].__setitem__(
                        "observed_at", "2026-01-01T00:00:12.5Z",
                    ),
                    self.check["inputs"]["isolation"].__setitem__(
                        "observed_at", "2026-01-01T00:00:12.4Z",
                    ),
                ),
                "out of order",
            ),
        )
        original = copy.deepcopy(self.check["inputs"])
        for label, mutate, message in cases:
            with self.subTest(label=label):
                self.check["inputs"] = copy.deepcopy(original)
                mutate()
                self.write_manifests()
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    self.finalize(f"check-input-observation-{label}")
        self.check["inputs"] = original

    def test_rejects_run_input_observation_reordering(self):
        self.run["inputs"]["core"]["observed_at"] = (
            "2026-01-01T00:00:08.5Z"
        )
        self.run["inputs"]["isolation"]["observed_at"] = (
            "2026-01-01T00:00:08.4Z"
        )
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "out of order"):
            self.finalize("run-input-observation-order")

    def test_rejects_command_outside_manifest_timeline(self):
        self.run["commands"][2]["started_at"] = "2025-12-31T23:59:59Z"
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "command timeline"):
            self.finalize("command-timeline")

    def test_rejects_shifted_journal_reusing_old_evidence(self):
        def shift(value):
            parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc,
            )
            return (parsed + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

        self.run["run_id"] = "20260101T010000Z-abcdef123456"
        specs, _reproduction, _context = finalizer.expected_release_commands(
            self.run, self.run_path, self.check_path, self.root,
        )
        previous_core = self.run["commands"][0]
        self.run["commands"][0] = self.command_row(
            specs[0], previous_core["started_at"], previous_core["finished_at"],
        )
        for manifest in (self.run, self.check):
            manifest["started_at"] = shift(manifest["started_at"])
            manifest["finished_at"] = shift(manifest["finished_at"])
            for command in manifest["commands"]:
                command["started_at"] = shift(command["started_at"])
                command["finished_at"] = shift(command["finished_at"])
        self.write_manifests()
        with self.assertRaisesRegex(
            finalizer.FinalizeError,
            "independent Buildx state verification differs from the run",
        ):
            self.finalize("shifted-journal-old-evidence")

    def test_rejects_report_timestamp_outside_its_command(self):
        path = self.root / self.run["inputs"]["core"]["path"]
        mtime_ns = path.stat().st_mtime_ns
        value = json.loads(path.read_text())
        value["finished_at"] = "2026-01-01T00:00:09Z"
        path.write_text(json.dumps(value) + "\n")
        os.utime(path, ns=(mtime_ns, mtime_ns))
        for manifest in (self.run, self.check):
            manifest["inputs"]["core"].update({
                "sha256": digest(path),
                "size_bytes": path.stat().st_size,
                "report_times": {"finished_at": value["finished_at"]},
            })
        self.write_manifests()
        with self.assertRaisesRegex(
            finalizer.FinalizeError, r"outside its command: core\.finished_at",
        ):
            self.finalize("report-time-outside-command")

    def test_rejects_report_mtime_outside_its_command(self):
        path = self.root / self.run["inputs"]["core"]["path"]
        parsed = datetime(2026, 1, 1, 0, 0, 9, tzinfo=timezone.utc)
        mtime_ns = int(parsed.timestamp()) * 1_000_000_000
        os.utime(path, ns=(mtime_ns, mtime_ns))
        for manifest in (self.run, self.check):
            manifest["inputs"]["core"].update({
                "mtime": "2026-01-01T00:00:09Z",
                "mtime_ns": mtime_ns,
            })
        self.write_manifests()
        with self.assertRaisesRegex(
            finalizer.FinalizeError, r"outside its command: core\.mtime",
        ):
            self.finalize("mtime-outside-command")

    def test_rejects_input_observation_before_final_validation(self):
        self.run["inputs"]["core"]["observed_at"] = "2026-01-01T00:00:06Z"
        self.write_manifests()
        with self.assertRaisesRegex(
            finalizer.FinalizeError,
            "observation is outside final validation or out of order: core",
        ):
            self.finalize("observation-before-final-validation")

    def test_rejects_run_check_candidate_mismatch(self):
        self.check["candidate"]["go_image_id"] = "sha256:" + "9" * 64
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "candidate differs"):
            self.finalize("mismatch")

    def test_rejects_invalid_source_aggregate(self):
        self.run["source_snapshot_sha256"] = "0" * 64
        self.check["source_snapshot_sha256"] = "0" * 64
        for manifest in (self.run, self.check):
            for row in manifest["commands"]:
                row["source_snapshot_before_sha256"] = "0" * 64
                row["source_snapshot_after_sha256"] = "0" * 64
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "source snapshot aggregate"):
            self.finalize("aggregate")

    def test_rejects_candidate_inventory_mismatch(self):
        for manifest in (self.run, self.check):
            manifest["candidate"]["go_image_id"] = "sha256:" + "9" * 64
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "Go image identity"):
            self.finalize("go-inventory")

    def test_rejects_extra_unsafe_image_key(self):
        for manifest in (self.run, self.check):
            manifest["candidate"]["images"]["../../escape"] = {
                "id": "sha256:" + "8" * 64, "ref": "escape", "repo_digests": [],
            }
            manifest["candidate"]["live_images"]["../../escape"] = {
                "id": "sha256:" + "8" * 64, "ref": "escape", "repo_digests": [],
            }
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "image inventory"):
            self.finalize("unsafe-image")

    def test_rejects_missing_validation(self):
        self.run["validations"].pop()
        self.check["validations"].pop()
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "validation inventory"):
            self.finalize("missing-validation")

    def test_rejects_unrelated_manifest_paths(self):
        self.check["related_outputs"]["run_journal"] = "reports/other.json"
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "related outputs"):
            self.finalize("wrong-related")

    def test_rejects_incomplete_mandatory_document_inventory(self):
        missing = self.documents.pop()
        try:
            with self.assertRaisesRegex(finalizer.FinalizeError, "seven mandatory documents"):
                self.finalize("missing-document")
        finally:
            self.documents.append(missing)

    def test_rejects_invalid_docker_image_archive(self):
        def invalid_saver(_image_id, path):
            path.write_bytes(b"not-a-docker-archive")

        with self.assertRaisesRegex(finalizer.FinalizeError, "Docker image archive"):
            finalizer.finalize(
                self.run_path, self.check_path,
                self.root / "reports" / "releases" / "invalid-image-archive",
                self.documents, root=self.root,
                inspector=self.inspector, saver=invalid_saver,
                semantic_revalidator=self.semantic_revalidator,
            )

    def test_docker_archive_requires_complete_digest_bound_layers(self):
        image_id = next(iter(self.image_layers))
        layer_name, layer = self.image_layers[image_id][0]
        cases = []

        missing = self.root / "missing-layer.tar.gz"
        self.write_docker_archive(
            image_id, missing, included_layers=[],
        )
        cases.append((missing, "unsafe or missing"))

        mismatched = self.root / "mismatched-layer.tar.gz"
        self.write_docker_archive(
            image_id, mismatched,
            included_layers=[(layer_name, b"different non-empty layer")],
        )
        cases.append((mismatched, "layer digest differs"))

        wrong_count = self.root / "wrong-layer-count.tar.gz"
        self.write_docker_archive(
            image_id, wrong_count,
            manifest_layers=[layer_name, "layers/second/layer.tar"],
        )
        cases.append((wrong_count, "layer inventory differs"))

        empty = self.root / "empty-layer.tar.gz"
        self.write_docker_archive(
            image_id, empty, included_layers=[(layer_name, b"")],
        )
        cases.append((empty, "empty or not a regular file"))

        for path, message in cases:
            with self.subTest(path=path.name):
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    finalizer.validate_docker_archive(path, image_id)

    def test_rejects_tampered_evidence(self):
        (self.root / "reports" / "core.json").write_text("tampered\n")
        with self.assertRaisesRegex(finalizer.FinalizeError, "input bytes drifted"):
            self.finalize("tampered")

    def test_rejects_source_drift(self):
        (self.root / "go.mod").write_text("changed\n")
        with self.assertRaisesRegex(finalizer.FinalizeError, "source inventory differs"):
            self.finalize("source-drift")

    def test_rejects_failed_command(self):
        self.run["commands"][0]["exit_code"] = 1
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "contains a failure"):
            self.finalize("command-failed")

    def test_rejects_run_command_argv_cwd_environment_and_schema_drift(self):
        mutations = (
            (
                "argv",
                lambda row: row["argv"].append("--forged"),
                "argv differs",
            ),
            (
                "cwd",
                lambda row: row.__setitem__("cwd", "/tmp/forged"),
                "cwd differs",
            ),
            (
                "environment",
                lambda row: row["environment_overrides"].__setitem__(
                    "RUN_BENCHMARK", "0",
                ),
                "environment overrides differ",
            ),
            (
                "extra-field",
                lambda row: row.__setitem__("self_reported", True),
                "fields differ",
            ),
            (
                "missing-buildx-state",
                lambda row: row.pop("buildx_state"),
                "not an object",
            ),
            (
                "buildx-path",
                lambda row: row["buildx_state"].__setitem__(
                    "path", "/tmp/attacker",
                ),
                "Buildx state path differs",
            ),
            (
                "buildx-mode",
                lambda row: row["buildx_state"]["directory"].__setitem__(
                    "mode", "0777",
                ),
                "Buildx state directory mode is unsafe",
            ),
            (
                "buildx-inventory",
                lambda row: row["buildx_state"]["final_inventory"].__setitem__(
                    "sha256", "f" * 64,
                ),
                "Buildx final inventory aggregate differs",
            ),
        )
        original = copy.deepcopy(self.run["commands"][0])
        for index, (label, mutate, message) in enumerate(mutations):
            with self.subTest(label=label):
                self.run["commands"][0] = copy.deepcopy(original)
                mutate(self.run["commands"][0])
                self.write_manifests()
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    self.finalize(f"command-{index}")
        self.run["commands"][0] = original

    def test_rejects_each_entrypoint_metadata_drift(self):
        original = copy.deepcopy(self.run["commands"][0])
        mutations = {
            "path": "scripts/other.sh",
            "sha256": "0" * 64,
            "size_bytes": original["entrypoint"]["size_bytes"] + 1,
            "mtime": "2025-12-31T23:59:59Z",
            "mtime_ns": original["entrypoint"]["mtime_ns"] + 1,
        }
        for index, (field, value) in enumerate(mutations.items()):
            with self.subTest(field=field):
                self.run["commands"][0] = copy.deepcopy(original)
                self.run["commands"][0]["entrypoint"][field] = value
                self.write_manifests()
                with self.assertRaisesRegex(finalizer.FinalizeError, "entrypoint differs"):
                    self.finalize(f"entrypoint-{index}")
        self.run["commands"][0] = original

    def test_rejects_check_run_id_hash_and_path_drift(self):
        cases = (
            ("run-id", "run_id", "20260101T000000Z-000000000000", "run ID differs"),
            ("run-hash", "run_manifest_sha256", "0" * 64, "selected run manifest bytes"),
            ("run-path", "run_manifest_path", "reports/other.json", "selected run manifest"),
        )
        for label, field, value, message in cases:
            with self.subTest(label=label):
                self.write_manifests()
                self.check[field] = value
                self.check_path.write_text(json.dumps(self.check) + "\n")
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    self.finalize("binding-" + label)

    def test_rejects_independent_buildx_observation_tamper(self):
        original = copy.deepcopy(self.check["buildx_state_verification"])
        cases = (
            (
                "missing",
                lambda value: value.pop("buildx_state_verification"),
                "check manifest fields differ",
            ),
            (
                "run-hash",
                lambda value: value["buildx_state_verification"].__setitem__(
                    "run_state_sha256", "0" * 64,
                ),
                "verification differs from the run",
            ),
            (
                "directory",
                lambda value: value["buildx_state_verification"]["directory"].__setitem__(
                    "inode", 999,
                ),
                "verification differs from the run",
            ),
            (
                "inventory",
                lambda value: value["buildx_state_verification"]["inventory"].__setitem__(
                    "sha256", "f" * 64,
                ),
                "verification differs from the run",
            ),
            (
                "time",
                lambda value: value["buildx_state_verification"].__setitem__(
                    "observed_at", "2026-01-01T00:00:15Z",
                ),
                "outside the check window",
            ),
        )
        for label, mutate, message in cases:
            with self.subTest(label=label):
                self.check["buildx_state_verification"] = copy.deepcopy(original)
                mutate(self.check)
                self.write_manifests()
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    self.finalize("buildx-check-" + label)
        self.check["buildx_state_verification"] = original

    def test_rejects_check_command_parameter_drift(self):
        original = copy.deepcopy(self.check["commands"][0])
        cases = (
            ("profile", "--aws-profile=", "other-profile", "AWS policy"),
            ("run", "--run-manifest", "reports/other.json", "bound release pair"),
            ("soak", "--soak-network", "other-network", "soak parameters"),
        )
        for index, (label, option, replacement, message) in enumerate(cases):
            with self.subTest(label=label):
                self.check["commands"][0] = copy.deepcopy(original)
                argv = self.check["commands"][0]["argv"]
                if option.endswith("="):
                    position = next(
                        index for index, value in enumerate(argv)
                        if value.startswith(option)
                    )
                    argv[position] = option + replacement
                else:
                    argv[argv.index(option) + 1] = replacement
                self.write_manifests()
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    self.finalize(f"check-parameter-{index}")
        self.check["commands"][0] = original

    def test_check_command_allows_environment_resolved_aws_binding(self):
        argv = self.check["commands"][0]["argv"]
        for option in (
            "--aws-region", "--aws-profile=", "--expected-account-id",
            "--expected-principal-prefix",
        ):
            if option.endswith("="):
                position = next(
                    item for item, value in enumerate(argv)
                    if value.startswith(option)
                )
                del argv[position]
            else:
                position = argv.index(option)
                del argv[position:position + 2]
        self.write_manifests()
        result = self.finalize("check-env-aws")
        self.assertEqual(result["status"], "passed")

    def test_rejects_aws_policy_outside_both_worm_publishers(self):
        cases = (
            (
                "nondefault-profile",
                lambda manifest: manifest.__setitem__("aws_profile", "release-profile"),
                "profile must be default",
            ),
            (
                "regex-only",
                lambda manifest: manifest["expected_aws_identity"].update({
                    "principal_prefix": None,
                    "principal_regex": (
                        r"arn:aws:sts::123456789012:assumed-role/release/.+"
                    ),
                }),
                "principal regex",
            ),
            (
                "iam-role-prefix",
                lambda manifest: manifest["expected_aws_identity"].update({
                    "principal_prefix": "arn:aws:iam::123456789012:role/release/",
                    "principal_regex": None,
                }),
                "assumed-role principal prefix",
            ),
            (
                "unsupported-partition",
                lambda manifest: manifest["expected_aws_identity"].update({
                    "region": "us-gov-west-1",
                }),
                "region is not supported",
            ),
        )
        for label, mutate, message in cases:
            with self.subTest(label=label):
                original_run = copy.deepcopy(self.run)
                original_check = copy.deepcopy(self.check)
                mutate(self.run)
                mutate(self.check)
                self.write_manifests()
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    self.finalize("bad-worm-policy-" + label)
                self.run = original_run
                self.check = original_check

    def test_rejects_check_command_schema_cwd_and_entrypoint_drift(self):
        original = copy.deepcopy(self.check["commands"][0])
        mutations = (
            (
                "extra-field",
                lambda row: row.__setitem__("environment_overrides", {}),
                "fields differ",
            ),
            (
                "cwd",
                lambda row: row.__setitem__("cwd", "/tmp/forged"),
                "cwd differs",
            ),
            (
                "entrypoint",
                lambda row: row["entrypoint"].__setitem__("mtime_ns", 0),
                "entrypoint differs",
            ),
        )
        for index, (label, mutate, message) in enumerate(mutations):
            with self.subTest(label=label):
                self.check["commands"][0] = copy.deepcopy(original)
                mutate(self.check["commands"][0])
                self.write_manifests()
                with self.assertRaisesRegex(finalizer.FinalizeError, message):
                    self.finalize(f"check-schema-{index}")
        self.check["commands"][0] = original

    def test_rejects_reproduction_command_drift(self):
        self.run["reproduction_commands"][0]["argv"].append("--forged")
        self.check["reproduction_commands"][0]["argv"].append("--forged")
        self.write_manifests()
        with self.assertRaisesRegex(finalizer.FinalizeError, "independently derived"):
            self.finalize("reproduction-drift")

    def test_check_command_accepts_equivalent_absolute_manifest_paths(self):
        argv = self.check["commands"][0]["argv"]
        argv[argv.index("--run-manifest") + 1] = str(self.run_path.resolve())
        argv[argv.index("--output") + 1] = str(
            self.check_path.parent / "aliases" / ".." / self.check_path.name
        )
        self.write_manifests()
        result = self.finalize("absolute-check-paths")
        self.assertEqual(result["status"], "passed")

    def test_check_command_accepts_omitted_default_paths(self):
        defaults = {
            "core": finalizer.CHECK_PATH_DEFAULTS["core-report"],
            "isolation": finalizer.CHECK_PATH_DEFAULTS["isolation-report"],
            "isolation_environment": finalizer.CHECK_PATH_DEFAULTS[
                "isolation-environment-report"
            ],
            "aws": finalizer.CHECK_PATH_DEFAULTS["aws-report"],
            "soak": finalizer.CHECK_PATH_DEFAULTS["soak-report"],
        }
        for name, relative in defaults.items():
            old_path = self.root / self.run["inputs"][name]["path"]
            new_path = self.root / relative
            old_mtime_ns = old_path.stat().st_mtime_ns
            if name == "soak":
                value = json.loads(old_path.read_text())
                value["requested_config"]["output"] = relative
                new_path.write_text(json.dumps(value) + "\n")
                os.utime(new_path, ns=(old_mtime_ns, old_mtime_ns))
                old_path.unlink()
            else:
                old_path.rename(new_path)
            for manifest in (self.run, self.check):
                manifest["inputs"][name].update({
                    "path": relative,
                    "sha256": digest(new_path),
                    "size_bytes": new_path.stat().st_size,
                    "mtime_ns": new_path.stat().st_mtime_ns,
                })
        attestation = json.loads(self.attestation_path.read_text())
        attestation["evidence"]["source"]["verification_path"] = defaults["core"]
        self.attestation_path.write_text(json.dumps(attestation, indent=2) + "\n")
        self.rebind_artifact(finalizer.ENGINE_IMAGE_ATTESTATION_PATH)
        self.refresh_command_contract()
        argv = self.check["commands"][0]["argv"]
        for option in (
            "--core-report", "--isolation-report",
            "--isolation-environment-report", "--aws-report", "--soak-report",
            "--run-manifest", "--output",
        ):
            position = argv.index(option)
            del argv[position:position + 2]
        self.write_manifests()
        result = self.finalize("default-check-paths")
        self.assertEqual(result["status"], "passed")

    def test_custom_run_and_check_paths_are_supported(self):
        self.run_path = self.root / "reports" / "custom" / "run.json"
        self.check_path = self.root / "reports" / "custom" / "check.json"
        self.run_path.parent.mkdir(parents=True)
        related = {
            "run_journal": str(self.run_path.relative_to(self.root)),
            "check_result": str(self.check_path.relative_to(self.root)),
        }
        self.run["related_outputs"] = copy.deepcopy(related)
        self.check["related_outputs"] = copy.deepcopy(related)
        self.refresh_command_contract()
        self.write_manifests()
        result = self.finalize("custom-manifest-paths")
        self.assertEqual(result["status"], "passed")

    def test_rejects_release_manifest_outside_reports(self):
        outside = self.root / "production-release.json"
        outside.write_bytes(self.run_path.read_bytes())
        with self.assertRaisesRegex(finalizer.FinalizeError, "outside reports"):
            finalizer.finalize(
                outside,
                self.check_path,
                self.root / "reports" / "releases" / "outside-manifest",
                self.documents,
                root=self.root,
                inspector=self.inspector,
                saver=self.saver,
            )

    def test_nonfinite_exponent_is_rejected(self):
        raw = self.run_path.read_text().rstrip()
        self.run_path.write_text(raw[:-1] + ',"overflow":1e9999}\n')
        with self.assertRaisesRegex(finalizer.FinalizeError, "non-finite JSON number"):
            self.finalize("nonfinite")

    def test_refuses_to_overwrite_archive(self):
        output = self.root / "reports" / "releases" / "existing"
        output.mkdir(parents=True)
        with self.assertRaisesRegex(finalizer.FinalizeError, "already exists"):
            self.finalize("existing")

    def test_publish_collision_preserves_foreign_output_and_staging(self):
        output = self.root / "reports" / "releases" / "collision"
        original = finalizer._renameat2_noreplace

        def collide(source_directory, source, target_directory, target):
            foreign = Path(f"/proc/self/fd/{target_directory}") / target
            foreign.mkdir()
            (foreign / "owner.txt").write_text("foreign\n")
            return original(
                source_directory, source, target_directory, target,
            )

        with mock.patch.object(
            finalizer, "_renameat2_noreplace", side_effect=collide,
        ), self.assertRaisesRegex(finalizer.FinalizeError, "already exists"):
            self.finalize("collision")
        self.assertEqual((output / "owner.txt").read_text(), "foreign\n")
        residues = list(output.parent.glob(".collision.*.staging"))
        self.assertEqual(len(residues), 1)
        self.assertTrue((residues[0] / "SHA256SUMS").is_file())

    def test_parent_swap_fails_closed_and_preserves_both_directories(self):
        parent = self.root / "reports" / "releases"
        displaced = self.root / "reports" / "releases-displaced"
        swapped = False

        def saver(image_id, path):
            nonlocal swapped
            self.saver(image_id, path)
            if not swapped:
                parent.rename(displaced)
                parent.mkdir()
                (parent / "foreign.txt").write_text("foreign\n")
                swapped = True

        with self.assertRaisesRegex(
            finalizer.FinalizeError, "parent identity changed",
        ):
            finalizer.finalize(
                self.run_path,
                self.check_path,
                parent / "parent-swap",
                self.documents,
                root=self.root,
                inspector=self.inspector,
                saver=saver,
                semantic_revalidator=self.semantic_revalidator,
            )
        self.assertEqual((parent / "foreign.txt").read_text(), "foreign\n")
        residues = list(displaced.glob(".parent-swap.*.staging"))
        self.assertEqual(len(residues), 1)
        self.assertTrue((residues[0] / "SHA256SUMS").is_file())

    def test_post_publish_replacement_is_rejected_and_never_removed(self):
        output = self.root / "reports" / "releases" / "post-replace"
        preserved = output.parent / "owned-archive-preserved"
        original = finalizer._renameat2_noreplace

        def replace_after_publish(
            source_directory, source, target_directory, target,
        ):
            original(source_directory, source, target_directory, target)
            os.rename(
                target, preserved.name,
                src_dir_fd=target_directory, dst_dir_fd=target_directory,
            )
            replacement = Path(f"/proc/self/fd/{target_directory}") / target
            replacement.write_text("foreign replacement\n")

        with mock.patch.object(
            finalizer, "_renameat2_noreplace",
            side_effect=replace_after_publish,
        ), self.assertRaisesRegex(
            finalizer.FinalizeError, "published release archive identity differs",
        ):
            self.finalize("post-replace")
        self.assertEqual(output.read_text(), "foreign replacement\n")
        self.assertTrue((preserved / "SHA256SUMS").is_file())

    def test_rejects_output_outside_release_archive_root(self):
        with self.assertRaisesRegex(finalizer.FinalizeError, "must be inside"):
            finalizer.finalize(
                self.run_path,
                self.check_path,
                self.root / "outside",
                root=self.root,
                inspector=self.inspector,
                saver=self.saver,
            )

    def test_duplicate_json_key_is_rejected(self):
        self.run_path.write_text('{"schema":"one","schema":"two"}\n')
        with self.assertRaisesRegex(finalizer.FinalizeError, "duplicate JSON key"):
            self.finalize("duplicate")


class DockerSaveSignalBoundaryTests(unittest.TestCase):
    def test_restore_mask_termination_reaps_group_and_retains_partial_archive(self):
        real_popen = subprocess.Popen
        for signum in (signal.SIGHUP, signal.SIGQUIT):
            with self.subTest(signal=signal.Signals(signum).name):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    leader_path = root / "leader.pid"
                    child_path = root / "child.pid"
                    destination = root / "image.tar.gz"
                    script = (
                        "import os,pathlib,subprocess,sys,time;"
                        "child=subprocess.Popen(['/bin/sleep','300']);"
                        "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()));"
                        "pathlib.Path(sys.argv[2]).write_text(str(child.pid));"
                        "time.sleep(300)"
                    )

                    def launch(_argv, **kwargs):
                        kwargs.pop("preexec_fn", None)
                        return real_popen(
                            ["/usr/bin/python3", "-c", script,
                             str(leader_path), str(child_path)],
                            **kwargs,
                        )

                    def mask(how, _signals):
                        if how == signal.SIG_BLOCK:
                            return set()
                        raise finalizer.FinalizeTermination(
                            f"finalizer terminated by {signal.Signals(signum).name}"
                        )

                    with mock.patch.object(
                        finalizer.subprocess, "Popen", side_effect=launch,
                    ), mock.patch.object(
                        finalizer.signal, "pthread_sigmask", side_effect=mask,
                    ):
                        with self.assertRaises(finalizer.FinalizeTermination):
                            finalizer.docker_save_gzip(
                                "sha256:" + "a" * 64, destination,
                            )
                    self.assertTrue(destination.is_file())
                    pids = [
                        int(path.read_text())
                        for path in (leader_path, child_path) if path.exists()
                    ]
                    deadline = time.monotonic() + 3
                    while pids and time.monotonic() < deadline:
                        live = []
                        for pid in pids:
                            try:
                                os.kill(pid, 0)
                            except ProcessLookupError:
                                continue
                            live.append(pid)
                        pids = live
                        if pids:
                            time.sleep(0.02)
                    self.assertEqual(
                        pids, [], "docker save child survived mask restore",
                    )

    def test_failure_never_unlinks_a_same_uid_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "image.tar.gz"

            def replace_then_fail(*_args, **_kwargs):
                destination.unlink()
                destination.write_text("attacker replacement")
                raise RuntimeError("simulated spawn failure")

            with mock.patch.object(
                finalizer.subprocess, "Popen", side_effect=replace_then_fail,
            ):
                with self.assertRaisesRegex(RuntimeError, "spawn failure"):
                    finalizer.docker_save_gzip(
                        "sha256:" + "a" * 64, destination,
                    )
            self.assertEqual(destination.read_text(), "attacker replacement")


if __name__ == "__main__":
    unittest.main()

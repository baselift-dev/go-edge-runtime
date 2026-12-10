#!/usr/bin/env python3
"""Direct fail-closed tests for the engine cache and stock diagnostic helper."""

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
PACKAGE_PATH = ROOT / "engine" / "package.py"
INSTALL_PATH = ROOT / "scripts" / "install_denort.sh"
GO_WRAPPER_PATH = ROOT / "scripts" / "go_with_engine_pins.sh"
BUILD_ENGINE_PATH = ROOT / "scripts" / "build_engine.sh"


def load_package_module():
    spec = importlib.util.spec_from_file_location("go_edge_engine_package", PACKAGE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


PACKAGE = load_package_module()


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class EnginePackageCheckTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.cache = Path(self.temporary.name) / "cache"
        self.directory = self.cache / "dl" / "release" / f"v{PACKAGE.ENGINE_VERSION}"
        self.directory.mkdir(parents=True)
        machine = subprocess.check_output(["uname", "-m"], text=True).strip()
        self.target = machine + "-unknown-linux-gnu"
        self.archive = self.directory / f"denort-{self.target}.zip"
        self.write_archive(b"current engine fixture")
        (self.cache / "deno").write_bytes(b"current cli fixture")
        self.manifest = {
            "schema": 1,
            "engine": "deno",
            "version": PACKAGE.ENGINE_VERSION,
            "target": self.target,
            "capabilities": copy.deepcopy(PACKAGE.CAPABILITIES),
            "archive": self.archive.name,
            "archive_sha256": digest(self.archive),
            "denort_sha256": PACKAGE.archive_binary_sha(self.archive),
            "deno_cli_sha256": digest(self.cache / "deno"),
            "source_tar_sha256": PACKAGE.SOURCE_SHA,
            "patch_sha256": digest(ROOT / "engine" / "deno-inspector.patch"),
            "native_frame_patch_sha256": digest(ROOT / "engine" / "deno-native-frame.patch"),
            "toolchain_image": "sha256:" + "a" * 64,
            "build_inputs_sha256": PACKAGE.inputs(),
            "build_flags": copy.deepcopy(PACKAGE.BUILD_FLAGS),
        }

    def tearDown(self):
        self.temporary.cleanup()

    def write_archive(self, contents):
        with zipfile.ZipFile(self.archive, "w") as output:
            output.writestr("denort", contents)

    def check(self):
        (self.directory / "go-edge-engine.json").write_text(
            json.dumps(self.manifest, sort_keys=True) + "\n"
        )
        return subprocess.run(
            [sys.executable, str(PACKAGE_PATH), "check", "--cache", str(self.cache)],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def assert_rejected(self):
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_current_exact_manifest_is_accepted(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_wrong_capability_is_rejected(self):
        self.manifest["capabilities"][0] = "standalone-inspector-v4"
        self.assert_rejected()

    def test_non_immutable_builder_identity_is_rejected(self):
        self.manifest["toolchain_image"] = "go-edge-denort-builder:local"
        self.assert_rejected()

    def test_build_flag_types_are_exact(self):
        for key, replacement in (
            ("release_lto", 0),
            ("codegen_units", 16.0),
            ("incremental", 0),
            ("jobs", 2.0),
        ):
            with self.subTest(key=key):
                original = self.manifest["build_flags"][key]
                self.manifest["build_flags"][key] = replacement
                self.assert_rejected()
                self.manifest["build_flags"][key] = original

    def test_missing_build_input_is_rejected(self):
        key = sorted(self.manifest["build_inputs_sha256"])[0]
        del self.manifest["build_inputs_sha256"][key]
        self.assert_rejected()

    def test_self_consistent_forged_patch_claim_is_rejected(self):
        forged = "0" * 64
        self.manifest["patch_sha256"] = forged
        self.manifest["build_inputs_sha256"]["engine/deno-inspector.patch"] = forged
        self.assert_rejected()

    def test_self_consistent_forged_native_frame_patch_claim_is_rejected(self):
        forged = "0" * 64
        self.manifest["native_frame_patch_sha256"] = forged
        self.manifest["build_inputs_sha256"]["engine/deno-native-frame.patch"] = forged
        self.assert_rejected()

    def test_archive_replacement_with_one_updated_hash_is_rejected(self):
        self.write_archive(b"old engine fixture")
        self.manifest["archive_sha256"] = digest(self.archive)
        self.assert_rejected()

    def test_self_consistent_archive_relabel_is_unsigned_manifest_boundary(self):
        """The runtime built-in v5 digest, not this unsigned manifest, rejects relabeling."""
        self.write_archive(b"old engine fixture")
        self.manifest["archive_sha256"] = digest(self.archive)
        self.manifest["denort_sha256"] = PACKAGE.archive_binary_sha(self.archive)
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_v5_patch_keeps_control_socket_private_before_worker_start(self):
        patch = (ROOT / "engine" / "deno-inspector.patch").read_text()
        self.assertIn("diff --git a/cli/main.rs", patch)
        self.assertIn("diff --git a/cli/mainrt.rs", patch)
        self.assertGreaterEqual(patch.count("go_edge_inspector_secure_process()"), 3)
        self.assertIn("PR_SET_DUMPABLE", patch)
        self.assertIn("PR_GET_DUMPABLE", patch)
        self.assertIn("PR_SET_NO_NEW_PRIVS", patch)
        self.assertIn("PR_GET_NO_NEW_PRIVS", patch)
        self.assertIn("/proc/sys/fs/suid_dumpable", patch)
        self.assertIn("libc::setgroups", patch)
        self.assertIn("libc::setresgid", patch)
        self.assertIn("libc::setresuid", patch)
        self.assertIn("go_edge_no_capabilities", patch)
        self.assertIn("libc::SOCK_SEQPACKET", patch)
        self.assertIn("libc::getpeername", patch)
        self.assertGreaterEqual(patch.count("std::env::remove_var(name);"), 2)
        self.assertIn("go_edge_inspector_control_is_installed()", patch)
        self.assertIn("FD_CLOEXEC", patch)
        self.assertIn("diff --git a/cli/args/mod.rs", patch)
        self.assertIn("GO_EDGE_ENGINE_INSPECT_MAIN", patch)
        self.assertIn("GO_EDGE_INSPECTOR_PROTOCOL v5", patch)
        manager = (ROOT / "internal" / "runtime" / "manager.go").read_text()
        control = (ROOT / "internal" / "runtime" / "inspector_control_linux.go").read_text()
        self.assertIn("newInspectorControlSocketpair()", manager)
        self.assertNotIn("inspectorControlRead, inspectorControlWrite, err = os.Pipe()", manager)
        self.assertIn("unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC", control)

    def test_runtime_init_hook_is_owned_by_the_ordered_runtime_patch(self):
        inspector = (ROOT / "engine" / "deno-inspector.patch").read_text()
        runtime_init = (ROOT / "engine" / "deno-runtime-init.patch").read_text()
        build = BUILD_ENGINE_PATH.read_text()
        hook = "+    self.js_runtime.install_go_edge_runtime_init();"
        self.assertNotIn(hook, inspector)
        self.assertEqual(runtime_init.count(hook), 1)
        self.assertLess(
            build.index('apply "$PWD/engine/deno-inspector.patch"'),
            build.index('apply "$PWD/engine/deno-runtime-init.patch"'),
        )

    def test_builder_id_is_resolved_once_and_reused_for_build_and_manifest(self):
        build = BUILD_ENGINE_PATH.read_text()
        self.assertIn(
            'builder_id="$("${docker_cli[@]}" image inspect "$builder_ref"',
            build,
        )
        self.assertIn('"$builder_id" bash /build-engine.sh', build)
        self.assertIn('--builder "$builder_id"', build)
        self.assertNotIn(
            'go-edge-denort-builder:local bash /build-engine.sh', build,
        )

    def test_package_requires_and_records_immutable_builder_id(self):
        binaries = Path(self.temporary.name) / "binaries"
        source = Path(self.temporary.name) / "source"
        binaries.mkdir()
        source.mkdir()
        (binaries / "denort").write_bytes(b"standalone")
        (binaries / "deno").write_bytes(b"cli")
        (source / "LICENSE.md").write_text("license\n")
        base = [
            sys.executable, str(PACKAGE_PATH), "package",
            "--cache", str(self.cache), "--binaries", str(binaries),
            "--source", str(source),
        ]
        rejected = subprocess.run(
            [*base, "--builder", "go-edge-denort-builder:local"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("complete immutable sha256 image ID", rejected.stderr)

        builder = "sha256:" + "b" * 64
        accepted = subprocess.run(
            [*base, "--builder", builder],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
        manifest = json.loads(
            (self.directory / "go-edge-engine.json").read_text()
        )
        self.assertEqual(manifest["toolchain_image"], builder)

    def test_formal_go_wrapper_injects_both_engine_pins(self):
        fake_go = Path(self.temporary.name) / "go-real"
        fake_go.write_text(
            "#!/bin/sh\n"
            "printf 'require-pins=%s\\n' \"${GO_EDGE_TEST_REQUIRE_ENGINE_PINS:-}\"\n"
            "printf 'arg=%s\\n' \"$@\"\n"
        )
        fake_go.chmod(fake_go.stat().st_mode | stat.S_IXUSR)
        environment = os.environ.copy()
        environment["DENO_COMPILE_CACHE"] = str(self.cache)
        environment["GO_EDGE_REAL_GO"] = str(fake_go)
        result = subprocess.run(
            ["sh", str(GO_WRAPPER_PATH), "test", "./internal/runtime"],
            cwd=ROOT,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("require-pins=1", result.stdout)
        self.assertIn("builtInspectorArchiveSHA256=", result.stdout)
        self.assertIn("builtInspectorCLISHA256=", result.stdout)
        dockerfile = (ROOT / "Dockerfile").read_text()
        self.assertIn("mv /usr/local/go/bin/go /usr/local/go/bin/go-real", dockerfile)
        self.assertIn("COPY scripts/go_with_engine_pins.sh /usr/local/go/bin/go", dockerfile)


class StockDenortDiagnosticTests(unittest.TestCase):
    def run_script(self, *arguments, env=None):
        return subprocess.run(
            ["bash", str(INSTALL_PATH), *arguments],
            cwd=ROOT,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_ordinary_invocation_fails_closed_before_download(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 64)
        self.assertIn("Refusing stock denort installation", result.stderr)
        self.assertIn("scripts/build_engine.sh", result.stderr)

    def test_help_labels_stock_archive_as_diagnostic_only(self):
        result = self.run_script("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("diagnostic", result.stdout)
        self.assertIn("cannot provide", result.stdout)

    def test_diagnostic_mode_refuses_production_cache_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "deno-compile-cache" / "dl" / "release" / "v2.1.4"
            result = self.run_script("--diagnostic-stock", "x86_64", str(target))
        self.assertEqual(result.returncode, 64)
        self.assertIn("production engine cache", result.stderr)

    def test_explicit_diagnostic_uses_incompatible_layout_and_marker(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            fake_bin = base / "bin"
            destination = base / "diagnostics"
            fake_bin.mkdir()
            curl = fake_bin / "curl"
            curl.write_text(
                "#!/usr/bin/env bash\n"
                "set -eu\n"
                "while (($#)); do\n"
                "  if [[ $1 == --output ]]; then shift; printf stock-fixture > \"$1\"; exit 0; fi\n"
                "  shift\n"
                "done\n"
                "exit 2\n"
            )
            sha256sum = fake_bin / "sha256sum"
            sha256sum.write_text("#!/usr/bin/env bash\ncat >/dev/null\n")
            curl.chmod(curl.stat().st_mode | stat.S_IXUSR)
            sha256sum.chmod(sha256sum.stat().st_mode | stat.S_IXUSR)
            environment = os.environ.copy()
            environment["PATH"] = str(fake_bin) + os.pathsep + environment["PATH"]
            result = self.run_script(
                "--diagnostic-stock", "x86_64", str(destination), env=environment
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue((destination / "UNSUPPORTED.txt").is_file())
            self.assertTrue(
                (destination / "UNSUPPORTED-stock-denort-x86_64-unknown-linux-gnu.zip").is_file()
            )
            self.assertFalse((destination / "go-edge-engine.json").exists())
            self.assertFalse((destination / "dl").exists())


if __name__ == "__main__":
    unittest.main()

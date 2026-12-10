import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from scripts import release_host_runtime as runtime


ROOT = Path(__file__).resolve().parents[1]


class ReleaseHostRuntimeTests(unittest.TestCase):
    def test_buildx_path_derivation_matches_fixed_vector(self):
        run_id = "20260101T000000Z-012345abcdef"
        expected = (
            ROOT / "reports"
            / ".go-edge-buildx-20260101T000000Z-012345abcdef-"
            "235828d9cb0d3720027a9272b396fda24646b1260067afde7d2e19edca335fd2"
        )
        self.assertEqual(runtime.buildx_config_path(ROOT, run_id), expected)

    def test_formal_closure_entrypoints_require_the_isolated_launcher(self):
        launcher = ROOT / runtime.LAUNCHER_RELATIVE
        entrypoints = (
            "scripts/production_release_gate.py",
            "scripts/finalize_production_release.py",
            "scripts/offline_release_smoke.py",
            "scripts/publish_release_worm.py",
            "scripts/release_cleanup_sidecar.py",
            "scripts/publish_cleanup_worm.py",
        )
        for relative in entrypoints:
            with self.subTest(entrypoint=relative):
                direct = subprocess.run(
                    [str(runtime.PYTHON_SELECTOR), str(ROOT / relative), "--help"],
                    cwd=ROOT, text=True, capture_output=True, check=False,
                )
                self.assertNotEqual(direct.returncode, 0)
                self.assertIn(
                    "formal release must be started", direct.stderr,
                )
                launcher_argv = [str(launcher)]
                if relative == "scripts/offline_release_smoke.py":
                    launcher_argv.extend([
                        "--docker-host", "unix:///tmp/formal-offline.sock",
                    ])
                launched = subprocess.run(
                    [*launcher_argv, str(ROOT / relative), "--help"],
                    cwd=ROOT, text=True, capture_output=True, check=False,
                )
                self.assertEqual(
                    launched.returncode, 0,
                    launched.stdout + launched.stderr,
                )

    def test_correct_markers_cannot_authorize_hostile_pythonpath_before_import(self):
        entrypoints = (
            "scripts/production_release_gate.py",
            "scripts/finalize_production_release.py",
            "scripts/offline_release_smoke.py",
            "scripts/publish_release_worm.py",
            "scripts/release_cleanup_sidecar.py",
            "scripts/publish_cleanup_worm.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            attack_root = Path(directory)
            sentinel = attack_root / "imported-before-guard"
            package = attack_root / "scripts"
            package.mkdir()
            (package / "__init__.py").write_text(
                "import os, pathlib\n"
                f"pathlib.Path({str(sentinel)!r}).write_text('executed')\n"
                "os._exit(73)\n"
            )
            hostile = runtime.base_environment(
                ROOT, "us-east-1", "default",
            )
            hostile["PYTHONPATH"] = str(attack_root)
            for relative in entrypoints:
                with self.subTest(entrypoint=relative):
                    sentinel.unlink(missing_ok=True)
                    result = subprocess.run(
                        [*runtime.LAUNCHER_ARGV, str(ROOT / relative), "--help"],
                        cwd=ROOT, env=hostile, text=True, capture_output=True,
                        check=False,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotEqual(result.returncode, 73)
                    self.assertIn(
                        "formal release must be started", result.stderr,
                    )
                    self.assertFalse(
                        sentinel.exists(),
                        f"{relative} imported attacker-controlled package before guard",
                    )

    def test_launcher_ignores_timestamp_valid_malicious_pyc(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = root / "scripts"
            scripts.mkdir()
            launcher = scripts / "release_python.sh"
            shutil.copy2(ROOT / runtime.LAUNCHER_RELATIVE, launcher)
            launcher.chmod(0o755)
            victim = root / "victim.py"
            evil = 'VALUE="EVIL"\n'
            safe = 'VALUE="SAFE"\n'
            self.assertEqual(len(evil), len(safe))
            victim.write_text(evil)
            fixed_ns = 1_700_000_000_000_000_000
            os.utime(victim, ns=(fixed_ns, fixed_ns))
            pyc = root / "__pycache__" / (
                f"victim.{sys.implementation.cache_tag}.pyc"
            )
            pyc.parent.mkdir()
            py_compile.compile(
                str(victim), cfile=str(pyc), doraise=True,
                invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP,
            )
            victim.write_text(safe)
            os.utime(victim, ns=(fixed_ns, fixed_ns))
            driver = root / "driver.py"
            driver.write_text("import victim; print(victim.VALUE)\n")
            direct_env = {
                "PATH": runtime.FIXED_PATH,
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONNOUSERSITE": "1",
            }
            direct = subprocess.run(
                [str(runtime.PYTHON_SELECTOR), "-B", "-s", str(driver)],
                cwd=root, env=direct_env, text=True, capture_output=True,
                check=True,
            )
            isolated = subprocess.run(
                [str(launcher), str(driver)], cwd=root, text=True,
                capture_output=True, check=True,
            )
            self.assertEqual(direct.stdout.strip(), "EVIL")
            self.assertEqual(isolated.stdout.strip(), "SAFE")

    def test_launcher_clears_bash_python_docker_plugin_and_loader_ambient(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sentinel = root / "bash-env-ran"
            bash_env = root / "bash-env"
            bash_env.write_text(f"touch {sentinel}\nexit 99\n")
            fake_bin = root / "bin"
            fake_bin.mkdir()
            (fake_bin / "docker").write_text("#!/bin/sh\nexit 99\n")
            (fake_bin / "docker").chmod(0o755)
            attack = os.environ.copy()
            attack.update({
                "BASH_ENV": str(bash_env), "PATH": str(fake_bin),
                "PYTHONHOME": str(root), "PYTHONPATH": str(root),
                "DOCKER_HOST": "tcp://127.0.0.1:1",
                "DOCKER_CONTEXT": "evil", "DOCKER_CONFIG": str(root),
                "DOCKER_CLI_PLUGIN_EXTRA_DIRS": str(root),
                "DOCKER_BUILDKIT": "0", "BUILDX_CONFIG": str(root),
                "BUILDX_BUILDER": "attacker", "BUILDKIT_HOST": "tcp://evil",
                "COMPOSE_FILE": str(root / "evil.yaml"),
                "LD_LIBRARY_PATH": str(root), "XDG_CONFIG_HOME": str(root),
                "HTTPS_PROXY": "http://127.0.0.1:2",
            })
            result = subprocess.run(
                [str(ROOT / runtime.LAUNCHER_RELATIVE), "-c",
                 "import json,os;print(json.dumps(dict(os.environ),sort_keys=True))"],
                cwd=ROOT, env=attack, text=True, capture_output=True,
                check=True,
            )
            self.assertFalse(sentinel.exists())
            observed = json.loads(result.stdout)
            self.assertEqual(observed["PATH"], runtime.FIXED_PATH)
            self.assertEqual(observed["HOME"], str(runtime.DOCKER_CONFIG))
            self.assertEqual(observed["DOCKER_HOST"], runtime.DOCKER_HOST)
            for name in attack:
                if (name in runtime.FORBIDDEN_EXACT
                        or name.startswith(runtime.FORBIDDEN_PREFIXES)
                        or name.casefold() in runtime.PROXY_NAMES):
                    self.assertNotIn(name, observed)

    def test_static_launcher_blocks_preload_and_audit_constructors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "attack.c"
            library = root / "attack.so"
            sentinel = root / "constructor-ran"
            for variable, audit_definition in (
                ("LD_PRELOAD", ""),
                (
                    "LD_AUDIT",
                    "#include <link.h>\n"
                    "unsigned int la_version(unsigned int value) { "
                    "return LAV_CURRENT; }\n",
                ),
            ):
                with self.subTest(variable=variable):
                    source.write_text(
                        "#define _GNU_SOURCE\n#include <fcntl.h>\n#include <stdlib.h>\n"
                        "#include <unistd.h>\n" + audit_definition
                        + "__attribute__((constructor)) static void hit(void) {\n"
                        "  const char *path = getenv(\"SENTINEL\");\n"
                        "  if (path) { int fd=open(path,O_WRONLY|O_CREAT|O_TRUNC,0600); "
                        "if (fd>=0) { write(fd,\"hit\",3); close(fd); } }\n}\n"
                    )
                    subprocess.run(
                        ["/usr/bin/gcc", "-shared", "-fPIC", "-o",
                         str(library), str(source)],
                        check=True, text=True, capture_output=True,
                    )
                    hostile = os.environ.copy()
                    hostile.update({variable: str(library), "SENTINEL": str(sentinel)})
                    direct = subprocess.run(
                        [str(runtime.PYTHON_SELECTOR), "-c", "pass"],
                        env=hostile, check=False, text=True, capture_output=True,
                    )
                    self.assertEqual(direct.returncode, 0, direct.stderr)
                    self.assertEqual(sentinel.read_text(), "hit")
                    sentinel.unlink()
                    launched = subprocess.run(
                        [str(ROOT / runtime.LAUNCHER_RELATIVE), "-c", "pass"],
                        cwd=ROOT, env=hostile, check=False,
                        text=True, capture_output=True,
                    )
                    self.assertEqual(
                        launched.returncode, 0,
                        launched.stdout + launched.stderr,
                    )
                    self.assertFalse(
                        sentinel.exists(),
                        f"{variable} constructor ran before launcher isolation",
                    )

    def test_static_launcher_rebuild_is_byte_identical(self):
        launcher = runtime.project_launcher(ROOT)
        self.assertFalse(launcher["static_elf"]["pt_interp"])
        self.assertFalse(launcher["static_elf"]["pt_dynamic"])
        self.assertFalse(launcher["static_elf"]["dt_needed"])
        rebuilt = runtime.launcher_rebuild_attestation(ROOT, launcher)
        self.assertTrue(rebuilt["byte_equal"])
        self.assertEqual(rebuilt["binary_sha256"], launcher["sha256"])
        self.assertEqual(
            rebuilt["source_sha256"], launcher["source"]["sha256"],
        )

    def test_step_environment_is_an_exact_allowlist_and_records_removals(self):
        inherited = {
            "PATH": "/tmp/fake", "DOCKER_HOST": "tcp://evil",
            "DOCKER_CONTEXT": "evil", "LD_PRELOAD": "/tmp/evil.so",
            "PYTHONPATH": "/tmp/evil", "HTTPS_PROXY": "http://evil",
        }
        environment, record = runtime.step_environment(
            ROOT, "us-east-1", "default", {"RUN_BENCHMARK": "1"},
            inherited=inherited,
        )
        self.assertEqual(environment["PATH"], runtime.FIXED_PATH)
        self.assertEqual(environment["DOCKER_HOST"], runtime.DOCKER_HOST)
        self.assertNotIn("DOCKER_CONTEXT", environment)
        self.assertNotIn("LD_PRELOAD", environment)
        self.assertNotIn("PYTHONPATH", environment)
        self.assertNotIn("HTTPS_PROXY", environment)
        self.assertEqual(
            record["removed_from_parent"],
            ["DOCKER_CONTEXT", "HTTPS_PROXY", "LD_PRELOAD", "PYTHONPATH"],
        )
        runtime.validate_step_environment(
            record, ROOT, "us-east-1", "default", {"RUN_BENCHMARK": "1"},
        )

        run_id = "20260101T000000Z-012345abcdef"
        core = runtime.core_step_overrides(ROOT, run_id)
        core_environment, core_record = runtime.step_environment(
            ROOT, "us-east-1", "default", core, inherited=inherited,
        )
        self.assertEqual(core_environment["BUILDX_BUILDER"], "default")
        self.assertEqual(
            core_environment["BUILDX_CONFIG"],
            str(runtime.buildx_config_path(ROOT, run_id)),
        )
        runtime.validate_step_environment(
            core_record, ROOT, "us-east-1", "default", core,
        )

    def test_step_environment_rejects_unbound_buildx_overrides(self):
        valid = runtime.core_step_overrides(
            ROOT, "20260101T000000Z-012345abcdef",
        )
        invalid = (
            {"BUILDX_CONFIG": valid["BUILDX_CONFIG"]},
            {"BUILDX_BUILDER": "default"},
            {**valid, "BUILDX_BUILDER": "remote"},
            {**valid, "BUILDX_CONFIG": "/tmp/attacker"},
            {**valid, "BUILDX_CONFIG": valid["BUILDX_CONFIG"] + "/child"},
            {**valid, "BUILDKIT_HOST": "tcp://attacker"},
        )
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                with self.assertRaises(runtime.RuntimeTrustError):
                    runtime.step_environment(
                        ROOT, "us-east-1", "default", overrides,
                        inherited={},
                    )

    def test_project_launcher_rejects_a_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            target = root / "target"
            target.write_text("#!/bin/sh\n")
            target.chmod(0o755)
            (root / runtime.LAUNCHER_SOURCE_RELATIVE).write_text(
                "package main\n",
            )
            (root / runtime.LAUNCHER_RELATIVE).symlink_to(target)
            with self.assertRaisesRegex(
                runtime.RuntimeTrustError, "symlinked|displaced",
            ):
                runtime.project_launcher(root)

    def test_docker_runtime_rejects_an_alternate_compose_plugin(self):
        info = {
            "ID": "daemon", "Name": "host", "ServerVersion": "25.0.8",
            "ClientInfo": {
                "Version": "25.0.8", "Context": "default",
                "Plugins": [{
                    "Name": "compose", "Path": "/tmp/fake-compose",
                    "Version": "v9", "SchemaVersion": "0.1.0",
                    "Vendor": "attacker",
                }, {
                    "Name": "buildx", "Path": str(runtime.BUILDX_PLUGIN),
                    "Version": "v0.35.0", "SchemaVersion": "0.1.0",
                    "Vendor": "Docker Inc.",
                }],
            },
        }
        version = {
            "Client": {
                "Version": "25.0.8", "ApiVersion": "1.44",
                "DefaultAPIVersion": "1.44", "Context": "default",
            },
            "Server": {"Version": "25.0.8", "ApiVersion": "1.44"},
        }

        def runner(argv, **_kwargs):
            value = info if "info" in argv else version
            return SimpleNamespace(
                returncode=0, stdout=json.dumps(value), stderr="",
            )

        with self.assertRaisesRegex(
            runtime.RuntimeTrustError, "Compose plugin path differs",
        ):
            runtime.docker_runtime(runner)

    def test_docker_runtime_binds_unique_buildx_plugin(self):
        compose = {
            "Name": "compose", "Path": str(runtime.COMPOSE_PLUGIN),
            "Version": "v5.3.1", "SchemaVersion": "0.1.0",
            "Vendor": "Docker Inc.",
        }
        valid_buildx = {
            "Name": "buildx", "Path": str(runtime.BUILDX_PLUGIN),
            "Version": "v0.35.0", "SchemaVersion": "0.1.0",
            "Vendor": "Docker Inc.",
        }
        version = {
            "Client": {
                "Version": "25.0.8", "ApiVersion": "1.44",
                "DefaultAPIVersion": "1.44", "Context": "default",
            },
            "Server": {"Version": "25.0.8", "ApiVersion": "1.44"},
        }

        def invoke(plugins):
            info = {
                "ID": "daemon", "Name": "host", "ServerVersion": "25.0.8",
                "ClientInfo": {
                    "Version": "25.0.8", "Context": "default",
                    "Plugins": plugins,
                },
            }

            def runner(argv, **_kwargs):
                value = info if "info" in argv else version
                return SimpleNamespace(
                    returncode=0, stdout=json.dumps(value), stderr="",
                )

            return runtime.docker_runtime(runner)

        observed = invoke([compose, valid_buildx])
        self.assertEqual(observed["buildx"]["path"], str(runtime.BUILDX_PLUGIN))
        self.assertEqual(
            observed["buildx_plugin"]["target"]["sha256"],
            runtime.sha256_file(runtime.BUILDX_PLUGIN.resolve()),
        )
        cases = (
            ([compose], "exactly one Buildx"),
            ([compose, valid_buildx, dict(valid_buildx)], "exactly one Buildx"),
            ([compose, {**valid_buildx, "Path": "/tmp/fake-buildx"}], "path differs"),
            ([compose, {**valid_buildx, "Version": ""}], "version is missing"),
            ([compose, {**valid_buildx, "Version": 1}], "version is missing"),
        )
        for plugins, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(runtime.RuntimeTrustError, message):
                    invoke(plugins)


if __name__ == "__main__":
    unittest.main()

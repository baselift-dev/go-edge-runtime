#!/usr/bin/env python3
"""Contract tests for the final verification manifest image inventory."""

import contextlib
import copy
import io
import json
import ast
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parent))
import verification_manifest as manifest
import finalize_production_release
import production_release_gate
import release_soak


IMAGE_ID = "sha256:" + "a" * 64


class VerificationManifestImageContractTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "verification.json"
        self.value = {
            "schema_version": 2,
            "status": "passed",
            "stage": "complete",
            "required_stages": ["setup"],
            "completed": {"setup": {"artifacts": {}}},
            "source_sha256": {},
            "source_snapshot_sha256": manifest.snapshot_digest({}),
            "images": {
                name: {"ref": f"example/{name}:candidate", "id": IMAGE_ID}
                for name in manifest.REQUIRED_IMAGE_NAMES
            },
        }

    def check(self, value):
        self.path.write_text(json.dumps(value) + "\n")
        with (
            mock.patch.object(manifest, "PATH", self.path),
            mock.patch.object(manifest, "validate", return_value=None),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            return manifest.main(["verification_manifest.py", "check"])

    def source_fixture(self):
        root = Path(self.temporary.name) / "source"
        for name in (
            "go.mod", "go.sum", "Dockerfile", ".dockerignore",
            "compose.yaml", *manifest.STABLE_RELEASE_DOCUMENTS,
        ):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name + "\n")
        return root

    def test_sources_bind_exact_stable_documents_without_scanning_docs(self):
        self.assertEqual(manifest.STABLE_RELEASE_DOCUMENTS, (
            "docs/PRODUCTION_RELEASE_GATE.md",
            "docs/COMPATIBILITY.md",
            "docs/MULTI_TENANT_ISOLATION.md",
            "docs/S3_AWS_MATRIX.md",
        ))
        root = self.source_fixture()
        extra = root / "docs" / "generated-draft.md"
        extra.write_text("must remain outside the release snapshot\n")
        values = manifest.sources(root)
        self.assertTrue(set(manifest.STABLE_RELEASE_DOCUMENTS) <= set(values))
        self.assertNotIn("docs/generated-draft.md", values)

    def test_sources_reject_missing_stable_document(self):
        root = self.source_fixture()
        (root / manifest.STABLE_RELEASE_DOCUMENTS[0]).unlink()
        with self.assertRaisesRegex(RuntimeError, "source inputs are missing"):
            manifest.sources(root)

    def test_release_components_share_the_canonical_source_inventory(self):
        root = self.source_fixture()
        expected = manifest.sources(root)
        inventories = {
            "production gate": production_release_gate.source_content_hashes(
                production_release_gate.source_snapshot(root),
            ),
            "release soak": release_soak.source_snapshot(root),
            "finalizer": finalize_production_release.source_content_hashes(
                finalize_production_release.canonical_source_inventory(root),
            ),
        }
        for label, actual in inventories.items():
            with self.subTest(component=label):
                self.assertEqual(actual, expected)

    def test_validation_rejects_stable_document_content_drift(self):
        root = self.source_fixture()
        original = manifest.sources(root)
        document = root / manifest.STABLE_RELEASE_DOCUMENTS[0]
        document.write_text("changed after the verification run\n")
        changed = manifest.sources(root)
        value = copy.deepcopy(self.value)
        value["source_sha256"] = original
        value["source_snapshot_sha256"] = manifest.snapshot_digest(original)
        with (
            mock.patch.object(manifest, "sources", return_value=changed),
            mock.patch.object(
                manifest, "inspect_image",
                side_effect=lambda ref: {"ref": ref, "id": IMAGE_ID},
            ),
        ):
            failures = manifest.validation_failures(value)
        self.assertEqual(
            {row["kind"] for row in failures},
            {"source", "source_snapshot"},
        )

    def test_renderer_uses_the_canonical_source_inventory(self):
        path = Path(__file__).resolve().with_name("render_report.py")
        tree = ast.parse(path.read_text())
        imports = {
            (alias.name, alias.asname)
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            and node.module == "verification_manifest"
            for alias in node.names
        }
        self.assertIn(("sources", "canonical_sources"), imports)
        self.assertIn(("snapshot_digest", None), imports)
        self.assertFalse(any(
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name in {"source_hashes", "snapshot_digest"}
            for node in ast.walk(tree)
        ))
        calls = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "canonical_sources"
        ]
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(calls[0].args), 1)
        self.assertIsInstance(calls[0].args[0], ast.Name)
        self.assertEqual(calls[0].args[0].id, "root")

    def test_accepts_exact_five_image_inventory_with_full_ids(self):
        self.assertEqual(self.check(self.value), 0)

    def test_rejects_missing_and_extra_image_names(self):
        mutations = (
            lambda value: value["images"].pop("tests"),
            lambda value: value["images"].__setitem__(
                "unexpected", {"ref": "example/unexpected", "id": IMAGE_ID},
            ),
        )
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                value = copy.deepcopy(self.value)
                mutate(value)
                with self.assertRaisesRegex(SystemExit, "must be exactly"):
                    self.check(value)

    def test_rejects_non_object_records_and_non_full_image_ids(self):
        invalid = (
            None,
            {"ref": "example/go", "id": None},
            {"ref": "example/go", "id": 1},
            {"ref": "example/go", "id": "sha256:"},
            {"ref": "example/go", "id": "sha256:" + "g" * 64},
            {"ref": "example/go", "id": "sha256:" + "a" * 63},
            {"ref": "example/go", "id": "sha256:" + "a" * 65},
            {"ref": "example/go", "id": "sha256:" + "A" * 64},
        )
        for record in invalid:
            with self.subTest(record=record):
                value = copy.deepcopy(self.value)
                value["images"]["go"] = record
                with self.assertRaisesRegex(SystemExit, "content-addressed IDs"):
                    self.check(value)


if __name__ == "__main__":
    unittest.main(verbosity=2)

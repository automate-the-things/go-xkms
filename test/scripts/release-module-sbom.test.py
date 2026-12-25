#!/usr/bin/env python3
"""Tests for the release module SBOM converter."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/release-module-sbom.py"
ROOT = "github.com/jeremyhahn/go-xkms"
SDK = ROOT + "/sdk/go"
VERSION = "v0.99.1-alpha"


class ModuleSBOMTests(unittest.TestCase):
    def convert(self, module, records):
        stream = "\n".join(json.dumps(record, indent=2) for record in records)
        return self.invoke(module, stream)

    def invoke(self, module, stream):
        return subprocess.run(
            [sys.executable, str(SCRIPT), module, VERSION],
            input=stream,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_resolved_module_versions_and_replacements(self):
        result = self.convert(ROOT, [
            {"Path": ROOT, "Main": True},
            {"Path": "example.org/dependency", "Version": "v1.2.3",
             "Sum": "h1:modulechecksum"},
            {"Path": "example.org/original", "Version": "v1.0.0",
             "Replace": {"Path": "example.org/fork", "Version": "v1.1.0"}},
            {"Path": SDK, "Version": "v0.70.0-alpha",
             "Replace": {"Path": "./sdk/go", "Dir": "/src/sdk/go"}},
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        bom = json.loads(result.stdout)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertEqual(bom["version"], 1)
        self.assertEqual(bom["metadata"]["component"]["purl"],
                         f"pkg:golang/{ROOT}@{VERSION}")
        components = {component["name"]: component for component in bom["components"]}
        self.assertEqual(set(components), {"example.org/dependency", "example.org/fork", SDK})
        self.assertEqual(components[SDK]["version"], VERSION)
        self.assertEqual(components["example.org/fork"]["version"], "v1.1.0")
        self.assertIn({"name": "go:replaces", "value": "example.org/original@v1.0.0"},
                      components["example.org/fork"]["properties"])
        self.assertIn({"name": "go:checksum", "value": "h1:modulechecksum"},
                      components["example.org/dependency"]["properties"])
        self.assertNotIn("/src", result.stdout)

    def test_sdk_uses_the_same_release_for_local_root(self):
        result = self.convert(SDK, [
            {"Path": SDK, "Main": True},
            {"Path": ROOT, "Version": "v0.70.0-alpha", "Replace": {"Path": "../.."}},
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        bom = json.loads(result.stdout)
        self.assertEqual(bom["metadata"]["component"]["name"], SDK)
        self.assertEqual(bom["components"][0]["purl"], f"pkg:golang/{ROOT}@{VERSION}")

    def test_refuses_incomplete_or_ambiguous_module_lists(self):
        main = {"Path": ROOT, "Main": True}
        invalid = [
            [],
            [{"Path": SDK, "Main": True}],
            [main, main],
            [main, {"Main": False}],
            [main, {"Path": 123, "Version": "v1.0.0"}],
            [{"Path": ROOT, "Main": "true"}],
            [main, {"Path": "example.org/duplicate", "Version": "v1.0.0"},
             {"Path": "example.org/original", "Version": "v1.0.0",
              "Replace": {"Path": "example.org/duplicate", "Version": "v1.0.0"}}],
            [main, {"Path": "example.org/broken", "Version": "v1.0.0", "Replace": None}],
            [main, {"Path": "example.org/missing-version"}],
            [main, {"Path": "example.org/unresolved", "Version": "v1.0.0",
                    "Error": {"Err": "lookup failed"}}],
            [main, {"Path": "example.org/local", "Version": "v1.0.0",
                    "Replace": {"Path": "../local"}}],
            [main, {"Path": SDK, "Version": "v1.0.0",
                    "Replace": {"Path": "../unrelated"}}],
        ]
        for records in invalid:
            with self.subTest(records=records):
                result = self.convert(ROOT, records)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("release-module-sbom:", result.stderr)

    def test_refuses_truncated_input(self):
        result = self.invoke(ROOT, '{"Path": "' + ROOT + '", "Main": true}\n{')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("release-module-sbom:", result.stderr)


if __name__ == "__main__":
    unittest.main()

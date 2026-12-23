#!/usr/bin/env python3
"""Exercise release SBOM signatures with disposable local SSH keys."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/release-sbom-sign.py"


class SigningTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.keys = []
        for name in ("release", "other"):
            key = self.directory / name
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                           check=True)
            self.keys.append(key)
        self.bom = self.directory / "root.cdx.json"
        self.bom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                       "version": 1, "components": []}))
        self.signature = self.bom.with_suffix(".json.sig")

    def run_signer(self, operation, *files, private=None, public=None):
        env = os.environ.copy()
        env.pop("RELEASE_SIGNING_KEY", None)
        env.pop("RELEASE_SIGNING_PUBLIC_KEY", None)
        if private is not None:
            env["RELEASE_SIGNING_KEY"] = private.read_text()
        if public is not None:
            env["RELEASE_SIGNING_PUBLIC_KEY"] = public.with_suffix(".pub").read_text()
        return subprocess.run([sys.executable, str(SCRIPT), operation, *map(str, files)],
                              env=env, capture_output=True, text=True)

    def test_sign_and_verify_with_release_key(self):
        result = self.run_signer("sign", self.bom, private=self.keys[0], public=self.keys[0])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.signature.is_file())
        result = self.run_signer("verify", self.bom, public=self.keys[0])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.bom.write_text(self.bom.read_text() + " ")
        self.assertNotEqual(self.run_signer("verify", self.bom, public=self.keys[0]).returncode, 0)
        self.assertNotEqual(self.run_signer("verify", self.bom, public=self.keys[1]).returncode, 0)

    def test_fails_closed_on_missing_or_wrong_key(self):
        for private, public in ((None, self.keys[0]), (self.keys[0], None),
                                (self.keys[0], self.keys[1])):
            with self.subTest(private=private, public=public):
                result = self.run_signer("sign", self.bom, private=private, public=public)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.signature.exists())

    def test_invalid_or_missing_bom_does_not_sign_any(self):
        bad = self.directory / "bad.cdx.json"
        bad.write_text("{}")
        for path in (bad, self.directory / "absent.cdx.json"):
            result = self.run_signer("sign", self.bom, path, private=self.keys[0],
                                     public=self.keys[0])
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(self.signature.exists())

    def test_missing_signature_is_refused(self):
        result = self.run_signer("verify", self.bom, public=self.keys[0])
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()

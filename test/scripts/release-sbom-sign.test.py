#!/usr/bin/env python3
"""Exercise release SBOM signatures with disposable local SSH keys."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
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

    def test_private_key_is_private_and_removed_on_a_signal(self):
        # The stand-in ssh-keygen records its arguments and the key's mode,
        # then blocks, so the signal arrives while the key file exists.
        tools = self.directory / "bin"
        tools.mkdir()
        fake = tools / "ssh-keygen"
        fake.write_text("""#!/usr/bin/env bash
printf '%s\\n' "$@" > "$RECORD.tmp"
stat -c 'mode=%a' "${@: -1}" >> "$RECORD.tmp"
mv "$RECORD.tmp" "$RECORD"
exec sleep 30
""")
        fake.chmod(0o700)
        private = self.keys[0].read_text()
        for number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=number):
                scratch = self.directory / f"tmp-{number}"
                scratch.mkdir()
                record = self.directory / f"record-{number}"
                env = dict(os.environ, RECORD=str(record), TMPDIR=str(scratch),
                           PATH=f"{tools}{os.pathsep}{os.environ['PATH']}",
                           RELEASE_SIGNING_KEY=private,
                           RELEASE_SIGNING_PUBLIC_KEY=self.keys[0].with_suffix(".pub").read_text())
                with subprocess.Popen([sys.executable, str(SCRIPT), "sign", str(self.bom)],
                                      env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      text=True) as process:
                    try:
                        deadline = time.monotonic() + 20
                        while not record.exists() and time.monotonic() < deadline:
                            time.sleep(0.02)
                        self.assertTrue(record.exists(), "ssh-keygen was not started")
                        self.assertEqual(len(list(scratch.glob("*/key"))), 1)
                        process.send_signal(number)
                        output, _ = process.communicate(timeout=20)
                    finally:
                        process.kill()
                self.assertEqual(process.returncode, 128 + number)
                self.assertEqual(list(scratch.iterdir()), [])
                self.assertFalse(self.signature.exists())
                self.assertIn("mode=600", record.read_text())
                for line in private.splitlines():
                    self.assertNotIn(line, output)
                    self.assertNotIn(line, record.read_text())


if __name__ == "__main__":
    unittest.main()

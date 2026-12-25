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

    def release_sboms(self):
        """The six signed SBOMs of release 1.2.3, by file name."""
        digests = {image: "sha256:" + digit * 64
                   for image, digit in (("xkms-server", "a"), ("xkms-cli", "b"))}
        module = "github.com/jeremyhahn/go-xkms"
        components = {
            "go-xkms-1.2.3.cdx.json": {"name": module, "version": "v1.2.3"},
            "go-xkms-sdk-go-1.2.3.cdx.json": {"name": module + "/sdk/go", "version": "v1.2.3"},
        }
        for image, digest in digests.items():
            for arch in ("amd64", "arm64"):
                components[f"{image}-1.2.3-linux-{arch}.cdx.json"] = {"properties": [
                    {"name": "go-xkms:release:image-index-digest", "value": digest},
                    {"name": "go-xkms:release:platform", "value": f"linux/{arch}"}]}
        for name, component in components.items():
            (self.directory / name).write_text(json.dumps({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "metadata": {"component": component}, "components": []}))
        files = {name: self.directory / name for name in components}
        result = self.run_signer("sign", *files.values(), private=self.keys[0],
                                 public=self.keys[0])
        self.assertEqual(result.returncode, 0, result.stderr)
        return files, digests

    def verify_release(self, files, digests, version="1.2.3"):
        options = [f"--image-digest={image}={digest}" for image, digest in digests.items()]
        return self.run_signer("verify", "--release", version, *options, "--", *files,
                               public=self.keys[0])

    def test_release_sboms_describe_what_their_names_say(self):
        files, digests = self.release_sboms()
        result = self.verify_release(files.values(), digests)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_renamed_document_is_refused(self):
        files, digests = self.release_sboms()
        root, sdk = files["go-xkms-1.2.3.cdx.json"], files["go-xkms-sdk-go-1.2.3.cdx.json"]
        server = files["xkms-server-1.2.3-linux-amd64.cdx.json"]
        for source, target, version in (
                (root, sdk.name, "1.2.3"),
                (server, "xkms-server-1.2.3-linux-arm64.cdx.json", "1.2.3"),
                (server, "xkms-cli-1.2.3-linux-amd64.cdx.json", "1.2.3"),
                (server, root.name, "1.2.3"), (root, server.name, "1.2.3"),
                (root, "go-xkms-1.2.4.cdx.json", "1.2.4"),
                (root, "something-else.cdx.json", "1.2.3")):
            with self.subTest(source=source.name, target=target):
                renamed = self.directory / "renamed" / target
                renamed.parent.mkdir(exist_ok=True)
                for suffix in ("", ".sig"):
                    Path(f"{renamed}{suffix}").write_bytes(Path(f"{source}{suffix}").read_bytes())
                # The signature alone still holds: only the identity is wrong.
                result = self.run_signer("verify", renamed, public=self.keys[0])
                self.assertEqual(result.returncode, 0, result.stderr)
                result = self.verify_release([renamed], digests, version)
                self.assertEqual(result.returncode, 1)
                self.assertIn(target, result.stderr)

    def test_old_or_missing_image_digest_is_refused(self):
        files, digests = self.release_sboms()
        server = [files["xkms-server-1.2.3-linux-amd64.cdx.json"]]
        self.assertEqual(self.verify_release(server, digests).returncode, 0)
        for wrong in (dict(digests, **{"xkms-server": "sha256:" + "c" * 64}),
                      {"xkms-cli": digests["xkms-cli"]},
                      dict(digests, **{"xkms-server": ""}),
                      dict(digests, **{"xkms-other": digests["xkms-cli"]})):
            with self.subTest(digests=wrong):
                self.assertEqual(self.verify_release(server, wrong).returncode, 1)

    def test_identity_options_are_for_verifying_a_release(self):
        for arguments in (("sign", "--release", "1.2.3"), ("verify", "--release", ""),
                          ("verify", "--image-digest", "xkms-cli=sha256:" + "a" * 64)):
            with self.subTest(arguments=arguments):
                result = self.run_signer(*arguments, self.bom, private=self.keys[0],
                                         public=self.keys[0])
                self.assertEqual(result.returncode, 2)

    def test_failure_says_why_ssh_keygen_failed(self):
        self.bom.with_suffix(".json.sig").write_text("not a signature")
        result = self.run_signer("verify", self.bom, public=self.keys[0])
        self.assertEqual(result.returncode, 1)
        # Compared with ssh-keygen's own words, which vary between versions.
        allowed = self.directory / "allowed"
        allowed.write_text(f"release {self.keys[0].with_suffix('.pub').read_text()}")
        direct = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "release",
                                 "-n", "sbom", "-s", str(self.signature)],
                                input=self.bom.read_text(), capture_output=True, text=True)
        self.assertTrue(direct.stderr.strip())
        self.assertIn(" ".join(direct.stderr.split()), result.stderr)

    def test_failure_never_repeats_the_private_key(self):
        private = self.keys[0].read_text()
        tools = self.directory / "bin"
        tools.mkdir()
        fake = tools / "ssh-keygen"
        for complaint in ('cat -- "$key" >&2', 'sed -n 2p "$key" | cut -c 5-40 >&2'):
            with self.subTest(complaint=complaint):
                fake.write_text(f'#!/usr/bin/env bash\nkey="${{@: -1}}"\necho refused >&2\n'
                                f'{complaint}\nexit 255\n')
                fake.chmod(0o700)
                result = subprocess.run(
                    [sys.executable, str(SCRIPT), "sign", str(self.bom)],
                    env=dict(os.environ, PATH=f"{tools}{os.pathsep}{os.environ['PATH']}",
                             RELEASE_SIGNING_KEY=private,
                             RELEASE_SIGNING_PUBLIC_KEY=self.keys[0].with_suffix(".pub").read_text()),
                    capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertIn("withheld", result.stderr)
                self.assertNotIn(private.splitlines()[1][4:40], result.stderr)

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

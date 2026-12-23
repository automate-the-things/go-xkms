#!/usr/bin/env python3
"""Run the release workflow's SBOM shell steps against disposable assets."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/release.yml").read_text()
VERSION = "0.99.1-alpha"
MODULE = "github.com/jeremyhahn/go-xkms"


def step(name, server="https://github.com"):
    marker = f"      - name: {name}\n"
    _, body = WORKFLOW.split(marker, 1)
    lines = body.splitlines()
    run = lines.index("        run: |")
    script = []
    for line in lines[run + 1:]:
        if not line or line.startswith("          "):
            script.append(line)
        else:
            break
    return textwrap.dedent("\n".join(script)).replace(
        "${{ needs.create-release.outputs.version }}", VERSION).replace(
        "${{ github.server_url }}", server)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.published = self.work / "published"
        self.published.mkdir()
        tools = self.work / ".release-tools/scripts"
        tools.mkdir(parents=True)
        for filename in ("release-module-sbom.py", "release-sbom-sign.py", "retry.sh"):
            (tools / filename).symlink_to(ROOT / "scripts" / filename)
        uploader = tools / "release-assets.sh"
        uploader.write_text("""#!/usr/bin/env bash
set -euo pipefail
case "$1" in
upload)
  test -z "${RELEASE_SIGNING_KEY:-}"
  shift
  cp -- "$@" published/
  ;;
download)
  cp published/*.cdx.json* "$2/"
  ;;
sdk|sboms)
  exec "$REAL_RELEASE_ASSETS" "$@"
  ;;
verify|verify-complete)
  printf '%s\\n' "$@" > gate-arguments
  ;;
*) exit 1 ;;
esac
""")
        uploader.chmod(0o700)
        # The registry's answer for the digest of a published tag.
        binaries = self.work / "bin"
        binaries.mkdir()
        docker = binaries / "docker"
        docker.write_text("""#!/usr/bin/env bash
set -euo pipefail
[ "$1 $2 $3 $4" = 'buildx imagetools inspect --format' ]
[ "$5" = '{{.Manifest.Digest}}' ]
case "$6" in
"registry.example.invalid/owner/xkms-server:$V") printf '%s\\n' "$SERVER_DIGEST" ;;
"registry.example.invalid/owner/xkms-cli:$V") printf '%s\\n' "$CLI_DIGEST" ;;
*) exit 1 ;;
esac
""".replace("$V", VERSION))
        docker.chmod(0o700)
        key = self.work / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                       check=True)
        self.env = os.environ.copy()
        self.env["RELEASE_SIGNING_KEY"] = key.read_text()
        self.env["RELEASE_SIGNING_PUBLIC_KEY"] = key.with_suffix(".pub").read_text()
        self.env["PATH"] = f"{binaries}{os.pathsep}{self.env['PATH']}"
        self.env["REGISTRY"] = "registry.example.invalid"
        self.env["IMAGE_OWNER"] = "owner"
        self.env["SERVER_DIGEST"] = "sha256:" + "a" * 64
        self.env["CLI_DIGEST"] = "sha256:" + "b" * 64
        self.env["REAL_RELEASE_ASSETS"] = str(ROOT / "scripts/release-assets.sh")

    def execute(self, name, success=True, **options):
        result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", step(name, **options)],
                                cwd=self.work, env=self.env, capture_output=True, text=True)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, name)

    def test_published_module_and_image_sboms_are_verified(self):
        dist = self.work / "dist"
        dist.mkdir()
        for file, module in (("root", MODULE), ("sdk", MODULE + "/sdk/go")):
            (dist / f"{file}.modules.json").write_text(json.dumps({"Path": module, "Main": True}))
        self.execute("Generate module SBOMs from the build")
        for image in ("server", "cli"):
            for arch in ("amd64", "arm64"):
                (self.work / f"xkms-{image}-{VERSION}-linux-{arch}.cdx.json").write_text(
                    json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                "version": 1, "components": [],
                                "metadata": {"component": {"properties": [
                                    {"name": "go-xkms:release:image-index-digest",
                                     "value": self.env[f"{image.upper()}_DIGEST"]},
                                    {"name": "go-xkms:release:platform",
                                     "value": f"linux/{arch}"}]}}}))
        # What the artifact steps carry to the signing job.
        handed_over = self.work / "sboms"
        handed_over.mkdir()
        for file in list(self.work.glob("*.cdx.json")):
            file.rename(handed_over / file.name)
        self.execute("Sign the SBOMs")
        # The stub refuses an upload that can still see the signing key.
        private = self.env.pop("RELEASE_SIGNING_KEY")
        self.execute("Upload the signed SBOMs")
        self.env["RELEASE_SIGNING_KEY"] = private
        self.assertEqual(len(list(self.published.iterdir())), 12)
        del self.env["RELEASE_SIGNING_KEY"]
        self.execute("Verify the published SBOM signatures")
        # The registry serves another image under the tag than the SBOM's.
        good = dict(self.env)
        for setting in ("SERVER_DIGEST", "CLI_DIGEST"):
            self.env = dict(good, **{setting: "sha256:" + "c" * 64})
            self.execute("Verify the published SBOM signatures", success=False)
        self.env = good
        # One signed document under the name of another.
        root, sdk = (self.published / f"{stem}-{VERSION}.cdx.json"
                     for stem in ("go-xkms", "go-xkms-sdk-go"))
        pairs = [(sdk, root), (Path(f"{sdk}.sig"), Path(f"{root}.sig"))]
        kept = [target.read_bytes() for _, target in pairs]
        for source, target in pairs:
            target.write_bytes(source.read_bytes())
        self.execute("Verify the published SBOM signatures", success=False)
        for (_, target), data in zip(pairs, kept):
            target.write_bytes(data)
        self.execute("Verify the published SBOM signatures")
        root_bom = self.published / f"go-xkms-{VERSION}.cdx.json"
        root_bom.write_text(root_bom.read_text() + " ")
        self.execute("Verify the published SBOM signatures", success=False)
        (self.published / f"go-xkms-{VERSION}.cdx.json.sig").unlink()
        self.execute("Verify the published SBOM signatures", success=False)

    def test_signing_settings_are_checked_before_the_release(self):
        self.assertIn("  create-release:\n    name: Create Release\n"
                      "    needs: [validate, check-signing-key]\n", WORKFLOW)
        check = "Sign and verify a constant SBOM"
        self.execute(check)
        other = self.work / "other"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)],
                       check=True)
        good = dict(self.env)
        for setting, value in (("RELEASE_SIGNING_KEY", ""),
                               ("RELEASE_SIGNING_KEY", "not a key"),
                               ("RELEASE_SIGNING_KEY", other.read_text()),
                               ("RELEASE_SIGNING_PUBLIC_KEY", ""),
                               ("RELEASE_SIGNING_PUBLIC_KEY", "ssh-ed25519 not-a-key"),
                               ("RELEASE_SIGNING_PUBLIC_KEY",
                                other.with_suffix(".pub").read_text())):
            with self.subTest(setting=setting, value=value[:12]):
                self.env = dict(good, **{setting: value})
                self.execute(check, success=False)

    def test_missing_build_graph_stops_generation(self):
        (self.work / "dist").mkdir()
        self.execute("Generate module SBOMs from the build", success=False)
        self.assertEqual(list(self.published.iterdir()), [])

    def test_release_gates_expect_every_sbom_pair(self):
        def names(*args):
            return subprocess.run([self.env["REAL_RELEASE_ASSETS"], *args], check=True,
                                  capture_output=True, text=True).stdout.splitlines()

        sdk = names("sdk", VERSION)
        for gate, command, scope in (
                ("Verify the release carries every matrix and SDK asset", "verify", "modules"),
                ("Verify the published release is complete", "verify-complete", "all")):
            for server, sboms in (("https://github.com", names("sboms", VERSION, scope)),
                                  ("https://forge.example.invalid", [])):
                with self.subTest(gate=gate, server=server):
                    self.execute(gate, server=server)
                    self.assertEqual((self.work / "gate-arguments").read_text().splitlines(),
                                     [command, VERSION, *sdk, *sboms])


if __name__ == "__main__":
    unittest.main()

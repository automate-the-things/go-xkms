#!/usr/bin/env python3
"""Check the release workflow's SBOM jobs and run their shell steps.

The jobs, their order and the settings they are given are read from the parsed
workflow; the shell steps run against disposable assets.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.99.1-alpha"
MODULE = "github.com/jeremyhahn/go-xkms"
GITHUB = "github.server_url == 'https://github.com'"
MODULE_LEG = f"{GITHUB} && matrix.arch == 'amd64' && matrix.variant == 'standard'"
VERSION_OUTPUT = "${{ needs.create-release.outputs.version }}"
SIGNING_KEY = {"RELEASE_SIGNING_KEY": "${{ secrets.RELEASE_SIGNING_KEY }}"}
PUBLIC_KEY = {"RELEASE_SIGNING_PUBLIC_KEY": "${{ vars.RELEASE_SIGNING_PUBLIC_KEY }}"}
IMAGE_JOBS = {"server": "build-docker", "cli": "build-docker-cli"}
# Python's standard library reads no YAML, and the toolchain image CI runs this
# in has no package for it; the module's own YAML library is always there.
YAML_TO_JSON = """package main

import (
	"encoding/json"
	"os"

	"gopkg.in/yaml.v3"
)

func main() {
	var document map[string]any
	if err := yaml.NewDecoder(os.Stdin).Decode(&document); err != nil {
		panic(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(document); err != nil {
		panic(err)
	}
}
"""


def parse_workflow():
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "main.go"
        source.write_text(YAML_TO_JSON)
        with open(ROOT / ".github/workflows/release.yml", "rb") as workflow:
            return json.loads(subprocess.run(["go", "run", str(source)], cwd=ROOT, check=True,
                                             stdin=workflow, stdout=subprocess.PIPE).stdout)


WORKFLOW = parse_workflow()
JOBS = WORKFLOW["jobs"]


def position(job, name):
    """The index of the one step of the job with this name."""
    found = [index for index, step in enumerate(JOBS[job]["steps"]) if step.get("name") == name]
    if len(found) != 1:
        raise AssertionError(f"{job} has {len(found)} steps named {name!r}, want 1")
    return found[0]


def step(job, name):
    return JOBS[job]["steps"][position(job, name)]


def job_of(name):
    """The one job that has a step of this name."""
    found = [job for job, definition in JOBS.items()
             if any(each.get("name") == name for each in definition["steps"])]
    if len(found) != 1:
        raise AssertionError(f"{len(found)} jobs have a step named {name!r}, want 1")
    return found[0]


def needs(job):
    value = JOBS[job].get("needs", [])
    return {value} if isinstance(value, str) else set(value)


class JobTests(unittest.TestCase):
    def test_signing_settings_reach_only_the_check_and_the_signing_job(self):
        self.assertNotIn("RELEASE_SIGNING", json.dumps(WORKFLOW.get("env", {})))
        given = {}
        for job, definition in JOBS.items():
            for each in definition["steps"]:
                settings = {name: value for name, value in each.get("env", {}).items()
                            if "RELEASE_SIGNING" in name + str(value)}
                if settings:
                    given[job, each["name"]] = settings
            rest = dict(definition, steps=[
                {field: value for field, value in each.items() if field not in ("env", "run")}
                for each in definition["steps"]])
            self.assertNotIn("RELEASE_SIGNING", json.dumps(rest), job)
            for each in definition["steps"]:
                self.assertNotIn("secrets.RELEASE_SIGNING", each.get("run", ""), job)
        self.assertEqual(given, {
            ("check-signing-key", "Sign and verify a constant SBOM"): {**SIGNING_KEY, **PUBLIC_KEY},
            ("sign-sboms", "Sign the SBOMs"): {**SIGNING_KEY, **PUBLIC_KEY},
            ("verify-release-assets", "Verify the published SBOM signatures"): PUBLIC_KEY,
        })

    def test_settings_are_checked_before_the_release_exists(self):
        self.assertEqual(needs("create-release"), {"validate", "check-signing-key"})
        self.assertNotIn("if", JOBS["create-release"])
        # A skipped job would skip create-release on a forge that signs
        # nothing, so only the step is GitHub's, not the job.
        check = JOBS["check-signing-key"]
        self.assertEqual(needs("check-signing-key"), set())
        self.assertNotIn("if", check)
        self.assertEqual([each["name"] for each in check["steps"]],
                         ["Checkout release tooling", "Sign and verify a constant SBOM"])
        self.assertNotIn("if", check["steps"][0])
        self.assertEqual(check["steps"][1]["if"], GITHUB)

    def test_sboms_are_signed_by_a_job_that_builds_nothing(self):
        job = JOBS["sign-sboms"]
        self.assertEqual(needs("sign-sboms"),
                         {"create-release", "build-binaries", "build-docker", "build-docker-cli"})
        self.assertEqual(job["if"], GITHUB)
        self.assertEqual([each["name"] for each in job["steps"]],
                         ["Checkout release tooling", "Collect the unsigned SBOMs",
                          "Sign the SBOMs", "Upload the signed SBOMs"])
        collect = step("sign-sboms", "Collect the unsigned SBOMs")
        self.assertRegex(collect["uses"], r"^actions/download-artifact@")
        self.assertEqual(collect["with"],
                         {"pattern": "sboms-*", "path": "sboms", "merge-multiple": True})
        for name in ("check-signing-key", "sign-sboms"):
            tooling = step(name, "Checkout release tooling")["with"]
            self.assertEqual((tooling["ref"], tooling["path"], tooling["sparse-checkout"]),
                             ("${{ github.sha }}", ".release-tools", "scripts"))

    def test_the_release_is_finished_and_verified_after_signing(self):
        for job in ("create-checksums", "announce-release", "verify-release-assets"):
            self.assertIn("sign-sboms", needs(job), job)
        self.assertIn("(needs.sign-sboms.result == 'success' || "
                      "github.server_url != 'https://github.com')",
                      JOBS["announce-release"]["if"])

    def assert_handed_over(self, job, name, condition, artifact, files):
        hand_over = step(job, name)
        self.assertRegex(hand_over["uses"], r"^actions/upload-artifact@")
        self.assertEqual(hand_over["if"], condition)
        self.assertEqual(hand_over["with"]["name"], artifact)
        self.assertEqual(hand_over["with"]["path"].splitlines(), files)
        self.assertEqual(hand_over["with"]["if-no-files-found"], "error")
        self.assertIs(hand_over["with"]["overwrite"], True)

    def test_module_sboms_are_ready_before_any_binary_is_uploaded(self):
        job = "build-binaries"
        generate, hand_over = ("Generate module SBOMs from the build",
                               "Hand over the unsigned module SBOMs")
        order = [position(job, name) for name in
                 ("Build binaries in native container", generate, hand_over, "Upload release assets")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(step(job, generate)["if"], MODULE_LEG)
        self.assertIn(f'-e SBOM_MODULES="${{{{ {MODULE_LEG} }}}}"',
                      step(job, "Build binaries in native container")["run"])
        self.assert_handed_over(job, hand_over, MODULE_LEG, "sboms-modules",
                                [f"go-xkms-{VERSION_OUTPUT}.cdx.json",
                                 f"go-xkms-sdk-go-{VERSION_OUTPUT}.cdx.json"])

    def test_image_sboms_are_generated_from_the_pushed_digest(self):
        for image, job in IMAGE_JOBS.items():
            with self.subTest(image=image):
                generate, hand_over = (f"Generate {image} image SBOMs from the published digests",
                                       f"Hand over the unsigned {image} image SBOMs")
                push = [index for index, each in enumerate(JOBS[job]["steps"])
                        if each.get("id") == "push"]
                self.assertEqual(len(push), 1)
                self.assertIs(JOBS[job]["steps"][push[0]]["with"]["push"], True)
                order = [push[0], position(job, generate), position(job, hand_over)]
                self.assertEqual(order, sorted(order))
                self.assertEqual(step(job, generate)["if"], GITHUB)
                self.assertEqual(step(job, generate)["env"],
                                 {"INDEX_DIGEST": "${{ steps.push.outputs.digest }}"})
                self.assert_handed_over(
                    job, hand_over, GITHUB, f"sboms-{image}",
                    [f"xkms-{image}-{VERSION_OUTPUT}-linux-{arch}.cdx.json"
                     for arch in ("amd64", "arm64")])


class StepTests(unittest.TestCase):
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
        # Stands in for the scanner: the documents it leaves for its arguments,
        # after a first pull that fails for each image.
        (tools / "release-image-sbom.py").write_text("""
import json, os, sys
image, index_digest, trivy_digest, prefix = sys.argv[1:]
if not os.path.exists("pulled-" + prefix):
    open("pulled-" + prefix, "w").close()
    sys.exit("the registry did not answer")
assert trivy_digest == os.environ["TRIVY_DIGEST"] and trivy_digest
assert image == "ghcr.io/owner/" + prefix.split("-" + os.environ["RELEASED"])[0], image
for arch in ("amd64", "arm64"):
    with open(f"{prefix}-linux-{arch}.cdx.json", "w") as output:
        json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                   "components": [], "metadata": {"component": {"properties": [
                       {"name": "go-xkms:release:image-index-digest", "value": index_digest},
                       {"name": "go-xkms:release:platform", "value": f"linux/{arch}"}]}}}, output)
""")
        # The registry's answer for the digest of a published tag.
        binaries = self.work / "bin"
        binaries.mkdir()
        docker = binaries / "docker"
        docker.write_text("""#!/usr/bin/env bash
set -euo pipefail
[ "$1 $2 $3 $4" = 'buildx imagetools inspect --format' ]
[ "$5" = '{{.Manifest.Digest}}' ]
case "$6" in
"ghcr.io/owner/xkms-server:$V") printf '%s\\n' "$SERVER_DIGEST" ;;
"ghcr.io/owner/xkms-cli:$V") printf '%s\\n' "$CLI_DIGEST" ;;
*) exit 1 ;;
esac
""".replace("$V", VERSION))
        docker.chmod(0o700)
        # The retries' waits.
        pause = binaries / "sleep"
        pause.write_text("#!/bin/sh\n")
        pause.chmod(0o700)
        key = self.work / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                       check=True)
        self.env = {name: value for name, value in os.environ.items()
                    if not name.startswith("RELEASE_SIGNING")}
        self.env["PATH"] = f"{binaries}{os.pathsep}{self.env['PATH']}"
        self.env["RELEASED"] = VERSION
        self.env["REAL_RELEASE_ASSETS"] = str(ROOT / "scripts/release-assets.sh")
        self.digests = {"server": "sha256:" + "a" * 64, "cli": "sha256:" + "b" * 64}
        self.expressions = {
            "secrets.RELEASE_SIGNING_KEY": key.read_text(),
            "vars.RELEASE_SIGNING_PUBLIC_KEY": key.with_suffix(".pub").read_text(),
            "secrets.GITHUB_TOKEN": "token",
            "github.api_url": "https://api.example.invalid",
            "github.repository": "owner/repository",
            "github.server_url": "https://github.com",
            "env.RELEASE_TAG": f"v{VERSION}",
            "needs.create-release.outputs.version": VERSION,
            "needs.create-release.outputs.image_owner": "owner",
        }

    def resolve(self, text):
        return re.sub(r"\$\{\{ (.*?) \}\}", lambda match: self.expressions[match[1]], str(text))

    def execute(self, name, success=True):
        """Run a step as the workflow does, with only the settings it declares."""
        job = job_of(name)
        env = {**self.env, "SERVER_DIGEST": self.digests["server"],
               "CLI_DIGEST": self.digests["cli"]}
        for image, image_job in IMAGE_JOBS.items():
            if job == image_job:
                self.expressions["steps.push.outputs.digest"] = self.digests[image]
        declared = {**{each: WORKFLOW["env"][each] for each in ("REGISTRY", "TRIVY_DIGEST")},
                    **JOBS[job].get("env", {}), **step(job, name).get("env", {})}
        env.update((variable, self.resolve(value)) for variable, value in declared.items())
        result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c",
                                 self.resolve(step(job, name)["run"])],
                                cwd=self.work, env=env, capture_output=True, text=True)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, name)

    def test_module_lists_are_captured_with_retries(self):
        # The block runs inside the build container, whose /src is the checkout.
        script = step("build-binaries", "Build binaries in native container")["run"]
        block = re.search(r'^if \[ "\$SBOM_MODULES" = true \]; then\n.*?^fi$', script, re.M | re.S)
        self.assertIsNotNone(block, "the build script lists no modules")
        (self.work / "dist").mkdir()
        (self.work / "sdk/go").mkdir(parents=True)
        go = self.work / "bin/go"
        # The first call for each module fails after writing half a list.
        go.write_text("""#!/usr/bin/env bash
set -euo pipefail
[ "$GOWORK $*" = 'off list -mod=readonly -m -json all' ]
if [ ! -e called ]; then touch called; printf '{"Path": "half'; exit 1; fi
printf '{"Directory": "%s"}' "$PWD"
""")
        go.chmod(0o700)
        for wanted, files in (("false", {}), ("true", {"root": self.work,
                                                       "sdk": self.work / "sdk/go"})):
            with self.subTest(SBOM_MODULES=wanted):
                subprocess.run(["bash", "-euo", "pipefail", "-c",
                                block[0].replace("/src", str(self.work))], check=True,
                               capture_output=True, env=dict(self.env, SBOM_MODULES=wanted))
                self.assertEqual(
                    {file.name: json.loads(file.read_text())
                     for file in (self.work / "dist").iterdir()},
                    {f"{name}.modules.json": {"Directory": str(directory)}
                     for name, directory in files.items()})

    def test_published_module_and_image_sboms_are_verified(self):
        dist = self.work / "dist"
        dist.mkdir()
        for file, module in (("root", MODULE), ("sdk", MODULE + "/sdk/go")):
            (dist / f"{file}.modules.json").write_text(json.dumps({"Path": module, "Main": True}))
        self.execute("Generate module SBOMs from the build")
        for image in IMAGE_JOBS:
            self.execute(f"Generate {image} image SBOMs from the published digests")
        # What the artifact steps carry to the signing job.
        handed_over = self.work / "sboms"
        handed_over.mkdir()
        for file in list(self.work.glob("*.cdx.json")):
            file.rename(handed_over / file.name)
        self.execute("Sign the SBOMs")
        # The stub refuses an upload that can still see the signing key.
        self.execute("Upload the signed SBOMs")
        self.assertEqual(len(list(self.published.iterdir())), 12)
        self.execute("Verify the published SBOM signatures")
        # The registry serves another image under the tag than the SBOM's.
        good = dict(self.digests)
        for image in IMAGE_JOBS:
            self.digests = dict(good, **{image: "sha256:" + "c" * 64})
            self.execute("Verify the published SBOM signatures", success=False)
        self.digests = good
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
        original = root.read_bytes()
        root.write_bytes(original + b" ")
        self.execute("Verify the published SBOM signatures", success=False)
        root.write_bytes(original)
        self.execute("Verify the published SBOM signatures")
        Path(f"{root}.sig").unlink()
        self.execute("Verify the published SBOM signatures", success=False)

    def test_unusable_signing_settings_are_refused(self):
        check = "Sign and verify a constant SBOM"
        self.execute(check)
        other = self.work / "other"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)],
                       check=True)
        good = dict(self.expressions)
        private, public = "secrets.RELEASE_SIGNING_KEY", "vars.RELEASE_SIGNING_PUBLIC_KEY"
        for setting, value in ((private, ""), (private, "not a key"), (private, other.read_text()),
                               (public, ""), (public, "ssh-ed25519 not-a-key"),
                               (public, other.with_suffix(".pub").read_text())):
            with self.subTest(setting=setting, value=value[:12]):
                self.expressions = dict(good, **{setting: value})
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
                    self.expressions["github.server_url"] = server
                    self.execute(gate)
                    self.assertEqual((self.work / "gate-arguments").read_text().splitlines(),
                                     [command, VERSION, *sdk, *sboms])


if __name__ == "__main__":
    unittest.main()

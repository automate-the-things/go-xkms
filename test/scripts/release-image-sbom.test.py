#!/usr/bin/env python3
"""Exercise image SBOM collection without a Docker daemon."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/release-image-sbom.py"
SPEC = importlib.util.spec_from_file_location("release_image_sbom", SCRIPT)
sbom = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sbom)
IMAGE = "ghcr.io/example/go-xkms"
INDEX = "sha256:" + "1" * 64
AMD64 = "sha256:" + "2" * 64
ARM64 = "sha256:" + "3" * 64
SCANNER = "sha256:" + "4" * 64


def manifest(architecture, digest):
    return {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": digest,
        "platform": {"architecture": architecture, "os": "linux"},
    }


def index(*manifests):
    return {"schemaVersion": 2, "manifests": list(manifests)}


def scan_result():
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "container", "name": IMAGE}},
            "components": [{"type": "library", "name": "libc", "version": "1.0"}]}


class ImageSBOMTests(unittest.TestCase):
    def test_scans_each_published_manifest_by_digest(self):
        attestation = manifest("unknown", "sha256:" + "5" * 64)
        attestation["platform"]["os"] = "unknown"
        attestation["annotations"] = {"vnd.docker.reference.type": "attestation-manifest"}
        calls = []

        def docker(*args):
            calls.append(args)
            if args[:3] == ("buildx", "imagetools", "inspect"):
                return json.dumps(index(manifest("arm64", ARM64), attestation,
                                        manifest("amd64", AMD64)))
            if args[0] == "run":
                return json.dumps(scan_result())
            return ""

        with tempfile.TemporaryDirectory() as tmp, patch.object(sbom, "docker", docker):
            prefix = Path(tmp) / "server"
            files = sbom.generate(IMAGE, INDEX, SCANNER, prefix)
            self.assertEqual(files, [Path(tmp) / f"server-linux-{arch}.cdx.json"
                                     for arch in ("amd64", "arm64")])
            self.assertIn(("buildx", "imagetools", "inspect", "--raw", f"{IMAGE}@{INDEX}"), calls)
            self.assertIn(("pull", f"aquasec/trivy:0.75.0@{SCANNER}"), calls)
            for arch, digest, path in zip(("amd64", "arm64"), (AMD64, ARM64), files):
                ref = f"{IMAGE}@{digest}"
                self.assertIn(("pull", "--platform", f"linux/{arch}", ref), calls)
                self.assertIn(("run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock",
                               f"aquasec/trivy:0.75.0@{SCANNER}", "image", "--image-src", "docker",
                               "--format", "cyclonedx", "--no-progress", ref), calls)
                bom = json.loads(path.read_text())
                self.assertEqual(bom["components"], scan_result()["components"])
                properties = bom["metadata"]["component"]["properties"]
                self.assertIn({"name": "go-xkms:release:image-index-digest", "value": INDEX}, properties)
                self.assertIn({"name": "go-xkms:release:image-manifest-digest", "value": digest}, properties)
                self.assertIn({"name": "go-xkms:release:platform", "value": f"linux/{arch}"}, properties)

    def test_refuses_missing_duplicate_and_unknown_platforms(self):
        cases = [
            index(),
            index(manifest("amd64", AMD64)),
            index(manifest("amd64", AMD64), manifest("amd64", ARM64)),
            index(manifest("amd64", AMD64), manifest("arm64", ARM64),
                  manifest("s390x", "sha256:" + "5" * 64)),
            index(manifest("amd64", "latest"), manifest("arm64", ARM64)),
        ]
        for document in cases:
            with self.subTest(document=document), tempfile.TemporaryDirectory() as tmp:
                with patch.object(sbom, "docker", return_value=json.dumps(document)) as docker:
                    with self.assertRaises(ValueError):
                        sbom.generate(IMAGE, INDEX, SCANNER, Path(tmp) / "server")
                    docker.assert_called_once()
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_refuses_unpinned_input(self):
        with patch.object(sbom, "docker") as docker:
            with self.assertRaises(ValueError):
                sbom.generate(IMAGE, "latest", SCANNER, Path("server"))
            with self.assertRaises(ValueError):
                sbom.generate(IMAGE, INDEX, "latest", Path("server"))
            docker.assert_not_called()

    def test_refuses_scan_failure_and_invalid_bom_without_output(self):
        valid_index = json.dumps(index(manifest("amd64", AMD64), manifest("arm64", ARM64)))
        for failure in (subprocess.CalledProcessError(1, "docker"), "{}"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                def docker(*args):
                    if args[0] == "buildx":
                        return valid_index
                    if args[0] == "run":
                        if args[-1].endswith(ARM64):
                            if isinstance(failure, Exception):
                                raise failure
                            return failure
                        return json.dumps(scan_result())
                    return ""

                with patch.object(sbom, "docker", docker):
                    with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                        sbom.generate(IMAGE, INDEX, SCANNER, Path(tmp) / "server")
                self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()

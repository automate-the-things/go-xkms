#!/usr/bin/env python3
"""Collect CycloneDX SBOMs for the two platform manifests of a published image.

The image index digest must come from the build/push step that published
the release. The scanner and each platform image are pulled and selected
by digest; the mutable release tags and the pre-push scan image are not
used. Call this after the multi-platform build/push has succeeded.

Usage: release-image-sbom.py IMAGE INDEX_DIGEST TRIVY_DIGEST OUTPUT_PREFIX
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

PLATFORMS = ("amd64", "arm64")
IMAGE_MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


def require_digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError(f"expected a SHA-256 image digest, got {value!r}")


def docker(*args):
    return subprocess.run(["docker", *args], check=True, text=True,
                          stdout=subprocess.PIPE).stdout


def platform_digests(document):
    if not isinstance(document, dict) or document.get("schemaVersion") != 2:
        raise ValueError("expected a schema 2 image index")
    manifests = document.get("manifests")
    if not isinstance(manifests, list):
        raise ValueError("image index has no manifests")
    digests = {}
    for manifest in manifests:
        if not isinstance(manifest, dict):
            raise ValueError("invalid image index manifest")
        if manifest.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest":
            # Buildx includes attestations as separate descriptors with
            # platform unknown/unknown. They are not runnable images.
            if manifest.get("platform") == {"architecture": "unknown", "os": "unknown"}:
                continue
            raise ValueError("unexpected platform on attestation manifest")
        platform = manifest.get("platform", {})
        arch = platform.get("architecture")
        if (manifest.get("mediaType") not in IMAGE_MANIFEST_TYPES
                or platform.get("os") != "linux" or arch not in PLATFORMS):
            raise ValueError(f"unexpected image manifest platform {platform}")
        if arch in digests:
            raise ValueError(f"duplicate linux/{arch} image manifest")
        digest = manifest.get("digest")
        require_digest(digest)
        digests[arch] = digest
    if set(digests) != set(PLATFORMS) or len(set(digests.values())) != len(PLATFORMS):
        raise ValueError("expected distinct linux/amd64 and linux/arm64 image manifests")
    return digests


def scan(image, index_digest, arch, digest, scanner):
    ref = f"{image}@{digest}"
    docker("pull", "--platform", f"linux/{arch}", ref)
    bom = json.loads(docker(
        "run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock",
        scanner, "image", "--image-src", "docker",
        "--format", "cyclonedx", "--no-progress", ref,
    ))
    if (not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX"
            or not bom.get("specVersion") or not isinstance(bom.get("components"), list)
            or not bom["components"]):
        raise ValueError(f"scanner returned no CycloneDX inventory for {ref}")
    metadata = bom.get("metadata", {})
    component = metadata.get("component", {})
    if component.get("type") != "container":
        raise ValueError(f"scanner returned no container component for {ref}")
    component.setdefault("properties", []).extend([
        {"name": "go-xkms:release:image-index-digest", "value": index_digest},
        {"name": "go-xkms:release:image-manifest-digest", "value": digest},
        {"name": "go-xkms:release:platform", "value": f"linux/{arch}"},
    ])
    return bom


def generate(image, index_digest, trivy_digest, prefix):
    if not image or "@" in image or any(char.isspace() for char in image):
        raise ValueError("expected an image repository without a digest")
    require_digest(index_digest)
    require_digest(trivy_digest)
    index = json.loads(docker("buildx", "imagetools", "inspect", "--raw",
                              f"{image}@{index_digest}"))
    digests = platform_digests(index)
    scanner = f"aquasec/trivy:0.75.0@{trivy_digest}"
    docker("pull", scanner)
    files = []
    # Publish neither platform's output until both scans have completed.
    with tempfile.TemporaryDirectory(dir=prefix.parent) as tmp:
        for arch in PLATFORMS:
            bom = scan(image, index_digest, arch, digests[arch], scanner)
            target = prefix.parent / f"{prefix.name}-linux-{arch}.cdx.json"
            staging = Path(tmp) / target.name
            staging.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
            files.append(target)
        for target in files:
            (Path(tmp) / target.name).replace(target)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("index_digest")
    parser.add_argument("trivy_digest")
    parser.add_argument("output_prefix", type=Path)
    args = parser.parse_args()
    try:
        generate(args.image, args.index_digest, args.trivy_digest, args.output_prefix)
    except (ValueError, OSError, subprocess.CalledProcessError, TypeError, AttributeError) as exc:
        parser.exit(1, f"release-image-sbom: {exc}\n")


if __name__ == "__main__":
    main()

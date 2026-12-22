#!/usr/bin/env bash
# Compare the actual OCI archives and identify differing OCI files/layers.
set -euo pipefail
exec python3 - "$@" <<'PY'
import filecmp
import hashlib
import json
from pathlib import PurePosixPath
import sys
import tarfile


def require_platforms(package, archive, members):
    def read_json(path):
        if path not in members:
            raise ValueError(f"{archive}: missing OCI file {path}")
        with package.extractfile(members[path]) as stream:
            return json.load(stream)

    def descriptor_path(descriptor):
        digest = descriptor.get("digest", "")
        if not digest.startswith("sha256:"):
            raise ValueError(f"{archive}: invalid OCI descriptor {digest!r}")
        return PurePosixPath("blobs/sha256", digest.removeprefix("sha256:"))

    def platforms(index):
        for descriptor in index.get("manifests", []):
            path = descriptor_path(descriptor)
            manifest = read_json(path)
            if "manifests" in manifest:
                yield from platforms(manifest)
            else:
                for content in [manifest.get("config", {}), *manifest.get("layers", [])]:
                    if descriptor_path(content) not in members:
                        raise ValueError(f"{archive}: missing OCI file {descriptor_path(content)}")
                platform = descriptor.get("platform", {})
                yield (platform.get("os"), platform.get("architecture")), descriptor["digest"]

    manifests = list(platforms(read_json(PurePosixPath("index.json"))))
    actual = [platform for platform, _ in manifests]
    expected = [("linux", "amd64"), ("linux", "arm64")]
    if len(actual) != 2 or any(platform not in actual for platform in expected):
        raise ValueError(f"{archive}: expected linux/amd64 and linux/arm64, found {actual}")
    return manifests


def contents(archive):
    files = {}
    members = {}
    with tarfile.open(archive, "r:") as package:
        for member in package:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError(f"{archive}: invalid archive path {member.name}")
            if member.isdir():
                continue
            if not member.isfile() or path in files:
                raise ValueError(f"{archive}: invalid or duplicate OCI file {path}")
            with package.extractfile(member) as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if path.parts[:2] == ("blobs", "sha256") and path.name != digest:
                raise ValueError(f"{archive}: corrupt OCI blob {path}")
            files[path] = digest
            members[path] = member
        manifests = require_platforms(package, archive, members)
    if not all(PurePosixPath(name) in files for name in ("index.json", "oci-layout")):
        raise ValueError(f"{archive}: missing OCI index or layout")
    if not any(path.parts[:2] == ("blobs", "sha256") for path in files):
        raise ValueError(f"{archive}: missing OCI blobs")
    return files, manifests


def main():
    if len(sys.argv) != 3:
        print("Usage: repro-compare-images.sh first.tar second.tar | --platforms image.tar", file=sys.stderr)
        return 2
    first, second = sys.argv[1:]
    if first == "--platforms":
        _, manifests = contents(second)
        for (os_name, arch), digest in sorted(manifests):
            print(f"{os_name}/{arch} {digest}")
        return 0
    a, _ = contents(first)
    b, _ = contents(second)
    failed = False
    for path in sorted(a.keys() | b.keys()):
        if a.get(path) != b.get(path):
            print(f"differing OCI file: {path}", file=sys.stderr)
            failed = True
    if not filecmp.cmp(first, second, shallow=False):
        print(f"differing OCI archive: {first} and {second}", file=sys.stderr)
        failed = True
    return int(failed)


try:
    sys.exit(main())
except (OSError, ValueError, tarfile.TarError) as exc:
    print(f"compare OCI archives: {exc}", file=sys.stderr)
    sys.exit(1)
PY

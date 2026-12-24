#!/usr/bin/env bash
# Scan each platform's release ELF and compare the original OCI archives.
set -euo pipefail
exec python3 - "$@" <<'PY'
import filecmp
import hashlib
import json
import re
from pathlib import PurePosixPath
import sys
import tarfile
import zlib


# Paths used by the image build stages and the Go toolchain. The /build/ and
# /root/ checks distinguish an absolute path from Go package names like
# go/build and Vault API paths like /pki/root/sign-self-issued.
BUILDER_PATH = re.compile(rb"(?<![A-Za-z0-9_./@+-])/(?:build|root)/")
BUILDER_STRINGS = (
    b"/usr/local/go/", b"/go/pkg/mod/", b"/tmp/go-build",
    b"/repro-checkout-", b"xkms-repro-user-", b"xkms-repro-host-",
)


def scan_layer(package, member, binary, subject):
    found = False
    try:
        with package.extractfile(member) as blob, tarfile.open(fileobj=blob, mode="r|*") as layer:
            for entry in layer:
                if PurePosixPath(entry.name) != binary:
                    continue
                if not entry.isfile():
                    raise ValueError(f"{subject}: {binary} is not a regular file")
                with layer.extractfile(entry) as stream:
                    data = stream.read()
                if not data.startswith(b"\x7fELF"):
                    raise ValueError(f"{subject}: {binary} is not an ELF binary")
                for marker in BUILDER_STRINGS:
                    if marker in data:
                        raise ValueError(f"{subject}: {binary} contains builder string {marker.decode()!r}")
                if match := BUILDER_PATH.search(data):
                    raise ValueError(f"{subject}: {binary} contains builder string {match.group().decode()!r}")
                found = True
    except (OSError, EOFError, tarfile.TarError, zlib.error) as exc:
        raise ValueError(f"{subject}: cannot read OCI layer: {exc}") from exc
    return found


def require_platforms(package, archive, members, binary):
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
                config = descriptor_path(manifest.get("config", {}))
                layers = [descriptor_path(layer) for layer in manifest.get("layers", [])]
                for content in [config, *layers]:
                    if content not in members:
                        raise ValueError(f"{archive}: missing OCI file {content}")
                platform = descriptor.get("platform", {})
                os_name, arch = platform.get("os"), platform.get("architecture")
                if binary is not None:
                    found = False
                    for layer in layers:
                        subject = f"{archive}: {os_name}/{arch} layer {layer}"
                        if scan_layer(package, members[layer], binary, subject):
                            found = True
                    if not found:
                        raise ValueError(f"{archive}: {os_name}/{arch} missing binary {binary}")
                yield (os_name, arch), descriptor["digest"]

    manifests = list(platforms(read_json(PurePosixPath("index.json"))))
    actual = [platform for platform, _ in manifests]
    expected = [("linux", "amd64"), ("linux", "arm64")]
    if len(actual) != 2 or any(platform not in actual for platform in expected):
        raise ValueError(f"{archive}: expected linux/amd64 and linux/arm64, found {actual}")
    return manifests


def contents(archive, binary=None):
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
        manifests = require_platforms(package, archive, members, binary)
    if not all(PurePosixPath(name) in files for name in ("index.json", "oci-layout")):
        raise ValueError(f"{archive}: missing OCI index or layout")
    if not any(path.parts[:2] == ("blobs", "sha256") for path in files):
        raise ValueError(f"{archive}: missing OCI blobs")
    return files, manifests


def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--platforms":
        _, manifests = contents(args[1])
        for (os_name, arch), digest in sorted(manifests):
            print(f"{os_name}/{arch} {digest}")
        return 0
    if len(args) != 3 or args[0] not in ("xkmsd", "xkmsctl"):
        print("Usage: repro-compare-images.sh {xkmsd|xkmsctl} first.tar second.tar | --platforms image.tar",
              file=sys.stderr)
        return 2
    name, first, second = args
    binary = PurePosixPath("usr/local/bin", name)
    a, _ = contents(first, binary)
    b, _ = contents(second, binary)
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

#!/usr/bin/env bash
# Scan each platform's release ELF and compare the original OCI archives.
# --platforms prints each platform of an archive with its manifest digest.
# --binaries searches standalone ELF files for the same builder strings.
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


# Paths used by the image build stages and the Go toolchain. /build/ and /root/
# are found whatever byte stands before them: the linker packs Go strings
# without a separator, so a leaked path can directly follow any other string.
# The lookahead leaves the closing slash for a match that starts there.
BUILDER_PATH = re.compile(rb"/(?:build|root)(?=/)")
# The only texts in which the match is not a builder path. Each is written out
# in full and covers just the match inside it, so a builder path before or
# after one is still found.
HARMLESS_TEXTS = (
    # Source files of the standard library package go/build. The Go line table
    # names them without a directory before them, each between two NUL bytes.
    b"\x00go/build/build.go\x00",
    b"\x00go/build/gc.go\x00",
    # Path in the sudo list of github.com/hashicorp/vault/api.
    b"/pki/root/sign-self-issued",
    # Two paths of the same list, /pki/root and /sys/seal, which the linker
    # puts one after the other.
    b"/pki/root/sys/seal",
)
BUILDER_STRINGS = (
    b"/usr/local/go/", b"/go/pkg/mod/", b"/tmp/go-build",
    b"/repro-checkout-", b"xkms-repro-user-", b"xkms-repro-host-",
)


def builder_path(data):
    for match in BUILDER_PATH.finditer(data):
        prefix = match.group() + b"/"
        if not any(data.startswith(text, match.start() - text.index(prefix))
                   for text in HARMLESS_TEXTS
                   if prefix in text and match.start() >= text.index(prefix)):
            return prefix
    return None


def builder_string(data):
    for marker in BUILDER_STRINGS:
        if marker in data:
            return marker
    return builder_path(data)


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
                if marker := builder_string(data):
                    raise ValueError(f"{subject}: {binary} contains builder string {marker.decode()!r}")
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


def scan_binaries(paths):
    failed = False
    for path in paths:
        with open(path, "rb") as stream:
            data = stream.read()
        if data.startswith(b"\x7fELF") and (marker := builder_string(data)):
            print(f"{path}: contains builder string {marker.decode()!r}", file=sys.stderr)
            failed = True
    return int(failed)


def main():
    args = sys.argv[1:]
    if len(args) > 1 and args[0] == "--binaries":
        return scan_binaries(args[1:])
    if len(args) == 2 and args[0] == "--platforms":
        _, manifests = contents(args[1])
        for (os_name, arch), digest in sorted(manifests):
            print(f"{os_name}/{arch} {digest}")
        return 0
    if len(args) != 3 or args[0] not in ("xkmsd", "xkmsctl"):
        print("Usage: repro-compare-images.sh {xkmsd|xkmsctl} first.tar second.tar"
              " | --platforms image.tar | --binaries file...", file=sys.stderr)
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

#!/usr/bin/env bash
# Compare the actual OCI archives and identify differing OCI files/layers.
set -euo pipefail
exec python3 - "$@" <<'PY'
import filecmp
import hashlib
from pathlib import PurePosixPath
import sys
import tarfile


def contents(archive):
    files = {}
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
    if not all(PurePosixPath(name) in files for name in ("index.json", "oci-layout")):
        raise ValueError(f"{archive}: missing OCI index or layout")
    if not any(path.parts[:2] == ("blobs", "sha256") for path in files):
        raise ValueError(f"{archive}: missing OCI blobs")
    return files


def main():
    if len(sys.argv) != 3:
        print("Usage: repro-compare-images.sh first.tar second.tar", file=sys.stderr)
        return 2
    first, second = sys.argv[1:]
    a, b = contents(first), contents(second)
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

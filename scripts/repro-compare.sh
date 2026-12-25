#!/usr/bin/env bash
# Compare the release assets from two independent builders, including ELF
# binaries that must not contain builder-specific strings.
set -euo pipefail
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
exec python3 - "$script_dir/repro-compare-images.sh" "$@" <<'PY'
import argparse
import filecmp
import mmap
import os
from pathlib import Path
import subprocess
import sys


def assets(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"invalid asset directory: {root}")

    def walk(directory):
        with os.scandir(directory) as entries:
            for entry in entries:
                path = Path(entry.path)
                if entry.is_dir(follow_symlinks=False):
                    yield from walk(path)
                elif entry.is_file(follow_symlinks=False):
                    yield path.relative_to(root), path
                else:
                    raise ValueError(f"invalid asset: {path}")

    files = dict(walk(root))
    if not files:
        raise ValueError(f"empty asset directory: {root}")
    return files


def builder_strings(path, markers):
    with path.open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            return
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            for marker in markers:
                if data.find(os.fsencode(marker)) >= 0:
                    yield marker


def main():
    path_scanner = sys.argv.pop(1)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--forbid", action="append", default=[],
                        help="builder-specific string forbidden in ELF assets")
    args = parser.parse_args()
    if "" in args.forbid:
        parser.error("empty forbidden string")

    first = assets(args.first)
    second = assets(args.second)
    failed = False
    for name in sorted(first.keys() | second.keys()):
        if name not in first:
            print(f"extra asset in {args.second}: {name}", file=sys.stderr)
            failed = True
        elif name not in second:
            print(f"missing asset in {args.second}: {name}", file=sys.stderr)
            failed = True
        elif not filecmp.cmp(first[name], second[name], shallow=False):
            print(f"differing asset: {name}", file=sys.stderr)
            failed = True
    for files in (first, second):
        for name, path in sorted(files.items()):
            for marker in builder_strings(path, args.forbid):
                print(f"{path}: contains builder string {marker!r}", file=sys.stderr)
                failed = True
        # The image scan's search for the builder paths no leg names itself.
        scan = subprocess.run(["bash", path_scanner, "--binaries", *files.values()], check=False)
        if scan.returncode != 0:
            failed = True
    return int(failed)


try:
    sys.exit(main())
except (OSError, ValueError) as exc:
    print(f"compare release assets: {exc}", file=sys.stderr)
    sys.exit(1)
PY

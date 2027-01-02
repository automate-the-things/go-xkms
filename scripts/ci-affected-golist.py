#!/usr/bin/env python3
"""The package listing of ci-affected.py select (its --golist-cmd), go-xkms #3841.

  usage: scripts/ci-affected-golist.py <tagset>...

Prints `@@ci-affected tags=<tagset>` and `go list -json` objects for each tag
set, as the selector's own listing does, with two additions its graph needs:

  - The unit tests run with the Makefile's coverage unit tags (make
    print-coverage-unit-tags), so an import in a file behind one of them is an
    edge. Each tag set's listing also holds the listing with those tags. The
    selector merges the objects of one package. It sees only the tag sets it
    asked for, so the tags it hands to the build do not change.
  - sdk/go is a module of its own that root packages import and that imports
    root packages. It is listed too, with its directories relative to the
    repository root.

With TOOLCHAIN_IMAGE set, one container of that image makes every listing;
without it, they run in place. Every doubt is an error (exit 1), on which the
selector runs every package: a listing that is empty or that holds a package
go could not load, itself or a dependency, or tags the Makefile does not print on one line.
"""
import json
import os
import re
import subprocess
import sys

MODULES = (".", "sdk/go")
FIELDS = ",".join((
    "Dir", "ImportPath", "Root", "Module", "Error", "DepsErrors", "Imports", "TestImports", "XTestImports",
    "CgoFiles", "CFiles", "CXXFiles", "MFiles", "HFiles", "FFiles", "SFiles", "SwigFiles",
    "SwigCXXFiles", "SysoFiles", "EmbedFiles", "TestEmbedFiles", "XTestEmbedFiles"))
MARK = "@@golist "
OUT_MARK = "@@ci-affected tags="
TAGS_OK = re.compile(r"[A-Za-z0-9_.]+(?:[ ,]+[A-Za-z0-9_.]+)*")


def fail(why):
    sys.exit(f"ci-affected-golist: {why}")


def script(tagsets):
    """The shell script of every listing: `unit` first, then each tag set."""
    lines = ["set -e", "unit=$(make --no-print-directory print-coverage-unit-tags)",
             f"printf '{MARK}tags %s\\n' \"$unit\""]
    for i, tags in enumerate([None] + tagsets):
        arg = '"$unit"' if tags is None else f"'{tags}'"
        for mod in MODULES:
            lines.append(f"echo '{MARK}{i} {mod}'")
            lines.append(f"(cd '{mod}' && go list -e -json='{FIELDS}' -tags {arg} ./...)")
    return "\n".join(lines)


def objects(text, where):
    dec, i, out = json.JSONDecoder(), 0, []
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return out
        try:
            obj, i = dec.raw_decode(text, i)
        except ValueError as e:
            fail(f"{where}: unreadable go list output: {e}")
        out.append(obj)


def listing(text, mod, where):
    """The packages of one module, with the repository root as module root."""
    pkgs = objects(text, where)
    if not pkgs:
        fail(f"{where}: go list printed no package")
    for p in pkgs:
        name = p.get("ImportPath")
        if p.get("Error"):
            fail(f"{where}: {name}: {p['Error'].get('Err')}")
        # An import go cannot resolve is an error of the dependency, and
        # go list -e ends with 0.
        if p.get("DepsErrors"):
            fail(f"{where}: {name}: a dependency: {(p['DepsErrors'][0] or {}).get('Err')}")
        root = (p.get("Module") or {}).get("Dir") or ""
        if mod != ".":
            if not root.endswith("/" + mod):
                fail(f"{where}: {name}: module directory {root!r} is not {mod}")
            root = root[:-len(mod) - 1]
        if not root or not (p.get("Dir", "") + "/").startswith(root + "/"):
            fail(f"{where}: {name} is not in the repository")
        p["Module"] = {"Dir": root}
    return pkgs


def main(tagsets):
    if not tagsets:
        fail("no tag set")
    for t in tagsets:
        if t and not TAGS_OK.fullmatch(t):
            fail(f"tags with unexpected characters: {t!r}")
    image = os.environ.get("TOOLCHAIN_IMAGE", "")
    cmd = ["scripts/in-toolchain-image.sh", image] if image else ["sh", "-c"]
    r = subprocess.run(cmd + [script(tagsets)], stdout=subprocess.PIPE, text=True)
    if r.returncode != 0:
        fail(f"the listing command exited {r.returncode}")
    head, *parts = re.split(rf"(?m)^{MARK}", r.stdout)
    if head.strip() or not parts or not TAGS_OK.fullmatch(parts[0].removeprefix("tags ").rstrip("\n")):
        fail("make print-coverage-unit-tags did not print the tags on one line")
    want = [(i, mod) for i in range(len(tagsets) + 1) for mod in MODULES]
    if len(parts) != len(want) + 1:
        fail(f"{len(parts) - 1} listings, want {len(want)}")
    found = {}
    for (i, mod), part in zip(want, parts[1:]):
        name, _, text = part.partition("\n")
        if name != f"{i} {mod}":
            fail(f"listing {name!r}, want {i} {mod}")
        where = f"{mod} with {'the unit tags' if i == 0 else 'tags ' + repr(tagsets[i - 1])}"
        found.setdefault(i, []).extend(listing(text, mod, where))
    for i, tags in enumerate(tagsets, 1):
        print(OUT_MARK + tags)
        for p in found[i] + found[0]:
            print(json.dumps(p))


if __name__ == "__main__":
    main(sys.argv[1:])

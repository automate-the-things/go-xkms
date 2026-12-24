#!/usr/bin/env python3
"""Convert the release build's Go module list to a CycloneDX JSON SBOM.

Run go list -mod=readonly -m -json all with GOWORK=off in the built
module's directory, using the same checkout and module resolution as
the build. Pipe its output here with pipefail enabled. A module list
includes transitive modules and the effective targets of replacements.

Usage: release-module-sbom.py MODULE RELEASE_TAG < resolved-modules.json
"""
import argparse
import json
import sys
from urllib.parse import quote

ROOT = "github.com/jeremyhahn/go-xkms"
SDK = ROOT + "/sdk/go"
LOCAL_REPLACEMENTS = {
    ROOT: (SDK, "./sdk/go"),
    SDK: (ROOT, "../.."),
}


def module_records(stream):
    decoder = json.JSONDecoder()
    while stream.strip():
        record, end = decoder.raw_decode(stream.lstrip())
        stream = stream.lstrip()[end:]
        if (not isinstance(record, dict) or not isinstance(record.get("Path"), str)
                or not record["Path"]):
            raise ValueError("module record has no path")
        if not isinstance(record.get("Main", False), bool):
            raise ValueError(f"module {record['Path']} has an invalid Main flag")
        if record.get("Error"):
            raise ValueError(f"could not resolve {record['Path']}: {record['Error']}")
        yield record


def component(path, version, properties=None):
    if not isinstance(path, str) or not path or not isinstance(version, str) or not version:
        raise ValueError(f"module {path!r} has no resolved path or version")
    purl = f"pkg:golang/{quote(path, safe='/')}@{quote(version, safe='')}"
    result = {
        "type": "library",
        "bom-ref": purl,
        "name": path,
        "version": version,
        "purl": purl,
    }
    if properties:
        result["properties"] = properties
    return result


def dependency(record, module, release_tag):
    path = record["Path"]
    version = record.get("Version")
    if not version:
        raise ValueError(f"module {path} has no selected version")
    properties = []
    effective = record
    if "Replace" in record:
        effective = record["Replace"]
        if not isinstance(effective, dict) or effective.get("Error"):
            raise ValueError(f"could not resolve replacement for {path}: {effective}")
        properties.append({"name": "go:replaces", "value": f"{path}@{version}"})
        if effective.get("Version"):
            path = effective.get("Path")
            version = effective["Version"]
        else:
            # Both local replacements are released at the same tag and come
            # from the same checkout. No other local source has a release
            # identity we can reliably describe.
            if (path, effective.get("Path")) != LOCAL_REPLACEMENTS[module]:
                raise ValueError(f"unidentified local replacement for {path}: {effective.get('Path')}")
            version = release_tag
    if effective.get("Sum"):
        # Go's h1 checksum is a module directory hash, not a raw file hash.
        properties.append({"name": "go:checksum", "value": effective["Sum"]})
    return component(path, version, properties)


def generate(records, module, release_tag):
    if module not in LOCAL_REPLACEMENTS or not release_tag.startswith("v") or len(release_tag) == 1:
        raise ValueError("expected a released Go module and its v-prefixed release tag")
    main = None
    components = []
    seen = set()
    for record in records:
        path = record["Path"]
        if path in seen:
            raise ValueError(f"duplicate module {path}")
        seen.add(path)
        if record.get("Main"):
            if main is not None or path != module:
                raise ValueError(f"unexpected main module {path}, expected {module}")
            main = component(module, release_tag)
        else:
            components.append(dependency(record, module, release_tag))
    if main is None:
        raise ValueError(f"missing main module {module}")
    refs = {main["bom-ref"]}
    for item in components:
        ref = item["bom-ref"]
        if ref in refs:
            raise ValueError(f"duplicate effective component {ref}")
        refs.add(ref)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": main},
        "components": sorted(components, key=lambda item: item["bom-ref"]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", choices=LOCAL_REPLACEMENTS)
    parser.add_argument("release_tag")
    args = parser.parse_args()
    try:
        bom = generate(module_records(sys.stdin.read()), args.module, args.release_tag)
    except (ValueError, TypeError) as exc:
        parser.exit(1, f"release-module-sbom: {exc}\n")
    json.dump(bom, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

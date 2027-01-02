#!/usr/bin/env bash
# Scan every platform image of a compared OCI archive before its publication.
# TRIVY_DIGEST names the scanner image. The archive itself is only read.
set -euo pipefail
if [[ $# != 1 || -z "$1" ]]; then
    echo "Usage: TRIVY_DIGEST=sha256:... $0 image.tar" >&2
    exit 2
fi
archive=$1
scanner="aquasec/trivy:0.75.0@${TRIVY_DIGEST:?TRIVY_DIGEST names no scanner image}"
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
CID=
cleanup() {
    if [[ -n "$CID" ]]; then docker rm -f "$CID" >/dev/null 2>&1 || true; fi
    rm -rf "${work:?}"
}
trap cleanup EXIT

# BuildKit's index.json names only the image index, and the platforms lie one
# level below. Trivy looks for a digest in index.json alone, so each platform
# gets a layout whose index.json names its manifest directly.
write_layout() {
    local digest=$1 layout=$2
    mkdir "$layout"
    cp "$work/image/oci-layout" "$layout/oci-layout"
    cp -al "$work/image/blobs" "$layout/blobs"
    python3 - "$work/image" "$digest" "$layout/index.json" <<'PY'
import json
from pathlib import Path
import sys

image, digest, output = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])


def descriptors(index):
    for descriptor in index.get("manifests", []):
        yield descriptor
        algorithm, _, name = descriptor["digest"].partition(":")
        with (image / "blobs" / algorithm / name).open("rb") as stream:
            yield from descriptors(json.load(stream))


for descriptor in descriptors(json.loads((image / "index.json").read_bytes())):
    if descriptor["digest"] == digest:
        output.write_text(json.dumps({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [descriptor],
        }))
        break
else:
    sys.exit(f"{image}: no manifest {digest}")
PY
}

# This also refuses an archive without both release platforms.
platforms=$(bash "$script_dir/repro-compare-images.sh" --platforms "$archive")
mapfile -t images <<< "$platforms"
if [[ -z "$platforms" ]]; then
    echo "$archive: no platform image to scan" >&2
    exit 1
fi
mkdir "$work/image"
tar -xf "$archive" -C "$work/image"
docker pull "$scanner"

# A finding does not end the loop, so the log shows every platform's findings.
# Any other failure ends the script.
failed=0
for image in "${images[@]}"; do
    read -r platform digest <<< "$image"
    layout="$work/${platform//\//-}"
    write_layout "$digest" "$layout"
    echo "Scanning $platform $digest"
    CID=$(docker create "$scanner" image --input "/layout@$digest" --platform "$platform" \
        --format table --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 --no-progress)
    # Copy the layout through the Docker API: the daemon's host may not have
    # this script's directories.
    docker cp "$layout/." "$CID:/layout"
    if ! docker start -a "$CID"; then
        echo "$archive: the scan of $platform failed" >&2
        failed=1
    fi
    docker rm "$CID" >/dev/null
    CID=
done
exit "$failed"

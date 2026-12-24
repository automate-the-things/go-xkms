#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
export TRIVY_DIGEST=sha256:scanner
export FAKE_DOCKER="$tmp/docker"
mkdir "$tmp/bin"

# This docker keeps a container as a directory. Its scanner resolves the input
# reference as Trivy does: only a top-level entry of index.json matches.
cat > "$tmp/bin/docker" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
command=$1
shift
printf '%s %s\n' "$command" "$*" >> "$FAKE_DOCKER/calls"
if [[ "$command" == "${FAKE_REFUSE:-}" ]]; then
    echo "docker $command refused" >&2
    exit 125
fi
case "$command" in
    pull) ;;
    create)
        container=$(mktemp -d "$FAKE_DOCKER/container.XXXXXX")
        printf '%s\n' "$@" > "$container/args"
        echo "${container##*/}"
        ;;
    cp)
        target=$2
        mkdir -p "$FAKE_DOCKER/${target%%:*}${target#*:}"
        cp -r "$1" "$FAKE_DOCKER/${target%%:*}${target#*:}"
        ;;
    start)
        container="$FAKE_DOCKER/${*: -1}"
        python3 - "$container" <<'PY'
import json
import os
from pathlib import Path
import sys

container = Path(sys.argv[1])
args = (container / "args").read_text().splitlines()
path, _, digest = args[args.index("--input") + 1].partition("@")
platform = args[args.index("--platform") + 1]
layout = container / path.lstrip("/")
entries = json.loads((layout / "index.json").read_bytes())["manifests"]
entry = next((entry for entry in entries if entry["digest"] == digest), None)
if entry is None:
    sys.exit("invalid OCI image ref")
manifest = json.loads((layout / "blobs" / digest.replace(":", "/")).read_bytes())
for content in [manifest["config"], *manifest["layers"]]:
    if not (layout / "blobs" / content["digest"].replace(":", "/")).is_file():
        sys.exit(f"missing blob {content['digest']}")
config = json.loads((layout / "blobs" / manifest["config"]["digest"].replace(":", "/")).read_bytes())
if f"{config['os']}/{config['architecture']}" != platform:
    sys.exit(f"{digest} is not {platform}")
with open(os.environ["FAKE_DOCKER"] + "/scans", "a") as scans:
    print(platform, len(entries), entry["mediaType"], file=scans)
if platform == os.environ.get("FAKE_FINDING"):
    print("CVE-0000-0000 CRITICAL")
    sys.exit(1)
PY
        ;;
    rm) rm -rf "${FAKE_DOCKER:?}/${*: -1}" ;;
    *) echo "unexpected docker $command" >&2; exit 2 ;;
esac
FAKE
chmod 755 "$tmp/bin/docker"
export PATH="$tmp/bin:$PATH"

blob() {
    local content=$1 digest
    digest=$(printf '%s' "$content" | sha256sum)
    digest=${digest%% *}
    printf '%s' "$content" > "$tmp/layout/blobs/sha256/$digest"
    printf '%s\n' "$digest"
}

# pack writes the form BuildKit does: index.json names one image index, which
# names the platform manifests.
pack() {
    local dest=$1 arch layer config manifest='' index entries=''
    shift
    rm -rf "${tmp:?}/layout"
    mkdir -p "$tmp/layout/blobs/sha256"
    printf '{"imageLayoutVersion":"1.0.0"}' > "$tmp/layout/oci-layout"
    for arch in "$@"; do
        layer=$(blob "layer $arch")
        config=$(blob "{\"os\":\"linux\",\"architecture\":\"$arch\"}")
        manifest=$(blob "{\"config\":{\"digest\":\"sha256:$config\"},\"layers\":[{\"digest\":\"sha256:$layer\"}]}")
        entries+="${entries:+,}{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"digest\":\"sha256:$manifest\",\"platform\":{\"os\":\"linux\",\"architecture\":\"$arch\"}}"
    done
    index=$(blob "{\"manifests\":[$entries]}")
    printf '{"manifests":[{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"sha256:%s"}]}' "$index" > "$tmp/layout/index.json"
    bash scripts/repro-pack-image.sh "$tmp/layout" 1704067200 "$dest"
    printf '%s\n' "$manifest"
}

scan() {
    rm -rf "${FAKE_DOCKER:?}"
    mkdir "$FAKE_DOCKER"
    : > "$FAKE_DOCKER/scans"
    bash scripts/release-image-scan.sh "$1" 2>&1
}

refuse() {
    local want=$1 archive=$2 result
    if result=$(scan "$archive"); then
        echo "Accepted $archive, want: $want" >&2
        exit 1
    fi
    if [[ "$result" != *"$want"* ]]; then
        printf 'want: %s\ngot: %s\n' "$want" "$result" >&2
        exit 1
    fi
}

manifest_type=application/vnd.oci.image.manifest.v1+json
both=$(printf 'linux/%s 1 %s\n' amd64 "$manifest_type" arm64 "$manifest_type")
arm=$(pack "$tmp/image.tar" amd64 arm64)
before=$(sha256sum "$tmp/image.tar")
scan "$tmp/image.tar" >/dev/null
[[ "$(<"$FAKE_DOCKER/scans")" == "$both" ]]
[[ "$(sha256sum "$tmp/image.tar")" == "$before" ]]
calls=$(<"$FAKE_DOCKER/calls")
[[ "$calls" == *"pull aquasec/trivy:0.75.0@sha256:scanner"* ]]
[[ "$calls" == *"--input /layout@sha256:$arm --platform linux/arm64 --format table --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 --no-progress"* ]]
for left in "$FAKE_DOCKER"/container.*; do
    if [[ -e "$left" ]]; then echo "The scan left ${left##*/}" >&2; exit 1; fi
done

# The archive's own layout does not work: its index.json has no platform.
container=$(docker create scanner image --input "/layout@sha256:$arm" --platform linux/arm64)
docker cp "$tmp/layout/." "$container:/layout"
if result=$(docker start -a "$container" 2>&1); then
    echo "The stand-in scanner found a manifest below the top level" >&2
    exit 1
fi
[[ "$result" == *"invalid OCI image ref"* ]]

# A finding on either platform fails, and both are still scanned.
for platform in linux/amd64 linux/arm64; do
    FAKE_FINDING=$platform refuse "the scan of $platform failed" "$tmp/image.tar"
    [[ "$(<"$FAKE_DOCKER/scans")" == "$both" ]]
done

# A scan that cannot start fails.
for command in pull create cp start; do
    FAKE_REFUSE=$command refuse "docker $command refused" "$tmp/image.tar"
    [[ ! -s "$FAKE_DOCKER/scans" ]]
done
(
    unset TRIVY_DIGEST
    refuse "TRIVY_DIGEST names no scanner image" "$tmp/image.tar"
)

pack "$tmp/no-platform.tar" >/dev/null
refuse "expected linux/amd64 and linux/arm64, found []" "$tmp/no-platform.tar"
pack "$tmp/one-platform.tar" amd64 >/dev/null
refuse "expected linux/amd64 and linux/arm64" "$tmp/one-platform.tar"
tar -cf "$tmp/empty.tar" -T /dev/null
refuse "missing OCI file index.json" "$tmp/empty.tar"

arm=$(pack "$tmp/unused.tar" amd64 arm64)
rm "$tmp/layout/blobs/sha256/${arm:?}"
tar -C "$tmp/layout" -cf "$tmp/no-manifest.tar" .
refuse "missing OCI file blobs/sha256/$arm" "$tmp/no-manifest.tar"
[[ ! -e "$FAKE_DOCKER/calls" ]]

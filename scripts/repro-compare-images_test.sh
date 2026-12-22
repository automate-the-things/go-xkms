#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
blob() {
    local content=$1 digest
    digest=$(printf '%s' "$content" | sha256sum)
    digest=${digest%% *}
    printf '%s' "$content" > "$tmp/layout/blobs/sha256/$digest"
    printf '%s\n' "$digest"
}

pack_layer() {
    local content=$1 dest=$2 layer config manifest amd arm index
    rm -rf "$tmp/layout"
    mkdir -p "$tmp/layout/blobs/sha256"
    printf '{"imageLayoutVersion":"1.0.0"}' > "$tmp/layout/oci-layout"
    layer=$(blob "$content")
    config=$(blob '{"os":"linux","architecture":"amd64"}')
    manifest=$(blob "{\"config\":{\"digest\":\"sha256:$config\"},\"layers\":[{\"digest\":\"sha256:$layer\"}]}")
    amd="{\"digest\":\"sha256:$manifest\",\"platform\":{\"os\":\"linux\",\"architecture\":\"amd64\"}}"
    arm=
    if [[ ${3:-both} == both ]]; then
        config=$(blob '{"os":"linux","architecture":"arm64"}')
        manifest=$(blob "{\"config\":{\"digest\":\"sha256:$config\"},\"layers\":[{\"digest\":\"sha256:$layer\"}]}")
        arm=",{\"digest\":\"sha256:$manifest\",\"platform\":{\"os\":\"linux\",\"architecture\":\"arm64\"}}"
    fi
    index=$(blob "{\"manifests\":[$amd$arm]}")
    printf '{"manifests":[{"digest":"sha256:%s"}]}' "$index" > "$tmp/layout/index.json"
    bash scripts/repro-pack-image.sh "$tmp/layout" 1704067200 "$dest"
    printf '%s\n' "$layer"
}

first=$(pack_layer 'original apt layer' "$tmp/a.tar")
(umask 077; pack_layer 'original apt layer' "$tmp/b.tar" >/dev/null)
bash scripts/repro-compare-images.sh "$tmp/a.tar" "$tmp/b.tar"
platforms=$(bash scripts/repro-compare-images.sh --platforms "$tmp/a.tar")
[[ "$platforms" == *"linux/amd64 sha256:"* ]]
[[ "$platforms" == *"linux/arm64 sha256:"* ]]
second=$(pack_layer 'changed apt layer' "$tmp/b.tar")
if result=$(bash scripts/repro-compare-images.sh "$tmp/a.tar" "$tmp/b.tar" 2>&1); then
    echo "Accepted differing OCI layers" >&2
    exit 1
fi
[[ "$result" == *"blobs/sha256/$first"* ]]
[[ "$result" == *"blobs/sha256/$second"* ]]
[[ "$result" == *"differing OCI archive"* ]]

printf 'invalid bytes' > "$tmp/layout/blobs/sha256/$first"
tar -C "$tmp/layout" -cf "$tmp/corrupt.tar" .
if result=$(bash scripts/repro-compare-images.sh "$tmp/a.tar" "$tmp/corrupt.tar" 2>&1); then
    echo "Accepted corrupt OCI layer" >&2
    exit 1
fi
[[ "$result" == *"corrupt OCI blob blobs/sha256/$first"* ]]

pack_layer 'original apt layer' "$tmp/amd64-only.tar" amd64 >/dev/null
if result=$(bash scripts/repro-compare-images.sh "$tmp/amd64-only.tar" "$tmp/amd64-only.tar" 2>&1); then
    echo "Accepted an image without an arm64 manifest" >&2
    exit 1
fi
[[ "$result" == *"expected linux/amd64 and linux/arm64"* ]]


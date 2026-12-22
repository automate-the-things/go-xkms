#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/layout/blobs/sha256"
printf '{}' > "$tmp/layout/index.json"
printf '{"imageLayoutVersion":"1.0.0"}' > "$tmp/layout/oci-layout"
pack_layer() {
    local content=$1 dest=$2 digest
    digest=$(printf '%s' "$content" | sha256sum)
    digest=${digest%% *}
    printf '%s' "$content" > "$tmp/layout/blobs/sha256/$digest"
    tar --sort=name --mtime=@1704067200 --owner=0 --group=0 --numeric-owner --format=ustar \
        -C "$tmp/layout" -cf "$dest" .
    rm "$tmp/layout/blobs/sha256/$digest"
    printf '%s\n' "$digest"
}

first=$(pack_layer 'original apt layer' "$tmp/a.tar")
pack_layer 'original apt layer' "$tmp/b.tar" >/dev/null
bash scripts/repro-compare-images.sh "$tmp/a.tar" "$tmp/b.tar"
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


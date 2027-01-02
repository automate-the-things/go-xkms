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

layer_blob() {
    tar --sort=name --mtime=@1704067200 --owner=0 --group=0 --numeric-owner \
        --mode='u+rwX,go+rX,go-w' -C "$tmp/layer" -cf - . | gzip -n > "$tmp/layer.tar.gz"
    local digest
    digest=$(sha256sum "$tmp/layer.tar.gz")
    digest=${digest%% *}
    cp "$tmp/layer.tar.gz" "$tmp/layout/blobs/sha256/$digest"
    printf '%s\n' "$digest"
}

binary_layer() {
    rm -rf "$tmp/layer"
    mkdir -p "$tmp/layer/usr/local/bin"
    if [[ "$1" != missing ]]; then
        printf '%b' "$1" > "$tmp/layer/usr/local/bin/$2"
    fi
    layer_blob
}

pack_layer() {
    local content=$1 dest=$2 layer binary config manifest amd arm index
    local name=${4:-xkmsd} arm_payload=${5:-'\x7fELF\0go/build/build.go\0'}
    rm -rf "$tmp/layout"
    mkdir -p "$tmp/layout/blobs/sha256"
    printf '{"imageLayoutVersion":"1.0.0"}' > "$tmp/layout/oci-layout"
    rm -rf "$tmp/layer"
    mkdir "$tmp/layer"
    printf '%s' "$content" > "$tmp/layer/apt"
    if [[ "$content" == malformed ]]; then
        layer=$(blob 'this blob is not a layer tar')
    else
        layer=$(layer_blob)
    fi
    binary=$(binary_layer '\x7fELFclean' "$name")
    config=$(blob '{"os":"linux","architecture":"amd64"}')
    manifest=$(blob "{\"config\":{\"digest\":\"sha256:$config\"},\"layers\":[{\"digest\":\"sha256:$layer\"},{\"digest\":\"sha256:$binary\"}]}")
    amd="{\"digest\":\"sha256:$manifest\",\"platform\":{\"os\":\"linux\",\"architecture\":\"amd64\"}}"
    arm=
    if [[ ${3:-both} == both ]]; then
        binary=$(binary_layer "$arm_payload" "$name")
        config=$(blob '{"os":"linux","architecture":"arm64"}')
        manifest=$(blob "{\"config\":{\"digest\":\"sha256:$config\"},\"layers\":[{\"digest\":\"sha256:$layer\"},{\"digest\":\"sha256:$binary\"}]}")
        arm=",{\"digest\":\"sha256:$manifest\",\"platform\":{\"os\":\"linux\",\"architecture\":\"arm64\"}}"
    fi
    index=$(blob "{\"manifests\":[$amd$arm]}")
    printf '{"manifests":[{"digest":"sha256:%s"}]}' "$index" > "$tmp/layout/index.json"
    bash scripts/repro-pack-image.sh "$tmp/layout" 1704067200 "$dest"
    printf '%s\n' "$layer"
}

first=$(pack_layer 'original apt layer' "$tmp/a.tar")
(umask 077; pack_layer 'original apt layer' "$tmp/b.tar" >/dev/null)
bash scripts/repro-compare-images.sh xkmsd "$tmp/a.tar" "$tmp/b.tar"
platforms=$(bash scripts/repro-compare-images.sh --platforms "$tmp/a.tar")
[[ "$platforms" == *"linux/amd64 sha256:"* ]]
[[ "$platforms" == *"linux/arm64 sha256:"* ]]
second=$(pack_layer 'changed apt layer' "$tmp/b.tar")
if result=$(bash scripts/repro-compare-images.sh xkmsd "$tmp/a.tar" "$tmp/b.tar" 2>&1); then
    echo "Accepted differing OCI layers" >&2
    exit 1
fi
[[ "$result" == *"blobs/sha256/$first"* ]]
[[ "$result" == *"blobs/sha256/$second"* ]]
[[ "$result" == *"differing OCI archive"* ]]

printf 'invalid bytes' > "$tmp/layout/blobs/sha256/$first"
tar -C "$tmp/layout" -cf "$tmp/corrupt.tar" .
if result=$(bash scripts/repro-compare-images.sh xkmsd "$tmp/a.tar" "$tmp/corrupt.tar" 2>&1); then
    echo "Accepted corrupt OCI layer" >&2
    exit 1
fi
[[ "$result" == *"corrupt OCI blob blobs/sha256/$first"* ]]

pack_layer 'original apt layer' "$tmp/amd64-only.tar" amd64 >/dev/null
if result=$(bash scripts/repro-compare-images.sh xkmsd "$tmp/amd64-only.tar" "$tmp/amd64-only.tar" 2>&1); then
    echo "Accepted an image without an arm64 manifest" >&2
    exit 1
fi
[[ "$result" == *"expected linux/amd64 and linux/arm64"* ]]

# A builder path in either image can survive a byte-for-byte comparison.
for name in xkmsd xkmsctl; do
    # Both binaries link the Vault API, whose sudo paths contain /pki/root/.
    pack_layer apt "$tmp/clean.tar" both "$name" \
        '\x7fELF\0go/build/build.go\0/pki/root/sign-self-issued\0^/pki/root/sign-self-issued$' >/dev/null
    bash scripts/repro-compare-images.sh "$name" "$tmp/clean.tar" "$tmp/clean.tar"
    pack_layer apt "$tmp/leaky.tar" both "$name" '\x7fELF\0/build/cmd/leak.go' >/dev/null
    cp "$tmp/leaky.tar" "$tmp/leaky-copy.tar"
    if result=$(bash scripts/repro-compare-images.sh "$name" "$tmp/leaky.tar" "$tmp/leaky-copy.tar" 2>&1); then
        echo "Accepted identical OCI archives with a builder path in $name" >&2
        exit 1
    fi
    [[ "$result" == *"linux/arm64 layer "*"usr/local/bin/$name contains builder string '/build/'"* ]]
    pack_layer apt "$tmp/leaky.tar" both "$name" '\x7fELF\0/root/go/leak.go' >/dev/null
    if result=$(bash scripts/repro-compare-images.sh "$name" "$tmp/leaky.tar" "$tmp/leaky.tar" 2>&1); then
        echo "Accepted identical OCI archives with a root home path in $name" >&2
        exit 1
    fi
    [[ "$result" == *"linux/arm64 layer "*"usr/local/bin/$name contains builder string '/root/'"* ]]
done

# The linker packs Go strings without a separator, so any byte can stand
# directly before a builder path.
refuse_builder_path() {
    local payload=$1 prefix=$2 result
    pack_layer apt "$tmp/leaky.tar" both xkmsd "$payload" >/dev/null
    if result=$(bash scripts/repro-compare-images.sh xkmsd "$tmp/leaky.tar" "$tmp/leaky.tar" 2>&1); then
        echo "Accepted a binary with a builder path: $payload" >&2
        exit 1
    fi
    [[ "$result" == *"linux/arm64 layer "*"usr/local/bin/xkmsd contains builder string '$prefix'"* ]]
}
refuse_builder_path '\x7fELFclean/build/cmd/leak.go' /build/
refuse_builder_path '\x7fELFclean/root/go/leak.go' /root/

# Each harmless text passes alone and hides no builder path next to it.
for text in '\0go/build/build.go\0' '\0go/build/gc.go\0' /pki/root/sign-self-issued /pki/root/sys/seal; do
    pack_layer apt "$tmp/clean.tar" both xkmsd "\x7fELFclean$text" >/dev/null
    bash scripts/repro-compare-images.sh xkmsd "$tmp/clean.tar" "$tmp/clean.tar"
    refuse_builder_path "\x7fELF$text/build/cmd/leak.go" /build/
    refuse_builder_path "\x7fELF$text/root/go/leak.go" /root/
    refuse_builder_path "\x7fELF/build/cmd/leak$text" /build/
done
# Only the whole text is harmless, not its start.
refuse_builder_path '\x7fELF\0go/build/cmd/leak.go' /build/
refuse_builder_path '\x7fELFcargo/build/build.go\0' /build/
refuse_builder_path '\x7fELF/pki/root/go/leak.go' /root/

pack_layer apt "$tmp/missing.tar" both xkmsd missing >/dev/null
if result=$(bash scripts/repro-compare-images.sh xkmsd "$tmp/missing.tar" "$tmp/missing.tar" 2>&1); then
    echo "Accepted a platform without xkmsd" >&2
    exit 1
fi
[[ "$result" == *"linux/arm64 missing binary usr/local/bin/xkmsd"* ]]

pack_layer apt "$tmp/not-elf.tar" both xkmsd 'not an ELF' >/dev/null
if result=$(bash scripts/repro-compare-images.sh xkmsd "$tmp/not-elf.tar" "$tmp/not-elf.tar" 2>&1); then
    echo "Accepted a non-ELF xkmsd" >&2
    exit 1
fi
[[ "$result" == *"linux/arm64 layer "*"usr/local/bin/xkmsd is not an ELF binary"* ]]

pack_layer malformed "$tmp/malformed.tar" >/dev/null
if result=$(bash scripts/repro-compare-images.sh xkmsd "$tmp/malformed.tar" "$tmp/malformed.tar" 2>&1); then
    echo "Accepted an unreadable layer" >&2
    exit 1
fi
[[ "$result" == *"linux/amd64 layer "*"cannot read OCI layer"* ]]

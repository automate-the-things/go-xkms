#!/usr/bin/env bash
# Build the published binaries from the checked-out release commit.
# Run in the digest-pinned Go container with --install-deps for standard legs.
set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
    echo "Usage: $0 {amd64|arm64} {standard|fips} output-dir [--install-deps]" >&2
    exit 2
fi
arch=$1
variant=$2
output=$3
case "$arch" in
    amd64|arm64) ;;
    *) echo "Unsupported release architecture: $arch" >&2; exit 2 ;;
esac
case "$variant" in
    standard|fips) ;;
    *) echo "Unsupported release variant: $variant" >&2; exit 2 ;;
esac
if [[ $# == 4 && $4 != --install-deps ]]; then
    echo "Unknown option: $4" >&2
    exit 2
fi

export GOOS=linux GOARCH="$arch" TZ=UTC LC_ALL=C
export SOURCE_DATE_EPOCH
# In the release container this runs as root on a checkout the runner's user
# owns, which git refuses. Except this directory for these calls only, so that
# no git configuration is written when a person runs the script.
checkout=$(pwd -P)
SOURCE_DATE_EPOCH=$(git -c safe.directory="$checkout" log -1 --format=%ct)
commit=$(git -c safe.directory="$checkout" rev-parse HEAD)
# A per-push release tag is ahead of the VERSION file, so its caller names the
# version.
version=${RELEASE_VERSION:-$(<VERSION)}
[[ -n "$version" ]]
build_date=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)

fips_tag=
if [[ "$variant" == fips ]]; then
    # The module NIST certificate 5581 names, by exact version: "latest",
    # "inprocess" and "certified" move with the toolchain (go-xkms#3956).
    # scripts/check-fips-artifacts.sh checks the result before the upload.
    export GOFIPS140=v1.26.0
    # The fips tag is the other half of a FIPS build: it compiles
    # go-truststrap's X25519 handshake (Noise_NK) out.
    fips_tag=,fips
    cgo=0
    tags="pkcs8,awskms,gcpkms,azurekv,vault,gms_pure_go,qrdb_vlog${fips_tag}"
else
    export GOFIPS140=off
    cgo=1
    tags=pkcs8,tpm2,pkcs11,awskms,gcpkms,azurekv,vault,frost,qrdb_vlog
    if [[ ${4:-} == --install-deps ]]; then
        script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
        snapshot=/etc/apt/sources.list.d/release-snapshot.sources
        sh "$script_dir/release-apt-sources.sh" "$SOURCE_DATE_EPOCH" > "$snapshot"
        apt=(apt-get -o "Dir::Etc::sourcelist=$snapshot" -o Dir::Etc::sourceparts=-)
        "${apt[@]}" update
        "${apt[@]}" install -y --no-install-recommends ca-certificates file git build-essential pkg-config
        if [[ "$arch" == arm64 ]]; then
            dpkg --add-architecture arm64
            "${apt[@]}" update
            "${apt[@]}" install -y --no-install-recommends gcc-aarch64-linux-gnu \
                libtss2-dev:arm64 libicu-dev:arm64 libusb-1.0-0-dev:arm64 libssl-dev:arm64
        else
            "${apt[@]}" install -y --no-install-recommends \
                libtss2-dev libicu-dev libusb-1.0-0-dev libssl-dev
        fi
    fi
    if [[ "$arch" == arm64 ]]; then
        export CC=aarch64-linux-gnu-gcc
    fi
fi

# Keep the legacy lowercase stamps for workflow_dispatch repair of older tags.
# The linker ignores variables absent from the selected main package.
# One line: the current variable names and the pre-#2255 ones older tags declare.
# pkg/xkms.buildVersion is the library version health clients read: under
# -trimpath the package cannot find it any other way.
stamps="-X main.Version=$version -X github.com/jeremyhahn/go-xkms/pkg/xkms.buildVersion=$version -X main.GitCommit=$commit -X main.BuildDate=$build_date -X main.version=$version -X main.commit=$commit -X main.date=$build_date"
stamps+=" -s -w"
ldflags=$stamps
if [[ "$cgo" == 1 ]]; then
    ldflags+=" -linkmode external -extldflags '-static'"
fi

mkdir -p "$output"
build_as=()
if [[ -n "${REPRO_BUILD_USER:-}" ]]; then
    # The container installs dependencies as root, then performs the Go
    # builds as a distinct user with a fresh home and module cache.
    useradd --create-home "$REPRO_BUILD_USER"
    chown "$REPRO_BUILD_USER" "$output"
    builder_home="/home/$REPRO_BUILD_USER"
    build_as=(runuser --preserve-environment -u "$REPRO_BUILD_USER" -- env
        HOME="$builder_home" USER="$REPRO_BUILD_USER" LOGNAME="$REPRO_BUILD_USER"
        GOPATH="$builder_home/go" GOCACHE="$builder_home/.cache/go-build")
fi
for binary in xkmsctl xkmsd; do
    CGO_ENABLED="$cgo" "${build_as[@]}" go build -trimpath -buildvcs=false -ldflags="$ldflags" -tags="$tags" \
        -o "$output/$binary" "./cmd/$binary"
done
# The Kubernetes binaries are pure Go and link go-truststrap too, so a FIPS
# leg adds the fips tag. The plugin has the tags of the Makefile's
# build-kubernetes-kms. The signer takes no gms_pure_go: it does not link
# go-mysql-server, whose regex engine that tag selects.
CGO_ENABLED=0 "${build_as[@]}" go build -trimpath -buildvcs=false -ldflags="$stamps" -tags="kubernetes,gms_pure_go${fips_tag}" \
    -o "$output/xkms-kubernetes-kms" ./cmd/xkms-kubernetes-kms
chmod 755 "$output/xkmsctl" "$output/xkmsd" "$output/xkms-kubernetes-kms"

# A repair may build a tag cut before the signer existed (#3073); a tag that
# has its directory must build it.
if [[ -d ./cmd/xkms-kubernetes-signer ]]; then
    CGO_ENABLED=0 "${build_as[@]}" go build -trimpath -buildvcs=false -ldflags="$stamps" -tags="kubernetes${fips_tag}" \
        -o "$output/xkms-kubernetes-signer" ./cmd/xkms-kubernetes-signer
    chmod 755 "$output/xkms-kubernetes-signer"
else
    echo "Leaving out xkms-kubernetes-signer: this commit has no cmd/xkms-kubernetes-signer"
fi

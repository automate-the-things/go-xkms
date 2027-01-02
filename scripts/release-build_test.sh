#!/usr/bin/env bash
# Exercise the real release build on the native pure-Go leg.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

unset RELEASE_VERSION
version=$(<VERSION)
commit=$(git rev-parse HEAD)
build_date=$(date -u -d "@$(git log -1 --format=%ct)" +%Y-%m-%dT%H:%M:%SZ)

# The release container builds a checkout that another user owns. git refuses
# such a repository unless it is a safe directory, so the script must name it
# for its own git calls and leave the global configuration alone. A stub go
# records the stamps: only what the script passes to go is under test here.
(
    mkdir "$tmp/bin"
    cat > "$tmp/bin/go" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ " $* " != *" -buildvcs=false "* ]]; then
    echo "go build would invoke Git in the checkout owned by another user" >&2
    exit 1
fi
printf '%s\n' "$@" >> "$STUB_GO_LOG"
while [[ $# -gt 0 ]]; do
    if [[ "$1" == -o ]]; then : > "$2"; fi
    shift
done
STUB
    chmod 755 "$tmp/bin/go"
    : > "$tmp/gitconfig"
    export STUB_GO_LOG="$tmp/go.log" PATH="$tmp/bin:$PATH"
    # An exception inherited from the caller's environment would hide the fault.
    unset GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
    export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$tmp/gitconfig" GIT_TEST_ASSUME_DIFFERENT_OWNER=1
    if git rev-parse HEAD >/dev/null 2>&1; then
        echo "git accepted a checkout owned by another user: the ownership case tests nothing" >&2
        exit 1
    fi
    bash scripts/release-build.sh amd64 fips "$tmp/other-owner"
    stamps=$(<"$STUB_GO_LOG")
    [[ "$stamps" == *"-X main.GitCommit=$commit "* ]]
    [[ "$stamps" == *"-X main.BuildDate=$build_date "* ]]
    if [[ -s "$tmp/gitconfig" ]]; then
        echo "release-build.sh wrote to the global git configuration" >&2
        exit 1
    fi

    # The VERSION file names the version, unless the caller does: a per-push
    # release tag is ahead of it.
    [[ "$stamps" == *"-X main.Version=$version "* ]]
    override=99.98.97-alpha
    [[ "$override" != "$version" ]]
    : > "$STUB_GO_LOG"
    RELEASE_VERSION=$override bash scripts/release-build.sh amd64 fips "$tmp/override"
    stamps=$(<"$STUB_GO_LOG")
    if [[ "$stamps" != *"-X main.Version=$override "* || "$stamps" == *"=$version "* ||
        "$stamps" != *"/pkg/xkms.buildVersion=$override "* ]]; then
        echo "release-build.sh did not stamp RELEASE_VERSION in place of VERSION" >&2
        exit 1
    fi

    # Every build of a FIPS leg carries the fips tag, and no standard one does.
    [[ "$(grep -c '^-tags=.*,fips$' "$STUB_GO_LOG")" == 4 ]]
    [[ "$(grep -c '^-tags=' "$STUB_GO_LOG")" == 4 ]]
    : > "$STUB_GO_LOG"
    bash scripts/release-build.sh amd64 standard "$tmp/standard"
    [[ "$(grep -c '^-tags=' "$STUB_GO_LOG")" == 4 ]]
    if grep '^-tags=.*fips' "$STUB_GO_LOG"; then
        echo "a standard build carries the fips tag" >&2
        exit 1
    fi
)

# A commit from before the signer existed builds the other binaries.
(
    export STUB_GO_LOG="$tmp/old.log" PATH="$tmp/bin:$PATH"
    script="$PWD/scripts/release-build.sh"
    mkdir -p "$tmp/old/cmd/xkmsd"
    cd "$tmp/old"
    git init -q
    git -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false commit -q --allow-empty -m old
    echo 0.0.1 > VERSION
    bash "$script" amd64 fips "$tmp/old-dist"
    [[ -f "$tmp/old-dist/xkms-kubernetes-kms" && ! -e "$tmp/old-dist/xkms-kubernetes-signer" ]]
)

# The next block drops the caller's Git configuration, and with it the
# credentials for private modules. Fill the module cache while they still apply.
go mod download

# Run every real Go build with Git's ownership check active. The build must
# succeed even though a child Git process would refuse to stamp VCS metadata.
(
    unset GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
    export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$tmp/gitconfig" GIT_TEST_ASSUME_DIFFERENT_OWNER=1
    TZ=UTC bash scripts/release-build.sh amd64 fips "$tmp/a"
)
(
    umask 077
    TZ=Pacific/Honolulu bash scripts/release-build.sh amd64 fips "$tmp/b"
)

for binary in xkmsctl xkmsd xkms-kubernetes-kms xkms-kubernetes-signer; do
    cmp "$tmp/a/$binary" "$tmp/b/$binary"
    metadata=$(go version -m "$tmp/a/$binary")
    [[ "$metadata" == *"-trimpath=true"* ]]
    [[ "$metadata" != *"vcs.revision="* ]]
    [[ "$metadata" != *"vcs.time="* ]]
    cp "$tmp/a/$binary" "$tmp/$binary-fips"
    bash scripts/check-fips-artifacts.sh "$tmp/$binary-fips"
done

cli_version=$("$tmp/a/xkmsctl" version)
[[ "$cli_version" == *"xkmsctl version $version"* ]]
[[ "$cli_version" == *"Git commit: $commit"* ]]
[[ "$cli_version" == *"Build date: $build_date"* ]]

server_version=$("$tmp/a/xkmsd" --version)
[[ "$server_version" == *"Version:    $version"* ]]
[[ "$server_version" == *"Git Commit: $commit"* ]]
[[ "$server_version" == *"Built:      $build_date"* ]]

# Reintroduce wall-clock stamping in a real CLI build and make sure the
# comparison rejects it, even though both builds use the same commit.
mkdir "$tmp/clock-a" "$tmp/clock-b"
name="xkmsctl-$version-linux-amd64"
build_clock_cli() {
    local output=$1 now
    now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFIPS140=v1.26.0 go build \
        -trimpath -buildvcs=false -tags=pkcs8,awskms,gcpkms,azurekv,vault,gms_pure_go \
        -ldflags="-X main.Version=$version -X main.GitCommit=$commit -X main.BuildDate=$now -s -w" \
        -o "$output/$name" ./cmd/xkmsctl
}
build_clock_cli "$tmp/clock-a"
sleep 1
build_clock_cli "$tmp/clock-b"
if result=$(bash scripts/repro-compare.sh "$tmp/clock-a" "$tmp/clock-b" 2>&1); then
    echo "Comparison accepted wall-clock stamps" >&2
    exit 1
fi
[[ "$result" == *"differing asset: $name"* ]]

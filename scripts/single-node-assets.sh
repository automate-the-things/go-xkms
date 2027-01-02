#!/usr/bin/env bash
# Writes to stdout a tar of what TestSingleNodeInstall needs in a container
# without this tree: the release's install files and binaries under their
# release names, checksums.txt, the runbook, and the compiled test. The binaries
# have the build tags of the release's standard build, read from release.yml, and
# tpm_simulator, which the software TPM of the test needs. --print-tags prints
# those tags and builds nothing.
#
# Usage: scripts/single-node-assets.sh TEST_TAGS|--print-tags   (from the repository root)
set -euo pipefail
[ $# -eq 1 ] || { sed -n '2,9p' "$0" >&2; exit 2; }

release=.github/workflows/release.yml
tags=$(sed -n '/# Standard build with all backends$/{n;s/^ *BUILD_FLAGS="-tags=\([a-z0-9_,]*\)"$/\1/p;}' "$release")
[[ $tags =~ ^[a-z0-9_]+(,[a-z0-9_]+)*$ ]] || {
	echo "$0: $release does not name the tags of the standard build once" >&2
	exit 1
}
tags+=,tpm_simulator
if [ "$1" = --print-tags ]; then
	echo "$tags"
	exit
fi

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
suffix="0.0.0-test-linux-$(go env GOARCH)"
{
	go build -buildvcs=false -tags "$tags" -o "$dir/xkmsd-$suffix" ./cmd/xkmsd
	go build -buildvcs=false -tags "$tags" -o "$dir/xkmsctl-$suffix" ./cmd/xkmsctl
	cp configs/install.sh configs/xkmsd.service configs/xkmsd-single-node.yaml "$dir/"
	(cd "$dir" && sha256sum -- * >checksums.txt.tmp && mv checksums.txt.tmp checksums.txt)
	cp docs/deployment/single-node.md "$dir/"
	go test -c -tags "$1" -o "$dir/initceremony.test" ./test/integration/initceremony
} >&2
tar -C "$dir" -cf - .

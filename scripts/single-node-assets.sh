#!/usr/bin/env bash
# Writes to stdout a tar of what TestSingleNodeInstall needs in a container
# without this tree: the release's install files and binaries under their
# release names, checksums.txt, the runbook, and the compiled test.
#
# Usage: scripts/single-node-assets.sh TEST_TAGS   (from the repository root)
set -euo pipefail
[ $# -eq 1 ] || { sed -n '2,6p' "$0" >&2; exit 2; }

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
suffix="0.0.0-test-linux-$(go env GOARCH)"
tags='codec_cbor codec_json codec_msgpack tpm_simulator'
{
	go build -tags "$tags" -o "$dir/xkmsd-$suffix" ./cmd/xkmsd
	go build -tags "$tags" -o "$dir/xkmsctl-$suffix" ./cmd/xkmsctl
	cp configs/install.sh configs/xkmsd.service configs/xkmsd-single-node.yaml "$dir/"
	(cd "$dir" && sha256sum -- * >checksums.txt.tmp && mv checksums.txt.tmp checksums.txt)
	cp docs/deployment/single-node.md "$dir/"
	go test -c -tags "$1" -o "$dir/initceremony.test" ./test/integration/initceremony
} >&2
tar -C "$dir" -cf - .

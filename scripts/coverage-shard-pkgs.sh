#!/bin/bash
# coverage-shard-pkgs.sh SHARD SHARDS -- print the packages of one unit-test
# coverage shard.
#
# Reads test-go's package list (`make unit-test-pkgs`) on stdin and prints
# the packages shard SHARD of SHARDS tests. The heaviest packages, by the
# measured package times of the single coverage job (CI job 144614779015,
# 2026-12-03), are pinned so no two land on one shard; every other package
# goes round-robin over the sorted list. Each package is in exactly one
# shard, so the shards' coverprofiles merge without overlap, and
# `make coverage-total` checks that their union is the whole list.
set -euo pipefail

if [ $# -ne 2 ] || ! [[ $1 =~ ^[1-9][0-9]*$ && $2 =~ ^[1-9][0-9]*$ ]] || [ "$1" -gt "$2" ]; then
  echo "usage: $0 SHARD SHARDS (1 <= SHARD <= SHARDS)" >&2
  exit 2
fi
shard=$1
shards=$2

# <package path relative to the module>=<shard>. A pin to a shard above
# SHARDS falls back to round-robin.
pins='
pkg/ca=1
pkg/pkcs11/module=2
cmd/pkcs11-module=3
cmd/xkmsctl=3
pkg/fido2/authenticator=4
'
module=github.com/jeremyhahn/go-xkms

LC_ALL=C sort -u | awk -v shard="$shard" -v shards="$shards" -v module="$module" -v pins="$pins" '
  BEGIN {
    n = split(pins, lines, "\n")
    for (i = 1; i <= n; i++) {
      if (lines[i] == "") continue
      split(lines[i], kv, "=")
      if (kv[2] + 0 <= shards) pin[module "/" kv[1]] = kv[2] + 0
    }
    rr = 0
  }
  NF == 0 { next }
  {
    if ($1 in pin) {
      s = pin[$1]
    } else {
      s = (rr % shards) + 1
      rr++
    }
    if (s == shard) print $1
  }
'

#!/usr/bin/env bash
# Package an OCI layout without host-dependent tar metadata.
set -euo pipefail
if [[ $# != 3 || ! "$2" =~ ^[0-9]+$ ]]; then
    echo "Usage: $0 oci-layout source-date-epoch output.tar" >&2
    exit 2
fi
layout=$1
epoch=$2
archive=$3
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    --mode=a=rX,u+w --format=ustar -C "$layout" -cf "$archive" .

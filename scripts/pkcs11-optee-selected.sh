#!/usr/bin/env bash
# pkcs11-optee-selected.sh <event>: does this CI run boot the OP-TEE machine?
# Prints true or false. SPEC row pkcs11-optee-token (#4147).
#
# On a pull_request and a merge_group the changed file names come on stdin, one
# to a line. The answer is true when one of them is the PKCS#11 backend, the
# suite that runs in the machine, or the job itself; it is also true when no
# name came, since an empty list means the diff could not be read. Every other
# event (a push, the nightly run, a dispatch) boots it.
#
# ci.yml's preflight asks once. CI Gate accepts a skipped job on the answer
# false, and on a short pull request run (#3841), which leaves the job to the
# merge group whatever the answer.
set -euo pipefail

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "usage: pkcs11-optee-selected.sh <event> < changed-files" >&2
  exit 2
fi

case "$1" in
  pull_request | merge_group) ;;
  *) echo true; exit 0 ;;
esac

any=false
while IFS= read -r f || [ -n "$f" ]; do
  [ -n "$f" ] || continue
  any=true
  case "$f" in
    pkg/backend/pkcs11/* | \
      test/integration/pkcs11/optee/* | \
      scripts/pkcs11-optee.sh | scripts/pkcs11-optee-selected.sh | \
      scripts/tool-pins.sh | \
      Makefile | \
      .github/workflows/ci.yml)
      echo true
      exit 0
      ;;
  esac
done

if [ "$any" = true ]; then echo false; else echo true; fi

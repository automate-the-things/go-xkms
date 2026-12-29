#!/usr/bin/env bash
# pkcs11-optee-selected.sh <event> [docs-only push: true|false]: does this CI
# run boot the OP-TEE machine? Prints true or false.
# SPEC row pkcs11-optee-token (#4147).
#
# On a pull_request the changed file names come on stdin, one to a line. The
# answer is true when one of them is the PKCS#11 backend, the suite that runs
# in the machine, or the job itself with the files its steps and its make
# target run or include; it is also true when no name came, since an empty
# list means the diff could not be read. go.mod is not one of them: it changes
# with every dependency, and the push to main boots the machine then.
#
# A merge_group run boots no machine: the pull request did, and the push to
# main does again. A push that changes documentation only boots none either:
# the second argument says so, and it counts on a push alone. Every other
# event (any other push, the nightly run, a dispatch) boots it.
#
# ci.yml's preflight asks once, and that answer alone decides: the job reads no
# other output about the change, and CI Gate accepts its skip for the change
# only on the answer false. An argument the script does not know is an error,
# which preflight reads as true.
set -euo pipefail

usage() {
  echo "usage: pkcs11-optee-selected.sh <event> [true|false] < changed-files" >&2
  exit 2
}

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ -z "$1" ]; then usage; fi
docs_push=${2-false}
case "$docs_push" in
  true | false) ;;
  *) usage ;;
esac

case "$1" in
  merge_group) echo false; exit 0 ;;
  push)
    if [ "$docs_push" = true ]; then echo false; else echo true; fi
    exit 0
    ;;
  pull_request) ;;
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
      scripts/tool-pins.sh | scripts/go-build-tags.mk | \
      scripts/ci-free-disk.sh | scripts/ci-mask-lan.sh | \
      .github/scripts/apt-deps.sh | \
      Makefile | \
      .github/workflows/ci.yml)
      echo true
      exit 0
      ;;
  esac
done

if [ "$any" = true ]; then echo false; else echo true; fi

#!/usr/bin/env bash
# Tests of the integration-images layer cache plumbing (#2690, #3189): which
# test/integration/cache/ files `make integration-images` loads on a queue or
# pull request run and on a push to main, what those files read and write,
# and that only a push to main saves a cache. A queue run reads main's cache
# tags and the handoff repository's queue-<tag> images (IT_CACHE_HANDOFF), and
# writes none. Only a push to main points those tags (scripts/ci-registry.sh
# queue-cache), at the images the merge group run of main's tree handed to
# its shards; no queue, pull request or schedule run moves one.
# No Docker: make -n prints the compose commands, and the compose files are
# read as text. The cache-save refusal of any run but a push to main is
# test/scripts/ci-registry.test.sh's.
set -uo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
CACHE_DIR="$REPO_ROOT/test/integration/cache"
WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT
FAILURES=0

start_case() { echo "--- $1"; }
fail() { echo "    FAIL: $1" >&2; FAILURES=$((FAILURES + 1)); }
pass() { echo "    ok: $1"; }

CACHE_REPO=registry.invalid/example-ci-images/go-xkms-ci-buildcache
HANDOFF_REPO=registry.invalid/example-ci-images/go-xkms-ci-handoff

# make_n <target> [VAR=VALUE...]: the target's commands, with the value of
# IT_CACHE_HANDOFF the target exports printed first as handoff=<value> (a
# prerequisite inherits the target's variables).
make_n() {
  local target=$1
  shift
  # shellcheck disable=SC2016 # $(IT_CACHE_HANDOFF) is make's, not the shell's
  (
    cd "$REPO_ROOT" || exit 99
    env -u IT_CACHE_REPO -u IT_CACHE_WRITE -u IT_CACHE_HANDOFF -u IMAGES_BUILDER \
      make -n --no-print-directory "$target" "$@" \
      --eval 'it-cache-test-handoff: ; @echo handoff=$(IT_CACHE_HANDOFF)' \
      --eval "$target: it-cache-test-handoff"
  ) >"$WORK_DIR/out" 2>"$WORK_DIR/err"
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    fail "make -n $target exited $rc"
    sed 's/^/      /' "$WORK_DIR/err" >&2
  fi
}

has_line() {
  if grep -qF -- "$1" "$WORK_DIR/out"; then pass "$2"; else fail "$2: no '$1' in the commands"; fi
}
lacks() {
  if grep -qF -- "$1" "$WORK_DIR/out"; then fail "$2: '$1' in the commands"; else pass "$2"; fi
}

QUEUE=(IMAGES_BUILDER=xkms-img-1 "IT_CACHE_REPO=$CACHE_REPO" "IT_CACHE_HANDOFF=$HANDOFF_REPO")

start_case "a queue run's build loads every project's cache-from file and no cache-to file"
make_n integration-images "${QUEUE[@]}"
for p in devcontainer suite challenges bootstrap api; do
  has_line "-f $CACHE_DIR/$p.cache-from.yml" "the $p build reads its cache-from file"
done
lacks ".cache-to.yml" "no cache-to file"
has_line "handoff=$HANDOFF_REPO" "IT_CACHE_HANDOFF names the handoff repository"

start_case "the handoff builds the root Dockerfile once and tags each service image"
make_n integration-images "${QUEUE[@]}" INTEGRATION_SHARE_SERVER_IMAGE=1 XKMS_IMAGE_TAG=ci-test
for image in go-xkms-integration-acme-server go-xkms-integration-test go-xkms-bootstrap-xkms-server go-xkms-bootstrap-zone-generator go-xkms-integration-xkms-server go-xkms-integration-integration-tests; do
  has_line "$image" "the $image alias is tagged"
done
has_line 'docker tag "go-xkms-server:ci-test"' "aliases use the canonical server image"
for p in challenges bootstrap api; do
  lacks "$CACHE_DIR/$p.cache-from.yml" "the $p project does not export the root Dockerfile again"
done
has_line "-f $CACHE_DIR/devcontainer.cache-from.yml" "the canonical server reads the registry cache"

start_case "the main handoff exports the canonical server cache and tags the same aliases"
make_n integration-images "${QUEUE[@]}" IT_CACHE_WRITE=1 INTEGRATION_SHARE_SERVER_IMAGE=1 XKMS_IMAGE_TAG=ci-test
has_line "-f $CACHE_DIR/devcontainer.cache-to.yml" "the canonical server writes its inline cache"
has_line 'docker tag "go-xkms-server:ci-test"' "the main handoff shares the server image"
lacks ".cache-from.yml" "main reads no branch-written cache"
lacks "build xkms-server zone-generator" "the main handoff does not rebuild bootstrap"
lacks "build xkms-server integration-tests" "the main handoff does not rebuild API"

start_case "a queue run with no IT_CACHE_HANDOFF reads the cache repository's (absent) queue tags: never an empty reference"
make_n integration-images IMAGES_BUILDER=xkms-img-1 "IT_CACHE_REPO=$CACHE_REPO"
has_line "handoff=$CACHE_REPO" "IT_CACHE_HANDOFF falls back to IT_CACHE_REPO"

start_case "a local build (no cache repository) loads no cache file"
make_n integration-images
lacks "$CACHE_DIR/" "no cache file"

start_case "a push to main loads the cache-to files and no cache-from file"
make_n integration-images "${QUEUE[@]}" IT_CACHE_WRITE=1
has_line "-f $CACHE_DIR/devcontainer.cache-to.yml" "devcontainer writes its inline cache"
has_line "-f $CACHE_DIR/suite.cache-to.yml" "suite writes its inline cache"
lacks ".cache-from.yml" "no cache-from file: main reads no cache, neither main's nor a queue run's"

# Each image in a cache-from file reads main's tag and the queue-<tag> image
# of the same family (queue_tag_of), which only scripts/ci-registry.sh
# queue-cache moves, on a push to main.
start_case "every cache-from source of main's cache has its queue-<tag> source in the handoff repository"
for f in "$CACHE_DIR"/*.cache-from.yml; do
  while read -r tag; do
    if grep -qF -- "- type=registry,ref=\${IT_CACHE_HANDOFF}:queue-$tag" "$f"; then
      pass "$(basename "$f") reads queue-$tag next to $tag"
    else
      fail "$(basename "$f") reads main's $tag but not the handoff's queue-$tag"
    fi
  done < <(grep -oE 'ref=\$\{IT_CACHE_REPO\}:[a-z-]+' "$f" | sed 's/.*://' | sort -u)
done
# shellcheck disable=SC2016 # compose's ${IT_CACHE_HANDOFF}, matched as text
if grep -qF -- '- type=registry,ref=${IT_CACHE_HANDOFF}:queue-dev' "$CACHE_DIR/devcontainer.cache-from.yml"; then
  pass "the devcontainer image reads queue-dev"
else
  fail "devcontainer.cache-from.yml does not read queue-dev"
fi

start_case "every queue-<tag> a cache-from file reads is one queue-cache moves"
queue_images=$(grep -E "^queue_images='" "$REPO_ROOT/scripts/ci-registry.sh" | cut -d"'" -f2)
while read -r tag; do
  # queue_tag_of: queue-dev, or queue-<cache_tag_of's tag>; queue-cache
  # moves the tag of each image in queue_images.
  img=go-xkms-dev
  [ "$tag" = queue-dev ] || img=$(grep -oE "^ +go-xkms-[a-z-]+\) echo ${tag#queue-} ;;$" "$REPO_ROOT/scripts/ci-registry.sh" | sed -E 's/^ +([a-z-]+)\).*/\1/')
  if [ -n "$img" ] && [[ " $queue_images " == *" $img "* ]]; then
    pass "$tag is the tag queue-cache moves for $img"
  else
    fail "$tag is read but scripts/ci-registry.sh queue-cache never moves it"
  fi
done < <(grep -ohE 'IT_CACHE_HANDOFF\}:queue-[a-z-]+' "$CACHE_DIR"/*.cache-from.yml | sed 's/.*://' | sort -u)

start_case "only a push to main runs queue-cache: no queue, pull request or schedule run moves a queue tag"
CI="$REPO_ROOT/.github/workflows/ci.yml"
calls=$(grep -cE '^ +run: .*ci-registry\.sh queue-cache' "$CI")
if [ "$calls" -eq 1 ]; then
  pass "ci.yml runs queue-cache in one step"
else
  fail "ci.yml runs queue-cache $calls times, want 1"
fi
cond=$(grep -B8 -E '^ +run: .*ci-registry\.sh queue-cache' "$CI" | grep -E '^ +if:' | tail -1)
if [[ $cond == *"github.event_name == 'push'"* && $cond == *"github.ref == 'refs/heads/main'"* ]]; then
  pass "the queue-cache step runs on a push to main alone"
else
  fail "the queue-cache step's condition is '$cond', not a push to main"
fi

start_case "a cache-from file exports no cache: inline (in the image's own config) at most"
for f in "$CACHE_DIR"/*.cache-from.yml; do
  if grep -A3 -E '^ +cache_to:' "$f" | grep -E '^ +- ' | grep -vqE '^ +- type=inline$'; then
    fail "$(basename "$f") exports a cache other than inline"
  else
    pass "$(basename "$f") exports no registry cache"
  fi
done

start_case "a cache-to file (push to main) reads no cache, neither main's nor a queue run's"
for f in "$CACHE_DIR"/*.cache-to.yml; do
  if grep -qE 'cache_from|IT_CACHE_HANDOFF|IT_CACHE_REPO' "$f"; then
    fail "$(basename "$f") reads a cache"
  else
    pass "$(basename "$f") reads no cache"
  fi
done


if [ "$FAILURES" -eq 0 ]; then
  echo "PASS: a queue run reads main's cache and the last queue handoff, and writes no cache"
  exit 0
fi
echo "FAILED: $FAILURES assertion(s)" >&2
exit 1

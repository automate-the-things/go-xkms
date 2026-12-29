#!/bin/bash
# Shell-level tests for scripts/trim-ci-caches.sh (Tenant Agent ruling 966 (4)).
#
# The script bounds this repo's CI cache volumes on a runner host. Before 966 it
# only removed volumes no container used, so a busy host's gobuild volume grew
# to 57G and filled the disk. These tests pin the in-use path: trim inside the
# volume, whole cache entries, oldest first; never per-file trims of the module
# cache; REAP_DRY_RUN=1 touches nothing; unused volumes still go whole.
#
# No Docker daemon is involved: a fake `docker` on PATH records every
# invocation (one line each, newlines folded), serves canned `volume ls`, `ps`
# and `du` answers, and runs an in-volume `sh -c <script>` trim against a local
# directory standing in for the volume, so the entry selection itself is
# exercised. DOCKER_HOST points at a closed port, so a PATH mistake fails
# loudly instead of reaching a real daemon.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT_UNDER_TEST="$REPO_ROOT/scripts/trim-ci-caches.sh"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

FAKE_BIN="$WORK_DIR/bin"
CALL_LOG="$WORK_DIR/docker-calls.log"
SIZES="$WORK_DIR/sizes"
VOLROOT="$WORK_DIR/volumes"
# The volume locks scripts/in-toolchain-image.sh holds shared for a build's
# whole run live in each volume, $FAKE_ROOT/<volume>/.ci-cache.lock here, and a
# lock holder is a `sh -c ... ci-cache-lock /c <mode>` run on it.
mkdir -p "$FAKE_BIN"

cat > "$FAKE_BIN/docker" <<'FAKE'
#!/bin/bash
# Fake docker. FAKE_SIZES: lines "<volume> <KiB>"; FAKE_INUSE: volumes a
# container mounts; FAKE_ROOT/<volume>: the volume's content for in-volume
# `sh -c` runs.
args="$*"
printf '%s\n' "${args//$'\n'/ }" >> "$FAKE_DOCKER_LOG"
case "$1 ${2:-}" in
  "volume ls") cut -d' ' -f1 "$FAKE_SIZES"; exit 0 ;;
  "volume rm") exit 0 ;;
esac
# What scripts/in-toolchain-image.sh needs for a stage: cp drains the tar;
# FAKE_STAGE_GATE: start marks <gate>.started, then runs until <gate> exists.
case $1 in
  cp) cat >/dev/null; exit 0 ;;
  start)
    if [ -n "${FAKE_STAGE_GATE:-}" ]; then
      : > "$FAKE_STAGE_GATE.started"
      while [ ! -e "$FAKE_STAGE_GATE" ]; do sleep 0.1; done
    fi
    exit 0 ;;
esac
case "$1 ${2:-}" in
  "ps -aq")
    v=
    for a in "$@"; do case $a in volume=*) v=${a#volume=} ;; esac; done
    case " $FAKE_INUSE " in *" $v "*) echo c0ffee ;; esac
    exit 0 ;;
esac
[ "$1" = run ] || exit 0
shift
vol= ep=
while [ $# -gt 0 ]; do
  case $1 in
    -v) vol=${2%%:*}; shift 2 ;;
    --entrypoint) ep=$2; shift 3; break ;;   # entrypoint, then the image
    *) shift ;;
  esac
done
# A read-write run (trim or clean) marks the volume; FAKE_AFTER: lines
# "<volume> <KiB>", the size du reports once the volume was cleaned (a
# concurrent build refilled it). Without a line du keeps the canned size.
case "$ep $args" in
  *" ci-cache-lock "*) ;;   # a lock holder cleans nothing
  "sh "* | "go "*) : > "$FAKE_ROOT/.cleaned-$vol" ;;
esac
case $ep in
  du)
    if [ -e "$FAKE_ROOT/.cleaned-$vol" ] && [ -f "${FAKE_AFTER:-}" ]; then
      while read -r v k; do [ "$v" = "$vol" ] && { printf '%s\t/c\n' "$k"; exit 0; }; done < "$FAKE_AFTER"
    fi
    while read -r v k; do [ "$v" = "$vol" ] && printf '%s\t/c\n' "$k"; done < "$FAKE_SIZES"
    exit 0 ;;
  sh)
    # sh -c <script> <name> /c [args...]: run it on the local stand-in.
    [ "$1" = -c ] || exit 1
    script=$2 name=$3
    shift 4
    # A volume always has its directory on the daemon host.
    mkdir -p "$FAKE_ROOT/$vol"
    [ -d "$FAKE_ROOT/$vol" ] || { echo 0; exit 0; }
    exec sh -c "$script" "$name" "$FAKE_ROOT/$vol" "$@" ;;
esac
exit 0
FAKE
chmod +x "$FAKE_BIN/docker"

# Fake go for the trim's in-volume `go clean -cache` (run on the stand-in by the
# fake docker): logs the call and whether a stage could take its shared lock
# on the volume while the clean runs. FAKE_GO_KILL_LOCKER=1 first kills the
# shell that took the trim's exclusive lock (the holder lost mid-deletion).
cat > "$FAKE_BIN/go" <<'FAKE'
#!/bin/bash
if [ -n "${FAKE_GO_KILL_LOCKER:-}" ]; then
  kill -9 "$PPID" 2>/dev/null
  sleep 0.3
fi
state=free
flock -s -n "$GOCACHE/.ci-cache.lock" true 2>/dev/null || state=held
printf 'fake-go %s lock=%s\n' "$*" "$state" >> "$FAKE_DOCKER_LOG"
FAKE
chmod +x "$FAKE_BIN/go"

FAILURES=0

start_case() { echo "--- $1"; }
fail() { echo "    FAIL: $1" >&2; FAILURES=$((FAILURES + 1)); }
pass() { echo "    ok: $1"; }

# setup "<volume> <KiB>"...: the volumes the fake daemon has.
setup() {
    rm -rf "$VOLROOT"
    mkdir -p "$VOLROOT"
    : > "$SIZES"
    local line
    for line in "$@"; do echo "$line" >> "$SIZES"; done
}

# entry <volume> <dir> <touch-date>: one 8 KiB cache file in <volume>/<dir>,
# the directory's mtime set to <touch-date>.
entry() {
    mkdir -p "$VOLROOT/$1/$2"
    head -c 8192 /dev/zero > "$VOLROOT/$1/$2/$2$2-a"
    touch -d "$3" "$VOLROOT/$1/$2/$2$2-a" "$VOLROOT/$1/$2"
}

# file_at <volume> <bucket> <name> <touch-date>: one 8 KiB cache file
# <volume>/<bucket>/<name> with its own mtime; the bucket's mtime is untouched.
file_at() {
    mkdir -p "$VOLROOT/$1/$2"
    head -c 8192 /dev/zero > "$VOLROOT/$1/$2/$3"
    touch -d "$4" "$VOLROOT/$1/$2/$3"
}

# run_script <expected-exit> <in-use volumes> [VAR=VALUE ...]; max-gib is 1.
run_script() {
    local expected_exit="$1" inuse="$2"; shift 2
    : > "$CALL_LOG"
    (
        cd "$REPO_ROOT" || exit 99
        env -u REAP_DRY_RUN -u CI_CACHE_MAX_GIB -u IN_IMAGE_UID -u CI_CACHE_CLASS \
            PATH="$FAKE_BIN:$PATH" \
            DOCKER_HOST="tcp://127.0.0.1:1" \
            FAKE_DOCKER_LOG="$CALL_LOG" FAKE_SIZES="$SIZES" \
            FAKE_INUSE="$inuse" FAKE_ROOT="$VOLROOT" \
            "$@" \
            bash "$SCRIPT_UNDER_TEST" p-ci- toolchain:test 1 >"$WORK_DIR/stdout" 2>"$WORK_DIR/stderr"
    )
    local actual=$?
    if [ "$actual" -ne "$expected_exit" ]; then
        fail "expected exit $expected_exit, got $actual"
        cat "$WORK_DIR/stderr" >&2
    fi
}

# rw_mounted <volume>: a container mounted <volume> read-write.
rw_mounted() { grep -- "-v $1:/c " "$CALL_LOG" | grep -qv " ci-cache-lock "; }
has_files() { [ -n "$(find "$VOLROOT/$1" -type f ! -name .ci-cache.lock)" ]; }

# 1 GiB bound = 1048576 KiB. Totals are set a few KiB over it, so the trim must
# free real KiB out of the local stand-in.

# --------------------------------------------------------------------------
start_case "an in-use gobuild volume over the bound is trimmed inside"
setup "p-ci-cache-pr-u10001-lockedgobuild 1000000" "p-ci-cache-pr-u10001-lockedgomod 48588"
entry p-ci-cache-pr-u10001-lockedgobuild aa "2026-01-01"
entry p-ci-cache-pr-u10001-lockedgobuild bb "2026-02-01"
entry p-ci-cache-pr-u10001-lockedgobuild cc "2026-03-01"
entry p-ci-cache-pr-u10001-lockedgobuild dd "2026-04-01"
echo keep > "$VOLROOT/p-ci-cache-pr-u10001-lockedgobuild/README"
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild p-ci-cache-pr-u10001-lockedgomod"
if rw_mounted p-ci-cache-pr-u10001-lockedgobuild; then
    pass "a trim container mounts the gobuild volume read-write"
else
    fail "no trim run mounted the in-use gobuild volume"
fi
if grep -q "^volume rm" "$CALL_LOG"; then
    fail "removed a volume a container uses"
else
    pass "no docker volume rm of an in-use volume"
fi
if grep -q -- "-v p-ci-cache-pr-u10001-lockedgobuild:/c .*--network none" "$CALL_LOG" ||
   grep -q -- "--network none.*-v p-ci-cache-pr-u10001-lockedgobuild:/c " "$CALL_LOG"; then
    pass "the trim container has no network"
else
    fail "the trim container is not --network none"
fi

# --------------------------------------------------------------------------
start_case "entries go whole, oldest first, until under the bound"
# 12 KiB over; each entry frees 8 KiB: the two oldest go, the two newest stay.
if ! has_files p-ci-cache-pr-u10001-lockedgobuild/aa && ! has_files p-ci-cache-pr-u10001-lockedgobuild/bb; then
    pass "the two oldest entries are gone"
else
    fail "the oldest entries were not removed"
fi
if has_files p-ci-cache-pr-u10001-lockedgobuild/cc && has_files p-ci-cache-pr-u10001-lockedgobuild/dd; then
    pass "the newer entries stay once enough is freed"
else
    fail "trimmed more than the bound needs"
fi
if [ -f "$VOLROOT/p-ci-cache-pr-u10001-lockedgobuild/README" ]; then
    pass "files outside the xx/ entries stay"
else
    fail "removed a file that is not a cache entry"
fi

# --------------------------------------------------------------------------
start_case "entries go by their own mtime across buckets, not by bucket mtime"
# A bucket holds unrelated entries and reading one does not touch the bucket's
# mtime, so bucket mtimes deliberately disagree with their files: aa is the
# newest bucket but holds the oldest file; bb is the oldest bucket but holds
# only a middle-aged file. 12 KiB over, 8 KiB a file: the two oldest files go.
setup "p-ci-cache-pr-u10001-lockedgobuild 1000000" "p-ci-cache-pr-u10001-lockedgomod 48588"
file_at p-ci-cache-pr-u10001-lockedgobuild aa aa01-a "2026-01-01"
file_at p-ci-cache-pr-u10001-lockedgobuild aa aa02-a "2026-06-01"
file_at p-ci-cache-pr-u10001-lockedgobuild bb bb01-a "2026-03-01"
file_at p-ci-cache-pr-u10001-lockedgobuild cc cc01-a "2026-05-01"
touch -d "2026-07-01" "$VOLROOT/p-ci-cache-pr-u10001-lockedgobuild/aa"
touch -d "2025-01-01" "$VOLROOT/p-ci-cache-pr-u10001-lockedgobuild/bb"
touch -d "2025-02-01" "$VOLROOT/p-ci-cache-pr-u10001-lockedgobuild/cc"
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild p-ci-cache-pr-u10001-lockedgomod"
g="$VOLROOT/p-ci-cache-pr-u10001-lockedgobuild"
if [ ! -e "$g/aa/aa01-a" ] && [ ! -e "$g/bb/bb01-a" ]; then
    pass "the two oldest files, in different buckets, are gone"
else
    fail "the oldest files by their own mtime were not removed"
fi
if [ -f "$g/aa/aa02-a" ]; then
    pass "a newer file in the same bucket as an evicted one stays"
else
    fail "evicted a recently used file with its bucket"
fi
if [ -f "$g/cc/cc01-a" ]; then
    pass "a newer file in an old bucket stays"
else
    fail "evicted by bucket mtime, not file mtime"
fi
if [ -d "$g/aa" ] && [ -d "$g/bb" ] && [ -d "$g/cc" ]; then
    pass "bucket directories stay"
else
    fail "removed a bucket directory"
fi

# --------------------------------------------------------------------------
start_case "a gobuild volume over the bound on its own gets go clean -cache"
setup "p-ci-cache-pr-u10001-lockedgobuild 2000000"
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild"
if grep -q -- "-e GOCACHE=/c .*--entrypoint sh toolchain:test -c .*flock -nx 3.* trim-ci-cache /c GOCACHE=\$1 go clean -cache" "$CALL_LOG" &&
   rw_mounted p-ci-cache-pr-u10001-lockedgobuild; then
    pass "go clean -cache on the mounted volume, under the lock its container takes"
else
    fail "no go clean -cache for a gobuild volume over the bound alone"
fi
if grep -q "^fake-go clean -cache lock=held$" "$CALL_LOG" && ! grep -q "^fake-go .*lock=free" "$CALL_LOG"; then
    pass "no stage can take its shared lock while go clean -cache runs"
else
    fail "go clean -cache ran without the exclusive lock: $(grep '^fake-go' "$CALL_LOG")"
fi
if grep -q " ci-cache-lock " "$CALL_LOG"; then
    fail "the trim still takes its lock in a separate holder container"
else
    pass "no separate lock holder container"
fi

# --------------------------------------------------------------------------
start_case "the trim's lock outlives the shell that took it while the deletion runs"
# The shell in the trim container that took the exclusive lock is killed while
# go clean -cache runs: the clean still holds the lock, so no stage takes its
# shared lock on the volume before the deletion exits.
setup "p-ci-cache-pr-u10001-lockedgobuild 2000000"
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild" FAKE_GO_KILL_LOCKER=1
for _ in $(seq 50); do
    grep -q "^fake-go " "$CALL_LOG" && break
    sleep 0.1
done
if grep -q "^fake-go clean -cache lock=held$" "$CALL_LOG"; then
    pass "the lock stays held after its shell is gone"
else
    fail "a stage could take its shared lock during the deletion: $(grep '^fake-go' "$CALL_LOG")"
fi
if grep -q "^trim  go clean -cache in p-ci-cache-pr-u10001-lockedgobuild" "$WORK_DIR/stdout"; then
    fail "reported a clean whose container lost its shell"
else
    pass "a clean whose container lost its shell is not counted"
fi

# --------------------------------------------------------------------------
start_case "in-use golangci is cleaned whole; in-use gomod is only reported"
setup "p-ci-cache-pr-u10001-lockedgomod 900000" "p-ci-cache-pr-u10001-lockedgolangci 300000"
entry p-ci-cache-pr-u10001-lockedgolangci ab "2026-05-01"
entry p-ci-cache-pr-u10001-lockedgomod cd "2026-01-01"
run_script 0 "p-ci-cache-pr-u10001-lockedgomod p-ci-cache-pr-u10001-lockedgolangci"
if rw_mounted p-ci-cache-pr-u10001-lockedgolangci && ! has_files p-ci-cache-pr-u10001-lockedgolangci &&
   [ -d "$VOLROOT/p-ci-cache-pr-u10001-lockedgolangci" ]; then
    pass "the golangci cache is emptied whole"
else
    fail "the in-use golangci volume was not cleaned"
fi
if rw_mounted p-ci-cache-pr-u10001-lockedgomod || ! has_files p-ci-cache-pr-u10001-lockedgomod; then
    fail "the module cache was trimmed inside"
else
    pass "the module cache is never trimmed inside"
fi
if grep -q "keep  p-ci-cache-pr-u10001-lockedgomod" "$WORK_DIR/stdout"; then
    pass "the in-use gomod volume is reported"
else
    fail "the in-use gomod volume over the bound is not reported"
fi

# --------------------------------------------------------------------------
start_case "a cleaned golangci volume is remeasured; trimming goes on while over"
# The clean succeeds, but a concurrent build refills golangci to 800000 KiB:
# the total stays over the bound, so the gobuild volume is trimmed too and the
# report counts the data left behind (1100000 KiB, 1 GiB), not an empty volume.
setup "p-ci-cache-pr-u10001-lockedgolangci 900000" "p-ci-cache-pr-u10001-lockedgobuild 300000"
entry p-ci-cache-pr-u10001-lockedgolangci ab "2026-05-01"
entry p-ci-cache-pr-u10001-lockedgobuild aa "2026-01-01"
echo "p-ci-cache-pr-u10001-lockedgolangci 800000" > "$WORK_DIR/after"
run_script 0 "p-ci-cache-pr-u10001-lockedgolangci p-ci-cache-pr-u10001-lockedgobuild" FAKE_AFTER="$WORK_DIR/after"
if grep -q -- "-v p-ci-cache-pr-u10001-lockedgolangci:/c:ro" "$CALL_LOG" &&
   [ "$(grep -c -- "-v p-ci-cache-pr-u10001-lockedgolangci:/c:ro" "$CALL_LOG")" -ge 2 ]; then
    pass "the golangci volume is measured again after its clean"
else
    fail "the cleaned golangci volume was not remeasured"
fi
if rw_mounted p-ci-cache-pr-u10001-lockedgobuild; then
    pass "trimming goes on while the remeasured total is over the bound"
else
    fail "stopped as if the cleaned volume were empty"
fi
if grep -q "1 GiB left" "$WORK_DIR/stdout"; then
    pass "the reported total is the remeasured one"
else
    fail "the reported total ignores the data left after the clean"
fi

# --------------------------------------------------------------------------
start_case "a gobuild volume after go clean -cache is remeasured; trimming goes on"
# go clean -cache succeeds, a concurrent build leaves 1500000 KiB: golangci is
# cleaned as well and the report reads 1600000 KiB (1 GiB), not 100000 KiB.
setup "p-ci-cache-pr-u10001-lockedgobuild 2000000" "p-ci-cache-pr-u10001-lockedgolangci 100000"
entry p-ci-cache-pr-u10001-lockedgolangci ab "2026-05-01"
echo "p-ci-cache-pr-u10001-lockedgobuild 1500000" > "$WORK_DIR/after"
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild p-ci-cache-pr-u10001-lockedgolangci" FAKE_AFTER="$WORK_DIR/after"
if [ "$(grep -c -- "-v p-ci-cache-pr-u10001-lockedgobuild:/c:ro" "$CALL_LOG")" -ge 2 ]; then
    pass "the gobuild volume is measured again after go clean -cache"
else
    fail "the cleaned gobuild volume was not remeasured"
fi
if rw_mounted p-ci-cache-pr-u10001-lockedgolangci; then
    pass "trimming goes on while the remeasured total is over the bound"
else
    fail "stopped as if go clean -cache had emptied the volume"
fi
if grep -q "1 GiB left" "$WORK_DIR/stdout"; then
    pass "the reported total is the remeasured one"
else
    fail "the reported total ignores the data left after go clean -cache"
fi

# --------------------------------------------------------------------------
start_case "a failed remeasure keeps the volume's previous size; trimming goes on"
# go clean -cache succeeds but the gobuild volume cannot be measured again: its
# previous 2000000 KiB still count, so golangci is cleaned as well and the
# report reads 2100000 KiB (2 GiB), not the 100000 KiB of a subtracted clean.
setup "p-ci-cache-pr-u10001-lockedgobuild 2000000" "p-ci-cache-pr-u10001-lockedgolangci 100000"
entry p-ci-cache-pr-u10001-lockedgolangci ab "2026-05-01"
echo "p-ci-cache-pr-u10001-lockedgobuild unreadable" > "$WORK_DIR/after"
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild p-ci-cache-pr-u10001-lockedgolangci" FAKE_AFTER="$WORK_DIR/after"
if rw_mounted p-ci-cache-pr-u10001-lockedgolangci; then
    pass "trimming goes on when a remeasure fails"
else
    fail "stopped as if the unmeasured volume had been emptied"
fi
if grep -q "warn  p-ci-cache-pr-u10001-lockedgobuild: remeasure failed" "$WORK_DIR/stdout"; then
    pass "the failed remeasure is reported"
else
    fail "no warning for the failed remeasure"
fi
if grep -q "2 GiB left" "$WORK_DIR/stdout"; then
    pass "the unmeasured volume keeps its previous size in the total"
else
    fail "the reported total subtracts a clean it could not measure"
fi

# --------------------------------------------------------------------------
start_case "a volume a running build holds is skipped; another in-use one is trimmed"
# A build holds the gobuild volume's shared lock (it may be linking from it),
# so neither go clean -cache nor an unlink touches it; golangci is cleaned and
# refilled to 0 KiB, so the report counts gobuild's 1100000 KiB (1 GiB left).
setup "p-ci-cache-pr-u10001-lockedgobuild 1100000" "p-ci-cache-pr-u10001-lockedgolangci 300000"
entry p-ci-cache-pr-u10001-lockedgobuild aa "2026-01-01"
entry p-ci-cache-pr-u10001-lockedgolangci ab "2026-05-01"
echo "p-ci-cache-pr-u10001-lockedgolangci 0" > "$WORK_DIR/after"
exec 9>>"$VOLROOT/p-ci-cache-pr-u10001-lockedgobuild/.ci-cache.lock"
flock -s 9
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild p-ci-cache-pr-u10001-lockedgolangci" FAKE_AFTER="$WORK_DIR/after"
if grep -q "^fake-go " "$CALL_LOG" || grep -q "^trim  .*p-ci-cache-pr-u10001-lockedgobuild" "$WORK_DIR/stdout" ||
   ! has_files p-ci-cache-pr-u10001-lockedgobuild; then
    fail "trimmed a volume a running build holds"
else
    pass "no clean and no unlink in the held volume"
fi
if grep -q "^skip  p-ci-cache-pr-u10001-lockedgobuild: a build holds it$" "$WORK_DIR/stdout"; then
    pass "the skip names the held volume"
else
    fail "no skip line for the held volume"
fi
if rw_mounted p-ci-cache-pr-u10001-lockedgolangci && ! has_files p-ci-cache-pr-u10001-lockedgolangci; then
    pass "an unlocked in-use volume is still trimmed"
else
    fail "the unlocked in-use volume was not trimmed"
fi
if grep -q "1 GiB left" "$WORK_DIR/stdout"; then
    pass "the held volume keeps its size in the total"
else
    fail "the reported total drops the held volume"
fi
exec 9>&-

# --------------------------------------------------------------------------
start_case "once the build releases the lock, the volume is trimmed"
setup "p-ci-cache-pr-u10001-lockedgobuild 1100000" "p-ci-cache-pr-u10001-lockedgolangci 300000"
entry p-ci-cache-pr-u10001-lockedgobuild aa "2026-01-01"
entry p-ci-cache-pr-u10001-lockedgolangci ab "2026-05-01"
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild p-ci-cache-pr-u10001-lockedgolangci"
if rw_mounted p-ci-cache-pr-u10001-lockedgobuild && grep -q "^fake-go clean -cache lock=held$" "$CALL_LOG"; then
    pass "go clean -cache in the released volume"
else
    fail "the released volume was not trimmed"
fi
if grep -q "^skip " "$WORK_DIR/stdout"; then
    fail "skipped a volume no build holds"
else
    pass "no skip once the lock is free"
fi

# --------------------------------------------------------------------------
start_case "a build in another job container holding the volumes keeps the trim out"
# Two job containers on one Docker daemon: each has its own local lock
# directory (CI_CACHE_LOCK_DIR), but both reach the same cache volumes. A stage
# of scripts/in-toolchain-image.sh runs in job A; the trim runs in job B and
# must still see the volumes held.
setup "p-ci-cache-pr-u10001-lockedgobuild 1100000" "p-ci-cache-pr-u10001-lockedgolangci 300000"
entry p-ci-cache-pr-u10001-lockedgobuild aa "2026-01-01"
entry p-ci-cache-pr-u10001-lockedgolangci ab "2026-05-01"
mkdir -p "$WORK_DIR/job-a/locks" "$WORK_DIR/job-a/src" "$WORK_DIR/job-b/locks"
gate="$WORK_DIR/job-a/stage-done"
rm -f "$gate" "$gate.started"
(
    cd "$WORK_DIR/job-a/src" || exit 99
    env -u IN_IMAGE_UID -u GOPRIVATE -u GIT_CONFIG_COUNT -u GIT_CONFIG_KEY_0 -u GIT_CONFIG_VALUE_0 \
        PATH="$FAKE_BIN:$PATH" \
        FAKE_DOCKER_LOG="$WORK_DIR/job-a/docker.log" FAKE_SIZES="$SIZES" \
        FAKE_INUSE="" FAKE_ROOT="$VOLROOT" FAKE_STAGE_GATE="$gate" \
        CI_STACK_PREFIX=p-ci- CI_CACHE_CLASS=pr IN_IMAGE_CPUS=2 IN_IMAGE_MEMORY=1g \
        CI_CACHE_LOCK_DIR="$WORK_DIR/job-a/locks" \
        bash "$REPO_ROOT/scripts/in-toolchain-image.sh" toolchain:test true \
        >"$WORK_DIR/job-a/stdout" 2>&1
) &
stage=$!
for _ in $(seq 100); do
    [ -e "$gate.started" ] && break
    sleep 0.1
done
if [ -e "$gate.started" ]; then
    pass "the job A stage is running"
else
    fail "the job A stage never started: $(tr '\n' ' ' < "$WORK_DIR/job-a/stdout")"
fi
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild p-ci-cache-pr-u10001-lockedgolangci" \
    CI_CACHE_LOCK_DIR="$WORK_DIR/job-b/locks"
: > "$gate"
wait "$stage"
if grep -q "^fake-go " "$CALL_LOG" || grep -q "^trim  " "$WORK_DIR/stdout" ||
   ! has_files p-ci-cache-pr-u10001-lockedgobuild || ! has_files p-ci-cache-pr-u10001-lockedgolangci; then
    fail "trimmed a volume a build in another job container holds"
else
    pass "nothing cleaned or unlinked in the volumes job A holds"
fi
for v in gobuild golangci; do
    if grep -q "^skip  p-ci-cache-pr-u10001-locked$v: a build holds it$" "$WORK_DIR/stdout"; then
        pass "the $v volume held from job A is skipped"
    else
        fail "no skip line for the $v volume job A holds"
    fi
done

# --------------------------------------------------------------------------
start_case "a pre-lock build of an older revision keeps its volumes untrimmed"
# A job of an older revision (an open PR not yet rebased) runs the merge-base
# scripts/in-toolchain-image.sh, kept as testdata/in-toolchain-image.pre-lock.sh:
# it mounts <prefix>cache-<class>-* and takes no cache lock, so a free lock on
# those volumes proves nothing. The trim must never clean or unlink inside
# them while they are in use, only report them; the lock protocol has its own
# volume generation, whose volume names carry `locked` before the kind.
setup "p-ci-cache-pr-gobuild 1100000" "p-ci-cache-pr-golangci 300000"
entry p-ci-cache-pr-gobuild aa "2026-01-01"
entry p-ci-cache-pr-golangci ab "2026-05-01"
mkdir -p "$WORK_DIR/job-old/src"
gate="$WORK_DIR/job-old/stage-done"
rm -f "$gate" "$gate.started"
(
    cd "$WORK_DIR/job-old/src" || exit 99
    env -u IN_IMAGE_UID -u GOPRIVATE -u GIT_CONFIG_COUNT -u GIT_CONFIG_KEY_0 -u GIT_CONFIG_VALUE_0 \
        PATH="$FAKE_BIN:$PATH" \
        FAKE_DOCKER_LOG="$WORK_DIR/job-old/docker.log" FAKE_SIZES="$SIZES" \
        FAKE_INUSE="" FAKE_ROOT="$VOLROOT" FAKE_STAGE_GATE="$gate" \
        CI_STACK_PREFIX=p-ci- CI_CACHE_CLASS=pr IN_IMAGE_CPUS=2 IN_IMAGE_MEMORY=1g \
        bash "$REPO_ROOT/test/scripts/testdata/in-toolchain-image.pre-lock.sh" toolchain:test true \
        >"$WORK_DIR/job-old/stdout" 2>&1
) &
stage=$!
for _ in $(seq 100); do
    [ -e "$gate.started" ] && break
    sleep 0.1
done
if [ -e "$gate.started" ] &&
   grep -q -- "-v p-ci-cache-pr-gobuild:/cache/gobuild" "$WORK_DIR/job-old/docker.log" &&
   ! grep -q " ci-cache-lock " "$WORK_DIR/job-old/docker.log"; then
    pass "the pre-lock stage runs on p-ci-cache-pr-* without a cache lock"
else
    fail "the pre-lock stage did not start as an unlocked consumer: $(tr '\n' ' ' < "$WORK_DIR/job-old/stdout")"
fi
run_script 0 "p-ci-cache-pr-gobuild p-ci-cache-pr-golangci"
: > "$gate"
wait "$stage"
if rw_mounted p-ci-cache-pr-gobuild || rw_mounted p-ci-cache-pr-golangci ||
   grep -q -- "clean -cache" "$CALL_LOG" ||
   ! has_files p-ci-cache-pr-gobuild || ! has_files p-ci-cache-pr-golangci; then
    fail "trimmed inside a volume a pre-lock build uses"
else
    pass "nothing cleaned or unlinked in the pre-lock build's volumes"
fi
if grep -q " ci-cache-lock " "$CALL_LOG"; then
    fail "took a lock no pre-lock build honours"
else
    pass "no lock is taken on a pre-lock volume"
fi
for v in gobuild golangci; do
    if grep -q "^keep  p-ci-cache-pr-$v (.*in use by a build without the cache lock" "$WORK_DIR/stdout"; then
        pass "the in-use pre-lock $v volume is reported"
    else
        fail "no keep line for the in-use pre-lock $v volume"
    fi
done
if grep -q "^volume rm" "$CALL_LOG"; then
    fail "removed a volume a pre-lock build uses"
else
    pass "no docker volume rm of an in-use pre-lock volume"
fi

# --------------------------------------------------------------------------
start_case "an unused pre-lock volume over the bound is removed whole"
setup "p-ci-cache-pr-gobuild 2000000" "p-ci-cache-pr-u10001-lockedgobuild 1000"
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild"
if grep -q "^volume rm p-ci-cache-pr-gobuild$" "$CALL_LOG"; then
    pass "docker volume rm of the unused pre-lock volume"
else
    fail "the unused pre-lock volume over the bound was not removed"
fi

# --------------------------------------------------------------------------
start_case "REAP_DRY_RUN=1 removes and trims nothing"
setup "p-ci-cache-pr-u10001-lockedgobuild 1000000" "p-ci-cache-u-gomod 48588" "p-ci-cache-pr-u10001-lockedgolangci 600000"
entry p-ci-cache-pr-u10001-lockedgobuild aa "2026-01-01"
entry p-ci-cache-pr-u10001-lockedgolangci ab "2026-01-01"
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild p-ci-cache-pr-u10001-lockedgolangci" REAP_DRY_RUN=1
if grep -q "^volume rm" "$CALL_LOG" || rw_mounted p-ci-cache-pr-u10001-lockedgobuild ||
   rw_mounted p-ci-cache-pr-u10001-lockedgolangci || grep -q -- "clean -cache" "$CALL_LOG"; then
    fail "a dry run removed or trimmed something"
else
    pass "no rm and no trim run"
fi
if has_files p-ci-cache-pr-u10001-lockedgobuild && has_files p-ci-cache-pr-u10001-lockedgolangci; then
    pass "volume contents untouched"
else
    fail "a dry run deleted cache entries"
fi
if grep -q "^dry" "$WORK_DIR/stdout"; then
    pass "the dry run says what it would do"
else
    fail "the dry run printed nothing it would do"
fi

# --------------------------------------------------------------------------
start_case "an unused volume over the bound is still removed whole"
setup "p-ci-cache-u-gomod 2000000" "p-ci-cache-pr-u10001-lockedgobuild 1000"
run_script 0 "p-ci-cache-pr-u10001-lockedgobuild"
if grep -q "^volume rm p-ci-cache-u-gomod$" "$CALL_LOG"; then
    pass "docker volume rm of the unused volume"
else
    fail "the unused volume over the bound was not removed"
fi
if rw_mounted p-ci-cache-pr-u10001-lockedgobuild; then
    fail "trimmed an in-use volume though removing the unused one was enough"
else
    pass "in-use volumes untouched once under the bound"
fi

# --------------------------------------------------------------------------
start_case "a pull request's image never mounts main's in-use volumes writable"
# The job's image is built from its own class's code: a pr job (the default)
# over the bound with only main's volumes in use reports them and neither
# takes their lock (a read-write mount) nor trims them; main's job trims them.
setup "p-ci-cache-main-lockedgobuild 1000000" "p-ci-cache-main-lockedgolangci 300000"
entry p-ci-cache-main-lockedgobuild aa "2026-01-01"
entry p-ci-cache-main-lockedgolangci ab "2026-05-01"
run_script 0 "p-ci-cache-main-lockedgobuild p-ci-cache-main-lockedgolangci"
if grep -q -- "-v p-ci-cache-main-locked[a-z]*:/c " "$CALL_LOG"; then
    fail "a pr job mounted a main volume read-write (lock holder or trim)"
else
    pass "no read-write mount of main's volumes from a pr job"
fi
if has_files p-ci-cache-main-lockedgobuild && has_files p-ci-cache-main-lockedgolangci; then
    pass "main's caches are untouched"
else
    fail "a pr job trimmed main's cache"
fi
if grep -q "^keep  p-ci-cache-main-lockedgobuild .*another trust class" "$WORK_DIR/stdout"; then
    pass "main's in-use volume is reported as another class's"
else
    fail "main's in-use volume was not reported"
fi
run_script 0 "p-ci-cache-main-lockedgobuild p-ci-cache-main-lockedgolangci" CI_CACHE_CLASS=main
if rw_mounted p-ci-cache-main-lockedgobuild; then
    pass "main's own job trims main's in-use volume"
else
    fail "main's job did not trim its own in-use volume"
fi
run_script 2 "" CI_CACHE_CLASS=other
if grep -q "CI_CACHE_CLASS must be pr, mq or main" "$WORK_DIR/stderr"; then
    pass "an unknown class is refused"
else
    fail "an unknown class was not refused"
fi

# --------------------------------------------------------------------------
start_case "a merge group's job trims its own per-uid set, not the pr one"
setup "p-ci-cache-mq-u10001-lockedgolangci 900000" "p-ci-cache-pr-u10001-lockedgolangci 300000"
entry p-ci-cache-mq-u10001-lockedgolangci aa "2026-01-01"
entry p-ci-cache-pr-u10001-lockedgolangci ab "2026-05-01"
echo "p-ci-cache-mq-u10001-lockedgolangci 800000" > "$WORK_DIR/after"
run_script 0 "p-ci-cache-mq-u10001-lockedgolangci p-ci-cache-pr-u10001-lockedgolangci" \
    CI_CACHE_CLASS=mq FAKE_AFTER="$WORK_DIR/after"
if rw_mounted p-ci-cache-mq-u10001-lockedgolangci && ! has_files p-ci-cache-mq-u10001-lockedgolangci; then
    pass "the mq volume is trimmed inside"
else
    fail "an mq job did not trim its own in-use volume"
fi
if rw_mounted p-ci-cache-pr-u10001-lockedgolangci || ! has_files p-ci-cache-pr-u10001-lockedgolangci; then
    fail "an mq job trimmed the pr volume"
else
    pass "the pr volume is untouched"
fi

# --------------------------------------------------------------------------
start_case "another uid's set and the unlocked per-uid generation are never trimmed inside"
# After an IN_IMAGE_UID change the old uid's set may still be in use, and a
# job of an older revision mounts the per-uid set without `locked` and without
# a lock: both are reported while in use and go whole once unused.
old="p-ci-cache-pr-u4242-lockedgobuild"
unlocked="p-ci-cache-pr-u10001-golangci"
setup "$old 1100000" "$unlocked 300000"
entry "$old" aa "2026-01-01"
entry "$unlocked" ab "2026-05-01"
run_script 0 "$old $unlocked"
if rw_mounted "$old" || rw_mounted "$unlocked" || ! has_files "$old" || ! has_files "$unlocked" ||
   grep -q "^volume rm" "$CALL_LOG"; then
    fail "cleaned or removed an in-use volume that is not the job's own locked one"
else
    pass "neither is mounted read-write, cleaned or removed while in use"
fi
if grep -q "^keep  $old .*another trust class's or uid's" "$WORK_DIR/stdout" &&
   grep -q "^keep  $unlocked .*in use by a build without the cache lock" "$WORK_DIR/stdout"; then
    pass "both are reported"
else
    fail "no keep line for one of them: $(tr '\n' ' ' < "$WORK_DIR/stdout")"
fi
if grep -q -- "--user 4242:4242 -v $old:/c:ro .*--entrypoint du" "$CALL_LOG"; then
    pass "the old uid's volume is measured as its owner, read-only"
else
    fail "the old uid's volume is not measured as its owner"
fi
run_script 0 ""
if grep -q "^volume rm $old$" "$CALL_LOG" && ! grep -q "chown" "$CALL_LOG"; then
    pass "the unused old uid's volume is removed whole, never chowned"
else
    fail "the unused old uid's volume over the bound was not removed"
fi

# --------------------------------------------------------------------------
if [ "$FAILURES" -eq 0 ]; then
    echo "PASS: trim-ci-caches.sh trims in-use volumes inside, whole entries"
    exit 0
fi
echo "FAILED: $FAILURES assertion(s)" >&2
exit 1

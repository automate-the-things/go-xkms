#!/usr/bin/env bash
#
# Tests for scripts/in-toolchain-image.sh's disk-backed scratch: a stage's
# TMPDIR, GOTMPDIR and TRIVY_CACHE_DIR live on the scratch volume, not the
# 3 GB /tmp tmpfs (trivy's Java DB filled /tmp on main runs 66181 and 68251),
# and a scratch directory the image lacks fails the stage by name. A fake
# `docker` on PATH runs the container's command here with the --env values
# `docker create` was given; a fake `trivy` records what it saw.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/scripts/in-toolchain-image.sh"
set +e
# The CI job's own cache and stack settings are unset so the expected volume
# names hold inside the coverage job too; so are the two host bounds and the
# runner kind, so a workstation, a self-hosted and a hosted runner agree.
unset CI_STACK_PREFIX CI_CACHE CI_CACHE_CLASS CI_GO_CACHE_DIR CI_CACHE_LOCK_DIRS
unset IN_IMAGE_CPUS_MAX CI_CGROUP_PARENT RUNNER_ENVIRONMENT
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
has() { if grep -qxF -- "$3" "$2"; then ok "$1"; else no "$1" "line '$3' in $2" "$(tr '\n' ' ' <"$2")"; fi; }
section() { printf '\n%s\n' "$1"; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/src" "$WORK/scratch"
export FAKE_STATE="$WORK/state"

cat >"$WORK/bin/docker" <<'EOF'
#!/usr/bin/env bash
# Fake docker: create records its arguments, the --env values and the
# `sh -c` command; start runs that command with only those values set.
# run maps each `-v <volume>:<path>` to $FAKE_VOLS/<volume> under a fake root
# and runs a `sh -c` command with its /c and /m arguments moved into that root.
# FAKE_IDENTITY=1 (the production-identity case, run as root): each
# `sh -c` runs under setpriv as the --user it was given, holding only the
# --cap-add capabilities (none for the stage), with no new privileges.
priv() {
  if [ -z "${FAKE_IDENTITY:-}" ]; then "${@:3}"; return; fi
  b=-all
  for c in $2; do b="$b,+$(printf '%s' "$c" | tr '[:upper:]' '[:lower:]')"; done
  setpriv --reuid="${1%%:*}" --regid="${1#*:}" --clear-groups --bounding-set="$b" --inh-caps=-all --no-new-privs "${@:3}"
}
user=0:0 caps= vol=
# The volumes on the daemon host; FAKE_ROOT overrides them for the cache locks
# only, to make the locks fail.
lockroot=${FAKE_ROOT:-$FAKE_VOLS}
case $1 in
  run)
    # Every run is recorded in run.args.
    shift
    printf '%s\n' "$@" >>"$FAKE_STATE/run.args"
    root="$FAKE_STATE/root.$$"
    rm -rf "$root"
    while [ "$#" -gt 0 ]; do
      case $1 in
        -v)
          vol=${2%%:*} src=${2%%:*} rest=${2#*:}
          case $src in /*) ;; *) mkdir -p "$FAKE_VOLS/$src"; src="$FAKE_VOLS/$src" ;; esac
          mkdir -p "$root$(dirname "${rest%%:*}")"
          ln -s "$src" "$root${rest%%:*}"
          shift 2 ;;
        --user) user=$2; shift 2 ;;
        --cap-add) caps="$caps $2"; shift 2 ;;
        --network | --cap-drop | --security-opt) shift 2 ;;
        --entrypoint)
          # A cache-lock holder (`sh -c <hold> ci-cache-lock /c <mode>`) runs
          # here on $lockroot/<volume>, as its --user.
          shift 3
          if [ "${1:-}" = -c ] && [ "${3:-}" = ci-cache-lock ]; then
            mkdir -p "$lockroot/$vol" 2>/dev/null
            priv "$user" "$caps" sh -c "$2" "$3" "$lockroot/$vol" "$5"
            exit $?
          fi ;;
        sh)
          if [ "${2:-}" = -c ]; then
            # A literal /c/ in the script (main's chown loop) moves too.
            script=${3//\/c\//$root/c/}
            shift 3
            argv=()
            for a in "$@"; do case $a in /c | /m) argv+=("$root$a") ;; *) argv+=("$a") ;; esac; done
            priv "$user" "$caps" sh -c "$script" "${argv[@]}"
            exit $?
          fi
          shift ;;
        *) shift ;;
      esac
    done
    exit 0 ;;
  # The daemon's CPU count (FAKE_NCPU, or none reported) and cgroup driver
  # (FAKE_DRIVER, systemd when unset, none reported when empty); each driver
  # question is recorded.
  info)
    case "$*" in
      *CgroupDriver*) echo asked >>"$FAKE_STATE/driver.asked"; printf '%s\n' "${FAKE_DRIVER-systemd}" ;;
      *) printf '%s\n' "${FAKE_NCPU:-}" ;;
    esac
    exit 0 ;;
  cp) cat >/dev/null; exit 0 ;;
  rm) shift; printf '%s\n' "$@" >"$FAKE_STATE/rm.args"; exit 0 ;;
  create)
    shift
    printf '%s\n' "$@" >"$FAKE_STATE/create.args"
    : >"$FAKE_STATE/env"
    mounts=()
    while [ "$#" -gt 0 ]; do
      case $1 in
        --user) printf '%s' "$2" >"$FAKE_STATE/user"; shift 2 ;;
        -v) case $2 in *:/cache/*) mounts+=("${2%%:*}=${2#*:}") ;; esac; shift 2 ;;
        --env)
          # A cache variable names the fake volume's directory.
          e=$2
          for mt in "${mounts[@]}"; do
            case $e in
              # The stage's own locks (FAKE_STAGE_ROOT makes them fail).
              CI_CACHE_LOCK_DIRS=*) e=${e//"${mt#*=}"/${FAKE_STAGE_ROOT:-$lockroot}/${mt%%=*}} ;;
              *"=${mt#*=}") e="${e%%=*}=$FAKE_VOLS/${mt%%=*}" ;;
            esac
          done
          case $e in *=*) printf '%s\n' "$e" >>"$FAKE_STATE/env" ;; esac; shift 2 ;;
        sh) if [ "${2:-}" = -c ]; then printf '%s' "$3" >"$FAKE_STATE/cmd"; break; fi; shift ;;
        *) shift ;;
      esac
    done
    exit 0 ;;
  start)
    # FAKE_LOCK: a cache volume's lock file; records whether the stage runs
    # under a lock that keeps the trim's exclusive flock out.
    if [ -n "${FAKE_LOCK:-}" ]; then
      if [ ! -e "$FAKE_LOCK" ]; then echo missing
      elif flock -n -x "$FAKE_LOCK" true; then echo free
      else echo held; fi >"$FAKE_STATE/lock"
    fi
    # FAKE_TRIM: a trim in another job container on this volume's lock; it
    # evicts entries the stage resolved when it gets the exclusive lock while
    # the stage runs on the shared cache volume.
    if [ -n "${FAKE_TRIM:-}" ]; then
      mkdir -p "$(dirname "$FAKE_TRIM")"
      if ! flock -n -x "$FAKE_TRIM" true; then echo kept-out
      elif grep -q ':/cache/gobuild$' "$FAKE_STATE/create.args"; then echo evicted
      else echo private; fi >"$FAKE_STATE/trim"
    fi
    # FAKE_KILL_HOLDERS: every lock holder container dies after it
    # acknowledged, before the stage's command runs.
    if [ -n "${FAKE_KILL_HOLDERS:-}" ]; then
      pkill -f "ci-cache-lock $lockroot/" 2>/dev/null
      while pgrep -f "ci-cache-lock $lockroot/" >/dev/null; do sleep 0.1; done
    fi
    [ -z "${FAKE_LOCK:-}" ] || printf '%s\n' "$FAKE_LOCK" >"$FAKE_STATE/lockpath"
    mapfile -t envs <"$FAKE_STATE/env"
    # The caller's Go caches, each only when set, before the container's -e
    # values (#2295).
    go_env=()
    for v in GOMODCACHE GOPATH GOFLAGS GOPROXY GOSUMDB GOCACHE; do
      if [ -n "${!v+x}" ]; then go_env+=("$v=${!v}"); fi
    done
    cmd=$(cat "$FAKE_STATE/cmd")
    priv "$(cat "$FAKE_STATE/user")" "" env -i PATH="$PATH" FAKE_STATE="$FAKE_STATE" "${go_env[@]}" "${envs[@]}" sh -c "$cmd"
    exit $? ;;
esac
echo "fake docker: unexpected $*" >&2
exit 99
EOF
cat >"$WORK/bin/trivy" <<'EOF'
#!/usr/bin/env bash
printf 'TMPDIR=%s\nTRIVY_CACHE_DIR=%s\nGOCACHE=%s\nargs=%s\n' "$TMPDIR" "$TRIVY_CACHE_DIR" "${GOCACHE:-}" "$*" >"$FAKE_STATE/trivy.out"
# The stage's command records whether the lock FAKE_LOCK names keeps a trim's
# exclusive flock out while it runs.
if [ -f "$FAKE_STATE/lockpath" ]; then
  if flock -n -x "$(cat "$FAKE_STATE/lockpath")" true; then echo free; else echo held; fi >"$FAKE_STATE/stage-lock"
fi
EOF
# stat and chown stubs: a fake volume directory has no real root owner, so
# its owner is kept in <volume>.owner beside it (0:0, a new volume's, when
# absent); chown of a volume directory records the new owner there. Any
# other path goes to the real tool.
REAL_STAT=$(command -v stat)
cat >"$WORK/bin/stat" <<EOF
#!/usr/bin/env bash
if [ "\$1" = -c ] && [ "\$2" = %u:%g ]; then
  d=\$(readlink -f "\$3")
  case \$d in
    "\$FAKE_VOLS"/*) if [ -e "\$d.owner" ]; then cat "\$d.owner"; else echo 0:0; fi; exit 0 ;;
  esac
fi
exec "$REAL_STAT" "\$@"
EOF
cat >"$WORK/bin/chown" <<EOF
#!/usr/bin/env bash
if [ "\$#" = 2 ]; then
  d=\$(readlink -f "\$2")
  case \$d in
    "\$FAKE_VOLS"/*) printf '%s\n' "\$1" >"\$d.owner"; printf '%s %s\n' "\$1" "\$d" >>"\$FAKE_VOLS.chowns"; exit 0 ;;
  esac
fi
printf 'chown stub: unexpected %s\n' "\$*" >&2
exit 99
EOF
chmod +x "$WORK/bin/docker" "$WORK/bin/trivy" "$WORK/bin/stat" "$WORK/bin/chown"
export FAKE_VOLS="$WORK/vols"
# The job uid the cache seed hands the volumes to: this test's own, so a
# non-root run can chown to it.
juid=$(id -u)
if [ "$juid" = 0 ]; then juid=10001; fi
# The default pr volume set of that uid, without the kind.
prset="src-ci-cache-pr-u$juid-locked"

# --- #3356 (5): the claim helper and the stage under production identities --
# The cases below give the fake containers this process's identity, so they
# never show what uid 10001 with no capabilities, or root holding CHOWN
# alone, can reach. This case runs both as in production (setpriv: the
# --user, only the --cap-add capabilities, no new privileges) on real
# directories with real owners, as root: in-process when the test is root,
# else through `sudo -n` when that needs no password, else it is SKIPPED by
# name.
identity_case() {
	local kv="$WORK/vols-id" ib="$WORK/bin-id" ju=10001 v o
	chmod 755 "$WORK" "$WORK/src"
	mkdir -p "$kv" "$ib" "$WORK/scratch-id"
	chmod 755 "$kv"
	chmod 1777 "$WORK/scratch-id"
	ln -sf "$WORK/bin/docker" "$ib/docker"
	v="$kv/src-ci-cache-pr-u$ju-locked"
	# idjob <stage command> -- one pr job as uid $ju; sets OUT and RC.
	idjob() {
		rm -rf "$FAKE_STATE"
		mkdir -p "$FAKE_STATE"
		chmod 755 "$FAKE_STATE"
		OUT=$(cd "$WORK/src" && env -u GOCACHE -u GOLANGCI_LINT_CACHE -u GOMODCACHE PATH="$ib:$PATH" FAKE_IDENTITY=1 \
			IN_IMAGE_CPUS=2 IN_IMAGE_NETWORK=bridge IN_IMAGE_SCRATCH="$WORK/scratch-id" IN_IMAGE_UID="$ju" FAKE_VOLS="$kv" \
			"$SCRIPT" toolchain:test "$1" 2>&1)
		RC=$?
	}
	# idrun <user> <caps...> -- <script>: a helper container on the golangci
	# volume at /c/x, as <user> holding only <caps>; prints its exit status.
	idrun() {
		local u=$1 a=()
		shift
		while [ "$1" != -- ]; do a+=(--cap-add "$1"); shift; done
		(cd "$WORK/src" && PATH="$ib:$PATH" FAKE_IDENTITY=1 FAKE_VOLS="$kv" docker run --rm --network none --cap-drop ALL "${a[@]}" \
			--security-opt no-new-privileges:true --user "$u" -v "src-ci-cache-pr-u$ju-lockedgolangci:/c/x" toolchain:test sh -c "$2" probe /c >/dev/null 2>&1)
		echo $?
	}
	# shellcheck disable=SC2016 # expands in the stage, not here
	idjob 'id -u >"$GOCACHE/whoami"; mkdir -m 700 "$GOCACHE/d7"; echo entry >"$GOCACHE/d7/e"; touch "$GOMODCACHE/m" "$GOLANGCI_LINT_CACHE/l"'
	eq "a stage on new volumes, as uid $ju with no capabilities, exits 0" "0" "$RC"
	eq "the stage ran as the job uid" "$ju" "$(cat "${v}gobuild/whoami" 2>/dev/null)"
	for k in gobuild golangci gomod; do
		eq "$k: root holding CHOWN alone gave the new top directory to $ju" "$ju:$ju 755" "$(stat -c '%u:%g %a' "$v$k")"
	done
	eq "the stage's mode-700 entry is its own" "$ju:$ju 700" "$(stat -c '%u:%g %a' "${v}gobuild/d7")"
	# shellcheck disable=SC2016 # expands in the stage, not here
	idjob 'cat "$GOCACHE/d7/e" >"$GOCACHE/read"'
	eq "the next stage, as $ju, reads the mode-700 entry" "entry" "$(cat "${v}gobuild/read" 2>/dev/null)"
	# Files with a distinct owner: a half copy, or a former job uid's.
	rm -f "${v}golangci/l"
	mkdir -m 700 "${v}golangci/foreign"
	echo foreign >"${v}golangci/foreign/f"
	chown -R 4242:4242 "${v}golangci"
	# shellcheck disable=SC2016 # expands in the helper, not here
	eq "root holding CHOWN alone cannot enter another uid's mode-700 directory" "1" "$(idrun 0:0 CHOWN -- 'ls "$1/x/foreign" >/dev/null && exit 0 || exit 1')"
	# shellcheck disable=SC2016 # expands in the stage, not here
	eq "uid $ju with no capabilities cannot read it either" "1" "$(idrun "$ju:$ju" -- 'cat "$1/x/foreign/f" >/dev/null && exit 0 || exit 1')"
	idjob true
	eq "so a volume another uid owns is refused, not used" "1" "$RC"
	eq "the refusal names the volume and its owner" "yes" "$(grep -qF "the pr cache volume src-ci-cache-pr-u$ju-lockedgolangci is owned by 4242:4242, not the job's $ju:$ju" <<<"$OUT" && echo yes || echo no)"
	eq "the refused volume keeps its owner" "4242:4242 4242:4242" "$(stat -c %u:%g "${v}golangci" "${v}golangci/foreign" | tr '\n' ' ' | sed 's/ $//')"
	rm -rf "$kv"
}
if [ "${1:-}" = --identity ]; then
	section "production identities (#3356)"
	identity_case
	printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
	[ "$FAIL" -eq 0 ]
	exit $?
fi

# run [VAR=value...] -- runs the script on a trivy scan from an empty
# checkout, with a fresh fake-docker state; sets OUT and RC.
run() {
	rm -rf "$FAKE_STATE"
	mkdir -p "$FAKE_STATE"
	OUT=$(cd "$WORK/src" && env -u GOPRIVATE -u RELEASABILITY_PATTERNS -u PUBLIC_LITERALS_SKIP -u GIT_CONFIG_COUNT -u GIT_CONFIG_KEY_0 -u GIT_CONFIG_VALUE_0 \
		-u IN_IMAGE_CPUS_MAX -u CI_CGROUP_PARENT -u RUNNER_ENVIRONMENT \
		PATH="$WORK/bin:$PATH" IN_IMAGE_CPUS=2 IN_IMAGE_NETWORK=bridge IN_IMAGE_UID="$juid" "$@" \
		"$SCRIPT" toolchain:test trivy image --input it-image.tar --exit-code 1 2>&1)
	RC=$?
}

# --- default: trivy's temp and cache on the /var/tmp scratch volume ----------
section "default scratch"
run
eq "the stage exits 0" "0" "$RC"
# create.args holds one argument per line: the flag and its value are compared together.
eq "the container is created with --pids-limit 16384" "--pids-limit 16384" \
	"$(grep -xF -A1 -- --pids-limit "$FAKE_STATE/create.args" | paste -sd ' ')"
has "/var/tmp is an anonymous volume, not the tmpfs" "$FAKE_STATE/create.args" "/var/tmp"
has "TMPDIR is the scratch volume" "$FAKE_STATE/create.args" "TMPDIR=/var/tmp"
has "GOTMPDIR is the scratch volume" "$FAKE_STATE/create.args" "GOTMPDIR=/var/tmp"
has "TRIVY_CACHE_DIR is on the scratch volume" "$FAKE_STATE/create.args" "TRIVY_CACHE_DIR=/var/tmp/trivy"
# The lock protocol has its own volume generation: a trim never trims inside
# a volume without `locked` in its name, which pre-lock revisions mount without a lock.
has "GOCACHE is the locked-generation volume" "$FAKE_STATE/create.args" "${prset}gobuild:/cache/gobuild"
eq "no pre-lock generation volume is mounted" "no" \
	"$(grep -Eq 'src-ci-cache-pr-(u[0-9]+-)?(gobuild|golangci|gomod):' "$FAKE_STATE/create.args" && echo yes || echo no)"
has "trivy ran with TMPDIR on the scratch volume" "$FAKE_STATE/trivy.out" "TMPDIR=/var/tmp"
has "trivy ran with its cache on the scratch volume" "$FAKE_STATE/trivy.out" "TRIVY_CACHE_DIR=/var/tmp/trivy"
has "trivy got the step's arguments unchanged" "$FAKE_STATE/trivy.out" "args=image --input it-image.tar --exit-code 1"
has "teardown removes the scratch volume (docker rm -v)" "$FAKE_STATE/rm.args" "-v"

# --- IN_IMAGE_SCRATCH moves all three to one place ---------------------------
section "IN_IMAGE_SCRATCH"
run IN_IMAGE_SCRATCH="$WORK/scratch"
eq "the stage exits 0" "0" "$RC"
has "trivy's TMPDIR follows IN_IMAGE_SCRATCH" "$FAKE_STATE/trivy.out" "TMPDIR=$WORK/scratch"
has "trivy's cache follows IN_IMAGE_SCRATCH" "$FAKE_STATE/trivy.out" "TRIVY_CACHE_DIR=$WORK/scratch/trivy"
has "GOTMPDIR follows IN_IMAGE_SCRATCH" "$FAKE_STATE/create.args" "GOTMPDIR=$WORK/scratch"

# --- GOFLAGS: the caller's flags (-trimpath, #2309) survive the -p cap -------
section "GOFLAGS"
run GOFLAGS=-trimpath
eq "the stage exits 0" "0" "$RC"
has "the caller's GOFLAGS are kept before -p" "$FAKE_STATE/create.args" "GOFLAGS=-trimpath -p=2"
run GOFLAGS=
eq "the stage exits 0" "0" "$RC"
has "with no caller GOFLAGS only -p is set" "$FAKE_STATE/create.args" "GOFLAGS=-p=2"

# --- the CPU bound is capped at IN_IMAGE_CPUS_MAX (#4424) --------------------
# A runner unit with no CPU quota gives the stage every core of the host.
section "CPU cap"
# flag <name> -- the flag and its value in create.args, or nothing.
flag() { grep -xF -A1 -- "$1" "$FAKE_STATE/create.args" 2>/dev/null | paste -sd ' '; }
# cpus_are <case> <n> -- the last run gave the stage n CPUs in all three places.
cpus_are() {
	eq "$1: the stage exits 0" "0" "$RC"
	eq "$1: --cpus" "--cpus $2" "$(flag --cpus)"
	has "$1: GOMAXPROCS" "$FAKE_STATE/create.args" "GOMAXPROCS=$2"
	has "$1: go's -p" "$FAKE_STATE/create.args" "GOFLAGS=-p=$2"
}
run GOFLAGS= IN_IMAGE_CPUS=64
cpus_are "64 CPUs are capped at the default 8" 8
run GOFLAGS= IN_IMAGE_CPUS=8
cpus_are "8 CPUs stay 8" 8
run GOFLAGS= IN_IMAGE_CPUS=3
cpus_are "3 CPUs stay 3" 3
run GOFLAGS= IN_IMAGE_CPUS=64 IN_IMAGE_CPUS_MAX=12
cpus_are "IN_IMAGE_CPUS_MAX=12 raises the cap" 12
run GOFLAGS= IN_IMAGE_CPUS=6 IN_IMAGE_CPUS_MAX=4
cpus_are "IN_IMAGE_CPUS_MAX=4 lowers the cap" 4
run GOFLAGS= IN_IMAGE_CPUS= IN_IMAGE_CPUS_MAX=1
cpus_are "the cap holds for the job's own CPU count" 1
run GOFLAGS= IN_IMAGE_CPUS=64 FAKE_NCPU=5
cpus_are "the daemon's 5 CPUs are below the cap" 5
run GOFLAGS= IN_IMAGE_CPUS=64 FAKE_NCPU=32
cpus_are "the daemon's 32 CPUs are above the cap" 8

# refused <case> <message> -- the last run exited 2 with this message alone,
# before any container was created.
refused() {
	eq "$1: the script exits 2" "2" "$RC"
	eq "$1: the error names the variable" "$2" "$OUT"
	eq "$1: no container was created" "no" "$([ -e "$FAKE_STATE/create.args" ] || [ -e "$FAKE_STATE/run.args" ] && echo yes || echo no)"
}
section "bad CPU counts"
for var in IN_IMAGE_CPUS IN_IMAGE_CPUS_MAX; do
	for bad in 0 08 -1 many 1000000; do
		run "$var=$bad"
		refused "$var=$bad" "$var must be a positive integer from 1 to 999999: $bad"
	done
done

# --- the stage runs under the host's CI slice (#4424) ------------------------
section "cgroup parent"
run
eq "the stage exits 0" "0" "$RC"
eq "the default parent is ci.slice" "--cgroup-parent ci.slice" "$(flag --cgroup-parent)"
run RUNNER_ENVIRONMENT=self-hosted
eq "a self-hosted runner has the same default" "--cgroup-parent ci.slice" "$(flag --cgroup-parent)"
run CI_CGROUP_PARENT=
eq "an empty CI_CGROUP_PARENT: the stage exits 0" "0" "$RC"
eq "an empty CI_CGROUP_PARENT passes no parent" "" "$(flag --cgroup-parent)"
eq "an empty CI_CGROUP_PARENT asks for no driver" "no" "$([ -e "$FAKE_STATE/driver.asked" ] && echo yes || echo no)"
run RUNNER_ENVIRONMENT=github-hosted
eq "a GitHub-hosted runner: the stage exits 0" "0" "$RC"
eq "a GitHub-hosted runner, with no ci.slice, passes no parent" "" "$(flag --cgroup-parent)"
run RUNNER_ENVIRONMENT=github-hosted CI_CGROUP_PARENT=own.slice
eq "an explicit parent wins on a GitHub-hosted runner" "--cgroup-parent own.slice" "$(flag --cgroup-parent)"
# parent_taken <driver> <parent> -- the stage runs under this parent.
parent_taken() {
	run FAKE_DRIVER="$1" CI_CGROUP_PARENT="$2"
	eq "driver '$1', parent $2: the stage exits 0" "0" "$RC"
	eq "driver '$1', parent $2: it is taken" "--cgroup-parent $2" "$(flag --cgroup-parent)"
}
# parent_refused <driver> <parent> [VAR=value...] -- refused before any
# container, a cache helper included, by a message that names the driver.
parent_refused() {
	run FAKE_DRIVER="$1" CI_CGROUP_PARENT="$2" "${@:3}"
	refused "driver '$1', parent $2${3:+, $3}" \
		"CI_CGROUP_PARENT must be a slice name such as ci.slice or ci-builds.slice with the daemon's cgroup driver (${1:-not reported}), or empty: $2"
}
# With no driver reported the slice rule holds: both drivers take a slice name.
for driver in systemd ""; do
	for good in ci.slice ci-builds.slice; do parent_taken "$driver" "$good"; done
	for bad in /ci/builds ci .slice a/b.slice ci-.slice a--b.slice :ci.slice ci:builds.slice ci-:builds.slice; do
		for class in pr main; do parent_refused "$driver" "$bad" CI_CACHE_CLASS="$class"; done
		parent_refused "$driver" "$bad" CI_GO_CACHE_DIR="$WORK/go-cache"
		parent_refused "$driver" "$bad" CI_CACHE=off
	done
done
for driver in cgroupfs none; do
	for good in /ci/builds ci ci.slice; do parent_taken "$driver" "$good"; done
done
for bad in -x ../x a//b "a b" /; do
	run FAKE_DRIVER=cgroupfs CI_CGROUP_PARENT="$bad"
	refused "CI_CGROUP_PARENT='$bad'" \
		"CI_CGROUP_PARENT must be a cgroup name or path such as ci.slice or /ci/builds with the daemon's cgroup driver (cgroupfs), or empty: $bad"
	parent_refused systemd "$bad"
done

# --- a missing scratch directory fails by name, before trivy runs ------------
section "missing scratch directory"
run IN_IMAGE_SCRATCH="$WORK/missing"
eq "the stage exits 2" "2" "$RC"
eq "the error names the missing directory" \
	"in-toolchain-image: scratch directory $WORK/missing is missing or not writable" "$OUT"
eq "trivy never ran" "no" "$([ -e "$FAKE_STATE/trivy.out" ] && echo yes || echo no)"

# --- a relative IN_IMAGE_SCRATCH is refused before any container -------------
section "relative IN_IMAGE_SCRATCH"
run IN_IMAGE_SCRATCH=var/tmp
eq "the script exits 2" "2" "$RC"
eq "the error names the variable" "IN_IMAGE_SCRATCH must be an absolute path: var/tmp" "$OUT"
eq "no container was created" "no" "$([ -e "$FAKE_STATE/create.args" ] && echo yes || echo no)"

# --- each cache volume is held shared for the whole run ----------------------
# scripts/trim-ci-caches.sh takes a volume's lock exclusively before it cleans
# or unlinks anything in it, so a held lock keeps it off a running build. The
# lock is <volume>/.ci-cache.lock, on the daemon host (FAKE_VOLS here), so the
# trim in another job container sees it.
section "cache volume locks"
for v in gobuild golangci gomod; do
	run FAKE_LOCK="$WORK/vols/${prset}$v/.ci-cache.lock"
	eq "the stage exits 0 ($v)" "0" "$RC"
	eq "the $v volume's lock is held while the stage runs" "held" "$(cat "$FAKE_STATE/lock" 2>/dev/null)"
done
run FAKE_LOCK="$WORK/vols/${prset}gobuild/.ci-cache.lock"
eq "the lock is released when the script exits" "free" \
	"$(if flock -n -x "$WORK/vols/${prset}gobuild/.ci-cache.lock" true; then echo free; else echo held; fi)"
run FAKE_ROOT=/proc/no-such-volume-root
eq "a lock that cannot be taken never blocks the build" "0" "$RC"
eq "it warns and falls back to private caches" "yes" \
	"$(case $OUT in *"in-toolchain-image: warn: cache lock in volume ${prset}gobuild not taken; using private caches"*) echo yes ;; *) echo no ;; esac)"

# --- a trim holding a volume's lock at startup -------------------------------
# A trim holds the exclusive lock while it cleans: the holder must not wait
# for it (through the eviction and remeasure), but fall back to private caches
# at once (Codex P2 on #2322). The trim here holds it for 15 s.
section "trim holds the lock at startup"
mkdir -p "$WORK/vols/${prset}gobuild"
flock -x "$WORK/vols/${prset}gobuild/.ci-cache.lock" sleep 15 &
trim=$!
for _ in $(seq 50); do
	flock -n -s "$WORK/vols/${prset}gobuild/.ci-cache.lock" true || break
	sleep 0.1
done
started=$SECONDS
run
took=$((SECONDS - started))
pkill -P "$trim" sleep 2>/dev/null # the lock is the sleep's fd: end it first
wait "$trim" 2>/dev/null
eq "the stage exits 0 while a trim holds the lock" "0" "$RC"
eq "the stage starts without waiting for the trim" "yes" "$([ "$took" -lt 10 ] && echo yes || echo "no (${took}s)")"
eq "it warns and falls back to private caches" "yes" \
	"$(case $OUT in *"in-toolchain-image: warn: cache lock in volume ${prset}gobuild not taken; using private caches"*) echo yes ;; *) echo no ;; esac)"
eq "the command never runs on the shared gobuild volume" "no" \
	"$(grep -q "^GOCACHE=$WORK/vols/" "$FAKE_STATE/trivy.out" && echo yes || echo no)"

# --- the stage itself holds its locks for the command's lifetime -------------
# A holder container that dies after it acknowledged its lock must not leave
# the build running on a shared volume a trim can then clean (Codex P1 on
# #2322): the stage container holds the same shared locks itself.
section "holder loss after startup"
for v in gobuild golangci gomod; do
	run FAKE_KILL_HOLDERS=1 FAKE_LOCK="$WORK/vols/${prset}$v/.ci-cache.lock"
	eq "the stage exits 0 with its holders gone ($v)" "0" "$RC"
	eq "the $v lock is still held by the stage's command" "held" "$(cat "$FAKE_STATE/stage-lock" 2>/dev/null)"
done
has "the command runs on the shared gobuild volume" "$FAKE_STATE/trivy.out" "GOCACHE=$WORK/vols/${prset}gobuild"
run FAKE_STAGE_ROOT=/proc/no-such-volume-root
eq "a stage lock that cannot be taken never blocks the build" "0" "$RC"
has "the command then runs on a private build cache" "$FAKE_STATE/trivy.out" "GOCACHE=/var/tmp/gocache"
eq "it warns" "yes" \
	"$(case $OUT in *"in-toolchain-image: warn: stage cache locks not taken; using private caches"*) echo yes ;; *) echo no ;; esac)"

# --- an offline stage never touches the shared module cache ------------------
# A no-network stage uses the image's baked module cache, so it creates,
# mounts and locks no gomod volume, which the trim could then never reclaim.
section "offline stage and the module cache"
rm -rf "$WORK/vols"
run IN_IMAGE_NETWORK=none
eq "the offline stage exits 0" "0" "$RC"
eq "no container mounts the gomod volume" "no" \
	"$(cat "$FAKE_STATE/run.args" "$FAKE_STATE/create.args" | grep -q "${prset}gomod" && echo yes || echo no)"
eq "no gomod lock is taken" "no" "$([ -e "$WORK/vols/${prset}gomod" ] && echo yes || echo no)"
has "the build cache is still shared" "$FAKE_STATE/create.args" "${prset}gobuild:/cache/gobuild"
run
eq "a bridge stage mounts the gomod volume" "yes" \
	"$(grep -q "${prset}gomod:/cache/gomod" "$FAKE_STATE/create.args" && echo yes || echo no)"

# --- a stage without its cache lock never mounts the shared caches ------------
# A job-local mktemp or mkfifo failure leaves no shared lock: a trim in another
# job container then takes the volume's exclusive lock, so the stage must run
# on private caches, never on the shared volumes unlocked (Codex P1 on #2322).
section "lock setup failure"
mkdir -p "$WORK/failbin"
for tool in mktemp mkfifo; do
	rm -f "$WORK/failbin/"*
	printf '#!/bin/sh\nexit 1\n' >"$WORK/failbin/$tool"
	chmod +x "$WORK/failbin/$tool"
	run PATH="$WORK/failbin:$WORK/bin:$PATH" FAKE_TRIM="$WORK/vols/${prset}gobuild/.ci-cache.lock"
	eq "the stage exits 0 when $tool fails" "0" "$RC"
	eq "a concurrent trim never evicts under the stage when $tool fails" "private" \
		"$(cat "$FAKE_STATE/trim" 2>/dev/null)"
	eq "no shared cache volume is mounted when $tool fails" "no" \
		"$(grep -q 'src-ci-cache-' "$FAKE_STATE/create.args" && echo yes || echo no)"
	eq "GOCACHE is not the shared volume when $tool fails" "no" \
		"$(grep -q "^GOCACHE=$WORK/vols/" "$FAKE_STATE/env" && echo yes || echo no)"
done

# --- a bridge stage forwards the three Trivy mirror settings ------------------
# A runner on an HTTP or privately certified DB mirror sets TRIVY_INSECURE
# beside the two repositories; dropping it breaks the DB download.
section "Trivy mirror settings"
run TRIVY_DB_REPOSITORY=mirror.lan/trivy-db TRIVY_JAVA_DB_REPOSITORY=mirror.lan/trivy-java-db TRIVY_INSECURE=true
eq "the stage exits 0" "0" "$RC"
has "TRIVY_DB_REPOSITORY is forwarded" "$FAKE_STATE/create.args" "TRIVY_DB_REPOSITORY"
has "TRIVY_JAVA_DB_REPOSITORY is forwarded" "$FAKE_STATE/create.args" "TRIVY_JAVA_DB_REPOSITORY"
has "TRIVY_INSECURE is forwarded" "$FAKE_STATE/create.args" "TRIVY_INSECURE"

# --- the public-literal pattern input reaches the container ----------------
# make check-public-literals (alone or under make lint-gates) refuses without
# RELEASABILITY_PATTERNS, and the lint-gates stage runs on network none, so the
# input and the fork opt-out travel on every network, by name only: the value
# never appears on the docker command line (CA m417).
section "public-literal pattern input"
run IN_IMAGE_NETWORK=none RELEASABILITY_PATTERNS="$(printf 'lab-host\tthrowaway-pattern-value')" PUBLIC_LITERALS_SKIP=fork-pr
eq "the stage exits 0" "0" "$RC"
has "RELEASABILITY_PATTERNS is forwarded by name" "$FAKE_STATE/create.args" "RELEASABILITY_PATTERNS"
has "PUBLIC_LITERALS_SKIP is forwarded by name" "$FAKE_STATE/create.args" "PUBLIC_LITERALS_SKIP"
eq "the pattern value is not on the docker command line" "no" "$(grep -qF throwaway-pattern-value "$FAKE_STATE/create.args" && echo yes || echo no)"
run IN_IMAGE_NETWORK=none
eq "an unset input is not forwarded" "no" "$(grep -qxF RELEASABILITY_PATTERNS "$FAKE_STATE/create.args" && echo yes || echo no)"

# --- a pr or mq volume: the top directory is handed over, nothing copied ---
# The script seeds nothing (#3336): a new volume (root-owned, empty) has only
# its top directory given to the job uid and the first job fills it; a volume
# whose top directory has another owner is refused by name. No seed lock or
# marker file is written; each volume holds only its cache lock,
# .ci-cache.lock, made by the job uid.
section "pr volume ownership"
kv="$WORK/vols-own"
mkdir -p "$kv/src-ci-cache-main-lockedgobuild/a"
echo one >"$kv/src-ci-cache-main-lockedgobuild/a/f1"
# runjob -- one job on the $kv volumes that writes to its
# build cache; sets OUT and RC.
runjob() {
	rm -rf "$FAKE_STATE"
	mkdir -p "$FAKE_STATE"
	rm -f "$kv.chowns"
	# shellcheck disable=SC2016 # expands in the job, not here
	OUT=$(cd "$WORK/src" && env -u GOCACHE -u GOLANGCI_LINT_CACHE PATH="$WORK/bin:$PATH" IN_IMAGE_CPUS=2 IN_IMAGE_NETWORK=bridge \
		IN_IMAGE_SCRATCH="$WORK/scratch" IN_IMAGE_UID="$juid" FAKE_VOLS="$kv" \
		"$SCRIPT" toolchain:test 'touch "$GOCACHE/job-wrote"' 2>&1)
	RC=$?
}
runjob
eq "a job on new volumes exits 0" "0" "$RC"
for k in gobuild golangci gomod; do
	v="$kv/src-ci-cache-pr-u$juid-locked$k"
	eq "$k: the new volume's top directory goes to the job uid" "$juid:$juid" "$(cat "$v.owner" 2>/dev/null)"
	eq "$k: only the top directory was chowned" "$juid:$juid $v" "$(grep -F " $v" "$kv.chowns")"
done
eq "nothing is copied from main's" "" "$(ls -A -I .ci-cache.lock "$kv/src-ci-cache-pr-u$juid-lockedgolangci"; ls -A -I .ci-cache.lock "$kv/src-ci-cache-pr-u$juid-lockedgomod")"
eq "the job wrote to its build cache" "job-wrote" "$(ls -A -I .ci-cache.lock "$kv/src-ci-cache-pr-u$juid-lockedgobuild")"
eq "no seed lock or marker files anywhere" "" "$(find "$kv" -name '.ci-seed*' -print)"
runjob
eq "a second job exits 0" "0" "$RC"
eq "a volume the job uid owns is not chowned again" "no" "$([ -e "$kv.chowns" ] && echo yes || echo no)"
echo 0:0 >"$kv/src-ci-cache-pr-u$juid-lockedgolangci.owner"
touch "$kv/src-ci-cache-pr-u$juid-lockedgolangci/half"
runjob
eq "a root-owned volume that is not empty is refused" "1" "$RC"
eq "the refusal names the volume" "yes" "$(grep -qF "in-toolchain-image: the pr cache volume src-ci-cache-pr-u$juid-lockedgolangci is owned by 0:0, not the job's $juid:$juid" <<<"$OUT" && echo yes || echo no)"
eq "the refused job did not run" "no" "$([ -e "$FAKE_STATE/cmd" ] && echo yes || echo no)"
rm -f "$kv/src-ci-cache-pr-u$juid-lockedgolangci/half"
echo 4242:4242 >"$kv/src-ci-cache-pr-u$juid-lockedgolangci.owner"
runjob
eq "a volume another uid owns is refused" "1" "$RC"
eq "the refusal names the volume and its owner" "yes" "$(grep -qF "in-toolchain-image: the pr cache volume src-ci-cache-pr-u$juid-lockedgolangci is owned by 4242:4242, not the job's $juid:$juid" <<<"$OUT" && echo yes || echo no)"
eq "the refused volume was not chowned" "4242:4242" "$(cat "$kv/src-ci-cache-pr-u$juid-lockedgolangci.owner")"
echo "$juid:$juid" >"$kv/src-ci-cache-pr-u$juid-lockedgolangci.owner"

# --- #3356 (1): a later job never deletes what a running stage uses ---------
# v8 reseeded a nearly empty marked volume by deleting its entries after the
# helper had released its lock, under a stage still running on it. v9 has no
# reseed: the claim helper only reads the top directory's owner and chowns
# that one directory, so a later job leaves every entry where it is.
section "a later job keeps a live volume's entries (#3356)"
mkdir -p "$kv/src-ci-cache-pr-u$juid-lockedgomod/cache/download/m" "$kv/src-ci-cache-pr-u$juid-lockedgobuild/0a"
echo mod >"$kv/src-ci-cache-pr-u$juid-lockedgomod/cache/download/m/v1.zip"
echo obj >"$kv/src-ci-cache-pr-u$juid-lockedgobuild/0a/0a-d"
runjob
eq "a later job on a small, used volume exits 0" "0" "$RC"
eq "the running stage's module file is still there" "mod" "$(cat "$kv/src-ci-cache-pr-u$juid-lockedgomod/cache/download/m/v1.zip" 2>/dev/null)"
eq "the running stage's build entry is still there" "obj" "$(cat "$kv/src-ci-cache-pr-u$juid-lockedgobuild/0a/0a-d" 2>/dev/null)"
eq "nothing was chowned" "no" "$([ -e "$kv.chowns" ] && echo yes || echo no)"
claim=$(sed -n "/^CLAIM_SH='/,/^done'/p" "$SCRIPT")
eq "the claim helper removes, copies and moves nothing" "no" "$(grep -v '^ *echo ' <<<"$claim" | grep -qwE 'rm|cp|mv|find|tar|rsync' && echo yes || echo no)"

# --- #3356 (2): main's live cache cannot fail a pr or mq job ----------------
# v8 mounted main's volumes read-only and copied (and du-scanned) them while
# main jobs changed them, so Go's eviction of an entry mid-copy failed the
# stage. v9 never mounts main's volumes for pr or mq: churn there, even the
# volume vanishing, cannot reach the job.
section "main's churn never reaches pr or mq (#3356)"
for cls in pr mq; do
	rm -rf "$kv/src-ci-cache-main-lockedgobuild"
	rm -rf "$FAKE_STATE"
	mkdir -p "$FAKE_STATE"
	# shellcheck disable=SC2016 # expands in the job, not here
	OUT=$(cd "$WORK/src" && env -u GOCACHE -u GOLANGCI_LINT_CACHE PATH="$WORK/bin:$PATH" IN_IMAGE_CPUS=2 IN_IMAGE_NETWORK=bridge \
		IN_IMAGE_SCRATCH="$WORK/scratch" IN_IMAGE_UID="$juid" FAKE_VOLS="$kv" CI_CACHE_CLASS=$cls \
		"$SCRIPT" toolchain:test 'touch "$GOCACHE/job-wrote"' 2>&1)
	eq "$cls: a job with main's volume gone mid-life exits 0" "0" "$?"
	has "$cls: the stage mounts its own class's per-uid locked volume" "$FAKE_STATE/create.args" "src-ci-cache-$cls-u$juid-lockedgobuild:/cache/gobuild"
	eq "$cls: no helper mounts main's volumes" "no" "$(grep -qF cache-main "$FAKE_STATE/run.args" && echo yes || echo no)"
	eq "$cls: the stage mounts no main volume" "no" "$(grep -qF cache-main "$FAKE_STATE/create.args" && echo yes || echo no)"
	eq "$cls: no helper scans or copies a cache" "no" "$(grep -qwE 'du|cp' "$FAKE_STATE/run.args" && echo yes || echo no)"
	eq "$cls: main's volume was not recreated" "no" "$([ -e "$kv/src-ci-cache-main-lockedgobuild" ] && echo yes || echo no)"
done

# --- #3356 (3): nothing a job writes into a volume steers the helper --------
# v8 kept its lock and completion marker in the job-writable volume root and
# opened them following symlinks, so a stage could swap the lock or plant a
# marker. v9's root helper reads no metadata: it decides from the top
# directory's owner alone, which a stage holding no CHOWN cannot give away.
# Lock and marker names, and symlinks out of the volume, planted by a job are
# never opened, followed or changed.
section "planted control files are ignored (#3356)"
victim="$WORK/victim"
echo untouched >"$victim"
for k in gobuild golangci gomod; do
	ln -sfn "$victim" "$kv/src-ci-cache-pr-u$juid-locked$k/.ci-seed.lock"
	ln -sfn "$victim" "$kv/src-ci-cache-pr-u$juid-locked$k/.ci-seed.done"
	echo garbage >"$kv/src-ci-cache-pr-u$juid-locked$k/.ci-seed.lockdata"
done
runjob
eq "a job beside planted lock and marker files exits 0" "0" "$RC"
eq "the symlink target was not opened for writing or chowned" "untouched" "$(cat "$victim")"
eq "nothing was chowned" "no" "$([ -e "$kv.chowns" ] && echo yes || echo no)"
eq "the planted links are left as they were" "$victim" "$(readlink "$kv/src-ci-cache-pr-u$juid-lockedgomod/.ci-seed.lock")"
runjob
eq "invalid lock data does not stop the next job" "0" "$RC"
eq "the claim helper reads nothing inside a volume" "no" "$(grep -v '^ *echo ' <<<"$claim" | grep -qE '\$(c/\$k|d)/[^.]|\$d/\.[^\"]' && echo yes || echo no)"

# --- #3356 (4): a uid change never reuses the old uid's volumes -------------
# Volume names carried no uid, so after an IN_IMAGE_UID change the new job
# reused a set the old uid owned, and could neither write it nor traverse
# its mode-700 entries. A pr or mq set is now named per uid: the new uid
# gets a new empty set, handed over as any new one; the old set is neither
# chowned nor emptied, since a job on the old uid may still use it.
section "a uid change gets its own volumes (#3356)"
ouid=$juid
mkdir -p "$kv/src-ci-cache-pr-u$ouid-lockedgobuild/old"
echo kept >"$kv/src-ci-cache-pr-u$ouid-lockedgobuild/old/e"
juid=$((ouid + 1))
runjob
eq "a job on a new uid exits 0" "0" "$RC"
has "the stage mounts the new uid's build volume" "$FAKE_STATE/create.args" "src-ci-cache-pr-u$juid-lockedgobuild:/cache/gobuild"
eq "no volume of the old uid is mounted" "no" "$(grep -qF "cache-pr-u$ouid-locked" "$FAKE_STATE/create.args" "$FAKE_STATE/run.args" && echo yes || echo no)"
for k in gobuild golangci gomod; do
	eq "$k: the new uid's volume goes to the new uid" "$juid:$juid" "$(cat "$kv/src-ci-cache-pr-u$juid-locked$k.owner" 2>/dev/null)"
	eq "$k: the old uid's volume keeps its owner" "$ouid:$ouid" "$(cat "$kv/src-ci-cache-pr-u$ouid-locked$k.owner" 2>/dev/null)"
done
eq "the old uid's entries are kept" "kept" "$(cat "$kv/src-ci-cache-pr-u$ouid-lockedgobuild/old/e")"
eq "the new uid's job wrote its own volume" "job-wrote" "$(ls -A -I .ci-cache.lock "$kv/src-ci-cache-pr-u$juid-lockedgobuild")"
echo "$ouid:$ouid" >"$kv/src-ci-cache-pr-u$juid-lockedgomod.owner"
runjob
eq "a set of the new uid's name that another uid owns is still refused" "1" "$RC"
eq "that refusal names the volume" "yes" "$(grep -qF "the pr cache volume src-ci-cache-pr-u$juid-lockedgomod is owned by $ouid:$ouid, not the job's $juid:$juid" <<<"$OUT" && echo yes || echo no)"
juid=$ouid
for k in gobuild golangci gomod; do echo "$juid:$juid" >"$kv/src-ci-cache-main-locked$k.owner"; done
rm -rf "$FAKE_STATE"
mkdir -p "$FAKE_STATE"
OUT=$(cd "$WORK/src" && PATH="$WORK/bin:$PATH" IN_IMAGE_CPUS=2 IN_IMAGE_NETWORK=none IN_IMAGE_UID="$juid" FAKE_VOLS="$kv" CI_CACHE_CLASS=main \
	"$SCRIPT" toolchain:test true 2>&1)
eq "a main job exits 0" "0" "$?"
has "main's volume names carry no uid" "$FAKE_STATE/create.args" "src-ci-cache-main-lockedgobuild:/cache/gobuild"

section "production identities (#3356)"
if [ "$(id -u)" = 0 ]; then
	identity_case
elif sudo -n true 2>/dev/null; then
	idout=$(sudo -n bash "$ROOT/test/scripts/in-toolchain-image.test.sh" --identity 2>&1)
	idrc=$?
	printf '%s\n' "$idout" | sed -n 's/^  /    /p'
	eq "the production-identity case passes as root (sudo -n)" "0" "$idrc"
else
	printf '  SKIP production identities: needs root or a password-free sudo -n\n'
fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
exit $?

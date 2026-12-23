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
user=0:0 caps=
case $1 in
  run)
    shift
    printf '%s\n' "$@" >>"$FAKE_STATE/run.args"
    root="$FAKE_STATE/root.$$"
    rm -rf "$root"
    while [ "$#" -gt 0 ]; do
      case $1 in
        -v)
          src=${2%%:*} rest=${2#*:}
          case $src in /*) ;; *) mkdir -p "$FAKE_VOLS/$src"; src="$FAKE_VOLS/$src" ;; esac
          mkdir -p "$root$(dirname "${rest%%:*}")"
          ln -s "$src" "$root${rest%%:*}"
          shift 2 ;;
        --user) user=$2; shift 2 ;;
        --cap-add) caps="$caps $2"; shift 2 ;;
        --network | --cap-drop | --security-opt) shift 2 ;;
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
            case $e in *"=${mt#*=}") e="${e%%=*}=$FAKE_VOLS/${mt%%=*}" ;; esac
          done
          case $e in *=*) printf '%s\n' "$e" >>"$FAKE_STATE/env" ;; esac; shift 2 ;;
        sh) if [ "${2:-}" = -c ]; then printf '%s' "$3" >"$FAKE_STATE/cmd"; break; fi; shift ;;
        *) shift ;;
      esac
    done
    exit 0 ;;
  start)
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
printf 'TMPDIR=%s\nTRIVY_CACHE_DIR=%s\nargs=%s\n' "$TMPDIR" "$TRIVY_CACHE_DIR" "$*" >"$FAKE_STATE/trivy.out"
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
	v="$kv/src-ci-cache-pr-u$ju"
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
			--security-opt no-new-privileges:true --user "$u" -v "src-ci-cache-pr-u$ju-golangci:/c/x" toolchain:test sh -c "$2" probe /c >/dev/null 2>&1)
		echo $?
	}
	# shellcheck disable=SC2016 # expands in the stage, not here
	idjob 'id -u >"$GOCACHE/whoami"; mkdir -m 700 "$GOCACHE/d7"; echo entry >"$GOCACHE/d7/e"; touch "$GOMODCACHE/m" "$GOLANGCI_LINT_CACHE/l"'
	eq "a stage on new volumes, as uid $ju with no capabilities, exits 0" "0" "$RC"
	eq "the stage ran as the job uid" "$ju" "$(cat "$v-gobuild/whoami" 2>/dev/null)"
	for k in gobuild golangci gomod; do
		eq "$k: root holding CHOWN alone gave the new top directory to $ju" "$ju:$ju 755" "$(stat -c '%u:%g %a' "$v-$k")"
	done
	eq "the stage's mode-700 entry is its own" "$ju:$ju 700" "$(stat -c '%u:%g %a' "$v-gobuild/d7")"
	# shellcheck disable=SC2016 # expands in the stage, not here
	idjob 'cat "$GOCACHE/d7/e" >"$GOCACHE/read"'
	eq "the next stage, as $ju, reads the mode-700 entry" "entry" "$(cat "$v-gobuild/read" 2>/dev/null)"
	# Files with a distinct owner: a half copy, or a former job uid's.
	rm -f "$v-golangci/l"
	mkdir -m 700 "$v-golangci/foreign"
	echo foreign >"$v-golangci/foreign/f"
	chown -R 4242:4242 "$v-golangci"
	# shellcheck disable=SC2016 # expands in the helper, not here
	eq "root holding CHOWN alone cannot enter another uid's mode-700 directory" "1" "$(idrun 0:0 CHOWN -- 'ls "$1/x/foreign" >/dev/null && exit 0 || exit 1')"
	# shellcheck disable=SC2016 # expands in the stage, not here
	eq "uid $ju with no capabilities cannot read it either" "1" "$(idrun "$ju:$ju" -- 'cat "$1/x/foreign/f" >/dev/null && exit 0 || exit 1')"
	idjob true
	eq "so a volume another uid owns is refused, not used" "1" "$RC"
	eq "the refusal names the volume and its owner" "yes" "$(grep -qF "the pr cache volume src-ci-cache-pr-u$ju-golangci is owned by 4242:4242, not the job's $ju:$ju" <<<"$OUT" && echo yes || echo no)"
	eq "the refused volume keeps its owner" "4242:4242 4242:4242" "$(stat -c %u:%g "$v-golangci" "$v-golangci/foreign" | tr '\n' ' ' | sed 's/ $//')"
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
		PATH="$WORK/bin:$PATH" IN_IMAGE_CPUS=2 IN_IMAGE_NETWORK=bridge IN_IMAGE_UID="$juid" "$@" \
		"$SCRIPT" toolchain:test trivy image --input it-image.tar --exit-code 1 2>&1)
	RC=$?
}

# --- default: trivy's temp and cache on the /var/tmp scratch volume ----------
section "default scratch"
run
eq "the stage exits 0" "0" "$RC"
has "/var/tmp is an anonymous volume, not the tmpfs" "$FAKE_STATE/create.args" "/var/tmp"
has "TMPDIR is the scratch volume" "$FAKE_STATE/create.args" "TMPDIR=/var/tmp"
has "GOTMPDIR is the scratch volume" "$FAKE_STATE/create.args" "GOTMPDIR=/var/tmp"
has "TRIVY_CACHE_DIR is on the scratch volume" "$FAKE_STATE/create.args" "TRIVY_CACHE_DIR=/var/tmp/trivy"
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
# whose top directory has another owner is refused by name. No lock or
# marker files are written.
section "pr volume ownership"
kv="$WORK/vols-own"
mkdir -p "$kv/src-ci-cache-main-gobuild/a"
echo one >"$kv/src-ci-cache-main-gobuild/a/f1"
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
	v="$kv/src-ci-cache-pr-u$juid-$k"
	eq "$k: the new volume's top directory goes to the job uid" "$juid:$juid" "$(cat "$v.owner" 2>/dev/null)"
	eq "$k: only the top directory was chowned" "$juid:$juid $v" "$(grep -F " $v" "$kv.chowns")"
done
eq "nothing is copied from main's" "" "$(ls -A "$kv/src-ci-cache-pr-u$juid-golangci"; ls -A "$kv/src-ci-cache-pr-u$juid-gomod")"
eq "the job wrote to its build cache" "job-wrote" "$(ls -A "$kv/src-ci-cache-pr-u$juid-gobuild")"
eq "no lock or marker files anywhere" "" "$(find "$kv" -name '.ci-seed*' -print)"
runjob
eq "a second job exits 0" "0" "$RC"
eq "a volume the job uid owns is not chowned again" "no" "$([ -e "$kv.chowns" ] && echo yes || echo no)"
echo 0:0 >"$kv/src-ci-cache-pr-u$juid-golangci.owner"
touch "$kv/src-ci-cache-pr-u$juid-golangci/half"
runjob
eq "a root-owned volume that is not empty is refused" "1" "$RC"
eq "the refusal names the volume" "yes" "$(grep -qF "in-toolchain-image: the pr cache volume src-ci-cache-pr-u$juid-golangci is owned by 0:0, not the job's $juid:$juid" <<<"$OUT" && echo yes || echo no)"
eq "the refused job did not run" "no" "$([ -e "$FAKE_STATE/cmd" ] && echo yes || echo no)"
rm -f "$kv/src-ci-cache-pr-u$juid-golangci/half"
echo 4242:4242 >"$kv/src-ci-cache-pr-u$juid-golangci.owner"
runjob
eq "a volume another uid owns is refused" "1" "$RC"
eq "the refusal names the volume and its owner" "yes" "$(grep -qF "in-toolchain-image: the pr cache volume src-ci-cache-pr-u$juid-golangci is owned by 4242:4242, not the job's $juid:$juid" <<<"$OUT" && echo yes || echo no)"
eq "the refused volume was not chowned" "4242:4242" "$(cat "$kv/src-ci-cache-pr-u$juid-golangci.owner")"
echo "$juid:$juid" >"$kv/src-ci-cache-pr-u$juid-golangci.owner"

# --- #3356 (1): a later job never deletes what a running stage uses ---------
# v8 reseeded a nearly empty marked volume by deleting its entries after the
# helper had released its lock, under a stage still running on it. v9 has no
# reseed: the claim helper only reads the top directory's owner and chowns
# that one directory, so a later job leaves every entry where it is.
section "a later job keeps a live volume's entries (#3356)"
mkdir -p "$kv/src-ci-cache-pr-u$juid-gomod/cache/download/m" "$kv/src-ci-cache-pr-u$juid-gobuild/0a"
echo mod >"$kv/src-ci-cache-pr-u$juid-gomod/cache/download/m/v1.zip"
echo obj >"$kv/src-ci-cache-pr-u$juid-gobuild/0a/0a-d"
runjob
eq "a later job on a small, used volume exits 0" "0" "$RC"
eq "the running stage's module file is still there" "mod" "$(cat "$kv/src-ci-cache-pr-u$juid-gomod/cache/download/m/v1.zip" 2>/dev/null)"
eq "the running stage's build entry is still there" "obj" "$(cat "$kv/src-ci-cache-pr-u$juid-gobuild/0a/0a-d" 2>/dev/null)"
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
	rm -rf "$kv/src-ci-cache-main-gobuild"
	rm -rf "$FAKE_STATE"
	mkdir -p "$FAKE_STATE"
	# shellcheck disable=SC2016 # expands in the job, not here
	OUT=$(cd "$WORK/src" && env -u GOCACHE -u GOLANGCI_LINT_CACHE PATH="$WORK/bin:$PATH" IN_IMAGE_CPUS=2 IN_IMAGE_NETWORK=bridge \
		IN_IMAGE_SCRATCH="$WORK/scratch" IN_IMAGE_UID="$juid" FAKE_VOLS="$kv" CI_CACHE_CLASS=$cls \
		"$SCRIPT" toolchain:test 'touch "$GOCACHE/job-wrote"' 2>&1)
	eq "$cls: a job with main's volume gone mid-life exits 0" "0" "$?"
	eq "$cls: no helper mounts main's volumes" "no" "$(grep -qF cache-main "$FAKE_STATE/run.args" && echo yes || echo no)"
	eq "$cls: the stage mounts no main volume" "no" "$(grep -qF cache-main "$FAKE_STATE/create.args" && echo yes || echo no)"
	eq "$cls: no helper scans or copies a cache" "no" "$(grep -qwE 'du|cp' "$FAKE_STATE/run.args" && echo yes || echo no)"
	eq "$cls: main's volume was not recreated" "no" "$([ -e "$kv/src-ci-cache-main-gobuild" ] && echo yes || echo no)"
done

# --- #3356 (3): nothing a job writes into a volume steers the helper --------
# v8 kept its lock and completion marker in the job-writable volume root and
# opened them following symlinks, so a stage could swap the lock or plant a
# marker. v9 keeps no metadata: the root helper decides from the top
# directory's owner alone, which a stage holding no CHOWN cannot give away.
# Lock and marker names, and symlinks out of the volume, planted by a job are
# never opened, followed or changed.
section "planted control files are ignored (#3356)"
victim="$WORK/victim"
echo untouched >"$victim"
for k in gobuild golangci gomod; do
	ln -sfn "$victim" "$kv/src-ci-cache-pr-u$juid-$k/.ci-seed.lock"
	ln -sfn "$victim" "$kv/src-ci-cache-pr-u$juid-$k/.ci-seed.done"
	echo garbage >"$kv/src-ci-cache-pr-u$juid-$k/.ci-seed.lockdata"
done
runjob
eq "a job beside planted lock and marker files exits 0" "0" "$RC"
eq "the symlink target was not opened for writing or chowned" "untouched" "$(cat "$victim")"
eq "nothing was chowned" "no" "$([ -e "$kv.chowns" ] && echo yes || echo no)"
eq "the planted links are left as they were" "$victim" "$(readlink "$kv/src-ci-cache-pr-u$juid-gomod/.ci-seed.lock")"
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
mkdir -p "$kv/src-ci-cache-pr-u$ouid-gobuild/old"
echo kept >"$kv/src-ci-cache-pr-u$ouid-gobuild/old/e"
juid=$((ouid + 1))
runjob
eq "a job on a new uid exits 0" "0" "$RC"
has "the stage mounts the new uid's build volume" "$FAKE_STATE/create.args" "src-ci-cache-pr-u$juid-gobuild:/cache/gobuild"
eq "no volume of the old uid is mounted" "no" "$(grep -qF "cache-pr-u$ouid-" "$FAKE_STATE/create.args" "$FAKE_STATE/run.args" && echo yes || echo no)"
for k in gobuild golangci gomod; do
	eq "$k: the new uid's volume goes to the new uid" "$juid:$juid" "$(cat "$kv/src-ci-cache-pr-u$juid-$k.owner" 2>/dev/null)"
	eq "$k: the old uid's volume keeps its owner" "$ouid:$ouid" "$(cat "$kv/src-ci-cache-pr-u$ouid-$k.owner" 2>/dev/null)"
done
eq "the old uid's entries are kept" "kept" "$(cat "$kv/src-ci-cache-pr-u$ouid-gobuild/old/e")"
eq "the new uid's job wrote its own volume" "job-wrote" "$(ls -A "$kv/src-ci-cache-pr-u$juid-gobuild")"
echo "$ouid:$ouid" >"$kv/src-ci-cache-pr-u$juid-gomod.owner"
runjob
eq "a set of the new uid's name that another uid owns is still refused" "1" "$RC"
eq "that refusal names the volume" "yes" "$(grep -qF "the pr cache volume src-ci-cache-pr-u$juid-gomod is owned by $ouid:$ouid, not the job's $juid:$juid" <<<"$OUT" && echo yes || echo no)"
juid=$ouid
for k in gobuild golangci gomod; do echo "$juid:$juid" >"$kv/src-ci-cache-main-$k.owner"; done
rm -rf "$FAKE_STATE"
mkdir -p "$FAKE_STATE"
OUT=$(cd "$WORK/src" && PATH="$WORK/bin:$PATH" IN_IMAGE_CPUS=2 IN_IMAGE_NETWORK=none IN_IMAGE_UID="$juid" FAKE_VOLS="$kv" CI_CACHE_CLASS=main \
	"$SCRIPT" toolchain:test true 2>&1)
eq "a main job exits 0" "0" "$?"
has "main's volume names carry no uid" "$FAKE_STATE/create.args" "src-ci-cache-main-gobuild:/cache/gobuild"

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

#!/bin/sh
# devcontainer-build-test.sh — tests that the module cache reaches the
# devcontainer image builds only as the BuildKit secret goproxy (handbook
# devcontainer.md §4).
#
# WHY THIS EXISTS
#
# GO_BUILD_PROXY, the runner's module cache CI hands to `make docker-build`,
# was a build argument. BuildKit records a build argument in the history entry
# of every RUN in its scope, so a self-hosted runner's internal address was
# baked into the toolchain and integration images. The Makefile now writes it
# to a private temporary file per build and passes that as `--secret
# id=goproxy,src=<file>`. These tests run the real make recipes with a stub
# docker first on PATH and prove: (1) the secret file carries GO_BUILD_PROXY,
# (2) no docker argument carries the value or a GO_BUILD_PROXY build argument,
# (3) the secret file is gone once make returns. No Docker, no Go, no network,
# no credentials: make runs under `env -i`.

set -eu

here="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
root="$(CDPATH='' cd -- "${here}/../.." && pwd)"

real_make="$(command -v make)" || {
	echo "FAIL: make is required to run these tests" >&2
	exit 1
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"

# The stub answers `buildx version`, reports every image absent, and for a
# build logs each argument on its own line and copies the goproxy secret.
cat > "$work/bin/docker" <<'EOF'
#!/bin/sh
case "$1 ${2:-}" in
	"buildx version") exit 0 ;;
	"image inspect") exit 1 ;;
	"buildx build")
		prev=
		for a in "$@"; do
			printf '%s\n' "$a" >> "$STUB_LOG"
			if [ "$prev" = --secret ]; then
				case $a in id=goproxy,src=*)
					src=${a#id=goproxy,src=}
					printf '%s\n' "$src" > "$STUB_LOG.src"
					cat "$src" > "$STUB_LOG.goproxy"
					;;
				esac
			fi
			prev=$a
		done
		exit 0 ;;
esac
exit 0
EOF
chmod +x "$work/bin/docker"
# The Makefile's parse-time `go env` and `go list` fall back without Go; the
# recipes under test run none.
printf '#!/bin/sh\nexit 1\n' > "$work/bin/go"
chmod +x "$work/bin/go"

fails=0
fail() {
	echo "FAIL: $*" >&2
	fails=$((fails + 1))
}

value='http://module-cache.invalid:3000|https://proxy.golang.org'

# run <case> <target> [GO_BUILD_PROXY value|-]: runs make with the stub and
# a scratch gomodauth file, GO_BUILD_PROXY in the environment as CI's
# GITHUB_ENV sets it ("-" leaves it unset).
run() {
	STUB_LOG="$work/log-$1"
	: > "$STUB_LOG"
	rm -f "$STUB_LOG.src" "$STUB_LOG.goproxy"
	if [ "$3" = - ]; then
		set -- "$1" "$2"
	else
		set -- "$1" "$2" "GO_BUILD_PROXY=$3"
	fi
	if env -i PATH="$work/bin:$PATH" HOME="$work" STUB_LOG="$STUB_LOG" ${3:+"$3"} \
		"$real_make" -C "$root" --no-print-directory "$2" \
		GOMODAUTH_FILE="$work/gomodauth.env" MODULE_ENV_FILE="$work/gomodauth.env" \
		> "$work/out-$1" 2>&1; then
		rc=0
	else
		rc=$?
	fi
}

# check <case> <want>: the build ran, the secret held <want>, no argument
# carries the cache, and the secret file is gone.
check() {
	[ "$rc" = 0 ] || fail "($1) make exited $rc: $(tail -n 3 "$work/out-$1")"
	grep -qx -- '--secret' "$STUB_LOG" || fail "($1) no docker build ran"
	[ -f "$STUB_LOG.src" ] || {
		fail "($1) the build has no --secret id=goproxy,src=<file>"
		return
	}
	[ "$(cat "$STUB_LOG.goproxy")" = "$2" ] \
		|| fail "($1) the goproxy secret holds '$(cat "$STUB_LOG.goproxy")', want '$2'"
	if grep -q -e 'module-cache\.invalid' -e 'GO_BUILD_PROXY' "$STUB_LOG"; then
		fail "($1) the module cache is on the docker command line: $(grep -e 'module-cache\.invalid' -e 'GO_BUILD_PROXY' "$STUB_LOG")"
	fi
	src="$(cat "$STUB_LOG.src")"
	[ -n "$src" ] && [ ! -e "$src" ] || fail "($1) the goproxy secret file '$src' outlived make"
}

run toolchain docker-build-toolchain "$value"
check toolchain "$value"

run it docker-build-it "$value"
check it "$value"
grep -qx -- '--target' "$STUB_LOG" && grep -qx integration "$STUB_LOG" \
	|| fail "(it) the build is not of the integration target"

# Unset, the secret is empty and the Dockerfile's public proxy applies.
run unset docker-build-toolchain -
check unset ''

if [ "$fails" -ne 0 ]; then
	echo "devcontainer-build-test: $fails failure(s)" >&2
	exit 1
fi
echo "devcontainer-build-test: OK"

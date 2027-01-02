#!/usr/bin/env bash
#
# Tests for scripts/release-assets.sh against a local stub of the two Gitea
# endpoints it uses: the release-by-tag lookup and the asset download URL,
# plus the asset POST and DELETE that `upload` performs. The stub records
# every mutating request, so each decision of the upload table -- skip,
# replace, add -- is asserted by what reached the server, not by what the
# script printed. Nothing here touches a real release.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/scripts/release-assets.sh"
set +e
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { [ "$2" = "$3" ] && ok "$1" || no "$1" "$2" "$3"; }
true_() { local name=$1; shift; "$@" && ok "$name" || no "$name" "true" "false"; }
false_() { local name=$1; shift; "$@" && no "$name" "false" "true" || ok "$name"; }
section() { printf '\n%s\n' "$1"; }

# --- stub Gitea -------------------------------------------------------------
STUB=$(mktemp -d)
ASSETS="$STUB/assets"   # one file per asset; the file name is the asset name
LOG="$STUB/requests.log"
mkdir -p "$ASSETS"; : > "$LOG"
cat > "$STUB/server.py" <<'PY'
import json, os, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
ASSETS, LOG, TAG = sys.argv[1], sys.argv[2], sys.argv[3]
def asset_id(name):
    names = sorted(os.listdir(ASSETS)); return 100 + names.index(name)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body=b"", ctype="application/json"):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def _auth(self):
        return self.headers.get("Authorization") == "token stub-token"
    def do_GET(self):
        if not self._auth(): return self._send(401, b'{"message":"no"}')
        u = urllib.parse.urlparse(self.path)
        if u.path == f"/api/v1/repos/o/r/releases/tags/{TAG}":
            base = f"http://{self.headers['Host']}"
            assets = [{"id": asset_id(n), "name": n, "size": os.path.getsize(os.path.join(ASSETS, n)),
                       "browser_download_url": f"{base}/dl/{n}"} for n in sorted(os.listdir(ASSETS))]
            return self._send(200, json.dumps({"id": 1, "tag_name": TAG, "assets": assets}).encode())
        if u.path.startswith("/dl/"):
            p = os.path.join(ASSETS, u.path[4:])
            if os.path.exists(p): return self._send(200, open(p, "rb").read(), "application/octet-stream")
        return self._send(404, b'{"message":"not found"}')
    def do_POST(self):
        if not self._auth(): return self._send(401, b'{"message":"no"}')
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        if u.path == "/api/v1/repos/o/r/releases/1/assets" and "name" in q:
            name = q["name"][0]; n = int(self.headers.get("Content-Length", "0")); self.rfile.read(n)
            open(os.path.join(ASSETS, name), "wb").write(b"uploaded")
            open(LOG, "a").write(f"POST {name}\n")
            return self._send(201, json.dumps({"id": asset_id(name), "name": name}).encode())
        return self._send(404, b'{}')
    def do_DELETE(self):
        if not self._auth(): return self._send(401, b'{"message":"no"}')
        u = urllib.parse.urlparse(self.path)
        prefix = "/api/v1/repos/o/r/releases/1/assets/"
        if u.path.startswith(prefix):
            aid = int(u.path[len(prefix):])
            for n in sorted(os.listdir(ASSETS)):
                if asset_id(n) == aid:
                    os.remove(os.path.join(ASSETS, n)); open(LOG, "a").write(f"DELETE {aid} {n}\n")
                    return self._send(204)
        return self._send(404, b'{}')
srv = HTTPServer(("127.0.0.1", 0), H)
print(srv.server_address[1], flush=True)
srv.serve_forever()
PY
python3 "$STUB/server.py" "$ASSETS" "$LOG" v9.9.9-alpha > "$STUB/port" 2> "$STUB/server.err" &
SRV=$!
trap 'kill $SRV 2>/dev/null; rm -rf "$STUB"' EXIT
# The stub prints its port once bound. Python start-up on a loaded CI runner
# has been measured past the 5 s this wait used to allow, and an empty PORT
# silently became port 80, failing every assertion below with "Failed to
# connect to 127.0.0.1 port 80". The wait is now generous, and a server that
# never comes up fails the suite by name with its own stderr.
for _ in $(seq 1 600); do [ -s "$STUB/port" ] && break; sleep 0.1; done
PORT=$(cat "$STUB/port")
if [ -z "$PORT" ]; then
    echo "release-assets.test.sh: stub API server did not publish a port within 60s" >&2
    cat "$STUB/server.err" >&2
    exit 1
fi
export RELEASE_API="http://127.0.0.1:${PORT}/api/v1" RELEASE_REPO="o/r" RELEASE_TAG="v9.9.9-alpha" RELEASE_TOKEN="stub-token"
V=9.9.9-alpha

# --- expected: the matrix ---------------------------------------------------
section "expected"
eq "the matrix is 32 assets (2 arch x 4 binaries x 2 variants x file+sha256)" "32" "$("$SCRIPT" expected "$V" | wc -l | tr -d ' ')"
true_ "a FIPS xkmsd for arm64 is expected" grep -qx "xkmsd-$V-linux-arm64-fips.sha256" <<<"$("$SCRIPT" expected "$V")"
eq "the Kubernetes KMS plugin is expected for every arch and variant, file+sha256" "xkms-kubernetes-kms-$V-linux-amd64
xkms-kubernetes-kms-$V-linux-amd64-fips
xkms-kubernetes-kms-$V-linux-amd64-fips.sha256
xkms-kubernetes-kms-$V-linux-amd64.sha256
xkms-kubernetes-kms-$V-linux-arm64
xkms-kubernetes-kms-$V-linux-arm64-fips
xkms-kubernetes-kms-$V-linux-arm64-fips.sha256
xkms-kubernetes-kms-$V-linux-arm64.sha256" "$("$SCRIPT" expected "$V" | grep "^xkms-kubernetes-kms-" | LC_ALL=C sort)"
eq "the Kubernetes token signer is expected for every arch and variant, file+sha256" "xkms-kubernetes-signer-$V-linux-amd64
xkms-kubernetes-signer-$V-linux-amd64-fips
xkms-kubernetes-signer-$V-linux-amd64-fips.sha256
xkms-kubernetes-signer-$V-linux-amd64.sha256
xkms-kubernetes-signer-$V-linux-arm64
xkms-kubernetes-signer-$V-linux-arm64-fips
xkms-kubernetes-signer-$V-linux-arm64-fips.sha256
xkms-kubernetes-signer-$V-linux-arm64.sha256" "$("$SCRIPT" expected "$V" | grep "^xkms-kubernetes-signer-" | LC_ALL=C sort)"
# The version alone decides whether a release has the signer: a repair of a
# version before the first one with it expects the other binaries only. The
# numbers are compared as numbers, and a version that cannot be read excuses
# nothing.
OLD=0.70.191-alpha
eq "the last version without the signer expects the other binaries only" "$("$SCRIPT" expected "$V" | grep -v "^xkms-kubernetes-signer-" | python3 -c 'import sys; print(sys.stdin.read().replace(sys.argv[1], sys.argv[2]), end="")' "$V" "$OLD")" "$("$SCRIPT" expected "$OLD")"
for v in 0.8.0-alpha 0.69.0 0.69.12 0.70.0-alpha 0.70.4-alpha 0.70.191-alpha; do
	eq "$v expects no signer" "24" "$("$SCRIPT" expected "$v" | wc -l | tr -d ' ')"
done
for v in 0.70.192-alpha 0.70.192 0.70.200-alpha 0.71.0 1.0.0 0.70 latest; do
	eq "$v expects the signer" "32" "$("$SCRIPT" expected "$v" | wc -l | tr -d ' ')"
done
# release.yml's build-binaries names the binaries twice: the "for binary
# in ..." loop of "Prepare release assets" renames them, and the files
# array of "Upload release assets" is what it uploads. Each list is
# compared with the expected set on its own, so a binary added to or
# dropped from either one and not the expected set (or the other way
# round) fails the release run at verify-complete, and fails here first.
WF="$ROOT/.github/workflows/release.yml"
WF_BINARIES=$(python3 - "$WF" <<'PY'
import re, sys
names = set()
for line in open(sys.argv[1]):
    m = re.match(r"\s*for binary in ([A-Za-z0-9 _-]+); do\s*$", line)
    if m:
        names.update(m.group(1).split())
print("\n".join(sorted(names)))
PY
)
# Every asset the upload step's files array names, rendered for both
# arches and both variants with the version under test.
WF_UPLOADS=$(python3 - "$WF" "$V" <<'PY'
import re, shlex, sys
lines = open(sys.argv[1]).read().splitlines()
version = sys.argv[2]
step = [i for i, l in enumerate(lines) if re.match(r"\s*- name: Upload release assets\s*$", l)]
if len(step) != 1:
    sys.exit(f"want one 'Upload release assets' step, got {len(step)}")
start = next((i for i in range(step[0] + 1, len(lines)) if re.match(r"\s*files=\(\s*$", lines[i])), None)
if start is None:
    sys.exit("no files=( array in the upload step")
entries = []
for l in lines[start + 1:]:
    if re.match(r"\s*\)\s*$", l):
        break
    entries.extend(shlex.split(l))
else:
    sys.exit("files=( array is not closed")
out = set()
for arch in ("amd64", "arm64"):
    for suffix in ("", "-fips"):
        for e in entries:
            out.add(e.replace("${V}", version).replace("${A}", arch).replace("${SUFFIX}", suffix))
print("\n".join(sorted(out)))
PY
)
EXPECTED_BINARIES=$("$SCRIPT" expected "$V" | grep -v "\.sha256$" | python3 -c 'import sys; v = "-" + sys.argv[1] + "-linux-"; print("\n".join(sorted({l.split(v)[0] for l in sys.stdin.read().split()})))' "$V")
true_ "release.yml names its renamed binaries in a for-binary loop" test -n "$WF_BINARIES"
eq "the expected set names exactly the binaries release.yml renames" "$WF_BINARIES" "$EXPECTED_BINARIES"
true_ "release.yml's upload step names its assets in a files array" test -n "$WF_UPLOADS"
eq "the expected set is exactly the assets release.yml's upload step sends" "$WF_UPLOADS" "$("$SCRIPT" expected "$V" | LC_ALL=C sort)"
false_ "xkey is not a release asset here (it ships from go-xkey)" grep -q "^xkey-" <<<"$("$SCRIPT" expected "$V")"

# --- verify: names what is missing, and only that ----------------------------
section "verify"
OUT=$("$SCRIPT" verify "$V" 2>&1); RC=$?
eq "an empty release fails verify" "1" "$RC"
eq "every expected asset is named missing" "32" "$(grep -c '^missing: ' <<<"$OUT")"
while read -r n; do printf 'sha256 of %s\n' "$n" > "$ASSETS/$n"; done < <("$SCRIPT" expected "$OLD")
OUT=$("$SCRIPT" verify "$OLD" 2>&1); RC=$?
eq "an older version's release passes verify without the signer" "0" "$RC"
eq "verify says the signer is left out" "1" "$(grep -c '^not expecting xkms-kubernetes-signer: ' <<<"$OUT")"
while read -r n; do rm -f "${ASSETS:?}/${n:?}"; done < <("$SCRIPT" expected "$OLD")
# A release without the signer's files is refused whatever the environment
# says: a source tree without the signer's directory excuses nothing.
while read -r n; do printf 'sha256 of %s\n' "$n" > "$ASSETS/$n"; done < <("$SCRIPT" expected "$V" | grep -v "^xkms-kubernetes-signer-")
mkdir -p "$STUB/nosigner/cmd/xkmsd"
for command in verify verify-complete; do
	OUT=$(RELEASE_SOURCE="$STUB/nosigner" "$SCRIPT" "$command" "$V" 2>&1); RC=$?
	eq "$command refuses a release without the signer whatever RELEASE_SOURCE says" "1" "$RC"
	eq "$command names all 8 signer assets missing" "8" "$(grep -c '^missing: xkms-kubernetes-signer-' <<<"$OUT")"
	eq "$command does not say the signer is left out" "0" "$(grep -c '^not expecting ' <<<"$OUT")"
done
while read -r n; do printf 'sha256 of %s\n' "$n" > "$ASSETS/$n"; done < <("$SCRIPT" expected "$V")
rm -f "$ASSETS/xkmsd-$V-linux-arm64-fips" "$ASSETS/xkmsctl-$V-linux-arm64.sha256"
OUT=$("$SCRIPT" verify "$V" 2>&1); RC=$?
eq "two missing assets fail verify" "1" "$RC"
eq "exactly the two are named" "missing: xkmsctl-$V-linux-arm64.sha256
missing: xkmsd-$V-linux-arm64-fips" "$(grep '^missing: ' <<<"$OUT" | sort)"
printf 'x\n' > "$ASSETS/xkmsd-$V-linux-arm64-fips"; printf 'x\n' > "$ASSETS/xkmsctl-$V-linux-arm64.sha256"
OUT=$("$SCRIPT" verify "$V" 2>&1); RC=$?
eq "a complete release passes verify" "0" "$RC"
eq "list sees all 32" "32" "$("$SCRIPT" list | wc -l | tr -d ' ')"

# --- verify-complete: the final-gate form, matrix + checksums.txt, no extras --
# (go-xkms#1026). Picks up right where "verify" left off: all 32 matrix
# assets present, no checksums.txt yet -- exactly the state create-checksums
# is in right before it decides whether to build checksums.txt.
section "verify-complete"
OUT=$("$SCRIPT" verify-complete "$V" 2>&1); RC=$?
eq "the matrix alone is NOT complete -- checksums.txt is still missing" "1" "$RC"
eq "names exactly checksums.txt as missing" "missing: checksums.txt" "$(grep '^missing: ' <<<"$OUT")"
printf 'master\n' > "$ASSETS/checksums.txt"
OUT=$("$SCRIPT" verify-complete "$V" 2>&1); RC=$?
eq "matrix + checksums.txt passes verify-complete" "0" "$RC"
eq "states the exact count" "1" "$(grep -c '33 asset' <<<"$OUT")"
printf 'stray\n' > "$ASSETS/xkmsd-$V-linux-mips.sha256"
OUT=$("$SCRIPT" verify-complete "$V" 2>&1); RC=$?
eq "an asset outside the matrix fails verify-complete" "1" "$RC"
eq "names it as unexpected, not missing" "unexpected: xkmsd-$V-linux-mips.sha256" "$(grep '^unexpected: ' <<<"$OUT")"
rm -f "$ASSETS/xkmsd-$V-linux-mips.sha256" "$ASSETS/checksums.txt"
eq "state restored to the 32-asset matrix for the sections below" "32" "$("$SCRIPT" list | wc -l | tr -d ' ')"

section "SBOM assets"
SBOMS=$("$SCRIPT" sboms "$V" all)
eq "all module and image SBOM pairs" "go-xkms-$V.cdx.json
go-xkms-$V.cdx.json.sig
go-xkms-sdk-go-$V.cdx.json
go-xkms-sdk-go-$V.cdx.json.sig
xkms-server-$V-linux-amd64.cdx.json
xkms-server-$V-linux-amd64.cdx.json.sig
xkms-server-$V-linux-arm64.cdx.json
xkms-server-$V-linux-arm64.cdx.json.sig
xkms-cli-$V-linux-amd64.cdx.json
xkms-cli-$V-linux-amd64.cdx.json.sig
xkms-cli-$V-linux-arm64.cdx.json
xkms-cli-$V-linux-arm64.cdx.json.sig" "$SBOMS"
eq "module SBOM pairs without image SBOMs" "go-xkms-$V.cdx.json
go-xkms-$V.cdx.json.sig
go-xkms-sdk-go-$V.cdx.json
go-xkms-sdk-go-$V.cdx.json.sig" "$("$SCRIPT" sboms "$V" modules)"
false_ "unknown SBOM scope refused" "$SCRIPT" sboms "$V" unknown
eq "usage prints the whole header" "# every other root is a Gitea (uploads under RELEASE_API)." "$("$SCRIPT" sboms "$V" unknown 2>&1 | tail -n 1)"
mapfile -t sbom_names <<<"$SBOMS"
printf '%s\n' master > "$ASSETS/checksums.txt"
for n in "${sbom_names[@]}"; do printf '%s\n' "$n" > "$ASSETS/$n"; done
rm -f "$ASSETS/go-xkms-$V.cdx.json.sig"
OUT=$("$SCRIPT" verify-complete "$V" "${sbom_names[@]}" 2>&1); RC=$?
eq "missing SBOM signature fails completeness" "1" "$RC"
eq "missing SBOM signature is named" "missing: go-xkms-$V.cdx.json.sig" "$(grep '^missing: ' <<<"$OUT")"
printf '%s\n' signature > "$ASSETS/go-xkms-$V.cdx.json.sig"
eq "matrix, checksums and all SBOM pairs complete the release" "0" "$("$SCRIPT" verify-complete "$V" "${sbom_names[@]}" >/dev/null; echo $?)"
for n in "${sbom_names[@]}"; do rm -f "$ASSETS/$n"; done
rm -f "$ASSETS/checksums.txt"

# --- download: honours the glob and the token ---------------------------------
section "download"
D="$STUB/dl"
"$SCRIPT" download "$D" '*.sha256' >/dev/null
eq "the glob selects the sixteen checksum files" "16" "$(ls "$D" | wc -l | tr -d ' ')"
eq "a downloaded file is byte-identical to the asset" "$(cat "$ASSETS/xkmsctl-$V-linux-amd64.sha256")" "$(cat "$D/xkmsctl-$V-linux-amd64.sha256")"
false_ "a wrong token is refused" env RELEASE_TOKEN=wrong "$SCRIPT" list

# --- upload: skip / replace / add, by what reached the server -----------------
section "upload"
W="$STUB/work"; mkdir -p "$W"
cp "$ASSETS/xkmsctl-$V-linux-amd64" "$W/xkmsctl-$V-linux-amd64"                 # identical -> skip
printf 'rebuilt\n' > "$W/xkmsd-$V-linux-amd64"                                      # differs   -> replace
printf 'master\n' > "$W/checksums.txt"                                              # absent    -> add
REPLACED_ID=$(python3 -c "import os;n=sorted(os.listdir('$ASSETS'));print(100+n.index('xkmsd-$V-linux-amd64'))")
: > "$LOG"
OUT=$(DRY_RUN=1 "$SCRIPT" upload "$W/xkmsctl-$V-linux-amd64" "$W/xkmsd-$V-linux-amd64" "$W/checksums.txt" 2>&1); RC=$?
eq "dry run succeeds" "0" "$RC"
eq "dry run changes nothing on the server" "" "$(cat "$LOG")"
true_ "dry run reports the skip" grep -q "xkmsctl-$V-linux-amd64: already present" <<<"$OUT"
true_ "dry run reports the replace with the asset id" grep -q "replacing asset $REPLACED_ID" <<<"$OUT"
true_ "dry run reports the add" grep -q "checksums.txt: absent, uploading" <<<"$OUT"
: > "$LOG"
OUT=$("$SCRIPT" upload "$W/xkmsctl-$V-linux-amd64" "$W/xkmsd-$V-linux-amd64" "$W/checksums.txt" 2>&1); RC=$?
eq "upload succeeds" "0" "$RC"
eq "identical asset: no request; differing: DELETE then POST; absent: POST" \
	"DELETE $REPLACED_ID xkmsd-$V-linux-amd64
POST xkmsd-$V-linux-amd64
POST checksums.txt" "$(cat "$LOG")"
eq "the release now carries 33 assets" "33" "$("$SCRIPT" list | wc -l | tr -d ' ')"
: > "$LOG"
"$SCRIPT" upload "$W/checksums.txt" >/dev/null 2>&1
# The stub stores every POST body as the bytes "uploaded", so the second
# pass sees a differing digest and must replace rather than add: this is the
# re-run path, and it must not fail on an asset that already exists.
eq "a re-run replaces an existing asset instead of failing on it" "1" "$(grep -c '^POST checksums.txt$' "$LOG")"
false_ "a missing local file is refused" "$SCRIPT" upload "$W/does-not-exist"
false_ "an unset RELEASE_TOKEN is refused before any request" env -u RELEASE_TOKEN "$SCRIPT" list

# --- stub GitHub --------------------------------------------------------------
# The same release through the GitHub releases API, which differs from Gitea's
# on every mutating or private call: the API root has no /api/v1, an upload
# goes to a separate uploads host with the raw file as the body, an asset is
# deleted and downloaded by asset id alone (no release id), and a private
# asset is read from the API with Accept: application/octet-stream (its
# browser_download_url needs a browser session, so the stub answers it 404).
# A request on a Gitea-shaped path is logged as WRONG, so it shows in the
# assertions on the log.
GH_ASSETS="$STUB/gh-assets"; GH_LOG="$STUB/gh-requests.log"
mkdir -p "$GH_ASSETS"; : > "$GH_LOG"
cat > "$STUB/gh-server.py" <<'PY'
import json, os, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
ASSETS, LOG, TAG = sys.argv[1], sys.argv[2], sys.argv[3]
def asset_id(name):
    names = sorted(os.listdir(ASSETS)); return 100 + names.index(name)
def by_id(aid):
    for n in sorted(os.listdir(ASSETS)):
        if asset_id(n) == aid: return n
    return None
def log(line): open(LOG, "a").write(line + "\n")
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body=b"", ctype="application/json"):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def _auth(self):
        return self.headers.get("Authorization") == "token stub-token"
    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))
    def do_GET(self):
        if not self._auth(): return self._send(401, b'{"message":"Bad credentials"}')
        u = urllib.parse.urlparse(self.path); base = f"http://{self.headers['Host']}"
        if u.path == f"/repos/o/r/releases/tags/{TAG}":
            assets = [{"id": asset_id(n), "name": n, "size": os.path.getsize(os.path.join(ASSETS, n)),
                       "url": f"{base}/repos/o/r/releases/assets/{asset_id(n)}",
                       "browser_download_url": f"{base}/dl/{n}"} for n in sorted(os.listdir(ASSETS))]
            return self._send(200, json.dumps({"id": 1, "tag_name": TAG, "upload_url": f"{base}/uploads/repos/o/r/releases/1/assets{{?name,label}}", "assets": assets}).encode())
        prefix = "/repos/o/r/releases/assets/"
        if u.path.startswith(prefix):
            n = by_id(int(u.path[len(prefix):]))
            if n is None: return self._send(404, b'{"message":"Not Found"}')
            if self.headers.get("Accept") == "application/octet-stream":
                return self._send(200, open(os.path.join(ASSETS, n), "rb").read(), "application/octet-stream")
            return self._send(200, json.dumps({"id": asset_id(n), "name": n}).encode())
        log(f"WRONG GET {u.path}")
        return self._send(404, b'{"message":"Not Found"}')
    def do_POST(self):
        if not self._auth(): return self._send(401, b'{"message":"Bad credentials"}')
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query); body = self._body()
        if u.path == "/uploads/repos/o/r/releases/1/assets" and "name" in q:
            name = q["name"][0]
            if self.headers.get("Content-Type") != "application/octet-stream":
                log(f"WRONG POST {name} {self.headers.get('Content-Type')}")
                return self._send(415, b'{"message":"Unsupported Media Type"}')
            open(os.path.join(ASSETS, name), "wb").write(body)
            log(f"POST {name}")
            return self._send(201, json.dumps({"id": asset_id(name), "name": name}).encode())
        log(f"WRONG POST {u.path}")
        return self._send(404, b'{"message":"Not Found"}')
    def do_DELETE(self):
        if not self._auth(): return self._send(401, b'{"message":"Bad credentials"}')
        u = urllib.parse.urlparse(self.path)
        prefix = "/repos/o/r/releases/assets/"
        if u.path.startswith(prefix) and u.path[len(prefix):].isdigit():
            aid = int(u.path[len(prefix):]); n = by_id(aid)
            if n is not None:
                os.remove(os.path.join(ASSETS, n)); log(f"DELETE {aid} {n}")
                return self._send(204)
        log(f"WRONG DELETE {u.path}")
        return self._send(404, b'{"message":"Not Found"}')
srv = HTTPServer(("127.0.0.1", 0), H)
print(srv.server_address[1], flush=True)
srv.serve_forever()
PY
python3 "$STUB/gh-server.py" "$GH_ASSETS" "$GH_LOG" v9.9.9-alpha > "$STUB/gh-port" 2> "$STUB/gh-server.err" &
GSRV=$!
trap 'kill $SRV $GSRV 2>/dev/null; rm -rf "$STUB"' EXIT
for _ in $(seq 1 600); do [ -s "$STUB/gh-port" ] && break; sleep 0.1; done
GPORT=$(cat "$STUB/gh-port")
if [ -z "$GPORT" ]; then
    echo "release-assets.test.sh: stub GitHub server did not publish a port within 60s" >&2
    cat "$STUB/gh-server.err" >&2
    exit 1
fi
# The script reads only RELEASE_API, RELEASE_REPO, RELEASE_TAG, RELEASE_TOKEN
# and DRY_RUN: the forge and the uploads root follow from RELEASE_API alone,
# so the GitHub runs below use the real https://api.github.com root. A curl
# shim first on PATH records every URL the script asks for (CURL_LOG) and
# sends api.github.com to the stub and uploads.github.com to its /uploads.
REAL_CURL=$(command -v curl)
CURL_LOG="$STUB/curl-urls.log"; : > "$CURL_LOG"
mkdir -p "$STUB/bin"
cat > "$STUB/bin/curl" <<SH
#!/usr/bin/env bash
args=()
for a in "\$@"; do
	case "\$a" in
	https://api.github.com/*) echo "\$a" >> "$CURL_LOG"; a="http://127.0.0.1:${GPORT}\${a#https://api.github.com}" ;;
	https://uploads.github.com/*) echo "\$a" >> "$CURL_LOG"; a="http://127.0.0.1:${GPORT}/uploads\${a#https://uploads.github.com}" ;;
	http://*|https://*) echo "\$a" >> "$CURL_LOG" ;;
	esac
	args+=("\$a")
done
exec "$REAL_CURL" "\${args[@]}"
SH
chmod +x "$STUB/bin/curl"
GH=(env PATH="$STUB/bin:$PATH" RELEASE_API="https://api.github.com")
while read -r n; do printf 'sha256 of %s\n' "$n" > "$GH_ASSETS/$n"; done < <("$SCRIPT" expected "$V")

section "github: list and verify"
eq "list sees all 32 through the GitHub API root" "32" "$("${GH[@]}" "$SCRIPT" list | wc -l | tr -d ' ')"
true_ "a complete release passes verify" "${GH[@]}" "$SCRIPT" verify "$V"

section "only the contracted environment is read"
STRAY_FORGE=RELEASE_"FORGE"; STRAY_UPLOAD=RELEASE_"UPLOAD_API"
# The removed forge and upload-root overrides (STRAY_FORGE, STRAY_UPLOAD)
# are not release settings: set to anything, they change no call. A Gitea root stays Gitea (download from the
# browser URL under RELEASE_API), a GitHub root stays GitHub.
true_ "an unknown forge override is ignored, not refused" "${GH[@]}" "${STRAY_FORGE}=bitbucket" "$SCRIPT" list
OD="$STUB/override-dl"; : > "$CURL_LOG"
env PATH="$STUB/bin:$PATH" "${STRAY_FORGE}=github" "${STRAY_UPLOAD}=http://127.0.0.1:1/nowhere" "$SCRIPT" download "$OD" '*.sha256' >/dev/null 2>&1
eq "a Gitea root with a github forge override still downloads all sixteen checksum files" "16" "$(ls "$OD" 2>/dev/null | wc -l | tr -d ' ')"
eq "every Gitea call stays under RELEASE_API or its browser URLs" "" "$(grep -v "^http://127.0.0.1:${PORT}/" "$CURL_LOG")"
true_ "a Gitea download reads the browser URL" grep -q "^http://127.0.0.1:${PORT}/dl/" "$CURL_LOG"

section "github: download by asset id"
GD="$STUB/gh-dl"; : > "$GH_LOG"
"${GH[@]}" "$SCRIPT" download "$GD" '*.sha256' >/dev/null 2>&1
eq "the glob selects the sixteen checksum files" "16" "$(ls "$GD" 2>/dev/null | wc -l | tr -d ' ')"
eq "a downloaded file is byte-identical to the asset" "$(cat "$GH_ASSETS/xkmsctl-$V-linux-amd64.sha256")" "$(cat "$GD/xkmsctl-$V-linux-amd64.sha256" 2>/dev/null)"
eq "no download went to the browser URL" "" "$(cat "$GH_LOG")"

section "github: upload skip / replace / add"
GW="$STUB/gh-work"; mkdir -p "$GW"
cp "$GH_ASSETS/xkmsctl-$V-linux-amd64" "$GW/xkmsctl-$V-linux-amd64"   # identical -> skip
printf 'rebuilt\n' > "$GW/xkmsd-$V-linux-amd64"                        # differs   -> replace
printf 'master\n' > "$GW/checksums.txt"                                # absent    -> add
GH_REPLACED_ID=$(python3 -c "import os;n=sorted(os.listdir('$GH_ASSETS'));print(100+n.index('xkmsd-$V-linux-amd64'))")
: > "$GH_LOG"
OUT=$(DRY_RUN=1 "${GH[@]}" "$SCRIPT" upload "$GW/xkmsctl-$V-linux-amd64" "$GW/xkmsd-$V-linux-amd64" "$GW/checksums.txt" 2>&1); RC=$?
eq "dry run succeeds" "0" "$RC"
eq "dry run changes nothing on the server" "" "$(cat "$GH_LOG")"
true_ "dry run reports the skip" grep -q "xkmsctl-$V-linux-amd64: already present" <<<"$OUT"
true_ "dry run reports the replace with the asset id" grep -q "replacing asset $GH_REPLACED_ID" <<<"$OUT"
true_ "dry run reports the add" grep -q "checksums.txt: absent, uploading" <<<"$OUT"
: > "$GH_LOG"
OUT=$("${GH[@]}" "$SCRIPT" upload "$GW/xkmsctl-$V-linux-amd64" "$GW/xkmsd-$V-linux-amd64" "$GW/checksums.txt" 2>&1); RC=$?
eq "upload succeeds" "0" "$RC"
eq "identical: no request; differing: DELETE by asset id then POST to uploads; absent: POST to uploads" \
	"DELETE $GH_REPLACED_ID xkmsd-$V-linux-amd64
POST xkmsd-$V-linux-amd64
POST checksums.txt" "$(cat "$GH_LOG")"
eq "the upload body is the raw file, not a multipart form" "master" "$(cat "$GH_ASSETS/checksums.txt" 2>/dev/null)"
eq "the replaced asset carries the rebuilt bytes" "rebuilt" "$(cat "$GH_ASSETS/xkmsd-$V-linux-amd64" 2>/dev/null)"
eq "the release now carries 33 assets" "33" "$("${GH[@]}" "$SCRIPT" list | wc -l | tr -d ' ')"
: > "$GH_LOG"
OUT=$("${GH[@]}" "$SCRIPT" upload "$GW/checksums.txt" 2>&1); RC=$?
eq "a re-run of an uploaded asset succeeds" "0" "$RC"
eq "a re-run sends nothing: the stored bytes match" "" "$(cat "$GH_LOG")"

section "github: the uploads root follows from RELEASE_API"
printf 'override\n' > "$GW/override.txt"
: > "$GH_LOG"; : > "$CURL_LOG"
OUT=$("${GH[@]}" "${STRAY_FORGE}=gitea" "${STRAY_UPLOAD}=http://127.0.0.1:1/nowhere" "$SCRIPT" upload "$GW/override.txt" 2>&1); RC=$?
eq "an upload with gitea forge and upload-root overrides set still succeeds" "0" "$RC"
eq "it reached the GitHub uploads endpoint" "POST override.txt" "$(cat "$GH_LOG")"
eq "the upload went to uploads.github.com, nowhere else" \
	"https://uploads.github.com/repos/o/r/releases/1/assets?name=override.txt" \
	"$(grep -v '^https://api.github.com/' "$CURL_LOG")"

# --- verify-images: the registry's answer, from a stand-in docker -----------
# A docker shim first on PATH answers `buildx imagetools inspect --raw REF`
# from $IMG/<name>: `.json` is the answer, `.err` a failure's stderr, `.hang`
# an answer that never comes, `.flaky` one failure before the answer. sleep
# is recorded, not slept, and timeout records the script's limit but waits
# one second, and only for an answer that hangs: a loaded runner can take a
# second to start any other.
IMG="$STUB/images"; IMG_LOG="$STUB/images.log"; WAIT_LOG="$STUB/waits.log"
mkdir -p "$IMG" "$STUB/img-bin"
REAL_SLEEP=$(command -v sleep); REAL_TIMEOUT=$(command -v timeout)
cat > "$STUB/img-bin/docker" <<SH
#!/usr/bin/env bash
echo "\$*" >> "$IMG_LOG"
[ "\$1 \$2 \$3 \$4" = "buildx imagetools inspect --raw" ] && [ \$# -eq 5 ] || { echo "stand-in: unexpected: \$*" >&2; exit 64; }
name=\${5##*/}; name=\${name%%:*}
if [ -e "$IMG/\$name.flaky" ]; then rm "$IMG/\$name.flaky"; echo "ERROR: 503 Service Unavailable" >&2; exit 1; fi
if [ -e "$IMG/\$name.hang" ]; then exec "$REAL_SLEEP" 60; fi
if [ -e "$IMG/\$name.err" ]; then cat "$IMG/\$name.err" >&2; exit 1; fi
if [ -e "$IMG/\$name.json" ]; then cat "$IMG/\$name.json"; exit 0; fi
echo "ERROR: \$5: not found" >&2; exit 1
SH
cat > "$STUB/img-bin/sleep" <<SH
#!/usr/bin/env bash
echo "sleep \$1" >> "$WAIT_LOG"
SH
cat > "$STUB/img-bin/timeout" <<SH
#!/usr/bin/env bash
echo "timeout \$1" >> "$WAIT_LOG"
limit=\$1; shift
name=\${!#}; name=\${name##*/}; name=\${name%%:*}
[ ! -e "$IMG/\$name.hang" ] || limit=1
exec "$REAL_TIMEOUT" "\$limit" "\$@"
SH
chmod +x "$STUB/img-bin/"*
SRV_IMG=registry.example.invalid/o/xkms-server
CLI_IMG=registry.example.invalid/o/xkms-cli
# image_index NAME ARCH... — the registry has NAME as an index of those
# architectures plus the attestation entry buildx adds.
image_index() {
	local name=$1 arch entries='{"platform":{"os":"unknown","architecture":"unknown"}}'; shift
	for arch in "$@"; do entries="$entries,{\"platform\":{\"os\":\"linux\",\"architecture\":\"$arch\"}}"; done
	printf '{"schemaVersion":2,"manifests":[%s]}\n' "$entries" > "$IMG/$name.json"
}
images_reset() { rm -f "$IMG"/*; : > "$IMG_LOG"; : > "$WAIT_LOG"; image_index xkms-server amd64 arm64; image_index xkms-cli amd64 arm64; }
# verify_images [ENV...] — sets OUT (stdout), ERR (stderr) and RC. No
# RELEASE_* setting is passed: the subcommand needs none.
verify_images() {
	OUT=$(env -u RELEASE_API -u RELEASE_REPO -u RELEASE_TAG -u RELEASE_TOKEN -u PER_PUSH PATH="$STUB/img-bin:$PATH" "$@" \
		"$SCRIPT" verify-images "$V" "$SRV_IMG" "$CLI_IMG" 2>"$STUB/images.err"); RC=$?
	ERR=$(cat "$STUB/images.err")
}
OK_SRV="ok: $SRV_IMG:$V (linux/amd64 linux/arm64)"
OK_CLI="ok: $CLI_IMG:$V (linux/amd64 linux/arm64)"
REPAIR="gh workflow run release.yml --ref main -f tag=v$V"

section "verify-images: both present"
images_reset; verify_images
eq "it passes" "0" "$RC"
eq "it names both images and the summary" "$OK_SRV
$OK_CLI
release v$V: every container image is in the registry for linux/amd64 linux/arm64" "$OUT"
eq "it asked for each image once, at the version" "buildx imagetools inspect --raw $SRV_IMG:$V
buildx imagetools inspect --raw $CLI_IMG:$V" "$(cat "$IMG_LOG")"

section "verify-images: one image missing"
images_reset; rm "$IMG/xkms-cli.json"; verify_images
eq "it fails" "1" "$RC"
eq "one line names the missing image" "$OK_SRV
missing: $CLI_IMG:$V" "$OUT"
eq "the repair command is printed" "  $REPAIR" "$(grep "gh workflow run" <<<"$ERR")"
true_ "the failure says the repair moves latest" grep -q "moves the images' \"latest\" tag to $V" <<<"$ERR"
verify_images PER_PUSH=true
eq "a per-push tag's repair command carries per_push" "  $REPAIR -f per_push=true" "$(grep "gh workflow run" <<<"$ERR")"
images_reset; rm "$IMG"/*.json; verify_images
eq "two missing images are two lines" "missing: $SRV_IMG:$V
missing: $CLI_IMG:$V" "$OUT"

section "verify-images: one platform missing"
images_reset; image_index xkms-server amd64; verify_images
eq "it fails" "1" "$RC"
eq "one line names the image and the platform" "missing: $SRV_IMG:$V linux/arm64
$OK_CLI" "$OUT"
true_ "the repair command is printed" grep -qF "$REPAIR" <<<"$ERR"
images_reset; echo '{"manifests":[]}' > "$IMG/xkms-server.json"; verify_images
eq "an index without entries fails" "1" "$RC"
eq "it lacks every expected platform" "missing: $SRV_IMG:$V linux/amd64
missing: $SRV_IMG:$V linux/arm64
$OK_CLI" "$OUT"

section "verify-images: a registry error is not an answer"
images_reset; echo "ERROR: unexpected status from HEAD request: 403 Forbidden" > "$IMG/xkms-server.err"; verify_images
eq "it fails" "1" "$RC"
eq "the error is named as one, and the other image is still checked" \
	"error: $SRV_IMG:$V: registry error (exit 1): ERROR: unexpected status from HEAD request: 403 Forbidden; 3 attempts, image state unknown
$OK_CLI" "$OUT"
eq "three bounded attempts with a wait between them" "timeout 30
sleep 5
timeout 30
sleep 10
timeout 30
timeout 30" "$(cat "$WAIT_LOG")"
true_ "the repair command is printed" grep -qF "$REPAIR" <<<"$ERR"
images_reset; echo "exec: docker-credential-x: executable file not found in PATH" > "$IMG/xkms-server.err"; verify_images
true_ "a 'not found' about anything but the image is an error, not a missing image" grep -q "^error: $SRV_IMG:$V: registry error" <<<"$OUT"
images_reset; : > "$IMG/xkms-server.flaky"; verify_images
eq "an error that passes on the second attempt does not fail the check" "0" "$RC"

section "verify-images: no answer in time"
images_reset; : > "$IMG/xkms-cli.hang"; verify_images
eq "it fails" "1" "$RC"
eq "the timeout is named" "$OK_SRV
error: $CLI_IMG:$V: no answer from the registry within 30s; 3 attempts, image state unknown" "$OUT"

section "verify-images: an answer that cannot be read"
images_reset; echo "<html>busy</html>" > "$IMG/xkms-cli.json"; verify_images
eq "it fails" "1" "$RC"
eq "an answer that is not JSON is named" "$OK_SRV
error: $CLI_IMG:$V: unreadable answer from the registry (not JSON); 3 attempts, image state unknown" "$OUT"
images_reset; : > "$IMG/xkms-cli.json"; verify_images
true_ "an empty answer is unreadable too" grep -q "^error: $CLI_IMG:$V: unreadable answer" <<<"$OUT"
images_reset; echo '{"schemaVersion":2,"config":{}}' > "$IMG/xkms-cli.json"; verify_images
true_ "a single manifest, which names no platform, is not read as present" \
	grep -qF "error: $CLI_IMG:$V: unreadable answer from the registry (JSON, but not a multi-platform image index)" <<<"$OUT"

section "verify-images: usage"
"$SCRIPT" verify-images "$V" >/dev/null 2>&1
eq "no image name is a usage error, not a pass" "2" "$?"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

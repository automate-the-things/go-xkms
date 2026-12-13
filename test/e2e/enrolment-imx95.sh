#!/usr/bin/env bash
# Enrolment end to end against the xkmsd that runs on the i.MX 95 board
# (row enrolment-imx95-e2e, issue #2258).
#
# Environment:
#   BOARD        host:port of the board's xkmsd API listener (required)
#   ACME_DIR     ACME directory URL (default https://$BOARD/acme/directory)
#   ACME_CLIENT  path of a headless acme-client built with
#                -tags "codec_cbor codec_json codec_msgpack" (optional)
#   ACME_IDENTIFIER  DNS name the board resolves to this host (optional):
#                with it, steps 3 to 6 order a certificate for it with http-01
#   HTTP01_HOST  address the client's http-01 responder binds (default: all)
#   HTTP01_PORT  its port (default 80: xkmsd validates http-01 on port 80,
#                so a higher port needs a redirect from 80 on this host)
#   ADMIN_CERT   PEM client certificate of the board's mTLS admin, and
#   ADMIN_KEY    its PEM key (optional): with both, the CA path sends the
#                CSR with them and checks the issued certificate
#   WORK         scratch directory (default: a new mktemp -d)
#   STRICT=1     treat the first step that does not work as a failure:
#                print FAIL and exit 1 there
#
# Each step prints "OK step N", "STOP step N: <call> -> <answer>" (the step
# does not work yet: the run ends its path there), "NOT REACHED step N" or
# "BOUNDARY ca: ..." (the expected rejection of a call made without
# credentials). The ACME path stops at its first step that does not work and
# the certificate-authority path (SignCSR) runs next. With ACME_CLIENT and
# ACME_IDENTIFIER the ACME path ends at "OK step 6" once the certificate the
# client deploys chains to the board CA, certifies the deployed key and names
# a tenant OU; with ADMIN_CERT and
# ADMIN_KEY it ends at "OK step ca" once the board issues a certificate that
# chains to its CA and certifies the CSR's key. The script ends at the
# last working step with exit 0; it exits 1 when the board is unreachable,
# when a call that must be refused succeeds ("FAIL step N"), or, with
# STRICT=1, at the first STOP. It never runs init, never changes the board's
# configuration and never prints a token, key or secret.
set -euo pipefail

: "${BOARD:?export BOARD=host:port of the board}"
ACME_DIR="${ACME_DIR:-https://${BOARD}/acme/directory}"
WORK="${WORK:-$(mktemp -d)}"
CA_PEM="$WORK/board-ca.pem"
FAILS=0
LAST_OK=none

ok() {
	echo "OK step $1"
	LAST_OK=$1
}

# stop marks the step where a path ends because it does not work yet.
stop() {
	if [[ "${STRICT:-0}" == "1" ]]; then
		echo "FAIL step $1: $2"
		exit 1
	fi
	echo "STOP step $1: $2"
}

# fail marks a defect: an answer the board must never give.
fail() {
	echo "FAIL step $1: $2"
	FAILS=$((FAILS + 1))
}

# curl_board trusts the board CA once step 1 has saved it.
curl_board() {
	if [[ -s "$CA_PEM" ]]; then
		curl -s --max-time 15 --cacert "$CA_PEM" "$@"
	else
		curl -sk --max-time 15 "$@"
	fi
}

body() { head -c 160 "$1" | tr -d '\n'; }

json_keys() {
	if command -v jq >/dev/null 2>&1; then
		jq -r 'keys | join(" ")' "$1" 2>/dev/null || body "$1"
	else
		body "$1"
	fi
	echo
}

# Step 0: the board answers TLS and /health; save the issuing CA it serves
# (the last certificate of the chain) so later calls verify against it.
step0_board() {
	echo "== step 0: board reachable"
	local code
	openssl s_client -connect "$BOARD" -showcerts </dev/null >"$WORK/chain.txt" 2>/dev/null || true
	if ! openssl x509 -in "$WORK/chain.txt" -noout -subject -issuer 2>/dev/null; then
		echo "board unreachable over TLS"
		exit 1
	fi
	# Split the served chain; keep the last certificate as the board CA when
	# the server sends it (a leaf-only chain leaves CA_PEM empty: -k is kept).
	awk_free_split "$WORK/chain.txt"
	code=$(curl_board -o "$WORK/health.json" -w '%{http_code}' "https://${BOARD}/health" || true)
	echo "GET /health: HTTP ${code}"
	[[ "$code" == "200" ]] || {
		echo "board /health not 200"
		exit 1
	}
	ok 0
}

# awk_free_split writes every PEM certificate of $1 after the first to
# CA_PEM (bash only).
awk_free_split() {
	local line n=0 in=0
	: >"$CA_PEM"
	while IFS= read -r line; do
		if [[ "$line" == "-----BEGIN CERTIFICATE-----" ]]; then
			n=$((n + 1))
			in=1
		fi
		if ((in == 1 && n > 1)); then echo "$line" >>"$CA_PEM"; fi
		if [[ "$line" == "-----END CERTIFICATE-----" ]]; then in=0; fi
	done <"$1"
	if [[ -s "$CA_PEM" ]]; then
		echo "board CA saved from the served chain"
	else
		echo "the board serves its leaf only: no CA in the chain: curl keeps -k, step 2 fails"
	fi
}

# Step 1: the ACME directory (RFC 8555 7.1.1).
step1_directory() {
	echo "== step 1: ACME directory"
	local code
	code=$(curl_board -o "$WORK/directory.json" -w '%{http_code}' "$ACME_DIR" || true)
	echo "GET ${ACME_DIR#https://"$BOARD"}: HTTP ${code}"
	json_keys "$WORK/directory.json"
	if [[ "$code" != "200" ]]; then
		stop 1 "GET directory -> HTTP ${code} $(body "$WORK/directory.json")"
		return 1
	fi
	ok 1
}

# Step 2: account. The nonce first (RFC 8555 7.2), then the headless
# client's account, configured locally: account add sends no newAccount
# (docs/acme-issuance/cli.md), the first order registers it. The client
# trusts no system roots, so the account carries the board CA from step 0.
step2_account() {
	echo "== step 2: account"
	local code nonce_url line
	nonce_url="${ACME_DIR%/directory}/new-nonce"
	if command -v jq >/dev/null 2>&1 && [[ -s "$WORK/directory.json" ]]; then
		nonce_url=$(jq -r '.newNonce // empty' "$WORK/directory.json" 2>/dev/null || echo "$nonce_url")
	fi
	code=$(curl_board -o /dev/null -w '%{http_code}' -I "$nonce_url" || true)
	echo "HEAD new-nonce: HTTP ${code}"
	if [[ "$code" != "200" && "$code" != "204" ]]; then
		stop 2 "HEAD new-nonce -> HTTP ${code}"
		return 1
	fi
	if [[ ! -s "$CA_PEM" ]]; then
		stop 2 "no board CA from step 0: the client trusts no system roots, so it cannot reach ${ACME_DIR}"
		return 1
	fi
	if [[ -z "${ACME_CLIENT:-}" ]]; then
		stop 2 "ACME_CLIENT unset: the account is not configured"
		return 1
	fi
	mkdir -p "$WORK/client"
	{
		printf 'storage:\n  backend: filesystem\n  options:\n    path: %s/storage\n' "$WORK/client"
		printf 'xkms:\n  backend: software\n  options:\n    path: %s/keys\n' "$WORK/client"
		printf 'accounts:\n  e2e:\n    directory: %s\n    email: e2e@example.invalid\n' "$ACME_DIR"
		printf '    key:\n      algorithm: ECDSA\n      store: software\n      ecc:\n        curve: P-256\n'
		printf '    trusted_roots:\n      - |\n'
		while IFS= read -r line; do printf '        %s\n' "$line"; done <"$CA_PEM"
	} >"$WORK/client/config.yaml"
	if ! HOME="$WORK/client" "$ACME_CLIENT" -c "$WORK/client/config.yaml" --log-format text \
		account show e2e >"$WORK/client/show.log" 2>&1; then
		stop 2 "acme-client account show -> $(tail -n 1 "$WORK/client/show.log")"
		return 1
	fi
	echo "account e2e configured with the board CA; newAccount is sent with the first order"
	ok 2
}

# not_reached_from N reports the ACME steps from N to 6 as not reached.
not_reached_from() {
	local s
	for s in "2 account" "3 new-account + new-order" "4 challenge" "5 finalize" "6 certificate chain + tenant OU"; do
		if ((${s%% *} >= $1)); then echo "NOT REACHED step ${s}"; fi
	done
}

# Steps 3 to 5: one order through the headless client. cert request registers
# the account with the order (new-account + new-order), serves the http-01
# key authorization on HTTP01_HOST:HTTP01_PORT while the board validates, and
# finalizes; the step where it stops is read from the client's last log line.
step3_order() {
	if [[ -z "${ACME_IDENTIFIER:-}" ]]; then
		echo "NOT REACHED step 3: ACME_IDENTIFIER unset: no DNS name the board resolves to this host for http-01"
		not_reached_from 4
		return 0
	fi
	{
		printf 'challenge:\n  http01:\n    host: "%s"\n    port: "%s"\n' "${HTTP01_HOST:-}" "${HTTP01_PORT:-80}"
		printf 'certificates:\n  e2e:\n    account: e2e\n    subject:\n      cn: %s\n' "$ACME_IDENTIFIER"
		printf '    key:\n      algorithm: ECDSA\n      store: software\n      ecc:\n        curve: P-256\n'
		printf '    challenge: http-01\n    deploy:\n      cert_path: %s\n      key_path: %s\n' \
			"$WORK/client/e2e.crt" "$WORK/client/e2e.key"
	} >>"$WORK/client/config.yaml"
	echo "== steps 3-5: order ${ACME_IDENTIFIER}, http-01 on ${HTTP01_HOST:-*}:${HTTP01_PORT:-80}, finalize"
	if ! HOME="$WORK/client" "$ACME_CLIENT" -c "$WORK/client/config.yaml" --log-format text \
		cert request e2e >"$WORK/client/request.log" 2>&1; then
		local last step s
		last=$(tail -n 1 "$WORK/client/request.log")
		case "$last" in
		*authoriz* | *challenge*) step=4 ;;
		*finaliz*) step=5 ;;
		*) step=3 ;;
		esac
		for ((s = 3; s < step; s++)); do ok "$s"; done
		stop "$step" "acme-client cert request e2e -> ${last}"
		not_reached_from $((step + 1))
		return 0
	fi
	ok 3
	ok 4
	ok 5
	step6_certificate
}

# Step 6: the deployed certificate chains to the board CA saved in step 0,
# certifies the deployed key and names the tenant in its subject OU.
step6_certificate() {
	echo "== step 6: certificate chain + tenant OU"
	local crt="$WORK/client/e2e.crt" key="$WORK/client/e2e.key" line ou=""
	if ! openssl x509 -in "$crt" -noout 2>/dev/null; then
		fail 6 "cert request e2e succeeded without a certificate at ${crt}"
		return 0
	fi
	if ! openssl verify -partial_chain -CAfile "$CA_PEM" -untrusted "$crt" "$crt" >"$WORK/acme-verify.log" 2>&1; then
		fail 6 "the ACME certificate does not chain to the board CA: $(tail -n 1 "$WORK/acme-verify.log")"
		return 0
	fi
	if [[ "$(openssl x509 -in "$crt" -noout -pubkey)" != "$(openssl pkey -in "$key" -pubout 2>/dev/null)" ]]; then
		fail 6 "the ACME certificate does not certify the deployed key"
		return 0
	fi
	while IFS= read -r line; do
		if [[ "$line" == *organizationalUnitName*=* ]]; then ou="${line#*= }"; fi
	done < <(openssl x509 -in "$crt" -noout -subject -nameopt multiline)
	echo "issued: $(openssl x509 -in "$crt" -noout -subject -serial | tr '\n' ' ')"
	if [[ -z "$ou" ]]; then
		stop 6 "the ACME certificate chains to the board CA but its subject carries no OU: no tenant"
		return 0
	fi
	echo "tenant OU: ${ou}"
	ok 6
}

# CSR request body of POST /api/v1/ca/sign-csr: transport.SignCSRRequest
# carries the PEM CSR as bytes, so JSON sends it base64-encoded in csr_pem.
signcsr_body() {
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-keyout "$WORK/csr.key" -subj "/O=go-xkms/OU=system/CN=e2e-enrolment" \
		-out "$WORK/e2e.csr" 2>/dev/null
	printf '{"csr_pem":"%s"}' "$(base64 <"$WORK/e2e.csr" | tr -d '\n')" >"$WORK/signcsr.json"
}

# Certificate-authority path, first without credentials: SignCSR must be
# refused. With ADMIN_CERT and ADMIN_KEY (the board's mTLS admin client
# certificate and key) the same CSR is then sent with them and the issued
# certificate is checked: it chains to the board CA saved in step 0 and
# certifies the CSR's key.
step_ca_signcsr() {
	echo "== CA path: POST /api/v1/ca/sign-csr"
	local code
	signcsr_body
	code=$(curl_board -o "$WORK/signcsr.out" -w '%{http_code}' -H 'Content-Type: application/json' \
		--data @"$WORK/signcsr.json" "https://${BOARD}/api/v1/ca/sign-csr" || true)
	echo "POST /api/v1/ca/sign-csr without credentials: HTTP ${code}"
	case "$code" in
	401 | 403)
		echo "BOUNDARY ca: SignCSR without credentials is refused (HTTP ${code}), as it must be"
		;;
	200 | 201)
		fail ca "POST /api/v1/ca/sign-csr without credentials -> HTTP ${code}: the board signed a CSR for an unauthenticated caller"
		return 0
		;;
	*)
		stop ca "POST /api/v1/ca/sign-csr without credentials -> HTTP ${code} $(body "$WORK/signcsr.out")"
		return 0
		;;
	esac
	if [[ -z "${ADMIN_CERT:-}" || -z "${ADMIN_KEY:-}" ]]; then
		echo "NOT REACHED step ca: ADMIN_CERT and ADMIN_KEY unset: no admin client certificate for SignCSR"
		return 0
	fi
	step_ca_issue
}

# step_ca_issue sends the CSR with the admin client certificate and checks
# the certificate the board issues.
step_ca_issue() {
	local code
	if [[ ! -s "$CA_PEM" ]]; then
		stop ca "no board CA from step 0: an issued certificate cannot be checked"
		return 0
	fi
	if ! command -v jq >/dev/null 2>&1; then
		stop ca "jq not installed: the SignCSR answer cannot be read"
		return 0
	fi
	code=$(curl_board --cert "$ADMIN_CERT" --key "$ADMIN_KEY" -o "$WORK/issued.json" -w '%{http_code}' \
		-H 'Content-Type: application/json' --data @"$WORK/signcsr.json" \
		"https://${BOARD}/api/v1/ca/sign-csr" || true)
	echo "POST /api/v1/ca/sign-csr with the admin client certificate: HTTP ${code}"
	if [[ "$code" != "200" ]]; then
		stop ca "POST /api/v1/ca/sign-csr with ADMIN_CERT -> HTTP ${code} $(body "$WORK/issued.json")"
		return 0
	fi
	jq -r '.certificate_pem // empty' "$WORK/issued.json" | base64 -d >"$WORK/issued.pem" 2>/dev/null || true
	jq -r '.chain_pem // empty' "$WORK/issued.json" | base64 -d >"$WORK/issued-chain.pem" 2>/dev/null || true
	if ! openssl x509 -in "$WORK/issued.pem" -noout 2>/dev/null; then
		fail ca "SignCSR -> HTTP 200 without a certificate in certificate_pem"
		return 0
	fi
	local untrusted=()
	if [[ -s "$WORK/issued-chain.pem" ]]; then untrusted=(-untrusted "$WORK/issued-chain.pem"); fi
	if ! openssl verify -partial_chain -CAfile "$CA_PEM" "${untrusted[@]}" "$WORK/issued.pem" >"$WORK/verify.log" 2>&1; then
		fail ca "the issued certificate does not chain to the board CA: $(tail -n 1 "$WORK/verify.log")"
		return 0
	fi
	if [[ "$(openssl x509 -in "$WORK/issued.pem" -noout -pubkey)" != "$(openssl pkey -in "$WORK/csr.key" -pubout)" ]]; then
		fail ca "the issued certificate does not certify the CSR's key"
		return 0
	fi
	echo "issued: $(openssl x509 -in "$WORK/issued.pem" -noout -subject -serial | tr '\n' ' ')"
	echo "OK step ca: the board issued a certificate for the CSR that chains to the board CA"
	LAST_OK=ca
}

step0_board
if step1_directory; then
	if step2_account; then
		step3_order
	else
		not_reached_from 3
	fi
else
	not_reached_from 2
fi
step_ca_signcsr
echo "== done: last working step: ${LAST_OK}; ${FAILS} failed step(s); work dir ${WORK}"
if ((FAILS > 0)); then exit 1; fi
exit 0

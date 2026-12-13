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
#   BOARD_CA     PEM file of the board CA, provisioned out of band, or
#   BOARD_CA_SHA256  the SHA-256 fingerprint (hex, colons optional) of the
#                board CA certificate the board serves: either authenticates
#                the board. Without both the CA is taken from the served
#                chain unauthenticated: the run presents no ADMIN_CERT and
#                reports no issuance (step 6 and step ca stop)
#   ACME_TENANT  tenant the ACME certificate names in its first subject OU
#                (default system: the scripted account has no tenant binding)
#   WORK         scratch directory (default: a new mktemp -d): each run
#                writes into a new private subdirectory of it
#   STRICT=1     treat the first step that does not work as a failure:
#                print FAIL and exit 1 there
#
# Each step prints "OK step N", "STOP step N: <call> -> <answer>" (the step
# does not work yet: the run ends its path there), "NOT REACHED step N" or
# "BOUNDARY ca: ..." (the expected rejection of a call made without
# credentials). The ACME path stops at its first step that does not work and
# the certificate-authority path (SignCSR) runs next. With ACME_CLIENT and
# ACME_IDENTIFIER the ACME path ends at "OK step 6" once the certificate the
# client deploys chains to the authenticated board CA alone, certifies the
# deployed key, names ACME_IDENTIFIER as a DNS SAN and ACME_TENANT as its
# first OU; with ADMIN_CERT and ADMIN_KEY it ends at "OK step ca" once the
# board issues a certificate that chains to its CA and certifies the CSR's
# key. The script ends at the
# last working step with exit 0; it exits 1 when the board is unreachable,
# when a call that must be refused succeeds ("FAIL step N"), or, with
# STRICT=1, at the first STOP. It never runs init, never changes the board's
# configuration and never prints a token, key or secret.
set -euo pipefail

: "${BOARD:?export BOARD=host:port of the board}"
ACME_DIR="${ACME_DIR:-https://${BOARD}/acme/directory}"
WORK="${WORK:-$(mktemp -d)}"
# RUN is a fresh private subdirectory of WORK that holds every file this run
# writes, so a run never replaces its own trust input (BOARD_CA may live in
# WORK) nor truncates or removes a file of the operator's.
RUN=$(mktemp -d "${WORK%/}/enrolment-imx95.XXXXXX")
CA_PEM="$RUN/board-ca.pem"
# CAPATH stays an empty directory: curl's only CA is CA_PEM.
CAPATH="$RUN/capath"
mkdir -m 700 "$CAPATH"
FAILS=0
LAST_OK=none
CA_TRUSTED=0
ACME_TENANT="${ACME_TENANT:-system}"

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

# curl_board trusts the board CA once step 0 has saved it, and nothing
# else: -q (it must come first) skips every curl startup configuration
# (.curlrc), which could turn verification off or add a CA, and --capath
# points the CA directory at an empty private one, so neither curl's
# built-in directory nor a configured one adds an issuer. Once step 0 has
# authenticated the board, a missing CA file stops the call: it never falls
# back to -k.
curl_board() {
	if [[ -s "$CA_PEM" && -d "$CAPATH" ]]; then
		curl -q -s --max-time 15 --cacert "$CA_PEM" --capath "$CAPATH" "$@"
	elif ((CA_TRUSTED == 1)); then
		echo "the board CA ${CA_PEM} is gone: no call goes out without it" >&2
		return 1
	else
		curl -q -sk --max-time 15 "$@"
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

# fingerprint prints the SHA-256 fingerprint of the PEM certificate $1 as
# uppercase hex without colons.
fingerprint() {
	local fp
	fp=$(openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null) || return 1
	fp=${fp#*=}
	fp=${fp//:/}
	echo "${fp^^}"
}

# Step 0: the board answers TLS and /health. The board CA every later call
# trusts comes from BOARD_CA (a provisioned PEM file) or is the certificate
# of the served chain whose SHA-256 fingerprint is BOARD_CA_SHA256; either
# authenticates the board (CA_TRUSTED=1). Without them the CA is the served
# chain's, taken from an unauthenticated handshake: the run goes on for the
# diagnosis, but presents no admin certificate and reports no issuance.
step0_board() {
	echo "== step 0: board reachable"
	local code pin want
	openssl s_client -connect "$BOARD" -showcerts </dev/null >"$RUN/chain.txt" 2>/dev/null || true
	if ! openssl x509 -in "$RUN/chain.txt" -noout -subject -issuer 2>/dev/null; then
		echo "board unreachable over TLS"
		exit 1
	fi
	awk_free_split "$RUN/chain.txt"
	if [[ -n "${BOARD_CA:-}" ]]; then
		if ! openssl x509 -in "$BOARD_CA" -noout 2>/dev/null; then
			echo "FAIL step 0: BOARD_CA ${BOARD_CA} is not a PEM certificate"
			exit 1
		fi
		cp "$BOARD_CA" "$CA_PEM"
		CA_TRUSTED=1
		echo "board CA provisioned from BOARD_CA"
	elif [[ -n "${BOARD_CA_SHA256:-}" ]]; then
		want=${BOARD_CA_SHA256//:/}
		want=${want^^}
		for pin in "$RUN"/chain-*.pem; do
			if [[ -f "$pin" && "$(fingerprint "$pin")" == "$want" ]]; then
				cp "$pin" "$CA_PEM"
				CA_TRUSTED=1
			fi
		done
		if ((CA_TRUSTED != 1)); then
			echo "FAIL step 0: no certificate the board serves matches BOARD_CA_SHA256: not the board"
			exit 1
		fi
		echo "board CA pinned by BOARD_CA_SHA256"
	elif [[ -s "$CA_PEM" ]]; then
		echo "board CA saved from the served chain, NOT authenticated: set BOARD_CA or BOARD_CA_SHA256"
	else
		echo "the board serves its leaf only: no CA in the chain: curl keeps -k, step 2 fails"
	fi
	code=$(curl_board -o "$RUN/health.json" -w '%{http_code}' "https://${BOARD}/health" || true)
	echo "GET /health: HTTP ${code}"
	if [[ "$code" == "000" ]] && ((CA_TRUSTED == 1)); then
		echo "FAIL step 0: the board's TLS certificate does not verify against the board CA"
		exit 1
	fi
	[[ "$code" == "200" ]] || {
		echo "board /health not 200"
		exit 1
	}
	ok 0
}

# awk_free_split writes every PEM certificate of $1 to $RUN/chain-N.pem and
# every one after the first (the served CA, unauthenticated) to CA_PEM (bash
# only).
awk_free_split() {
	local line n=0 in=0
	: >"$CA_PEM"
	rm -f "$RUN"/chain-*.pem
	while IFS= read -r line; do
		if [[ "$line" == "-----BEGIN CERTIFICATE-----" ]]; then
			n=$((n + 1))
			in=1
		fi
		if ((in == 1)); then echo "$line" >>"$RUN/chain-${n}.pem"; fi
		if ((in == 1 && n > 1)); then echo "$line" >>"$CA_PEM"; fi
		if [[ "$line" == "-----END CERTIFICATE-----" ]]; then in=0; fi
	done <"$1"
}

# verify_board_ca checks the certificate $1 against the board CA alone:
# -trusted makes CA_PEM the only trust anchor and the -no-CA* options keep
# OpenSSL's default CA file, directory and store out; $2, when nonempty, is a
# file of untrusted intermediates. The output goes to $3.
# asn1_fields splits one line of openssl asn1parse output into A_OFF,
# A_DEPTH, A_HL, A_LEN, A_TYPE and A_VAL. The type is read from the fixed
# header in front of the value, so no string value can pose as a type.
asn1_fields() {
	local rest
	A_OFF=${1%%:*}
	A_OFF=${A_OFF// /}
	rest=${1#*:d=}
	A_DEPTH=${rest%% *}
	rest=${rest#*hl=}
	A_HL=${rest%% *}
	rest=${rest#*l=}
	rest=${rest#"${rest%%[! ]*}"}
	A_LEN=${rest%% *}
	rest=${rest#* }
	rest=${rest#*: }
	A_TYPE=${rest%%:*}
	A_TYPE=${A_TYPE%"${A_TYPE##*[! ]}"}
	A_VAL=""
	if [[ "$rest" == *:* ]]; then A_VAL=${rest#*:}; fi
}

# cert_first_ou prints the value of the first attribute of type
# organizationalUnitName (OID 2.5.4.11) in the subject of the certificate
# $1, in DER order: across RDNs and within a multi-valued one. The subject
# is the fifth field of the TBSCertificate after the optional version.
cert_first_ou() {
	local line field=0 take=0
	while IFS= read -r line; do
		asn1_fields "$line"
		if ((A_DEPTH == 2)) && [[ "$A_TYPE" != "cont [ 0 ]" ]]; then
			field=$((field + 1))
			if ((field > 5)); then return 1; fi
			continue
		fi
		((field == 5 && A_DEPTH == 5)) || continue
		if ((take == 1)); then
			printf '%s\n' "$A_VAL"
			return 0
		fi
		if [[ "$A_TYPE" == "OBJECT" && "$A_VAL" == "organizationalUnitName" ]]; then take=1; fi
	done < <(openssl asn1parse -in "$1" 2>/dev/null)
	return 1
}

# cert_dns_names prints the dNSName entries of the subjectAltName extension
# of the certificate $1, one per line, decoded from the GeneralNames DER
# ([2] entries only), so text inside another SAN type never counts. A name
# holding a byte bash cannot keep (NUL, a trailing newline) is skipped.
cert_dns_names() {
	local line field=0 inext=0 want=0 off="" name der="$RUN/san.der"
	while IFS= read -r line; do
		asn1_fields "$line"
		if ((A_DEPTH == 2)); then
			field=$((field + 1))
			inext=0
			if [[ "$A_TYPE" == "cont [ 3 ]" ]]; then inext=1; fi
			continue
		fi
		((inext == 1 && A_DEPTH == 5)) || continue
		if [[ "$A_TYPE" == "OBJECT" ]]; then
			want=0
			if [[ "$A_VAL" == "X509v3 Subject Alternative Name" ]]; then want=1; fi
		elif ((want == 1)) && [[ "$A_TYPE" == "OCTET STRING"* ]]; then
			off=$A_OFF
			break
		fi
	done < <(openssl asn1parse -in "$1" 2>/dev/null)
	[[ -n "$off" ]] || return 0
	openssl asn1parse -in "$1" -strparse "$off" -noout -out "$der" >/dev/null 2>&1 || return 0
	while IFS= read -r line; do
		asn1_fields "$line"
		((A_DEPTH == 1)) && [[ "$A_TYPE" == "cont [ 2 ]" ]] || continue
		name=$(dd if="$der" bs=1 skip=$((A_OFF + A_HL)) count="$A_LEN" 2>/dev/null | LC_ALL=C tr -d '\000')
		if [[ "$(LC_ALL=C printf '%s' "$name" | wc -c)" -eq "$A_LEN" ]]; then printf '%s\n' "$name"; fi
	done < <(openssl asn1parse -inform DER -in "$der" 2>/dev/null)
}

# split_chain writes the first certificate of the PEM file $1 to $2 and
# every certificate after it to $3 (empty when $1 holds the leaf alone).
split_chain() {
	local line n=0
	: >"$2"
	: >"$3"
	while IFS= read -r line; do
		if [[ "$line" == "-----BEGIN CERTIFICATE-----" ]]; then n=$((n + 1)); fi
		if ((n == 1)); then printf '%s\n' "$line" >>"$2"; elif ((n > 1)); then printf '%s\n' "$line" >>"$3"; fi
	done <"$1"
}

verify_board_ca() {
	local untrusted=()
	if [[ -n "$2" && -s "$2" ]]; then untrusted=(-untrusted "$2"); fi
	openssl verify -no-CAfile -no-CApath -no-CAstore -partial_chain -trusted "$CA_PEM" \
		"${untrusted[@]}" "$1" >"$3" 2>&1
}

# Step 1: the ACME directory (RFC 8555 7.1.1).
step1_directory() {
	echo "== step 1: ACME directory"
	local code
	code=$(curl_board -o "$RUN/directory.json" -w '%{http_code}' "$ACME_DIR" || true)
	echo "GET ${ACME_DIR#https://"$BOARD"}: HTTP ${code}"
	json_keys "$RUN/directory.json"
	if [[ "$code" != "200" ]]; then
		stop 1 "GET directory -> HTTP ${code} $(body "$RUN/directory.json")"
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
	if command -v jq >/dev/null 2>&1 && [[ -s "$RUN/directory.json" ]]; then
		nonce_url=$(jq -r '.newNonce // empty' "$RUN/directory.json" 2>/dev/null || echo "$nonce_url")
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
	mkdir -p "$RUN/client"
	{
		printf 'storage:\n  backend: filesystem\n  options:\n    path: %s/storage\n' "$RUN/client"
		printf 'xkms:\n  backend: software\n  options:\n    path: %s/keys\n' "$RUN/client"
		printf 'accounts:\n  e2e:\n    directory: %s\n    email: e2e@example.invalid\n' "$ACME_DIR"
		printf '    key:\n      algorithm: ECDSA\n      store: software\n      ecc:\n        curve: P-256\n'
		printf '    trusted_roots:\n      - |\n'
		while IFS= read -r line; do printf '        %s\n' "$line"; done <"$CA_PEM"
	} >"$RUN/client/config.yaml"
	if ! HOME="$RUN/client" "$ACME_CLIENT" -c "$RUN/client/config.yaml" --log-format text \
		account show e2e >"$RUN/client/show.log" 2>&1; then
		stop 2 "acme-client account show -> $(tail -n 1 "$RUN/client/show.log")"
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

# order_step prints the ACME step at which the client's error $1 stopped:
# the operation prefix pkg/acme/client.RequestCertificate puts on its error
# that comes first in the line names it (the underlying error, quoted after
# it, may mention any operation): "failed to authorize order:" (registration
# and new-order) is step 3, an authorization or challenge prefix step 4,
# "failed to finalize order:" step 5, and the certificate manager's
# deployment error, which comes after the board issued the certificate, step
# 6. A line without one is step 3.
order_step() {
	local line=$1 best=3 bestpos=${#1} entry prefix before
	for entry in \
		"3|failed to authorize order:" \
		"4|failed to get authorization:" \
		"4|challenge type " \
		"4|failed to generate key authorization:" \
		"4|challenge setup failed:" \
		"4|failed to accept challenge:" \
		"4|failed to wait for authorization:" \
		"4|authorization status is not valid:" \
		"5|failed to finalize order:" \
		"5|failed to parse certificate:" \
		"6|certificate deployment failed for "; do
		prefix=${entry#*|}
		[[ "$line" == *"$prefix"* ]] || continue
		before=${line%%"$prefix"*}
		if ((${#before} < bestpos)); then
			bestpos=${#before}
			best=${entry%%|*}
		fi
	done
	echo "$best"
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
		printf '    sans:\n      dns:\n        - %s\n' "$ACME_IDENTIFIER"
		printf '    key:\n      algorithm: ECDSA\n      store: software\n      ecc:\n        curve: P-256\n'
		printf '    challenge: http-01\n    deploy:\n      cert_path: %s\n      key_path: %s\n' \
			"$RUN/client/e2e.crt" "$RUN/client/e2e.key"
	} >>"$RUN/client/config.yaml"
	echo "== steps 3-5: order ${ACME_IDENTIFIER}, http-01 on ${HTTP01_HOST:-*}:${HTTP01_PORT:-80}, finalize"
	if ! HOME="$RUN/client" "$ACME_CLIENT" -c "$RUN/client/config.yaml" --log-format text \
		cert request e2e >"$RUN/client/request.log" 2>&1; then
		local last step s
		last=$(tail -n 1 "$RUN/client/request.log")
		step=$(order_step "$last")
		for ((s = 3; s < step; s++)); do ok "$s"; done
		if ((step == 6)); then
			stop 6 "the board issued the certificate but the client could not deploy it: ${last}"
			return 0
		fi
		stop "$step" "acme-client cert request e2e -> ${last}"
		not_reached_from $((step + 1))
		return 0
	fi
	ok 3
	ok 4
	ok 5
	step6_certificate
}

# Step 6: the deployed certificate (the leaf, then any intermediates the
# board issued it with) chains to the board CA authenticated in step 0, certifies the deployed key, names ACME_IDENTIFIER among its DNS
# SANs and carries ACME_TENANT (default system: the scripted account has no
# tenant binding) as its first subject OU (docs/SPEC.md: tenant in OU[0]).
step6_certificate() {
	echo "== step 6: certificate chain + tenant OU"
	local deployed="$RUN/client/e2e.crt" crt="$RUN/acme-leaf.pem" chain="$RUN/acme-chain.pem"
	local key="$RUN/client/e2e.key" line ou="" san="" found=0
	if [[ -s "$deployed" ]]; then split_chain "$deployed" "$crt" "$chain"; fi
	if ! openssl x509 -in "$crt" -noout 2>/dev/null; then
		fail 6 "cert request e2e succeeded without a certificate at ${deployed}"
		return 0
	fi
	if ((CA_TRUSTED != 1)); then
		stop 6 "the board CA is not authenticated (BOARD_CA or BOARD_CA_SHA256 unset): the issued certificate is not checked"
		return 0
	fi
	if ! verify_board_ca "$crt" "$chain" "$RUN/acme-verify.log"; then
		fail 6 "the ACME certificate does not chain to the board CA: $(tail -n 1 "$RUN/acme-verify.log")"
		return 0
	fi
	if [[ "$(openssl x509 -in "$crt" -noout -pubkey)" != "$(openssl pkey -in "$key" -pubout 2>/dev/null)" ]]; then
		fail 6 "the ACME certificate does not certify the deployed key"
		return 0
	fi
	echo "issued: $(openssl x509 -in "$crt" -noout -subject -serial | tr '\n' ' ')"
	while IFS= read -r line; do
		if [[ "$line" == "$ACME_IDENTIFIER" ]]; then found=1; fi
		san="${san:+${san},}DNS:${line}"
	done < <(cert_dns_names "$crt")
	if ((found != 1)); then
		fail 6 "the ACME certificate does not name ${ACME_IDENTIFIER} among its DNS SANs (${san:-none})"
		return 0
	fi
	ou=$(cert_first_ou "$crt" || true)
	if [[ -z "$ou" ]]; then
		fail 6 "the ACME certificate's subject carries no OU: no tenant, want ${ACME_TENANT}"
		return 0
	fi
	if [[ "$ou" != "$ACME_TENANT" ]]; then
		fail 6 "the ACME certificate's first OU is ${ou}, want tenant ${ACME_TENANT}"
		return 0
	fi
	echo "tenant OU: ${ou}"
	ok 6
}

# CSR request body of POST /api/v1/ca/sign-csr: transport.SignCSRRequest
# carries the PEM CSR as bytes, so JSON sends it base64-encoded in csr_pem.
signcsr_body() {
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-keyout "$RUN/csr.key" -subj "/O=go-xkms/OU=system/CN=e2e-enrolment" \
		-out "$RUN/e2e.csr" 2>/dev/null
	printf '{"csr_pem":"%s"}' "$(base64 <"$RUN/e2e.csr" | tr -d '\n')" >"$RUN/signcsr.json"
}

# Certificate-authority path, first without credentials: SignCSR must be
# refused. With ADMIN_CERT and ADMIN_KEY (the board's mTLS admin client
# certificate and key) the same CSR is then sent with them and the issued
# certificate is checked: it chains to the board CA authenticated in step 0 and
# certifies the CSR's key.
step_ca_signcsr() {
	echo "== CA path: POST /api/v1/ca/sign-csr"
	local code
	signcsr_body
	code=$(curl_board -o "$RUN/signcsr.out" -w '%{http_code}' -H 'Content-Type: application/json' \
		--data @"$RUN/signcsr.json" "https://${BOARD}/api/v1/ca/sign-csr" || true)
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
		stop ca "POST /api/v1/ca/sign-csr without credentials -> HTTP ${code} $(body "$RUN/signcsr.out")"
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
	if ((CA_TRUSTED != 1)); then
		stop ca "the board CA is not authenticated (BOARD_CA or BOARD_CA_SHA256 unset): the admin client certificate is not presented"
		return 0
	fi
	if ! command -v jq >/dev/null 2>&1; then
		stop ca "jq not installed: the SignCSR answer cannot be read"
		return 0
	fi
	code=$(curl_board --cert "$ADMIN_CERT" --key "$ADMIN_KEY" -o "$RUN/issued.json" -w '%{http_code}' \
		-H 'Content-Type: application/json' --data @"$RUN/signcsr.json" \
		"https://${BOARD}/api/v1/ca/sign-csr" || true)
	echo "POST /api/v1/ca/sign-csr with the admin client certificate: HTTP ${code}"
	if [[ "$code" != "200" ]]; then
		stop ca "POST /api/v1/ca/sign-csr with ADMIN_CERT -> HTTP ${code} $(body "$RUN/issued.json")"
		return 0
	fi
	jq -r '.certificate_pem // empty' "$RUN/issued.json" | base64 -d >"$RUN/issued.pem" 2>/dev/null || true
	jq -r '.chain_pem // empty' "$RUN/issued.json" | base64 -d >"$RUN/issued-chain.pem" 2>/dev/null || true
	if ! openssl x509 -in "$RUN/issued.pem" -noout 2>/dev/null; then
		fail ca "SignCSR -> HTTP 200 without a certificate in certificate_pem"
		return 0
	fi
	if ! verify_board_ca "$RUN/issued.pem" "$RUN/issued-chain.pem" "$RUN/verify.log"; then
		fail ca "the issued certificate does not chain to the board CA: $(tail -n 1 "$RUN/verify.log")"
		return 0
	fi
	if [[ "$(openssl x509 -in "$RUN/issued.pem" -noout -pubkey)" != "$(openssl pkey -in "$RUN/csr.key" -pubout)" ]]; then
		fail ca "the issued certificate does not certify the CSR's key"
		return 0
	fi
	echo "issued: $(openssl x509 -in "$RUN/issued.pem" -noout -subject -serial | tr '\n' ' ')"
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
echo "== done: last working step: ${LAST_OK}; ${FAILS} failed step(s); work dir ${RUN}"
if ((FAILS > 0)); then exit 1; fi
exit 0

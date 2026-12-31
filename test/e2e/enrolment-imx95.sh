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
#   ADMIN_TENANT tenant the admin is authenticated as (default: the first
#                OU of ADMIN_CERT): the issued certificate's first OU
#   BOARD_CA     PEM file of the board CA, provisioned out of band, or
#   BOARD_CA_SHA256  the SHA-256 fingerprint (hex, colons optional) of the
#                board CA certificate the board serves: either authenticates
#                the board. Without both the CA is taken from the served
#                chain unauthenticated: the run presents no ADMIN_CERT and
#                reports no issuance (step 6 and step ca stop)
#   ORDER_TIMEOUT  seconds the whole ACME order may take (default 300):
#                past it the ACME path stops at step 3; each call of
#                ATTESTED_ENROL has the same limit
#   ATTESTED_ENROL  path of the built test/e2e/attestedenrol program, and
#   ATTESTED_TPM the TPM 2.0 it enrols: the path of its unix socket (*.sock)
#                or its TCP address host:port. There is no default, and the
#                in-memory simulator is refused: with neither the attested
#                steps are not reached, with one of them they stop. They also
#                need ADMIN_CERT and ADMIN_KEY, whose admin approves the
#                endorsement of that TPM
#   ATTESTED_IDENTIFIER  name or address at which the board reaches this host
#                for enroll-01 (default: ACME_IDENTIFIER)
#   ENROLL01_HOST  address the enroll-01 listener binds (default: all)
#   ENROLL01_PORT  its port (default 8080: xkmsd validates enroll-01 on port
#                8080, so another port needs a redirect from 8080 on this host)
#   ENDORSE01_EAB_KID  key ID of the external account binding the board
#                issued for endorse-01: it names the tenant (TENANT:...) in
#                which the admin approves the endorsement, and
#   ENDORSE01_EAB_KEY_FILE  the file of its base64url HMAC key: a board asks
#                for one unless acme.endorse_eab_required is false
#   WORK         scratch directory (default: a new mktemp -d): each run
#                writes into a new private subdirectory of it. The account key
#                of the attested steps and the endorsement request sent for
#                approval stay in its attested-state: a run that failed after
#                the approval is repeated with the same WORK. When the answer
#                to the approval was lost, that run stops at "endorse" and
#                says how to confirm the request. They are kept
#                per ACME directory and ENDORSE01_EAB_KID, with a lock: while
#                one run endorses with them, another one stops at "endorse"
#   STRICT=1     treat the first step that does not work as a failure:
#                print FAIL and exit 1 there. A run that does not reach both
#                "OK step endorse" and "OK step enroll" exits 1, whatever
#                its http-01 order did
#
# Each step prints "OK step N", "STOP step N: <call> -> <answer>" (the step
# does not work yet: the run ends its path there), "NOT REACHED step N" or
# "BOUNDARY ca: ..." (the expected rejection of a call made without
# credentials). The ACME path stops at its first step that does not work, the
# attested steps run next and the certificate-authority path (SignCSR) last.
# In "endorse" the admin approves the endorsement request of ATTESTED_TPM and
# the board issues the certificate of its endorsement key (endorse-01); in
# "enroll" it issues the IAK and IDevID certificates (enroll-01), once the
# certificate of its endorsement CA, the first one of attested/ek-chain.pem in
# the run's directory, is its trust anchor (tcg-config of
# test/e2e/imx95-acme.yaml), never the root. Each is OK
# once the certificates chain to the authenticated board CA alone and certify
# the keys that TPM holds. With ACME_CLIENT and
# ACME_IDENTIFIER the ACME path ends at "OK step 6" once the certificate the
# client deploys chains to the authenticated board CA alone, certifies the
# deployed key, names ACME_IDENTIFIER as a DNS SAN and system as its
# first OU; with ADMIN_CERT and ADMIN_KEY it ends at "OK step ca" once the
# board issues a certificate that chains to its CA, certifies the CSR's key
# and names the admin's tenant as its first OU. The script ends at the
# last working step with exit 0; it exits 1 when the board is unreachable,
# when a call that must be refused succeeds ("FAIL step N"), or, with
# STRICT=1, at the first STOP. It never runs init, never changes the board's
# configuration (the approval of the endorsement is a record it adds) and never
# prints a token, key or secret.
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
ENDORSED=0
ENROLLED=0
# The scripted ACME account is new and has no external account binding, so
# the board issues for the system tenant (docs/SPEC.md: tenant in OU[0]).
# Fixed, not taken from the environment: an override would let step 6 accept
# a certificate scoped to another tenant. The attested steps have an account
# of their own: attested_tenant.
ACME_TENANT=system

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
		curl -q -s --max-time 15 --proto =https --proto-redir =https --cacert "$CA_PEM" --capath "$CAPATH" "$@"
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

# The certificate checks below decide on the certificate's DER bytes alone,
# walked as typed ASN.1 (tag, length, content), never on text OpenSSL prints
# for a value: a signed string cannot pose as structure, reach shell
# arithmetic or split into two values. A string that holds a byte outside
# printable ASCII (a control character), which no tenant name or DNS name
# carries, makes the certificate undecodable rather than being cut.

# der_load reads the first certificate of the PEM file $1 into DER, one
# decimal byte per element.
der_load() {
	local -a row
	DER=()
	while read -r -a row; do
		DER+=("${row[@]}")
	done < <(openssl x509 -in "$1" -outform DER 2>/dev/null | od -An -v -tu1)
	((${#DER[@]} > 0))
}

# tlv reads the DER element at offset $1 into T_TAG, T_HL (header length),
# T_LEN (content length) and T_END (offset after it), or returns 1 when it
# does not fit in DER.
tlv() {
	local p=$1 n=${#DER[@]} b k i
	((p >= 0 && p + 2 <= n)) || return 1
	T_TAG=${DER[p]}
	b=${DER[p + 1]}
	T_HL=2
	T_LEN=$b
	if ((b >= 128)); then
		k=$((b - 128))
		((k >= 1 && k <= 3 && p + 2 + k <= n)) || return 1
		T_LEN=0
		for ((i = 0; i < k; i++)); do T_LEN=$((T_LEN * 256 + DER[p + 2 + i])); done
		T_HL=$((2 + k))
	fi
	T_END=$((p + T_HL + T_LEN))
	((T_END <= n)) || return 1
}

# der_text prints DER bytes $1 up to $2 as text, or returns 1 when one is
# outside printable ASCII.
der_text() {
	local i b out=""
	for ((i = $1; i < $2; i++)); do
		b=${DER[i]}
		((b >= 32 && b <= 126)) || return 1
		out+=$(printf '%b' "\\0$(printf '%03o' "$b")")
	done
	printf '%s' "$out"
}

# cert_tbs sets SUBJ to the offset of the subject Name of the certificate in
# DER and EXTS to that of its [3] extensions (empty without them).
cert_tbs() {
	local p end n
	tlv 0 && ((T_TAG == 48)) || return 1
	p=$T_HL
	tlv "$p" && ((T_TAG == 48)) || return 1
	end=$T_END
	p=$((p + T_HL))
	tlv "$p" || return 1
	if ((T_TAG == 160)); then p=$T_END; fi
	# serialNumber, signature, issuer, validity
	for ((n = 0; n < 4; n++)); do
		tlv "$p" && ((T_END <= end)) || return 1
		p=$T_END
	done
	tlv "$p" && ((T_TAG == 48 && T_END <= end)) || return 1
	SUBJ=$p
	p=$T_END
	tlv "$p" && ((T_END <= end)) || return 1
	p=$T_END
	EXTS=""
	while ((p < end)); do
		tlv "$p" && ((T_END <= end)) || return 1
		if ((T_TAG == 163)); then EXTS=$p; fi
		p=$T_END
	done
}

# cert_first_ou prints the first organizationalUnitName (OID 2.5.4.11) in
# the subject of the certificate $1, in DER order: across RDNs and within a
# multi-valued one. It returns 1 when the subject has none and 2 when the
# certificate does not decode.
cert_first_ou() {
	local p end setend ava next vp oid
	der_load "$1" && cert_tbs || return 2
	tlv "$SUBJ" || return 2
	end=$T_END
	p=$((SUBJ + T_HL))
	while ((p < end)); do
		tlv "$p" && ((T_TAG == 49 && T_END <= end)) || return 2
		setend=$T_END
		ava=$((p + T_HL))
		p=$setend
		while ((ava < setend)); do
			tlv "$ava" && ((T_TAG == 48 && T_END <= setend)) || return 2
			next=$T_END
			vp=$((ava + T_HL))
			tlv "$vp" && ((T_TAG == 6 && T_END <= next)) || return 2
			oid="${DER[*]:vp:T_END-vp}"
			if [[ "$oid" == "6 3 85 4 11" ]]; then
				tlv "$T_END" && ((T_END <= next)) || return 2
				der_text $((T_END - T_LEN)) "$T_END" || return 2
				return 0
			fi
			ava=$next
		done
	done
	return 1
}

# cert_dns_names prints the dNSName entries ([2] in GeneralNames) of the
# subjectAltName extension (OID 2.5.29.17) of the certificate $1, one per
# line, or returns 2 when the certificate does not decode.
cert_dns_names() {
	local p end extend q gend oid name
	local -a names=()
	der_load "$1" && cert_tbs || return 2
	[[ -n "$EXTS" ]] || return 0
	tlv "$EXTS" || return 2
	end=$T_END
	p=$((EXTS + T_HL))
	tlv "$p" && ((T_TAG == 48 && T_END <= end)) || return 2
	end=$T_END
	p=$((p + T_HL))
	while ((p < end)); do
		tlv "$p" && ((T_TAG == 48 && T_END <= end)) || return 2
		extend=$T_END
		q=$((p + T_HL))
		p=$extend
		tlv "$q" && ((T_TAG == 6 && T_END <= extend)) || return 2
		oid="${DER[*]:q:T_END-q}"
		q=$T_END
		[[ "$oid" == "6 3 85 29 17" ]] || continue
		tlv "$q" || return 2
		if ((T_TAG == 1)); then
			q=$T_END
			tlv "$q" || return 2
		fi
		((T_TAG == 4 && T_END <= extend)) || return 2
		q=$((q + T_HL))
		tlv "$q" && ((T_TAG == 48 && T_END <= extend)) || return 2
		gend=$T_END
		q=$((q + T_HL))
		while ((q < gend)); do
			tlv "$q" && ((T_END <= gend)) || return 2
			if ((T_TAG == 130)); then
				name=$(der_text $((q + T_HL)) "$T_END") || return 2
				names+=("$name")
			fi
			q=$T_END
		done
	done
	if ((${#names[@]} > 0)); then printf '%s\n' "${names[@]}"; fi
	return 0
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

# verify_board_ca checks the certificate $1 against the board CA alone:
# -trusted makes CA_PEM the only trust anchor and the -no-CA* options keep
# OpenSSL's default CA file, directory and store out; $2, when nonempty, is a
# file of untrusted intermediates. The output goes to $3.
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
	# The client sends the enrolment wherever the directory points; only
	# https authenticates the board, so a plain-HTTP directory is refused
	# here, and the client itself refuses any non-https request or redirect.
	if [[ "$ACME_DIR" != https://* ]]; then
		stop 1 "ACME_DIR ${ACME_DIR} is not an https URL: the enrolment would go unauthenticated"
		return 1
	fi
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
# The whole order is bounded by ORDER_TIMEOUT seconds: past it the run stops
# at step 3 and goes on to the certificate-authority path.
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
	if ! command -v timeout >/dev/null 2>&1; then
		stop 3 "timeout not installed: the order cannot be bounded"
		not_reached_from 4
		return 0
	fi
	local rc=0 deadline=${ORDER_TIMEOUT:-300}
	HOME="$RUN/client" timeout --kill-after=5 "$deadline" "$ACME_CLIENT" -c "$RUN/client/config.yaml" \
		--log-format text cert request e2e >"$RUN/client/request.log" 2>&1 || rc=$?
	if ((rc == 124 || rc == 137)); then
		stop 3 "acme-client cert request e2e did not finish within ${deadline} s (ORDER_TIMEOUT)"
		not_reached_from 4
		return 0
	fi
	if ((rc != 0)); then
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
# SANs and carries system (the scripted account has no external account
# binding) as its first subject OU (docs/SPEC.md: tenant in OU[0]).
step6_certificate() {
	echo "== step 6: certificate chain + tenant OU"
	local deployed="$RUN/client/e2e.crt" crt="$RUN/acme-leaf.pem" chain="$RUN/acme-chain.pem"
	local key="$RUN/client/e2e.key" line names ou="" san="" found=0 rc=0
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
	if ! names=$(cert_dns_names "$crt"); then
		fail 6 "the ACME certificate's subjectAltName does not decode to DNS names of printable ASCII"
		return 0
	fi
	while IFS= read -r line; do
		[[ -n "$line" ]] || continue
		if [[ "$line" == "$ACME_IDENTIFIER" ]]; then found=1; fi
		san="${san:+${san},}DNS:${line}"
	done <<<"$names"
	if ((found != 1)); then
		fail 6 "the ACME certificate does not name ${ACME_IDENTIFIER} among its DNS SANs (${san:-none})"
		return 0
	fi
	ou=$(cert_first_ou "$crt") || rc=$?
	if ((rc == 2)); then
		fail 6 "the ACME certificate's subject does not decode to an OU of printable ASCII, want tenant ${ACME_TENANT}"
		return 0
	fi
	if ((rc != 0)); then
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

# attested_not_reached N WHY reports the attested steps from N on as not
# reached.
attested_not_reached() {
	if [[ "$1" == "endorse" ]]; then echo "NOT REACHED step endorse: $2"; fi
	echo "NOT REACHED step enroll: $2"
}

# attested_program STEP runs one step of ATTESTED_ENROL on ATTESTED_TPM and
# shows what it reports, the TPM it opened first. Its log stays in
# $ATTESTED/STEP.log, whose last line is its error.
attested_program() {
	local rc=0 deadline=${ORDER_TIMEOUT:-300}
	local args=(-tpm "$ATTESTED_TPM" -work "$ATTESTED" -directory "$ACME_DIR" -ca "$CA_PEM"
		-identifier "${ATTESTED_IDENTIFIER:-${ACME_IDENTIFIER:-}}"
		-listen "${ENROLL01_HOST:-}" -port "${ENROLL01_PORT:-8080}" -timeout "${deadline}s")
	if [[ -n "${ENDORSE01_EAB_KID:-}" || -n "${ENDORSE01_EAB_KEY_FILE:-}" ]]; then
		args+=(-eab-kid "${ENDORSE01_EAB_KID:-}" -eab-key-file "${ENDORSE01_EAB_KEY_FILE:-}")
	fi
	timeout --kill-after=5 "$deadline" "$ATTESTED_ENROL" "${args[@]}" "$1" \
		>"$ATTESTED/$1.out" 2>"$ATTESTED/$1.log" </dev/null || rc=$?
	tail -n 5 "$ATTESTED/$1.out"
	if ((rc == 124 || rc == 137)); then
		echo "no end within ${deadline} s (ORDER_TIMEOUT)" >>"$ATTESTED/$1.log"
	fi
	return "$rc"
}

# attested_certificate STEP WHAT CERT CHAIN PUB fails STEP and returns 1
# unless the certificate CERT, with the untrusted intermediates CHAIN, chains
# to the board CA authenticated in step 0 and certifies PUB, the public key
# the TPM reported.
attested_certificate() {
	local step=$1 what=$2 crt="$ATTESTED/$3" chain="$ATTESTED/$4" pub="$ATTESTED/$5" want
	if ! openssl x509 -in "$crt" -noout 2>/dev/null; then
		fail "$step" "ATTESTED_ENROL ended well without the ${what} certificate"
		return 1
	fi
	if ! verify_board_ca "$crt" "$chain" "$crt.verify.log"; then
		fail "$step" "the ${what} certificate does not chain to the board CA: $(tail -n 1 "$crt.verify.log")"
		return 1
	fi
	want=$(openssl pkey -pubin -in "$pub" -pubout 2>/dev/null) || want=""
	if [[ -z "$want" || "$(openssl x509 -in "$crt" -noout -pubkey)" != "$want" ]]; then
		fail "$step" "the ${what} certificate does not certify the TPM's ${what} key"
		return 1
	fi
	echo "issued ${what}: $(openssl x509 -in "$crt" -noout -subject -serial | tr '\n' ' ')"
}

# attested_tenant prints the tenant of the account the attested steps use: the
# one that issued its external account binding. A board writes the key ID as
# TENANT:RANDOM; one without a tenant, or no binding, is the system tenant's.
# It returns 1 for a tenant that is no plain path segment.
attested_tenant() {
	local kid="${ENDORSE01_EAB_KID:-}" tenant=system
	if [[ "$kid" == *:* ]]; then tenant="${kid%%:*}"; fi
	[[ "$tenant" =~ ^[A-Za-z0-9_-][A-Za-z0-9._-]*$ ]] || return 1
	printf '%s\n' "$tenant"
}

# attested_state sets STATE, the directory that outlives this run, and puts
# the program's account key there. The board takes a binding once and holds
# one approval for a TPM, of one request: a repeat needs the same key and the
# same request. Another board or binding is another account, with its own
# directory. It returns 1 when others can reach the directory.
attested_state() {
	local base="${WORK%/}/attested-state" id mode
	mkdir -m 700 "$base" 2>/dev/null || true
	[[ -d "$base" && ! -L "$base" && -O "$base" ]] || return 1
	mode=$(stat -c %a "$base") || return 1
	[[ "$mode" == "700" ]] || return 1
	base=$(cd -- "$base" && pwd -P) || return 1
	id=$(printf '%s\n%s\n' "$ACME_DIR" "${ENDORSE01_EAB_KID:-}" | openssl dgst -sha256 -r) || return 1
	STATE="$base/${id%% *}"
	[[ -d "$STATE" ]] || mkdir -m 700 "$STATE" || return 1
	# The program makes the key at its first use, through this link.
	ln -s "$STATE/account.key" "$ATTESTED/account.key"
}

# step_attested is the attested enrolment of ATTESTED_TPM: endorse, then
# enroll. It is apart from the http-01 order: neither needs the other.
step_attested() {
	echo "== attested steps: endorse-01, then enroll-01"
	if [[ -z "${ATTESTED_ENROL:-}" && -z "${ATTESTED_TPM:-}" ]]; then
		attested_not_reached endorse "ATTESTED_ENROL and ATTESTED_TPM unset: no TPM to enrol"
		return 0
	fi
	local missing=""
	if [[ -z "${ATTESTED_ENROL:-}" ]]; then
		missing="ATTESTED_ENROL unset: no program for endorse-01 and enroll-01"
	elif [[ -z "${ATTESTED_TPM:-}" ]]; then
		missing="ATTESTED_TPM unset: no TPM to enrol, and there is no default"
	elif [[ -z "${ATTESTED_IDENTIFIER:-${ACME_IDENTIFIER:-}}" ]]; then
		missing="ATTESTED_IDENTIFIER and ACME_IDENTIFIER unset: the board cannot reach this host for enroll-01"
	elif [[ -z "${ADMIN_CERT:-}" || -z "${ADMIN_KEY:-}" ]]; then
		missing="ADMIN_CERT and ADMIN_KEY unset: no admin approves the endorsement"
	elif ((CA_TRUSTED != 1)); then
		missing="the board CA is not authenticated (BOARD_CA or BOARD_CA_SHA256 unset): the admin client certificate is not presented"
	elif ! command -v timeout >/dev/null 2>&1; then
		missing="timeout not installed: the attested steps cannot be bounded"
	elif ! command -v flock >/dev/null 2>&1; then
		missing="flock not installed: two runs could use one binding at a time"
	fi
	if [[ -n "$missing" ]]; then
		stop endorse "$missing"
		attested_not_reached enroll "the endorse step stopped"
		return 0
	fi
	ATTESTED="$RUN/attested"
	mkdir -m 700 "$ATTESTED"
	if ! attested_state; then
		stop endorse "${WORK%/}/attested-state is not a private directory of this user: no account key goes there"
		attested_not_reached enroll "the endorse step stopped"
		return 0
	fi
	# One run at a time endorses with a binding: a second one would send the
	# request the first one's order is about to use up. The lock is held on
	# file descriptor 9 until the step ends or this process does: the commands
	# it starts do not get the descriptor. The file stays, since a run that
	# waits for a removed one would lock another file than the next run.
	if ! exec 9>>"${STATE:?}/lock" || ! flock -n 9; then
		stop endorse "another run holds ${STATE}/lock: it endorses with the same binding, repeat this run after it"
		attested_not_reached enroll "the endorse step stopped"
		return 0
	fi
	step_endorse 9>&-
	exec 9>&-
	if ((ENDORSED != 1)); then
		attested_not_reached enroll "the TPM has no endorsement key certificate of the board"
		return 0
	fi
	step_enroll
}

# step_endorse: the TPM's endorsement request, the admin's approval of it in
# the tenant of the attested account, then endorse-01. A request is kept from
# before its approval until the board issued with it, so a repeat of a failed
# run sends the same one. The board approves it, or answers 409 when an
# approval for that TPM still waits for its order. It does not say of which
# request, and has no route that does. So its 201 to a request is kept beside
# it (.approved): the order goes on after a 409 only with that answer to the
# same request, and stops without it.
step_endorse() {
	local request code tenant route ek kept waiting repeated=0
	if ! tenant=$(attested_tenant); then
		stop endorse "ENDORSE01_EAB_KID names no usable tenant before its colon"
		return 0
	fi
	route="/api/v1/tenants/${tenant}/endorsements"
	if ! attested_program request; then
		stop endorse "endorsement request -> $(tail -n 1 "$ATTESTED/request.log")"
		return 0
	fi
	if ! ek=$(openssl dgst -sha256 -r "$ATTESTED/ek.pub" 2>/dev/null); then
		stop endorse "ATTESTED_ENROL wrote no endorsement key"
		return 0
	fi
	kept="$STATE/request-${ek%% *}.txt"
	if [[ -s "$kept" ]]; then
		repeated=1
		cp "$kept" "$ATTESTED/endorsement-request.txt"
		echo "the endorsement request of an earlier run is used again"
	fi
	request=$(tr -d '\n' <"$ATTESTED/endorsement-request.txt" 2>/dev/null) || request=""
	if [[ -z "$request" || "$request" == *[\"\\]* ]]; then
		stop endorse "ATTESTED_ENROL wrote no endorsement request"
		return 0
	fi
	if ((repeated == 0)); then
		cp "$ATTESTED/endorsement-request.txt" "$kept.new"
		mv "$kept.new" "$kept"
	fi
	printf '{"request":"%s"}' "$request" >"$ATTESTED/approve.json"
	code=$(curl_board --cert "$ADMIN_CERT" --key "$ADMIN_KEY" -o "$ATTESTED/approved.json" -w '%{http_code}' \
		-H 'Content-Type: application/json' --data @"$ATTESTED/approve.json" "https://${BOARD}${route}" || true)
	echo "POST ${route} with the admin client certificate: HTTP ${code}"
	if [[ "$code" == "201" ]]; then
		cp "$ATTESTED/endorsement-request.txt" "${kept:?}.approved.new"
		mv "${kept:?}.approved.new" "${kept:?}.approved"
	elif [[ "$code" == "409" ]] && ((repeated == 1)) && cmp -s "$kept" "$kept.approved"; then
		echo "the board approved this request in an earlier run: its approval still waits for the order"
	elif [[ "$code" == "409" ]] && ((repeated == 1)); then
		ek=$(openssl pkey -pubin -in "$ATTESTED/ek.pub" -outform DER | openssl dgst -sha256 -r) || ek="unknown"
		waiting="an approval for this TPM waits, and the board does not say of which request."
		waiting+=" This run's request is kept in ${kept}, whose date is the time it was first sent."
		waiting+=" Look up the last approval of ek_sha256 ${ek%% *} in the board's audit trail."
		waiting+=" If a run with this request made it, copy ${kept} to ${kept}.approved and repeat the run with WORK=${WORK}."
		waiting+=" If another run made it, repeat that one with its own WORK, whose order uses the approval up, and then this one"
		stop endorse "POST ${route} -> HTTP 409: ${waiting}"
		return 0
	else
		# 409 to a new request: the approval that waits is of another one.
		if [[ "$code" == "409" ]]; then rm -f -- "${kept:?}"; fi
		stop endorse "POST ${route} -> HTTP ${code} $(body "$ATTESTED/approved.json" 2>/dev/null || true)"
		return 0
	fi
	if ! attested_program endorse; then
		echo "the approved request is kept: repeat the run with WORK=${WORK}"
		stop endorse "endorse-01 -> $(tail -n 1 "$ATTESTED/endorse.log")"
		return 0
	fi
	# The certificate used the approval up.
	rm -f -- "${kept:?}" "${kept:?}.approved"
	attested_certificate endorse EK ek.crt ek-chain.pem ek.pub || return 0
	ok endorse
	ENDORSED=1
}

# step_enroll: enroll-01 for the IAK and the IDevID of the endorsed TPM.
step_enroll() {
	if ! attested_program enroll; then
		stop enroll "enroll-01 -> $(tail -n 1 "$ATTESTED/enroll.log")"
		return 0
	fi
	attested_certificate enroll IAK iak.crt enroll-chain.pem iak.pub || return 0
	attested_certificate enroll IDevID idevid.crt enroll-chain.pem idevid.pub || return 0
	ok enroll
	ENROLLED=1
}

# CSR request body of POST /api/v1/ca/sign-csr: transport.SignCSRRequest
# carries the PEM CSR as bytes, so JSON sends it base64-encoded in csr_pem.
# The CSR asks for CSR_OU, an OU that names no tenant: the board must stamp
# the authenticated admin's tenant instead, so a signer that copies the CSR
# subject fails step ca for every admin, the system admin included.
CSR_OU=e2e-csr-not-a-tenant
signcsr_body() {
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-keyout "$RUN/csr.key" -subj "/O=go-xkms/OU=${CSR_OU}/CN=e2e-enrolment" \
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

# decode_signcsr reads the SignCSR answer $1 the way a Go client decoding
# transport.SignCSRResponse does: one JSON object whose certificate_pem is
# base64 and whose optional chain_pem, when present and not null, is base64
# too. It writes the decoded certificate to $2 and the chain to $3 (empty
# when absent). Any JSON or base64 decoding error fails step ca and returns
# 1, so a valid PEM followed by bytes the decoder refuses is never checked
# as if the answer were good.
decode_signcsr() {
	local json=$1 crt=$2 chain=$3 field
	: >"$crt"
	: >"$chain"
	if ! jq -se 'length == 1 and (.[0] | type) == "object"' "$json" >/dev/null 2>&1; then
		fail ca "SignCSR -> HTTP 200 with an answer that is not one JSON object: $(body "$json")"
		return 1
	fi
	if ! field=$(jq -er '.certificate_pem | strings' "$json" 2>/dev/null); then
		fail ca "SignCSR -> HTTP 200 without a certificate in certificate_pem"
		return 1
	fi
	if ! printf '%s' "$field" | base64 -d >"$crt" 2>/dev/null; then
		fail ca "SignCSR -> HTTP 200 with certificate_pem that is not valid base64"
		return 1
	fi
	if ! jq -e '.chain_pem == null or (.chain_pem | type) == "string"' "$json" >/dev/null 2>&1; then
		fail ca "SignCSR -> HTTP 200 with a chain_pem that is not a base64 string"
		return 1
	fi
	field=$(jq -r '.chain_pem // empty' "$json")
	if [[ -n "$field" ]] && ! printf '%s' "$field" | base64 -d >"$chain" 2>/dev/null; then
		fail ca "SignCSR -> HTTP 200 with chain_pem that is not valid base64"
		return 1
	fi
	return 0
}

# step_ca_issue sends the CSR with the admin client certificate and checks
# the certificate the board issues: xkmsd stamps the authenticated caller's
# tenant as its first OU, so that OU must be the admin's tenant (ADMIN_TENANT,
# or the admin certificate's first OU), whatever OU the CSR asks for.
step_ca_issue() {
	local code ou tenant="${ADMIN_TENANT:-}" rc=0
	if ((CA_TRUSTED != 1)); then
		stop ca "the board CA is not authenticated (BOARD_CA or BOARD_CA_SHA256 unset): the admin client certificate is not presented"
		return 0
	fi
	if [[ -z "$tenant" ]] && ! tenant=$(cert_first_ou "$ADMIN_CERT"); then
		stop ca "ADMIN_CERT names no tenant in a first OU of printable ASCII and ADMIN_TENANT is unset: the issued certificate's tenant cannot be checked"
		return 0
	fi
	if [[ "$tenant" == "$CSR_OU" ]]; then
		stop ca "the admin's tenant is the CSR's OU ${CSR_OU}: a signer that copies the CSR subject cannot be told apart"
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
	if ! decode_signcsr "$RUN/issued.json" "$RUN/issued.pem" "$RUN/issued-chain.pem"; then
		return 0
	fi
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
	ou=$(cert_first_ou "$RUN/issued.pem") || rc=$?
	if ((rc == 2)); then
		fail ca "the issued certificate's subject does not decode to an OU of printable ASCII, want the admin's tenant ${tenant}"
		return 0
	fi
	if ((rc != 0)); then
		fail ca "the issued certificate's subject carries no OU: no tenant, want the admin's tenant ${tenant}"
		return 0
	fi
	if [[ "$ou" != "$tenant" ]]; then
		fail ca "the issued certificate's first OU is ${ou}, want the admin's tenant ${tenant}"
		return 0
	fi
	echo "issued tenant OU: ${ou}"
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
	step_attested
else
	not_reached_from 2
	attested_not_reached endorse "no ACME directory"
fi
step_ca_signcsr
if [[ "${STRICT:-0}" == "1" ]]; then
	if ((ENDORSED != 1)); then
		fail endorse "STRICT=1 and no endorsement key certificate issued"
	elif ((ENROLLED != 1)); then
		fail enroll "STRICT=1 and no IAK and IDevID certificates issued"
	fi
fi
echo "== done: last working step: ${LAST_OK}; ${FAILS} failed step(s); work dir ${RUN}"
if ((FAILS > 0)); then exit 1; fi
exit 0

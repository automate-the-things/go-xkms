# unseal-barrier.sh: sourced by start-xkms-server.sh; defines unseal_barrier.
#
# The API suite's TestMain (apiharness.Main) opens the same barrier as soon as
# the server container has started (docker-compose.yml: service_started), so
# the entrypoint and the harness may both find it sealed and both post the
# passphrase. Only one POST gets 204: the other gets the refusal of a barrier
# that is already unsealed, or of a sealed window that has closed. Losing that
# race is not a fault, so the entrypoint reconciles it rather than killing the
# daemon it just started.
#
# Uses: URL (the server's base URL), CA (its CA certificate), SO_PIN (the
# barrier passphrase).

# unseal_barrier -- return 0 once the barrier is unsealed, by this POST or by
# a concurrent unsealer; print the refusal on stderr and return 1 when the
# barrier is still sealed after the POST was refused.
unseal_barrier() {
	local code state
	code=$(printf '{"secret":"%s"}' "$(printf '%s' "$SO_PIN" | base64 -w0)" |
		curl -s --cacert "$CA" -o /tmp/unseal-reply -w '%{http_code}' -X POST \
			-H 'Content-Type: application/json' --data-binary @- "${URL}/v1/barrier/unseal")
	[ "$code" = 204 ] && return 0
	# Reconcile: the barrier is open when /health answers, when the sealed
	# window reports it unsealed, or when the window no longer answers (only
	# an unseal closes it; the caller's /health wait catches a dead daemon).
	curl -sf --cacert "$CA" "${URL}/health" >/dev/null 2>&1 && return 0
	if state=$(curl -sf --cacert "$CA" "${URL}/v1/barrier/status" 2>/dev/null); then
		case "$state" in
		*'"sealed":false'* | *'"sealed": false'*) return 0 ;;
		esac
		echo "POST /v1/barrier/unseal returned HTTP ${code}: $(cat /tmp/unseal-reply 2>/dev/null)" >&2
		return 1
	fi
	return 0
}

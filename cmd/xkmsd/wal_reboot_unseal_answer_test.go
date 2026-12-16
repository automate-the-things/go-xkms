package main

import (
	"net/http"
	"strings"
	"testing"
)

// TestWalDaemonUnsealAnswer pins the unseal answer check: once the request is
// written the sealed window may have taken it, so only 204 passes and every
// other answer, 503s included, fails with its body in the message. go-qrdb's
// handleBarrierUnseal (pkg/api/rest/handlers_barrier.go) writes a 503 only for
// a BarrierUnseal error of class Unavailable (mapHTTPError), which no
// go-qrdb document names retryable.
func TestWalDaemonUnsealAnswer(t *testing.T) {
	if err := walDaemonUnsealAnswer(http.StatusNoContent, nil); err != nil {
		t.Fatalf("204 must pass, got %v", err)
	}
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"unseal handler unavailable", http.StatusServiceUnavailable, `{"error":"barrier unseal: shard not ready"}`},
		{"unconfirmed seal state", http.StatusServiceUnavailable, `{"error":"seal state unconfirmed","code":"SEAL_STATE_UNCONFIRMED"}`},
		{"sealed window closed", http.StatusServiceUnavailable, `{"error":"sealed-window listener closed: barrier unsealed","code":"SEALED_WINDOW_CLOSED"}`},
		{"boot failure", http.StatusServiceUnavailable, `{"boot_failed":true,"stage":"boot"}`},
		{"bad credentials", http.StatusForbidden, `{"error":"invalid credentials"}`},
		{"empty 503", http.StatusServiceUnavailable, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := walDaemonUnsealAnswer(tc.status, []byte(tc.body))
			if err == nil {
				t.Fatalf("%d %s must fail the unseal, not be retried or accepted", tc.status, tc.body)
			}
			if !strings.Contains(err.Error(), tc.body) {
				t.Fatalf("failure %q must carry the answer body %q", err, tc.body)
			}
		})
	}
}

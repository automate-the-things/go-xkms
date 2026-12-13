// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package rest

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// TestHandleIssueAKCertificate_EmptySecretReachesTheCA: an empty answer for
// a supplied challenge ID goes to the CA, which consumes the challenge and
// refuses the answer; the handler does not refuse it first and so leave
// the challenge open for another guess.
func TestHandleIssueAKCertificate_EmptySecretReachesTheCA(t *testing.T) {
	mock := &mockTCGCAServicer{issueAKErr: fmt.Errorf("issue: %w", ca.ErrTCGAKActivationFailed)}
	h := newTestTCGCAHandlers(mock)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ak", strings.NewReader(`{"challenge_id":"c-1"}`))
	w := httptest.NewRecorder()
	h.HandleIssueAKCertificate(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d: the CA's refusal of the empty answer", w.Code, http.StatusForbidden)
	}
}

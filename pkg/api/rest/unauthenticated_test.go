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
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestUnauthenticatedAnswers401 is #2664: a service refusal of a context
// with no identity is answered 401 by the tenant, platform-store, PIN, PIV
// and credential handlers, never 500.
func TestUnauthenticatedAnswers401(t *testing.T) {
	err := fmt.Errorf("op: %w", auth.ErrUnauthenticated)

	assert.Equal(t, http.StatusUnauthorized, mapErrorToStatusCode(err), "central mapper")
	assert.Equal(t, http.StatusUnauthorized, mapCredentialError(err), "credentials")

	for name, write := range map[string]func(http.ResponseWriter){
		"tenant":         func(w http.ResponseWriter) { handleTenantError(w, err) },
		"platform store": func(w http.ResponseWriter) { platformStoreWriteServiceError(w, err, "failed") },
		"PIN":            func(w http.ResponseWriter) { handlePINError(w, err) },
		"PIV":            func(w http.ResponseWriter) { handlePIVError(w, err) },
	} {
		w := httptest.NewRecorder()
		write(w)
		assert.Equal(t, http.StatusUnauthorized, w.Code, name)
	}
}

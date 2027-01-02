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
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// refusingPasswords is a password servicer whose status read fails with err.
type refusingPasswords struct {
	PasswordServicer
	err error
}

func (p refusingPasswords) PasswordStoreStatus(context.Context) (*transport.PasswordStoreStatusResponse, error) {
	return nil, p.err
}

// TestUnauthenticatedStatus_EveryHandlerGroup proves every handler group's
// error writer answers a call the service refused for carrying no identity
// with 401, never 500 or a group-specific status.
func TestUnauthenticatedStatus_EveryHandlerGroup(t *testing.T) {
	refused := fmt.Errorf("some operation: %w", auth.ErrUnauthenticated)
	writers := map[string]func(http.ResponseWriter, error){
		"generic":              handleError,
		"key operations":       mapKeyOpError,
		"devices":              writeDeviceError,
		"PIN":                  handlePINError,
		"PIV":                  handlePIVError,
		"SSH":                  writeSSHError,
		"tenants":              handleTenantError,
		"TPM policy":           writeTPMPolicyError,
		"password access mode": passwordHandleAccessModeError,
		"password":             func(w http.ResponseWriter, err error) { passwordWriteServiceError(w, err, "failed") },
		"password store":       passwordHandleStoreError,
		"password vault":       func(w http.ResponseWriter, err error) { passwordWriteVaultError(w, err, "failed") },
		"password unlock":      passwordWriteUnlockError,
		"password lock":        passwordWriteLockError,
		"platform store":       func(w http.ResponseWriter, err error) { platformStoreWriteServiceError(w, err, "failed") },
		"password status": func(w http.ResponseWriter, err error) {
			r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
			NewPasswordHandlers(refusingPasswords{err: err}).writeStatus(w, r, "ok", "failed")
		},
		"PKCS#11 state": func(w http.ResponseWriter, err error) {
			NewPKCS11StateHandlers(nil).respond(w, nil, err)
		},
		"attestation appraisal": func(w http.ResponseWriter, err error) {
			respondAppraisal(w, struct{}{}, err, http.StatusOK)
		},
		"attestation appraisal delete": respondAppraisalDeleted,
	}
	for name, write := range writers {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			write(rec, refused)
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
		})
	}

	rec := httptest.NewRecorder()
	assert.False(t, writeUnauthenticated(rec, fmt.Errorf("other")), "other errors are left to the group's writer")
	assert.Equal(t, http.StatusUnauthorized, mapErrorToStatusCode(refused))
}

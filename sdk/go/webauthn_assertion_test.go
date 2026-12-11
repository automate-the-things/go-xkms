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

package xkms_test

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// The assertion primitive is reachable from the SDK alone: request type,
// typed failures and the sentinels they match.
func TestWebAuthnVerifyAssertion_SDKTypedFailure(t *testing.T) {
	memory := qrdbsdk.NewMemoryKVStore()
	users, creds, err := xkms.NewWebAuthnQRDBUserStoreAdapter(xkms.WebAuthnQRDBUserStoreOptions{
		Users:      &migrationUsers{byID: map[uint64]*qrdbtransport.User{}},
		DAOFactory: qrdbsdk.NewDAOFactory(func(uint64) qrdbsdk.KVStore { return memory }),
		TenantID:   "tenant-a",
	})
	require.NoError(t, err)
	svc, err := xkms.NewWebAuthnService(xkms.WebAuthnServiceParams{
		Config:          &xkms.WebAuthnConfig{RPID: "example.com", RPDisplayName: "Example", RPOrigins: []string{"https://example.com"}},
		UserStore:       users,
		SessionStore:    xkms.NewWebAuthnMemorySessionStore(),
		CredentialStore: creds,
	})
	require.NoError(t, err)

	req := &xkms.WebAuthnAssertionVerification{
		Challenge:  []byte("caller-held-challenge"),
		Credential: &xkms.WebAuthnCredential{ID: []byte("cred"), PublicKey: []byte("key")},
	}
	_, err = svc.VerifyAssertion(context.Background(), req)

	var reqErr *xkms.WebAuthnAssertionRequestError
	require.True(t, errors.As(err, &reqErr), "got %v", err)
	assert.Equal(t, "Assertion", reqErr.Field)
	assert.ErrorIs(t, err, xkms.ErrWebAuthnInvalidRequest)
	assert.NotErrorIs(t, err, xkms.ErrWebAuthnVerificationFailed)

	var _ error = &xkms.WebAuthnAssertionCredentialMismatchError{}
	assert.ErrorIs(t, &xkms.WebAuthnAssertionSignCountError{Stored: 3, Received: 2}, xkms.ErrWebAuthnClonedAuthenticator)
}

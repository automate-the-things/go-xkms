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
	"fmt"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// sdkOnlyUserStore is a host's own user store, written against the SDK
// alone: a missing account is reported with the SDK's sentinel.
type sdkOnlyUserStore struct {
	xkms.WebAuthnUserStore
}

func (sdkOnlyUserStore) GetByEmail(_ context.Context, email string) (xkms.WebAuthnUser, error) {
	return nil, fmt.Errorf("host store lookup %q: %w", email, xkms.ErrWebAuthnUserNotFound)
}

// A store built from the SDK alone can report a missing account, and the
// service answers it with decoy login options, not an internal error.
func TestWebAuthnUserStore_SDKUserNotFoundSentinel(t *testing.T) {
	assert.True(t, xkms.IsWebAuthnUserNotFound(xkms.ErrWebAuthnUserNotFound))

	memory := qrdbsdk.NewMemoryKVStore()
	users, creds, err := xkms.NewWebAuthnQRDBUserStoreAdapter(xkms.WebAuthnQRDBUserStoreOptions{
		Users:      &migrationUsers{byID: map[uint64]*qrdbtransport.User{}},
		DAOFactory: qrdbsdk.NewDAOFactory(func(uint64) qrdbsdk.KVStore { return memory }),
		TenantID:   "tenant-a",
	})
	require.NoError(t, err)
	svc, err := xkms.NewWebAuthnService(xkms.WebAuthnServiceParams{
		Config:          &xkms.WebAuthnConfig{RPID: "example.com", RPDisplayName: "Example", RPOrigins: []string{"https://example.com"}},
		UserStore:       sdkOnlyUserStore{WebAuthnUserStore: users},
		SessionStore:    xkms.NewWebAuthnMemorySessionStore(),
		CredentialStore: creds,
	})
	require.NoError(t, err)

	options, sessionID, err := svc.BeginLoginForEmail(context.Background(), "nobody@example.com")
	require.NoError(t, err)
	assert.NotNil(t, options)
	assert.NotEmpty(t, sessionID)
}

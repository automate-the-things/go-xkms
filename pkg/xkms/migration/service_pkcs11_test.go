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

//go:build pkcs11

package migration_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	pkcs11backend "github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/jeremyhahn/go-xkms/pkg/xkms/migration"
)

// tokenBackend returns a PKCS#11 backend on a fresh SoftHSM token.
func tokenBackend(t *testing.T) xkms.Backend {
	t.Helper()
	token := softhsmtest.Provision(t, "migration")
	kp, err := pkcs11backend.NewBackend(&pkcs11backend.Config{
		Library:     token.Library,
		TokenLabel:  token.Label,
		PIN:         secrettest.Literal(t, []byte(token.UserPIN)),
		SOPIN:       secrettest.Literal(t, []byte(token.SOPIN)),
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	})
	require.NoError(t, err)
	require.NoError(t, kp.Login())
	b, err := xkms.New(&xkms.BackendConfig{Backend: kp, CertStorage: storage.New()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })
	return b
}

// TestPlan_SoftwareAndToken plans the move of a software backend's keys to a
// PKCS#11 token and of the token's keys to the software backend. The token
// takes the released software key and releases none of its own, and neither
// plan changes a key.
func TestPlan_SoftwareAndToken(t *testing.T) {
	ctx := as("system")
	svc := newService(t, tokenBackend(t))
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "released", Algorithm: "ecdsa", Curve: "P-256", Exportable: true})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "held", Algorithm: "rsa", KeySize: 2048})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "in-token", Algorithm: "ecdsa", Curve: "P-384", Backend: destination})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: seal.SealKeyCN, Algorithm: "ecdsa", Curve: "P-256", Backend: destination})
	before := state(t, ctx, svc)
	require.Len(t, before, 6, "two listings and four keys")

	toToken, err := svc.PlanKeyMigration(ctx, &migration.Request{Destination: destination})
	require.NoError(t, err)
	keys := entries(toToken)
	require.Len(t, keys, 2)
	assert.Equal(t, migration.FormCopy, keys["released"].Form, keys["released"].Reason)
	assert.Equal(t, migration.FormRenew, keys["held"].Form, keys["held"].Reason)

	fromToken, err := svc.PlanKeyMigration(ctx, &migration.Request{Destination: source})
	require.NoError(t, err)
	keys = entries(fromToken)
	require.Len(t, keys, 2)
	assert.Equal(t, migration.FormNotMovable, keys[seal.SealKeyCN].Form, "the barrier's seal key stays where the barrier looks for it")
	assert.Equal(t, xkms.SkipReasonBarrierSealKey, keys[seal.SealKeyCN].Reason)
	assert.Equal(t, migration.Algorithm{Name: "ECDSA", Curve: "P-384"}, keys["in-token"].Algorithm)
	assert.Equal(t, migration.FormRenew, keys["in-token"].Form, keys["in-token"].Reason)
	assert.NotEmpty(t, keys["in-token"].Reason)

	assert.Equal(t, before, state(t, ctx, svc))
}

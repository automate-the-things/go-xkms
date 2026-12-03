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

package xkms

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// helperKeys initializes the singleton with an RSA signing key and a
// symmetric key and returns the singleton.
func helperKeys(t *testing.T) *XKMSService {
	t.Helper()
	software, _ := setupExtendedService(t)
	ctx := context.Background()
	_, err := software.GenerateRSA(ctx, &types.KeyAttributes{CN: "helper-signer"})
	require.NoError(t, err)
	_, err = software.backendImpl.GenerateSymmetricKey(ctx, &types.KeyAttributes{CN: "helper-aead"})
	require.NoError(t, err)
	svc, err := Get()
	require.NoError(t, err)
	return svc
}

// TestKeyUseAudit_HelpersFailClosedOnAuditFailure proves the package-level
// Sign, Encrypt and Decrypt helpers pass through the key-use gate: with a
// sink that cannot write, none returns a signature, ciphertext or plaintext.
func TestKeyUseAudit_HelpersFailClosedOnAuditFailure(t *testing.T) {
	ctx := context.Background()
	svc := helperKeys(t)
	svc.SetKeyUseAuditLogger(&audittest.Recorder{})
	sealed, err := Encrypt(ctx, "software:::helper-aead", []byte("secret"), nil)
	require.NoError(t, err)

	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: errors.New("audit chain unavailable")})

	sig, err := Sign(ctx, "software:::helper-signer", []byte("data"), nil)
	assert.Error(t, err)
	assert.Nil(t, sig, "no signature without an audit event")

	ct, err := Encrypt(ctx, "software:::helper-aead", []byte("secret"), nil)
	assert.Error(t, err)
	assert.Nil(t, ct, "no ciphertext without an audit event")

	pt, err := Decrypt(ctx, "software:::helper-aead", sealed, nil)
	assert.Error(t, err)
	assert.Nil(t, pt, "no plaintext without an audit event")
}

// TestKeyUseAudit_HelpersWriteOneEvent proves each helper use writes one
// key-use event naming the version it used.
func TestKeyUseAudit_HelpersWriteOneEvent(t *testing.T) {
	ctx := context.Background()
	svc := helperKeys(t)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	_, err := Sign(ctx, "software:::helper-signer", []byte("data"), nil)
	require.NoError(t, err)
	sealed, err := Encrypt(ctx, "software:::helper-aead", []byte("secret"), nil)
	require.NoError(t, err)
	pt, err := Decrypt(ctx, "software:::helper-aead", sealed, nil)
	require.NoError(t, err)
	assert.Equal(t, []byte("secret"), pt)

	signs := keyUseEvents(rec, "helper-signer")
	require.Len(t, signs, 1)
	assert.Equal(t, audit.OutcomeAllow, signs[0].Outcome)
	assert.Equal(t, "1", signs[0].Details["version"])
	aead := keyUseEvents(rec, "helper-aead")
	require.Len(t, aead, 2)
	assert.Equal(t, "encrypt", aead[0].Details["operation"])
	assert.Equal(t, "decrypt", aead[1].Details["operation"])
	assert.Equal(t, "1", aead[1].Details["version"])
}

// TestKeyUseHelpers_ResolveWithinCallerTenant checks that a helper resolves
// its key within the caller's tenant: a tenant-owned key is never used for a
// call under another tenant or under no tenant, even when an untenanted key
// of the same name exists.
func TestKeyUseHelpers_ResolveWithinCallerTenant(t *testing.T) {
	software, _ := setupExtendedService(t)
	svc, err := Get()
	require.NoError(t, err)
	bg := context.Background()
	_, err = software.GenerateRSA(bg, &types.KeyAttributes{CN: "helper-owned", TenantID: "tenant-a"})
	require.NoError(t, err)
	_, err = software.GenerateRSA(bg, &types.KeyAttributes{CN: "helper-shared", TenantID: "tenant-a"})
	require.NoError(t, err)
	_, err = software.GenerateRSA(bg, &types.KeyAttributes{CN: "helper-shared"})
	require.NoError(t, err)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	tenantB := auth.WithIdentity(bg, &auth.Identity{Subject: "bob", TenantID: "tenant-b"})
	tenantA := auth.WithIdentity(bg, &auth.Identity{Subject: "alice", TenantID: "tenant-a"})

	for name, ctx := range map[string]context.Context{"no tenant": bg, "tenant-b": tenantB} {
		sig, err := Sign(ctx, "software:::helper-owned", []byte("data"), nil)
		assert.Error(t, err, name)
		assert.Nil(t, sig, name)
	}
	assert.Empty(t, keyUseEvents(rec, "helper-owned"), "no use of another tenant's key")

	_, err = Sign(bg, "software:::helper-shared", []byte("data"), nil)
	require.NoError(t, err)
	_, err = Sign(tenantB, "software:::helper-shared", []byte("data"), nil)
	assert.Error(t, err)
	for _, ev := range keyUseEvents(rec, "helper-shared") {
		assert.NotEqual(t, "tenant-a", ev.Details["tenant"], "an untenanted call used tenant-a's key")
	}

	_, err = Sign(tenantA, "software:::helper-owned", []byte("data"), nil)
	require.NoError(t, err)
	owned := keyUseEvents(rec, "helper-owned")
	require.Len(t, owned, 1)
	assert.Equal(t, "tenant-a", owned[0].Details["tenant"])
}

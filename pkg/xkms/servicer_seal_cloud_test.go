//go:build awskms || gcpkms || azurekv || vault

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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// cloudSealService returns a service whose only backend holds its keys in
// provider.
func cloudSealService(t *testing.T, provider types.KeyProvider) *XKMSService {
	t.Helper()
	b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	svc := schedulerService(t, b)
	svc.SetKeyUseAuditLogger(&audittest.Recorder{})
	return svc
}

// sealDefault seals plaintext for tenant without a key ID.
func sealDefault(svc *XKMSService, tenant, plaintext string) (*transport.SealResponse, error) {
	return svc.Seal(ctxFor(tenant), &transport.SealRequest{TenantID: tenant, Data: []byte(plaintext)})
}

// unsealOf is tenant's request to open sealed without a key ID.
func unsealOf(tenant string, sealed *transport.SealResponse) *transport.UnsealRequest {
	return &transport.UnsealRequest{
		TenantID:   tenant,
		Ciphertext: sealed.Ciphertext,
		Nonce:      sealed.Nonce,
		Tag:        sealed.Tag,
		Metadata:   sealed.Metadata,
		KeyVersion: sealed.KeyVersion,
	}
}

// requireUnseals requires that sealed opens to plaintext for tenant without
// a key ID.
func requireUnseals(t *testing.T, svc *XKMSService, tenant, plaintext string, sealed *transport.SealResponse) {
	t.Helper()
	opened, err := svc.Unseal(ctxFor(tenant), unsealOf(tenant, sealed))
	require.NoError(t, err)
	assert.Equal(t, plaintext, string(opened.Plaintext))
}

// requireDefaultKeySeals requires that a first Seal without a key ID creates
// its key, that a second one uses the same key, and that both unseal.
// created reports how many keys the provider was asked to create.
func requireDefaultKeySeals(t *testing.T, svc *XKMSService, created func() int) {
	t.Helper()
	first, err := sealDefault(svc, "", "first secret")
	require.NoError(t, err)
	second, err := sealDefault(svc, "", "second secret")
	require.NoError(t, err)
	assert.Equal(t, 1, created(), "the second seal uses the key the first one created")
	requireUnseals(t, svc, "", "first secret", first)
	requireUnseals(t, svc, "", "second secret", second)
	requireDefaultKeyByName(t, svc, first, "first secret")
	assert.Equal(t, 1, created(), "naming the default key creates none")
}

// requireDefaultKeyByName requires that a caller who names the default
// sealing key reaches the key that a caller without a key ID does: sealed
// opens under its name, and what is sealed under its name opens without one.
// The package-level seal names it too.
func requireDefaultKeyByName(t *testing.T, svc *XKMSService, sealed *transport.SealResponse, plaintext string) {
	t.Helper()
	b, name := svc.backendNamed(func(Backend) bool { return true })
	attrs := defaultSealingKeyAttributes(b.KeyProvider().Type())
	req := unsealOf("", sealed)
	req.KeyID = attrs.CN
	opened, err := svc.Unseal(ctxFor(""), req)
	require.NoError(t, err)
	assert.Equal(t, plaintext, string(opened.Plaintext))

	named, err := svc.Seal(ctxFor(""), &transport.SealRequest{KeyID: attrs.CN, Data: []byte("named secret")})
	require.NoError(t, err)
	requireUnseals(t, svc, "", "named secret", named)

	packaged, err := svc.sealWith(ctxFor(""), b, name, []byte("package secret"), &types.SealOptions{KeyAttributes: attrs})
	require.NoError(t, err)
	unsealed, err := svc.unsealWith(ctxFor(""), b, name, packaged, &types.UnsealOptions{KeyAttributes: attrs})
	require.NoError(t, err)
	assert.Equal(t, "package secret", string(unsealed))
}

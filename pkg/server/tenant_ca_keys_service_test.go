// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmpolicytest"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestTenantCAKeys_OneInstanceForACMEAndXKMSService: the server builds one
// tenant CA key service over its default backend; the instance handed to the
// ACME admin service and ACME handlers is the one XKMSService holds, so a
// tenant CA made through ACME admin signs through XKMSService.
func TestTenantCAKeys_OneInstanceForACMEAndXKMSService(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	srv, err := New(qrdbBarrierConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Shutdown() })

	keys := srv.TenantCAKeys()
	require.NotNil(t, keys)
	assert.Same(t, keys, srv.TenantCAKeys(), "the server builds the key service once")

	svc := srv.XKMSService()
	require.NotNil(t, svc)
	require.NotNil(t, svc.TenantCAKeys(), "XKMSService holds the tenant CA key service")
	assert.Same(t, keys, svc.TenantCAKeys(), "XKMSService holds the server's instance")

	ctx := context.Background()
	const tenantID = "tenant-one-instance"
	// A tenant CA is made only in a tenant record it is listed in.
	kv, err := kvadapter.New(storage.NewMemory())
	require.NoError(t, err)
	records, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)
	tenants, err := admin.NewTenantAwareAdminService(nil, records, nil, slog.Default(), "test", nil)
	require.NoError(t, err)
	tenants.SetTenantCAKeys(keys)
	require.NoError(t, tenants.CreateTenantRecord(ctx, tenantID, "One Instance", nil))
	_, err = tenants.CreateTenantRootCA(ctx, tenantID, admin.CreateTenantRootCARequest{CommonName: "One Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)

	signer, err := svc.TenantCAKeys().CASigner(ctx, tenantID, "root")
	require.NoError(t, err)
	cert, err := svc.TenantCAKeys().CACertificate(ctx, tenantID, "root")
	require.NoError(t, err)
	assert.Equal(t, "One Root", cert.Subject.CommonName)

	digest := sha256.Sum256([]byte("one instance"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, ecdsa.VerifyASN1(pub, digest[:], sig))
}

// Two backends of one type are told apart by the name they are configured
// under: a key recorded in the one is not looked for in the other.
func TestTenantCAKeys_DefaultBackendChanged(t *testing.T) {
	_, first := newTenantCAKeyTestFactory(t)
	_, second := newTenantCAKeyTestFactory(t)
	srv := &Server{
		config:   &config.Config{Default: "first"},
		backends: map[string]xkms.Backend{"first": first, "second": second},
	}
	var keys kms.InspectionCAKeys = srv.TenantCAKeys()
	destroy := func() error {
		return keys.DeleteNonExportableCAKey(context.Background(), "acme", "inspection-1", "software:first", "ECDSA-P-256")
	}
	require.NoError(t, destroy(), "the backend at hand holds no such key")
	srv.config.Default = "second"
	require.ErrorIs(t, destroy(), kms.ErrKeyBackendChanged)
}

// The key service is offered the TPM a tenant's keys are made in, and none
// where tenants have none.
func TestTenantCAKeys_TenantTPM(t *testing.T) {
	ctx := context.Background()
	tpm, release, err := namedKeyBackend{server: &Server{}}.TenantTPM(ctx, "acme")
	require.NoError(t, err)
	assert.Nil(t, tpm)
	assert.Nil(t, release)

	policies, _ := tpmpolicytest.NewOffline(t)
	backend := namedKeyBackend{server: &Server{tpmPolicies: policies}}
	_, _, err = backend.TenantTPM(ctx, "acme")
	require.ErrorIs(t, err, pkgtpm2.ErrNoStorageBackend, "the policy service is asked, and its refusal is no missing TPM")
}

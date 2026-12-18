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

package ca

import (
	"context"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// go-xkms#3264: review findings of the partly stored CA fix (#3240).

// passwordRootStores is a password-protected root CA's durable stores, so a
// test can build fresh instances over them as a restart does.
type passwordRootStores struct {
	identity Identity
	backend  xkms.Backend
	certs    certstore.CertStore
}

func newPasswordRootStores(t *testing.T, cn, password string) *passwordRootStores {
	t.Helper()
	backend, _ := newPKCS8CABackend(t)
	return &passwordRootStores{
		identity: passwordProtectedIdentity(t, rootIdentity(cn), password),
		backend:  backend,
		certs:    newInMemoryCertStore(t),
	}
}

func (p *passwordRootStores) instance(t *testing.T) *CA {
	t.Helper()
	parent, err := NewParentCA(&Params{
		Identity:           []Identity{p.identity},
		KeyStore:           p.backend,
		BackendForStore:    singleBackendFactory(p.backend),
		RevocationStore:    storage.NewMemory(),
		CertStore:          p.certs,
		RequireKeyPassword: true,
	})
	require.NoError(t, err)
	c, ok := parent.(*CA)
	require.True(t, ok, "NewParentCA must return a *CA")
	return c
}

// TestCA_InitPreflightAndLoadReleaseKeyPasswords: the Init preflight and
// Load each open the root key with a freshly allocated locked password;
// repeating either leaves the process allocator's locked bytes where they
// started. Not parallel: it measures the process-wide allocator.
func TestCA_InitPreflightAndLoadReleaseKeyPasswords(t *testing.T) {
	ctx := context.Background()
	stores := newPasswordRootStores(t, "PW Preflight CA", "preflight-key-password")
	require.NoError(t, stores.instance(t).Init(ctx))

	alloc, err := enclave.ProcessAllocator()
	require.NoError(t, err)

	// Warm up once so lazily created state is not counted as a leak.
	require.ErrorIs(t, stores.instance(t).Init(ctx), ErrCAStateExists)
	require.NoError(t, stores.instance(t).Load(ctx))

	// The instances are built first: what is measured is the Init and Load
	// calls alone.
	const n = 10
	initialized, loaded := make([]*CA, n), make([]*CA, n)
	for i := 0; i < n; i++ {
		initialized[i], loaded[i] = stores.instance(t), stores.instance(t)
	}

	before := alloc.InUse()
	for i := 0; i < n; i++ {
		require.ErrorIs(t, initialized[i].Init(ctx), ErrCAStateExists)
	}
	afterInit := alloc.InUse()
	for i := 0; i < n; i++ {
		require.NoError(t, loaded[i].Load(ctx))
	}
	afterLoad := alloc.InUse()
	require.LessOrEqual(t, afterInit, before,
		"%d refused Init calls grew locked bytes from %d to %d", n, before, afterInit)
	require.LessOrEqual(t, afterLoad, afterInit,
		"%d Load calls grew locked bytes from %d to %d", n, afterInit, afterLoad)
}

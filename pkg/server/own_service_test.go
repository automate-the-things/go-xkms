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

package server

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// installAnotherModulesService builds a key service over a software backend
// of its own, the way another module in the same process would, and installs
// it as the process-wide service before any server starts.
func installAnotherModulesService(t *testing.T) *xkms.XKMSService {
	t.Helper()
	factory, ok := xkms.GetBackendFactory(xkms.BackendSoftware)
	require.True(t, ok)
	provider, err := factory(map[string]interface{}{"key_dir": "memory"})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	svc, err := xkms.NewService(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"software": backend},
		DefaultBackend: "software",
	})
	require.NoError(t, err)
	require.True(t, xkms.Install(svc))
	return svc
}

// assertNothingWiredInto checks the server composed none of its subsystems
// into a service it did not build.
func assertNothingWiredInto(t *testing.T, other *xkms.XKMSService) {
	t.Helper()
	assert.Nil(t, other.AuditLogger(), "the server wired its audit logger into another module's service")
	assert.Nil(t, other.KeyPolicyStore(), "the server wired its key-policy store into another module's service")
	assert.Nil(t, other.AttestationAppraiser(), "the server wired its attestation appraiser into another module's service")
}

// TestNew_BesideAnotherModulesServiceWiresOnlyItsOwn proves a server started
// in a process where another module's key service is already installed
// composes its authorization, audit, stores and Verifier into a service it
// built over its own backends, and leaves the other module's untouched.
func TestNew_BesideAnotherModulesServiceWiresOnlyItsOwn(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	other := installAnotherModulesService(t)

	srv, err := New(createMinimalConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Shutdown() })

	own := srv.XKMSService()
	require.NotNil(t, own)
	assert.NotSame(t, other, own, "the server serves another module's service")
	assertNothingWiredInto(t, other)

	installed, err := xkms.Get()
	require.NoError(t, err)
	assert.Same(t, other, installed, "the server replaced another module's installed service")
}

// TestShutdown_LeavesAnotherModulesServiceServing proves a server's shutdown
// leaves another module's installed service installed, with nothing of the
// server's (stores it closed included) wired into it, still signing with its
// own backend.
func TestShutdown_LeavesAnotherModulesServiceServing(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	other := installAnotherModulesService(t)

	srv, err := New(createMinimalConfig(t))
	require.NoError(t, err)
	require.NoError(t, srv.Shutdown())

	installed, err := xkms.Get()
	require.NoError(t, err)
	assert.Same(t, other, installed, "shutdown released another module's service")
	assertNothingWiredInto(t, other)

	backend, err := other.LookupDefaultBackend()
	require.NoError(t, err)
	key, err := backend.GenerateEd25519(context.Background(), &types.KeyAttributes{
		CN: "other-module-key", KeyType: types.KeyTypeSigning, StoreType: types.StoreSoftware,
	})
	require.NoError(t, err)
	signer, ok := key.(crypto.Signer)
	require.True(t, ok, "generated key %T is not a signer", key)
	msg := []byte("signed after the server shut down")
	sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
	require.NoError(t, err)
	pub, ok := signer.Public().(ed25519.PublicKey)
	require.True(t, ok)
	assert.True(t, ed25519.Verify(pub, msg, sig))
}

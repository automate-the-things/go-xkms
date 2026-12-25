// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// closeCountingBackend counts the calls that close it.
type closeCountingBackend struct {
	xkms.ServiceBackend
	closed atomic.Int32
}

func (b *closeCountingBackend) Close() error {
	b.closed.Add(1)
	return b.ServiceBackend.Close()
}

func newCloseCountingBackend(t *testing.T) *closeCountingBackend {
	t.Helper()
	sw, err := xkms.NewSoftwareBackend(&xkms.SoftwareBackendConfig{KeyStorage: xkms.NewStorageMemory()})
	require.NoError(t, err)
	be, err := xkms.NewServiceBackend(&xkms.ServiceBackendConfig{Backend: sw, CertStorage: xkms.NewStorageMemory()})
	require.NoError(t, err)
	return &closeCountingBackend{ServiceBackend: be}
}

// TestNewXKMSService_SeparateFromPackageService proves a service built by
// NewXKMSService and the package-level service see only their own backends
// and keys, and that closing the package-level one leaves the other serving.
func TestNewXKMSService_SeparateFromPackageService(t *testing.T) {
	xkms.ServiceReset()
	t.Cleanup(xkms.ServiceReset)
	ctx := context.Background()

	shared := newCloseCountingBackend(t)
	require.NoError(t, xkms.ServiceInitialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.ServiceBackend{"shared": shared},
		DefaultBackend: "shared",
	}))

	own := newCloseCountingBackend(t)
	t.Cleanup(func() { _ = own.ServiceBackend.Close() })
	svc, err := xkms.NewXKMSService(&xkms.ServiceConfig{
		Backends:       map[string]xkms.ServiceBackend{"own": own},
		DefaultBackend: "own",
	})
	require.NoError(t, err)

	_, err = svc.GenerateKey(ctx, &xkms.GenerateKeyRequest{Backend: "own", KeyID: "own-key", KeyType: "signing", Algorithm: "ecdsa"})
	require.NoError(t, err)

	// Neither service reaches the other's backend.
	require.Equal(t, []string{"shared"}, xkms.ServiceBackends())
	_, err = xkms.ServiceGetBackend("own")
	require.ErrorIs(t, err, xkms.ServiceErrBackendNotFound)
	_, err = svc.LookupBackend("shared")
	require.ErrorIs(t, err, xkms.ServiceErrBackendNotFound)

	// Closing the package-level service closes its backend and no other.
	xkms.ServiceReset()
	require.Equal(t, int32(1), shared.closed.Load(), "the package-level service closes its own backend")
	require.Zero(t, own.closed.Load(), "the package-level service must not close another service's backend")
	require.False(t, xkms.ServiceIsInitialized())

	got, err := svc.GetKey(ctx, "own", "own-key")
	require.NoError(t, err, "the separate service still serves its key")
	require.Equal(t, "own-key", got.KeyID)
}

// TestNewXKMSService_RefusesWhatInitializeRefuses proves NewXKMSService
// refuses each invalid configuration with the error ServiceInitialize gives,
// and returns no service.
func TestNewXKMSService_RefusesWhatInitializeRefuses(t *testing.T) {
	xkms.ServiceReset()
	t.Cleanup(xkms.ServiceReset)

	be := newCloseCountingBackend(t)
	t.Cleanup(func() { _ = be.ServiceBackend.Close() })

	for name, cfg := range map[string]*xkms.ServiceConfig{
		"nil config":           nil,
		"no backends":          {},
		"nil backend":          {Backends: map[string]xkms.ServiceBackend{"own": nil}, DefaultBackend: "own"},
		"invalid backend name": {Backends: map[string]xkms.ServiceBackend{"../own": be}, DefaultBackend: "../own"},
		"unknown default":      {Backends: map[string]xkms.ServiceBackend{"own": be}, DefaultBackend: "other"},
	} {
		t.Run(name, func(t *testing.T) {
			svc, err := xkms.NewXKMSService(cfg)
			require.Error(t, err)
			require.Nil(t, svc)

			xkms.ServiceReset()
			require.EqualError(t, xkms.ServiceInitialize(cfg), err.Error())
		})
	}
}

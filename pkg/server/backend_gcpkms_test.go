//go:build gcpkms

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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// TestGCPKMSBackendConfig_PassesValidate proves the configuration xkmsd builds
// from backends.gcpkms is one the backend's constructor accepts, with key
// metadata and the certificate storage Validate requires in separate
// namespaces of the shared storage.
func TestGCPKMSBackendConfig_PassesValidate(t *testing.T) {
	ctx := context.Background()
	s := newMinimalServer(t, &config.Config{})
	s.config.Backends.GCPKMS = &config.GCPKMSConfig{
		Enabled:   true,
		ProjectID: "test-project",
		Location:  "global",
		KeyRing:   "xkms",
	}
	shared := storage.New()
	s.setSharedStorage(shared)

	cfg, err := s.gcpKMSBackendConfig()
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())

	require.NoError(t, cfg.KeyStorage.Put(ctx, "id", []byte("key")))
	require.NoError(t, cfg.CertStorage.Put(ctx, "id", []byte("cert")))
	key, err := shared.Get(ctx, "gcpkms/id")
	require.NoError(t, err)
	assert.Equal(t, []byte("key"), key)
	cert, err := shared.Get(ctx, "gcpkms-certs/id")
	require.NoError(t, err)
	assert.Equal(t, []byte("cert"), cert)
}

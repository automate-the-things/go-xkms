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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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

// TestInitGCPKMSBackend requires an enabled GCP KMS backend to come up from
// the server's own configuration. The backend refuses a configuration
// without key or certificate storage, so a storage the server does not pass
// stops xkmsd at start-up (go-xkms#3061). The client reads its credentials
// when it is created but presents them only with a request, so a service
// account made up here is enough.
func TestInitGCPKMSBackend(t *testing.T) {
	s := newMinimalServer(t, &config.Config{
		Backends: config.BackendsConfig{GCPKMS: &config.GCPKMSConfig{
			Enabled:     true,
			ProjectID:   "test-project",
			Location:    "us-east1",
			KeyRing:     "test-ring",
			Credentials: writeServiceAccount(t),
		}},
	})
	openInMemoryDatastore(t, s)
	s.keyProviders = map[string]types.KeyProvider{}

	require.NoError(t, s.initGCPKMSBackend())
	require.Contains(t, s.keyProviders, "gcpkms")
}

// writeServiceAccount writes the credentials file of a service account that
// exists nowhere, with a key generated for this run.
func writeServiceAccount(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	data, err := json.Marshal(map[string]string{
		"type":         "service_account",
		"project_id":   "test-project",
		"client_email": "test@test-project.invalid",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"token_uri":    "http://127.0.0.1:1/token",
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "credentials.json")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

// TestGCPKMSBackendConfig_PassesMLDSAProbeKeys proves the keys named under
// backends.gcpkms.mldsa_probe_keys in xkmsd's configuration file reach the
// backend.
func TestGCPKMSBackendConfig_PassesMLDSAProbeKeys(t *testing.T) {
	const probeKey = "projects/test-project/locations/global/keyRings/xkms/cryptoKeys/probe-65/cryptoKeyVersions/1"
	var fromFile config.Config
	require.NoError(t, yaml.Unmarshal([]byte(`
backends:
  gcpkms:
    enabled: true
    project_id: test-project
    location: global
    key_ring: xkms
    mldsa_probe_keys:
      - `+probeKey+`
`), &fromFile))

	s := newMinimalServer(t, &config.Config{})
	s.config.Backends.GCPKMS = fromFile.Backends.GCPKMS
	s.setSharedStorage(storage.New())

	cfg, err := s.gcpKMSBackendConfig()
	require.NoError(t, err)
	assert.Equal(t, []string{probeKey}, cfg.MLDSAProbeKeys)
	require.NoError(t, cfg.Validate())
}

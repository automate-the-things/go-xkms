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

//go:build kubernetes

package kmsplugin

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	sdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// backendName is the backend the embedded key service holds its keys in.
const backendName = "software"

// keyService is the real embedded go-xkms key service the tests run
// against, with its key-version store so keys rotate.
type keyService struct {
	client   sdk.Client
	versions *keyversion.Store
}

// newKeyService starts an embedded go-xkms service. The service is a
// process-wide singleton, so these tests never run in parallel.
func newKeyService(t *testing.T) *keyService {
	t.Helper()
	versions, err := keyversion.NewStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatalf("key-version store: %v", err)
	}
	client, err := sdk.NewEmbeddedClient(sdk.EmbeddedServiceConfig{
		KeyDir:      t.TempDir(),
		KeyVersions: versions,
		KeyUseAudit: audittest.Discard{},
	})
	if err != nil {
		t.Fatalf("embedded service: %v", err)
	}
	t.Cleanup(sdk.Reset)
	return &keyService{client: client, versions: versions}
}

// newKey creates a symmetric key with the given algorithm.
func (k *keyService) newKey(t *testing.T, name, algorithm string) {
	t.Helper()
	_, err := k.client.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		KeyID:     name,
		KeyType:   "symmetric",
		Algorithm: algorithm,
		KeySize:   256,
	})
	if err != nil {
		t.Fatalf("generate %s (%s): %v", name, algorithm, err)
	}
}

// rotate adds a version to a key and returns it.
func (k *keyService) rotate(t *testing.T, name string) uint32 {
	t.Helper()
	resp, err := k.client.RotateKey(context.Background(), &transport.RotateKeyRequest{KeyID: name})
	if err != nil {
		t.Fatalf("rotate %s: %v", name, err)
	}
	return resp.KeyVersion
}

// plugin builds the service over this key service.
func (k *keyService) plugin(t *testing.T, encryptKey string, decryptKeys ...string) *Service {
	t.Helper()
	svc, err := New(Config{Client: k.client, Backend: backendName, EncryptKey: encryptKey, DecryptKeys: decryptKeys})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc
}

// resetService stops the embedded key service, so every later call from a
// client of it fails as a call to an unreachable go-xkms does.
func resetService() { sdk.Reset() }

// seed is a stand-in for the API server's 32-byte data-key seed.
func seed() []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i*7 + 1)
	}
	return b
}

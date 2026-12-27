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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	// backendName is the backend the embedded key service holds its keys in.
	backendName = "software"

	// tenantName is the tenant the plugin and its keys belong to.
	tenantName = "tenant-a"
)

// keyService is the real embedded go-xkms key service the tests run
// against, with its key-version store so keys rotate, its key-policy store
// so a whole key can be disabled, and its crypto policy store.
type keyService struct {
	client   sdk.Client
	versions *keyversion.Store
}

// tenantContext is a call by the plugin's tenant, as its client certificate
// makes it over gRPC.
func tenantContext() context.Context {
	return callerContext(tenantName)
}

func callerContext(tenant string) context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "kms-plugin@" + tenant, TenantID: tenant, Roles: []string{"admin"},
	})
}

// newKeyService starts an embedded go-xkms service. The service is a
// process-wide singleton, so these tests never run in parallel.
func newKeyService(t *testing.T) *keyService {
	t.Helper()
	versions, err := keyversion.NewStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatalf("key-version store: %v", err)
	}
	policies, err := sdk.NewKeyPolicyStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatalf("key-policy store: %v", err)
	}
	cryptoPolicies, err := policystore.New(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatalf("crypto policy store: %v", err)
	}
	client, err := sdk.NewEmbeddedClient(sdk.EmbeddedServiceConfig{
		KeyDir:      t.TempDir(),
		KeyVersions: versions,
		KeyPolicies: policies,
		KeyUseAudit: audittest.Discard{},
	})
	if err != nil {
		t.Fatalf("embedded service: %v", err)
	}
	t.Cleanup(sdk.Reset)
	xkmsService(t).SetCryptoPolicyStore(cryptoPolicies)
	return &keyService{client: client, versions: versions}
}

// xkmsService returns the process-wide go-xkms service.
func xkmsService(t *testing.T) *xkms.XKMSService {
	t.Helper()
	svc, err := xkms.Get()
	if err != nil {
		t.Fatalf("go-xkms service: %v", err)
	}
	return svc
}

// allowStoredSecret limits the stored-secret use of the operator or the
// tenant policy to the named algorithms.
func allowStoredSecret(t *testing.T, scope string, names ...string) {
	t.Helper()
	ctx := tenantContext()
	if scope == transport.CryptoPolicyScopeOperator {
		ctx = callerContext(qrdbsdk.SystemTenantID)
	}
	_, err := xkmsService(t).CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{
		Scope: scope,
		Policy: &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{
			{Use: string(cryptoagility.UseStoredSecret), Allowed: names},
		}},
	})
	if err != nil {
		t.Fatalf("set the %s policy: %v", scope, err)
	}
}

// newKey creates a symmetric key with the given algorithm.
func (k *keyService) newKey(t *testing.T, name, algorithm string) {
	t.Helper()
	_, err := k.client.GenerateKey(tenantContext(), &transport.GenerateKeyRequest{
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
	resp, err := k.client.RotateKey(tenantContext(), &transport.RotateKeyRequest{KeyID: name})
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

//go:build azurekv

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
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// sharedVault is a vault that answers for a key it does not hold as Key Vault
// does.
type sharedVault struct {
	*azurekv.MockKeyVaultClient
}

func (v sharedVault) GetKey(ctx context.Context, name, version string, options *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error) {
	resp, err := v.MockKeyVaultClient.GetKey(ctx, name, version, options)
	if err != nil {
		return resp, &azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "KeyNotFound"}
	}
	return resp, nil
}

// vaultCA issues for the key it finds in the vault by the server's name, as
// ca.CA does, after another deployment has added a version of that name.
type vaultCA struct {
	mockTrustedCA
	backend  xkms.Backend
	overtake func()
	issued   *x509.Certificate
}

func (c *vaultCA) KeyStore() xkms.Backend { return c.backend }

func (c *vaultCA) CACertificate() (*x509.Certificate, error) { return c.caCert, nil }

func (c *vaultCA) TLSCertificate(context.Context, *types.KeyAttributes) (tls.Certificate, error) {
	return tls.Certificate{}, xkms.ErrCertNotFound
}

func (c *vaultCA) IssueCertificateWithProfile(ctx context.Context, request *ca.CertificateRequest, _ string) (*ca.IssuedCertificate, error) {
	c.overtake()
	request.KeyAttributes = tlsServerKeyAttributes(request.Subject.CommonName)
	signer, err := c.backend.Signer(ctx, request.KeyAttributes)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		return nil, err
	}
	c.issued, err = x509.ParseCertificate(der)
	return &ca.IssuedCertificate{Certificate: c.issued}, err
}

// TestEnsureTLSServerCert_AzureVersionAddedMeanwhile requires the certificate
// to be for the key version this deployment made or took over, when another
// deployment adds a version of the same name between the claim and the
// issuance, and the key to be loaded in that version by a later start
// (go-xkms#3061).
func TestEnsureTLSServerCert_AzureVersionAddedMeanwhile(t *testing.T) {
	for _, custody := range []types.KeyCustodyMode{types.KeyCustodyModeLocal, types.KeyCustodyModeExternal} {
		t.Run(string(custody), func(t *testing.T) {
			ctx := t.Context()
			vault := sharedVault{MockKeyVaultClient: azurekv.NewMockKeyVaultClient()}
			records := storage.New()
			open := func() xkms.Backend {
				provider, err := azurekv.NewBackendWithClient(&azurekv.Config{
					VaultURL: "https://myvault.vault.azure.net/", KeyStorage: records, CertStorage: storage.New(),
				}, vault)
				require.NoError(t, err)
				backend, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
				require.NoError(t, err)
				return backend
			}
			version := func(v string) crypto.PublicKey {
				pub, err := vault.GetPublicKey(ctx, "test-cn", v)
				require.NoError(t, err)
				key, err := parsePEMPublicKey(pub)
				require.NoError(t, err)
				return key
			}
			s, _ := newRemoteKeyServer(t)
			s.config.CA.Identity[0].Keys[0].Custody = custody
			if custody.IsExternal() {
				curve, kty := azkeys.CurveNameP256, azkeys.KeyTypeEC
				_, err := vault.CreateKey(ctx, "test-cn", azkeys.CreateKeyParameters{Kty: &kty, Curve: &curve}, nil)
				require.NoError(t, err)
			}
			issuer := &vaultCA{
				mockTrustedCA: mockTrustedCA{initialized: true, caCert: selfSignedCert(t)},
				backend:       open(),
				overtake: func() {
					_, err := vault.RotateKey(ctx, "test-cn", nil)
					require.NoError(t, err)
				},
			}

			require.NoError(t, s.ensureTLSServerCert(issuer, types.StoreAzureKV))
			require.NotEqual(t, version("1"), version("2"))
			require.Equal(t, version("1"), issuer.issued.PublicKey)
			later, err := open().Signer(ctx, tlsServerKeyAttributes("test-cn"))
			require.NoError(t, err)
			require.Equal(t, version("1"), later.Public())
		})
	}
}

// TestTLSServerCert_FollowsAzureKeyRotation is
// TestTLSServerCert_FollowsKeyRotation for a key in Azure Key Vault, where the
// server looks a key up by its record before it issues for it.
func TestTLSServerCert_FollowsAzureKeyRotation(t *testing.T) {
	provider, err := azurekv.NewBackendWithClient(&azurekv.Config{
		VaultURL: "https://myvault.vault.azure.net/", KeyStorage: storage.New(), CertStorage: storage.New(),
	}, sharedVault{MockKeyVaultClient: azurekv.NewMockKeyVaultClient()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	requireFollowsKeyRotation(t, types.StoreAzureKV, backend)
}

func parsePEMPublicKey(data []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(data)
	return x509.ParsePKIXPublicKey(block.Bytes)
}

// TestAzureKVBackendConfig_PassesValidate proves the configuration xkmsd builds
// from backends.azurekv is one the backend's constructor accepts, with key
// metadata and the certificate storage Validate requires in separate
// namespaces of the shared storage.
func TestAzureKVBackendConfig_PassesValidate(t *testing.T) {
	ctx := context.Background()
	s := newMinimalServer(t, &config.Config{})
	s.config.Backends.AzureKV = &config.AzureKVConfig{
		Enabled:  true,
		VaultURL: "https://myvault.vault.azure.net/",
	}
	shared := storage.New()
	s.setSharedStorage(shared)

	cfg, err := s.azureKVBackendConfig()
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())

	require.NoError(t, cfg.KeyStorage.Put(ctx, "id", []byte("key")))
	require.NoError(t, cfg.CertStorage.Put(ctx, "id", []byte("cert")))
	key, err := shared.Get(ctx, "azurekv/id")
	require.NoError(t, err)
	assert.Equal(t, []byte("key"), key)
	cert, err := shared.Get(ctx, "azurekv-certs/id")
	require.NoError(t, err)
	assert.Equal(t, []byte("cert"), cert)
}

// TestInitAzureKVBackend requires an enabled Azure Key Vault backend to come
// up from the server's own configuration. The backend refuses a configuration
// without key or certificate storage, so a storage the server does not pass
// stops xkmsd at start-up (go-xkms#3061). The backend asks for a credential
// only at its first request, so start-up needs none.
func TestInitAzureKVBackend(t *testing.T) {
	s := newMinimalServer(t, &config.Config{
		Backends: config.BackendsConfig{AzureKV: &config.AzureKVConfig{
			Enabled:  true,
			VaultURL: "https://test-vault.vault.azure.net/",
		}},
	})
	openInMemoryDatastore(t, s)
	s.keyProviders = map[string]types.KeyProvider{}

	require.NoError(t, s.initAzureKVBackend())
	require.Contains(t, s.keyProviders, "azurekv")
}

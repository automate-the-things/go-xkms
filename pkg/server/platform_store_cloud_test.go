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

//go:build awskms || gcpkms || azurekv

package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/preseal"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
)

// platformSealerCase is one provider's part of the tests of a cloud platform
// sealer's credential source. The file built under the provider's own tag adds
// it.
type platformSealerCase struct {
	provider cloudidentity.Provider
	// configure adds the provider's backends section, static credentials
	// included, with setting as its credential_source.
	configure func(cfg *config.Config, setting string)
	// source returns the credential source of the sealer's backend
	// configuration, once it has checked that no static credential is in it.
	source func(t *testing.T, s *Server) (cloudidentity.Source, error)
}

var platformSealerCases = map[seal.StrategyID]platformSealerCase{}

// platformStaticSource is a credential source with one bearer token.
type platformStaticSource struct {
	provider cloudidentity.Provider
	account  string
}

func (s *platformStaticSource) Credential(context.Context, string) (*cloudidentity.Credential, error) {
	return &cloudidentity.Credential{
		Provider: s.provider, Account: s.account, KeyID: "instance-key",
		Secret: []byte("instance-secret"), Token: []byte("instance-token"),
	}, nil
}

// withPlatformSources puts a static source in place of the machine's identity
// and secrets in place of the pre-barrier store.
func withPlatformSources(t *testing.T, secrets map[string]string) {
	t.Helper()
	instance, presealed := newPlatformInstanceSource, readPlatformPreseal
	newPlatformInstanceSource = func(provider cloudidentity.Provider, account string) (cloudidentity.Source, error) {
		return &platformStaticSource{provider: provider, account: account}, nil
	}
	readPlatformPreseal = func(_ *presealReader, _ context.Context, name string) ([]byte, error) {
		secret, ok := secrets[name]
		if !ok {
			return nil, &preseal.NotFoundError{Name: name}
		}
		return []byte(secret), nil
	}
	t.Cleanup(func() { newPlatformInstanceSource, readPlatformPreseal = instance, presealed })
}

// platformSealerDocuments returns the stored document of every provider under
// the name its sealer reads.
func platformSealerDocuments(t *testing.T) map[string]string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyFile, err := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "seal@project.iam.gserviceaccount.com", "private_key_id": "1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	require.NoError(t, err)
	return map[string]string{
		"platform/awskms-credential":  `{"access_key_id":"preseal-key","secret_access_key":"preseal-secret","session_token":"preseal-token"}`,
		"platform/gcpkms-credential":  string(keyFile),
		"platform/azurekv-credential": `{"tenant_id":"tenant","client_id":"client","client_secret":"preseal-secret"}`,
	}
}

// platformTokenEndpoints answers in place of the providers' token endpoints
// and counts the requests.
type platformTokenEndpoints struct{ asked int }

func (e *platformTokenEndpoints) RoundTrip(*http.Request) (*http.Response, error) {
	e.asked++
	w := httptest.NewRecorder()
	_, _ = io.WriteString(w, `{"access_token":"preseal-token","token_type":"Bearer","expires_in":3600}`)
	return w.Result(), nil
}

// TestPlatformSealer_TakesCredentialFromSource proves the platform sealer's
// backend gets the credential of the source credential_source names, and none
// of the section's static ones.
func TestPlatformSealer_TakesCredentialFromSource(t *testing.T) {
	withPlatformSources(t, platformSealerDocuments(t))
	endpoints := &platformTokenEndpoints{}
	transport := http.DefaultTransport
	http.DefaultTransport = endpoints
	t.Cleanup(func() { http.DefaultTransport = transport })

	for id, tc := range platformSealerCases {
		for _, setting := range []string{"instance", "preseal"} {
			t.Run(string(id)+"/"+setting, func(t *testing.T) {
				endpoints.asked = 0
				cfg := platformStoreTestConfig(string(id))
				tc.configure(cfg, setting)
				source, err := tc.source(t, newMinimalServer(t, cfg))
				require.NoError(t, err)

				cred, err := source.Credential(context.Background(), "https://vault.azure.net/.default")
				require.NoError(t, err)
				assert.Equal(t, tc.provider, cred.Provider)
				assert.Equal(t, "backends."+string(id), cred.Account)
				assert.Equal(t, setting+"-token", string(cred.Token))
				if tc.provider == cloudidentity.ProviderAWS {
					assert.Equal(t, setting+"-key", cred.KeyID)
					assert.Equal(t, setting+"-secret", string(cred.Secret))
				}
				traded := setting == "preseal" && tc.provider != cloudidentity.ProviderAWS
				assert.Equal(t, traded, endpoints.asked == 1)
			})
		}
	}
}

// TestPlatformSealer_NoSourceNamedRefusesStart proves a section that names
// neither source stops the start with an error that names the setting.
func TestPlatformSealer_NoSourceNamedRefusesStart(t *testing.T) {
	for id, tc := range platformSealerCases {
		for _, setting := range []string{"", "default", "Instance"} {
			t.Run(string(id)+"/"+setting, func(t *testing.T) {
				cfg := platformStoreTestConfig(string(id))
				tc.configure(cfg, setting)
				s := newMinimalServer(t, cfg)

				err := s.initializePlatformStore()
				var unavailable *ErrPlatformStoreStrategyUnavailable
				require.ErrorAs(t, err, &unavailable)
				assert.Equal(t, string(id), unavailable.Strategy)
				assert.Contains(t, err.Error(), "backends."+string(id)+".credential_source must be")
				assert.Nil(t, s.platformStore)
			})
		}
	}
}

// TestPlatformSealer_PresealedCredentialMissing proves a preseal source
// without its secret is an error that names the secret.
func TestPlatformSealer_PresealedCredentialMissing(t *testing.T) {
	withPlatformSources(t, nil)
	for id, tc := range platformSealerCases {
		t.Run(string(id), func(t *testing.T) {
			cfg := platformStoreTestConfig(string(id))
			tc.configure(cfg, "preseal")
			source, err := tc.source(t, newMinimalServer(t, cfg))
			require.NoError(t, err)

			cred, err := source.Credential(context.Background(), "https://vault.azure.net/.default")
			assert.Nil(t, cred)
			var notFound *preseal.NotFoundError
			require.ErrorAs(t, err, &notFound)
			assert.Contains(t, err.Error(), "platform/"+string(id)+"-credential")
		})
	}
}

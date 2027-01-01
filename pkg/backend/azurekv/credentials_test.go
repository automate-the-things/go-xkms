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

//go:build azurekv

package azurekv

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	testAccount = "11111111-2222-3333-4444-555555555555"
	vaultScope  = "https://vault.azure.net/.default"
)

// sourceFunc is a cloudidentity.Source backed by a function.
type sourceFunc func(ctx context.Context, scope string) (*cloudidentity.Credential, error)

func (f sourceFunc) Credential(ctx context.Context, scope string) (*cloudidentity.Credential, error) {
	return f(ctx, scope)
}

// fakeVault is a transport that answers as Key Vault does: a request without a
// token is challenged; with one, a secret is stored and a key is refused.
type fakeVault struct {
	mu         sync.Mutex
	authorized []string // path and authorization of each request with a token
}

func (v *fakeVault) Do(req *http.Request) (*http.Response, error) {
	respond := func(code int, body string) *http.Response {
		return &http.Response{
			StatusCode: code, Status: http.StatusText(code), Request: req, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)),
		}
	}
	authorization := req.Header.Get("Authorization")
	if authorization == "" {
		challenge := respond(http.StatusUnauthorized, "{}")
		challenge.Header.Set("WWW-Authenticate",
			`Bearer authorization="https://login.microsoftonline.com/99999999-8888-7777-6666-555555555555", resource="https://vault.azure.net"`)
		return challenge, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.authorized = append(v.authorized, req.URL.Path+" "+authorization)
	if strings.HasPrefix(req.URL.Path, "/secrets/") {
		return respond(http.StatusOK, `{"id":"https://unit.vault.azure.net/secrets/source-key/1","value":"stored"}`), nil
	}
	return respond(http.StatusBadRequest, `{"error":{"code":"BadParameter","message":"no key is created here"}}`), nil
}

func (v *fakeVault) requests() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.authorized...)
}

// newSourceBackend returns a backend over the source that also has a service
// principal, which may not be used.
func newSourceBackend(t *testing.T, source cloudidentity.Source) (*Backend, *fakeVault) {
	t.Helper()
	secret, err := types.NewLiteralSecretValue(t.Context(), []byte("static-secret"))
	require.NoError(t, err)
	b, err := NewBackend(&Config{
		VaultURL:     "https://unit.vault.azure.net/",
		Credentials:  source,
		TenantID:     "99999999-8888-7777-6666-555555555555",
		ClientID:     "static-client",
		ClientSecret: secret,
		KeyStorage:   storage.New(),
		CertStorage:  storage.New(),
	})
	require.NoError(t, err)
	vault := &fakeVault{}
	b.transport = vault
	t.Cleanup(func() { assert.NoError(t, b.Close()) })
	return b, vault
}

func generateKey(b *Backend) error {
	_, err := b.GenerateKey(context.Background(), &types.KeyAttributes{
		CN:            "source-key",
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreAzureKV,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	})
	return err
}

func generateSymmetricKey(b *Backend) error {
	_, err := b.GenerateSymmetricKey(context.Background(), &types.KeyAttributes{
		CN:                 "source-key",
		KeyType:            types.KeyTypeSecret,
		StoreType:          types.StoreAzureKV,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	})
	return err
}

// tokenFor returns a source that hands out one token for the vault's scope.
func tokenFor(t *testing.T, expires time.Time) cloudidentity.Source {
	return sourceFunc(func(_ context.Context, scope string) (*cloudidentity.Credential, error) {
		assert.Equal(t, vaultScope, scope)
		return &cloudidentity.Credential{
			Provider: cloudidentity.ProviderAzure, Account: testAccount,
			Token: types.SecretBytes("source-token"), Expires: expires,
		}, nil
	})
}

func TestTokenCredential_FromSource_PassesScope(t *testing.T) {
	expires := time.Now().Add(time.Hour)
	var asked string
	cred := &cloudidentity.Credential{
		Provider: cloudidentity.ProviderAzure, Account: testAccount,
		Token: types.SecretBytes("source-token"), Expires: expires,
	}
	adapter := &tokenCredential{source: sourceFunc(func(_ context.Context, scope string) (*cloudidentity.Credential, error) {
		asked = scope
		return cred, nil
	})}
	got, err := adapter.GetToken(t.Context(), policy.TokenRequestOptions{Scopes: []string{vaultScope}})
	require.NoError(t, err)
	assert.Equal(t, vaultScope, asked)
	assert.Equal(t, "source-token", got.Token)
	assert.Equal(t, expires, got.ExpiresOn)
	assert.Empty(t, cred.Token, "the credential must be wiped")

	for _, scopes := range [][]string{nil, {vaultScope, "https://management.azure.com/.default"}} {
		_, err := adapter.GetToken(t.Context(), policy.TokenRequestOptions{Scopes: scopes})
		require.ErrorContains(t, err, "one scope")
	}

	b, vault := newSourceBackend(t, tokenFor(t, expires))
	require.Error(t, generateKey(b), "the vault creates no key")
	requests := vault.requests()
	require.NotEmpty(t, requests)
	assert.Equal(t, "/keys/source-key/create Bearer source-token", requests[len(requests)-1])
}

func TestSymmetric_UsesSourceCredential(t *testing.T) {
	for name, expires := range map[string]time.Time{"expiring token": time.Now().Add(time.Hour), "token without expiry": {}} {
		t.Run(name, func(t *testing.T) {
			b, vault := newSourceBackend(t, tokenFor(t, expires))
			require.NoError(t, generateSymmetricKey(b))
			requests := vault.requests()
			require.Len(t, requests, 1)
			path, authorization, _ := strings.Cut(requests[0], " ")
			assert.True(t, strings.HasPrefix(path, "/secrets/"), path)
			assert.Equal(t, "Bearer source-token", authorization)
		})
	}
}

func TestBackend_SourceRefused_AuthErrorNamesAccount(t *testing.T) {
	tests := []struct {
		name      string
		operation func(*Backend) error
		requests  int // vault requests the operation makes
	}{
		{name: "key", operation: generateKey, requests: 2}, // the lookup of the name, then the creation
		{name: "secret", operation: generateSymmetricKey, requests: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cause := errors.New("the federated token was denied")
			var mu sync.Mutex
			asked := 0
			b, vault := newSourceBackend(t, sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
				mu.Lock()
				defer mu.Unlock()
				asked++
				return nil, &cloudidentity.AuthError{Provider: cloudidentity.ProviderAzure, Account: testAccount, Err: cause}
			}))

			err := tt.operation(b)
			require.Error(t, err)
			var refused *cloudidentity.AuthError
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, testAccount, refused.Account)
			require.ErrorIs(t, err, cause)
			assert.Contains(t, err.Error(), testAccount)
			assert.Empty(t, vault.requests(), "no request may carry another credential")
			mu.Lock()
			defer mu.Unlock()
			assert.Equal(t, tt.requests, asked, "a refusal must not be retried")
		})
	}
}

func TestBackend_UnusableSourceCredentialIsRefused(t *testing.T) {
	tests := []struct {
		name string
		cred *cloudidentity.Credential
		want string
	}{
		{name: "none", cred: nil, want: "returned no Azure credential"},
		{
			name: "of another provider",
			cred: &cloudidentity.Credential{
				Provider: cloudidentity.ProviderGCP, Account: testAccount, Token: types.SecretBytes("source-token"),
			},
			want: "is for provider",
		},
		{
			name: "without a token",
			cred: &cloudidentity.Credential{Provider: cloudidentity.ProviderAzure, Account: testAccount},
			want: "has no token",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, vault := newSourceBackend(t, sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
				return tt.cred, nil
			}))
			err := generateKey(b)
			require.ErrorContains(t, err, tt.want)
			if tt.cred != nil {
				require.ErrorContains(t, err, testAccount)
			}
			assert.NotContains(t, err.Error(), "source-token")
			assert.Empty(t, vault.requests())
		})
	}
}

// TestConfigValidate_SourceReplacesServicePrincipal proves an incomplete
// service principal is refused only when it would be used.
func TestConfigValidate_SourceReplacesServicePrincipal(t *testing.T) {
	source := sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
		t.Error("Validate must not ask the source")
		return nil, cloudidentity.ErrNoSource
	})
	secret, err := types.NewLiteralSecretValue(t.Context(), []byte("static-secret"))
	require.NoError(t, err)
	for name, cfg := range map[string]Config{
		"tenant only":    {TenantID: "99999999-8888-7777-6666-555555555555"},
		"client ID only": {ClientID: "static-client"},
		"secret only":    {ClientSecret: secret},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.VaultURL = "https://unit.vault.azure.net/"
			cfg.KeyStorage = storage.New()
			cfg.CertStorage = storage.New()
			require.ErrorIs(t, cfg.Validate(), ErrInvalidConfig)

			cfg.Credentials = source
			require.NoError(t, cfg.Validate())
		})
	}
}

// pointerSource is a cloudidentity.Source whose method needs its receiver.
type pointerSource struct{ cred cloudidentity.Credential }

func (p *pointerSource) Credential(context.Context, string) (*cloudidentity.Credential, error) {
	return &p.cred, nil
}

// mapSource is a source whose type is a map, which can be nil.
type mapSource map[string]*cloudidentity.Credential

func (m mapSource) Credential(_ context.Context, audience string) (*cloudidentity.Credential, error) {
	return m[audience], nil
}

// TestNewBackend_RefusesSourceThatHoldsNil proves a nil value of a source type,
// of whatever kind, is refused at construction, whatever static credentials
// stand beside it, instead of a failure at the first request.
func TestNewBackend_RefusesSourceThatHoldsNil(t *testing.T) {
	sources := map[string]cloudidentity.Source{
		"nil function": sourceFunc(nil),
		"nil pointer":  (*pointerSource)(nil),
		"nil map":      mapSource(nil),
	}
	secret, err := types.NewLiteralSecretValue(t.Context(), []byte("static-secret"))
	require.NoError(t, err)
	for static, base := range map[string]Config{
		"no service principal": {},
		"tenant only":          {TenantID: "99999999-8888-7777-6666-555555555555"},
		"client ID only":       {ClientID: "static-client"},
		"secret only":          {ClientSecret: secret},
	} {
		for name, source := range sources {
			t.Run(name+" with "+static, func(t *testing.T) {
				cfg := base
				cfg.VaultURL = "https://unit.vault.azure.net/"
				cfg.Credentials = source
				cfg.KeyStorage = storage.New()
				cfg.CertStorage = storage.New()

				b, err := NewBackend(&cfg)
				require.ErrorIs(t, err, ErrInvalidConfig)
				require.ErrorContains(t, err, "credential source must not be nil")
				require.Nil(t, b)
			})
		}
	}
}

func TestConfigString_StatesCredentialSource(t *testing.T) {
	cfg := &Config{}
	assert.Contains(t, cfg.String(), "CredentialSource: false")
	cfg.Credentials = sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
		t.Error("String must not ask the source")
		return nil, cloudidentity.ErrNoSource
	})
	assert.Contains(t, cfg.String(), "CredentialSource: true")
}

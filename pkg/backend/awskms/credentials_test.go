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

//go:build awskms

package awskms

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const testAccount = "arn:aws:iam::123456789012:role/kms"

// sourceFunc is a cloudidentity.Source backed by a function.
type sourceFunc func(ctx context.Context, scope string) (*cloudidentity.Credential, error)

func (f sourceFunc) Credential(ctx context.Context, scope string) (*cloudidentity.Credential, error) {
	return f(ctx, scope)
}

// kmsRequests records the headers of the requests a local KMS endpoint got.
type kmsRequests struct {
	mu      sync.Mutex
	headers []http.Header
}

func (r *kmsRequests) all() []http.Header {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]http.Header(nil), r.headers...)
}

// newKMSEndpoint starts a local endpoint that answers every KMS request with an
// error the SDK does not retry, and records the request.
func newKMSEndpoint(t *testing.T) (string, *kmsRequests) {
	t.Helper()
	requests := &kmsRequests{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.mu.Lock()
		requests.headers = append(requests.headers, r.Header.Clone())
		requests.mu.Unlock()
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(http.StatusBadRequest)
		if _, err := w.Write([]byte(`{"__type":"NotFoundException","message":"no such key"}`)); err != nil {
			t.Errorf("write the answer: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL, requests
}

// newSourceBackend returns a backend over the source that also has static keys
// and environment keys at hand, neither of which may be used.
func newSourceBackend(t *testing.T, endpoint string, source cloudidentity.Source) *Backend {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAENVIRONMENT")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "environment-secret")
	b, err := NewBackend(&Config{
		Region:          "us-east-1",
		Credentials:     source,
		AccessKeyID:     "AKIASTATIC",
		SecretAccessKey: "static-secret",
		Endpoint:        endpoint,
		KeyStorage:      storage.New(),
		CertStorage:     storage.New(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, b.Close()) })
	return b
}

func generateKey(b *Backend) error {
	_, err := b.GenerateKey(context.Background(), &types.KeyAttributes{
		CN:           "source-key",
		KeyType:      types.KeyTypeSigning,
		StoreType:    types.StoreAWSKMS,
		KeyAlgorithm: x509.RSA,
		RSAAttributes: &types.RSAAttributes{
			KeySize: 2048,
		},
	})
	return err
}

func TestBackend_SignsWithSourceCredential(t *testing.T) {
	endpoint, requests := newKMSEndpoint(t)

	// Each call hands out the next key, as a source does after a rotation.
	var mu sync.Mutex
	calls := 0
	b := newSourceBackend(t, endpoint, sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		suffix := strings.Repeat("X", calls)
		return &cloudidentity.Credential{
			Provider: cloudidentity.ProviderAWS,
			Account:  testAccount,
			KeyID:    "ASIASOURCE" + suffix,
			Secret:   types.SecretBytes("source-secret"),
			Token:    types.SecretBytes("session-token-" + suffix),
		}, nil
	}))

	require.Error(t, generateKey(b), "the endpoint refuses every request")
	first := requests.all()
	require.NotEmpty(t, first)
	assert.Contains(t, first[0].Get("Authorization"), "Credential=ASIASOURCEX/")
	assert.Equal(t, "session-token-X", first[0].Get("X-Amz-Security-Token"))

	require.Error(t, generateKey(b), "the endpoint refuses every request")
	all := requests.all()
	require.Greater(t, len(all), len(first))
	last := all[len(all)-1]
	assert.NotContains(t, last.Get("Authorization"), "Credential=ASIASOURCEX/", "a replaced credential must not be used again")
	assert.Contains(t, last.Get("Authorization"), "Credential=ASIASOURCEXX")
}

func TestBackend_SourceRefused_AuthErrorNamesAccount(t *testing.T) {
	endpoint, requests := newKMSEndpoint(t)
	cause := errors.New("role trust policy denies the caller")
	b := newSourceBackend(t, endpoint, sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
		return nil, &cloudidentity.AuthError{Provider: cloudidentity.ProviderAWS, Account: testAccount, Err: cause}
	}))

	err := generateKey(b)
	require.Error(t, err)
	var refused *cloudidentity.AuthError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, testAccount, refused.Account)
	assert.Contains(t, err.Error(), testAccount)
	require.ErrorIs(t, err, cause)
	assert.Empty(t, requests.all(), "no request may go out without the source's credential")
}

func TestBackend_UnusableSourceCredentialIsRefused(t *testing.T) {
	tests := []struct {
		name string
		cred *cloudidentity.Credential
		want string
	}{
		{name: "none", cred: nil, want: "returned no AWS credential"},
		{
			name: "of another provider",
			cred: &cloudidentity.Credential{
				Provider: cloudidentity.ProviderGCP, Account: testAccount, KeyID: "id",
				Secret: types.SecretBytes("source-secret"),
			},
			want: "is for provider",
		},
		{
			name: "without a key ID",
			cred: &cloudidentity.Credential{
				Provider: cloudidentity.ProviderAWS, Account: testAccount,
				Secret: types.SecretBytes("source-secret"),
			},
			want: "has no access key",
		},
		{
			name: "without a secret",
			cred: &cloudidentity.Credential{Provider: cloudidentity.ProviderAWS, Account: testAccount, KeyID: "id"},
			want: "has no access key",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			endpoint, requests := newKMSEndpoint(t)
			b := newSourceBackend(t, endpoint, sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
				return tt.cred, nil
			}))

			err := generateKey(b)
			require.ErrorContains(t, err, tt.want)
			if tt.cred != nil {
				require.ErrorContains(t, err, testAccount)
				assert.Empty(t, tt.cred.Secret, "the credential must be wiped")
			}
			assert.NotContains(t, err.Error(), "source-secret")
			assert.Empty(t, requests.all())
		})
	}
}

func TestSourceProvider_CarriesExpiryAndWipes(t *testing.T) {
	expires := time.Now().Add(time.Hour)
	cred := &cloudidentity.Credential{
		Provider: cloudidentity.ProviderAWS, Account: testAccount, KeyID: "id",
		Secret: types.SecretBytes("source-secret"), Token: types.SecretBytes("token"), Expires: expires,
	}
	provider := &sourceProvider{source: sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
		return cred, nil
	})}

	got, err := provider.Retrieve(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "source-secret", got.SecretAccessKey)
	assert.True(t, got.CanExpire)
	assert.Equal(t, expires, got.Expires)
	assert.Empty(t, cred.Secret)
	assert.Empty(t, cred.Token)
}

// TestConfigValidate_SourceReplacesStaticKeys proves half a static key pair is
// refused only when it would be used.
func TestConfigValidate_SourceReplacesStaticKeys(t *testing.T) {
	source := sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
		t.Error("Validate must not ask the source")
		return nil, cloudidentity.ErrNoSource
	})
	for name, cfg := range map[string]Config{
		"access key only": {AccessKeyID: "AKIASTATIC"},
		"secret only":     {SecretAccessKey: "static-secret"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.Region = "us-east-1"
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
	for static, base := range map[string]Config{
		"no static keys":  {},
		"access key only": {AccessKeyID: "AKIASTATIC"},
		"secret only":     {SecretAccessKey: "static-secret"},
	} {
		for name, source := range sources {
			t.Run(name+" with "+static, func(t *testing.T) {
				cfg := base
				cfg.Region = "us-east-1"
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
	cfg := &Config{Region: "us-east-1"}
	assert.Contains(t, cfg.String(), "CredentialSource: false")
	cfg.Credentials = sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
		t.Error("String must not ask the source")
		return nil, cloudidentity.ErrNoSource
	})
	assert.Contains(t, cfg.String(), "CredentialSource: true")
}

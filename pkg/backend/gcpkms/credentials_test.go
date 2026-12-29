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

//go:build gcpkms

package gcpkms

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const testAccount = "kms@project.iam.gserviceaccount.com"

// sourceFunc is a cloudidentity.Source backed by a function.
type sourceFunc func(ctx context.Context, scope string) (*cloudidentity.Credential, error)

func (f sourceFunc) Credential(ctx context.Context, scope string) (*cloudidentity.Credential, error) {
	return f(ctx, scope)
}

// kmsServer refuses to create a key and records the authorization of each call.
type kmsServer struct {
	kmspb.UnimplementedKeyManagementServiceServer

	mu             sync.Mutex
	authorizations [][]string
}

func (s *kmsServer) CreateCryptoKey(ctx context.Context, _ *kmspb.CreateCryptoKeyRequest) (*kmspb.CryptoKey, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authorizations = append(s.authorizations, md.Get("authorization"))
	return nil, status.Error(codes.FailedPrecondition, "no key is created here")
}

func (s *kmsServer) calls() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]string(nil), s.authorizations...)
}

// startKMSServer serves gRPC on a loopback address, with TLS when secure is
// set, and returns the options a client needs to trust its certificate.
func startKMSServer(t *testing.T, secure bool) (string, *kmsServer, []option.ClientOption) {
	t.Helper()
	var serverOptions []grpc.ServerOption
	var clientOptions []option.ClientOption
	if secure {
		// httptest supplies a certificate for 127.0.0.1
		certs := httptest.NewTLSServer(http.NotFoundHandler())
		t.Cleanup(certs.Close)
		roots := x509.NewCertPool()
		roots.AddCert(certs.Certificate())
		serverOptions = append(serverOptions, grpc.Creds(credentials.NewServerTLSFromCert(&certs.TLS.Certificates[0])))
		clientOptions = append(clientOptions, option.WithGRPCDialOption(grpc.WithTransportCredentials(
			credentials.NewTLS(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}))))
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	kms := &kmsServer{}
	server := grpc.NewServer(serverOptions...)
	kmspb.RegisterKeyManagementServiceServer(server, kms)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		assert.NoError(t, <-done)
	})
	return listener.Addr().String(), kms, clientOptions
}

// sourceConfig has a source, and static and default credentials that fail the
// construction of the client if they are looked at.
func sourceConfig(t *testing.T, endpoint string, source cloudidentity.Source) *Config {
	t.Helper()
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/nonexistent/default.json")
	return &Config{
		ProjectID:       "project",
		LocationID:      "global",
		KeyRingID:       "ring",
		Credentials:     source,
		CredentialsFile: "/nonexistent/static.json",
		Endpoint:        endpoint,
		KeyStorage:      storage.New(),
		CertStorage:     storage.New(),
	}
}

func generateKey(b *Backend) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := b.GenerateKey(ctx, &types.KeyAttributes{
		CN:            "source-key",
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreGCPKMS,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	})
	return err
}

func TestTokenSource_FromSource(t *testing.T) {
	endpoint, server, trust := startKMSServer(t, true)
	var mu sync.Mutex
	var scopes []string
	token := "source-token-1"
	source := sourceFunc(func(ctx context.Context, scope string) (*cloudidentity.Credential, error) {
		if _, bounded := ctx.Deadline(); !bounded {
			t.Error("a request to the source must have a deadline")
		}
		mu.Lock()
		defer mu.Unlock()
		scopes = append(scopes, scope)
		return &cloudidentity.Credential{
			Provider: cloudidentity.ProviderGCP, Account: testAccount, Token: types.SecretBytes(token),
		}, nil
	})
	b, err := newBackend(t.Context(), sourceConfig(t, endpoint, source), trust...)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, b.Close()) })

	require.Error(t, generateKey(b), "the server creates no key")
	mu.Lock()
	token = "source-token-2"
	mu.Unlock()
	require.Error(t, generateKey(b), "the server creates no key")

	assert.Equal(t, [][]string{{"Bearer source-token-1"}, {"Bearer source-token-2"}}, server.calls(),
		"each call carries the token the source has now")
	mu.Lock()
	defer mu.Unlock()
	for _, scope := range scopes {
		assert.Equal(t, "https://www.googleapis.com/auth/cloudkms", scope)
	}
}

func TestTokenSource_CarriesExpiryAndWipes(t *testing.T) {
	expires := time.Now().Add(time.Hour)
	cred := &cloudidentity.Credential{
		Provider: cloudidentity.ProviderGCP, Account: testAccount,
		Token: types.SecretBytes("source-token"), Expires: expires,
	}
	got, err := (&tokenSource{timeout: time.Minute, source: sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
		return cred, nil
	})}).Token()
	require.NoError(t, err)
	assert.Equal(t, "source-token", got.AccessToken)
	assert.Equal(t, expires, got.Expiry)
	assert.Empty(t, cred.Token, "the credential must be wiped")
}

func TestTokenSource_SilentSourceTimesOut(t *testing.T) {
	_, err := (&tokenSource{timeout: time.Millisecond, source: sourceFunc(func(ctx context.Context, _ string) (*cloudidentity.Credential, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})}).Token()
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestBackend_SourceRefused_AuthErrorNamesAccount(t *testing.T) {
	// The auth library replaces an error that shows an *oauth2.RetrieveError,
	// so a source built on oauth2 must not lose the account either.
	for name, cause := range map[string]error{
		"plain cause":  errors.New("the token exchange was denied"),
		"oauth2 cause": &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusForbidden}},
	} {
		t.Run(name, func(t *testing.T) {
			endpoint, server, trust := startKMSServer(t, true)
			source := sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
				return nil, &cloudidentity.AuthError{Provider: cloudidentity.ProviderGCP, Account: testAccount, Err: cause}
			})
			b, err := newBackend(t.Context(), sourceConfig(t, endpoint, source), trust...)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, b.Close()) })

			err = generateKey(b)
			require.Error(t, err)
			var refused *cloudidentity.AuthError
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, testAccount, refused.Account)
			require.ErrorIs(t, err, cloudidentity.ErrAuthentication)
			require.ErrorIs(t, err, cause)
			assert.Contains(t, err.Error(), testAccount)
			assert.Empty(t, server.calls(), "no call may go out without the source's credential")
		})
	}
}

func TestBackend_UnusableSourceCredentialIsRefused(t *testing.T) {
	tests := []struct {
		name string
		cred *cloudidentity.Credential
		want string
	}{
		{name: "none", cred: nil, want: "returned no GCP credential"},
		{
			name: "of another provider",
			cred: &cloudidentity.Credential{
				Provider: cloudidentity.ProviderAzure, Account: testAccount, Token: types.SecretBytes("source-token"),
			},
			want: "is for provider",
		},
		{
			name: "without a token",
			cred: &cloudidentity.Credential{Provider: cloudidentity.ProviderGCP, Account: testAccount},
			want: "has no token",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			endpoint, server, trust := startKMSServer(t, true)
			b, err := newBackend(t.Context(), sourceConfig(t, endpoint, sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
				return tt.cred, nil
			})), trust...)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, b.Close()) })

			err = generateKey(b)
			require.ErrorContains(t, err, tt.want)
			if tt.cred != nil {
				require.ErrorContains(t, err, testAccount)
			}
			assert.NotContains(t, err.Error(), "source-token")
			assert.Empty(t, server.calls())
		})
	}
}

func TestNewBackend_InsecureSendsNoSourceCredential(t *testing.T) {
	endpoint, server, _ := startKMSServer(t, false)
	cfg := sourceConfig(t, endpoint, sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
		t.Error("the source must not be asked for a plaintext connection")
		return nil, cloudidentity.ErrNoSource
	}))
	cfg.Insecure = true
	b, err := NewBackend(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, b.Close()) })

	require.Error(t, generateKey(b), "the server creates no key")
	assert.Equal(t, [][]string{nil}, server.calls(), "the call must carry no authorization")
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
		"no static credentials":     {},
		"a missing key file":        {CredentialsFile: "/nonexistent/static.json"},
		"an insecure test endpoint": {Endpoint: "localhost:1", Insecure: true},
	} {
		for name, source := range sources {
			t.Run(name+" with "+static, func(t *testing.T) {
				cfg := base
				cfg.ProjectID, cfg.LocationID, cfg.KeyRingID = "project", "global", "ring"
				cfg.Credentials = source
				cfg.KeyStorage = storage.New()
				cfg.CertStorage = storage.New()

				b, err := NewBackend(t.Context(), &cfg)
				require.ErrorIs(t, err, ErrInvalidConfig)
				require.ErrorContains(t, err, "credential source must not be nil")
				require.Nil(t, b)
			})
		}
	}
}

func TestConfigString_StatesCredentialSource(t *testing.T) {
	cfg := &Config{Credentials: sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
		t.Error("String must not ask the source")
		return nil, cloudidentity.ErrNoSource
	})}
	assert.Contains(t, cfg.String(), "Credentials: <source>")
}

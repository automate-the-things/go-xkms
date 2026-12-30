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

package cloudidentity_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/server/credentials"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

const (
	account    = "prod-account"
	stored     = "cloud/prod"
	gcpScope   = "https://www.googleapis.com/auth/cloudkms"
	azureScope = "https://vault.azure.net/.default"

	gcpEndpoint   = "https://oauth2.googleapis.com/token"
	azureEndpoint = "https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token"
)

// newCredentialService returns a barrier-strategy credential service over an
// unsealed in-memory barrier.
func newCredentialService(t *testing.T) *credentials.Service {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	barrier, err := seal.NewBarrier(logger, storage.NewMemory(),
		seal.BarrierConfig{RootKeyPath: "test-root-key"}, seal.NewSoftwareStrategy())
	if err != nil {
		t.Fatalf("NewBarrier: %v", err)
	}
	unseal, err := seal.CredentialsFor(t.Context(), []byte("test-password"))
	if err != nil {
		t.Fatalf("CredentialsFor: %v", err)
	}
	defer unseal.Secret.Destroy()
	if err := barrier.Initialize(t.Context(), unseal); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	svc, err := credentials.New(&credentials.Config{Strategy: credentials.StrategyBarrier}, nil, barrier, logger)
	if err != nil {
		t.Fatalf("credentials.New: %v", err)
	}
	return svc
}

func store(t *testing.T, svc *credentials.Service, document string) {
	t.Helper()
	if err := svc.StoreCredential(t.Context(), stored, []byte(document)); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}
}

// tokenEndpoint is a local TLS server in the place of a provider's token
// endpoint. As a RoundTripper it carries every request to that server and
// records the URL the source asked for.
type tokenEndpoint struct {
	server *httptest.Server
	asked  atomic.Pointer[string]
	calls  atomic.Int32
}

func newTokenEndpoint(t *testing.T, handler http.HandlerFunc) *tokenEndpoint {
	t.Helper()
	e := &tokenEndpoint{}
	e.server = httptest.NewTLSServer(handler)
	t.Cleanup(e.server.Close)
	return e
}

func (e *tokenEndpoint) RoundTrip(req *http.Request) (*http.Response, error) {
	e.calls.Add(1)
	asked := req.URL.String()
	e.asked.Store(&asked)
	local, err := url.Parse(e.server.URL)
	if err != nil {
		return nil, err
	}
	out := req.Clone(req.Context())
	out.URL.Host = local.Host
	return e.server.Client().Transport.RoundTrip(out)
}

func (e *tokenEndpoint) wantAsked(t *testing.T, want string) {
	t.Helper()
	if got := e.asked.Load(); got == nil || *got != want {
		t.Errorf("the source did not ask %s", want)
	}
}

// answerToken answers with a bearer token that lives for seconds.
func answerToken(w http.ResponseWriter, token string, seconds int) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":%d}`, token, seconds)
}

func newSource(t *testing.T, reader cloudidentity.CredentialReader, provider cloudidentity.Provider, transport http.RoundTripper) cloudidentity.Source {
	t.Helper()
	source, err := cloudidentity.NewStoreSourceVia(reader, provider, account, stored, transport)
	if err != nil {
		t.Fatalf("NewStoreSource: %v", err)
	}
	return source
}

func mustCredential(t *testing.T, source cloudidentity.Source, scope string) *cloudidentity.Credential {
	t.Helper()
	cred, err := source.Credential(t.Context(), scope)
	if err != nil {
		t.Fatalf("Credential: %v", err)
	}
	t.Cleanup(cred.Zero)
	return cred
}

// gcpKeyFile returns a service-account key file for a new key.
func gcpKeyFile(t *testing.T, keyID string) (string, *rsa.PublicKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	document, err := json.Marshal(map[string]string{
		"type":            "service_account",
		"project_id":      "prod",
		"private_key_id":  keyID,
		"private_key":     string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":    "kms@prod.iam.gserviceaccount.com",
		"token_uri":       "https://elsewhere.example/token",
		"universe_domain": "googleapis.com",
	})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return string(document), &key.PublicKey
}

func azureDocument(secret string) string {
	return fmt.Sprintf(`{"tenant_id":"tenant-1","client_id":"client-1","client_secret":%q}`, secret)
}

func TestStoreSource_OverCredentialService(t *testing.T) {
	svc := newCredentialService(t)
	t.Run("aws", func(t *testing.T) {
		store(t, svc, `{"access_key_id":"AKID","secret_access_key":"s3cr3t","session_token":"sess"}`)
		source, err := cloudidentity.NewStoreSource(svc, cloudidentity.ProviderAWS, account, stored)
		if err != nil {
			t.Fatalf("NewStoreSource: %v", err)
		}
		cred := mustCredential(t, source, "")
		if cred.Provider != cloudidentity.ProviderAWS || cred.Account != account || cred.KeyID != "AKID" ||
			string(cred.Secret) != "s3cr3t" || string(cred.Token) != "sess" || !cred.Expires.IsZero() {
			t.Errorf("credential does not carry the stored key: %+v", cred)
		}
	})

	t.Run("cloudflare", func(t *testing.T) {
		store(t, svc, `{"api_token":"cf-token"}`)
		cred := mustCredential(t, newSource(t, svc, cloudidentity.ProviderCloudflare, nil), "")
		if cred.Provider != cloudidentity.ProviderCloudflare || cred.Account != account || string(cred.Token) != "cf-token" {
			t.Errorf("credential does not carry the stored token: %+v", cred)
		}
	})

	t.Run("gcp", func(t *testing.T) {
		document, public := gcpKeyFile(t, "key-1")
		store(t, svc, document)
		endpoint := newTokenEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
			if got := r.PostFormValue("grant_type"); got != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
				t.Errorf("grant_type = %q", got)
			}
			claims := jwt.MapClaims{}
			token, err := jwt.ParseWithClaims(r.PostFormValue("assertion"), claims,
				func(*jwt.Token) (any, error) { return public, nil },
				jwt.WithValidMethods([]string{"RS256"}), jwt.WithAudience(gcpEndpoint),
				jwt.WithIssuer("kms@prod.iam.gserviceaccount.com"),
				jwt.WithExpirationRequired(), jwt.WithIssuedAt())
			if err != nil {
				t.Errorf("assertion: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if token.Header["kid"] != "key-1" || claims["scope"] != gcpScope {
				t.Errorf("assertion kid %v, scope %v", token.Header["kid"], claims["scope"])
			}
			answerToken(w, "gcp-token", 3600)
		})
		source := newSource(t, svc, cloudidentity.ProviderGCP, endpoint)
		cred := mustCredential(t, source, gcpScope)
		wantBearer(t, cred, cloudidentity.ProviderGCP, "gcp-token")
		endpoint.wantAsked(t, gcpEndpoint)

		// A token far from its expiry is held.
		mustCredential(t, source, gcpScope)
		if got := endpoint.calls.Load(); got != 1 {
			t.Errorf("%d token requests, want 1", got)
		}
	})

	t.Run("azure", func(t *testing.T) {
		store(t, svc, azureDocument("s&cr=t+1"))
		endpoint := newTokenEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
			for field, want := range map[string]string{
				"grant_type": "client_credentials", "client_id": "client-1",
				"client_secret": "s&cr=t+1", "scope": azureScope,
			} {
				if got := r.PostFormValue(field); got != want {
					t.Errorf("%s = %q, want %q", field, got, want)
				}
			}
			answerToken(w, "azure-token", 3600)
		})
		cred := mustCredential(t, newSource(t, svc, cloudidentity.ProviderAzure, endpoint), azureScope)
		wantBearer(t, cred, cloudidentity.ProviderAzure, "azure-token")
		endpoint.wantAsked(t, azureEndpoint)
	})
}

// wantBearer checks a bearer token issued with a lifetime of one hour.
func wantBearer(t *testing.T, cred *cloudidentity.Credential, provider cloudidentity.Provider, token string) {
	t.Helper()
	if cred.Provider != provider || cred.Account != account || string(cred.Token) != token ||
		cred.KeyID != "" || cred.Secret != nil {
		t.Errorf("credential = %+v, want the bearer token of %s", cred, provider)
	}
	if left := time.Until(cred.Expires); left > time.Hour || left < 50*time.Minute {
		t.Errorf("the token expires in %v, want about an hour", left)
	}
}

func TestStoreSource_TakesUpRotatedCredential(t *testing.T) {
	svc := newCredentialService(t)
	t.Run("aws", func(t *testing.T) {
		source := newSource(t, svc, cloudidentity.ProviderAWS, nil)
		for _, keyID := range []string{"AKID1", "AKID2"} {
			store(t, svc, fmt.Sprintf(`{"access_key_id":%q,"secret_access_key":"s"}`, keyID))
			if got := mustCredential(t, source, "").KeyID; got != keyID {
				t.Errorf("KeyID = %q, want %q", got, keyID)
			}
		}
	})

	// The tokens live for a minute, within the refresh margin, so each call
	// is a refresh.
	t.Run("gcp", func(t *testing.T) {
		endpoint := newTokenEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
			token, _, err := jwt.NewParser().ParseUnverified(r.PostFormValue("assertion"), jwt.MapClaims{})
			if err != nil {
				t.Errorf("assertion: %v", err)
				return
			}
			answerToken(w, fmt.Sprintf("token of %v", token.Header["kid"]), 60)
		})
		source := newSource(t, svc, cloudidentity.ProviderGCP, endpoint)
		for _, keyID := range []string{"key-1", "key-2"} {
			document, _ := gcpKeyFile(t, keyID)
			store(t, svc, document)
			if got := string(mustCredential(t, source, gcpScope).Token); got != "token of "+keyID {
				t.Errorf("token = %q, want the one of %s", got, keyID)
			}
		}
	})

	t.Run("azure", func(t *testing.T) {
		endpoint := newTokenEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
			answerToken(w, "token of "+r.PostFormValue("client_secret"), 60)
		})
		source := newSource(t, svc, cloudidentity.ProviderAzure, endpoint)
		for _, secret := range []string{"one", "two"} {
			store(t, svc, azureDocument(secret))
			if got := string(mustCredential(t, source, azureScope).Token); got != "token of "+secret {
				t.Errorf("token = %q, want the one of %s", got, secret)
			}
		}
	})
}

func TestStoreSource_UnknownName_Error(t *testing.T) {
	svc := newCredentialService(t)
	endpoint := newTokenEndpoint(t, func(w http.ResponseWriter, _ *http.Request) { answerToken(w, "t", 60) })
	for _, provider := range []cloudidentity.Provider{
		cloudidentity.ProviderAWS, cloudidentity.ProviderGCP, cloudidentity.ProviderAzure, cloudidentity.ProviderCloudflare,
	} {
		cred, err := newSource(t, svc, provider, endpoint).Credential(t.Context(), "scope")
		if cred != nil || !errors.Is(err, credentials.ErrCredentialNotFound) {
			t.Errorf("%s: Credential = %v, %v, want ErrCredentialNotFound", provider, cred, err)
			continue
		}
		if !strings.Contains(err.Error(), stored) {
			t.Errorf("%s: %q does not name the credential", provider, err)
		}
		if errors.Is(err, cloudidentity.ErrAuthentication) {
			t.Errorf("%s: %v is reported as a provider's refusal", provider, err)
		}
	}
	if got := endpoint.calls.Load(); got != 0 {
		t.Errorf("%d token requests, want none", got)
	}
}

func TestStoreSource_TokenEndpointRefuses_AuthErrorNamesAccount(t *testing.T) {
	svc := newCredentialService(t)
	gcpDocument, _ := gcpKeyFile(t, "key-1")
	for _, tc := range []struct {
		provider cloudidentity.Provider
		document string
		scope    string
		status   int
		code     string
	}{
		{cloudidentity.ProviderGCP, gcpDocument, gcpScope, http.StatusBadRequest, "invalid_grant"},
		{cloudidentity.ProviderAzure, azureDocument("s3cr3t"), azureScope, http.StatusUnauthorized, "invalid_client"},
	} {
		t.Run(string(tc.provider), func(t *testing.T) {
			store(t, svc, tc.document)
			endpoint := newTokenEndpoint(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprintf(w, `{"error":%q,"error_description":"presented s3cr3t"}`, tc.code)
			})
			cred, err := newSource(t, svc, tc.provider, endpoint).Credential(t.Context(), tc.scope)
			if cred != nil {
				t.Errorf("a refused account got a credential")
			}
			var refused *cloudidentity.AuthError
			if !errors.As(err, &refused) || !errors.Is(err, cloudidentity.ErrAuthentication) {
				t.Fatalf("err = %v, want an *AuthError", err)
			}
			if refused.Provider != tc.provider || refused.Account != account || !strings.Contains(err.Error(), account) {
				t.Errorf("%v does not name the %s account", err, tc.provider)
			}
			if cause := refused.Err.Error(); !strings.Contains(cause, tc.code) || strings.Contains(cause, "s3cr3t") {
				t.Errorf("cause = %q, want the code %s and nothing presented", cause, tc.code)
			}
		})
	}
}

// TestStoreSource_NoToken_IsNoRefusal pins that an endpoint that issues no
// token without refusing the account gives an error that is no *AuthError.
func TestStoreSource_NoToken_IsNoRefusal(t *testing.T) {
	svc := newCredentialService(t)
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	for name, handler := range map[string]http.HandlerFunc{
		"outage":     answer(http.StatusServiceUnavailable, ""),
		"rate limit": answer(http.StatusTooManyRequests, ""),
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/other" {
				answerToken(w, "redirected", 3600)
				return
			}
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		},
		"not json":      answer(http.StatusOK, "s3cr3t"),
		"no token":      answer(http.StatusOK, `{"token_type":"Bearer","expires_in":60}`),
		"no expiry":     answer(http.StatusOK, `{"access_token":"s3cr3t","token_type":"Bearer"}`),
		"another type":  answer(http.StatusOK, `{"access_token":"s3cr3t","token_type":"mac","expires_in":60}`),
		"cut off reply": func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Content-Length", "10") },
	} {
		t.Run(name, func(t *testing.T) {
			store(t, svc, azureDocument("s3cr3t"))
			endpoint := newTokenEndpoint(t, handler)
			cred, err := newSource(t, svc, cloudidentity.ProviderAzure, endpoint).Credential(t.Context(), azureScope)
			if cred != nil || err == nil {
				t.Fatalf("Credential = %v, %v, want an error", cred, err)
			}
			if errors.Is(err, cloudidentity.ErrAuthentication) {
				t.Errorf("%v is reported as a refusal", err)
			}
			if !strings.Contains(err.Error(), account) || strings.Contains(err.Error(), "s3cr3t") {
				t.Errorf("err = %q, want the account named and no secret", err)
			}
			if got := endpoint.calls.Load(); got != 1 {
				t.Errorf("%d token requests, want 1", got)
			}
		})
	}
}

func TestStoreSource_MalformedDocument_NamesCredentialNotContent(t *testing.T) {
	svc := newCredentialService(t)
	const gcpFields = `"client_email":"s3cr3t","private_key_id":"s3cr3t"`
	notPKCS8, err := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("s3cr3t")})))
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for name, tc := range map[string]struct {
		provider cloudidentity.Provider
		document string
	}{
		"not json":             {cloudidentity.ProviderAWS, `s3cr3t`},
		"another type":         {cloudidentity.ProviderAWS, `{"secret_access_key":"s3cr3t","access_key_id":31337}`},
		"aws without id":       {cloudidentity.ProviderAWS, `{"secret_access_key":"s3cr3t"}`},
		"aws without secret":   {cloudidentity.ProviderAWS, `{"access_key_id":"s3cr3t"}`},
		"cloudflare not json":  {cloudidentity.ProviderCloudflare, `s3cr3t`},
		"cloudflare empty":     {cloudidentity.ProviderCloudflare, `{"token":"s3cr3t"}`},
		"azure not json":       {cloudidentity.ProviderAzure, `s3cr3t`},
		"azure without tenant": {cloudidentity.ProviderAzure, `{"client_id":"c","client_secret":"s3cr3t"}`},
		"azure without client": {cloudidentity.ProviderAzure, `{"tenant_id":"t","client_secret":"s3cr3t"}`},
		"azure without secret": {cloudidentity.ProviderAzure, `{"tenant_id":"s3cr3t","client_id":"c"}`},
		"gcp not json":         {cloudidentity.ProviderGCP, `s3cr3t`},
		"gcp another type":     {cloudidentity.ProviderGCP, `{"type":"s3cr3t",` + gcpFields + `}`},
		"gcp without email":    {cloudidentity.ProviderGCP, `{"type":"service_account","private_key_id":"s3cr3t"}`},
		"gcp another universe": {cloudidentity.ProviderGCP, `{"type":"service_account","universe_domain":"s3cr3t",` + gcpFields + `}`},
		"gcp key not pem":      {cloudidentity.ProviderGCP, `{"type":"service_account","private_key":"s3cr3t",` + gcpFields + `}`},
		"gcp key not pkcs8":    {cloudidentity.ProviderGCP, `{"type":"service_account","private_key":` + string(notPKCS8) + `,` + gcpFields + `}`},
	} {
		t.Run(name, func(t *testing.T) {
			store(t, svc, tc.document)
			endpoint := newTokenEndpoint(t, func(w http.ResponseWriter, _ *http.Request) { answerToken(w, "t", 60) })
			cred, err := newSource(t, svc, tc.provider, endpoint).Credential(t.Context(), "scope")
			if cred != nil || err == nil {
				t.Fatalf("Credential = %v, %v, want an error", cred, err)
			}
			if !strings.Contains(err.Error(), "stored credential \""+stored+"\" is not a valid") {
				t.Errorf("err = %q, want the credential named as malformed", err)
			}
			if strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "31337") {
				t.Errorf("err = %q repeats the document", err)
			}
			if got := endpoint.calls.Load(); got != 0 {
				t.Errorf("%d token requests, want none", got)
			}
		})
	}
}

func TestStoreSource_NoScope_Refused(t *testing.T) {
	svc := newCredentialService(t)
	store(t, svc, azureDocument("s3cr3t"))
	endpoint := newTokenEndpoint(t, func(w http.ResponseWriter, _ *http.Request) { answerToken(w, "t", 60) })
	for _, provider := range []cloudidentity.Provider{cloudidentity.ProviderGCP, cloudidentity.ProviderAzure} {
		_, err := newSource(t, svc, provider, endpoint).Credential(t.Context(), "")
		if err == nil || !strings.Contains(err.Error(), "needs a scope") {
			t.Errorf("%s: err = %v, want the missing scope named", provider, err)
		}
	}
	if got := endpoint.calls.Load(); got != 0 {
		t.Errorf("%d token requests, want none", got)
	}
}

// emptyReader returns neither a credential nor an error.
type emptyReader struct{}

func (emptyReader) RetrieveCredentialBuffer(context.Context, string) (*secure.Buffer, error) {
	return nil, nil
}

func TestStoreSource_ReaderReturnsNothing_Error(t *testing.T) {
	cred, err := newSource(t, emptyReader{}, cloudidentity.ProviderAWS, nil).Credential(t.Context(), "")
	if cred != nil || err == nil || !strings.Contains(err.Error(), stored) {
		t.Errorf("Credential = %v, %v, want an error that names the credential", cred, err)
	}
}

// switchReader holds one document, or fails with err. A credential service
// holds a channel, which synctest binds to the bubble that made it.
type switchReader struct {
	document string
	err      error
}

func (r *switchReader) RetrieveCredentialBuffer(context.Context, string) (*secure.Buffer, error) {
	if r.err != nil {
		return nil, r.err
	}
	return secure.NewBufferFromBytes([]byte(r.document))
}

// switchEndpoint is a token endpoint that answers in memory, so that a test
// can run it on synctest's clock. With err set it cannot be reached.
type switchEndpoint struct {
	answer http.HandlerFunc
	err    error
}

func (e *switchEndpoint) RoundTrip(req *http.Request) (*http.Response, error) {
	if e.err != nil {
		return nil, e.err
	}
	rec := httptest.NewRecorder()
	e.answer(rec, req)
	return rec.Result(), nil
}

func answerWith(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// refreshFixture is a store source that holds the token "held", which lives
// for an hour and has four minutes left: the next call refreshes it.
type refreshFixture struct {
	reader   *switchReader
	endpoint *switchEndpoint
	source   cloudidentity.Source
	document string
	scope    string
}

// eachRefresh runs test on a refreshFixture for each provider whose key is
// traded for a token.
func eachRefresh(t *testing.T, test func(t *testing.T, f *refreshFixture)) {
	t.Helper()
	gcpDocument, _ := gcpKeyFile(t, "key-1")
	for _, tc := range []struct {
		provider        cloudidentity.Provider
		document, scope string
	}{
		{cloudidentity.ProviderGCP, gcpDocument, gcpScope},
		{cloudidentity.ProviderAzure, azureDocument("s3cr3t"), azureScope},
	} {
		t.Run(string(tc.provider), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &refreshFixture{
					reader: &switchReader{document: tc.document},
					endpoint: &switchEndpoint{answer: func(w http.ResponseWriter, _ *http.Request) {
						answerToken(w, "held", 3600)
					}},
					document: tc.document,
					scope:    tc.scope,
				}
				f.source = newSource(t, f.reader, tc.provider, f.endpoint)
				f.wantToken(t, "held")
				time.Sleep(56 * time.Minute)
				test(t, f)
			})
		})
	}
}

func (f *refreshFixture) wantToken(t *testing.T, want string) {
	t.Helper()
	if got := string(mustCredential(t, f.source, f.scope).Token); got != want {
		t.Errorf("token = %q, want %q", got, want)
	}
}

// wantFailure asks for a credential and returns the error it must get.
func (f *refreshFixture) wantFailure(t *testing.T) error {
	t.Helper()
	cred, err := f.source.Credential(t.Context(), f.scope)
	if cred != nil || err == nil {
		t.Fatalf("Credential = %v, %v, want the failure of the refresh", cred, err)
	}
	return err
}

func TestStoreSource_KeyGone_EndsHeldToken(t *testing.T) {
	errStore := errors.New("store unreachable")
	for name, tc := range map[string]struct {
		breakKey func(f *refreshFixture)
		check    func(err error) bool
	}{
		"deleted": {
			func(f *refreshFixture) { f.reader.err = credentials.ErrCredentialNotFound },
			func(err error) bool { return errors.Is(err, credentials.ErrCredentialNotFound) },
		},
		"malformed": {
			func(f *refreshFixture) { f.reader.document = `{}` },
			func(err error) bool { return strings.Contains(err.Error(), "is not a valid") },
		},
		"refused": {
			func(f *refreshFixture) {
				f.endpoint.answer = answerWith(http.StatusUnauthorized, `{"error":"invalid_client"}`)
			},
			func(err error) bool {
				var refused *cloudidentity.AuthError
				return errors.As(err, &refused) && refused.Account == account
			},
		},
		"store unreachable": {
			func(f *refreshFixture) { f.reader.err = errStore },
			func(err error) bool { return errors.Is(err, errStore) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			eachRefresh(t, func(t *testing.T, f *refreshFixture) {
				tc.breakKey(f)
				for range 2 {
					if err := f.wantFailure(t); !tc.check(err) {
						t.Errorf("err = %v, want the cause of the failed refresh", err)
					}
				}

				// The held token is gone: an outage does not bring it back.
				f.reader.document, f.reader.err = f.document, nil
				f.endpoint.err = errors.New("no route")
				f.wantFailure(t)
			})
		})
	}
}

func TestStoreSource_EndpointGivesNoVerdict_ServesHeldTokenUntilExpiry(t *testing.T) {
	for name, fail := range map[string]func(e *switchEndpoint){
		"unreachable": func(e *switchEndpoint) { e.err = errors.New("no route") },
		"outage":      func(e *switchEndpoint) { e.answer = answerWith(http.StatusServiceUnavailable, "") },
		"rate limit":  func(e *switchEndpoint) { e.answer = answerWith(http.StatusTooManyRequests, "") },
		"no token":    func(e *switchEndpoint) { e.answer = answerWith(http.StatusOK, `{}`) },
	} {
		t.Run(name, func(t *testing.T) {
			eachRefresh(t, func(t *testing.T, f *refreshFixture) {
				fail(f.endpoint)
				f.wantToken(t, "held")
				f.wantToken(t, "held")

				time.Sleep(4 * time.Minute) // The held token has expired.
				if err := f.wantFailure(t); errors.Is(err, cloudidentity.ErrAuthentication) {
					t.Errorf("%v is reported as a refusal", err)
				}

				f.endpoint.err = nil
				f.endpoint.answer = func(w http.ResponseWriter, _ *http.Request) { answerToken(w, "next", 3600) }
				f.wantToken(t, "next")
			})
		})
	}
}

// valueReader and funcReader are readers that are no pointers.
type valueReader struct{}

func (valueReader) RetrieveCredentialBuffer(context.Context, string) (*secure.Buffer, error) {
	return nil, nil
}

type funcReader func() (*secure.Buffer, error)

func (f funcReader) RetrieveCredentialBuffer(context.Context, string) (*secure.Buffer, error) {
	return f()
}

func TestNewStoreSource_AcceptsReaderThatIsNoPointer(t *testing.T) {
	for name, reader := range map[string]cloudidentity.CredentialReader{
		"value":    valueReader{},
		"function": funcReader(func() (*secure.Buffer, error) { return nil, nil }),
	} {
		if source, err := cloudidentity.NewStoreSource(reader, cloudidentity.ProviderAWS, account, stored); source == nil || err != nil {
			t.Errorf("%s: NewStoreSource = %v, %v, want a source", name, source, err)
		}
	}
}

func TestNewStoreSource_RefusesIncompleteArguments(t *testing.T) {
	if _, err := cloudidentity.NewStoreSource(nil, cloudidentity.ProviderAWS, account, stored); !errors.Is(err, cloudidentity.ErrNoSource) {
		t.Errorf("nil reader: err = %v, want ErrNoSource", err)
	}
	var none *credentials.Service
	if source, err := cloudidentity.NewStoreSource(none, cloudidentity.ProviderAWS, account, stored); source != nil || !errors.Is(err, cloudidentity.ErrNoSource) {
		t.Errorf("nil *credentials.Service: NewStoreSource = %v, %v, want ErrNoSource", source, err)
	}
	for name, args := range map[string][3]string{
		"unknown provider": {"vault", account, stored},
		"no provider":      {"", account, stored},
		"no account":       {"aws", " ", stored},
		"no name":          {"aws", account, " "},
	} {
		source, err := cloudidentity.NewStoreSource(emptyReader{}, cloudidentity.Provider(args[0]), args[1], args[2])
		if source != nil || err == nil {
			t.Errorf("%s: NewStoreSource = %v, %v, want an error", name, source, err)
		}
	}
}

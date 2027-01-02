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

package cloudidentity

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/cloudaccount"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

const (
	testAccount  = "prod"
	testScope    = "https://cloud.example/.default"
	testDirID    = "11111111-2222-3333-4444-555555555555"
	testClientID = "66666666-7777-8888-9999-000000000000"
	testPool     = "projects/42/locations/global/workloadIdentityPools/pool/providers/acme"
)

// testRSAKey is shared: generating one is slow under the race detector.
var testRSAKey = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })

func rsaKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := testRSAKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func ecKey(t *testing.T, curve elliptic.Curve) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func accountID(t *testing.T, tenant, account string) spiffe.WorkloadID {
	t.Helper()
	id, err := cloudaccount.ID(tenant, account)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// tenantCA is the CA of a tenant with one intermediate.
type tenantCA struct {
	roots    *x509.CertPool
	inter    *x509.Certificate
	interKey crypto.Signer
}

func signCert(t *testing.T, tmpl, parent *x509.Certificate, pub crypto.PublicKey, key crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newTenantCA(t *testing.T) *tenantCA {
	t.Helper()
	tmpl := func(name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
	}
	rootKey, interKey := ecKey(t, elliptic.P384()), ecKey(t, elliptic.P384())
	root := signCert(t, tmpl("root"), tmpl("root"), rootKey.Public(), rootKey)
	inter := signCert(t, tmpl("intermediate"), root, interKey.Public(), rootKey)
	ca := &tenantCA{roots: x509.NewCertPool(), inter: inter, interKey: interKey}
	ca.roots.AddCert(root)
	return ca
}

// issue returns a certificate for key that names ids and ends at notAfter.
func (ca *tenantCA) issue(t *testing.T, key crypto.Signer, notAfter time.Time, ids ...spiffe.WorkloadID) *tls.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: testAccount},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	for _, id := range ids {
		tmpl.URIs = append(tmpl.URIs, id.URL())
	}
	leaf := signCert(t, tmpl, ca.inter, key.Public(), ca.interKey)
	return &tls.Certificate{Certificate: [][]byte{leaf.Raw, ca.inter.Raw}, PrivateKey: key}
}

// verify checks the DER chain a provider was given up to the tenant's root.
func (ca *tenantCA) verify(chain [][]byte) (*x509.Certificate, error) {
	if len(chain) != 2 {
		return nil, fmt.Errorf("chain of %d certificates, want 2", len(chain))
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	inter, err := x509.ParseCertificate(chain[1])
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(inter)
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots: ca.roots, Intermediates: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return leaf, err
}

// startProvider runs a TLS endpoint that stands in a provider's place. It asks
// for a client certificate, as the mutual TLS endpoint of GCP does.
func startProvider(t *testing.T, ca *tenantCA, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.roots}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func federationConfig(t *testing.T, p Provider, srv *httptest.Server, cert *tls.Certificate) FederationConfig {
	t.Helper()
	cfg := FederationConfig{
		Provider: p, Tenant: "acme", Account: testAccount,
		Certificate: func(context.Context) (*tls.Certificate, error) { return cert, nil },
	}
	if srv != nil {
		cfg.Endpoint = srv.URL
		cfg.RootCAs = x509.NewCertPool()
		cfg.RootCAs.AddCert(srv.Certificate())
	}
	switch p {
	case ProviderAWS:
		cfg.Region, cfg.TrustAnchorARN, cfg.ProfileARN, cfg.RoleARN = "eu-west-1", "arn:anchor", "arn:profile", "arn:role"
	case ProviderGCP:
		cfg.WorkloadProvider = testPool
	case ProviderAzure:
		cfg.DirectoryID, cfg.ClientID = testDirID, testClientID
	}
	return cfg
}

func mustSource(t *testing.T, cfg FederationConfig) Source {
	t.Helper()
	src, err := NewFederationSource(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return src
}

func answer(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func awsAnswer(expires time.Time) string {
	return fmt.Sprintf(`{"credentialSet":[{"credentials":{"accessKeyId":"ASIATEST","secretAccessKey":"aws-secret",`+
		`"sessionToken":"aws-session","expiration":%q}}]}`, expires.UTC().Format(time.RFC3339))
}

const bearerOK = `{"access_token":"bearer-token","token_type":"Bearer","expires_in":3600}`

// checkAWS verifies a CreateSession request as the signing page describes it,
// from the request alone.
func checkAWS(ca *tenantCA, r *http.Request, body []byte) error {
	if r.Method != http.MethodPost || r.URL.Path != "/sessions" || r.URL.RawQuery != "" {
		return fmt.Errorf("request %s %s", r.Method, r.URL)
	}
	var chain [][]byte
	for _, name := range []string{"X-Amz-X509", "X-Amz-X509-Chain"} {
		der, err := base64.StdEncoding.DecodeString(r.Header.Get(name))
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		chain = append(chain, der)
	}
	leaf, err := ca.verify(chain)
	if err != nil {
		return err
	}

	algorithm, fields, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	auth := make(map[string]string)
	for field := range strings.SplitSeq(fields, ", ") {
		k, v, _ := strings.Cut(field, "=")
		auth[k] = v
	}
	if got, want := auth["SignedHeaders"], "content-type;host;x-amz-date;x-amz-x509;x-amz-x509-chain"; got != want {
		return fmt.Errorf("signed headers %q, want %q", got, want)
	}
	date := r.Header.Get("X-Amz-Date")
	when, err := time.Parse("20060102T150405Z", date)
	if err != nil || time.Since(when).Abs() > time.Minute {
		return fmt.Errorf("date %q: %w", date, err)
	}
	scope := date[:8] + "/eu-west-1/rolesanywhere/aws4_request"
	if got, want := auth["Credential"], leaf.SerialNumber.String()+"/"+scope; got != want {
		return fmt.Errorf("credential %q, want %q", got, want)
	}

	canonical := "POST\n/sessions\n\n"
	for name := range strings.SplitSeq(auth["SignedHeaders"], ";") {
		value := r.Header.Get(name)
		if name == "host" {
			value = r.Host
		}
		canonical += name + ":" + value + "\n"
	}
	bodySum := sha256.Sum256(body)
	canonical += "\n" + auth["SignedHeaders"] + "\n" + hex.EncodeToString(bodySum[:])
	sum := sha256.Sum256([]byte(canonical))
	toSign := sha256.Sum256([]byte(algorithm + "\n" + date + "\n" + scope + "\n" + hex.EncodeToString(sum[:])))
	sig, err := hex.DecodeString(auth["Signature"])
	if err != nil {
		return err
	}
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if algorithm != "AWS4-X509-RSA-SHA256" {
			return fmt.Errorf("algorithm %q for an RSA key", algorithm)
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, toSign[:], sig); err != nil {
			return err
		}
	case *ecdsa.PublicKey:
		if algorithm != "AWS4-X509-ECDSA-SHA256" || !ecdsa.VerifyASN1(pub, toSign[:], sig) {
			return fmt.Errorf("the %s signature does not verify", algorithm)
		}
	}

	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		return err
	}
	want := map[string]any{
		"durationSeconds": 3600.0, "trustAnchorArn": "arn:anchor", "profileArn": "arn:profile", "roleArn": "arn:role",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		return fmt.Errorf("body %v, want %v", got, want)
	}
	return nil
}

func TestFederation_AWS_Exchange(t *testing.T) {
	ca := newTenantCA(t)
	expires := time.Now().Add(time.Hour).Truncate(time.Second)
	srv := startProvider(t, ca, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err == nil {
			err = checkAWS(ca, r, body)
		}
		if err != nil {
			t.Errorf("CreateSession: %v", err)
			answer(w, http.StatusForbidden, "{}")
			return
		}
		answer(w, http.StatusCreated, awsAnswer(expires))
	})
	for name, key := range map[string]crypto.Signer{
		"RSA": rsaKey(t), "P-256": ecKey(t, elliptic.P256()), "P-384": ecKey(t, elliptic.P384()),
	} {
		t.Run(name, func(t *testing.T) {
			cert := ca.issue(t, key, time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
			cred, err := mustSource(t, federationConfig(t, ProviderAWS, srv, cert)).Credential(t.Context(), "")
			if err != nil {
				t.Fatal(err)
			}
			defer cred.Zero()
			if cred.Provider != ProviderAWS || cred.Account != testAccount || cred.KeyID != "ASIATEST" ||
				string(cred.Secret) != "aws-secret" || string(cred.Token) != "aws-session" || !cred.Expires.Equal(expires) {
				t.Errorf("credential = %+v", cred)
			}
		})
	}
}

// wantBearer checks a credential made from bearerOK.
func wantBearer(t *testing.T, cred *Credential, p Provider) {
	t.Helper()
	left := time.Until(cred.Expires)
	if cred.Provider != p || cred.Account != testAccount || cred.KeyID != "" || len(cred.Secret) != 0 ||
		string(cred.Token) != "bearer-token" || left > time.Hour || left < 58*time.Minute {
		t.Errorf("credential = %+v", cred)
	}
}

func TestFederation_GCP_Exchange(t *testing.T) {
	ca := newTenantCA(t)
	cert := ca.issue(t, ecKey(t, elliptic.P384()), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	srv := startProvider(t, ca, func(w http.ResponseWriter, r *http.Request) {
		var got map[string]string
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("body: %v", err)
		}
		var chain [][]byte // decoded from standard base64
		if err := json.Unmarshal([]byte(got["subject_token"]), &chain); err != nil {
			t.Errorf("subject token: %v", err)
		}
		if leaf, err := ca.verify(chain); err != nil || !leaf.Equal(r.TLS.PeerCertificates[0]) {
			t.Errorf("subject token is not the certificate of the handshake: %v", err)
		}
		delete(got, "subject_token")
		want := map[string]string{
			"grant_type":           "urn:ietf:params:oauth:grant-type:token-exchange",
			"audience":             "//iam.googleapis.com/" + testPool,
			"scope":                testScope,
			"requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
			"subject_token_type":   "urn:ietf:params:oauth:token-type:mtls",
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("body %v, want %v", got, want)
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/token" || r.Header.Get("Authorization") != "" {
			t.Errorf("request %s %s", r.Method, r.URL)
		}
		answer(w, http.StatusOK, bearerOK)
	})
	cred, err := mustSource(t, federationConfig(t, ProviderGCP, srv, cert)).Credential(t.Context(), testScope)
	if err != nil {
		t.Fatal(err)
	}
	defer cred.Zero()
	wantBearer(t, cred, ProviderGCP)
}

func TestFederation_Azure_Exchange(t *testing.T) {
	ca := newTenantCA(t)
	key := rsaKey(t)
	cert := ca.issue(t, key, time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	path := "/" + testDirID + "/oauth2/v2.0/token"
	srv := startProvider(t, ca, func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("form: %v", err)
		}
		if r.Method != http.MethodPost || r.URL.Path != path {
			t.Errorf("request %s %s", r.Method, r.URL)
		}
		for name, want := range map[string]string{
			"grant_type": "client_credentials", "client_id": testClientID, "scope": testScope,
			"client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
		} {
			if got := r.PostForm.Get(name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}

		assertion := r.PostForm.Get("client_assertion")
		parts := strings.Split(assertion, ".")
		if len(parts) != 3 {
			t.Errorf("assertion has %d parts", len(parts))
			answer(w, http.StatusBadRequest, "{}")
			return
		}
		raw := make([][]byte, 3)
		for i, part := range parts {
			var err error
			if raw[i], err = base64.RawURLEncoding.DecodeString(part); err != nil {
				t.Errorf("assertion part %d: %v", i, err)
			}
		}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPSS(key.Public().(*rsa.PublicKey), crypto.SHA256, digest[:], raw[2],
			&rsa.PSSOptions{SaltLength: sha256.Size}); err != nil {
			t.Errorf("assertion signature: %v", err)
		}
		thumbprint := sha256.Sum256(cert.Certificate[0])
		var header map[string]string
		if err := json.Unmarshal(raw[0], &header); err != nil || header["alg"] != "PS256" || header["typ"] != "JWT" ||
			header["x5t#S256"] != base64.RawURLEncoding.EncodeToString(thumbprint[:]) {
			t.Errorf("assertion header %v: %v", header, err)
		}
		var claims struct {
			Aud, Iss, Sub, Jti string
			Iat, Nbf, Exp      int64
		}
		if err := json.Unmarshal(raw[1], &claims); err != nil {
			t.Errorf("claims: %v", err)
		}
		now := time.Now().Unix()
		if claims.Aud != "https://"+r.Host+path || claims.Iss != testClientID || claims.Sub != testClientID ||
			claims.Jti == "" || claims.Iat != claims.Nbf || claims.Nbf > now || claims.Nbf < now-60 ||
			claims.Exp != claims.Nbf+300 {
			t.Errorf("claims %+v", claims)
		}
		answer(w, http.StatusOK, bearerOK)
	})
	cred, err := mustSource(t, federationConfig(t, ProviderAzure, srv, cert)).Credential(t.Context(), testScope)
	if err != nil {
		t.Fatal(err)
	}
	defer cred.Zero()
	wantBearer(t, cred, ProviderAzure)
}

var federated = []Provider{ProviderAWS, ProviderGCP, ProviderAzure}

func TestFederation_Refused_AuthErrorNamesAccount(t *testing.T) {
	ca := newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	for _, p := range federated {
		for _, status := range []int{400, 401, 403, 302, 408, 429, 500, 503} {
			t.Run(fmt.Sprintf("%s/%d", p, status), func(t *testing.T) {
				srv := startProvider(t, ca, func(w http.ResponseWriter, _ *http.Request) {
					code := "invalid_client"
					if p == ProviderAWS {
						code = "AccessDeniedException"
						w.Header().Set("X-Amzn-ErrorType", code+":http://internal.amazon.com/")
					}
					w.Header().Set("Location", "https://elsewhere.invalid/")
					answer(w, status, `{"error":"`+code+`","error_description":"presented-proof"}`)
				})
				cred, err := mustSource(t, federationConfig(t, p, srv, cert)).Credential(t.Context(), testScope)
				if err == nil || cred != nil {
					t.Fatalf("Credential = %v, %v; want an error", cred, err)
				}
				var auth *AuthError
				refused := status == 400 || status == 401 || status == 403
				if errors.As(err, &auth) != refused || errors.Is(err, ErrAuthentication) != refused {
					t.Fatalf("status %d: error %v, want an AuthError: %v", status, err, refused)
				}
				if !strings.Contains(err.Error(), testAccount) {
					t.Errorf("error %q does not name the account", err)
				}
				if !refused {
					return
				}
				if auth.Provider != p || auth.Account != testAccount {
					t.Errorf("AuthError = %+v", auth)
				}
				cause := auth.Err.Error()
				if !strings.Contains(cause, "invalid_client") && !strings.Contains(cause, "AccessDeniedException)") {
					t.Errorf("cause %q does not carry the provider's code", cause)
				}
				if strings.Contains(cause, "presented-proof") {
					t.Errorf("cause %q repeats the provider's text", cause)
				}
			})
		}
	}
}

func TestFederation_RefreshesBeforeExpiry(t *testing.T) {
	ca := newTenantCA(t)
	id := accountID(t, "acme", testAccount)
	certs := []*tls.Certificate{
		ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), id),
		ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), id),
	}
	for _, p := range federated {
		for name, tc := range map[string]struct {
			life      time.Duration
			exchanges int
		}{
			"inside the margin":  {federationMargin - time.Minute, 2},
			"outside the margin": {federationMargin + time.Minute, 1},
		} {
			t.Run(string(p)+"/"+name, func(t *testing.T) {
				var (
					mu     sync.Mutex
					served [][]byte
				)
				srv := startProvider(t, ca, func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					served = append(served, r.TLS.PeerCertificates[0].Raw)
					mu.Unlock()
					if p == ProviderAWS {
						answer(w, http.StatusCreated, awsAnswer(time.Now().Add(tc.life)))
						return
					}
					answer(w, http.StatusOK, fmt.Sprintf(
						`{"access_token":"t","token_type":"Bearer","expires_in":%d}`, int(tc.life.Seconds())))
				})
				cfg := federationConfig(t, p, srv, nil)
				var asked atomic.Int32
				cfg.Certificate = func(context.Context) (*tls.Certificate, error) {
					return certs[(asked.Add(1)-1)%2], nil
				}
				src := mustSource(t, cfg)
				for range 2 {
					cred, err := src.Credential(t.Context(), testScope)
					if err != nil {
						t.Fatal(err)
					}
					cred.Zero()
				}
				mu.Lock()
				defer mu.Unlock()
				if len(served) != tc.exchanges {
					t.Fatalf("%d exchanges, want %d", len(served), tc.exchanges)
				}
				for i, der := range served {
					if !slices.Equal(der, certs[i].Certificate[0]) {
						t.Errorf("exchange %d did not present the current certificate", i)
					}
				}
			})
		}
	}
}

// heldSource returns a source that holds a credential due for a refresh, and
// its provider. The provider answers with *status once that is not zero, and
// refuses the certificate in the handshake while refuse is set.
func heldSource(t *testing.T, p Provider) (src Source, srv *httptest.Server, status *atomic.Int32, refuse *atomic.Bool) {
	t.Helper()
	ca, other := newTenantCA(t), newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	status, refuse = new(atomic.Int32), new(atomic.Bool)
	life := federationMargin - time.Minute

	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch code := int(status.Load()); {
		case code != 0:
			answer(w, code, `{"error":"invalid_client"}`)
		case p == ProviderAWS:
			answer(w, http.StatusCreated, awsAnswer(time.Now().Add(life)))
		default:
			answer(w, http.StatusOK, fmt.Sprintf(
				`{"access_token":"t","token_type":"Bearer","expires_in":%d}`, int(life.Seconds())))
		}
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := srv.TLS.Clone()
		cfg.ClientAuth, cfg.ClientCAs = tls.RequireAndVerifyClientCert, ca.roots
		if refuse.Load() {
			cfg.ClientCAs = other.roots
		}
		return cfg, nil
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	src = mustSource(t, federationConfig(t, p, srv, cert))
	wantHeld(t, src)
	return src, srv, status, refuse
}

func wantHeld(t *testing.T, src Source) {
	t.Helper()
	cred, err := src.Credential(t.Context(), testScope)
	if err != nil || cred == nil {
		t.Fatalf("Credential = %v, %v; want a credential", cred, err)
	}
	cred.Zero()
}

// A refusal ends the use of the held credential, though it has not expired.
func TestFederation_RefreshRefused_DropsHeldCredential(t *testing.T) {
	for _, p := range federated {
		for name, refusal := range map[string]func(status *atomic.Int32, refuse *atomic.Bool){
			"in the answer":    func(status *atomic.Int32, _ *atomic.Bool) { status.Store(http.StatusForbidden) },
			"in the handshake": func(_ *atomic.Int32, refuse *atomic.Bool) { refuse.Store(true) },
		} {
			t.Run(string(p)+"/"+name, func(t *testing.T) {
				src, _, status, refuse := heldSource(t, p)
				refusal(status, refuse)
				for range 2 {
					cred, err := src.Credential(t.Context(), testScope)
					var auth *AuthError
					if cred != nil || !errors.As(err, &auth) {
						t.Fatalf("Credential = %v, %v; want an AuthError alone", cred, err)
					}
					if auth.Provider != p || auth.Account != testAccount {
						t.Errorf("AuthError = %+v", auth)
					}
				}

				// Nothing is left for an outage to bridge to.
				refuse.Store(false)
				status.Store(http.StatusServiceUnavailable)
				if cred, err := src.Credential(t.Context(), testScope); cred != nil || err == nil {
					t.Errorf("Credential after the refusal = %v, %v; want an error", cred, err)
				}
			})
		}
	}
}

// AWS has no scope, so the callers of every scope share one session and its
// end.
func TestFederation_AWS_ScopesShareOneSession(t *testing.T) {
	const otherScope = "https://other.example/.default"

	t.Run("lookup", func(t *testing.T) {
		ca := newTenantCA(t)
		cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
		var exchanges atomic.Int32
		srv := startProvider(t, ca, func(w http.ResponseWriter, _ *http.Request) {
			exchanges.Add(1)
			answer(w, http.StatusCreated, awsAnswer(time.Now().Add(time.Hour)))
		})
		src := mustSource(t, federationConfig(t, ProviderAWS, srv, cert))
		for _, scope := range []string{testScope, otherScope, ""} {
			cred, err := src.Credential(t.Context(), scope)
			if err != nil {
				t.Fatalf("scope %q: %v", scope, err)
			}
			cred.Zero()
		}
		if n := exchanges.Load(); n != 1 {
			t.Errorf("%d exchanges, want 1", n)
		}
	})

	t.Run("refusal", func(t *testing.T) {
		src, _, status, _ := heldSource(t, ProviderAWS) // held for testScope
		status.Store(http.StatusForbidden)
		if cred, err := src.Credential(t.Context(), otherScope); cred != nil || !errors.Is(err, ErrAuthentication) {
			t.Fatalf("Credential = %v, %v; want an AuthError alone", cred, err)
		}

		// An outage would bring a session that is still held to light.
		status.Store(http.StatusServiceUnavailable)
		if cred, err := src.Credential(t.Context(), testScope); cred != nil || err == nil {
			t.Errorf("Credential after the refusal for another scope = %v, %v; want an error", cred, err)
		}
	})
}

// roundTripFunc is an http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// The provider's refusal has arrived, its body has not, and the caller that
// asked gives up. The refusal holds for the caller that waits too.
func TestFederation_RefusalBodyStalls_WaiterGetsRefusal(t *testing.T) {
	ca := newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	for _, p := range federated {
		t.Run(string(p), func(t *testing.T) {
			var asked atomic.Int32
			srv := startProvider(t, ca, func(w http.ResponseWriter, r *http.Request) {
				n := asked.Add(1)
				switch {
				case n == 2:
					_, _ = io.Copy(io.Discard, r.Body) // so that the end of the connection is seen
					w.Header().Set("Content-Length", "100")
					w.WriteHeader(http.StatusForbidden)
					_ = http.NewResponseController(w).Flush()
					<-r.Context().Done()
				case p == ProviderAWS:
					answer(w, http.StatusCreated, awsAnswer(time.Now().Add(federationMargin-time.Minute)))
				default:
					answer(w, http.StatusOK, `{"access_token":"t","token_type":"Bearer","expires_in":240}`)
				}
			})

			src, err := newFederationSource(federationConfig(t, p, srv, cert))
			if err != nil {
				t.Fatal(err)
			}
			refused := make(chan struct{}) // closed once the status is with the client
			exchange := src.exchange
			src.exchange = func(ctx context.Context, client *http.Client, cert *tls.Certificate, scope string) (*Credential, error) {
				next := client.Transport
				client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
					resp, err := next.RoundTrip(req)
					if err == nil && resp.StatusCode == http.StatusForbidden {
						close(refused)
					}
					return resp, err
				})
				return exchange(ctx, client, cert, scope)
			}
			cache := newCachingSource(src, federationMargin, notRefused).(*cachingSource)
			wantHeld(t, cache)

			wantRefusal := func(ctx context.Context, who string) {
				if cred, err := cache.Credential(ctx, testScope); cred != nil || !errors.Is(err, ErrAuthentication) {
					t.Errorf("%s: Credential = %v, %v; want an AuthError alone", who, cred, err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var wg sync.WaitGroup
			wg.Go(func() { wantRefusal(ctx, "the caller that asked") })
			<-refused
			wg.Go(func() { wantRefusal(t.Context(), "the caller that waited") })
			waits := func() bool {
				cache.mu.Lock()
				defer cache.mu.Unlock()
				return cache.inFlight[testScope].refs == 2
			}
			for !waits() {
				time.Sleep(time.Millisecond)
			}
			cancel()
			wg.Wait()
			if n := asked.Load(); n != 2 {
				t.Errorf("the provider was asked %d times, want 2", n)
			}
		})
	}
}

func TestFederation_RefreshOutage_ServesHeldCredential(t *testing.T) {
	for _, p := range federated {
		t.Run(string(p), func(t *testing.T) {
			src, srv, status, _ := heldSource(t, p)
			status.Store(http.StatusServiceUnavailable)
			wantHeld(t, src)
			srv.Close()
			wantHeld(t, src)
		})
	}
}

// An answer whose session has expired, such as one from a provider whose clock
// is behind, refuses nobody: the held session is served on.
func TestFederation_RefreshAlreadyExpired_ServesHeldCredential(t *testing.T) {
	ca := newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	var (
		asked  atomic.Int32
		refuse atomic.Bool
	)
	srv := startProvider(t, ca, func(w http.ResponseWriter, _ *http.Request) {
		switch first := asked.Add(1) == 1; {
		case refuse.Load():
			answer(w, http.StatusForbidden, "{}")
		case first:
			answer(w, http.StatusCreated, awsAnswer(time.Now().Add(federationMargin-time.Minute)))
		default:
			answer(w, http.StatusCreated, awsAnswer(time.Now().Add(-time.Minute)))
		}
	})
	src := mustSource(t, federationConfig(t, ProviderAWS, srv, cert))
	for range 3 {
		wantHeld(t, src)
	}
	if n := asked.Load(); n != 3 {
		t.Errorf("the provider was asked %d times, want 3", n)
	}

	refuse.Store(true)
	if cred, err := src.Credential(t.Context(), testScope); cred != nil || !errors.Is(err, ErrAuthentication) {
		t.Errorf("Credential after a refusal = %v, %v; want an AuthError alone", cred, err)
	}
}

// The certificate of another tenant or account, or one that is no use, never
// reaches the provider.
func TestFederation_WrongIdentity_NotPresented(t *testing.T) {
	ca := newTenantCA(t)
	key := ecKey(t, elliptic.P256())
	hour := time.Now().Add(time.Hour)
	own := accountID(t, "acme", testAccount)
	otherKey := *ca.issue(t, key, hour, own)
	otherKey.PrivateKey = ecKey(t, elliptic.P256())
	noKey := *ca.issue(t, key, hour, own)
	noKey.PrivateKey = nil
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p521 := ca.issue(t, ecKey(t, elliptic.P521()), hour, own)
	errIssue := errors.New("the CA is unreachable")

	for name, tc := range map[string]struct {
		provider Provider
		cert     *tls.Certificate
		err      error
	}{
		"another tenant":      {ProviderAWS, ca.issue(t, key, hour, accountID(t, "globex", testAccount)), errIdentity},
		"another account":     {ProviderAWS, ca.issue(t, key, hour, accountID(t, "acme", "dev")), errIdentity},
		"two identities":      {ProviderAWS, ca.issue(t, key, hour, own, accountID(t, "globex", testAccount)), errIdentity},
		"no identity":         {ProviderAWS, ca.issue(t, key, hour), errIdentity},
		"expired":             {ProviderAWS, ca.issue(t, key, time.Now().Add(-time.Minute), own), errIdentity},
		"another key":         {ProviderAWS, &otherKey, errIdentity},
		"no key":              {ProviderAWS, &noKey, errIdentity},
		"no certificate":      {ProviderAWS, &tls.Certificate{}, errIdentity},
		"nil certificate":     {ProviderAWS, nil, errIdentity},
		"not a certificate":   {ProviderAWS, &tls.Certificate{Certificate: [][]byte{{1}}}, errIdentity},
		"AWS, an Ed25519 key": {ProviderAWS, ca.issue(t, edKey, hour, own), errIdentity},
		"GCP, a P-521 key":    {ProviderGCP, p521, errIdentity},
		"GCP, an Ed25519 key": {ProviderGCP, ca.issue(t, edKey, hour, own), errIdentity},
		"Azure, an ECDSA key": {ProviderAzure, ca.issue(t, key, hour, own), errIdentity},
		"issuance fails":      {ProviderAWS, nil, errIssue},
	} {
		t.Run(name, func(t *testing.T) {
			var reached atomic.Bool
			srv := startProvider(t, ca, func(w http.ResponseWriter, _ *http.Request) {
				reached.Store(true)
				answer(w, http.StatusOK, bearerOK)
			})
			cfg := federationConfig(t, tc.provider, srv, tc.cert)
			if errors.Is(tc.err, errIssue) {
				cfg.Certificate = func(context.Context) (*tls.Certificate, error) { return nil, errIssue }
			}
			_, err := mustSource(t, cfg).Credential(t.Context(), testScope)
			if !errors.Is(err, tc.err) || !strings.Contains(err.Error(), testAccount) {
				t.Errorf("error = %v, want %v naming the account", err, tc.err)
			}
			if errors.Is(err, ErrAuthentication) {
				t.Errorf("error %v blames the provider", err)
			}
			if reached.Load() {
				t.Error("the certificate was presented")
			}
		})
	}
}

// Tenant and account alone say which certificate is presented, so the identity
// of another account or of a service is refused whatever the provider.
func TestNewFederationSource_BindsTheAccount(t *testing.T) {
	ca := newTenantCA(t)
	td, err := spiffe.ParseTrustDomain("acme")
	if err != nil {
		t.Fatal(err)
	}
	service, err := td.ID("service", testAccount)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range federated {
		for name, tc := range map[string]struct {
			id  spiffe.WorkloadID
			err error
		}{
			"the account":     {accountID(t, "acme", testAccount), nil},
			"another account": {accountID(t, "acme", "dev"), errIdentity},
			"a service":       {service, errIdentity},
		} {
			t.Run(string(p)+"/"+name, func(t *testing.T) {
				cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), tc.id)
				src, err := newFederationSource(federationConfig(t, p, nil, cert))
				if err != nil {
					t.Fatal(err)
				}
				var exchanged bool
				src.exchange = func(context.Context, *http.Client, *tls.Certificate, string) (*Credential, error) {
					exchanged = true
					return &Credential{}, nil
				}
				if _, err := src.Credential(t.Context(), testScope); !errors.Is(err, tc.err) {
					t.Errorf("error = %v, want %v", err, tc.err)
				}
				if exchanged != (tc.err == nil) {
					t.Errorf("the certificate of %s reached the exchange: %v", tc.id, exchanged)
				}
			})
		}
	}
}

// The provider refuses the certificate's chain in the TLS handshake, before
// any HTTP answer.
func TestFederation_CertificateRefusedInHandshake_AuthError(t *testing.T) {
	ca, other := newTenantCA(t), newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	for name, version := range map[string]uint16{"TLS 1.2": tls.VersionTLS12, "TLS 1.3": tls.VersionTLS13} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("the request was served")
		}))
		srv.TLS = &tls.Config{
			MinVersion: version, MaxVersion: version,
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: other.roots,
		}
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		t.Cleanup(srv.Close)
		for _, p := range federated {
			t.Run(name+"/"+string(p), func(t *testing.T) {
				src := mustSource(t, federationConfig(t, p, srv, cert))
				for range 20 { // the alert races with the request
					_, err := src.Credential(t.Context(), testScope)
					var auth *AuthError
					if !errors.As(err, &auth) {
						t.Fatalf("error = %v, want an AuthError", err)
					}
					if auth.Provider != p || auth.Account != testAccount {
						t.Fatalf("AuthError = %+v", auth)
					}
				}
			})
		}
	}
}

// A connection that ends without a word about the certificate is no refusal.
func TestFederation_ConnectionFails_NoAuthError(t *testing.T) {
	ca := newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))

	t.Run("closed after the handshake", func(t *testing.T) {
		srv := startProvider(t, ca, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
		_, err := mustSource(t, federationConfig(t, ProviderGCP, srv, cert)).Credential(t.Context(), testScope)
		if err == nil || errors.Is(err, ErrAuthentication) {
			t.Errorf("error = %v, want one that is no AuthError", err)
		}
	})

	// An alert before the endpoint has asked for the certificate.
	for name, last := range map[string][]byte{
		"closed in the handshake": nil,
		"protocol_version":        {21, 3, 3, 0, 2, 2, 70},
		"access_denied":           {21, 3, 3, 0, 2, 2, 49},
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_, _ = conn.Read(make([]byte, 16<<10))
				_, _ = conn.Write(last)
			}()
			defer func() { _ = ln.Close(); <-done }()

			cfg := federationConfig(t, ProviderGCP, nil, cert)
			cfg.Endpoint = "https://" + ln.Addr().String()
			_, err = mustSource(t, cfg).Credential(t.Context(), testScope)
			if err == nil || errors.Is(err, ErrAuthentication) {
				t.Errorf("error = %v, want one that is no AuthError", err)
			}
		})
	}
}

func TestCertificateRefused(t *testing.T) {
	refusals := []tls.AlertError{42, 43, 44, 45, 46, 48, 49, 116}
	for n := range 256 {
		alert := tls.AlertError(n)
		remote := fmt.Errorf("post: %w", &net.OpError{Op: "remote error", Err: alert})
		if got, want := certificateRefused(remote), slices.Contains(refusals, alert); got != want {
			t.Errorf("the peer's alert %d (%v): refused = %v, want %v", n, alert, got, want)
		}
		if certificateRefused(&net.OpError{Op: "local error", Err: alert}) {
			t.Errorf("our own alert %d is taken for a refusal", n)
		}
	}
	if certificateRefused(&net.OpError{Op: "remote error", Err: io.EOF}) {
		t.Error("an error that is no alert is taken for a refusal")
	}
}

// What the peer sent before it reset the connection is read, although a write
// has failed since. The write's error is not lost.
func TestReadFirstConn_FailedWriteLeavesThePeersLastWords(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	raw, err := new(net.Dialer).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write([]byte("alert")); err != nil {
		t.Fatal(err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}

	conn := &readFirstConn{Conn: raw}
	// The first writes draw the reset, a later one fails on it.
	for deadline := time.Now().Add(10 * time.Second); conn.writeErr.Load() == nil; time.Sleep(time.Millisecond) {
		if n, err := conn.Write([]byte("request")); n != len("request") || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
		if time.Now().After(deadline) {
			t.Fatal("no write failed")
		}
	}
	got, err := io.ReadAll(conn)
	if string(got) != "alert" || !errors.Is(err, *conn.writeErr.Load()) {
		t.Errorf("read %q, %v; want the peer's bytes, then the write's error", got, err)
	}
}

func TestFederation_BadAnswer_Refused(t *testing.T) {
	ca := newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	for name, tc := range map[string]struct {
		provider Provider
		body     string
	}{
		"AWS, no credential set": {ProviderAWS, `{}`},
		"AWS, no session token": {ProviderAWS,
			`{"credentialSet":[{"credentials":{"accessKeyId":"A","secretAccessKey":"held-secret","expiration":"2999-01-01T00:00:00Z"}}]}`},
		"AWS, no expiry": {ProviderAWS,
			`{"credentialSet":[{"credentials":{"accessKeyId":"A","secretAccessKey":"held-secret","sessionToken":"t"}}]}`},
		"GCP, no token":           {ProviderGCP, `{"token_type":"Bearer","expires_in":3600}`},
		"GCP, no expiry":          {ProviderGCP, `{"access_token":"held-secret","token_type":"Bearer"}`},
		"Azure, not a bearer":     {ProviderAzure, `{"access_token":"held-secret","token_type":"pop","expires_in":3600}`},
		"Azure, not JSON":         {ProviderAzure, `held-secret`},
		"Azure, a larger answer":  {ProviderAzure, bearerOK + strings.Repeat(" ", maxFederationResponse)},
		"Azure, a mistyped field": {ProviderAzure, `{"access_token":"t","token_type":"Bearer","expires_in":"held-secret"}`},
	} {
		t.Run(name, func(t *testing.T) {
			srv := startProvider(t, ca, func(w http.ResponseWriter, _ *http.Request) { answer(w, http.StatusOK, tc.body) })
			cred, err := mustSource(t, federationConfig(t, tc.provider, srv, cert)).Credential(t.Context(), testScope)
			if cred != nil || !errors.Is(err, errResponse) {
				t.Fatalf("Credential = %v, %v; want %v", cred, err, errResponse)
			}
			if strings.Contains(err.Error(), "held-secret") {
				t.Errorf("error %q quotes the answer", err)
			}
		})
	}
}

func TestFederation_UntrustedEndpoint_NoProofSent(t *testing.T) {
	ca := newTenantCA(t)
	cert := ca.issue(t, rsaKey(t), time.Now().Add(time.Hour), accountID(t, "acme", testAccount))
	srv := startProvider(t, ca, func(http.ResponseWriter, *http.Request) { t.Error("the request was sent") })
	cfg := federationConfig(t, ProviderAzure, srv, cert)
	cfg.RootCAs = x509.NewCertPool()
	_, err := mustSource(t, cfg).Credential(t.Context(), testScope)
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) || errors.Is(err, ErrAuthentication) {
		t.Errorf("error = %v, want an unknown authority", err)
	}
}

func TestFederation_NoScope_Refused(t *testing.T) {
	for _, p := range []Provider{ProviderGCP, ProviderAzure} {
		cfg := federationConfig(t, p, nil, nil)
		cfg.Certificate = func(context.Context) (*tls.Certificate, error) {
			t.Errorf("%s: the certificate was asked for", p)
			return nil, errIdentity
		}
		if _, err := mustSource(t, cfg).Credential(t.Context(), ""); err == nil || !strings.Contains(err.Error(), "no scope") {
			t.Errorf("%s: error = %v, want no scope", p, err)
		}
	}
}

func TestNewFederationSource_PublicEndpoints(t *testing.T) {
	for p, want := range map[Provider]string{
		ProviderAWS:   "https://rolesanywhere.eu-west-1.amazonaws.com",
		ProviderGCP:   "https://sts.mtls.googleapis.com",
		ProviderAzure: "https://login.microsoftonline.com",
	} {
		src, err := newFederationSource(federationConfig(t, p, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		if src.cfg.Endpoint != want {
			t.Errorf("%s endpoint = %q, want %q", p, src.cfg.Endpoint, want)
		}
	}
}

func TestNewFederationSource_RefusesConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		provider Provider
		change   func(*FederationConfig)
	}{
		"no account":         {ProviderAWS, func(c *FederationConfig) { c.Account = "" }},
		"no tenant":          {ProviderAWS, func(c *FederationConfig) { c.Tenant = "" }},
		"tenant with a path": {ProviderAWS, func(c *FederationConfig) { c.Tenant = "acme/service" }},
		"account of a path":  {ProviderAWS, func(c *FederationConfig) { c.Account = "../service/billing" }},
		"no certificate":     {ProviderAWS, func(c *FederationConfig) { c.Certificate = nil }},
		"no provider":        {"", func(*FederationConfig) {}},
		"no federation":      {ProviderCloudflare, func(*FederationConfig) {}},
		"no region":          {ProviderAWS, func(c *FederationConfig) { c.Region = "" }},
		"no trust anchor":    {ProviderAWS, func(c *FederationConfig) { c.TrustAnchorARN = "" }},
		"no profile":         {ProviderAWS, func(c *FederationConfig) { c.ProfileARN = "" }},
		"no role":            {ProviderAWS, func(c *FederationConfig) { c.RoleARN = "" }},
		"no pool provider":   {ProviderGCP, func(c *FederationConfig) { c.WorkloadProvider = "" }},
		"no directory":       {ProviderAzure, func(c *FederationConfig) { c.DirectoryID = "" }},
		"no client":          {ProviderAzure, func(c *FederationConfig) { c.ClientID = "" }},
		"plain endpoint":     {ProviderAzure, func(c *FederationConfig) { c.Endpoint = "http://login.example" }},
		"endpoint path":      {ProviderAzure, func(c *FederationConfig) { c.Endpoint = "https://login.example/x" }},
		"endpoint query":     {ProviderAzure, func(c *FederationConfig) { c.Endpoint = "https://login.example?x=1" }},
		"endpoint user":      {ProviderAzure, func(c *FederationConfig) { c.Endpoint = "https://u@login.example" }},
		"endpoint no host":   {ProviderAzure, func(c *FederationConfig) { c.Endpoint = "https://" }},
		"endpoint not a URL": {ProviderAzure, func(c *FederationConfig) { c.Endpoint = "https://a b" }},
	} {
		cfg := federationConfig(t, tc.provider, nil, nil)
		tc.change(&cfg)
		if src, err := NewFederationSource(cfg); src != nil || !errors.Is(err, errFederationConfig) {
			t.Errorf("%s: NewFederationSource = %v, %v; want %v", name, src, err, errFederationConfig)
		}
	}
}

func TestErrorCode_DropsWhatIsNoCode(t *testing.T) {
	for _, code := range []string{"a code", "eyJ.eyJ.sig", strings.Repeat("a", 65), "https://x"} {
		body, err := json.Marshal(map[string]string{"error": code})
		if err != nil {
			t.Fatal(err)
		}
		if got := errorCode(http.Header{}, body); got != "" {
			t.Errorf("errorCode(%q) = %q", code, got)
		}
	}
	if got := (&statusError{status: 403}).Error(); !strings.Contains(got, "403") {
		t.Errorf("statusError = %q", got)
	}
}

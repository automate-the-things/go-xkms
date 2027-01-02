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

// Package cloudidentity also exchanges the identity of a cloud account for a
// credential of its provider (NewFederationSource). The identity is an X.509
// certificate issued by the CA of the account's tenant, with the SPIFFE ID
// spiffe://<tenant>/cloud/<cloud account> as its only URI SAN; its key stays
// in the node's key backend. The provider verifies it, so its algorithm is
// one the provider takes. Every algorithm below is classical.
//
// # AWS: IAM Roles Anywhere
//
// Request: POST https://rolesanywhere.<region>.amazonaws.com/sessions, a JSON
// body of durationSeconds, profileArn, roleArn and trustAnchorArn, signed by
// the certificate's key as Signature Version 4 with the algorithm
// AWS4-X509-RSA-SHA256 or AWS4-X509-ECDSA-SHA256. The certificate goes in the
// header X-Amz-X509, its intermediates in X-Amz-X509-Chain.
//
// Certificate: an RSA or ECDSA key; X.509v3, not a CA, key usage digital
// signature, signed with SHA-256 or stronger, and a subject that is not empty
// (a common name of at most 256 characters).
//
// An operator registers the tenant's CA as a trust anchor (basic constraints
// CA, key usage certificate sign), a profile, and a role that trusts
// rolesanywhere.amazonaws.com for sts:AssumeRole, sts:TagSession and
// sts:SetSourceIdentity. The role's conditions admit one cloud account:
// aws:PrincipalTag/x509SAN/URI equals the SPIFFE ID, and aws:SourceArn equals
// the ARN of the trust anchor.
//
// https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-sign-process.html
// https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-create-session.html
// https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html
//
// # GCP: Workload Identity Federation with X.509 certificates
//
// Request: POST https://sts.mtls.googleapis.com/v1/token over mutual TLS with
// the certificate, a JSON body that asks for a token exchange (RFC 8693) of
// the token type urn:ietf:params:oauth:token-type:mtls. The subject token is
// the JSON list of the base64 DER certificates, the leaf first.
//
// Certificate: an RSA key of 2048 to 4096 bits, or an ECDSA key on P-256 or
// P-384.
//
// An operator registers a workload identity pool with an X.509 provider whose
// trust store holds the tenant's CA, with the attribute mapping
// google.subject=assertion.san.uri and the attribute condition
// assertion.san.uri=="<SPIFFE ID>", and grants roles to the pool's principal
// of that subject. The token is the federated principal's own; no service
// account is impersonated.
//
// https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-x509-certificates
// https://docs.cloud.google.com/iam/docs/reference/sts/rest/v1/TopLevel/token
//
// # Azure: certificate credential of an application
//
// Request: POST https://login.microsoftonline.com/<directory>/oauth2/v2.0/token,
// a client credentials form whose client assertion (RFC 7523) is a JWT signed
// PS256 by the certificate's key. The assertion names the certificate by its
// SHA-256 thumbprint (x5t#S256).
//
// Certificate: an RSA key, since the assertion is signed PS256.
//
// An operator registers the application, grants it roles, and adds the
// certificate itself to the application's credentials. The page describes no
// trust in the CA that issued it: a renewed certificate is accepted once it
// is registered too.
//
// https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials
// https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
package cloudidentity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/cloudaccount"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

const (
	// federationMargin is how long before its expiry a credential is replaced.
	federationMargin = 5 * time.Minute

	// federationTimeout bounds one exchange.
	federationTimeout = 30 * time.Second

	// maxFederationResponse bounds a provider's answer. A GCP token alone may
	// take 12 KiB.
	maxFederationResponse = 256 << 10
)

var (
	// errFederationConfig reports a FederationConfig that cannot be used.
	errFederationConfig = errors.New("cloudidentity: invalid federation configuration")

	// errIdentity reports a certificate that is not a usable identity of the
	// cloud account. It is never presented to the provider.
	errIdentity = errors.New("cloudidentity: the certificate is not a usable identity of the cloud account")

	// errResponse reports an answer that holds no complete credential.
	errResponse = errors.New("cloudidentity: the provider's answer holds no complete credential")
)

// FederationConfig describes how one cloud account gets its credentials by
// its provider's federation.
type FederationConfig struct {
	// Provider is ProviderAWS, ProviderGCP or ProviderAzure.
	Provider Provider

	// Tenant and Account name the cloud account, both required. The
	// certificate must carry the SPIFFE ID made of the two,
	// spiffe://<Tenant>/cloud/<Account>, as its only URI SAN: a certificate
	// of another tenant, another account or a service is not presented.
	// Account also names the account in credentials and errors.
	Tenant  string
	Account string

	// Certificate returns the current certificate of the identity, the leaf
	// first, then its intermediates. PrivateKey is a crypto.Signer. It is
	// asked at every exchange, so a renewed certificate is taken up. It must
	// be safe for concurrent use.
	Certificate func(ctx context.Context) (*tls.Certificate, error)

	// Endpoint replaces the provider's public endpoint, for a regional or
	// sovereign one: an https URL with no path. Empty is the public one.
	Endpoint string

	// RootCAs verifies the endpoint. Nil is the system's roots.
	RootCAs *x509.CertPool

	// Region, TrustAnchorARN, ProfileARN and RoleARN are the AWS parameters,
	// all required.
	Region         string
	TrustAnchorARN string
	ProfileARN     string
	RoleARN        string

	// WorkloadProvider is the GCP parameter, required: the X.509 provider,
	// projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>.
	WorkloadProvider string

	// DirectoryID and ClientID are the Azure parameters, both required: the
	// directory (tenant) and the application (client) ID.
	DirectoryID string
	ClientID    string
}

// exchangeFunc performs one exchange. client presents cert if the provider
// asks for a client certificate.
type exchangeFunc func(ctx context.Context, client *http.Client, cert *tls.Certificate, scope string) (*Credential, error)

// federationSource asks the provider at every call.
type federationSource struct {
	cfg      FederationConfig
	id       spiffe.WorkloadID // what the certificate must name
	exchange exchangeFunc

	// proxy chooses the proxy of a request, as http.Transport.Proxy does.
	proxy func(*http.Request) (*url.URL, error)
}

// NewFederationSource returns a Source that exchanges the certificate of the
// cloud account for a credential of its provider. It holds the credential and
// exchanges again before it expires. A refusal by the provider, in its
// answer or of the certificate in the TLS handshake, is an *AuthError that
// names the account, and drops the held credential. After any other failure,
// such as an outage of the provider, the held credential is served until it
// expires.
func NewFederationSource(cfg FederationConfig) (Source, error) {
	src, err := newFederationSource(cfg)
	if err != nil {
		return nil, err
	}
	held := newCachingSource(src, federationMargin, notRefused)
	if cfg.Provider == ProviderAWS {
		return unscopedSource{held}, nil
	}
	return held, nil
}

// unscopedSource asks source for the same credential whatever the scope. It
// stands before the cache of a provider that has no scope, so that one
// credential is held, and dropped, for the callers of every scope.
type unscopedSource struct{ source Source }

// Credential implements Source.
func (s unscopedSource) Credential(ctx context.Context, _ string) (*Credential, error) {
	return s.source.Credential(ctx, "")
}

// notRefused reports whether err is a failure other than a refusal by the
// provider: the held credential may still be good. The cache reports an answer
// that has already expired as an *AuthError too, with the cause errExpired.
func notRefused(err error) bool {
	var refused *AuthError
	return !errors.As(err, &refused) || errors.Is(err, errExpired)
}

func newFederationSource(cfg FederationConfig) (*federationSource, error) {
	switch {
	case cfg.Account == "":
		return nil, fmt.Errorf("%w: no account", errFederationConfig)
	case cfg.Certificate == nil:
		return nil, fmt.Errorf("%w: account %q: no certificate", errFederationConfig, cfg.Account)
	}
	id, err := cloudaccount.ID(cfg.Tenant, cfg.Account)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errFederationConfig, err)
	}

	var (
		newExchange func(FederationConfig, *url.URL) exchangeFunc
		public      string
		required    map[string]string
	)
	switch cfg.Provider {
	case ProviderAWS:
		newExchange, public = awsExchange, "https://rolesanywhere."+cfg.Region+".amazonaws.com"
		required = map[string]string{
			"Region": cfg.Region, "TrustAnchorARN": cfg.TrustAnchorARN,
			"ProfileARN": cfg.ProfileARN, "RoleARN": cfg.RoleARN,
		}
	case ProviderGCP:
		newExchange, public = gcpExchange, "https://sts.mtls.googleapis.com"
		required = map[string]string{"WorkloadProvider": cfg.WorkloadProvider}
	case ProviderAzure:
		newExchange, public = azureExchange, "https://login.microsoftonline.com"
		required = map[string]string{"DirectoryID": cfg.DirectoryID, "ClientID": cfg.ClientID}
	default:
		return nil, fmt.Errorf("%w: account %q: provider %q has no federation", errFederationConfig, cfg.Account, cfg.Provider)
	}
	for name, value := range required {
		if value == "" {
			return nil, fmt.Errorf("%w: account %q: no %s", errFederationConfig, cfg.Account, name)
		}
	}

	if cfg.Endpoint == "" {
		cfg.Endpoint = public
	}
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: account %q: endpoint: %w", errFederationConfig, cfg.Account, err)
	}
	if endpoint.Scheme != "https" || endpoint.Host == "" || strings.Trim(endpoint.Path, "/") != "" ||
		endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, fmt.Errorf("%w: account %q: the endpoint is not an https URL with no path", errFederationConfig, cfg.Account)
	}
	endpoint.Path = ""
	return &federationSource{
		cfg: cfg, id: id, exchange: newExchange(cfg, endpoint), proxy: http.ProxyFromEnvironment,
	}, nil
}

// Credential implements Source with one exchange.
func (s *federationSource) Credential(ctx context.Context, scope string) (*Credential, error) {
	if scope == "" && s.cfg.Provider != ProviderAWS {
		return nil, fmt.Errorf("cloudidentity: %s federation of account %q: no scope", s.cfg.Provider, s.cfg.Account)
	}
	ctx, cancel := context.WithTimeout(ctx, federationTimeout)
	defer cancel()

	cert, err := s.cfg.Certificate(ctx)
	if err != nil {
		return nil, fmt.Errorf("cloudidentity: certificate of account %q: %w", s.cfg.Account, err)
	}
	cert, err = checkIdentity(cert, s.id, time.Now())
	if err != nil {
		return nil, fmt.Errorf("account %q: %w", s.cfg.Account, err)
	}

	var presented atomic.Bool
	cred, err := s.exchange(ctx, s.client(cert, &presented), cert, scope)
	if err != nil {
		var status *statusError
		if errors.As(err, &status) && status.refusal() || presented.Load() && certificateRefused(err) {
			return nil, &AuthError{Provider: s.cfg.Provider, Account: s.cfg.Account, Err: err}
		}
		return nil, fmt.Errorf("cloudidentity: %s federation of account %q: %w", s.cfg.Provider, s.cfg.Account, err)
	}
	cred.Provider, cred.Account = s.cfg.Provider, s.cfg.Account
	return cred, nil
}

// client returns the HTTP client of one exchange. It keeps no connection, so
// none outlives the certificate it was opened with, and follows no redirect,
// so the proof of the identity reaches the configured endpoint only. It sets
// presented once the provider has asked for the certificate.
//
// net/http would use TLSClientConfig for the handshake with an https proxy
// too. So it is told of a plain proxy, and DialContext opens the TLS
// connection to it: with no certificate, and with its errors marked as the
// proxy's.
func (s *federationSource) client(cert *tls.Certificate, presented *atomic.Bool) *http.Client {
	var tlsProxy atomic.Bool // the address to dial is that of an https proxy
	return &http.Client{
		Transport: &http.Transport{
			Proxy: func(req *http.Request) (*url.URL, error) {
				proxy, err := s.proxy(req)
				if err != nil || proxy == nil || proxy.Scheme != "https" {
					tlsProxy.Store(false)
					return proxy, err
				}
				tlsProxy.Store(true)
				plain := *proxy
				plain.Scheme = "http"
				if plain.Port() == "" {
					plain.Host = net.JoinHostPort(plain.Hostname(), "443")
				}
				return &plain, nil
			},
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				raw, err := new(net.Dialer).DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				conn := &readFirstConn{Conn: raw}
				if tlsProxy.Load() {
					return openProxyConn(ctx, conn, addr, s.cfg.RootCAs)
				}
				return conn, nil
			},
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    s.cfg.RootCAs,
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					presented.Store(true)
					return cert, nil
				},
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// readFirstConn lets the peer's last words be read after a write has failed.
// In TLS 1.3 a peer that refuses the certificate sends its alert and closes
// while the request is being written. net/http drops the connection at the
// first failed write, with the alert unread. So a failed write passes here for
// a good one, and its error comes from Read, after all that the peer sent.
// proxyError is a failure of the TLS connection to an https proxy.
type proxyError struct{ error }

// Unwrap returns the failure.
func (e proxyError) Unwrap() error { return e.error }

// proxyConn is the TLS connection to an https proxy. The provider's runs over
// it and passes its errors on, so each is a proxyError, save the io.EOF of a
// proper end.
type proxyConn struct{ net.Conn }

// openProxyConn makes the TLS connection to the proxy at addr over conn, which
// it closes on a failure.
func openProxyConn(ctx context.Context, conn net.Conn, addr string, roots *x509.CertPool) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		_ = conn.Close()
		return nil, proxyError{err}
	}
	tlsConn := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: host})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, proxyError{err}
	}
	return proxyConn{tlsConn}, nil
}

// Read implements net.Conn.
func (c proxyConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		err = proxyError{err}
	}
	return n, err
}

// Write implements net.Conn.
func (c proxyConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil {
		err = proxyError{err}
	}
	return n, err
}

type readFirstConn struct {
	net.Conn
	writeErr atomic.Pointer[error]
}

// Write implements net.Conn. Its error is returned by Read.
func (c *readFirstConn) Write(b []byte) (int, error) {
	if _, err := c.Conn.Write(b); err != nil {
		c.writeErr.CompareAndSwap(nil, &err)
	}
	return len(b), nil
}

// Read implements net.Conn.
func (c *readFirstConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		if writeErr := c.writeErr.Load(); writeErr != nil {
			err = *writeErr
		}
	}
	return n, err
}

// certificateRefused reports whether err is an alert by which the peer refuses
// the certificate presented to it. The caller knows that one was presented:
// without it the same alert is about something else. An https proxy is
// presented none, so its alert is never a refusal.
//
// crypto/tls reports an alert of the peer as a *net.OpError with the Op
// "remote error". A failure on our side, such as a server certificate that
// does not verify, has no such Op. The alert has an unexported type of the
// kind of tls.AlertError, which only QUIC returns, so its number is read by
// reflection.
func certificateRefused(err error) bool {
	var byProxy proxyError
	if errors.As(err, &byProxy) {
		return false
	}
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "remote error" {
		return false
	}
	alert := reflect.ValueOf(op.Err)
	if alert.Kind() != reflect.Uint8 {
		return false
	}
	// The alerts of RFC 9846, section 6.2, that speak about the certificate
	// of the peer that gets them. Not among them are handshake_failure (40)
	// and decrypt_error (51), which have other causes too.
	switch alert.Uint() {
	case 42, // bad_certificate
		43,  // unsupported_certificate
		44,  // certificate_revoked
		45,  // certificate_expired
		46,  // certificate_unknown
		48,  // unknown_ca
		49,  // access_denied: valid, but not let in
		116: // certificate_required
		return true
	default:
		return false
	}
}

// checkIdentity returns a copy of cert with its Leaf parsed, once the leaf is
// valid now, carries id as its only URI SAN and belongs to the key.
func checkIdentity(cert *tls.Certificate, id spiffe.WorkloadID, now time.Time) (*tls.Certificate, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("%w: no certificate", errIdentity)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errIdentity, err)
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != id.String() {
		return nil, fmt.Errorf("%w: it does not name %s alone", errIdentity, id)
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("%w: it is valid from %s to %s", errIdentity,
			leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: its key cannot sign", errIdentity)
	}
	pub, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(signer.Public()) {
		return nil, fmt.Errorf("%w: it belongs to another key", errIdentity)
	}
	out := *cert
	out.Leaf = leaf
	return &out, nil
}

// statusError is a provider's answer other than success.
type statusError struct {
	status int
	code   string // the provider's error code, or ""
}

// Error prints the status and the error code. The rest of the answer is
// dropped: it can repeat what was presented.
func (e *statusError) Error() string {
	if e.code == "" {
		return fmt.Sprintf("the provider answered with status %d", e.status)
	}
	return fmt.Sprintf("the provider answered with status %d (%s)", e.status, e.code)
}

// refusal reports whether the provider judged the request, as opposed to
// being unavailable or limiting its rate.
func (e *statusError) refusal() bool {
	return e.status >= 400 && e.status < 500 &&
		e.status != http.StatusRequestTimeout && e.status != http.StatusTooManyRequests
}

// post sends body to the endpoint and decodes a successful answer into out.
func post(client *http.Client, req *http.Request, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFederationResponse+1))
	defer clear(body)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return &statusError{status: resp.StatusCode, code: errorCode(resp.Header, body)}
	}
	if err != nil {
		return fmt.Errorf("read the provider's answer: %w", err)
	}
	if len(body) > maxFederationResponse {
		return fmt.Errorf("%w: it is larger than %d bytes", errResponse, maxFederationResponse)
	}
	if json.Unmarshal(body, out) != nil {
		// The cause can quote the answer, which holds the credential.
		return fmt.Errorf("%w: it is not the expected JSON", errResponse)
	}
	return nil
}

// errorCode returns the error code of a failed answer: the AWS error type
// header, or the OAuth 2.0 member "error". Anything not shaped like a code is
// dropped.
func errorCode(header http.Header, body []byte) string {
	code, _, _ := strings.Cut(header.Get("X-Amzn-ErrorType"), ":")
	if code == "" {
		var oauth struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &oauth) != nil {
			return ""
		}
		code = oauth.Error
	}
	if len(code) > 64 || strings.ContainsFunc(code, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_'
	}) {
		return ""
	}
	return code
}

// secretText takes a JSON string without a copy in a Go string, which could
// not be wiped.
type secretText []byte

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *secretText) UnmarshalText(text []byte) error {
	*s = bytes.Clone(text)
	return nil
}

// bearerAnswer is the OAuth 2.0 answer of GCP and Azure.
type bearerAnswer struct {
	AccessToken secretText `json:"access_token"`
	TokenType   string     `json:"token_type"`
	ExpiresIn   int64      `json:"expires_in"`
}

// credential turns the answer to a request sent at asked into a credential.
func (a *bearerAnswer) credential(asked time.Time) (*Credential, error) {
	if len(a.AccessToken) == 0 || !strings.EqualFold(a.TokenType, "Bearer") || a.ExpiresIn <= 0 {
		clear(a.AccessToken)
		return nil, errResponse
	}
	return &Credential{
		Token:   []byte(a.AccessToken),
		Expires: asked.Add(time.Duration(a.ExpiresIn) * time.Second),
	}, nil
}

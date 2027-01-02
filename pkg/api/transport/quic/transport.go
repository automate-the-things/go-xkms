// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

// Package quic provides an HTTP/3 over QUIC transport implementation for the
// xkms SDK. It communicates with the same REST API endpoints as the REST
// transport but uses the QUIC protocol for transport, providing reduced
// latency through 0-RTT connection establishment and multiplexed streams.
package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	wire "github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/internal/otapair"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/trust/bootstrap"
	"github.com/quic-go/quic-go/http3"
)

var (
	// ErrNotConnected is returned when the client is not connected.
	ErrNotConnected = errors.New("client not connected")
	// ErrNotSupported is returned when an operation is not supported.
	ErrNotSupported = errors.New("operation not supported by this protocol")
	// ErrConnectionFailed is returned when a connection fails.
	ErrConnectionFailed = errors.New("connection failed")
)

// headerLeaderAPIAddress is the response header the QUIC server (see
// pkg/api/quic/errors.go's sendNotLeader) sets to the shard leader's dialable
// QUIC endpoint on a 421 Misdirected Request. It is empty/absent when the
// leader endpoint could not be resolved server-side.
const headerLeaderAPIAddress = "X-XKMS-Leader-API-Address"

// ErrInvalidLeaderRedirect is returned when a 421 Misdirected Request response
// advertises a leader API address that cannot be parsed into a dialable base
// URL. It is distinct from a plain not-leader error because it signals a
// malformed redirect target rather than a legitimate "retry elsewhere"
// condition.
type ErrInvalidLeaderRedirect struct {
	// Address is the raw, unparsed header value the server sent.
	Address string
	// Err is the underlying parse failure.
	Err error
}

// Error returns a human-readable description of the malformed redirect.
func (e *ErrInvalidLeaderRedirect) Error() string {
	return fmt.Sprintf("quic: invalid leader redirect address %q: %v", e.Address, e.Err)
}

// Unwrap returns the underlying parse error.
func (e *ErrInvalidLeaderRedirect) Unwrap() error { return e.Err }

// Transport implements the transport.Client interface using HTTP/3 over QUIC.
type Transport struct {
	config     *transport.Config
	httpClient *http.Client
	baseURL    string
	connected  bool
}

// New creates a new QUIC transport with the given options.
func New(opts ...transport.Option) (*Transport, error) {
	cfg := transport.DefaultConfig()
	if err := transport.ApplyOptions(cfg, opts...); err != nil {
		return nil, err
	}

	return NewWithConfig(cfg)
}

// NewWithConfig creates a new QUIC transport with the given configuration.
func NewWithConfig(cfg *transport.Config) (*Transport, error) {
	if cfg == nil {
		cfg = transport.DefaultConfig()
	}

	// Build the base URL
	baseURL := cfg.Address
	if !strings.HasPrefix(baseURL, "https://") {
		baseURL = "https://" + baseURL
	}

	// Remove trailing slash
	baseURL = strings.TrimSuffix(baseURL, "/")

	return &Transport{
		config:  cfg,
		baseURL: baseURL,
	}, nil
}

// Connect establishes a connection to the xkms server via QUIC.
func (t *Transport) Connect(ctx context.Context) error {
	// Create TLS config (QUIC always uses TLS)
	tlsConfig, err := t.buildTLSConfig()
	if err != nil {
		return err
	}

	// Create HTTP/3 transport
	h3Transport := &http3.Transport{
		TLSClientConfig: tlsConfig,
	}

	t.httpClient = &http.Client{
		Transport: h3Transport,
	}

	// Test connection with health check
	if _, err := t.Health(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrConnectionFailed, err)
	}

	t.connected = true
	return nil
}

// alpnHTTP3 is the ALPN protocol identifier for HTTP/3 (RFC 9114 section 3.1).
const alpnHTTP3 = "h3"

// buildTLSConfig constructs the client TLS configuration for the HTTP/3 over
// QUIC transport.
//
// A caller-supplied transport.Config.TLSConfig takes precedence over the
// TLSCertFile/TLSKeyFile/TLSCAFile file-based fields, mirroring the REST, MCP,
// and Unix transports. This is the only way to present an mTLS client
// certificate whose private key never leaves hardware (a PKCS#11 or TPM-backed
// crypto.Signer surfaced through Certificates or GetClientCertificate), so it
// must never be discarded.
//
// The caller's config is cloned before the QUIC-specific requirements below are
// applied, so this transport never mutates a config the caller may share with
// other clients.
//
// QUIC mandates TLS 1.3 (RFC 9001 section 4.2): older versions cannot be
// negotiated over QUIC at all. A caller-supplied config whose MinVersion is
// lower than TLS 1.3 is therefore RAISED to TLS 1.3 rather than silently
// accepted; accepting the weaker floor would advertise a protection level this
// transport cannot deliver. MinVersion is never lowered.
func (t *Transport) buildTLSConfig() (*tls.Config, error) {
	if t.config.TLSConfig != nil {
		tlsConfig := t.config.TLSConfig.Clone()

		// QUIC requires TLS 1.3; raise a weaker caller floor, never lower it.
		if tlsConfig.MinVersion < tls.VersionTLS13 {
			tlsConfig.MinVersion = tls.VersionTLS13
		}
		if len(tlsConfig.NextProtos) == 0 {
			tlsConfig.NextProtos = []string{alpnHTTP3}
		}

		// SPKI pin verification is strictly ADDITIVE on a caller-supplied
		// config: the caller owns the trust anchors (and any client
		// certificate), so the pinned-bootstrap config that replaces the whole
		// config in the file-based path below is never substituted here — doing
		// so would drop the caller's client certificate and silently disable
		// mTLS. Any VerifyConnection the caller already installed is preserved
		// and both callbacks must pass.
		if t.config.SPKIPin != "" {
			tlsConfig.VerifyConnection = chainVerifyConnection(
				tlsConfig.VerifyConnection, bootstrap.SPKIPinVerifyConnection(t.config.SPKIPin))
		}

		return tlsConfig, nil
	}

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13, // QUIC requires TLS 1.3
		NextProtos: []string{alpnHTTP3},
	}

	// Load CA certificate if specified
	if t.config.TLSCAFile != "" {
		caCert, err := os.ReadFile(t.config.TLSCAFile)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "failed to read CA certificate", Err: err}
		}
		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(caCert) {
			return nil, &errs.Message{Msg: "failed to parse CA certificate"}
		}
		tlsConfig.RootCAs = caCertPool
	}

	// Load client certificate if specified (mTLS)
	if t.config.TLSCertFile != "" && t.config.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(t.config.TLSCertFile, t.config.TLSKeyFile)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "failed to load client certificate", Err: err}
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	// SPKI pin verification
	if t.config.SPKIPin != "" {
		tlsConfig = bootstrap.PinTLSConfig(tlsConfig, t.config.SPKIPin)
	}

	return tlsConfig, nil
}

// chainVerifyConnection composes two tls.Config.VerifyConnection callbacks so
// that both must succeed. A nil first callback yields the second unchanged.
func chainVerifyConnection(first, second func(tls.ConnectionState) error) func(tls.ConnectionState) error {
	if first == nil {
		return second
	}
	return func(cs tls.ConnectionState) error {
		if err := first(cs); err != nil {
			return err
		}
		return second(cs)
	}
}

// Close closes the QUIC client.
func (t *Transport) Close() error {
	if t.httpClient != nil {
		if h3Transport, ok := t.httpClient.Transport.(*http3.Transport); ok {
			if err := h3Transport.Close(); err != nil {
				return err
			}
		}
	}
	t.connected = false
	return nil
}

// Healthy checks if the transport can communicate with the server.
func (t *Transport) Healthy(ctx context.Context) bool {
	if t.httpClient == nil {
		return false
	}

	reqURL := t.baseURL + "/health"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return false
	}

	resp, err := t.httpClient.Do(req)
	if err != nil {
		return false
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Printf("failed to close response body: %v", closeErr)
		}
	}()

	return resp.StatusCode == http.StatusOK
}

// Conn returns the underlying HTTP client.
func (t *Transport) Conn() interface{} {
	return t.httpClient
}

// HTTPClient returns the HTTP client for direct access.
func (t *Transport) HTTPClient() *http.Client {
	return t.httpClient
}

// BaseURL returns the base URL for the QUIC API.
func (t *Transport) BaseURL() string {
	return t.baseURL
}

// IsConnected returns whether the transport is connected.
func (t *Transport) IsConnected() bool {
	return t.connected
}

// Config returns the transport configuration.
func (t *Transport) Config() *transport.Config {
	return t.config
}

// Request performs an HTTP/3 request to the QUIC server.
func (t *Transport) Request(ctx context.Context, method string, req, resp interface{}) error {
	if t.httpClient == nil {
		return ErrNotConnected
	}

	return t.DoRequest(ctx, http.MethodPost, method, req, resp)
}

// DoRequest performs an HTTP/3 request and unmarshals the response.
func (t *Transport) DoRequest(ctx context.Context, httpMethod, path string, body interface{}, result interface{}) error {
	respBody, err := t.DoRawRequest(ctx, httpMethod, path, body)
	if err != nil {
		return err
	}

	if result != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, result); err != nil {
			return &errs.Wrapped{Msg: "failed to parse response", Err: err}
		}
	}

	return nil
}

// DoRawRequest performs an HTTP/3 request and returns the raw response body.
//
// This is the single choke point nearly every typed API method on this
// transport funnels through (directly or via doRawRequest/DoRequest), which is
// why the cluster leader redirect below lives here instead of being
// duplicated across every method.
//
// When a clustered write reaches a Raft follower, the QUIC server answers with
// 421 Misdirected Request and, when it could resolve one, a
// headerLeaderAPIAddress header naming the current leader's QUIC endpoint (see
// pkg/api/quic/errors.go's sendNotLeader). This transport follows that
// redirect itself -- retrying the identical request against the leader
// exactly once -- rather than pushing that retry loop onto every caller.
//
// Design rationale for redirecting the CLIENT instead of forwarding the
// request server-side: a follower cannot re-present the caller's client
// certificate to the leader, because it does not hold the caller's private
// key. Forwarding server-side would therefore require either the follower
// dialing the leader under its own node identity plus an "acting for user X"
// assertion (an impersonation channel), or a full delegation/token-exchange
// protocol. Retrying client-side instead, with this SAME *http.Client and its
// TLS configuration, means the caller re-presents its OWN credentials to the
// leader, so the leader authenticates and authorizes the real caller directly
// and identity is never delegated.
//
// The redirect is strictly a single hop: whatever the leader answers --
// success, failure, or even another 421 -- is returned to the caller as-is,
// never chased again. It is also strictly per-request: t.baseURL is never
// mutated, so a transient leadership change never permanently repoints this
// client at a stale leader.
func (t *Transport) DoRawRequest(ctx context.Context, method, path string, body interface{}) ([]byte, error) {
	if t.httpClient == nil {
		return nil, ErrNotConnected
	}

	// The request body is marshaled once into a byte slice here (rather than
	// streamed straight into a single http.Request) specifically so a retry
	// against the leader can replay the exact same bytes.
	var bodyBytes []byte
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "failed to marshal request body", Err: err}
		}
		bodyBytes = data
	}

	respBody, status, header, err := t.doOnce(ctx, t.baseURL, method, path, bodyBytes)
	if err != nil {
		return nil, err
	}

	if status == http.StatusMisdirectedRequest {
		if leaderAddr := header.Get(headerLeaderAPIAddress); leaderAddr != "" {
			leaderBaseURL, redirectErr := leaderRedirectBaseURL(leaderAddr)
			if redirectErr != nil {
				return nil, redirectErr
			}

			// Exactly one hop: the second response -- whatever it is -- is
			// handled below like any other response and never inspected again
			// for a further redirect.
			respBody, status, _, err = t.doOnce(ctx, leaderBaseURL, method, path, bodyBytes)
			if err != nil {
				return nil, err
			}
		}
	}

	return finishRawResponse(respBody, status)
}

// doOnce performs a single HTTP/3 round trip against baseURL+path and returns
// the raw response body, status code, and response headers. It carries no
// retry or redirect logic itself; DoRawRequest composes at most two calls to
// it (the original request and, at most, one leader retry).
func (t *Transport) doOnce(ctx context.Context, baseURL, method, path string, bodyBytes []byte) ([]byte, int, http.Header, error) {
	var reqBody io.Reader
	if bodyBytes != nil {
		reqBody = bytes.NewReader(bodyBytes)
	}

	reqURL := baseURL + path

	req, err := http.NewRequestWithContext(ctx, method, reqURL, reqBody)
	if err != nil {
		return nil, 0, nil, &errs.Wrapped{Msg: "failed to create request", Err: err}
	}

	if bodyBytes != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	// Add JWT token if configured (Bearer authentication)
	if t.config.JWTToken != "" {
		req.Header.Set("Authorization", "Bearer "+t.config.JWTToken)
	}

	// Add custom headers
	for k, v := range t.config.Headers {
		req.Header.Set(k, v)
	}

	resp, err := t.httpClient.Do(req)
	if err != nil {
		return nil, 0, nil, &errs.Wrapped{Msg: "request failed", Err: err}
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Printf("failed to close response body: %v", closeErr)
		}
	}()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, 0, nil, &errs.Wrapped{Msg: "failed to read response body", Err: err}
	}

	return respBody, resp.StatusCode, resp.Header, nil
}

// finishRawResponse turns a completed response's body and status code into
// the (respBody, error) shape DoRawRequest returns to callers, mirroring the
// server-error decoding that was previously inline in DoRawRequest.
func finishRawResponse(respBody []byte, status int) ([]byte, error) {
	if status >= 400 {
		var errResp struct {
			Error   string `json:"error"`
			Message string `json:"message"`
			Reason  string `json:"reason"`
		}
		var cause error
		if err := json.Unmarshal(respBody, &errResp); err == nil && errResp.Error != "" {
			cause = &errs.Message{Msg: fmt.Sprintf("server error: %s", errResp.Error)}
		} else if err == nil && errResp.Message != "" {
			cause = &errs.Message{Msg: fmt.Sprintf("server error: %s", errResp.Message)}
		} else {
			return nil, &errs.Message{Msg: fmt.Sprintf("server returned status %d: %s", status, string(respBody))}
		}
		if errResp.Reason == appraisal.EvidenceRefusedCode {
			return nil, &appraisal.RemoteEvidenceRefusedError{Cause: cause}
		}
		return nil, cause
	}

	return respBody, nil
}

// leaderRedirectBaseURL turns a leader API address (typically bare "host:port",
// matching the format the cluster registry advertises) into a dialable base
// URL, applying the same "https://" defaulting DoRawRequest's baseURL already
// uses. It returns *ErrInvalidLeaderRedirect when the address cannot be parsed
// into a URL with a non-empty host, so a malformed advertisement surfaces as a
// clear, typed error instead of a confusing downstream dial failure.
func leaderRedirectBaseURL(addr string) (string, error) {
	base := addr
	if !strings.HasPrefix(base, "https://") {
		base = "https://" + base
	}
	base = strings.TrimSuffix(base, "/")

	parsed, err := url.Parse(base)
	if err != nil {
		return "", &ErrInvalidLeaderRedirect{Address: addr, Err: err}
	}
	if parsed.Host == "" {
		return "", &ErrInvalidLeaderRedirect{Address: addr, Err: errors.New("leader address has no host")}
	}

	return base, nil
}

// doRawRequest is an unexported alias for DoRawRequest used by service methods.
func (t *Transport) doRawRequest(ctx context.Context, method, path string, body interface{}) ([]byte, error) {
	return t.DoRawRequest(ctx, method, path, body)
}

// DoHeadRequest performs a HEAD request to check if a resource exists.
func (t *Transport) DoHeadRequest(ctx context.Context, path string) (bool, error) {
	if t.httpClient == nil {
		return false, ErrNotConnected
	}

	reqURL := t.baseURL + path

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, reqURL, nil)
	if err != nil {
		return false, &errs.Wrapped{Msg: "failed to create request", Err: err}
	}

	// Add JWT token if configured (Bearer authentication)
	if t.config.JWTToken != "" {
		req.Header.Set("Authorization", "Bearer "+t.config.JWTToken)
	}

	// Add custom headers
	for k, v := range t.config.Headers {
		req.Header.Set(k, v)
	}

	resp, err := t.httpClient.Do(req)
	if err != nil {
		return false, &errs.Wrapped{Msg: "request failed", Err: err}
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Printf("failed to close response body: %v", closeErr)
		}
	}()

	return resp.StatusCode == http.StatusOK, nil
}

// Health checks the health of the server.
func (t *Transport) Health(ctx context.Context) (*transport.HealthResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodGet, "/health", nil)
	if err != nil {
		return nil, err
	}

	var resp transport.HealthResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// ListBackends returns a list of available backends.
func (t *Transport) ListBackends(ctx context.Context, opts ...transport.ListOption) (*transport.ListBackendsResponse, error) {
	path := transport.AppendPaginationQuery("/api/v1/backends", transport.BuildPageRequest(opts...), false)
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.ListBackendsResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GetBackend returns information about a specific backend.
func (t *Transport) GetBackend(ctx context.Context, backendID string) (*transport.BackendInfo, error) {
	path := fmt.Sprintf("/api/v1/backends/%s", url.PathEscape(backendID))
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.BackendInfo
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// Algorithms reports the algorithms the server supports.
func (t *Transport) Algorithms(ctx context.Context) (*transport.AlgorithmsResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodGet, "/api/v1/algorithms", nil)
	if err != nil {
		return nil, err
	}

	var resp transport.AlgorithmsResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GenerateKey generates a new key.
func (t *Transport) GenerateKey(ctx context.Context, req *transport.GenerateKeyRequest) (*transport.GenerateKeyResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/keys", req)
	if err != nil {
		return nil, err
	}

	var resp transport.GenerateKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// ListKeys returns a list of keys in the specified backend.
func (t *Transport) ListKeys(ctx context.Context, backend string, opts ...transport.ListOption) (*transport.ListKeysResponse, error) {
	path := fmt.Sprintf("/api/v1/keys?backend=%s", url.QueryEscape(backend))
	path = transport.AppendPaginationQuery(path, transport.BuildPageRequest(opts...), true)
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.ListKeysResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GetKey returns information about a specific key.
func (t *Transport) GetKey(ctx context.Context, backend, keyID string) (*transport.GetKeyResponse, error) {
	path := fmt.Sprintf("/api/v1/keys/%s?backend=%s", url.PathEscape(keyID), url.QueryEscape(backend))
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.GetKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// DeleteKey deletes a key.
func (t *Transport) DeleteKey(ctx context.Context, backend, keyID string) (*transport.DeleteKeyResponse, error) {
	path := fmt.Sprintf("/api/v1/keys/%s?backend=%s", url.PathEscape(keyID), url.QueryEscape(backend))
	data, err := t.doRawRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.DeleteKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// Sign signs data with the specified key.
func (t *Transport) Sign(ctx context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
	path := fmt.Sprintf("/api/v1/keys/%s/sign?backend=%s", url.PathEscape(req.KeyID), url.QueryEscape(req.Backend))
	body := map[string]interface{}{
		"data": req.Data,
	}
	if req.Hash != "" {
		body["hash"] = req.Hash
	}
	if req.Padding != "" {
		body["padding"] = req.Padding
	}
	if req.SaltLength != 0 {
		body["salt_length"] = req.SaltLength
	}
	if req.DataIsDigest {
		body["data_is_digest"] = true
	}
	if req.KeyStore != "" {
		body["key_store"] = req.KeyStore
	}
	if req.KeyVersion != 0 {
		body["key_version"] = req.KeyVersion
	}
	if req.SignatureAlgorithm != "" {
		body["signature_algorithm"] = req.SignatureAlgorithm
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}

	var resp transport.SignResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// Verify verifies a signature.
func (t *Transport) Verify(ctx context.Context, req *transport.VerifyRequest) (*transport.VerifyResponse, error) {
	path := fmt.Sprintf("/api/v1/keys/%s/verify?backend=%s", url.PathEscape(req.KeyID), url.QueryEscape(req.Backend))
	body := map[string]interface{}{
		"data":      req.Data,
		"signature": req.Signature,
	}
	if req.Hash != "" {
		body["hash"] = req.Hash
	}
	if req.Padding != "" {
		body["padding"] = req.Padding
	}
	if req.SaltLength != 0 {
		body["salt_length"] = req.SaltLength
	}
	if req.DataIsDigest {
		body["data_is_digest"] = true
	}
	if req.KeyVersion != 0 {
		body["key_version"] = req.KeyVersion
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}

	var resp transport.VerifyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// Encrypt encrypts data with the specified key.
func (t *Transport) Encrypt(ctx context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	path := fmt.Sprintf("/api/v1/keys/%s/encrypt?backend=%s", url.PathEscape(req.KeyID), url.QueryEscape(req.Backend))
	body := map[string]interface{}{
		"plaintext": req.Plaintext,
	}
	if len(req.AdditionalData) > 0 {
		body["additional_data"] = req.AdditionalData
	}
	if len(req.Nonce) > 0 {
		body["nonce"] = req.Nonce
	}
	if req.Mode != "" {
		body["mode"] = req.Mode
	}
	if len(req.IV) > 0 {
		body["iv"] = req.IV
	}
	if req.TagSize != 0 {
		body["tag_size"] = req.TagSize
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}

	var resp transport.EncryptResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// Decrypt decrypts data with the specified key.
func (t *Transport) Decrypt(ctx context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	path := fmt.Sprintf("/api/v1/keys/%s/decrypt?backend=%s", url.PathEscape(req.KeyID), url.QueryEscape(req.Backend))
	body := map[string]interface{}{
		"ciphertext": req.Ciphertext,
	}
	if len(req.Nonce) > 0 {
		body["nonce"] = req.Nonce
	}
	if len(req.Tag) > 0 {
		body["tag"] = req.Tag
	}
	if len(req.AdditionalData) > 0 {
		body["additional_data"] = req.AdditionalData
	}
	if req.Mode != "" {
		body["mode"] = req.Mode
	}
	if len(req.IV) > 0 {
		body["iv"] = req.IV
	}
	if req.TagSize != 0 {
		body["tag_size"] = req.TagSize
	}
	if req.GCMNonceMode != "" {
		body["gcm_nonce_mode"] = req.GCMNonceMode
	}

	if req.Padding != "" {
		body["padding"] = req.Padding
	}
	if req.Hash != "" {
		body["hash"] = req.Hash
	}
	if len(req.Label) > 0 {
		body["label"] = req.Label
	}
	if req.KeyVersion != 0 {
		body["key_version"] = req.KeyVersion
	}
	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}

	var resp transport.DecryptResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// EncryptAsym encrypts data with RSA public key (asymmetric encryption).
func (t *Transport) EncryptAsym(ctx context.Context, req *transport.EncryptAsymRequest) (*transport.EncryptAsymResponse, error) {
	path := fmt.Sprintf("/api/v1/keys/%s/encrypt-asym?backend=%s", url.PathEscape(req.KeyID), url.QueryEscape(req.Backend))
	body := map[string]interface{}{
		"plaintext": req.Plaintext,
	}
	if req.Hash != "" {
		body["hash"] = req.Hash
	}
	// The OAEP label travels with the request, for the reason the REST
	// transport gives: the matching Decrypt sends it, so dropping it here
	// produced a ciphertext that could never be decrypted.
	if len(req.Label) > 0 {
		body["label"] = req.Label
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}

	var resp transport.EncryptAsymResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GetCertificate returns the certificate for a key.
func (t *Transport) GetCertificate(ctx context.Context, backend, keyID string) (*transport.GetCertificateResponse, error) {
	path := fmt.Sprintf("/api/v1/certs/%s?backend=%s", url.PathEscape(keyID), url.QueryEscape(backend))
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.GetCertificateResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// SaveCertificate saves a certificate for a key.
func (t *Transport) SaveCertificate(ctx context.Context, req *transport.SaveCertificateRequest) error {
	path := fmt.Sprintf("/api/v1/certs?key_id=%s&backend=%s", url.QueryEscape(req.KeyID), url.QueryEscape(req.Backend))
	body := map[string]interface{}{
		"certificate_pem": req.CertificatePEM,
	}

	_, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	return err
}

// DeleteCertificate deletes a certificate.
func (t *Transport) DeleteCertificate(ctx context.Context, backend, keyID string) error {
	path := fmt.Sprintf("/api/v1/certs/%s?backend=%s", url.PathEscape(keyID), url.QueryEscape(backend))
	_, err := t.doRawRequest(ctx, http.MethodDelete, path, nil)
	return err
}

// CertificateExists checks if a certificate exists for a key.
func (t *Transport) CertificateExists(ctx context.Context, backend, keyID string) (bool, error) {
	path := fmt.Sprintf("/api/v1/certs/%s?backend=%s", url.PathEscape(keyID), url.QueryEscape(backend))
	return t.DoHeadRequest(ctx, path)
}

// ImportKey imports a key.
func (t *Transport) ImportKey(ctx context.Context, req *transport.ImportKeyRequest) (*transport.ImportKeyResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/keys/import", wire.NewImportKeyRequest(req))
	if err != nil {
		return nil, err
	}

	var resp transport.ImportKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// ExportKey exports a key.
func (t *Transport) ExportKey(ctx context.Context, req *transport.ExportKeyRequest) (*transport.ExportKeyResponse, error) {
	path := fmt.Sprintf("/api/v1/keys/%s/export?backend=%s", url.PathEscape(req.KeyID), url.QueryEscape(req.Backend))
	body := map[string]interface{}{
		"algorithm": req.Algorithm,
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}

	// The body names the ciphertext "wrapped_key"; map it explicitly
	// (go-xkms#3282).
	var resp wire.ExportKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return resp.Transport(), nil
}

// RotateKey rotates a key.
func (t *Transport) RotateKey(ctx context.Context, req *transport.RotateKeyRequest) (*transport.RotateKeyResponse, error) {
	path := fmt.Sprintf("/api/v1/keys/%s/rotate?backend=%s", url.PathEscape(req.KeyID), url.QueryEscape(req.Backend))

	data, err := t.doRawRequest(ctx, http.MethodPost, path, req)
	if err != nil {
		return nil, err
	}

	var resp transport.RotateKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// otaImageKeyBody returns the body of a create or rotate request; the board
// id is in the path. A field of a key pair that is nil is left out.
func otaImageKeyBody(req *transport.OTAImageKeyRequest) map[string]interface{} {
	body := map[string]interface{}{
		"backend":   req.Backend,
		"algorithm": req.Algorithm,
	}
	for name, value := range otaImagePairText(req) {
		if value != nil {
			body[name] = *value
		}
	}
	if req.HSSLevels != nil {
		body["hss_levels"] = *req.HSSLevels
	}
	return body
}

// otaImagePairText returns the text fields of a key pair under their names on
// the wire, nil where req leaves them out.
func otaImagePairText(req *transport.OTAImageKeyRequest) map[string]*string {
	return map[string]*string{
		"post_quantum_backend": req.PostQuantumBackend,
		"lms_type":             req.LMSType,
		"lmots_type":           req.LMOTSType,
	}
}

// otaImageKeyQuery returns the query of an export request, which has no body:
// the fields that are set, under the names of the body's fields.
func otaImageKeyQuery(req *transport.OTAImageKeyRequest) string {
	query := url.Values{}
	if req.Backend != "" {
		query.Set("backend", req.Backend)
	}
	if req.Algorithm != "" {
		query.Set("algorithm", req.Algorithm)
	}
	for name, value := range otaImagePairText(req) {
		if value != nil {
			query.Set(name, *value)
		}
	}
	if req.HSSLevels != nil {
		query.Set("hss_levels", strconv.FormatUint(uint64(*req.HSSLevels), 10))
	}
	if len(query) == 0 {
		return ""
	}
	return "?" + query.Encode()
}

// CreateOTAImageKey creates the ES256 OTA image-signing key of one
// trusted-firmware board.
func (t *Transport) CreateOTAImageKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.GenerateKeyResponse, error) {
	if err := otapair.CheckKeyRequest(req); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/api/v1/ota-image-keys/%s", url.PathEscape(req.BoardID))
	body := otaImageKeyBody(req)

	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}

	var resp transport.GenerateKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// RotateOTAImageKey creates the next version of a board's OTA image-signing
// key and makes it current.
func (t *Transport) RotateOTAImageKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.RotateKeyResponse, error) {
	if err := otapair.CheckKeyRequest(req); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/api/v1/ota-image-keys/%s/rotate", url.PathEscape(req.BoardID))
	body := otaImageKeyBody(req)

	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}

	var resp transport.RotateKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// ExportOTAImagePublicKey returns the public half of a board's current OTA
// image-signing key: GET /api/v1/ota-image-keys/{board}/public-key.
func (t *Transport) ExportOTAImagePublicKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.OTAImagePublicKeyResponse, error) {
	return otapair.Export(ctx, req, t.exportOTAImagePublicKey)
}

// exportOTAImagePublicKey sends an export request and returns the answer as it
// is.
func (t *Transport) exportOTAImagePublicKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.OTAImagePublicKeyResponse, error) {
	path := fmt.Sprintf("/api/v1/ota-image-keys/%s/public-key", url.PathEscape(req.BoardID)) + otaImageKeyQuery(req)

	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.OTAImagePublicKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// SignOTAImage signs an OTA image with the current version of its board's
// key, which the response's KeyVersion names.
func (t *Transport) SignOTAImage(ctx context.Context, req *transport.OTAImageSignRequest) (*transport.OTAImageSignResponse, error) {
	return otapair.Sign(ctx, req, t.exportOTAImagePublicKey, t.signOTAImage)
}

// signOTAImage sends a sign request and returns the answer as it is.
func (t *Transport) signOTAImage(ctx context.Context, req *transport.OTAImageSignRequest) (*transport.OTAImageSignResponse, error) {
	path := fmt.Sprintf("/api/v1/ota-image-keys/%s/sign", url.PathEscape(req.BoardID))
	body := map[string]interface{}{
		"backend":        req.Backend,
		"data":           req.Data,
		"data_is_digest": req.DataIsDigest,
	}
	if req.PostQuantumData != nil {
		body["post_quantum_data"] = req.PostQuantumData
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}

	var resp transport.OTAImageSignResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GetImportParameters gets the parameters needed to import a key.
func (t *Transport) GetImportParameters(ctx context.Context, req *transport.GetImportParametersRequest) (*transport.GetImportParametersResponse, error) {
	// The REST body and its response spell the ceremony's fields differently
	// from the transport contract; see pkg/api/rest/wire_byok.go.
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/keys/import-params", wire.NewGetImportParametersRequest(req))
	if err != nil {
		return nil, err
	}

	var resp wire.GetImportParametersResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return resp.Transport()
}

// WrapKey wraps key material for secure transport.
func (t *Transport) WrapKey(ctx context.Context, req *transport.WrapKeyRequest) (*transport.WrapKeyResponse, error) {
	body, err := wire.NewWrapKeyRequest(req)
	if err != nil {
		return nil, err
	}
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/keys/wrap", body)
	if err != nil {
		return nil, err
	}

	var resp wire.WrapKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return resp.Transport(), nil
}

// UnwrapKey unwraps key material.
func (t *Transport) UnwrapKey(ctx context.Context, req *transport.UnwrapKeyRequest) (*transport.UnwrapKeyResponse, error) {
	body, err := wire.NewUnwrapKeyRequest(req)
	if err != nil {
		return nil, err
	}
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/keys/unwrap", body)
	if err != nil {
		return nil, err
	}

	var resp transport.UnwrapKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// WrapKeyByID wraps a key using another key, both identified by their IDs.
func (t *Transport) WrapKeyByID(ctx context.Context, req *transport.WrapKeyByIDRequest) (*transport.WrapKeyByIDResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/keys/wrap-by-id", req)
	if err != nil {
		return nil, err
	}

	var resp transport.WrapKeyByIDResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// UnwrapKeyByID unwraps key material and imports it as a new key.
func (t *Transport) UnwrapKeyByID(ctx context.Context, req *transport.UnwrapKeyByIDRequest) (*transport.UnwrapKeyByIDResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/keys/unwrap-by-id", req)
	if err != nil {
		return nil, err
	}

	var resp transport.UnwrapKeyByIDResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// ExportKeyMaterial exports raw symmetric key material.
func (t *Transport) ExportKeyMaterial(ctx context.Context, req *transport.ExportKeyMaterialRequest) (*transport.ExportKeyMaterialResponse, error) {
	path := fmt.Sprintf("/api/v1/keys/%s/export-material?backend=%s", url.PathEscape(req.KeyID), url.QueryEscape(req.Backend))

	data, err := t.doRawRequest(ctx, http.MethodPost, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.ExportKeyMaterialResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// DeriveKey derives a key using the specified algorithm and parameters.
func (t *Transport) DeriveKey(ctx context.Context, req *transport.DeriveKeyRequest) (*transport.DeriveKeyResponse, error) {
	path := fmt.Sprintf("/api/v1/keys/derive?backend=%s", url.QueryEscape(req.Backend))
	body := map[string]interface{}{
		"algorithm":  req.Algorithm,
		"key_length": req.KeyLength,
	}
	if req.KeyID != "" {
		body["key_id"] = req.KeyID
	}
	if len(req.InputKeyMaterial) > 0 {
		body["input_key_material"] = req.InputKeyMaterial
	}
	if len(req.Salt) > 0 {
		body["salt"] = req.Salt
	}
	if len(req.Info) > 0 {
		body["info"] = req.Info
	}
	if len(req.PeerPublicKey) > 0 {
		body["peer_public_key"] = req.PeerPublicKey
	}
	if req.Hash != "" {
		body["hash"] = req.Hash
	}
	if req.Iterations > 0 {
		body["iterations"] = req.Iterations
	}
	if req.PRF != "" {
		body["prf"] = req.PRF
	}
	if len(req.Label) > 0 {
		body["label"] = req.Label
	}
	if len(req.Context) > 0 {
		body["context"] = req.Context
	}
	if req.Counter > 0 {
		body["counter"] = req.Counter
	}
	if req.UseCofactor {
		body["use_cofactor"] = req.UseCofactor
	}
	if req.StoreResult {
		body["store_result"] = req.StoreResult
	}
	if req.DerivedKeyID != "" {
		body["derived_key_id"] = req.DerivedKeyID
	}
	if req.DerivedKeyType != "" {
		body["derived_key_type"] = req.DerivedKeyType
	}

	if req.KeyVersion != 0 {
		body["key_version"] = req.KeyVersion
	}
	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}

	var resp transport.DeriveKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// DeriveKeyECDH performs ECDH key agreement and derives a key using a KDF.
func (t *Transport) DeriveKeyECDH(ctx context.Context, req *transport.DeriveKeyECDHRequest) (*transport.DeriveKeyECDHResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/keys/derive-ecdh", req)
	if err != nil {
		return nil, err
	}

	var resp transport.DeriveKeyECDHResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// CopyKey copies a key from one backend to another.
func (t *Transport) CopyKey(ctx context.Context, req *transport.CopyKeyRequest) (*transport.CopyKeyResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/keys/copy", req)
	if err != nil {
		return nil, err
	}

	var resp transport.CopyKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// ListCertificates lists all certificates in the specified backend.
func (t *Transport) ListCertificates(ctx context.Context, backend string, opts ...transport.ListOption) (*transport.ListCertificatesResponse, error) {
	path := fmt.Sprintf("/api/v1/certs?backend=%s", url.QueryEscape(backend))
	path = transport.AppendPaginationQuery(path, transport.BuildPageRequest(opts...), true)

	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.ListCertificatesResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// SaveCertificateChain saves a certificate chain for a key.
func (t *Transport) SaveCertificateChain(ctx context.Context, req *transport.SaveCertificateChainRequest) error {
	path := fmt.Sprintf("/api/v1/certs/%s/chain?backend=%s", url.PathEscape(req.KeyID), url.QueryEscape(req.Backend))

	_, err := t.doRawRequest(ctx, http.MethodPost, path, wire.NewSaveCertChainRequest(req))
	return err
}

// GetCertificateChain returns the certificate chain for a key.
func (t *Transport) GetCertificateChain(ctx context.Context, backend, keyID string) (*transport.GetCertificateChainResponse, error) {
	path := fmt.Sprintf("/api/v1/certs/%s/chain?backend=%s", url.PathEscape(keyID), url.QueryEscape(backend))

	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp wire.GetCertChainResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return resp.Transport(), nil
}

// GetTLSCertificate returns the TLS certificate bundle for a key.
func (t *Transport) GetTLSCertificate(ctx context.Context, backend, keyID string) (*transport.GetTLSCertificateResponse, error) {
	path := fmt.Sprintf("/api/v1/tls/%s?backend=%s", url.PathEscape(keyID), url.QueryEscape(backend))

	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.GetTLSCertificateResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// Seal seals data using the backend's sealing mechanism.
func (t *Transport) Seal(ctx context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/seal", req)
	if err != nil {
		return nil, err
	}

	var resp transport.SealResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// Unseal unseals previously sealed data.
func (t *Transport) Unseal(ctx context.Context, req *transport.UnsealRequest) (*transport.UnsealResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/unseal", req)
	if err != nil {
		return nil, err
	}

	var resp transport.UnsealResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// CanSeal checks if the backend supports sealing operations.
func (t *Transport) CanSeal(ctx context.Context, backend string) (*transport.CanSealResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/seal/capability?backend=%s", url.QueryEscape(backend))
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.CanSealResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// AttestKey requests key attestation from a backend.
func (t *Transport) AttestKey(ctx context.Context, req *transport.AttestKeyRequest) (*transport.AttestKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/attest", req)
	if err != nil {
		return nil, err
	}

	var resp transport.AttestKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// BeginRegistration begins a WebAuthn registration flow.
// Requires the server to have WebAuthn enabled. It returns the JSON-marshaled
// WebAuthn options together with an opaque session ID; the caller drives an
// authenticator with the options and echoes the session ID back to
// FinishRegistration. This is the lossless SDK ceremony that mirrors the
// browser ceremony served by pkg/webauthn/http.
func (t *Transport) BeginRegistration(ctx context.Context, req *transport.BeginRegistrationRequest) (*transport.BeginRegistrationResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/webauthn/sdk/registration/begin", req)
	if err != nil {
		return nil, err
	}

	var resp transport.BeginRegistrationResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// FinishRegistration completes a WebAuthn registration flow.
// Requires the server to have WebAuthn enabled. The request carries the session
// ID from BeginRegistration and the authenticator attestation as WebAuthn
// PublicKeyCredential JSON.
func (t *Transport) FinishRegistration(ctx context.Context, req *transport.FinishRegistrationRequest) (*transport.FinishRegistrationResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/webauthn/sdk/registration/finish", req)
	if err != nil {
		return nil, err
	}

	var resp transport.FinishRegistrationResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// BeginAuthentication begins a WebAuthn authentication (login) flow.
// Requires the server to have WebAuthn enabled. It returns the JSON-marshaled
// WebAuthn assertion options together with an opaque session ID; the caller
// drives an authenticator with the options and echoes the session ID back to
// FinishAuthentication. This is the lossless SDK ceremony that mirrors the
// browser ceremony served by pkg/webauthn/http, symmetric to BeginRegistration.
func (t *Transport) BeginAuthentication(ctx context.Context, req *transport.BeginAuthenticationRequest) (*transport.BeginAuthenticationResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/webauthn/sdk/authentication/begin", req)
	if err != nil {
		return nil, err
	}

	var resp transport.BeginAuthenticationResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// FinishAuthentication completes a WebAuthn authentication (login) flow.
// Requires the server to have WebAuthn enabled. The request carries the session
// ID from BeginAuthentication and the authenticator assertion as WebAuthn
// PublicKeyCredential JSON.
func (t *Transport) FinishAuthentication(ctx context.Context, req *transport.FinishAuthenticationRequest) (*transport.FinishAuthenticationResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/webauthn/sdk/authentication/finish", req)
	if err != nil {
		return nil, err
	}

	var resp transport.FinishAuthenticationResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// Invitation redemption (go-xkms#1294 part B). Every route is public,
// mirroring the server's own /api/v1/invites/{tenant_id}/{token}... surface
// (pkg/api/rest/handlers_invite.go) byte-for-byte — the QUIC transport
// reaches the same REST HTTP handlers over HTTP/3.

// GetInvite resolves a still-usable invitation's metadata without consuming it.
func (t *Transport) GetInvite(ctx context.Context, req *transport.GetInviteRequest) (*transport.GetInviteResponse, error) {
	path := "/api/v1/invites/" + url.PathEscape(req.TenantID) + "/" + url.PathEscape(req.Token)
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	var resp transport.GetInviteResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// BeginInviteRegistration opens the invite-authorized WebAuthn registration ceremony.
func (t *Transport) BeginInviteRegistration(ctx context.Context, req *transport.BeginInviteRegistrationRequest) (*transport.BeginInviteRegistrationResponse, error) {
	path := "/api/v1/invites/" + url.PathEscape(req.TenantID) + "/" + url.PathEscape(req.Token) + "/fido2/begin"
	data, err := t.doRawRequest(ctx, http.MethodPost, path, nil)
	if err != nil {
		return nil, err
	}
	var resp transport.BeginInviteRegistrationResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// FinishInviteRegistration completes the invite-authorized WebAuthn registration ceremony.
func (t *Transport) FinishInviteRegistration(ctx context.Context, req *transport.FinishInviteRegistrationRequest) (*transport.FinishInviteRegistrationResponse, error) {
	path := "/api/v1/invites/" + url.PathEscape(req.TenantID) + "/" + url.PathEscape(req.Token) + "/fido2/finish"
	body := map[string]string{
		"session_id":       req.SessionID,
		"attestation_json": req.AttestationJSON,
	}
	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}
	var resp transport.FinishInviteRegistrationResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// ActivateInvitePIV activates the account by verifying a presented PIV certificate.
func (t *Transport) ActivateInvitePIV(ctx context.Context, req *transport.ActivateInvitePIVRequest) (*transport.ActivateInvitePIVResponse, error) {
	path := "/api/v1/invites/" + url.PathEscape(req.TenantID) + "/" + url.PathEscape(req.Token) + "/piv/activate"
	body := map[string]string{"cert_pem": req.CertPEM}
	data, err := t.doRawRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}
	var resp transport.ActivateInvitePIVResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// CA Operations

// GetCABundle retrieves the CA certificate bundle.
func (t *Transport) GetCABundle(ctx context.Context, req *transport.GetCABundleRequest) (*transport.GetCABundleResponse, error) {
	path := "/api/v1/ca/bundle"
	params := url.Values{}
	if req.StoreType != "" {
		params.Set("store_type", req.StoreType)
	}
	if req.Algorithm != "" {
		params.Set("algorithm", req.Algorithm)
	}
	if req.TenantID != "" {
		params.Set("tenant_id", req.TenantID)
	}
	if len(params) > 0 {
		path += "?" + params.Encode()
	}

	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.GetCABundleResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GetCACertificate retrieves the CA certificate.
func (t *Transport) GetCACertificate(ctx context.Context, req *transport.GetCACertificateRequest) (*transport.GetCACertificateResponse, error) {
	path := "/api/v1/ca/certificate"
	params := url.Values{}
	if req.Identity != "" {
		params.Set("identity", req.Identity)
	}
	if req.TenantID != "" {
		params.Set("tenant_id", req.TenantID)
	}
	if len(params) > 0 {
		path += "?" + params.Encode()
	}

	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.GetCACertificateResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// SignCSR signs a certificate signing request.
func (t *Transport) SignCSR(ctx context.Context, req *transport.SignCSRRequest) (*transport.SignCSRResponse, error) {
	body := map[string]interface{}{
		"csr_pem": req.CSRPEM,
	}
	if req.Profile != "" {
		body["profile"] = req.Profile
	}
	if req.ValidityDays > 0 {
		body["validity_days"] = req.ValidityDays
	}
	if req.TenantID != "" {
		body["tenant_id"] = req.TenantID
	}
	if req.SPIFFEKind != "" {
		body["spiffe_kind"] = req.SPIFFEKind
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/ca/sign-csr", body)
	if err != nil {
		return nil, err
	}

	var resp transport.SignCSRResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// IssueCertificate issues a new certificate.
func (t *Transport) IssueCertificate(ctx context.Context, req *transport.IssueCertificateRequest) (*transport.IssueCertificateResponse, error) {
	body := map[string]interface{}{
		"common_name": req.CommonName,
		"profile":     req.Profile,
	}
	if req.Organization != "" {
		body["organization"] = req.Organization
	}
	if len(req.SANs) > 0 {
		body["sans"] = req.SANs
	}
	if req.ValidityDays > 0 {
		body["validity_days"] = req.ValidityDays
	}
	if req.Algorithm != "" {
		body["algorithm"] = req.Algorithm
	}
	if req.TenantID != "" {
		body["tenant_id"] = req.TenantID
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/ca/issue", body)
	if err != nil {
		return nil, err
	}

	var resp transport.IssueCertificateResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// RevokeCertificate revokes a certificate.
func (t *Transport) RevokeCertificate(ctx context.Context, req *transport.RevokeCertificateRequest) (*transport.RevokeCertificateResponse, error) {
	body := map[string]interface{}{
		"serial_number": req.SerialNumber,
		"reason":        req.Reason,
	}
	if req.TenantID != "" {
		body["tenant_id"] = req.TenantID
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/ca/revoke", body)
	if err != nil {
		return nil, err
	}

	var resp transport.RevokeCertificateResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GenerateCRL generates a certificate revocation list.
func (t *Transport) GenerateCRL(ctx context.Context, req *transport.GenerateCRLRequest) (*transport.GenerateCRLResponse, error) {
	var body map[string]interface{}
	if req.TenantID != "" {
		body = map[string]interface{}{
			"tenant_id": req.TenantID,
		}
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/ca/crl", body)
	if err != nil {
		return nil, err
	}

	var resp transport.GenerateCRLResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// OfflineSigningRequests lists the signing requests of the children of an
// offline root still waiting for their certificate
// (GET /api/v1/ca/offline/requests), gated on certs:read.
func (t *Transport) OfflineSigningRequests(ctx context.Context, _ *transport.OfflineSigningRequestsRequest) (*transport.OfflineSigningRequestsResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodGet, "/api/v1/ca/offline/requests", nil)
	if err != nil {
		return nil, err
	}
	var resp transport.OfflineSigningRequestsResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse offline signing requests response", Err: err}
	}
	return &resp, nil
}

// ImportIssuedCA imports one CA certificate the offline root signed
// (POST /api/v1/ca/offline/import), gated on certs:issue.
func (t *Transport) ImportIssuedCA(ctx context.Context, req *transport.ImportIssuedCARequest) (*transport.ImportIssuedCAResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is required", transport.ErrInvalidRequest)
	}
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/ca/offline/import", req)
	if err != nil {
		return nil, err
	}
	var resp transport.ImportIssuedCAResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse import issued CA response", Err: err}
	}
	return &resp, nil
}

// IsRevoked checks if a certificate is revoked.
func (t *Transport) IsRevoked(ctx context.Context, req *transport.IsRevokedRequest) (*transport.IsRevokedResponse, error) {
	path := fmt.Sprintf("/api/v1/ca/revoked/%s", url.PathEscape(req.SerialNumber))
	if req.TenantID != "" {
		path += "?tenant_id=" + url.QueryEscape(req.TenantID)
	}

	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.IsRevokedResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// TCG CA Operations

// IssueAKCertificate issues an Attestation Key certificate.
func (t *Transport) IssueAKCertificate(ctx context.Context, req *transport.IssueAKCertificateRequest) (*transport.IssueAKCertificateResponse, error) {
	body := map[string]interface{}{
		"common_name": req.CommonName,
		"public_key":  req.PublicKey,
	}
	if req.Organization != "" {
		body["organization"] = req.Organization
	}
	if req.TenantID != "" {
		body["tenant_id"] = req.TenantID
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/ca/tcg/ak", body)
	if err != nil {
		return nil, err
	}

	var resp transport.IssueAKCertificateResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// SignTCGCSR signs a TCG-CSR-IDEVID for device identity enrollment.
func (t *Transport) SignTCGCSR(ctx context.Context, req *transport.SignTCGCSRRequest) (*transport.SignTCGCSRResponse, error) {
	body := map[string]interface{}{
		"common_name": req.CommonName,
		"tcg_csr":     req.TCGCSR,
	}
	if req.Organization != "" {
		body["organization"] = req.Organization
	}
	if req.TenantID != "" {
		body["tenant_id"] = req.TenantID
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/ca/tcg/sign-csr", body)
	if err != nil {
		return nil, err
	}

	var resp transport.SignTCGCSRResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// EnrollDevice performs complete TCG device enrollment.
func (t *Transport) EnrollDevice(ctx context.Context, req *transport.EnrollDeviceRequest) (*transport.EnrollDeviceResponse, error) {
	body := map[string]interface{}{
		"common_name": req.CommonName,
		"packed_csr":  req.PackedCSR,
	}
	if req.Organization != "" {
		body["organization"] = req.Organization
	}
	if req.TenantID != "" {
		body["tenant_id"] = req.TenantID
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/ca/tcg/enroll", body)
	if err != nil {
		return nil, err
	}

	var resp transport.EnrollDeviceResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// CompleteDeviceEnrollment presents the activated secret for a pending
// enrollment and returns the IAK and IDevID certificates.
func (t *Transport) CompleteDeviceEnrollment(ctx context.Context, req *transport.CompleteDeviceEnrollmentRequest) (*transport.CompleteDeviceEnrollmentResponse, error) {
	body := map[string]interface{}{
		"enrollment_id":    req.EnrollmentID,
		"activated_secret": req.ActivatedSecret,
	}
	if req.TenantID != "" {
		body["tenant_id"] = req.TenantID
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/ca/tcg/enroll/complete", body)
	if err != nil {
		return nil, err
	}

	var resp transport.CompleteDeviceEnrollmentResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// IssueLAKCertificate issues a Local Attestation Key certificate in the
// WebAuthn Level 2 section 8.3.1 profile (go-xkms#715).
func (t *Transport) IssueLAKCertificate(ctx context.Context, req *transport.IssueLAKCertificateRequest) (*transport.IssueLAKCertificateResponse, error) {
	body := map[string]interface{}{
		"tpm_manufacturer":     req.TPMManufacturer,
		"tpm_model":            req.TPMModel,
		"tpm_firmware_version": req.TPMFirmwareVersion,
		"iak_certificate_der":  req.IAKCertificateDER,
		"certify_info":         req.CertifyInfo,
		"signature":            req.Signature,
		"signature_algorithm":  req.SignatureAlgorithm,
		"lak_public_area":      req.LAKPublicArea,
		"nonce":                req.Nonce,
	}
	if req.TenantID != "" {
		body["tenant_id"] = req.TenantID
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/ca/tcg/lak", body)
	if err != nil {
		return nil, err
	}

	var resp transport.IssueLAKCertificateResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// PIV Operations

// ListPIVSlots returns the list of PIV slots and their status.
func (t *Transport) ListPIVSlots(ctx context.Context, req *transport.ListPIVSlotsRequest) (*transport.ListPIVSlotsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/piv/slots?backend=%s", url.QueryEscape(req.Backend))
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.ListPIVSlotsResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GetPIVCertificate retrieves the certificate stored in a specific PIV slot.
func (t *Transport) GetPIVCertificate(ctx context.Context, req *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/piv/slots/%s/certificate?backend=%s&format=%s",
		url.PathEscape(req.Slot), url.QueryEscape(req.Backend), url.QueryEscape(req.Format))
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.GetPIVCertificateResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// StorePIVCertificate stores a certificate into a specific PIV slot.
func (t *Transport) StorePIVCertificate(ctx context.Context, req *transport.StorePIVCertificateRequest) error {
	if !t.connected {
		return ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/piv/slots/%s/certificate", url.PathEscape(req.Slot))
	_, err := t.doRawRequest(ctx, http.MethodPost, path, req)
	return err
}

// DeletePIVCertificate removes the certificate from a specific PIV slot.
func (t *Transport) DeletePIVCertificate(ctx context.Context, req *transport.DeletePIVCertificateRequest) error {
	if !t.connected {
		return ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/piv/slots/%s/certificate?backend=%s",
		url.PathEscape(req.Slot), url.QueryEscape(req.Backend))
	_, err := t.doRawRequest(ctx, http.MethodDelete, path, nil)
	return err
}

// GeneratePIVKey generates a new key pair in a specific PIV slot.
func (t *Transport) GeneratePIVKey(ctx context.Context, req *transport.GeneratePIVKeyRequest) (*transport.GeneratePIVKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/piv/slots/%s/generate", url.PathEscape(req.Slot))
	data, err := t.doRawRequest(ctx, http.MethodPost, path, req)
	if err != nil {
		return nil, err
	}

	var resp transport.GeneratePIVKeyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// ImportPIVCertificate imports an externally issued certificate into a PIV slot.
func (t *Transport) ImportPIVCertificate(ctx context.Context, req *transport.StorePIVCertificateRequest) error {
	if !t.connected {
		return ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/piv/slots/%s/import", url.PathEscape(req.Slot))
	_, err := t.doRawRequest(ctx, http.MethodPost, path, req)
	return err
}

// ExportPIVCertificate exports the certificate from a PIV slot.
func (t *Transport) ExportPIVCertificate(ctx context.Context, req *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/piv/slots/%s/export?backend=%s&format=%s",
		url.PathEscape(req.Slot), url.QueryEscape(req.Backend), url.QueryEscape(req.Format))
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.GetPIVCertificateResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GeneratePIVCSR generates a Certificate Signing Request for a key in a PIV slot.
func (t *Transport) GeneratePIVCSR(ctx context.Context, req *transport.GeneratePIVCSRRequest) (*transport.GeneratePIVCSRResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/piv/slots/%s/csr", url.PathEscape(req.Slot))
	data, err := t.doRawRequest(ctx, http.MethodPost, path, req)
	if err != nil {
		return nil, err
	}

	var resp transport.GeneratePIVCSRResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// Barrier Operations

// BootstrapListenerKeys returns the running trust-bootstrap listener's
// public static keys.
func (t *Transport) BootstrapListenerKeys(ctx context.Context) (*transport.BootstrapListenerKeysResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	data, err := t.doRawRequest(ctx, http.MethodGet, "/api/v1/bootstrap/keys", nil)
	if err != nil {
		return nil, err
	}

	var resp transport.BootstrapListenerKeysResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// PIN Operations

// SetSOPIN sets the Security Officer PIN.
func (t *Transport) SetSOPIN(ctx context.Context, req *transport.SetSOPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	_, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/pin/so/set", req)
	return err
}

// SetUserPIN sets the user PIN. Requires SO PIN authorization.
func (t *Transport) SetUserPIN(ctx context.Context, req *transport.SetUserPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	_, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/pin/user/set", req)
	return err
}

// ChangeSOPIN changes the Security Officer PIN.
func (t *Transport) ChangeSOPIN(ctx context.Context, req *transport.ChangeSOPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	_, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/pin/so/change", req)
	return err
}

// ChangeUserPIN changes the user PIN.
func (t *Transport) ChangeUserPIN(ctx context.Context, req *transport.ChangeUserPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	_, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/pin/user/change", req)
	return err
}

// VerifySOPIN verifies the Security Officer PIN.
func (t *Transport) VerifySOPIN(ctx context.Context, req *transport.VerifySOPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	// The handler reads the PIN from "pin" (rest.VerifyPINRequest), not
	// from the request type's so_pin.
	_, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/pin/so/verify", verifyPINBody{PIN: req.SOPIN})
	return err
}

// VerifyUserPIN verifies the user PIN.
func (t *Transport) VerifyUserPIN(ctx context.Context, req *transport.VerifyUserPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	_, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/pin/user/verify", verifyPINBody{PIN: req.UserPIN})
	return err
}

// verifyPINBody is the body of the REST PIN verify routes
// (rest.VerifyPINRequest): one "pin" field for the SO and user PIN alike.
type verifyPINBody struct {
	PIN string `json:"pin"`
}

// GetLockoutStatus returns the current PIN lockout status.
func (t *Transport) GetLockoutStatus(ctx context.Context) (*transport.LockoutStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	data, err := t.doRawRequest(ctx, http.MethodGet, "/api/v1/pin/lockout", nil)
	if err != nil {
		return nil, err
	}

	var resp transport.LockoutStatusResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// ResetLockout resets the PIN lockout counter using SO PIN authorization.
func (t *Transport) ResetLockout(ctx context.Context, req *transport.ResetLockoutRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	_, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/pin/lockout/reset", req)
	return err
}

// Password Store Operations

// PasswordAdd adds a new static password.
//
// The trailing slash matters: pkg/api/rest/routes.go registers the entries
// collection root as "/passwords/" (POST add, GET list), the path the REST
// transport sends. "/api/v1/passwords" matches no route.
func (t *Transport) PasswordAdd(ctx context.Context, req *transport.PasswordAddRequest) (*transport.PasswordAddResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/passwords/", req)
	if err != nil {
		return nil, err
	}

	var resp transport.PasswordAddResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// PasswordGet retrieves a password entry.
func (t *Transport) PasswordGet(ctx context.Context, req *transport.PasswordGetRequest) (*transport.PasswordGetResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/passwords/%s", url.PathEscape(req.ID))
	params := url.Values{}
	if req.TenantID != "" {
		params.Set("tenant_id", req.TenantID)
	}
	if len(params) > 0 {
		path += "?" + params.Encode()
	}

	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.PasswordGetResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// PasswordList lists password entries.
func (t *Transport) PasswordList(ctx context.Context, req *transport.PasswordListRequest) (*transport.PasswordListResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	path := "/api/v1/passwords/"
	params := url.Values{}
	if req != nil {
		if req.FolderPath != "" {
			params.Set("folder_path", req.FolderPath)
		}
		if req.TenantID != "" {
			params.Set("tenant_id", req.TenantID)
		}
		if req.Scope != "" {
			params.Set("scope", req.Scope)
		}
	}
	if len(params) > 0 {
		path += "?" + params.Encode()
	}

	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.PasswordListResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// PasswordUpdate updates a password entry.
func (t *Transport) PasswordUpdate(ctx context.Context, req *transport.PasswordUpdateRequest) error {
	if !t.connected {
		return ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/passwords/%s", url.PathEscape(req.ID))
	_, err := t.doRawRequest(ctx, http.MethodPut, path, req)
	return err
}

// PasswordDelete deletes a password entry.
func (t *Transport) PasswordDelete(ctx context.Context, req *transport.PasswordDeleteRequest) error {
	if !t.connected {
		return ErrNotConnected
	}

	path := fmt.Sprintf("/api/v1/passwords/%s", url.PathEscape(req.ID))
	if req.TenantID != "" {
		path += "?tenant_id=" + url.QueryEscape(req.TenantID)
	}
	_, err := t.doRawRequest(ctx, http.MethodDelete, path, nil)
	return err
}

// PasswordStoreUnlock unlocks the password store.
func (t *Transport) PasswordStoreUnlock(ctx context.Context, req *transport.PasswordStoreUnlockRequest) error {
	if !t.connected {
		return ErrNotConnected
	}

	_, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/password-vault/unlock", req)
	return err
}

// PasswordStoreLock locks the password store.
func (t *Transport) PasswordStoreLock(ctx context.Context) error {
	if !t.connected {
		return ErrNotConnected
	}

	_, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/password-vault/lock", nil)
	return err
}

// PasswordStoreStatus returns the password store status.
func (t *Transport) PasswordStoreStatus(ctx context.Context) (*transport.PasswordStoreStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	data, err := t.doRawRequest(ctx, http.MethodGet, "/api/v1/password-vault/session", nil)
	if err != nil {
		return nil, err
	}

	var resp transport.PasswordStoreStatusResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// PasswordStoreSetAccessMode sets the password store access mode.
func (t *Transport) PasswordStoreSetAccessMode(ctx context.Context, req *transport.PasswordStoreSetAccessModeRequest) error {
	if !t.connected {
		return ErrNotConnected
	}

	_, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/passwords/access-mode", req)
	return err
}

// PasswordGenerate generates a random password.
func (t *Transport) PasswordGenerate(ctx context.Context, req *transport.PasswordGenerateRequest) (*transport.PasswordGenerateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/passwords/generate", req)
	if err != nil {
		return nil, err
	}

	var resp transport.PasswordGenerateResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// Personal-vault operations are served by wire.PasswordVaultClient, shared
// with the REST transport, over the REST routes.

// PasswordVaultStatus describes the caller's personal vault.
func (t *Transport) PasswordVaultStatus(ctx context.Context) (*transport.PasswordVaultStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.PasswordVaultClient{Do: t.doRawRequest}.PasswordVaultStatus(ctx)
}

// PasswordVaultEnroll enrolls a passphrase or passkey on the caller's vault.
func (t *Transport) PasswordVaultEnroll(ctx context.Context, req *transport.PasswordVaultEnrollRequest) (*transport.PasswordVaultEnrollResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.PasswordVaultClient{Do: t.doRawRequest}.PasswordVaultEnroll(ctx, req)
}

// PasswordVaultRotate replaces the secret of one of the caller's factors.
func (t *Transport) PasswordVaultRotate(ctx context.Context, req *transport.PasswordVaultRotateRequest) (*transport.PasswordVaultEnrollResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.PasswordVaultClient{Do: t.doRawRequest}.PasswordVaultRotate(ctx, req)
}

// PasswordVaultRemoveFactor removes one of the caller's factors.
func (t *Transport) PasswordVaultRemoveFactor(ctx context.Context, req *transport.PasswordVaultRemoveFactorRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return wire.PasswordVaultClient{Do: t.doRawRequest}.PasswordVaultRemoveFactor(ctx, req)
}

// PasswordVaultRecover uses the caller's recovery code to enroll a new factor.
func (t *Transport) PasswordVaultRecover(ctx context.Context, req *transport.PasswordVaultRecoverRequest) (*transport.PasswordVaultEnrollResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.PasswordVaultClient{Do: t.doRawRequest}.PasswordVaultRecover(ctx, req)
}

// SealStorePut stores a secret in the platform-sealed store.
func (t *Transport) SealStorePut(ctx context.Context, req *transport.SealStorePutRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	path := fmt.Sprintf("/api/v1/platform/secrets/%s", url.PathEscape(req.Name))
	_, err := t.doRawRequest(ctx, http.MethodPut, path, req)
	return err
}

// SealStoreGet retrieves a secret from the platform-sealed store.
func (t *Transport) SealStoreGet(ctx context.Context, req *transport.SealStoreGetRequest) (*transport.SealStoreGetResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	path := fmt.Sprintf("/api/v1/platform/secrets/%s", url.PathEscape(req.Name))
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.SealStoreGetResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// SealStoreDelete deletes a secret from the platform-sealed store.
func (t *Transport) SealStoreDelete(ctx context.Context, req *transport.SealStoreDeleteRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	path := fmt.Sprintf("/api/v1/platform/secrets/%s", url.PathEscape(req.Name))
	_, err := t.doRawRequest(ctx, http.MethodDelete, path, nil)
	return err
}

// SealStoreList lists all stored secret names in the platform-sealed store.
func (t *Transport) SealStoreList(ctx context.Context) (*transport.SealStoreListResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	data, err := t.doRawRequest(ctx, http.MethodGet, "/api/v1/platform/secrets", nil)
	if err != nil {
		return nil, err
	}

	var resp transport.SealStoreListResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// SealStoreReseal reseals a secret with the current platform sealing key.
func (t *Transport) SealStoreReseal(ctx context.Context, req *transport.SealStoreResealRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	path := fmt.Sprintf("/api/v1/platform/secrets/%s/reseal", url.PathEscape(req.Name))
	_, err := t.doRawRequest(ctx, http.MethodPost, path, nil)
	return err
}

// SealStoreStatus returns the platform-sealed store status.
func (t *Transport) SealStoreStatus(ctx context.Context) (*transport.SealStoreStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	data, err := t.doRawRequest(ctx, http.MethodGet, "/api/v1/platform/status", nil)
	if err != nil {
		return nil, err
	}

	var resp transport.SealStoreStatusResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// External key escrow (pkg/escrow) is embedded-only (go-xkms#692): its RBAC
// model is undecided, so Transport does not implement EscrowKey/RecoverKey/
// ListEscrowed/RevokeEscrow at all. transport.EscrowService is no longer
// part of transport.Client — see docs/escrow/architecture.md.

// Key Version Operations
//
// The key-version API is served by wire.KeyVersionClient, shared with the
// REST transport, over the REST routes.

// ListKeyVersions lists a key's versions.
func (t *Transport) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.KeyVersionClient{Do: t.doRawRequest}.ListKeyVersions(ctx, req)
}

// EnableKeyVersion enables a version of a key.
func (t *Transport) EnableKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.KeyVersionClient{Do: t.doRawRequest}.EnableKeyVersion(ctx, req)
}

// DisableKeyVersion disables a version of a key.
func (t *Transport) DisableKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.KeyVersionClient{Do: t.doRawRequest}.DisableKeyVersion(ctx, req)
}

// RetireKeyVersion retires a version of a key.
func (t *Transport) RetireKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.KeyVersionClient{Do: t.doRawRequest}.RetireKeyVersion(ctx, req)
}

// EnableAllKeyVersions enables every disabled version of a key.
func (t *Transport) EnableAllKeyVersions(ctx context.Context, req *transport.AllKeyVersionsRequest) (*transport.AllKeyVersionsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.KeyVersionClient{Do: t.doRawRequest}.EnableAllKeyVersions(ctx, req)
}

// DisableAllKeyVersions disables every non-current version of a key.
func (t *Transport) DisableAllKeyVersions(ctx context.Context, req *transport.AllKeyVersionsRequest) (*transport.AllKeyVersionsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.KeyVersionClient{Do: t.doRawRequest}.DisableAllKeyVersions(ctx, req)
}

// RotateScopeKeys rotates every key of a tenant.
func (t *Transport) RotateScopeKeys(ctx context.Context, req *transport.RotateScopeKeysRequest) (*transport.RotateScopeKeysResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.KeyVersionClient{Do: t.doRawRequest}.RotateScopeKeys(ctx, req)
}

// TPM Policy Operations
//
// The TPM policy API is served by wire.TPMPolicyClient, shared with the
// REST transport, over the REST routes.

// TPMPolicyCreate creates a named TPM policy.
func (t *Transport) TPMPolicyCreate(ctx context.Context, req *transport.TPMPolicyCreateRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMPolicyCreate(ctx, req)
}

// TPMPolicyGet returns a named TPM policy.
func (t *Transport) TPMPolicyGet(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMPolicyGet(ctx, req)
}

// TPMPolicyList returns a tenant's TPM policies.
func (t *Transport) TPMPolicyList(ctx context.Context, req *transport.TPMPolicyListRequest) (*transport.TPMPolicyListResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMPolicyList(ctx, req)
}

// TPMPolicyUpdate re-captures a TPM policy, or updates one branch from
// signed reference values, and re-approves it.
func (t *Transport) TPMPolicyUpdate(ctx context.Context, req *transport.TPMPolicyUpdateRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMPolicyUpdate(ctx, req)
}

// TPMPolicyRevoke withdraws a TPM policy's approval.
func (t *Transport) TPMPolicyRevoke(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMPolicyRevoke(ctx, req)
}

// TPMPolicyVerify compares a TPM policy's PCR values with the live ones.
func (t *Transport) TPMPolicyVerify(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicyVerifyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMPolicyVerify(ctx, req)
}

// TPMPolicyDelete deletes a TPM policy no object is assigned to.
func (t *Transport) TPMPolicyDelete(ctx context.Context, req *transport.TPMPolicyDeleteRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMPolicyDelete(ctx, req)
}

// TPMPolicyObjects lists the objects assigned to a TPM policy.
func (t *Transport) TPMPolicyObjects(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicyObjectsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMPolicyObjects(ctx, req)
}

// TPMPolicySetAutoUnseal sets or clears a TPM policy's auto-unseal mark.
func (t *Transport) TPMPolicySetAutoUnseal(ctx context.Context, req *transport.TPMPolicyAutoUnsealRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMPolicySetAutoUnseal(ctx, req)
}

// TPMPolicySetDescription replaces a TPM policy's description.
func (t *Transport) TPMPolicySetDescription(ctx context.Context, req *transport.TPMPolicyDescriptionRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMPolicySetDescription(ctx, req)
}

// TPMObjectPolicy returns the TPM policy a key or sealed object was created under.
func (t *Transport) TPMObjectPolicy(ctx context.Context, req *transport.TPMObjectPolicyRequest) (*transport.TPMObjectPolicyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMObjectPolicy(ctx, req)
}

// TPMPolicyRotateAuthority rotates a tenant's TPM policy authority.
func (t *Transport) TPMPolicyRotateAuthority(ctx context.Context, req *transport.TPMAuthorityRotateRequest) (*transport.TPMAuthorityRotateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TPMPolicyRotateAuthority(ctx, req)
}

// GetTenantTPMMode returns a tenant's TPM mode.
func (t *Transport) GetTenantTPMMode(ctx context.Context, tenantID string) (*transport.TenantTPMModeResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.GetTenantTPMMode(ctx, tenantID)
}

// SetTenantTPMMode changes a tenant's TPM mode.
func (t *Transport) SetTenantTPMMode(ctx context.Context, req *transport.SetTenantTPMModeRequest) (*transport.TenantTPMModeResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.SetTenantTPMMode(ctx, req)
}

// TenantVTPMStatus reports a tenant's virtual TPM.
func (t *Transport) TenantVTPMStatus(ctx context.Context, tenantID string) (*transport.TenantVTPMStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TenantVTPMStatus(ctx, tenantID)
}

// TenantVTPMStart starts a tenant's virtual TPM.
func (t *Transport) TenantVTPMStart(ctx context.Context, tenantID string) (*transport.TenantVTPMStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TenantVTPMStart(ctx, tenantID)
}

// TenantVTPMStop stops a tenant's virtual TPM.
func (t *Transport) TenantVTPMStop(ctx context.Context, tenantID string) (*transport.TenantVTPMStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TPMPolicyClient{Do: t.doRawRequest}.TenantVTPMStop(ctx, tenantID)
}

// TrustRootList lists the platform trust roots, optionally of one purpose.
func (t *Transport) TrustRootList(ctx context.Context, req *transport.TrustRootListRequest) (*transport.TrustRootListResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TrustRootClient{Do: t.doRawRequest}.TrustRootList(ctx, req)
}

// TrustRootGet returns one platform trust root, its PEM included.
func (t *Transport) TrustRootGet(ctx context.Context, req *transport.TrustRootRequest) (*transport.TrustRoot, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TrustRootClient{Do: t.doRawRequest}.TrustRootGet(ctx, req)
}

// TrustRootImport adds the certificates of a PEM bundle to the trust roots.
func (t *Transport) TrustRootImport(ctx context.Context, req *transport.TrustRootImportRequest) (*transport.TrustRootImportResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TrustRootClient{Do: t.doRawRequest}.TrustRootImport(ctx, req)
}

// TrustRootQuarantine reclassifies a platform trust root as synced.
func (t *Transport) TrustRootQuarantine(ctx context.Context, req *transport.TrustRootRequest) (*transport.TrustRoot, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.TrustRootClient{Do: t.doRawRequest}.TrustRootQuarantine(ctx, req)
}

// TrustRootRemove deletes a platform trust root.
func (t *Transport) TrustRootRemove(ctx context.Context, req *transport.TrustRootRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return wire.TrustRootClient{Do: t.doRawRequest}.TrustRootRemove(ctx, req)
}

// OIDC Credential Operations
//
// The OIDC credential API is served by wire.OIDCCredentialClient, shared
// with the REST transport, over the REST routes.

// OIDCCredentialCreate creates a server-side OIDC credential.
func (t *Transport) OIDCCredentialCreate(ctx context.Context, req *transport.OIDCCredentialCreateRequest) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.OIDCCredentialClient{Do: t.doRawRequest}.OIDCCredentialCreate(ctx, req)
}

// OIDCCredentialImport imports tokens into an OIDC credential.
func (t *Transport) OIDCCredentialImport(ctx context.Context, req *transport.OIDCCredentialImportRequest) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.OIDCCredentialClient{Do: t.doRawRequest}.OIDCCredentialImport(ctx, req)
}

// OIDCCredentialGet returns an OIDC credential's public view.
func (t *Transport) OIDCCredentialGet(ctx context.Context, req *transport.OIDCCredentialRef) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.OIDCCredentialClient{Do: t.doRawRequest}.OIDCCredentialGet(ctx, req)
}

// OIDCCredentialList returns the OIDC credentials of a tenant the caller can see.
func (t *Transport) OIDCCredentialList(ctx context.Context, req *transport.OIDCCredentialListRequest) (*transport.OIDCCredentialListResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.OIDCCredentialClient{Do: t.doRawRequest}.OIDCCredentialList(ctx, req)
}

// OIDCCredentialDelete deletes an OIDC credential.
func (t *Transport) OIDCCredentialDelete(ctx context.Context, req *transport.OIDCCredentialRef) error {
	if !t.connected {
		return ErrNotConnected
	}
	return wire.OIDCCredentialClient{Do: t.doRawRequest}.OIDCCredentialDelete(ctx, req)
}

// OIDCCredentialRefresh refreshes an OIDC credential now.
func (t *Transport) OIDCCredentialRefresh(ctx context.Context, req *transport.OIDCCredentialRef) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.OIDCCredentialClient{Do: t.doRawRequest}.OIDCCredentialRefresh(ctx, req)
}

// OIDCCredentialGetAccessToken returns a current access token of an OIDC credential.
func (t *Transport) OIDCCredentialGetAccessToken(ctx context.Context, req *transport.OIDCCredentialRef) (*transport.OIDCAccessToken, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.OIDCCredentialClient{Do: t.doRawRequest}.OIDCCredentialGetAccessToken(ctx, req)
}

// OIDCCredentialDeviceStart starts a device login for an OIDC credential.
func (t *Transport) OIDCCredentialDeviceStart(ctx context.Context, req *transport.OIDCCredentialRef) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.OIDCCredentialClient{Do: t.doRawRequest}.OIDCCredentialDeviceStart(ctx, req)
}

// OIDCCredentialDevicePoll polls an OIDC credential's device login once.
func (t *Transport) OIDCCredentialDevicePoll(ctx context.Context, req *transport.OIDCCredentialRef) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.OIDCCredentialClient{Do: t.doRawRequest}.OIDCCredentialDevicePoll(ctx, req)
}

// BackupService methods.

// CustodianGroupService methods.

// ShareService methods.

// AuditService methods.

// TenantService methods.

// CreateTenant creates a new tenant. The collection root is only routed with
// its trailing slash; see the REST transport's CreateTenant.
func (t *Transport) CreateTenant(ctx context.Context, req *transport.CreateTenantRequest) (*transport.CreateTenantResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/tenants/", req)
	if err != nil {
		return nil, err
	}

	var resp transport.CreateTenantResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GetTenant retrieves a tenant by ID.
func (t *Transport) GetTenant(ctx context.Context, tenantID string) (*transport.GetTenantResponse, error) {
	path := fmt.Sprintf("/api/v1/tenants/%s", url.PathEscape(tenantID))
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var resp transport.GetTenantResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// ListTenants returns all tenants.
func (t *Transport) ListTenants(ctx context.Context) (*transport.ListTenantsResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodGet, "/api/v1/tenants/", nil)
	if err != nil {
		return nil, err
	}

	var resp transport.ListTenantsResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// DeleteTenant deletes a tenant by ID.
func (t *Transport) DeleteTenant(ctx context.Context, tenantID string) error {
	_, err := t.doRawRequest(ctx, http.MethodDelete, fmt.Sprintf("/api/v1/tenants/%s", url.PathEscape(tenantID)), nil)
	return err
}

// PairDevice pairs req's device into the caller's tenant device registry
// (POST /api/v1/devices), gated on device:pair.
func (t *Transport) PairDevice(ctx context.Context, req *transport.PairDeviceRequest) (*transport.PairDeviceResponse, error) {
	if req == nil {
		return nil, transport.ErrInvalidRequest
	}
	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/devices", req)
	if err != nil {
		return nil, err
	}
	var resp transport.PairDeviceResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse pair device response", Err: err}
	}
	return &resp, nil
}

// RevokeDevice revokes the caller's tenant's device deviceID
// (POST /api/v1/devices/{id}/revoke), gated on device:revoke. An empty
// deviceID is refused here: it names no route.
func (t *Transport) RevokeDevice(ctx context.Context, deviceID string) error {
	if deviceID == "" {
		return fmt.Errorf("%w: device id is required", transport.ErrInvalidRequest)
	}
	_, err := t.doRawRequest(ctx, http.MethodPost, fmt.Sprintf("/api/v1/devices/%s/revoke", url.PathEscape(deviceID)), nil)
	return err
}

// ShareDevice grants subject use of the caller's tenant's device deviceID
// (POST /api/v1/devices/{id}/share), gated on device:share. An empty
// deviceID is refused here: it names no route.
func (t *Transport) ShareDevice(ctx context.Context, deviceID, subject string) error {
	return t.postDeviceShare(ctx, deviceID, subject, "share")
}

// UnshareDevice withdraws subject's use of the caller's tenant's device
// deviceID (POST /api/v1/devices/{id}/unshare), gated on device:share. An
// empty deviceID is refused here: it names no route.
func (t *Transport) UnshareDevice(ctx context.Context, deviceID, subject string) error {
	return t.postDeviceShare(ctx, deviceID, subject, "unshare")
}

// postDeviceShare posts subject to device deviceID's share or unshare route.
func (t *Transport) postDeviceShare(ctx context.Context, deviceID, subject, verb string) error {
	if deviceID == "" {
		return fmt.Errorf("%w: device id is required", transport.ErrInvalidRequest)
	}
	body := map[string]string{"subject": subject}
	_, err := t.doRawRequest(ctx, http.MethodPost, fmt.Sprintf("/api/v1/devices/%s/%s", url.PathEscape(deviceID), verb), body)
	return err
}

// SyncDevices returns the caller's tenant's device records with their shares
// (GET /api/v1/devices), gated on device:sync.
func (t *Transport) SyncDevices(ctx context.Context) (*transport.SyncDevicesResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodGet, "/api/v1/devices", nil)
	if err != nil {
		return nil, err
	}
	var resp transport.SyncDevicesResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse sync devices response", Err: err}
	}
	return &resp, nil
}

// UpdateTenantEntitlements updates a tenant's feature entitlements.
func (t *Transport) UpdateTenantEntitlements(ctx context.Context, req *transport.UpdateTenantEntitlementsRequest) (*transport.UpdateTenantEntitlementsResponse, error) {
	path := fmt.Sprintf("/api/v1/tenants/%s/entitlements", url.PathEscape(req.TenantID))
	data, err := t.doRawRequest(ctx, http.MethodPut, path, req)
	if err != nil {
		return nil, err
	}
	var resp transport.UpdateTenantEntitlementsResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// UpdateTenantQuotas updates a tenant's resource quotas.
func (t *Transport) UpdateTenantQuotas(ctx context.Context, req *transport.UpdateTenantQuotasRequest) (*transport.UpdateTenantQuotasResponse, error) {
	path := fmt.Sprintf("/api/v1/tenants/%s/quotas", url.PathEscape(req.TenantID))
	data, err := t.doRawRequest(ctx, http.MethodPut, path, req)
	if err != nil {
		return nil, err
	}
	var resp transport.UpdateTenantQuotasResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}
	return &resp, nil
}

// Init Ceremony methods.

// Credential Management methods.

// SubmitCredential submits a credential for manual mode.
func (t *Transport) SubmitCredential(ctx context.Context, req *transport.CredentialSubmitRequest) (*transport.CredentialSubmitResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/credentials/submit", req)
	if err != nil {
		return nil, err
	}

	var resp transport.CredentialSubmitResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GetCredentialStrategy returns the configured credential strategy.
func (t *Transport) GetCredentialStrategy(ctx context.Context) (*transport.CredentialStrategyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}

	data, err := t.doRawRequest(ctx, http.MethodGet, "/api/v1/credentials/strategy", nil)
	if err != nil {
		return nil, err
	}

	var resp transport.CredentialStrategyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// ==================== User Operations ====================
//
// The QUIC transport reaches the xkms user API exposed under /api/v1/users,
// matching the REST transport's endpoints byte-for-byte.

// CreateUser creates a new xkms user.
func (t *Transport) CreateUser(ctx context.Context, req *transport.CreateUserRequest) (*transport.GetUserResponse, error) {
	// map[string]any, NOT map[string]string: WithoutEmailLoginKey is a bool and
	// a string-valued map cannot carry it, so the certificate-authenticated
	// admin's exemption was dropped on the wire. The server then saw an empty
	// email with no declaration and refused the request — a create that works
	// over gRPC/unix and fails over this transport (Codex, go-xkms #190).
	body := map[string]any{
		"username":                req.Username,
		"email":                   req.Email,
		"without_email_login_key": req.WithoutEmailLoginKey,
		"display_name":            req.DisplayName,
		"role":                    req.Role,
		"tenant_id":               req.TenantID,
		"invite_ttl_seconds":      req.InviteTTLSeconds,
	}

	data, err := t.doRawRequest(ctx, http.MethodPost, "/api/v1/users/", body)
	if err != nil {
		return nil, err
	}

	// The full response, not just UserInfo: an invited create carries the
	// one-time activation invitation (go-xkms#1294 part B), returned exactly
	// once and unrecoverable afterwards.
	var resp transport.GetUserResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// ListUsers lists xkms users.
func (t *Transport) ListUsers(ctx context.Context, _ ...transport.ListOption) (*transport.ListUsersResponse, error) {
	data, err := t.doRawRequest(ctx, http.MethodGet, "/api/v1/users/", nil)
	if err != nil {
		return nil, err
	}

	var resp transport.ListUsersResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &resp, nil
}

// GetUser retrieves a single xkms user by username.
func (t *Transport) GetUser(ctx context.Context, username string) (*transport.GetUserResponse, error) {
	path := fmt.Sprintf("/api/v1/users/%s", url.PathEscape(username))
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var user transport.UserInfo
	if err := json.Unmarshal(data, &user); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	return &transport.GetUserResponse{User: user}, nil
}

// DeleteUser removes an xkms user by username.
func (t *Transport) DeleteUser(ctx context.Context, username string) error {
	path := fmt.Sprintf("/api/v1/users/%s", url.PathEscape(username))
	if _, err := t.doRawRequest(ctx, http.MethodDelete, path, nil); err != nil {
		return err
	}

	return nil
}

// EnableUser enables an xkms user by username.
func (t *Transport) EnableUser(ctx context.Context, username string) error {
	return t.setUserEnabled(ctx, username, true)
}

// DisableUser disables an xkms user by username.
func (t *Transport) DisableUser(ctx context.Context, username string) error {
	return t.setUserEnabled(ctx, username, false)
}

// setUserEnabled toggles the enabled state of an xkms user via its own
// per-direction route (POST .../enable or .../disable), gated on qrdb's own
// users:enable/users:disable rather than the coarser users:update
// (go-xkms#1249).
func (t *Transport) setUserEnabled(ctx context.Context, username string, enabled bool) error {
	verb := "disable"
	if enabled {
		verb = "enable"
	}
	path := fmt.Sprintf("/api/v1/users/%s/%s", url.PathEscape(username), verb)
	if _, err := t.doRawRequest(ctx, http.MethodPost, path, nil); err != nil {
		return err
	}

	return nil
}

// BindUserCert binds an mTLS certificate SPKI thumbprint to an xkms user.
func (t *Transport) BindUserCert(ctx context.Context, username, thumbprint string, notAfterUnix int64) error {
	path := fmt.Sprintf("/api/v1/users/%s/cert-bindings", url.PathEscape(username))
	body := map[string]any{
		"thumbprint":     thumbprint,
		"not_after_unix": notAfterUnix,
	}
	if _, err := t.doRawRequest(ctx, http.MethodPost, path, body); err != nil {
		return err
	}

	return nil
}

// ListUserCredentials lists the credentials registered to an xkms user.
func (t *Transport) ListUserCredentials(ctx context.Context, username string) (*transport.ListUserCredentialsResponse, error) {
	path := fmt.Sprintf("/api/v1/users/%s/credentials", url.PathEscape(username))
	data, err := t.doRawRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var raw struct {
		Credentials []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"credentials"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse response", Err: err}
	}

	resp := &transport.ListUserCredentialsResponse{
		Credentials: make([]transport.CredentialInfo, 0, len(raw.Credentials)),
	}
	for _, c := range raw.Credentials {
		resp.Credentials = append(resp.Credentials, transport.CredentialInfo{
			ID:          c.ID,
			DisplayName: c.Name,
		})
	}

	return resp, nil
}

// Compile-time assertion that Transport implements transport.Client.
var _ transport.Client = (*Transport)(nil)

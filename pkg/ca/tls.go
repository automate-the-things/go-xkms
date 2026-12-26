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

// Package ca provides TLS helper functions for configuring secure TLS connections
// using certificates and keys managed by the TrustedCA certificate authority.
//
// # TLS Configuration
//
// The TLS helpers provide secure defaults following current best practices:
//   - Minimum TLS version: 1.3 (TLSConfigOptions.MinVersion can lower it to 1.2)
//   - Maximum TLS version: 1.3
//   - Cipher suites: with TLS 1.3, the ones crypto/tls selects, which are not
//     configurable; with TLS 1.2, SecureCipherSuites (ChaCha20-Poly1305 and
//     AES-GCM) unless TLSConfigOptions.CipherSuites names others
//   - Key exchange: the crypto/tls default groups; ephemeral, for forward
//     secrecy, with TLS 1.3 and with the suites of SecureCipherSuites (ECDHE)
//
// # Usage Examples
//
// Server configuration with mutual TLS:
//
//	tlsConfig, err := ca.MutualTLSConfig(ctx, serverKeyAttrs)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	server := &http.Server{
//	    Addr:      ":8443",
//	    TLSConfig: tlsConfig,
//	}
//
// Client configuration:
//
//	tlsConfig, err := ca.ClientTLSConfig(ctx, clientKeyAttrs, "server.example.com")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	client := &http.Client{
//	    Transport: &http.Transport{
//	        TLSClientConfig: tlsConfig,
//	    },
//	}
//
// Custom configuration with options:
//
//	opts := &ca.TLSConfigOptions{
//	    IsServer:          true,
//	    RequireClientCert: true,
//	    MinVersion:        tls.VersionTLS13,
//	}
//	tlsConfig, err := ca.TLSConfigWithOptions(ctx, keyAttrs, opts)
package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// =============================================================================
// TLS Configuration Options
// =============================================================================

// TLSConfigOptions provides configuration options for creating TLS configurations.
//
// TLSConfigOptions allows fine-grained control over TLS settings including
// version constraints, client authentication, and cipher suite preferences.
// For most use cases, the convenience methods ServerTLSConfig, ClientTLSConfig,
// and MutualTLSConfig provide appropriate defaults.
type TLSConfigOptions struct {
	// IsServer indicates this configuration is for a TLS server.
	// When true, the configuration will be set up for accepting connections.
	// When false, the configuration is for initiating connections as a client.
	IsServer bool

	// RequireClientCert specifies whether the server requires client certificates.
	// Only applicable when IsServer is true. When true, clients must present
	// a valid certificate signed by a trusted CA.
	RequireClientCert bool

	// MinVersion is the minimum TLS version to accept.
	// Defaults to tls.VersionTLS13 if not specified.
	// Use tls.VersionTLS12 or tls.VersionTLS13; Validate does not refuse an
	// older version.
	MinVersion uint16

	// MaxVersion is the maximum TLS version to accept.
	// Defaults to tls.VersionTLS13 if not specified (0).
	MaxVersion uint16

	// ServerName specifies the server name for SNI and certificate verification.
	// Required for client connections to verify the server's certificate.
	ServerName string

	// RootCAs is an optional custom root CA pool for verifying server certificates.
	// Only used when IsServer is false.
	// If nil, the CA's own certificate pool is used.
	RootCAs *x509.CertPool

	// ClientCAs is an optional custom CA pool for verifying client certificates.
	// Only takes effect when IsServer is true and RequireClientCert is true.
	// If nil, the CA's own certificate pool is used.
	ClientCAs *x509.CertPool

	// CipherSuites specifies the cipher suites to use.
	// If empty, SecureCipherSuites() is used to provide secure defaults.
	// Only applies to TLS 1.2 and earlier; TLS 1.3 cipher suites are not configurable.
	CipherSuites []uint16

	// SessionTicketsDisabled disables session ticket resumption.
	// When set to true, new sessions will not issue tickets and existing
	// tickets will not be used for resumption.
	SessionTicketsDisabled bool

	// NextProtos specifies the list of supported application level protocols
	// for ALPN negotiation, in order of preference.
	// Common values: "h2" for HTTP/2, "http/1.1" for HTTP/1.1
	NextProtos []string
}

// Validate checks that the TLSConfigOptions are valid.
//
// Returns ErrInvalidTLSOptions if MinVersion and MaxVersion are both set and
// MinVersion is the greater. A client configuration without a ServerName is
// logged as a warning and is not an error.
func (o *TLSConfigOptions) Validate() error {
	if o == nil {
		return nil
	}

	// Check for invalid version combinations
	if o.MinVersion != 0 && o.MaxVersion != 0 && o.MinVersion > o.MaxVersion {
		return &errs.Detail{Err: ErrInvalidTLSOptions, Detail: "min version cannot be greater than max version"}
	}
	// Client connections should specify ServerName for certificate verification
	if !o.IsServer && o.ServerName == "" {
		slog.Warn("TLS: ServerName not specified for client connection - SNI may fail")
	}

	return nil
}

// applyDefaults fills in default values for unset options.
func (o *TLSConfigOptions) applyDefaults() {
	if o.MinVersion == 0 {
		o.MinVersion = tls.VersionTLS13
	}
	if o.MaxVersion == 0 {
		o.MaxVersion = tls.VersionTLS13
	}
}

// =============================================================================
// CA TLS Methods
// =============================================================================

// TLSCertificate returns a TLS certificate for the given key attributes.
//
// This retrieves the private key and certificate for the specified key
// and combines them into a tls.Certificate suitable for use with Go's
// TLS implementation. The certificate chain is included if available.
//
// The method delegates to the underlying xkms's GetTLSCertificate method.
//
// Parameters:
//   - attrs: Key attributes identifying the certificate and key to load
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrInvalidTLSOptions if attrs is nil
//   - ErrTLSConfigFailed if the certificate or the private key cannot be
//     retrieved
//
// Thread-safe: Yes
//
// Example:
//
//	attrs := &types.KeyAttributes{
//	    CN:           "server.example.com",
//	    StoreType:    types.StoreSoftware,
//	    KeyType:      types.KeyTypeTLS,
//	    KeyAlgorithm: x509.ECDSA,
//	}
//	tlsCert, err := ca.TLSCertificate(ctx, attrs)
//	if err != nil {
//	    log.Fatal(err)
//	}
func (ca *CA) TLSCertificate(ctx context.Context, attrs *types.KeyAttributes) (tls.Certificate, error) {
	if !ca.initialized.Load() {
		return tls.Certificate{}, ErrNotInitialized
	}

	if attrs == nil {
		return tls.Certificate{}, &errs.Detail{Err: ErrInvalidTLSOptions, Detail: "key attributes required"}
	}

	tlsCert, err := ca.keyStore.GetTLSCertificate(ctx, attrs.CN, attrs)
	if err != nil {
		return tls.Certificate{}, &errs.Detail{Err: ErrTLSConfigFailed, Detail: fmt.Sprintf("%v", err)}
	}

	// The stored certificate may hold the leaf and only part of its issuer
	// chain (the leaf and its immediate issuer under a deeper offline
	// hierarchy): it is completed here, the path the daemon serves from
	// (#3403, #3405).
	return ca.withIssuerChain(tlsCert), nil
}

// TLSConfig returns a TLS configuration for the given key attributes.
//
// This is TLSConfigWithOptions without options. The tls.Config has:
//   - The certificate and private key loaded from xkms
//   - The CA certificate pool as RootCAs; no client certificate is requested
//   - Minimum and maximum TLS version 1.3
//   - CipherSuites set to SecureCipherSuites, which has no effect with
//     TLS 1.3: crypto/tls selects those suites itself
//
// For more control over the configuration, use TLSConfigWithOptions.
//
// Parameters:
//   - attrs: Key attributes identifying the certificate and key to use
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrInvalidTLSOptions if attrs is nil
//   - ErrTLSConfigFailed if the certificate or the private key cannot be
//     retrieved
//
// Thread-safe: Yes
//
// Example:
//
//	tlsConfig, err := ca.TLSConfig(ctx, serverKeyAttrs)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	listener, err := tls.Listen("tcp", ":443", tlsConfig)
func (ca *CA) TLSConfig(ctx context.Context, attrs *types.KeyAttributes) (*tls.Config, error) {
	return ca.TLSConfigWithOptions(ctx, attrs, nil)
}

// TLSConfigWithOptions returns a TLS configuration with custom options.
//
// This method provides fine-grained control over TLS configuration,
// allowing customization of version constraints, client authentication,
// cipher suites, and other TLS parameters.
//
// If opts is nil, the defaults of TLSConfigOptions apply: a client
// configuration with TLS 1.3 as minimum and maximum version.
//
// Parameters:
//   - attrs: Key attributes identifying the certificate and key to use
//   - opts: Configuration options (nil for defaults)
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrInvalidTLSOptions if options are invalid or attrs is nil
//   - ErrTLSConfigFailed if the configuration cannot be created
//
// Thread-safe: Yes
//
// Example:
//
//	opts := &ca.TLSConfigOptions{
//	    IsServer:          true,
//	    RequireClientCert: true,
//	    MinVersion:        tls.VersionTLS13,
//	}
//	tlsConfig, err := ca.TLSConfigWithOptions(ctx, serverKeyAttrs, opts)
func (ca *CA) TLSConfigWithOptions(ctx context.Context, attrs *types.KeyAttributes, opts *TLSConfigOptions) (*tls.Config, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}

	// Use empty options if nil
	if opts == nil {
		opts = &TLSConfigOptions{}
	}

	// Validate and apply defaults
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	opts.applyDefaults()

	// Get TLS certificate
	tlsCert, err := ca.TLSCertificate(ctx, attrs)
	if err != nil {
		return nil, err
	}
	tlsCert = ca.withIssuerChain(tlsCert)

	// Build CA pools for verification
	caPool := ca.buildCAPool()

	// Determine root CAs
	rootCAs := opts.RootCAs
	if rootCAs == nil {
		rootCAs = caPool
	}

	// Determine client CAs
	clientCAs := opts.ClientCAs
	if clientCAs == nil {
		clientCAs = caPool
	}

	// Determine cipher suites
	cipherSuites := opts.CipherSuites
	if len(cipherSuites) == 0 {
		cipherSuites = SecureCipherSuites()
	}

	// Build the TLS config
	config := &tls.Config{
		Certificates:           []tls.Certificate{tlsCert},
		MinVersion:             opts.MinVersion,
		MaxVersion:             opts.MaxVersion,
		CipherSuites:           cipherSuites,
		SessionTicketsDisabled: opts.SessionTicketsDisabled,
		NextProtos:             opts.NextProtos,
	}

	if opts.IsServer {
		// Server configuration
		config.ClientCAs = clientCAs
		if opts.RequireClientCert {
			config.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			config.ClientAuth = tls.NoClientCert
		}
	} else {
		// Client configuration
		config.RootCAs = rootCAs
		config.ServerName = opts.ServerName
	}

	return config, nil
}

// ServerTLSConfig returns a TLS configuration suitable for servers.
//
// This is a convenience method that creates a server TLS configuration
// with optional client certificate verification.
//
// Parameters:
//   - attrs: Key attributes identifying the server certificate and key
//   - requireClientCert: Whether to require client certificates (mutual TLS)
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrTLSConfigFailed if the configuration cannot be created
//
// Thread-safe: Yes
//
// Example:
//
//	// Server without client auth
//	tlsConfig, err := ca.ServerTLSConfig(ctx, serverKeyAttrs, false)
//
//	// Server with mutual TLS
//	tlsConfig, err := ca.ServerTLSConfig(ctx, serverKeyAttrs, true)
func (ca *CA) ServerTLSConfig(ctx context.Context, attrs *types.KeyAttributes, requireClientCert bool) (*tls.Config, error) {
	opts := &TLSConfigOptions{
		IsServer:          true,
		RequireClientCert: requireClientCert,
	}
	return ca.TLSConfigWithOptions(ctx, attrs, opts)
}

// ClientTLSConfig returns a TLS configuration suitable for clients.
//
// This is a convenience method that creates a client TLS configuration
// with proper server name indication (SNI) for certificate verification.
//
// Parameters:
//   - attrs: Key attributes identifying the client certificate and key
//   - serverName: The expected server hostname for certificate verification
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrTLSConfigFailed if the configuration cannot be created
//
// Thread-safe: Yes
//
// Example:
//
//	tlsConfig, err := ca.ClientTLSConfig(ctx, clientKeyAttrs, "api.example.com")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	conn, err := tls.Dial("tcp", "api.example.com:443", tlsConfig)
func (ca *CA) ClientTLSConfig(ctx context.Context, attrs *types.KeyAttributes, serverName string) (*tls.Config, error) {
	opts := &TLSConfigOptions{
		IsServer:   false,
		ServerName: serverName,
	}
	return ca.TLSConfigWithOptions(ctx, attrs, opts)
}

// MutualTLSConfig returns a TLS configuration for mutual TLS.
//
// This is a convenience method that creates a TLS configuration
// suitable for mutual TLS (mTLS) where both client and server
// authenticate each other with certificates.
//
// The configuration is a server configuration:
//   - For servers: Requires and verifies client certificates
//   - For clients: Presents the certificate for authentication; RootCAs and
//     ServerName are not set, so without RootCAs the server is verified
//     against the system roots
//
// Parameters:
//   - attrs: Key attributes identifying the certificate and key
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrTLSConfigFailed if the configuration cannot be created
//
// Thread-safe: Yes
//
// Example (Server):
//
//	tlsConfig, err := ca.MutualTLSConfig(ctx, serverKeyAttrs)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	server := &http.Server{
//	    Addr:      ":8443",
//	    TLSConfig: tlsConfig,
//	}
//
// Example (Client):
//
//	tlsConfig, err := ca.MutualTLSConfig(ctx, clientKeyAttrs)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	tlsConfig.RootCAs = rootCAs
//	tlsConfig.ServerName = "server.example.com"
func (ca *CA) MutualTLSConfig(ctx context.Context, attrs *types.KeyAttributes) (*tls.Config, error) {
	opts := &TLSConfigOptions{
		IsServer:          true,
		RequireClientCert: true,
	}
	return ca.TLSConfigWithOptions(ctx, attrs, opts)
}

// VerifyPeerCertificate is a verification callback for TLS connections.
//
// This method is suitable for use as tls.Config.VerifyPeerCertificate. It
// performs additional verification including:
//   - Certificate revocation checking via the CA's revocation list
//   - The validity period of the peer certificate
//   - Logging of certificate details for debugging and auditing
//
// The callback should be used in conjunction with normal certificate
// verification, not as a replacement.
//
// Parameters:
//   - rawCerts: The raw certificate chain presented by the peer
//   - verifiedChains: The chains that were verified by the standard
//     verification; not used
//
// Returns:
//   - ErrCertificateRevoked if any certificate in the chain is revoked
//   - ErrCertificateNotYetValid if the certificate's NotBefore is in the future
//   - ErrCertificateExpired if the certificate has expired
//   - ErrPeerVerificationFailed, joined with the IsRevoked error, when the
//     revocation status of any certificate in the chain cannot be
//     determined (fail closed)
//   - ErrPeerVerificationFailed if no certificate is presented or the peer
//     certificate cannot be parsed; an intermediate that cannot be parsed is
//     logged and skipped
//
// Thread-safe: Yes
//
// Example:
//
//	tlsConfig.VerifyPeerCertificate = ca.VerifyPeerCertificate
func (ca *CA) VerifyPeerCertificate(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		return &errs.Detail{Err: ErrPeerVerificationFailed, Detail: "no certificates presented"}
	}

	// Parse the peer certificate
	peerCert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return &errs.Detail{Err: ErrPeerVerificationFailed, Detail: fmt.Sprintf("failed to parse peer certificate: %v", err)}
	}

	// Log certificate details for auditing
	slog.Debug("TLS peer certificate verification",
		"subject", peerCert.Subject.String(),
		"issuer", peerCert.Issuer.String(),
		"serial", peerCert.SerialNumber.String(),
		"not_before", peerCert.NotBefore,
		"not_after", peerCert.NotAfter,
	)

	// Check revocation status
	// Fail closed: a certificate whose revocation status cannot be
	// determined is refused, never accepted as "not revoked".
	revoked, err := ca.IsRevoked(peerCert.SerialNumber)
	if err != nil {
		slog.Warn("TLS: failed to check revocation status",
			"serial", peerCert.SerialNumber.String(),
			"error", err,
		)
		return &errs.Joined{Lead: ErrPeerVerificationFailed, Detail: fmt.Sprintf("revocation check for serial %s", peerCert.SerialNumber.String()), Cause: err}
	}
	if revoked {
		slog.Warn("TLS: peer certificate is revoked",
			"subject", peerCert.Subject.String(),
			"serial", peerCert.SerialNumber.String(),
		)
		return &errs.Detail{Err: ErrCertificateRevoked, Detail: fmt.Sprintf("serial %s", peerCert.SerialNumber.String())}
	}

	// Check certificate validity period
	now := time.Now()
	if now.Before(peerCert.NotBefore) {
		return &errs.Detail{Err: ErrCertificateNotYetValid, Detail: fmt.Sprintf("%v", peerCert.Subject.String())}
	}
	if now.After(peerCert.NotAfter) {
		return &errs.Detail{Err: ErrCertificateExpired, Detail: fmt.Sprintf("%v", peerCert.Subject.String())}
	}

	// Check intermediate certificates in the chain
	for i := 1; i < len(rawCerts); i++ {
		intermediateCert, err := x509.ParseCertificate(rawCerts[i])
		if err != nil {
			slog.Warn("TLS: failed to parse intermediate certificate",
				"index", i,
				"error", err,
			)
			continue
		}

		revoked, err := ca.IsRevoked(intermediateCert.SerialNumber)
		if err != nil {
			slog.Warn("TLS: failed to check intermediate revocation",
				"serial", intermediateCert.SerialNumber.String(),
				"error", err,
			)
			return &errs.Joined{Lead: ErrPeerVerificationFailed, Detail: fmt.Sprintf("intermediate revocation check for serial %s", intermediateCert.SerialNumber.String()), Cause: err}
		}
		if revoked {
			slog.Warn("TLS: intermediate certificate is revoked",
				"subject", intermediateCert.Subject.String(),
				"serial", intermediateCert.SerialNumber.String(),
			)
			return &errs.Detail{Err: ErrCertificateRevoked, Detail: fmt.Sprintf("intermediate certificate revoked: serial %s", intermediateCert.SerialNumber.String())}
		}
	}

	slog.Debug("TLS peer certificate verification successful",
		"subject", peerCert.Subject.String(),
	)

	return nil
}

// buildCAPool creates a certificate pool from the CA's certificates.
func (ca *CA) buildCAPool() *x509.CertPool {
	ca.mu.RLock()
	defer ca.mu.RUnlock()

	// Only the root is a trust anchor (#3400): an intermediate in the pool
	// would let verification end at it and skip the constraints the root
	// imposes on it. The intermediates travel in the peer's chain instead.
	//
	// The change is scoped to an offline hierarchy (#3403): an online-root
	// deployment keeps its intermediates as anchors, so peers already
	// deployed that send only their leaf still verify after an upgrade.
	pool := x509.NewCertPool()
	if ca.rootCert != nil {
		pool.AddCert(ca.rootCert)
	}
	if ca.config == nil || ca.config.RootIdentity() == nil || !ca.config.RootIdentity().IsOfflineRoot() {
		for _, cert := range ca.issuerChain() {
			pool.AddCert(cert)
		}
	}
	return pool
}

// withIssuerChain completes a TLS certificate that holds its leaf and none
// or only the first ones of the CA's intermediates with the rest of them,
// issuer first, when the leaf is issued by the CA's issuing certificate,
// so a peer holding only the root verifies it.
func (ca *CA) withIssuerChain(cert tls.Certificate) tls.Certificate {
	if len(cert.Certificate) == 0 {
		return cert
	}
	ca.mu.RLock()
	chain := ca.issuerChain()
	ca.mu.RUnlock()
	// Longer than the leaf and the CA's own chain: kept as is.
	if len(chain) == 0 || len(cert.Certificate) > len(chain)+1 {
		return cert
	}
	leaf := cert.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return cert
		}
		leaf = parsed
	}
	if !bytes.Equal(leaf.RawIssuer, chain[0].RawSubject) || leaf.CheckSignatureFrom(chain[0]) != nil {
		return cert
	}
	// The certificates after the leaf must be the CA's chain in order; a
	// verified prefix of it is completed with the rest (#3403, #3405). A
	// CA certificate a same-key renewal replaced (same name, same key) is
	// served as the active one (#3339).
	for i := 1; i < len(cert.Certificate); i++ {
		if bytes.Equal(cert.Certificate[i], chain[i-1].Raw) {
			continue
		}
		prior, err := x509.ParseCertificate(cert.Certificate[i])
		if err != nil || !bytes.Equal(prior.RawSubject, chain[i-1].RawSubject) || !publicKeyEqual(prior.PublicKey, chain[i-1].PublicKey) {
			return cert
		}
	}
	full := [][]byte{cert.Certificate[0]}
	for _, c := range chain {
		full = append(full, c.Raw)
	}
	cert.Certificate = full
	return cert
}

// =============================================================================
// Standalone TLS Helper Functions
// =============================================================================

// SecureCipherSuites returns a list of recommended cipher suites for TLS 1.2.
//
// The returned cipher suites include only secure algorithms with forward
// secrecy (ECDHE key exchange):
//   - ChaCha20-Poly1305 (efficient on systems without AES hardware)
//   - AES-GCM (efficient on systems with AES-NI)
//
// The order of the list has no effect: crypto/tls orders the suites itself.
//
// Note: TLS 1.3 cipher suites are not configurable in Go and are handled
// automatically by the runtime.
//
// Returns:
//   - A slice of cipher suite IDs suitable for tls.Config.CipherSuites
//
// Example:
//
//	tlsConfig.CipherSuites = ca.SecureCipherSuites()
func SecureCipherSuites() []uint16 {
	return []uint16{
		// TLS 1.2 cipher suites with ECDHE and authenticated encryption
		// ChaCha20-Poly1305 suites (efficient without hardware AES)
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,

		// AES-GCM suites (efficient with hardware AES-NI)
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	}
}

// DefaultTLSConfig returns a secure default TLS configuration.
//
// The returned configuration has secure defaults but no certificates loaded.
// This is useful as a base configuration to be customized further.
//
// Default settings:
//   - Minimum TLS version: 1.3
//   - Maximum TLS version: 1.3
//   - Session tickets enabled
//
// CipherSuites is not set: the TLS 1.3 suites are not configurable. A caller
// that lowers MinVersion to TLS 1.2 gets the crypto/tls default suites unless
// it sets CipherSuites, for example to SecureCipherSuites.
//
// Returns:
//   - A tls.Config with secure defaults
//
// Example:
//
//	config := ca.DefaultTLSConfig()
//	config.Certificates = []tls.Certificate{myCert}
func DefaultTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: false,
	}
}

// LoadTLSCertificate loads a TLS certificate from PEM-encoded data.
//
// This function parses PEM-encoded certificate and private key data
// and combines them into a tls.Certificate. The certificate chain
// can contain multiple certificates (leaf first, then intermediates).
//
// Parameters:
//   - certPEM: PEM-encoded certificate(s)
//   - keyPEM: PEM-encoded private key
//
// Returns:
//   - ErrInvalidPEM if the PEM data is malformed
//   - ErrKeyCertMismatch if the key doesn't match the certificate
//
// Example:
//
//	certPEM := []byte("-----BEGIN CERTIFICATE-----\n...")
//	keyPEM := []byte("-----BEGIN PRIVATE KEY-----\n...")
//	tlsCert, err := ca.LoadTLSCertificate(certPEM, keyPEM)
func LoadTLSCertificate(certPEM, keyPEM []byte) (tls.Certificate, error) {
	// Parse the certificate chain
	certs, err := ParsePEMCertificateChain(certPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(certs) == 0 {
		return tls.Certificate{}, &errs.Detail{Err: ErrInvalidPEM, Detail: "no certificates found"}
	}

	// Parse the private key
	privateKey, err := parsePEMPrivateKey(keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}

	// Verify key matches certificate
	if err := verifyKeyMatchesCertificate(privateKey, certs[0]); err != nil {
		return tls.Certificate{}, err
	}

	// Build the tls.Certificate
	tlsCert := tls.Certificate{
		Certificate: make([][]byte, len(certs)),
		PrivateKey:  privateKey,
		Leaf:        certs[0],
	}
	for i, cert := range certs {
		tlsCert.Certificate[i] = cert.Raw
	}

	return tlsCert, nil
}

// LoadTLSCertificateFiles loads a TLS certificate from file paths.
//
// This function reads PEM-encoded certificate and private key files
// and combines them into a tls.Certificate.
//
// Note: For production use with go-xkms, prefer using the CA's
// TLSCertificate method which leverages secure key storage backends.
//
// Parameters:
//   - certPath: Path to PEM-encoded certificate file
//   - keyPath: Path to PEM-encoded private key file
//
// Returns:
//   - ErrTLSConfigFailed if a file cannot be read or is malformed, or if the
//     key doesn't match the certificate
//
// Example:
//
//	tlsCert, err := ca.LoadTLSCertificateFiles("/path/to/cert.pem", "/path/to/key.pem")
func LoadTLSCertificateFiles(certPath, keyPath string) (tls.Certificate, error) {
	// Use the standard library's LoadX509KeyPair which handles file reading
	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, &errs.Detail{Err: ErrTLSConfigFailed, Detail: fmt.Sprintf("%v", err)}
	}

	// Parse the leaf certificate for the Leaf field
	if len(tlsCert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
		if err == nil {
			tlsCert.Leaf = leaf
		}
	}

	return tlsCert, nil
}

// ParsePEMCertificateChain parses a PEM bundle into certificates.
//
// This function parses all CERTIFICATE blocks from PEM data and returns
// them as parsed x509.Certificate objects. The certificates are returned
// in the order they appear in the PEM data.
//
// Parameters:
//   - pemData: PEM-encoded certificate data (may contain multiple certs)
//
// Returns:
//   - ErrInvalidPEM if no certificate is found or one cannot be parsed
//
// Example:
//
//	certs, err := ca.ParsePEMCertificateChain(pemBundle)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	fmt.Printf("Found %d certificates\n", len(certs))
func ParsePEMCertificateChain(pemData []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate

	for len(pemData) > 0 {
		var block *pem.Block
		block, pemData = pem.Decode(pemData)
		if block == nil {
			break
		}

		if block.Type != "CERTIFICATE" {
			continue
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, &errs.Detail{Err: ErrInvalidPEM, Detail: fmt.Sprintf("failed to parse certificate: %v", err)}
		}
		certs = append(certs, cert)
	}

	if len(certs) == 0 {
		return nil, &errs.Detail{Err: ErrInvalidPEM, Detail: "no certificates found"}
	}

	return certs, nil
}

// =============================================================================
// Internal Helper Functions
// =============================================================================

// parsePEMPrivateKey parses a PEM-encoded private key.
func parsePEMPrivateKey(pemData []byte) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, &errs.Detail{Err: ErrInvalidPEM, Detail: "no PEM block found"}
	}

	// Try different private key formats
	switch block.Type {
	case "PRIVATE KEY":
		// PKCS#8 format
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, &errs.Detail{Err: ErrInvalidPEM, Detail: fmt.Sprintf("failed to parse PKCS#8 key: %v", err)}
		}
		return key, nil

	case "RSA PRIVATE KEY":
		// PKCS#1 RSA format
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, &errs.Detail{Err: ErrInvalidPEM, Detail: fmt.Sprintf("failed to parse PKCS#1 RSA key: %v", err)}
		}
		return key, nil

	case "EC PRIVATE KEY":
		// SEC 1 EC format
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, &errs.Detail{Err: ErrInvalidPEM, Detail: fmt.Sprintf("failed to parse EC key: %v", err)}
		}
		return key, nil

	default:
		return nil, &errs.Detail{Err: ErrInvalidPEM, Detail: fmt.Sprintf("unsupported key type: %s", block.Type)}
	}
}

// verifyKeyMatchesCertificate verifies that a private key matches a certificate.
func verifyKeyMatchesCertificate(key crypto.PrivateKey, cert *x509.Certificate) error {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return &errs.Detail{Err: ErrKeyCertMismatch, Detail: "certificate has non-RSA public key"}
		}
		if k.N.Cmp(pub.N) != 0 {
			return &errs.Detail{Err: ErrKeyCertMismatch, Detail: "RSA key modulus mismatch"}
		}

	case *ecdsa.PrivateKey:
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return &errs.Detail{Err: ErrKeyCertMismatch, Detail: "certificate has non-ECDSA public key"}
		}
		if !k.PublicKey.Equal(pub) {
			return &errs.Detail{Err: ErrKeyCertMismatch, Detail: "ECDSA key point mismatch"}
		}

	case ed25519.PrivateKey:
		pub, ok := cert.PublicKey.(ed25519.PublicKey)
		if !ok {
			return &errs.Detail{Err: ErrKeyCertMismatch, Detail: "certificate has non-Ed25519 public key"}
		}
		derivedPub := k.Public().(ed25519.PublicKey)
		if !pub.Equal(derivedPub) {
			return &errs.Detail{Err: ErrKeyCertMismatch, Detail: "Ed25519 key mismatch"}
		}

	default:
		return &errs.Detail{Err: ErrKeyCertMismatch, Detail: fmt.Sprintf("unsupported key type: %T", key)}
	}

	return nil
}

// =============================================================================
// TLS Certificate Utilities
// =============================================================================

// TLSCertificateInfo provides information about a TLS certificate.
type TLSCertificateInfo struct {
	// Subject is the certificate subject distinguished name.
	Subject string

	// Issuer is the certificate issuer distinguished name.
	Issuer string

	// SerialNumber is the certificate serial number.
	SerialNumber *big.Int

	// NotBefore is when the certificate becomes valid.
	NotBefore time.Time

	// NotAfter is when the certificate expires.
	NotAfter time.Time

	// DNSNames contains the DNS names in the SAN extension.
	DNSNames []string

	// IPAddresses contains the IP addresses in the SAN extension.
	IPAddresses []string

	// IsCA indicates whether this is a CA certificate.
	IsCA bool

	// KeyAlgorithm is the public key algorithm.
	KeyAlgorithm string
}

// GetTLSCertificateInfo extracts information from a tls.Certificate.
//
// This is a utility function for debugging and logging TLS certificate details.
//
// Parameters:
//   - tlsCert: The TLS certificate to examine
//
// Returns:
//   - nil if tlsCert is nil or has no leaf certificate set
//
// Example:
//
//	info := ca.GetTLSCertificateInfo(&tlsCert)
//	if info != nil {
//	    fmt.Printf("Certificate for: %s\n", info.Subject)
//	}
func GetTLSCertificateInfo(tlsCert *tls.Certificate) *TLSCertificateInfo {
	if tlsCert == nil || tlsCert.Leaf == nil {
		return nil
	}

	cert := tlsCert.Leaf
	info := &TLSCertificateInfo{
		Subject:      cert.Subject.String(),
		Issuer:       cert.Issuer.String(),
		SerialNumber: cert.SerialNumber,
		NotBefore:    cert.NotBefore,
		NotAfter:     cert.NotAfter,
		DNSNames:     cert.DNSNames,
		IsCA:         cert.IsCA,
		KeyAlgorithm: cert.PublicKeyAlgorithm.String(),
	}

	// Convert IP addresses to strings
	for _, ip := range cert.IPAddresses {
		info.IPAddresses = append(info.IPAddresses, ip.String())
	}

	return info
}

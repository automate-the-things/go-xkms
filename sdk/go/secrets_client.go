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

package xkms

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	qrdbgrpc "github.com/jeremyhahn/go-qrdb/sdk/go/transport/grpc"
	qrdbmcp "github.com/jeremyhahn/go-qrdb/sdk/go/transport/mcp"
	qrdbrest "github.com/jeremyhahn/go-qrdb/sdk/go/transport/rest"
	qrdbunix "github.com/jeremyhahn/go-qrdb/sdk/go/transport/unix"
	"google.golang.org/grpc/metadata"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// SecretsTransportUnsupportedError is OpenSecrets' answer for a protocol the
// secrets service is not dialled on, such as HTTP/3 (ProtocolQUIC) and USB.
type SecretsTransportUnsupportedError struct {
	// Protocol is the protocol the configuration asked for.
	Protocol Protocol
}

// Error implements error.
func (e *SecretsTransportUnsupportedError) Error() string {
	return fmt.Sprintf("secrets are not served over %q: use %s, %s, %s or %s",
		string(e.Protocol), ProtocolREST, ProtocolGRPC, ProtocolUnix, ProtocolMCP)
}

// Unwrap makes the error match ErrUnsupportedProtocol.
func (e *SecretsTransportUnsupportedError) Unwrap() error { return ErrUnsupportedProtocol }

// secretsPlaintextTokenError refuses a token or a header for a network
// address that is dialled without TLS.
type secretsPlaintextTokenError struct{ address string }

func (e *secretsPlaintextTokenError) Error() string {
	return "refusing to send a token or a header to " + e.address + " without TLS"
}

func (e *secretsPlaintextTokenError) Unwrap() error { return ErrInvalidRequest }

// secretsTokenUnsupportedError refuses a token or a header on a protocol
// whose go-qrdb client cannot carry one. Dialling without it would send every
// call as another caller.
type secretsTokenUnsupportedError struct{ protocol Protocol }

func (e *secretsTokenUnsupportedError) Error() string {
	return fmt.Sprintf("go-qrdb's %s client cannot present a token or a header: use a client certificate, %s or %s",
		string(e.protocol), ProtocolGRPC, ProtocolUnix)
}

func (e *secretsTokenUnsupportedError) Unwrap() error { return ErrNotSupported }

// errSecretsPlaintextScheme refuses TLS settings beside a plaintext scheme.
var errSecretsPlaintextScheme = errors.New("the address has a plaintext scheme and the configuration asks for TLS")

// OpenSecrets dials the secrets service of xkmsd (row platform-secrets) with
// the configuration of go-xkms's own client, over REST, gRPC, Unix or MCP. An
// empty protocol means Unix, and an empty address the protocol's default. Any
// other protocol answers with *SecretsTransportUnsupportedError; a host that
// runs the node in its own process uses HostNode.Secrets.
//
// The caller is the client certificate or JWTToken, and go-qrdb picks the
// store from the caller's tenant. The token and Headers are presented on each
// call, and are refused for a network address without TLS before anything is
// dialled. go-qrdb's REST and MCP clients cannot carry them, and OpenSecrets
// refuses them there with an error that matches ErrNotSupported.
//
// The Unix socket of xkmsd always speaks TLS, so TLS is on for ProtocolUnix
// whatever TLSEnabled says. Half of a certificate and key pair is
// *IncompleteTLSMaterialError.
//
// The caller closes the client. ctx bounds the dial alone.
func OpenSecrets(ctx context.Context, cfg *BackendConfig) (interface {
	SecretsClient
	SecretsLifecycleClient
	Close() error
}, error) {
	if cfg == nil {
		cfg = &BackendConfig{}
	}
	t, err := newSecretsTransport(cfg)
	if err != nil {
		return nil, err
	}
	client, err := qrdbsdk.NewClient(t)
	if err != nil {
		return nil, err
	}
	present := secretsCredential(cfg)
	if err := client.Connect(present(ctx)); err != nil {
		return nil, errors.Join(err, t.Close())
	}
	lifecycle, err := client.CredentialLifecycle()
	if err != nil {
		return nil, errors.Join(err, t.Close())
	}
	return &dialledSecrets{
		client:    client.Credentials(),
		lifecycle: lifecycle,
		present:   present,
		close:     t.Close,
	}, nil
}

// newSecretsTransport checks cfg and builds go-qrdb's transport for it. It
// dials nothing.
func newSecretsTransport(cfg *BackendConfig) (qrdbtransport.Transport, error) {
	protocol := cfg.Protocol
	if protocol == "" {
		protocol = ProtocolUnix
	}
	switch protocol {
	case ProtocolREST, ProtocolGRPC, ProtocolUnix, ProtocolUnixGRPC, ProtocolMCP:
	default:
		return nil, &SecretsTransportUnsupportedError{Protocol: protocol}
	}
	address := cfg.Address
	if address == "" {
		address = defaultAddressForProtocol(protocol)
	}
	scheme, rest, found := strings.Cut(address, "://")
	if !found {
		scheme, rest = "", address
	}
	scheme = strings.ToLower(scheme)
	if !secretsSchemeAllowed(protocol, scheme) {
		return nil, &InvalidURLError{Err: &UnsupportedProtocolError{Detail: "scheme " + scheme + " for " + string(protocol)}}
	}

	isUnix := protocol == ProtocolUnix || protocol == ProtocolUnixGRPC
	secure := isUnix || scheme == "https" || scheme == "grpcs" || scheme == "mcps"
	tlsCfg, err := secretsTLSConfig(cfg, secure)
	if err != nil {
		return nil, err
	}
	if tlsCfg != nil && (scheme == "http" || scheme == "mcp") {
		return nil, &InvalidURLError{Err: errSecretsPlaintextScheme}
	}
	if cfg.JWTToken != "" || len(cfg.Headers) > 0 {
		if tlsCfg == nil {
			return nil, &secretsPlaintextTokenError{address: address}
		}
		if protocol == ProtocolREST || protocol == ProtocolMCP {
			return nil, &secretsTokenUnsupportedError{protocol: protocol}
		}
	}

	var opts []qrdbtransport.Option
	httpScheme := "http://"
	if tlsCfg != nil {
		opts = append(opts, qrdbtransport.WithTLSConfig(tlsCfg))
		httpScheme = "https://"
	}
	switch protocol {
	case ProtocolREST:
		return qrdbrest.New(append(opts, qrdbtransport.WithAddress(httpScheme+rest))...)
	case ProtocolMCP:
		if !strings.Contains(rest, "/") {
			rest += "/mcp"
		}
		return qrdbmcp.New(append(opts, qrdbtransport.WithAddress(httpScheme+rest))...)
	case ProtocolGRPC:
		return qrdbgrpc.New(append(opts, qrdbtransport.WithAddress(rest))...)
	default:
		return qrdbunix.New(append(opts, qrdbtransport.WithAddress(rest))...)
	}
}

// secretsSchemeAllowed reports whether an address of protocol may carry
// scheme; an address without one always may.
func secretsSchemeAllowed(protocol Protocol, scheme string) bool {
	switch scheme {
	case "":
		return true
	case "http", "https":
		return protocol == ProtocolREST || protocol == ProtocolMCP
	case "mcp", "mcps":
		return protocol == ProtocolMCP
	case "grpc", "grpcs":
		return protocol == ProtocolGRPC
	case "unix":
		return protocol == ProtocolUnix || protocol == ProtocolUnixGRPC
	default:
		return false
	}
}

// secretsTLSConfig builds the TLS configuration cfg asks for, or nil when it
// asks for none and secure is false. TLSConfig wins over the files, as it
// does in New, and SPKIPin applies to either.
func secretsTLSConfig(cfg *BackendConfig, secure bool) (*tls.Config, error) {
	switch {
	case cfg.TLSCertFile != "" && cfg.TLSKeyFile == "":
		return nil, &IncompleteTLSMaterialError{Missing: "TLSKeyFile"}
	case cfg.TLSKeyFile != "" && cfg.TLSCertFile == "":
		return nil, &IncompleteTLSMaterialError{Missing: "TLSCertFile"}
	}
	var out *tls.Config
	switch {
	case cfg.TLSConfig != nil:
		out = cfg.TLSConfig.Clone()
	case secure || cfg.TLSEnabled || cfg.TLSCertFile != "" || cfg.TLSCAFile != "" || cfg.SPKIPin != "":
		built, err := transport.BuildTLSConfig(transport.TLSOptions{
			CAFile: cfg.TLSCAFile, CertFile: cfg.TLSCertFile, KeyFile: cfg.TLSKeyFile,
		})
		if err != nil {
			return nil, err
		}
		out = built
	default:
		return nil, nil
	}
	if cfg.SPKIPin == "" {
		return out, nil
	}
	if cfg.TLSConfig == nil && cfg.TLSCAFile == "" {
		// The pin alone names the server.
		pinned := NewSPKIPinnedTLSConfig(cfg.SPKIPin)
		pinned.Certificates = out.Certificates
		return pinned, nil
	}
	verifyPin, verifyNext := VerifySPKIPinnedConnection(cfg.SPKIPin), out.VerifyConnection
	out.VerifyConnection = func(state tls.ConnectionState) error {
		if err := verifyPin(state); err != nil {
			return err
		}
		if verifyNext != nil {
			return verifyNext(state)
		}
		return nil
	}
	return out, nil
}

// secretsCredential returns the function that adds cfg's token and headers to
// a call's context, where go-qrdb's gRPC and Unix clients take them from.
func secretsCredential(cfg *BackendConfig) func(context.Context) context.Context {
	pairs := make([]string, 0, 2*len(cfg.Headers)+2)
	for name, value := range cfg.Headers {
		if cfg.JWTToken != "" && strings.EqualFold(name, "authorization") {
			continue // the token is the caller
		}
		pairs = append(pairs, name, value)
	}
	if cfg.JWTToken != "" {
		pairs = append(pairs, "authorization", "Bearer "+cfg.JWTToken)
	}
	return func(ctx context.Context) context.Context {
		if len(pairs) == 0 {
			return ctx
		}
		return metadata.AppendToOutgoingContext(ctx, pairs...)
	}
}

// dialledSecrets is go-qrdb's client with the caller's token on each call.
type dialledSecrets struct {
	client    SecretsClient
	lifecycle SecretsLifecycleClient
	present   func(context.Context) context.Context
	close     func() error
}

// Close closes the connection.
func (d *dialledSecrets) Close() error { return d.close() }

func (d *dialledSecrets) CredentialSubmit(ctx context.Context, req *SecretsSubmitRequest) error {
	return d.client.CredentialSubmit(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialStrategy(ctx context.Context) (*SecretsStrategyResponse, error) {
	return d.client.CredentialStrategy(d.present(ctx))
}

func (d *dialledSecrets) CredentialDelete(ctx context.Context, name string) error {
	return d.client.CredentialDelete(d.present(ctx), name)
}

func (d *dialledSecrets) CredentialList(ctx context.Context, req *SecretsListRequest) (*SecretsListResponse, error) {
	return d.client.CredentialList(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialRotate(ctx context.Context, req *SecretsRotateRequest) (*SecretsRotateResponse, error) {
	return d.client.CredentialRotate(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialSetRotationPolicy(ctx context.Context, req *SecretsSetRotationPolicyRequest) error {
	return d.client.CredentialSetRotationPolicy(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialRotationPolicy(ctx context.Context, name string) (*SecretsRotationPolicyResponse, error) {
	return d.client.CredentialRotationPolicy(d.present(ctx), name)
}

func (d *dialledSecrets) CredentialMigrationConflicts(ctx context.Context) (*SecretsMigrationConflictsResponse, error) {
	return d.client.CredentialMigrationConflicts(d.present(ctx))
}

func (d *dialledSecrets) CredentialResolveMigrationConflict(ctx context.Context, req *SecretsResolveMigrationConflictRequest) error {
	return d.client.CredentialResolveMigrationConflict(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialRetrieveVersionBuffer(ctx context.Context, req *SecretsRetrieveVersionRequest) (*SecretsBuffer, error) {
	return d.client.CredentialRetrieveVersionBuffer(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialListVersions(ctx context.Context, req *SecretsListVersionsRequest) (*SecretsListVersionsResponse, error) {
	return d.client.CredentialListVersions(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialGCExpired(ctx context.Context, req *SecretsGCRequest) (*SecretsGCResponse, error) {
	return d.client.CredentialGCExpired(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialStore(ctx context.Context, name string, value []byte) error {
	return d.client.CredentialStore(d.present(ctx), name, value)
}

func (d *dialledSecrets) CredentialRetrieveBuffer(ctx context.Context, name string) (*SecretsBuffer, error) {
	return d.client.CredentialRetrieveBuffer(d.present(ctx), name)
}

func (d *dialledSecrets) CredentialSoftDelete(ctx context.Context, req *SecretsSoftDeleteRequest) error {
	return d.lifecycle.CredentialSoftDelete(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialUndelete(ctx context.Context, req *SecretsUndeleteRequest) error {
	return d.lifecycle.CredentialUndelete(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialDestroyVersions(ctx context.Context, req *SecretsDestroyVersionsRequest) error {
	return d.lifecycle.CredentialDestroyVersions(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialSetMetadata(ctx context.Context, req *SecretsSetMetadataRequest) error {
	return d.lifecycle.CredentialSetMetadata(d.present(ctx), req)
}

func (d *dialledSecrets) CredentialDescribe(ctx context.Context, req *SecretsDescribeRequest) (*SecretsDescribeResponse, error) {
	return d.lifecycle.CredentialDescribe(d.present(ctx), req)
}

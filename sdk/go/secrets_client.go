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
	"net/url"
	"path/filepath"
	"strings"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	qrdbgrpc "github.com/jeremyhahn/go-qrdb/sdk/go/transport/grpc"
	qrdbmcp "github.com/jeremyhahn/go-qrdb/sdk/go/transport/mcp"
	qrdbrest "github.com/jeremyhahn/go-qrdb/sdk/go/transport/rest"
	qrdbunix "github.com/jeremyhahn/go-qrdb/sdk/go/transport/unix"
	"google.golang.org/grpc/metadata"
)

// secretsMCPPath is where an xkmsd serves MCP.
const secretsMCPPath = "/mcp"

// SecretsConn is an open connection to the secrets service of a node. Close
// it when done.
type SecretsConn interface {
	SecretsClient
	SecretsLifecycleClient
	// Close ends the connection.
	Close() error
}

// SecretsTransportUnsupportedError refuses a protocol the secrets service is
// not served on.
type SecretsTransportUnsupportedError struct {
	// Protocol is the protocol that was asked for.
	Protocol Protocol
}

// Error names the refused protocol and the four that work.
func (e *SecretsTransportUnsupportedError) Error() string {
	return "secrets are not served over " + string(e.Protocol) + ": use rest, grpc, unix or mcp"
}

// Unwrap returns ErrUnsupportedProtocol so errors.Is matches the sentinel.
func (e *SecretsTransportUnsupportedError) Unwrap() error {
	return ErrUnsupportedProtocol
}

// SecretsFieldUnsupportedError refuses a BackendConfig field that the
// protocol's client cannot carry. Leaving it out silently would connect with
// other credentials than the caller set.
type SecretsFieldUnsupportedError struct {
	// Protocol is the protocol that was asked for.
	Protocol Protocol
	// Field names the BackendConfig field.
	Field string
}

// Error names the field and the protocol.
func (e *SecretsFieldUnsupportedError) Error() string {
	return "secrets over " + string(e.Protocol) + " cannot use " + e.Field
}

// SecretsPlaintextError refuses an address that names a connection without
// TLS: a secret and a token never travel in the clear.
type SecretsPlaintextError struct {
	// Address is the refused address.
	Address string
}

// Error names the address.
func (e *SecretsPlaintextError) Error() string {
	return "secrets need TLS, refused address " + e.Address
}

// SecretsConnectError wraps the reason a connection could not be opened.
type SecretsConnectError struct {
	// Protocol is the protocol that was asked for.
	Protocol Protocol
	// Err is the cause.
	Err error
}

// Error returns a human-readable description.
func (e *SecretsConnectError) Error() string {
	return "connect to the secrets service over " + string(e.Protocol) + ": " + e.Err.Error()
}

// Unwrap returns the cause.
func (e *SecretsConnectError) Unwrap() error {
	return e.Err
}

// OpenSecrets connects to the secrets service of a node over REST, gRPC, the
// Unix socket or MCP, and answers any other protocol with
// *SecretsTransportUnsupportedError. A host that runs the node in its own
// process uses HostNode.Secrets instead.
//
// The connection is always TLS, the Unix socket included. Without a CA file,
// TLSConfig or SPKIPin the system roots verify the server. The caller is the
// client certificate, or JWTToken over gRPC and the Unix socket; go-qrdb's
// REST and MCP clients carry no token, so JWTToken is refused there, and
// Headers is refused everywhere, with *SecretsFieldUnsupportedError.
//
// A connection says nothing about permission: go-qrdb checks it on each call.
//
// A secret or version that is not there is a *SecretsKeyNotFoundError over
// REST, gRPC and the Unix socket. Over MCP, and for a refused caller or a
// deleted secret on any of them, the error carries the server's text, not a
// value of this package for errors.Is.
func OpenSecrets(ctx context.Context, cfg *BackendConfig) (SecretsConn, error) {
	if cfg == nil {
		cfg = &BackendConfig{}
	}
	protocol := cfg.Protocol
	if protocol == "" {
		protocol = ProtocolUnixGRPC
	}
	tr, err := newSecretsTransport(protocol, cfg)
	if err != nil {
		return nil, err
	}
	client, err := qrdbsdk.NewClient(tr)
	if err != nil {
		return nil, &SecretsConnectError{Protocol: protocol, Err: err}
	}
	conn := &secretsConn{client: client, secrets: client.Credentials(), token: cfg.JWTToken}
	if conn.lifecycle, err = client.CredentialLifecycle(); err == nil {
		err = client.Connect(conn.bearer(ctx))
	}
	if err != nil {
		_ = client.Close()
		return nil, &SecretsConnectError{Protocol: protocol, Err: err}
	}
	return conn, nil
}

// newSecretsTransport builds the go-qrdb transport of a protocol.
func newSecretsTransport(protocol Protocol, cfg *BackendConfig) (qrdbtransport.Transport, error) {
	switch protocol {
	case ProtocolREST, ProtocolGRPC, ProtocolUnix, ProtocolUnixGRPC, ProtocolMCP:
	default:
		return nil, &SecretsTransportUnsupportedError{Protocol: protocol}
	}
	if len(cfg.Headers) != 0 {
		return nil, &SecretsFieldUnsupportedError{Protocol: protocol, Field: "Headers"}
	}
	if cfg.JWTToken != "" && (protocol == ProtocolREST || protocol == ProtocolMCP) {
		return nil, &SecretsFieldUnsupportedError{Protocol: protocol, Field: "JWTToken"}
	}
	address, err := secretsAddress(protocol, cfg.Address)
	if err != nil {
		return nil, err
	}
	tlsConfig, err := secretsTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	opts := []qrdbtransport.Option{qrdbtransport.WithAddress(address), qrdbtransport.WithTLSConfig(tlsConfig)}
	switch protocol {
	case ProtocolREST:
		return qrdbrest.New(opts...)
	case ProtocolGRPC:
		return qrdbgrpc.New(opts...)
	case ProtocolMCP:
		return qrdbmcp.New(opts...)
	default:
		return qrdbunix.New(opts...)
	}
}

// secretsAddress returns the address in the form go-qrdb's transport takes:
// an absolute socket path, a host and port for gRPC, an https URL for REST
// and MCP. An address may leave the scheme out.
func secretsAddress(protocol Protocol, address string) (string, error) {
	if protocol == ProtocolUnix || protocol == ProtocolUnixGRPC {
		if address == "" {
			address = DefaultUnixSocketPath
		}
		return filepath.Abs(strings.TrimPrefix(address, "unix://"))
	}
	if address == "" {
		// The REST default names http, which no xkmsd serves.
		address = strings.TrimPrefix(defaultAddressForProtocol(protocol), "http://")
	}
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	u, err := url.Parse(address)
	if err != nil {
		return "", &InvalidURLError{Err: err}
	}
	if u.Scheme != "https" {
		return "", &SecretsPlaintextError{Address: address}
	}
	if protocol == ProtocolGRPC {
		return u.Host, nil
	}
	if protocol == ProtocolMCP && strings.Trim(u.Path, "/") == "" {
		u.Path = secretsMCPPath
	}
	return u.String(), nil
}

// secretsTLSConfig builds the TLS configuration of a connection. It is never
// nil. TLSConfig wins over the files, as in the other clients. A pin alone
// replaces the chain check; beside a CA file or a TLSConfig it is checked as
// well.
func secretsTLSConfig(cfg *BackendConfig) (*tls.Config, error) {
	switch {
	case cfg.TLSCertFile != "" && cfg.TLSKeyFile == "":
		return nil, &IncompleteTLSMaterialError{Missing: "TLSKeyFile"}
	case cfg.TLSKeyFile != "" && cfg.TLSCertFile == "":
		return nil, &IncompleteTLSMaterialError{Missing: "TLSCertFile"}
	}
	tlsConfig, err := qrdbtransport.BuildTLSConfig(qrdbtransport.TLSBuildOptions{
		Custom:   cfg.TLSConfig,
		Enabled:  true,
		CAFile:   cfg.TLSCAFile,
		CertFile: cfg.TLSCertFile,
		KeyFile:  cfg.TLSKeyFile,
	})
	if err != nil {
		return nil, err
	}
	if cfg.SPKIPin == "" {
		return tlsConfig, nil
	}
	if cfg.TLSConfig == nil && cfg.TLSCAFile == "" {
		pinned := NewSPKIPinnedTLSConfig(cfg.SPKIPin)
		pinned.GetClientCertificate = tlsConfig.GetClientCertificate
		return pinned, nil
	}
	pin, before := VerifySPKIPinnedConnection(cfg.SPKIPin), tlsConfig.VerifyConnection
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if before != nil {
			if err := before(state); err != nil {
				return err
			}
		}
		return pin(state)
	}
	return tlsConfig, nil
}

// secretsConn presents the token on every call. It names each verb rather
// than embedding the clients, so a verb go-qrdb adds does not compile here
// until it presents the token too.
type secretsConn struct {
	client    *qrdbsdk.Client
	secrets   SecretsClient
	lifecycle SecretsLifecycleClient
	token     string
}

var _ SecretsConn = (*secretsConn)(nil)

// bearer adds the token to the metadata of a call, where the gRPC and Unix
// transports send it from.
func (c *secretsConn) bearer(ctx context.Context) context.Context {
	if c.token == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+c.token)
}

// Close ends the connection.
func (c *secretsConn) Close() error { return c.client.Close() }

// CredentialSubmit forwards to go-qrdb's client.
func (c *secretsConn) CredentialSubmit(ctx context.Context, req *SecretsSubmitRequest) error {
	return c.secrets.CredentialSubmit(c.bearer(ctx), req)
}

// CredentialStrategy forwards to go-qrdb's client.
func (c *secretsConn) CredentialStrategy(ctx context.Context) (*SecretsStrategyResponse, error) {
	return c.secrets.CredentialStrategy(c.bearer(ctx))
}

// CredentialDelete forwards to go-qrdb's client.
func (c *secretsConn) CredentialDelete(ctx context.Context, name string) error {
	return c.secrets.CredentialDelete(c.bearer(ctx), name)
}

// CredentialList forwards to go-qrdb's client.
func (c *secretsConn) CredentialList(ctx context.Context, req *SecretsListRequest) (*SecretsListResponse, error) {
	return c.secrets.CredentialList(c.bearer(ctx), req)
}

// CredentialRotate forwards to go-qrdb's client.
func (c *secretsConn) CredentialRotate(ctx context.Context, req *SecretsRotateRequest) (*SecretsRotateResponse, error) {
	return c.secrets.CredentialRotate(c.bearer(ctx), req)
}

// CredentialSetRotationPolicy forwards to go-qrdb's client.
func (c *secretsConn) CredentialSetRotationPolicy(ctx context.Context, req *SecretsSetRotationPolicyRequest) error {
	return c.secrets.CredentialSetRotationPolicy(c.bearer(ctx), req)
}

// CredentialRotationPolicy forwards to go-qrdb's client.
func (c *secretsConn) CredentialRotationPolicy(ctx context.Context, name string) (*SecretsRotationPolicyResponse, error) {
	return c.secrets.CredentialRotationPolicy(c.bearer(ctx), name)
}

// CredentialMigrationConflicts forwards to go-qrdb's client.
func (c *secretsConn) CredentialMigrationConflicts(ctx context.Context) (*SecretsMigrationConflictsResponse, error) {
	return c.secrets.CredentialMigrationConflicts(c.bearer(ctx))
}

// CredentialResolveMigrationConflict forwards to go-qrdb's client.
func (c *secretsConn) CredentialResolveMigrationConflict(ctx context.Context, req *SecretsResolveMigrationConflictRequest) error {
	return c.secrets.CredentialResolveMigrationConflict(c.bearer(ctx), req)
}

// CredentialRetrieveVersionBuffer forwards to go-qrdb's client.
func (c *secretsConn) CredentialRetrieveVersionBuffer(ctx context.Context, req *SecretsRetrieveVersionRequest) (*SecretsBuffer, error) {
	return c.secrets.CredentialRetrieveVersionBuffer(c.bearer(ctx), req)
}

// CredentialListVersions forwards to go-qrdb's client.
func (c *secretsConn) CredentialListVersions(ctx context.Context, req *SecretsListVersionsRequest) (*SecretsListVersionsResponse, error) {
	return c.secrets.CredentialListVersions(c.bearer(ctx), req)
}

// CredentialGCExpired forwards to go-qrdb's client.
func (c *secretsConn) CredentialGCExpired(ctx context.Context, req *SecretsGCRequest) (*SecretsGCResponse, error) {
	return c.secrets.CredentialGCExpired(c.bearer(ctx), req)
}

// CredentialStore forwards to go-qrdb's client.
func (c *secretsConn) CredentialStore(ctx context.Context, name string, value []byte) error {
	return c.secrets.CredentialStore(c.bearer(ctx), name, value)
}

// CredentialRetrieveBuffer forwards to go-qrdb's client.
func (c *secretsConn) CredentialRetrieveBuffer(ctx context.Context, name string) (*SecretsBuffer, error) {
	return c.secrets.CredentialRetrieveBuffer(c.bearer(ctx), name)
}

// CredentialSoftDelete forwards to go-qrdb's client.
func (c *secretsConn) CredentialSoftDelete(ctx context.Context, req *SecretsSoftDeleteRequest) error {
	return c.lifecycle.CredentialSoftDelete(c.bearer(ctx), req)
}

// CredentialUndelete forwards to go-qrdb's client.
func (c *secretsConn) CredentialUndelete(ctx context.Context, req *SecretsUndeleteRequest) error {
	return c.lifecycle.CredentialUndelete(c.bearer(ctx), req)
}

// CredentialDestroyVersions forwards to go-qrdb's client.
func (c *secretsConn) CredentialDestroyVersions(ctx context.Context, req *SecretsDestroyVersionsRequest) error {
	return c.lifecycle.CredentialDestroyVersions(c.bearer(ctx), req)
}

// CredentialSetMetadata forwards to go-qrdb's client.
func (c *secretsConn) CredentialSetMetadata(ctx context.Context, req *SecretsSetMetadataRequest) error {
	return c.lifecycle.CredentialSetMetadata(c.bearer(ctx), req)
}

// CredentialDescribe forwards to go-qrdb's client.
func (c *secretsConn) CredentialDescribe(ctx context.Context, req *SecretsDescribeRequest) (*SecretsDescribeResponse, error) {
	return c.lifecycle.CredentialDescribe(c.bearer(ctx), req)
}

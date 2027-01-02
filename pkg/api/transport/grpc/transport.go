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

// Package grpc provides a gRPC transport implementation for the xkms SDK.
package grpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/grpcauth"
	"github.com/jeremyhahn/go-xkms/pkg/trust/bootstrap"
	"github.com/jeremyhahn/go-xkms/pkg/types"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

var (
	// ErrNotConnected is returned when the client is not connected.
	ErrNotConnected = errors.New("client not connected")
	// ErrNotSupported is returned when an operation is not supported.
	ErrNotSupported = errors.New("operation not supported by this protocol")
	// ErrConnectionFailed is returned when a connection fails.
	ErrConnectionFailed = errors.New("connection failed")
)

// Transport implements the transport.Client interface using gRPC.
type Transport struct {
	config *transport.Config

	// mu guards conn, client and connected, which Connect and Close replace
	// while calls run. It is not held during a call.
	mu        sync.RWMutex
	conn      *grpc.ClientConn
	client    pb.KeystoreServiceClient
	connected bool

	// credsOpt is the transport credentials DialOption (TLS, possibly mTLS, or
	// insecure) of the connection notLeaderInterceptor is installed on. The
	// interceptor redials the leader with the SAME credentials the caller's
	// original connection presents: the caller's own identity must reach the
	// leader, never a delegated one. Connect sets it for each connection on a
	// Transport that serves only that connection's interceptor.
	credsOpt grpc.DialOption
}

// New creates a new gRPC transport with the given options.
func New(opts ...transport.Option) (*Transport, error) {
	cfg := transport.DefaultConfig()
	if err := transport.ApplyOptions(cfg, opts...); err != nil {
		return nil, err
	}

	return &Transport{
		config: cfg,
	}, nil
}

// NewWithConfig creates a new gRPC transport with the given configuration.
func NewWithConfig(cfg *transport.Config) (*Transport, error) {
	if cfg == nil {
		cfg = transport.DefaultConfig()
	}

	return &Transport{
		config: cfg,
	}, nil
}

// NewWithClient returns a connected Transport whose RPCs go through client
// instead of a dialed connection: the MCP transport passes a
// KeystoreServiceClient built on a connection whose RPCs are go-qrdb's
// derived MCP tools, and so reuses this transport's request and response
// conversion. Conn returns nil and Close closes nothing: the caller owns
// whatever client is built on.
func NewWithClient(cfg *transport.Config, client pb.KeystoreServiceClient) *Transport {
	if cfg == nil {
		cfg = transport.DefaultConfig()
	}
	return &Transport{
		config:    cfg,
		client:    client,
		connected: client != nil,
	}
}

// transportCredentialsOption builds the grpc.DialOption carrying this
// transport's configured transport credentials (TLS, possibly mTLS, or
// insecure). It is used both for the primary connection and, via credsOpt, to
// redial a redirected leader with the identical credentials.
func (t *Transport) transportCredentialsOption() (grpc.DialOption, error) {
	if !t.config.TLSEnabled {
		// TLSEnabled=false is the caller's own explicit transport.Config choice.
		return grpc.WithTransportCredentials(insecure.NewCredentials()), nil // insecure-ok: explicit-config transport. Allowlisted in Makefile check-insecure-tls.
	}

	// A caller-built tls.Config (transport.WithTLSConfig: a CA bundle held
	// in memory, hardware-backed mTLS, pinning) is used as given; without
	// one, the configuration is built from the file paths below.
	if t.config.TLSConfig != nil {
		tlsConfig := t.config.TLSConfig.Clone()
		if tlsConfig.MinVersion < tls.VersionTLS13 {
			tlsConfig.MinVersion = tls.VersionTLS13
		}
		return grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)), nil
	}

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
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

	if t.config.SPKIPin != "" {
		tlsConfig = bootstrap.PinTLSConfig(tlsConfig, t.config.SPKIPin)
	}

	return grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)), nil
}

// authDialOptions returns the dial options that authenticate every RPC: the
// configured JWT (transport.WithJWTToken) as bearer metadata. A
// connection to a redirected leader carries the same options.
func (t *Transport) authDialOptions() []grpc.DialOption {
	if t.config == nil {
		return nil
	}
	return grpcauth.DialOptions(t.config.JWTToken)
}

// Connect establishes a connection to the xkms server via gRPC. It replaces the
// connection of an earlier call, which it closes first, so a Connect that fails
// always leaves the transport disconnected.
func (t *Transport) Connect(ctx context.Context) error {
	t.disconnect()

	credsOpt, err := t.transportCredentialsOption()
	if err != nil {
		return err
	}

	// The interceptor gets the credentials of its own connection, so a later
	// Connect does not change them under a call that is still running.
	dialed := &Transport{config: t.config, credsOpt: credsOpt}
	opts := []grpc.DialOption{
		credsOpt,
		grpc.WithChainUnaryInterceptor(dialed.notLeaderInterceptor),
	}
	opts = append(opts, t.authDialOptions()...)

	// Connect to the server
	conn, err := grpc.NewClient(t.config.Address, opts...)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConnectionFailed, err)
	}

	// Test connection with health check
	client := pb.NewKeystoreServiceClient(conn)
	if _, err = client.Health(ctx, &pb.HealthRequest{}); err != nil {
		closeConn(conn)
		return fmt.Errorf("%w: %w", ErrConnectionFailed, err)
	}

	t.replaceConn(conn, client)
	return nil
}

// disconnect closes the connection, if there is one, and forgets it.
func (t *Transport) disconnect() {
	t.replaceConn(nil, nil)
}

// replaceConn makes conn and client the connection of the transport and closes
// the one they replace. Both are nil to leave the transport disconnected.
func (t *Transport) replaceConn(conn *grpc.ClientConn, client pb.KeystoreServiceClient) {
	t.mu.Lock()
	old := t.conn
	t.conn, t.client, t.connected = conn, client, client != nil
	t.mu.Unlock()
	closeConn(old)
}

// closeConn closes conn, if there is one, and logs a failure.
func closeConn(conn *grpc.ClientConn) {
	if conn == nil {
		return
	}
	// Close has already closed the connection it leaves behind.
	if err := conn.Close(); err != nil && status.Code(err) != codes.Canceled {
		log.Printf("failed to close gRPC connection: %v", err)
	}
}

// currentClient returns the client of the current connection, or nil without
// one. A method takes it once, for its check and its call, because Connect may
// replace it at any time.
func (t *Transport) currentClient() pb.KeystoreServiceClient {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.client
}

// connectedClient is currentClient for a method that also refuses after Close.
func (t *Transport) connectedClient() pb.KeystoreServiceClient {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if !t.connected {
		return nil
	}
	return t.client
}

// Close closes the gRPC connection.
func (t *Transport) Close() error {
	conn := t.Conn()
	if conn != nil {
		if err := conn.Close(); err != nil {
			return err
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn == conn { // a Connect may have replaced it meanwhile
		t.connected = false
	}
	return nil
}

// Conn returns the underlying gRPC connection.
func (t *Transport) Conn() *grpc.ClientConn {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.conn
}

// Client returns the gRPC client for direct access.
func (t *Transport) Client() pb.KeystoreServiceClient {
	return t.currentClient()
}

// Config returns the transport configuration.
func (t *Transport) Config() *transport.Config {
	return t.config
}

// Health checks the health of the server.
func (t *Transport) Health(ctx context.Context) (*transport.HealthResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.Health(ctx, &pb.HealthRequest{})
	if err != nil {
		return nil, err
	}

	return &transport.HealthResponse{
		Status:  resp.Status,
		Version: resp.Version,
	}, nil
}

// ListBackends returns a list of available backends.
func (t *Transport) ListBackends(ctx context.Context, opts ...transport.ListOption) (*transport.ListBackendsResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.ListBackends(ctx, &pb.ListBackendsRequest{})
	if err != nil {
		return nil, err
	}

	backends := make([]transport.BackendInfo, len(resp.Backends))
	for i, b := range resp.Backends {
		backends[i] = transport.BackendInfo{
			ID:             b.Name,
			Type:           b.Type,
			HardwareBacked: b.HardwareBacked,
			Capabilities: transport.BackendCapabilities{
				Keys:                true,
				HardwareBacked:      b.HardwareBacked,
				Signing:             b.SupportsSigning,
				Decryption:          b.SupportsDecryption,
				KeyRotation:         b.SupportsRotation,
				SymmetricEncryption: b.SupportsSymmetricEncryption,
			},
		}
	}

	return &transport.ListBackendsResponse{
		Backends: backends,
	}, nil
}

// GetBackend returns information about a specific backend.
func (t *Transport) GetBackend(ctx context.Context, backendID string) (*transport.BackendInfo, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.GetBackendInfo(ctx, &pb.GetBackendInfoRequest{Name: backendID})
	if err != nil {
		return nil, err
	}

	return &transport.BackendInfo{
		ID:             resp.GetBackend().GetName(),
		Type:           resp.GetBackend().GetType(),
		HardwareBacked: resp.GetBackend().GetHardwareBacked(),
		Capabilities: transport.BackendCapabilities{
			Keys:                true,
			HardwareBacked:      resp.GetBackend().GetHardwareBacked(),
			Signing:             resp.GetBackend().GetSupportsSigning(),
			Decryption:          resp.GetBackend().GetSupportsDecryption(),
			KeyRotation:         resp.GetBackend().GetSupportsRotation(),
			SymmetricEncryption: resp.GetBackend().GetSupportsSymmetricEncryption(),
		},
	}, nil
}

// GenerateKey generates a new key.
func (t *Transport) GenerateKey(ctx context.Context, req *transport.GenerateKeyRequest) (*transport.GenerateKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.GenerateKeyRequest{
		KeyId:      req.KeyID,
		Backend:    req.Backend,
		KeyType:    req.KeyType,
		KeySize:    int32(req.KeySize),
		Curve:      req.Curve,
		Hash:       req.Hash,
		Algorithm:  req.Algorithm,
		Exportable: req.Exportable,
		Sensitive:  req.Sensitive,
		TpmPolicy:  req.TPMPolicy,
	}

	resp, err := client.GenerateKey(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.GenerateKeyResponse{
		KeyID:        resp.KeyId,
		KeyType:      resp.KeyType,
		PublicKeyPEM: resp.PublicKeyPem,
	}, nil
}

// ListKeys returns a list of keys in the specified backend.
func (t *Transport) ListKeys(ctx context.Context, backend string, opts ...transport.ListOption) (*transport.ListKeysResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.ListKeys(ctx, &pb.ListKeysRequest{Backend: backend})
	if err != nil {
		return nil, err
	}

	keys := make([]transport.KeyInfo, len(resp.Keys))
	for i, k := range resp.Keys {
		keys[i] = transport.KeyInfo{
			KeyID:      k.KeyId,
			KeyType:    k.KeyType,
			Algorithm:  k.Algorithm,
			Backend:    k.Backend,
			KeyVersion: k.KeyVersion,
		}
	}

	return &transport.ListKeysResponse{
		Keys: keys,
	}, nil
}

// GetKey returns information about a specific key.
func (t *Transport) GetKey(ctx context.Context, backend, keyID string) (*transport.GetKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.GetKey(ctx, &pb.GetKeyRequest{
		KeyId:   keyID,
		Backend: backend,
	})
	if err != nil {
		return nil, err
	}

	return &transport.GetKeyResponse{
		KeyInfo: transport.KeyInfo{
			KeyID:      resp.GetKey().GetKeyId(),
			KeyType:    resp.GetKey().GetKeyType(),
			Algorithm:  resp.GetKey().GetAlgorithm(),
			Backend:    resp.GetKey().GetBackend(),
			KeyVersion: resp.GetKey().GetKeyVersion(),
		},
		PublicKeyPEM: resp.GetPublicKeyPem(),
	}, nil
}

// DeleteKey deletes a key.
func (t *Transport) DeleteKey(ctx context.Context, backend, keyID string) (*transport.DeleteKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.DeleteKey(ctx, &pb.DeleteKeyRequest{
		KeyId:   keyID,
		Backend: backend,
	})
	if err != nil {
		return nil, err
	}

	return &transport.DeleteKeyResponse{
		Success: resp.Success,
		Message: resp.Message,
	}, nil
}

// Sign signs data with the specified key.
func (t *Transport) Sign(ctx context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.SignRequest{
		KeyId:              req.KeyID,
		Backend:            req.Backend,
		Data:               req.Data,
		Hash:               req.Hash,
		Padding:            req.Padding,
		SaltLength:         int32(req.SaltLength),
		DataIsDigest:       req.DataIsDigest,
		KeyStore:           req.KeyStore,
		KeyVersion:         req.KeyVersion,
		SignatureAlgorithm: req.SignatureAlgorithm,
	}

	resp, err := client.Sign(ctx, pbReq)
	if err != nil {
		// A version conflict keeps its sentinel across the wire: the
		// caller retries a rotation and refuses anything else.
		return nil, pbconv.VersionConflictFromStatus(err)
	}

	return &transport.SignResponse{
		Signature:  resp.Signature,
		KeyVersion: resp.KeyVersion,
		Hash:       resp.Hash,
	}, nil
}

// Verify verifies a signature.
func (t *Transport) Verify(ctx context.Context, req *transport.VerifyRequest) (*transport.VerifyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.VerifyRequest{
		KeyId:        req.KeyID,
		Backend:      req.Backend,
		Data:         req.Data,
		Signature:    req.Signature,
		Hash:         req.Hash,
		Padding:      req.Padding,
		SaltLength:   int32(req.SaltLength),
		DataIsDigest: req.DataIsDigest,
		KeyVersion:   req.KeyVersion,
	}

	resp, err := client.Verify(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.VerifyResponse{
		Valid:      resp.Valid,
		Message:    resp.Message,
		KeyVersion: resp.KeyVersion,
	}, nil
}

// Encrypt encrypts data with the specified key.
func (t *Transport) Encrypt(ctx context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.EncryptRequest{
		KeyId:          req.KeyID,
		Backend:        req.Backend,
		Plaintext:      req.Plaintext,
		AdditionalData: req.AdditionalData,
		Nonce:          req.Nonce,
		Mode:           req.Mode,
		Iv:             req.IV,
		TagSize:        int32(req.TagSize),
	}

	resp, err := client.Encrypt(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.EncryptResponse{
		Ciphertext:   resp.Ciphertext,
		Nonce:        resp.Nonce,
		Tag:          resp.Tag,
		IV:           resp.Iv,
		GCMNonceMode: resp.GcmNonceMode,
		KeyVersion:   resp.KeyVersion,
	}, nil
}

// Decrypt decrypts data with the specified key.
func (t *Transport) Decrypt(ctx context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.DecryptRequest{
		KeyId:          req.KeyID,
		Backend:        req.Backend,
		Ciphertext:     req.Ciphertext,
		Nonce:          req.Nonce,
		Tag:            req.Tag,
		AdditionalData: req.AdditionalData,
		GcmNonceMode:   req.GCMNonceMode,
		Mode:           req.Mode,
		Iv:             req.IV,
		Padding:        req.Padding,
		Hash:           req.Hash,
		Label:          req.Label,
		TagSize:        int32(req.TagSize),
		KeyVersion:     req.KeyVersion,
	}

	resp, err := client.Decrypt(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.DecryptResponse{
		Plaintext:  resp.Plaintext,
		KeyVersion: resp.KeyVersion,
	}, nil
}

// EncryptAsym encrypts data with RSA public key (asymmetric encryption).
func (t *Transport) EncryptAsym(ctx context.Context, req *transport.EncryptAsymRequest) (*transport.EncryptAsymResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.EncryptAsym(ctx, &pb.EncryptAsymRequest{
		KeyId:     req.KeyID,
		Backend:   req.Backend,
		Plaintext: req.Plaintext,
		Hash:      req.Hash,
		Label:     req.Label,
	})
	if err != nil {
		return nil, err
	}

	return &transport.EncryptAsymResponse{
		Ciphertext: resp.Ciphertext,
		KeyVersion: resp.KeyVersion,
	}, nil
}

// GetCertificate returns the certificate for a key.
func (t *Transport) GetCertificate(ctx context.Context, backend, keyID string) (*transport.GetCertificateResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.GetCert(ctx, &pb.GetCertRequest{KeyId: keyID})
	if err != nil {
		return nil, err
	}

	return &transport.GetCertificateResponse{
		KeyID:          keyID,
		CertificatePEM: resp.CertPem,
	}, nil
}

// SaveCertificate saves a certificate for a key.
func (t *Transport) SaveCertificate(ctx context.Context, req *transport.SaveCertificateRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.SaveCert(ctx, &pb.SaveCertRequest{
		KeyId:   req.KeyID,
		CertPem: req.CertificatePEM,
	})
	return err
}

// DeleteCertificate deletes a certificate.
func (t *Transport) DeleteCertificate(ctx context.Context, backend, keyID string) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.DeleteCert(ctx, &pb.DeleteCertRequest{KeyId: keyID})
	return err
}

// CertificateExists checks if a certificate exists for a key.
func (t *Transport) CertificateExists(ctx context.Context, backend, keyID string) (bool, error) {
	client := t.currentClient()
	if client == nil {
		return false, ErrNotConnected
	}

	// Ask the server: an error (a refusal, an unreachable server) is
	// reported, never read as "no certificate".
	resp, err := client.CertExists(ctx, &pb.CertExistsRequest{KeyId: keyID})
	if err != nil {
		return false, &errs.Wrapped{Msg: "certificate exists failed", Err: err}
	}
	return resp.GetExists(), nil
}

// ImportKey imports a key.
func (t *Transport) ImportKey(ctx context.Context, req *transport.ImportKeyRequest) (*transport.ImportKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.ImportKeyRequest{
		KeyId:       req.KeyID,
		Backend:     req.Backend,
		WrappedKey:  req.WrappedKeyMaterial,
		Algorithm:   req.Algorithm,
		ImportToken: req.ImportToken,
		KeyType:     req.KeyType,
		KeySize:     importKeySize(req),
		Curve:       req.Curve,
		Hash:        req.Hash,
		Partition:   req.Partition,
		Metadata:    req.Metadata,
		Exportable:  req.Exportable,
		Sensitive:   req.Sensitive,
	}

	resp, err := client.ImportKey(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.ImportKeyResponse{
		Success:      resp.Success,
		KeyID:        resp.KeyId,
		Message:      resp.Message,
		PublicKeyPEM: "", // Not returned in gRPC response
	}, nil
}

// importKeySize is the key_size an ImportKeyRequest message carries: KeySize,
// or, for a symmetric key sent with no KeySize, AESKeySize. The message has no
// aes_key_size field, and the service reads AESKeySize only as that fallback
// (pkg/xkms buildImportKeyAttributes), so folding it in here gives the call
// the meaning over gRPC and MCP (whose derived tools carry this message) that
// it has over REST and the legacy MCP handler. Without it a 128- or 192-bit
// key named only by aes_key_size was imported as the AES-256 default.
func importKeySize(req *transport.ImportKeyRequest) int32 {
	if req.KeySize == 0 && (types.AlgorithmSymmetric.Equals(req.KeyType) || types.AlgorithmAES.Equals(req.KeyType)) {
		return int32(req.AESKeySize)
	}
	return int32(req.KeySize)
}

// ExportKey exports a key.
func (t *Transport) ExportKey(ctx context.Context, req *transport.ExportKeyRequest) (*transport.ExportKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.ExportKeyRequest{
		KeyId:             req.KeyID,
		Backend:           req.Backend,
		WrappingAlgorithm: req.Algorithm,
	}

	resp, err := client.ExportKey(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.ExportKeyResponse{
		KeyID:              req.KeyID,
		WrappedKeyMaterial: resp.WrappedKey,
		Algorithm:          resp.Algorithm,
		ImportToken:        resp.ImportToken,
		Metadata:           resp.Metadata,
	}, nil
}

// RotateKey rotates a key.
func (t *Transport) RotateKey(ctx context.Context, req *transport.RotateKeyRequest) (*transport.RotateKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.RotateKeyRequest{
		KeyId:   req.KeyID,
		Backend: req.Backend,
	}

	resp, err := client.RotateKey(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.RotateKeyResponse{
		Success:                    true,
		KeyID:                      resp.KeyId,
		Message:                    "Key rotated successfully",
		PublicKeyPEM:               resp.PublicKeyPem,
		KeyType:                    resp.KeyType,
		KeyVersion:                 resp.KeyVersion,
		CertificateReissueRequired: resp.CertificateReissueRequired,
	}, nil
}

// CreateOTAImageKey creates the ES256 OTA image-signing key of one
// trusted-firmware board.
func (t *Transport) CreateOTAImageKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.GenerateKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.CreateOTAImageKey(ctx, &pb.OTAImageKeyRequest{
		BoardId:   req.BoardID,
		Backend:   req.Backend,
		Algorithm: req.Algorithm,
	})
	if err != nil {
		return nil, err
	}

	return &transport.GenerateKeyResponse{
		KeyID:        resp.KeyId,
		KeyType:      resp.KeyType,
		PublicKeyPEM: resp.PublicKeyPem,
	}, nil
}

// RotateOTAImageKey creates the next version of a board's OTA image-signing
// key and makes it current.
func (t *Transport) RotateOTAImageKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.RotateKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.RotateOTAImageKey(ctx, &pb.OTAImageKeyRequest{
		BoardId:   req.BoardID,
		Backend:   req.Backend,
		Algorithm: req.Algorithm,
	})
	if err != nil {
		return nil, err
	}

	return &transport.RotateKeyResponse{
		Success:                    true,
		KeyID:                      resp.KeyId,
		Message:                    "Key rotated successfully",
		PublicKeyPEM:               resp.PublicKeyPem,
		KeyType:                    resp.KeyType,
		KeyVersion:                 resp.KeyVersion,
		CertificateReissueRequired: resp.CertificateReissueRequired,
	}, nil
}

// ExportOTAImagePublicKey returns the public half of a board's current OTA
// image-signing key.
func (t *Transport) ExportOTAImagePublicKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.OTAImagePublicKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.ExportOTAImagePublicKey(ctx, &pb.OTAImageKeyRequest{
		BoardId:   req.BoardID,
		Backend:   req.Backend,
		Algorithm: req.Algorithm,
	})
	if err != nil {
		return nil, err
	}

	return &transport.OTAImagePublicKeyResponse{
		KeyID:   resp.KeyId,
		BoardID: resp.BoardId,
		Version: resp.Version,
		Raw:     resp.Raw,
		COSEKey: resp.CoseKey,
	}, nil
}

// SignOTAImage signs an OTA image with the current version of its board's
// key, which the response's KeyVersion names.
func (t *Transport) SignOTAImage(ctx context.Context, req *transport.OTAImageSignRequest) (*transport.SignResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.SignOTAImage(ctx, &pb.SignOTAImageRequest{
		BoardId:      req.BoardID,
		Backend:      req.Backend,
		Data:         req.Data,
		DataIsDigest: req.DataIsDigest,
	})
	if err != nil {
		return nil, err
	}

	return &transport.SignResponse{
		Signature:  resp.Signature,
		KeyVersion: resp.KeyVersion,
		Hash:       resp.Hash,
	}, nil
}

// GetImportParameters gets the parameters needed to import a key.
func (t *Transport) GetImportParameters(ctx context.Context, req *transport.GetImportParametersRequest) (*transport.GetImportParametersResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.GetImportParametersRequest{
		Backend:           req.Backend,
		KeyId:             req.KeyID,
		WrappingAlgorithm: req.Algorithm,
		KeyType:           req.KeyType,
		KeySize:           int32(req.KeySize),
		Curve:             req.Curve,
	}

	resp, err := client.GetImportParameters(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	expiresAt := ""
	if resp.ExpiresAt != nil {
		// RFC 3339 in UTC: the format every transport writes and the CLI parses.
		expiresAt = resp.ExpiresAt.AsTime().UTC().Format(time.RFC3339Nano)
	}

	return &transport.GetImportParametersResponse{
		WrappingPublicKey: resp.WrappingPublicKey,
		ImportToken:       resp.ImportToken,
		Algorithm:         resp.Algorithm,
		KeySpec:           resp.KeySpec,
		ExpiresAt:         expiresAt,
	}, nil
}

// WrapKey wraps key material for secure transport.
func (t *Transport) WrapKey(ctx context.Context, req *transport.WrapKeyRequest) (*transport.WrapKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.WrapKeyRequest{
		Backend:           req.Backend,
		KeyMaterial:       req.KeyMaterial,
		Algorithm:         req.Algorithm,
		ImportToken:       req.ImportToken,
		WrappingPublicKey: req.WrappingPublicKey,
		KeySpec:           req.KeySpec,
	}

	resp, err := client.WrapKey(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.WrapKeyResponse{
		WrappedKeyMaterial: resp.WrappedKey,
		Algorithm:          resp.Algorithm,
		ImportToken:        resp.ImportToken,
		Metadata:           resp.Metadata,
	}, nil
}

// UnwrapKey unwraps key material.
func (t *Transport) UnwrapKey(ctx context.Context, req *transport.UnwrapKeyRequest) (*transport.UnwrapKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.UnwrapKeyRequest{
		Backend:           req.Backend,
		WrappedKey:        req.WrappedKeyMaterial,
		Algorithm:         req.Algorithm,
		ImportToken:       req.ImportToken,
		WrappingPublicKey: req.WrappingPublicKey,
		KeySpec:           req.KeySpec,
		Metadata:          req.Metadata,
	}

	resp, err := client.UnwrapKey(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.UnwrapKeyResponse{
		KeyMaterial: resp.KeyMaterial,
	}, nil
}

// CopyKey copies a key from one backend to another.
func (t *Transport) CopyKey(ctx context.Context, req *transport.CopyKeyRequest) (*transport.CopyKeyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.CopyKeyRequest{
		SourceBackend:     req.SourceBackend,
		SourceKeyId:       req.SourceKeyID,
		DestBackend:       req.DestBackend,
		DestKeyId:         req.DestKeyID,
		WrappingAlgorithm: req.Algorithm,
	}

	resp, err := client.CopyKey(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.CopyKeyResponse{
		Success: resp.Success,
		KeyID:   resp.DestKeyId,
		Message: resp.Message,
	}, nil
}

// DeriveKey derives a key using the specified algorithm and parameters.
func (t *Transport) DeriveKey(ctx context.Context, req *transport.DeriveKeyRequest) (*transport.DeriveKeyResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.DeriveKeyRequest{
		Backend:          req.Backend,
		KeyId:            req.KeyID,
		Algorithm:        req.Algorithm,
		InputKeyMaterial: req.InputKeyMaterial,
		Salt:             req.Salt,
		Info:             req.Info,
		PeerPublicKey:    req.PeerPublicKey,
		KeyLength:        int32(req.KeyLength),
		Hash:             req.Hash,
		Iterations:       int32(req.Iterations),
		Prf:              req.PRF,
		Label:            req.Label,
		Context:          req.Context,
		Counter:          req.Counter,
		UseCofactor:      req.UseCofactor,
		StoreResult:      req.StoreResult,
		DerivedKeyId:     req.DerivedKeyID,
		DerivedKeyType:   req.DerivedKeyType,
		KeyVersion:       req.KeyVersion,
	}

	resp, err := client.DeriveKey(ctx, pbReq)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "derive key failed", Err: err}
	}

	return &transport.DeriveKeyResponse{
		DerivedKey: resp.DerivedKey,
		KeyID:      resp.KeyId,
		Algorithm:  resp.Algorithm,
		KeyLength:  int(resp.KeyLength),
		KeyVersion: resp.KeyVersion,
	}, nil
}

// DeriveKeyECDH performs ECDH key agreement and derives a symmetric key.
func (t *Transport) DeriveKeyECDH(ctx context.Context, req *transport.DeriveKeyECDHRequest) (*transport.DeriveKeyECDHResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.DeriveKeyECDHRequest{
		KeyId:         req.KeyID,
		Backend:       req.Backend,
		PeerPublicKey: req.PeerPublicKey,
		KdfAlgorithm:  req.KDFAlgorithm,
		KdfHash:       req.KDFHash,
		KdfSalt:       req.KDFSalt,
		KdfInfo:       req.KDFInfo,
		KdfLabel:      req.KDFLabel,
		KeyLength:     int32(req.KeyLength),
		KeyVersion:    req.KeyVersion,
	}

	resp, err := client.DeriveKeyECDH(ctx, pbReq)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "derive key ECDH failed", Err: err}
	}

	return &transport.DeriveKeyECDHResponse{
		DerivedKey: resp.DerivedKey,
		KeyVersion: resp.KeyVersion,
	}, nil
}

// WrapKeyByID wraps a target key using a wrapping key, both identified by key IDs.
func (t *Transport) WrapKeyByID(ctx context.Context, req *transport.WrapKeyByIDRequest) (*transport.WrapKeyByIDResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.WrapKeyByIDRequest{
		WrappingKeyId:      req.WrappingKeyID,
		WrappingKeyBackend: req.WrappingKeyBackend,
		TargetKeyId:        req.TargetKeyID,
		TargetKeyBackend:   req.TargetKeyBackend,
		TargetKeyMaterial:  req.TargetKeyMaterial,
		Algorithm:          req.Algorithm,
		Iv:                 req.IV,
		Aad:                req.AAD,
		// #nosec G115 - CK_GCM_PARAMS.ulTagBits is one of 96..128.
		TagBits:   int32(req.TagBits),
		OaepLabel: req.OAEPLabel,
	}

	resp, err := client.WrapKeyByID(ctx, pbReq)
	if err != nil {
		// A wrapping key refused for its size keeps its type.
		return nil, &errs.Wrapped{Msg: "wrap key by ID failed", Err: pbconv.RSAKeySizeFromStatus(err)}
	}

	return &transport.WrapKeyByIDResponse{
		WrappedKey:         resp.WrappedKey,
		Algorithm:          resp.Algorithm,
		WrappingKeyVersion: resp.WrappingKeyVersion,
	}, nil
}

// UnwrapKeyByID unwraps key material and imports it as a new key.
func (t *Transport) UnwrapKeyByID(ctx context.Context, req *transport.UnwrapKeyByIDRequest) (*transport.UnwrapKeyByIDResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.UnwrapKeyByIDRequest{
		WrappedKey:           req.WrappedKey,
		UnwrappingKeyId:      req.UnwrappingKeyID,
		UnwrappingKeyBackend: req.UnwrappingKeyBackend,
		Algorithm:            req.Algorithm,
		Iv:                   req.IV,
		Aad:                  req.AAD,
		// #nosec G115 - CK_GCM_PARAMS.ulTagBits is one of 96..128.
		TagBits:              int32(req.TagBits),
		OaepLabel:            req.OAEPLabel,
		TargetKeyId:          req.TargetKeyID,
		TargetKeyBackend:     req.TargetKeyBackend,
		TargetKeyType:        req.TargetKeyType,
		TargetKeySize:        int32(req.TargetKeySize),
		TargetCurve:          req.TargetCurve,
		TargetPartition:      req.TargetPartition,
		TargetExportable:     req.TargetExportable,
		UnwrappingKeyVersion: req.UnwrappingKeyVersion,
	}

	resp, err := client.UnwrapKeyByID(ctx, pbReq)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "unwrap key by ID failed", Err: err}
	}

	return &transport.UnwrapKeyByIDResponse{
		KeyID:   resp.KeyId,
		Backend: resp.Backend,
		Success: resp.Success,
		Message: resp.Message,
	}, nil
}

// ExportKeyMaterial exports raw symmetric key bytes for extractable keys.
func (t *Transport) ExportKeyMaterial(ctx context.Context, req *transport.ExportKeyMaterialRequest) (*transport.ExportKeyMaterialResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.ExportKeyMaterialRequest{
		KeyId:   req.KeyID,
		Backend: req.Backend,
	}

	resp, err := client.ExportKeyMaterial(ctx, pbReq)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "export key material failed", Err: err}
	}

	return &transport.ExportKeyMaterialResponse{
		KeyMaterial: resp.KeyMaterial,
		KeyType:     resp.KeyType,
		KeySize:     int(resp.KeySize),
	}, nil
}

// ListCertificates lists all certificates in the specified backend.
func (t *Transport) ListCertificates(ctx context.Context, backend string, opts ...transport.ListOption) (*transport.ListCertificatesResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.ListCertsRequest{}

	resp, err := client.ListCerts(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	certs := make([]transport.CertificateInfo, len(resp.KeyIds))
	for i, keyID := range resp.KeyIds {
		certs[i] = transport.CertificateInfo{
			KeyID: keyID,
		}
	}

	return &transport.ListCertificatesResponse{
		Certificates: certs,
	}, nil
}

// SaveCertificateChain saves a certificate chain for a key.
func (t *Transport) SaveCertificateChain(ctx context.Context, req *transport.SaveCertificateChainRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}

	pbReq := &pb.SaveCertChainRequest{
		KeyId:        req.KeyID,
		CertChainPem: req.ChainPEM,
	}

	_, err := client.SaveCertChain(ctx, pbReq)
	return err
}

// GetCertificateChain returns the certificate chain for a key.
func (t *Transport) GetCertificateChain(ctx context.Context, backend, keyID string) (*transport.GetCertificateChainResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.GetCertChainRequest{
		KeyId: keyID,
	}

	resp, err := client.GetCertChain(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.GetCertificateChainResponse{
		KeyID:    keyID,
		ChainPEM: resp.CertChainPem,
	}, nil
}

// GetTLSCertificate returns the TLS certificate bundle for a key.
func (t *Transport) GetTLSCertificate(ctx context.Context, backend, keyID string) (*transport.GetTLSCertificateResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.GetTLSCertificateRequest{
		Backend: backend,
		KeyId:   keyID,
	}

	resp, err := client.GetTLSCertificate(ctx, pbReq)
	if err != nil {
		return nil, err
	}

	return &transport.GetTLSCertificateResponse{
		KeyID:          keyID,
		CertificatePEM: resp.CertPem,
		ChainPEM:       resp.CertChainPem,
	}, nil
}

// Seal seals data using the backend's sealing mechanism.
func (t *Transport) Seal(ctx context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.Seal(ctx, pbconv.SealRequestToProto(req))
	if err != nil {
		return nil, &errs.Wrapped{Msg: "seal failed", Err: err}
	}
	return pbconv.SealResponseFromProto(resp)
}

// Unseal unseals previously sealed data.
func (t *Transport) Unseal(ctx context.Context, req *transport.UnsealRequest) (*transport.UnsealResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.Unseal(ctx, pbconv.UnsealRequestToProto(req))
	if err != nil {
		return nil, &errs.Wrapped{Msg: "unseal failed", Err: err}
	}

	return &transport.UnsealResponse{
		Plaintext: resp.Plaintext,
	}, nil
}

// CanSeal checks if the backend supports sealing operations.
func (t *Transport) CanSeal(ctx context.Context, backend string) (*transport.CanSealResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.CanSeal(ctx, &pb.CanSealRequest{
		Backend: backend,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "can seal check failed", Err: err}
	}

	return &transport.CanSealResponse{
		CanSeal: resp.CanSeal,
		Backend: backend,
	}, nil
}

// AttestKey requests key attestation from a backend.
func (t *Transport) AttestKey(ctx context.Context, req *transport.AttestKeyRequest) (*transport.AttestKeyResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.AttestKey(ctx, &pb.AttestKeyRequest{
		Backend: req.Backend,
		KeyId:   req.KeyID,
		Nonce:   req.Nonce,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "attest key failed", Err: err}
	}

	return &transport.AttestKeyResponse{
		Format:             resp.Format,
		CertificateChain:   resp.CertificateChain,
		AttestationData:    resp.AttestationData,
		Signature:          resp.Signature,
		SignatureAlgorithm: resp.SignatureAlgorithm,
		Nonce:              resp.Nonce,
		Backend:            resp.Backend,
	}, nil
}

// BootstrapListenerKeys returns the running trust-bootstrap listener's
// public static keys.
func (t *Transport) BootstrapListenerKeys(ctx context.Context) (*transport.BootstrapListenerKeysResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.BootstrapListenerKeys(ctx, &emptypb.Empty{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "bootstrap listener keys failed", Err: err}
	}

	return &transport.BootstrapListenerKeysResponse{
		NoisePublicKey: resp.NoisePublicKey,
		P256PublicKey:  resp.P256PublicKey,
	}, nil
}

// ==================== PIN Operations ====================

// SetSOPIN sets the Security Officer PIN.
func (t *Transport) SetSOPIN(ctx context.Context, req *transport.SetSOPINRequest) error {
	client := t.connectedClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.SetSOPIN(ctx, &pb.SetSOPINRequest{
		CurrentSoPin: req.CurrentSOPIN,
		NewSoPin:     req.NewSOPIN,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "set SO PIN failed", Err: err}
	}

	return nil
}

// SetUserPIN sets the user PIN. Requires SO PIN authorization.
func (t *Transport) SetUserPIN(ctx context.Context, req *transport.SetUserPINRequest) error {
	client := t.connectedClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.SetUserPIN(ctx, &pb.SetUserPINRequest{
		SoPin:      req.SOPIN,
		NewUserPin: req.NewUserPIN,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "set user PIN failed", Err: err}
	}

	return nil
}

// ChangeSOPIN changes the Security Officer PIN.
func (t *Transport) ChangeSOPIN(ctx context.Context, req *transport.ChangeSOPINRequest) error {
	client := t.connectedClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.ChangeSOPIN(ctx, &pb.ChangeSOPINRequest{
		CurrentSoPin: req.CurrentSOPIN,
		NewSoPin:     req.NewSOPIN,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "change SO PIN failed", Err: err}
	}

	return nil
}

// ChangeUserPIN changes the user PIN.
func (t *Transport) ChangeUserPIN(ctx context.Context, req *transport.ChangeUserPINRequest) error {
	client := t.connectedClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.ChangeUserPIN(ctx, &pb.ChangeUserPINRequest{
		CurrentUserPin: req.CurrentUserPIN,
		NewUserPin:     req.NewUserPIN,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "change user PIN failed", Err: err}
	}

	return nil
}

// VerifySOPIN verifies the Security Officer PIN.
func (t *Transport) VerifySOPIN(ctx context.Context, req *transport.VerifySOPINRequest) error {
	client := t.connectedClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.VerifySOPIN(ctx, &pb.VerifySOPINRequest{
		SoPin: req.SOPIN,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "verify SO PIN failed", Err: err}
	}

	return nil
}

// VerifyUserPIN verifies the user PIN.
func (t *Transport) VerifyUserPIN(ctx context.Context, req *transport.VerifyUserPINRequest) error {
	client := t.connectedClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.VerifyUserPIN(ctx, &pb.VerifyUserPINRequest{
		UserPin: req.UserPIN,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "verify user PIN failed", Err: err}
	}

	return nil
}

// GetLockoutStatus returns the current PIN lockout status.
func (t *Transport) GetLockoutStatus(ctx context.Context) (*transport.LockoutStatusResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.GetLockoutStatus(ctx, &emptypb.Empty{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "get lockout status failed", Err: err}
	}

	return &transport.LockoutStatusResponse{
		FailedAttempts:  int(resp.FailedAttempts),
		MaxAttempts:     int(resp.MaxAttempts),
		IsLocked:        resp.IsLocked,
		LockoutUntil:    resp.LockoutUntil,
		RecoverySeconds: int(resp.RecoverySeconds),
	}, nil
}

// ResetLockout resets the PIN lockout counter using SO PIN authorization.
func (t *Transport) ResetLockout(ctx context.Context, req *transport.ResetLockoutRequest) error {
	client := t.connectedClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.ResetLockout(ctx, &pb.ResetLockoutRequest{
		SoPin: req.SOPIN,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "reset lockout failed", Err: err}
	}

	return nil
}

// ==================== CA Operations ====================

// GetCABundle retrieves the CA certificate bundle.
func (t *Transport) GetCABundle(ctx context.Context, req *transport.GetCABundleRequest) (*transport.GetCABundleResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.GetCABundle(ctx, &pb.GetCABundleRequest{
		StoreType: req.StoreType,
		Algorithm: req.Algorithm,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "get CA bundle failed", Err: err}
	}

	return &transport.GetCABundleResponse{
		BundlePEM:    resp.GetBundlePem(),
		Certificates: resp.GetCertificates(),
		ContentType:  resp.GetContentType(),
	}, nil
}

// GetCACertificate retrieves the CA certificate.
func (t *Transport) GetCACertificate(ctx context.Context, req *transport.GetCACertificateRequest) (*transport.GetCACertificateResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.GetCACertificate(ctx, &pb.GetCACertificateRequest{
		Identity: req.Identity,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "get CA certificate failed", Err: err}
	}

	return &transport.GetCACertificateResponse{
		CertificatePEM: resp.GetCertificatePem(),
		Subject:        resp.GetSubject(),
		Issuer:         resp.GetIssuer(),
		SerialNumber:   resp.GetSerialNumber(),
		NotBefore:      resp.GetNotBefore(),
		NotAfter:       resp.GetNotAfter(),
		IsCA:           resp.GetIsCa(),
	}, nil
}

// SignCSR signs a certificate signing request using the CA.
func (t *Transport) SignCSR(ctx context.Context, req *transport.SignCSRRequest) (*transport.SignCSRResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.SignCSR(ctx, &pb.SignCSRRequest{
		CsrPem:       req.CSRPEM,
		Profile:      req.Profile,
		ValidityDays: int32(req.ValidityDays),
		TenantId:     req.TenantID,
		SpiffeKind:   req.SPIFFEKind,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "sign CSR failed", Err: err}
	}

	return &transport.SignCSRResponse{
		CertificatePEM: resp.GetCertificatePem(),
		ChainPEM:       resp.GetChainPem(),
		SerialNumber:   resp.GetSerialNumber(),
	}, nil
}

// IssueCertificate issues a new certificate from the CA.
func (t *Transport) IssueCertificate(ctx context.Context, req *transport.IssueCertificateRequest) (*transport.IssueCertificateResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.IssueCertificate(ctx, &pb.IssueCertificateRequest{
		Profile:      req.Profile,
		CommonName:   req.CommonName,
		Organization: req.Organization,
		Sans:         req.SANs,
		ValidityDays: int32(req.ValidityDays),
		Algorithm:    req.Algorithm,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "issue certificate failed", Err: err}
	}

	return &transport.IssueCertificateResponse{
		CertificatePEM: resp.GetCertificatePem(),
		ChainPEM:       resp.GetChainPem(),
		PrivateKeyPEM:  resp.GetPrivateKeyPem(),
		SerialNumber:   resp.GetSerialNumber(),
	}, nil
}

// RevokeCertificate revokes a certificate by serial number.
func (t *Transport) RevokeCertificate(ctx context.Context, req *transport.RevokeCertificateRequest) (*transport.RevokeCertificateResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	// The wire carries the reason as int32: a reason it cannot hold is
	// refused here, never narrowed into another, possibly assigned, reason.
	if req.Reason < math.MinInt32 || req.Reason > math.MaxInt32 {
		return nil, status.Errorf(codes.InvalidArgument, "unassigned revocation reason %d", req.Reason)
	}

	resp, err := client.RevokeCertificate(ctx, &pb.RevokeCertificateRequest{
		SerialNumber: req.SerialNumber,
		Reason:       int32(req.Reason),
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "revoke certificate failed", Err: err}
	}

	return &transport.RevokeCertificateResponse{
		Success: resp.GetSuccess(),
		Message: resp.GetMessage(),
	}, nil
}

// GenerateCRL generates a certificate revocation list.
func (t *Transport) GenerateCRL(ctx context.Context, _ *transport.GenerateCRLRequest) (*transport.GenerateCRLResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.GenerateCRL(ctx, &pb.GenerateCRLRequest{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "generate CRL failed", Err: err}
	}

	return &transport.GenerateCRLResponse{
		CRLPEM: resp.GetCrlPem(),
	}, nil
}

// OfflineSigningRequests lists the signing requests of the children of an
// offline root still waiting for their certificate, gated on certs:read.
func (t *Transport) OfflineSigningRequests(ctx context.Context, _ *transport.OfflineSigningRequestsRequest) (*transport.OfflineSigningRequestsResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.OfflineSigningRequests(ctx, &pb.OfflineSigningRequestsRequest{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "offline signing requests failed", Err: err}
	}
	out := &transport.OfflineSigningRequestsResponse{
		Requests: make([]transport.OfflineSigningRequest, 0, len(resp.GetRequests())),
		Awaiting: resp.GetAwaiting(),
	}
	if out.Awaiting == nil {
		out.Awaiting = []string{}
	}
	for _, r := range resp.GetRequests() {
		out.Requests = append(out.Requests, transport.OfflineSigningRequest{CommonName: r.GetCommonName(), CSRPEM: r.GetCsrPem()})
	}
	return out, nil
}

// ImportIssuedCA imports one CA certificate the offline root signed, gated
// on certs:issue.
func (t *Transport) ImportIssuedCA(ctx context.Context, req *transport.ImportIssuedCARequest) (*transport.ImportIssuedCAResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	if req == nil {
		return nil, fmt.Errorf("%w: request is required", transport.ErrInvalidRequest)
	}
	resp, err := client.ImportIssuedCA(ctx, &pb.ImportIssuedCARequest{CertificatePem: req.CertificatePEM})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "import issued CA failed", Err: err}
	}
	awaiting := resp.GetAwaiting()
	if awaiting == nil {
		awaiting = []string{}
	}
	return &transport.ImportIssuedCAResponse{CommonName: resp.GetCommonName(), Awaiting: awaiting}, nil
}

// IsRevoked checks if a certificate is revoked by serial number.
func (t *Transport) IsRevoked(ctx context.Context, req *transport.IsRevokedRequest) (*transport.IsRevokedResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.IsRevoked(ctx, &pb.IsRevokedRequest{
		SerialNumber: req.SerialNumber,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "is revoked check failed", Err: err}
	}

	status := &transport.IsRevokedResponse{
		Revoked: resp.GetRevoked(),
		Reason:  int(resp.GetReason()),
		Message: resp.GetMessage(),
	}
	if resp.GetRevokedAt() != nil {
		revokedAt := resp.GetRevokedAt().AsTime()
		status.RevokedAt = &revokedAt
	}
	return status, nil
}

// ==================== TCG CA Operations ====================

// IssueAKCertificate issues an Attestation Key certificate.
func (t *Transport) IssueAKCertificate(ctx context.Context, req *transport.IssueAKCertificateRequest) (*transport.IssueAKCertificateResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.IssueAKCertificate(ctx, &pb.IssueAKCertificateRequest{
		CommonName:   req.CommonName,
		Organization: req.Organization,
		PublicKey:    req.PublicKey,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "issue AK certificate failed", Err: err}
	}

	return &transport.IssueAKCertificateResponse{
		CertificateDER: resp.GetCertificateDer(),
		CertificatePEM: resp.GetCertificatePem(),
		SerialNumber:   resp.GetSerialNumber(),
	}, nil
}

// SignTCGCSR signs a TCG-CSR-IDEVID for device identity enrollment.
func (t *Transport) SignTCGCSR(ctx context.Context, req *transport.SignTCGCSRRequest) (*transport.SignTCGCSRResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.SignTCGCSR(ctx, &pb.SignTCGCSRRequest{
		CommonName:   req.CommonName,
		Organization: req.Organization,
		TcgCsr:       req.TCGCSR,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "sign TCG CSR failed", Err: err}
	}

	return &transport.SignTCGCSRResponse{
		IAKCertDER:    resp.GetIakCertDer(),
		IDevIDCertDER: resp.GetIdevidCertDer(),
	}, nil
}

// EnrollDevice performs complete TCG device enrollment.
func (t *Transport) EnrollDevice(ctx context.Context, req *transport.EnrollDeviceRequest) (*transport.EnrollDeviceResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.EnrollDevice(ctx, &pb.EnrollDeviceRequest{
		CommonName:   req.CommonName,
		Organization: req.Organization,
		PackedCsr:    req.PackedCSR,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "enroll device failed", Err: err}
	}

	return &transport.EnrollDeviceResponse{
		EnrollmentID:    resp.GetEnrollmentId(),
		CredentialBlob:  resp.GetCredentialBlob(),
		EncryptedSecret: resp.GetEncryptedSecret(),
	}, nil
}

// CompleteDeviceEnrollment presents the activated secret for a pending
// enrollment and returns the IAK and IDevID certificates.
func (t *Transport) CompleteDeviceEnrollment(ctx context.Context, req *transport.CompleteDeviceEnrollmentRequest) (*transport.CompleteDeviceEnrollmentResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.CompleteDeviceEnrollment(ctx, &pb.CompleteDeviceEnrollmentRequest{
		EnrollmentId:    req.EnrollmentID,
		ActivatedSecret: req.ActivatedSecret,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "complete device enrollment failed", Err: err}
	}

	return &transport.CompleteDeviceEnrollmentResponse{
		IAKCertDER:    resp.GetIakCertDer(),
		IDevIDCertDER: resp.GetIdevidCertDer(),
	}, nil
}

// IssueLAKCertificate issues a Local Attestation Key certificate in the
// WebAuthn Level 2 section 8.3.1 profile (go-xkms#715).
func (t *Transport) IssueLAKCertificate(ctx context.Context, req *transport.IssueLAKCertificateRequest) (*transport.IssueLAKCertificateResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.IssueLAKCertificate(ctx, &pb.IssueLAKCertificateRequest{
		TpmManufacturer:    req.TPMManufacturer,
		TpmModel:           req.TPMModel,
		TpmFirmwareVersion: req.TPMFirmwareVersion,
		IakCertificateDer:  req.IAKCertificateDER,
		CertifyInfo:        req.CertifyInfo,
		Signature:          req.Signature,
		SignatureAlgorithm: int32(req.SignatureAlgorithm), // #nosec G115 -- x509.SignatureAlgorithm is a small enum
		LakPublicArea:      req.LAKPublicArea,
		Nonce:              req.Nonce,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "issue lak certificate failed", Err: err}
	}

	return &transport.IssueLAKCertificateResponse{
		CertificateDER: resp.GetCertificateDer(),
		CertificatePEM: resp.GetCertificatePem(),
		SerialNumber:   resp.GetSerialNumber(),
	}, nil
}

// ==================== PIV Operations ====================

// ListPIVSlots returns the status of all PIV slots for the specified backend.
func (t *Transport) ListPIVSlots(ctx context.Context, req *transport.ListPIVSlotsRequest) (*transport.ListPIVSlotsResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.ListPIVSlots(ctx, &pb.ListPIVSlotsRequest{
		Backend: req.Backend,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "list PIV slots failed", Err: err}
	}

	slots := make([]transport.PIVSlotStatus, len(resp.Slots))
	for i, s := range resp.Slots {
		slots[i] = transport.PIVSlotStatus{
			Slot:        s.Slot,
			Name:        s.Name,
			Description: s.Description,
			HasCert:     s.HasCert,
			HasKey:      s.HasKey,
			Subject:     s.Subject,
			Algorithm:   s.Algorithm,
			KeySize:     int(s.KeySize),
			NotAfter:    s.NotAfter,
			Fingerprint: s.Fingerprint,
		}
	}

	return &transport.ListPIVSlotsResponse{
		Slots: slots,
	}, nil
}

// GetPIVCertificate retrieves the certificate stored in the specified PIV slot.
func (t *Transport) GetPIVCertificate(ctx context.Context, req *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.GetPIVCertificate(ctx, &pb.GetPIVCertificateRequest{
		Backend: req.Backend,
		Slot:    req.Slot,
		Format:  req.Format,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "get PIV certificate failed", Err: err}
	}

	return &transport.GetPIVCertificateResponse{
		Slot:        resp.Slot,
		Certificate: resp.Certificate,
		Format:      resp.Format,
	}, nil
}

// StorePIVCertificate stores a certificate into the specified PIV slot.
func (t *Transport) StorePIVCertificate(ctx context.Context, req *transport.StorePIVCertificateRequest) error {
	client := t.connectedClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.StorePIVCertificate(ctx, &pb.StorePIVCertificateRequest{
		Backend:     req.Backend,
		Slot:        req.Slot,
		Certificate: req.Certificate,
		Format:      req.Format,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "store PIV certificate failed", Err: err}
	}

	return nil
}

// DeletePIVCertificate removes the certificate from the specified PIV slot.
func (t *Transport) DeletePIVCertificate(ctx context.Context, req *transport.DeletePIVCertificateRequest) error {
	client := t.connectedClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.DeletePIVCertificate(ctx, &pb.DeletePIVCertificateRequest{
		Backend: req.Backend,
		Slot:    req.Slot,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "delete PIV certificate failed", Err: err}
	}

	return nil
}

// GeneratePIVKey generates a new asymmetric key pair in the specified PIV slot.
func (t *Transport) GeneratePIVKey(ctx context.Context, req *transport.GeneratePIVKeyRequest) (*transport.GeneratePIVKeyResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.GeneratePIVKey(ctx, &pb.GeneratePIVKeyRequest{
		Backend:   req.Backend,
		Slot:      req.Slot,
		Algorithm: req.Algorithm,
		Subject:   req.Subject,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "generate PIV key failed", Err: err}
	}

	return &transport.GeneratePIVKeyResponse{
		Slot:        resp.Slot,
		Certificate: resp.Certificate,
		PublicKey:   resp.PublicKey,
	}, nil
}

// ImportPIVCertificate imports an external certificate into the specified PIV slot.
func (t *Transport) ImportPIVCertificate(ctx context.Context, req *transport.StorePIVCertificateRequest) error {
	client := t.connectedClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.ImportPIVCertificate(ctx, &pb.StorePIVCertificateRequest{
		Backend:     req.Backend,
		Slot:        req.Slot,
		Certificate: req.Certificate,
		Format:      req.Format,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "import PIV certificate failed", Err: err}
	}

	return nil
}

// ExportPIVCertificate exports the certificate from the specified PIV slot.
func (t *Transport) ExportPIVCertificate(ctx context.Context, req *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.ExportPIVCertificate(ctx, &pb.GetPIVCertificateRequest{
		Backend: req.Backend,
		Slot:    req.Slot,
		Format:  req.Format,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "export PIV certificate failed", Err: err}
	}

	return &transport.GetPIVCertificateResponse{
		Slot:        resp.Slot,
		Certificate: resp.Certificate,
		Format:      resp.Format,
	}, nil
}

// GeneratePIVCSR generates a Certificate Signing Request for the key in the specified PIV slot.
func (t *Transport) GeneratePIVCSR(ctx context.Context, req *transport.GeneratePIVCSRRequest) (*transport.GeneratePIVCSRResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.GeneratePIVCSR(ctx, &pb.GeneratePIVCSRRequest{
		Backend: req.Backend,
		Slot:    req.Slot,
		Subject: req.Subject,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "generate PIV CSR failed", Err: err}
	}

	return &transport.GeneratePIVCSRResponse{
		Slot: resp.Slot,
		CSR:  resp.Csr,
	}, nil
}

// parseTimestamp parses an RFC3339 timestamp received from the server. An
// empty value yields the zero time silently: the field was never set. A
// non-empty value that fails to parse also yields the zero time -- the
// call still returns the rest of the entity, which is otherwise complete
// -- but it is logged, since it usually means the peer and this binary
// have drifted on the wire encoding.
func parseTimestamp(field, value string) time.Time {
	if value == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		log.Printf("grpc transport: failed to parse timestamp field %s (%q): %v", field, value, err)
		return time.Time{}
	}
	return t
}

// ==================== Tenant Operations ====================

// CreateTenant creates a new tenant.
func (t *Transport) CreateTenant(ctx context.Context, req *transport.CreateTenantRequest) (*transport.CreateTenantResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.CreateTenantRequest{
		Id:                req.ID,
		Name:              req.Name,
		IsolationType:     string(req.IsolationType),
		BarrierAutoUnseal: req.BarrierAutoUnseal,
		AdminUsername:     req.AdminUsername,
		AdminCertPem:      req.AdminCertPEM,
	}

	resp, err := client.CreateTenant(ctx, pbReq)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "create tenant failed", Err: err}
	}

	return &transport.CreateTenantResponse{
		Tenant: pbTenantInfoToTransport(resp.GetTenant()),
	}, nil
}

// GetTenant retrieves a tenant by ID.
func (t *Transport) GetTenant(ctx context.Context, tenantID string) (*transport.GetTenantResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.GetTenant(ctx, &pb.GetTenantRequest{
		TenantId: tenantID,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "get tenant failed", Err: err}
	}

	return &transport.GetTenantResponse{
		Tenant: pbTenantInfoToTransport(resp.GetTenant()),
	}, nil
}

// ListTenants lists all tenants.
func (t *Transport) ListTenants(ctx context.Context) (*transport.ListTenantsResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.ListTenants(ctx, &pb.ListTenantsRequest{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "list tenants failed", Err: err}
	}

	tenants := make([]transport.TenantInfo, len(resp.GetTenants()))
	for i, ti := range resp.GetTenants() {
		tenants[i] = pbTenantInfoToTransport(ti)
	}

	return &transport.ListTenantsResponse{
		Tenants: tenants,
	}, nil
}

// DeleteTenant deletes a tenant.
func (t *Transport) DeleteTenant(ctx context.Context, tenantID string) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.DeleteTenant(ctx, &pb.DeleteTenantRequest{
		TenantId: tenantID,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "delete tenant failed", Err: err}
	}
	return nil
}

// PairDevice pairs req's device into the caller's tenant device registry
// (KeystoreService.PairDevice), gated on device:pair.
func (t *Transport) PairDevice(ctx context.Context, req *transport.PairDeviceRequest) (*transport.PairDeviceResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	if req == nil {
		return nil, transport.ErrInvalidRequest
	}
	version, err := req.ProtocolVersionInt32()
	if err != nil {
		return nil, err
	}
	resp, err := client.PairDevice(ctx, &pb.PairDeviceRequest{
		Id:                         req.ID,
		Name:                       req.Name,
		IdentityKey:                req.IdentityKey,
		AttestationProtocolVersion: version,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "pair device failed", Err: err}
	}
	return &transport.PairDeviceResponse{ID: resp.GetId()}, nil
}

// RevokeDevice revokes the caller's tenant's device deviceID
// (KeystoreService.RevokeDevice), gated on device:revoke.
func (t *Transport) RevokeDevice(ctx context.Context, deviceID string) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	if _, err := client.RevokeDevice(ctx, &pb.RevokeDeviceRequest{Id: deviceID}); err != nil {
		return &errs.Wrapped{Msg: "revoke device failed", Err: err}
	}
	return nil
}

// ShareDevice grants subject use of the caller's tenant's device deviceID
// (KeystoreService.ShareDevice), gated on device:share.
func (t *Transport) ShareDevice(ctx context.Context, deviceID, subject string) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	if _, err := client.ShareDevice(ctx, &pb.ShareDeviceRequest{Id: deviceID, Subject: subject}); err != nil {
		return &errs.Wrapped{Msg: "share device failed", Err: err}
	}
	return nil
}

// UnshareDevice withdraws subject's use of the caller's tenant's device
// deviceID (KeystoreService.UnshareDevice), gated on device:share.
func (t *Transport) UnshareDevice(ctx context.Context, deviceID, subject string) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	if _, err := client.UnshareDevice(ctx, &pb.UnshareDeviceRequest{Id: deviceID, Subject: subject}); err != nil {
		return &errs.Wrapped{Msg: "unshare device failed", Err: err}
	}
	return nil
}

// SyncDevices returns the caller's tenant's device records with their shares
// (KeystoreService.SyncDevices), gated on device:sync.
func (t *Transport) SyncDevices(ctx context.Context) (*transport.SyncDevicesResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.SyncDevices(ctx, &pb.SyncDevicesRequest{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "sync devices failed", Err: err}
	}
	out := &transport.SyncDevicesResponse{Devices: make([]transport.DeviceRecord, 0, len(resp.GetDevices()))}
	for _, record := range resp.GetDevices() {
		if record == nil {
			continue
		}
		out.Devices = append(out.Devices, deviceRecordFromPB(record))
	}
	return out, nil
}

// deviceRecordFromPB is a gRPC device record on the transport wire shape;
// RevokedAt stays nil while the record carries no revocation time.
func deviceRecordFromPB(record *pb.DeviceRecord) transport.DeviceRecord {
	device := transport.DeviceRecord{
		ID:                         record.GetId(),
		Name:                       record.GetName(),
		IdentityKey:                record.GetIdentityKey(),
		AttestationProtocolVersion: int(record.GetAttestationProtocolVersion()),
		PairedBy:                   record.GetPairedBy(),
	}
	if record.GetPairedAt() != nil {
		device.PairedAt = record.GetPairedAt().AsTime()
	}
	if record.GetRevokedAt() != nil {
		revokedAt := record.GetRevokedAt().AsTime()
		device.RevokedAt = &revokedAt
	}
	for _, share := range record.GetShares() {
		if share == nil {
			continue
		}
		entry := transport.DeviceShare{Subject: share.GetSubject(), SharedBy: share.GetSharedBy()}
		if share.GetSharedAt() != nil {
			entry.SharedAt = share.GetSharedAt().AsTime()
		}
		device.Shares = append(device.Shares, entry)
	}
	return device
}

// UpdateTenantEntitlements updates a tenant's feature entitlements.
func (t *Transport) UpdateTenantEntitlements(ctx context.Context, req *transport.UpdateTenantEntitlementsRequest) (*transport.UpdateTenantEntitlementsResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.UpdateTenantEntitlements(ctx, &pb.UpdateTenantEntitlementsRequest{
		TenantId:     req.TenantID,
		Entitlements: tenantEntitlementsToPB(req.Entitlements),
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "update tenant entitlements failed", Err: err}
	}
	return &transport.UpdateTenantEntitlementsResponse{Tenant: pbTenantInfoToTransport(resp.GetTenant())}, nil
}

// UpdateTenantQuotas updates a tenant's resource quotas.
func (t *Transport) UpdateTenantQuotas(ctx context.Context, req *transport.UpdateTenantQuotasRequest) (*transport.UpdateTenantQuotasResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.UpdateTenantQuotas(ctx, &pb.UpdateTenantQuotasRequest{
		TenantId: req.TenantID,
		Quotas:   tenantQuotasToPB(req.Quotas),
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "update tenant quotas failed", Err: err}
	}
	return &transport.UpdateTenantQuotasResponse{Tenant: pbTenantInfoToTransport(resp.GetTenant())}, nil
}

// ==================== Init Ceremony Operations ====================

// SubmitCredential submits a credential for manual mode.
// Note: This endpoint is only available via REST API, not gRPC.
func (t *Transport) SubmitCredential(ctx context.Context, req *transport.CredentialSubmitRequest) (*transport.CredentialSubmitResponse, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if !t.connected {
		return nil, ErrNotConnected
	}
	return nil, ErrNotSupported
}

// GetCredentialStrategy returns the configured credential strategy and the
// resolved PKCS#11 backend PIN strategy (#2262).
func (t *Transport) GetCredentialStrategy(ctx context.Context) (*transport.CredentialStrategyResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.GetCredentialStrategy(ctx, &pb.GetCredentialStrategyRequest{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "get credential strategy failed", Err: err}
	}
	return &transport.CredentialStrategyResponse{
		Strategy:           resp.Strategy,
		AutoUnseal:         resp.AutoUnseal,
		BackendPINStrategy: resp.BackendPinStrategy,
	}, nil
}

// ==================== User Operations ====================
//
// xkms presents its own user model; the backing store is the embedded qrdb
// node, reached over gRPC.

// protoToUserInfo projects a protobuf UserInfo onto its transport form.
func protoToUserInfo(u *pb.UserInfo) transport.UserInfo {
	if u == nil {
		return transport.UserInfo{}
	}
	return transport.UserInfo{
		ID:       u.GetId(),
		Username: u.GetUsername(),
		// The canonical login key travels BOTH ways. The server-side projection
		// was updated without this one, so gRPC and unix clients read an empty
		// Email for a user that has one — the key this PR makes required was
		// unreadable over exactly the transports that send it as a typed field
		// (Codex, go-xkms #190).
		Email:       u.GetEmail(),
		DisplayName: u.GetDisplayName(),
		Roles:       u.GetRoles(),
		Enabled:     u.GetEnabled(),
	}
}

// protoToInviteInfo projects a protobuf InviteInfo onto its transport form.
// A nil message (no invitation minted -- a certificate-only/bootstrap
// create) stays nil, rather than a zero-valued struct that would look like
// an empty token.
func protoToInviteInfo(i *pb.InviteInfo) *transport.InviteInfo {
	if i == nil {
		return nil
	}
	return &transport.InviteInfo{
		Token:     i.GetToken(),
		URL:       i.GetUrl(),
		ExpiresAt: i.GetExpiresAt().AsTime(),
	}
}

// CreateUser creates a new xkms user.
func (t *Transport) CreateUser(ctx context.Context, req *transport.CreateUserRequest) (*transport.GetUserResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.CreateUser(ctx, &pb.CreateUserRequest{
		Username:             req.Username,
		Email:                req.Email,
		WithoutEmailLoginKey: req.WithoutEmailLoginKey,
		DisplayName:          req.DisplayName,
		Role:                 req.Role,
		TenantId:             req.TenantID,
		InviteTtlSeconds:     req.InviteTTLSeconds,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "create user failed", Err: err}
	}
	return &transport.GetUserResponse{User: protoToUserInfo(resp.GetUser()), Invite: protoToInviteInfo(resp.GetInvite())}, nil
}

// ListUsers lists xkms users.
func (t *Transport) ListUsers(ctx context.Context, _ ...transport.ListOption) (*transport.ListUsersResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.ListUsers(ctx, &pb.ListUsersRequest{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "list users failed", Err: err}
	}
	users := make([]transport.UserInfo, len(resp.GetUsers()))
	for i, u := range resp.GetUsers() {
		users[i] = protoToUserInfo(u)
	}
	return &transport.ListUsersResponse{Users: users}, nil
}

// GetUser resolves an xkms user by username.
func (t *Transport) GetUser(ctx context.Context, username string) (*transport.GetUserResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.GetUser(ctx, &pb.GetUserRequest{Username: username})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "get user failed", Err: err}
	}
	return &transport.GetUserResponse{User: protoToUserInfo(resp.GetUser())}, nil
}

// DeleteUser removes an xkms user by username.
func (t *Transport) DeleteUser(ctx context.Context, username string) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	if _, err := client.DeleteUser(ctx, &pb.DeleteUserRequest{Username: username}); err != nil {
		return &errs.Wrapped{Msg: "delete user failed", Err: err}
	}
	return nil
}

// EnableUser enables an xkms user by username.
func (t *Transport) EnableUser(ctx context.Context, username string) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	if _, err := client.EnableUser(ctx, &pb.EnableUserRequest{Username: username}); err != nil {
		return &errs.Wrapped{Msg: "enable user failed", Err: err}
	}
	return nil
}

// DisableUser disables an xkms user by username.
func (t *Transport) DisableUser(ctx context.Context, username string) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	if _, err := client.DisableUser(ctx, &pb.DisableUserRequest{Username: username}); err != nil {
		return &errs.Wrapped{Msg: "disable user failed", Err: err}
	}
	return nil
}

// BindUserCert binds an mTLS certificate SPKI thumbprint to an xkms user.
func (t *Transport) BindUserCert(ctx context.Context, username, thumbprint string, notAfterUnix int64) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	if _, err := client.BindUserCert(ctx, &pb.BindUserCertRequest{
		Username:     username,
		Thumbprint:   thumbprint,
		NotAfterUnix: notAfterUnix,
	}); err != nil {
		return &errs.Wrapped{Msg: "bind user cert failed", Err: err}
	}
	return nil
}

// ListUserCredentials lists the credentials registered to an xkms user.
func (t *Transport) ListUserCredentials(ctx context.Context, username string) (*transport.ListUserCredentialsResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.ListUserCredentials(ctx, &pb.ListUserCredentialsRequest{Username: username})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "list user credentials failed", Err: err}
	}
	creds := make([]transport.CredentialInfo, len(resp.GetCredentials()))
	for i, c := range resp.GetCredentials() {
		creds[i] = transport.CredentialInfo{ID: c.GetId(), DisplayName: c.GetName()}
	}
	return &transport.ListUserCredentialsResponse{Credentials: creds}, nil
}

// ==================== Password Store Operations ====================

// PasswordAdd adds a new static password.
func (t *Transport) PasswordAdd(ctx context.Context, req *transport.PasswordAddRequest) (*transport.PasswordAddResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.PasswordAddRequest{
		Name:       req.Name,
		Username:   req.Username,
		Password:   req.Password,
		Url:        req.URL,
		Notes:      req.Notes,
		FolderPath: req.FolderPath,
		ExpiresAt:  req.ExpiresAt,
		Shared:     req.Shared,
	}

	resp, err := client.PasswordAdd(ctx, pbReq)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "password add failed", Err: err}
	}

	return &transport.PasswordAddResponse{
		ID:        resp.Id,
		Name:      resp.Name,
		CreatedAt: resp.CreatedAt,
	}, nil
}

// PasswordGet retrieves a password entry.
func (t *Transport) PasswordGet(ctx context.Context, req *transport.PasswordGetRequest) (*transport.PasswordGetResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.PasswordGetRequest{
		Id: req.ID,
	}

	resp, err := client.PasswordGet(ctx, pbReq)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "password get failed", Err: err}
	}

	if resp.Entry == nil {
		return nil, &errs.Message{Msg: "no password entry returned"}
	}

	return convertPasswordEntryToTransport(resp.Entry), nil
}

// PasswordList lists password entries.
func (t *Transport) PasswordList(ctx context.Context, req *transport.PasswordListRequest) (*transport.PasswordListResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.PasswordListRequest{}
	if req != nil {
		pbReq.FolderPath = req.FolderPath
		pbReq.Scope = req.Scope
	}

	resp, err := client.PasswordList(ctx, pbReq)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "password list failed", Err: err}
	}

	passwords := make([]transport.PasswordGetResponse, len(resp.Passwords))
	for i, entry := range resp.Passwords {
		converted := convertPasswordEntryToTransport(entry)
		if converted != nil {
			passwords[i] = *converted
		}
	}

	return &transport.PasswordListResponse{
		Passwords:    passwords,
		PageResponse: transport.PageResponse{Total: int(resp.Total)},
	}, nil
}

// PasswordUpdate updates a password entry.
func (t *Transport) PasswordUpdate(ctx context.Context, req *transport.PasswordUpdateRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}

	pbReq := &pb.PasswordUpdateRequest{
		Id:         req.ID,
		Name:       req.Name,
		Username:   req.Username,
		Password:   req.Password,
		Url:        req.URL,
		Notes:      req.Notes,
		FolderPath: req.FolderPath,
		ExpiresAt:  req.ExpiresAt,
	}

	_, err := client.PasswordUpdate(ctx, pbReq)
	if err != nil {
		return &errs.Wrapped{Msg: "password update failed", Err: err}
	}
	return nil
}

// PasswordDelete deletes a password entry.
func (t *Transport) PasswordDelete(ctx context.Context, req *transport.PasswordDeleteRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}

	pbReq := &pb.PasswordDeleteRequest{
		Id: req.ID,
	}

	_, err := client.PasswordDelete(ctx, pbReq)
	if err != nil {
		return &errs.Wrapped{Msg: "password delete failed", Err: err}
	}
	return nil
}

// PasswordStoreUnlock unlocks the password store.
func (t *Transport) PasswordStoreUnlock(ctx context.Context, req *transport.PasswordStoreUnlockRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}

	pbReq := &pb.PasswordStoreUnlockRequest{
		Credential: pbconv.VaultCredentialToPB(req.PasswordVaultCredential),
	}

	_, err := client.PasswordStoreUnlock(ctx, pbReq)
	if err != nil {
		return &errs.Wrapped{Msg: "password store unlock failed", Err: err}
	}
	return nil
}

// PasswordStoreLock locks the password store.
func (t *Transport) PasswordStoreLock(ctx context.Context) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}

	_, err := client.PasswordStoreLock(ctx, &pb.PasswordStoreLockRequest{})
	if err != nil {
		return &errs.Wrapped{Msg: "password store lock failed", Err: err}
	}
	return nil
}

// PasswordStoreStatus returns the password store status.
func (t *Transport) PasswordStoreStatus(ctx context.Context) (*transport.PasswordStoreStatusResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.PasswordStoreStatus(ctx, &pb.PasswordStoreStatusRequest{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "password store status failed", Err: err}
	}

	return &transport.PasswordStoreStatusResponse{
		AccessMode:    resp.AccessMode,
		IsLocked:      resp.IsLocked,
		BarrierSealed: resp.BarrierSealed,
		AutoUnsealed:  resp.AutoUnsealed,
		PasswordCount: int(resp.PasswordCount),
	}, nil
}

// PasswordStoreSetAccessMode sets the password store access mode.
func (t *Transport) PasswordStoreSetAccessMode(ctx context.Context, req *transport.PasswordStoreSetAccessModeRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	_, err := client.PasswordStoreSetAccessMode(ctx, &pb.PasswordStoreSetAccessModeRequest{Mode: req.Mode})
	if err != nil {
		return &errs.Wrapped{Msg: "password store set access mode failed", Err: err}
	}
	return nil
}

// PasswordGenerate generates a random password.
func (t *Transport) PasswordGenerate(ctx context.Context, req *transport.PasswordGenerateRequest) (*transport.PasswordGenerateResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	pbReq := &pb.PasswordGenerateRequest{
		Length:  int32(req.Length),
		Upper:   req.Upper,
		Lower:   req.Lower,
		Digits:  req.Digits,
		Symbols: req.Symbols,
		Charset: req.Charset,
	}

	resp, err := client.PasswordGenerate(ctx, pbReq)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "password generate failed", Err: err}
	}

	return &transport.PasswordGenerateResponse{
		Password: resp.Password,
	}, nil
}

// Personal-vault operations are served by pbconv.PasswordVaultClient, shared
// with the Unix-socket transport, once this transport holds a connection.

// PasswordVaultStatus describes the caller's personal vault.
func (t *Transport) PasswordVaultStatus(ctx context.Context) (*transport.PasswordVaultStatusResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.PasswordVaultClient{Client: client}.PasswordVaultStatus(ctx)
}

// PasswordVaultEnroll enrolls a passphrase or passkey on the caller's vault.
func (t *Transport) PasswordVaultEnroll(ctx context.Context, req *transport.PasswordVaultEnrollRequest) (*transport.PasswordVaultEnrollResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.PasswordVaultClient{Client: client}.PasswordVaultEnroll(ctx, req)
}

// PasswordVaultRotate replaces the secret of one of the caller's factors.
func (t *Transport) PasswordVaultRotate(ctx context.Context, req *transport.PasswordVaultRotateRequest) (*transport.PasswordVaultEnrollResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.PasswordVaultClient{Client: client}.PasswordVaultRotate(ctx, req)
}

// PasswordVaultRemoveFactor removes one of the caller's factors.
func (t *Transport) PasswordVaultRemoveFactor(ctx context.Context, req *transport.PasswordVaultRemoveFactorRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	return pbconv.PasswordVaultClient{Client: client}.PasswordVaultRemoveFactor(ctx, req)
}

// PasswordVaultRecover uses the caller's recovery code to enroll a new factor.
func (t *Transport) PasswordVaultRecover(ctx context.Context, req *transport.PasswordVaultRecoverRequest) (*transport.PasswordVaultEnrollResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.PasswordVaultClient{Client: client}.PasswordVaultRecover(ctx, req)
}

// ==================== Platform Store Operations ====================

// SealStorePut stores a secret in the platform-sealed store.
func (t *Transport) SealStorePut(ctx context.Context, req *transport.SealStorePutRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	_, err := client.SealStorePut(ctx, &pb.SealStorePutRequest{Name: req.Name, Secret: req.Secret})
	if err != nil {
		return &errs.Wrapped{Msg: "seal store put failed", Err: err}
	}
	return nil
}

// SealStoreGet retrieves a secret from the platform-sealed store.
func (t *Transport) SealStoreGet(ctx context.Context, req *transport.SealStoreGetRequest) (*transport.SealStoreGetResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.SealStoreGet(ctx, &pb.SealStoreGetRequest{Name: req.Name})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "seal store get failed", Err: err}
	}
	return &transport.SealStoreGetResponse{Name: resp.Name, Secret: resp.Secret}, nil
}

// SealStoreDelete deletes a secret from the platform-sealed store.
func (t *Transport) SealStoreDelete(ctx context.Context, req *transport.SealStoreDeleteRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	_, err := client.SealStoreDelete(ctx, &pb.SealStoreDeleteRequest{Name: req.Name})
	if err != nil {
		return &errs.Wrapped{Msg: "seal store delete failed", Err: err}
	}
	return nil
}

// SealStoreList lists all stored secret names in the platform-sealed store.
func (t *Transport) SealStoreList(ctx context.Context) (*transport.SealStoreListResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.SealStoreList(ctx, &pb.SealStoreListRequest{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "seal store list failed", Err: err}
	}
	return &transport.SealStoreListResponse{Names: resp.Names}, nil
}

// SealStoreReseal reseals a secret with the current platform sealing key.
func (t *Transport) SealStoreReseal(ctx context.Context, req *transport.SealStoreResealRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	_, err := client.SealStoreReseal(ctx, &pb.SealStoreResealRequest{Name: req.Name})
	if err != nil {
		return &errs.Wrapped{Msg: "seal store reseal failed", Err: err}
	}
	return nil
}

// SealStoreStatus returns the platform-sealed store status.
func (t *Transport) SealStoreStatus(ctx context.Context) (*transport.SealStoreStatusResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.SealStoreStatus(ctx, &pb.SealStoreStatusRequest{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "seal store status failed", Err: err}
	}
	return &transport.SealStoreStatusResponse{
		Available:   resp.Available,
		SealerID:    resp.SealerId,
		SecretCount: int(resp.SecretCount),
		SecretNames: resp.SecretNames,
	}, nil
}

// External key escrow (pkg/escrow) is embedded-only (go-xkms#692): its RBAC
// model is undecided, so Transport does not implement EscrowKey/RecoverKey/
// ListEscrowed/RevokeEscrow at all. transport.EscrowService is no longer
// part of transport.Client — see docs/escrow/architecture.md.

// ==================== Key Version Operations ====================
//
// The key-version API is served by pbconv.KeyVersionClient, shared with the
// Unix-socket transport, once this transport holds a connection.

// ListKeyVersions lists a key's versions.
func (t *Transport) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.KeyVersionClient{Client: client}.ListKeyVersions(ctx, req)
}

// EnableKeyVersion enables a version of a key.
func (t *Transport) EnableKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.KeyVersionClient{Client: client}.EnableKeyVersion(ctx, req)
}

// DisableKeyVersion disables a version of a key.
func (t *Transport) DisableKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.KeyVersionClient{Client: client}.DisableKeyVersion(ctx, req)
}

// RetireKeyVersion retires a version of a key.
func (t *Transport) RetireKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.KeyVersionClient{Client: client}.RetireKeyVersion(ctx, req)
}

// EnableAllKeyVersions enables every disabled version of a key.
func (t *Transport) EnableAllKeyVersions(ctx context.Context, req *transport.AllKeyVersionsRequest) (*transport.AllKeyVersionsResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.KeyVersionClient{Client: client}.EnableAllKeyVersions(ctx, req)
}

// DisableAllKeyVersions disables every non-current version of a key.
func (t *Transport) DisableAllKeyVersions(ctx context.Context, req *transport.AllKeyVersionsRequest) (*transport.AllKeyVersionsResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.KeyVersionClient{Client: client}.DisableAllKeyVersions(ctx, req)
}

// RotateScopeKeys rotates every key of a tenant.
func (t *Transport) RotateScopeKeys(ctx context.Context, req *transport.RotateScopeKeysRequest) (*transport.RotateScopeKeysResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.KeyVersionClient{Client: client}.RotateScopeKeys(ctx, req)
}

// ==================== TPM Policy Operations ====================
//
// The TPM policy API is served by pbconv.TPMPolicyClient, shared with the
// Unix-socket transport, once this transport holds a connection.

// TPMPolicyCreate creates a named TPM policy.
func (t *Transport) TPMPolicyCreate(ctx context.Context, req *transport.TPMPolicyCreateRequest) (*transport.TPMPolicy, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMPolicyCreate(ctx, req)
}

// TPMPolicyGet returns a named TPM policy.
func (t *Transport) TPMPolicyGet(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicy, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMPolicyGet(ctx, req)
}

// TPMPolicyList returns a tenant's TPM policies.
func (t *Transport) TPMPolicyList(ctx context.Context, req *transport.TPMPolicyListRequest) (*transport.TPMPolicyListResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMPolicyList(ctx, req)
}

// TPMPolicyUpdate re-captures a TPM policy, or updates one branch from
// signed reference values, and re-approves it.
func (t *Transport) TPMPolicyUpdate(ctx context.Context, req *transport.TPMPolicyUpdateRequest) (*transport.TPMPolicy, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMPolicyUpdate(ctx, req)
}

// TPMPolicyRevoke withdraws a TPM policy's approval.
func (t *Transport) TPMPolicyRevoke(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicy, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMPolicyRevoke(ctx, req)
}

// TPMPolicyVerify compares a TPM policy's PCR values with the live ones.
func (t *Transport) TPMPolicyVerify(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicyVerifyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMPolicyVerify(ctx, req)
}

// TPMPolicyDelete deletes a TPM policy no object is assigned to.
func (t *Transport) TPMPolicyDelete(ctx context.Context, req *transport.TPMPolicyDeleteRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMPolicyDelete(ctx, req)
}

// TPMPolicyObjects lists the objects assigned to a TPM policy.
func (t *Transport) TPMPolicyObjects(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicyObjectsResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMPolicyObjects(ctx, req)
}

// TPMPolicySetAutoUnseal sets or clears a TPM policy's auto-unseal mark.
func (t *Transport) TPMPolicySetAutoUnseal(ctx context.Context, req *transport.TPMPolicyAutoUnsealRequest) (*transport.TPMPolicy, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMPolicySetAutoUnseal(ctx, req)
}

// TPMPolicySetDescription replaces a TPM policy's description.
func (t *Transport) TPMPolicySetDescription(ctx context.Context, req *transport.TPMPolicyDescriptionRequest) (*transport.TPMPolicy, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMPolicySetDescription(ctx, req)
}

// TPMObjectPolicy returns the TPM policy a key or sealed object was created under.
func (t *Transport) TPMObjectPolicy(ctx context.Context, req *transport.TPMObjectPolicyRequest) (*transport.TPMObjectPolicyResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMObjectPolicy(ctx, req)
}

// TPMPolicyRotateAuthority rotates a tenant's TPM policy authority.
func (t *Transport) TPMPolicyRotateAuthority(ctx context.Context, req *transport.TPMAuthorityRotateRequest) (*transport.TPMAuthorityRotateResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TPMPolicyRotateAuthority(ctx, req)
}

// GetTenantTPMMode returns a tenant's TPM mode.
func (t *Transport) GetTenantTPMMode(ctx context.Context, tenantID string) (*transport.TenantTPMModeResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.GetTenantTPMMode(ctx, tenantID)
}

// SetTenantTPMMode changes a tenant's TPM mode.
func (t *Transport) SetTenantTPMMode(ctx context.Context, req *transport.SetTenantTPMModeRequest) (*transport.TenantTPMModeResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.SetTenantTPMMode(ctx, req)
}

// TenantVTPMStatus reports a tenant's virtual TPM.
func (t *Transport) TenantVTPMStatus(ctx context.Context, tenantID string) (*transport.TenantVTPMStatusResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TenantVTPMStatus(ctx, tenantID)
}

// TenantVTPMStart starts a tenant's virtual TPM.
func (t *Transport) TenantVTPMStart(ctx context.Context, tenantID string) (*transport.TenantVTPMStatusResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TenantVTPMStart(ctx, tenantID)
}

// TenantVTPMStop stops a tenant's virtual TPM.
func (t *Transport) TenantVTPMStop(ctx context.Context, tenantID string) (*transport.TenantVTPMStatusResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TPMPolicyClient{Client: client}.TenantVTPMStop(ctx, tenantID)
}

// TrustRootList lists the platform trust roots, optionally of one purpose.
func (t *Transport) TrustRootList(ctx context.Context, req *transport.TrustRootListRequest) (*transport.TrustRootListResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TrustRootClient{Client: client}.TrustRootList(ctx, req)
}

// TrustRootGet returns one platform trust root, its PEM included.
func (t *Transport) TrustRootGet(ctx context.Context, req *transport.TrustRootRequest) (*transport.TrustRoot, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TrustRootClient{Client: client}.TrustRootGet(ctx, req)
}

// TrustRootImport adds the certificates of a PEM bundle to the trust roots.
func (t *Transport) TrustRootImport(ctx context.Context, req *transport.TrustRootImportRequest) (*transport.TrustRootImportResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TrustRootClient{Client: client}.TrustRootImport(ctx, req)
}

// TrustRootQuarantine reclassifies a platform trust root as synced.
func (t *Transport) TrustRootQuarantine(ctx context.Context, req *transport.TrustRootRequest) (*transport.TrustRoot, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.TrustRootClient{Client: client}.TrustRootQuarantine(ctx, req)
}

// TrustRootRemove deletes a platform trust root.
func (t *Transport) TrustRootRemove(ctx context.Context, req *transport.TrustRootRequest) error {
	client := t.currentClient()
	if client == nil {
		return ErrNotConnected
	}
	return pbconv.TrustRootClient{Client: client}.TrustRootRemove(ctx, req)
}

// ==================== WebAuthn Operations ====================

// BeginRegistration begins a WebAuthn registration flow. It returns the
// JSON-marshaled WebAuthn options plus an opaque session ID, mirroring the
// lossless SDK ceremony served over REST.
func (t *Transport) BeginRegistration(ctx context.Context, req *transport.BeginRegistrationRequest) (*transport.BeginRegistrationResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.BeginRegistration(ctx, &pb.BeginRegistrationRequest{
		Email:       req.Email,
		DisplayName: req.DisplayName,
	})
	if err != nil {
		return nil, err
	}
	return &transport.BeginRegistrationResponse{
		SessionID:   resp.SessionId,
		OptionsJSON: resp.OptionsJson,
	}, nil
}

// FinishRegistration completes a WebAuthn registration flow. The request
// carries the session ID from BeginRegistration and the authenticator
// attestation as WebAuthn PublicKeyCredential JSON.
func (t *Transport) FinishRegistration(ctx context.Context, req *transport.FinishRegistrationRequest) (*transport.FinishRegistrationResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.FinishRegistration(ctx, &pb.FinishRegistrationRequest{
		SessionId:       req.SessionID,
		AttestationJson: req.AttestationJSON,
	})
	if err != nil {
		return nil, err
	}
	return &transport.FinishRegistrationResponse{
		Success:      resp.Success,
		CredentialID: resp.CredentialId,
		Token:        resp.Token,
		Message:      resp.Message,
	}, nil
}

// BeginAuthentication begins a WebAuthn authentication (login) flow. It returns
// the JSON-marshaled WebAuthn assertion options plus an opaque session ID,
// mirroring the lossless SDK ceremony served over REST.
func (t *Transport) BeginAuthentication(ctx context.Context, req *transport.BeginAuthenticationRequest) (*transport.BeginAuthenticationResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.BeginAuthentication(ctx, &pb.BeginAuthenticationRequest{
		Email:    req.Email,
		TenantId: req.TenantID,
	})
	if err != nil {
		return nil, err
	}
	return &transport.BeginAuthenticationResponse{
		SessionID:   resp.SessionId,
		OptionsJSON: resp.OptionsJson,
	}, nil
}

// FinishAuthentication completes a WebAuthn authentication (login) flow. The
// request carries the session ID from BeginAuthentication and the authenticator
// assertion as WebAuthn PublicKeyCredential JSON.
func (t *Transport) FinishAuthentication(ctx context.Context, req *transport.FinishAuthenticationRequest) (*transport.FinishAuthenticationResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.FinishAuthentication(ctx, &pb.FinishAuthenticationRequest{
		SessionId:     req.SessionID,
		Email:         req.Email,
		AssertionJson: req.AssertionJSON,
		TenantId:      req.TenantID,
	})
	if err != nil {
		return nil, err
	}
	return &transport.FinishAuthenticationResponse{
		Success:  resp.Success,
		Token:    resp.Token,
		Username: resp.Username,
		Message:  resp.Message,
	}, nil
}

// Invitation redemption (go-xkms#1294 part B). Every RPC is deliberately
// ungated on the server, mirroring the FIDO2/WebAuthn ceremony RPCs above.

// GetInvite resolves a still-usable invitation's metadata without consuming it.
func (t *Transport) GetInvite(ctx context.Context, req *transport.GetInviteRequest) (*transport.GetInviteResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.GetInvite(ctx, &pb.GetInviteRequest{TenantId: req.TenantID, Token: req.Token})
	if err != nil {
		return nil, err
	}
	return &transport.GetInviteResponse{
		Email:       resp.Email,
		DisplayName: resp.DisplayName,
		ExpiresAt:   resp.GetExpiresAt().AsTime(),
		Methods:     resp.Methods,
	}, nil
}

// BeginInviteRegistration opens the invite-authorized WebAuthn registration ceremony.
func (t *Transport) BeginInviteRegistration(ctx context.Context, req *transport.BeginInviteRegistrationRequest) (*transport.BeginInviteRegistrationResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.BeginInviteRegistration(ctx, &pb.BeginInviteRegistrationRequest{TenantId: req.TenantID, Token: req.Token})
	if err != nil {
		return nil, err
	}
	return &transport.BeginInviteRegistrationResponse{SessionID: resp.SessionId, OptionsJSON: resp.OptionsJson}, nil
}

// FinishInviteRegistration completes the invite-authorized WebAuthn registration ceremony.
func (t *Transport) FinishInviteRegistration(ctx context.Context, req *transport.FinishInviteRegistrationRequest) (*transport.FinishInviteRegistrationResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.FinishInviteRegistration(ctx, &pb.FinishInviteRegistrationRequest{
		TenantId:        req.TenantID,
		Token:           req.Token,
		SessionId:       req.SessionID,
		AttestationJson: req.AttestationJSON,
	})
	if err != nil {
		return nil, err
	}
	return &transport.FinishInviteRegistrationResponse{UserID: resp.UserId}, nil
}

// ActivateInvitePIV activates the account by verifying a presented PIV certificate.
func (t *Transport) ActivateInvitePIV(ctx context.Context, req *transport.ActivateInvitePIVRequest) (*transport.ActivateInvitePIVResponse, error) {
	client := t.connectedClient()
	if client == nil {
		return nil, ErrNotConnected
	}
	resp, err := client.ActivateInvitePIV(ctx, &pb.ActivateInvitePIVRequest{
		TenantId: req.TenantID,
		Token:    req.Token,
		CertPem:  req.CertPEM,
	})
	if err != nil {
		return nil, err
	}
	return &transport.ActivateInvitePIVResponse{UserID: resp.UserId}, nil
}

// ==================== Helper Functions ====================

// convertPasswordEntryToTransport converts a protobuf PasswordEntry to transport.PasswordGetResponse.
func convertPasswordEntryToTransport(entry *pb.PasswordEntry) *transport.PasswordGetResponse {
	if entry == nil {
		return nil
	}

	var expiresAt, createdAt, updatedAt string
	if entry.ExpiresAt != nil {
		expiresAt = entry.ExpiresAt.AsTime().Format(time.RFC3339)
	}
	if entry.CreatedAt != nil {
		createdAt = entry.CreatedAt.AsTime().Format(time.RFC3339)
	}
	if entry.UpdatedAt != nil {
		updatedAt = entry.UpdatedAt.AsTime().Format(time.RFC3339)
	}

	return &transport.PasswordGetResponse{
		ID:         entry.Id,
		Name:       entry.Name,
		Username:   entry.Username,
		Password:   entry.Password,
		URL:        entry.Url,
		Notes:      entry.Notes,
		FolderPath: entry.FolderPath,
		BackendID:  entry.BackendId,
		ExpiresAt:  expiresAt,
		CreatedAt:  createdAt,
		UpdatedAt:  updatedAt,
		ReadOnly:   entry.ReadOnly,
		Encrypted:  entry.Encrypted,
		OwnerID:    entry.OwnerId,
		Shared:     entry.Shared,
	}
}

// pbTenantInfoToTransport converts a protobuf TenantInfo to the transport type.
func pbTenantInfoToTransport(ti *pb.TenantInfo) transport.TenantInfo {
	if ti == nil {
		return transport.TenantInfo{}
	}

	createdAt := parseTimestamp("created_at", ti.GetCreatedAt())
	updatedAt := parseTimestamp("updated_at", ti.GetUpdatedAt())

	out := transport.TenantInfo{
		ID:            ti.GetId(),
		Name:          ti.GetName(),
		IsolationType: transport.TenantIsolationType(ti.GetIsolationType()),
		CreatedAt:     createdAt,
		UpdatedAt:     updatedAt,
	}
	out.Quotas = pbQuotasToTransport(ti.GetQuotas())
	out.Entitlements = pbEntitlementsToTransport(ti.GetEntitlements())
	return out
}

// ConvertJSONToBytes converts json.RawMessage to bytes, handling both
// base64-encoded strings and raw byte arrays.
func ConvertJSONToBytes(data json.RawMessage) []byte {
	if len(data) == 0 {
		return nil
	}

	var bytes []byte
	if err := json.Unmarshal(data, &bytes); err != nil {
		// Try using directly as bytes
		return data
	}
	return bytes
}

// Compile-time assertion that Transport implements the transport.Client interface.
var _ transport.Client = (*Transport)(nil)

// Algorithms reports the algorithms the server supports.
func (t *Transport) Algorithms(ctx context.Context) (*transport.AlgorithmsResponse, error) {
	client := t.currentClient()
	if client == nil {
		return nil, ErrNotConnected
	}

	resp, err := client.Algorithms(ctx, &pb.AlgorithmsRequest{})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "algorithms failed", Err: err}
	}

	out := &transport.AlgorithmsResponse{
		Signing:          pbAlgorithmInfosToTransport(resp.GetSigning()),
		KeyEncapsulation: pbAlgorithmInfosToTransport(resp.GetKeyEncapsulation()),
	}
	pbconv.AlgorithmListsFromProto(resp, out)
	return out, nil
}

// pbAlgorithmInfosToTransport converts proto algorithm entries to their
// transport representation.
func pbAlgorithmInfosToTransport(in []*pb.AlgorithmInfo) []transport.AlgorithmInfo {
	out := make([]transport.AlgorithmInfo, len(in))
	for i, a := range in {
		sizes := make([]int, len(a.GetKeySizes()))
		for j, s := range a.GetKeySizes() {
			sizes[j] = int(s)
		}
		out[i] = transport.AlgorithmInfo{
			Algorithm:   a.GetAlgorithm(),
			Curves:      a.GetCurves(),
			KeySizes:    sizes,
			Backends:    a.GetBackends(),
			PostQuantum: a.GetPostQuantum(),
		}
	}
	return out
}

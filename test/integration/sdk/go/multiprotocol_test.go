//go:build integration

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

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	sdktransport "github.com/jeremyhahn/go-xkms/sdk/go/transport"
	mcptransport "github.com/jeremyhahn/go-xkms/sdk/go/transport/mcp"
)

// ProtocolType represents a supported SDK protocol.
type ProtocolType string

const (
	ProtocolEmbedded ProtocolType = "embedded"
	ProtocolREST     ProtocolType = "rest"
	ProtocolGRPC     ProtocolType = "grpc"
	ProtocolQUIC     ProtocolType = "quic"
	ProtocolMCP      ProtocolType = "mcp"
	ProtocolUnix     ProtocolType = "unix"
)

// Environment variable names for server addresses
const (
	EnvRESTAddr   = "KEYSTORE_REST_URL"
	EnvGRPCAddr   = "KEYSTORE_GRPC_ADDR"
	EnvQUICAddr   = "KEYSTORE_QUIC_URL"
	EnvMCPAddr    = "KEYSTORE_MCP_ADDR"
	EnvUnixSocket = "KEYSTORE_UNIX_SOCKET"
	EnvTLSCA      = "KEYSTORE_TLS_CA"
	EnvTLSCert    = "KEYSTORE_TLS_CERT"
	EnvTLSKey     = "KEYSTORE_TLS_KEY"
)

// Default server addresses (used when not in container environment)
const (
	DefaultRESTAddr   = "https://localhost:8443"
	DefaultGRPCAddr   = "localhost:9443"
	DefaultQUICAddr   = "localhost:8444"
	DefaultMCPAddr    = "localhost:9444"
	DefaultUnixSocket = "/var/run/xkms/xkms.sock"
)

// SDKProtocol abstracts protocol-specific client creation and lifecycle.
type SDKProtocol interface {
	Name() string
	Setup(t *testing.T, ctx context.Context) error
	Client() xkms.Client
	Teardown(t *testing.T)
	IsAvailable(t *testing.T) bool
}

// embeddedProtocol implements SDKProtocol for embedded mode.
type embeddedProtocol struct {
	client  xkms.Client
	service *TestXKMSService
}

func newEmbeddedProtocol() *embeddedProtocol {
	return &embeddedProtocol{}
}

func (p *embeddedProtocol) Name() string { return string(ProtocolEmbedded) }

func (p *embeddedProtocol) IsAvailable(t *testing.T) bool {
	// Embedded is always available
	return true
}

func (p *embeddedProtocol) Setup(t *testing.T, ctx context.Context) error {
	service, err := NewTestXKMSService()
	if err != nil {
		return err
	}
	p.service = service

	client, err := xkms.NewEmbedded(service)
	if err != nil {
		return err
	}
	p.client = client

	return client.Connect(ctx)
}

func (p *embeddedProtocol) Client() xkms.Client { return p.client }

func (p *embeddedProtocol) Teardown(t *testing.T) {
	if p.client != nil {
		if err := p.client.Close(); err != nil {
			t.Logf("Warning: failed to close embedded client: %v", err)
		}
	}
}

// remoteProtocol implements SDKProtocol for remote protocol modes (REST, gRPC, QUIC, MCP, Unix).
type remoteProtocol struct {
	name     ProtocolType
	protocol xkms.Protocol
	address  string
	client   xkms.Client
	tls      clientTLSFiles
}

// clientTLSFiles names the CA bundle the client trusts and the certificate
// and key it presents.
type clientTLSFiles struct {
	ca, cert, key string
}

func getEnvOrDefault(envVar, defaultValue string) string {
	if value := os.Getenv(envVar); value != "" {
		return value
	}
	return defaultValue
}

// newRemoteProtocol reads the protocol's address and the TLS files from the
// environment. Every listener of the server speaks TLS, the unix socket and
// MCP included, and authenticates the caller by its client certificate, so
// the files are the same for all of them.
func newRemoteProtocol(name ProtocolType, protocol xkms.Protocol, addrEnv, defaultAddr string) *remoteProtocol {
	return &remoteProtocol{
		name:     name,
		protocol: protocol,
		address:  getEnvOrDefault(addrEnv, defaultAddr),
		tls: clientTLSFiles{
			ca:   os.Getenv(EnvTLSCA),
			cert: os.Getenv(EnvTLSCert),
			key:  os.Getenv(EnvTLSKey),
		},
	}
}

// remoteProtocols lists every protocol TestSDKMultiProtocolRemote drives.
func remoteProtocols() []*remoteProtocol {
	return []*remoteProtocol{
		newRemoteProtocol(ProtocolREST, xkms.ProtocolREST, EnvRESTAddr, DefaultRESTAddr),
		newRemoteProtocol(ProtocolGRPC, xkms.ProtocolGRPC, EnvGRPCAddr, DefaultGRPCAddr),
		newRemoteProtocol(ProtocolQUIC, xkms.ProtocolQUIC, EnvQUICAddr, DefaultQUICAddr),
		newRemoteProtocol(ProtocolMCP, xkms.ProtocolMCP, EnvMCPAddr, DefaultMCPAddr),
		newRemoteProtocol(ProtocolUnix, xkms.ProtocolUnix, EnvUnixSocket, DefaultUnixSocket),
	}
}

func (p *remoteProtocol) Name() string { return string(p.name) }

// IsAvailable checks if the remote server is reachable.
func (p *remoteProtocol) IsAvailable(t *testing.T) bool {
	t.Helper()

	switch p.name {
	case ProtocolREST:
		return isRESTServerAvailable(p.address, p.tls)
	case ProtocolGRPC:
		return isTCPServerAvailable(p.address)
	case ProtocolQUIC:
		// QUIC uses UDP, but we can check the server via REST health endpoint
		// since they usually share the same server process
		restAddr := getEnvOrDefault(EnvRESTAddr, DefaultRESTAddr)
		return isRESTServerAvailable(restAddr, p.tls)
	case ProtocolMCP:
		return isTCPServerAvailable(p.address)
	case ProtocolUnix:
		return isUnixSocketAvailable(p.address)
	default:
		return false
	}
}

// backendConfig is the client configuration Setup dials with.
func (p *remoteProtocol) backendConfig() *xkms.BackendConfig {
	return &xkms.BackendConfig{
		Protocol:    p.protocol,
		Address:     p.address,
		TLSEnabled:  true,
		TLSCAFile:   p.tls.ca,
		TLSCertFile: p.tls.cert,
		TLSKeyFile:  p.tls.key,
	}
}

func (p *remoteProtocol) Setup(t *testing.T, ctx context.Context) error {
	client, err := xkms.New(p.backendConfig())
	if err != nil {
		return err
	}
	p.client = client

	if err := client.Connect(ctx); err != nil {
		closeErr := client.Close()
		if closeErr != nil {
			t.Logf("Warning: failed to close client after connect error: %v", closeErr)
		}
		return err
	}
	return nil
}

func (p *remoteProtocol) Client() xkms.Client { return p.client }

func (p *remoteProtocol) Teardown(t *testing.T) {
	if p.client != nil {
		if err := p.client.Close(); err != nil {
			t.Logf("Warning: failed to close %s client: %v", p.name, err)
		}
	}
}

// Helper functions for server availability checks

// isRESTServerAvailable asks the server for /health with the trust and the
// client certificate the suite's own client uses.
func isRESTServerAvailable(address string, files clientTLSFiles) bool {
	tlsConfig, err := sdktransport.BuildTLSConfig(sdktransport.TLSOptions{
		CAFile:   files.ca,
		CertFile: files.cert,
		KeyFile:  files.key,
	})
	if err != nil {
		return false
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
	}
	resp, err := client.Get(address + "/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func isTCPServerAvailable(address string) bool {
	conn, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func isUnixSocketAvailable(socketPath string) bool {
	if _, err := os.Stat(socketPath); os.IsNotExist(err) {
		return false
	}
	conn, err := net.DialTimeout("unix", socketPath, 3*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// caseLimit bounds the connection of a protocol, and each of its cases. Every
// one starts with the whole limit, however long those before it took. A key
// round trip of eight calls has taken over 30 seconds on a busy host.
const caseLimit = 2 * time.Minute

// setupWithin connects proto within limit.
func setupWithin(t *testing.T, proto SDKProtocol, limit time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return proto.Setup(t, ctx)
}

// endsWithin runs fn with a context of its own that ends after limit, and
// reports whether fn returned before that.
func endsWithin(t *testing.T, proto SDKProtocol, limit time.Duration, fn func(*testing.T, context.Context, SDKProtocol)) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	fn(t, ctx, proto)
	return ctx.Err() == nil
}

// runCase runs fn as the subtest name, and fails it when limit expired: a
// server that did not answer has not passed the case.
func runCase(t *testing.T, proto SDKProtocol, limit time.Duration, name string, fn func(*testing.T, context.Context, SDKProtocol)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		if !endsWithin(t, proto, limit, fn) {
			t.Errorf("[%s] the case did not end within its limit of %v", proto.Name(), limit)
		}
	})
}

// TestSDKMultiProtocolRemoteCaseLimit holds that a case which hangs is ended
// by its limit and reported, that the case after it still has the whole
// limit, and that a case which ends in time is not reported.
func TestSDKMultiProtocolRemoteCaseLimit(t *testing.T) {
	const limit = 50 * time.Millisecond
	for _, name := range []string{"hangs", "next"} {
		start := time.Now()
		t.Run(name, func(t *testing.T) {
			ended := endsWithin(t, newEmbeddedProtocol(), limit, func(t *testing.T, ctx context.Context, _ SDKProtocol) {
				deadline, ok := ctx.Deadline()
				if !ok {
					t.Fatal("the case runs without a limit")
				}
				if deadline.Before(start.Add(limit)) {
					t.Errorf("the case has %v of its %v left at its start", deadline.Sub(start), limit)
				}
				select {
				case <-ctx.Done():
				case <-time.After(caseLimit):
					t.Error("the limit did not end the case")
				}
			})
			if ended {
				t.Error("the expired limit of the case is not reported")
			}
		})
	}
	t.Run("in time", func(t *testing.T) {
		if !endsWithin(t, newEmbeddedProtocol(), caseLimit, func(*testing.T, context.Context, SDKProtocol) {}) {
			t.Error("a case that ended in time is reported as expired")
		}
	})
}

// TestSDKMultiProtocol tests the SDK using the embedded protocol.
// This test runs in the devcontainer where no remote servers are available.
// Remote protocol tests are covered by TestSDKMultiProtocolRemote which
// runs via docker-compose with real servers.
func TestSDKMultiProtocol(t *testing.T) {
	proto := newEmbeddedProtocol()

	if !proto.IsAvailable(t) {
		t.Fatalf("Embedded protocol must always be available")
	}

	if err := setupWithin(t, proto, caseLimit); err != nil {
		t.Fatalf("Embedded protocol setup failed: %v", err)
	}
	defer proto.Teardown(t)

	// Run test groups
	runCase(t, proto, caseLimit, "health", testHealth)
	runCase(t, proto, caseLimit, "backends", testBackends)
	runCase(t, proto, caseLimit, "key_lifecycle", testKeyLifecycle)
	runCase(t, proto, caseLimit, "sign_verify", testSignVerify)
	runCase(t, proto, caseLimit, "encrypt_decrypt", testEncryptDecrypt)
	runCase(t, proto, caseLimit, "seal_unseal", testSealUnseal)
	runCase(t, proto, caseLimit, "certificates", testCertificates)
	runCase(t, proto, caseLimit, "error_handling", testErrorHandling)
}

// TestSDKMultiProtocolRemote runs the full test suite against all remote protocols.
// This test expects real servers to be running (via docker-compose). If a server
// is not available or setup fails, the test fails rather than skipping.
func TestSDKMultiProtocolRemote(t *testing.T) {
	for _, proto := range remoteProtocols() {
		t.Run(proto.Name(), func(t *testing.T) {
			if !proto.IsAvailable(t) {
				t.Fatalf("%s server not available at %s", proto.Name(), proto.address)
			}

			if err := setupWithin(t, proto, caseLimit); err != nil {
				t.Fatalf("%s setup failed: %v", proto.Name(), err)
			}
			defer proto.Teardown(t)

			// Run comprehensive test suite
			runCase(t, proto, caseLimit, "health", testHealth)
			runCase(t, proto, caseLimit, "backends", testBackends)
			runCase(t, proto, caseLimit, "key_lifecycle", testKeyLifecycle)
			runCase(t, proto, caseLimit, "sign_verify", testSignVerify)
			runCase(t, proto, caseLimit, "encrypt_decrypt", testEncryptDecrypt)
			runCase(t, proto, caseLimit, "seal_unseal", testSealUnseal)
			runCase(t, proto, caseLimit, "certificates", testCertificates)
			runCase(t, proto, caseLimit, "key_rotation", testKeyRotation)
			runCase(t, proto, caseLimit, "import_export", testImportExport)
			runCase(t, proto, caseLimit, "error_handling", testErrorHandling)
		})
	}
}

// Test implementations

func testHealth(t *testing.T, ctx context.Context, proto SDKProtocol) {
	resp, err := proto.Client().Health(ctx)
	if err != nil {
		t.Fatalf("Health check failed: %v", err)
	}
	// gRPC, Unix and embedded answer with the version. MCP answers with a status
	// alone, and the host of the REST and QUIC listener answers /health itself,
	// with its node status "ok" and no version field.
	wantStatus, hasVersion := "healthy", true
	switch proto.Name() {
	case string(ProtocolREST), string(ProtocolQUIC):
		wantStatus, hasVersion = "ok", false
	case string(ProtocolMCP):
		hasVersion = false
	}
	if resp.Status != wantStatus {
		t.Errorf("Expected status %q, got: %q", wantStatus, resp.Status)
	}
	if hasVersion && resp.Version == "" {
		t.Error("Expected non-empty version")
	}
	t.Logf("[%s] Health: status=%s, version=%s", proto.Name(), resp.Status, resp.Version)
}

func testBackends(t *testing.T, ctx context.Context, proto SDKProtocol) {
	// Test ListBackends
	resp, err := proto.Client().ListBackends(ctx)
	if err != nil {
		t.Fatalf("ListBackends failed: %v", err)
	}
	if len(resp.Backends) == 0 {
		t.Error("Expected at least one backend")
	}

	var softwareBackendFound bool
	for _, b := range resp.Backends {
		t.Logf("[%s] Backend: ID=%s, Type=%s, HardwareBacked=%v", proto.Name(), b.ID, b.Type, b.HardwareBacked)
		if b.ID == "software" {
			softwareBackendFound = true
		}
	}

	if !softwareBackendFound {
		t.Error("Expected to find software backend")
	}

	// Test GetBackend
	backend, err := proto.Client().GetBackend(ctx, "software")
	if err != nil {
		t.Fatalf("GetBackend failed: %v", err)
	}
	if backend.ID != "software" {
		t.Errorf("Expected backend ID 'software', got: %s", backend.ID)
	}
	t.Logf("[%s] GetBackend: ID=%s, Type=%s", proto.Name(), backend.ID, backend.Type)
}

func testKeyLifecycle(t *testing.T, ctx context.Context, proto SDKProtocol) {
	keyID := fmt.Sprintf("test-key-lifecycle-%s-%d", proto.Name(), time.Now().UnixNano())

	// Generate key
	genResp, err := proto.Client().GenerateKey(ctx, &xkms.GenerateKeyRequest{
		KeyID:   keyID,
		Backend: "software",
		KeyType: "ecdsa", Algorithm: "ecdsa",
		Curve:      "P-256",
		Exportable: true,
	})
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	if genResp.KeyID != keyID {
		t.Errorf("Expected key ID %s, got: %s", keyID, genResp.KeyID)
	}
	if genResp.PublicKeyPEM == "" {
		t.Error("Expected non-empty public key PEM")
	}
	t.Logf("[%s] Generated key: %s (type=%s)", proto.Name(), genResp.KeyID, genResp.KeyType)

	// Get key
	getResp, err := proto.Client().GetKey(ctx, "software", keyID)
	if err != nil {
		t.Fatalf("GetKey failed: %v", err)
	}
	if getResp.KeyID != keyID {
		t.Errorf("GetKey returned wrong key ID: expected %s, got %s", keyID, getResp.KeyID)
	}
	t.Logf("[%s] Retrieved key: %s", proto.Name(), getResp.KeyID)

	// List keys
	listResp, err := proto.Client().ListKeys(ctx, "software")
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}

	found := false
	for _, k := range listResp.Keys {
		if k.KeyID == keyID {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Generated key not found in list of %d keys", len(listResp.Keys))
	}
	t.Logf("[%s] Listed %d keys, found test key: %v", proto.Name(), len(listResp.Keys), found)

	// Delete key
	deletedAt := time.Now()
	delResp, err := proto.Client().DeleteKey(ctx, "software", keyID)
	if err != nil {
		t.Fatalf("DeleteKey failed: %v", err)
	}
	if !delResp.Success {
		t.Errorf("DeleteKey returned success=false: %s", delResp.Message)
	}
	t.Logf("[%s] Deleted key: %s", proto.Name(), keyID)

	if _, embedded := proto.(*embeddedProtocol); embedded {
		// The embedded protocol runs the in-test fake service, which
		// removes the key at once: GetKey must fail.
		_, err = proto.Client().GetKey(ctx, "software", keyID)
		if err == nil {
			t.Error("Expected error after deletion, but GetKey succeeded")
		}
		t.Logf("[%s] Verified key deletion: GetKey correctly returned error", proto.Name())
		return
	}

	assertSDKKeyPendingDeletion(t, ctx, proto, keyID, deletedAt)
	t.Logf("[%s] Verified key pending deletion", proto.Name())
}

// assertSDKKeyPendingDeletion checks the delete semantics of the
// kms-key-state SPEC row through the Go SDK against a server: DeleteKey
// schedules deletion, so the key stays readable until purge, its metadata
// reports pending deletion with a deletion date one default window (30 days)
// after the delete, and a second delete is refused.
func assertSDKKeyPendingDeletion(t *testing.T, ctx context.Context, proto SDKProtocol, keyID string, deletedAt time.Time) {
	t.Helper()
	const window = 30 * 24 * time.Hour

	getResp, err := proto.Client().GetKey(ctx, "software", keyID)
	if err != nil {
		t.Fatalf("[%s] A key pending deletion stays readable until purge: GetKey failed: %v", proto.Name(), err)
	}
	if getResp.KeyID != keyID {
		t.Errorf("[%s] GetKey after delete returned wrong key ID: expected %s, got %s", proto.Name(), keyID, getResp.KeyID)
	}

	metaResp, err := proto.Client().GetKeyMetadata(ctx, &xkms.KeyManagementRequest{Backend: "software", KeyID: keyID})
	if err != nil {
		t.Fatalf("[%s] GetKeyMetadata after delete failed: %v", proto.Name(), err)
	}
	if metaResp == nil || metaResp.Metadata == nil {
		t.Fatalf("[%s] GetKeyMetadata response missing metadata", proto.Name())
	}
	if metaResp.Metadata.Status != sdktransport.KeyStatusPendingDeletion {
		t.Fatalf("[%s] Expected status %q after delete, got %q",
			proto.Name(), sdktransport.KeyStatusPendingDeletion, metaResp.Metadata.Status)
	}
	earliest := deletedAt.Add(window).Add(-time.Minute).Unix()
	latest := time.Now().Add(window).Add(time.Minute).Unix()
	if d := metaResp.Metadata.DeletionDate; d < earliest || d > latest {
		t.Fatalf("[%s] Deletion date %d is not one deletion window after the delete (want %d..%d)",
			proto.Name(), d, earliest, latest)
	}

	if _, err := proto.Client().DeleteKey(ctx, "software", keyID); err == nil {
		t.Fatalf("[%s] A second delete of a key pending deletion must be refused", proto.Name())
	}
}

func testSignVerify(t *testing.T, ctx context.Context, proto SDKProtocol) {
	keyID := fmt.Sprintf("test-sign-%s-%d", proto.Name(), time.Now().UnixNano())

	// Generate signing key
	_, err := proto.Client().GenerateKey(ctx, &xkms.GenerateKeyRequest{
		KeyID:   keyID,
		Backend: "software",
		KeyType: "ecdsa", Algorithm: "ecdsa",
		Curve: "P-256",
	})
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	defer func() {
		if _, delErr := proto.Client().DeleteKey(ctx, "software", keyID); delErr != nil {
			t.Logf("Warning: failed to delete key %s: %v", keyID, delErr)
		}
	}()

	// Sign data
	testData := []byte("test data to sign for multiprotocol test")
	signResp, err := proto.Client().Sign(ctx, &xkms.SignRequest{
		Backend: "software",
		KeyID:   keyID,
		Data:    testData,
		Hash:    "SHA256",
	})
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if len(signResp.Signature) == 0 {
		t.Error("Expected non-empty signature")
	}
	t.Logf("[%s] Signed data, signature length: %d bytes", proto.Name(), len(signResp.Signature))

	// Verify signature (should succeed)
	verifyResp, err := proto.Client().Verify(ctx, &xkms.VerifyRequest{
		Backend:   "software",
		KeyID:     keyID,
		Data:      testData,
		Signature: signResp.Signature,
		Hash:      "SHA256",
	})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if !verifyResp.Valid {
		t.Error("Signature verification failed - expected valid signature")
	}
	t.Logf("[%s] Signature verified: valid=%v", proto.Name(), verifyResp.Valid)

	// Verify with wrong data (should fail validation)
	wrongData := []byte("wrong data - this should not verify")
	verifyWrongResp, err := proto.Client().Verify(ctx, &xkms.VerifyRequest{
		Backend:   "software",
		KeyID:     keyID,
		Data:      wrongData,
		Signature: signResp.Signature,
		Hash:      "SHA256",
	})
	if err != nil {
		t.Fatalf("Verify with wrong data returned error: %v", err)
	}
	if verifyWrongResp.Valid {
		t.Error("Signature verification should fail with wrong data")
	}
	t.Logf("[%s] Verification correctly rejected wrong data", proto.Name())
}

func testEncryptDecrypt(t *testing.T, ctx context.Context, proto SDKProtocol) {
	keyID := fmt.Sprintf("test-sym-%s-%d", proto.Name(), time.Now().UnixNano())

	// Generate symmetric key
	_, err := proto.Client().GenerateKey(ctx, &xkms.GenerateKeyRequest{
		KeyID:   keyID,
		Backend: "software",
		KeyType: "symmetric", Algorithm: "symmetric",
		KeySize: 256,
	})
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	defer func() {
		if _, delErr := proto.Client().DeleteKey(ctx, "software", keyID); delErr != nil {
			t.Logf("Warning: failed to delete key %s: %v", keyID, delErr)
		}
	}()

	// Encrypt
	plaintext := []byte("secret data for multiprotocol encryption test")
	encResp, err := proto.Client().Encrypt(ctx, &xkms.EncryptRequest{
		Backend:   "software",
		KeyID:     keyID,
		Plaintext: plaintext,
	})
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if len(encResp.Ciphertext) == 0 {
		t.Error("Expected non-empty ciphertext")
	}
	if len(encResp.Nonce) == 0 {
		t.Error("Expected non-empty nonce")
	}
	t.Logf("[%s] Encrypted data: ciphertext=%d bytes, nonce=%d bytes", proto.Name(), len(encResp.Ciphertext), len(encResp.Nonce))

	// Decrypt
	decResp, err := proto.Client().Decrypt(ctx, &xkms.DecryptRequest{
		Backend:    "software",
		KeyID:      keyID,
		Ciphertext: encResp.Ciphertext,
		Nonce:      encResp.Nonce,
		Tag:        encResp.Tag,
	})
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if string(decResp.Plaintext) != string(plaintext) {
		t.Errorf("Decrypted data mismatch:\n  got:  %q\n  want: %q", decResp.Plaintext, plaintext)
	}
	t.Logf("[%s] Decrypted data verified - plaintext matches", proto.Name())
}

func testSealUnseal(t *testing.T, ctx context.Context, proto SDKProtocol) {
	// Check if sealing is supported - software backend must support sealing
	canSealResp, err := proto.Client().CanSeal(ctx, "software")
	if err != nil {
		t.Fatalf("CanSeal failed: %v", err)
	}

	if !canSealResp.CanSeal {
		t.Fatal("Sealing must be supported for software backend")
	}
	t.Logf("[%s] CanSeal: backend=%s, supported=%v", proto.Name(), canSealResp.Backend, canSealResp.CanSeal)

	// Generate an ECDSA key for sealing (PKCS8 sealer uses asymmetric keys to derive sealing keys)
	keyID := fmt.Sprintf("test-seal-key-%s-%d", proto.Name(), time.Now().UnixNano())
	_, err = proto.Client().GenerateKey(ctx, &xkms.GenerateKeyRequest{
		KeyID:   keyID,
		Backend: "software",
		KeyType: "ecdsa", Algorithm: "ecdsa",
		Curve: "P-256",
	})
	if err != nil {
		t.Fatalf("GenerateKey for seal failed: %v", err)
	}
	defer func() {
		if _, delErr := proto.Client().DeleteKey(ctx, "software", keyID); delErr != nil {
			t.Logf("Warning: failed to delete seal key %s: %v", keyID, delErr)
		}
	}()

	// Seal data
	secretData := []byte("sealed secret data for multiprotocol test!")
	sealResp, err := proto.Client().Seal(ctx, &xkms.SealRequest{
		Backend: "software",
		KeyID:   keyID,
		Data:    secretData,
	})
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}
	if len(sealResp.Ciphertext) == 0 {
		t.Error("Expected non-empty sealed ciphertext")
	}
	t.Logf("[%s] Sealed data: ciphertext=%d bytes", proto.Name(), len(sealResp.Ciphertext))

	// Unseal data
	unsealResp, err := proto.Client().Unseal(ctx, &xkms.UnsealRequest{
		Backend:    "software",
		KeyID:      keyID,
		Ciphertext: sealResp.Ciphertext,
		Nonce:      sealResp.Nonce,
		Tag:        sealResp.Tag,
	})
	if err != nil {
		t.Fatalf("Unseal failed: %v", err)
	}

	if string(unsealResp.Plaintext) != string(secretData) {
		t.Errorf("Unsealed data mismatch:\n  got:  %q\n  want: %q", unsealResp.Plaintext, secretData)
	}
	t.Logf("[%s] Seal/Unseal successful - data matches", proto.Name())
}

func testCertificates(t *testing.T, ctx context.Context, proto SDKProtocol) {
	keyID := fmt.Sprintf("test-cert-%s-%d", proto.Name(), time.Now().UnixNano())

	// Generate key for certificate
	_, err := proto.Client().GenerateKey(ctx, &xkms.GenerateKeyRequest{
		KeyID:   keyID,
		Backend: "software",
		KeyType: "ecdsa", Algorithm: "ecdsa",
		Curve: "P-256",
	})
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	defer func() {
		if _, delErr := proto.Client().DeleteKey(ctx, "software", keyID); delErr != nil {
			t.Logf("Warning: failed to delete key %s: %v", keyID, delErr)
		}
	}()

	// Check certificate doesn't exist
	exists, err := proto.Client().CertificateExists(ctx, "software", keyID)
	if err != nil {
		t.Fatalf("CertificateExists failed: %v", err)
	}
	if exists {
		t.Error("Expected certificate to not exist initially")
	}
	t.Logf("[%s] CertificateExists: %v (expected false)", proto.Name(), exists)

	// Generate a valid self-signed certificate for testing
	testCertPEM, err := generateTestCertificatePEM()
	if err != nil {
		t.Fatalf("Failed to generate test certificate: %v", err)
	}

	err = proto.Client().SaveCertificate(ctx, &xkms.SaveCertificateRequest{
		Backend:        "software",
		KeyID:          keyID,
		CertificatePEM: testCertPEM,
	})
	if err != nil {
		t.Fatalf("SaveCertificate failed: %v", err)
	}
	t.Logf("[%s] SaveCertificate successful", proto.Name())

	// Check certificate exists now
	exists, err = proto.Client().CertificateExists(ctx, "software", keyID)
	if err != nil {
		t.Fatalf("CertificateExists failed: %v", err)
	}
	if !exists {
		t.Error("Expected certificate to exist after save")
	}
	t.Logf("[%s] CertificateExists: %v (expected true)", proto.Name(), exists)

	// Get certificate
	certResp, err := proto.Client().GetCertificate(ctx, "software", keyID)
	if err != nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}
	if certResp.CertificatePEM != testCertPEM {
		t.Error("Retrieved certificate doesn't match saved certificate")
	}
	t.Logf("[%s] GetCertificate successful", proto.Name())

	// Delete certificate
	err = proto.Client().DeleteCertificate(ctx, "software", keyID)
	if err != nil {
		t.Fatalf("DeleteCertificate failed: %v", err)
	}
	t.Logf("[%s] DeleteCertificate successful", proto.Name())

	// Verify deletion
	exists, err = proto.Client().CertificateExists(ctx, "software", keyID)
	if err != nil {
		t.Fatalf("CertificateExists failed: %v", err)
	}
	if exists {
		t.Error("Expected certificate to not exist after deletion")
	}
	t.Logf("[%s] Certificate deletion verified", proto.Name())
}

func testKeyRotation(t *testing.T, ctx context.Context, proto SDKProtocol) {
	keyID := fmt.Sprintf("test-rotation-%s-%d", proto.Name(), time.Now().UnixNano())

	// Generate key
	_, err := proto.Client().GenerateKey(ctx, &xkms.GenerateKeyRequest{
		KeyID:   keyID,
		Backend: "software",
		KeyType: "ecdsa", Algorithm: "ecdsa",
		Curve: "P-256",
	})
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	defer func() {
		if _, delErr := proto.Client().DeleteKey(ctx, "software", keyID); delErr != nil {
			t.Logf("Warning: failed to delete key %s: %v", keyID, delErr)
		}
	}()

	// Rotate key
	rotateResp, err := proto.Client().RotateKey(ctx, &xkms.RotateKeyRequest{
		Backend: "software",
		KeyID:   keyID,
	})
	if err != nil {
		t.Fatalf("RotateKey failed: %v", err)
	}
	if !rotateResp.Success {
		t.Errorf("RotateKey returned success=false: %s", rotateResp.Message)
	}
	t.Logf("[%s] RotateKey successful: %s", proto.Name(), keyID)
}

func testImportExport(t *testing.T, ctx context.Context, proto SDKProtocol) {
	keyID := fmt.Sprintf("test-import-export-%s-%d", proto.Name(), time.Now().UnixNano())

	// Generate exportable key
	_, err := proto.Client().GenerateKey(ctx, &xkms.GenerateKeyRequest{
		KeyID:   keyID,
		Backend: "software",
		KeyType: "ecdsa", Algorithm: "ecdsa",
		Curve:      "P-256",
		Exportable: true,
	})
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	defer func() {
		if _, delErr := proto.Client().DeleteKey(ctx, "software", keyID); delErr != nil {
			t.Logf("Warning: failed to delete key %s: %v", keyID, delErr)
		}
	}()

	// Export key
	exportResp, err := proto.Client().ExportKey(ctx, &xkms.ExportKeyRequest{
		Backend:   "software",
		KeyID:     keyID,
		Algorithm: "RSAES_OAEP_SHA_256",
	})
	if err != nil {
		t.Fatalf("ExportKey failed: %v", err)
	}
	if len(exportResp.WrappedKeyMaterial) == 0 {
		t.Fatal("ExportKey returned no wrapped key material")
	}

	// Import the exported material as a second key
	importedID := keyID + "-imported"
	importResp, err := proto.Client().ImportKey(ctx, &xkms.ImportKeyRequest{
		Backend:            "software",
		KeyID:              importedID,
		KeyType:            "ecdsa",
		Curve:              "P-256",
		WrappedKeyMaterial: exportResp.WrappedKeyMaterial,
		Algorithm:          exportResp.Algorithm,
		ImportToken:        exportResp.ImportToken,
		Metadata:           exportResp.Metadata,
	})
	if err != nil {
		t.Fatalf("ImportKey failed: %v", err)
	}
	defer func() {
		if _, delErr := proto.Client().DeleteKey(ctx, "software", importedID); delErr != nil {
			t.Logf("Warning: failed to delete key %s: %v", importedID, delErr)
		}
	}()
	if !importResp.Success {
		t.Fatalf("ImportKey reported no success: %s", importResp.Message)
	}

	// The imported key signs, and the exported key verifies
	testData := []byte("test data to sign with an imported key")
	signResp, err := proto.Client().Sign(ctx, &xkms.SignRequest{
		Backend: "software",
		KeyID:   importedID,
		Data:    testData,
		Hash:    "SHA256",
	})
	if err != nil {
		t.Fatalf("Sign with the imported key failed: %v", err)
	}
	for data, want := range map[string]bool{string(testData): true, "other data": false} {
		verifyResp, err := proto.Client().Verify(ctx, &xkms.VerifyRequest{
			Backend:   "software",
			KeyID:     keyID,
			Data:      []byte(data),
			Signature: signResp.Signature,
			Hash:      "SHA256",
		})
		if err != nil {
			t.Fatalf("Verify with the exported key failed: %v", err)
		}
		if verifyResp.Valid != want {
			t.Errorf("Verify(%q) with the exported key = %v, want %v", data, verifyResp.Valid, want)
		}
	}
	t.Logf("[%s] Exported, imported and used key %s", proto.Name(), importedID)
}

// missingResource is what a server answers for a resource it does not have,
// on the protocols that carry the answer as text alone.
type missingResource struct {
	embedded string // the whole error of the embedded test service
	http     string // part of the server's text over REST and QUIC
}

var (
	missingKey         = missingResource{embedded: "key not found", http: "key not found"}
	missingBackend     = missingResource{embedded: "backend not found", http: "backend not found"}
	missingCertificate = missingResource{embedded: "certificate not found", http: "storage: not found"}
)

// checkMissing returns nil when err is the answer protocol gives for the
// missing resource, and otherwise says what is wrong with it. gRPC, the unix
// socket and MCP answer with a code. REST and QUIC hand on only the text the
// server sent, behind the prefix that marks it as the server's.
func checkMissing(protocol string, missing missingResource, err error) error {
	if err == nil {
		return errors.New("no error for a missing resource")
	}
	var ok bool
	switch ProtocolType(protocol) {
	case ProtocolGRPC, ProtocolUnix:
		ok = status.Code(err) == codes.NotFound
	case ProtocolMCP:
		var rpcErr *mcptransport.RPCError
		ok = errors.As(err, &rpcErr) && rpcErr.Code == sdkssh.JSONRPCCodeNotFound
	case ProtocolREST, ProtocolQUIC:
		text, fromServer := strings.CutPrefix(err.Error(), "server error: ")
		ok = fromServer && strings.Contains(text, missing.http)
	case ProtocolEmbedded:
		ok = err.Error() == missing.embedded
	}
	if !ok {
		return fmt.Errorf("not the %s answer for a missing resource: %w", protocol, err)
	}
	return nil
}

// TestSDKMultiProtocolRemoteMissingAnswer holds, without a server, that checkMissing
// accepts the answer of each protocol for a missing resource, and refuses an
// expired limit and every other failure.
func TestSDKMultiProtocolRemoteMissingAnswer(t *testing.T) {
	serverText := func(text string) error { return &errs.Message{Msg: "server error: " + text} }
	expired := &errs.Wrapped{Msg: "request failed", Err: context.DeadlineExceeded}
	mcpError := func(code int) error { return &mcptransport.RPCError{Code: code, Message: "key not found"} }

	for _, tc := range []struct {
		name     string
		protocol ProtocolType
		missing  missingResource
		err      error
		want     bool
	}{
		{"grpc not found", ProtocolGRPC, missingKey, status.Error(codes.NotFound, "key"), true},
		{"grpc expired", ProtocolGRPC, missingKey, status.FromContextError(context.DeadlineExceeded).Err(), false},
		{"grpc internal", ProtocolGRPC, missingKey, status.Error(codes.Internal, "key not found"), false},
		{"unix not found", ProtocolUnix, missingBackend, status.Error(codes.NotFound, "backend"), true},
		{"unix expired", ProtocolUnix, missingBackend, status.FromContextError(context.DeadlineExceeded).Err(), false},
		{"mcp not found", ProtocolMCP, missingKey, mcpError(sdkssh.JSONRPCCodeNotFound), true},
		{"mcp other code", ProtocolMCP, missingKey, mcpError(sdkssh.JSONRPCCodeMismatch), false},
		{"mcp expired", ProtocolMCP, missingKey, &mcptransport.ReceiveError{Err: context.DeadlineExceeded}, false},
		{"rest key", ProtocolREST, missingKey, serverText("keystore: key not found"), true},
		{"rest backend", ProtocolREST, missingBackend, serverText("backend not found"), true},
		{"rest certificate", ProtocolREST, missingCertificate, serverText("failed to get certificate: storage: not found"), true},
		{"rest expired", ProtocolREST, missingKey, expired, false},
		{"rest other resource", ProtocolREST, missingKey, serverText("backend not found"), false},
		{"rest internal", ProtocolREST, missingKey, serverText("internal server error"), false},
		{"rest client side", ProtocolREST, missingKey, errors.New("key not found"), false},
		{"quic key", ProtocolQUIC, missingKey, serverText("keystore: key not found"), true},
		{"quic expired", ProtocolQUIC, missingKey, expired, false},
		{"embedded key", ProtocolEmbedded, missingKey, errors.New("key not found"), true},
		{"embedded certificate", ProtocolEmbedded, missingCertificate, errors.New("certificate not found"), true},
		{"embedded expired", ProtocolEmbedded, missingKey, context.DeadlineExceeded, false},
		{"no error", ProtocolGRPC, missingKey, nil, false},
		{"unknown protocol", "other", missingKey, errors.New("key not found"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkMissing(string(tc.protocol), tc.missing, tc.err); (err == nil) != tc.want {
				t.Errorf("checkMissing(%v) = %v, want accepted = %v", tc.err, err, tc.want)
			}
		})
	}
}

func testErrorHandling(t *testing.T, ctx context.Context, proto SDKProtocol) {
	const missingID = "non-existent-key-xyz"
	client := proto.Client()

	for _, op := range []struct {
		name    string
		missing missingResource
		call    func() error
	}{
		{"GetNonExistentKey", missingKey, func() error {
			_, err := client.GetKey(ctx, "software", missingID)
			return err
		}},
		{"DeleteNonExistentKey", missingKey, func() error {
			_, err := client.DeleteKey(ctx, "software", missingID)
			return err
		}},
		{"SignWithNonExistentKey", missingKey, func() error {
			_, err := client.Sign(ctx, &xkms.SignRequest{
				Backend: "software",
				KeyID:   missingID,
				Data:    []byte("test"),
				Hash:    "SHA256",
			})
			return err
		}},
		{"GetNonExistentBackend", missingBackend, func() error {
			_, err := client.GetBackend(ctx, "non-existent-backend-xyz")
			return err
		}},
		{"GetCertificateNonExistentKey", missingCertificate, func() error {
			_, err := client.GetCertificate(ctx, "software", missingID)
			return err
		}},
	} {
		t.Run(op.name, func(t *testing.T) {
			err := op.call()
			if problem := checkMissing(proto.Name(), op.missing, err); problem != nil {
				t.Errorf("[%s] %v", proto.Name(), problem)
			}
			t.Logf("[%s] answer: %v", proto.Name(), err)
		})
	}
}

// TestMultiProtocolKeyOperationsConcurrent tests concurrent key operations across protocols.
func TestMultiProtocolKeyOperationsConcurrent(t *testing.T) {
	proto := newEmbeddedProtocol()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if err := proto.Setup(t, ctx); err != nil {
		t.Fatalf("Failed to setup protocol: %v", err)
	}
	defer proto.Teardown(t)

	// Generate multiple keys concurrently
	keyCount := 5
	keyIDs := make([]string, keyCount)
	errChan := make(chan error, keyCount)

	for i := 0; i < keyCount; i++ {
		keyIDs[i] = fmt.Sprintf("concurrent-key-%s-%d-%c", proto.Name(), time.Now().UnixNano(), 'A'+i)
	}

	// Generate keys concurrently
	for _, keyID := range keyIDs {
		go func(id string) {
			_, err := proto.Client().GenerateKey(ctx, &xkms.GenerateKeyRequest{
				KeyID:   id,
				Backend: "software",
				KeyType: "ecdsa", Algorithm: "ecdsa",
				Curve: "P-256",
			})
			errChan <- err
		}(keyID)
	}

	// Wait for all generations
	for i := 0; i < keyCount; i++ {
		if err := <-errChan; err != nil {
			t.Errorf("Concurrent key generation failed: %v", err)
		}
	}

	t.Logf("[%s] Generated %d keys concurrently", proto.Name(), keyCount)

	// Cleanup
	for _, keyID := range keyIDs {
		if _, err := proto.Client().DeleteKey(ctx, "software", keyID); err != nil {
			t.Logf("Warning: failed to delete key %s: %v", keyID, err)
		}
	}

	t.Logf("[%s] Concurrent key operations completed successfully", proto.Name())
}

// TestMultiProtocolDataIntegrity tests data integrity across encrypt/decrypt cycles.
func TestMultiProtocolDataIntegrity(t *testing.T) {
	proto := newEmbeddedProtocol()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := proto.Setup(t, ctx); err != nil {
		t.Fatalf("Failed to setup protocol: %v", err)
	}
	defer proto.Teardown(t)

	keyID := fmt.Sprintf("integrity-test-%s-%d", proto.Name(), time.Now().UnixNano())

	// Generate symmetric key
	_, err := proto.Client().GenerateKey(ctx, &xkms.GenerateKeyRequest{
		KeyID:   keyID,
		Backend: "software",
		KeyType: "symmetric", Algorithm: "symmetric",
		KeySize: 256,
	})
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	defer func() {
		if _, delErr := proto.Client().DeleteKey(ctx, "software", keyID); delErr != nil {
			t.Logf("Warning: failed to delete key %s: %v", keyID, delErr)
		}
	}()

	// Test various data sizes (no empty data - AEAD requires non-empty plaintext)
	mediumData := make([]byte, 1024)   // 1KB
	largeData := make([]byte, 64*1024) // 64KB

	for i := range mediumData {
		mediumData[i] = byte(i % 256)
	}
	for i := range largeData {
		largeData[i] = byte((i * 7) % 256)
	}

	testCases := []struct {
		name string
		data []byte
	}{
		{"small", []byte("small data")},
		{"medium", mediumData},
		{"large", largeData},
		{"unicode", []byte("Hello World")},
		{"binary", []byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Encrypt
			encResp, err := proto.Client().Encrypt(ctx, &xkms.EncryptRequest{
				Backend:   "software",
				KeyID:     keyID,
				Plaintext: tc.data,
			})
			if err != nil {
				t.Fatalf("Encrypt failed for %s: %v", tc.name, err)
			}

			// Decrypt
			decResp, err := proto.Client().Decrypt(ctx, &xkms.DecryptRequest{
				Backend:    "software",
				KeyID:      keyID,
				Ciphertext: encResp.Ciphertext,
				Nonce:      encResp.Nonce,
				Tag:        encResp.Tag,
			})
			if err != nil {
				t.Fatalf("Decrypt failed for %s: %v", tc.name, err)
			}

			// Verify data integrity
			if len(decResp.Plaintext) != len(tc.data) {
				t.Errorf("Length mismatch for %s: got %d, want %d", tc.name, len(decResp.Plaintext), len(tc.data))
			}
			for i := range tc.data {
				if decResp.Plaintext[i] != tc.data[i] {
					t.Errorf("Data mismatch at byte %d for %s", i, tc.name)
					break
				}
			}
			t.Logf("[%s] Data integrity verified for %s (%d bytes)", proto.Name(), tc.name, len(tc.data))
		})
	}
}

// generateTestCertificatePEM generates a valid self-signed certificate for testing.
func generateTestCertificatePEM() (string, error) {
	// Generate a new ECDSA private key
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", &errs.Wrapped{Msg: "failed to generate private key", Err: err}
	}

	// Create a self-signed certificate template
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", &errs.Wrapped{Msg: "failed to generate serial number", Err: err}
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Test Organization"},
			CommonName:   "test-certificate",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour), // Valid for 1 year
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	// Create the certificate (self-signed)
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return "", &errs.Wrapped{Msg: "failed to create certificate", Err: err}
	}

	// Encode to PEM
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	return string(certPEM), nil
}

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

package server

// SPEC row hsm-device-protocol (#1573): an HSM device is an ordinary xkmsd
// node that serves the existing go-xkms service API over mTLS. These tests
// start the node through its production constructor with the device
// configuration of docs/hsm-device-protocol/engineering.md
// (client_auth: require_and_verify, client_cas) and drive it with a real TLS
// client.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// deviceBackend is the key backend the test node serves its keys from.
const (
	deviceBackend      = "software"
	deviceBackendQuery = "?backend=" + deviceBackend
)

// hsmDeviceNode is a running xkmsd configured as an HSM device node.
type hsmDeviceNode struct {
	base string
	// trust verifies the node's server certificate.
	trust *x509.CertPool
	// peer is the certificate first boot issues to the node's administrator
	// and binds to that go-qrdb user: the credential a host presents.
	peer tls.Certificate
	// clientCAKey and clientCACert are the operator CA named in client_cas.
	clientCAKey  *ecdsa.PrivateKey
	clientCACert *x509.Certificate
}

func startHSMDeviceNode(t *testing.T, opts ...func(*config.Config)) *hsmDeviceNode {
	t.Helper()
	dataDir := t.TempDir()
	ports := reserveLoopbackPorts(t, 4)

	clientCAKey, clientCACert, clientCAPEM := generateCAKeyAndCert(t, "HSM device clients CA")
	clientCAFile := filepath.Join(t.TempDir(), "device-clients-ca.pem")
	require.NoError(t, os.WriteFile(clientCAFile, clientCAPEM, 0o600))

	cfg := &config.Config{
		Server: config.ServerConfig{
			Host:     "127.0.0.1",
			RESTPort: ports.port(0),
			GRPCPort: ports.port(1),
			QUICPort: ports.port(2),
			MCPPort:  ports.port(3),
		},
		Protocols: config.ProtocolsConfig{REST: true},
		Logging:   config.LoggingConfig{Level: "error", Format: "json"},
		// The node's server certificate is issued by its own CA (server_cn),
		// so that CA's bundle joins the client-CA pool beside client_cas
		// (upgradeUnifiedTLSCert) and the certificate first boot issues to
		// the administrator authenticates.
		TLS: config.TLSConfig{
			Enabled:              true,
			ServerCN:             "localhost",
			IncludeLocalhostSANs: true,
			ClientAuth:           "require_and_verify",
			ClientCAs:            []string{clientCAFile},
		},
		Auth:      config.AuthConfig{Enabled: true, Type: "mtls"},
		Datastore: config.DatastoreConfig{Path: dataDir},
		Default:   config.DefaultConfig("software"),
		Backends: config.BackendsConfig{
			Software: &config.SoftwareConfig{Enabled: true, Path: filepath.Join(dataDir, "software")},
		},
		CA: &ca.MultiIdentityCAConfig{
			DefaultValidityDays: 365,
			Identity: []ca.Identity{{
				IsRoot:  true,
				Valid:   1,
				Subject: ca.Subject{CommonName: "HSM Device Node Root CA", Organization: "Test Org", Country: "US"},
				Keys: []*types.KeyConfig{
					{KeyAlgorithm: types.AlgorithmECDSA, ECCConfig: &types.ECCConfig{Curve: types.CurveP256}},
				},
			}},
		},
	}
	for _, opt := range opts {
		opt(cfg)
	}

	ports.Release(t)
	srv, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Shutdown() })

	peer, err := tls.LoadX509KeyPair(filepath.Join(dataDir, adminCertFilename), filepath.Join(dataDir, adminKeyFilename))
	require.NoError(t, err, "first boot must leave the administrator's mTLS credential in the data directory")

	bundlePEM, err := os.ReadFile(filepath.Join(dataDir, unifiedBootstrapCertDir, unifiedCABundleFile))
	require.NoError(t, err, "the node must persist its CA bundle")
	trust := x509.NewCertPool()
	require.True(t, trust.AppendCertsFromPEM(bundlePEM))

	node := &hsmDeviceNode{
		base:         fmt.Sprintf("https://localhost:%d", cfg.Server.RESTPort),
		trust:        trust,
		peer:         peer,
		clientCAKey:  clientCAKey,
		clientCACert: clientCACert,
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		_, _, callErr := node.call(&node.peer, http.MethodGet, "/health", nil)
		if callErr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the device node never answered over mTLS: %v", callErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return node
}

// call sends one request to the node presenting cert (nil: no client
// certificate) and returns the status and body, or the transport error.
func (n *hsmDeviceNode) call(cert *tls.Certificate, method, path string, body any) (int, []byte, error) {
	clientTLS := &tls.Config{RootCAs: n.trust, ServerName: "localhost", MinVersion: tls.VersionTLS13}
	if cert != nil {
		// Presented whatever the server advertises, so a certificate of an
		// unknown CA reaches the server's verification instead of being
		// withheld by the client.
		presented := *cert
		clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &presented, nil
		}
	}
	transport := &http.Transport{
		TLSClientConfig: clientTLS,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		},
	}
	defer transport.CloseIdleConnections()

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, n.base+path, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, respBody, nil
}

// generateDeviceKey creates an ECDSA P-256 signing key through the service
// API as the node's bound peer.
func (n *hsmDeviceNode) generateDeviceKey(t *testing.T, keyID string) {
	t.Helper()
	status, body, err := n.call(&n.peer, http.MethodPost, "/api/v1/keys"+deviceBackendQuery, rest.GenerateKeyRequest{
		KeyID:     keyID,
		Backend:   deviceBackend,
		KeyType:   "ecdsa",
		Algorithm: "ecdsa",
		Curve:     "P256",
	})
	require.NoError(t, err)
	require.Truef(t, status >= 200 && status < 300, "generate key over mTLS: %d %s", status, body)
}

func TestHSMDeviceNode_ServiceAPIOverMTLS(t *testing.T) {
	node := startHSMDeviceNode(t)
	const keyID = "hsm-device-signing-key"
	node.generateDeviceKey(t, keyID)

	data := []byte("signed by the HSM device node")
	status, body, err := node.call(&node.peer, http.MethodPost, "/api/v1/keys/"+keyID+"/sign"+deviceBackendQuery,
		rest.SignRequest{Data: data})
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, status, "sign over mTLS: %s", body)
	var signed rest.SignResponse
	require.NoError(t, json.Unmarshal(body, &signed))
	require.NotEmpty(t, signed.Signature)

	status, body, err = node.call(&node.peer, http.MethodPost, "/api/v1/keys/"+keyID+"/verify"+deviceBackendQuery,
		rest.VerifyRequest{Data: data, Signature: signed.Signature})
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, status, "verify over mTLS: %s", body)
	var verified rest.VerifyResponse
	require.NoError(t, json.Unmarshal(body, &verified))
	assert.True(t, verified.Valid, "the node's own signature must verify")
}

func TestHSMDeviceNode_RefusesPeerWithoutCertificate(t *testing.T) {
	node := startHSMDeviceNode(t)
	status, _, err := node.call(nil, http.MethodGet, "/api/v1/algorithms", nil)
	require.Errorf(t, err, "a peer without a client certificate must not be served; got status %d", status)
}

func TestHSMDeviceNode_RefusesCertificateOfUnknownCA(t *testing.T) {
	node := startHSMDeviceNode(t)
	foreignKey, foreignCert, _ := generateCAKeyAndCert(t, "foreign device CA")
	intruder := issueClientCert(t, foreignCert, foreignKey, "intruder-device")
	status, _, err := node.call(&intruder, http.MethodGet, "/api/v1/algorithms", nil)
	require.Errorf(t, err, "a certificate of a CA outside client_cas must not be served; got status %d", status)
}

// A certificate of the configured client CA completes the handshake but
// grants nothing by itself: identity and tenant come from the go-qrdb user
// the certificate is bound to, and auth.Authorizer decides every call, as on
// every other transport.
func TestHSMDeviceNode_PeerCertificateAloneGrantsNoKeyAccess(t *testing.T) {
	node := startHSMDeviceNode(t)
	const keyID = "hsm-device-tenant-key"
	node.generateDeviceKey(t, keyID)

	unbound := issueClientCert(t, node.clientCACert, node.clientCAKey, "unbound-device-peer")

	status, body, err := node.call(&unbound, http.MethodGet, "/api/v1/algorithms", nil)
	require.NoError(t, err, "a certificate of the configured client CA must complete the handshake")
	require.Equalf(t, http.StatusOK, status, "public discovery over mTLS: %s", body)

	status, body, err = node.call(&unbound, http.MethodPost, "/api/v1/keys/"+keyID+"/sign"+deviceBackendQuery,
		rest.SignRequest{Data: []byte("not yours")})
	require.NoError(t, err)
	assert.Containsf(t, []int{http.StatusUnauthorized, http.StatusForbidden}, status,
		"an unbound peer must not sign with the node's key: %d %s", status, body)

	status, body, err = node.call(&unbound, http.MethodGet, "/api/v1/keys/"+keyID+deviceBackendQuery, nil)
	require.NoError(t, err)
	assert.Containsf(t, []int{http.StatusUnauthorized, http.StatusForbidden}, status,
		"an unbound peer must not read the node's key: %d %s", status, body)
}

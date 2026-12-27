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

package mcp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// tlsPeerIssuingCA returns an initialized in-memory CA.
func tlsPeerIssuingCA(t *testing.T) ca.TrustedCA {
	t.Helper()
	swBackend, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: swBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	certs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	config := ca.DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "TLS Peer Test Root CA"
	config.Identity[0].Keys[0].KeyType = "CA"
	issuer, err := ca.NewFromMultiIdentityConfig(&ca.MultiIdentityParams{
		Config:   config,
		KeyStore: backend,
		BackendForStore: func(string, types.StoreType) (xkms.Backend, error) {
			return backend, nil
		},
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        certs,
	})
	require.NoError(t, err)
	require.NoError(t, issuer.Init(context.Background()))
	return issuer
}

// tlsPeerCSR returns a PEM certificate request on a fresh P-256 key.
func tlsPeerCSR(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "peer.example.com"},
		DNSNames: []string{"peer.example.com"},
	}, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// requireTLSPeerCert checks that certPEM is a leaf for both ends of a TLS
// connection: exactly server and client authentication, and no CA.
func requireTLSPeerCert(t *testing.T, certPEM []byte) {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	require.NotNil(t, block, "the response carries a PEM certificate")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, "peer.example.com", cert.Subject.CommonName)
	assert.ElementsMatch(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, cert.ExtKeyUsage)
	assert.Empty(t, cert.UnknownExtKeyUsage)
	// The default profile issues the same two extended usages. On an EC key
	// only tls-peer adds key encipherment, so this tells the two apart.
	assert.Equal(t, x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment, cert.KeyUsage)
	assert.True(t, cert.BasicConstraintsValid)
	assert.False(t, cert.IsCA)
}

// TestSignCSR_TLSPeerIssuesBothUsages signs a request with the tls-peer
// profile through the MCP handler and a real CA: the profile named in the
// params is the one the certificate is issued under.
func TestSignCSR_TLSPeerIssuesBothUsages(t *testing.T) {
	server := createTestServer(t)
	issuer, ok := tlsPeerIssuingCA(t).(provider.CA)
	require.True(t, ok, "the CA serves the service's CA interface")
	server.xkmsService.SetCA(issuer)

	params, err := json.Marshal(map[string]any{
		"csr_pem": tlsPeerCSR(t), "profile": "tls-peer", "validity_days": 30,
	})
	require.NoError(t, err)
	result, err := server.handleSignCSR(context.Background(), &JSONRPCRequest{
		JSONRPC: "2.0", Method: "xkms.ca.sign-csr", Params: params, ID: 1,
	})
	require.NoError(t, err)
	resp, ok := result.(*transport.SignCSRResponse)
	require.Truef(t, ok, "unexpected result type %T", result)
	requireTLSPeerCert(t, resp.CertificatePEM)
}

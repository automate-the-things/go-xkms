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

package rest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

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
// profile through the REST handler and a real CA: the profile named in the
// body is the one the certificate is issued under.
func TestSignCSR_TLSPeerIssuesBothUsages(t *testing.T) {
	issuer, ok := pivIssuingCA(t).(provider.CA)
	require.True(t, ok, "the CA serves the service's CA interface")
	svc := &xkms.XKMSService{}
	svc.SetCA(issuer)
	handlers := NewCAHandlers(svc, slog.Default())

	body, err := json.Marshal(map[string]any{
		"csr_pem": tlsPeerCSR(t), "profile": "tls-peer", "validity_days": 30,
	})
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	handlers.HandleSignCSR(recorder, httptest.NewRequest(http.MethodPost, "/api/v1/ca/sign-csr", bytes.NewReader(body)))
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

	var resp transport.SignCSRResponse
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &resp))
	requireTLSPeerCert(t, resp.CertificatePEM)
}

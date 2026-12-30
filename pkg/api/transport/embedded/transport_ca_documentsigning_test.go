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

package embedded

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// documentSigningCSR returns a PEM certificate request on a fresh P-256 key
// with a common name and dnsNames.
func documentSigningCSR(t *testing.T, dnsNames ...string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "policy signer"},
		DNSNames: dnsNames,
	}, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// requireDocumentSigningCert checks that certPEM verifies for document
// signing under issuer's root, and carries no other usage.
func requireDocumentSigningCert(t *testing.T, issuer ca.TrustedCA, certPEM []byte) {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	require.NotNil(t, block, "the response carries a PEM certificate")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, "policy signer", cert.Subject.CommonName)
	assert.Empty(t, cert.ExtKeyUsage)
	assert.Equal(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 36}}, cert.UnknownExtKeyUsage)
	root, err := issuer.CACertificate()
	require.NoError(t, err)
	_, err = ca.VerifyDocumentSigningChain(cert, nil, ca.BuildCertPool(root))
	require.NoError(t, err)
}

// documentSigningIssuingCA returns an initialized in-memory CA.
func documentSigningIssuingCA(t *testing.T) ca.TrustedCA {
	t.Helper()
	swBackend, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: swBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	certs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	config := ca.DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Document Signing Test Root CA"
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

// TestSignCSR_DocumentSigning signs a request with the document-signing
// profile through the embedded transport and a real CA, and refuses a request
// the profile does.
func TestSignCSR_DocumentSigning(t *testing.T) {
	issuer := documentSigningIssuingCA(t)
	serviceCA, ok := issuer.(provider.CA)
	require.True(t, ok, "the CA serves the service's CA interface")
	service := &xkms.XKMSService{}
	service.SetCA(serviceCA)
	tr, err := NewAs(service, &auth.Identity{Subject: "embedded-host", TenantID: qrdbsdk.SystemTenantID})
	require.NoError(t, err)

	resp, err := tr.SignCSR(context.Background(), &transport.SignCSRRequest{
		CSRPEM: documentSigningCSR(t), Profile: "document-signing",
	})
	require.NoError(t, err)
	requireDocumentSigningCert(t, issuer, resp.CertificatePEM)

	_, err = tr.SignCSR(context.Background(), &transport.SignCSRRequest{
		CSRPEM: documentSigningCSR(t, "signer.example.com"), Profile: "document-signing",
	})
	require.ErrorIs(t, err, ca.ErrSubjectAltNameNotPermitted)
}

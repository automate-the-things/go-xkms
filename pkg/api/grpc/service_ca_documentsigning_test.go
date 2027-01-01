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

package grpc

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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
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

// TestSignCSR_DocumentSigning signs a request with the document-signing
// profile through the gRPC service, which the Unix socket serves too, and a
// real CA. A request the profile refuses is an invalid argument.
func TestSignCSR_DocumentSigning(t *testing.T) {
	issuer := tlsPeerIssuingCA(t)
	serviceCA, ok := issuer.(provider.CA)
	require.True(t, ok, "the CA serves the service's CA interface")
	xkmsService := &xkms.XKMSService{}
	xkmsService.SetCA(serviceCA)
	svc := NewService(nil, nil, nil)
	svc.SetCA(xkmsService)

	resp, err := svc.SignCSR(context.Background(), &pb.SignCSRRequest{
		CsrPem: documentSigningCSR(t), Profile: "document-signing",
	})
	require.NoError(t, err)
	requireDocumentSigningCert(t, issuer, resp.GetCertificatePem())

	_, err = svc.SignCSR(context.Background(), &pb.SignCSRRequest{
		CsrPem: documentSigningCSR(t, "signer.example.com"), Profile: "document-signing",
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
}

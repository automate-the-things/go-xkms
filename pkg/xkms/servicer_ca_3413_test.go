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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// chainCert issues a certificate for cn under parent (self-signed when
// parent is nil).
func chainCert(t *testing.T, cn string, isCA bool, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{cn}
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

// The SignCSR response of a root → policy CA → issuing CA hierarchy
// verifies against a pool holding only the offline root (#3413).
func TestSignCSR_ChainVerifiesAgainstTheRootOnly(t *testing.T) {
	root, rootKey := chainCert(t, "Offline Root", true, nil, nil)
	policy, policyKey := chainCert(t, "Policy CA", true, root, rootKey)
	issuing, issuingKey := chainCert(t, "Issuing CA", true, policy, policyKey)
	leaf, _ := chainCert(t, "svc.example.com", false, issuing, issuingKey)

	var bundle []byte
	for _, c := range []*x509.Certificate{issuing, policy, root} {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	svc := setupServiceWithCA(t, &mockCA{signCSRCert: leaf, cert: issuing, bundlePEM: bundle})

	resp, err := svc.SignCSR(context.Background(), &transport.SignCSRRequest{
		CSRPEM: []byte("-----BEGIN CERTIFICATE REQUEST-----\ntest\n-----END CERTIFICATE REQUEST-----"),
	})
	require.NoError(t, err)

	block, _ := pem.Decode(resp.CertificatePEM)
	require.NotNil(t, block)
	got, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	intermediates := x509.NewCertPool()
	require.True(t, intermediates.AppendCertsFromPEM(resp.ChainPEM))
	roots := x509.NewCertPool()
	roots.AddCert(root)
	_, err = got.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "svc.example.com"})
	require.NoError(t, err, "the returned chain reaches the offline root")
}

//go:build codec_json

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

package handlers

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// testEndorsementIssuer is a TPM endorsement intermediate for the handler
// tests: a CA certificate carrying the tcg-kp-EKCertificate extended key
// usage, path length 0, signed by its own test root. It is what the global
// CA hands the finalize handler as its endorsement issuer, so an EK
// certificate the mock CA signs with it verifies the way a real one does.
type testEndorsementIssuer struct {
	Root        *x509.Certificate
	Certificate *x509.Certificate
	Signer      crypto.Signer
}

var (
	sharedEndorsementIssuerOnce sync.Once
	sharedEndorsementIssuer     *testEndorsementIssuer
	errSharedEndorsementIssuer  error
)

// endorsementIssuerFixture returns the package's one test endorsement
// intermediate, built on first use.
func endorsementIssuerFixture() (*testEndorsementIssuer, error) {
	sharedEndorsementIssuerOnce.Do(func() {
		sharedEndorsementIssuer, errSharedEndorsementIssuer = newTestEndorsementIssuer()
	})
	return sharedEndorsementIssuer, errSharedEndorsementIssuer
}

func newTestEndorsementIssuer() (*testEndorsementIssuer, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Endorsement Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test TPM Endorsement Intermediate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{ca.OIDTCGKpEKCertificate},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, key.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &testEndorsementIssuer{Root: root, Certificate: cert, Signer: key}, nil
}

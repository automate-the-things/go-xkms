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

package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// TestEnrollmentResult_Coverage tests EnrollmentResult struct
func TestEnrollmentResult_Coverage(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	iakTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "IAK"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	iakDER, _ := x509.CreateCertificate(rand.Reader, iakTemplate, iakTemplate, &key.PublicKey, key)
	iakCert, _ := x509.ParseCertificate(iakDER)

	idevidTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "IDevID"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	idevidDER, _ := x509.CreateCertificate(rand.Reader, idevidTemplate, idevidTemplate, &key.PublicKey, key)
	idevidCert, _ := x509.ParseCertificate(idevidDER)

	result := &EnrollmentResult{
		IAKCertificate:    iakCert,
		IDevIDCertificate: idevidCert,
	}

	assert.NotNil(t, result.IAKCertificate)
	assert.NotNil(t, result.IDevIDCertificate)
	assert.Equal(t, "IAK", result.IAKCertificate.Subject.CommonName)
	assert.Equal(t, "IDevID", result.IDevIDCertificate.Subject.CommonName)
}

// TestKeyAttributes_Coverage tests KeyAttributes struct
func TestKeyAttributes_Coverage(t *testing.T) {
	attrs := &KeyAttributes{
		KeyID:              "test-key-id",
		Algorithm:          "RSA-2048",
		SignatureAlgorithm: x509.SHA256WithRSA,
		TPMPublicBytes:     []byte("tpm-public-bytes"),
	}

	assert.Equal(t, "test-key-id", attrs.KeyID)
	assert.Equal(t, "RSA-2048", attrs.Algorithm)
	assert.Equal(t, x509.SHA256WithRSA, attrs.SignatureAlgorithm)
	assert.NotNil(t, attrs.TPMPublicBytes)
}

// TestIDevIDCSR_Coverage tests IDevIDCSR struct
func TestIDevIDCSR_Coverage(t *testing.T) {
	csr := &IDevIDCSR{
		CSR:                []byte("csr-data"),
		IAKPublic:          []byte("iak-public"),
		QualifyingData:     []byte("qualifying-data"),
		SignatureAlgorithm: x509.SHA256WithRSA,
	}

	assert.NotNil(t, csr.CSR)
	assert.NotNil(t, csr.IAKPublic)
	assert.NotNil(t, csr.QualifyingData)
	assert.Equal(t, x509.SHA256WithRSA, csr.SignatureAlgorithm)
}

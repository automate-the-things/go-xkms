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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoveragePush_EncodeCertificatePEM(t *testing.T) {
	derBytes := []byte("mock-certificate-der")
	pem := encodeCertificatePEM(derBytes)

	assert.Contains(t, string(pem), "-----BEGIN CERTIFICATE-----")
	assert.Contains(t, string(pem), "-----END CERTIFICATE-----")
}

func TestCoveragePush_MatchesIdentifier_DNS(t *testing.T) {
	csr := createTestCSRCovPush(t, "example.com")

	order := &entities.ACMEOrder{
		Identifiers: []entities.ACMEIdentifier{
			{Type: common.AuthzTypeDNS, Value: "example.com"},
		},
	}

	matches, err := matchesIdentifier(csr, order)
	assert.NoError(t, err)
	assert.True(t, matches)
}

func TestCoveragePush_MatchesIdentifier_DNS_NoMatch(t *testing.T) {
	csr := createTestCSRCovPush(t, "different.com")

	order := &entities.ACMEOrder{
		Identifiers: []entities.ACMEIdentifier{
			{Type: common.AuthzTypeDNS, Value: "example.com"},
		},
	}

	matches, err := matchesIdentifier(csr, order)
	assert.NoError(t, err)
	assert.False(t, matches)
}

func TestCoveragePush_MatchesIdentifier_UnsupportedType(t *testing.T) {
	csr := createTestCSRCovPush(t, "example.com")

	order := &entities.ACMEOrder{
		Identifiers: []entities.ACMEIdentifier{
			{Type: "unsupported", Value: "example.com"},
		},
	}

	matches, err := matchesIdentifier(csr, order)
	assert.Error(t, err)
	assert.False(t, matches)
}

// createTestCSRCovPush creates a real x509.CertificateRequest for testing
func createTestCSRCovPush(t *testing.T, cn string) *x509.CertificateRequest {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: cn,
		},
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, privateKey)
	require.NoError(t, err)

	csr, err := x509.ParseCertificateRequest(csrDER)
	require.NoError(t, err)

	return csr
}

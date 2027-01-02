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
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// COSE Algorithm Tests
// =============================================================================

func TestCoveragePush_COSEAlgorithmFromSignatureAlgorithm(t *testing.T) {
	tests := []struct {
		name     string
		sigAlgo  x509.SignatureAlgorithm
		expected COSEAlgorithm
	}{
		{"ES256", x509.ECDSAWithSHA256, COSEAlgorithmES256},
		{"ES384", x509.ECDSAWithSHA384, COSEAlgorithmES384},
		{"ES512", x509.ECDSAWithSHA512, COSEAlgorithmES512},
		{"RS256", x509.SHA256WithRSA, COSEAlgorithmRS256},
		{"RS384", x509.SHA384WithRSA, COSEAlgorithmRS384},
		{"RS512", x509.SHA512WithRSA, COSEAlgorithmRS512},
		{"PS256", x509.SHA256WithRSAPSS, COSEAlgorithmPS256},
		{"PS384", x509.SHA384WithRSAPSS, COSEAlgorithmPS384},
		{"PS512", x509.SHA512WithRSAPSS, COSEAlgorithmPS512},
		{"EdDSA", x509.PureEd25519, COSEAlgorithmEdDSA},
		{"Unknown", x509.MD5WithRSA, COSEAlgorithmUnknown},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := COSEAlgorithmFromSignatureAlgorithm(tt.sigAlgo)
			assert.Equal(t, tt.expected, result)
		})
	}
}

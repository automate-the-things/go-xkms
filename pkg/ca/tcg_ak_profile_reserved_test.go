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

package ca

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSignCSR_RefusesTCGAKProfile proves the generic CSR-signing path cannot
// certify a software key under the tcg-ak profile: that profile asserts TPM
// residency, which only ActivateAKCertificate verifies.
func TestSignCSR_RefusesTCGAKProfile(t *testing.T) {
	testCA := setupTestCA(t)

	cert, err := testCA.SignCSR(context.Background(), presignCSR(t, "software-ak.example.com"),
		&SignOptions{TenantID: testTenant, Profile: ProfileNameTCGAttestationKey})
	require.ErrorIs(t, err, ErrProfileRequiresVerifiedIssuance)
	require.Nil(t, cert)
}

// TestIssueCertificateWithProfile_RefusesTCGAKProfile proves the keypair
// issuance path refuses the tcg-ak profile before it generates a key.
func TestIssueCertificateWithProfile_RefusesTCGAKProfile(t *testing.T) {
	testCA := setupTestCA(t)

	issued, err := testCA.IssueCertificateWithProfile(context.Background(), &CertificateRequest{
		Subject:  Subject{CommonName: "software-ak-keypair"},
		TenantID: testTenant,
	}, ProfileNameTCGAttestationKey)
	require.ErrorIs(t, err, ErrProfileRequiresVerifiedIssuance)
	require.Nil(t, issued)
}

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
	"fmt"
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

// reservedProfileSpellings names every attestation key profile under the
// spellings the profile registry resolves to it: the registry trims
// whitespace and ignores case, so a literal comparison misses them.
var reservedProfileSpellings = []string{
	ProfileNameTCGAttestationKey,
	"TCG-AK",
	" tcg-ak ",
	"\tTcg-Ak\n",
	ProfileNameTCGInitialAK,
	"TCG-IAK",
	" tcg-iak\t",
	"alias-of-ak",
	"alias-of-iak",
}

// registerReservedAliases registers the attestation key profiles under
// other names, the way an operator's custom registration could.
func registerReservedAliases(t *testing.T, testCA *CA) {
	t.Helper()
	require.NoError(t, testCA.Profiles().Register("alias-of-ak", NewTCGAttestationKeyProfile()))
	require.NoError(t, testCA.Profiles().Register("alias-of-iak", NewTCGInitialAttestationKeyProfile()))
}

// TestSignCSR_RefusesAttestationProfileSpellings proves the CSR-signing path
// refuses both attestation key profiles under any spelling that resolves to
// them, so a software key never carries their TPM-residency policies.
func TestSignCSR_RefusesAttestationProfileSpellings(t *testing.T) {
	testCA := setupTestCA(t)
	registerReservedAliases(t, testCA)

	for _, name := range reservedProfileSpellings {
		t.Run(name, func(t *testing.T) {
			cert, err := testCA.SignCSR(context.Background(), presignCSR(t, "software-ak.example.com"),
				&SignOptions{TenantID: testTenant, Profile: name})
			require.ErrorIs(t, err, ErrProfileRequiresVerifiedIssuance)
			require.Nil(t, cert)
		})
	}
}

// TestIssueCertificateWithProfile_RefusesAttestationProfileSpellings proves
// the keypair issuance path refuses both attestation key profiles under any
// spelling that resolves to them.
func TestIssueCertificateWithProfile_RefusesAttestationProfileSpellings(t *testing.T) {
	testCA := setupTestCA(t)
	registerReservedAliases(t, testCA)

	for i, name := range reservedProfileSpellings {
		t.Run(name, func(t *testing.T) {
			issued, err := testCA.IssueCertificateWithProfile(context.Background(), &CertificateRequest{
				Subject:  Subject{CommonName: fmt.Sprintf("software-ak-keypair-%d", i)},
				TenantID: testTenant,
			}, name)
			require.ErrorIs(t, err, ErrProfileRequiresVerifiedIssuance)
			require.Nil(t, issued)
		})
	}
}

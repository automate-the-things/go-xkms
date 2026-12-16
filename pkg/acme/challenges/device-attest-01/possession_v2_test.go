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

package deviceattest01

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/securityevent"
)

// vectorClaimsV2 is the possession vector's claims set as a version-2 set
// naming the security-event digest dsd.
func vectorClaimsV2(t *testing.T, dsd []byte) *dice.ClaimsSet {
	t.Helper()
	return vectorClaimsWith(t, goodClaimsV2(t, dsd))
}

// possessionV2Fixture is a possession fixture whose alias attests
// aliasClaims under this challenge's nonce.
func possessionV2Fixture(t *testing.T, aliasClaims *dice.ClaimsSet) *possessionFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	aliasClaims.Nonce = DICENonce(diceKeyAuth)
	leafDER := aliasWithClaims(t, key, aliasClaims)
	attestedSPKI, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return &possessionFixture{
		verified: &VerifiedAttestation{Format: FormatDICE, KeyAuthorization: diceKeyAuth, LeafDER: leafDER, AttestedSPKI: attestedSPKI},
		key:      key,
		order:    []entities.ACMEIdentifier{{Type: common.AuthzTypePermanentIdentifier, Value: vectorDeviceID}},
	}
}

func TestPossessionTemplateAcceptsBothClaimsSetVersions(t *testing.T) {
	dsd := v2SecurityEventDigest(t)

	accepted := map[string]*dice.ClaimsSet{
		"version 1": vectorClaimsSet(t),
		"version 2": vectorClaimsV2(t, dsd),
	}
	for name, claims := range accepted {
		t.Run("the device and the server accept "+name, func(t *testing.T) {
			_, err := BuildPossessionCRI(vectorPublicKey(t), claims, mustHex(t, vectorNonce))
			require.NoError(t, err)
			extensions, err := possessionExtensions(mustHex(t, vectorDeviceID), claims)
			require.NoError(t, err)
			request, err := ParsePossessionCSR(x509Request(t, signingKey(t), &x509.CertificateRequest{ExtraExtensions: extensions}))
			require.NoError(t, err)
			assert.Equal(t, mustHex(t, vectorDeviceID), request.DeviceID)
			assert.Equal(t, claims.Other, request.Claims.Other)
		})
	}

	refused := map[string]*dice.ClaimsSet{
		"version 1 and another claim": vectorClaimsWith(t, func(other map[int64][]byte) {
			other[-70000] = v2CBOR(t, 1)
		}),
		"version 2 and another claim": vectorClaimsWith(t, func(other map[int64][]byte) {
			goodClaimsV2(t, dsd)(other)
			other[-70000] = v2CBOR(t, 1)
		}),
		"eat_profile without submods": vectorClaimsWith(t, func(other map[int64][]byte) {
			other[dice.ClaimEatProfile] = v2CBOR(t, dice.ProfileAliasClaimsSetV2)
		}),
		"submods without eat_profile": vectorClaimsWith(t, func(other map[int64][]byte) {
			other[dice.ClaimSubmods] = v2CBOR(t, map[string]cbor.RawMessage{dice.SubmodSecurityEvent: dsd})
		}),
		"eat_profile, another claim and no submods": vectorClaimsWith(t, func(other map[int64][]byte) {
			other[dice.ClaimEatProfile] = v2CBOR(t, dice.ProfileAliasClaimsSetV2)
			other[-70000] = v2CBOR(t, 1)
		}),
	}
	for name, claims := range refused {
		t.Run("the device and the server refuse "+name, func(t *testing.T) {
			_, err := BuildPossessionCRI(vectorPublicKey(t), claims, mustHex(t, vectorNonce))
			assert.ErrorIs(t, err, ErrPossessionCSRMalformed)
			extensions, err := possessionExtensions(mustHex(t, vectorDeviceID), claims)
			require.NoError(t, err)
			request, err := ParsePossessionCSR(x509Request(t, signingKey(t), &x509.CertificateRequest{ExtraExtensions: extensions}))
			assert.ErrorIs(t, err, ErrPossessionCSRMalformed)
			assert.Nil(t, request)
		})
	}
}

func TestPossessionTemplateRefusesABadClaimsSetV2(t *testing.T) {
	dsd := v2SecurityEventDigest(t)
	submods := v2CBOR(t, map[string]cbor.RawMessage{dice.SubmodSecurityEvent: dsd})
	profile := v2CBOR(t, dice.ProfileAliasClaimsSetV2)

	cases := map[string]struct {
		claims *dice.ClaimsSet
		want   error
	}{
		"a profile that is not text": {vectorClaimsWith(t, addClaimsV2(t, v2CBOR(t, 1), submods)), dice.ErrMalformedEatProfile},
		"an unknown profile":         {vectorClaimsWith(t, addClaimsV2(t, v2CBOR(t, "urn:example:another-profile"), submods)), dice.ErrUnknownEatProfile},
		"submods that is an array":   {vectorClaimsWith(t, addClaimsV2(t, profile, v2CBOR(t, []cbor.RawMessage{dsd}))), dice.ErrMalformedSubmods},
		"submods that is empty":      {vectorClaimsWith(t, addClaimsV2(t, profile, v2CBOR(t, map[string]cbor.RawMessage{}))), dice.ErrMalformedSubmods},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := BuildPossessionCRI(vectorPublicKey(t), tc.claims, mustHex(t, vectorNonce))
			assert.ErrorIs(t, err, ErrPossessionCSRMalformed)
			assert.ErrorIs(t, err, tc.want)
			extensions, err := possessionExtensions(mustHex(t, vectorDeviceID), tc.claims)
			require.NoError(t, err)
			request, err := ParsePossessionCSR(x509Request(t, signingKey(t), &x509.CertificateRequest{ExtraExtensions: extensions}))
			assert.ErrorIs(t, err, ErrPossessionCSRMalformed)
			assert.ErrorIs(t, err, tc.want)
			assert.Nil(t, request)
		})
	}
}

func TestVerifyPossessionCSRMatchesTheClaimsSetVersion(t *testing.T) {
	dsd := v2SecurityEventDigest(t)
	record, err := securityevent.Encode(securityevent.Record{})
	require.NoError(t, err)
	another, err := securityevent.DetachedDigest(record, securityevent.AlgSHA384)
	require.NoError(t, err)

	t.Run("a version-2 request against a version-2 alias", func(t *testing.T) {
		f := possessionV2Fixture(t, vectorClaimsV2(t, dsd))
		csr := possessionRequest(t, f.key, vectorClaimsV2(t, dsd), diceKeyAuth)
		require.NoError(t, f.verified.VerifyPossessionCSR(csr, f.order, mustHex(t, vectorApplicationEvidence)))
	})
	t.Run("a version-1 request against a version-1 alias", func(t *testing.T) {
		f := possessionV2Fixture(t, vectorClaimsSet(t))
		csr := possessionRequest(t, f.key, vectorClaimsSet(t), diceKeyAuth)
		require.NoError(t, f.verified.VerifyPossessionCSR(csr, f.order, mustHex(t, vectorApplicationEvidence)))
	})

	refused := map[string]struct {
		alias, request *dice.ClaimsSet
	}{
		"a version-2 request against a version-1 alias": {vectorClaimsSet(t), vectorClaimsV2(t, dsd)},
		"a version-1 request against a version-2 alias": {vectorClaimsV2(t, dsd), vectorClaimsSet(t)},
		"another security-event digest":                 {vectorClaimsV2(t, dsd), vectorClaimsV2(t, another)},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			f := possessionV2Fixture(t, tc.alias)
			csr := possessionRequest(t, f.key, tc.request, diceKeyAuth)
			assert.ErrorIs(t, f.verified.VerifyPossessionCSR(csr, f.order, mustHex(t, vectorApplicationEvidence)), ErrPossessionClaimsMismatch)
		})
	}
}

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
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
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


// Version-2 possession vector (issue #2569): the version-1 vector's key,
// nonce, ueid and measurements, with eat_profile (265) naming
// dice.ProfileAliasClaimsSetV2 and submods (266) naming the security-event
// Detached Submodule Digest of an empty record under SHA-256. The UCCS
// extension carries { 10, 256, 265, 266, 273 } in deterministic order.
const (
	vectorCRIV2       = "308201d202010030003059301306072a8648ce3d020106082a8648ce3d03010703420004798953e7e8134fdf3c139f63d3fbccc252a28b6ca5059e618374a81231240f3fc83267aec725e18b66176c3685d1257201a67033819585a22a296350159ae70ba082016e3082016a06092a864886f70d01090e3182015b3082015730400603551d110101ff04363034a03206082b06010505070803a02630240c22303161316232633364346535663630373138323933613462356336643765386639303082011106066781050504060101ff048201023081ff0481fca50a5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f1901005101a1b2c3d4e5f60718293a4b5c6d7e8f90190109783568747470733a2f2f6769746875622e636f6d2f6a6572656d796861686e2f747275737465642d6669726d776172652f756363732f3219010aa1626136822f5820fecdc391e0f949cbd6ac73a0cbe90a1c211c10f0489786310061821b6df59b2f19011181821901025854a50050bcc710071a6653c1967ef0d3d5ede421016374667702a2181f6374667718210103a111a20782015820ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad1818636170700c00"
	vectorCRIV2SHA256 = "bbfda633ddaa23ab8b9f00b27c635c6e7d04851826fa24657ade9ee6753b002f"
)

// TestPossessionVectorV2 pins the CertificationRequestInfo the template
// builds for the version-2 claims set, as TestPossessionVector pins it for
// version 1, and shows the server reads a CSR signed over it back to the
// same claims, device and evidence.
func TestPossessionVectorV2(t *testing.T) {
	claims := vectorClaimsV2(t, v2SecurityEventDigest(t))
	cri, err := BuildPossessionCRI(vectorPublicKey(t), claims, mustHex(t, vectorNonce))
	require.NoError(t, err)
	assert.Equal(t, vectorCRIV2, hex.EncodeToString(cri))
	digest := sha256.Sum256(cri)
	assert.Equal(t, vectorCRIV2SHA256, hex.EncodeToString(digest[:]))

	t.Run("the server reads a CSR signed over the vector back", func(t *testing.T) {
		key := signingKey(t)
		signed, err := BuildPossessionCRI(&key.PublicKey, claims, mustHex(t, vectorNonce))
		require.NoError(t, err)
		der, err := SignPossessionCSR(key, claims, mustHex(t, vectorNonce))
		require.NoError(t, err)
		csr, err := x509.ParseCertificateRequest(der)
		require.NoError(t, err)
		assert.Equal(t, signed, csr.RawTBSCertificateRequest)
		request, err := ParsePossessionCSR(csr)
		require.NoError(t, err)
		assert.Equal(t, mustHex(t, vectorDeviceID), request.DeviceID)
		assert.Equal(t, mustHex(t, vectorApplicationEvidence), request.ApplicationEvidence)
		assert.Equal(t, mustHex(t, vectorNonce), request.Claims.Nonce)
		assert.Equal(t, claims.Other, request.Claims.Other)
		assert.True(t, dice.IsClaimsSetV2(request.Claims))
		assert.Equal(t, entities.ACMEIdentifier{Type: "permanent-identifier", Value: vectorDeviceID}, request.Identifier())
	})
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

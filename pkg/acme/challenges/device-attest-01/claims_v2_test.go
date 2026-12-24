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
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/securityevent"
)

// v2SecurityEventDigest is the Detached Submodule Digest, SHA-256, of the
// encoded empty security-event record, built at test time.
func v2SecurityEventDigest(t *testing.T) []byte {
	t.Helper()
	record, err := securityevent.Encode(securityevent.Record{})
	require.NoError(t, err)
	dsd, err := securityevent.DetachedDigest(record, securityevent.AlgSHA256)
	require.NoError(t, err)
	return dsd
}

// v2CBOR encodes v under core deterministic encoding.
func v2CBOR(t *testing.T, v any) []byte {
	t.Helper()
	mode, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	encoded, err := mode.Marshal(v)
	require.NoError(t, err)
	return encoded
}

// addClaimsV2 adds the version-2 claims as the firmware emits them:
// eat_profile (265) as text and submods (266) naming the security-event
// digest dsd.
func addClaimsV2(t *testing.T, profile, submods []byte) func(other map[int64][]byte) {
	t.Helper()
	return func(other map[int64][]byte) {
		other[dice.ClaimEatProfile] = profile
		other[dice.ClaimSubmods] = submods
	}
}

// goodClaimsV2 adds the version-2 claims with the known profile and dsd.
func goodClaimsV2(t *testing.T, dsd []byte) func(other map[int64][]byte) {
	t.Helper()
	return addClaimsV2(t, v2CBOR(t, dice.ProfileAliasClaimsSetV2),
		v2CBOR(t, map[string]cbor.RawMessage{dice.SubmodSecurityEvent: dsd}))
}

// mintAliasWithClaims mints an alias carrying claims under the fixture's
// DeviceID, so the chain anchors to the configured DICE root. The ueid claim
// is set to diceUeid, the value of the alias's ueid extension.
func mintAliasWithClaims(t *testing.T, fixture *diceFixture, claims *dice.ClaimsSet) *x509.Certificate {
	t.Helper()
	claims.Other[dice.ClaimUeid] = v2CBOR(t, diceUeid)
	uccs, err := dice.CreateUccsEvidenceExtension(claims)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:       big.NewInt(9),
		Subject:            pkix.Name{CommonName: "Test DICE Alias"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		ExtraExtensions:    []pkix.Extension{uccs, ueidExtension(t)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, fixture.deviceID, &fixture.key.PublicKey, fixture.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return leaf
}

func TestVerifyAttestationCarriesTheDICEClaimsSetV2(t *testing.T) {
	ctx := context.Background()
	dsd := v2SecurityEventDigest(t)

	t.Run("a version-2 alias", func(t *testing.T) {
		fixture := newDICEFixture(t, nil, true, false, false)
		claims := vectorClaimsWith(t, goodClaimsV2(t, dsd))
		claims.Nonce = DICENonce(diceKeyAuth)
		leaf := mintAliasWithClaims(t, fixture, claims)

		verified, err := VerifyAttestation(ctx, fixture.verifier(t, DICEPolicy{}), attestationPayload(t, diceLeafObject(leaf.Raw)), diceKeyAuth)
		require.NoError(t, err)
		require.NotNil(t, verified.ClaimsV2)
		assert.Equal(t, dice.ProfileAliasClaimsSetV2, verified.ClaimsV2.Profile)
		assert.Equal(t, dsd, verified.ClaimsV2.SecurityEventDigest)

		// The challenge and the finalize are two requests, so the claims
		// have to survive the record written in between.
		record := verified.Record("permanent-identifier", hex.EncodeToString(diceUeid))
		assert.Equal(t, dice.ProfileAliasClaimsSetV2, record.ClaimsProfile)
		assert.Equal(t, dsd, record.SecurityEventDigest)
		restored, err := FromRecord(record)
		require.NoError(t, err)
		assert.Equal(t, verified.ClaimsV2, restored.ClaimsV2)
	})

	t.Run("a version-1 alias", func(t *testing.T) {
		fixture := newDICEFixture(t, nil, true, false, false)
		claims := vectorClaimsSet(t)
		claims.Nonce = DICENonce(diceKeyAuth)
		leaf := mintAliasWithClaims(t, fixture, claims)

		verified, err := VerifyAttestation(ctx, fixture.verifier(t, DICEPolicy{}), attestationPayload(t, diceLeafObject(leaf.Raw)), diceKeyAuth)
		require.NoError(t, err)
		assert.Nil(t, verified.ClaimsV2)

		record := verified.Record("permanent-identifier", hex.EncodeToString(diceUeid))
		assert.Empty(t, record.ClaimsProfile)
		assert.Empty(t, record.SecurityEventDigest)
		restored, err := FromRecord(record)
		require.NoError(t, err)
		assert.Nil(t, restored.ClaimsV2)
	})

	t.Run("a version-2 alias with an unknown profile", func(t *testing.T) {
		fixture := newDICEFixture(t, nil, true, false, false)
		claims := vectorClaimsWith(t, addClaimsV2(t, v2CBOR(t, "urn:example:another-profile"),
			v2CBOR(t, map[string]cbor.RawMessage{dice.SubmodSecurityEvent: dsd})))
		claims.Nonce = DICENonce(diceKeyAuth)
		leaf := mintAliasWithClaims(t, fixture, claims)

		verified, err := VerifyAttestation(ctx, fixture.verifier(t, DICEPolicy{}), attestationPayload(t, diceLeafObject(leaf.Raw)), diceKeyAuth)
		require.Error(t, err)
		assert.ErrorIs(t, err, dice.ErrUnknownEatProfile)
		assert.Nil(t, verified)
	})
}

// mintRawKeyAliasWithClaims is a raw-key alias: it carries key and is signed
// by it, with claims as its UCCS claims set.
func mintRawKeyAliasWithClaims(t *testing.T, key *ecdsa.PrivateKey, claims *dice.ClaimsSet) []byte {
	t.Helper()
	claims.Nonce = DICENonce(diceKeyAuth)
	claims.Other[dice.ClaimUeid] = v2CBOR(t, diceUeid)
	uccs, err := dice.CreateUccsEvidenceExtension(claims)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:       big.NewInt(12),
		Subject:            pkix.Name{CommonName: "Test DICE Alias"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		ExtraExtensions:    []pkix.Extension{uccs, ueidExtension(t)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

// The raw-key path anchors the alias by the provisioned DeviceID key's
// signature, not by a root, and that anchor is enough for the version-2 set.
func TestVerifyAttestationRawKeyClaimsSetV2(t *testing.T) {
	ctx := context.Background()
	dsd := v2SecurityEventDigest(t)
	key := newP256Key(t)
	verifier := provisionedFor(t, key)

	t.Run("a version-2 alias is accepted", func(t *testing.T) {
		leaf := mintRawKeyAliasWithClaims(t, key, vectorClaimsWith(t, goodClaimsV2(t, dsd)))
		verified, err := VerifyAttestation(ctx, verifier, attestationPayload(t, diceLeafObject(leaf)), diceKeyAuth)
		require.NoError(t, err)
		require.NotNil(t, verified.ClaimsV2)
		assert.Equal(t, dice.ProfileAliasClaimsSetV2, verified.ClaimsV2.Profile)
		assert.Equal(t, dsd, verified.ClaimsV2.SecurityEventDigest)
		assert.Equal(t, dice.RootTypeUnreported, verified.RootType)
	})

	refused := map[string]struct {
		claims func(other map[int64][]byte)
		want   error
	}{
		"another profile": {
			addClaimsV2(t, v2CBOR(t, "urn:example:another-profile"),
				v2CBOR(t, map[string]cbor.RawMessage{dice.SubmodSecurityEvent: dsd})),
			dice.ErrUnknownEatProfile,
		},
		"an extra submodule": {
			addClaimsV2(t, v2CBOR(t, dice.ProfileAliasClaimsSetV2),
				v2CBOR(t, map[string]cbor.RawMessage{dice.SubmodSecurityEvent: dsd, "another": dsd})),
			dice.ErrUnknownSubmodule,
		},
	}
	for name, tc := range refused {
		t.Run("a version-2 alias with "+name+" is refused", func(t *testing.T) {
			leaf := mintRawKeyAliasWithClaims(t, key, vectorClaimsWith(t, tc.claims))
			verified, err := VerifyAttestation(ctx, verifier, attestationPayload(t, diceLeafObject(leaf)), diceKeyAuth)
			assert.ErrorIs(t, err, tc.want)
			assert.Nil(t, verified)
		})
	}

	t.Run("a version-2 alias signed by another key is refused", func(t *testing.T) {
		leaf := mintRawKeyAliasWithClaims(t, newP256Key(t), vectorClaimsWith(t, goodClaimsV2(t, dsd)))
		verified, err := VerifyAttestation(ctx, verifier, attestationPayload(t, diceLeafObject(leaf)), diceKeyAuth)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.Nil(t, verified)
	})
}

// THE ROW'S MALFORMED CLAIMS SET (dice-verification). The alias is signed by
// the provisioned key and carries the right UEID; only its UCCS claims set
// does not decode. pkg/attestation/dice is the one verifier on this path, so
// the set it cannot read refuses the device rather than passing it on with no
// nonce checked.
func TestVerifyAttestationRefusesAMalformedClaimsSet(t *testing.T) {
	ctx := context.Background()
	key := newP256Key(t)
	verifier := provisionedFor(t, key)

	// The control: the same key, UEID and registry accept a well-formed set,
	// so each refusal below is the claims set's alone.
	verified, err := VerifyAttestation(ctx, verifier, attestationPayload(t, diceLeafObject(mintRawKeyAliasWithClaims(t, key, vectorClaimsSet(t)))), diceKeyAuth)
	require.NoError(t, err)
	require.NotNil(t, verified)

	good, err := dice.MarshalClaimsSet(vectorClaimsSet(t))
	require.NoError(t, err)

	// Each malformed CBOR payload travels inside a well-formed UccsEvidence
	// DER wrapper (a SEQUENCE holding one OCTET STRING), so the wrapper parses
	// and the refusal is ParseClaimsSet's: the claims set itself is what is
	// malformed (docs/SPEC.md, dice-verification). The empty OCTET STRING is
	// the wrapper's own refusal and is asserted as such.
	cases := []struct {
		name    string
		payload []byte
		want    error
	}{
		{"not CBOR", []byte{0xff, 0x00, 0x13}, dice.ErrMalformedClaimsSet},
		{"a truncated claims set", good[:len(good)/2], dice.ErrMalformedClaimsSet},
		{"a CBOR array, not a map", []byte{0x82, 0x01, 0x02}, dice.ErrMalformedClaimsSet},
		{"an empty octet string", []byte{}, dice.ErrMalformedUccsEvidence},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			value, err := asn1.Marshal(struct{ Uccs []byte }{Uccs: tc.payload})
			require.NoError(t, err)
			template := &x509.Certificate{
				SerialNumber:       big.NewInt(13),
				Subject:            pkix.Name{CommonName: "Test DICE Alias"},
				NotBefore:          time.Now().Add(-time.Hour),
				NotAfter:           time.Now().Add(time.Hour),
				SignatureAlgorithm: x509.ECDSAWithSHA256,
				ExtraExtensions: []pkix.Extension{
					{Id: dice.OIDUccsEvidence, Value: value},
					ueidExtension(t),
				},
			}
			leaf, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
			require.NoError(t, err)

			verified, err := VerifyAttestation(ctx, verifier, attestationPayload(t, diceLeafObject(leaf)), diceKeyAuth)
			require.Error(t, err, "a malformed claims set was accepted")
			assert.ErrorIs(t, err, tc.want,
				"the refusal must be pkg/attestation/dice reading the claims set, not another check: %v", err)
			if tc.want == dice.ErrMalformedClaimsSet {
				assert.NotErrorIs(t, err, dice.ErrMalformedUccsEvidence,
					"the DER wrapper is well formed, so the refusal must not be the wrapper's: %v", err)
			}
			assert.Nil(t, verified, "a refused attestation must carry no leaf forward")
		})
	}
}

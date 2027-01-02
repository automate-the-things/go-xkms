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
	"bytes"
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

// trustedFirmwareProfileClaims turns the vector's claims set into one that
// names the trusted-firmware EAT profile (docs/dice-device-identity/
// eat-profile.md): oemid, hwmodel, the profile's OID untagged, and one fw
// layer, bare, as the profile's measurements.
func trustedFirmwareProfileClaims(t *testing.T) func(other map[int64][]byte) {
	t.Helper()
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = 0x22
	}
	coswid := v2CBOR(t, map[int64]any{
		0:  make([]byte, 16),
		1:  "tfw",
		2:  map[int64]any{31: "tfw", 33: 1},
		3:  map[int64]any{17: map[int64]any{7: []any{1, digest}, 24: "fw"}},
		12: 0,
	})
	return func(other map[int64][]byte) {
		other[dice.ClaimOemid] = v2CBOR(t, 29377)
		other[dice.ClaimHwmodel] = v2CBOR(t, []byte{0x00, 0x0C, 0x04})
		// 1.3.6.1.4.1.29377.102.2, its DER content bytes (eat-profile.md §1):
		// the revision whose one layer is a bare file-entry.
		other[dice.ClaimEatProfile] = v2CBOR(t, []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x02})
		other[dice.ClaimMeasurements] = v2CBOR(t, []any{[]any{258, coswid}})
	}
}

// The trusted-firmware EAT profile is outside ACME until device-attest-01
// has a possession template and a finalize-time reference recheck for it
// (eat-profile.md, Migration): an alias naming it is refused at the
// challenge, not read as version 1, and a possession request carrying it is
// refused by the template.
func TestDeviceAttestRefusesTheTrustedFirmwareProfile(t *testing.T) {
	ctx := context.Background()
	key := newP256Key(t)
	verifier := provisionedFor(t, key)
	claims := vectorClaimsWith(t, trustedFirmwareProfileClaims(t))

	t.Run("dice reads the claims set as the trusted-firmware profile", func(t *testing.T) {
		got, err := dice.ClaimsSetProfile(claims)
		require.NoError(t, err)
		assert.Equal(t, dice.ProfileTrustedFirmware2, got)
	})

	t.Run("the challenge refuses the alias", func(t *testing.T) {
		leaf := mintRawKeyAliasWithClaims(t, key, claims)
		verified, err := VerifyAttestation(ctx, verifier, attestationPayload(t, diceLeafObject(leaf)), diceKeyAuth)
		assert.ErrorIs(t, err, ErrEATProfileNotAccepted)
		assert.Nil(t, verified)
	})

	t.Run("the possession template refuses the claims set", func(t *testing.T) {
		_, err := BuildPossessionCRI(vectorPublicKey(t), claims, mustHex(t, vectorNonce))
		assert.ErrorIs(t, err, ErrPossessionCSRMalformed)
	})
}

// acceptingRegistry is an injected RegisteredDeviceVerifier that vouches for
// every alias: the profile refusal must not depend on the registry verifier
// running it.
type acceptingRegistry struct {
	*TrustAnchorVerifier
}

func (r acceptingRegistry) VerifyRegisteredDevice(_ context.Context, leaf *x509.Certificate, _ string) (*VerifiedAttestation, error) {
	return &VerifiedAttestation{Leaf: leaf}, nil
}

// The trusted-firmware profile is refused at the challenge entry, before
// any appraisal, whichever registry verifier runs and whatever the device's
// record holds.
func TestDeviceAttestRefusesTheTrustedFirmwareProfileFirst(t *testing.T) {
	ctx := context.Background()
	key := newP256Key(t)
	claims := vectorClaimsWith(t, trustedFirmwareProfileClaims(t))
	leaf := mintRawKeyAliasWithClaims(t, key, claims)
	payload := attestationPayload(t, diceLeafObject(leaf))

	t.Run("a record with an application reference", func(t *testing.T) {
		verifier := referencedFor(t, key, bytes.Repeat([]byte{0x33}, 32))
		verified, err := VerifyAttestation(ctx, verifier, payload, diceKeyAuth)
		assert.ErrorIs(t, err, ErrEATProfileNotAccepted)
		assert.Nil(t, verified)
	})

	t.Run("an injected registry verifier", func(t *testing.T) {
		verifier := acceptingRegistry{provisionedFor(t, key)}
		verified, err := VerifyAttestation(ctx, verifier, payload, diceKeyAuth)
		assert.ErrorIs(t, err, ErrEATProfileNotAccepted)
		assert.Nil(t, verified)
	})

	// A caller of VerifyRegisteredDevice gets the same reason as the
	// challenge entry: the profile is refused before the record's
	// application reference is appraised, whether the reference's digest
	// matches the alias's one layer or not, so an unsupported profile is
	// never reported as a firmware mismatch.
	for name, reference := range map[string][]byte{
		"directly, a reference matching the layer's digest": bytes.Repeat([]byte{0x22}, 32),
		"directly, a reference of another digest":           bytes.Repeat([]byte{0x33}, 32),
	} {
		t.Run(name, func(t *testing.T) {
			cert, err := x509.ParseCertificate(leaf)
			require.NoError(t, err)
			verifier := referencedFor(t, key, reference)
			verified, err := verifier.VerifyRegisteredDevice(ctx, cert, diceKeyAuth)
			assert.ErrorIs(t, err, ErrEATProfileNotAccepted)
			assert.NotErrorIs(t, err, dice.ErrApplicationEvidenceMismatch)
			assert.Nil(t, verified)
		})
	}
}

// The profile gate refuses an alias whose claims set or eat_profile it
// cannot read rather than handing it to the registry verifier: an injected
// RegisteredDeviceVerifier need not read the claims set, and evidence the
// gate could not place must not reach it.
func TestDeviceAttestRefusesUnreadableEvidenceFirst(t *testing.T) {
	ctx := context.Background()
	key := newP256Key(t)
	verifier := acceptingRegistry{provisionedFor(t, key)}

	// The set is a CBOR array inside a well-formed UccsEvidence wrapper, so
	// what cannot be read is the claims set and not the DER around it.
	unreadableSet := func(t *testing.T) []byte {
		value, err := asn1.Marshal(struct{ Uccs []byte }{Uccs: []byte{0x82, 0x01, 0x02}})
		require.NoError(t, err)
		_, err = dice.ParseUccsEvidence(value)
		require.ErrorIs(t, err, dice.ErrMalformedClaimsSet)
		template := &x509.Certificate{
			SerialNumber:       big.NewInt(14),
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
		return leaf
	}
	for name, leaf := range map[string][]byte{
		"a claims set that does not decode": unreadableSet(t),
		"an eat_profile that is neither a URI nor an OID": mintRawKeyAliasWithClaims(t, key, vectorClaimsWith(t, func(other map[int64][]byte) {
			other[dice.ClaimEatProfile] = v2CBOR(t, 7)
		})),
		"an OID eat_profile this verifier does not know": mintRawKeyAliasWithClaims(t, key, vectorClaimsWith(t, func(other map[int64][]byte) {
			other[dice.ClaimEatProfile] = v2CBOR(t, []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x09})
		})),
	} {
		t.Run(name, func(t *testing.T) {
			verified, err := VerifyAttestation(ctx, verifier, attestationPayload(t, diceLeafObject(leaf)), diceKeyAuth)
			assert.ErrorIs(t, err, ErrCertificateChainInvalid)
			assert.Nil(t, verified)
		})
	}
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

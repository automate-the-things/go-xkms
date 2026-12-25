// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-License-Identifier: commercial

package xkms_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"reflect"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Compile-time proof the DICE aliases ARE the upstream types rather than
// lookalikes, following the peer surface's pattern.
//
// A lookalike would compile, pass every test in this package, and then fail at
// the one place it matters: a consumer handing a value across the SDK boundary
// into the canonical implementation. Assignability in both directions is what
// rules that out.
var (
	_ dice.Evidence          = xkms.DICEEvidence{}
	_ xkms.DICEEvidence      = dice.Evidence{}
	_ dice.VerifyOptions     = xkms.DICEVerifyOptions{}
	_ dice.TcbInfo           = xkms.DICETcbInfo{}
	_ dice.FWID              = xkms.DICEFWID{}
	_ dice.OperationalFlags  = xkms.DICEOperationalFlags{}
	_ dice.Ueid              = xkms.DICEUeid{}
	_ dice.ClaimsSet         = xkms.DICEClaimsSet{}
	_ dice.LayerReference    = xkms.DICELayerReference{}
	_ dice.OEMID             = xkms.DICEOEMID{}
	_ dice.TierEndorsement   = xkms.DICETierEndorsement{}
	_ dice.Model             = xkms.DICEModel{}
	_ dice.HardwareAppraisal = xkms.DICEHardwareAppraisal{}
)

// Every DICEVerifyOptions field is one an SDK consumer can set: a field whose
// type is a pkg/attestation/dice type the SDK has no alias for could be filled
// only by importing pkg/, which a consumer's layer guard refuses.
func TestDICEVerifyOptionsFieldsAreSettableFromTheSDK(t *testing.T) {
	aliased := map[reflect.Type]bool{}
	for _, v := range []any{
		xkms.DICEEvidence{}, xkms.DICEVerifyOptions{}, xkms.DICETcbInfo{}, xkms.DICEFWID{},
		xkms.DICEOperationalFlags{}, xkms.DICEUeid{}, xkms.DICEClaimsSet{}, xkms.DICEClaimsSetV2{},
		xkms.DICERootType(0), xkms.DICELayerReference{}, xkms.DICEOEMID{}, xkms.DICEClaimsSetTrustedFirmware{},
		xkms.DICETierEndorsement{}, xkms.DICEModel{}, xkms.DICECryptoTier(0), xkms.DICEHardwareAppraisal{},
		xkms.DICEHardwareClaim(0),
	} {
		aliased[reflect.TypeOf(v)] = true
	}
	dicePath := reflect.TypeOf(dice.VerifyOptions{}).PkgPath()
	options := reflect.TypeOf(xkms.DICEVerifyOptions{})
	for i := range options.NumField() {
		field := options.Field(i)
		if !field.IsExported() {
			continue
		}
		typ := field.Type
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array {
			typ = typ.Elem()
		}
		if typ.PkgPath() == dicePath && !aliased[typ] {
			t.Errorf("DICEVerifyOptions.%s has type %s, which the SDK does not alias", field.Name, field.Type)
		}
	}
}

// An SDK consumer requires model-scoped layer appraisal through DICEVerify
// alone: a reference CoSWID read with DICESoftwareTagFromCoSWID, wrapped in a
// DICELayerReference naming the registered model, set as
// DICEVerifyOptions.LayerReferences. A matching reference verifies; a
// mismatched digest is refused through the same public entry point, and
// DICEAppraiseModelLayers gives the same answers on the verified set.
func TestDICEVerifyAppraisesModelLayersThroughTheSDK(t *testing.T) {
	digest := bytes.Repeat([]byte{0x22}, 32)
	chain, roots, nonce := sdkTrustedFirmwareChain(t, digest)

	model := func(coswid []byte) []xkms.DICELayerReference {
		tag, err := xkms.DICESoftwareTagFromCoSWID(coswid)
		require.NoError(t, err)
		require.Len(t, tag.Files, 1)
		return []xkms.DICELayerReference{{OEMID: xkms.DICEOEMID{PEN: 29377}, HWModel: []byte{0x00, 0x0C, 0x04}, Tag: tag}}
	}
	matching := model(sdkReferenceCoSWID(digest))
	mismatched := model(sdkReferenceCoSWID(bytes.Repeat([]byte{0x33}, 32)))

	t.Run("a matching reference verifies", func(t *testing.T) {
		evidence, err := xkms.DICEVerify(chain, &xkms.DICEVerifyOptions{TrustedRoots: roots, ExpectedNonce: nonce, LayerReferences: matching})
		require.NoError(t, err)
		require.NotNil(t, evidence.ClaimsTrustedFirmware)
		require.NoError(t, xkms.DICEAppraiseModelLayers(evidence.ClaimsTrustedFirmware, matching))
		assert.ErrorIs(t, xkms.DICEAppraiseModelLayers(evidence.ClaimsTrustedFirmware, mismatched), xkms.ErrDICELayerMismatch)
	})
	t.Run("a mismatched digest is refused", func(t *testing.T) {
		_, err := xkms.DICEVerify(chain, &xkms.DICEVerifyOptions{TrustedRoots: roots, ExpectedNonce: nonce, LayerReferences: mismatched})
		assert.ErrorIs(t, err, xkms.ErrDICELayerMismatch)
	})
	t.Run("another model's reference is refused", func(t *testing.T) {
		other := model(sdkReferenceCoSWID(digest))
		other[0].HWModel = []byte{0x00, 0x0E, 0x04}
		_, err := xkms.DICEVerify(chain, &xkms.DICEVerifyOptions{TrustedRoots: roots, ExpectedNonce: nonce, LayerReferences: other})
		assert.ErrorIs(t, err, xkms.ErrDICELayerReferenceNotFound)
	})
}

// sdkCBORHead encodes a CBOR item head of the given major type and argument.
func sdkCBORHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}

// sdkCBORText and sdkCBORBytes encode a CBOR text and byte string.
func sdkCBORText(s string) []byte  { return append(sdkCBORHead(3, len(s)), s...) }
func sdkCBORBytes(b []byte) []byte { return append(sdkCBORHead(2, len(b)), b...) }

// sdkTFWCoSWID encodes, in core deterministic encoding, the trusted-firmware
// CoSWID of one "fw" layer as a bare file-entry, under key 3 (evidence) for
// a device's claims set or key 6 (payload) for a reference.
func sdkTFWCoSWID(filesKey byte, digest []byte) []byte {
	file := append([]byte{0xA2, 0x07, 0x82, 0x01}, sdkCBORBytes(digest)...)
	file = append(append(file, 0x18, 0x18), sdkCBORText("fw")...)
	coswid := []byte{0xA5, 0x00}
	coswid = append(coswid, sdkCBORBytes(bytes.Repeat([]byte{0x7F}, 16))...)
	coswid = append(append(coswid, 0x01), sdkCBORText("tfw")...)
	coswid = append(append(coswid, 0x02, 0xA2, 0x18, 0x1F), sdkCBORText("tfw")...)
	coswid = append(coswid, 0x18, 0x21, 0x01)
	coswid = append(append(coswid, filesKey, 0xA1, 0x11), file...)
	return append(coswid, 0x0C, 0x00)
}

// sdkReferenceCoSWID is the reference CoSWID of an image whose one "fw" layer
// has the given digest.
func sdkReferenceCoSWID(digest []byte) []byte { return sdkTFWCoSWID(0x06, digest) }

// sdkTrustedFirmwareChain returns a root-issued alias whose UCCS is a
// trusted-firmware claims set (eat_profile .102.2) with one "fw" layer of the
// given digest, the root pool, and the nonce the alias echoes.
func sdkTrustedFirmwareChain(t *testing.T, digest []byte) ([]*x509.Certificate, *x509.CertPool, []byte) {
	t.Helper()
	nonce := bytes.Repeat([]byte{0xC4}, 32)
	ueid := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	coswid := sdkTFWCoSWID(0x03, digest)
	measurements := append([]byte{0x81, 0x82, 0x19, 0x01, 0x02}, sdkCBORBytes(coswid)...)
	claims := &xkms.DICEClaimsSet{Nonce: nonce, Other: map[int64][]byte{
		256: sdkCBORBytes(ueid),
		258: {0x19, 0x72, 0xC1},
		259: sdkCBORBytes([]byte{0x00, 0x0C, 0x04}),
		265: {0x4A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x02},
		273: measurements,
	}}
	uccs, err := dice.CreateUccsEvidenceExtension(claims)
	require.NoError(t, err)
	ueidExtension, err := dice.CreateUeidExtension(ueid)
	require.NoError(t, err)

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SDK DICE Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "SDK DICE Alias"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{uccs, ueidExtension},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, root, leafKey.Public(), rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return []*x509.Certificate{leaf, root}, roots, nonce
}

// The SDK surface must reach the real implementation, not a copy of its shape.
// This builds an extension through the SDK alias and reads it back through the
// canonical package; if the two ever diverge the round trip stops working.
func TestDICEAliasesReachTheCanonicalImplementation(t *testing.T) {
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}

	extension, err := xkms.DICECreateUccsEvidenceExtension(&xkms.DICEClaimsSet{Nonce: nonce})
	require.NoError(t, err)

	claims, err := dice.ParseUccsEvidence(extension.Value)
	require.NoError(t, err)
	assert.Equal(t, nonce, claims.Nonce)
}

// A caller outside this repository must be able to read the identity of a
// device whose ueid is a claim, which is how the AVR profile states it.
func TestDICEDeviceUeidIsReachableFromTheSDK(t *testing.T) {
	claim := []byte{0x42, 0x01, 0xAB}
	require.EqualValues(t, dice.ClaimUeid, xkms.DICEClaimUeid)

	claims := &xkms.DICEClaimsSet{
		Nonce: make([]byte, 32),
		Other: map[int64][]byte{xkms.DICEClaimUeid: claim},
	}
	ueid, err := claims.Ueid()
	require.NoError(t, err)
	assert.Equal(t, []byte{0x01, 0xAB}, ueid)

	_, err = xkms.DICEDeviceUeid(nil)
	assert.ErrorIs(t, err, dice.ErrNilCertificate)
}

// A caller reaching the SDK must be able to answer "did this device echo my
// challenge" without importing pkg/. That is the whole reason this file exists:
// go-trusted-platform's layer guard refuses a direct go-xkms/pkg import, so an
// unexposed capability is an unreachable one.
func TestDICEChallengeIsReachableFromTheSDK(t *testing.T) {
	require.NotNil(t, xkms.DICEChallenge)
	require.NotNil(t, xkms.DICEVerify)
	require.NotNil(t, xkms.DICEUccsFromCertificate)
	require.NotNil(t, xkms.DICEHasExtensions)
}

// TestDICEErrorsAreTheCanonicalSentinels is why the errors are re-exported at
// all.
//
// A consumer outside this repository cannot import pkg/attestation/dice --
// go-trusted-platform's layer guard refuses it -- so without these aliases the
// only thing it can do with a DICEVerify failure is read its text. errors.Is
// against a copy would compile and never match; these assert identity, which is
// the property that makes the whole surface usable.
func TestDICEErrorsAreTheCanonicalSentinels(t *testing.T) {
	pairs := []struct {
		name string
		sdk  error
		pkg  error
	}{
		{"nonce mismatch", xkms.ErrDICENonceMismatch, dice.ErrNonceMismatch},
		{"nonce required", xkms.ErrDICENonceRequired, dice.ErrNonceRequired},
		{"chain verification failed", xkms.ErrDICEChainVerificationFailed, dice.ErrChainVerificationFailed},
		{"unsupported key type", xkms.ErrDICEUnsupportedKeyType, dice.ErrUnsupportedKeyType},
		{"unsupported signature algorithm", xkms.ErrDICEUnsupportedSignatureAlgorithm, dice.ErrUnsupportedSignatureAlgorithm},
		{"uccs evidence not found", xkms.ErrDICEUccsEvidenceNotFound, dice.ErrUccsEvidenceNotFound},
		{"nonce claim missing", xkms.ErrDICENonceClaimMissing, dice.ErrNonceClaimMissing},
		{"operational state not permitted", xkms.ErrDICEOperationalStateNotPermitted, dice.ErrOperationalStateNotPermitted},
		{"no measurement", xkms.ErrDICENoMeasurement, dice.ErrNoMeasurement},
		{"critical evidence unreadable", xkms.ErrDICECriticalEvidenceUnreadable, dice.ErrCriticalEvidenceUnreadable},
		{"tcb info not found", xkms.ErrDICETcbInfoNotFound, dice.ErrTcbInfoNotFound},
		{"empty chain", xkms.ErrDICEEmptyChain, dice.ErrEmptyChain},
		{"nil verify options", xkms.ErrDICENilVerifyOptions, dice.ErrNilVerifyOptions},
		{"ueid conflict", xkms.ErrDICEUeidConflict, dice.ErrUeidConflict},
		{"unknown root type", xkms.ErrDICEUnknownRootType, dice.ErrUnknownRootType},
		{"application evidence mismatch", xkms.ErrDICEApplicationEvidenceMismatch, dice.ErrApplicationEvidenceMismatch},
		{"invalid application reference", xkms.ErrDICEInvalidApplicationReference, dice.ErrInvalidApplicationReference},
		{"measurements shape", xkms.ErrDICEMeasurementsShape, dice.ErrMeasurementsShape},
		{"eat profile claims", xkms.ErrDICEEATProfileClaims, dice.ErrEATProfileClaims},
		{"malformed oemid", xkms.ErrDICEMalformedOemid, dice.ErrMalformedOemid},
		{"malformed hwmodel", xkms.ErrDICEMalformedHwmodel, dice.ErrMalformedHwmodel},
		{"duplicate layer", xkms.ErrDICEDuplicateLayer, dice.ErrDuplicateLayer},
		{"layer reference not found", xkms.ErrDICELayerReferenceNotFound, dice.ErrLayerReferenceNotFound},
		{"layer set mismatch", xkms.ErrDICELayerSetMismatch, dice.ErrLayerSetMismatch},
		{"layer mismatch", xkms.ErrDICELayerMismatch, dice.ErrLayerMismatch},
		{"malformed layer reference", xkms.ErrDICEMalformedLayerReference, dice.ErrMalformedLayerReference},
		{"unknown crypto tier", xkms.ErrDICEUnknownCryptoTier, dice.ErrUnknownCryptoTier},
		{"conflicting tier endorsement", xkms.ErrDICEConflictingTierEndorsement, dice.ErrConflictingTierEndorsement},
	}

	for _, pair := range pairs {
		t.Run(pair.name, func(t *testing.T) {
			assert.Same(t, pair.pkg, pair.sdk, "the SDK re-exports a copy rather than the sentinel")
		})
	}
}

func TestDICEAppraiseHardwareIsReachableFromTheSDK(t *testing.T) {
	model := xkms.DICEModel{OEMID: xkms.DICEOEMID{PEN: 29377}, HWModel: []byte{0x00, 0x0C, 0x04}}
	claims := &xkms.DICEClaimsSetTrustedFirmware{OEMID: model.OEMID, HWModel: model.HWModel}
	endorsements := []xkms.DICETierEndorsement{{Model: model, Tier: xkms.DICECryptoTierSecureElement}}

	got, err := xkms.DICEAppraiseHardware(claims, xkms.DICERootTypeHardware, &model, endorsements)
	require.NoError(t, err)
	assert.Equal(t, xkms.DICEHardwareAppraisal{Claim: xkms.DICEHardwareAffirming, Endorsed: true, Tier: xkms.DICECryptoTierSecureElement}, got)

	got, err = xkms.DICEAppraiseHardware(claims, xkms.DICERootTypeSoftware, &model, endorsements)
	require.NoError(t, err)
	assert.Equal(t, xkms.DICEHardwareContraindicated, got.Claim)

	_, err = xkms.DICEAppraiseHardware(claims, xkms.DICERootTypeHardware, &model, []xkms.DICETierEndorsement{{Model: model, Tier: 6}})
	require.ErrorIs(t, err, xkms.ErrDICEUnknownCryptoTier)
}

func TestDICERootTypeIsReachableFromTheSDK(t *testing.T) {
	t.Run("the root types and their vendorInfo values are the canonical ones", func(t *testing.T) {
		assert.Equal(t, dice.RootTypeUnreported, xkms.DICERootTypeUnreported)
		assert.Equal(t, dice.RootTypeHardware, xkms.DICERootTypeHardware)
		assert.Equal(t, dice.RootTypeSoftware, xkms.DICERootTypeSoftware)
		assert.Equal(t, dice.OIDRootOfTrust, xkms.DICEOIDRootOfTrust)
		assert.Equal(t, dice.OIDRootOfTrustHardware, xkms.DICEOIDRootOfTrustHardware)
		assert.Equal(t, dice.OIDRootOfTrustSoftware, xkms.DICEOIDRootOfTrustSoftware)

		value, err := xkms.DICERootTypeVendorInfo(xkms.DICERootTypeHardware)
		require.NoError(t, err)
		expected, err := dice.RootTypeVendorInfo(dice.RootTypeHardware)
		require.NoError(t, err)
		assert.Equal(t, expected, value)
	})

	t.Run("an unreported root type has no vendorInfo value", func(t *testing.T) {
		value, err := xkms.DICERootTypeVendorInfo(xkms.DICERootTypeUnreported)
		assert.ErrorIs(t, err, xkms.ErrDICEUnknownRootType)
		assert.Nil(t, value)
	})

	t.Run("a chain is read through the SDK", func(t *testing.T) {
		root, err := xkms.DICERootTypeFromPaths(nil)
		require.NoError(t, err)
		assert.Equal(t, xkms.DICERootTypeUnreported, root)

		root, err = xkms.DICERootTypeFromPaths([][]*x509.Certificate{{nil}})
		assert.Error(t, err)
		assert.Equal(t, xkms.DICERootTypeUnreported, root)
	})
}

func TestDICEClaimsSetV2IsReachableFromTheSDK(t *testing.T) {
	t.Run("the claim keys and names are the canonical ones", func(t *testing.T) {
		assert.EqualValues(t, dice.ClaimEatProfile, int64(xkms.DICEClaimEatProfile))
		assert.EqualValues(t, dice.ClaimSubmods, int64(xkms.DICEClaimSubmods))
		assert.Equal(t, dice.ProfileAliasClaimsSetV2, xkms.DICEProfileAliasClaimsSetV2)
		assert.Equal(t, dice.SubmodSecurityEvent, xkms.DICESubmodSecurityEvent)
	})

	t.Run("the errors are the dice errors", func(t *testing.T) {
		assert.ErrorIs(t, xkms.ErrDICEClaimsSetV2Unanchored, dice.ErrClaimsSetV2Unanchored)
		assert.ErrorIs(t, xkms.ErrDICEMalformedEatProfile, dice.ErrMalformedEatProfile)
		assert.ErrorIs(t, xkms.ErrDICEUnknownEatProfile, dice.ErrUnknownEatProfile)
		assert.ErrorIs(t, xkms.ErrDICEMalformedSubmods, dice.ErrMalformedSubmods)
		assert.ErrorIs(t, xkms.ErrDICEUnknownSubmodule, dice.ErrUnknownSubmodule)
		assert.ErrorIs(t, xkms.ErrDICESubmoduleInvalid, dice.ErrSubmoduleInvalid)
	})

	t.Run("the evidence carries the version-2 claims", func(t *testing.T) {
		evidence := &xkms.DICEEvidence{ClaimsV2: &xkms.DICEClaimsSetV2{Profile: xkms.DICEProfileAliasClaimsSetV2}}
		assert.Equal(t, dice.ProfileAliasClaimsSetV2, evidence.ClaimsV2.Profile)
	})
}

// diceArduinoGenericMeasurements is a measurements claim (273) in the ruled
// shape: one [258, CoSWID] entry whose file "app" carries the sha-256 of
// "abc". It is the pre-rename producer vector device-attest-01 pins.
const diceArduinoGenericMeasurements = "81821901025855a500505eec7874aaa557fdaaaef3f9fe0ccfb4016561672d667702a2181f62616718210103a111a20782015820ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad1818636170700c00"

func TestDICEApplicationReferenceIsReachableFromTheSDK(t *testing.T) {
	t.Run("the measurements claim key is the canonical one", func(t *testing.T) {
		assert.Equal(t, dice.ClaimMeasurements, xkms.DICEClaimMeasurements)
	})

	t.Run("a nil reference checks nothing", func(t *testing.T) {
		assert.NoError(t, xkms.DICEVerifyApplicationReference(&xkms.DICEClaimsSet{}, nil))
	})

	t.Run("a reference that is not 32 bytes is refused", func(t *testing.T) {
		err := xkms.DICEVerifyApplicationReference(&xkms.DICEClaimsSet{}, make([]byte, 31))
		assert.ErrorIs(t, err, xkms.ErrDICEInvalidApplicationReference)
	})

	t.Run("a leaf with no measurements claim does not match", func(t *testing.T) {
		err := xkms.DICEVerifyApplicationReference(&xkms.DICEClaimsSet{}, make([]byte, 32))
		assert.ErrorIs(t, err, xkms.ErrDICEApplicationEvidenceMismatch)
	})

	t.Run("a measurements claim that is not a list is refused", func(t *testing.T) {
		evidence, err := xkms.DICEApplicationEvidence([]byte{0xa0})
		assert.ErrorIs(t, err, xkms.ErrDICEMeasurementsShape)
		assert.Nil(t, evidence)
	})

	t.Run("the ruled shape is read and matched", func(t *testing.T) {
		vector, err := hex.DecodeString(diceArduinoGenericMeasurements)
		require.NoError(t, err)

		evidence, err := xkms.DICEApplicationEvidence(vector)
		require.NoError(t, err)
		require.Len(t, evidence, 32)

		claims := &xkms.DICEClaimsSet{Other: map[int64][]byte{xkms.DICEClaimMeasurements: vector}}
		assert.NoError(t, xkms.DICEVerifyApplicationReference(claims, evidence))

		other := make([]byte, 32)
		copy(other, evidence)
		other[0] ^= 0xff
		assert.ErrorIs(t, xkms.DICEVerifyApplicationReference(claims, other), xkms.ErrDICEApplicationEvidenceMismatch)
	})
}

// And the property a consumer actually relies on: an error out of the SDK's own
// entry point is classifiable through the SDK's own sentinel.
func TestDICEVerifyFailureIsClassifiableThroughTheSDK(t *testing.T) {
	_, err := xkms.DICEVerify(nil, &xkms.DICEVerifyOptions{ExpectedNonce: make([]byte, 32)})
	require.Error(t, err)
	assert.ErrorIs(t, err, xkms.ErrDICEEmptyChain)

	_, err = xkms.DICEVerify([]*x509.Certificate{{}}, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, xkms.ErrDICENilVerifyOptions)
}

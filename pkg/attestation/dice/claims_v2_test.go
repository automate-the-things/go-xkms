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

package dice

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/securityevent"
)

// v2Nonce is a 32-byte challenge, the length the firmware's alias claims set
// carries.
func v2Nonce() []byte {
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(0xC0 + i)
	}
	return nonce
}

// v2Record is the encoded empty security-event record, built at test time.
func v2Record(t *testing.T) []byte {
	t.Helper()
	record, err := securityevent.Encode(securityevent.Record{})
	require.NoError(t, err)
	return record
}

// v2Digest is the record's Detached Submodule Digest, SHA-256.
func v2Digest(t *testing.T, record []byte) []byte {
	t.Helper()
	dsd, err := securityevent.DetachedDigest(record, securityevent.AlgSHA256)
	require.NoError(t, err)
	return dsd
}

// v2Submods encodes a submods map of named raw submodule values.
func v2Submods(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	m := make(map[string]cbor.RawMessage, len(entries))
	for name, value := range entries {
		m[name] = value
	}
	return coreCBOR(t, m)
}

// v2Other is the claims beside the nonce in a version-2 alias claims set:
// ueid, eat_profile, submods and measurements, with the given profile and
// submods items.
func v2Other(t *testing.T, profile, submods []byte) map[int64][]byte {
	t.Helper()
	return map[int64][]byte{
		ClaimUeid:         ueidClaim(testUeid),
		ClaimEatProfile:   profile,
		ClaimSubmods:      submods,
		ClaimMeasurements: measurementsClaim(t, tfwCoswid(t)),
	}
}

// v2GoodOther is a version-2 set as the firmware emits it.
func v2GoodOther(t *testing.T, record []byte) map[int64][]byte {
	t.Helper()
	return v2Other(t, coreCBOR(t, ProfileAliasClaimsSetV2),
		v2Submods(t, map[string][]byte{SubmodSecurityEvent: v2Digest(t, record)}))
}

func v2Chain(t *testing.T, other map[int64][]byte) *testChain {
	t.Helper()
	options := []chainOption{withNonce(v2Nonce())}
	for key, value := range other {
		options = append(options, withClaim(key, value))
	}
	return newTestChain(t, options...)
}

func v2Options(chain *testChain) *VerifyOptions {
	options := defaultOptions(chain)
	options.ExpectedNonce = v2Nonce()
	return options
}

func TestClaimsSetV2HasTheFirmwareByteLayout(t *testing.T) {
	encoded, err := MarshalClaimsSet(&ClaimsSet{Nonce: v2Nonce(), Other: v2GoodOther(t, v2Record(t))})
	require.NoError(t, err)

	// A map of five claims, keys in the order 10, 256, 265, 266, 273.
	require.Equal(t, byte(0xA5), encoded[0])
	profile := []byte{0x19, 0x01, 0x09, 0x78, 0x35}
	submods := []byte{0x19, 0x01, 0x0A, 0xA1, 0x62, 0x61, 0x36, 0x82, 0x2F, 0x58, 0x20}
	assert.True(t, bytes.Contains(encoded, profile), "eat_profile layout %x not in %x", profile, encoded)
	assert.True(t, bytes.Contains(encoded, submods), "submods layout %x not in %x", submods, encoded)
	assert.Less(t, bytes.Index(encoded, profile), bytes.Index(encoded, submods))
}

func TestVerifyAcceptsAnAnchoredClaimsSetV2(t *testing.T) {
	record := v2Record(t)
	dsd := v2Digest(t, record)
	chain := v2Chain(t, v2GoodOther(t, record))

	evidence, err := Verify(chain.certs(), v2Options(chain))
	require.NoError(t, err)
	require.NotNil(t, evidence.Claims)
	assert.Equal(t, v2Nonce(), evidence.Claims.Nonce)
	assert.Equal(t, coreCBOR(t, ProfileAliasClaimsSetV2), evidence.Claims.Other[ClaimEatProfile])
	require.NotNil(t, evidence.ClaimsV2)
	assert.Equal(t, ProfileAliasClaimsSetV2, evidence.ClaimsV2.Profile)
	assert.Equal(t, dsd, evidence.ClaimsV2.SecurityEventDigest)
	assert.Nil(t, evidence.ClaimsV2.SecurityEvent)

	options := v2Options(chain)
	options.SecurityEventRecord = record
	evidence, err = Verify(chain.certs(), options)
	require.NoError(t, err)
	require.NotNil(t, evidence.ClaimsV2)
	assert.Equal(t, dsd, evidence.ClaimsV2.SecurityEventDigest)
	want, err := securityevent.Decode(record)
	require.NoError(t, err)
	require.NotNil(t, evidence.ClaimsV2.SecurityEvent)
	assert.Equal(t, want, *evidence.ClaimsV2.SecurityEvent)
}

func TestVerifyStillAcceptsAClaimsSetV1(t *testing.T) {
	chain := newTestChain(t,
		withClaim(ClaimUeid, ueidClaim(testUeid)),
		withClaim(ClaimMeasurements, measurementsClaim(t, tfwCoswid(t))))

	evidence, err := Verify(chain.certs(), defaultOptions(chain))
	require.NoError(t, err)
	require.NotNil(t, evidence.Claims)
	assert.Nil(t, evidence.ClaimsV2)
}

func TestVerifyRefusesABadClaimsSetV2(t *testing.T) {
	record := v2Record(t)
	dsd := v2Digest(t, record)
	profile := coreCBOR(t, ProfileAliasClaimsSetV2)
	goodSubmods := v2Submods(t, map[string][]byte{SubmodSecurityEvent: dsd})
	tampered := append([]byte(nil), record...)
	tampered[len(tampered)-1] ^= 0x01

	withoutMeasurements := v2GoodOther(t, record)
	delete(withoutMeasurements, ClaimMeasurements)
	withoutUeid := v2GoodOther(t, record)
	delete(withoutUeid, ClaimUeid)
	profileOnly := v2GoodOther(t, record)
	delete(profileOnly, ClaimSubmods)

	cases := []struct {
		name    string
		other   map[int64][]byte
		options func(*VerifyOptions)
		want    []error
	}{
		{"unanchored", v2GoodOther(t, record),
			func(o *VerifyOptions) { o.TrustedRoots = nil }, []error{ErrClaimsSetV2Unanchored}},
		{"chain does not verify", v2GoodOther(t, record),
			func(o *VerifyOptions) { o.TrustedRoots = newTestChain(t).roots }, []error{ErrChainVerificationFailed}},
		{"profile a byte string", v2Other(t, coreCBOR(t, []byte(ProfileAliasClaimsSetV2)), goodSubmods),
			nil, []error{ErrMalformedEatProfile}},
		{"profile an int", v2Other(t, coreCBOR(t, 1), goodSubmods),
			nil, []error{ErrMalformedEatProfile}},
		{"unknown profile", v2Other(t, coreCBOR(t, "urn:example:another-profile"), goodSubmods),
			nil, []error{ErrUnknownEatProfile}},
		{"submods an array", v2Other(t, profile, coreCBOR(t, []cbor.RawMessage{dsd})),
			nil, []error{ErrMalformedSubmods}},
		{"submods empty", v2Other(t, profile, coreCBOR(t, map[string]cbor.RawMessage{})),
			nil, []error{ErrMalformedSubmods}},
		{"submodule name not text", v2Other(t, profile, coreCBOR(t, map[int]cbor.RawMessage{6: dsd})),
			nil, []error{ErrMalformedSubmods}},
		{"eat_profile without submods", profileOnly,
			nil, []error{ErrMalformedSubmods}},
		{"unknown submodule", v2Other(t, profile, v2Submods(t, map[string][]byte{"a7": dsd})),
			nil, []error{ErrUnknownSubmodule}},
		{"submodule not a digest", v2Other(t, profile, v2Submods(t, map[string][]byte{SubmodSecurityEvent: coreCBOR(t, "a6")})),
			nil, []error{ErrSubmoduleInvalid, securityevent.ErrMalformedDigest}},
		{"record does not match", v2GoodOther(t, record),
			func(o *VerifyOptions) { o.SecurityEventRecord = tampered },
			[]error{ErrSubmoduleInvalid, securityevent.ErrDigestMismatch}},
		{"no measurements", withoutMeasurements, nil, []error{ErrMalformedClaimsSet}},
		{"no ueid", withoutUeid, nil, []error{ErrMalformedClaimsSet}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain := v2Chain(t, tc.other)
			options := v2Options(chain)
			if tc.options != nil {
				tc.options(options)
			}
			evidence, err := Verify(chain.certs(), options)
			require.Error(t, err)
			for _, want := range tc.want {
				assert.ErrorIs(t, err, want)
			}
			assert.Nil(t, evidence)
		})
	}
}

func TestParseClaimsSetRefusesSubmodsNestedTooDeep(t *testing.T) {
	// One more map level than the decoder permits, built as raw CBOR:
	// {"a6": {"a6": ... 0 ...}}.
	var deep []byte
	for i := 0; i < cborMaxNestedLevels; i++ {
		deep = append(deep, 0xA1, 0x62, 0x61, 0x36)
	}
	deep = append(deep, 0x00)

	encoded, err := MarshalClaimsSet(&ClaimsSet{Nonce: v2Nonce(), Other: map[int64][]byte{
		ClaimSubmods: v2Submods(t, map[string][]byte{SubmodSecurityEvent: v2Digest(t, v2Record(t))}),
	}})
	require.NoError(t, err)
	// Replace the submods value with the deep one, keeping the head and
	// the nonce: the encoder refuses to build it, and a device need not.
	at := bytes.Index(encoded, []byte{0x19, 0x01, 0x0A})
	require.Positive(t, at)
	tooDeep := append(append([]byte(nil), encoded[:at+3]...), deep...)

	claims, err := ParseClaimsSet(tooDeep)
	assert.ErrorIs(t, err, ErrMalformedClaimsSet)
	assert.Nil(t, claims)
}

// v2SignerChain is a v2 chain whose leaf the returned key signed, the shape
// the device-attest-01 raw-key path presents: the leaf alone, anchored by
// the key the caller holds for its issuer.
func v2SignerChain(t *testing.T, extra ...chainOption) (*testChain, *ecdsa.PrivateKey) {
	t.Helper()
	signer := mustP256(t)
	options := []chainOption{withNonce(v2Nonce()), withECAKey(signer)}
	for key, value := range v2GoodOther(t, v2Record(t)) {
		options = append(options, withClaim(key, value))
	}
	return newTestChain(t, append(options, extra...)...), signer
}

// TestVerifyLeafSignerKeyAnchorsAClaimsSetV2 covers LeafSignerKey directly:
// with no TrustedRoots, a v2 set is accepted only from a leaf the key signed
// with ECDSA and SHA-256.
func TestVerifyLeafSignerKeyAnchorsAClaimsSetV2(t *testing.T) {
	leafOnly := func(chain *testChain) []*x509.Certificate { return []*x509.Certificate{chain.leaf} }

	t.Run("accepted when the signer verifies", func(t *testing.T) {
		chain, signer := v2SignerChain(t)
		evidence, err := Verify(leafOnly(chain), &VerifyOptions{ExpectedNonce: v2Nonce(), LeafSignerKey: &signer.PublicKey})
		require.NoError(t, err)
		require.NotNil(t, evidence.ClaimsV2)
		assert.Equal(t, ProfileAliasClaimsSetV2, evidence.ClaimsV2.Profile)
		assert.Equal(t, RootTypeUnreported, evidence.RootType, "a signer key is not a trusted root")
	})

	t.Run("refused with neither roots nor a signer", func(t *testing.T) {
		chain, _ := v2SignerChain(t)
		evidence, err := Verify(leafOnly(chain), &VerifyOptions{ExpectedNonce: v2Nonce()})
		require.ErrorIs(t, err, ErrClaimsSetV2Unanchored)
		assert.Nil(t, evidence)
	})

	t.Run("refused when another key signed the leaf", func(t *testing.T) {
		chain, _ := v2SignerChain(t)
		foreign := mustP256(t)
		evidence, err := Verify(leafOnly(chain), &VerifyOptions{ExpectedNonce: v2Nonce(), LeafSignerKey: &foreign.PublicKey})
		require.ErrorIs(t, err, ErrChainVerificationFailed)
		assert.NotErrorIs(t, err, ErrClaimsSetV2Unanchored)
		assert.Nil(t, evidence)
	})

	t.Run("refused when the leaf is not signed with ECDSA and SHA-256", func(t *testing.T) {
		chain, signer := v2SignerChain(t, withLeafSignatureAlgorithm(x509.ECDSAWithSHA384))
		require.Equal(t, x509.ECDSAWithSHA384, chain.leaf.SignatureAlgorithm)
		evidence, err := Verify(leafOnly(chain), &VerifyOptions{ExpectedNonce: v2Nonce(), LeafSignerKey: &signer.PublicKey})
		require.ErrorIs(t, err, ErrChainVerificationFailed)
		assert.Nil(t, evidence)
	})
}

// TestVerifyLeafSignatureRefuses covers the exported check on its own, the
// one the device-attest-01 raw-key path calls before dice.Verify.
func TestVerifyLeafSignatureRefuses(t *testing.T) {
	chain, signer := v2SignerChain(t)
	require.NoError(t, VerifyLeafSignature(chain.leaf, &signer.PublicKey))

	foreign := mustP256(t)
	assert.ErrorIs(t, VerifyLeafSignature(chain.leaf, &foreign.PublicKey), ErrChainVerificationFailed)
	assert.ErrorIs(t, VerifyLeafSignature(chain.leaf, nil), ErrChainVerificationFailed)
	assert.ErrorIs(t, VerifyLeafSignature(nil, &signer.PublicKey), ErrNilCertificate)

	sha384, signer384 := v2SignerChain(t, withLeafSignatureAlgorithm(x509.ECDSAWithSHA384))
	assert.ErrorIs(t, VerifyLeafSignature(sha384.leaf, &signer384.PublicKey), ErrChainVerificationFailed)
}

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

package attestation

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// tfwStatementTagID is the image's CoSWID tag-id, a 16-byte UUID.
var tfwStatementTagID = bytes.Repeat([]byte{0x5A}, 16)

// tfwStatementFiles are the image's three layers as CoSWID file-entries.
func tfwStatementFiles() []any {
	file := func(name string, seed byte) map[int64]any {
		return map[int64]any{7: []any{1, bytes.Repeat([]byte{seed}, 32)}, 24: name}
	}
	return []any{file("boot", 0x11), file("fw", 0x22), file("app", 0x33)}
}

// tfwStatementOther is a trusted-firmware profile claims set's claims beside
// the nonce (docs/dice-device-identity/eat-profile.md §5).
func tfwStatementOther(t *testing.T) map[int64][]byte {
	t.Helper()
	coswid := mustCBOR(t, map[int64]any{
		0:  tfwStatementTagID,
		1:  "tfw",
		2:  map[int64]any{31: "tfw", 33: 1},
		3:  map[int64]any{17: tfwStatementFiles()},
		12: 0,
	})
	return map[int64][]byte{
		dice.ClaimUeid:         mustCBOR(t, []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}),
		dice.ClaimOemid:        mustCBOR(t, 29377),
		dice.ClaimHwmodel:      mustCBOR(t, []byte{0x00, 0x0C, 0x04}),
		dice.ClaimEatProfile:   {0x4A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x01},
		dice.ClaimMeasurements: mustCBOR(t, []any{[]any{258, coswid}}),
	}
}

// tfwStatementReference is the image's reference CoSWID payload tag.
// tfwStatementModelReference is tfwStatementReference for the model the
// statement's device reports, oemid 29377 and hwmodel 000C04.
func tfwStatementModelReference(t *testing.T) dice.LayerReference {
	t.Helper()
	return dice.LayerReference{OEMID: dice.OEMID{PEN: 29377}, HWModel: []byte{0x00, 0x0C, 0x04}, Tag: tfwStatementReference(t)}
}

func tfwStatementReference(t *testing.T) refvalue.SoftwareTag {
	t.Helper()
	tag, err := refvalue.SoftwareTagFromCoSWID(mustCBOR(t, map[int64]any{
		0:  tfwStatementTagID,
		1:  "tfw",
		2:  map[int64]any{31: "tfw", 33: 1},
		6:  map[int64]any{17: tfwStatementFiles()},
		12: 0,
	}))
	require.NoError(t, err)
	return tag
}

// tfwLeafStatement is a statement over a self-signed alias leaf on curve
// that carries the trusted-firmware claims set beside extensions, signed by
// the leaf's own key, with the nonce the claims set holds.
func tfwLeafStatement(t *testing.T, curve elliptic.Curve, extensions ...pkix.Extension) (*AttestationStatement, []byte) {
	t.Helper()
	nonce := make([]byte, 32)
	_, err := rand.Read(nonce)
	require.NoError(t, err)
	return diceLeafStatement(t, curve, &dice.ClaimsSet{Nonce: nonce, Other: tfwStatementOther(t)}, extensions...), nonce
}

// diceLeafStatement is a statement over a self-signed alias leaf on curve
// that carries claims, or no claims set when claims is nil, beside
// extensions, signed by the leaf's own key.
func diceLeafStatement(t *testing.T, curve elliptic.Curve, claims *dice.ClaimsSet, extensions ...pkix.Extension) *AttestationStatement {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	if claims != nil {
		uccs, err := dice.CreateUccsEvidenceExtension(claims)
		require.NoError(t, err)
		extensions = append([]pkix.Extension{uccs}, extensions...)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test DICE Alias"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		ExtraExtensions:       extensions,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	stmt := &AttestationStatement{
		Format:                FormatDICE,
		AttestingKeyAlgorithm: x509.ECDSA,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		CertificateChain:      []*x509.Certificate{cert},
		AttestedKeyPublic:     key.Public(),
		AttestationData:       []byte("dice attestation data"),
	}
	signStatement(t, stmt, key)
	return stmt
}

// signStatement signs the statement's data with key and names key as the
// attesting key.
func signStatement(t *testing.T, stmt *AttestationStatement, key *ecdsa.PrivateKey) {
	t.Helper()
	digest := sha256.Sum256(stmt.AttestationData)
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	stmt.AttestingKeyPublic = key.Public()
	stmt.Signature = signature
}

// tfwOptions are the options that appraise a trusted-firmware statement:
// its challenge and the image's reference.
func tfwOptions(t *testing.T, nonce []byte) *VerifyOptions {
	t.Helper()
	return &VerifyOptions{ExpectedNonce: nonce, DICELayerReferences: []dice.LayerReference{tfwStatementModelReference(t)}}
}

// An anchored DICE statement naming the trusted-firmware profile is read by
// the profile's rules and appraised against the caller's references, as
// dice.Verify reads it (#3268).
func TestVerifyReadsTheTrustedFirmwareProfile(t *testing.T) {
	t.Run("appraised against the image's reference", func(t *testing.T) {
		stmt, nonce := tfwLeafStatement(t, elliptic.P256())
		result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, tfwOptions(t, nonce))
		require.NoError(t, err)
		assert.True(t, result.Valid)
		assert.Nil(t, result.DICEClaimsV2)
		require.NotNil(t, result.DICEClaimsTrustedFirmware)
		assert.Len(t, result.DICEClaimsTrustedFirmware.Measurements.Layers, 3)
	})

	t.Run("a reference with another digest", func(t *testing.T) {
		stmt, nonce := tfwLeafStatement(t, elliptic.P256())
		opts := tfwOptions(t, nonce)
		// The model, tag-id and layer names stay the reference's; only the
		// fw layer's digest differs from the one the device measured.
		files := opts.DICELayerReferences[0].Tag.Files
		require.Len(t, files, 3)
		files[1].Digest.Value = bytes.Repeat([]byte{0x23}, 32)
		result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, opts)
		assert.ErrorIs(t, err, dice.ErrLayerMismatch)
		require.NotNil(t, result)
		assert.False(t, result.Valid)
		assert.Nil(t, result.DICEClaimsTrustedFirmware)
	})

	t.Run("no reference for the image", func(t *testing.T) {
		stmt, nonce := tfwLeafStatement(t, elliptic.P256())
		result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, &VerifyOptions{ExpectedNonce: nonce})
		assert.ErrorIs(t, err, dice.ErrLayerReferenceNotFound)
		require.NotNil(t, result)
		assert.False(t, result.Valid)
		assert.Nil(t, result.DICEClaimsTrustedFirmware)
	})
}

// The statement is signed by the alias key whose certificate carries the
// claims the result reports: another key's signature does not take the
// leaf's claims (#3268).
func TestVerifyBindsTheTrustedFirmwareSignerToTheLeaf(t *testing.T) {
	stmt, nonce := tfwLeafStatement(t, elliptic.P256())
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signStatement(t, stmt, other)

	result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, tfwOptions(t, nonce))
	assert.ErrorIs(t, err, ErrKeyNotBound)
	require.NotNil(t, result)
	assert.False(t, result.Valid)
	assert.Nil(t, result.DICEClaimsTrustedFirmware)
}

// The challenge is read from the signed claims set: a statement nonce that
// matches while the claims set answers another challenge is refused (#3268).
func TestVerifyHoldsTheTrustedFirmwareNonceToTheChallenge(t *testing.T) {
	stmt, _ := tfwLeafStatement(t, elliptic.P256())
	challenge := bytes.Repeat([]byte{0xC3}, 32)
	stmt.Nonce = challenge
	stmt.CreatedAt = time.Now().UTC().Format(time.RFC3339)

	opts := tfwOptions(t, challenge)
	opts.CheckFreshness = true
	_, err := NewVerifier(stmt.CertificateChain).Verify(stmt, opts)
	assert.ErrorIs(t, err, dice.ErrNonceMismatch)

	t.Run("no challenge", func(t *testing.T) {
		stmt, _ := tfwLeafStatement(t, elliptic.P256())
		opts := tfwOptions(t, nil)
		_, err := NewVerifier(stmt.CertificateChain).Verify(stmt, opts)
		assert.ErrorIs(t, err, dice.ErrNonceRequired)
	})
}

// Layer references the caller set are a policy: a chain that verifies to no
// trust anchor cannot be appraised, so it is refused, not passed (#3268).
func TestVerifyRefusesLayerReferencesWithoutATrustAnchor(t *testing.T) {
	stmt, nonce := tfwLeafStatement(t, elliptic.P256())
	opts := tfwOptions(t, nonce)
	opts.AllowSelfSigned = true
	result, err := NewVerifier(nil).Verify(stmt, opts)
	assert.ErrorIs(t, err, dice.ErrClaimsSetV2Unanchored)
	require.NotNil(t, result)
	assert.False(t, result.Valid)
}

// The profile's alias key is a P-256 key (§5): a leaf on another curve,
// signed with ecdsa-with-SHA256, is refused (#3268).
func TestVerifyRefusesATrustedFirmwareAliasKeyOffP256(t *testing.T) {
	stmt, nonce := tfwLeafStatement(t, elliptic.P384())
	_, err := NewVerifier(stmt.CertificateChain).Verify(stmt, tfwOptions(t, nonce))
	assert.ErrorIs(t, err, dice.ErrUnsupportedKeyType)
}

// A trusted-firmware chain that declares a software root of trust is
// refused: Verify has no option that permits one (#3268).
func TestVerifyRefusesASoftwareRootedTrustedFirmwareChain(t *testing.T) {
	extension, err := dice.CreateTcbInfoExtension(rootTypeInfo(t, dice.RootTypeSoftware, false))
	require.NoError(t, err)
	extension.Critical = true
	stmt, nonce := tfwLeafStatement(t, elliptic.P256(), extension)
	_, err = NewVerifier(stmt.CertificateChain).Verify(stmt, tfwOptions(t, nonce))
	assert.ErrorIs(t, err, dice.ErrOperationalStateNotPermitted)
}

// The UEID the result reports is the device's one UEID: a leaf whose UEID
// extension names another device than its claims set is refused (#3268).
func TestVerifyRefusesATrustedFirmwareUeidConflict(t *testing.T) {
	extension, err := dice.CreateUeidExtension([]byte{0x01, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09})
	require.NoError(t, err)
	stmt, nonce := tfwLeafStatement(t, elliptic.P256(), extension)
	_, err = NewVerifier(stmt.CertificateChain).Verify(stmt, tfwOptions(t, nonce))
	assert.ErrorIs(t, err, dice.ErrUeidConflict)
}

// The claims set vouches for the alias key it sits in: a statement that
// names another key as the attested key is refused (#3268).
func TestVerifyBindsTheTrustedFirmwareAttestedKeyToTheLeaf(t *testing.T) {
	stmt, nonce := tfwLeafStatement(t, elliptic.P256())
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	stmt.AttestedKeyPublic = other.Public()

	result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, tfwOptions(t, nonce))
	assert.ErrorIs(t, err, ErrKeyNotBound)
	require.NotNil(t, result)
	assert.False(t, result.Valid)
	assert.Nil(t, result.DICEClaimsTrustedFirmware)
}

// A typed-nil attested key passes the statement's nil check; it is refused,
// never compared.
func TestVerifyRefusesATypedNilTrustedFirmwareAttestedKey(t *testing.T) {
	stmt, nonce := tfwLeafStatement(t, elliptic.P256())
	stmt.AttestedKeyPublic = (*ecdsa.PublicKey)(nil)

	var result *Result
	var err error
	require.NotPanics(t, func() {
		result, err = NewVerifier(stmt.CertificateChain).Verify(stmt, tfwOptions(t, nonce))
	})
	assert.ErrorIs(t, err, ErrKeyNotBound)
	require.NotNil(t, result)
	assert.False(t, result.Valid)
}

// A version-2 claims set of any profile is read only from an anchored chain:
// an unanchored leaf carrying one never verifies, references or not.
func TestVerifyRefusesAnUnanchoredVersion2ClaimsSet(t *testing.T) {
	for name, other := range map[string]map[int64][]byte{
		"the uccs/2 profile": {dice.ClaimEatProfile: mustCBOR(t, dice.ProfileAliasClaimsSetV2)},
		"submods alone":      {dice.ClaimSubmods: mustCBOR(t, map[string]any{"fw": map[int64]any{dice.ClaimUeid: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}}})},
	} {
		t.Run(name, func(t *testing.T) {
			stmt := diceLeafStatement(t, elliptic.P256(), &dice.ClaimsSet{Nonce: make([]byte, 32), Other: other})
			result, err := NewVerifier(nil).Verify(stmt, &VerifyOptions{AllowSelfSigned: true})
			assert.ErrorIs(t, err, dice.ErrClaimsSetV2Unanchored)
			require.NotNil(t, result)
			assert.False(t, result.Valid)
		})
	}
}

// A device may send its alias alone when the verifier already holds the
// issuer: the alias verifies to that anchor, with distinct alias and issuer
// keys, and is appraised like a longer chain. An alias whose issuer is not
// configured is still refused.
func TestVerifyAnchorsAnAliasSuppliedAlone(t *testing.T) {
	newIssuer := func(t *testing.T, curve elliptic.Curve, extensions ...pkix.Extension) (*x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(2),
			Subject:               pkix.Name{CommonName: "Test DICE DeviceID"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SignatureAlgorithm:    x509.ECDSAWithSHA256,
			ExtraExtensions:       extensions,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert, key
	}
	nonce := make([]byte, 32)
	_, err := rand.Read(nonce)
	require.NoError(t, err)
	// newStatement is a statement over an alias that issuer signed,
	// supplied alone and signed by the alias key.
	newStatement := func(t *testing.T, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey) (*AttestationStatement, *ecdsa.PrivateKey) {
		t.Helper()
		uccs, err := dice.CreateUccsEvidenceExtension(&dice.ClaimsSet{Nonce: nonce, Other: tfwStatementOther(t)})
		require.NoError(t, err)
		aliasKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(3),
			Subject:               pkix.Name{CommonName: "Test DICE Alias"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			SignatureAlgorithm:    x509.ECDSAWithSHA256,
			ExtraExtensions:       []pkix.Extension{uccs},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, issuer, aliasKey.Public(), issuerKey)
		require.NoError(t, err)
		alias, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		stmt := &AttestationStatement{
			Format:                FormatDICE,
			AttestingKeyAlgorithm: x509.ECDSA,
			SignatureAlgorithm:    x509.ECDSAWithSHA256,
			CertificateChain:      []*x509.Certificate{alias},
			AttestedKeyPublic:     aliasKey.Public(),
			AttestationData:       []byte("dice attestation data"),
		}
		signStatement(t, stmt, aliasKey)
		return stmt, aliasKey
	}
	issuer, issuerKey := newIssuer(t, elliptic.P256())
	stmt, _ := newStatement(t, issuer, issuerKey)

	t.Run("its issuer is a configured anchor", func(t *testing.T) {
		result, err := NewVerifier([]*x509.Certificate{issuer}).Verify(stmt, tfwOptions(t, nonce))
		require.NoError(t, err)
		assert.True(t, result.Valid)
		require.NotNil(t, result.DICEClaimsTrustedFirmware)
	})
	t.Run("chain anchoring alone does not pass its layers", func(t *testing.T) {
		// Chain anchoring, as CSR issuance runs it, appraises no layers: a
		// trusted-firmware set is refused there, alone or in a full chain.
		err := NewVerifier([]*x509.Certificate{issuer}).VerifyChainAnchored(stmt, nil)
		assert.ErrorIs(t, err, dice.ErrLayerReferenceNotFound)
		full := *stmt
		full.CertificateChain = []*x509.Certificate{stmt.CertificateChain[0], issuer}
		err = NewVerifier([]*x509.Certificate{issuer}).VerifyChainAnchored(&full, nil)
		assert.ErrorIs(t, err, dice.ErrLayerReferenceNotFound)
	})
	t.Run("the certificate is the signed evidence", func(t *testing.T) {
		// The issuer signed the certificate that carries the claims: that
		// signature, verified under the issuer key on the path, is evidence.
		signed := *stmt
		alias := stmt.CertificateChain[0]
		signed.AttestationData = alias.RawTBSCertificate
		signed.Signature = alias.Signature
		signed.AttestingKeyPublic = issuerKey.Public()
		result, err := NewVerifier([]*x509.Certificate{issuer}).Verify(&signed, tfwOptions(t, nonce))
		require.NoError(t, err)
		assert.True(t, result.Valid)

		// The issuer key over other data is not the certificate signature.
		other := *stmt
		signStatement(t, &other, issuerKey)
		_, err = NewVerifier([]*x509.Certificate{issuer}).Verify(&other, tfwOptions(t, nonce))
		assert.ErrorIs(t, err, ErrKeyNotBound)
	})
	t.Run("a device issuer off P-256 is refused whether or not it is sent", func(t *testing.T) {
		ueid, err := dice.CreateUeidExtension([]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08})
		require.NoError(t, err)
		issuer, issuerKey := newIssuer(t, elliptic.P384(), ueid)
		stmt, _ := newStatement(t, issuer, issuerKey)
		_, err = NewVerifier([]*x509.Certificate{issuer}).Verify(stmt, tfwOptions(t, nonce))
		assert.ErrorIs(t, err, dice.ErrUnsupportedKeyType)
		full := *stmt
		full.CertificateChain = []*x509.Certificate{stmt.CertificateChain[0], issuer}
		_, err = NewVerifier([]*x509.Certificate{issuer}).Verify(&full, tfwOptions(t, nonce))
		assert.ErrorIs(t, err, dice.ErrUnsupportedKeyType)
	})
	t.Run("its issuer is not configured", func(t *testing.T) {
		other, _ := newIssuer(t, elliptic.P256())
		result, err := NewVerifier([]*x509.Certificate{other}).Verify(stmt, tfwOptions(t, nonce))
		assert.ErrorIs(t, err, ErrChainNotAnchored)
		require.NotNil(t, result)
		assert.False(t, result.Valid)
	})
	t.Run("no anchor is configured", func(t *testing.T) {
		_, err := NewVerifier(nil).Verify(stmt, tfwOptions(t, nonce))
		assert.ErrorIs(t, err, ErrInvalidSelfSignedCert)
	})
}

// A trusted-firmware set is always appraised: a chain that verifies to no
// trust anchor is refused with no references set too, not passed unread
// (#3268).
func TestVerifyRefusesAnUnanchoredTrustedFirmwareSetWithoutReferences(t *testing.T) {
	stmt, nonce := tfwLeafStatement(t, elliptic.P256())
	opts := &VerifyOptions{ExpectedNonce: nonce, AllowSelfSigned: true}
	result, err := NewVerifier(nil).Verify(stmt, opts)
	assert.ErrorIs(t, err, dice.ErrClaimsSetV2Unanchored)
	require.NotNil(t, result)
	assert.False(t, result.Valid)
}

// A claims set that does not read could name the trusted-firmware profile, so
// an unanchored chain carrying one is refused, not passed.
func TestVerifyRefusesAnUnanchoredUnreadableClaimsSet(t *testing.T) {
	stmt, _ := tfwLeafStatement(t, elliptic.P256())
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test DICE Alias"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		// An OCTET STRING where the UccsEvidence SEQUENCE belongs.
		ExtraExtensions: []pkix.Extension{{Id: dice.OIDUccsEvidence, Critical: true, Value: []byte{0x04, 0x01, 0xFF}}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	stmt.CertificateChain = []*x509.Certificate{cert}
	stmt.AttestedKeyPublic = key.Public()
	signStatement(t, stmt, key)

	result, err := NewVerifier(nil).Verify(stmt, &VerifyOptions{AllowSelfSigned: true})
	assert.ErrorIs(t, err, dice.ErrMalformedUccsEvidence)
	require.NotNil(t, result)
	assert.False(t, result.Valid)
}

// The default options check freshness: a trusted-firmware statement whose
// signed claims set answers the challenge is fresh, though the statement
// carries no unsigned nonce or creation time (#3268).
func TestVerifyDefaultFreshnessReadsTheTrustedFirmwareChallenge(t *testing.T) {
	stmt, nonce := tfwLeafStatement(t, elliptic.P256())
	opts := DefaultVerifyOptions()
	opts.ExpectedNonce = nonce
	opts.DICELayerReferences = []dice.LayerReference{tfwStatementModelReference(t)}

	result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, opts)
	require.NoError(t, err)
	assert.True(t, result.Valid)
	assert.True(t, result.FreshnessValid)
}

// Layer references the caller set are a policy the leaf must meet: an
// anchored leaf with no claims set, a version-1 set or a version-2 set that
// is not trusted-firmware's carries no layers to appraise, so it is refused,
// never passed unappraised (#3268).
func TestVerifyRefusesLayerReferencesWithoutATrustedFirmwareSet(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x5C}, 32)
	v2, _ := claimsV2Other(t, dice.ProfileAliasClaimsSetV2)
	for name, claims := range map[string]*dice.ClaimsSet{
		"no claims set":   nil,
		"a version-1 set": {Nonce: nonce},
		"a version-2 set": {Nonce: nonce, Other: v2},
	} {
		t.Run(name, func(t *testing.T) {
			stmt := diceLeafStatement(t, elliptic.P256(), claims)
			result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, tfwOptions(t, nonce))
			assert.ErrorIs(t, err, dice.ErrLayerReferenceNotFound)
			require.NotNil(t, result)
			assert.False(t, result.Valid)

			// Without references the same leaf verifies as before.
			result, err = NewVerifier(stmt.CertificateChain).Verify(stmt, &VerifyOptions{ExpectedNonce: nonce})
			require.NoError(t, err)
			assert.True(t, result.Valid)
		})
	}
}

// An explicitly empty reference set is still the caller's policy: an older
// leaf (no claims set, a version-1 set, or a version-2 set that is not
// trusted-firmware's) cannot meet it, so it is refused, anchored or not,
// never passed unappraised.
func TestVerifyRefusesAnEmptyLayerReferenceSetForAnOlderLeaf(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x5C}, 32)
	v2, _ := claimsV2Other(t, dice.ProfileAliasClaimsSetV2)
	for name, claims := range map[string]*dice.ClaimsSet{
		"no claims set":   nil,
		"a version-1 set": {Nonce: nonce},
		"a version-2 set": {Nonce: nonce, Other: v2},
	} {
		t.Run(name, func(t *testing.T) {
			stmt := diceLeafStatement(t, elliptic.P256(), claims)
			opts := &VerifyOptions{ExpectedNonce: nonce, DICELayerReferences: []dice.LayerReference{}}
			result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, opts)
			assert.ErrorIs(t, err, dice.ErrLayerReferenceNotFound)
			require.NotNil(t, result)
			assert.False(t, result.Valid)

			result, err = NewVerifier(nil).Verify(stmt, opts)
			assert.ErrorIs(t, err, dice.ErrClaimsSetV2Unanchored)
			require.NotNil(t, result)
			assert.False(t, result.Valid)
		})
	}
}

// The caller's layer references are its policy for the device, so a
// statement that names another format, and so never reaches the DICE
// appraisal, is refused rather than passed unappraised.
func TestVerifyRefusesLayerReferencesForAnotherFormat(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x5C}, 32)
	stmt := diceLeafStatement(t, elliptic.P256(), nil)
	stmt.Format = FormatYubiKeyPIV
	result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, tfwOptions(t, nonce))
	assert.ErrorIs(t, err, dice.ErrLayerReferenceNotFound)
	require.NotNil(t, result)
	assert.False(t, result.Valid)

	// Without references the same statement verifies as its format.
	result, err = NewVerifier(stmt.CertificateChain).Verify(stmt, &VerifyOptions{})
	require.NoError(t, err)
	assert.True(t, result.Valid)
}

// The trusted-firmware set's signed challenge is always held to
// ExpectedNonce, so the result reports freshness even when CheckFreshness
// is off.
func TestVerifyReportsTheTrustedFirmwareChallengeWithoutCheckFreshness(t *testing.T) {
	stmt, nonce := tfwLeafStatement(t, elliptic.P256())
	opts := tfwOptions(t, nonce)
	opts.CheckFreshness = false
	result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, opts)
	require.NoError(t, err)
	require.NotNil(t, result.DICEClaimsTrustedFirmware)
	assert.True(t, result.Valid)
	assert.True(t, result.FreshnessValid)
}

// The second trusted-firmware revision is read by the profile's rules like
// the first: appraised when anchored, refused unappraised or unanchored
// (#3268).
func TestVerifyReadsTheSecondTrustedFirmwareRevision(t *testing.T) {
	statement := func(t *testing.T) (*AttestationStatement, []byte) {
		t.Helper()
		other := tfwStatementOther(t)
		other[dice.ClaimEatProfile] = []byte{0x4A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x02}
		nonce := bytes.Repeat([]byte{0x6D}, 32)
		return diceLeafStatement(t, elliptic.P256(), &dice.ClaimsSet{Nonce: nonce, Other: other}), nonce
	}

	t.Run("appraised against the image's reference", func(t *testing.T) {
		stmt, nonce := statement(t)
		result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, tfwOptions(t, nonce))
		require.NoError(t, err)
		assert.True(t, result.Valid)
		assert.Nil(t, result.DICEClaimsV2)
		require.NotNil(t, result.DICEClaimsTrustedFirmware)
		assert.Len(t, result.DICEClaimsTrustedFirmware.Measurements.Layers, 3)
	})

	t.Run("a reference with another digest", func(t *testing.T) {
		stmt, nonce := statement(t)
		opts := tfwOptions(t, nonce)
		// The model, tag-id and layer names stay the reference's; only the
		// fw layer's digest differs from the one the device measured.
		files := opts.DICELayerReferences[0].Tag.Files
		require.Len(t, files, 3)
		files[1].Digest.Value = bytes.Repeat([]byte{0x23}, 32)
		result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, opts)
		assert.ErrorIs(t, err, dice.ErrLayerMismatch)
		require.NotNil(t, result)
		assert.False(t, result.Valid)
		assert.Nil(t, result.DICEClaimsTrustedFirmware)
	})

	t.Run("no reference for the image", func(t *testing.T) {
		stmt, nonce := statement(t)
		_, err := NewVerifier(stmt.CertificateChain).Verify(stmt, &VerifyOptions{ExpectedNonce: nonce})
		assert.ErrorIs(t, err, dice.ErrLayerReferenceNotFound)
	})

	t.Run("unanchored", func(t *testing.T) {
		stmt, _ := statement(t)
		_, err := NewVerifier(nil).Verify(stmt, &VerifyOptions{AllowSelfSigned: true})
		assert.ErrorIs(t, err, dice.ErrClaimsSetV2Unanchored)
	})
}

// Chain anchoring, as CSR issuance runs it, verifies DICE evidence with
// dice.Verify: the claims set answers the caller's challenge, a version-2 set
// passes its rules and the alias key is a P-256 key. Operational state is not
// judged there.
func TestVerifyChainAnchoredVerifiesDICEEvidence(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x5C}, 32)
	good := func(t *testing.T) map[int64][]byte {
		t.Helper()
		other, _ := claimsV2Other(t, dice.ProfileAliasClaimsSetV2)
		return other
	}
	anchored := func(stmt *AttestationStatement, opts *VerifyOptions) error {
		return NewVerifier(stmt.CertificateChain).VerifyChainAnchored(stmt, opts)
	}

	for name, other := range map[string]map[int64][]byte{
		"version-1": claimsV1Other(t),
		"version-2": good(t),
	} {
		t.Run("a good "+name+" set", func(t *testing.T) {
			stmt := diceLeafStatement(t, elliptic.P256(), &dice.ClaimsSet{Nonce: nonce, Other: other})
			assert.NoError(t, anchored(stmt, &VerifyOptions{ExpectedNonce: nonce}))
			assert.ErrorIs(t, anchored(stmt, nil), dice.ErrNonceRequired)
			assert.ErrorIs(t, anchored(stmt, &VerifyOptions{}), dice.ErrNonceRequired)
			assert.ErrorIs(t, anchored(stmt, &VerifyOptions{ExpectedNonce: []byte("another challenge")}), dice.ErrNonceMismatch)
		})
	}

	for name, tc := range map[string]struct {
		change func(t *testing.T, other map[int64][]byte)
		want   error
	}{
		"no ueid":         {func(_ *testing.T, other map[int64][]byte) { delete(other, dice.ClaimUeid) }, dice.ErrMalformedClaimsSet},
		"no measurements": {func(_ *testing.T, other map[int64][]byte) { delete(other, dice.ClaimMeasurements) }, dice.ErrMalformedClaimsSet},
		"no submods":      {func(_ *testing.T, other map[int64][]byte) { delete(other, dice.ClaimSubmods) }, dice.ErrMalformedSubmods},
		"an unknown submodule": {func(t *testing.T, other map[int64][]byte) {
			other[dice.ClaimSubmods] = mustCBOR(t, map[string]any{"another": []byte{0x01}})
		}, dice.ErrUnknownSubmodule},
	} {
		t.Run("a version-2 set with "+name, func(t *testing.T) {
			other := good(t)
			tc.change(t, other)
			stmt := diceLeafStatement(t, elliptic.P256(), &dice.ClaimsSet{Nonce: nonce, Other: other})
			assert.ErrorIs(t, anchored(stmt, &VerifyOptions{ExpectedNonce: nonce}), tc.want)
		})
	}

	t.Run("a P-384 alias key", func(t *testing.T) {
		stmt := diceLeafStatement(t, elliptic.P384(), &dice.ClaimsSet{Nonce: nonce, Other: claimsV1Other(t)})
		assert.ErrorIs(t, anchored(stmt, &VerifyOptions{ExpectedNonce: nonce}), dice.ErrUnsupportedKeyType)
	})

	t.Run("a leaf that declares notSecure", func(t *testing.T) {
		extension, err := dice.CreateTcbInfoExtension(rootTypeInfo(t, dice.RootTypeSoftware, true))
		require.NoError(t, err)
		info, err := dice.ParseTcbInfo(extension.Value)
		require.NoError(t, err)
		require.NotNil(t, info.Flags)
		require.True(t, info.Flags.NotSecure)
		stmt := diceLeafStatement(t, elliptic.P256(), &dice.ClaimsSet{Nonce: nonce, Other: claimsV1Other(t)}, extension)
		assert.NoError(t, anchored(stmt, &VerifyOptions{ExpectedNonce: nonce}))
	})

	t.Run("another format needs no challenge", func(t *testing.T) {
		for _, format := range []string{FormatYubiKeyPIV, FormatTPM2} {
			stmt := diceLeafStatement(t, elliptic.P384(), nil)
			stmt.Format = format
			assert.NoError(t, anchored(stmt, nil), format)
		}
	})
}

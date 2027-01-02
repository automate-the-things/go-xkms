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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
)

// errRegistryUnavailable is the lookup failure the failing registry reports.
var errRegistryUnavailable = errors.New("test registry: unavailable")

// testRegistry is a device registry: provisioning records keyed by the
// lowercase hex UEID, the way the injected resolver keys them.
type testRegistry map[string]*ProvisionedDevice

func (r testRegistry) ResolveDevice(_ context.Context, ueid string) (*ProvisionedDevice, error) {
	record, ok := r[ueid]
	if !ok {
		return nil, ErrDeviceNotProvisioned
	}
	return record, nil
}

// resolverFunc is a DeviceResolver answering with a fixed function, for the
// answers a well-behaved registry never gives.
type resolverFunc func(ctx context.Context, ueid string) (*ProvisionedDevice, error)

func (f resolverFunc) ResolveDevice(ctx context.Context, ueid string) (*ProvisionedDevice, error) {
	return f(ctx, ueid)
}

func registryVerifier(t *testing.T, anchors TrustAnchors) *TrustAnchorVerifier {
	t.Helper()
	verifier, err := NewTrustAnchorVerifier(anchors)
	require.NoError(t, err)
	return verifier
}

// TestApplicationReference covers how finalize obtains the reference the
// possession request's application evidence must match: the provisioning
// record's ApplicationReference, re-read from the registry, refused when
// it is not 32 bytes, and refused when absent (docs/SPEC.md:41).
func TestApplicationReference(t *testing.T) {
	leafDER, key := newDICEAlias(t, DICENonce(diceKeyAuth))
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	reference := mustHex(t, vectorApplicationEvidence)
	verified := &VerifiedAttestation{Format: FormatDICE, KeyAuthorization: diceKeyAuth, LeafDER: leafDER, AttestedSPKI: spki}
	verifierFor := func(policy DICEPolicy, ref []byte) *TrustAnchorVerifier {
		return registryVerifier(t, TrustAnchors{DICE: policy, Devices: resolverFunc(func(context.Context, string) (*ProvisionedDevice, error) {
			return &ProvisionedDevice{DeviceIDKey: spki, ApplicationReference: ref}, nil
		})})
	}
	t.Run("the registered reference is returned", func(t *testing.T) {
		got, err := verified.ApplicationReference(context.Background(), verifierFor(DICEPolicy{}, reference))
		require.NoError(t, err)
		assert.Equal(t, reference, got)
	})
	t.Run("a missing reference is refused with the default policy", func(t *testing.T) {
		got, err := verified.ApplicationReference(context.Background(), verifierFor(DICEPolicy{}, nil))
		assert.ErrorIs(t, err, ErrPossessionApplicationEvidenceMismatch)
		assert.Nil(t, got)
	})
	for name, ref := range map[string][]byte{
		"a 31-byte reference": reference[:31],
		"a 33-byte reference": append(bytes.Clone(reference), 0x00),
	} {
		t.Run(name+" makes the record invalid", func(t *testing.T) {
			_, err := verified.ApplicationReference(context.Background(), verifierFor(DICEPolicy{}, ref))
			assert.ErrorIs(t, err, ErrProvisioningRecordInvalid)
			assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
			assert.ErrorIs(t, verifierFor(DICEPolicy{}, ref).ConfirmRegisteredDevice(context.Background(), nil, "00", spki, nil), ErrProvisioningRecordInvalid)
		})
	}
	t.Run("a non-DICE attestation has no reference", func(t *testing.T) {
		got, err := (&VerifiedAttestation{Format: FormatTPM}).ApplicationReference(context.Background(), nil)
		require.NoError(t, err)
		assert.Nil(t, got)
	})
	t.Run("a verifier without a registry is refused", func(t *testing.T) {
		_, err := verified.ApplicationReference(context.Background(), nil)
		assert.ErrorIs(t, err, ErrNoDeviceResolver)
	})
}

// askedRegistry is a RegisteredDeviceVerifier that names every method called
// on it and vouches for no device.
type askedRegistry struct {
	mockCA
	asked []string
}

func (r *askedRegistry) VerifyRegisteredDevice(context.Context, *x509.Certificate, string) (*VerifiedAttestation, error) {
	r.asked = append(r.asked, "VerifyRegisteredDevice")
	return nil, errRegistryUnavailable
}

func (r *askedRegistry) ConfirmRegisteredDevice(context.Context, *ProvisionedDevice, string, []byte, *x509.Certificate) error {
	r.asked = append(r.asked, "ConfirmRegisteredDevice")
	return errRegistryUnavailable
}

func (r *askedRegistry) RegisteredApplicationReference(context.Context, *ProvisionedDevice, string) ([]byte, error) {
	r.asked = append(r.asked, "RegisteredApplicationReference")
	return nil, errRegistryUnavailable
}

func (r *askedRegistry) RegisteredDevice(context.Context, string) (*ProvisionedDevice, error) {
	r.asked = append(r.asked, "RegisteredDevice")
	return nil, errRegistryUnavailable
}

// The device registry holds "dice" devices by UEID. A record of a format a
// deployment registers is never looked up there, even when its leaf carries a
// UEID the DICE rule can read; the same record as "dice" is.
func TestDeviceRegistry_AskedForDICERecordsOnly(t *testing.T) {
	ctx := context.Background()
	leafDER, key := newDICEAlias(t, DICENonce(diceKeyAuth))
	ask := func(name AttestationFormat) (*askedRegistry, []error) {
		registry := &askedRegistry{}
		verified := &VerifiedAttestation{Format: name, KeyAuthorization: diceKeyAuth, LeafDER: leafDER, AttestedSPKI: spkiOf(t, key)}
		record, snapshotErr := verified.RegistrySnapshot(ctx, registry)
		assert.Nil(t, record)
		reference, referenceErr := verified.ApplicationReference(ctx, registry)
		assert.Nil(t, reference)
		referenceIn, referenceInErr := verified.ApplicationReferenceIn(ctx, registry, &ProvisionedDevice{})
		assert.Nil(t, referenceIn)
		return registry, []error{snapshotErr, referenceErr, referenceInErr, verified.ConfirmRegistration(ctx, registry, nil)}
	}

	for _, name := range []AttestationFormat{"test/custom", FormatTPM} {
		registry, errs := ask(name)
		assert.Empty(t, registry.asked, name)
		for _, err := range errs {
			assert.NoError(t, err, name)
		}
	}

	registry, errs := ask(FormatDICE)
	assert.Equal(t, []string{"RegisteredDevice", "RegisteredApplicationReference", "RegisteredApplicationReference", "ConfirmRegisteredDevice"}, registry.asked)
	for _, err := range errs {
		assert.ErrorIs(t, err, errRegistryUnavailable)
	}
}

// provisionedFor is a verifier whose registry provisions key as the DeviceID
// key of the device named diceUeid: the raw-key path.
func provisionedFor(t *testing.T, key *ecdsa.PrivateKey) *TrustAnchorVerifier {
	t.Helper()
	return registryVerifier(t, TrustAnchors{Devices: testRegistry{
		hex.EncodeToString(diceUeid): {DeviceIDKey: spkiOf(t, key)},
	}})
}

func spkiOf(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	return spki
}

func newP256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// mintAlias is an alias certificate for subject, signed by signer under
// algorithm, naming diceUeid, echoing this challenge's nonce, and claiming the
// firmware measurement digest. It is what a host that holds no DeviceID key
// would have to forge.
func mintAlias(t *testing.T, subject *ecdsa.PublicKey, signer *ecdsa.PrivateKey, algorithm x509.SignatureAlgorithm, digest []byte) *x509.Certificate {
	t.Helper()
	return mintAliasWithTcbInfo(t, subject, nil, signer, algorithm, &dice.TcbInfo{
		Vendor: "Automate The Things",
		FWIDs:  []dice.FWID{{HashAlg: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Digest: digest}},
	})
}

// mintAliasWithTcbInfo is mintAlias with info as the alias's DiceTcbInfo,
// issued by parent; a nil parent makes it self-signed.
func mintAliasWithTcbInfo(t *testing.T, subject *ecdsa.PublicKey, parent *x509.Certificate, signer *ecdsa.PrivateKey, algorithm x509.SignatureAlgorithm, info *dice.TcbInfo) *x509.Certificate {
	t.Helper()
	return mintSignedAliasWithClaims(t, subject, parent, signer, algorithm, info, &dice.ClaimsSet{Nonce: DICENonce(diceKeyAuth)})
}

// mintSignedAliasWithClaims is mintAliasWithTcbInfo with claims as the alias's UCCS
// claims set.
func mintSignedAliasWithClaims(t *testing.T, subject *ecdsa.PublicKey, parent *x509.Certificate, signer *ecdsa.PrivateKey, algorithm x509.SignatureAlgorithm, info *dice.TcbInfo, claims *dice.ClaimsSet) *x509.Certificate {
	t.Helper()
	tcbInfo, err := dice.CreateTcbInfoExtension(info)
	require.NoError(t, err)
	uccs, err := dice.CreateUccsEvidenceExtension(claims)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:       big.NewInt(9),
		Subject:            pkix.Name{CommonName: "Test DICE Alias"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
		SignatureAlgorithm: algorithm,
		ExtraExtensions:    []pkix.Extension{tcbInfo, uccs, ueidExtension(t)},
	}
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, subject, signer)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return leaf
}

func TestVerifyRegisteredDeviceRawKey(t *testing.T) {
	ctx := context.Background()
	deviceKey := newP256Key(t)
	verifier := provisionedFor(t, deviceKey)
	genuineDigest := make([]byte, 32)

	t.Run("an alias carrying and signed by the provisioned key is accepted", func(t *testing.T) {
		leaf := mintAlias(t, &deviceKey.PublicKey, deviceKey, x509.ECDSAWithSHA256, genuineDigest)
		attested, err := verifier.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		require.NoError(t, err)
		assert.Equal(t, spkiOf(t, deviceKey), attested.AttestedSPKI)
		assert.Same(t, leaf, attested.Leaf)
		assert.Equal(t, dice.RootTypeUnreported, attested.RootType)
	})

	t.Run("an alias for another key is refused", func(t *testing.T) {
		other := newP256Key(t)
		leaf := mintAlias(t, &other.PublicKey, other, x509.ECDSAWithSHA256, genuineDigest)
		_, err := verifier.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrAttestedKeyMismatch)
	})

	t.Run("the provisioned key with forged measurements, signed by another key, is refused", func(t *testing.T) {
		// The SPKI is public, so a host can copy it into an alias it signs
		// itself and claim any firmware. dice.Verify with no roots would not
		// look at the signature; the registry check does.
		forged := bytes.Repeat([]byte{0xff}, 32)
		leaf := mintAlias(t, &deviceKey.PublicKey, newP256Key(t), x509.ECDSAWithSHA256, forged)
		require.Equal(t, spkiOf(t, deviceKey), leaf.RawSubjectPublicKeyInfo, "the fixture must copy the provisioned SPKI")

		_, err := verifier.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrAliasSignatureInvalid)
		// One implementation: the refusal is dice.VerifyLeafSignature's,
		// the check dice.Verify runs for LeafSignerKey.
		assert.ErrorIs(t, err, dice.ErrChainVerificationFailed)
		assert.NotErrorIs(t, err, ErrCertificateChainInvalid, "refused before dice.Verify, not as a DICE policy failure")
	})

	t.Run("an alias signed with anything but ECDSA with SHA-256 is refused", func(t *testing.T) {
		leaf := mintAlias(t, &deviceKey.PublicKey, deviceKey, x509.ECDSAWithSHA384, genuineDigest)
		_, err := verifier.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		assert.ErrorIs(t, err, ErrAliasSignatureInvalid)
	})

	t.Run("a vouched-for alias answering another challenge is refused as evidence, not as the device", func(t *testing.T) {
		leaf := mintAlias(t, &deviceKey.PublicKey, deviceKey, x509.ECDSAWithSHA256, genuineDigest)
		_, err := verifier.VerifyRegisteredDevice(ctx, leaf, "another.keyauthorization")
		assert.ErrorIs(t, err, ErrCertificateChainInvalid)
		assert.ErrorIs(t, err, dice.ErrNonceMismatch)
		assert.NotErrorIs(t, err, ErrDeviceNotAuthorized)
	})

	t.Run("a provisioned key the device cannot hold is an invalid record", func(t *testing.T) {
		p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		leaf := mintAlias(t, &deviceKey.PublicKey, deviceKey, x509.ECDSAWithSHA256, genuineDigest)
		for name, key := range map[string][]byte{
			"not P-256":  spkiOf(t, p384),
			"not a SPKI": []byte("not a key"),
		} {
			v := registryVerifier(t, TrustAnchors{Devices: testRegistry{hex.EncodeToString(diceUeid): {DeviceIDKey: key}}})
			_, err := v.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
			assert.ErrorIs(t, err, ErrDeviceNotAuthorized, name)
			assert.ErrorIs(t, err, ErrProvisioningRecordInvalid, name)
		}
	})
}

// mintDeviceIDCertificate is a CN=tfw DeviceID certificate for key, the
// issuer of the two-tier chain trusted-firmware's TF-M partition path emits
// (issue #2673). The raw-key record never holds it; it only names the
// alias's issuer.
func mintDeviceIDCertificate(t *testing.T, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tfw DeviceID"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// mintTwoTierAlias is a CN=tfw Alias certificate for alias, issued by
// deviceID and signed by signer.
func mintTwoTierAlias(t *testing.T, alias *ecdsa.PublicKey, deviceID *x509.Certificate, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	return mintAliasWithTcbInfo(t, alias, deviceID, signer, x509.ECDSAWithSHA256, &dice.TcbInfo{
		Vendor: "Automate The Things",
		FWIDs:  []dice.FWID{{HashAlg: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Digest: make([]byte, 32)}},
	})
}

// TestVerifyRegisteredDeviceRawKeyAlias pins issue #2673: on a raw
// DeviceIDKey record, an alias for another key that the provisioned DeviceID
// key signed is anchored, and the attested key is the alias key.
func TestVerifyRegisteredDeviceRawKeyAlias(t *testing.T) {
	ctx := context.Background()
	deviceKey := newP256Key(t)
	aliasKey := newP256Key(t)
	deviceID := mintDeviceIDCertificate(t, deviceKey)
	verifier := provisionedFor(t, deviceKey)
	ueid := hex.EncodeToString(diceUeid)

	t.Run("an alias the provisioned DeviceID key signed is accepted for the alias key", func(t *testing.T) {
		leaf := mintTwoTierAlias(t, &aliasKey.PublicKey, deviceID, deviceKey)
		attested, err := verifier.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		require.NoError(t, err)
		assert.Equal(t, spkiOf(t, aliasKey), attested.AttestedSPKI, "the possession CSR carries the alias key")
		assert.Same(t, leaf, attested.Leaf)
		assert.Equal(t, dice.RootTypeUnreported, attested.RootType, "no root vouched for the chain")

		require.NoError(t, verifier.ConfirmRegisteredDevice(ctx, nil, ueid, attested.AttestedSPKI, leaf), "finalization confirms the alias")
		err = verifier.ConfirmRegisteredDevice(ctx, nil, ueid, spkiOf(t, deviceKey), leaf)
		assert.ErrorIs(t, err, ErrAttestedKeyMismatch, "the DeviceID key is not the attested key on this shape")
		err = provisionedFor(t, newP256Key(t)).ConfirmRegisteredDevice(ctx, nil, ueid, attested.AttestedSPKI, leaf)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized, "a re-keyed device is refused at finalization")
		assert.ErrorIs(t, err, ErrAttestedKeyMismatch)
	})

	t.Run("an alias for the challenge of another order is refused", func(t *testing.T) {
		leaf := mintTwoTierAlias(t, &aliasKey.PublicKey, deviceID, deviceKey)
		_, err := verifier.VerifyRegisteredDevice(ctx, leaf, "another-token.thumbprint")
		assert.ErrorIs(t, err, ErrCertificateChainInvalid)
		assert.ErrorIs(t, err, dice.ErrNonceMismatch)
	})

	t.Run("an alias the DeviceID key did not sign is refused", func(t *testing.T) {
		// Same issuer name and alias key, another signer: a host cannot
		// mint an alias for a key of its own under a device's UEID.
		impostor := &x509.Certificate{Subject: deviceID.Subject}
		leaf := mintTwoTierAlias(t, &aliasKey.PublicKey, impostor, newP256Key(t))
		require.Equal(t, deviceID.RawSubject, leaf.RawIssuer, "the fixture must name the DeviceID issuer")
		_, err := verifier.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrAttestedKeyMismatch)
		assert.ErrorIs(t, err, ErrAliasSignatureInvalid)

		err = verifier.ConfirmRegisteredDevice(ctx, nil, ueid, spkiOf(t, aliasKey), leaf)
		assert.ErrorIs(t, err, ErrAttestedKeyMismatch, "finalization holds the alias to the same anchor")
	})

	t.Run("an alias changed after the DeviceID key signed it is refused", func(t *testing.T) {
		signed := mintTwoTierAlias(t, &aliasKey.PublicKey, deviceID, deviceKey)
		other := newP256Key(t)
		forged := mintTwoTierAlias(t, &other.PublicKey, &x509.Certificate{Subject: deviceID.Subject}, other)
		// The forged alias keeps the genuine signature over its own key.
		forged.Signature = signed.Signature
		_, err := verifier.VerifyRegisteredDevice(ctx, forged, diceKeyAuth)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrAttestedKeyMismatch)
	})

	t.Run("an alias for a key other than ECDSA P-256 is refused", func(t *testing.T) {
		p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		leaf := mintTwoTierAlias(t, &p384.PublicKey, deviceID, deviceKey)
		_, err = verifier.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrAttestedKeyMismatch)
	})
}

// TestFinalizeRawKeyTwoTierAlias drives a two-tier alias on a raw DeviceIDKey
// record through finalization (issue #2673): the alias carries the possession
// claims (eat_nonce 10, ueid 256, measurements 273) and the record the
// application reference docs/SPEC.md's acme-issuance row requires. A
// possession request the alias key signed is accepted; one for the DeviceID
// key is refused, and so is a record without an application reference.
func TestFinalizeRawKeyTwoTierAlias(t *testing.T) {
	ctx := context.Background()
	deviceKey := newP256Key(t)
	aliasKey := newP256Key(t)
	deviceID := mintDeviceIDCertificate(t, deviceKey)
	registered := bytes.Repeat([]byte{0xa5}, ApplicationReferenceSize)

	// The vector's claims, naming the registered device (diceUeid) in claim
	// 256 as its tcg-dice-Ueid extension does.
	ueidClaim, err := cbor.Marshal(diceUeid)
	require.NoError(t, err)
	deviceClaims := func() *dice.ClaimsSet {
		claims := claimsWithEvidence(t, registered)
		claims.Other[256] = ueidClaim
		return claims
	}
	aliasClaims := deviceClaims()
	aliasClaims.Nonce = DICENonce(diceKeyAuth)
	require.NotEmpty(t, aliasClaims.Nonce, "the alias fixture carries eat_nonce (10)")
	for _, claim := range []int64{256, dice.ClaimMeasurements} {
		require.Containsf(t, aliasClaims.Other, claim, "the alias fixture carries claim %d", claim)
	}
	leaf := mintSignedAliasWithClaims(t, &aliasKey.PublicKey, deviceID, deviceKey, x509.ECDSAWithSHA256, &dice.TcbInfo{
		Vendor: "Automate The Things",
		FWIDs:  []dice.FWID{{HashAlg: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Digest: make([]byte, 32)}},
	}, aliasClaims)
	require.Equal(t, deviceID.RawSubject, leaf.RawIssuer, "the alias is issued under the DeviceID")

	verifier := referencedFor(t, deviceKey, registered)
	validated, err := verifier.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
	require.NoError(t, err)
	require.Equal(t, spkiOf(t, aliasKey), validated.AttestedSPKI, "the attested key is the alias key")
	verified := &VerifiedAttestation{Format: FormatDICE, KeyAuthorization: diceKeyAuth, LeafDER: leaf.Raw, AttestedSPKI: validated.AttestedSPKI}
	order := []entities.ACMEIdentifier{{Type: common.AuthzTypePermanentIdentifier, Value: hex.EncodeToString(diceUeid)}}

	record, err := verified.RegistrySnapshot(ctx, verifier)
	require.NoError(t, err)
	reference, err := verified.ApplicationReferenceIn(ctx, verifier, record)
	require.NoError(t, err)
	require.Equal(t, registered, reference)

	t.Run("a possession request the alias key signed is accepted", func(t *testing.T) {
		csr := possessionRequest(t, aliasKey, deviceClaims(), diceKeyAuth)
		require.NoError(t, verified.VerifyPossessionCSR(csr, order, reference))
		require.NoError(t, verified.BindCSRKey(csr))
		require.NoError(t, verified.ConfirmRegistration(ctx, verifier, record))
	})

	t.Run("a possession request for the DeviceID key is refused", func(t *testing.T) {
		csr := possessionRequest(t, deviceKey, deviceClaims(), diceKeyAuth)
		assert.ErrorIs(t, verified.VerifyPossessionCSR(csr, order, reference), ErrPossessionKeyMismatch)
		assert.ErrorIs(t, verified.BindCSRKey(csr), attestation.ErrKeyNotBound)
	})

	t.Run("a record without an application reference is refused at finalization", func(t *testing.T) {
		bare := provisionedFor(t, deviceKey)
		validated, err := bare.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		require.NoError(t, err, "the challenge alone does not read the reference")
		bareVerified := &VerifiedAttestation{Format: FormatDICE, KeyAuthorization: diceKeyAuth, LeafDER: leaf.Raw, AttestedSPKI: validated.AttestedSPKI}
		record, err := bareVerified.RegistrySnapshot(ctx, bare)
		require.NoError(t, err)
		_, err = bareVerified.ApplicationReferenceIn(ctx, bare, record)
		assert.ErrorIs(t, err, ErrPossessionApplicationEvidenceMismatch)
	})
}

func TestVerifyRegisteredDeviceEndorsed(t *testing.T) {
	ctx := context.Background()
	fixture := newDICEFixture(t, DICENonce(diceKeyAuth), true, true, true)
	leaf, err := x509.ParseCertificate(fixture.leafDER)
	require.NoError(t, err)

	t.Run("an alias endorsed by the provisioned DeviceID certificate is accepted", func(t *testing.T) {
		attested, err := fixture.verifier(t, DICEPolicy{}).VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		require.NoError(t, err)
		assert.Equal(t, leaf.RawSubjectPublicKeyInfo, attested.AttestedSPKI)
		assert.Same(t, leaf, attested.Leaf)
	})

	t.Run("a DeviceID certificate for another UEID is refused", func(t *testing.T) {
		otherUeid := append([]byte{0x01}, bytes.Repeat([]byte{0x42}, 16)...)
		record := testRegistry{hex.EncodeToString(diceUeid): {DeviceIDCertificate: fixture.issueDeviceID(t, otherUeid).Raw}}
		v := registryVerifier(t, TrustAnchors{DICERoots: []*x509.Certificate{fixture.root}, Devices: record})

		_, err := v.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrDeviceEndorsementInvalid)
	})

	t.Run("no DICE root refuses the device rather than falling back", func(t *testing.T) {
		for name, roots := range map[string][]*x509.Certificate{"nil": nil, "empty": {}} {
			v := registryVerifier(t, TrustAnchors{DICERoots: roots, Devices: fixture.registry()})
			_, err := v.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
			assert.ErrorIs(t, err, ErrDeviceNotAuthorized, name)
			assert.ErrorIs(t, err, ErrNoTrustAnchors, name)
		}
	})

	t.Run("a DeviceID certificate under a root nobody configured is refused", func(t *testing.T) {
		stranger := newDICEFixture(t, nil, true, true, true)
		v := registryVerifier(t, TrustAnchors{DICERoots: []*x509.Certificate{stranger.root}, Devices: fixture.registry()})

		_, err := v.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrDeviceEndorsementInvalid)
		assert.ErrorIs(t, err, dice.ErrChainVerificationFailed)
	})

	t.Run("a DeviceID certificate that does not parse is an invalid record", func(t *testing.T) {
		record := testRegistry{hex.EncodeToString(diceUeid): {DeviceIDCertificate: []byte{0x30, 0x00}}}
		v := registryVerifier(t, TrustAnchors{DICERoots: []*x509.Certificate{fixture.root}, Devices: record})

		_, err := v.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		assert.ErrorIs(t, err, ErrProvisioningRecordInvalid)
	})
}

// On the DeviceID certificate path the registered DeviceID certificate must
// be the alias's issuer: an alias the configured root signed directly
// anchors in the roots without it, so verifying the path alone does not show
// that the registered DeviceID key signed the alias (eat-profile.md §6.3.9).
// The documented endorsement has the DeviceID key sign an alias certificate
// for a distinct alias key (eat-profile.md §6.3.9). The alias key is the one
// the device proves possession of in its CSR, so it is the attested key, and
// finalization binds and confirms it.
func TestVerifyRegisteredDeviceEndorsedDistinctAliasKey(t *testing.T) {
	ctx := context.Background()
	fixture := newDICEFixture(t, nil, true, true, true)
	aliasKey := newP256Key(t)
	// The device the possession request names: the alias, its DeviceID
	// certificate and the registry record name it too.
	ueidHex := vectorDeviceID
	vectorUeid := mustHex(t, vectorDeviceID)
	deviceID := fixture.issueDeviceID(t, vectorUeid)
	registered := bytes.Repeat([]byte{0xa5}, 32)

	info := &dice.TcbInfo{Vendor: "Automate The Things", Model: "AVR-DICE", Version: "1.0.0",
		FWIDs: []dice.FWID{{HashAlg: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Digest: make([]byte, 32)}}}
	tcbInfo, err := dice.CreateTcbInfoExtension(info)
	require.NoError(t, err)
	ueid, err := dice.CreateUeidExtension(vectorUeid)
	require.NoError(t, err)
	// The one claims set the alias carries and the possession request
	// repeats.
	claims := claimsWithEvidence(t, registered)
	claims.Nonce = DICENonce(diceKeyAuth)
	uccs, err := dice.CreateUccsEvidenceExtension(claims)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(4),
		Subject:         pkix.Name{CommonName: "Test DICE Alias"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{tcbInfo, ueid, uccs},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, template, deviceID, aliasKey.Public(), fixture.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	registry := testRegistry{ueidHex: {DeviceIDCertificate: deviceID.Raw, ApplicationReference: registered}}
	verifier := registryVerifier(t, TrustAnchors{DICERoots: []*x509.Certificate{fixture.root}, Devices: registry})
	attested, err := verifier.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
	require.NoError(t, err)
	assert.Equal(t, leaf.RawSubjectPublicKeyInfo, attested.AttestedSPKI, "the attested key is the alias key the CSR carries")

	// Finalization's own steps, in its order: the device's possession
	// request under the alias key binds, is the possession template for the
	// registered application, and the record still endorses the alias.
	verified := &VerifiedAttestation{Format: FormatDICE, KeyAuthorization: diceKeyAuth, LeafDER: leafDER, AttestedSPKI: attested.AttestedSPKI}
	csr := possessionRequest(t, aliasKey, claims, diceKeyAuth)
	aliasClaims, err := dice.UccsFromCertificate(leaf)
	require.NoError(t, err)
	require.Equal(t, claims.Other, aliasClaims.Other, "the possession request carries the alias's own claims")
	require.NoError(t, verified.BindCSRKey(csr), "finalization binds the alias key")
	record, err := verified.RegistrySnapshot(ctx, verifier)
	require.NoError(t, err)
	reference, err := verified.ApplicationReferenceIn(ctx, verifier, record)
	require.NoError(t, err)
	order := []entities.ACMEIdentifier{{Type: common.AuthzTypePermanentIdentifier, Value: vectorDeviceID}}
	request, err := ParsePossessionCSR(csr)
	require.NoError(t, err)
	aliasUeid, err := dice.DeviceUeid(leaf)
	require.NoError(t, err)
	require.Equal(t, entities.ACMEIdentifier{Type: PossessionIdentifierType, Value: hex.EncodeToString(aliasUeid)}, request.Identifier(),
		"the possession request and the alias name one device")
	require.NoError(t, verified.VerifyPossessionCSR(csr, order, reference), "the alias key's possession request is accepted")
	require.NoError(t, verified.ConfirmRegistration(ctx, verifier, record), "the registered DeviceID certificate still endorses the alias")

	confirmWith := func(t *testing.T, record *ProvisionedDevice) error {
		t.Helper()
		v := registryVerifier(t, TrustAnchors{DICERoots: []*x509.Certificate{fixture.root}, Devices: testRegistry{ueidHex: record}})
		return verified.ConfirmRegistration(ctx, v, nil)
	}

	t.Run("a DeviceID certificate that no longer issued the alias is refused", func(t *testing.T) {
		// The device's UEID under the configured root, for another DeviceID key.
		rekeyed := &diceFixture{root: fixture.root, rootKey: fixture.rootKey, key: newP256Key(t)}
		err := confirmWith(t, &ProvisionedDevice{DeviceIDCertificate: rekeyed.issueDeviceID(t, vectorUeid).Raw})
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrDeviceEndorsementInvalid)
	})

	t.Run("a replacement DeviceID certificate outside the DICE roots is refused", func(t *testing.T) {
		// The device's subject, key and UEID, issued by nothing configured.
		selfTemplate := &x509.Certificate{
			SerialNumber:          big.NewInt(5),
			Subject:               fixture.deviceID.Subject,
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			ExtraExtensions:       []pkix.Extension{ueid},
		}
		der, err := x509.CreateCertificate(rand.Reader, selfTemplate, selfTemplate, fixture.key.Public(), fixture.key)
		require.NoError(t, err)
		err = confirmWith(t, &ProvisionedDevice{DeviceIDCertificate: der})
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrDeviceEndorsementInvalid)
	})

	t.Run("a replacement DeviceID certificate naming another UEID is refused", func(t *testing.T) {
		other := fixture.issueDeviceID(t, []byte{0x01, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00})
		err := confirmWith(t, &ProvisionedDevice{DeviceIDCertificate: other.Raw})
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrDeviceEndorsementInvalid)
	})

	t.Run("a replacement DeviceID certificate declaring a software root is held to the root-type policy", func(t *testing.T) {
		// The device's subject, key and UEID under the configured root, now
		// declaring notSecure: a software root, which the challenge's
		// policy refuses unless it permits notSecure.
		notSecure, err := dice.CreateTcbInfoExtension(&dice.TcbInfo{Vendor: "Automate The Things", Model: "AVR-DICE", Flags: &dice.OperationalFlags{NotSecure: true}})
		require.NoError(t, err)
		softTemplate := &x509.Certificate{
			SerialNumber:          big.NewInt(6),
			Subject:               fixture.deviceID.Subject,
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			ExtraExtensions:       []pkix.Extension{ueid, notSecure},
		}
		der, err := x509.CreateCertificate(rand.Reader, softTemplate, fixture.root, fixture.key.Public(), fixture.rootKey)
		require.NoError(t, err)
		record := &ProvisionedDevice{DeviceIDCertificate: der}

		err = confirmWith(t, record)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, dice.ErrOperationalStateNotPermitted)

		permissive := registryVerifier(t, TrustAnchors{
			DICERoots: []*x509.Certificate{fixture.root},
			Devices:   testRegistry{ueidHex: record},
			DICE:      DICEPolicy{PermittedFlags: dice.OperationalFlags{NotSecure: true}},
		})
		require.NoError(t, verified.ConfirmRegistration(ctx, permissive, nil), "a policy permitting notSecure accepts it")
	})

	t.Run("a raw-key record for the alias key holds the alias to its signature", func(t *testing.T) {
		// The DeviceID key signed the alias, not the alias key the record
		// now registers, so the raw-key path's anchor is missing.
		err := confirmWith(t, &ProvisionedDevice{DeviceIDKey: spkiOf(t, aliasKey)})
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrAliasSignatureInvalid)
	})
}

func TestVerifyRegisteredDeviceEndorsedAliasIssuedByTheDeviceID(t *testing.T) {
	ctx := context.Background()
	fixture := newDICEFixture(t, DICENonce(diceKeyAuth), true, true, true)

	ueidExtension, err := dice.CreateUeidExtension(diceUeid)
	require.NoError(t, err)
	uccsExtension, err := dice.CreateUccsEvidenceExtension(&dice.ClaimsSet{Nonce: DICENonce(diceKeyAuth)})
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:       big.NewInt(4),
		Subject:            pkix.Name{CommonName: "Test DICE Alias"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		ExtraExtensions:    []pkix.Extension{ueidExtension, uccsExtension},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, fixture.root, fixture.key.Public(), fixture.rootKey)
	require.NoError(t, err)
	byRoot, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	t.Run("an alias the root signed is refused", func(t *testing.T) {
		attested, err := fixture.verifier(t, DICEPolicy{}).VerifyRegisteredDevice(ctx, byRoot, diceKeyAuth)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrDeviceEndorsementInvalid)
		assert.Nil(t, attested)
	})

	t.Run("an alias the registered DeviceID signed is accepted", func(t *testing.T) {
		leaf, err := x509.ParseCertificate(fixture.leafDER)
		require.NoError(t, err)
		_, err = fixture.verifier(t, DICEPolicy{}).VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		require.NoError(t, err)
	})
}

// Every path that anchors the alias runs through the registered DeviceID
// certificate: a configured root with that certificate's subject and key
// anchors the alias on its own, and would leave the registered
// certificate, the one naming the device's UEID, unanchored.
func TestVerifyRegisteredDeviceEndorsedPathCarriesTheDeviceID(t *testing.T) {
	ctx := context.Background()
	fixture := newDICEFixture(t, DICENonce(diceKeyAuth), true, true, true)
	leaf, err := x509.ParseCertificate(fixture.leafDER)
	require.NoError(t, err)

	selfSigned := func(subject pkix.Name, key *ecdsa.PrivateKey, ueid []byte) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(5),
			Subject:               subject,
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		if ueid != nil {
			extension, err := dice.CreateUeidExtension(ueid)
			require.NoError(t, err)
			template.ExtraExtensions = []pkix.Extension{extension}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}
	// The registered DeviceID certificate: the device's subject, key and
	// UEID, issued by nothing configured.
	registered := selfSigned(fixture.deviceID.Subject, fixture.key, diceUeid)
	// A configured root with the same subject and key, naming no UEID.
	root := selfSigned(fixture.deviceID.Subject, fixture.key, nil)
	require.False(t, registered.Equal(root))

	v := registryVerifier(t, TrustAnchors{
		DICERoots: []*x509.Certificate{root},
		Devices:   testRegistry{hex.EncodeToString(diceUeid): {DeviceIDCertificate: registered.Raw}},
	})
	attested, err := v.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
	assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
	assert.ErrorIs(t, err, ErrDeviceEndorsementInvalid)
	assert.Nil(t, attested)
}

// TestVerifyRegisteredDeviceEndorsedMalformedEvidence: an alias whose critical
// DICE evidence does not decode is a malformed attestation, not a fault in
// the device's registration, on the endorsed path as on the raw-key path.
func TestVerifyRegisteredDeviceEndorsedMalformedEvidence(t *testing.T) {
	fixture := newDICEFixture(t, nil, true, true, true)
	vectorUeid := mustHex(t, vectorDeviceID)
	deviceID := fixture.issueDeviceID(t, vectorUeid)
	ueid, err := dice.CreateUeidExtension(vectorUeid)
	require.NoError(t, err)
	uccs, err := dice.CreateUccsEvidenceExtension(&dice.ClaimsSet{Nonce: DICENonce(diceKeyAuth)})
	require.NoError(t, err)
	// A critical DiceTcbInfo whose value is an OCTET STRING, not the
	// structure's SEQUENCE.
	malformed := pkix.Extension{Id: dice.OIDTcbInfo, Critical: true, Value: []byte{0x04, 0x01, 0xff}}
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(7),
		Subject:         pkix.Name{CommonName: "Test DICE Alias"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{ueid, uccs, malformed},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, template, deviceID, newP256Key(t).Public(), fixture.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	registry := testRegistry{vectorDeviceID: {DeviceIDCertificate: deviceID.Raw}}
	verifier := registryVerifier(t, TrustAnchors{DICERoots: []*x509.Certificate{fixture.root}, Devices: registry})
	_, err = verifier.VerifyRegisteredDevice(context.Background(), leaf, diceKeyAuth)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCertificateChainInvalid, "the alias's evidence is malformed")
	assert.NotErrorIs(t, err, ErrDeviceEndorsementInvalid, "the registration is not at fault")
	assert.NotErrorIs(t, err, ErrDeviceNotAuthorized, "the registration is not at fault")
}

func TestVerifyRegisteredDeviceRegistryFailures(t *testing.T) {
	ctx := context.Background()
	deviceKey := newP256Key(t)
	leaf := mintAlias(t, &deviceKey.PublicKey, deviceKey, x509.ECDSAWithSHA256, make([]byte, 32))
	spki := spkiOf(t, deviceKey)

	resolving := func(record *ProvisionedDevice, err error) *TrustAnchorVerifier {
		return registryVerifier(t, TrustAnchors{Devices: resolverFunc(func(context.Context, string) (*ProvisionedDevice, error) {
			return record, err
		})})
	}

	for name, tc := range map[string]struct {
		verifier *TrustAnchorVerifier
		reason   error
	}{
		"no record":                          {registryVerifier(t, TrustAnchors{Devices: testRegistry{}}), ErrDeviceNotProvisioned},
		"the registry fails":                 {resolving(nil, errRegistryUnavailable), errRegistryUnavailable},
		"no device registry":                 {registryVerifier(t, TrustAnchors{TPMRoots: []*x509.Certificate{newAIKIssuer(t, "AIK CA").cert}}), ErrNoDeviceResolver},
		"neither a record nor an error":      {resolving(nil, nil), ErrProvisioningRecordInvalid},
		"a record with neither key nor cert": {resolving(&ProvisionedDevice{}, nil), ErrProvisioningRecordInvalid},
		"a record with both key and cert":    {resolving(&ProvisionedDevice{DeviceIDKey: spki, DeviceIDCertificate: leaf.Raw}, nil), ErrProvisioningRecordInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			attested, err := tc.verifier.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
			assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
			assert.ErrorIs(t, err, tc.reason)
			assert.Nil(t, attested)
		})
	}

	t.Run("the resolver is asked for the leaf's UEID in lowercase hex", func(t *testing.T) {
		var asked string
		v := registryVerifier(t, TrustAnchors{Devices: resolverFunc(func(_ context.Context, ueid string) (*ProvisionedDevice, error) {
			asked = ueid
			return &ProvisionedDevice{DeviceIDKey: spki}, nil
		})})
		_, err := v.VerifyRegisteredDevice(ctx, leaf, diceKeyAuth)
		require.NoError(t, err)
		assert.Equal(t, "0100112233445566778899aabbccddeeff", asked)
	})

	t.Run("malformed input never reaches the registry", func(t *testing.T) {
		v := provisionedFor(t, deviceKey)
		_, err := v.VerifyRegisteredDevice(ctx, nil, diceKeyAuth)
		assert.ErrorIs(t, err, ErrInvalidAttestationObject)
		_, err = v.VerifyRegisteredDevice(ctx, leaf, "")
		assert.ErrorIs(t, err, ErrInvalidAttestationObject)
	})

	t.Run("a verifier that cannot consult a registry refuses every dice attestation", func(t *testing.T) {
		_, err := VerifyAttestation(ctx, &mockCA{}, attestationPayload(t, diceLeafObject(leaf.Raw)), diceKeyAuth)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrNoDeviceResolver)
	})
}

func TestConfirmRegisteredDevice(t *testing.T) {
	ctx := context.Background()
	deviceKey := newP256Key(t)
	ueid := hex.EncodeToString(diceUeid)
	spki := spkiOf(t, deviceKey)

	t.Run("an unchanged record confirms", func(t *testing.T) {
		require.NoError(t, provisionedFor(t, deviceKey).ConfirmRegisteredDevice(ctx, nil, ueid, spki, nil))
	})

	t.Run("an unchanged DeviceID certificate confirms the alias it issued", func(t *testing.T) {
		fixture := newDICEFixture(t, nil, true, true, true)
		leaf, err := x509.ParseCertificate(fixture.leafDER)
		require.NoError(t, err)
		v := fixture.verifier(t, DICEPolicy{})
		require.NoError(t, v.ConfirmRegisteredDevice(ctx, nil, ueid, leaf.RawSubjectPublicKeyInfo, leaf))

		err = v.ConfirmRegisteredDevice(ctx, nil, ueid, leaf.RawSubjectPublicKeyInfo, nil)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized, "no alias to confirm the endorsement of")
		assert.ErrorIs(t, err, ErrDeviceEndorsementInvalid)
	})

	t.Run("a withdrawn device is refused", func(t *testing.T) {
		v := registryVerifier(t, TrustAnchors{Devices: testRegistry{}})
		err := v.ConfirmRegisteredDevice(ctx, nil, ueid, spki, nil)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrDeviceNotProvisioned)
	})

	t.Run("a re-keyed device is refused", func(t *testing.T) {
		err := provisionedFor(t, newP256Key(t)).ConfirmRegisteredDevice(ctx, nil, ueid, spki, nil)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrAttestedKeyMismatch)
	})

	t.Run("a DeviceID certificate that no longer parses is refused", func(t *testing.T) {
		v := registryVerifier(t, TrustAnchors{Devices: testRegistry{ueid: {DeviceIDCertificate: []byte{0x30, 0x00}}}})
		err := v.ConfirmRegisteredDevice(ctx, nil, ueid, spki, nil)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrProvisioningRecordInvalid)
	})
}

func TestConfirmRegistration(t *testing.T) {
	ctx := context.Background()
	leafDER, deviceKey := newDICEAlias(t, DICENonce(diceKeyAuth))
	verified, err := VerifyAttestation(ctx, provisionedFor(t, deviceKey), attestationPayload(t, diceLeafObject(leafDER)), diceKeyAuth)
	require.NoError(t, err)

	t.Run("a device the registry still vouches for confirms", func(t *testing.T) {
		require.NoError(t, verified.ConfirmRegistration(ctx, provisionedFor(t, deviceKey), nil))
	})

	t.Run("a re-keyed device is refused", func(t *testing.T) {
		assert.ErrorIs(t, verified.ConfirmRegistration(ctx, provisionedFor(t, newP256Key(t)), nil), ErrDeviceNotAuthorized)
	})

	t.Run("a verifier that cannot consult a registry refuses", func(t *testing.T) {
		err := verified.ConfirmRegistration(ctx, &mockCA{}, nil)
		assert.ErrorIs(t, err, ErrDeviceNotAuthorized)
		assert.ErrorIs(t, err, ErrNoDeviceResolver)
	})

	t.Run("a leaf that names no device is refused", func(t *testing.T) {
		noUeid := newDICEFixture(t, DICENonce(diceKeyAuth), false, true, true)
		record := &VerifiedAttestation{Format: FormatDICE, KeyAuthorization: diceKeyAuth, LeafDER: noUeid.leafDER, AttestedSPKI: verified.AttestedSPKI}
		assert.ErrorIs(t, record.ConfirmRegistration(ctx, provisionedFor(t, deviceKey), nil), ErrDeviceNotAuthorized)
	})

	t.Run("no record is refused", func(t *testing.T) {
		var missing *VerifiedAttestation
		assert.ErrorIs(t, missing.ConfirmRegistration(ctx, provisionedFor(t, deviceKey), nil), ErrNoVerifiedAttestation)
	})

	t.Run("a tpm attestation has nothing to confirm", func(t *testing.T) {
		require.NoError(t, (&VerifiedAttestation{Format: FormatTPM}).ConfirmRegistration(ctx, &mockCA{}, nil))
	})
}

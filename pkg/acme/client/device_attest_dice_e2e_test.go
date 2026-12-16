//go:build codec_json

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

package client

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	deviceattest01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/device-attest-01"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// These tests drive a DICE device through a whole device-attest-01
// enrollment: Client.DeviceAttest against the production ACME handlers, with
// the production TrustAnchorVerifier deciding. The device is in-process: a
// DICE signer holding a DeviceID key that mints, for each challenge, a
// self-signed alias certificate carrying its UCCS evidence (the eat_nonce,
// its ueid as CWT claim 256, and its measurements), the shape a
// device-resident DICE issuer produces. No device backend or firmware
// simulator is involved.

// testDiceUeid is the in-process device's UEID, type byte (0x01, RAND) first.
var testDiceUeid = append([]byte{0x01}, []byte("dice-test-device")...)

// diceUeidHex is the lowercase hex of the device's UEID, type byte included:
// the key its provisioning record is filed under.
func diceUeidHex() string { return hex.EncodeToString(testDiceUeid) }

// diceRegistry is the device registry a provisioning step fills: the DeviceID
// key each UEID was provisioned with, and the application reference the
// firmware's possession request must carry. Only public values cross over.
type diceRegistry struct {
	keys      map[string]*ecdsa.PublicKey
	reference []byte
}

func (r diceRegistry) ResolveDevice(_ context.Context, ueid string) (*deviceattest01.ProvisionedDevice, error) {
	key, ok := r.keys[ueid]
	if !ok {
		return nil, deviceattest01.ErrDeviceNotProvisioned
	}
	spki, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	return &deviceattest01.ProvisionedDevice{DeviceIDKey: spki, ApplicationReference: r.reference}, nil
}

// diceElement is the ACME client's view of the in-process DICE device. It
// implements the two TPMModule methods DeviceAttest calls for a
// device-attest-01 order, DeviceIdentity and CreateAttestedKey; the embedded
// interface is nil, so a call to any other method fails loudly rather than
// answering.
//
// The device's alias key is its DeviceID key, so the CSR for "the attested
// key" is signed by that key.
type diceElement struct {
	TPMModule

	deviceID     *ecdsa.PrivateKey
	measurements []byte
	identity     string
	signer       crypto.Signer

	// reference is the firmware's application evidence, the value its
	// provisioning record registers.
	reference []byte

	// nonceFor derives the nonce the device attests over from the key
	// authorization. The draft's is deviceattest01.DICENonce.
	nonceFor func(keyAuthorization string) []byte
}

func newDiceElement(t *testing.T) *diceElement {
	t.Helper()
	deviceID, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	measurements, err := hex.DecodeString(aliasMeasurementsHex)
	require.NoError(t, err)
	element := &diceElement{
		deviceID:     deviceID,
		measurements: measurements,
		signer:       deviceID,
		nonceFor:     deviceattest01.DICENonce,
	}

	// The device's identity is read from its own evidence, by the rule the
	// server reads it with, so client and server cannot disagree.
	probe, err := element.attestCert(deviceattest01.DICENonce("identity-probe"))
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(probe)
	require.NoError(t, err)
	element.identity, err = deviceattest01.DeviceIdentityFromCertificate(deviceattest01.FormatDICE, leaf)
	require.NoError(t, err)

	// The application reference a provisioning step registers is the
	// firmware's own application evidence, read through the possession
	// request the client assembles from the probe.
	statement, err := deviceattest01.EncodeAttestationRequest(&deviceattest01.AttestationObject{
		Format:       deviceattest01.FormatDICE.String(),
		AttStatement: deviceattest01.AttestationStatement{X5c: []interface{}{probe}},
	})
	require.NoError(t, err)
	claims, err := aliasClaims(statement)
	require.NoError(t, err)
	csrDER, err := deviceattest01.SignPossessionCSR(element.signer, claims, deviceattest01.DICENonce("identity-probe"))
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(csrDER)
	require.NoError(t, err)
	request, err := deviceattest01.ParsePossessionCSR(csr)
	require.NoError(t, err)
	element.reference = request.ApplicationEvidence
	return element
}

// attestCert is the device's DICE signer: an alias certificate over nonce,
// self-signed by the DeviceID key, carrying the UCCS evidence.
func (e *diceElement) attestCert(nonce []byte) ([]byte, error) {
	// Claim 256 is a CBOR byte string; the UEID is shorter than 24 bytes,
	// so its length fits the initial byte (major type 2).
	ueid := append([]byte{0x40 | byte(len(testDiceUeid))}, testDiceUeid...)
	uccs, err := dice.CreateUccsEvidenceExtension(&dice.ClaimsSet{
		Nonce: nonce,
		Other: map[int64][]byte{
			dice.ClaimUeid:         ueid,
			dice.ClaimMeasurements: e.measurements,
		},
	})
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(time.Now().UnixNano()),
		Subject:         pkix.Name{CommonName: "dice alias"},
		NotBefore:       time.Now().Add(-time.Minute),
		NotAfter:        time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{uccs},
	}
	return x509.CreateCertificate(rand.Reader, template, template, &e.deviceID.PublicKey, e.deviceID)
}

// DeviceIdentity implements TPMModule.
func (e *diceElement) DeviceIdentity() (string, error) { return e.identity, nil }

// CreateAttestedKey implements TPMModule: the device mints its alias
// certificate over the challenge's nonce and the client wraps it as a "dice"
// attestation object.
func (e *diceElement) CreateAttestedKey(_, keyAuthorization string) (*AttestedKey, error) {
	der, err := e.attestCert(e.nonceFor(keyAuthorization))
	if err != nil {
		return nil, err
	}
	statement, err := deviceattest01.EncodeAttestationRequest(&deviceattest01.AttestationObject{
		Format:       deviceattest01.FormatDICE.String(),
		AttStatement: deviceattest01.AttestationStatement{X5c: []interface{}{der}},
	})
	if err != nil {
		return nil, err
	}
	return &AttestedKey{Statement: statement, Signer: e.signer, Format: deviceattest01.FormatDICE}, nil
}

// verdictRecorder wraps the production verifier and remembers why it last
// refused. The server hides that reason from the client by design -- every
// failed attestation is the same incorrectResponse -- so a test that must tell
// "the nonce was wrong" from "the key was not provisioned" reads it here, where the
// verdict is made, instead of weakening what the client is told.
type verdictRecorder struct {
	*deviceattest01.TrustAnchorVerifier
	refusal atomic.Pointer[error]
}

func (r *verdictRecorder) VerifyRegisteredDevice(ctx context.Context, leaf *x509.Certificate, keyAuthorization string) (*deviceattest01.VerifiedAttestation, error) {
	verified, err := r.TrustAnchorVerifier.VerifyRegisteredDevice(ctx, leaf, keyAuthorization)
	return verified, r.record(err)
}

func (r *verdictRecorder) ConfirmRegisteredDevice(ctx context.Context, record *deviceattest01.ProvisionedDevice, ueid string, attestedSPKI []byte, leaf *x509.Certificate) error {
	return r.record(r.TrustAnchorVerifier.ConfirmRegisteredDevice(ctx, record, ueid, attestedSPKI, leaf))
}

func (r *verdictRecorder) record(err error) error {
	if err != nil {
		r.refusal.Store(&err)
	}
	return err
}

// Refusal returns the last error the verifier refused with, or nil.
func (r *verdictRecorder) Refusal() error {
	if refusal := r.refusal.Load(); refusal != nil {
		return *refusal
	}
	return nil
}

// diceEnrollment is a device-attest-01 ACME server anchored the way a
// deployment anchors it, and a client for it.
type diceEnrollment struct {
	server   *deviceAttestServer
	client   *Client
	verifier *verdictRecorder
}

// newDiceEnrollment serves device-attest-01 with the device's UEID
// provisioned with deviceID as its DeviceID key. RequireDeviceSignedLeaf is the
// device-resident-issuer profile: the alias certificate's issuer is the
// device's own DeviceID key.
func newDiceEnrollment(t *testing.T, deviceID *ecdsa.PublicKey, reference []byte) *diceEnrollment {
	t.Helper()
	verifier, err := deviceattest01.NewTrustAnchorVerifier(deviceattest01.TrustAnchors{
		Devices: diceRegistry{keys: map[string]*ecdsa.PublicKey{diceUeidHex(): deviceID}, reference: reference},
		DICE:    deviceattest01.DICEPolicy{RequireDeviceSignedLeaf: true},
	})
	require.NoError(t, err)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Issuing CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	recorder := &verdictRecorder{TrustAnchorVerifier: verifier}
	server := startDeviceAttestServer(t, caCert, caKey, recorder)
	return &diceEnrollment{server: server, client: newDeviceAttestRoundTripClient(t, server), verifier: recorder}
}

func (e *diceEnrollment) enroll(element TPMModule) (*x509.Certificate, error) {
	return e.client.DeviceAttest(context.Background(), &EnrollmentConfig{
		Challenge:  string(ChallengeTypeDeviceAttest01),
		TPMModule:  element,
		CommonName: "sensor-1.example.com",
		Timeout:    10 * time.Second,
	})
}

// permanentIdentifier returns the RFC 4043 permanentIdentifier a certificate
// is bound to.
func permanentIdentifier(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	names, err := ca.ParseOtherNames(cert.Extensions)
	require.NoError(t, err)
	for _, name := range names {
		if name.TypeID.Equal(ca.OIDPermanentIdentifier) {
			parsed, err := ca.ParsePermanentIdentifierExtension(name.Value)
			require.NoError(t, err)
			return parsed.IdentifierValue
		}
	}
	t.Fatal("the certificate carries no permanentIdentifier")
	return ""
}

// A DICE device enrolls: the order is for its ueid, its DICE evidence answers
// the challenge's nonce, and the certificate that is issued is for the
// DeviceID key it attested and bound to the ueid.
func TestDeviceAttestDICEEnrollsADevice(t *testing.T) {
	element := newDiceElement(t)
	enrollment := newDiceEnrollment(t, &element.deviceID.PublicKey, element.reference)

	assert.Equal(t, diceUeidHex(), element.identity,
		"the identity is the hex of the ueid, type byte included")

	cert, err := enrollment.enroll(element)
	require.NoError(t, err)
	require.NoError(t, enrollment.verifier.Refusal())

	assert.True(t, cert.PublicKey.(*ecdsa.PublicKey).Equal(&element.deviceID.PublicKey),
		"the certificate must be for the key the device attested")
	assert.Equal(t, element.identity, permanentIdentifier(t, cert),
		"the certificate must be bound to the device's ueid")
	select {
	case issued := <-enrollment.server.issued:
		assert.Equal(t, issued.Raw, cert.Raw)
	default:
		t.Fatal("the server issued no certificate")
	}
}

// An order for a ueid other than the one the evidence carries is refused: the
// evidence is genuine, but it is not that device's.
func TestDeviceAttestDICERefusesAnotherUeid(t *testing.T) {
	element := newDiceElement(t)
	enrollment := newDiceEnrollment(t, &element.deviceID.PublicKey, element.reference)
	element.identity = hex.EncodeToString(append([]byte{0x01}, []byte("another-device-1")...))

	cert, err := enrollment.enroll(element)

	require.ErrorContains(t, err, "urn:ietf:params:acme:error:unauthorized")
	assert.Nil(t, cert)
	assert.Empty(t, enrollment.server.issued)
}

// Evidence minted over a different challenge's nonce is a replay and is
// refused, whatever else about it is genuine.
func TestDeviceAttestDICERefusesTheWrongNonce(t *testing.T) {
	element := newDiceElement(t)
	enrollment := newDiceEnrollment(t, &element.deviceID.PublicKey, element.reference)
	element.nonceFor = func(string) []byte { return deviceattest01.DICENonce("another-token.another-thumbprint") }

	cert, err := enrollment.enroll(element)

	require.ErrorContains(t, err, "urn:ietf:params:acme:error:incorrectResponse")
	assert.Nil(t, cert)
	assert.Empty(t, enrollment.server.issued)
	assert.ErrorIs(t, enrollment.verifier.Refusal(), dice.ErrNonceMismatch,
		"the verifier must have refused the evidence for its nonce, not for another reason")
}

// A CSR for any key but the attested one is refused at finalization, even
// though the device's evidence verified.
func TestDeviceAttestDICERefusesACSRForAnotherKey(t *testing.T) {
	element := newDiceElement(t)
	enrollment := newDiceEnrollment(t, &element.deviceID.PublicKey, element.reference)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	element.signer = other

	cert, err := enrollment.enroll(element)

	require.ErrorContains(t, err, "urn:ietf:params:acme:error:badCSR")
	assert.Nil(t, cert)
	assert.Empty(t, enrollment.server.issued)
}

// Evidence from a device whose provisioning record names another DeviceID key
// is refused as unauthorized: the evidence is self-consistent whoever made it,
// and only the registry says whose key it should be.
func TestDeviceAttestDICERefusesAnUnprovisionedKey(t *testing.T) {
	element := newDiceElement(t)
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	enrollment := newDiceEnrollment(t, &stranger.PublicKey, element.reference)

	cert, err := enrollment.enroll(element)

	require.ErrorContains(t, err, "urn:ietf:params:acme:error:unauthorized")
	assert.Nil(t, cert)
	assert.Empty(t, enrollment.server.issued)
	refusal := enrollment.verifier.Refusal()
	assert.ErrorIs(t, refusal, deviceattest01.ErrAttestedKeyMismatch)
	assert.NotErrorIs(t, refusal, dice.ErrNonceMismatch,
		"the nonce was right: the refusal must be about the provisioned key")
}

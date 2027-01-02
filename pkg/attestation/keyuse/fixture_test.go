// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package keyuse_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/keyuse"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator/keybackend"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

const testRelyingParty = "vault.example.com"

// roots is a trust-root store in memory.
type roots struct {
	byPurpose map[truststore.CertPurpose][]*x509.Certificate
	err       error
}

func (r *roots) CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	return r.byPurpose[purpose], r.err
}

func rootsFor(purpose truststore.CertPurpose, certs ...*x509.Certificate) *roots {
	return &roots{byPurpose: map[truststore.CertPurpose][]*x509.Certificate{purpose: certs}}
}

func makerRoots(certs ...*x509.Certificate) *roots {
	return rootsFor(truststore.PurposeAuthenticatorMaker, certs...)
}

func newVerifier(t *testing.T, r truststore.PurposeLister) *keyuse.Verifier {
	t.Helper()
	v, err := keyuse.NewVerifier(r)
	require.NoError(t, err)
	return v
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// authority is a certificate with its key: a maker's root, or a card's
// attestation certificate.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newMaker(t *testing.T, name string) *authority {
	t.Helper()
	key := newKey(t)
	template := caTemplate(name)
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return &authority{cert: parseCert(t, der), key: key}
}

func caTemplate(name string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
}

func parseCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// issue signs template for publicKey with the authority's key.
func (a *authority) issue(t *testing.T, template *x509.Certificate, publicKey crypto.PublicKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, publicKey, a.key)
	require.NoError(t, err)
	return parseCert(t, der)
}

// newCard makes a card's own attestation certificate, which signs the
// attestations of the card's slots.
func (a *authority) newCard(t *testing.T) *authority {
	t.Helper()
	key := newKey(t)
	return &authority{cert: a.issue(t, caTemplate("Test PIV Card"), key.Public()), key: key}
}

func slotTemplate(exts []pkix.Extension) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:    big.NewInt(2),
		Subject:         pkix.Name{CommonName: "Test PIV Attestation 9d"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(24 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: exts,
	}
}

// The extensions of a slot attestation, written here from the maker's
// published layout and not with pkg/pivcert, whose parser the package under
// test reads them with: Yubico, "PIV Attestation", section "Implementation",
// https://developers.yubico.com/PIV/Introduction/PIV_attestation.html, read
// on 2026-12-29. No attestation of a real card is kept in the repository; the
// test that reads one from a card is TestYubiKeyPIV_AttestationShowsPINPolicy
// in pkg/backend/pkcs11.
var (
	oidSlotFirmware   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 3}
	oidSlotSerial     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 7}
	oidSlotPolicy     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 8}
	oidSlotFormFactor = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 9}
)

// The first byte of the policy extension, the PIN policy.
const (
	pinNever  = 0x01
	pinOnce   = 0x02
	pinAlways = 0x03
)

// deviceExtensions are the extensions that describe the card: the firmware
// version in three bytes, the serial number as an integer and the form factor
// in one byte.
func deviceExtensions() []pkix.Extension {
	return []pkix.Extension{
		{Id: oidSlotFirmware, Value: []byte{0x05, 0x04, 0x03}},                 // 5.4.3
		{Id: oidSlotSerial, Value: []byte{0x02, 0x04, 0x00, 0xbc, 0x61, 0x4e}}, // INTEGER 12345678
		{Id: oidSlotFormFactor, Value: []byte{0x03}},                           // USB-C keychain
	}
}

// slotExtensions are the extensions of a slot attestation with the given
// value of the policy extension: the PIN policy, then the touch policy.
func slotExtensions(policy ...byte) []pkix.Extension {
	return append(deviceExtensions(), pkix.Extension{Id: oidSlotPolicy, Value: policy})
}

// slotPolicy are the extensions of a slot attestation with the given PIN
// policy and the touch policy "never".
func slotPolicy(pin byte) []pkix.Extension {
	return slotExtensions(pin, 0x01)
}

// pivEvidence is the evidence of a slot key made on card.
func pivEvidence(t *testing.T, card *authority, publicKey crypto.PublicKey, exts []pkix.Extension) keyuse.Evidence {
	t.Helper()
	return keyuse.Evidence{
		Format:    keyuse.FormatPIV,
		Statement: card.issue(t, slotTemplate(exts), publicKey).Raw,
		Chain:     [][]byte{card.cert.Raw},
	}
}

// verifyingBackend makes the credential keys of an authenticator that
// verifies its user inside the key operation, so its registrations carry the
// UV flag.
type verifyingBackend struct {
	keybackend.FIDO2KeyBackend
}

func (b verifyingBackend) Capabilities() keybackend.FIDO2KeyCapabilities {
	caps := b.FIDO2KeyBackend.Capabilities()
	caps.HandlesUserVerification = true
	return caps
}

func (b verifyingBackend) HandlesUserVerificationFor(xkms.BackendType) bool { return true }

func newAuthenticator(t *testing.T, userVerified bool) *authenticator.Authenticator {
	t.Helper()
	config := &authenticator.Config{
		UserPresenceHandler:    authenticator.NewAutoGrantHandler(),
		Storage:                authenticator.NewMemoryStorage(),
		SupportedAlgorithms:    []int{authenticator.COSEAlgES256},
		MaxCredentials:         100,
		MaxResidentCredentials: 25,
		PINMinLength:           4,
		PINMaxRetries:          8,
		AttestationFormat:      "packed",
	}
	if userVerified {
		software, err := xkms.NewSoftwareBackend(&xkms.SoftwareBackendConfig{KeyStorage: xkms.NewStorageMemory()})
		require.NoError(t, err)
		t.Cleanup(func() { _ = software.Close() })
		config.KeyBackend = verifyingBackend{keybackend.NewBackendAdapter(software, xkms.BackendTypeSoftware)}
	}
	auth, err := authenticator.NewAuthenticator(config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = auth.Close() })
	return auth
}

// provision gives the authenticator an attestation key its maker certified.
func (a *authority) provision(t *testing.T, auth *authenticator.Authenticator) {
	t.Helper()
	require.NoError(t, auth.GetKeyManager().InitializeSOPIN("securepin123"))

	key := newKey(t)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	buffer, err := secure.NewBufferFromBytes(pkcs8)
	require.NoError(t, err)
	defer buffer.Destroy()
	require.NoError(t, auth.GetKeyManager().WrapAttestationKey(buffer))

	aaguid := auth.AAGUID()
	leaf := a.issue(t, authenticatorTemplate(t, aaguid[:]), key.Public())
	require.NoError(t, auth.InstallAttestationCertificate(leaf.Raw, nil))
}

// authenticatorTemplate is an attestation certificate as WebAuthn's packed
// format asks for it.
func authenticatorTemplate(t *testing.T, aaguid []byte) *x509.Certificate {
	t.Helper()
	extension, err := keybackend.MarshalAAGUIDExtensionValue(aaguid)
	require.NoError(t, err)
	return &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject: pkix.Name{
			Country:            []string{"US"},
			Organization:       []string{"Test Maker"},
			OrganizationalUnit: []string{keybackend.AttestationCertificateOU},
			CommonName:         "Test Authenticator",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		ExtraExtensions:       []pkix.Extension{{Id: keybackend.OIDFIDOGenCEAAGUID, Value: extension}},
	}
}

// registration is a WebAuthn registration taken apart, so that a test can
// change one part of it before it is encoded.
type registration struct {
	credentialID []byte
	rawID        []byte
	clientData   []byte
	format       string
	attStmt      map[string]any
	authData     []byte
}

func clientData(t *testing.T, ceremony string) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]string{
		"type":      ceremony,
		"challenge": base64.RawURLEncoding.EncodeToString([]byte("a challenge the vault does not know")),
		"origin":    "https://" + testRelyingParty,
	})
	require.NoError(t, err)
	return data
}

// register makes a credential on auth for testRelyingParty.
func register(t *testing.T, auth *authenticator.Authenticator, client []byte) registration {
	t.Helper()
	hash := sha256.Sum256(client)
	resp, err := auth.MakeCredential(
		hash[:],
		authenticator.RelyingParty{ID: testRelyingParty, Name: "Vault"},
		authenticator.User{ID: []byte("user-1"), Name: "user"},
		[]authenticator.PublicKeyCredentialParam{{Type: "public-key", Alg: authenticator.COSEAlgES256}},
		nil,
	)
	require.NoError(t, err)
	id := attestedCredentialID(t, resp.AuthData)
	return registration{
		credentialID: id,
		rawID:        id,
		clientData:   client,
		format:       resp.Fmt,
		attStmt:      resp.AttStmt,
		authData:     resp.AuthData,
	}
}

// Offsets into the authenticator data of a registration (WebAuthn, section
// 6.1): the RP ID hash, the flags, the counter, the AAGUID and the length of
// the credential ID.
const (
	flagsOffset        = 32
	credentialIDLength = flagsOffset + 1 + 4 + 16
	flagUserVerified   = 0x04
)

func attestedCredentialID(t *testing.T, authData []byte) []byte {
	t.Helper()
	require.Greater(t, len(authData), credentialIDLength+2)
	length := int(authData[credentialIDLength])<<8 | int(authData[credentialIDLength+1])
	start := credentialIDLength + 2
	require.GreaterOrEqual(t, len(authData), start+length)
	return append([]byte(nil), authData[start:start+length]...)
}

func (r registration) evidence(t *testing.T) keyuse.Evidence {
	t.Helper()
	object, err := cbor.Marshal(map[string]any{"fmt": r.format, "attStmt": r.attStmt, "authData": r.authData})
	require.NoError(t, err)
	encode := base64.RawURLEncoding.EncodeToString
	statement, err := json.Marshal(map[string]any{
		"id":    encode(r.rawID),
		"rawId": encode(r.rawID),
		"type":  "public-key",
		"response": map[string]string{
			"attestationObject": encode(object),
			"clientDataJSON":    encode(r.clientData),
		},
	})
	require.NoError(t, err)
	return keyuse.Evidence{Format: keyuse.FormatWebAuthn, Statement: statement}
}

func (r registration) enrolled() keyuse.EnrolledKey {
	return keyuse.EnrolledKey{CredentialID: r.credentialID, RelyingParty: testRelyingParty}
}

// signPacked replaces the statement with a packed one that key signed.
// A nil chain makes it a self-attestation.
func (r registration) signPacked(t *testing.T, key *ecdsa.PrivateKey, x5c ...[]byte) registration {
	t.Helper()
	hash := sha256.Sum256(r.clientData)
	digest := sha256.Sum256(append(append([]byte(nil), r.authData...), hash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	r.format = "packed"
	r.attStmt = map[string]any{"alg": authenticator.COSEAlgES256, "sig": signature}
	if len(x5c) > 0 {
		r.attStmt["x5c"] = x5c
	}
	return r
}

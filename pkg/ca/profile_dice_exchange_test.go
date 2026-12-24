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

package ca_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/securityevent"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func exchangeKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// exchangeCert signs subject's certificate with signer under parent; a nil
// parent makes it self-signed.
func exchangeCert(t *testing.T, name string, isCA bool, subject *ecdsa.PrivateKey, parent *x509.Certificate, signer *ecdsa.PrivateKey, extensions ...pkix.Extension) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: isCA,
		IsCA:                  isCA,
		ExtraExtensions:       extensions,
	}
	if isCA {
		template.KeyUsage = x509.KeyUsageCertSign
	}
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, subject.Public(), signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// exchangeMeasurements is the measurements claim (273) a device's firmware
// emits: one CoSWID evidence entry naming the image and its SHA-256 digest.
const exchangeMeasurements = "81821901025855a500505eec7874aaa557fdaaaef3f9fe0ccfb4016561672d667702a2181f62616718210103a111a20782015820ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad1818636170700c00"

// exchangeCBOR encodes v under core deterministic encoding.
func exchangeCBOR(t *testing.T, v any) []byte {
	t.Helper()
	mode, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	encoded, err := mode.Marshal(v)
	require.NoError(t, err)
	return encoded
}

// exchangeClaimsV1 is the encoded version-1 claims set of the
// dice-device-identity row (docs/SPEC.md): nonce (10), ueid (256) and
// measurements (273). Each change is applied to the set before it is
// encoded, so a malformed set differs from a good one by that change alone.
func exchangeClaimsV1(t *testing.T, nonce []byte, changes ...func(other map[int64][]byte)) []byte {
	t.Helper()
	measurements, err := hex.DecodeString(exchangeMeasurements)
	require.NoError(t, err)
	other := map[int64][]byte{
		dice.ClaimUeid:         exchangeCBOR(t, []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}),
		dice.ClaimMeasurements: measurements,
	}
	for _, change := range changes {
		change(other)
	}
	encoded, err := dice.MarshalClaimsSet(&dice.ClaimsSet{Nonce: nonce, Other: other})
	require.NoError(t, err)
	return encoded
}

// exchangeSecurityEventDigest is the Detached Submodule Digest, SHA-256, of
// the encoded empty security-event record.
func exchangeSecurityEventDigest(t *testing.T) []byte {
	t.Helper()
	record, err := securityevent.Encode(securityevent.Record{})
	require.NoError(t, err)
	digest, err := securityevent.DetachedDigest(record, securityevent.AlgSHA256)
	require.NoError(t, err)
	return digest
}

// exchangeClaimsV2 is exchangeClaimsV1 with the version-2 claims of the
// dice-claims-set-v2 row: eat_profile (265) and submods (266).
func exchangeClaimsV2(t *testing.T, nonce []byte, changes ...func(other map[int64][]byte)) []byte {
	t.Helper()
	version2 := func(other map[int64][]byte) {
		other[dice.ClaimEatProfile] = exchangeCBOR(t, dice.ProfileAliasClaimsSetV2)
		other[dice.ClaimSubmods] = exchangeCBOR(t, map[string]cbor.RawMessage{dice.SubmodSecurityEvent: exchangeSecurityEventDigest(t)})
	}
	return exchangeClaimsV1(t, nonce, append([]func(map[int64][]byte){version2}, changes...)...)
}

// exchangeClaimKeys are the claim keys of an encoded claims set.
func exchangeClaimKeys(t *testing.T, uccs []byte) []int64 {
	t.Helper()
	var claims map[int64]cbor.RawMessage
	require.NoError(t, cbor.Unmarshal(uccs, &claims))
	keys := make([]int64, 0, len(claims))
	for key := range claims {
		keys = append(keys, key)
	}
	return keys
}

// TestDICEIDevIDExchangeClaimsSets holds the exchange's good claims sets to
// the shapes docs/SPEC.md names, so the cases cut from them start from what
// a device sends.
func TestDICEIDevIDExchangeClaimsSets(t *testing.T) {
	nonce := []byte("a-fresh-verifier-nonce")
	assert.ElementsMatch(t, []int64{10, 256, 273}, exchangeClaimKeys(t, exchangeClaimsV1(t, nonce)))
	assert.ElementsMatch(t, []int64{10, 256, 265, 266, 273}, exchangeClaimKeys(t, exchangeClaimsV2(t, nonce)))
}

// TestDICEIDevIDExchange runs the exchange of docs/dice-device-identity/
// architecture.md for a CSR that carries its evidence, through the signing
// service with a real CA behind it. The service verifies the alias chain and
// its claims set, holds the nonce and binds the CSR key to the alias, and the
// "dice-idevid" profile issues. The test verifies nothing itself, so every
// refusal here is XKMSService.SignCSR's (docs/SPEC.md, dice-verification).
func TestDICEIDevIDExchange(t *testing.T) {
	issuer := newIssuingCA(t, rootOnlyConfig(t, "DICE IDevID Root CA"), nil)
	nonce := []byte("a-fresh-verifier-nonce")

	rootKey, deviceKey, aliasKey := exchangeKey(t), exchangeKey(t), exchangeKey(t)
	root := exchangeCert(t, "DICE Root", true, rootKey, nil, rootKey)
	deviceID := exchangeCert(t, "DICE DeviceID", true, deviceKey, root, rootKey)
	otherKey := exchangeKey(t)
	// An impostor under the DeviceID's name: an alias it signs names the
	// DeviceID certificate as its issuer and does not verify under its key.
	impostor := exchangeCert(t, "DICE DeviceID", true, otherKey, nil, otherKey)
	otherRoot := exchangeCert(t, "Another Root", true, otherKey, nil, otherKey)

	info := &dice.TcbInfo{
		Vendor: "Automate The Things",
		Model:  "AVR-DICE",
		FWIDs: []dice.FWID{{
			HashAlg: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1},
			Digest:  make([]byte, 32),
		}},
	}
	tcbInfo, err := dice.CreateTcbInfoExtension(info)
	require.NoError(t, err)

	claims := exchangeClaimsV1(t, nonce)

	// exchange is one signing request, good unless a case changes it. uccs is
	// the claims set's encoding, carried in a well-formed UccsEvidence wrapper
	// whatever it holds.
	type exchange struct {
		uccs        []byte
		aliasIssuer *x509.Certificate
		aliasSigner *ecdsa.PrivateKey
		csrKey      *ecdsa.PrivateKey
		trusted     *x509.Certificate
		nonce       []byte
		noUccs      bool
		unbound     bool
	}
	enroll := func(t *testing.T, change func(*exchange)) (*transport.SignCSRResponse, error) {
		t.Helper()
		e := exchange{uccs: claims, aliasIssuer: deviceID, aliasSigner: deviceKey, csrKey: aliasKey, trusted: root, nonce: nonce}
		change(&e)

		value, err := asn1.Marshal(struct{ Uccs []byte }{Uccs: e.uccs})
		require.NoError(t, err)
		extensions := []pkix.Extension{tcbInfo}
		if !e.noUccs {
			extensions = append(extensions, pkix.Extension{Id: dice.OIDUccsEvidence, Value: value})
		}
		alias := exchangeCert(t, "DICE Alias", false, aliasKey, e.aliasIssuer, e.aliasSigner, extensions...)
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:         pkix.Name{CommonName: "dice-device-1"},
			ExtraExtensions: []pkix.Extension{tcbInfo},
		}, e.csrKey)
		require.NoError(t, err)

		svc := exchangeService(t, issuer, e.trusted)
		svc.AllowUnboundAttestationFormats(e.unbound)
		return svc.SignCSR(
			auth.WithIdentity(context.Background(), &auth.Identity{Subject: "caller", TenantID: e2eTenant}),
			&transport.SignCSRRequest{
				CSRPEM:            pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
				Profile:           ca.ProfileNameDICEDeviceIdentity,
				AttestationFormat: attestation.FormatDICE,
				AttestationChain:  [][]byte{alias.Raw, deviceID.Raw},
				AttestationNonce:  e.nonce,
			})
	}

	for name, uccs := range map[string][]byte{
		"version-1": claims,
		"version-2": exchangeClaimsV2(t, nonce),
	} {
		t.Run("a valid chain with a "+name+" claims set is issued an IDevID carrying its evidence", func(t *testing.T) {
			resp, err := enroll(t, func(e *exchange) { e.uccs = uccs })
			require.NoError(t, err)
			require.NotNil(t, resp)
			block, _ := pem.Decode(resp.CertificatePEM)
			require.NotNil(t, block)
			cert, err := x509.ParseCertificate(block.Bytes)
			require.NoError(t, err)
			assert.True(t, aliasKey.PublicKey.Equal(cert.PublicKey), "the certificate carries the CSR key")
			got, err := dice.TcbInfoFromCertificate(cert)
			require.NoError(t, err)
			assert.Equal(t, info, got)
		})
	}

	// without is a version-2 claims set that lacks one claim.
	without := func(claim int64) func(*exchange) {
		return func(e *exchange) {
			e.uccs = exchangeClaimsV2(t, nonce, func(other map[int64][]byte) { delete(other, claim) })
		}
	}
	refused := []struct {
		name   string
		change func(*exchange)
		want   []error
	}{
		{"a wrong nonce", func(e *exchange) { e.nonce = []byte("another-verifier-nonce") }, []error{xkms.ErrAttestationStale, dice.ErrNonceMismatch}},
		{"no nonce", func(e *exchange) { e.nonce = nil }, []error{xkms.ErrAttestationStale, dice.ErrNonceRequired}},
		{"an alias another key signed", func(e *exchange) { e.aliasIssuer, e.aliasSigner = impostor, otherKey }, []error{xkms.ErrAttestationVerificationFailed, attestation.ErrInvalidChainSignature}},
		{"a chain to a root that is not trusted", func(e *exchange) { e.trusted = otherRoot }, []error{xkms.ErrAttestationVerificationFailed, attestation.ErrChainNotAnchored, dice.ErrChainVerificationFailed}},
		{"a leaf without a claims set", func(e *exchange) { e.noUccs = true }, []error{xkms.ErrAttestationVerificationFailed, dice.ErrUccsEvidenceNotFound}},
		{"a leaf without a claims set, unbound formats allowed,", func(e *exchange) { e.noUccs, e.unbound = true, true }, []error{xkms.ErrAttestationVerificationFailed, dice.ErrUccsEvidenceNotFound}},
		{"a truncated claims set", func(e *exchange) { e.uccs = claims[:len(claims)/2] }, []error{xkms.ErrAttestationVerificationFailed, dice.ErrMalformedClaimsSet}},
		{"a version-2 claims set without a ueid", without(dice.ClaimUeid), []error{xkms.ErrAttestationVerificationFailed, dice.ErrMalformedClaimsSet}},
		{"a version-2 claims set without measurements", without(dice.ClaimMeasurements), []error{xkms.ErrAttestationVerificationFailed, dice.ErrMalformedClaimsSet}},
		{"a version-2 claims set without submods", without(dice.ClaimSubmods), []error{xkms.ErrAttestationVerificationFailed, dice.ErrMalformedSubmods}},
		{"a version-2 claims set with an unknown submodule", func(e *exchange) {
			e.uccs = exchangeClaimsV2(t, nonce, func(other map[int64][]byte) {
				other[dice.ClaimSubmods] = exchangeCBOR(t, map[string]cbor.RawMessage{"another": exchangeSecurityEventDigest(t)})
			})
		}, []error{xkms.ErrAttestationVerificationFailed, dice.ErrUnknownSubmodule}},
		{"a CSR for another key", func(e *exchange) { e.csrKey = otherKey }, []error{xkms.ErrAttestationKeyNotBound}},
	}
	for _, tc := range refused {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			resp, err := enroll(t, tc.change)
			for _, want := range tc.want {
				assert.ErrorIs(t, err, want)
			}
			assert.Nil(t, resp)
		})
	}
}

// exchangeService is a signing service with a software backend that issues
// from issuer and anchors DICE evidence at trusted.
func exchangeService(t *testing.T, issuer ca.TrustedCA, trusted *x509.Certificate) *xkms.XKMSService {
	t.Helper()
	sw, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: sw, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	svc, err := xkms.NewService(&xkms.ServiceConfig{Backends: map[string]xkms.Backend{"software": backend}})
	require.NoError(t, err)
	signer, ok := issuer.(*ca.CA)
	require.True(t, ok, "the issuing CA is %T", issuer)
	svc.SetCA(signer)
	require.NoError(t, svc.SetAttestationVerifiers(map[string]*attestation.Verifier{
		attestation.FormatDICE: attestation.NewVerifier([]*x509.Certificate{trusted}),
	}))
	return svc
}

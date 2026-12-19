//go:build tpm_simulator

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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format/formattest"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/stretchr/testify/require"
)

// tpmConformanceFixture is two TPM identities (an AIK and the device key it
// certifies each) under one AIK issuer, anchored by that issuer. The
// simulator holds three loaded objects, so each piece of evidence recreates
// its identity's primaries, which are the same keys every time, and flushes
// them.
func tpmConformanceFixture(t *testing.T) formattest.Fixture {
	t.Helper()
	issuer := newAIKIssuer(t, "conformance AIK CA")
	sim := newSimulatedTPM(t)
	flush := func(keys ...*tpmKey) {
		for _, key := range keys {
			_, err := tpm2.FlushContext{FlushHandle: key.handle.Handle}.Execute(sim.tpm)
			require.NoError(t, err)
		}
	}
	flush(sim.ak, sim.device)

	identity := func(akLabel, deviceLabel string) func([]byte) ([]byte, error) {
		ak := sim.createKey(t, true, akLabel)
		flush(ak)
		aikDER := issuer.issue(t, ak.public, func(cert *x509.Certificate) {
			cert.ExtraExtensions = []pkix.Extension{aikSubjectAltName(t, "urn:conformance:"+akLabel)}
		})
		return func(nonce []byte) ([]byte, error) {
			extraData, err := TPMExtraData(coseES256, string(nonce))
			if err != nil {
				return nil, err
			}
			ak, device := sim.createKey(t, true, akLabel), sim.createKey(t, false, deviceLabel)
			defer flush(ak, device)
			certInfo, sig := sim.certify(t, ak, device, extraData)
			return EncodeAttestationRequest(tpmStatement(aikDER, certInfo, sig, device.pubArea))
		}
	}
	return formattest.Fixture{
		Evidence:        identity("aik", "device"),
		OtherDevice:     identity("aik-other", "device-other"),
		Device:          "urn:conformance:aik",
		OtherDeviceName: "urn:conformance:aik-other",
		Anchors:         anchoredTo(issuer),
		Untrusted:       anchoredTo(newAIKIssuer(t, "another AIK CA")),
	}
}

// TestTPMEntry_DeviceIsTheACMEDeviceIdentity: the tpm registry entry names
// the device by the identity ACME reads from the same evidence.
func TestTPMEntry_DeviceIsTheACMEDeviceIdentity(t *testing.T) {
	fixture := tpmConformanceFixture(t)
	formats, err := format.NewRegistry(Formats()...)
	require.NoError(t, err)
	entry, err := formats.Lookup(format.Name(FormatTPM))
	require.NoError(t, err)
	nonce := []byte("conformance-key-authorization")
	payload, err := fixture.Evidence(nonce)
	require.NoError(t, err)
	result, err := entry.Verifier.Verify(context.Background(), format.Evidence{Payload: payload, Nonce: nonce, Anchors: fixture.Anchors})
	require.NoError(t, err)
	verified, ok := result.Detail.(*VerifiedAttestation)
	require.True(t, ok)
	want, err := DeviceIdentityFromCertificate(FormatTPM, verified.Leaf)
	require.NoError(t, err)
	require.Equal(t, "urn:conformance:aik", want)
	require.Equal(t, want, result.Device, "the tpm entry and ACME name the device differently")
}

// TestTPMEntry_RefusesEvidenceThatNamesNoDevice: otherwise valid TPM evidence
// whose AIK certificate names no device unambiguously (no permanentIdentifier,
// or two) is refused by the registry entry itself, never a result without a
// device (#3425).
func TestTPMEntry_RefusesEvidenceThatNamesNoDevice(t *testing.T) {
	permanent := func(t *testing.T, id string) ca.OtherName {
		encoded, err := ca.MarshalPermanentIdentifier(id, nil)
		require.NoError(t, err)
		return ca.OtherName{TypeID: ca.OIDPermanentIdentifier, Value: encoded}
	}
	for _, tc := range []struct {
		name   string
		others func(t *testing.T) []ca.OtherName
	}{
		{"no permanentIdentifier", func(*testing.T) []ca.OtherName { return nil }},
		{"two permanentIdentifiers", func(t *testing.T) []ca.OtherName {
			return []ca.OtherName{permanent(t, "urn:conformance:one"), permanent(t, "urn:conformance:two")}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := newAIKIssuer(t, "identity AIK CA")
			sim := newSimulatedTPM(t)
			tpmName := pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: certstore.OIDTCGAttributeTPMManufacturer, Value: "id:53494D00"},
				{Type: certstore.OIDTCGAttributeTPMModel, Value: "SIM"},
				{Type: certstore.OIDTCGAttributeTPMVersion, Value: "id:00020000"},
			}}
			san, err := ca.BuildSubjectAltName(pkix.Name{}, nil, nil, nil, nil, tc.others(t), []pkix.Name{tpmName})
			require.NoError(t, err)
			san.Critical = true
			aikDER := issuer.issue(t, sim.ak.public, func(cert *x509.Certificate) {
				cert.ExtraExtensions = []pkix.Extension{san}
			})
			nonce := "identity-key-authorization"
			extraData, err := TPMExtraData(coseES256, nonce)
			require.NoError(t, err)
			certInfo, sig := sim.certify(t, sim.ak, sim.device, extraData)
			payload, err := EncodeAttestationRequest(tpmStatement(aikDER, certInfo, sig, sim.device.pubArea))
			require.NoError(t, err)

			formats, err := format.NewRegistry(Formats()...)
			require.NoError(t, err)
			entry, err := formats.Lookup(format.Name(FormatTPM))
			require.NoError(t, err)
			result, err := entry.Verifier.Verify(context.Background(), format.Evidence{Payload: payload, Nonce: []byte(nonce), Anchors: anchoredTo(issuer)})
			require.ErrorIs(t, err, ErrDeviceIdentityUnavailable)
			require.Nil(t, result)
		})
	}
}

// diceAlias is an alias certificate signed by key, stating ueid and echoing
// DICENonce(nonce).
func diceAlias(t *testing.T, key *ecdsa.PrivateKey, ueid, nonce []byte) []byte {
	t.Helper()
	info := &dice.TcbInfo{
		Vendor: "Automate The Things", Model: "AVR-DICE", Version: "1.0.0",
		FWIDs: []dice.FWID{{HashAlg: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Digest: make([]byte, 32)}},
	}
	tcb, err := dice.CreateTcbInfoExtension(info)
	require.NoError(t, err)
	ueidExt, err := dice.CreateUeidExtension(ueid)
	require.NoError(t, err)
	uccs, err := dice.CreateUccsEvidenceExtension(&dice.ClaimsSet{Nonce: DICENonce(string(nonce))})
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		Subject:         pkix.Name{CommonName: "Conformance DICE Alias"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{tcb, ueidExt, uccs},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return der
}

// diceConformanceFixture is two provisioned DICE devices, each with its own
// UEID and key, anchored by the device registry's records of both; the
// untrusted registry records another key for each.
func diceConformanceFixture(t *testing.T) formattest.Fixture {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	}
	otherUeid := append([]byte{}, diceUeid...)
	otherUeid[len(otherUeid)-1] ^= 0xff
	device, other, stranger := newKey(), newKey(), newKey()
	evidence := func(key *ecdsa.PrivateKey, ueid []byte) func([]byte) ([]byte, error) {
		return func(nonce []byte) ([]byte, error) {
			return EncodeAttestationRequest(diceLeafObject(diceAlias(t, key, ueid, nonce)))
		}
	}
	provisioned := func(byUeid map[string]*ecdsa.PrivateKey) *TrustAnchorVerifier {
		devices := testRegistry{}
		for ueid, key := range byUeid {
			devices[hex.EncodeToString([]byte(ueid))] = &ProvisionedDevice{DeviceIDKey: spkiOf(t, key)}
		}
		return registryVerifier(t, TrustAnchors{Devices: devices})
	}
	return formattest.Fixture{
		Evidence:        evidence(device, diceUeid),
		OtherDevice:     evidence(other, otherUeid),
		Device:          hex.EncodeToString(diceUeid),
		OtherDeviceName: hex.EncodeToString(otherUeid),
		Anchors:         provisioned(map[string]*ecdsa.PrivateKey{string(diceUeid): device, string(otherUeid): other}),
		Untrusted:       provisioned(map[string]*ecdsa.PrivateKey{string(diceUeid): stranger, string(otherUeid): stranger}),
	}
}

// ConformanceFixtures are the conformance fixtures of this package's
// formats, by name, for the conformance test over the server's start-up
// registry (conformance_startup_simulator_test.go).
var ConformanceFixtures = map[format.Name]func(*testing.T) formattest.Fixture{
	format.Name(FormatTPM):  tpmConformanceFixture,
	format.Name(FormatDICE): diceConformanceFixture,
}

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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format/formattest"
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
		aikDER := issuer.issue(t, ak.public, nil)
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
		Evidence:    identity("aik", "device"),
		OtherDevice: identity("aik-other", "device-other"),
		Anchors:     anchoredTo(issuer),
		Untrusted:   anchoredTo(newAIKIssuer(t, "another AIK CA")),
	}
}

// diceAlias is an alias certificate signed by key, echoing DICENonce(nonce).
func diceAlias(t *testing.T, key *ecdsa.PrivateKey, nonce []byte) []byte {
	t.Helper()
	info := &dice.TcbInfo{
		Vendor: "Automate The Things", Model: "AVR-DICE", Version: "1.0.0",
		FWIDs: []dice.FWID{{HashAlg: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Digest: make([]byte, 32)}},
	}
	tcb, err := dice.CreateTcbInfoExtension(info)
	require.NoError(t, err)
	uccs, err := dice.CreateUccsEvidenceExtension(&dice.ClaimsSet{Nonce: DICENonce(string(nonce))})
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		Subject:         pkix.Name{CommonName: "Conformance DICE Alias"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{tcb, ueidExtension(t), uccs},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return der
}

// diceConformanceFixture is a provisioned DICE device and another with the
// same UEID and its own key, anchored by the device registry's record.
func diceConformanceFixture(t *testing.T) formattest.Fixture {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	}
	device, other, stranger := newKey(), newKey(), newKey()
	evidence := func(key *ecdsa.PrivateKey) func([]byte) ([]byte, error) {
		return func(nonce []byte) ([]byte, error) {
			return EncodeAttestationRequest(diceLeafObject(diceAlias(t, key, nonce)))
		}
	}
	return formattest.Fixture{
		Evidence:    evidence(device),
		OtherDevice: evidence(other),
		Anchors:     provisionedFor(t, device),
		Untrusted:   provisionedFor(t, stranger),
	}
}

// Every format this package registers runs the conformance test.
func TestFormats_RunConformance(t *testing.T) {
	fixtures := map[format.Name]func(*testing.T) formattest.Fixture{
		format.Name(FormatTPM):  tpmConformanceFixture,
		format.Name(FormatDICE): diceConformanceFixture,
	}
	reg, err := format.NewRegistry(Formats()...)
	require.NoError(t, err)
	for _, entry := range reg.Entries() {
		t.Run(string(entry.Name), func(t *testing.T) {
			fixture, ok := fixtures[entry.Name]
			require.True(t, ok, "format %q has no conformance fixture", entry.Name)
			formattest.Run(t, entry, fixture(t))
		})
	}
	formattest.RequireEvery(t, reg)
}

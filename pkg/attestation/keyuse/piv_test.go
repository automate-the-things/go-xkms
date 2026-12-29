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
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/keyuse"
)

func TestPIV_PINPolicy(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	card := maker.newCard(t)
	v := newVerifier(t, makerRoots(maker.cert))

	for _, tc := range []struct {
		name string
		exts []pkix.Extension
		want bool
	}{
		{"never", slotPolicy(pinNever), false},
		{"once", slotPolicy(pinOnce), true},
		{"always", slotPolicy(pinAlways), true},
		{"absent", deviceExtensions(), false},
		{"unreadable", slotExtensions(0x04, 0x02, 0x03, 0x02), false},
		{"unknown value", slotPolicy(0x09), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := newKey(t)
			got, err := v.Verify(t.Context(), pivEvidence(t, card, key.Public(), tc.exts), keyuse.EnrolledKey{PublicKey: key.Public()})
			require.NoError(t, err)
			require.Equal(t, keyuse.FormatPIV, got.Format)
			require.Equal(t, tc.want, got.NeedsPIN)
		})
	}
}

// TestPIV_OtherCertificateRefused: a maker's root also signs certificates
// that are no slot attestation, and none of them says anything of a slot.
func TestPIV_OtherCertificateRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	v := newVerifier(t, makerRoots(maker.cert))
	key := newKey(t)

	for name, template := range map[string]*x509.Certificate{
		"no extension":               slotTemplate(nil),
		"a passkey authenticator":    authenticatorTemplate(t, make([]byte, 16)),
		"a policy without a card":    slotTemplate([]pkix.Extension{{Id: oidSlotPolicy, Value: []byte{pinAlways, 0x01}}}),
		"firmware of another length": slotTemplate([]pkix.Extension{{Id: oidSlotFirmware, Value: []byte{0x05, 0x04}}, {Id: oidSlotPolicy, Value: []byte{pinAlways, 0x01}}}),
	} {
		t.Run(name, func(t *testing.T) {
			ev := keyuse.Evidence{Format: keyuse.FormatPIV, Statement: maker.issue(t, template, key.Public()).Raw}
			got, err := v.Verify(t.Context(), ev, keyuse.EnrolledKey{PublicKey: key.Public()})
			require.ErrorIs(t, err, keyuse.ErrStatement)
			require.Nil(t, got)
		})
	}
}

func TestPIV_OtherKeyRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	card := maker.newCard(t)
	v := newVerifier(t, makerRoots(maker.cert))
	ev := pivEvidence(t, card, newKey(t).Public(), slotPolicy(pinAlways))

	for name, enrolled := range map[string]keyuse.EnrolledKey{
		"another key": {PublicKey: newKey(t).Public()},
		"no key":      {},
		"a passkey":   {CredentialID: []byte("credential"), RelyingParty: testRelyingParty},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := v.Verify(t.Context(), ev, enrolled)
			require.ErrorIs(t, err, keyuse.ErrOtherKey)
			require.Nil(t, got)
		})
	}
}

// TestPIV_HostMadeStatementRefused has the host write a statement that says
// "always" and sign it with a slot's key, which the maker's root reaches
// through the slot's genuine attestation.
func TestPIV_HostMadeStatementRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	card := maker.newCard(t)
	v := newVerifier(t, makerRoots(maker.cert))

	slotKey := newKey(t)
	slot := &authority{
		cert: card.issue(t, slotTemplate(slotPolicy(pinNever)), slotKey.Public()),
		key:  slotKey,
	}
	softwareKey := newKey(t)
	ev := pivEvidence(t, slot, softwareKey.Public(), slotPolicy(pinAlways))
	ev.Chain = append(ev.Chain, card.cert.Raw)

	_, err := v.Verify(t.Context(), ev, keyuse.EnrolledKey{PublicKey: softwareKey.Public()})
	require.ErrorIs(t, err, keyuse.ErrUntrustedMaker)
}

func TestPIV_MalformedRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	card := maker.newCard(t)
	v := newVerifier(t, makerRoots(maker.cert))
	key := newKey(t)
	good := pivEvidence(t, card, key.Public(), slotPolicy(pinAlways))

	for name, ev := range map[string]keyuse.Evidence{
		"no statement":           {Format: keyuse.FormatPIV, Chain: good.Chain},
		"statement not a cert":   {Format: keyuse.FormatPIV, Statement: []byte("not a certificate"), Chain: good.Chain},
		"chain entry not a cert": {Format: keyuse.FormatPIV, Statement: good.Statement, Chain: [][]byte{[]byte("not a certificate")}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(t.Context(), ev, keyuse.EnrolledKey{PublicKey: key.Public()})
			require.ErrorIs(t, err, keyuse.ErrStatement)
		})
	}
}

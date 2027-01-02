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
	"crypto/x509/pkix"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/keyuse"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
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
		{"never", slotExtensions(t, pivcert.PINPolicyNever), false},
		{"once", slotExtensions(t, pivcert.PINPolicyOnce), true},
		{"always", slotExtensions(t, pivcert.PINPolicyAlways), true},
		{"absent", nil, false},
		{"unreadable", []pkix.Extension{{Id: pivcert.OIDPINTouchPolicy, Value: []byte{0x04, 0x02, 0x03, 0x02}}}, false},
		{"unknown value", []pkix.Extension{{Id: pivcert.OIDPINTouchPolicy, Value: []byte{0x09, 0x01}}}, false},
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

func TestPIV_OtherKeyRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	card := maker.newCard(t)
	v := newVerifier(t, makerRoots(maker.cert))
	ev := pivEvidence(t, card, newKey(t).Public(), slotExtensions(t, pivcert.PINPolicyAlways))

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
		cert: card.issue(t, slotTemplate(slotExtensions(t, pivcert.PINPolicyNever)), slotKey.Public()),
		key:  slotKey,
	}
	softwareKey := newKey(t)
	ev := pivEvidence(t, slot, softwareKey.Public(), slotExtensions(t, pivcert.PINPolicyAlways))
	ev.Chain = append(ev.Chain, card.cert.Raw)

	_, err := v.Verify(t.Context(), ev, keyuse.EnrolledKey{PublicKey: softwareKey.Public()})
	require.ErrorIs(t, err, keyuse.ErrUntrustedMaker)
}

func TestPIV_MalformedRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	card := maker.newCard(t)
	v := newVerifier(t, makerRoots(maker.cert))
	key := newKey(t)
	good := pivEvidence(t, card, key.Public(), slotExtensions(t, pivcert.PINPolicyAlways))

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

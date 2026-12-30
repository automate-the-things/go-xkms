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
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/keyuse"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
)

func TestWebAuthn_UserVerification(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	v := newVerifier(t, makerRoots(maker.cert))

	for _, tc := range []struct {
		name string
		set  bool
	}{
		{"set", true},
		{"not set", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := newAuthenticator(t, tc.set)
			maker.provision(t, auth)
			reg := register(t, auth, clientData(t, "webauthn.create"))
			require.Equal(t, "packed", reg.format)

			got, err := v.Verify(t.Context(), reg.evidence(t), reg.enrolled())
			require.NoError(t, err)
			require.Equal(t, keyuse.FormatWebAuthn, got.Format)
			require.Equal(t, tc.set, got.NeedsPIN)
		})
	}

	t.Run("set by the host", func(t *testing.T) {
		auth := newAuthenticator(t, false)
		maker.provision(t, auth)
		reg := register(t, auth, clientData(t, "webauthn.create"))
		reg.authData = bytes.Clone(reg.authData)
		reg.authData[flagsOffset] |= flagUserVerified

		_, err := v.Verify(t.Context(), reg.evidence(t), reg.enrolled())
		require.ErrorIs(t, err, keyuse.ErrStatement)
	})
}

func TestWebAuthn_SelfAndNoneRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	v := newVerifier(t, makerRoots(maker.cert))

	// An authenticator without an attestation key registers with "none".
	reg := register(t, newAuthenticator(t, true), clientData(t, "webauthn.create"))
	require.Equal(t, "none", reg.format)

	other := func(format string) registration {
		r := reg
		r.format = format
		r.attStmt = map[string]any{"sig": []byte{1}, "x5c": [][]byte{maker.cert.Raw}}
		return r
	}
	empty := reg.signPacked(t, newKey(t))
	empty.attStmt["x5c"] = [][]byte{}

	for name, r := range map[string]registration{
		"none":        reg,
		"self":        reg.signPacked(t, newKey(t)),
		"empty x5c":   empty,
		"fido-u2f":    other("fido-u2f"),
		"tpm":         other("tpm"),
		"android-key": other("android-key"),
		"apple":       other("apple"),
		"unknown":     other("made-up"),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := v.Verify(t.Context(), r.evidence(t), r.enrolled())
			require.ErrorIs(t, err, keyuse.ErrNoMaker)
			require.Nil(t, got)
		})
	}
}

func TestWebAuthn_OtherCredentialOrRelyingPartyRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	v := newVerifier(t, makerRoots(maker.cert))
	auth := newAuthenticator(t, true)
	maker.provision(t, auth)
	reg := register(t, auth, clientData(t, "webauthn.create"))
	ev := reg.evidence(t)

	for name, enrolled := range map[string]keyuse.EnrolledKey{
		"another credential":    {CredentialID: []byte("another credential"), RelyingParty: testRelyingParty},
		"another relying party": {CredentialID: reg.credentialID, RelyingParty: "other.example.com"},
		"no credential":         {RelyingParty: testRelyingParty},
		"no relying party":      {CredentialID: reg.credentialID},
		"a card's key":          {PublicKey: newKey(t).Public()},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := v.Verify(t.Context(), ev, enrolled)
			require.ErrorIs(t, err, keyuse.ErrOtherKey)
			require.Nil(t, got)
		})
	}

	// The document names the enrolled credential, and the authenticator
	// signed for another one.
	t.Run("the document names another credential than the statement", func(t *testing.T) {
		renamed := reg
		renamed.rawID = []byte("the enrolled credential")
		_, err := v.Verify(t.Context(), renamed.evidence(t),
			keyuse.EnrolledKey{CredentialID: renamed.rawID, RelyingParty: testRelyingParty})
		require.ErrorIs(t, err, keyuse.ErrOtherKey)

		_, err = v.Verify(t.Context(), renamed.evidence(t), reg.enrolled())
		require.ErrorIs(t, err, keyuse.ErrOtherKey)
	})
}

// TestWebAuthn_CardKeyIsNoAuthenticator has the host compose authenticator
// data and sign it with the key of a PIV slot. The same maker's root reaches
// the slot's attestation certificate, but the maker did not certify that key
// to attest authenticators.
func TestWebAuthn_CardKeyIsNoAuthenticator(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	card := maker.newCard(t)
	v := newVerifier(t, makerRoots(maker.cert))

	slotKey := newKey(t)
	slot := card.issue(t, slotTemplate(slotExtensions(t, pivcert.PINPolicyNever)), slotKey.Public())
	reg := register(t, newAuthenticator(t, true), clientData(t, "webauthn.create")).
		signPacked(t, slotKey, slot.Raw, card.cert.Raw)

	_, err := v.Verify(t.Context(), reg.evidence(t), reg.enrolled())
	require.ErrorIs(t, err, keyuse.ErrStatement)
}

func TestWebAuthn_MalformedRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	v := newVerifier(t, makerRoots(maker.cert))
	auth := newAuthenticator(t, true)
	maker.provision(t, auth)

	reg := register(t, auth, clientData(t, "webauthn.create"))
	badChain := reg.evidence(t)
	badChain.Chain = [][]byte{[]byte("not a certificate")}
	otherClientData := reg
	otherClientData.clientData = append(bytes.Clone(reg.clientData), ' ')
	assertion := register(t, auth, clientData(t, "webauthn.get"))

	for name, tc := range map[string]struct {
		ev       keyuse.Evidence
		enrolled keyuse.EnrolledKey
	}{
		"no statement":           {keyuse.Evidence{Format: keyuse.FormatWebAuthn}, reg.enrolled()},
		"not a document":         {keyuse.Evidence{Format: keyuse.FormatWebAuthn, Statement: []byte("{}")}, reg.enrolled()},
		"chain entry not a cert": {badChain, reg.enrolled()},
		"client data not signed": {otherClientData.evidence(t), reg.enrolled()},
		"not a registration":     {assertion.evidence(t), assertion.enrolled()},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(t.Context(), tc.ev, tc.enrolled)
			require.ErrorIs(t, err, keyuse.ErrStatement)
		})
	}
}

// TestWebAuthn_CertificateListOfAnotherShapeRefused asserts the message too:
// a list or an entry of another type must not be read as an empty one.
func TestWebAuthn_CertificateListOfAnotherShapeRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	v := newVerifier(t, makerRoots(maker.cert))
	reg := register(t, newAuthenticator(t, true), clientData(t, "webauthn.create"))

	for name, tc := range map[string]struct {
		x5c  any
		want string
	}{
		"not a list":               {maker.cert.Raw, "x5c is not a list"},
		"entry not a byte string":  {[]any{"text"}, "x5c entry 0 is not a byte string"},
		"second entry of the list": {[]any{maker.cert.Raw, 1}, "x5c entry 1 is not a byte string"},
	} {
		t.Run(name, func(t *testing.T) {
			r := reg.signPacked(t, newKey(t))
			r.attStmt["x5c"] = tc.x5c

			got, err := v.Verify(t.Context(), r.evidence(t), r.enrolled())
			require.ErrorIs(t, err, keyuse.ErrStatement)
			require.ErrorContains(t, err, tc.want)
			require.Nil(t, got)
		})
	}
}

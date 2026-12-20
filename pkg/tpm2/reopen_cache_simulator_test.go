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

//go:build tpm_simulator
// +build tpm_simulator

package tpm2

import (
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/require"
)

// reconnect installs the simulator's transport again, as Open does when it
// reconnects to the same provisioned TPM: the transport is replaced and
// what was cached from the old one is dropped.
func reconnect(h *simHarness) {
	h.TPM.installTransport(h.TPM.transport, h.TPM.simulator, h.TPM.conn, h.TPM.device)
}

// TestReopen_AttestationResolvesTheIAK: after a reconnect to the same
// provisioned TPM, Quote and CertifyKey resolve the IAK themselves rather
// than report it absent until another caller warms the cache (#3348).
func TestReopen_AttestationResolvesTheIAK(t *testing.T) {
	h := newSimHarness(t, nil)
	require.NotNil(t, h.TPM.iakAttrs)

	reconnect(h)
	require.Nil(t, h.TPM.iakAttrs, "a reconnect drops the cached IAK")
	quote, err := h.TPM.Quote([]uint{0}, []byte("reopen-quote-nonce"))
	require.NoError(t, err, "Quote right after a reconnect")
	require.NotEmpty(t, quote.Signature)

	reconnect(h)
	srkAttrs, err := h.TPM.SSRKAttributes()
	require.NoError(t, err)
	result, err := h.TPM.CertifyKey(srkAttrs, []byte("reopen-certify-nonce"), h.Backend)
	require.NoError(t, err, "CertifyKey right after a reconnect")
	require.NotNil(t, result)
}

// TestReopen_RebindsThePlatformKeyStore: a TPM reopened onto one holding a
// different SRK at the configured handle does not take back the attached
// store's SRK of the old TPM: PlatformSRKAttributes names the SRK the TPM
// now holds, and the store's auth is no longer confirmed (#3348).
func TestReopen_RebindsThePlatformKeyStore(t *testing.T) {
	h := newEnrollHarness(t)
	attached := newPlatformKeyStore(t, h)
	require.NoError(t, attached.EnrollPlatformSRK("", "operator-pin-old"))
	h.TPM.SetPlatformKeyStore(attached)
	before, err := h.TPM.PlatformSRKAttributes()
	require.NoError(t, err)
	oldName := append([]byte(nil), before.TPMAttributes.Name.Buffer...)

	// The TPM now holds a different SRK at the same handle, as a different
	// TPM reached on the new transport would.
	srkHandle := tpm2.TPMHandle(h.TPM.config.PlatformSRK.SRKHandle)
	replaceSRK(t, h, srkHandle)
	newName, _, err := h.TPM.ReadHandle(srkHandle)
	require.NoError(t, err)
	require.NotEqual(t, oldName, newName.Buffer, "precondition: a different SRK at the handle")

	reconnect(h)
	after, err := h.TPM.PlatformSRKAttributes()
	require.NoError(t, err)
	require.Equal(t, newName.Buffer, after.TPMAttributes.Name.Buffer,
		"PlatformSRKAttributes restored the old TPM's SRK name from the attached store")
	require.False(t, attached.IsAuthReady(), "the old SRK's auth is not confirmed for the new one")
}

// replaceSRK evicts the persistent object at handle and persists there a
// storage primary of another template, so the handle names a different SRK.
func replaceSRK(t *testing.T, h *simHarness, handle tpm2.TPMHandle) {
	t.Helper()
	tr := h.TPM.transport
	name, _, err := h.TPM.ReadHandle(handle)
	require.NoError(t, err)
	_, err = tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: handle, Name: name},
		PersistentHandle: handle,
	}.Execute(tr)
	require.NoError(t, err)

	primary, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(tr)
	require.NoError(t, err)
	defer h.TPM.Flush(primary.ObjectHandle)
	_, err = tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name},
		PersistentHandle: handle,
	}.Execute(tr)
	require.NoError(t, err)
}

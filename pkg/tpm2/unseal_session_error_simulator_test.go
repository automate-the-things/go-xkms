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

package tpm2

import (
	"context"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// unknownPCRBank is a PCR bank name ParsePCRBankAlgID does not recognize.
const unknownPCRBank = "not-a-real-bank"

// requireKeySessionFailure seals an object to the platform policy with a
// password, so its key session is platformPolicySession's password branch,
// and proves unseal returns the error of a key session that fails: before the
// TPM is asked for a session, and after the session was started. Neither may
// panic, yield the secret or leave a session open in the TPM.
func requireKeySessionFailure(
	t *testing.T,
	unseal func(h *simHarness, keyAttrs *types.KeyAttributes, sealed *tpm2.CreateResponse) ([]byte, error)) {
	t.Helper()

	tests := []struct {
		name   string
		bank   string
		failCC tpm2.TPMCC
	}{
		{name: "unknown PCR bank", bank: unknownPCRBank},
		{name: "PolicyAuthValue fails in the started session", failCC: tpm2.TPMCCPolicyAuthValue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newSimHarness(t, nil)
			keyAttrs := sealedKeyAttrs(t, h, "key-session-error", true, mustPassword(t, []byte("object-password")))
			require.NotEqual(t, types.TPMPolicyPlatform, keyAttrs.Parent.TPMPolicy,
				"precondition: the parent session must not be the one that fails")
			keyAttrs.SealData = types.NewSealData([]byte("sealed-secret"))
			sealed, err := h.TPM.SealKey(keyAttrs, h.Backend, true)
			require.NoError(t, err)

			faulty := &createFaultyTransport{inner: h.TPM.transport, failCC: tt.failCC}
			h.TPM.transport = faulty
			if tt.bank != "" {
				h.TPM.config.PlatformPCRBank = tt.bank
			}
			loadedBefore := loadedSessionCount(t, faulty.inner)
			savedBefore := savedSessionCount(t, faulty.inner)

			var secret []byte
			require.NotPanics(t, func() { secret, err = unseal(h, keyAttrs, sealed) })
			require.ErrorIs(t, err, ErrPlatformPolicySession)
			require.Empty(t, secret)
			require.Equal(t, tt.failCC != 0, faulty.failCount > 0, "the injected fault must be the one reported")

			require.Equal(t, loadedBefore, loadedSessionCount(t, faulty.inner), "no loaded session may be left open")
			require.Equal(t, savedBefore, savedSessionCount(t, faulty.inner), "no saved session may be left open")
		})
	}
}

// TestUnsealKeyInternal_KeySessionError proves the unseal of a stored object
// returns the error of a key session that fails.
func TestUnsealKeyInternal_KeySessionError(t *testing.T) {
	requireKeySessionFailure(t, func(h *simHarness, keyAttrs *types.KeyAttributes, _ *tpm2.CreateResponse) ([]byte, error) {
		return h.TPM.unsealKeyInternal(keyAttrs, h.Backend)
	})
}

// TestUnsealFromBlobs_KeySessionError proves the unseal of an object read from
// blobs returns the error of a key session that fails.
func TestUnsealFromBlobs_KeySessionError(t *testing.T) {
	requireKeySessionFailure(t, func(h *simHarness, keyAttrs *types.KeyAttributes, sealed *tpm2.CreateResponse) ([]byte, error) {
		return h.TPM.unsealFromBlobs(context.Background(), keyAttrs, h.Backend,
			sealed.OutPublic.Bytes(), sealed.OutPrivate.Buffer)
	})
}

// TestPlatformPolicySession_ErrorCloser proves every error of
// platformPolicySession comes with a closer that can be called, returns no
// error and sends nothing to the TPM: the session, where one was started, is
// already closed.
func TestPlatformPolicySession_ErrorCloser(t *testing.T) {
	password := []byte("object-password")
	tests := []struct {
		name   string
		bank   string
		auth   []byte
		pin    *store.PlatformPolicyPin
		failCC tpm2.TPMCC
	}{
		{name: "unknown PCR bank", bank: unknownPCRBank},
		{name: "pin in an unknown PCR bank", auth: password, pin: &store.PlatformPolicyPin{PCRBank: 0xffff}},
		{name: "PCR read", failCC: tpm2.TPMCCPCRRead},
		{name: "session start", failCC: tpm2.TPMCCStartAuthSession},
		{name: "PolicyPCR", failCC: tpm2.TPMCCPolicyPCR},
		{name: "PolicyAuthValue", auth: password, failCC: tpm2.TPMCCPolicyAuthValue},
		{name: "PolicyOR", failCC: tpm2.TPMCCPolicyOR},
	}
	h := newSimHarness(t, nil)
	inner, bank := h.TPM.transport, h.TPM.config.PlatformPCRBank
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			faulty := &createFaultyTransport{inner: inner, failCC: tt.failCC}
			h.TPM.transport = faulty
			if tt.bank != "" {
				h.TPM.config.PlatformPCRBank = tt.bank
			}
			t.Cleanup(func() {
				h.TPM.transport = inner
				h.TPM.config.PlatformPCRBank = bank
			})
			loadedBefore := loadedSessionCount(t, inner)

			session, closer, err := h.TPM.platformPolicySession(tt.auth, tt.pin)
			require.ErrorIs(t, err, ErrPlatformPolicySession)
			require.Nil(t, session)
			require.Equal(t, tt.failCC != 0, faulty.failCount > 0, "the injected fault must be the one reported")
			require.Equal(t, loadedBefore, loadedSessionCount(t, inner), "the failed session must be closed")

			sent := faulty.totalCalls
			require.NotNil(t, closer)
			require.NoError(t, closer())
			require.Equal(t, sent, faulty.totalCalls, "the closer must not close the session again")
		})
	}
}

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

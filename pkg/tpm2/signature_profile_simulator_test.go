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
	"crypto/tls"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCapabilityReads_ClosedSimulator: a simulator that answered the
// capability reads answers none of them once it is closed.
func TestCapabilityReads_ClosedSimulator(t *testing.T) {
	sim, err := OpenSimulator()
	require.NoError(t, err)
	tpm := bareTPM(serialise(sim.Transport()))
	tpm.simulator = sim
	t.Cleanup(func() { _ = tpm.Close() })
	_, err = tpm.SignatureProfile()
	require.NoError(t, err)
	_, err = tpm.IsFIPS140_2()
	require.NoError(t, err)

	require.NoError(t, tpm.Close())
	_, err = tpm.Capabilities()
	assert.Error(t, err)
	_, err = tpm.IsFIPS140_2()
	assert.Error(t, err)
	_, err = tpm.SignatureProfile()
	assert.Error(t, err)
	assert.Empty(t, tpm.SupportedRSAKeyBits())
}

// TestSignatureProfile_Simulator reads the profile of the in-memory simulator:
// the test signature leaves no transient object, and a second call sends no
// command.
func TestSignatureProfile_Simulator(t *testing.T) {
	h := newSimHarness(t, nil)
	original := h.TPM.transport
	t.Cleanup(func() { h.TPM.transport = original })
	counter := &sendCounter{inner: original}
	h.TPM.transport = counter

	transientBefore, err := transientHandles(original)
	require.NoError(t, err)
	persistentBefore, err := persistentHandles(original)
	require.NoError(t, err)

	profile, err := h.TPM.SignatureProfile()
	require.NoError(t, err)
	assert.Contains(t, profile.Hashes, tpm2.TPMAlgSHA256)
	for _, alg := range profile.Hashes {
		_, err := alg.Hash()
		assert.NoError(t, err, "the simulator has no hash Go lacks, 0x%04x is none", uint16(alg))
	}
	assert.Contains(t, profile.Curves, tpm2.TPMECCNistP256)
	assert.Contains(t, profile.RSAKeyBits, 2048)
	assert.Contains(t, profile.TLS13, tls.ECDSAWithP256AndSHA256)
	assert.True(t, profile.RSAPSS, "the simulator makes a salt as long as the digest")
	assert.Contains(t, profile.TLS13, tls.PSSWithSHA256)
	assert.Contains(t, profile.RSAPSSKeyBits[tls.PSSWithSHA256], 2048)

	transientAfter, err := transientHandles(original)
	require.NoError(t, err)
	assert.Equal(t, transientBefore, transientAfter, "the test key was left in the TPM")
	persistentAfter, err := persistentHandles(original)
	require.NoError(t, err)
	assert.Equal(t, persistentBefore, persistentAfter)

	require.NotZero(t, counter.sends)
	counter.sends = 0
	again, err := h.TPM.SignatureProfile()
	require.NoError(t, err)
	assert.Equal(t, profile, again)
	assert.Zero(t, counter.sends, "the second call asked the device")
}

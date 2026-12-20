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
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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

// reopenMidQuery runs reopen before the first command it forwards, so a
// query that began on the old transport finishes after Open replaced it.
type reopenMidQuery struct {
	inner  transport.TPM
	reopen func()
}

func (r *reopenMidQuery) Send(cmd []byte) ([]byte, error) {
	if f := r.reopen; f != nil {
		r.reopen = nil
		f()
	}
	return r.inner.Send(cmd)
}

// sendCounter counts the commands sent on the transport it wraps.
type sendCounter struct {
	inner transport.TPM
	sends int
}

func (c *sendCounter) Send(cmd []byte) ([]byte, error) {
	c.sends++
	return c.inner.Send(cmd)
}

// TestReopen_InFlightCapabilityQueryIsNotServedForTheNewTPM: a capability
// query that read the replaced TPM and published its answer after Open
// installed the new transport does not answer for the new TPM: the next
// query asks the new TPM (#3348).
func TestReopen_InFlightCapabilityQueryIsNotServedForTheNewTPM(t *testing.T) {
	h := newSimHarness(t, nil)
	sim := h.TPM.transport
	t.Cleanup(func() { h.TPM.transport = sim })

	for name, query := range map[string]func() error{
		"Capabilities": func() error { _, err := h.TPM.Capabilities(); return err },
		"SupportedRSAKeyBits": func() error {
			if len(h.TPM.SupportedRSAKeyBits()) == 0 {
				return errors.New("no RSA key sizes")
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			replacement := &sendCounter{inner: sim}
			h.TPM.transport = &reopenMidQuery{inner: sim, reopen: func() {
				h.TPM.installTransport(replacement, h.TPM.simulator, h.TPM.conn, h.TPM.device)
			}}
			require.NoError(t, query(), "the in-flight query")
			require.Same(t, replacement, h.TPM.transport, "precondition: the transport was replaced mid-query")

			replacement.sends = 0
			require.NoError(t, query())
			require.NotZero(t, replacement.sends,
				"the answer read from the replaced TPM was served for the new one")
		})
	}
}

// TestReopen_ReleasesCacheOwnedPasswords: the IAK and IDevID attributes the
// cache rebuilt from configuration own an enclave-backed password. Dropping
// the hierarchy cache on reopen must clear it, not strand the locked buffer
// (#3348). Attributes a caller supplied stay the caller's to release.
func TestReopen_ReleasesCacheOwnedPasswords(t *testing.T) {
	h := newDelegationHarness(t, func(c *Config) {
		c.IAK.Password = secrettest.Literal(t, []byte("iak-auth"))
		c.IDevID.Password = secrettest.Literal(t, []byte("idevid-auth"))
	})

	h.TPM.iakAttrs, h.TPM.idevidAttrs = nil, nil
	iak, err := h.TPM.IAKAttributes()
	require.NoError(t, err)
	idevid, err := h.TPM.IDevIDAttributes()
	require.NoError(t, err)
	require.Equal(t, []byte("iak-auth"), iak.Password.Bytes())
	require.Equal(t, []byte("idevid-auth"), idevid.Password.Bytes())

	reconnect(h.simHarness)
	require.Nil(t, h.TPM.cacheOwnedIAK)
	require.Nil(t, h.TPM.cacheOwnedIDevID)
	require.Empty(t, iak.Password.Bytes(), "the rebuilt IAK password is released")
	require.Empty(t, idevid.Password.Bytes(), "the rebuilt IDevID password is released")

	// A caller's attributes installed in the cache are not the cache's.
	callerPW, err := types.NewPassword([]byte("caller-auth"))
	require.NoError(t, err)
	t.Cleanup(callerPW.Clear)
	h.TPM.iakAttrs = &types.KeyAttributes{Password: callerPW}
	reconnect(h.simHarness)
	require.Equal(t, []byte("caller-auth"), callerPW.Bytes(), "a caller-owned password is left alone")
}

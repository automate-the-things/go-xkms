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
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// handedOutCase starts a session through one exported method.
type handedOutCase struct {
	name  string
	start func() (tpm2.Session, func() error, error)
}

// handedOutCases returns every exported method of h's TPM that hands out a
// session, and the simulator's transport, which Close leaves open.
func handedOutCases(t *testing.T, h *delegationHarness) ([]handedOutCase, transport.TPM) {
	t.Helper()
	require.NoError(t, h.TPM.DefineDevIDPolicyNV(DevIDKeySigning, tpm2.TPMAlgSHA256, h.HierarchyAuth))
	delegation, err := DevIDSigningDelegation(tpm2.TPMAlgSHA256, tpm2.TPMCCSign)
	require.NoError(t, err)
	require.NoError(t, h.TPM.WriteDevIDDelegationPolicy(DevIDKeySigning, tpm2.TPMAlgSHA256, delegation.Digest, h.HierarchyAuth))
	ek, err := h.TPM.EKAttributes()
	require.NoError(t, err)
	_, ekPub, err := h.TPM.ReadHandle(ek.TPMAttributes.Handle)
	require.NoError(t, err)

	withPIN := &types.KeyAttributes{CN: "key", Password: mustPassword(t, []byte("pin"))}

	return []handedOutCase{
		{"HMACSession", func() (tpm2.Session, func() error, error) {
			return h.TPM.HMACSession([]byte("auth"))
		}},
		{"HMACSaltedSession", func() (tpm2.Session, func() error, error) {
			return h.TPM.HMACSaltedSession(ek.TPMAttributes.Handle, ekPub, []byte("auth"))
		}},
		{"PlatformPolicySession", func() (tpm2.Session, func() error, error) {
			return h.TPM.PlatformPolicySession(nil)
		}},
		{"NonceSession", func() (tpm2.Session, func() error, error) {
			return h.TPM.NonceSession(nil)
		}},
		{"CreateSession", func() (tpm2.Session, func() error, error) {
			return h.TPM.CreateSession(&types.KeyAttributes{CN: "child", Parent: withPIN})
		}},
		{"CreateKeySession", func() (tpm2.Session, func() error, error) {
			return h.TPM.CreateKeySession(withPIN)
		}},
		{"DevIDAdminSession", func() (tpm2.Session, func() error, error) {
			return h.TPM.DevIDAdminSession(DevIDKeySigning, tpm2.TPMAlgSHA256, tpm2.TPMCCCertify, h.HierarchyAuth)
		}},
		{"DevIDDelegatedSession", func() (tpm2.Session, func() error, error) {
			return h.TPM.DevIDDelegatedSession(DevIDKeySigning, tpm2.TPMAlgSHA256, delegation)
		}},
	}, currentTransport(h.TPM)
}

// TestHandedOutSession_EndsWithItsTransport: a session an exported method
// handed out leaves the TPM when Close or Open ends the transport it was
// started on, and the caller's closer then sends nothing and returns nil.
func TestHandedOutSession_EndsWithItsTransport(t *testing.T) {
	h := newDelegationHarness(t, nil)
	cases, device := handedOutCases(t, h)
	before := loadedSessionCount(t, device)
	startOne := func(t *testing.T, c handedOutCase) func() error {
		t.Helper()
		_, closer, err := c.start()
		require.NoError(t, err)
		require.Equal(t, before+1, loadedSessionCount(t, device))
		return closer
	}

	for _, c := range cases {
		t.Run(c.name+"/Close", func(t *testing.T) {
			closer := startOne(t, c)

			require.NoError(t, h.TPM.Close())

			assert.Equal(t, before, loadedSessionCount(t, device), "Close left the session in the TPM")
			assert.NoError(t, closer())
			assert.NoError(t, closer())
			require.NoError(t, h.TPM.installTransport(device, nil, nil, nil))
		})
		t.Run(c.name+"/Open", func(t *testing.T) {
			closer := startOne(t, c)
			fresh := fullProfileDevice()

			require.NoError(t, h.TPM.installTransport(serialise(fresh), nil, nil, nil))

			assert.Equal(t, before, loadedSessionCount(t, device), "Open left the session in the old TPM")
			assert.NoError(t, closer())
			assert.NotContains(t, fresh.sent, tpm2.TPMCCFlushContext, "the new TPM got the flush")
			require.NoError(t, h.TPM.installTransport(device, nil, nil, nil))
		})
		t.Run(c.name+"/closer", func(t *testing.T) {
			closer := startOne(t, c)

			assert.NoError(t, closer())
			assert.Equal(t, before, loadedSessionCount(t, device))
			assert.NoError(t, closer(), "the closer ran a second flush")
			require.NoError(t, h.TPM.Close())
			require.NoError(t, h.TPM.installTransport(device, nil, nil, nil))
		})
	}
}

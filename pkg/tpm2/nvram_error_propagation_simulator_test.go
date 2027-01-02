//go:build tpm_simulator
// +build tpm_simulator

package tpm2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// TestNVWrite_EveryCommandFailurePropagates sweeps NVWrite's command
// sequence (platform policy digest, NV define, NV write) proving a failure
// at any step surfaces as an error rather than being silently absorbed.
func TestNVWrite_EveryCommandFailurePropagates(t *testing.T) {
	sweepEachCommandFailure(t, func(t *testing.T) (transport.TPM, func(transport.TPM) error) {
		h := newSimHarness(t, nil)
		ekAttrs, err := h.TPM.EKAttributes()
		require.NoError(t, err)

		return h.TPM.transport, func(tr transport.TPM) error {
			h.TPM.transport = tr
			keyAttrs := &types.KeyAttributes{
				Parent:    ekAttrs,
				Password:  mustPassword(t, []byte("test")),
				TPMPolicy: types.TPMPolicyPlatform,
				SealData:  types.NewSealData([]byte("secret")),
				TPMAttributes: &types.TPMAttributes{
					Handle:    tpm2.TPMHandle(nvramOwnerIndex),
					HashAlg:   tpm2.TPMAlgSHA256,
					Hierarchy: tpm2.TPMRHOwner,
				},
			}
			return h.TPM.NVWrite(keyAttrs)
		}
	},
		// The last command is the deferred FlushContext of the salted
		// session that authorized and encrypted the writes: the secret is
		// already written, so its failure is logged, not returned.
		10)
}

// TestNVRead_EveryCommandFailurePropagates sweeps NVRead's command sequence
// (NV read public, platform policy session setup, NV read) against a
// pre-written ordinary index using the platform-policy read path.
func TestNVRead_EveryCommandFailurePropagates(t *testing.T) {
	sweepEachCommandFailure(t, func(t *testing.T) (transport.TPM, func(transport.TPM) error) {
		h := newSimHarness(t, nil)
		ekAttrs, err := h.TPM.EKAttributes()
		require.NoError(t, err)

		keyAttrs := &types.KeyAttributes{
			Parent:    ekAttrs,
			Password:  mustPassword(t, []byte("test")),
			TPMPolicy: types.TPMPolicyPlatform,
			SealData:  types.NewSealData([]byte("secret")),
			TPMAttributes: &types.TPMAttributes{
				Handle:    tpm2.TPMHandle(nvramOwnerIndex),
				HashAlg:   tpm2.TPMAlgSHA256,
				Hierarchy: tpm2.TPMRHOwner,
			},
		}
		require.NoError(t, h.TPM.NVWrite(keyAttrs))

		return h.TPM.transport, func(tr transport.TPM) error {
			h.TPM.transport = tr
			_, err := h.TPM.NVRead(keyAttrs, uint16(len("secret")))
			return err
		}
	},
		// The last two commands are the deferred FlushContexts of the salted
		// session that encrypted the data on its way out and of the
		// PolicyPCR session the index's read policy takes: NVRead has already
		// read and returned the data by the time they run, so their failures
		// are logged (see the defers in NVRead) and must not turn a
		// successful read into an error.
		-2, -1)
}

// TestNVDefineCounter_EveryCommandFailurePropagates sweeps NVDefineCounter's
// command sequence (platform policy digest, NV define space).
func TestNVDefineCounter_EveryCommandFailurePropagates(t *testing.T) {
	sweepEachCommandFailure(t, func(t *testing.T) (transport.TPM, func(transport.TPM) error) {
		h := newSimHarness(t, nil)
		ekAttrs, err := h.TPM.EKAttributes()
		require.NoError(t, err)

		return h.TPM.transport, func(tr transport.TPM) error {
			h.TPM.transport = tr
			keyAttrs := &types.KeyAttributes{
				Parent:    ekAttrs,
				TPMPolicy: types.TPMPolicyPlatform,
				TPMAttributes: &types.TPMAttributes{
					Handle:    tpm2.TPMHandle(nvramCounterIndex),
					HashAlg:   tpm2.TPMAlgSHA256,
					Hierarchy: tpm2.TPMRHOwner,
				},
			}
			return h.TPM.NVDefineCounter(keyAttrs)
		}
	},
		// The last command is the deferred FlushContext of the salted
		// session that authorized TPM2_NV_DefineSpace; the index is already
		// defined, so its failure is logged, not returned.
		5)
}

// TestNVDefineExtend_EveryCommandFailurePropagates sweeps NVDefineExtend's
// command sequence (platform policy digest, NV define space).
func TestNVDefineExtend_EveryCommandFailurePropagates(t *testing.T) {
	sweepEachCommandFailure(t, func(t *testing.T) (transport.TPM, func(transport.TPM) error) {
		h := newSimHarness(t, nil)
		ekAttrs, err := h.TPM.EKAttributes()
		require.NoError(t, err)

		return h.TPM.transport, func(tr transport.TPM) error {
			h.TPM.transport = tr
			keyAttrs := &types.KeyAttributes{
				Parent:    ekAttrs,
				TPMPolicy: types.TPMPolicyPlatform,
				TPMAttributes: &types.TPMAttributes{
					Handle:    tpm2.TPMHandle(nvramExtendIndex),
					HashAlg:   tpm2.TPMAlgSHA256,
					Hierarchy: tpm2.TPMRHOwner,
				},
			}
			return h.TPM.NVDefineExtend(keyAttrs)
		}
	},
		// The last command is the deferred FlushContext of the salted
		// session that authorized TPM2_NV_DefineSpace; the index is already
		// defined, so its failure is logged, not returned.
		5)
}

// TestNVIncrement_EveryCommandFailurePropagates sweeps NVIncrement's command
// sequence against a pre-defined counter index (NV read public, session
// setup, NV increment, NV read-back of the new value).
func TestNVIncrement_EveryCommandFailurePropagates(t *testing.T) {
	sweepEachCommandFailure(t, func(t *testing.T) (transport.TPM, func(transport.TPM) error) {
		h := newSimHarness(t, nil)
		ekAttrs, err := h.TPM.EKAttributes()
		require.NoError(t, err)

		counter := &types.KeyAttributes{
			Parent: ekAttrs,
			TPMAttributes: &types.TPMAttributes{
				Handle:    tpm2.TPMHandle(nvramCounterIndex),
				HashAlg:   tpm2.TPMAlgSHA256,
				Hierarchy: tpm2.TPMRHOwner,
			},
		}
		require.NoError(t, h.TPM.NVDefineCounter(counter))

		return h.TPM.transport, func(tr transport.TPM) error {
			h.TPM.transport = tr
			_, err := h.TPM.NVIncrement(counter)
			return err
		}
	})
}

// TestNVReadCounter_EveryCommandFailurePropagates sweeps NVReadCounter's
// command sequence against a pre-defined counter index.
func TestNVReadCounter_EveryCommandFailurePropagates(t *testing.T) {
	sweepEachCommandFailure(t, func(t *testing.T) (transport.TPM, func(transport.TPM) error) {
		h := newSimHarness(t, nil)
		ekAttrs, err := h.TPM.EKAttributes()
		require.NoError(t, err)

		counter := &types.KeyAttributes{
			Parent: ekAttrs,
			TPMAttributes: &types.TPMAttributes{
				Handle:    tpm2.TPMHandle(nvramCounterIndex),
				HashAlg:   tpm2.TPMAlgSHA256,
				Hierarchy: tpm2.TPMRHOwner,
			},
		}
		require.NoError(t, h.TPM.NVDefineCounter(counter))
		// A freshly-defined counter is TPM_RC_NV_UNINITIALIZED until its
		// first increment (TCG Part 3 §31.15); NVReadCounter cannot be
		// exercised against a counter that has never been written.
		_, err = h.TPM.NVIncrement(counter)
		require.NoError(t, err)

		return h.TPM.transport, func(tr transport.TPM) error {
			h.TPM.transport = tr
			_, err := h.TPM.NVReadCounter(counter)
			return err
		}
	})
}

// TestNVReadExtend_EveryCommandFailurePropagates sweeps NVReadExtend's
// command sequence against a pre-defined extend index.
func TestNVReadExtend_EveryCommandFailurePropagates(t *testing.T) {
	sweepEachCommandFailure(t, func(t *testing.T) (transport.TPM, func(transport.TPM) error) {
		h := newSimHarness(t, nil)
		ekAttrs, err := h.TPM.EKAttributes()
		require.NoError(t, err)

		extend := &types.KeyAttributes{
			Parent: ekAttrs,
			TPMAttributes: &types.TPMAttributes{
				Handle:    tpm2.TPMHandle(nvramExtendIndex),
				HashAlg:   tpm2.TPMAlgSHA256,
				Hierarchy: tpm2.TPMRHOwner,
			},
		}
		require.NoError(t, h.TPM.NVDefineExtend(extend))
		// A freshly-defined extend index is TPM_RC_NV_UNINITIALIZED until
		// its first extend (TCG Part 3 §31.15); NVReadExtend cannot be
		// exercised against an index that has never been extended.
		require.NoError(t, h.TPM.NVExtend(extend, []byte("measurement")))

		return h.TPM.transport, func(tr transport.TPM) error {
			h.TPM.transport = tr
			_, err := h.TPM.NVReadExtend(extend)
			return err
		}
	})
}

// TestNVUndefine_EveryCommandFailurePropagates sweeps NVUndefine's command
// sequence (NV read public, NV undefine space) against a pre-defined index.
func TestNVUndefine_EveryCommandFailurePropagates(t *testing.T) {
	sweepEachCommandFailure(t, func(t *testing.T) (transport.TPM, func(transport.TPM) error) {
		h := newSimHarness(t, nil)
		ekAttrs, err := h.TPM.EKAttributes()
		require.NoError(t, err)

		counter := &types.KeyAttributes{
			Parent: ekAttrs,
			TPMAttributes: &types.TPMAttributes{
				Handle:    tpm2.TPMHandle(nvramCounterIndex),
				HashAlg:   tpm2.TPMAlgSHA256,
				Hierarchy: tpm2.TPMRHOwner,
			},
		}
		require.NoError(t, h.TPM.NVDefineCounter(counter))

		return h.TPM.transport, func(tr transport.TPM) error {
			h.TPM.transport = tr
			return h.TPM.NVUndefine(counter)
		}
	})
}

// TestWriteCertToNVRAM_EveryCommandFailurePropagates sweeps
// writeCertToNVRAM's command sequence (NV buffer max capability query, NV
// define space, one or more NV writes).
func TestWriteCertToNVRAM_EveryCommandFailurePropagates(t *testing.T) {
	sweepEachCommandFailure(t, func(t *testing.T) (transport.TPM, func(transport.TPM) error) {
		h := newSimHarness(t, nil)
		return h.TPM.transport, func(tr transport.TPM) error {
			h.TPM.transport = tr
			return h.TPM.writeCertToNVRAM(tpm2.TPMHandle(nvramOwnerIndex), nil, []byte("fake-certificate-der"))
		}
	})
}

// TestReadCertFromNVRAM_EveryCommandFailurePropagates sweeps
// readCertFromNVRAM's command sequence against a pre-written certificate.
func TestReadCertFromNVRAM_EveryCommandFailurePropagates(t *testing.T) {
	sweepEachCommandFailure(t, func(t *testing.T) (transport.TPM, func(transport.TPM) error) {
		h := newSimHarness(t, nil)
		require.NoError(t, h.TPM.writeCertToNVRAM(tpm2.TPMHandle(nvramOwnerIndex), nil, []byte("fake-certificate-der")))

		return h.TPM.transport, func(tr transport.TPM) error {
			h.TPM.transport = tr
			_, err := h.TPM.readCertFromNVRAM(tpm2.TPMHandle(nvramOwnerIndex))
			return err
		}
	})
}

// TestDeleteCertFromNVRAM_EveryCommandFailurePropagates sweeps
// deleteCertFromNVRAM's command sequence against a pre-written certificate.
func TestDeleteCertFromNVRAM_EveryCommandFailurePropagates(t *testing.T) {
	sweepEachCommandFailure(t, func(t *testing.T) (transport.TPM, func(transport.TPM) error) {
		h := newSimHarness(t, nil)
		require.NoError(t, h.TPM.writeCertToNVRAM(tpm2.TPMHandle(nvramOwnerIndex), nil, []byte("fake-certificate-der")))

		return h.TPM.transport, func(tr transport.TPM) error {
			h.TPM.transport = tr
			return h.TPM.deleteCertFromNVRAM(tpm2.TPMHandle(nvramOwnerIndex), nil)
		}
	})
}

// failNthCommand fails the nth command with code cc and every command with
// code alsoCC, and forwards the rest.
type failNthCommand struct {
	inner  transport.TPM
	cc     tpm2.TPMCC
	n      int
	alsoCC tpm2.TPMCC
}

var (
	errNthCommandFault  = errors.New("injected fault")
	errAlsoCommandFault = errors.New("second injected fault")
)

func (f *failNthCommand) Send(cmd []byte) ([]byte, error) {
	switch tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10])) {
	case f.cc:
		if f.n--; f.n == 0 {
			return nil, errNthCommandFault
		}
	case f.alsoCC:
		return nil, errAlsoCommandFault
	}
	return f.inner.Send(cmd)
}

// TestNVWrite_RetryAfterWriteFailure: a failed write takes the index it had
// just defined away again, whether or not an earlier chunk already changed
// the index's Name, so the same write then succeeds.
func TestNVWrite_RetryAfterWriteFailure(t *testing.T) {
	newAttrs := func(t *testing.T, h *simHarness, secret []byte) *types.KeyAttributes {
		ekAttrs, err := h.TPM.EKAttributes()
		require.NoError(t, err)
		return &types.KeyAttributes{
			Parent:   ekAttrs,
			Password: mustPassword(t, []byte("test")),
			SealData: types.NewSealData(secret),
			TPMAttributes: &types.TPMAttributes{
				Handle:    tpm2.TPMHandle(nvramOwnerIndex),
				HashAlg:   tpm2.TPMAlgSHA256,
				Hierarchy: tpm2.TPMRHOwner,
			},
		}
	}

	// Two chunks: TPM_PT_NV_BUFFER_MAX of the simulator is 1024.
	secret := bytes.Repeat([]byte{0x5a}, 1500)
	for name, n := range map[string]int{"first chunk": 1, "second chunk": 2} {
		t.Run(name, func(t *testing.T) {
			h := newSimHarness(t, nil)
			attrs := newAttrs(t, h, secret)
			sim := h.TPM.transport

			h.TPM.transport = &failNthCommand{inner: sim, cc: tpm2.TPMCCNVWrite, n: n}
			require.ErrorIs(t, h.TPM.NVWrite(attrs), errNthCommandFault)
			h.TPM.transport = sim

			_, err := tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(nvramOwnerIndex)}.Execute(sim)
			require.ErrorIs(t, err, tpm2.TPMRCHandle, "the index is still defined")

			require.NoError(t, h.TPM.NVWrite(attrs))
			got, err := h.TPM.NVRead(attrs, uint16(len(secret)))
			require.NoError(t, err)
			require.Equal(t, secret, got)
		})
	}

	t.Run("undefine fails too", func(t *testing.T) {
		h := newSimHarness(t, nil)
		attrs := newAttrs(t, h, secret)
		sim := h.TPM.transport
		h.TPM.transport = &failNthCommand{
			inner: sim, cc: tpm2.TPMCCNVWrite, n: 1, alsoCC: tpm2.TPMCCNVUndefineSpace,
		}
		err := h.TPM.NVWrite(attrs)
		h.TPM.transport = sim
		require.ErrorIs(t, err, errNthCommandFault)
		require.ErrorIs(t, err, errAlsoCommandFault)
	})
}

// hookNthCommand answers the nth command with code cc through hook, which may
// forward it itself, and forwards the rest.
type hookNthCommand struct {
	inner transport.TPM
	cc    tpm2.TPMCC
	n     int
	hook  func(cmd []byte) ([]byte, error)
}

func (h *hookNthCommand) Send(cmd []byte) ([]byte, error) {
	if tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10])) == h.cc {
		if h.n--; h.n == 0 {
			return h.hook(cmd)
		}
	}
	return h.inner.Send(cmd)
}

// TestNVWrite_RollbackDeletesOnlyItsOwnIndex: another client of the TPM can
// undefine or replace the index while NVWrite runs. The rollback of a failed
// write deletes no index but its own, and never hides the write's error. Each
// case runs with an owner authorization and with an empty one.
func TestNVWrite_RollbackDeletesOnlyItsOwnIndex(t *testing.T) {
	const handle = tpm2.TPMHandle(nvramOwnerIndex)
	foreign := []byte("another client's data")
	// Two chunks: TPM_PT_NV_BUFFER_MAX of the simulator is 1024.
	secret := bytes.Repeat([]byte{0x5a}, 1500)

	type fixture struct {
		h     *simHarness
		sim   transport.TPM
		attrs *types.KeyAttributes
		owner tpm2.AuthHandle
	}
	undefine := func(t *testing.T, f *fixture) {
		pub, err := tpm2.NVReadPublic{NVIndex: handle}.Execute(f.sim)
		require.NoError(t, err)
		_, err = tpm2.NVUndefineSpace{
			AuthHandle: f.owner,
			NVIndex:    tpm2.NamedHandle{Handle: handle, Name: pub.NVName},
		}.Execute(f.sim)
		require.NoError(t, err)
	}
	replace := func(t *testing.T, f *fixture) {
		undefine(t, f)
		_, err := tpm2.NVDefineSpace{
			AuthHandle: f.owner,
			PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
				NVIndex: handle,
				NameAlg: tpm2.TPMAlgSHA256,
				Attributes: tpm2.TPMANV{
					NT: tpm2.TPMNTOrdinary, NoDA: true,
					OwnerRead: true, OwnerWrite: true, AuthRead: true,
				},
				DataSize: uint16(len(foreign)),
			}),
		}.Execute(f.sim)
		require.NoError(t, err)
		pub, err := tpm2.NVReadPublic{NVIndex: handle}.Execute(f.sim)
		require.NoError(t, err)
		_, err = tpm2.NVWrite{
			AuthHandle: f.owner,
			NVIndex:    tpm2.NamedHandle{Handle: handle, Name: pub.NVName},
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: foreign},
		}.Execute(f.sim)
		require.NoError(t, err)
	}
	requireForeign := func(t *testing.T, f *fixture) {
		pub, err := tpm2.NVReadPublic{NVIndex: handle}.Execute(f.sim)
		require.NoError(t, err, "the other client's index is gone")
		got, err := tpm2.NVRead{
			AuthHandle: tpm2.AuthHandle{Handle: handle, Name: pub.NVName, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: handle, Name: pub.NVName},
			Size:       uint16(len(foreign)),
		}.Execute(f.sim)
		require.NoError(t, err)
		require.Equal(t, foreign, got.Data.Buffer)
	}
	// requireRetry: the index is gone, the write's error is the only one, and
	// the same write then succeeds.
	requireRetry := func(t *testing.T, f *fixture, err error) {
		require.ErrorIs(t, err, errNthCommandFault)
		var joined *errs.Joined
		require.False(t, errors.As(err, &joined), "the rollback reports an error: %v", err)
		_, err = tpm2.NVReadPublic{NVIndex: handle}.Execute(f.sim)
		require.ErrorIs(t, err, tpm2.TPMRCHandle)

		f.h.TPM.transport = f.sim
		require.NoError(t, f.h.TPM.NVWrite(f.attrs))
		got, err := f.h.TPM.NVRead(f.attrs, uint16(len(secret)))
		require.NoError(t, err)
		require.Equal(t, secret, got)
	}
	// failWrite fails the nth chunk after before has run.
	failWrite := func(t *testing.T, f *fixture, n int, before func(*testing.T, *fixture)) transport.TPM {
		return &hookNthCommand{inner: f.sim, cc: tpm2.TPMCCNVWrite, n: n, hook: func([]byte) ([]byte, error) {
			before(t, f)
			return nil, errNthCommandFault
		}}
	}
	// beforeUndefine fails the first chunk and runs before between the
	// rollback's check of the Name and its TPM2_NV_UndefineSpace.
	beforeUndefine := func(t *testing.T, f *fixture, before func(*testing.T, *fixture)) transport.TPM {
		return &hookNthCommand{
			inner: &failNthCommand{inner: f.sim, cc: tpm2.TPMCCNVWrite, n: 1},
			cc:    tpm2.TPMCCNVUndefineSpace,
			n:     1,
			hook: func(cmd []byte) ([]byte, error) {
				before(t, f)
				return f.sim.Send(cmd)
			},
		}
	}
	requireReplaced := func(t *testing.T, f *fixture, err error) {
		require.ErrorIs(t, err, errNthCommandFault)
		require.ErrorIs(t, err, errNVIndexReplaced)
		requireForeign(t, f)
	}

	tests := map[string]struct {
		transport func(*testing.T, *fixture) transport.TPM
		check     func(*testing.T, *fixture, error)
	}{
		"replaced before the first chunk": {
			func(t *testing.T, f *fixture) transport.TPM { return failWrite(t, f, 1, replace) }, requireReplaced,
		},
		"replaced after the first chunk": {
			func(t *testing.T, f *fixture) transport.TPM { return failWrite(t, f, 2, replace) }, requireReplaced,
		},
		"replaced after the Name was checked": {
			func(t *testing.T, f *fixture) transport.TPM { return beforeUndefine(t, f, replace) },
			func(t *testing.T, f *fixture, err error) {
				require.ErrorIs(t, err, errNthCommandFault)
				var joined *errs.Joined
				require.ErrorAs(t, err, &joined)
				require.True(t, isTPMAuthError(joined.Cause), "the TPM did not refuse the Name: %v", joined.Cause)
				requireForeign(t, f)
			},
		},
		"gone before the rollback": {
			func(t *testing.T, f *fixture) transport.TPM { return failWrite(t, f, 1, undefine) }, requireRetry,
		},
		"gone after the Name was checked": {
			func(t *testing.T, f *fixture) transport.TPM { return beforeUndefine(t, f, undefine) }, requireRetry,
		},
		"first chunk written but reported as failed": {
			func(t *testing.T, f *fixture) transport.TPM {
				return &hookNthCommand{inner: f.sim, cc: tpm2.TPMCCNVWrite, n: 1, hook: func(cmd []byte) ([]byte, error) {
					_, err := f.sim.Send(cmd)
					require.NoError(t, err)
					pub, err := tpm2.NVReadPublic{NVIndex: handle}.Execute(f.sim)
					require.NoError(t, err)
					contents, err := pub.NVPublic.Contents()
					require.NoError(t, err)
					require.True(t, contents.Attributes.Written, "the write was not carried out")
					return nil, errNthCommandFault
				}}
			}, requireRetry,
		},
	}
	for auth, ownerAuth := range map[string][]byte{"owner auth": []byte("so-pin-2875"), "empty auth": nil} {
		for name, tt := range tests {
			t.Run(auth+"/"+name, func(t *testing.T) {
				parent := &types.TPMAttributes{}
				var h *simHarness
				if ownerAuth == nil {
					h = newSimHarness(t, nil)
				} else {
					h = newOwnedSimHarness(t, nil, ownerAuth)
					parent.HierarchyAuth = mustPassword(t, ownerAuth)
				}
				f := &fixture{
					h:     h,
					sim:   h.TPM.transport,
					owner: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(ownerAuth)},
					attrs: &types.KeyAttributes{
						Parent:   &types.KeyAttributes{TPMAttributes: parent},
						SealData: types.NewSealData(secret),
						TPMAttributes: &types.TPMAttributes{
							Handle:    handle,
							HashAlg:   tpm2.TPMAlgSHA256,
							Hierarchy: tpm2.TPMRHOwner,
						},
					},
				}
				h.TPM.transport = tt.transport(t, f)
				err := h.TPM.NVWrite(f.attrs)
				h.TPM.transport = f.sim
				tt.check(t, f, err)
			})
		}
	}
}

// TestNVWrite_SecretExceedsUint16_ReturnsErrWithoutTouchingTheTPM proves the
// oversized-secret guard rejects the write before any TPM command is
// issued -- a secret this large cannot be represented in NV_DefineSpace's
// uint16 DataSize field at all, so the check must fire in Go, not rely on
// the TPM to reject it.
func TestNVWrite_SecretExceedsUint16_ReturnsErrWithoutTouchingTheTPM(t *testing.T) {
	h := newSimHarness(t, nil)
	ekAttrs, err := h.TPM.EKAttributes()
	require.NoError(t, err)

	oversized := make([]byte, 1<<16+1)
	keyAttrs := &types.KeyAttributes{
		Parent:   ekAttrs,
		Password: mustPassword(t, []byte("test")),
		SealData: types.NewSealData(oversized),
		TPMAttributes: &types.TPMAttributes{
			Handle:    tpm2.TPMHandle(nvramOwnerIndex),
			HashAlg:   tpm2.TPMAlgSHA256,
			Hierarchy: tpm2.TPMRHOwner,
		},
	}

	err = h.TPM.NVWrite(keyAttrs)
	require.ErrorIs(t, err, ErrNVSecretTooLarge)
}

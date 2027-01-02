//go:build tpm_simulator

package tpm2

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// sealPanicTimeout bounds a seal operation that follows a recovered panic. It
// is far above what the simulator needs, so only a lock that is never released
// reaches it.
const sealPanicTimeout = 2 * time.Minute

// sealPanicSecret is the secret the panic tests seal and unseal.
const sealPanicSecret = "secret that outlives a panic"

// errShortTPMCommand is returned for a command without a full header: the tag,
// the size and the command code, ten bytes together.
var errShortTPMCommand = errors.New("the TPM command is shorter than its ten-byte header")

// panicTransport panics in place of sending the command at position panicAt,
// counted from zero over the commands other than TPM2_FlushContext. A negative
// panicAt never panics.
type panicTransport struct {
	transport.TPM
	panicAt int
	sent    int
}

// Send implements transport.TPM.
func (p *panicTransport) Send(input []byte) ([]byte, error) {
	if len(input) < tpmCCOffset+4 {
		return nil, errShortTPMCommand
	}
	if tpm2.TPMCC(binary.BigEndian.Uint32(input[tpmCCOffset:tpmCCOffset+4])) != tpm2.TPMCCFlushContext {
		if p.sent == p.panicAt {
			p.sent++
			panic("panic beneath a TPM command")
		}
		p.sent++
	}
	return p.TPM.Send(input)
}

// runWithin runs op and fails the test when it does not return in time.
func runWithin(t *testing.T, limit time.Duration, op func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- op() }()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		require.FailNow(t, "the operation after a recovered panic did not return")
		return nil
	}
}

// TestSealOperations_PanicLeavesTPMUsable panics at each command of a seal or
// unseal in turn. The panic must reach the caller, no session or object the
// operation opened may stay loaded, and the same operation must then succeed on
// the same TPM2.
func TestSealOperations_PanicLeavesTPMUsable(t *testing.T) {
	// unsealed adapts an unseal to an operation that checks its secret.
	unsealed := func(unseal func() ([]byte, error)) func() error {
		return func() error {
			secret, err := unseal()
			if err == nil && string(secret) != sealPanicSecret {
				return ErrUnsealFailed
			}
			return err
		}
	}
	// unsealBlobs seals an object and unseals it from its blobs.
	unsealBlobs := func(platformPolicy bool, password string) func(*testing.T) (*TPM2, func() error) {
		return func(t *testing.T) (*TPM2, func() error) {
			h := newSimHarness(t, nil)
			attrs := func() *types.KeyAttributes {
				var pw types.Password
				if password != "" {
					pw = mustPassword(t, []byte(password))
				}
				return sealedKeyAttrs(t, h, "panic-blobs", platformPolicy, pw)
			}
			ctx := context.Background()
			sealed, err := h.TPM.Seal(ctx, []byte(sealPanicSecret), &types.SealOptions{KeyAttributes: attrs()})
			require.NoError(t, err)
			require.NotEmpty(t, sealed.TPMPublic, "the unseal must take the blob path")
			keyAttrs := attrs()
			return h.TPM, unsealed(func() ([]byte, error) {
				return h.TPM.Unseal(ctx, sealed, &types.UnsealOptions{KeyAttributes: keyAttrs})
			})
		}
	}

	tests := []struct {
		name  string
		setup func(t *testing.T) (*TPM2, func() error)
	}{
		{name: "unseal blobs with a password", setup: unsealBlobs(false, "object-password")},
		{name: "unseal blobs under the platform policy", setup: unsealBlobs(true, "")},
		{name: "unseal blobs under the platform policy or a password", setup: unsealBlobs(true, "object-password")},
		{
			name: "unseal a stored object under the platform policy",
			setup: func(t *testing.T) (*TPM2, func() error) {
				h := newSimHarness(t, nil)
				attrs := sealedKeyAttrs(t, h, "panic-stored", true, nil)
				attrs.SealData = types.NewSealData([]byte(sealPanicSecret))
				_, err := h.TPM.SealKey(attrs, h.Backend, true)
				require.NoError(t, err)
				return h.TPM, unsealed(func() ([]byte, error) {
					return h.TPM.UnsealKey(attrs, h.Backend)
				})
			},
		},
		{
			name: "unseal a stored object under a named policy",
			setup: func(t *testing.T) (*TPM2, func() error) {
				f := newPolicyFixture(t)
				attrs := sealedKeyAttrsUnder(f.srk, "panic-named", nil)
				attrs.TPMPolicy = testPolicyName
				attrs.SealData = types.NewSealData([]byte(sealPanicSecret))
				_, err := f.h.TPM.SealKey(attrs, f.h.Backend, false)
				require.NoError(t, err)
				return f.h.TPM, unsealed(func() ([]byte, error) {
					return f.h.TPM.UnsealKey(attrs, f.h.Backend)
				})
			},
		},
		{
			name: "seal under the platform policy",
			setup: func(t *testing.T) (*TPM2, func() error) {
				h := newSimHarness(t, nil)
				attrs := sealedKeyAttrs(t, h, "panic-seal", true, nil)
				attrs.SealData = types.NewSealData([]byte(sealPanicSecret))
				return h.TPM, func() error {
					_, err := h.TPM.SealKey(attrs, h.Backend, true)
					return err
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tpm, op := tt.setup(t)
			sim := tpm.transport
			t.Cleanup(func() { tpm.transport = sim })

			counter := &panicTransport{TPM: sim, panicAt: -1}
			tpm.transport = counter
			require.NoError(t, op())
			require.Positive(t, counter.sent)
			baseline := loadedHandles(t, sim)

			for i := range counter.sent {
				tpm.transport = &panicTransport{TPM: sim, panicAt: i}
				require.PanicsWithValue(t, "panic beneath a TPM command", func() { _ = op() },
					"command %d: the panic must reach the caller", i)
				tpm.transport = sim
				require.Equal(t, baseline, loadedHandles(t, sim),
					"command %d: the panic left a session or an object loaded", i)
				require.NoError(t, runWithin(t, sealPanicTimeout, op),
					"command %d: the operation after the recovered panic", i)
			}
		})
	}
}

// TestPanicTransport_ShortCommand proves a command without a full header is
// refused with an error of its own, neither read for a command code nor sent.
func TestPanicTransport_ShortCommand(t *testing.T) {
	p := &panicTransport{panicAt: 0}
	_, err := p.Send(make([]byte, tpmCCOffset+3))
	require.ErrorIs(t, err, errShortTPMCommand)
	require.Zero(t, p.sent)

	// The embedded transport is nil: a forwarded command would panic.
	late := &latePanicTransport{}
	_, err = late.Send(make([]byte, tpmCCOffset+3))
	require.ErrorIs(t, err, errShortTPMCommand)
	require.Zero(t, late.sent)
}

// latePanicTransport panics once the TPM has answered command number panicAfter,
// counted from one over every command. Zero never panics.
type latePanicTransport struct {
	transport.TPM
	panicAfter int
	sent       int
	last       []byte // the last command sent
}

// Send implements transport.TPM.
func (p *latePanicTransport) Send(input []byte) ([]byte, error) {
	if len(input) < tpmCCOffset+4 {
		return nil, errShortTPMCommand
	}
	response, err := p.TPM.Send(input)
	p.sent++
	p.last = bytes.Clone(input)
	if p.sent == p.panicAfter {
		panic("panic after a TPM command")
	}
	return response, err
}

// TestSealOperations_PanicKeepsCallerAttributes panics after the last TPM
// command of a seal or unseal under a TPM-backed password, when the operation
// has already filled in its own copy of the attributes. The caller's attributes
// must stay as they were; the same operation without the panic fills them in.
func TestSealOperations_PanicKeepsCallerAttributes(t *testing.T) {
	const cn = "panic-attributes"
	tests := []struct {
		name string
		op   func(h *simHarness, attrs *types.KeyAttributes, sealed *tpm2.CreateResponse) error
	}{
		{
			name: "seal",
			op: func(h *simHarness, attrs *types.KeyAttributes, _ *tpm2.CreateResponse) error {
				_, err := h.TPM.SealKey(attrs, h.Backend, true)
				return err
			},
		},
		{
			name: "unseal a stored object",
			op: func(h *simHarness, attrs *types.KeyAttributes, _ *tpm2.CreateResponse) error {
				_, err := h.TPM.UnsealKey(attrs, h.Backend)
				return err
			},
		},
		{
			name: "unseal blobs",
			op: func(h *simHarness, attrs *types.KeyAttributes, sealed *tpm2.CreateResponse) error {
				_, err := h.TPM.unsealBlobs(context.Background(), attrs, h.Backend,
					sealed.OutPublic.Bytes(), sealed.OutPrivate.Buffer)
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newSimHarness(t, nil)
			sim := h.TPM.transport
			t.Cleanup(func() { h.TPM.transport = sim })

			password := tpmBackedPassword(t, h, "panic-password-source", "tpm-backed-pin")
			callerAttrs := func() *types.KeyAttributes {
				attrs := sealedKeyAttrs(t, h, cn, false, password)
				attrs.TPMAttributes = nil
				return attrs
			}
			sealAttrs := callerAttrs()
			sealAttrs.SealData = types.NewSealData([]byte(sealPanicSecret))
			sealed, err := h.TPM.SealKey(sealAttrs, h.Backend, true)
			require.NoError(t, err)

			counted := callerAttrs()
			counter := &latePanicTransport{TPM: sim}
			h.TPM.transport = counter
			require.NoError(t, tt.op(h, counted, sealed))
			h.TPM.transport = sim
			require.NotNil(t, counted.TPMAttributes, "a completed operation must fill in the caller's attributes")

			attrs := callerAttrs()
			before := *attrs
			h.TPM.transport = &latePanicTransport{TPM: sim, panicAfter: counter.sent}
			require.PanicsWithValue(t, "panic after a TPM command", func() { _ = tt.op(h, attrs, sealed) })
			h.TPM.transport = sim
			// Compared without require.Equal: its failure message would dump the
			// attributes and read the password's protected memory.
			require.True(t, attrs.TPMAttributes == before.TPMAttributes, "the panic changed the caller's TPM attributes")
			require.True(t, attrs.SealData == before.SealData, "the panic changed the caller's sealed data")
			require.True(t, attrs.Password == before.Password, "the panic changed the caller's password")
		})
	}
}

// authRecorder is a backend that keeps the password of the attributes a seal or
// unseal reads or saves a blob with.
type authRecorder struct {
	KeyBackend
	used types.Password
}

// Get implements KeyBackend.
func (b *authRecorder) Get(attrs *types.KeyAttributes, ext types.FSExtension) ([]byte, error) {
	b.used = attrs.Password
	return b.KeyBackend.Get(attrs, ext)
}

// Save implements KeyBackend.
func (b *authRecorder) Save(attrs *types.KeyAttributes, data []byte, ext types.FSExtension, overwrite bool) error {
	b.used = attrs.Password
	return b.KeyBackend.Save(attrs, data, ext, overwrite)
}

// unloadedStorageParent creates a storage key under the shared SRK and returns
// it as a parent each operation loads from its blobs and flushes at its end.
func unloadedStorageParent(t *testing.T, h *simHarness, cn string) *types.KeyAttributes {
	t.Helper()
	srk, err := h.TPM.SSRKAttributes()
	require.NoError(t, err)
	return unloadedStorageParentUnder(t, h, srk, cn)
}

// unloadedStorageParentUnder is unloadedStorageParent under a given SRK.
func unloadedStorageParentUnder(t *testing.T, h *simHarness, srk *types.KeyAttributes, cn string) *types.KeyAttributes {
	t.Helper()
	parent := sealedKeyAttrs(t, h, cn, false, mustPassword(t, []byte("storage-parent-pin")))
	parent.Parent = srk
	parent.KeyType = types.KeyTypeStorage
	require.NoError(t, h.TPM.CreateStorageKey(parent, h.Backend))
	private, err := h.Backend.Get(parent, store.FSEXT_PRIVATE_BLOB)
	require.NoError(t, err)
	public, err := h.Backend.Get(parent, store.FSEXT_PUBLIC_BLOB)
	require.NoError(t, err)
	parent.TPMAttributes.PrivateKeyBlob = private
	parent.TPMAttributes.BPublic = tpm2.BytesAs2B[tpm2.TPMTPublic](public)
	require.Zero(t, parent.TPMAttributes.Handle, "the parent must not be loaded")
	return parent
}

// TestSealOperations_PanicInParentFlush panics while a seal or unseal under a
// TPM-backed password flushes its transient parent, the last command it sends.
// The caller must get no outputs, the resolved password and a generated secret
// must be wiped, and the next operation on the same TPM must finish.
func TestSealOperations_PanicInParentFlush(t *testing.T) {
	const cn = "panic-parent-flush"
	tests := []struct {
		name  string
		seals bool
		op    func(h *simHarness, attrs *types.KeyAttributes, backend KeyBackend, sealed *tpm2.CreateResponse) error
	}{
		{
			name:  "seal",
			seals: true,
			op: func(h *simHarness, attrs *types.KeyAttributes, backend KeyBackend, _ *tpm2.CreateResponse) error {
				_, err := h.TPM.SealKey(attrs, backend, true)
				return err
			},
		},
		{
			name: "unseal a stored object",
			op: func(h *simHarness, attrs *types.KeyAttributes, backend KeyBackend, _ *tpm2.CreateResponse) error {
				_, err := h.TPM.UnsealKey(attrs, backend)
				return err
			},
		},
		{
			name: "unseal blobs",
			op: func(h *simHarness, attrs *types.KeyAttributes, backend KeyBackend, sealed *tpm2.CreateResponse) error {
				_, err := h.TPM.unsealBlobs(context.Background(), attrs, backend,
					sealed.OutPublic.Bytes(), sealed.OutPrivate.Buffer)
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newSimHarness(t, nil)
			sim := h.TPM.transport
			t.Cleanup(func() { h.TPM.transport = sim })

			password := tpmBackedPassword(t, h, "panic-password-source", "tpm-backed-pin")
			parent := unloadedStorageParent(t, h, "panic-storage-parent")
			callerAttrs := func() *types.KeyAttributes {
				attrs := sealedKeyAttrs(t, h, cn, false, password)
				attrs.Parent = parent
				attrs.TPMAttributes = nil
				return attrs
			}
			sealed, err := h.TPM.SealKey(callerAttrs(), h.Backend, true)
			require.NoError(t, err)
			baseline := loadedHandles(t, sim)

			counted := callerAttrs()
			counter := &latePanicTransport{TPM: sim}
			h.TPM.transport = counter
			require.NoError(t, tt.op(h, counted, h.Backend, sealed))
			h.TPM.transport = sim
			require.NotNil(t, counted.TPMAttributes, "a completed operation must fill in the caller's attributes")
			require.Equal(t, tt.seals, counted.SealData != nil, "only a seal hands generated data over")
			require.Equal(t, tpm2.TPMCCFlushContext, tpm2.TPMCC(binary.BigEndian.Uint32(counter.last[tpmCCOffset:tpmCCOffset+4])))
			handle := binary.BigEndian.Uint32(counter.last[tpmCCOffset+4:])
			require.Equal(t, uint32(tpm2.TPMHTTransient), handle>>24, "the last command must flush the parent")

			attrs := callerAttrs()
			recorder := &authRecorder{KeyBackend: h.Backend}
			// The seal's own copy of the attributes reaches the backend, and
			// with it the secret the seal generated.
			var generated types.SealData
			var backend KeyBackend = recorder
			if tt.seals {
				backend = &saveHookBackend{KeyBackend: recorder, onSave: func(saved *types.KeyAttributes) error {
					recorder.used = saved.Password
					generated = saved.SealData
					return nil
				}}
			}
			h.TPM.transport = &latePanicTransport{TPM: sim, panicAfter: counter.sent}
			require.PanicsWithValue(t, "panic after a TPM command", func() { _ = tt.op(h, attrs, backend, sealed) })
			h.TPM.transport = sim

			require.True(t, attrs.TPMAttributes == nil, "the panic handed over the TPM attributes")
			require.True(t, attrs.SealData == nil, "the panic handed over the sealed data")
			require.True(t, attrs.Password == password, "the panic changed the caller's password")
			if tt.seals {
				require.NotNil(t, generated)
				require.True(t, bytes.Equal(make([]byte, 32), generated.Bytes()), "the panic left the generated secret in memory")
			}
			require.Equal(t, baseline, loadedHandles(t, sim), "the panic left a session or an object loaded")
			require.NoError(t, runWithin(t, sealPanicTimeout, func() error {
				return tt.op(h, callerAttrs(), h.Backend, sealed)
			}), "the operation after the recovered panic")
			require.True(t, recorder.used != nil, "the backend must see the operation's attributes")
			require.True(t, recorder.used != password, "the operation must run with a resolved copy of the password")
			require.Nil(t, recorder.used.Bytes(), "the panic left the resolved password in memory")
		})
	}
}

// TestLockForKey_PanicInParentFlush panics while the end function of
// lockForKey flushes the transient parent. The outputs must not be handed over,
// the resolved passwords of the key, of its parent and of the parent's own
// parent must be wiped, and the operation lock must be free again. The flush
// reached the TPM and must not be sent again.
func TestLockForKey_PanicInParentFlush(t *testing.T) {
	h := newSimHarness(t, nil)
	sim := h.TPM.transport
	t.Cleanup(func() { h.TPM.transport = sim })

	srk := createPlatformPolicySRK(t, h, mustPassword(t, []byte("srk-pin")))
	srk.Password = tpmBackedPassword(t, h, "panic-srk-source", "srk-pin")
	parent := unloadedStorageParentUnder(t, h, srk, "panic-storage-parent")
	parent.Password = tpmBackedPassword(t, h, "panic-parent-source", "storage-parent-pin")
	keyAttrs := sealedKeyAttrs(t, h, "panic-lock", false,
		tpmBackedPassword(t, h, "panic-password-source", "tpm-backed-pin"))
	keyAttrs.Parent = parent
	keyAttrs.TPMAttributes = nil
	baseline := loadedHandles(t, sim)

	attrs, end, err := h.TPM.lockForKey(keyAttrs)
	require.NoError(t, err)
	require.Equal(t, []byte("tpm-backed-pin"), attrs.Password.Bytes())
	require.Equal(t, []byte("storage-parent-pin"), attrs.Parent.Password.Bytes())
	// The copy unloadedParent resolved, which only releaseParent clears.
	srkPassword := attrs.Parent.Parent.Password
	require.True(t, srkPassword != srk.Password, "the operation must run with a resolved copy of the SRK's password")
	require.Equal(t, []byte("srk-pin"), srkPassword.Bytes())
	attrs.TPMAttributes = &types.TPMAttributes{}
	attrs.SealData = types.NewSealData([]byte(sealPanicSecret))

	late := &latePanicTransport{TPM: sim, panicAfter: 1}
	h.TPM.transport = late
	require.PanicsWithValue(t, "panic after a TPM command", end)
	h.TPM.transport = sim
	require.Equal(t, 1, late.sent, "the flush must be sent exactly once")
	require.Equal(t, baseline, loadedHandles(t, sim), "the flush must leave only the parent unloaded")

	require.True(t, keyAttrs.TPMAttributes == nil, "the panic handed over the TPM attributes")
	require.True(t, keyAttrs.SealData == nil, "the panic handed over the sealed data")
	require.Nil(t, attrs.Password.Bytes(), "the panic left the key's resolved password in memory")
	require.Nil(t, attrs.Parent.Password.Bytes(), "the panic left the parent's resolved password in memory")
	require.Nil(t, srkPassword.Bytes(), "the panic left the SRK's resolved password in memory")
	require.NoError(t, runWithin(t, sealPanicTimeout, func() error {
		h.TPM.lockSessions()()
		return nil
	}))
}

// flushHookTransport runs beforeFlush before it forwards a TPM2_FlushContext
// and afterFlush once the TPM has answered it. Either may panic or be nil. All
// other commands reach the TPM.
type flushHookTransport struct {
	transport.TPM
	beforeFlush func()
	afterFlush  func()
}

// Send implements transport.TPM.
func (p *flushHookTransport) Send(input []byte) ([]byte, error) {
	if len(input) < tpmCCOffset+4 {
		return nil, errShortTPMCommand
	}
	flush := tpm2.TPMCC(binary.BigEndian.Uint32(input[tpmCCOffset:tpmCCOffset+4])) == tpm2.TPMCCFlushContext
	if flush && p.beforeFlush != nil {
		p.beforeFlush()
	}
	response, err := p.TPM.Send(input)
	if flush && p.afterFlush != nil {
		p.afterFlush()
	}
	return response, err
}

// TestLockForKey_PanicAfterParentFlushKeepsOtherObject panics once the flush
// of the transient parent took effect and the TPM has given the freed handle
// to an object created without the operation lock. That object must stay
// loaded.
func TestLockForKey_PanicAfterParentFlushKeepsOtherObject(t *testing.T) {
	const panicValue = "panic after the parent flush"
	h := newSimHarness(t, nil)
	sim := h.TPM.transport
	t.Cleanup(func() { h.TPM.transport = sim })

	keyAttrs := sealedKeyAttrs(t, h, "panic-lock", false, mustPassword(t, []byte("object-password")))
	keyAttrs.Parent = unloadedStorageParent(t, h, "panic-storage-parent")
	attrs, end, err := h.TPM.lockForKey(keyAttrs)
	require.NoError(t, err)
	parentHandle := attrs.Parent.TPMAttributes.Handle
	// The TPM hands out its lowest free handle. Loading the parent left the
	// one below it free, so it is taken first.
	filler, err := h.TPM.CreateActivationKey()
	require.NoError(t, err)
	require.Less(t, filler.Handle, parentHandle, "the parent's handle must be the lowest one once it is flushed")

	var other *ActivationKey
	var errOther error
	h.TPM.transport = &flushHookTransport{TPM: sim, afterFlush: func() {
		if other == nil && errOther == nil {
			other, errOther = h.TPM.CreateActivationKey()
			panic(panicValue)
		}
	}}
	require.PanicsWithValue(t, panicValue, end)
	h.TPM.transport = sim

	require.NoError(t, errOther)
	require.Equal(t, parentHandle, other.Handle, "the second object must get the freed handle")
	require.True(t, loadedHandles(t, sim)[other.Handle], "the panic evicted the object of another operation")
	name, _, err := h.TPM.ReadHandle(other.Handle)
	require.NoError(t, err)
	require.Equal(t, other.Name, name, "the handle must still name the second object")
	h.TPM.Flush(other.Handle)
	h.TPM.Flush(filler.Handle)
}

// TestLockForKey_PanicBeforeParentFlush panics before the flush of the
// transient parent reaches the TPM. The flush must be tried once, under the
// operation lock, and the panic must reach the caller with the passwords wiped
// and the lock free. The parent stays loaded, and the next operation must
// still succeed beside it.
func TestLockForKey_PanicBeforeParentFlush(t *testing.T) {
	const panicValue = "panic before the parent flush"
	h := newSimHarness(t, nil)
	sim := h.TPM.transport
	t.Cleanup(func() { h.TPM.transport = sim })

	keyAttrs := sealedKeyAttrs(t, h, "panic-lock", false,
		tpmBackedPassword(t, h, "panic-password-source", "tpm-backed-pin"))
	keyAttrs.Parent = unloadedStorageParent(t, h, "panic-storage-parent")
	baseline := loadedHandles(t, sim)

	attrs, end, err := h.TPM.lockForKey(keyAttrs)
	require.NoError(t, err)
	parentHandle := attrs.Parent.TPMAttributes.Handle
	require.True(t, loadedHandles(t, sim)[parentHandle], "the parent must be loaded")

	flushes, unlocked := 0, 0
	h.TPM.transport = &flushHookTransport{TPM: sim, beforeFlush: func() {
		flushes++
		if h.TPM.operations.mu.TryLock() {
			h.TPM.operations.mu.Unlock()
			unlocked++
		}
		panic(panicValue)
	}}
	require.PanicsWithValue(t, panicValue, end)
	h.TPM.transport = sim

	require.Equal(t, 1, flushes, "the flush must be tried exactly once")
	require.Zero(t, unlocked, "the flush must run under the operation lock")
	require.Nil(t, attrs.Password.Bytes(), "the panic left the resolved password in memory")
	require.True(t, loadedHandles(t, sim)[parentHandle], "the flush never reached the TPM")
	require.NoError(t, runWithin(t, sealPanicTimeout, func() error {
		_, err := h.TPM.SealKey(keyAttrs, h.Backend, true)
		return err
	}), "the operation after the recovered panic")
	h.TPM.Flush(parentHandle)
	require.Equal(t, baseline, loadedHandles(t, sim), "only the parent may have stayed loaded")
}

// readerFunc is a random source made of one function.
type readerFunc func(data []byte) (int, error)

// Read implements io.Reader.
func (f readerFunc) Read(data []byte) (int, error) { return f(data) }

// TestSealKey_FailedRandomReadWipesSecret ends the read of a generated secret
// with a panic or an error once the random bytes are in the seal's buffer. That
// very buffer must be wiped.
func TestSealKey_FailedRandomReadWipesSecret(t *testing.T) {
	errRead := errors.New("the random source failed after its last byte")
	tests := []struct {
		name       string
		read       func(t *testing.T, h *simHarness, data []byte) (int, error)
		panicValue string
	}{
		{
			name: "the source panics",
			read: func(_ *testing.T, _ *simHarness, data []byte) (int, error) {
				copy(data, bytes.Repeat([]byte{0xA5}, len(data)))
				panic("panic in the random source")
			},
			panicValue: "panic in the random source",
		},
		{
			name: "the session of GetRandom panics as it closes",
			read: func(t *testing.T, h *simHarness, data []byte) (int, error) {
				sim := h.TPM.transport
				counter := &latePanicTransport{TPM: sim}
				h.TPM.transport = counter
				_, err := h.TPM.readLocked(make([]byte, len(data)))
				h.TPM.transport = sim
				require.NoError(t, err)
				require.Equal(t, tpm2.TPMCCFlushContext,
					tpm2.TPMCC(binary.BigEndian.Uint32(counter.last[tpmCCOffset:tpmCCOffset+4])))
				h.TPM.transport = &latePanicTransport{TPM: sim, panicAfter: counter.sent}
				return h.TPM.readLocked(data)
			},
			panicValue: "panic after a TPM command",
		},
		{
			name: "the source returns an error",
			read: func(_ *testing.T, _ *simHarness, data []byte) (int, error) {
				copy(data, bytes.Repeat([]byte{0xA5}, len(data)))
				return len(data), errRead
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newSimHarness(t, nil)
			sim, random := h.TPM.transport, h.TPM.random
			t.Cleanup(func() { h.TPM.transport, h.TPM.random = sim, random })

			var secret, written []byte
			h.TPM.random = readerFunc(func(data []byte) (int, error) {
				secret = data
				defer func() { written = bytes.Clone(data) }()
				return tt.read(t, h, data)
			})
			attrs := sealedKeyAttrs(t, h, "panic-random", false, mustPassword(t, []byte("object-password")))
			seal := func() error {
				_, err := h.TPM.SealKey(attrs, h.Backend, true)
				return err
			}
			if tt.panicValue != "" {
				require.PanicsWithValue(t, tt.panicValue, func() { _ = seal() })
			} else {
				require.ErrorIs(t, seal(), errRead)
			}

			zero := make([]byte, 32)
			require.Len(t, written, len(zero))
			require.False(t, bytes.Equal(zero, written), "the source must have written the secret")
			require.True(t, bytes.Equal(zero, secret), "the generated secret is left in memory")
			require.True(t, attrs.SealData == nil, "the caller must receive no sealed data")
		})
	}
}

// TestReadChunk_WipesResponse reads random bytes and looks at the buffer of the
// TPM's response while the session that encrypted them is closed. The buffer
// must be wiped by then, so that a panic in the close leaves nothing in it.
func TestReadChunk_WipesResponse(t *testing.T) {
	const panicValue = "panic while the GetRandom session closes"
	for _, panics := range []bool{false, true} {
		t.Run(fmt.Sprintf("close panics %t", panics), func(t *testing.T) {
			h := newSimHarness(t, nil)
			sim := h.TPM.transport
			t.Cleanup(func() { h.TPM.transport = sim })

			var response, received []byte
			getRandom := func(cmd tpm2.GetRandom, tr transport.TPM, sess ...tpm2.Session) (*tpm2.GetRandomResponse, error) {
				rsp, err := cmd.Execute(tr, sess...)
				if err == nil {
					response = rsp.RandomBytes.Buffer
					received = bytes.Clone(response)
				}
				return rsp, err
			}
			var atClose []byte
			h.TPM.transport = &flushHookTransport{TPM: sim, afterFlush: func() {
				if response == nil {
					return
				}
				atClose = bytes.Clone(response)
				if panics {
					panic(panicValue)
				}
			}}

			data := make([]byte, 32)
			read := func() {
				n, err := h.TPM.readChunkWith(getRandom, data, len(data))
				require.NoError(t, err)
				require.Equal(t, len(data), n)
			}
			if panics {
				require.PanicsWithValue(t, panicValue, read)
			} else {
				read()
			}

			zero := make([]byte, len(data))
			require.Len(t, received, len(data))
			require.False(t, bytes.Equal(zero, received), "the TPM must have returned random bytes")
			require.True(t, bytes.Equal(received, data), "the caller must receive the random bytes")
			require.Len(t, atClose, len(data), "the session must be closed after the response arrived")
			require.True(t, bytes.Equal(zero, atClose), "the response still held the random bytes while the session closed")
			require.True(t, bytes.Equal(zero, response), "the random bytes are left in the response")
		})
	}
}

// saveHookBackend runs onSave in place of saving a blob.
type saveHookBackend struct {
	KeyBackend
	onSave func(attrs *types.KeyAttributes) error
}

// Save implements KeyBackend.
func (b *saveHookBackend) Save(attrs *types.KeyAttributes, _ []byte, _ types.FSExtension, _ bool) error {
	return b.onSave(attrs)
}

// TestSealKey_PanicClearsGeneratedSealData panics while the key pair is saved,
// after the seal has its data. Data the seal generated must be wiped, and the
// caller must not be left holding the wiped bytes; data the caller supplied
// must still read as before.
func TestSealKey_PanicClearsGeneratedSealData(t *testing.T) {
	const panicValue = "panic while the key pair is saved"
	tests := []struct {
		name      string
		tpmBacked bool
		supplied  bool
	}{
		{name: "generated under a TPM-backed password", tpmBacked: true},
		{name: "generated under an ordinary password"},
		{name: "supplied under a TPM-backed password", tpmBacked: true, supplied: true},
		{name: "supplied under an ordinary password", supplied: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newSimHarness(t, nil)
			password := mustPassword(t, []byte("object-password"))
			if tt.tpmBacked {
				password = tpmBackedPassword(t, h, "panic-password-source", "tpm-backed-pin")
			}
			attrs := sealedKeyAttrs(t, h, "panic-generated", false, password)
			if tt.supplied {
				attrs.SealData = types.NewSealData([]byte(sealPanicSecret))
			}
			supplied := attrs.SealData

			var used types.SealData
			var during []byte
			backend := &saveHookBackend{KeyBackend: h.Backend, onSave: func(saved *types.KeyAttributes) error {
				used = saved.SealData
				during = used.Bytes()
				panic(panicValue)
			}}
			require.PanicsWithValue(t, panicValue, func() { _, _ = h.TPM.SealKey(attrs, backend, true) })

			require.True(t, attrs.SealData == supplied, "the panic changed the caller's sealed data")
			if tt.supplied {
				require.Equal(t, []byte(sealPanicSecret), supplied.Bytes())
				return
			}
			zero := make([]byte, 32)
			require.Len(t, during, len(zero))
			require.False(t, bytes.Equal(zero, during), "the seal must have generated a secret")
			require.True(t, bytes.Equal(zero, used.Bytes()), "the panic left the generated secret in memory")
		})
	}
}

// TestSealKey_ErrorHandsOverOutputs fails the save of the key pair after the
// seal has generated its data under a TPM-backed password. The caller must
// receive the error, the TPM attributes and the generated data, not wiped.
func TestSealKey_ErrorHandsOverOutputs(t *testing.T) {
	h := newSimHarness(t, nil)
	attrs := sealedKeyAttrs(t, h, "error-outputs", false,
		tpmBackedPassword(t, h, "panic-password-source", "tpm-backed-pin"))
	attrs.TPMAttributes = nil
	require.True(t, attrs.SealData == nil, "the seal must generate its data")

	errSave := errors.New("the key pair cannot be saved")
	var tpmAttrs *types.TPMAttributes
	var generated []byte
	backend := &saveHookBackend{KeyBackend: h.Backend, onSave: func(saved *types.KeyAttributes) error {
		tpmAttrs = saved.TPMAttributes
		generated = saved.SealData.Bytes()
		return errSave
	}}
	response, err := h.TPM.SealKey(attrs, backend, true)
	require.ErrorIs(t, err, errSave)
	require.Nil(t, response)
	require.NotNil(t, tpmAttrs)
	require.True(t, attrs.TPMAttributes == tpmAttrs, "the caller must receive the TPM attributes")
	require.True(t, attrs.SealData != nil, "the caller must receive the generated data")
	require.Len(t, generated, 32)
	require.False(t, bytes.Equal(make([]byte, 32), generated), "the seal must have generated a secret")
	require.True(t, bytes.Equal(generated, attrs.SealData.Bytes()), "the caller must receive the data that was sealed")
}

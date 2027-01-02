//go:build tpm_simulator

package tpm2

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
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
// counted from zero. It counts every command but TPM2_FlushContext, and of
// those the flush of a session that follows a TPM2_Load: the loaded object has
// no other owner yet. A negative panicAt never panics.
type panicTransport struct {
	transport.TPM
	panicAt int
	sent    int
	// loadFlushes counts the session flushes that followed a load.
	loadFlushes int
	afterLoad   bool
}

// Send implements transport.TPM.
func (p *panicTransport) Send(input []byte) ([]byte, error) {
	if len(input) < tpmCCOffset+4 {
		return nil, errShortTPMCommand
	}
	counted := true
	if cc := commandCode(input); cc == tpm2.TPMCCFlushContext {
		counted = p.afterLoad && isSessionHandle(tpm2.TPMHandle(binary.BigEndian.Uint32(input[tpmHandleOffset:tpmHandleOffset+4])))
		if counted {
			p.loadFlushes++
		}
	} else {
		p.afterLoad = cc == tpm2.TPMCCLoad
	}
	if counted {
		p.sent++
		if p.sent-1 == p.panicAt {
			panic("panic beneath a TPM command")
		}
	}
	return p.TPM.Send(input)
}

// isSessionHandle reports whether handle names an HMAC or a policy session.
func isSessionHandle(handle tpm2.TPMHandle) bool {
	kind := tpm2.TPMHT(handle >> 24)
	return kind == tpm2.TPMHTHMACSession || kind == tpm2.TPMHTPolicySession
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
// unseal in turn, and at the session flush after a load. The panic must reach
// the caller, no session or object the operation opened may stay loaded, and
// the same operation must then succeed on the same TPM2.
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
		// loadSession is set when the storage parent has an auth value, so
		// the load has a session of its own to flush.
		loadSession bool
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
			loadSession: true,
		},
		{
			name: "unseal blobs under a parent with an auth value",
			setup: func(t *testing.T) (*TPM2, func() error) {
				f := newPolicyFixture(t)
				attrs := sealedKeyAttrsUnder(f.srk, "panic-parent-auth", mustPassword(t, []byte("object-password")))
				ctx := context.Background()
				sealed, err := f.h.TPM.Seal(ctx, []byte(sealPanicSecret), &types.SealOptions{KeyAttributes: attrs})
				require.NoError(t, err)
				require.NotEmpty(t, sealed.TPMPublic, "the unseal must take the blob path")
				return f.h.TPM, unsealed(func() ([]byte, error) {
					return f.h.TPM.Unseal(ctx, sealed, &types.UnsealOptions{KeyAttributes: attrs})
				})
			},
			loadSession: true,
		},
		{
			// The load opens the parent's session itself, and the caller owns
			// the loaded object only once the call returns.
			name: "load a stored key pair under a parent with an auth value",
			setup: func(t *testing.T) (*TPM2, func() error) {
				f := newPolicyFixture(t)
				attrs := f.keyAttrs("panic-load", mustPassword(t, []byte("object-password")))
				_, err := f.h.TPM.CreateECDSA(attrs, f.h.Backend, false)
				require.NoError(t, err)
				return f.h.TPM, func() error {
					loaded, err := f.h.TPM.LoadKeyPair(attrs, nil, f.h.Backend)
					if err == nil {
						f.h.TPM.Flush(loaded.ObjectHandle)
					}
					return err
				}
			},
			loadSession: true,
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
			require.Equal(t, tt.loadSession, counter.loadFlushes > 0, "a session flushed after a load")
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
	// beforePanic runs just before the panic, when it is set.
	beforePanic func()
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
		if p.beforePanic != nil {
			p.beforePanic()
		}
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

// unloadedStorageParent creates a storage key and returns it as a parent each
// operation loads from its blobs and flushes at its end.
func unloadedStorageParent(t *testing.T, h *simHarness, cn string) *types.KeyAttributes {
	t.Helper()
	parent := sealedKeyAttrs(t, h, cn, false, mustPassword(t, []byte("storage-parent-pin")))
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
// getHookBackend runs onGet before it reads a blob.
type getHookBackend struct {
	KeyBackend
	onGet func()
}

// Get implements KeyBackend.
func (b *getHookBackend) Get(attrs *types.KeyAttributes, ext types.FSExtension) ([]byte, error) {
	b.onGet()
	return b.KeyBackend.Get(attrs, ext)
}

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
			// An unseal reads the backend after it copied the caller's
			// attributes. Seal data set there differs from that copy, so any
			// write of it by the unseal shows.
			var sentinel types.SealData
			var countedBackend KeyBackend = h.Backend
			if !tt.seals {
				sentinel = types.NewSealData([]byte("set while the unseal runs"))
				countedBackend = &getHookBackend{KeyBackend: h.Backend, onGet: func() { counted.SealData = sentinel }}
			}
			require.NoError(t, tt.op(h, counted, countedBackend, sealed))
			h.TPM.transport = sim
			require.NotNil(t, counted.TPMAttributes, "a completed operation must fill in the caller's attributes")
			if tt.seals {
				require.True(t, counted.SealData != nil, "a seal must hand generated data over")
			} else {
				require.True(t, sentinel != nil && counted.SealData == sentinel, "an unseal must not write the caller's seal data")
				require.Equal(t, []byte("set while the unseal runs"), sentinel.Bytes(), "an unseal must not wipe the caller's seal data")
			}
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
// the resolved passwords of the key and of its parent must be wiped, and the
// operation lock must be free again.
// TestSealKey_PanicInParentFlushSparesWaitingSeal panics while a seal that
// generated its secret flushes the transient parent. Another seal of the same
// attributes waits for the operation lock at that moment. The shared attributes
// must hold no outputs before the lock is freed, and the second seal must store
// and hand over a secret of its own. Under -race a write to the shared
// attributes after the lock is freed is reported.
func TestSealKey_PanicInParentFlushSparesWaitingSeal(t *testing.T) {
	for _, tpmBacked := range []bool{false, true} {
		name := "ordinary password"
		if tpmBacked {
			name = "TPM-backed password"
		}
		t.Run(name, func(t *testing.T) {
			h := newSimHarness(t, nil)
			sim := h.TPM.transport
			t.Cleanup(func() { h.TPM.transport = sim })

			password := mustPassword(t, []byte("object-password"))
			if tpmBacked {
				password = NewPlatformPassword(h.Logger, &pinSource{pin: "tpm-backed-pin"},
					&types.KeyAttributes{CN: "source"}, h.Backend)
			}
			parent := unloadedStorageParent(t, h, "panic-storage-parent")
			callerAttrs := func() *types.KeyAttributes {
				attrs := sealedKeyAttrs(t, h, "panic-waiting-seal", false, password)
				attrs.Parent = parent
				attrs.TPMAttributes = nil
				return attrs
			}
			counter := &latePanicTransport{TPM: sim}
			h.TPM.transport = counter
			_, err := h.TPM.SealKey(callerAttrs(), h.Backend, true)
			require.NoError(t, err)

			shared := callerAttrs()
			var published bool
			waiting := make(chan error, 1)
			// The transport panics once, so the second seal runs on it as well.
			h.TPM.transport = &latePanicTransport{TPM: sim, panicAfter: counter.sent, beforePanic: func() {
				published = shared.SealData != nil || shared.TPMAttributes != nil
				go func() {
					_, err := h.TPM.SealKey(shared, h.Backend, true)
					waiting <- err
				}()
			}}
			require.PanicsWithValue(t, "panic after a TPM command", func() {
				_, _ = h.TPM.SealKey(shared, h.Backend, true)
			})
			require.NoError(t, runWithin(t, sealPanicTimeout, func() error { return <-waiting }))
			h.TPM.transport = sim

			require.False(t, published, "the seal handed its outputs over before its parent was flushed")
			require.True(t, shared.SealData != nil, "the second seal must hand its secret over")
			secret := shared.SealData.Bytes()
			require.False(t, bytes.Equal(make([]byte, 32), secret), "the second seal hands over wiped data")
			stored, err := h.TPM.UnsealKey(shared, h.Backend)
			require.NoError(t, err)
			require.True(t, bytes.Equal(stored, secret), "the caller holds a secret that is not the stored one")
		})
	}
}

func TestLockForKey_PanicInParentFlush(t *testing.T) {
	h := newSimHarness(t, nil)
	sim := h.TPM.transport
	t.Cleanup(func() { h.TPM.transport = sim })

	parent := unloadedStorageParent(t, h, "panic-storage-parent")
	parent.Password = tpmBackedPassword(t, h, "panic-parent-source", "storage-parent-pin")
	keyAttrs := sealedKeyAttrs(t, h, "panic-lock", false,
		tpmBackedPassword(t, h, "panic-password-source", "tpm-backed-pin"))
	keyAttrs.Parent = parent
	keyAttrs.TPMAttributes = nil

	attrs, end, err := h.TPM.lockForKey(keyAttrs)
	require.NoError(t, err)
	require.Equal(t, []byte("tpm-backed-pin"), attrs.Password.Bytes())
	require.Equal(t, []byte("storage-parent-pin"), attrs.Parent.Password.Bytes())
	attrs.TPMAttributes = &types.TPMAttributes{}
	attrs.SealData = types.NewSealData([]byte(sealPanicSecret))

	h.TPM.transport = &latePanicTransport{TPM: sim, panicAfter: 1}
	require.PanicsWithValue(t, "panic after a TPM command", end)
	h.TPM.transport = sim

	require.True(t, keyAttrs.TPMAttributes == nil, "the panic handed over the TPM attributes")
	require.True(t, keyAttrs.SealData == nil, "the panic handed over the sealed data")
	require.Nil(t, attrs.Password.Bytes(), "the panic left the key's resolved password in memory")
	require.Nil(t, attrs.Parent.Password.Bytes(), "the panic left the parent's resolved password in memory")
	require.NoError(t, runWithin(t, sealPanicTimeout, func() error {
		h.TPM.lockSessions()()
		return nil
	}))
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
// receive the error and the TPM attributes, and not the generated data, which
// was never stored and must be wiped.
func TestSealKey_ErrorHandsOverOutputs(t *testing.T) {
	h := newSimHarness(t, nil)
	attrs := sealedKeyAttrs(t, h, "error-outputs", false,
		tpmBackedPassword(t, h, "panic-password-source", "tpm-backed-pin"))
	attrs.TPMAttributes = nil
	require.True(t, attrs.SealData == nil, "the seal must generate its data")

	errSave := errors.New("the key pair cannot be saved")
	var tpmAttrs *types.TPMAttributes
	var used types.SealData
	var generated []byte
	backend := &saveHookBackend{KeyBackend: h.Backend, onSave: func(saved *types.KeyAttributes) error {
		tpmAttrs = saved.TPMAttributes
		used = saved.SealData
		generated = used.Bytes()
		return errSave
	}}
	response, err := h.TPM.SealKey(attrs, backend, true)
	require.ErrorIs(t, err, errSave)
	require.Nil(t, response)
	require.NotNil(t, tpmAttrs)
	require.True(t, attrs.TPMAttributes == tpmAttrs, "the caller must receive the TPM attributes")
	require.True(t, attrs.SealData == nil, "the caller must not receive data that was not stored")
	require.Len(t, generated, 32)
	require.False(t, bytes.Equal(make([]byte, 32), generated), "the seal must have generated a secret")
	require.True(t, bytes.Equal(make([]byte, 32), used.Bytes()), "the error left the generated secret in memory")
}

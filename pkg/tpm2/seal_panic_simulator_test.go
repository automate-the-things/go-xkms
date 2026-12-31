//go:build tpm_simulator

package tpm2

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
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
}

// latePanicTransport panics once the TPM has answered command number panicAfter,
// counted from one over every command. Zero never panics.
type latePanicTransport struct {
	transport.TPM
	panicAfter int
	sent       int
}

// Send implements transport.TPM.
func (p *latePanicTransport) Send(input []byte) ([]byte, error) {
	response, err := p.TPM.Send(input)
	p.sent++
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

			sourceAttrs := func() *types.KeyAttributes {
				return sealedKeyAttrs(t, h, "panic-password-source", false, mustPassword(t, []byte("source-pin")))
			}
			source := sourceAttrs()
			source.SealData = types.NewSealData([]byte("tpm-backed-pin"))
			_, err := h.TPM.SealKey(source, h.Backend, true)
			require.NoError(t, err)
			password := NewPlatformPassword(slog.New(slog.NewTextHandler(io.Discard, nil)),
				h.TPM, sourceAttrs(), h.Backend)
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

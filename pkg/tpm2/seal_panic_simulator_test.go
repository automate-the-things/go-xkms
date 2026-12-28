//go:build tpm_simulator

package tpm2

import (
	"bytes"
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
}

// Send implements transport.TPM.
func (p *latePanicTransport) Send(input []byte) ([]byte, error) {
	if len(input) < tpmCCOffset+4 {
		return nil, errShortTPMCommand
	}
	response, err := p.TPM.Send(input)
	p.sent++
	if p.sent == p.panicAfter {
		panic("panic after a TPM command")
	}
	return response, err
}

// tpmBackedPassword seals a password under h and returns the PlatformPassword
// that unseals it.
func tpmBackedPassword(t *testing.T, h *simHarness) types.Password {
	t.Helper()
	sourceAttrs := func() *types.KeyAttributes {
		return sealedKeyAttrs(t, h, "panic-password-source", false, mustPassword(t, []byte("source-pin")))
	}
	source := sourceAttrs()
	source.SealData = types.NewSealData([]byte("tpm-backed-pin"))
	_, err := h.TPM.SealKey(source, h.Backend, true)
	require.NoError(t, err)
	return NewPlatformPassword(slog.New(slog.NewTextHandler(io.Discard, nil)),
		h.TPM, sourceAttrs(), h.Backend)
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

			password := tpmBackedPassword(t, h)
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
				password = tpmBackedPassword(t, h)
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
	attrs := sealedKeyAttrs(t, h, "error-outputs", false, tpmBackedPassword(t, h))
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

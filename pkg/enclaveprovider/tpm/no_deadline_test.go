package tpm

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-tpm/tpm2"
)

// heldStream is a device file without deadlines: a read blocks until release
// is closed, whatever happens to the call, and then returns TPM_RC_FAILURE.
type heldStream struct{ release chan struct{} }

func (s heldStream) Write(b []byte) (int, error) { return len(b), nil }

func (s heldStream) Read(b []byte) (int, error) {
	<-s.release
	return copy(b, binary.BigEndian.AppendUint32([]byte{0x80, 0x01, 0, 0, 0, 10}, uint32(tpm2.TPMRCFailure))), nil
}

func (s heldStream) Close() error { return nil }

// TestStreamWithoutDeadlines_FinishesItsCommandFirst pins the limit of an
// interrupt on a stream that has no deadlines: neither the end of the context
// nor Close ends the command in progress. Each returns once the device has
// answered, and a canceled call then returns its context's error.
func TestStreamWithoutDeadlines_FinishesItsCommandFirst(t *testing.T) {
	run := func(t *testing.T, stop func(p *KeyProtector, cancel func()) error, check func(error)) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			st, err := newStreamTransport(heldStream{release}, "held", newFakeAllocator())
			if err != nil {
				t.Fatal(err)
			}
			st.dial = func(context.Context) (io.ReadWriteCloser, error) { return heldStream{release}, nil }
			p := newKeyProtector(&tpmDevice{t: st, rm: true}, newFakeAllocator(), config{attempts: 1})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			called, stopped := make(chan error, 1), make(chan error, 1)
			go func() {
				_, err := p.Protect(ctx, canary(32))
				called <- err
			}()
			synctest.Wait()
			go func() { stopped <- stop(p, cancel) }()
			time.Sleep(time.Hour)
			select {
			case err := <-called:
				t.Fatalf("Protect returned %v while the device held its command", err)
			default:
			}
			close(release)
			check(<-called)
			if err := <-stopped; err != nil {
				t.Fatalf("stopping the call: %v", err)
			}
		})
	}
	t.Run("context", func(t *testing.T) {
		run(t, func(_ *KeyProtector, cancel func()) error { cancel(); return nil }, func(err error) {
			if !errors.Is(err, context.Canceled) {
				t.Errorf("got %v, want context.Canceled", err)
			}
		})
	})
	t.Run("close", func(t *testing.T) {
		run(t, func(p *KeyProtector, _ func()) error { return p.Close() }, func(err error) {
			if err == nil {
				t.Error("the interrupted Protect succeeded")
			}
		})
	})
}

package tpm

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-tpm/tpm2"
)

// errOverlap is a command that reached the TPM while another was running.
var errOverlap = errors.New("two TPM commands overlap")

// overlapGuard holds the TPM for one command at a time. It refuses, and does
// not queue, a command that finds another one running.
type overlapGuard struct {
	busy     atomic.Bool
	overlaps atomic.Int32
}

// enter takes the TPM for a command. The sleep only makes it likelier that a
// second caller runs into it: checkQueuedCallSendsNothing is what finds a
// missing serialization on every run.
func (g *overlapGuard) enter() error {
	if !g.busy.CompareAndSwap(false, true) {
		g.overlaps.Add(1)
		return errOverlap
	}
	time.Sleep(50 * time.Microsecond)
	return nil
}

func (g *overlapGuard) leave() { g.busy.Store(false) }

// overlapDevice is the fake device behind an overlapGuard.
type overlapDevice struct {
	*fakeDevice
	guard overlapGuard
}

func (d *overlapDevice) createPrimary(ctx context.Context, template tpm2.TPMTPublic) (object, error) {
	if err := d.guard.enter(); err != nil {
		return object{}, err
	}
	defer d.guard.leave()
	return d.fakeDevice.createPrimary(ctx, template)
}

func (d *overlapDevice) startSession(ctx context.Context, parent object, in bool) (session, error) {
	if err := d.guard.enter(); err != nil {
		return session{}, err
	}
	defer d.guard.leave()
	return d.fakeDevice.startSession(ctx, parent, in)
}

func (d *overlapDevice) create(ctx context.Context, parent object, s session, data []byte) (public, private []byte, err error) {
	if err := d.guard.enter(); err != nil {
		return nil, nil, err
	}
	defer d.guard.leave()
	return d.fakeDevice.create(ctx, parent, s, data)
}

func (d *overlapDevice) load(ctx context.Context, parent object, public, private []byte) (object, error) {
	if err := d.guard.enter(); err != nil {
		return object{}, err
	}
	defer d.guard.leave()
	return d.fakeDevice.load(ctx, parent, public, private)
}

func (d *overlapDevice) unseal(ctx context.Context, obj object, s session, dst []byte) (int, error) {
	if err := d.guard.enter(); err != nil {
		return 0, err
	}
	defer d.guard.leave()
	return d.fakeDevice.unseal(ctx, obj, s, dst)
}

func (d *overlapDevice) flush(ctx context.Context, h tpm2.TPMHandle) error {
	if err := d.guard.enter(); err != nil {
		return err
	}
	defer d.guard.leave()
	return d.fakeDevice.flush(ctx, h)
}

func (d *overlapDevice) handles(ctx context.Context) ([]tpm2.TPMHandle, error) {
	if err := d.guard.enter(); err != nil {
		return nil, err
	}
	defer d.guard.leave()
	return d.fakeDevice.handles(ctx)
}

// hammer runs each of ops in its own goroutines, all released together, and
// returns the errors they report.
func hammer(ops ...func() error) []error {
	const workers, rounds = 4, 10
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		errs  []error
		start = make(chan struct{})
	)
	for range workers {
		for _, op := range ops {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for range rounds {
					if err := op(); err != nil {
						mu.Lock()
						errs = append(errs, err)
						mu.Unlock()
					}
				}
			}()
		}
	}
	close(start)
	wg.Wait()
	return errs
}

// checkQueuedCallSendsNothing holds first inside its first TPM command, starts
// second, and waits until neither can go on. The device must have seen no
// command of second by then; once it is released, both calls succeed.
func checkQueuedCallSendsNothing(t *testing.T, first, second func(p *KeyProtector, blob []byte) error) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		p, d, a := newTestProtector()
		blob, err := p.Protect(t.Context(), canary(32))
		if err != nil {
			t.Fatalf("Protect: %v", err)
		}
		before := len(d.commands())
		d.blockAt, d.blocked, d.release = before+1, make(chan struct{}), make(chan struct{})
		firstDone, secondDone := make(chan error, 1), make(chan error, 1)
		go func() { firstDone <- first(p, blob) }()
		<-d.blocked
		go func() { secondDone <- second(p, blob) }()
		synctest.Wait()
		if sent := d.commands()[before:]; len(sent) != 1 {
			t.Errorf("sent %v while the first command was held, want only that command", sent)
		}
		close(d.release)
		if err := <-firstDone; err != nil {
			t.Errorf("the held call: %v", err)
		}
		if err := <-secondDone; err != nil {
			t.Errorf("the queued call: %v", err)
		}
		a.check(t)
	})
}

// TestProtector_ConcurrentCallsAreSerialized first holds one call inside a TPM
// command and shows that a second one sends nothing until the release. It then
// runs Protect, Unprotect and Health at once on one protector, over a device
// that fails when two commands overlap. Every call succeeds, and the device
// sees whole command sequences one after the other, never the commands of two
// calls mixed.
func TestProtector_ConcurrentCallsAreSerialized(t *testing.T) {
	protectOne := func(p *KeyProtector, _ []byte) error {
		_, err := p.Protect(context.Background(), canary(32))
		return err
	}
	unprotectOne := func(p *KeyProtector, blob []byte) error {
		return p.Unprotect(context.Background(), blob, make([]byte, 32))
	}
	checkQueuedCallSendsNothing(t, protectOne, unprotectOne)
	checkQueuedCallSendsNothing(t, unprotectOne, protectOne)

	d, a := &overlapDevice{fakeDevice: newFakeDevice()}, newFakeAllocator()
	p := newKeyProtector(d, a, config{attempts: 1})
	ctx := context.Background()
	want := bytes.Repeat([]byte{0x3c}, 32)
	blob, err := p.Protect(ctx, want)
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}

	errs := hammer(
		func() error { _, err := p.Protect(ctx, want); return err },
		func() error {
			got := make([]byte, len(want))
			if err := p.Unprotect(ctx, blob, got); err != nil {
				return err
			}
			if !bytes.Equal(got, want) {
				return errors.New("Unprotect returned another key")
			}
			return nil
		},
		p.Health,
	)
	if n := d.guard.overlaps.Load(); n != 0 || len(errs) != 0 {
		t.Fatalf("%d commands overlapped, %d calls failed: %v", n, len(errs), errors.Join(errs...))
	}
	a.check(t)
	if len(d.loaded) != 0 {
		t.Fatalf("handles left loaded: %v", d.loaded)
	}

	var sent []string
	for _, c := range d.commands() {
		name, _, _ := strings.Cut(c, " ")
		sent = append(sent, name)
	}
	protect := []string{"TPM2_CreatePrimary", "TPM2_StartAuthSession", "TPM2_Create", "TPM2_FlushContext", "TPM2_FlushContext"}
	unprotect := []string{
		"TPM2_CreatePrimary", "TPM2_StartAuthSession", "TPM2_Load", "TPM2_Unseal",
		"TPM2_FlushContext", "TPM2_FlushContext", "TPM2_FlushContext",
	}
	for rest := sent; len(rest) > 0; {
		switch {
		case len(rest) >= len(protect) && slices.Equal(rest[:len(protect)], protect):
			rest = rest[len(protect):]
		case len(rest) >= len(unprotect) && slices.Equal(rest[:len(unprotect)], unprotect):
			rest = rest[len(unprotect):]
		default:
			t.Fatalf("command %d starts no whole sequence: %v", len(sent)-len(rest)+1, rest[:min(len(rest), len(unprotect))])
		}
	}
}

// TestProtector_HealthDoesNotWaitForTheDevice calls Health while another call
// is blocked inside a TPM command: Health returns, and sends nothing.
func TestProtector_HealthDoesNotWaitForTheDevice(t *testing.T) {
	p, d, _ := newTestProtector()
	d.blockAt, d.blocked, d.release = 1, make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := p.Protect(context.Background(), canary(32))
		done <- err
	}()
	<-d.blocked
	health := make(chan error, 1)
	go func() { health <- p.Health() }()
	select {
	case err := <-health:
		if err != nil {
			t.Errorf("Health: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Health waited for the call in progress")
	}
	if sent := d.commands(); len(sent) != 1 {
		t.Errorf("sent %v, want only the blocked command", sent)
	}
	close(d.release)
	if err := <-done; err != nil {
		t.Fatalf("Protect: %v", err)
	}
}

// overlapStream is a TPM stream that answers every command with
// TPM_RC_FAILURE. The TPM is held from the write of a command to the read of
// its response, and a write in between fails.
type overlapStream struct {
	guard  overlapGuard
	writes atomic.Int32
}

func (s *overlapStream) Write(cmd []byte) (int, error) {
	if err := s.guard.enter(); err != nil {
		return 0, err
	}
	s.writes.Add(1)
	return len(cmd), nil
}

func (s *overlapStream) Read(b []byte) (int, error) {
	defer s.guard.leave()
	return copy(b, []byte{0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x01}), nil
}

func (s *overlapStream) Close() error { return nil }

// TestProtector_ConcurrentCallsShareOneStream is the same over the provider's
// own device and stream transport: every call gets the TPM's answer, and none
// writes a command before the response to the last one is read.
func TestProtector_ConcurrentCallsShareOneStream(t *testing.T) {
	rw, a := &overlapStream{}, newFakeAllocator()
	tr, err := newStreamTransport(rw, "test", a)
	if err != nil {
		t.Fatalf("newStreamTransport: %v", err)
	}
	p := newKeyProtector(&tpmDevice{t: tr, rm: true}, a, config{attempts: 1})
	ctx := context.Background()
	answered := func(err error) error {
		if errors.Is(err, tpm2.TPMRCFailure) && errors.Is(err, ErrCommandFailed) {
			return nil
		}
		return errors.Join(errors.New("the call did not get the TPM's answer"), err)
	}
	blob := testBlob(t)
	errs := hammer(
		func() error { _, err := p.Protect(ctx, canary(32)); return answered(err) },
		func() error { return answered(p.Unprotect(ctx, blob, make([]byte, 32))) },
		p.Health,
	)
	if n := rw.guard.overlaps.Load(); n != 0 || len(errs) != 0 {
		t.Fatalf("%d commands overlapped, %d calls failed: %v", n, len(errs), errors.Join(errs...))
	}
	if rw.writes.Load() == 0 {
		t.Fatal("no command reached the stream")
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	a.check(t)
}

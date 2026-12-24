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

package vtpm

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// testBound is the stop and kill limit of a test that outlives them.
	testBound = 150 * time.Millisecond

	// testPatience is how long a bounded call may take before the test calls
	// it unbounded. It is well below stopTimeout.
	testPatience = 3 * time.Second
)

var errSignalRefused = errors.New("signal refused")

// signalGate delivers a Manager's signals, or holds them back: a held
// signal fails with err, or, with a nil err, is reported as sent and never
// arrives, as SIGKILL does for a process in uninterruptible sleep.
type signalGate struct {
	mu   sync.Mutex
	held bool
	err  error
	seen map[int]*os.Process
}

// gateSignals puts a signalGate between m and its processes and gives m the
// test's bounds. When the test ends, every process a signal was held from is
// killed, before m is closed.
func gateSignals(t *testing.T, m *Manager) *signalGate {
	t.Helper()
	g := &signalGate{seen: make(map[int]*os.Process)}
	m.sendSignal = g.send
	m.limits.stop, m.limits.kill = testBound, testBound
	t.Cleanup(func() {
		g.open()
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, p := range g.seen {
			if err := p.Kill(); !errors.Is(err, os.ErrProcessDone) {
				assert.NoError(t, err)
			}
		}
	})
	return g
}

func (g *signalGate) send(p *os.Process, sig os.Signal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.held {
		g.seen[p.Pid] = p
		return g.err
	}
	return p.Signal(sig)
}

// hold holds every signal back from now on.
func (g *signalGate) hold(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held, g.err = true, err
}

// open delivers signals again.
func (g *signalGate) open() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held = false
}

// within returns fn's result, and fails the test if fn has not returned
// after testPatience.
func within(t *testing.T, what string, fn func() error) error {
	t.Helper()
	result := make(chan error, 1)
	go func() { result <- fn() }()
	select {
	case err := <-result:
		return err
	case <-time.After(testPatience):
		require.FailNow(t, what+" did not return within its bound")
		return nil
	}
}

func TestStop_ProcessThatMayStillRunStaysTracked(t *testing.T) {
	tests := []struct {
		name  string
		err   error
		cause error
	}{
		{"cannot be signalled", errSignalRefused, errSignalRefused},
		{"outlives SIGKILL", nil, context.DeadlineExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			m := newTestManager(t, &fixedKeys{keys: map[string][]byte{"acme": key(1)}})
			gate := gateSignals(t, m)
			require.NoError(t, m.Start(ctx, "acme"))
			pid := m.Status("acme").PID

			gate.hold(tt.err)
			for range 2 {
				err := within(t, "Stop", func() error { return m.Stop("acme") })
				var stopErr *StopError
				require.ErrorAs(t, err, &stopErr)
				assert.Equal(t, "acme", stopErr.Tenant)
				require.ErrorIs(t, err, tt.cause)
				require.ErrorIs(t, err, errProcessNotEnded)
				assert.Equal(t, pid, m.Status("acme").PID, "the process stays tracked")
				require.NoError(t, syscall.Kill(pid, 0), "the process still runs")

				err = within(t, "Start", func() error { return m.Start(ctx, "acme") })
				var startErr *StartError
				require.ErrorAs(t, err, &startErr)
				require.ErrorIs(t, err, errProcessNotEnded)
			}

			gate.open()
			require.NoError(t, within(t, "Stop", func() error { return m.Stop("acme") }), "a later Stop ends it")
			require.ErrorIs(t, m.Stop("acme"), ErrNotRunning)
			require.NoError(t, m.Start(ctx, "acme"))
			assert.NotEqual(t, pid, m.Status("acme").PID)
			assert.Zero(t, m.Status("acme").Restarts)
		})
	}
}

func TestStart_RunsOnceAProcessStopLeftBehindHasEnded(t *testing.T) {
	ctx := context.Background()
	m := newTestManager(t, &fixedKeys{keys: map[string][]byte{"acme": key(1)}})
	gate := gateSignals(t, m)
	require.NoError(t, m.Start(ctx, "acme"))
	pid := m.Status("acme").PID

	gate.hold(nil)
	require.Error(t, within(t, "Stop", func() error { return m.Stop("acme") }))
	require.NoError(t, syscall.Kill(pid, syscall.SIGKILL))
	require.Eventually(t, func() bool { return m.Start(ctx, "acme") == nil }, readyTimeout, readyPoll)
	assert.True(t, m.Status("acme").Running)
	assert.NotEqual(t, pid, m.Status("acme").PID)
	gate.open()
}

func TestStart_ProcessThatIsNeverReadyAndMayStillRunStaysTracked(t *testing.T) {
	m := newManagerWith(t, Config{Binary: writeScript(t, "exec sleep 30")}, &countingKeys{})
	gate := gateSignals(t, m)
	gate.hold(errSignalRefused)

	ctx, cancel := context.WithTimeout(context.Background(), testBound)
	defer cancel()
	err := within(t, "Start", func() error { return m.Start(ctx, "acme") })
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorIs(t, err, errSignalRefused)
	require.ErrorIs(t, err, errProcessNotEnded)
	st := m.Status("acme")
	assert.False(t, st.Running)
	require.NotZero(t, st.PID, "the process stays tracked")
	require.NoError(t, syscall.Kill(st.PID, 0), "the process still runs")

	require.ErrorIs(t, m.Start(context.Background(), "acme"), errProcessNotEnded)
	gate.open()
	require.NoError(t, within(t, "Stop", func() error { return m.Stop("acme") }))
	require.ErrorIs(t, m.Stop("acme"), ErrNotRunning)
}

func TestSupervise_ReplacementThatMayStillRunIsNotReplaced(t *testing.T) {
	dir := t.TempDir()
	runs := filepath.Join(dir, "runs")
	// The first run is a vTPM; every later one never answers.
	keys := &countingKeys{}
	m := newManagerWith(t, Config{Binary: writeScript(t, `echo run >> "`+runs+`"
[ "$(wc -l < "`+runs+`")" -gt 1 ] && exec sleep 30
exec swtpm "$@"`)}, keys)
	gate := gateSignals(t, m)
	require.NoError(t, m.Start(context.Background(), "acme"))
	first := m.Status("acme").PID

	m.limits.ready = testBound
	keys.failing.Store(false) // orders the write above before the restart's reads
	gate.hold(errSignalRefused)
	require.NoError(t, syscall.Kill(first, syscall.SIGKILL))
	countRuns := func() int {
		data, err := os.ReadFile(runs)
		require.NoError(t, err)
		return strings.Count(string(data), "run")
	}
	require.Eventually(t, func() bool { return countRuns() == 2 }, readyTimeout, readyPoll)
	// Long enough for the replacement's readiness and kill bounds, and for
	// the backoff of a further restart.
	require.Never(t, func() bool { return countRuns() > 2 }, 10*testBound, readyPoll)
	second := m.Status("acme").PID
	assert.NotEqual(t, first, second)
	require.NoError(t, syscall.Kill(second, 0), "the replacement still runs")
	require.ErrorIs(t, m.Start(context.Background(), "acme"), ErrNotRunning)

	require.ErrorIs(t, within(t, "Stop", func() error { return m.Stop("acme") }), errProcessNotEnded)
	gate.open()
	require.NoError(t, within(t, "Stop", func() error { return m.Stop("acme") }))
	require.ErrorIs(t, syscall.Kill(second, 0), syscall.ESRCH)
}

func TestAbandon_ReturnsOnlyAProcessThatMayStillRun(t *testing.T) {
	m := newTestManager(t, &fixedKeys{})
	gate := gateSignals(t, m)
	errWrite := errors.New("key not written")
	run := func() (*process, []byte, error) {
		cmd := exec.Command("sleep", "30")
		require.NoError(t, cmd.Start())
		recKey := key(3)
		proc, err := m.abandon(m.newInstance("acme", ModeServer), cmd, recKey, errWrite)
		var startErr *StartError
		require.ErrorAs(t, err, &startErr)
		require.ErrorIs(t, err, errWrite)
		return proc, recKey, err
	}

	proc, recKey, err := run()
	assert.Nil(t, proc, "the process has ended")
	assert.NotErrorIs(t, err, errProcessNotEnded)
	assert.Equal(t, make([]byte, StateKeySize), recKey, "the record key is cleared")

	gate.hold(errSignalRefused)
	proc, recKey, err = run()
	require.NotNil(t, proc, "the process may still run")
	require.ErrorIs(t, err, errProcessNotEnded)
	require.ErrorIs(t, err, errSignalRefused)
	for _, p := range gate.seen {
		require.NoError(t, p.Kill())
	}
	<-proc.done
	assert.Equal(t, make([]byte, StateKeySize), recKey, "the record key is cleared at the exit")
}

func TestClose_IsBoundedAndKeepsAProcessThatMayStillRun(t *testing.T) {
	m := newTestManager(t, &fixedKeys{keys: map[string][]byte{"acme": key(1), "beta": key(2)}})
	gate := gateSignals(t, m)
	require.NoError(t, m.Start(context.Background(), "acme"))
	require.NoError(t, m.Start(context.Background(), "beta"))
	pid := m.Status("acme").PID

	gate.hold(nil)
	err := within(t, "Close", m.Close)
	var stopErr *StopError
	require.ErrorAs(t, err, &stopErr)
	require.ErrorIs(t, err, errProcessNotEnded)
	assert.Contains(t, err.Error(), `"acme"`)
	assert.Contains(t, err.Error(), `"beta"`)
	assert.Equal(t, pid, m.Status("acme").PID)

	gate.open()
	for _, tenant := range []string{"acme", "beta"} {
		require.NoError(t, within(t, "Stop", func() error { return m.Stop(tenant) }), "a closed Manager still stops %s", tenant)
	}
	require.ErrorIs(t, m.Start(context.Background(), "acme"), ErrManagerClosed)
}

func TestClose_ReportsAStopInFlightThatDoesNotEndTheProcess(t *testing.T) {
	m := newTestManager(t, &fixedKeys{keys: map[string][]byte{"acme": key(1)}})
	gate := gateSignals(t, m)
	m.limits.stop = 4 * testBound
	require.NoError(t, m.Start(context.Background(), "acme"))

	gate.hold(nil)
	stopped := make(chan error, 1)
	go func() { stopped <- m.Stop("acme") }()
	require.Eventually(t, func() bool {
		gate.mu.Lock()
		defer gate.mu.Unlock()
		return len(gate.seen) > 0
	}, testPatience, time.Millisecond)

	closeErr := within(t, "Close", m.Close)
	stopErr := <-stopped
	require.ErrorIs(t, stopErr, errProcessNotEnded)
	require.ErrorIs(t, closeErr, stopErr, "Close reports the stop it waited for")
	gate.open()
	require.NoError(t, m.Stop("acme"))
}

func TestStopInstance_StateIsNotHandedOnWhileTheProcessMayRun(t *testing.T) {
	m, _ := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("vm1"): key(1)}})
	gate := gateSignals(t, m)
	require.NoError(t, startNamed(t, m, "vm1"))

	gate.hold(nil)
	require.ErrorIs(t, within(t, "StopInstance", func() error { return m.StopInstance("vm1") }), errProcessNotEnded)
	require.ErrorIs(t, within(t, "StartInstance", func() error { return startNamed(t, m, "vm1") }), errProcessNotEnded)

	gate.open()
	require.NoError(t, within(t, "StopInstance", func() error { return m.StopInstance("vm1") }))
	require.NoError(t, startNamed(t, m, "vm1"), "the last exit is recorded and its state starts again")
}

func TestStop_LeavesNoGoroutine(t *testing.T) {
	m := newTestManager(t, &fixedKeys{keys: map[string][]byte{"acme": key(1)}})
	before := runtime.NumGoroutine()
	for range 3 {
		require.NoError(t, m.Start(context.Background(), "acme"))
		require.NoError(t, m.Stop("acme"))
	}
	// Eventually runs its condition on a goroutine of its own.
	require.Eventually(t, func() bool { return runtime.NumGoroutine() <= before+1 }, testPatience, readyPoll)
}

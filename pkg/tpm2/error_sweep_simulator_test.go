//go:build tpm_simulator
// +build tpm_simulator

package tpm2

import (
	"errors"
	"fmt"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/require"
)

// errNSendTransportFault is returned by nSendTransport once its command
// budget is exhausted.
var errNSendTransportFault = errors.New("tpm: synthetic transport failure (command budget exhausted)")

// nSendTransport lets the first n Sends through to a real transport, then
// fails every Send after that. It carries no state beyond a call counter, so
// it needs no simulator instance of its own.
type nSendTransport struct {
	inner transport.TPM
	n     int
	calls int
}

func (f *nSendTransport) Send(input []byte) ([]byte, error) {
	f.calls++
	if f.calls > f.n {
		return nil, errNSendTransportFault
	}
	return f.inner.Send(input)
}

// sweepEachCommandFailure proves that every TPM command a multi-step
// operation issues has its error checked and returned, not swallowed. setup
// is called once per subtest (including one extra "precondition" call) to
// build a fresh, independently-provisioned harness; it returns the healthy
// transport to wrap and a run closure that performs the operation under
// test against whatever transport it is given.
//
// The precondition call learns how many commands the happy path issues by
// running run against an effectively unlimited budget. Each subsequent
// subtest then cuts the transport off one command earlier than the last,
// proving the operation surfaces that specific command's failure as an
// error instead of continuing past it.
//
// bestEffort names 1-based command numbers whose failure the operation
// deliberately does NOT propagate -- the documented shape of a trailing
// best-effort cleanup command (e.g. a deferred session FlushContext logged
// but not returned, matching the same contract session.go and capabilities.go
// pin elsewhere) rather than a dropped error check. Those positions are
// asserted the other way: the operation must still succeed even though that
// one command failed. A negative number counts from the end (-1 is the last
// command issued), so a trailing command stays named correctly when an
// earlier step gains or loses a command.
//
// This is a generic regression net for the "return nil, err" checks that
// follow every TPM round trip in a multi-command operation: dropping any one
// of those checks would let a mid-operation failure be silently ignored,
// and this sweep is what would catch it.
func sweepEachCommandFailure(
	t *testing.T,
	setup func(t *testing.T) (transport.TPM, func(transport.TPM) error),
	bestEffort ...int,
) {
	t.Helper()

	// The simulator is a one-per-process singleton (see newSimHarness):
	// opening a second one blocks until the first is Close()d. Running the
	// precondition in its own subtest, rather than directly against the
	// outer t, ensures its harness is torn down before the loop below opens
	// the next one -- otherwise every iteration would deadlock waiting for
	// a simulator the outer test's own (not-yet-run) cleanup still holds.
	var total int
	t.Run("precondition", func(t *testing.T) {
		inner, run := setup(t)
		unlimited := &nSendTransport{inner: inner, n: 1 << 30}
		require.NoError(t, run(unlimited), "precondition: the operation must succeed against a healthy transport")
		total = unlimited.calls
	})
	require.Greater(t, total, 0, "precondition: the operation must issue at least one TPM command")

	tolerated := bestEffortCommands(t, total, bestEffort)

	for n := 0; n < total; n++ {
		n := n
		if tolerated[n+1] {
			t.Run(fmt.Sprintf("bestEffortCommand%dFailureDoesNotAbort", n+1), func(t *testing.T) {
				inner, run := setup(t)
				ft := &nSendTransport{inner: inner, n: n}
				err := run(ft)
				require.NoError(t, err, "command %d of %d is documented best-effort and must not abort the operation", n+1, total)
			})
			continue
		}
		t.Run(fmt.Sprintf("failAfterCommand%d", n+1), func(t *testing.T) {
			inner, run := setup(t)
			ft := &nSendTransport{inner: inner, n: n}
			err := run(ft)
			require.Error(t, err, "command %d of %d must have its failure propagated, not swallowed", n+1, total)
		})
	}
}

// bestEffortCommands maps the documented best-effort command positions
// (1-based, or counted from the end when negative) of an operation that
// issues total commands to the set of 1-based positions they name.
func bestEffortCommands(t *testing.T, total int, bestEffort []int) map[int]bool {
	t.Helper()
	tolerated := make(map[int]bool, len(bestEffort))
	for _, n := range bestEffort {
		if n < 0 {
			n += total + 1
		}
		require.True(t, n >= 1 && n <= total, "best-effort command %d is outside the %d commands issued", n, total)
		tolerated[n] = true
	}
	return tolerated
}

// sweepEachCommandFailureOnOneFixture is sweepEachCommandFailure for an
// operation that leaves the TPM as it found it, such as a signature: setup
// builds the fixture once instead of once per command, which on the
// simulator is most of the sweep's time (every fixture re-creates its RSA
// primaries).
//
// Sharing the fixture keeps each iteration's TPM in the state the first run
// saw. A faulted run sends no command after the injected fault, so the TPM
// only ever sees a prefix of a healthy run; what that prefix can leave
// behind is loaded transient objects and sessions, and those are flushed
// after every run. Before each fault a healthy run must succeed and issue
// exactly as many commands as the first one, so a fixture the previous
// iteration disturbed fails the sweep instead of passing it for the wrong
// reason.
func sweepEachCommandFailureOnOneFixture(
	t *testing.T,
	setup func(t *testing.T) (transport.TPM, func(transport.TPM) error),
	bestEffort ...int,
) {
	t.Helper()

	inner, run := setup(t)
	healthy := func(t *testing.T) int {
		t.Helper()
		unlimited := &nSendTransport{inner: inner, n: 1 << 30}
		require.NoError(t, run(unlimited), "precondition: the operation must succeed against a healthy transport")
		return unlimited.calls
	}

	total := healthy(t)
	require.Greater(t, total, 0, "precondition: the operation must issue at least one TPM command")
	baseline := loadedHandles(t, inner)
	tolerated := bestEffortCommands(t, total, bestEffort)

	for n := 0; n < total; n++ {
		n := n
		name := fmt.Sprintf("failAfterCommand%d", n+1)
		if tolerated[n+1] {
			name = fmt.Sprintf("bestEffortCommand%dFailureDoesNotAbort", n+1)
		}
		t.Run(name, func(t *testing.T) {
			require.Equal(t, total, healthy(t), "a healthy run before the fault must issue the same %d commands as the first", total)
			flushHandlesExcept(t, inner, baseline)

			err := run(&nSendTransport{inner: inner, n: n})
			flushHandlesExcept(t, inner, baseline)
			if tolerated[n+1] {
				require.NoError(t, err, "command %d of %d is documented best-effort and must not abort the operation", n+1, total)
				return
			}
			require.Error(t, err, "command %d of %d must have its failure propagated, not swallowed", n+1, total)
		})
	}
}

// loadedHandles returns the transient objects and the loaded and saved
// sessions the TPM holds.
func loadedHandles(t *testing.T, tr transport.TPM) map[tpm2.TPMHandle]bool {
	t.Helper()
	held := make(map[tpm2.TPMHandle]bool)
	for _, kind := range []tpm2.TPMHT{tpm2.TPMHTTransient, tpm2.TPMHTHMACSession, tpm2.TPMHTPolicySession} {
		resp, err := tpm2.GetCapability{
			Capability:    tpm2.TPMCapHandles,
			Property:      uint32(kind) << 24,
			PropertyCount: 255,
		}.Execute(tr)
		require.NoError(t, err)
		handles, err := resp.CapabilityData.Data.Handles()
		require.NoError(t, err)
		// A loaded policy session is listed in the loaded-session range
		// under its 0x03 handle, so the handles are taken as listed.
		for _, h := range handles.Handle {
			held[h] = true
		}
	}
	return held
}

// flushHandlesExcept flushes every transient object and session the TPM
// holds that is not in keep.
func flushHandlesExcept(t *testing.T, tr transport.TPM, keep map[tpm2.TPMHandle]bool) {
	t.Helper()
	for h := range loadedHandles(t, tr) {
		if keep[h] {
			continue
		}
		_, err := tpm2.FlushContext{FlushHandle: h}.Execute(tr)
		require.NoError(t, err, "flushing handle 0x%08x left by the previous run", uint32(h))
	}
}

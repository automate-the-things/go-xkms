package appraisal

import "testing"

// newLaunchWorld is a host world whose Appraiser names PCR 16 as its launch
// register, so a launch log replayed to it proves its launches.
func newLaunchWorld(t *testing.T) *verifierWorld {
	t.Helper()
	w := newHostWorld(t)
	WithLaunchRegisters(16)(w.app)
	return w
}

// A quoted launch register the submitted log omits is never examined when
// the log alone names the registers: a configured launch register the log
// records nothing for leaves the appraisal absent, and an unconfigured
// Appraiser states no launch as proven.
func TestAppraiseQuote_OmittedLaunchRegisterProvesNoLaunch(t *testing.T) {
	log, launched, cumulative := twoIdenticalLaunches(t)
	// PCR 17 holds launches the log leaves out; the baseline signs its
	// final value, so only the launch-log replay can notice.
	pcrs := map[uint32][]byte{16: cumulative, 17: launched}
	appraise := func(t *testing.T, opts ...Option) *AttestationResult {
		t.Helper()
		w := newHostWorld(t)
		for _, opt := range opts {
			opt(w.app)
		}
		w.putReferenceValues(t, "launch-pair-17", map[uint32][]byte{16: launched, 17: launched})
		ev := w.hostEvidence(t, pcrs, "launch-pair-17")
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, log))
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		return result
	}

	t.Run("ConfiguredRegisterTheLogOmitsIsAbsent", func(t *testing.T) {
		result := appraise(t, WithLaunchRegisters(17, 16))
		if got := launchLogCheck(t, result.Checks); got.Outcome != AppraisalAbsent {
			t.Fatalf("launch-log check %+v, want absent", got)
		}
		if result.Verified || result.LaunchEntries != nil || result.PolicyExceptions != nil {
			t.Fatalf("verified=%v entries=%+v exceptions=%+v, want an unverified result stating no launch",
				result.Verified, result.LaunchEntries, result.PolicyExceptions)
		}
	})

	t.Run("UnconfiguredAppraiserProvesNoLaunch", func(t *testing.T) {
		result := appraise(t)
		if result.LaunchEntries != nil || result.PolicyExceptions != nil {
			t.Fatalf("entries=%+v exceptions=%+v, want none from a log that named its own registers",
				result.LaunchEntries, result.PolicyExceptions)
		}
		if got := launchLogCheck(t, result.Checks); got.Outcome == AppraisalPass &&
			got.Reason != "replayed launch PCR 16 in bank sha256; no launch register is configured, so the log proves no launch" {
			t.Fatalf("launch-log check %+v must say the log proves no launch", got)
		}
	})

	t.Run("ConfiguredRegisterTheLogRecordsProvesItsLaunches", func(t *testing.T) {
		w := newHostWorld(t)
		WithLaunchRegisters(16)(w.app)
		w.putReferenceValues(t, "launch-pair", map[uint32][]byte{16: launched})
		ev := w.hostEvidence(t, map[uint32][]byte{16: cumulative}, "launch-pair")
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, log))
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		if !result.Verified || len(result.LaunchEntries) == 0 {
			t.Fatalf("verified=%v entries=%+v, want a verified result with its launches: %+v",
				result.Verified, result.LaunchEntries, result.Checks)
		}
	})
}

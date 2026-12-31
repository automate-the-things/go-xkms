package appraisal

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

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

// A register only the submitted log names never joins the configured ones:
// a launch it records there, in a log that replays to the quote, proves no
// launch, and the event-log replay and the baseline judge that register as
// any other.
func TestAppraiseQuote_LogAddsNoLaunchRegister(t *testing.T) {
	launchOn := func(pcr int, digestByte string) MeasurementLogEntry {
		e := workloadLaunch(digestByte, "added")
		policy := LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: pcr, MeasurementBank: "sha256"}
		e.PCR, e.PolicyDigest = pcr, policy.Digest()
		e.Measurement = LaunchMeasurementRecord(e.ImageDigest, e.ConfigDigest, e.PolicyDigest, e.TrustLabel)
		return e
	}
	configured, added := launchOn(16, "01"), launchOn(17, "02")
	log := chainedLog(t, []MeasurementLogEntry{
		{Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: 16, Bank: "sha256"}, configured,
		{Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: 17, Bank: "sha256"}, added,
	})
	pcrs := map[uint32][]byte{}
	for pcr, e := range map[uint32]MeasurementLogEntry{16: configured, 17: added} {
		h := sha256.Sum256(e.Measurement)
		pcrs[pcr] = appraisaltest.ExtendSHA256(make([]byte, sha256.Size), h[:])
	}
	appraise := func(t *testing.T, registers ...uint32) *AttestationResult {
		t.Helper()
		w := newHostWorld(t)
		WithLaunchRegisters(registers...)(w.app)
		w.putReferenceValues(t, "launched", pcrs)
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(w.hostEvidence(t, pcrs, "launched"), log))
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		return result
	}

	if got := appraise(t, 16); got.LaunchEntries != nil || got.PolicyExceptions != nil {
		t.Fatalf("entries=%+v exceptions=%+v, want none: PCR 17 is not a configured launch register",
			got.LaunchEntries, got.PolicyExceptions)
	}
	// The same evidence proves both launches once both are configured.
	if got := appraise(t, 16, 17); len(got.LaunchEntries) != 2 {
		t.Fatalf("entries=%+v, want both launches", got.LaunchEntries)
	}
}

// Without configured launch registers a submitted log takes no register out
// of the baseline: two launches that each match the reference do not stand
// in for the cumulative quoted value, which matches none.
func TestAppraiseQuote_UnconfiguredLogDoesNotSteerTheBaseline(t *testing.T) {
	log, launched, cumulative := twoIdenticalLaunches(t)
	w := newHostWorld(t)
	w.putReferenceValues(t, "launch-pair", map[uint32][]byte{16: launched})
	ev := w.hostEvidence(t, map[uint32][]byte{16: cumulative}, "launch-pair")
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, log))
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if got := launchLogCheck(t, result.Checks); got.Outcome != AppraisalPass {
		t.Fatalf("launch-log check %+v, want pass: the log replays", got)
	}
	if got := checkOf(t, result, AppraisalCheckBaseline); got.Outcome != AppraisalForged {
		t.Fatalf("baseline check %+v, want forged: the quoted value matches no reference", got)
	}
	if result.Verified {
		t.Fatalf("result verified on launches no configuration covers: %+v", result.Checks)
	}
}

// The coverage speaks for the whole log: a launch the verified replay does
// not judge, or a register whose first entry is no anchor at its reset
// value, leaves it unproven although PCR 15 replays.
func TestAppraiseQuote_CoverageNeedsTheWholeLogFromReset(t *testing.T) {
	launchOn := func(pcr int, bank, allowUnsigned string) MeasurementLogEntry {
		e := workloadLaunch("01", "covered")
		policy := LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: pcr, MeasurementBank: bank, AllowUnsigned: allowUnsigned}
		e.PCR, e.Bank, e.AllowUnsigned, e.PolicyDigest = pcr, bank, allowUnsigned, policy.Digest()
		e.Measurement = LaunchMeasurementRecord(e.ImageDigest, e.ConfigDigest, e.PolicyDigest, e.TrustLabel)
		return e
	}
	anchorOn := func(pcr int, bank string, fill byte, size int) MeasurementLogEntry {
		return MeasurementLogEntry{Kind: MeasurementLogAnchor, Base: bytes.Repeat([]byte{fill}, size), PCR: pcr, Bank: bank}
	}
	anchor := anchorOn(15, "sha256", 0, sha256.Size)
	launch := launchOn(15, "sha256", "")
	h := sha256.Sum256(launch.Measurement)
	pcrs := map[uint32][]byte{15: appraisaltest.ExtendSHA256(make([]byte, sha256.Size), h[:])}

	for _, tc := range []struct {
		name string
		log  []MeasurementLogEntry
		want string
	}{
		{"AnchoredAndComplete", []MeasurementLogEntry{anchor, launch}, LaunchCoverageSinceBoot},
		{"LaunchOnAnUnquotedRegister", []MeasurementLogEntry{anchor, launch, launchOn(14, "sha256", "grant-dev")}, LaunchCoverageUnproven},
		{"LaunchOnAnUnquotedRegisterInAnotherBank", []MeasurementLogEntry{anchor, launch, launchOn(14, "sha384", "grant-dev")}, LaunchCoverageUnproven},
		{"AnchorOffResetOnAnUnquotedRegister", []MeasurementLogEntry{anchor, launch, anchorOn(14, "sha256", 1, sha256.Size)}, LaunchCoverageUnproven},
		{"AnchorOffResetOnAnUnquotedRegisterFirst", []MeasurementLogEntry{anchorOn(14, "sha256", 1, sha256.Size), anchor, launch}, LaunchCoverageUnproven},
		{"AnchorOffResetInAnotherBank", []MeasurementLogEntry{anchor, launch, anchorOn(14, "sha384", 1, sha512.Size384)}, LaunchCoverageUnproven},
		{"ResetAnchorOnAnUnquotedRegister", []MeasurementLogEntry{anchor, launch, anchorOn(14, "sha256", 0, sha256.Size)}, LaunchCoverageUnproven},
		{"StartsWithALaunch", []MeasurementLogEntry{launch}, LaunchCoverageUnproven},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newHostWorld(t)
			WithLaunchRegisters(15)(w.app)
			w.putReferenceValues(t, "launched", pcrs)
			result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(w.hostEvidence(t, pcrs, "launched"), chainedLog(t, tc.log)))
			if err != nil {
				t.Fatalf("AppraiseQuote: %v", err)
			}
			if got := launchLogCheck(t, result.Checks); got.Outcome != AppraisalPass {
				t.Fatalf("launch-log check %+v, want pass: PCR 15 replays", got)
			}
			if result.LaunchCoverage != tc.want {
				t.Fatalf("coverage %q, want %q: %+v", result.LaunchCoverage, tc.want, result.Checks)
			}
		})
	}
}

// A PCR set no quote can carry is a forged verdict that still answers the
// submitted launch log: a client reads a result without that check as one
// of a server that never read the log, and discards it.
func TestAppraiseQuote_InvalidPCRSetAnswersTheLaunchLog(t *testing.T) {
	log, _, cumulative := twoIdenticalLaunches(t)
	w := newLaunchWorld(t)
	ev := w.hostEvidence(t, map[uint32][]byte{16: cumulative}, "launch-pair")
	req := launchQuoteRequest(ev, log)
	req.PCRs = map[uint32][]byte{16: cumulative, 24: cumulative}

	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if !result.CryptographicFailure || result.Verified {
		t.Fatalf("verified=%v cryptographic failure=%v, want a forged quote", result.Verified, result.CryptographicFailure)
	}
	if got := launchLogCheck(t, result.Checks); got.Outcome != AppraisalAbsent {
		t.Fatalf("launch-log check %+v, want absent", got)
	}

	// Without a launch log there is nothing to answer.
	req.LaunchLog = nil
	result, err = w.app.AppraiseQuote(w.ctx, w.tenant, req)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	for _, check := range result.Checks {
		if check.Name == AppraisalCheckLaunchLog {
			t.Fatalf("a request without a launch log was answered with %+v", check)
		}
	}
}

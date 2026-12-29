package appraisal

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// Ported from go-quicbaas pkg/service/host_appraiser_launch_log_test.go:
// the appraiser takes the tenant as an argument instead of from the context,
// and launch entries are built from LaunchMeasurementRecord instead of a
// container spec.

// testConfigDigest stands in for a container configuration digest.
var testConfigDigest = "sha256:" + strings.Repeat("c0", sha256.Size)

// chainMeasurementLog numbers entries from 0 and chains them the way the
// node's log does. It does not judge the entries.
func chainMeasurementLog(entries []MeasurementLogEntry) []MeasurementLogEntry {
	out := make([]MeasurementLogEntry, len(entries))
	prev := make([]byte, sha256.Size)
	for i, e := range entries {
		e.Sequence = uint64(i)
		e.Measurement = append([]byte(nil), e.Measurement...)
		e.Base = append([]byte(nil), e.Base...)
		chain := chainDigest(prev, &e)
		e.Chain = hex.EncodeToString(chain)
		prev = chain
		out[i] = e
	}
	return out
}

// chainedLog numbers and chains entries the way the node's log does.
func chainedLog(t *testing.T, entries []MeasurementLogEntry) []MeasurementLogEntry {
	t.Helper()
	out := chainMeasurementLog(entries)
	if err := VerifyMeasurementLog(out); err != nil {
		t.Fatalf("VerifyMeasurementLog: %v", err)
	}
	return out
}

// workloadLaunch is a measured launch entry of one workload on PCR 16.
func workloadLaunch(digestByte, label string) MeasurementLogEntry {
	policy := LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: 16, MeasurementBank: "sha256"}
	imageDigest := "sha256:" + strings.Repeat(digestByte, sha256.Size)
	return MeasurementLogEntry{
		Kind: MeasurementLogLaunch, Image: "alpine@" + imageDigest, ImageDigest: imageDigest,
		ConfigDigest: testConfigDigest, PolicyDigest: policy.Digest(), TrustLabel: label,
		PCR: 16, Bank: "sha256",
		Measurement: LaunchMeasurementRecord(imageDigest, testConfigDigest, policy.Digest(), label),
	}
}

// fromReset is the value PCR 16 holds after e is its only launch.
func fromReset(e MeasurementLogEntry) []byte {
	h := sha256.Sum256(e.Measurement)
	return appraisaltest.ExtendSHA256(make([]byte, sha256.Size), h[:])
}

// realLaunchLog is a log of one measured launch on PCR 16, with the
// register value the launch leaves behind.
func realLaunchLog(t *testing.T) ([]MeasurementLogEntry, []byte) {
	t.Helper()
	launch := workloadLaunch("01", "launch-log")
	log := chainedLog(t, []MeasurementLogEntry{
		{Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: 16, Bank: "sha256"},
		launch,
	})
	return log, fromReset(launch)
}

// twoIdenticalLaunches returns a log of two identical approved launches on
// PCR 16, the from-reset value of one launch and the register after both.
func twoIdenticalLaunches(t *testing.T) ([]MeasurementLogEntry, []byte, []byte) {
	t.Helper()
	log, launched := realLaunchLog(t)
	log = chainedLog(t, append(append([]MeasurementLogEntry(nil), log...), log[1]))
	h := sha256.Sum256(log[1].Measurement)
	return log, launched, appraisaltest.ExtendSHA256(launched, h[:])
}

// launchLogEvidence builds evidence whose launch log holds one anchor on
// PCR 16 and whose PCR 16 is quoted.
func launchLogEvidence(quoted []byte) *HostEvidence {
	return &HostEvidence{
		PCRs:       map[uint32][]byte{16: quoted},
		PCRBank:    "sha256",
		LaunchPCRs: []uint32{16},
		LaunchLog: []MeasurementLogEntry{
			{Sequence: 0, Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: 16, Bank: "sha256"},
		},
	}
}

// appraiseLaunched appraises evidence of pcrs under referenceValues with
// launchLog as the launch log of PCR 16.
func (w *verifierWorld) appraiseLaunched(t *testing.T, pcrs map[uint32][]byte, referenceValues string, launchLog []MeasurementLogEntry) *HostAppraisal {
	t.Helper()
	ev := w.hostEvidence(t, pcrs, referenceValues)
	ev.PCRBank = "sha256"
	ev.LaunchPCRs = []uint32{16}
	ev.LaunchLog = launchLog
	appraisal, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
	if err != nil {
		t.Fatalf("AppraiseHost: %v", err)
	}
	return appraisal
}

func TestAppraiseLaunchLog(t *testing.T) {
	zero := make([]byte, sha256.Size)
	quoted16 := []int{16}

	t.Run("NoLogBelowMeasuredTier", func(t *testing.T) {
		ev := launchLogEvidence(bytes.Repeat([]byte{1}, sha256.Size))
		ev.LaunchLog = nil
		if failure := appraiseLaunchLog(ev, quoted16); failure != nil {
			t.Fatalf("evidence without a log must not be replayed, got %+v", failure)
		}
	})

	t.Run("ReplayedRegisterPasses", func(t *testing.T) {
		// An anchor-only log replays to its base.
		ev := launchLogEvidence(zero)
		ev.LaunchLog = chainedLog(t, ev.LaunchLog)
		if failure := appraiseLaunchLog(ev, quoted16); failure != nil {
			t.Fatalf("unexpected failure %+v", failure)
		}
	})

	t.Run("DivergentRegisterIsForged", func(t *testing.T) {
		quoted := bytes.Repeat([]byte{7}, sha256.Size)
		ev := launchLogEvidence(quoted)
		ev.LaunchLog = chainedLog(t, ev.LaunchLog)
		failure := appraiseLaunchLog(ev, quoted16)
		if failure == nil || failure.Check != AppraisalCheckLaunchLog || failure.Outcome != string(AppraisalForged) {
			t.Fatalf("expected a forged launch-log failure, got %+v", failure)
		}
		if len(failure.PCRs) != 1 || failure.PCRs[0].Index != 16 || !bytes.Equal(failure.PCRs[0].Quoted, quoted) {
			t.Fatalf("failure must name PCR 16, got %+v", failure.PCRs)
		}
	})

	t.Run("UnquotedLaunchRegisterIsAbsent", func(t *testing.T) {
		// The verified selection holds PCR 7 only: PCR 16 is missing
		// evidence, never a forgery.
		ev := launchLogEvidence(zero)
		ev.LaunchLog = chainedLog(t, ev.LaunchLog)
		ev.PCRs = map[uint32][]byte{7: zero}
		failure := appraiseLaunchLog(ev, []int{7})
		if failure == nil || failure.Outcome != string(AppraisalAbsent) || len(failure.PCRs) != 0 {
			t.Fatalf("expected an absent launch-log failure, got %+v", failure)
		}
		if !strings.Contains(failure.Reason, "launch PCR 16 is not quoted") {
			t.Fatalf("reason %q must name the unquoted register", failure.Reason)
		}
	})

	t.Run("BrokenChainIsForged", func(t *testing.T) {
		ev := launchLogEvidence(zero)
		if failure := appraiseLaunchLog(ev, quoted16); failure == nil || failure.Outcome != string(AppraisalForged) {
			t.Fatalf("a log whose chain does not verify must be forged, got %+v", failure)
		}
	})

	t.Run("BrokenChainIsForgedWithoutCoverage", func(t *testing.T) {
		// No launch register is quoted or recorded, so no replay runs: the
		// chain is still judged.
		ev := launchLogEvidence(zero)
		for _, coverage := range []struct {
			name     string
			launch   []uint32
			selected []int
		}{
			{"unrecorded", []uint32{16}, quoted16},
			{"unquoted", []uint32{16}, []int{7}},
			{"no launch register", nil, quoted16},
		} {
			ev.LaunchPCRs = coverage.launch
			ev.LaunchLog = []MeasurementLogEntry{
				{Sequence: 0, Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: 23, Bank: "sha256", Chain: "00"},
			}
			if failure := appraiseLaunchLog(ev, coverage.selected); failure == nil || failure.Outcome != string(AppraisalForged) {
				t.Fatalf("%s: a log whose chain does not verify must be forged, got %+v", coverage.name, failure)
			}
		}
	})

	t.Run("LaunchRegisterInAnotherBankIsForged", func(t *testing.T) {
		// A launch logged in a bank the AK did not quote replays nothing in
		// the quoted bank, so it would pass unseen.
		ev := launchLogEvidence(zero)
		ev.LaunchLog = append(ev.LaunchLog, MeasurementLogEntry{
			Sequence: 1, Kind: MeasurementLogAnchor, Base: make([]byte, sha512.Size384), PCR: 16, Bank: "sha384",
		})
		ev.LaunchLog = chainedLog(t, ev.LaunchLog)
		failure := appraiseLaunchLog(ev, quoted16)
		if failure == nil || failure.Check != AppraisalCheckLaunchLog || failure.Outcome != string(AppraisalForged) {
			t.Fatalf("expected a forged launch-log failure, got %+v", failure)
		}
		if !strings.Contains(failure.Reason, "sha384") {
			t.Fatalf("reason %q must name the logged bank", failure.Reason)
		}
	})
}

func TestAppraiseHost_ForgedLaunchLogIsRecordedAsFailed(t *testing.T) {
	w := newHostWorld(t)
	log, launched := realLaunchLog(t)
	pcrs := map[uint32][]byte{16: launched}
	w.putReferenceValues(t, "launched", pcrs)
	results, err := NewResults(appraisaltest.NewMemoryStore())
	if err != nil {
		t.Fatalf("NewResults: %v", err)
	}
	WithResults(results)(w.app)
	appraise := func(t *testing.T, launchLog []MeasurementLogEntry) (*HostAppraisal, *AttestationResult) {
		t.Helper()
		appraisal := w.appraiseLaunched(t, pcrs, "launched", launchLog)
		rec, found, err := results.Latest(w.ctx, w.tenant, w.ak.CertificatePEM())
		if err != nil || !found {
			t.Fatalf("Latest: found %v, err %v", found, err)
		}
		return appraisal, &rec.Result
	}
	launchCheck := func(result *AttestationResult) *AppraisalCheck {
		for i := range result.Checks {
			if result.Checks[i].Name == AppraisalCheckLaunchLog {
				return &result.Checks[i]
			}
		}
		return nil
	}

	t.Run("MatchingLogIsRecordedVerified", func(t *testing.T) {
		appraisal, stored := appraise(t, log)
		if !appraisal.Verified || !stored.Verified {
			t.Fatalf("appraisal %+v, stored %+v: want both verified", appraisal, stored)
		}
		if check := launchCheck(stored); check == nil || check.Outcome != AppraisalPass {
			t.Fatalf("stored checks %+v, want a passing launch-log check", stored.Checks)
		}
	})

	t.Run("ForgedLogIsRecordedFailed", func(t *testing.T) {
		// The producer changes a field and re-chains: the chain verifies,
		// the entry no longer matches its measurement.
		forged := append([]MeasurementLogEntry(nil), log...)
		forged[1].TrustLabel = "someone-else"
		forged = chainedLog(t, forged)
		appraisal, stored := appraise(t, forged)
		if appraisal.Verified || !appraisal.CryptographicFailure {
			t.Fatalf("appraisal = %+v, want a cryptographic failure", appraisal)
		}
		if stored.Verified || !stored.CryptographicFailure {
			t.Fatalf("stored result = %+v, want it not verified", stored)
		}
		if check := launchCheck(stored); check == nil || check.Outcome != AppraisalForged {
			t.Fatalf("stored checks %+v, want a forged launch-log check", stored.Checks)
		}
		if failure := failureOf(appraisal, AppraisalCheckLaunchLog); failure == nil || failure.Outcome != string(AppraisalForged) {
			t.Fatalf("failures = %+v, want a forged launch log", appraisal.Failures)
		}
	})
}

// TestAppraiseHost_BootBaselineRefusesAnUnapprovedLaunch checks that a
// baseline of boot registers only does not admit a measured launch, however
// consistently the launch log replays it from the reset value: log
// consistency alone does not authorize a launch, so the signed reference
// values must list it. The boot registers are still judged by the baseline.
func TestAppraiseHost_BootBaselineRefusesAnUnapprovedLaunch(t *testing.T) {
	w := newHostWorld(t)
	log, launched := realLaunchLog(t)
	zero := make([]byte, sha256.Size)
	w.putReferenceValues(t, "boot", map[uint32][]byte{7: zero})

	appraisal := w.appraiseLaunched(t, map[uint32][]byte{7: zero, 16: launched}, "boot", log)
	if appraisal.Verified {
		t.Fatalf("appraisal = %+v: a boot baseline must not admit a launch the reference values do not approve", appraisal)
	}
	failure := failureOf(appraisal, AppraisalCheckBaseline)
	if failure == nil || !strings.Contains(failure.Reason, "PCR 16") {
		t.Fatalf("failures %+v: want a baseline failure naming PCR 16", appraisal.Failures)
	}

	t.Run("NonZeroAnchorIsRefused", func(t *testing.T) {
		reanchored := append([]MeasurementLogEntry(nil), log...)
		reanchored[0].Base = bytes.Repeat([]byte{0x11}, sha256.Size)
		reanchored = chainedLog(t, reanchored)
		if _, err := ReplayMeasurementLog(reanchored, 16, "sha256"); err == nil {
			t.Fatal("ReplayMeasurementLog accepted a non-zero anchor")
		}
		if appraisal := w.appraiseLaunched(t, map[uint32][]byte{7: zero, 16: launched}, "boot", reanchored); appraisal.Verified {
			t.Fatalf("appraisal = %+v: a launch log with a non-zero anchor must not verify", appraisal)
		}
	})

	t.Run("BootPCRStillJudged", func(t *testing.T) {
		if appraisal := w.appraiseLaunched(t, map[uint32][]byte{7: bytes.Repeat([]byte{0x22}, sha256.Size), 16: launched}, "boot", log); appraisal.Verified {
			t.Fatalf("appraisal = %+v: a boot register off the baseline must not verify", appraisal)
		}
	})

	t.Run("UnlistedLaunchIsRefused", func(t *testing.T) {
		// Reference values that name the launch register list the launches
		// they approve; a launch they do not list is refused, however
		// consistent its log.
		w.putReferenceValues(t, "boot-launch", map[uint32][]byte{7: zero, 16: bytes.Repeat([]byte{0x33}, sha256.Size)})
		appraisal := w.appraiseLaunched(t, map[uint32][]byte{7: zero, 16: launched}, "boot-launch", log)
		if appraisal.Verified {
			t.Fatalf("appraisal = %+v: a launch the reference values do not list must not verify", appraisal)
		}
		if failureOf(appraisal, AppraisalCheckBaseline) == nil {
			t.Fatalf("failures %+v do not name the baseline check", appraisal.Failures)
		}
	})

	t.Run("ListedLaunchIsAdmitted", func(t *testing.T) {
		w.putReferenceValues(t, "boot-listed-launch", map[uint32][]byte{7: zero, 16: launched})
		if appraisal := w.appraiseLaunched(t, map[uint32][]byte{7: zero, 16: launched}, "boot-listed-launch", log); !appraisal.Verified {
			t.Fatalf("appraisal = %+v: a launch the reference values list must verify", appraisal)
		}
	})
}

// TestAppraiseHost_BootBaselineWithLaunchApprovalAdmits pins the positive
// twin: boot reference values that also list the launch's from-reset value
// admit a launch the log replays from reset.
func TestAppraiseHost_BootBaselineWithLaunchApprovalAdmits(t *testing.T) {
	w := newHostWorld(t)
	log, launched := realLaunchLog(t)
	zero := make([]byte, sha256.Size)
	w.putReferenceValues(t, "boot-approved-launch", map[uint32][]byte{7: zero, 16: launched})
	if appraisal := w.appraiseLaunched(t, map[uint32][]byte{7: zero, 16: launched}, "boot-approved-launch", log); !appraisal.Verified {
		t.Fatalf("appraisal = %+v: reference values approving the launch must admit it", appraisal)
	}
}

// appraiseAtReset appraises a quote whose launch register PCR 16 is still at
// reset under reference values that require the launched value on it.
func appraiseAtReset(t *testing.T, name string, launchLog []MeasurementLogEntry) *HostAppraisal {
	t.Helper()
	w := newHostWorld(t)
	_, launched := realLaunchLog(t)
	zero := make([]byte, sha256.Size)
	w.putReferenceValues(t, name, map[uint32][]byte{7: zero, 16: launched})
	return w.appraiseLaunched(t, map[uint32][]byte{7: zero, 16: zero}, name, launchLog)
}

func assertBaselineDivergesOnPCR16(t *testing.T, appraisal *HostAppraisal) {
	t.Helper()
	if appraisal.Verified {
		t.Fatalf("appraisal = %+v: a launch register at reset must not pass a reference that requires a launch", appraisal)
	}
	failure := failureOf(appraisal, AppraisalCheckBaseline)
	if failure == nil || !strings.Contains(failure.Reason, "PCR [16] diverges") {
		t.Fatalf("failures %+v: want a baseline divergence naming PCR 16", appraisal.Failures)
	}
}

func TestAppraiseHost_EmptyLaunchLogKeepsSignedComparison(t *testing.T) {
	assertBaselineDivergesOnPCR16(t, appraiseAtReset(t, "empty-launch-log", []MeasurementLogEntry{}))
}

func TestAppraiseHost_AnchorOnlyLogKeepsSignedComparison(t *testing.T) {
	log := chainedLog(t, []MeasurementLogEntry{
		{Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: 16, Bank: "sha256"},
	})
	assertBaselineDivergesOnPCR16(t, appraiseAtReset(t, "anchor-only-log", log))
}

func TestAppraiseHost_LaunchOnlyReferenceAdmitsSecondIdenticalLaunch(t *testing.T) {
	w := newHostWorld(t)
	log, launched, cumulative := twoIdenticalLaunches(t)
	w.putReferenceValues(t, "launch-only", map[uint32][]byte{16: launched})
	if appraisal := w.appraiseLaunched(t, map[uint32][]byte{16: cumulative}, "launch-only", log); !appraisal.Verified {
		t.Fatalf("appraisal = %+v: a second identical approved launch must verify", appraisal)
	}
}

func TestAppraiseHost_LaunchLogNeedsEveryCoResidentLaunchInTheReference(t *testing.T) {
	w := newHostWorld(t)
	a := workloadLaunch("0a", "tenant-a")
	b := workloadLaunch("0b", "tenant-b")
	// Disjoint signed baselines list only their own launch; the host
	// baseline lists every launch co-resident on the register.
	w.putReferenceValues(t, "workload-a", map[uint32][]byte{16: fromReset(a)})
	w.putReferenceValues(t, "workload-b", map[uint32][]byte{16: fromReset(b)})
	w.putReferenceValues(t, "workload-c", map[uint32][]byte{16: bytes.Repeat([]byte{0x44}, sha256.Size)})
	w.putReferenceDigests(t, "host-ab", []appraisaltest.PCRDigest{
		{Index: 16, Hash: crypto.SHA256, Value: fromReset(a)},
		{Index: 16, Hash: crypto.SHA256, Value: fromReset(b)},
	})

	log := chainedLog(t, []MeasurementLogEntry{
		{Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: 16, Bank: "sha256"},
		a, b, a,
	})
	register := make([]byte, sha256.Size)
	for _, e := range []MeasurementLogEntry{a, b, a} {
		h := sha256.Sum256(e.Measurement)
		register = appraisaltest.ExtendSHA256(register, h[:])
	}

	if appraisal := w.appraiseLaunched(t, map[uint32][]byte{16: register}, "host-ab", log); !appraisal.Verified {
		t.Fatalf("appraisal = %+v: a reference listing every co-resident launch must verify", appraisal)
	}

	for _, name := range []string{"workload-a", "workload-b", "workload-c"} {
		t.Run("ReferenceMissingALaunchIsRefused/"+name, func(t *testing.T) {
			appraisal := w.appraiseLaunched(t, map[uint32][]byte{16: register}, name, log)
			if appraisal.Verified || failureOf(appraisal, AppraisalCheckBaseline) == nil {
				t.Fatalf("appraisal = %+v: a launch the reference does not list must fail the baseline", appraisal)
			}
		})
	}

	t.Run("ForgedExtraExtendIsRefused", func(t *testing.T) {
		forged := appraisaltest.ExtendSHA256(register, bytes.Repeat([]byte{0x55}, sha256.Size))
		appraisal := w.appraiseLaunched(t, map[uint32][]byte{16: forged}, "host-ab", log)
		if appraisal.Verified || failureOf(appraisal, AppraisalCheckLaunchLog) == nil {
			t.Fatalf("appraisal = %+v: an extend the log does not record must fail the launch-log check", appraisal)
		}
	})
}

// TestAppraiseHost_LaunchLogRefusesAnUnlistedLaunch proves a well-formed
// launch that no signed reference value lists fails the baseline wherever
// it sits in the log, beside an approved launch: log consistency alone
// does not authorize a launch.
func TestAppraiseHost_LaunchLogRefusesAnUnlistedLaunch(t *testing.T) {
	w := newHostWorld(t)
	approved := workloadLaunch("0a", "tenant-a")
	unlisted := workloadLaunch("0f", "tenant-x")
	w.putReferenceValues(t, "workload-a", map[uint32][]byte{16: fromReset(approved)})

	for name, launches := range map[string][]MeasurementLogEntry{
		"ApprovedThenUnlisted": {approved, unlisted},
		"UnlistedThenApproved": {unlisted, approved},
	} {
		t.Run(name, func(t *testing.T) {
			log := chainedLog(t, append([]MeasurementLogEntry{
				{Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: 16, Bank: "sha256"},
			}, launches...))
			register := make([]byte, sha256.Size)
			for _, e := range launches {
				h := sha256.Sum256(e.Measurement)
				register = appraisaltest.ExtendSHA256(register, h[:])
			}
			appraisal := w.appraiseLaunched(t, map[uint32][]byte{16: register}, "workload-a", log)
			if appraisal.Verified {
				t.Fatalf("appraisal = %+v: an unlisted launch beside an approved one must not verify", appraisal)
			}
			if failure := failureOf(appraisal, AppraisalCheckBaseline); failure == nil || failure.Outcome != string(AppraisalForged) {
				t.Fatalf("appraisal = %+v: the baseline must refuse the unlisted launch as forged", appraisal)
			}
		})
	}
}

func TestAppraiseQuote_LaunchLogMatchesAppraiseHost(t *testing.T) {
	w := newHostWorld(t)
	WithLaunchRegisters(16)(w.app)
	log, launched, cumulative := twoIdenticalLaunches(t)
	w.putReferenceValues(t, "launch-pair", map[uint32][]byte{16: launched})
	forged := appraisaltest.ExtendSHA256(cumulative, bytes.Repeat([]byte{0x66}, sha256.Size))

	for _, tc := range []struct {
		name     string
		quoted   []byte
		verified bool
	}{
		{name: "TwoApprovedLaunches", quoted: cumulative, verified: true},
		{name: "ExtendTheLogDoesNotRecord", quoted: forged, verified: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := w.hostEvidence(t, map[uint32][]byte{16: tc.quoted}, "launch-pair")
			ev.PCRBank = "sha256"
			ev.LaunchPCRs = []uint32{16}
			ev.LaunchLog = log
			host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
			if err != nil {
				t.Fatalf("AppraiseHost: %v", err)
			}
			req := &AppraiseQuoteRequest{
				AKCertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ev.AKCertificate.Raw}),
				Quote:            ev.Quoted,
				Signature:        ev.Signature,
				Nonce:            ev.Nonce,
				PCRs:             ev.PCRs,
				ReferenceValues:  ev.ReferenceValues,
				PCRBank:          ev.PCRBank,
				LaunchLog:        ev.LaunchLog,
			}
			public, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
			if err != nil {
				t.Fatalf("AppraiseQuote: %v", err)
			}
			if host.Verified != tc.verified || public.Verified != tc.verified {
				t.Fatalf("AppraiseHost verified=%v (%+v), AppraiseQuote verified=%v (%+v): want both %v",
					host.Verified, host.Failures, public.Verified, public.Checks, tc.verified)
			}
			if host.CryptographicFailure != public.CryptographicFailure {
				t.Fatalf("cryptographic failure: AppraiseHost %v, AppraiseQuote %v", host.CryptographicFailure, public.CryptographicFailure)
			}

			// Without the log the public appraisal cannot exclude the
			// launch register and judges its cumulative value.
			req.LaunchLog, req.PCRBank = nil, ""
			bare, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
			if err != nil {
				t.Fatalf("AppraiseQuote without the log: %v", err)
			}
			if bare.Verified {
				t.Fatalf("AppraiseQuote without the log verified %+v", bare.Checks)
			}
		})
	}
}

// TestAppraiseQuote_LaunchLogWithoutReplayNeverPasses: a launch log whose
// registers the quote does not cover replays nothing, so the result the
// issuer signs carries an absent launch-log check, never a pass.
func TestAppraiseQuote_LaunchLogWithoutReplayNeverPasses(t *testing.T) {
	w := newHostWorld(t)
	log, launched, cumulative := twoIdenticalLaunches(t)
	w.putReferenceValues(t, "launch-pair", map[uint32][]byte{16: launched})
	issuer := &fakeResultIssuer{}
	WithResultIssuer(issuer)(w.app)

	// The log records register 23; the quote covers only register 16.
	uncovered := make([]MeasurementLogEntry, len(log))
	copy(uncovered, log)
	for i := range uncovered {
		uncovered[i].PCR = 23
	}
	uncovered = chainedLog(t, uncovered)
	ev := w.hostEvidence(t, map[uint32][]byte{16: cumulative}, "launch-pair")
	req := &AppraiseQuoteRequest{
		AKCertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ev.AKCertificate.Raw}),
		Quote:            ev.Quoted,
		Signature:        ev.Signature,
		Nonce:            ev.Nonce,
		PCRs:             ev.PCRs,
		ReferenceValues:  ev.ReferenceValues,
		PCRBank:          "sha256",
		LaunchLog:        uncovered,
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if issuer.seen != result {
		t.Fatalf("the issuer signed %p, want the returned result %p", issuer.seen, result)
	}
	var launch *AppraisalCheck
	for i := range issuer.seen.Checks {
		if issuer.seen.Checks[i].Name == AppraisalCheckLaunchLog {
			launch = &issuer.seen.Checks[i]
		}
	}
	if launch == nil || launch.Outcome != AppraisalAbsent {
		t.Fatalf("signed checks %+v, want an absent launch-log check", issuer.seen.Checks)
	}
	if result.Verified {
		t.Fatalf("a launch log that replayed nothing verified %+v", result.Checks)
	}
}

func TestAppraiseHost_LaunchOnlyReferenceRefusesUnquotedLaunchPCR(t *testing.T) {
	w := newHostWorld(t)
	log, launched, _ := twoIdenticalLaunches(t)
	zero := make([]byte, sha256.Size)
	w.putReferenceValues(t, "launch-only-unquoted", map[uint32][]byte{16: launched})
	appraisal := w.appraiseLaunched(t, map[uint32][]byte{7: zero}, "launch-only-unquoted", log)
	if appraisal.Verified {
		t.Fatalf("appraisal = %+v: a launch register the quote does not prove must not verify", appraisal)
	}
	if failureOf(appraisal, AppraisalCheckBaseline) == nil {
		t.Fatalf("failures %+v do not name the baseline check", appraisal.Failures)
	}
	// A valid quote that does not select the launch register is missing
	// evidence for it: absent, never a cryptographic failure.
	if appraisal.CryptographicFailure {
		t.Fatalf("appraisal = %+v: an unquoted launch register is not a cryptographic failure", appraisal)
	}
	launch := failureOf(appraisal, AppraisalCheckLaunchLog)
	if launch == nil || launch.Outcome != string(AppraisalAbsent) || len(launch.PCRs) != 0 {
		t.Fatalf("launch-log failure %+v, want absent without a divergence", launch)
	}
	if !strings.Contains(launch.Reason, "launch PCR 16 is not quoted") {
		t.Fatalf("reason %q must name the unquoted register", launch.Reason)
	}
}

// TestApproveLaunch checks the launch approval a measured launch asks for
// before it extends its register: only signed reference values that list
// the launch's from-reset value approve it.
func TestApproveLaunch(t *testing.T) {
	w := newHostWorld(t)
	_, launched := realLaunchLog(t)
	launch := workloadLaunch("01", "launch-log")
	w.putReferenceValues(t, "approved", map[uint32][]byte{7: make([]byte, sha256.Size), 16: launched})
	w.putReferenceValues(t, "boot-only", map[uint32][]byte{7: make([]byte, sha256.Size)})

	refusal := func(t *testing.T, err error, name string, pcr int) {
		t.Helper()
		var refused *LaunchNotApprovedError
		if !errors.As(err, &refused) {
			t.Fatalf("ApproveLaunch = %v, want a *LaunchNotApprovedError", err)
		}
		if refused.ReferenceValues != name || refused.PCR != pcr {
			t.Fatalf("refusal = %+v, want reference values %q and PCR %d", refused, name, pcr)
		}
	}

	t.Run("ListedLaunchIsApproved", func(t *testing.T) {
		if err := w.app.ApproveLaunch(w.ctx, w.tenant, "approved", 16, crypto.SHA256, launch.Measurement); err != nil {
			t.Fatalf("ApproveLaunch: %v", err)
		}
	})

	t.Run("UnlistedLaunchIsRefused", func(t *testing.T) {
		other := workloadLaunch("02", "other")
		refusal(t, w.app.ApproveLaunch(w.ctx, w.tenant, "approved", 16, crypto.SHA256, other.Measurement), "approved", 16)
	})

	t.Run("UnnamedRegisterIsRefused", func(t *testing.T) {
		refusal(t, w.app.ApproveLaunch(w.ctx, w.tenant, "boot-only", 16, crypto.SHA256, launch.Measurement), "boot-only", 16)
	})

	t.Run("OtherRegisterIsRefused", func(t *testing.T) {
		refusal(t, w.app.ApproveLaunch(w.ctx, w.tenant, "approved", 7, crypto.SHA256, launch.Measurement), "approved", 7)
	})

	t.Run("UnreferencedBankIsRefused", func(t *testing.T) {
		refusal(t, w.app.ApproveLaunch(w.ctx, w.tenant, "approved", 16, crypto.SHA1, launch.Measurement), "approved", 16)
	})

	t.Run("BankWithoutDigestsIsRefused", func(t *testing.T) {
		refusal(t, w.app.ApproveLaunch(w.ctx, w.tenant, "approved", 16, crypto.SHA384, launch.Measurement), "approved", 16)
	})

	t.Run("MissingReferenceValuesAreRefused", func(t *testing.T) {
		refusal(t, w.app.ApproveLaunch(w.ctx, w.tenant, "absent", 16, crypto.SHA256, launch.Measurement), "absent", 16)
	})

	t.Run("InvalidNameIsRefused", func(t *testing.T) {
		refusal(t, w.app.ApproveLaunch(w.ctx, w.tenant, "", 16, crypto.SHA256, launch.Measurement), "", 16)
		refusal(t, w.app.ApproveLaunch(w.ctx, w.tenant, "../escape", 16, crypto.SHA256, launch.Measurement), "../escape", 16)
	})

	t.Run("AnotherTenantIsRefused", func(t *testing.T) {
		refusal(t, w.app.ApproveLaunch(w.ctx, "other", "approved", 16, crypto.SHA256, launch.Measurement), "approved", 16)
	})

	t.Run("StoreErrorIsReturned", func(t *testing.T) {
		w.kv.err, w.kv.failReads = errors.New("store down"), true
		defer func() { w.kv.err, w.kv.failReads = nil, false }()
		err := w.app.ApproveLaunch(w.ctx, w.tenant, "approved", 16, crypto.SHA256, launch.Measurement)
		var refused *LaunchNotApprovedError
		if err == nil || errors.As(err, &refused) {
			t.Fatalf("ApproveLaunch = %v, want the store error, not a refusal", err)
		}
	})

	t.Run("NoLongerEndorsedIsRefused", func(t *testing.T) {
		if err := w.app.DeleteEndorsement(w.ctx, w.tenant, &DeleteEndorsementRequest{Name: "rv-ca"}); err != nil {
			t.Fatalf("DeleteEndorsement: %v", err)
		}
		refusal(t, w.app.ApproveLaunch(w.ctx, w.tenant, "approved", 16, crypto.SHA256, launch.Measurement), "approved", 16)
	})
}

func TestLaunchNotApprovedError(t *testing.T) {
	err := &LaunchNotApprovedError{ReferenceValues: "golden", PCR: 16}
	want := `launch measurement on PCR 16 is not approved by the signed reference values "golden"`
	if err.Error() != want {
		t.Fatalf("Error() = %q, want %q", err.Error(), want)
	}
}

func TestAppraiseQuote_RecordsResults(t *testing.T) {
	newRecorded := func(t *testing.T) (*verifierWorld, *appraisaltest.MemoryStore, *Results) {
		t.Helper()
		w := newVerifierWorld(t)
		w.endorse(t)
		store := appraisaltest.NewMemoryStore()
		results, err := NewResults(store)
		if err != nil {
			t.Fatal(err)
		}
		WithResults(results)(w.app)
		return w, store, results
	}

	t.Run("VerifiedQuoteIsRecorded", func(t *testing.T) {
		w, _, results := newRecorded(t)
		nonce := []byte("recorded-nonce")
		if result := w.appraise(t, w.pcrs, nonce, nonce); !result.Verified {
			t.Fatalf("appraisal = %+v, want verified", result)
		}
		rec, found, err := results.Latest(w.ctx, w.tenant, w.ak.CertificatePEM())
		if err != nil || !found || !rec.Result.Verified {
			t.Fatalf("Latest = %+v, found %v, err %v: want the verified result", rec, found, err)
		}
		if _, found, _ := results.Latest(w.ctx, "other", w.ak.CertificatePEM()); found {
			t.Fatal("a result is recorded under the appraising tenant only")
		}
	})

	t.Run("UnverifiedQuoteDoesNotReplaceLatest", func(t *testing.T) {
		w, _, results := newRecorded(t)
		nonce := []byte("latest-nonce")
		if first := w.appraise(t, w.pcrs, nonce, nonce); !first.Verified {
			t.Fatalf("first appraisal = %+v, want verified", first)
		}
		// The same public AK certificate with a quote it did not sign.
		quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, nonce)
		if err != nil {
			t.Fatal(err)
		}
		signature := append([]byte(nil), quote.Signature...)
		signature[len(signature)-1] ^= 0xff
		forged, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
			AKCertificatePEM: w.ak.CertificatePEM(),
			Quote:            quote.Attest,
			Signature:        signature,
			Nonce:            nonce,
			PCRs:             w.pcrs,
			ReferenceValues:  "golden",
		})
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		if forged.Verified {
			t.Fatalf("a quote with a bad signature verified: %+v", forged)
		}
		rec, found, err := results.Latest(w.ctx, w.tenant, w.ak.CertificatePEM())
		if err != nil || !found {
			t.Fatalf("Latest: found=%v err=%v", found, err)
		}
		if !rec.Result.Verified || rec.Result.CryptographicFailure {
			t.Fatalf("Latest = %+v: an unverified quote must not replace the key's reported result", rec.Result)
		}
	})

	t.Run("UnrecordableResultFailsTheAppraisal", func(t *testing.T) {
		w, store, _ := newRecorded(t)
		store.Fail = errors.New("results store down")
		nonce := []byte("unrecorded-nonce")
		quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, nonce)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
			AKCertificatePEM: w.ak.CertificatePEM(),
			Quote:            quote.Attest,
			Signature:        quote.Signature,
			Nonce:            nonce,
			PCRs:             w.pcrs,
			ReferenceValues:  "golden",
		}); !errors.Is(err, store.Fail) {
			t.Fatalf("AppraiseQuote = %v, want the results store error", err)
		}
	})
}

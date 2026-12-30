package appraisal

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// launchQuoteRequest is ev as the public quote appraisal receives it.
func launchQuoteRequest(ev *HostEvidence, log []MeasurementLogEntry) *AppraiseQuoteRequest {
	return &AppraiseQuoteRequest{
		AKCertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ev.AKCertificate.Raw}),
		Quote:            ev.Quoted,
		Signature:        ev.Signature,
		Nonce:            ev.Nonce,
		PCRs:             ev.PCRs,
		ReferenceValues:  ev.ReferenceValues,
		PCRBank:          "sha256",
		LaunchLog:        log,
	}
}

func launchLogCheck(t *testing.T, checks []AppraisalCheck) AppraisalCheck {
	t.Helper()
	for _, c := range checks {
		if c.Name == AppraisalCheckLaunchLog {
			return c
		}
	}
	t.Fatalf("no launch-log check in %+v", checks)
	return AppraisalCheck{}
}

// A present but empty launch log proves no launch: it is judged, absent,
// and never verifies.
func TestAppraiseQuote_EmptyLaunchLogIsJudged(t *testing.T) {
	w := newHostWorld(t)
	_, launched, cumulative := twoIdenticalLaunches(t)
	w.putReferenceValues(t, "launch-pair", map[uint32][]byte{16: launched})
	ev := w.hostEvidence(t, map[uint32][]byte{16: cumulative}, "launch-pair")

	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, []MeasurementLogEntry{}))
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if got := launchLogCheck(t, result.Checks); got.Outcome != AppraisalAbsent {
		t.Fatalf("launch-log check %+v, want absent", got)
	}
	if result.Verified {
		t.Fatalf("an empty launch log verified %+v", result.Checks)
	}
}

// A launch register the log records nothing for replays to its reset value;
// a quoted reset register must not pass against a log of another register.
func TestAppraiseHost_LaunchRegisterTheLogNeverRecordsIsAbsent(t *testing.T) {
	w := newHostWorld(t)
	log, _, _ := twoIdenticalLaunches(t)
	elsewhere := make([]MeasurementLogEntry, len(log))
	copy(elsewhere, log)
	for i := range elsewhere {
		elsewhere[i].PCR = 23
	}
	elsewhere = chainedLog(t, elsewhere)
	// The baseline admits the reset register, so only the launch-log
	// check judges the missing evidence.
	reset := make([]byte, sha256.Size)
	w.putReferenceValues(t, "at-reset", map[uint32][]byte{16: reset})
	ev := w.hostEvidence(t, map[uint32][]byte{16: reset}, "at-reset")
	ev.PCRBank = "sha256"
	ev.LaunchPCRs = []uint32{16}
	ev.LaunchLog = elsewhere

	if failure := appraiseLaunchLog(ev, []int{16}); failure == nil || failure.Outcome != string(AppraisalAbsent) || len(failure.PCRs) != 0 {
		t.Fatalf("appraiseLaunchLog = %+v, want absent evidence on PCR 16 without a divergence", failure)
	}
	assertHostLaunchLogAbsent(t, w, ev)
}

// A log whose entries were moved to another register without re-chaining
// is forged, even though no entry records the launch register: the chain is
// judged whatever the register coverage.
func TestAppraiseHost_UnchainedLogWithoutCoverageIsForged(t *testing.T) {
	w := newHostWorld(t)
	log, _, _ := twoIdenticalLaunches(t)
	moved := make([]MeasurementLogEntry, len(log))
	copy(moved, log)
	for i := range moved {
		moved[i].PCR = 23
	}
	if VerifyMeasurementLog(moved) == nil {
		t.Fatal("fixture: moving entries without re-chaining must break the chain")
	}
	reset := make([]byte, sha256.Size)
	w.putReferenceValues(t, "at-reset", map[uint32][]byte{16: reset})
	ev := w.hostEvidence(t, map[uint32][]byte{16: reset}, "at-reset")
	ev.PCRBank = "sha256"
	ev.LaunchPCRs = []uint32{16}
	ev.LaunchLog = moved

	host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
	if err != nil {
		t.Fatalf("AppraiseHost: %v", err)
	}
	if host.Verified || !host.CryptographicFailure {
		t.Fatalf("verified=%v cryptographic=%v, want a forged log: %+v", host.Verified, host.CryptographicFailure, host.Failures)
	}
	if f := failureOf(host, AppraisalCheckLaunchLog); f == nil || f.Outcome != string(AppraisalForged) {
		t.Fatalf("launch-log failure %+v, want forged", f)
	}
}

// assertHostLaunchLogAbsent appraises ev and requires a launch-log absence:
// not verified, and never a cryptographic failure.
func assertHostLaunchLogAbsent(t *testing.T, w *verifierWorld, ev *HostEvidence) {
	t.Helper()
	host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
	if err != nil {
		t.Fatalf("AppraiseHost: %v", err)
	}
	if host.Verified || host.CryptographicFailure {
		t.Fatalf("verified=%v cryptographic=%v, want an unverified absence: %+v", host.Verified, host.CryptographicFailure, host.Failures)
	}
	for _, f := range host.Failures {
		if f.Check == AppraisalCheckLaunchLog {
			if f.Outcome != string(AppraisalAbsent) || len(f.PCRs) != 0 {
				t.Fatalf("launch-log failure %+v, want absent without a divergence", f)
			}
			return
		}
	}
	t.Fatalf("failures %+v carry no launch-log failure", host.Failures)
}

// An explicit launch register at its reset value with an empty log is
// missing evidence: nothing recorded contradicts the quote, so the host
// appraisal is absent, as AppraiseQuote judges the same empty log.
func TestAppraiseHost_EmptyLogForExplicitLaunchRegisterIsAbsent(t *testing.T) {
	w := newHostWorld(t)
	reset := make([]byte, sha256.Size)
	w.putReferenceValues(t, "at-reset", map[uint32][]byte{16: reset})
	ev := w.hostEvidence(t, map[uint32][]byte{16: reset}, "at-reset")
	ev.PCRBank = "sha256"
	ev.LaunchPCRs = []uint32{16}
	ev.LaunchLog = []MeasurementLogEntry{}
	assertHostLaunchLogAbsent(t, w, ev)
}

// JSON transports (REST, QUIC) keep a present empty launch log: an
// otherwise passing quote sent with one is judged absent, never affirmed,
// while the same quote without a log verifies.
func TestAppraiseQuoteRequest_JSONKeepsEmptyLaunchLog(t *testing.T) {
	w := newHostWorld(t)
	_, _, cumulative := twoIdenticalLaunches(t)
	w.putReferenceValues(t, "direct", map[uint32][]byte{16: cumulative})
	ev := w.hostEvidence(t, map[uint32][]byte{16: cumulative}, "direct")

	roundTrip := func(log []MeasurementLogEntry) *AppraiseQuoteRequest {
		wire, err := json.Marshal(launchQuoteRequest(ev, log))
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var got AppraiseQuoteRequest
		if err := json.Unmarshal(wire, &got); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		return &got
	}

	bare := roundTrip(nil)
	if bare.LaunchLog != nil {
		t.Fatalf("an absent log decoded as %+v", bare.LaunchLog)
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, bare)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if !result.Verified {
		t.Fatalf("the quote alone must verify: %+v", result.Checks)
	}

	empty := roundTrip([]MeasurementLogEntry{})
	if empty.LaunchLog == nil {
		t.Fatal("a present empty log was dropped on the wire")
	}
	result, err = w.app.AppraiseQuote(w.ctx, w.tenant, empty)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if got := launchLogCheck(t, result.Checks); got.Outcome != AppraisalAbsent {
		t.Fatalf("launch-log check %+v, want absent", got)
	}
	if result.Verified {
		t.Fatalf("an empty launch log over JSON verified %+v", result.Checks)
	}
}

// A log spanning registers the quote does not cover still passes on the
// quoted one, but the signed basis names the replayed register and the
// logged registers no quote vouched for.
func TestAppraiseQuote_PartialCoverageNamesTheVerifiedScope(t *testing.T) {
	w := newHostWorld(t)
	log, launched, cumulative := twoIdenticalLaunches(t)
	w.putReferenceValues(t, "launch-pair", map[uint32][]byte{16: launched})
	WithLaunchRegisters(16)(w.app)
	issuer := &fakeResultIssuer{}
	WithResultIssuer(issuer)(w.app)
	spanning := append([]MeasurementLogEntry(nil), log...)
	for _, e := range log[:2] {
		e.PCR = 17
		spanning = append(spanning, e)
	}
	spanning = chainedLog(t, spanning)
	ev := w.hostEvidence(t, map[uint32][]byte{16: cumulative}, "launch-pair")

	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, spanning))
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if !result.Verified {
		t.Fatalf("appraisal did not verify: %+v", result.Checks)
	}
	got := launchLogCheck(t, issuer.seen.Checks)
	want := "replayed launch PCR 16 in bank sha256; logged but not quoted, unproven: PCR 17" +
		"; a launch register is resettable, so launches before its last reset are unproven"
	if got.Outcome != AppraisalPass || got.Reason != want {
		t.Fatalf("signed launch-log check %+v, want pass with reason %q", got, want)
	}
}

// A host quote covering PCRs 16 and 17 with only PCR 16 selected for
// replay: the signed basis names PCR 17 as quoted but not replayed, never
// as unquoted.
func TestAppraiseHost_QuotedRegisterNotSelectedForReplayIsNotUnquoted(t *testing.T) {
	w := newHostWorld(t)
	log, launched, cumulative := twoIdenticalLaunches(t)
	results, err := NewResults(appraisaltest.NewMemoryStore())
	if err != nil {
		t.Fatalf("NewResults: %v", err)
	}
	WithResults(results)(w.app)
	w.putReferenceValues(t, "launch-pair-17", map[uint32][]byte{16: launched, 17: launched})

	for _, tc := range []struct {
		name string
		bank string
		size int
		want string
	}{
		{
			name: "SameBank",
			bank: "sha256",
			size: sha256.Size,
			want: "replayed launch PCR 16 in bank sha256; logged and quoted but not selected for replay: PCR 17",
		},
		{
			// The quote signed the SHA-256 PCR 17, not the SHA-384 one
			// the log records: that entry is unquoted.
			name: "OtherBank",
			bank: "sha384",
			size: sha512.Size384,
			want: "replayed launch PCR 16 in bank sha256; logged in bank sha384, not quoted, unproven: PCR 17" +
				"; a launch register is resettable, so launches before its last reset are unproven",
		},
		{
			// A bank name the caller made up never reaches the basis.
			name: "UnknownBank",
			bank: "sha256; every launch proven",
			size: sha256.Size,
			want: "replayed launch PCR 16 in bank sha256; logged registers outside the bank are unproven" +
				"; a launch register is resettable, so launches before its last reset are unproven",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spanning := append([]MeasurementLogEntry(nil), log...)
			for _, e := range log[:2] {
				e.PCR, e.Bank = 17, tc.bank
				if e.Kind == MeasurementLogAnchor {
					e.Base = make([]byte, tc.size)
				}
				spanning = append(spanning, e)
			}
			spanning = chainedLog(t, spanning)
			ev := w.hostEvidence(t, map[uint32][]byte{16: cumulative, 17: launched}, "launch-pair-17")
			ev.PCRBank = "sha256"
			ev.LaunchPCRs = []uint32{16}
			ev.LaunchLog = spanning

			host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
			if err != nil {
				t.Fatalf("AppraiseHost: %v", err)
			}
			if !host.Verified {
				t.Fatalf("appraisal did not verify: %+v", host.Failures)
			}
			// The basis is read from the result appraisal recorded, so a
			// wrong selection handed to the scope would show here.
			rec, found, err := results.Latest(w.ctx, w.tenant, w.ak.CertificatePEM())
			if err != nil || !found {
				t.Fatalf("Latest: found %v, err %v", found, err)
			}
			if got := launchLogCheck(t, rec.Result.Checks); got.Outcome != AppraisalPass || got.Reason != tc.want {
				t.Fatalf("recorded launch-log check %+v, want pass with reason %q", got, tc.want)
			}
			// A partial replay proves no launches.
			if tc.bank == ev.PCRBank && (host.LaunchEntries != nil || host.PolicyExceptions != nil) {
				t.Fatalf("a partial replay yielded entries %+v, exceptions %+v", host.LaunchEntries, host.PolicyExceptions)
			}
		})
	}
}

// Without a verified quote the supplied registers are unauthenticated: a
// log that replays to other values is absent evidence, never forged.
func TestAppraiseQuote_ReplayMismatchWithoutVerifiedQuoteIsNotForged(t *testing.T) {
	w := newHostWorld(t)
	log, launched, _ := twoIdenticalLaunches(t)
	w.putReferenceValues(t, "launch-pair", map[uint32][]byte{16: launched})
	issuer := &fakeResultIssuer{}
	WithResultIssuer(issuer)(w.app)
	ev := w.hostEvidence(t, map[uint32][]byte{16: make([]byte, sha256.Size)}, "launch-pair")
	if err := w.app.DeleteEndorsement(w.ctx, w.tenant, &DeleteEndorsementRequest{Name: "ak-ca"}); err != nil {
		t.Fatalf("DeleteEndorsement: %v", err)
	}

	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, log))
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if got := launchLogCheck(t, issuer.seen.Checks); got.Outcome != AppraisalAbsent {
		t.Fatalf("signed launch-log check %+v, want absent", got)
	}
	if result.CryptographicFailure || result.Verified {
		t.Fatalf("result verified=%v cryptographic=%v, want neither: %+v", result.Verified, result.CryptographicFailure, result.Checks)
	}
}

// An oversized PCR set derives no launch registers before appraiseQuote
// refuses it.
func TestLaunchEvidence_OversizedPCRSetDerivesNoRegisters(t *testing.T) {
	pcrs := make(map[uint32][]byte, 4096)
	log := make([]MeasurementLogEntry, 0, 4096)
	for i := range 4096 {
		pcrs[uint32(i)] = make([]byte, sha256.Size)
		log = append(log, MeasurementLogEntry{PCR: i, Bank: "sha256"})
	}
	ev := (&AppraiseQuoteRequest{PCRs: pcrs, LaunchLog: log}).launchEvidence()
	if ev == nil || len(ev.LaunchPCRs) != 0 {
		t.Fatalf("launchEvidence = %+v, want no launch registers", ev)
	}
	valid := (&AppraiseQuoteRequest{PCRs: map[uint32][]byte{16: nil}, LaunchLog: log[:20]}).launchEvidence()
	if len(valid.LaunchPCRs) != 1 || valid.LaunchPCRs[0] != 16 {
		t.Fatalf("launch registers %v, want [16]", valid.LaunchPCRs)
	}
}

// The signed hardware basis names the ak-root endorsement the attestation
// key certificate of a real quote chained to.
func TestAppraiseQuote_TrustAnchorNamesTheVerifiedEndorsement(t *testing.T) {
	w := newHostWorld(t)
	WithLaunchRegisters(16)(w.app)
	log, launched, cumulative := twoIdenticalLaunches(t)
	w.putReferenceValues(t, "launch-pair", map[uint32][]byte{16: launched})
	issuer := &fakeResultIssuer{}
	WithResultIssuer(issuer)(w.app)
	ev := w.hostEvidence(t, map[uint32][]byte{16: cumulative}, "launch-pair")

	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, log))
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if !result.Verified {
		t.Fatalf("appraisal did not verify: %+v", result.Checks)
	}
	if issuer.seen == nil || issuer.seen.TrustAnchor != "ak-ca" {
		t.Fatalf("signed trust anchor %+v, want ak-ca", issuer.seen)
	}

	bare := launchQuoteRequest(ev, log)
	bare.AKCertificatePEM = nil
	unanchored, err := w.app.AppraiseQuote(w.ctx, w.tenant, bare)
	if err != nil {
		t.Fatalf("AppraiseQuote without a certificate: %v", err)
	}
	if unanchored.TrustAnchor != "" {
		t.Fatalf("an unverified certificate named trust anchor %q", unanchored.TrustAnchor)
	}
}

// A launch register the quote does not cover, logged in another bank, is
// missing evidence: the quote makes no claim about it, so the bank check
// never calls it forged.
func TestAppraiseHost_UnquotedLaunchRegisterInOtherBankIsAbsent(t *testing.T) {
	w := newHostWorld(t)
	log, _ := realLaunchLog(t)
	other := append([]MeasurementLogEntry(nil), log...)
	for i := range other {
		other[i].Bank = "sha384"
		if other[i].Kind == MeasurementLogAnchor {
			other[i].Base = make([]byte, sha512.Size384)
		}
	}
	other = chainedLog(t, other)
	boot := bytes.Repeat([]byte{7}, sha256.Size)
	w.putReferenceValues(t, "boot-7", map[uint32][]byte{7: boot})
	ev := w.hostEvidence(t, map[uint32][]byte{7: boot}, "boot-7")
	ev.PCRBank = "sha256"
	ev.LaunchPCRs = []uint32{16}
	ev.LaunchLog = other

	assertHostLaunchLogAbsent(t, w, ev)
}

// Without a verified quote a present log is still judged on its chain: a
// broken chain is forged, a sound one is absent.
func TestAppraiseHost_BrokenChainWithoutVerifiedQuoteIsForged(t *testing.T) {
	w := newHostWorld(t)
	log, launched, _ := twoIdenticalLaunches(t)
	w.putReferenceValues(t, "launch-pair", map[uint32][]byte{16: launched})
	if err := w.app.DeleteEndorsement(w.ctx, w.tenant, &DeleteEndorsementRequest{Name: "ak-ca"}); err != nil {
		t.Fatalf("DeleteEndorsement: %v", err)
	}
	broken := append([]MeasurementLogEntry(nil), log...)
	broken[1].TrustLabel = "someone-else"
	if VerifyMeasurementLog(broken) == nil {
		t.Fatal("fixture: editing an entry without re-chaining must break the chain")
	}
	ev := w.hostEvidence(t, map[uint32][]byte{16: launched}, "launch-pair")
	ev.PCRBank = "sha256"
	ev.LaunchPCRs = []uint32{16}

	ev.LaunchLog = broken
	host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
	if err != nil {
		t.Fatalf("AppraiseHost: %v", err)
	}
	if host.Verified || !host.CryptographicFailure {
		t.Fatalf("verified=%v cryptographic=%v, want a forged log: %+v", host.Verified, host.CryptographicFailure, host.Failures)
	}
	if f := failureOf(host, AppraisalCheckLaunchLog); f == nil || f.Outcome != string(AppraisalForged) {
		t.Fatalf("launch-log failure %+v, want forged", f)
	}

	ev.LaunchLog = log
	assertHostLaunchLogAbsent(t, w, ev)
}

// A PCR set no bank can hold ends the appraisal before the quote is read;
// a submitted launch log is still judged on its chain, so a broken one is
// named and a sound one is absent.
func TestAppraiseHost_InvalidPCRSetStillJudgesTheLaunchLog(t *testing.T) {
	w := newHostWorld(t)
	log, launched, _ := twoIdenticalLaunches(t)
	w.putReferenceValues(t, "launch-pair", map[uint32][]byte{16: launched})
	ev := w.hostEvidence(t, map[uint32][]byte{16: launched}, "launch-pair")
	ev.PCRs = map[uint32][]byte{16: launched, maxQuotedPCRs: launched}
	ev.PCRBank = "sha256"
	ev.LaunchPCRs = []uint32{16}
	broken := append([]MeasurementLogEntry(nil), log...)
	broken[1].TrustLabel = "someone-else"

	for _, tc := range []struct {
		name string
		log  []MeasurementLogEntry
		want AppraisalOutcome
	}{
		{"BrokenChain", broken, AppraisalForged},
		{"SoundChain", log, AppraisalAbsent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev.LaunchLog = tc.log
			host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
			if err != nil {
				t.Fatalf("AppraiseHost: %v", err)
			}
			if host.Verified {
				t.Fatalf("an invalid PCR set verified: %+v", host)
			}
			if f := failureOf(host, AppraisalCheckLaunchLog); f == nil || f.Outcome != string(tc.want) {
				t.Fatalf("launch-log failure %+v, want %s", f, tc.want)
			}
		})
	}
}

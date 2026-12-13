package appraisal

import (
	"crypto/sha256"
	"encoding/pem"
	"testing"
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
func TestAppraiseHost_LaunchRegisterTheLogNeverRecordsFails(t *testing.T) {
	w := newHostWorld(t)
	log, launched, _ := twoIdenticalLaunches(t)
	w.putReferenceValues(t, "launch-pair", map[uint32][]byte{16: launched})
	elsewhere := make([]MeasurementLogEntry, len(log))
	copy(elsewhere, log)
	for i := range elsewhere {
		elsewhere[i].PCR = 23
	}
	reset := make([]byte, sha256.Size)
	ev := w.hostEvidence(t, map[uint32][]byte{16: reset}, "launch-pair")
	ev.PCRBank = "sha256"
	ev.LaunchPCRs = []uint32{16}
	ev.LaunchLog = elsewhere

	if failure := appraiseLaunchLog(ev); failure == nil || len(failure.PCRs) != 1 || failure.PCRs[0].Index != 16 {
		t.Fatalf("appraiseLaunchLog = %+v, want a failure on PCR 16", failure)
	}
	host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
	if err != nil {
		t.Fatalf("AppraiseHost: %v", err)
	}
	if host.Verified {
		t.Fatalf("a launch register the log never records verified %+v", host.Failures)
	}
	found := false
	for _, f := range host.Failures {
		found = found || f.Check == AppraisalCheckLaunchLog
	}
	if !found {
		t.Fatalf("failures %+v carry no launch-log failure", host.Failures)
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

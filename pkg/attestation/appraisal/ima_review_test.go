package appraisal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
)

// TestExcused_ParentComponentLeavesTheFolder: a measured path that climbs
// out of a signed folder with a ".." component is not inside it, so the
// folder never excuses it.
func TestExcused_ParentComponentLeavesTheFolder(t *testing.T) {
	set := folderSet([]string{"/opt/app/"})
	for _, path := range []string{
		"/opt/app/../../etc/shadow",
		"/opt/app/sub/../../../usr/bin/x",
		"/opt/app/..",
	} {
		if excused(set, path) {
			t.Errorf("excused(%q) = true, want a path with a parent component never excused", path)
		}
	}
	for _, path := range []string{"/opt/app/tool", "/opt/app/..tool", "/opt/app/a..b/c"} {
		if !excused(set, path) {
			t.Errorf("excused(%q) = false, want true", path)
		}
	}
}

// TestAppraise_OversizeListIsNotForged: a list over the Verifier's own
// size bound says nothing about the evidence: its check is absent, never
// a cryptographic failure.
func TestAppraise_OversizeListIsNotForged(t *testing.T) {
	nonce := []byte("ima-nonce")
	w := newIMAWorld(t, imaBoot())
	list := make([]byte, evidence.MaxIMASize+1)
	result := w.appraiseIMA(t, imaBoot(), list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || result.CryptographicFailure {
		t.Fatalf("ima-log = %+v cryptographic_failure=%t, want absent and no cryptographic failure", check, result.CryptographicFailure)
	}
}

// TestIMA_ForgedFileIsNamedWhateverEarlierPaths: unknown files and
// violations named first never use up the bytes the first file that
// differs from its signed digest is named in.
func TestIMA_ForgedFileIsNamedWhateverEarlierPaths(t *testing.T) {
	m := &IMAMeasurements{}
	c := &imaCounts{m: m}
	// Escaped paths of a byte budget's worth fill it exactly.
	long := "/" + strings.Repeat("x", maxIMANamedBytes/4-1)
	for range maxIMANamedPaths {
		c.name(&m.Unknown, long)
		c.name(&m.ViolationPathsListed, long)
		c.name(&m.Uncompared, long)
	}
	c.name(&m.Forged, "/usr/bin/bash")
	if !slices.Equal(m.Forged, []string{"/usr/bin/bash"}) {
		t.Fatalf("forged = %q, want the first differing file named", m.Forged)
	}
}

// TestCheckIMALogAcknowledged_EveryIMACheckCounts: a passing ima-log check
// never hides another ima-log check of the same verified response that
// did not pass.
func TestCheckIMALogAcknowledged_EveryIMACheckCounts(t *testing.T) {
	req := &AppraiseQuoteRequest{IMALog: []byte("list")}
	for name, second := range map[string]AppraisalOutcome{
		"forged": AppraisalForged,
		"absent": AppraisalAbsent,
	} {
		t.Run(name, func(t *testing.T) {
			result := &AttestationResult{Verified: true, Checks: []AppraisalCheck{
				{Name: AppraisalCheckIMALog, Outcome: AppraisalPass},
				{Name: AppraisalCheckIMALog, Outcome: second},
			}}
			if err := CheckIMALogAcknowledged(req, result); !errors.Is(err, ErrIMALogVerdictContradicted) {
				t.Fatalf("err = %v, want ErrIMALogVerdictContradicted", err)
			}
		})
	}
	result := &AttestationResult{Verified: true, Checks: []AppraisalCheck{
		{Name: AppraisalCheckIMALog, Outcome: AppraisalPass},
		{Name: AppraisalCheckIMALog, Outcome: AppraisalSkipped},
	}}
	if err := CheckIMALogAcknowledged(req, result); !errors.Is(err, ErrIMALogIgnored) {
		t.Fatalf("err = %v, want ErrIMALogIgnored for a skipped ima-log check beside a pass", err)
	}
}

// TestAppraise_FirmwareLogExtendingRegister10BesideAJudgedList: a judged
// list replays register 10 from its reset value to the quoted value, so a
// firmware log that records an extension of register 10 contradicts it and
// the two never both pass.
func TestAppraise_FirmwareLogExtendingRegister10BesideAJudgedList(t *testing.T) {
	nonce := []byte("ima-nonce")
	events := []appraisaltest.LogEvent{
		{PCR: 0, Digest: appraisaltest.ExtendSHA256(make([]byte, 32), []byte("fw0"))[:32]},
		{PCR: 10, Digest: appraisaltest.ExtendSHA256(make([]byte, 32), []byte("fw10"))[:32]},
	}
	eventLog, booted := appraisaltest.BootEventLog(events)
	delete(booted, 10)
	for idx := range uint32(10) {
		if _, ok := booted[idx]; !ok {
			booted[idx] = make([]byte, 32)
		}
	}
	w := newIMAWorld(t, booted)
	list, pcr10 := appraisaltest.IMAList(append([]appraisaltest.IMAEntry{appraisaltest.IMABootAggregate(booted)}, imaEntries()...)...)
	pcrs := maps.Clone(booted)
	pcrs[10] = pcr10
	quote, err := appraisaltest.SignQuote(w.ak, pcrs, nonce)
	if err != nil {
		t.Fatal(err)
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
		Nonce: nonce, PCRs: pcrs, ReferenceValues: "golden", EventLog: eventLog, IMALog: list,
	})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if outcomeOf(result, AppraisalCheckIMALog) != AppraisalPass {
		t.Fatalf("checks = %+v, want the list judged and passing", result.Checks)
	}
	if outcomeOf(result, AppraisalCheckEventLog) != AppraisalForged || result.Verified {
		t.Fatalf("checks = %+v verified=%t, want event-log forged and no verified result", result.Checks, result.Verified)
	}
}

// TestAppraise_FirmwareLogExtendingRegister10BesideAnUnjudgedList: a list
// that is not judged leaves register 10 out of the firmware log's replay,
// so an extension of it the log records is an unverified history: the
// event-log check carries the gap unless the log's own replay reaches the
// quoted value (#3471).
func TestAppraise_FirmwareLogExtendingRegister10BesideAnUnjudgedList(t *testing.T) {
	nonce := []byte("ima-nonce")
	events := []appraisaltest.LogEvent{
		{PCR: 0, Digest: appraisaltest.ExtendSHA256(make([]byte, 32), []byte("fw0"))[:32]},
		{PCR: 10, Digest: appraisaltest.ExtendSHA256(make([]byte, 32), []byte("fw10"))[:32]},
	}
	eventLog, booted := appraisaltest.BootEventLog(events)
	firmware10 := booted[10]
	delete(booted, 10)
	for idx := range uint32(10) {
		if _, ok := booted[idx]; !ok {
			booted[idx] = make([]byte, 32)
		}
	}
	// One entry of a template the Verifier does not read: the list is
	// never judged.
	var list []byte
	list = binary.LittleEndian.AppendUint32(list, 10)
	list = append(list, bytes.Repeat([]byte{0x22}, 20)...)
	list = binary.LittleEndian.AppendUint32(list, uint32(len("ima-ngv2")))
	list = append(list, "ima-ngv2"...)
	list = binary.LittleEndian.AppendUint32(list, 4)
	list = append(list, 0, 0, 0, 0)

	w := newIMAWorld(t, booted)
	appraise := func(pcr10 []byte) *AttestationResult {
		t.Helper()
		pcrs := maps.Clone(booted)
		pcrs[10] = pcr10
		quote, err := appraisaltest.SignQuote(w.ak, pcrs, nonce)
		if err != nil {
			t.Fatal(err)
		}
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
			AKCertificatePEM: w.ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
			Nonce: nonce, PCRs: pcrs, ReferenceValues: "golden", EventLog: eventLog, IMALog: list,
		})
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		if outcomeOf(result, AppraisalCheckIMALog) == AppraisalPass {
			t.Fatalf("checks = %+v, want the list not judged", result.Checks)
		}
		return result
	}

	runtime := appraisaltest.ExtendSHA256(firmware10, []byte("runtime"))[:32]
	result := appraise(runtime)
	if check := findCheck(result, AppraisalCheckEventLog); check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "register 10") {
		t.Fatalf("event-log = %+v, want absent naming register 10's unverified history", check)
	}

	result = appraise(firmware10)
	if outcomeOf(result, AppraisalCheckEventLog) != AppraisalPass {
		t.Fatalf("checks = %+v, want event-log passing when the log's replay reaches register 10", result.Checks)
	}
}

// TestAppraise_AlteredTemplateDigestFails: a list whose only change is one
// entry's recorded SHA-1 template digest still replays to the quoted
// register, and is refused as altered (docs/SPEC.md ima-evidence, #3471).
func TestAppraise_AlteredTemplateDigestFails(t *testing.T) {
	nonce := []byte("ima-nonce")
	w := newIMAWorld(t, imaBoot())
	list, pcr10 := genuineIMAList()
	if result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce); outcomeOf(result, AppraisalCheckIMALog) != AppraisalPass {
		t.Fatalf("checks = %+v, want the genuine list passing", result.Checks)
	}
	altered := bytes.Clone(list)
	altered[4] ^= 0x01 // the first entry's template digest
	result := w.appraiseIMA(t, withPCR(10, pcr10), altered, nonce, nonce)
	if outcomeOf(result, AppraisalCheckIMALog) != AppraisalForged || result.Verified {
		t.Fatalf("checks = %+v verified=%t, want ima-log forged", result.Checks, result.Verified)
	}
}

// TestAppraise_UnsupportedSuffixCountsItsFirstEntry: the entry of an
// unsupported template is part of the list and is not judged, so the
// signed claim counts it in entries and unjudged.
func TestAppraise_UnsupportedSuffixCountsItsFirstEntry(t *testing.T) {
	nonce := []byte("ima-nonce")
	unsupported := func(list []byte) []byte {
		list = binary.LittleEndian.AppendUint32(list, 10)
		list = append(list, bytes.Repeat([]byte{0x22}, 20)...)
		list = binary.LittleEndian.AppendUint32(list, uint32(len("ima-ngv2")))
		list = append(list, "ima-ngv2"...)
		list = binary.LittleEndian.AppendUint32(list, 4)
		return append(list, 0, 0, 0, 0)
	}
	w := newIMAWorld(t, imaBoot())

	list, pcr10 := genuineIMAList()
	parsed := 1 + len(imaTestFiles)
	result := w.appraiseIMA(t, withPCR(10, pcr10), unsupported(list), nonce, nonce)
	m := result.IMAMeasurements
	if m == nil || m.Entries != parsed+1 || m.Proven != parsed || m.Unjudged != 1 {
		t.Fatalf("measurements = %+v, want %d entries, %d proven and the unsupported one unjudged", m, parsed+1, parsed)
	}

	result = w.appraiseIMA(t, imaBoot(), unsupported(nil), nonce, nonce)
	if m := result.IMAMeasurements; m == nil || m.Entries != 1 || m.Unjudged != 1 {
		t.Fatalf("measurements = %+v, want the unsupported entry counted", m)
	}
}

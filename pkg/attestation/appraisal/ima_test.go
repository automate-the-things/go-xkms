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

package appraisal

import (
	"crypto/x509"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// The files of the test operating system, and the content each was signed
// with.
var imaTestFiles = map[string][]byte{
	"/usr/bin/bash":           []byte("bash"),
	"/usr/lib/libc.so.6":      []byte("libc"),
	"/usr/lib/a file, spaced": []byte("spaced"),
}

// newIMAWorld is a verifier world whose signed reference values list the
// registers ref and the test files, and excuse folders.
func newIMAWorld(t *testing.T, ref map[uint32][]byte, folders ...string) *verifierWorld {
	t.Helper()
	w := newVerifierWorld(t)
	var files []appraisaltest.FileDigest
	for _, path := range slices.Sorted(maps.Keys(imaTestFiles)) {
		files = append(files, appraisaltest.FileFor(path, imaTestFiles[path]))
	}
	var err error
	w.corim, err = appraisaltest.SignCoRIMFiles(appraisaltest.SHA256Digests(ref), files, folders,
		w.signerKey, []*x509.Certificate{w.signerCert})
	if err != nil {
		t.Fatal(err)
	}
	w.endorse(t)
	return w
}

// genuineIMAList is a list of the test files as signed.
func genuineIMAList(extra ...appraisaltest.IMAEntry) ([]byte, []byte) {
	return appraisaltest.IMAList(append(imaEntries(), extra...)...)
}

// appraiseIMA appraises a quote over pcrs with the IMA list (nil: none).
func (w *verifierWorld) appraiseIMA(t *testing.T, pcrs map[uint32][]byte, list []byte, nonce, signNonce []byte) *AttestationResult {
	t.Helper()
	quote, err := appraisaltest.SignQuote(w.ak, pcrs, signNonce)
	if err != nil {
		t.Fatal(err)
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(),
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            nonce,
		PCRs:             pcrs,
		ReferenceValues:  "golden",
		IMALog:           list,
	})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	return result
}

// withPCR returns the test registers 0, 4 and 7 and register idx at value.
func withPCR(idx uint32, value []byte) map[uint32][]byte {
	pcrs := appraisaltest.PCRValues(0, 4, 7)
	pcrs[idx] = value
	return pcrs
}

func checkOf(r *AttestationResult, name string) AppraisalCheck {
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	return AppraisalCheck{}
}

// Without a list there is no os claim and no ima-log check; with one the
// list is judged, and register 10 is left out of the fixed comparison only
// then: quoted without a list, it is still compared, and the signed
// reference values hold no value for it.
func TestAppraise_NoListMeansNoOSClaim(t *testing.T) {
	ref := appraisaltest.PCRValues(0, 4, 7)
	w := newIMAWorld(t, ref)
	nonce := []byte("ima-nonce")

	result := w.appraiseIMA(t, ref, nil, nonce, nonce)
	if result.IMAMeasurements != nil || result.IMAPolicyExceptions != nil {
		t.Fatalf("os claims without a list: %+v %v", result.IMAMeasurements, result.IMAPolicyExceptions)
	}
	if c := checkOf(result, AppraisalCheckIMALog); c.Name != "" {
		t.Fatalf("ima-log check without a list: %+v", c)
	}
	if !result.Verified {
		t.Fatalf("result = %+v, want verified", result.Checks)
	}

	list, pcr10 := genuineIMAList()
	result = w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	if outcomeOf(result, AppraisalCheckIMALog) != AppraisalPass || !result.Verified {
		t.Fatalf("genuine list: checks = %+v, want ima-log pass and verified", result.Checks)
	}
	m := result.IMAMeasurements
	if m == nil || m.Class != string(claims.ClassMeasured) || m.Unanchored || m.Proven != 3 || m.Matched != 3 {
		t.Fatalf("genuine list: measurements = %+v, want measured, 3 proven and matched", m)
	}

	// Register 10 quoted, no list: nothing judged it, so the fixed
	// comparison keeps it and the reference values do not cover it.
	result = w.appraiseIMA(t, withPCR(10, pcr10), nil, nonce, nonce)
	if outcomeOf(result, AppraisalCheckBaseline) != AppraisalAbsent || result.IMAMeasurements != nil {
		t.Fatalf("register 10 without a list: checks = %+v", result.Checks)
	}
}

// A list whose register is at its reset value is unanchored: the claim is
// declared and the check never passes, even when every file matches, and a
// list behind a quote that did not verify is never measured.
func TestAppraise_UnanchoredNeverAffirms(t *testing.T) {
	reset := make([]byte, 32)
	ref := withPCR(10, reset)
	w := newIMAWorld(t, ref)
	nonce := []byte("ima-nonce")
	list, pcr10 := genuineIMAList()

	result := w.appraiseIMA(t, ref, list, nonce, nonce)
	check := checkOf(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "unanchored") {
		t.Fatalf("ima-log = %+v, want absent and unanchored", check)
	}
	m := result.IMAMeasurements
	if m == nil || m.Class != string(claims.ClassDeclared) || !m.Unanchored || m.Proven != 0 || m.Unjudged != 3 {
		t.Fatalf("measurements = %+v, want declared, unanchored, 3 unjudged", m)
	}
	// Register 10 was not judged by the list, so the fixed comparison keeps
	// it: the board's signed reset value passes.
	if outcomeOf(result, AppraisalCheckBaseline) != AppraisalPass || result.Verified {
		t.Fatalf("checks = %+v, want a passing baseline and no verified result", result.Checks)
	}

	// An anchored list behind a quote that does not verify.
	w = newIMAWorld(t, appraisaltest.PCRValues(0, 4, 7))
	result = w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, []byte("other-nonce"))
	if outcomeOf(result, AppraisalCheckQuote) != AppraisalForged {
		t.Fatalf("quote = %s, want forged", outcomeOf(result, AppraisalCheckQuote))
	}
	if m := result.IMAMeasurements; m == nil || m.Class == string(claims.ClassMeasured) {
		t.Fatalf("measurements = %+v, want declared without a verified quote", m)
	}
	if outcomeOf(result, AppraisalCheckIMALog) == AppraisalPass {
		t.Fatal("ima-log passed without a verified quote")
	}
}

// A listed file whose digest differs from the signed one is forged, by path.
func TestAppraise_WrongFileIsNamed(t *testing.T) {
	w := newIMAWorld(t, appraisaltest.PCRValues(0, 4, 7))
	nonce := []byte("ima-nonce")
	var entries []appraisaltest.IMAEntry
	for _, path := range slices.Sorted(maps.Keys(imaTestFiles)) {
		content := imaTestFiles[path]
		if path == "/usr/lib/a file, spaced" {
			content = []byte("trojan")
		}
		entries = append(entries, appraisaltest.IMAFile(path, content))
	}
	list, pcr10 := appraisaltest.IMAList(entries...)

	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	check := checkOf(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalForged || !strings.Contains(check.Reason, `"/usr/lib/a file, spaced"`) {
		t.Fatalf("ima-log = %+v, want forged naming the file", check)
	}
	if !result.CryptographicFailure || result.Verified {
		t.Fatalf("result verified=%t failure=%t, want a cryptographic failure", result.Verified, result.CryptographicFailure)
	}
	m := result.IMAMeasurements
	if m == nil || m.Class != string(claims.ClassMeasured) || !slices.Equal(m.Forged, []string{"/usr/lib/a file, spaced"}) || m.Matched != 2 {
		t.Fatalf("measurements = %+v, want the spaced file forged and 2 matched", m)
	}
}

// A file the signed reference values do not list does not affirm, unless
// it is in a folder they excuse; folders are compared as path prefixes
// ending in "/", exactly.
func TestAppraise_UnknownFile(t *testing.T) {
	nonce := []byte("ima-nonce")
	list, pcr10 := genuineIMAList(
		appraisaltest.IMAFile("/var/lib/data/state.db", []byte("state")),
		appraisaltest.IMAFile("/var/lib/database/x", []byte("x")),
		appraisaltest.IMAEntry{Path: "/var/log/app.log", Violation: true},
	)
	pcrs := withPCR(10, pcr10)

	w := newIMAWorld(t, appraisaltest.PCRValues(0, 4, 7))
	result := w.appraiseIMA(t, pcrs, list, nonce, nonce)
	check := checkOf(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, `"/var/lib/data/state.db"`) {
		t.Fatalf("ima-log = %+v, want absent naming the unknown file", check)
	}
	m := result.IMAMeasurements
	if m == nil || !slices.Equal(m.Unknown, []string{"/var/lib/data/state.db", "/var/lib/database/x"}) ||
		m.Violations != 1 || !slices.Equal(m.ViolationPathsListed, []string{"/var/log/app.log"}) || m.Class != string(claims.ClassMeasured) {
		t.Fatalf("measurements = %+v, want two unknown files and one violation", m)
	}
	if result.IMAPolicyExceptions != nil {
		t.Fatalf("exceptions = %v, want none signed", result.IMAPolicyExceptions)
	}

	w = newIMAWorld(t, appraisaltest.PCRValues(0, 4, 7), "/var/lib/data/", "/var/log/")
	result = w.appraiseIMA(t, pcrs, list, nonce, nonce)
	m = result.IMAMeasurements
	if m == nil || m.Excused != 1 || !slices.Equal(m.Unknown, []string{"/var/lib/database/x"}) {
		t.Fatalf("measurements = %+v, want state.db excused and /var/lib/database/x unknown", m)
	}
	if !slices.Equal(result.IMAPolicyExceptions, []string{"/var/lib/data/", "/var/log/"}) {
		t.Fatalf("exceptions = %v, want the two signed folders", result.IMAPolicyExceptions)
	}
	// A violation is never excused: its digest is not known.
	if m.Violations != 1 || !slices.Equal(m.ViolationPathsListed, []string{"/var/log/app.log"}) || outcomeOf(result, AppraisalCheckIMALog) != AppraisalAbsent {
		t.Fatalf("measurements = %+v, checks = %+v, want the violation still reported", m, result.Checks)
	}

	// Every unlisted file excused, no violation: the list affirms.
	clean, cleanPCR := genuineIMAList(appraisaltest.IMAFile("/var/lib/data/state.db", []byte("state")))
	result = w.appraiseIMA(t, withPCR(10, cleanPCR), clean, nonce, nonce)
	if outcomeOf(result, AppraisalCheckIMALog) != AppraisalPass {
		t.Fatalf("checks = %+v, want ima-log pass", result.Checks)
	}
}

// A quote that does not select register 10 does not anchor the list: the
// os claim is declared and unanchored, and the boot baseline is untouched.
func TestAppraise_QuoteWithoutRegister10IsUnanchored(t *testing.T) {
	ref := appraisaltest.PCRValues(0, 4, 7)
	w := newIMAWorld(t, ref)
	nonce := []byte("ima-nonce")
	list, _ := genuineIMAList()

	result := w.appraiseIMA(t, ref, list, nonce, nonce)
	check := checkOf(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "register 10") {
		t.Fatalf("ima-log = %+v, want absent naming register 10", check)
	}
	m := result.IMAMeasurements
	if m == nil || m.Class != string(claims.ClassDeclared) || !m.Unanchored {
		t.Fatalf("measurements = %+v, want declared and unanchored", m)
	}
	if outcomeOf(result, AppraisalCheckBaseline) != AppraisalPass || outcomeOf(result, AppraisalCheckQuote) != AppraisalPass {
		t.Fatalf("checks = %+v, want quote and baseline pass", result.Checks)
	}
}

// The list's first entry, boot_aggregate, is compared with registers 0 to
// 9 when the quote holds all of them.
func TestAppraise_BootAggregate(t *testing.T) {
	nonce := []byte("ima-nonce")
	ref := appraisaltest.PCRValues(0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	noNine := appraisaltest.PCRValues(0, 1, 2, 3, 4, 5, 6, 7, 8)

	for name, tc := range map[string]struct {
		quoted, aggregate map[uint32][]byte
		want              AppraisalOutcome
	}{
		"matches":    {ref, ref, AppraisalPass},
		"other boot": {ref, appraisaltest.PCRValues(0, 1, 2, 3, 4, 5, 6, 7, 8, 10), AppraisalForged},
		// The quote lacks register 9: the aggregate is not compared.
		"not covered": {noNine, ref, AppraisalPass},
	} {
		t.Run(name, func(t *testing.T) {
			w := newIMAWorld(t, tc.quoted)
			entries := append([]appraisaltest.IMAEntry{appraisaltest.IMABootAggregate(tc.aggregate)}, imaEntries()...)
			list, pcr10 := appraisaltest.IMAList(entries...)
			pcrs := maps.Clone(tc.quoted)
			pcrs[10] = pcr10
			result := w.appraiseIMA(t, pcrs, list, nonce, nonce)
			check := checkOf(result, AppraisalCheckIMALog)
			if check.Outcome != tc.want {
				t.Fatalf("ima-log = %+v, want %s", check, tc.want)
			}
			if tc.want == AppraisalForged && !strings.Contains(check.Reason, "boot_aggregate") {
				t.Fatalf("reason %q does not name boot_aggregate", check.Reason)
			}
		})
	}
}

// imaEntries are the list entries of the test files as signed.
func imaEntries() []appraisaltest.IMAEntry {
	var entries []appraisaltest.IMAEntry
	for _, path := range slices.Sorted(maps.Keys(imaTestFiles)) {
		entries = append(entries, appraisaltest.IMAFile(path, imaTestFiles[path]))
	}
	return entries
}

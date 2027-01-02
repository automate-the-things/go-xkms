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
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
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
	return newIMAWorldFiles(t, ref, imaTestFiles, folders...)
}

// newIMAWorldFiles is newIMAWorld signing the files given, path to content.
func newIMAWorldFiles(t *testing.T, ref map[uint32][]byte, signed map[string][]byte, folders ...string) *verifierWorld {
	t.Helper()
	w := newVerifierWorld(t)
	var files []appraisaltest.FileDigest
	for _, path := range slices.Sorted(maps.Keys(signed)) {
		files = append(files, appraisaltest.FileFor(path, signed[path]))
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
	entries := append([]appraisaltest.IMAEntry{appraisaltest.IMABootAggregate(imaBoot())}, imaEntries()...)
	return appraisaltest.IMAList(append(entries, extra...)...)
}

// imaBoot are the quoted boot registers, 0 to 9: the ones the genuine
// list's boot_aggregate covers.
func imaBoot() map[uint32][]byte {
	return appraisaltest.PCRValues(0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
}

// appraiseIMA appraises a quote over pcrs with the IMA list (nil: none).
func (w *verifierWorld) appraiseIMA(t *testing.T, pcrs map[uint32][]byte, list []byte, nonce, signNonce []byte) *AttestationResult {
	t.Helper()
	return w.appraiseIMANamed(t, pcrs, list, nonce, signNonce, "golden")
}

// appraiseIMANamed is appraiseIMA against the reference values name.
func (w *verifierWorld) appraiseIMANamed(t *testing.T, pcrs map[uint32][]byte, list []byte, nonce, signNonce []byte, name string) *AttestationResult {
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
		ReferenceValues:  name,
		IMALog:           list,
	})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	return result
}

// withPCR returns the test registers 0, 4 and 7 and register idx at value.
func withPCR(idx uint32, value []byte) map[uint32][]byte {
	pcrs := imaBoot()
	pcrs[idx] = value
	return pcrs
}

func findCheck(r *AttestationResult, name string) AppraisalCheck {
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
	ref := imaBoot()
	w := newIMAWorld(t, ref)
	nonce := []byte("ima-nonce")

	result := w.appraiseIMA(t, ref, nil, nonce, nonce)
	if result.IMAMeasurements != nil || result.IMAPolicyExceptions != nil {
		t.Fatalf("os claims without a list: %+v %v", result.IMAMeasurements, result.IMAPolicyExceptions)
	}
	if c := findCheck(result, AppraisalCheckIMALog); c.Name != "" {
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
	if m == nil || m.Class != string(claims.ClassMeasured) || m.Unanchored || m.Proven != 4 || m.Matched != 3 || m.BootAggregate != imaBootMatched {
		t.Fatalf("genuine list: measurements = %+v, want measured, boot_aggregate matched, 4 proven and 3 files matched", m)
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
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "unanchored") {
		t.Fatalf("ima-log = %+v, want absent and unanchored", check)
	}
	m := result.IMAMeasurements
	if m == nil || m.Class != string(claims.ClassDeclared) || !m.Unanchored || m.Proven != 0 || m.Unjudged != 4 || m.BootAggregate != "" {
		t.Fatalf("measurements = %+v, want declared, unanchored, 4 unjudged, boot_aggregate not judged", m)
	}
	// Register 10 was not judged by the list, so the fixed comparison keeps
	// it: the board's signed reset value passes.
	if outcomeOf(result, AppraisalCheckBaseline) != AppraisalPass || result.Verified {
		t.Fatalf("checks = %+v, want a passing baseline and no verified result", result.Checks)
	}

	// An anchored list behind a quote that does not verify.
	w = newIMAWorld(t, imaBoot())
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
	w := newIMAWorld(t, imaBoot())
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
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalForged || !strings.Contains(check.Reason, `"/usr/lib/a_file,_spaced"`) {
		t.Fatalf("ima-log = %+v, want forged naming the file", check)
	}
	if !result.CryptographicFailure || result.Verified {
		t.Fatalf("result verified=%t failure=%t, want a cryptographic failure", result.Verified, result.CryptographicFailure)
	}
	m := result.IMAMeasurements
	if m == nil || m.Class != string(claims.ClassMeasured) || !slices.Equal(m.Forged, []string{"/usr/lib/a_file,_spaced"}) || m.Matched != 2 {
		t.Fatalf("measurements = %+v, want the spaced file forged and 2 matched", m)
	}
}

// The kernel records each space of a path as '_' (ima_template_lib.c
// ima_write_template_field_data), so a signed path with spaces is compared
// with its recorded name, and a recorded name that two signed paths share
// is matched or forged only when every one of them agrees (#3255).
func TestAppraise_RecordedNameStandsForEverySignedPath(t *testing.T) {
	nonce := []byte("ima-nonce")
	appraise := func(t *testing.T, signed map[string][]byte, recorded []byte) *IMAMeasurements {
		t.Helper()
		w := newIMAWorldFiles(t, imaBoot(), signed)
		list, pcr10 := appraisaltest.IMAList(
			appraisaltest.IMABootAggregate(imaBoot()),
			appraisaltest.IMAFile("/opt/my app/tool", recorded))
		m := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce).IMAMeasurements
		if m == nil {
			t.Fatal("no measurements")
		}
		return m
	}

	// One signed path with a space: the recorded /opt/my_app/tool is it.
	m := appraise(t, map[string][]byte{"/opt/my app/tool": []byte("X")}, []byte("X"))
	if m.Matched != 1 || len(m.Unknown) != 0 || len(m.Forged) != 0 {
		t.Fatalf("spaced path: measurements = %+v, want it matched", m)
	}

	// Two signed paths share the recorded name with different content: an
	// entry matching one of them is not known to be that one.
	both := map[string][]byte{"/opt/my_app/tool": []byte("X"), "/opt/my app/tool": []byte("Y")}
	m = appraise(t, both, []byte("X"))
	if m.Matched != 0 || !slices.Equal(m.Unknown, []string{"/opt/my_app/tool"}) {
		t.Fatalf("shared name, one matches: measurements = %+v, want it unknown", m)
	}
	m = appraise(t, both, []byte("Z"))
	if !slices.Equal(m.Forged, []string{"/opt/my_app/tool"}) {
		t.Fatalf("shared name, none matches: measurements = %+v, want it forged", m)
	}
	m = appraise(t, map[string][]byte{"/opt/my_app/tool": []byte("X"), "/opt/my app/tool": []byte("X")}, []byte("X"))
	if m.Matched != 1 {
		t.Fatalf("shared name, both match: measurements = %+v, want it matched", m)
	}
}

// A signed folder excuses the files under its recorded name only when every
// signed path that name stands for is signed: /opt/my_app/ alone may be
// the recorded name of /opt/my app/, which was not excused (#3255).
func TestFolderSet_ExcusesARecordedNameOnlyForEverySpelling(t *testing.T) {
	for _, tc := range []struct {
		folders []string
		path    string
		want    bool
	}{
		{[]string{"/opt/plain/"}, "/opt/plain/tool", true},
		{[]string{"/opt/my app/"}, "/opt/my_app/tool", false},
		{[]string{"/opt/my_app/"}, "/opt/my_app/tool", false},
		{[]string{"/opt/my_app/", "/opt/my app/"}, "/opt/my_app/tool", true},
		{[]string{"/opt/my_app/", "/opt/my app/", "/opt/my_app/"}, "/opt/my_app/tool", true},
		{[]string{"/a_b_/", "/a b_/", "/a_b /"}, "/a_b_/tool", false},
		{[]string{"/a_b_/", "/a b_/", "/a_b /", "/a b /"}, "/a_b_/tool", true},
	} {
		if got := excused(folderSet(tc.folders), tc.path); got != tc.want {
			t.Errorf("folders %q, path %q: excused = %t, want %t", tc.folders, tc.path, got, tc.want)
		}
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

	w := newIMAWorld(t, imaBoot())
	result := w.appraiseIMA(t, pcrs, list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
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

	w = newIMAWorld(t, imaBoot(), "/var/lib/data/", "/var/log/")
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
	ref := imaBoot()
	w := newIMAWorld(t, ref)
	nonce := []byte("ima-nonce")
	list, _ := genuineIMAList()

	result := w.appraiseIMA(t, ref, list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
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

// A quoted register 10 at its reset value proves no list, even one whose
// entries all name other registers: the list is unanchored, never a judged
// list with nothing compared, and the signed register 10 value is still
// compared, so a mismatch stays a mismatch.
func TestAppraise_ResetRegister10WithOtherRegistersIsUnanchored(t *testing.T) {
	nonce := []byte("ima-nonce")
	reset := make([]byte, 32)
	list, _ := appraisaltest.IMAList(appraisaltest.IMAEntry{PCR: 11, Path: "/usr/bin/bash", Digest: make([]byte, 32)})

	// The signed baseline holds another value of register 10.
	w := newIMAWorld(t, withPCR(10, appraisaltest.ExtendSHA256(reset, reset)))
	result := w.appraiseIMA(t, withPCR(10, reset), list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "unanchored") {
		t.Fatalf("ima-log = %+v, want absent and unanchored", check)
	}
	if m := result.IMAMeasurements; m == nil || m.Class != string(claims.ClassDeclared) || !m.Unanchored || m.Proven != 0 {
		t.Fatalf("measurements = %+v, want declared and unanchored", m)
	}
	if outcomeOf(result, AppraisalCheckBaseline) == AppraisalPass || result.Verified {
		t.Fatalf("checks = %+v, want register 10 still compared and no verified result", result.Checks)
	}
}

// Entries of another register inside the proven part of the list are not
// proven by register 10: an unknown file among them is never judged, so the
// list does not pass.
// imaFIPSOnlyList names the file of a precomputed list that the child
// process of TestReplayIMA_FIPSOnlyIsNotEvaluated replays.
const imaFIPSOnlyList = "XKMS_TEST_APPRAISAL_IMA_FIPS_ONLY_LIST"

// Under GODEBUG=fips140=only a list the parser cannot check, because SHA-1
// is refused, is not evaluated: never forged, and never a panic. The
// setting is read once at start, so the test runs itself again with it.
func TestReplayIMA_FIPSOnlyIsNotEvaluated(t *testing.T) {
	if path := os.Getenv(imaFIPSOnlyList); path != "" {
		list, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		a := replayIMA(list, nil, nil)
		if a.failed == nil || a.failed.Outcome != AppraisalAbsent || !strings.Contains(a.failed.Reason, "not evaluated") {
			t.Fatalf("replay under fips140=only: failed = %+v, want an absent check that is not evaluated", a.failed)
		}
		return
	}
	list, _ := appraisaltest.IMAList(appraisaltest.IMAFile("/usr/bin/bash", imaTestFiles["/usr/bin/bash"]))
	path := filepath.Join(t.TempDir(), "ima.bin")
	if err := os.WriteFile(path, list, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestReplayIMA_FIPSOnlyIsNotEvaluated$", "-test.count=1")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", imaFIPSOnlyList+"="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child under fips140=only: %v\n%s", err, out)
	}
}

func TestAppraise_OtherRegisterEntriesAreNotProven(t *testing.T) {
	nonce := []byte("ima-nonce")
	w := newIMAWorld(t, imaBoot())

	// The list without the other register's entry passes: its
	// boot_aggregate matches and every file is signed.
	list, pcr10 := genuineIMAList()
	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	if check := findCheck(result, AppraisalCheckIMALog); check.Outcome != AppraisalPass || !result.Verified {
		t.Fatalf("ima-log = %+v, verified %v; want the list without the other register's entry to pass", check, result.Verified)
	}

	// Inserting that one entry alone changes the verdict.
	entries := imaEntries()
	trojan := appraisaltest.IMAFile("/usr/bin/trojan", []byte("trojan"))
	trojan.PCR = 11
	mixed := append([]appraisaltest.IMAEntry{appraisaltest.IMABootAggregate(imaBoot()), entries[0], trojan}, entries[1:]...)
	list, pcr10 = appraisaltest.IMAList(mixed...)
	result = w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "another register") || strings.Contains(check.Reason, "boot_aggregate") {
		t.Fatalf("ima-log = %+v, want absent naming only the other register's entries", check)
	}
	m := result.IMAMeasurements
	if m == nil || m.BootAggregate != imaBootMatched || m.Proven != 4 || m.OtherRegister != 1 || m.Matched != 3 {
		t.Fatalf("measurements = %+v, want boot_aggregate matched, 4 proven, 1 other register, 3 matched", m)
	}
	if result.Verified {
		t.Fatal("a list with unproven entries verified")
	}
}

// A present but empty list is malformed evidence, never no list: it is
// parsed and refused, and JSON keeps it apart from an absent list.
func TestAppraise_EmptyListIsMalformed(t *testing.T) {
	nonce := []byte("ima-nonce")
	w := newIMAWorld(t, imaBoot())
	result := w.appraiseIMA(t, imaBoot(), []byte{}, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalForged || !strings.Contains(check.Reason, "empty") {
		t.Fatalf("ima-log = %+v, want forged naming the empty list", check)
	}
	if result.Verified {
		t.Fatal("an empty list verified")
	}

	for name, tc := range map[string]struct {
		list    []byte
		present bool
	}{"absent": {nil, false}, "empty": {[]byte{}, true}} {
		raw, err := json.Marshal(&AppraiseQuoteRequest{IMALog: tc.list})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(raw), `"ima_log"`); got != tc.present {
			t.Fatalf("%s list: JSON %s, want ima_log present=%t", name, raw, tc.present)
		}
		var back AppraiseQuoteRequest
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		if (back.IMALog != nil) != tc.present {
			t.Fatalf("%s list decodes to %#v", name, back.IMALog)
		}
	}
}

// A genuine firmware event log and a genuine IMA list in one appraisal both
// pass: register 10, which the list proves, is left out of the event log's
// replay, and the event log still judges every other quoted boot register.
func TestAppraise_FirmwareAndIMALogs(t *testing.T) {
	nonce := []byte("ima-nonce")
	events := []appraisaltest.LogEvent{
		{PCR: 0, Digest: appraisaltest.ExtendSHA256(make([]byte, 32), []byte("fw0"))[:32]},
		{PCR: 7, Digest: appraisaltest.ExtendSHA256(make([]byte, 32), []byte("fw7"))[:32]},
	}
	eventLog, booted := appraisaltest.BootEventLog(events)
	// The registers the firmware log records no event in stay at their
	// reset value, and are quoted: boot_aggregate covers 0 to 9.
	for idx := range uint32(10) {
		if _, ok := booted[idx]; !ok {
			booted[idx] = make([]byte, 32)
		}
	}
	w := newIMAWorld(t, booted)
	list, pcr10 := appraisaltest.IMAList(append([]appraisaltest.IMAEntry{appraisaltest.IMABootAggregate(booted)}, imaEntries()...)...)
	pcrs := maps.Clone(booted)
	pcrs[10] = pcr10

	appraise := func(eventLog []byte) *AttestationResult {
		t.Helper()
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
		return result
	}

	result := appraise(eventLog)
	if outcomeOf(result, AppraisalCheckEventLog) != AppraisalPass || outcomeOf(result, AppraisalCheckIMALog) != AppraisalPass || !result.Verified {
		t.Fatalf("checks = %+v, want event-log and ima-log pass and verified", result.Checks)
	}

	// A firmware log that does not replay to register 7 is still forged.
	forged, _ := appraisaltest.BootEventLog([]appraisaltest.LogEvent{events[0], {PCR: 7, Digest: events[0].Digest}})
	result = appraise(forged)
	if outcomeOf(result, AppraisalCheckEventLog) != AppraisalForged || result.Verified {
		t.Fatalf("checks = %+v, want event-log forged", result.Checks)
	}
}

// TestAppraise_ResetRegister10KeepsTheFirmwareComparison: a quote that shows
// register 10 at its reset value while the firmware log records an extension
// of it is a contradiction no IMA list hides (#3395). The list, unanchored
// against a reset register, leaves register 10 in the firmware log's replay,
// so the event-log check is forged although the baseline admits the reset
// value.
func TestAppraise_ResetRegister10KeepsTheFirmwareComparison(t *testing.T) {
	nonce := []byte("ima-nonce")
	events := []appraisaltest.LogEvent{
		{PCR: 0, Digest: appraisaltest.ExtendSHA256(make([]byte, 32), []byte("fw0"))[:32]},
		{PCR: 10, Digest: appraisaltest.ExtendSHA256(make([]byte, 32), []byte("fw10"))[:32]},
	}
	eventLog, booted := appraisaltest.BootEventLog(events)
	for idx := range uint32(11) {
		if _, ok := booted[idx]; !ok {
			booted[idx] = make([]byte, 32)
		}
	}
	// The quote shows register 10 at reset, and the signed baseline admits
	// that value.
	booted[10] = make([]byte, 32)
	w := newIMAWorld(t, booted)
	list, _ := genuineIMAList()
	quote, err := appraisaltest.SignQuote(w.ak, booted, nonce)
	if err != nil {
		t.Fatal(err)
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
		Nonce: nonce, PCRs: booted, ReferenceValues: "golden", EventLog: eventLog, IMALog: list,
	})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if outcomeOf(result, AppraisalCheckEventLog) != AppraisalForged || result.Verified {
		t.Fatalf("checks = %+v, want event-log forged", result.Checks)
	}
	if m := result.IMAMeasurements; m == nil || !m.Unanchored {
		t.Fatalf("measurements = %+v, want the list unanchored", m)
	}
}

// Reference values whose file or folder entries are unusable are refused
// at upload, and the record they would replace stays.
func TestPutReferenceValues_UnusableFileEntriesKeepTheRecord(t *testing.T) {
	ref := imaBoot()
	w := newIMAWorld(t, ref)
	bash := appraisaltest.FileFor("/usr/bin/bash", []byte("bash"))
	for name, tc := range map[string]struct {
		files   []appraisaltest.FileDigest
		folders []string
	}{
		"same path twice": {files: []appraisaltest.FileDigest{bash, bash}},
		"relative folder": {folders: []string{"var/lib/"}},
		"root folder":     {folders: []string{"/"}},
		"dot-dot folder":  {folders: []string{"/var/lib/../"}},
		"buffer twice": {files: []appraisaltest.FileDigest{
			appraisaltest.FileFor("kexec-cmdline", []byte("a")), appraisaltest.FileFor("kexec-cmdline", []byte("a"))}},
		// No IMA entry names a path with a NUL byte or over 4095 bytes
		// (#3471).
		"file with a NUL":   {files: []appraisaltest.FileDigest{appraisaltest.FileFor("/usr/bin/l\x00s", []byte("ls"))}},
		"file too long":     {files: []appraisaltest.FileDigest{appraisaltest.FileFor("/"+strings.Repeat("a", evidence.MaxIMAPath), []byte("ls"))}},
		"folder with a NUL": {folders: []string{"/var/l\x00ib/"}},
		"folder too long":   {folders: []string{"/" + strings.Repeat("a", evidence.MaxIMAPath-3) + "/"}},
	} {
		t.Run(name, func(t *testing.T) {
			bad, err := appraisaltest.SignCoRIMFiles(appraisaltest.SHA256Digests(ref), tc.files, tc.folders,
				w.signerKey, []*x509.Certificate{w.signerCert})
			if err != nil {
				t.Fatal(err)
			}
			_, err = w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "golden", SignedCoRIM: bad})
			var rejected *ReferenceValuesRejectedError
			if !errors.As(err, &rejected) {
				t.Fatalf("PutReferenceValues err = %v, want ReferenceValuesRejectedError", err)
			}
			got, err := w.app.GetReferenceValues(w.ctx, w.tenant, &GetReferenceValuesRequest{Name: "golden"})
			if err != nil || !bytes.Equal(got.SignedCoRIM, w.corim) {
				t.Fatalf("record after a refused replacement = %v, %v; want the previous one", got, err)
			}
		})
	}
}

// TestFileConditions_RefusedAtUploadAndAppraisal: a file entry that states a
// condition besides its digest (here a minimum security version) is
// refused at upload, keeping the previous record, and a record stored
// before the refusal existed never judges a list (#3471).
func TestFileConditions_RefusedAtUploadAndAppraisal(t *testing.T) {
	nonce := []byte("ima-nonce")
	ref := imaBoot()
	w := newIMAWorld(t, ref)
	var files []appraisaltest.FileDigest
	for _, path := range slices.Sorted(maps.Keys(imaTestFiles)) {
		files = append(files, appraisaltest.FileFor(path, imaTestFiles[path]))
	}
	minSVN := uint64(2)
	files[0].MinSVN = &minSVN
	conditional, err := appraisaltest.SignCoRIMFiles(appraisaltest.SHA256Digests(ref), files, nil,
		w.signerKey, []*x509.Certificate{w.signerCert})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "golden", SignedCoRIM: conditional}); !errors.Is(err, refvalue.ErrFileEntry) {
		t.Fatalf("PutReferenceValues err = %v, want ErrFileEntry", err)
	}
	record, err := w.app.GetReferenceValues(w.ctx, w.tenant, &GetReferenceValuesRequest{Name: "golden"})
	if err != nil || !bytes.Equal(record.SignedCoRIM, w.corim) {
		t.Fatalf("record after a refused replacement = %v, %v; want the previous one", record, err)
	}

	// A record stored before upload refused such an entry.
	record.SignedCoRIM = conditional
	if err := w.app.store.PutReferenceValues(w.ctx, w.tenant, record); err != nil {
		t.Fatal(err)
	}
	list, pcr10 := genuineIMAList()
	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	if check := findCheck(result, AppraisalCheckIMALog); check.Outcome == AppraisalPass || result.Verified {
		t.Fatalf("ima-log = %+v verified=%t, want a conditional file policy never to pass", check, result.Verified)
	}
}

// TestPutReferenceValues_IndexedOSFilePolicy stores and applies a file
// policy whose os environment carries an index: its measurements are path
// keys, not component measurements, so it is not refused as one (#3376).
func TestPutReferenceValues_IndexedOSFilePolicy(t *testing.T) {
	ref := imaBoot()
	w := newIMAWorld(t, ref)
	var files []appraisaltest.FileDigest
	for _, path := range slices.Sorted(maps.Keys(imaTestFiles)) {
		files = append(files, appraisaltest.FileFor(path, imaTestFiles[path]))
	}
	indexed, err := appraisaltest.SignCoRIMIndexedFiles(appraisaltest.SHA256Digests(ref), files, nil, 1,
		w.signerKey, []*x509.Certificate{w.signerCert})
	if err != nil {
		t.Fatal(err)
	}
	// The index names one clone of the class, and nothing in the evidence
	// binds the attester to it: the policy is refused at upload rather
	// than applied to every attester (#3395).
	if _, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "golden", SignedCoRIM: indexed}); !errors.Is(err, refvalue.ErrFileEntry) {
		t.Fatalf("PutReferenceValues of an indexed os file policy: err = %v, want ErrFileEntry", err)
	}
}

// The list's first entry, boot_aggregate, is compared with registers 0 to
// 9 when the quote holds all of them.
func TestAppraise_BootAggregate(t *testing.T) {
	nonce := []byte("ima-nonce")
	ref := imaBoot()
	noNine := appraisaltest.PCRValues(0, 1, 2, 3, 4, 5, 6, 7, 8)
	aggregate := appraisaltest.IMABootAggregate(ref)
	files := imaEntries()

	for name, tc := range map[string]struct {
		quoted  map[uint32][]byte
		entries []appraisaltest.IMAEntry
		want    AppraisalOutcome
		status  string
		reason  string
	}{
		"matches": {ref, append([]appraisaltest.IMAEntry{aggregate}, files...), AppraisalPass, imaBootMatched, ""},
		"other boot": {ref, append([]appraisaltest.IMAEntry{appraisaltest.IMABootAggregate(appraisaltest.PCRValues(0, 1, 2, 3, 4, 5, 6, 7, 8, 10))}, files...),
			AppraisalForged, imaBootDiffers, "boot_aggregate does not match"},
		// The quote lacks register 9: the aggregate cannot be compared, so
		// nothing ties the list to this boot and the check never passes.
		"not covered": {noNine, append([]appraisaltest.IMAEntry{aggregate}, files...), AppraisalAbsent, imaBootNotCompared, "boot_aggregate was not compared"},
		// No boot_aggregate at all.
		"missing": {ref, files, AppraisalAbsent, imaBootMissing, "not boot_aggregate"},
		// A boot_aggregate after the first entry ties nothing: the list
		// does not begin with it, and it is judged as a file.
		"not first": {ref, append(slices.Clone(files), aggregate), AppraisalAbsent, imaBootMissing, "not boot_aggregate"},
		// A violation named boot_aggregate carries no digest.
		"violation": {ref, append([]appraisaltest.IMAEntry{{Path: "boot_aggregate", Violation: true}}, files...), AppraisalAbsent, imaBootMissing, "not boot_aggregate"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newIMAWorld(t, tc.quoted)
			list, pcr10 := appraisaltest.IMAList(tc.entries...)
			pcrs := maps.Clone(tc.quoted)
			pcrs[10] = pcr10
			result := w.appraiseIMA(t, pcrs, list, nonce, nonce)
			check := findCheck(result, AppraisalCheckIMALog)
			if check.Outcome != tc.want || !strings.Contains(check.Reason, tc.reason) {
				t.Fatalf("ima-log = %+v, want %s naming %q", check, tc.want, tc.reason)
			}
			if m := result.IMAMeasurements; m == nil || m.BootAggregate != tc.status || m.Class != string(claims.ClassMeasured) {
				t.Fatalf("measurements = %+v, want measured, boot_aggregate %q", m, tc.status)
			}
			if tc.want != AppraisalPass && result.Verified {
				t.Fatalf("result verified with ima-log %s", check.Outcome)
			}
		})
	}
}

// The signed reference values and the quote cover only register 10: once
// the list judges it, the fixed comparison has nothing left and never
// passes by default.
func TestAppraise_BaselineOfRegister10AloneIsAbsent(t *testing.T) {
	nonce := []byte("ima-nonce")
	list, pcr10 := genuineIMAList()
	only10 := map[uint32][]byte{10: pcr10}
	w := newIMAWorld(t, only10)

	result := w.appraiseIMA(t, only10, list, nonce, nonce)
	check := findCheck(result, AppraisalCheckBaseline)
	if check.Outcome != AppraisalAbsent || check.Reason != reasonNothingToCompare || result.Verified {
		t.Fatalf("baseline = %+v, verified %v, want absent: nothing to compare", check, result.Verified)
	}
	if m := result.IMAMeasurements; m == nil || m.Class != string(claims.ClassMeasured) {
		t.Fatalf("measurements = %+v, want the list judged", m)
	}

	// Without the list register 10 stays in the fixed comparison, which
	// it passes.
	result = w.appraiseIMA(t, only10, nil, nonce, nonce)
	if outcomeOf(result, AppraisalCheckBaseline) != AppraisalPass {
		t.Fatalf("checks = %+v, want baseline pass without a list", result.Checks)
	}
}

// TestAppraise_PCROnlyManifestKeepsRegister10: signed reference values
// that pin register 10 and carry no os file policy keep the register in
// the fixed comparison: a list holding only a matching boot_aggregate
// never replaces the signed value.
func TestAppraise_PCROnlyManifestKeepsRegister10(t *testing.T) {
	nonce := []byte("ima-nonce")
	list, pcr10 := appraisaltest.IMAList(appraisaltest.IMABootAggregate(imaBoot()))
	for name, tc := range map[string]struct {
		signed10 []byte
		baseline AppraisalOutcome
	}{
		"register 10 differs from its signed value": {bytes.Repeat([]byte{0x10}, 32), AppraisalForged},
		"register 10 is its signed value":           {pcr10, AppraisalPass},
	} {
		t.Run(name, func(t *testing.T) {
			w := newVerifierWorld(t)
			var err error
			w.corim, err = appraisaltest.SignCoRIMFiles(appraisaltest.SHA256Digests(withPCR(10, tc.signed10)), nil, nil,
				w.signerKey, []*x509.Certificate{w.signerCert})
			if err != nil {
				t.Fatal(err)
			}
			w.endorse(t)
			result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
			if got := outcomeOf(result, AppraisalCheckBaseline); got != tc.baseline {
				t.Fatalf("baseline = %s, want %s: register 10 stays in the fixed comparison", got, tc.baseline)
			}
			check := findCheck(result, AppraisalCheckIMALog)
			if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, reasonNoFilePolicy) {
				t.Fatalf("ima-log = %+v, want absent: no os file policy", check)
			}
			if m := result.IMAMeasurements; m == nil || m.BootAggregate != imaBootMatched {
				t.Fatalf("measurements = %+v, want the boot_aggregate judged", m)
			}
			if result.Verified {
				t.Fatal("an aggregate-only list verified against a PCR-only manifest")
			}
		})
	}
}

// TestAppraise_QuoteFactsWithoutReferenceValues: with no signed reference
// values, what the quote proves is still judged: a boot_aggregate that
// contradicts the quoted registers is forged, and proven violations stay
// in the measured claim.
func TestAppraise_QuoteFactsWithoutReferenceValues(t *testing.T) {
	nonce := []byte("ima-nonce")
	w := newIMAWorld(t, imaBoot())
	violation := appraisaltest.IMAEntry{Path: "/var/log/open", Violation: true}

	other := appraisaltest.IMABootAggregate(withPCR(0, bytes.Repeat([]byte{0xAA}, 32)))
	list, pcr10 := appraisaltest.IMAList(other, imaEntries()[0], violation)
	result := w.appraiseIMANamed(t, withPCR(10, pcr10), list, nonce, nonce, "missing")
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalForged || !strings.Contains(check.Reason, "boot_aggregate does not match") {
		t.Fatalf("ima-log = %+v, want forged: the boot_aggregate contradicts the quote", check)
	}
	if m := result.IMAMeasurements; m == nil || m.BootAggregate != imaBootDiffers || m.Violations != 1 || m.Class != string(claims.ClassMeasured) {
		t.Fatalf("measurements = %+v, want boot_aggregate differs and 1 violation, measured", m)
	}

	list, pcr10 = appraisaltest.IMAList(appraisaltest.IMABootAggregate(imaBoot()), imaEntries()[0], violation)
	result = w.appraiseIMANamed(t, withPCR(10, pcr10), list, nonce, nonce, "missing")
	check = findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "no signed reference values") || !strings.Contains(check.Reason, "could not measure") {
		t.Fatalf("ima-log = %+v, want absent naming the missing reference values and the violation", check)
	}
	if m := result.IMAMeasurements; m == nil || m.BootAggregate != imaBootMatched || m.Violations != 1 || len(m.ViolationPathsListed) != 1 {
		t.Fatalf("measurements = %+v, want boot_aggregate matched and the violation listed", m)
	}
}

// TestAppraise_UnsupportedTemplateIsNotForged: a list holding a template
// the Verifier does not read (ima-ngv2) is unsupported: the check is
// absent, the claim names the template, and nothing is a cryptographic
// failure.
func TestAppraise_UnsupportedTemplateIsNotForged(t *testing.T) {
	nonce := []byte("ima-nonce")
	list, _ := appraisaltest.IMAList(appraisaltest.IMABootAggregate(imaBoot()))
	list = binary.LittleEndian.AppendUint32(list, 10)
	list = append(list, bytes.Repeat([]byte{0x22}, 20)...)
	list = binary.LittleEndian.AppendUint32(list, uint32(len("ima-ngv2")))
	list = append(list, "ima-ngv2"...)
	list = binary.LittleEndian.AppendUint32(list, 4)
	list = append(list, 0, 0, 0, 0)

	w := newIMAWorld(t, imaBoot())
	result := w.appraiseIMA(t, imaBoot(), list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "unsupported") || !strings.Contains(check.Reason, `"ima-ngv2"`) {
		t.Fatalf("ima-log = %+v, want absent: unsupported template ima-ngv2", check)
	}
	if m := result.IMAMeasurements; m == nil || m.UnsupportedTemplate != "ima-ngv2" {
		t.Fatalf("measurements = %+v, want the template named", m)
	}
	if result.CryptographicFailure || result.Verified {
		t.Fatalf("verified %v, cryptographic failure %v; want neither", result.Verified, result.CryptographicFailure)
	}
}

// TestAppraise_UnsupportedSuffixKeepsTheProvenPrefix: an entry of an
// unsupported template appended after register 10 reached the quoted value
// does not discard the proven prefix (#3395). A file of the prefix that
// differs from its signed digest is still forged and named, and a genuine
// prefix is reported with the unsupported suffix, never as a pass.
func TestAppraise_UnsupportedSuffixKeepsTheProvenPrefix(t *testing.T) {
	nonce := []byte("ima-nonce")
	withSuffix := func(trojan bool) ([]byte, []byte) {
		entries := []appraisaltest.IMAEntry{appraisaltest.IMABootAggregate(imaBoot())}
		for _, path := range slices.Sorted(maps.Keys(imaTestFiles)) {
			content := imaTestFiles[path]
			if trojan && path == "/usr/lib/a file, spaced" {
				content = []byte("trojan")
			}
			entries = append(entries, appraisaltest.IMAFile(path, content))
		}
		list, pcr10 := appraisaltest.IMAList(entries...)
		list = binary.LittleEndian.AppendUint32(list, 10)
		list = append(list, bytes.Repeat([]byte{0x22}, 20)...)
		list = binary.LittleEndian.AppendUint32(list, uint32(len("ima-ngv2")))
		list = append(list, "ima-ngv2"...)
		list = binary.LittleEndian.AppendUint32(list, 4)
		list = append(list, 0, 0, 0, 0)
		return list, pcr10
	}
	w := newIMAWorld(t, imaBoot())

	list, pcr10 := withSuffix(true)
	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalForged || !strings.Contains(check.Reason, `"/usr/lib/a_file,_spaced"`) {
		t.Fatalf("ima-log = %+v, want forged naming the file", check)
	}
	m := result.IMAMeasurements
	if m == nil || m.UnsupportedTemplate != "ima-ngv2" || !slices.Equal(m.Forged, []string{"/usr/lib/a_file,_spaced"}) || m.Class != string(claims.ClassMeasured) {
		t.Fatalf("measurements = %+v, want the prefix judged and the suffix's template named", m)
	}

	list, pcr10 = withSuffix(false)
	result = w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	check = findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "unsupported") || !strings.Contains(check.Reason, `"ima-ngv2"`) {
		t.Fatalf("ima-log = %+v, want absent naming the unsupported suffix", check)
	}
	if m := result.IMAMeasurements; m == nil || m.Matched == 0 || m.UnsupportedTemplate != "ima-ngv2" || result.Verified {
		t.Fatalf("measurements = %+v verified=%t, want the prefix's files compared and no verified result", m, result.Verified)
	}
}

// TestAppraise_UnsupportedTemplateKeepsTheFirmwareLogGenuine appraises a
// list of an unsupported template beside a genuine firmware log, with
// register 10 extended at runtime: the firmware log does not record those
// extensions, so it is not forged by them, and nothing is a cryptographic
// failure (#3376).
func TestAppraise_UnsupportedTemplateKeepsTheFirmwareLogGenuine(t *testing.T) {
	nonce := []byte("ima-nonce")
	eventLog, booted := appraisaltest.BootEventLog([]appraisaltest.LogEvent{
		{PCR: 0, Digest: appraisaltest.ExtendSHA256(make([]byte, 32), []byte("fw0"))[:32]},
	})
	for idx := range uint32(10) {
		if _, ok := booted[idx]; !ok {
			booted[idx] = make([]byte, 32)
		}
	}
	list, _ := appraisaltest.IMAList(appraisaltest.IMABootAggregate(booted))
	list = binary.LittleEndian.AppendUint32(list, 10)
	list = append(list, bytes.Repeat([]byte{0x22}, 20)...)
	list = binary.LittleEndian.AppendUint32(list, uint32(len("ima-ngv2")))
	list = append(list, "ima-ngv2"...)
	list = binary.LittleEndian.AppendUint32(list, 4)
	list = append(list, 0, 0, 0, 0)

	w := newIMAWorld(t, booted)
	pcrs := maps.Clone(booted)
	pcrs[10] = appraisaltest.ExtendSHA256(make([]byte, 32), []byte("runtime"))[:32]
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
	if outcomeOf(result, AppraisalCheckEventLog) != AppraisalPass {
		t.Fatalf("checks = %+v, want event-log pass", result.Checks)
	}
	if outcomeOf(result, AppraisalCheckIMALog) != AppraisalAbsent {
		t.Fatalf("checks = %+v, want ima-log absent", result.Checks)
	}
	if result.CryptographicFailure || result.Verified {
		t.Fatalf("verified %v, cryptographic failure %v; want neither", result.Verified, result.CryptographicFailure)
	}
}

// TestAppraise_BootAggregateAloneJudgesNoFile appraises a proven list that
// holds boot_aggregate alone against a manifest that lists files: no file
// is judged, so the check is absent, never a pass (#3376).
func TestAppraise_BootAggregateAloneJudgesNoFile(t *testing.T) {
	nonce := []byte("ima-nonce")
	w := newIMAWorld(t, imaBoot())
	list, pcr10 := appraisaltest.IMAList(appraisaltest.IMABootAggregate(imaBoot()))
	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "no file") {
		t.Fatalf("ima-log = %+v, want absent: no file judged", check)
	}
	if result.Verified {
		t.Fatal("a list of boot_aggregate alone verified")
	}
	if m := result.IMAMeasurements; m == nil || m.BootAggregate != imaBootMatched || m.Matched != 0 {
		t.Fatalf("measurements = %+v, want boot_aggregate matched and no file", m)
	}
}

// withBuffers is the test files with the signed content of buffers added.
func withBuffers(buffers map[string][]byte) map[string][]byte {
	signed := maps.Clone(imaTestFiles)
	maps.Copy(signed, buffers)
	return signed
}

// TestAppraise_ModsigFileIsComparedByItsDigest: a file recorded with its
// appended signature is judged by the digest of the whole file. The digest
// without the signature never matches it.
func TestAppraise_ModsigFileIsComparedByItsDigest(t *testing.T) {
	const module = "/usr/lib/modules/6.1/a.ko"
	nonce := []byte("ima-nonce")
	list, pcr10 := genuineIMAList(appraisaltest.IMAModsigFile(module, []byte("code"), []byte("+sig")))

	w := newIMAWorldFiles(t, imaBoot(), withBuffers(map[string][]byte{module: []byte("code+sig")}))
	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	if m := result.IMAMeasurements; outcomeOf(result, AppraisalCheckIMALog) != AppraisalPass || !result.Verified || m.Matched != len(imaTestFiles)+1 {
		t.Fatalf("checks = %+v, measurements = %+v; want the module matched", result.Checks, m)
	}

	w = newIMAWorldFiles(t, imaBoot(), withBuffers(map[string][]byte{module: []byte("code")}))
	result = w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	if m := result.IMAMeasurements; outcomeOf(result, AppraisalCheckIMALog) != AppraisalForged || !slices.Equal(m.Forged, []string{module}) {
		t.Fatalf("checks = %+v, measurements = %+v; want the module forged: only its digest without the signature is signed", result.Checks, m)
	}
}

// TestAppraise_BufferIsComparedByItsName: a buffer is judged by the signed
// digest of its recorded name, in which the kernel writes a space as "_". A
// signed name is compared as signed, never rewritten.
func TestAppraise_BufferIsComparedByItsName(t *testing.T) {
	nonce := []byte("ima-nonce")
	w := newIMAWorldFiles(t, imaBoot(), withBuffers(map[string][]byte{"kexec-cmdline": []byte("quiet"), "my_keyring": []byte("key")}))
	key := appraisaltest.IMABuffer("my keyring", []byte("key"))

	list, pcr10 := genuineIMAList(appraisaltest.IMABuffer("kexec-cmdline", []byte("quiet")), key)
	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	if m := result.IMAMeasurements; outcomeOf(result, AppraisalCheckIMALog) != AppraisalPass || !result.Verified || m.Matched != len(imaTestFiles)+2 {
		t.Fatalf("checks = %+v, measurements = %+v; want both buffers matched", result.Checks, m)
	}

	list, pcr10 = genuineIMAList(appraisaltest.IMABuffer("kexec-cmdline", []byte("init=/bin/sh")), key)
	result = w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
	if m := result.IMAMeasurements; check.Outcome != AppraisalForged || !strings.Contains(check.Reason, `"kexec-cmdline"`) || !slices.Equal(m.Forged, []string{"kexec-cmdline"}) {
		t.Fatalf("ima-log = %+v, measurements = %+v; want the buffer forged and named", check, m)
	}

	w = newIMAWorldFiles(t, imaBoot(), withBuffers(map[string][]byte{"my keyring": []byte("key")}))
	list, pcr10 = genuineIMAList(key)
	result = w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	if m := result.IMAMeasurements; outcomeOf(result, AppraisalCheckIMALog) != AppraisalAbsent || !slices.Equal(m.Unknown, []string{"my_keyring"}) {
		t.Fatalf("checks = %+v, measurements = %+v; want my_keyring unknown: only \"my keyring\" is signed", result.Checks, m)
	}
}

// relabel is e with the template name of the other of ima-sig and ima-buf:
// its template data, and so the quoted register, stay as they were.
func relabel(e appraisaltest.IMAEntry) appraisaltest.IMAEntry {
	if e.Template == evidence.IMATemplateBuf {
		e.Template, e.Signature, e.Buffer = evidence.IMATemplateSig, e.Buffer, nil
	} else {
		e.Template, e.Signature, e.Buffer = evidence.IMATemplateBuf, nil, e.Signature
	}
	return e
}

// TestAppraise_TemplateNameNeverChangesTheVerdict: the quote covers an
// entry's data, not its template name, and ima-sig and ima-buf data have the
// same fields. The name written over with the other never changes the verdict
// on the entry: whether it is matched, excused, forged or unknown. It refuses
// the list as well where the data show the change. The data do not show it for
// a file with an empty third field, which either name may stand on, nor for an
// entry that fits a file and a buffer alike, which never affirms. An entry that
// fits neither is refused under both names, for that and not for its name.
// The test helpers build the lists; no kernel recorded them.
func TestAppraise_TemplateNameNeverChangesTheVerdict(t *testing.T) {
	const signedPath, inFolder = "/usr/bin/signed", "/var/lib/data/x"
	signature := []byte{0x03, 0x02, 0x04, 0x01}
	sigFile := func(path string, content, sig []byte) appraisaltest.IMAEntry {
		e := appraisaltest.IMAFile(path, content)
		e.Template, e.Signature = evidence.IMATemplateSig, sig
		return e
	}
	nonce := []byte("ima-nonce")
	w := newIMAWorldFiles(t, imaBoot(), withBuffers(map[string][]byte{
		signedPath: []byte("signed"), "/usr/bin/empty": nil, "/usr/bin/either": signature,
		"kexec-cmdline": []byte("quiet"), "either": signature,
	}), "/var/lib/data/")
	for name, tc := range map[string]struct {
		entry            appraisaltest.IMAEntry
		outcome          AppraisalOutcome
		matched, excused int
		forged, unknown  []string
		// shown: the data show that the name was written over.
		shown bool
	}{
		"signed file":              {sigFile(signedPath, []byte("signed"), signature), AppraisalPass, 1, 0, nil, nil, true},
		"file, no signature":       {sigFile(signedPath, []byte("signed"), nil), AppraisalPass, 1, 0, nil, nil, false},
		"altered, no signature":    {sigFile(signedPath, []byte("other"), nil), AppraisalForged, 0, 0, []string{signedPath}, nil, false},
		"empty file":               {sigFile("/usr/bin/empty", nil, nil), AppraisalPass, 1, 0, nil, nil, false},
		"altered file":             {sigFile(signedPath, []byte("other"), signature), AppraisalForged, 0, 0, []string{signedPath}, nil, true},
		"file in a signed folder":  {sigFile(inFolder, []byte("x"), signature), AppraisalPass, 0, 1, nil, nil, true},
		"buffer":                   {appraisaltest.IMABuffer("kexec-cmdline", []byte("quiet")), AppraisalPass, 1, 0, nil, nil, true},
		"altered buffer":           {appraisaltest.IMABuffer("kexec-cmdline", []byte("other")), AppraisalForged, 0, 0, []string{"kexec-cmdline"}, nil, true},
		"buffer named in a folder": {appraisaltest.IMABuffer(inFolder, []byte("x")), AppraisalAbsent, 0, 0, nil, []string{inFolder}, true},
		"either, in a folder":      {appraisaltest.IMABuffer(inFolder, signature), AppraisalAbsent, 0, 0, nil, []string{inFolder}, false},
		"either, a signed path":    {appraisaltest.IMABuffer("/usr/bin/either", signature), AppraisalAbsent, 0, 0, nil, []string{"/usr/bin/either"}, false},
		"either, a signed buffer":  {appraisaltest.IMABuffer("either", signature), AppraisalAbsent, 0, 0, nil, []string{"either"}, false},
		"neither":                  {sigFile(signedPath, []byte("signed"), []byte("no signature")), AppraisalForged, 0, 0, nil, []string{signedPath}, false},
	} {
		t.Run(name, func(t *testing.T) {
			list, pcr10 := genuineIMAList(tc.entry)
			relabelled, same := genuineIMAList(relabel(tc.entry))
			if !bytes.Equal(pcr10, same) || bytes.Equal(list, relabelled) {
				t.Fatal("the relabelled list must differ and reach the same register value")
			}
			undecided := strings.HasPrefix(name, "either")
			for i, l := range [][]byte{list, relabelled} {
				outcome, contradicted := tc.outcome, i == 1 && tc.shown
				if contradicted {
					outcome = AppraisalForged
				}
				result := w.appraiseIMA(t, withPCR(10, pcr10), l, nonce, nonce)
				check, m := findCheck(result, AppraisalCheckIMALog), result.IMAMeasurements
				if check.Outcome != outcome || result.Verified != (outcome == AppraisalPass) {
					t.Fatalf("ima-log = %+v, verified = %t; want %s", check, result.Verified, outcome)
				}
				if got := strings.Contains(check.Reason, "the template name contradicts the entry's own data: "+strconv.Quote(tc.entry.Path)); got != contradicted {
					t.Fatalf("reason = %q; names the contradiction = %t, want %t", check.Reason, got, contradicted)
				}
				if m.Matched != len(imaTestFiles)+tc.matched || m.Excused != tc.excused || !slices.Equal(m.Forged, tc.forged) || !slices.Equal(m.Unknown, tc.unknown) {
					t.Fatalf("measurements = %+v; want %d matched beside the test files, %d excused, forged %q, unknown %q", m, tc.matched, tc.excused, tc.forged, tc.unknown)
				}
				if got := strings.Contains(check.Reason, "could be a file or a measured buffer"); got != undecided && !contradicted {
					t.Fatalf("reason = %q", check.Reason)
				}
			}
		})
	}
}

// TestAppraise_ContradictedTemplateIsRefusedWithoutReferenceValues: the
// contradiction is in the list itself, so a proven list is refused for it on
// its boot_aggregate too, and with no signed file to compare. An unanchored
// list proves nothing: it stays unanchored and the contradiction is named.
func TestAppraise_ContradictedTemplateIsRefusedWithoutReferenceValues(t *testing.T) {
	const contradiction = "the template name contradicts the entry's own data: "
	nonce := []byte("ima-nonce")
	boot := appraisaltest.IMABootAggregate(imaBoot())
	// A file's signature under ima-buf: without it the name shows nothing.
	boot.Template, boot.Buffer = evidence.IMATemplateBuf, []byte{imaXattrDigsig, 2}
	list, pcr10 := appraisaltest.IMAList(append([]appraisaltest.IMAEntry{boot}, imaEntries()...)...)
	result := newIMAWorld(t, imaBoot()).appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalForged || !strings.Contains(check.Reason, contradiction+`"boot_aggregate"`) || result.Verified {
		t.Fatalf("ima-log = %+v, verified = %t; want forged naming boot_aggregate", check, result.Verified)
	}

	cmdline := relabel(appraisaltest.IMABuffer("kexec-cmdline", []byte("quiet")))
	list, pcr10 = genuineIMAList(cmdline)
	w := newIMAWorldFiles(t, withPCR(10, pcr10), nil)
	check = findCheck(w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce), AppraisalCheckIMALog)
	if check.Outcome != AppraisalForged || !strings.Contains(check.Reason, contradiction+`"kexec-cmdline"`) {
		t.Fatalf("no file policy: ima-log = %+v, want forged naming the buffer", check)
	}

	for name, signed := range map[string]map[string][]byte{"files signed": imaTestFiles, "no file policy": nil} {
		result = newIMAWorldFiles(t, imaBoot(), signed).appraiseIMA(t, imaBoot(), list, nonce, nonce)
		check = findCheck(result, AppraisalCheckIMALog)
		if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "unanchored") || !strings.Contains(check.Reason, contradiction+`"kexec-cmdline"`) || result.Verified {
			t.Fatalf("unanchored, %s: ima-log = %+v, verified = %t; want absent naming the buffer", name, check, result.Verified)
		}
	}
}

// TestAppraise_FileUnderTheBufferTemplateIsNoContradiction: a measurement rule
// may name the template its files are recorded under, and a file recorded under
// ima-buf has an empty third field. It is judged as a file: a list of such
// entries passes, and one that differs is forged for its digest alone. The
// test helpers build the lists; no kernel recorded them.
func TestAppraise_FileUnderTheBufferTemplateIsNoContradiction(t *testing.T) {
	nonce := []byte("ima-nonce")
	w := newIMAWorld(t, imaBoot())
	entries := append([]appraisaltest.IMAEntry{appraisaltest.IMABootAggregate(imaBoot())}, imaEntries()...)
	for i := range entries {
		entries[i].Template = evidence.IMATemplateBuf
	}
	list, pcr10 := appraisaltest.IMAList(entries...)
	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	check, m := findCheck(result, AppraisalCheckIMALog), result.IMAMeasurements
	if check.Outcome != AppraisalPass || !result.Verified || m.Matched != len(imaTestFiles) || m.BootAggregate != imaBootMatched {
		t.Fatalf("ima-log = %+v, measurements = %+v; want every file matched", check, m)
	}

	altered := appraisaltest.IMAFile("/usr/bin/bash", []byte("other"))
	altered.Template = evidence.IMATemplateBuf
	list, pcr10 = genuineIMAList(altered)
	check = findCheck(w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce), AppraisalCheckIMALog)
	if want := `files or buffers differ from the signed reference values: "/usr/bin/bash"`; check.Outcome != AppraisalForged || check.Reason != want {
		t.Fatalf("ima-log = %+v, want forged: %s", check, want)
	}
}

// TestAppraise_EntryNeitherFileNorBufferIsRefused: a third field that is no
// signature and whose digest is not the entry's own is neither a file's nor a
// buffer's. A proven list is refused for it, with or without signed files, and
// the entry is never matched, although its digest is the signed file's. An
// unanchored list proves nothing: it stays unanchored and names the entry. The
// test helpers build the lists; no kernel recorded them.
func TestAppraise_EntryNeitherFileNorBufferIsRefused(t *testing.T) {
	const path = "/usr/bin/signed"
	const reason = `the entry's own data is neither a file's nor a measured buffer's: "` + path + `"`
	nonce := []byte("ima-nonce")
	signed := withBuffers(map[string][]byte{path: []byte("signed")})
	for name, field := range map[string][]byte{
		"over the signature limit": append([]byte{imaXattrDigsig}, make([]byte, imaMaxXattrSize)...),
		"no signature":             {0x04, 0x04, 0x01},
	} {
		for _, template := range []string{evidence.IMATemplateSig, evidence.IMATemplateBuf} {
			t.Run(name+", "+template, func(t *testing.T) {
				entry := appraisaltest.IMAFile(path, signed[path])
				entry.Template, entry.Signature, entry.Buffer = template, field, field
				list, pcr10 := genuineIMAList(entry)
				proven := withPCR(10, pcr10)
				for test, tc := range map[string]struct {
					ref, pcrs map[uint32][]byte
					files     map[string][]byte
					values    string
					matched   int
				}{
					"files signed":            {imaBoot(), proven, signed, "golden", len(imaTestFiles)},
					"registers only":          {proven, proven, nil, "golden", 0},
					"no manifest":             {imaBoot(), proven, signed, "missing", 0},
					"unanchored":              {imaBoot(), imaBoot(), signed, "golden", len(imaTestFiles)},
					"unanchored, no manifest": {imaBoot(), imaBoot(), signed, "missing", 0},
				} {
					result := newIMAWorldFiles(t, tc.ref, tc.files).appraiseIMANamed(t, tc.pcrs, list, nonce, nonce, tc.values)
					check, m := findCheck(result, AppraisalCheckIMALog), result.IMAMeasurements
					named := check.Outcome == AppraisalForged && check.Reason == reason
					if m.Unanchored {
						named = check.Outcome == AppraisalAbsent && strings.HasPrefix(check.Reason, "unanchored") && strings.HasSuffix(check.Reason, "; "+reason)
					}
					if !named || result.Verified || m.Unanchored != strings.HasPrefix(test, "unanchored") {
						t.Fatalf("%s: ima-log = %+v, verified = %t; want the entry refused: %s", test, check, result.Verified, reason)
					}
					if m.Matched != tc.matched || len(m.Forged) != 0 || !slices.Equal(m.Unknown, []string{path}) {
						t.Fatalf("%s: measurements = %+v; want %d matched and %s unknown", test, m, tc.matched, path)
					}
				}
			})
		}
	}
}

// TestAppraise_BufferOverTheSignatureLimitIsDecided: Linux bounds an extended
// attribute, and so a signature, to 64 KiB. A buffer that begins as one is
// judged when it is a byte longer, and undecided at the limit.
func TestAppraise_BufferOverTheSignatureLimitIsDecided(t *testing.T) {
	const name = "kexec-cmdline"
	nonce := []byte("ima-nonce")
	atLimit := append([]byte{imaXattrDigsig}, bytes.Repeat([]byte{'a'}, 64<<10-1)...)
	over := append(bytes.Clone(atLimit), 'a')
	altered := append(bytes.Clone(atLimit), 'b')
	for test, tc := range map[string]struct {
		signed, buffer  []byte
		outcome         AppraisalOutcome
		matched         int
		forged, unknown []string
	}{
		"over the limit":          {over, over, AppraisalPass, 1, nil, nil},
		"over the limit, altered": {over, altered, AppraisalForged, 0, []string{name}, nil},
		"at the limit":            {atLimit, atLimit, AppraisalAbsent, 0, nil, []string{name}},
	} {
		t.Run(test, func(t *testing.T) {
			w := newIMAWorldFiles(t, imaBoot(), withBuffers(map[string][]byte{name: tc.signed}))
			list, pcr10 := genuineIMAList(appraisaltest.IMABuffer(name, tc.buffer))
			result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
			check, m := findCheck(result, AppraisalCheckIMALog), result.IMAMeasurements
			if check.Outcome != tc.outcome || result.Verified != (tc.outcome == AppraisalPass) {
				t.Fatalf("ima-log = %+v, verified = %t; want %s", check, result.Verified, tc.outcome)
			}
			if m.Matched != len(imaTestFiles)+tc.matched || !slices.Equal(m.Forged, tc.forged) || !slices.Equal(m.Unknown, tc.unknown) {
				t.Fatalf("measurements = %+v; want %d matched beside the test files, forged %q, unknown %q", m, tc.matched, tc.forged, tc.unknown)
			}
		})
	}
}

// TestAppraise_UndecidedEntryIsNotCalledUnlisted: an entry whose data fits a
// file and a buffer alike is not looked up, so the check never says that the
// signed reference values do not list it.
func TestAppraise_UndecidedEntryIsNotCalledUnlisted(t *testing.T) {
	const undecided = `entries that could be a file or a measured buffer by their data, so they were not looked up in the signed reference values: "either"`
	signature := []byte{imaXattrDigsig, 2}
	nonce := []byte("ima-nonce")
	w := newIMAWorldFiles(t, imaBoot(), withBuffers(map[string][]byte{"either": signature}))
	either := appraisaltest.IMABuffer("either", signature)

	list, pcr10 := genuineIMAList(either)
	check := findCheck(w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce), AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || check.Reason != undecided {
		t.Fatalf("ima-log = %+v, want absent: %s", check, undecided)
	}

	list, pcr10 = genuineIMAList(either, appraisaltest.IMABuffer(".ima", []byte("key")))
	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	check = findCheck(result, AppraisalCheckIMALog)
	if want := `files or buffers the signed reference values do not list: ".ima"; ` + undecided; check.Outcome != AppraisalAbsent || check.Reason != want {
		t.Fatalf("ima-log = %+v, want absent: %s", check, want)
	}
	if m := result.IMAMeasurements; !slices.Equal(m.Unknown, []string{"either", ".ima"}) {
		t.Fatalf("unknown = %q, want both entries", m.Unknown)
	}

	check = findCheck(w.appraiseIMA(t, imaBoot(), list, nonce, nonce), AppraisalCheckIMALog)
	if want := ", 1 do not; 1 could be a file or a measured buffer by their data and were not looked up"; check.Outcome != AppraisalAbsent || !strings.HasSuffix(check.Reason, want) {
		t.Fatalf("unanchored: ima-log = %+v, want absent ending in %q", check, want)
	}
}

// TestAppraise_UndecidedEntryIsNamedWithoutReferenceValues: an entry whose
// data fits a file and a buffer alike is named whatever reference values there
// are. With none to look it up in, no text speaks of a comparison. The test
// helpers build the lists; no kernel recorded them.
func TestAppraise_UndecidedEntryIsNamedWithoutReferenceValues(t *testing.T) {
	const undecided = `; entries that could be a file or a measured buffer by their data: "either"`
	const noManifest = "not evaluated: no signed reference values"
	nonce := []byte("ima-nonce")
	list, pcr10 := genuineIMAList(appraisaltest.IMABuffer("either", []byte{imaXattrDigsig, 2}))
	proven := withPCR(10, pcr10)
	for name, tc := range map[string]struct {
		ref, pcrs      map[uint32][]byte
		values, reason string
	}{
		"no manifest":                {proven, proven, "missing", noManifest},
		"registers only":             {proven, proven, "golden", reasonNoFilePolicy},
		"unanchored, no manifest":    {imaBoot(), imaBoot(), "missing", noManifest},
		"unanchored, registers only": {imaBoot(), imaBoot(), "golden", reasonNoFilePolicy},
	} {
		t.Run(name, func(t *testing.T) {
			result := newIMAWorldFiles(t, tc.ref, nil).appraiseIMANamed(t, tc.pcrs, list, nonce, nonce, tc.values)
			check, m := findCheck(result, AppraisalCheckIMALog), result.IMAMeasurements
			want := tc.reason + undecided
			if m.Unanchored {
				want = "unanchored: the quote does not select register 10; " + want
			}
			if check.Outcome != AppraisalAbsent || check.Reason != want || result.Verified {
				t.Fatalf("ima-log = %+v, verified = %t; want absent: %s", check, result.Verified, want)
			}
			if m.Unanchored != strings.HasPrefix(name, "unanchored") || m.Matched != 0 || !slices.Equal(m.Unknown, []string{"either"}) {
				t.Fatalf("measurements = %+v, want the entry unknown and nothing matched", m)
			}
		})
	}
}

// parseIMAEntry parses a list of one entry with the template data fields.
func parseIMAEntry(t *testing.T, template string, fields ...[]byte) *evidence.IMAEntry {
	t.Helper()
	field := func(b []byte) []byte {
		return append(binary.LittleEndian.AppendUint32(nil, uint32(len(b))), b...)
	}
	var data []byte
	for _, f := range fields {
		data = append(data, field(f)...)
	}
	h := crypto.SHA1.New()
	h.Write(data)
	list := binary.LittleEndian.AppendUint32(nil, evidence.IMAPCR)
	list = slices.Concat(list, h.Sum(nil), field([]byte(template)), field(data))
	log, err := evidence.ParseIMA(list)
	if err != nil {
		t.Fatalf("%s: ParseIMA: %v", template, err)
	}
	return &log.Entries[0]
}

// TestIMA_KindIsReadFromTheQuotedData: what an entry measures is read from
// its template data, so the template name, which the quote does not cover,
// never changes it.
func TestIMA_KindIsReadFromTheQuotedData(t *testing.T) {
	sum := func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
	signature := []byte{0x03, 0x02, 0x04, 0x01}
	atLimit := append([]byte{0x03}, make([]byte, 64<<10-1)...)
	over := append(bytes.Clone(atLimit), 0)
	path := []byte("/usr/bin/bash\x00")
	for name, tc := range map[string]struct {
		algo          string
		digest, field []byte
		want          imaKind
	}{
		"file, no signature":          {"sha256", sum([]byte("bash")), nil, imaKindFile},
		"empty file, no signature":    {"sha256", sum(nil), nil, imaKindFile},
		"signed file":                 {"sha256", sum([]byte("bash")), signature, imaKindFile},
		"buffer":                      {"sha256", sum([]byte("quiet")), []byte("quiet"), imaKindBuffer},
		"either, IMA signature":       {"sha256", sum(signature), signature, imaKindUndecided},
		"either, EVM signature":       {"sha256", sum([]byte{5, 2}), []byte{5, 2}, imaKindUndecided},
		"either, fs-verity signature": {"sha256", sum([]byte{6, 2}), []byte{6, 2}, imaKindUndecided},
		"either, longest signature":   {"sha256", sum(atLimit), atLimit, imaKindUndecided},
		"buffer over a signature":     {"sha256", sum(over), over, imaKindBuffer},
		// The digest cannot be computed again, so it excludes no buffer.
		"unknown algorithm, signature": {"sm3", sum([]byte("bash")), signature, imaKindUndecided},
		"unknown algorithm, buffer":    {"sm3", sum([]byte("quiet")), []byte("quiet"), imaKindBuffer},
		"unknown algorithm, no field":  {"sm3", sum([]byte("bash")), nil, imaKindFile},
		"unknown algorithm, over":      {"sm3", sum([]byte("bash")), over, imaKindBuffer},
		// A digest that is not the field's and a field that is no signature.
		"neither, over a signature": {"sha256", sum([]byte("bash")), over, imaKindNeither},
		"neither, no signature":     {"sha256", sum([]byte("bash")), []byte{0x04, 0x02}, imaKindNeither},
	} {
		t.Run(name, func(t *testing.T) {
			digest := append([]byte(tc.algo+":\x00"), tc.digest...)
			for _, template := range []string{evidence.IMATemplateSig, evidence.IMATemplateBuf} {
				if got := imaEntryKind(parseIMAEntry(t, template, digest, path, tc.field)); got != tc.want {
					t.Errorf("%s: kind = %d, want %d", template, got, tc.want)
				}
			}
		})
	}

	digest := append([]byte("sha256:\x00"), sum([]byte("bash"))...)
	for template, fields := range map[string][][]byte{
		evidence.IMATemplateNG:     {digest, path},
		evidence.IMATemplateModsig: {digest, path, signature, digest, []byte("pkcs7")},
	} {
		if got := imaEntryKind(parseIMAEntry(t, template, fields...)); got != imaKindFile {
			t.Errorf("%s: kind = %d, want a file", template, got)
		}
	}
	if got := imaEntryKind(&evidence.IMAEntry{Template: "other"}); got != imaKindUndecided {
		t.Errorf("another template: kind = %d, want undecided", got)
	}
}

// TestAppraise_BufferOnlyManifestComparesItsBuffers: reference values that
// name buffers and no file or folder leave register 10 in the fixed
// comparison, and their buffers are still compared with the list's.
func TestAppraise_BufferOnlyManifestComparesItsBuffers(t *testing.T) {
	nonce := []byte("ima-nonce")
	signed := map[string][]byte{"kexec-cmdline": []byte("quiet")}
	either := []byte{0x03, 0x02}
	for name, tc := range map[string]struct {
		entry           appraisaltest.IMAEntry
		outcome         AppraisalOutcome
		matched         int
		forged, unknown []string
	}{
		"matching buffer":  {appraisaltest.IMABuffer("kexec-cmdline", []byte("quiet")), AppraisalAbsent, 1, nil, nil},
		"differing buffer": {appraisaltest.IMABuffer("kexec-cmdline", []byte("init=/bin/sh")), AppraisalForged, 0, []string{"kexec-cmdline"}, nil},
		"unsigned buffer":  {appraisaltest.IMABuffer(".ima", []byte("key")), AppraisalAbsent, 0, nil, []string{".ima"}},
		"either":           {appraisaltest.IMABuffer("kexec-cmdline", either), AppraisalAbsent, 0, nil, []string{"kexec-cmdline"}},
	} {
		t.Run(name, func(t *testing.T) {
			// The test files are in the list too: no signed entry judges them.
			list, pcr10 := genuineIMAList(tc.entry)
			w := newIMAWorldFiles(t, withPCR(10, pcr10), signed)
			result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
			check, m := findCheck(result, AppraisalCheckIMALog), result.IMAMeasurements
			if check.Outcome != tc.outcome || result.Verified {
				t.Fatalf("ima-log = %+v, verified = %t; want %s", check, result.Verified, tc.outcome)
			}
			if tc.outcome == AppraisalAbsent && !strings.Contains(check.Reason, reasonNoFilePolicy) {
				t.Fatalf("reason = %q, want no file policy", check.Reason)
			}
			if m.Matched != tc.matched || !slices.Equal(m.Forged, tc.forged) || !slices.Equal(m.Unknown, tc.unknown) {
				t.Fatalf("measurements = %+v; want %d matched, forged %q, unknown %q", m, tc.matched, tc.forged, tc.unknown)
			}

			// Register 10 is still compared with its signed value.
			if got := outcomeOf(result, AppraisalCheckBaseline); got != AppraisalPass {
				t.Fatalf("baseline = %s, want pass", got)
			}
			w = newIMAWorldFiles(t, withPCR(10, bytes.Repeat([]byte{0x10}, 32)), signed)
			result = w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
			if got := outcomeOf(result, AppraisalCheckBaseline); got != AppraisalForged {
				t.Fatalf("baseline = %s, want forged: register 10 differs from its signed value", got)
			}
		})
	}

	// An unanchored list's buffers are compared too, and never affirm.
	list, _ := genuineIMAList(appraisaltest.IMABuffer("kexec-cmdline", []byte("init=/bin/sh")))
	w := newIMAWorldFiles(t, imaBoot(), signed)
	result := w.appraiseIMA(t, imaBoot(), list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
	if m := result.IMAMeasurements; check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "1 do not") || !m.Unanchored || !slices.Equal(m.Forged, []string{"kexec-cmdline"}) {
		t.Fatalf("ima-log = %+v, measurements = %+v; want absent, unanchored, naming the buffer", check, m)
	}
}

// TestAppraise_UnknownBufferIsNamed: a buffer no signed key names does not
// affirm, and neither kind of key judges an entry of the other kind.
func TestAppraise_UnknownBufferIsNamed(t *testing.T) {
	nonce := []byte("ima-nonce")
	w := newIMAWorldFiles(t, imaBoot(), withBuffers(map[string][]byte{"kexec-cmdline": []byte("quiet")}))
	for name, tc := range map[string]struct {
		entry appraisaltest.IMAEntry
		want  string
	}{
		"no signed key":             {appraisaltest.IMABuffer(".ima", []byte("key")), ".ima"},
		"a signed file's path":      {appraisaltest.IMABuffer("/usr/bin/bash", imaTestFiles["/usr/bin/bash"]), "/usr/bin/bash"},
		"a file of a buffer's name": {appraisaltest.IMAFile("kexec-cmdline", []byte("quiet")), "kexec-cmdline"},
	} {
		t.Run(name, func(t *testing.T) {
			list, pcr10 := genuineIMAList(tc.entry)
			result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
			check := findCheck(result, AppraisalCheckIMALog)
			if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, strconv.Quote(tc.want)) || result.Verified {
				t.Fatalf("ima-log = %+v, verified = %t; want absent naming %q", check, result.Verified, tc.want)
			}
			if m := result.IMAMeasurements; !slices.Equal(m.Unknown, []string{tc.want}) || m.Matched != len(imaTestFiles) || len(m.Forged) != 0 {
				t.Fatalf("measurements = %+v, want %q unknown", m, tc.want)
			}
		})
	}
}

// TestAppraise_FolderExcusesNoBuffer: a buffer named as a path in a signed
// folder is unknown, where a file of that path is excused.
func TestAppraise_FolderExcusesNoBuffer(t *testing.T) {
	const path = "/var/lib/data/x"
	nonce := []byte("ima-nonce")
	w := newIMAWorld(t, imaBoot(), "/var/lib/data/")

	list, pcr10 := genuineIMAList(appraisaltest.IMAFile(path, []byte("x")))
	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	if m := result.IMAMeasurements; outcomeOf(result, AppraisalCheckIMALog) != AppraisalPass || m.Excused != 1 {
		t.Fatalf("file: checks = %+v, measurements = %+v; want it excused", result.Checks, m)
	}

	list, pcr10 = genuineIMAList(appraisaltest.IMABuffer(path, []byte("x")))
	result = w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	if m := result.IMAMeasurements; outcomeOf(result, AppraisalCheckIMALog) != AppraisalAbsent || m.Excused != 0 || !slices.Equal(m.Unknown, []string{path}) {
		t.Fatalf("buffer: checks = %+v, measurements = %+v; want it unknown", result.Checks, m)
	}
}

// TestAppraise_BufferIsNoFile: a buffer never stands in for a file. It is
// not the list's boot_aggregate, a proven list of buffers alone judges no
// file, and reference values that name buffers alone carry no file policy,
// so register 10 stays in the fixed comparison.
func TestAppraise_BufferIsNoFile(t *testing.T) {
	nonce := []byte("ima-nonce")
	cmdline := appraisaltest.IMABuffer("kexec-cmdline", []byte("quiet"))
	signed := map[string][]byte{"kexec-cmdline": []byte("quiet")}
	w := newIMAWorldFiles(t, imaBoot(), withBuffers(signed))

	// A buffer of the boot registers' values hashes to boot_aggregate.
	var registers []byte
	for idx := range uint32(10) {
		registers = append(registers, imaBoot()[idx]...)
	}
	list, pcr10 := appraisaltest.IMAList(append([]appraisaltest.IMAEntry{appraisaltest.IMABuffer("boot_aggregate", registers)}, imaEntries()...)...)
	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	if m := result.IMAMeasurements; m.BootAggregate != imaBootMissing || outcomeOf(result, AppraisalCheckIMALog) != AppraisalAbsent {
		t.Fatalf("checks = %+v, measurements = %+v; want boot_aggregate missing", result.Checks, m)
	}

	list, pcr10 = appraisaltest.IMAList(appraisaltest.IMABootAggregate(imaBoot()), cmdline)
	result = w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	check := findCheck(result, AppraisalCheckIMALog)
	if m := result.IMAMeasurements; check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "no file was judged") || m.Matched != 1 {
		t.Fatalf("ima-log = %+v, measurements = %+v; want absent, no file judged", check, m)
	}

	w = newIMAWorldFiles(t, imaBoot(), signed)
	result = w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)
	check = findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, reasonNoFilePolicy) || outcomeOf(result, AppraisalCheckBaseline) != AppraisalAbsent {
		t.Fatalf("checks = %+v, want no file policy and register 10 left in the baseline", result.Checks)
	}
}

// TestExcused_LooksUpTheDirectoryPrefixes excuses a path inside a signed
// folder through the folder index: a path is excused exactly when one of
// its directory prefixes is a signed folder, among any number of them
// (#3376).
func TestExcused_LooksUpTheDirectoryPrefixes(t *testing.T) {
	folders := []string{"/opt/", "/var/lib/app/"}
	for i := range 5000 {
		folders = append(folders, "/srv/"+strconv.Itoa(i)+"/")
	}
	set := folderSet(folders)
	for path, want := range map[string]bool{
		"/opt/tool":             true,
		"/opt/a/b/c":            true,
		"/opt//x":               true,
		"/opt":                  false,
		"/optx/tool":            false,
		"/var/lib/app/data":     true,
		"/var/lib/apps/data":    false,
		"/var/lib/x":            false,
		"/srv/4999/bin":         true,
		"/srv/5000/bin":         false,
		"relative/opt/tool":     false,
		"/usr/bin/bash":         false,
		"/srv/12/sub/dir/f\x00": true,
	} {
		if got := excused(set, path); got != want {
			t.Errorf("excused(%q) = %t, want %t", path, got, want)
		}
	}
	if excused(folderSet(nil), "/opt/tool") {
		t.Error("no signed folder excuses a file")
	}
}

// TestAppraise_InvalidPCRSetStillAppraisesTheList: a request whose PCR set
// no bank can hold fails its quote, and its list is still appraised with
// no verified quote: unanchored, never missing.
func TestAppraise_InvalidPCRSetStillAppraisesTheList(t *testing.T) {
	w := newIMAWorld(t, imaBoot())
	list, _ := genuineIMAList()
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(),
		PCRs:             map[uint32][]byte{99: make([]byte, 32)},
		ReferenceValues:  "golden",
		IMALog:           list,
	})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if outcomeOf(result, AppraisalCheckQuote) != AppraisalForged {
		t.Fatalf("checks = %+v, want the quote forged", result.Checks)
	}
	check := findCheck(result, AppraisalCheckIMALog)
	if check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "unanchored") {
		t.Fatalf("ima-log = %+v, want absent: unanchored", check)
	}
	if m := result.IMAMeasurements; m == nil || !m.Unanchored || m.Entries != 4 {
		t.Fatalf("measurements = %+v, want the unanchored list's claim", m)
	}
	if result.ManifestID == "" {
		t.Fatalf("result names no manifest: the signed reference values were not looked up")
	}

	// A file that differs from the signed references is still named
	// (#3395): the invalid PCR set does not hide the comparison.
	var entries []appraisaltest.IMAEntry
	for _, path := range slices.Sorted(maps.Keys(imaTestFiles)) {
		content := imaTestFiles[path]
		if path == "/usr/lib/a file, spaced" {
			content = []byte("trojan")
		}
		entries = append(entries, appraisaltest.IMAFile(path, content))
	}
	trojan, _ := appraisaltest.IMAList(entries...)
	result, err = w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(),
		PCRs:             map[uint32][]byte{99: make([]byte, 32)},
		ReferenceValues:  "golden",
		IMALog:           trojan,
	})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if m := result.IMAMeasurements; m == nil || !slices.Equal(m.Forged, []string{"/usr/lib/a_file,_spaced"}) {
		t.Fatalf("measurements = %+v, want the differing file named", m)
	}
}

// TestIMA_NamedPathsAreBoundedInBytes: the paths an appraisal names stay
// within maxIMANamedBytes whatever their length, the rest are counted, and
// a reason quotes each path cut to maxIMAReasonPathBytes.
func TestIMA_NamedPathsAreBoundedInBytes(t *testing.T) {
	m := &IMAMeasurements{}
	c := &imaCounts{m: m}
	long := "/" + strings.Repeat("x", 4000)
	for range maxIMANamedPaths {
		c.name(&m.Unknown, long)
	}
	total := 0
	for _, p := range m.Unknown {
		total += len(p)
	}
	if total > maxIMANamedBytes || len(m.Unknown)+m.Omitted != maxIMANamedPaths || m.Omitted == 0 {
		t.Fatalf("named %d paths of %d bytes, omitted %d; want at most %d bytes and every path counted", len(m.Unknown), total, m.Omitted, maxIMANamedBytes)
	}
	reason := namePaths(m.Unknown, maxIMANamedPaths)
	if len(reason) > maxIMAReasonPaths*(maxIMAReasonPathBytes+8)+32 {
		t.Fatalf("reason is %d bytes, want each path cut to %d", len(reason), maxIMAReasonPathBytes)
	}
}

// TestAppraise_IndependentVector appraises, through AppraiseQuote, a list
// built outside this package's fixture: testdata/ima-vector holds an ima-ng
// and ima-sig list written byte by byte to the kernel's format (with the
// SHA-1 template digest the kernel writes) and its register values
// computed by a separate implementation (see its README). A wire-format or
// extension mistake shared by the fixture and the Verifier fails here.
func TestAppraise_IndependentVector(t *testing.T) {
	list, err := os.ReadFile("testdata/ima-vector/binary_runtime_measurements")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/ima-vector/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		PCRs  map[string]string `json:"pcrs"`
		Files map[string]string `json:"files"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	pcrs := make(map[uint32][]byte, len(vec.PCRs))
	for idx, value := range vec.PCRs {
		n, err := strconv.ParseUint(idx, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		if pcrs[uint32(n)], err = hex.DecodeString(value); err != nil {
			t.Fatal(err)
		}
	}
	boot := maps.Clone(pcrs)
	delete(boot, 10)
	var files []appraisaltest.FileDigest
	for _, path := range slices.Sorted(maps.Keys(vec.Files)) {
		d, err := hex.DecodeString(vec.Files[path])
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, appraisaltest.FileDigest{Path: path, Hash: crypto.SHA256, Value: d})
	}
	w := newVerifierWorld(t)
	w.corim, err = appraisaltest.SignCoRIMFiles(appraisaltest.SHA256Digests(boot), files, nil, w.signerKey, []*x509.Certificate{w.signerCert})
	if err != nil {
		t.Fatal(err)
	}
	w.endorse(t)

	nonce := []byte("ima-nonce")
	result := w.appraiseIMA(t, pcrs, list, nonce, nonce)
	if check := findCheck(result, AppraisalCheckIMALog); check.Outcome != AppraisalPass || !result.Verified {
		t.Fatalf("ima-log = %+v, verified %v; want the independent vector to pass", check, result.Verified)
	}
	m := result.IMAMeasurements
	if m == nil || m.Class != string(claims.ClassMeasured) || m.Entries != 4 || m.Proven != 4 || m.Matched != 3 || m.BootAggregate != imaBootMatched {
		t.Fatalf("measurements = %+v, want measured: 4 entries proven, 3 files matched, boot_aggregate matched", m)
	}

	// One byte of the list altered: it no longer reads, or no longer
	// replays to the quoted register.
	altered := bytes.Clone(list)
	altered[len(altered)-1] ^= 0x01
	result = w.appraiseIMA(t, pcrs, altered, nonce, nonce)
	if outcomeOf(result, AppraisalCheckIMALog) != AppraisalForged || result.Verified {
		t.Fatalf("altered vector: checks = %+v, want ima-log forged", result.Checks)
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

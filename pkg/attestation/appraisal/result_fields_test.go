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
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// unsignedLaunch is a measured launch on PCR 16 an allow-unsigned grant
// admitted: a policy exception.
func unsignedLaunch(digestByte, grant string) MeasurementLogEntry {
	e := workloadLaunch(digestByte, "unsigned")
	policy := LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: 16, MeasurementBank: "sha256", AllowUnsigned: grant}
	e.AllowUnsigned = grant
	e.PolicyDigest = policy.Digest()
	e.Measurement = LaunchMeasurementRecord(e.ImageDigest, e.ConfigDigest, e.PolicyDigest, e.TrustLabel)
	return e
}

// launchedLog chains an anchor on PCR 16 and launches, and returns the
// register value they leave.
func launchedLog(t *testing.T, launches ...MeasurementLogEntry) ([]MeasurementLogEntry, []byte) {
	t.Helper()
	entries := []MeasurementLogEntry{{Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: 16, Bank: "sha256"}}
	value := make([]byte, sha256.Size)
	for _, launch := range launches {
		entries = append(entries, launch)
		h := sha256.Sum256(launch.Measurement)
		value = appraisaltest.ExtendSHA256(value, h[:])
	}
	return chainedLog(t, entries), value
}

func launchEntryOf(e MeasurementLogEntry) LaunchEntry {
	return LaunchEntry{
		ImageDigest: e.ImageDigest, ConfigDigest: e.ConfigDigest,
		PolicyDigest: e.PolicyDigest, TrustLabel: e.TrustLabel, AllowUnsigned: e.AllowUnsigned, PCR: e.PCR, Bank: e.Bank,
	}
}

// The proven fields of a result come from what the launch register
// measures. The image reference a launch asked for and the entry's place in
// the log are not measured: changing them, with the measured bytes
// unchanged, leaves the proven launches and exceptions as they were.
func TestResult_ProvenFieldsIgnoreUnmeasuredMetadata(t *testing.T) {
	launchOn := func(pcr int, digestByte, image string) MeasurementLogEntry {
		e := workloadLaunch(digestByte, "interleaved")
		policy := LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: pcr, MeasurementBank: "sha256"}
		e.PCR, e.Image, e.PolicyDigest = pcr, image, policy.Digest()
		e.Measurement = LaunchMeasurementRecord(e.ImageDigest, e.ConfigDigest, e.PolicyDigest, e.TrustLabel)
		return e
	}
	anchor := func(pcr int) MeasurementLogEntry {
		return MeasurementLogEntry{Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: pcr, Bank: "sha256"}
	}
	quotedAfter := func(e MeasurementLogEntry) []byte {
		h := sha256.Sum256(e.Measurement)
		return appraisaltest.ExtendSHA256(make([]byte, sha256.Size), h[:])
	}
	appraise := func(t *testing.T, entries ...MeasurementLogEntry) *AttestationResult {
		t.Helper()
		w := newHostWorld(t)
		WithLaunchRegisters(16, 17)(w.app)
		pcrs := map[uint32][]byte{}
		for _, e := range entries {
			if e.Kind == MeasurementLogLaunch {
				pcrs[uint32(e.PCR)] = quotedAfter(e) // #nosec G115 -- test PCRs are 16 and 17
			}
		}
		w.putReferenceValues(t, "launched", pcrs)
		ev := w.hostEvidence(t, pcrs, "launched")
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, chainedLog(t, entries)))
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		if !result.Verified {
			t.Fatalf("appraisal did not verify: %+v", result.Checks)
		}
		slices.SortFunc(result.LaunchEntries, func(a, b LaunchEntry) int { return a.PCR - b.PCR })
		return result
	}

	unsigned := unsignedLaunch("01", "grant-dev")
	unsigned.Image = "registry/dev@" + unsigned.ImageDigest
	signed := launchOn(17, "02", "registry/app@sha256:02")
	first := appraise(t, anchor(16), anchor(17), unsigned, signed)

	unsigned.Image = "mirror/other:latest"
	signed.Image = "mirror/app:v2"
	second := appraise(t, anchor(17), signed, anchor(16), unsigned)

	if len(first.LaunchEntries) != 2 || len(first.PolicyExceptions) != 1 {
		t.Fatalf("proven launches %+v, exceptions %+v", first.LaunchEntries, first.PolicyExceptions)
	}
	if !reflect.DeepEqual(first.LaunchEntries, second.LaunchEntries) {
		t.Fatalf("launch entries changed with unmeasured metadata:\n%+v\n%+v", first.LaunchEntries, second.LaunchEntries)
	}
	if !reflect.DeepEqual(first.PolicyExceptions, second.PolicyExceptions) {
		t.Fatalf("policy exceptions changed with unmeasured metadata:\n%+v\n%+v", first.PolicyExceptions, second.PolicyExceptions)
	}
}

// A result carries launch entries only when the launch log replays to a
// register a verified quote vouches for: an altered log never yields one.
func TestResult_LaunchEntriesOnlyFromAReplayedLog(t *testing.T) {
	launch := workloadLaunch("01", "launch-log")

	t.Run("ReplayedLogYieldsItsLaunches", func(t *testing.T) {
		w := newLaunchWorld(t)
		log, quoted := launchedLog(t, launch)
		w.putReferenceValues(t, "launched", map[uint32][]byte{16: quoted})
		ev := w.hostEvidence(t, map[uint32][]byte{16: quoted}, "launched")
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, log))
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		if !result.Verified {
			t.Fatalf("appraisal did not verify: %+v", result.Checks)
		}
		want := []LaunchEntry{launchEntryOf(log[1])}
		if !reflect.DeepEqual(result.LaunchEntries, want) {
			t.Fatalf("launch entries %+v, want %+v", result.LaunchEntries, want)
		}
		if result.ID == "" || result.FormatVersion != ResultFormatVersion || result.PlatformClass != PlatformClassTPM {
			t.Fatalf("result id %q, format %d, class %q", result.ID, result.FormatVersion, result.PlatformClass)
		}

		ev.LaunchPCRs = []uint32{16}
		host, err := w.app.AppraiseHost(w.ctx, w.tenant, withLaunchLog(ev, log))
		if err != nil {
			t.Fatalf("AppraiseHost: %v", err)
		}
		if !reflect.DeepEqual(host.LaunchEntries, want) || host.ResultID == "" || host.ResultID == result.ID {
			t.Fatalf("host appraisal entries %+v, result %q", host.LaunchEntries, host.ResultID)
		}
	})

	altered := map[string]func(t *testing.T, log []MeasurementLogEntry) []MeasurementLogEntry{
		// Another launch, chained afresh: the chain holds but the replay
		// does not reach the quoted register.
		"AnotherLaunchRechained": func(t *testing.T, _ []MeasurementLogEntry) []MeasurementLogEntry {
			other, _ := launchedLog(t, workloadLaunch("02", "launch-log"))
			return other
		},
		// A field changed in place: the entry no longer matches its chain.
		"FieldChangedInPlace": func(_ *testing.T, log []MeasurementLogEntry) []MeasurementLogEntry {
			out := append([]MeasurementLogEntry(nil), log...)
			out[1].ImageDigest = "sha256:ff"
			return out
		},
		// A launch added after the quote: the replay passes the register.
		"LaunchAppended": func(t *testing.T, log []MeasurementLogEntry) []MeasurementLogEntry {
			return chainedLog(t, append(append([]MeasurementLogEntry(nil), log...), workloadLaunch("03", "late")))
		},
		// A launch dropped: the replay stops short of the register.
		"LaunchDropped": func(t *testing.T, log []MeasurementLogEntry) []MeasurementLogEntry {
			return chainedLog(t, log[:1])
		},
	}
	for name, alter := range altered {
		t.Run(name, func(t *testing.T) {
			w := newLaunchWorld(t)
			log, quoted := launchedLog(t, launch)
			w.putReferenceValues(t, "launched", map[uint32][]byte{16: quoted})
			ev := w.hostEvidence(t, map[uint32][]byte{16: quoted}, "launched")
			result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, alter(t, log)))
			if err != nil {
				t.Fatalf("AppraiseQuote: %v", err)
			}
			if got := launchLogCheck(t, result.Checks); got.Outcome == AppraisalPass {
				t.Fatalf("an altered log passed: %+v", got)
			}
			if result.LaunchEntries != nil || result.PolicyExceptions != nil {
				t.Fatalf("an altered log yielded entries %+v, exceptions %+v", result.LaunchEntries, result.PolicyExceptions)
			}
		})
	}

	t.Run("UnverifiedQuoteYieldsNone", func(t *testing.T) {
		w := newLaunchWorld(t)
		log, quoted := launchedLog(t, launch)
		w.putReferenceValues(t, "launched", map[uint32][]byte{16: quoted})
		ev := w.hostEvidence(t, map[uint32][]byte{16: quoted}, "launched")
		if err := w.app.DeleteEndorsement(w.ctx, w.tenant, &DeleteEndorsementRequest{Name: "ak-ca"}); err != nil {
			t.Fatalf("DeleteEndorsement: %v", err)
		}
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, log))
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		if result.LaunchEntries != nil {
			t.Fatalf("a log no verified quote vouches for yielded %+v", result.LaunchEntries)
		}
	})

	t.Run("UnquotedRegisterYieldsNone", func(t *testing.T) {
		w := newLaunchWorld(t)
		elsewhere := workloadLaunch("04", "elsewhere")
		policy := LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: 17, MeasurementBank: "sha256"}
		elsewhere.PCR, elsewhere.PolicyDigest = 17, policy.Digest()
		elsewhere.Measurement = LaunchMeasurementRecord(elsewhere.ImageDigest, elsewhere.ConfigDigest, elsewhere.PolicyDigest, elsewhere.TrustLabel)
		log, quoted := launchedLog(t, launch)
		log = chainedLog(t, append(append([]MeasurementLogEntry(nil), log...), elsewhere))
		w.putReferenceValues(t, "launched", map[uint32][]byte{16: quoted})
		ev := w.hostEvidence(t, map[uint32][]byte{16: quoted}, "launched")
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, log))
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		want := []LaunchEntry{launchEntryOf(log[1])}
		if !reflect.DeepEqual(result.LaunchEntries, want) {
			t.Fatalf("launch entries %+v, want only the quoted register's %+v", result.LaunchEntries, want)
		}
	})
}

// withLaunchLog returns ev with log as its launch log in bank sha256.
func withLaunchLog(ev *HostEvidence, log []MeasurementLogEntry) *HostEvidence {
	out := *ev
	out.PCRBank, out.LaunchLog = "sha256", log
	return &out
}

// A launch an allow-unsigned grant admitted is reported as a policy
// exception of a replayed log; a signed launch is none.
func TestResult_ExceptionsReported(t *testing.T) {
	signed := workloadLaunch("01", "signed")
	unsigned := unsignedLaunch("05", "grant-dev")

	w := newLaunchWorld(t)
	log, quoted := launchedLog(t, signed, unsigned)
	w.putReferenceValues(t, "launched", map[uint32][]byte{16: quoted})
	ev := w.hostEvidence(t, map[uint32][]byte{16: quoted}, "launched")
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, log))
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if got := launchLogCheck(t, result.Checks); got.Outcome != AppraisalPass {
		t.Fatalf("launch-log check %+v, want pass", got)
	}
	wantExceptions := []PolicyException{{
		Kind: PolicyExceptionAllowUnsigned, Grant: "grant-dev", ImageDigest: unsigned.ImageDigest,
	}}
	if !reflect.DeepEqual(result.PolicyExceptions, wantExceptions) {
		t.Fatalf("policy exceptions %+v, want %+v", result.PolicyExceptions, wantExceptions)
	}
	if len(result.LaunchEntries) != 2 || result.LaunchEntries[1].AllowUnsigned != "grant-dev" {
		t.Fatalf("launch entries %+v, want both launches", result.LaunchEntries)
	}

	ev.LaunchPCRs = []uint32{16}
	host, err := w.app.AppraiseHost(w.ctx, w.tenant, withLaunchLog(ev, log))
	if err != nil {
		t.Fatalf("AppraiseHost: %v", err)
	}
	if !reflect.DeepEqual(host.PolicyExceptions, wantExceptions) {
		t.Fatalf("host policy exceptions %+v, want %+v", host.PolicyExceptions, wantExceptions)
	}

	t.Run("SignedLaunchesOnlyReportNone", func(t *testing.T) {
		w := newLaunchWorld(t)
		log, quoted := launchedLog(t, signed)
		w.putReferenceValues(t, "launched", map[uint32][]byte{16: quoted})
		ev := w.hostEvidence(t, map[uint32][]byte{16: quoted}, "launched")
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, log))
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		if result.PolicyExceptions != nil || len(result.LaunchEntries) != 1 {
			t.Fatalf("exceptions %+v, entries %+v", result.PolicyExceptions, result.LaunchEntries)
		}
	})
}

// A result says in a field how much launch history its log proves: an
// empty exception list is a clean history since boot only on registers
// nothing but a platform reset clears, from a log that starts at their
// reset value, and a log that proves nothing says so.
func TestResult_LaunchCoverage(t *testing.T) {
	// launchOn is an allow-unsigned launch on pcr, its log from reset and
	// the register value it leaves.
	launchOn := func(t *testing.T, pcr int) ([]MeasurementLogEntry, []byte) {
		e := workloadLaunch("05", "unsigned")
		policy := LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: pcr, MeasurementBank: "sha256", AllowUnsigned: "grant-dev"}
		e.PCR, e.AllowUnsigned, e.PolicyDigest = pcr, "grant-dev", policy.Digest()
		e.Measurement = LaunchMeasurementRecord(e.ImageDigest, e.ConfigDigest, e.PolicyDigest, e.TrustLabel)
		h := sha256.Sum256(e.Measurement)
		log := chainedLog(t, []MeasurementLogEntry{{Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: pcr, Bank: "sha256"}, e})
		return log, appraisaltest.ExtendSHA256(make([]byte, sha256.Size), h[:])
	}
	appraise := func(t *testing.T, pcr uint32, configured []uint32, withLog bool) *AttestationResult {
		t.Helper()
		w := newHostWorld(t)
		if configured != nil {
			WithLaunchRegisters(configured...)(w.app)
		}
		log, quoted := launchOn(t, int(pcr))
		pcrs := map[uint32][]byte{pcr: quoted}
		w.putReferenceValues(t, "launched", pcrs)
		ev := w.hostEvidence(t, pcrs, "launched")
		req := launchQuoteRequest(ev, log)
		if !withLog {
			req.LaunchLog = nil
		}
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		return result
	}

	cases := []struct {
		name           string
		pcr            uint32
		configured     []uint32
		withLog        bool
		wantCoverage   string
		wantExceptions bool
	}{
		{"NonResettableRegisterCoversSinceBoot", 15, []uint32{15}, true, LaunchCoverageSinceBoot, true},
		{"ResettableRegisterCoversSinceReset", 16, []uint32{16}, true, LaunchCoverageSinceReset, true},
		{"FirstDynamicLaunchRegisterCoversSinceReset", 17, []uint32{17}, true, LaunchCoverageSinceReset, true},
		{"LastDynamicLaunchRegisterCoversSinceReset", 22, []uint32{22}, true, LaunchCoverageSinceReset, true},
		{"ApplicationRegisterCoversSinceReset", 23, []uint32{23}, true, LaunchCoverageSinceReset, true},
		{"UnconfiguredAppraiserIsUnproven", 15, nil, true, LaunchCoverageUnproven, false},
		{"NoLaunchLogStatesNoCoverage", 15, []uint32{15}, false, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := appraise(t, tc.pcr, tc.configured, tc.withLog)
			if result.LaunchCoverage != tc.wantCoverage {
				t.Fatalf("launch coverage %q, want %q: %+v", result.LaunchCoverage, tc.wantCoverage, result.Checks)
			}
			if got := len(result.PolicyExceptions) == 1; got != tc.wantExceptions {
				t.Fatalf("policy exceptions %+v, want reported=%v", result.PolicyExceptions, tc.wantExceptions)
			}
		})
	}

	t.Run("AlteredLogIsUnproven", func(t *testing.T) {
		w := newHostWorld(t)
		WithLaunchRegisters(15)(w.app)
		_, quoted := launchOn(t, 15)
		other, _ := launchOn(t, 15)
		other[1].TrustLabel = "changed"
		pcrs := map[uint32][]byte{15: quoted}
		w.putReferenceValues(t, "launched", pcrs)
		ev := w.hostEvidence(t, pcrs, "launched")
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, chainedLog(t, other)))
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		if result.LaunchCoverage != LaunchCoverageUnproven || result.PolicyExceptions != nil {
			t.Fatalf("coverage %q, exceptions %+v: an altered log proves no history", result.LaunchCoverage, result.PolicyExceptions)
		}
	})

	// A log that starts after an allow-unsigned launch, its anchor holding
	// the value that launch left, chains to the quoted value but hides the
	// exception: it is refused, so it never reads as a clean history.
	t.Run("AnchorNotAtResetIsUnproven", func(t *testing.T) {
		w := newHostWorld(t)
		WithLaunchRegisters(15)(w.app)
		_, afterUnsigned := launchOn(t, 15)
		clean := workloadLaunch("01", "signed")
		policy := LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: 15, MeasurementBank: "sha256"}
		clean.PCR, clean.PolicyDigest = 15, policy.Digest()
		clean.Measurement = LaunchMeasurementRecord(clean.ImageDigest, clean.ConfigDigest, clean.PolicyDigest, clean.TrustLabel)
		h := sha256.Sum256(clean.Measurement)
		// The same launch from the register's reset value is accepted, so
		// the anchor is all the refused log has wrong.
		for _, tc := range []struct {
			name, wantCoverage string
			base               []byte
			wantOutcome        AppraisalOutcome
			wantEntries        int
		}{
			{"Reset", LaunchCoverageSinceBoot, make([]byte, sha256.Size), AppraisalPass, 1},
			{"AfterAnUnsignedLaunch", LaunchCoverageUnproven, afterUnsigned, AppraisalForged, 0},
		} {
			log := chainedLog(t, []MeasurementLogEntry{{Kind: MeasurementLogAnchor, Base: tc.base, PCR: 15, Bank: "sha256"}, clean})
			pcrs := map[uint32][]byte{15: appraisaltest.ExtendSHA256(tc.base, h[:])}
			w.putReferenceValues(t, tc.name, pcrs)
			result, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(w.hostEvidence(t, pcrs, tc.name), log))
			if err != nil {
				t.Fatalf("%s: AppraiseQuote: %v", tc.name, err)
			}
			if got := launchLogCheck(t, result.Checks); got.Outcome != tc.wantOutcome {
				t.Fatalf("%s: launch-log check %+v, want %s", tc.name, got, tc.wantOutcome)
			}
			if result.LaunchCoverage != tc.wantCoverage || len(result.LaunchEntries) != tc.wantEntries || result.PolicyExceptions != nil {
				t.Fatalf("%s: coverage %q, entries %+v, exceptions %+v", tc.name, result.LaunchCoverage, result.LaunchEntries, result.PolicyExceptions)
			}
		}
	})

	// A quote with a malformed PCR set is forged before any replay: a
	// submitted launch log is reported not evaluated and proves nothing.
	t.Run("MalformedPCRSetIsUnproven", func(t *testing.T) {
		w := newLaunchWorld(t)
		log, quoted := launchOn(t, 16)
		pcrs := map[uint32][]byte{16: quoted}
		w.putReferenceValues(t, "launched", pcrs)
		ev := w.hostEvidence(t, pcrs, "launched")
		req := launchQuoteRequest(ev, log)
		req.PCRs = map[uint32][]byte{99: make([]byte, sha256.Size)}
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		if !result.CryptographicFailure || result.LaunchCoverage != LaunchCoverageUnproven {
			t.Fatalf("forged %v, coverage %q, want a forged quote with coverage unproven", result.CryptographicFailure, result.LaunchCoverage)
		}
		if got := launchLogCheck(t, result.Checks); got.Outcome != AppraisalAbsent {
			t.Fatalf("launch-log check %+v, want absent", got)
		}
	})

	// A PC boot log holds the firmware's and boot loader's events and no
	// launch: it makes its own claims, and the coverage comes from the
	// launch log alone. Without configured launch registers the boot log
	// must explain the register the launch log names, so it is forged and
	// makes no claim.
	t.Run("PCBootLog", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			pcr          int
			configured   []uint32
			withLog      bool
			wantCoverage string
			wantBootLog  AppraisalOutcome
		}{
			{"NoLaunchLogStatesNoCoverage", 15, []uint32{15}, false, "", AppraisalPass},
			{"NonResettableRegisterCoversSinceBoot", 15, []uint32{15}, true, LaunchCoverageSinceBoot, AppraisalPass},
			{"ResettableRegisterCoversSinceReset", 16, []uint32{16}, true, LaunchCoverageSinceReset, AppraisalPass},
			{"UnconfiguredAppraiserIsUnproven", 15, nil, true, LaunchCoverageUnproven, AppraisalForged},
		} {
			t.Run(tc.name, func(t *testing.T) {
				w := newHostWorld(t)
				if tc.configured != nil {
					WithLaunchRegisters(tc.configured...)(w.app)
				}
				log, quoted := launchOn(t, tc.pcr)
				eventLog, pcrs := appraisaltest.BootEventLogBank(crypto.SHA256, appraisaltest.PCBoot(crypto.SHA256))
				if tc.withLog {
					pcrs[uint32(tc.pcr)] = quoted
				} else {
					log = nil
				}
				w.putReferenceValues(t, "pc", pcrs)
				req := launchQuoteRequest(w.hostEvidence(t, pcrs, "pc"), log)
				req.EventLog = eventLog
				result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
				if err != nil {
					t.Fatalf("AppraiseQuote: %v", err)
				}
				if result.LaunchCoverage != tc.wantCoverage {
					t.Fatalf("launch coverage %q, want %q: %+v", result.LaunchCoverage, tc.wantCoverage, result.Checks)
				}
				if got := checkOf(t, result, AppraisalCheckEventLog); got.Outcome != tc.wantBootLog {
					t.Fatalf("event-log check %+v, want %s", got, tc.wantBootLog)
				}
				if tc.wantBootLog != AppraisalPass {
					if result.Verified || len(result.UEFIFirmware) != 0 || len(result.UEFIBoot) != 0 {
						t.Fatalf("verified %v, UEFI claims = %+v %+v from a boot log that does not replay", result.Verified, result.UEFIFirmware, result.UEFIBoot)
					}
					return
				}
				if len(result.UEFIFirmware) == 0 || len(result.UEFIBoot) == 0 {
					t.Fatalf("UEFI claims = %+v %+v, want both layers beside the coverage: %+v", result.UEFIFirmware, result.UEFIBoot, result.Checks)
				}
			})
		}
	})
}

// Every appraisal is kept under its own identifier, exactly as returned:
// the latest-per-key record is not the only copy.
func TestResults_ByIdentifier(t *testing.T) {
	ctx := context.Background()

	t.Run("KeepAndGet", func(t *testing.T) {
		results, err := NewResults(appraisaltest.NewMemoryStore())
		if err != nil {
			t.Fatal(err)
		}
		first := &AttestationResult{ID: "r1", FormatVersion: ResultFormatVersion, Verified: true}
		second := &AttestationResult{ID: "r2", FormatVersion: ResultFormatVersion}
		for _, r := range []*AttestationResult{first, second} {
			if err := results.Keep(ctx, "acme", r); err != nil {
				t.Fatalf("Keep %s: %v", r.ID, err)
			}
		}
		got, found, err := results.Get(ctx, "acme", "r1")
		if err != nil || !found || !reflect.DeepEqual(got, first) {
			t.Fatalf("Get r1 = %+v, %v, %v", got, found, err)
		}
		if _, found, err := results.Get(ctx, "globex", "r1"); err != nil || found {
			t.Fatalf("another tenant reads the result: found=%v err=%v", found, err)
		}
		if _, found, err := results.Get(ctx, "acme", "missing"); err != nil || found {
			t.Fatalf("an unknown identifier: found=%v err=%v", found, err)
		}
		if err := results.Keep(ctx, "acme", &AttestationResult{ID: "r1", FormatVersion: ResultFormatVersion}); !errors.Is(err, ErrResultExists) {
			t.Fatalf("Keep of a taken identifier = %v, want ErrResultExists", err)
		}
		for _, bad := range []string{"", "a/b", ".."} {
			if err := results.Keep(ctx, "acme", &AttestationResult{ID: bad, FormatVersion: ResultFormatVersion}); err == nil {
				t.Fatalf("Keep accepted identifier %q", bad)
			}
			if _, _, err := results.Get(ctx, "acme", bad); err == nil {
				t.Fatalf("Get accepted identifier %q", bad)
			}
		}
		if err := results.Keep(ctx, "acme", nil); !errors.Is(err, ErrNilRequest) {
			t.Fatalf("Keep(nil) = %v", err)
		}
		// The identifier space does not leak into the latest-per-key list.
		if list, err := results.List(ctx, "acme"); err != nil || len(list) != 0 {
			t.Fatalf("List = %+v, %v", list, err)
		}
	})

	t.Run("AppraiserKeepsEveryResult", func(t *testing.T) {
		w := newLaunchWorld(t)
		results, err := NewResults(appraisaltest.NewMemoryStore())
		if err != nil {
			t.Fatal(err)
		}
		WithResults(results)(w.app)
		issuer := &fakeResultIssuer{}
		WithResultIssuer(issuer)(w.app)
		log, quoted := launchedLog(t, workloadLaunch("01", "kept"))
		w.putReferenceValues(t, "launched", map[uint32][]byte{16: quoted})
		ev := w.hostEvidence(t, map[uint32][]byte{16: quoted}, "launched")

		first, err := w.app.AppraiseQuote(w.ctx, w.tenant, launchQuoteRequest(ev, log))
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		second, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{AKCertificatePEM: w.ak.CertificatePEM()})
		if err != nil {
			t.Fatalf("AppraiseQuote of nothing: %v", err)
		}
		if first.ID == second.ID {
			t.Fatalf("two appraisals share identifier %q", first.ID)
		}
		for _, want := range []*AttestationResult{first, second} {
			got, found, err := w.app.Results().Get(w.ctx, w.tenant, want.ID)
			if err != nil || !found {
				t.Fatalf("Get %s: found=%v err=%v", want.ID, found, err)
			}
			if !got.AppraisedAt.Equal(want.AppraisedAt) {
				t.Fatalf("stored appraisal time %v, want %v", got.AppraisedAt, want.AppraisedAt)
			}
			got.AppraisedAt = want.AppraisedAt
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("stored result %+v, want the returned %+v", got, want)
			}
		}
		ev.LaunchPCRs = []uint32{16}
		host, err := w.app.AppraiseHost(w.ctx, w.tenant, withLaunchLog(ev, log))
		if err != nil {
			t.Fatalf("AppraiseHost: %v", err)
		}
		if _, found, err := results.Get(w.ctx, w.tenant, host.ResultID); err != nil || !found {
			t.Fatalf("host result %q not kept: %v", host.ResultID, err)
		}
	})

	t.Run("NoResultsStore", func(t *testing.T) {
		w := newLaunchWorld(t)
		if w.app.Results() != nil {
			t.Fatal("an appraiser without a results store reports one")
		}
	})
}

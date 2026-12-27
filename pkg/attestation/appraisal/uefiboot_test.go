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
	"crypto/x509"
	"encoding/json"
	"maps"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
)

var uefiBanks = []crypto.Hash{crypto.SHA256, crypto.SHA384}

// eachBank runs test once for a SHA-256 and once for a SHA-384 log.
func eachBank(t *testing.T, test func(t *testing.T, hash crypto.Hash)) {
	t.Helper()
	for _, hash := range uefiBanks {
		t.Run(hash.String(), func(t *testing.T) { test(t, hash) })
	}
}

// at returns the index in events of event pos of register pcr.
func at(t *testing.T, events []appraisaltest.LogEvent, pcr uint32, pos int) int {
	t.Helper()
	for i, ev := range events {
		if ev.PCR != pcr {
			continue
		}
		if pos == 0 {
			return i
		}
		pos--
	}
	t.Fatalf("the log has no such event on PCR %d", pcr)
	return 0
}

// appraisePC signs reference values holding only the final registers of
// events, and appraises a quote of them with the log.
func appraisePC(t *testing.T, hash crypto.Hash, events []appraisaltest.LogEvent) *AttestationResult {
	t.Helper()
	w := newHostWorld(t)
	eventLog, pcrs := appraisaltest.BootEventLogBank(hash, events)
	w.putFinals(t, "pc", hash, pcrs)
	return w.appraiseLog(t, hash, eventLog, pcrs, "pc")
}

// putFinals stores signed reference values with no stage table.
func (w *verifierWorld) putFinals(t *testing.T, name string, hash crypto.Hash, pcrs map[uint32][]byte, stages ...appraisaltest.StageEntry) {
	t.Helper()
	var finals []appraisaltest.PCRDigest
	for idx, value := range pcrs {
		finals = append(finals, appraisaltest.PCRDigest{Index: idx, Hash: hash, Value: value})
	}
	corim, err := appraisaltest.SignCoRIMStages(finals, stages, w.signerKey, []*x509.Certificate{w.signerCert})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: name, SignedCoRIM: corim}); err != nil {
		t.Fatal(err)
	}
}

// wantClaim is one expected claim, by its place in the log.
type wantClaim struct {
	stage    string
	pcr      uint32
	pos      int
	contents []byte
}

// assertUEFIClaims fails unless got is exactly want, each measured with the
// digest events holds at its place.
func assertUEFIClaims(t *testing.T, layer string, hash crypto.Hash, events []appraisaltest.LogEvent, got StageList, want []wantClaim) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s claims = %+v, want %d", layer, got, len(want))
	}
	for i, w := range want {
		class := StageMeasured
		if w.stage == "" {
			class = StageUnclassified
		}
		g := got[i]
		if g.Stage != w.stage || g.Class != class || g.Register == nil || *g.Register != w.pcr ||
			g.Position == nil || int(*g.Position) != w.pos || g.Algorithm != bankName(hash) ||
			!bytes.Equal(g.Digest, events[at(t, events, w.pcr, w.pos)].Digest) || !bytes.Equal(g.Contents, w.contents) {
			t.Fatalf("%s claim %d = %+v (PCR %v), want %+v", layer, i, g, g.Register, w)
		}
	}
}

// claimsOn returns the claims of list on register pcr.
func claimsOn(list StageList, pcrs ...uint32) StageList {
	var out StageList
	for _, c := range list {
		for _, pcr := range pcrs {
			if c.Register != nil && *c.Register == pcr {
				out = append(out, c)
			}
		}
	}
	return out
}

// assertUEFIRefused fails unless the log replayed, the baseline is forged
// naming the event at each place, and no claim of any stage was made.
func assertUEFIRefused(t *testing.T, result *AttestationResult, places ...string) {
	t.Helper()
	assertStageRefused(t, result, places...)
	if !result.CryptographicFailure {
		t.Fatal("a refused log is not a cryptographic failure")
	}
	if result.UEFIFirmware != nil || result.UEFIBoot != nil || result.FirmwareStages != nil || result.BootStages != nil {
		t.Fatalf("a refused log made claims: %+v %+v", result.UEFIFirmware, result.UEFIBoot)
	}
}

func place(pcr uint32, pos int) string {
	return "PCR " + strconv.Itoa(int(pcr)) + " event " + strconv.Itoa(pos)
}

func TestUEFI_FirstMeasurement(t *testing.T) {
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		events := appraisaltest.PCBoot(hash)
		result := appraisePC(t, hash, events)
		assertVerifiedBoot(t, result)
		got := claimsOn(result.UEFIFirmware, 0)
		if len(got) == 0 {
			t.Fatal("no claim on PCR 0")
		}
		assertUEFIClaims(t, "firmware", hash, events, got[:1], []wantClaim{{stage: UEFIStageFirstMeasurement, pcr: 0}})
	})
}

// A NO_ACTION event extends no register: the StartupLocality event a PC logs
// ahead of its first measurement takes no position and moves no claim.
func TestUEFI_NoActionEventTakesNoPosition(t *testing.T) {
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		events, locality := appraisaltest.PCBoot(hash), uint8(3)
		want := appraisePC(t, hash, events)
		got := appraisePC(t, hash, append([]appraisaltest.LogEvent{{StartupLocality: &locality}}, events...))
		assertVerifiedBoot(t, got)
		if len(want.UEFIFirmware) == 0 || !reflect.DeepEqual(got.UEFIFirmware, want.UEFIFirmware) || !reflect.DeepEqual(got.UEFIBoot, want.UEFIBoot) {
			t.Fatalf("claims %+v %+v, want %+v %+v", got.UEFIFirmware, got.UEFIBoot, want.UEFIFirmware, want.UEFIBoot)
		}
	})
}

func TestUEFI_FirmwareAndOptionROMDigests(t *testing.T) {
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		events := appraisaltest.PCBoot(hash)
		assertUEFIClaims(t, "firmware", hash, events, claimsOn(appraisePC(t, hash, events).UEFIFirmware, 0, 2), []wantClaim{
			{stage: UEFIStageFirstMeasurement, pcr: 0},
			{stage: UEFIStageFirmware, pcr: 0, pos: 1},
			{stage: UEFIStageOptionROM, pcr: 2},
		})
	})
	t.Run("AfterTheSeparatorIsUnclassified", func(t *testing.T) {
		hash := crypto.SHA256
		events := append(appraisaltest.PCBoot(hash),
			appraisaltest.DescribedEvent(hash, 0, appraisaltest.EventEFIFirmwareBlob, []byte("late"), []byte("late")[:2]))
		got := claimsOn(appraisePC(t, hash, events).UEFIFirmware, 0)
		if got.Affirms() {
			t.Fatal("an event any program could have extended affirms as firmware")
		}
		assertUEFIClaims(t, "firmware", hash, events, got, []wantClaim{
			{stage: UEFIStageFirstMeasurement, pcr: 0}, {stage: UEFIStageFirmware, pcr: 0, pos: 1}, {pcr: 0, pos: 3},
		})
	})
}

func TestUEFI_SecureBootStateAndAuthorities(t *testing.T) {
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		events := appraisaltest.PCBoot(hash)
		assertUEFIClaims(t, "firmware", hash, events, claimsOn(appraisePC(t, hash, events).UEFIFirmware, 7), []wantClaim{
			{stage: UEFIStageSecureBoot, pcr: 7, pos: 0, contents: []byte{1}},
			{stage: UEFIStagePlatformKey, pcr: 7, pos: 1, contents: []byte("platform key")},
			{stage: UEFIStageKeyExchangeKey, pcr: 7, pos: 2, contents: []byte("key exchange key")},
			{stage: UEFIStageSignatureDB, pcr: 7, pos: 3, contents: []byte("allowed signers")},
			{stage: UEFIStageForbiddenDB, pcr: 7, pos: 4, contents: []byte("forbidden hashes")},
			{stage: UEFIStageSecureBootAuthority, pcr: 7, pos: 6, contents: []byte("the signer used")},
		})
	})
	hash := crypto.SHA256
	secureBoot := func(value []byte) []byte {
		return appraisaltest.UEFIVariable(appraisaltest.EFIGlobalVariable, "SecureBoot", value)
	}
	t.Run("OffIsReportedAsOff", func(t *testing.T) {
		events := appraisaltest.PCBoot(hash)
		events[at(t, events, 7, 0)] = appraisaltest.DataEvent(hash, 7, appraisaltest.EventEFIVariableConfig, secureBoot([]byte{0}))
		got := claimsOn(appraisePC(t, hash, events).UEFIFirmware, 7)
		if len(got) == 0 || got[0].Stage != UEFIStageSecureBoot || !bytes.Equal(got[0].Contents, []byte{0}) {
			t.Fatalf("claims = %+v, want Secure Boot off", got)
		}
	})
	t.Run("AStateThatIsNeitherIsRefused", func(t *testing.T) {
		for _, value := range [][]byte{{2}, {1, 0}} {
			events := appraisaltest.PCBoot(hash)
			events[at(t, events, 7, 0)] = appraisaltest.DataEvent(hash, 7, appraisaltest.EventEFIVariableConfig, secureBoot(value))
			assertUEFIRefused(t, appraisePC(t, hash, events), place(7, 0))
		}
	})
	t.Run("AStateMeasuredTwiceIsNotOne", func(t *testing.T) {
		// Before the separator both are unclassified; after it, the late
		// one is, and the firmware's own stands.
		late := appraisaltest.DataEvent(hash, 7, appraisaltest.EventEFIVariableConfig, secureBoot([]byte{0}))
		events := append([]appraisaltest.LogEvent{late}, appraisaltest.PCBoot(hash)...)
		got := claimsOn(appraisePC(t, hash, events).UEFIFirmware, 7)
		assertUEFIClaims(t, "firmware", hash, events, got[:2], []wantClaim{{pcr: 7, pos: 0}, {pcr: 7, pos: 1}})

		events = append(appraisaltest.PCBoot(hash), late)
		got = claimsOn(appraisePC(t, hash, events).UEFIFirmware, 7)
		assertUEFIClaims(t, "firmware", hash, events, StageList{got[0], got[len(got)-1]}, []wantClaim{
			{stage: UEFIStageSecureBoot, pcr: 7, contents: []byte{1}}, {pcr: 7, pos: 7},
		})
	})
	t.Run("WithoutASeparatorNothingIsPlaced", func(t *testing.T) {
		events := appraisaltest.PCBoot(hash)
		i := at(t, events, 7, 5)
		events = append(events[:i:i], events[i+1:]...)
		for _, c := range claimsOn(appraisePC(t, hash, events).UEFIFirmware, 7) {
			if c.Class != StageUnclassified || c.Contents != nil {
				t.Fatalf("claim = %+v, want unclassified", c)
			}
		}
	})
}

func TestUEFI_UnifiedKernelImageSectionsAndPolicySigner(t *testing.T) {
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		events := appraisaltest.PCBoot(hash)
		result := appraisePC(t, hash, events)
		assertUEFIClaims(t, "boot", hash, events, claimsOn(result.UEFIBoot, 4, 11), []wantClaim{
			{stage: UEFIStageUnifiedKernelImage, pcr: 4, pos: 2},
			{stage: "uki.linux", pcr: 11, pos: 1},
			{stage: "uki.osrel", pcr: 11, pos: 3},
			{stage: "uki.initrd", pcr: 11, pos: 5},
			{stage: UEFIStagePCRPolicySigner, pcr: 11, pos: 7},
		})
		if !result.UEFIBoot.Affirms() || !result.UEFIFirmware.Affirms() {
			t.Fatal("a boot whose every event is placed does not affirm")
		}
	})
	hash := crypto.SHA256
	t.Run("ThePolicySignersKeyIsReadWhenTheLogHoldsIt", func(t *testing.T) {
		events := appraisaltest.PCBoot(hash)
		events[at(t, events, 11, 7)].Data = []byte("policy public key")
		got := claimsOn(appraisePC(t, hash, events).UEFIBoot, 11)
		assertUEFIClaims(t, "boot", hash, events, got[len(got)-1:], []wantClaim{
			{stage: UEFIStagePCRPolicySigner, pcr: 11, pos: 7, contents: []byte("policy public key")},
		})
	})
	t.Run("AnotherKeyWrittenBesideTheDigestIsRefused", func(t *testing.T) {
		events := appraisaltest.PCBoot(hash)
		events[at(t, events, 11, 7)].Data = []byte("another public key")
		assertUEFIRefused(t, appraisePC(t, hash, events), place(11, 7))
	})
	t.Run("ASectionMeasuredTwiceIsNotOne", func(t *testing.T) {
		events := append(appraisaltest.PCBoot(hash), appraisaltest.SectionEvents(hash, ".pcrpkey", []byte("a second key"))...)
		for _, c := range claimsOn(appraisePC(t, hash, events).UEFIBoot, 11) {
			if c.Stage == UEFIStagePCRPolicySigner {
				t.Fatalf("claim = %+v, want no signer among two", c)
			}
		}
	})
	t.Run("SectionNamesAloneMarkTheLog", func(t *testing.T) {
		events := appraisaltest.SectionEvents(hash, ".linux", []byte("a kernel"))
		result := appraisePC(t, hash, events)
		if result.UEFIFirmware != nil {
			t.Fatalf("firmware claims = %+v, want none", result.UEFIFirmware)
		}
		assertUEFIClaims(t, "boot", hash, events, result.UEFIBoot, []wantClaim{{stage: "uki.linux", pcr: 11, pos: 1}})
	})
	t.Run("AnImageBeforeTheSeparatorIsUnclassified", func(t *testing.T) {
		early := appraisaltest.DescribedEvent(hash, 4, appraisaltest.EventEFIBootServicesDriver, []byte("an early image"), []byte("a path"))
		events := append([]appraisaltest.LogEvent{early}, appraisaltest.PCBoot(hash)...)
		assertUEFIClaims(t, "boot", hash, events, claimsOn(appraisePC(t, hash, events).UEFIBoot, 4), []wantClaim{
			{pcr: 4, pos: 0}, {stage: UEFIStageUnifiedKernelImage, pcr: 4, pos: 3},
		})
	})
	t.Run("AnUnknownEventIsUnclassified", func(t *testing.T) {
		events := append(appraisaltest.PCBoot(hash), appraisaltest.DataEvent(hash, 11, appraisaltest.EventIPL, []byte("enter-initrd")))
		got := claimsOn(appraisePC(t, hash, events).UEFIBoot, 11)
		assertUEFIClaims(t, "boot", hash, events, got[len(got)-1:], []wantClaim{{pcr: 11, pos: 8}})
	})
}

func TestUEFI_KernelCommandLineInitrd(t *testing.T) {
	line := appraisaltest.UTF16Text(appraisaltest.PCCommandLine)
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		events := appraisaltest.PCBoot(hash)
		assertUEFIClaims(t, "boot", hash, events, claimsOn(appraisePC(t, hash, events).UEFIBoot, 9, 12), []wantClaim{
			{stage: UEFIStageKernel, pcr: 9, pos: 0},
			{stage: UEFIStageInitrd, pcr: 9, pos: 1},
			{stage: UEFIStageCommandLine, pcr: 9, pos: 2, contents: line},
			{stage: UEFIStageCommandLine, pcr: 12, pos: 0, contents: line},
		})
	})
	t.Run("ADescribedFileIsUnclassified", func(t *testing.T) {
		hash := crypto.SHA256
		events := append(appraisaltest.PCBoot(hash),
			appraisaltest.DescribedEvent(hash, 12, appraisaltest.EventIPL, []byte("cpio"), appraisaltest.UTF16Text("Credentials initrd")),
			appraisaltest.DescribedEvent(hash, 9, appraisaltest.EventIPL, []byte("grub module"), []byte("(hd0,gpt2)/vmlinuz\x00")))
		result := appraisePC(t, hash, events)
		assertVerifiedBoot(t, result)
		got := claimsOn(result.UEFIBoot, 9, 12)
		assertUEFIClaims(t, "boot", hash, events, StageList{got[3], got[5]}, []wantClaim{{pcr: 9, pos: 3}, {pcr: 12, pos: 1}})
	})
}

func TestUEFI_UnparsedVariableEventFailsWithNoClaim(t *testing.T) {
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		whole := appraisaltest.UEFIVariable(appraisaltest.EFIGlobalVariable, "SecureBoot", []byte{1})
		for name, data := range map[string][]byte{
			"Truncated": whole[:len(whole)-1], "Trailing": append(bytes.Clone(whole), 0), "NoVariable": {1},
		} {
			t.Run(name, func(t *testing.T) {
				events := appraisaltest.PCBoot(hash)
				events[at(t, events, 7, 0)] = appraisaltest.DataEvent(hash, 7, appraisaltest.EventEFIVariableConfig, data)
				assertUEFIRefused(t, appraisePC(t, hash, events), place(7, 0), "does not parse")
			})
		}
	})
}

// stageAt is the stage table entry of the event at pos of register pcr,
// signed with digest.
func stageAt(name string, hash crypto.Hash, pcr uint32, pos uint64, digest []byte) appraisaltest.StageEntry {
	return appraisaltest.StageEntry{Stage: name, PCR: &pcr, Ordinal: pos, Digests: map[crypto.Hash][]byte{hash: digest}}
}

// The stage table's own judgment names the malformed variable events too.
// Each failure is named or counted once, however many there are and
// whatever text the other findings hold.
func TestUEFI_EachFailureIsReportedOnce(t *testing.T) {
	hash := crypto.SHA256
	const disagrees = " has an event type that disagrees with what was measured"
	// malformed is a PC's log with ten malformed variable events on PCR 5,
	// and named the baseline reason that reports them.
	malformed := appraisaltest.PCBoot(hash)
	var places []string
	for i := range maxNamedStages + 2 {
		malformed = append(malformed, appraisaltest.DataEvent(hash, 5, appraisaltest.EventEFIVariableConfig, []byte{byte(i)}))
		places = append(places, "the EFI variable event at "+place(5, i)+" does not parse")
	}
	named := strings.Join(places[:maxNamedStages], "; ") + "; and 2 more"

	assertReason := func(t *testing.T, events []appraisaltest.LogEvent, want string, stages ...appraisaltest.StageEntry) {
		t.Helper()
		w := newHostWorld(t)
		eventLog, pcrs := appraisaltest.BootEventLogBank(hash, events)
		w.putFinals(t, "pc", hash, pcrs, stages...)
		result := w.appraiseLog(t, hash, eventLog, pcrs, "pc")
		assertUEFIRefused(t, result)
		if got := checkOf(t, result, AppraisalCheckBaseline).Reason; got != want {
			t.Fatalf("baseline reason = %q, want %q", got, want)
		}
	}
	t.Run("NoStageTable", func(t *testing.T) {
		assertReason(t, malformed, named)
	})
	t.Run("MoreThanAReasonNames", func(t *testing.T) {
		assertReason(t, malformed, named, stageAt("crtm", hash, 0, 0, malformed[0].Digest))
	})
	t.Run("AndAFailureOfTheClaims", func(t *testing.T) {
		events := append([]appraisaltest.LogEvent(nil), malformed...)
		events[at(t, events, 2, 0)].Type = appraisaltest.EventSCRTMVersion
		assertReason(t, events, named+"; the event at "+place(2, 0)+disagrees, stageAt("crtm", hash, 0, 0, events[0].Digest))
	})
	t.Run("TextInsideAnotherFinding", func(t *testing.T) {
		failure := "the event at " + place(2, 0) + disagrees
		events := appraisaltest.PCBoot(hash)
		events[at(t, events, 2, 0)].Type = appraisaltest.EventSCRTMVersion
		assertReason(t, events, "stage "+strconv.Quote(failure)+" ("+place(4, 2)+") differs from its signed digest; "+failure,
			stageAt(failure, hash, 4, 2, stageDigest(hash, 0xEE)))
	})
	t.Run("OneEventFailingTwiceAlike", func(t *testing.T) {
		replay := twoBankReplay()
		result := &AttestationResult{}
		pass := AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalPass}
		variable := appraisaltest.UEFIVariable(appraisaltest.EFIImageSecurityDatabase, "db", []byte("signer"))
		zeros := make([]byte, 4)
		replay.log.Events = append(replay.log.Events, evidence.Event{PCR: 7, Type: evEFIVariableDriverConfig, Data: variable, Digests: map[tpm2.TPMAlgID][]byte{
			tpm2.TPMAlgSHA256: appraisaltest.DataEvent(crypto.SHA256, 7, appraisaltest.EventSeparator, zeros).Digest,
			tpm2.TPMAlgSHA384: appraisaltest.DataEvent(crypto.SHA384, 7, appraisaltest.EventSeparator, zeros).Digest,
		}})
		got := judgeUEFI(replay, pass, result)
		if failure := "the event at " + place(7, 7) + disagrees; got.Outcome != AppraisalForged || strings.Count(got.Reason, failure) != 1 {
			t.Fatalf("baseline = %+v, want forged naming %q once", got, failure)
		}
	})
}

func TestUEFI_ClaimsOnlyAfterReplay(t *testing.T) {
	hash := crypto.SHA256
	w := newHostWorld(t)
	eventLog, pcrs := appraisaltest.BootEventLogBank(hash, appraisaltest.PCBoot(hash))
	w.putFinals(t, "pc", hash, pcrs)
	assertNone := func(t *testing.T, result *AttestationResult) {
		t.Helper()
		if result.Verified || result.UEFIFirmware != nil || result.UEFIBoot != nil {
			t.Fatalf("result = %+v, want unverified with no claim", result)
		}
	}
	t.Run("ALogOfAnotherBoot", func(t *testing.T) {
		other := appraisaltest.PCBoot(hash)
		other[0].Digest = stageDigest(hash, 0xEE)
		otherLog, _ := appraisaltest.BootEventLogBank(hash, other)
		assertNone(t, w.appraiseLog(t, hash, otherLog, pcrs, "pc"))
	})
	t.Run("AQuoteForAnotherNonce", func(t *testing.T) {
		quote, err := appraisaltest.SignQuoteBank(w.ak, hash, pcrs, []byte("another nonce"))
		if err != nil {
			t.Fatal(err)
		}
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
			AKCertificatePEM: w.ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
			Nonce: []byte("this nonce"), PCRs: pcrs, EventLog: eventLog, ReferenceValues: "pc",
		})
		if err != nil {
			t.Fatal(err)
		}
		assertNone(t, result)
	})
	t.Run("ABootTheReferenceValuesReject", func(t *testing.T) {
		other := appraisaltest.PCBoot(hash)
		other[0].Digest = stageDigest(hash, 0xEE)
		otherLog, otherPCRs := appraisaltest.BootEventLogBank(hash, other)
		assertNone(t, w.appraiseLog(t, hash, otherLog, otherPCRs, "pc"))
	})
}

// A stage table whose events all match makes no claim when a final register
// value is wrong: neither the table's nor the platform's own.
func TestUEFI_WrongFinalValueLeavesNoClaim(t *testing.T) {
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		events := appraisaltest.PCBoot(hash)
		eventLog, pcrs := appraisaltest.BootEventLogBank(hash, events)
		stage := stageAt("crtm", hash, 0, 0, events[0].Digest)
		w := newHostWorld(t)
		w.putFinals(t, "right", hash, pcrs, stage)
		if got := w.appraiseLog(t, hash, eventLog, pcrs, "right"); got.FirmwareStages == nil || got.UEFIFirmware == nil || got.UEFIBoot == nil {
			t.Fatalf("claims = %+v %+v %+v, want the stage's and the platform's", got.FirmwareStages, got.UEFIFirmware, got.UEFIBoot)
		}
		wrong := maps.Clone(pcrs)
		wrong[4] = stageDigest(hash, 0xEE)
		w.putFinals(t, "wrong", hash, wrong, stage)
		assertUEFIRefused(t, w.appraiseLog(t, hash, eventLog, pcrs, "wrong"), "PCR [4]")
	})
}

// The claims rest on the quote and the replay, not on reference values: a
// baseline that is absent for want of them keeps every claim, in a result
// that is not verified.
func TestUEFI_AbsentBaselineKeepsTheClaims(t *testing.T) {
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		w := newHostWorld(t)
		eventLog, pcrs := appraisaltest.BootEventLogBank(hash, appraisaltest.PCBoot(hash))
		w.putFinals(t, "pc", hash, pcrs)
		verified := w.appraiseLog(t, hash, eventLog, pcrs, "pc")
		assertVerifiedBoot(t, verified)
		want, err := json.Marshal([]StageList{verified.UEFIFirmware, verified.UEFIBoot})
		if err != nil {
			t.Fatal(err)
		}
		for name, values := range map[string]string{"NoneNamed": "", "NoneStored": "missing"} {
			t.Run(name, func(t *testing.T) {
				result := w.appraiseLog(t, hash, eventLog, pcrs, values)
				if baseline := checkOf(t, result, AppraisalCheckBaseline); baseline.Outcome != AppraisalAbsent {
					t.Fatalf("baseline = %+v, want absent", baseline)
				}
				if result.Verified || result.CryptographicFailure {
					t.Fatalf("verified = %v, cryptographic failure = %v; want neither", result.Verified, result.CryptographicFailure)
				}
				got, err := json.Marshal([]StageList{result.UEFIFirmware, result.UEFIBoot})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("claims = %s, want %s", got, want)
				}
				if result.FirmwareStages != nil || result.BootStages != nil {
					t.Fatalf("stages = %+v %+v, want none with no stage table", result.FirmwareStages, result.BootStages)
				}
			})
		}
	})
}

// A log editor keeps every digest, so the log still replays to the quote,
// and rewrites the data beside one.
func TestUEFI_AlteredEventDataWithKeptDigestMakesNoClaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		pcr  uint32
		pos  int
		data []byte
	}{
		{"SecureBootVariable", 7, 0, appraisaltest.UEFIVariable(appraisaltest.EFIGlobalVariable, "SecureBoot", []byte{0})},
		{"SignatureDatabase", 7, 3, appraisaltest.UEFIVariable(appraisaltest.EFIImageSecurityDatabase, "db", []byte("an attacker's signer"))},
		{"CommandLine", 12, 0, appraisaltest.UTF16Text("root=/dev/vda2 init=/bin/sh")},
		{"Separator", 7, 5, []byte{1, 2, 3, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachBank(t, func(t *testing.T, hash crypto.Hash) {
				events := appraisaltest.PCBoot(hash)
				events[at(t, events, tc.pcr, tc.pos)].Data = tc.data
				assertUEFIRefused(t, appraisePC(t, hash, events), place(tc.pcr, tc.pos), "recorded digest")
			})
		})
	}
}

// Only PCR 1 measures a boot option by its value alone. In any other
// register the digest must cover the vendor and the name too: they decide
// the claim.
func TestUEFI_BootOptionValueDigestOnlyInPCR1(t *testing.T) {
	bootOption := func(name string, value []byte) []byte {
		return appraisaltest.UEFIVariable(appraisaltest.EFIGlobalVariable, name, value)
	}
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		off := appraisaltest.DataEvent(hash, 7, appraisaltest.EventEFIVariableConfig,
			appraisaltest.UEFIVariable(appraisaltest.EFIGlobalVariable, "SecureBoot", []byte{0}))
		offOnly := appraisaltest.PCBoot(hash)
		offOnly[at(t, offOnly, 7, 0)] = off
		for name, tc := range map[string]struct {
			events []appraisaltest.LogEvent
			pos    int
		}{
			"BeforeTheSeparator": {offOnly, 0},
			"OneOfTwo":           {append([]appraisaltest.LogEvent{off}, appraisaltest.PCBoot(hash)...), 0},
			"AfterTheSeparator":  {appraisaltest.PCBoot(hash), 6},
		} {
			for _, option := range []string{"Boot0000", "BootOrder"} {
				t.Run(name+"/"+option, func(t *testing.T) {
					events := append([]appraisaltest.LogEvent(nil), tc.events...)
					ev := &events[at(t, events, 7, tc.pos)]
					ev.Data = bootOption(option, ev.Data)
					assertUEFIRefused(t, appraisePC(t, hash, events), place(7, tc.pos), "recorded digest")
				})
			}
		}
		t.Run("InPCR1", func(t *testing.T) {
			events := appraisaltest.PCBoot(hash)
			for name, value := range map[string][]byte{"BootOrder": {0, 0}, "Boot0000": []byte("load option")} {
				events = append(events, appraisaltest.DescribedEvent(hash, 1, evEFIVariableBoot, value, bootOption(name, value)))
			}
			result := appraisePC(t, hash, events)
			assertVerifiedBoot(t, result)
			if got := claimsOn(result.UEFIFirmware, 7); len(got) != 6 {
				t.Fatalf("claims = %+v, want the six of PCR 7", got)
			}
		})
	})
}

// An event before the separator of PCR 7 whose data neither parses nor
// hashes to its digest may be a second value of any variable, so none is
// claimed as the state.
func TestUEFI_UnreadableEventLeavesNoSingleValuedClaim(t *testing.T) {
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		off := appraisaltest.DataEvent(hash, 7, appraisaltest.EventEFIVariableConfig,
			appraisaltest.UEFIVariable(appraisaltest.EFIGlobalVariable, "SecureBoot", []byte{0}))
		for pos := range 2 {
			t.Run("Event"+strconv.Itoa(pos), func(t *testing.T) {
				events := append([]appraisaltest.LogEvent{off}, appraisaltest.PCBoot(hash)...)
				ev := &events[at(t, events, 7, pos)]
				ev.Type, ev.Data = appraisaltest.EventEFIAction, ev.Data[:len(ev.Data)-1]
				result := appraisePC(t, hash, events)
				assertUEFIClaims(t, "firmware", hash, events, claimsOn(result.UEFIFirmware, 7), []wantClaim{
					{pcr: 7, pos: 0}, {pcr: 7, pos: 1}, {pcr: 7, pos: 2}, {pcr: 7, pos: 3}, {pcr: 7, pos: 4}, {pcr: 7, pos: 5},
					{stage: UEFIStageSecureBootAuthority, pcr: 7, pos: 7, contents: []byte("the signer used")},
				})
				if result.UEFIFirmware.Affirms() {
					t.Fatal("the firmware layer affirms with an event that cannot be read")
				}
			})
		}
		// Data that hashes to its digest is what was measured: an action
		// string is no variable, and hides none.
		t.Run("AnActionStringIsNoVariable", func(t *testing.T) {
			action := appraisaltest.DataEvent(hash, 7, appraisaltest.EventEFIAction, []byte("DMA Protection Disabled"))
			events := append([]appraisaltest.LogEvent{action}, appraisaltest.PCBoot(hash)...)
			got := claimsOn(appraisePC(t, hash, events).UEFIFirmware, 7)
			assertUEFIClaims(t, "firmware", hash, events, got[:2], []wantClaim{
				{pcr: 7, pos: 0}, {stage: UEFIStageSecureBoot, pcr: 7, pos: 1, contents: []byte{1}},
			})
		})
	})
}

// Data must hash to the digest of every bank the log carries: the quote
// proves one bank, and a digest of another that differs is of other data.
func TestUEFI_DataIsComparedInEveryBank(t *testing.T) {
	for _, tc := range []struct {
		name string
		pcr  uint32
		pos  int
	}{{"Variable", 7, 0}, {"CommandLine", 12, 0}, {"Separator", 0, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			replay := twoBankReplay()
			if firmware, boot, failures := appraiseUEFI(replay); len(failures) > 0 || firmware == nil || boot == nil {
				t.Fatalf("a log whose banks agree: failures %v", failures)
			}
			target := at(t, appraisaltest.PCBoot(crypto.SHA256), tc.pcr, tc.pos)
			replay.log.Events[target].Digests[tpm2.TPMAlgSHA384] = stageDigest(crypto.SHA384, 0xEE)
			firmware, boot, failures := appraiseUEFI(replay)
			if firmware != nil || boot != nil || !strings.Contains(joinStages(failures), place(tc.pcr, tc.pos)) {
				t.Fatalf("claims %v %v, failures %v; want none and the event named", firmware, boot, failures)
			}
		})
	}
	t.Run("PolicySigner", func(t *testing.T) {
		replay := twoBankReplay()
		signer := &replay.log.Events[at(t, appraisaltest.PCBoot(crypto.SHA256), 11, 7)]
		signer.Data = []byte("policy public key")
		_, boot, failures := appraiseUEFI(replay)
		if got := claimsOn(boot, 11); len(failures) > 0 || len(got) == 0 || !bytes.Equal(got[len(got)-1].Contents, signer.Data) {
			t.Fatalf("a key both banks bind: claims %+v, failures %v", got, failures)
		}
		signer.Digests[tpm2.TPMAlgSHA384] = stageDigest(crypto.SHA384, 0xEE)
		firmware, boot, failures := appraiseUEFI(replay)
		if firmware != nil || boot != nil || !strings.Contains(joinStages(failures), place(11, 7)) {
			t.Fatalf("claims %v %v, failures %v; want none and the event named", firmware, boot, failures)
		}
	})
}

// twoBankReplay is PCBoot's replay in SHA-256, with SHA-384 digests beside.
// A digest in a bank this build cannot hash proves nothing: beside a matching
// quoted bank it refuses no event, and beside a differing one it admits none.
func TestUEFI_BankThatCannotBeHashedDecidesNothing(t *testing.T) {
	replay := twoBankReplay()
	variable := &replay.log.Events[at(t, appraisaltest.PCBoot(crypto.SHA256), 7, 0)]
	variable.Digests = map[tpm2.TPMAlgID][]byte{
		tpm2.TPMAlgSHA256: variable.Digests[tpm2.TPMAlgSHA256],
		tpm2.TPMAlgSM3256: stageDigest(crypto.SHA256, 0xEE),
	}
	if firmware, boot, failures := appraiseUEFI(replay); len(failures) > 0 || firmware == nil || boot == nil {
		t.Fatalf("a quoted bank that binds the data: claims %v %v, failures %v", firmware, boot, failures)
	}
	variable.Digests[tpm2.TPMAlgSHA256] = stageDigest(crypto.SHA256, 0xEE)
	firmware, boot, failures := appraiseUEFI(replay)
	if firmware != nil || boot != nil || !strings.Contains(joinStages(failures), place(7, 0)) {
		t.Fatalf("claims %v %v, failures %v; want none and the event named", firmware, boot, failures)
	}
}

func twoBankReplay() *bootReplay {
	other := appraisaltest.PCBoot(crypto.SHA384)
	replay := &bootReplay{log: &evidence.EventLog{}, bank: tpm2.TPMAlgSHA256, registers: map[int][]byte{}}
	for i, ev := range appraisaltest.PCBoot(crypto.SHA256) {
		replay.registers[int(ev.PCR)] = nil
		replay.log.Events = append(replay.log.Events, evidence.Event{
			PCR: int(ev.PCR), Type: ev.Type, Data: ev.Data,
			Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: ev.Digest, tpm2.TPMAlgSHA384: other[i].Digest},
		})
	}
	return replay
}

func TestUEFI_ImageEventTextIsNeverAClaim(t *testing.T) {
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		events := appraisaltest.PCBoot(hash)
		before := appraisePC(t, hash, events)
		const text = "a path the submitter chose"
		for _, p := range []struct {
			pcr uint32
			pos int
		}{{0, 1}, {2, 0}, {4, 2}, {9, 0}, {11, 1}} {
			events[at(t, events, p.pcr, p.pos)].Data = []byte(text)
		}
		after := appraisePC(t, hash, events)
		assertVerifiedBoot(t, after)
		was, err := json.Marshal([]StageList{before.UEFIFirmware, before.UEFIBoot})
		if err != nil {
			t.Fatal(err)
		}
		is, err := json.Marshal([]StageList{after.UEFIFirmware, after.UEFIBoot})
		if err != nil {
			t.Fatal(err)
		}
		if len(before.UEFIBoot) == 0 || !bytes.Equal(was, is) {
			t.Fatalf("the text of an image event changed the claims:\n%s\n%s", was, is)
		}
	})
}

func TestUEFI_RelabelledEventTypeMovesNoClaim(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pcr       uint32
		pos       int
		eventType uint32
	}{
		{"FirmwareBlobAsOptionROM", 0, 1, appraisaltest.EventEFIBootServicesDriver},
		{"FirmwareBlobAsSeparator", 0, 1, appraisaltest.EventSeparator},
		{"OptionROMAsFirstMeasurement", 2, 0, appraisaltest.EventSCRTMVersion},
		{"BootApplicationAsDriver", 4, 2, appraisaltest.EventEFIBootServicesDriver},
		{"VariableConfigurationAsAuthority", 7, 3, appraisaltest.EventEFIVariableAuthority},
		{"AuthorityAsVariableConfiguration", 7, 6, appraisaltest.EventEFIVariableConfig},
		{"SeparatorAsAction", 7, 5, appraisaltest.EventEFIAction},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachBank(t, func(t *testing.T, hash crypto.Hash) {
				events := appraisaltest.PCBoot(hash)
				events[at(t, events, tc.pcr, tc.pos)].Type = tc.eventType
				assertUEFIRefused(t, appraisePC(t, hash, events), place(tc.pcr, tc.pos), "event type")
			})
		})
	}
}

func TestUEFI_UnplacedImageEventIsUnclassified(t *testing.T) {
	eachBank(t, func(t *testing.T, hash crypto.Hash) {
		image := func(name string) appraisaltest.LogEvent {
			return appraisaltest.DescribedEvent(hash, 4, appraisaltest.EventEFIBootApplication, []byte(name), []byte("path"))
		}
		t.Run("TwoImages", func(t *testing.T) {
			events := append(appraisaltest.PCBoot(hash), image("another image"))
			result := appraisePC(t, hash, events)
			// The final registers are the signed ones: the baseline holds,
			// and the layer does not affirm.
			assertVerifiedBoot(t, result)
			assertUEFIClaims(t, "boot", hash, events, claimsOn(result.UEFIBoot, 4), []wantClaim{{pcr: 4, pos: 2}, {pcr: 4, pos: 3}})
			if result.UEFIBoot.Affirms() {
				t.Fatal("the boot layer affirms with an image no fact places")
			}
		})
		t.Run("NoUnifiedKernelImage", func(t *testing.T) {
			events := []appraisaltest.LogEvent{
				appraisaltest.DataEvent(hash, 4, appraisaltest.EventSeparator, make([]byte, 4)), image("a boot loader"),
			}
			result := appraisePC(t, hash, events)
			assertUEFIClaims(t, "boot", hash, events, result.UEFIBoot, []wantClaim{{pcr: 4, pos: 1}})
		})
	})
}

// A log with no separator and no unified kernel image is not a PC's: its
// results stay as they were.
func TestUEFI_OtherLogsMakeNoClaim(t *testing.T) {
	w := newHostWorld(t)
	eventLog, pcrs := bootLog(crypto.SHA256, genuineBoot)
	w.putFinals(t, "board", crypto.SHA256, pcrs)
	result := w.appraiseLog(t, crypto.SHA256, eventLog, pcrs, "board")
	assertVerifiedBoot(t, result)
	if result.UEFIFirmware != nil || result.UEFIBoot != nil {
		t.Fatalf("claims = %+v %+v, want none", result.UEFIFirmware, result.UEFIBoot)
	}
}

// An event a stage table names is not reported again as unclassified, and a
// register only the submitted launch log took out of the replay is.
func TestUEFI_StageTableAndHiddenRegisters(t *testing.T) {
	events := appraisaltest.PCBoot(crypto.SHA256)
	replay := twoBankReplay()
	extra := appraisaltest.DescribedEvent(crypto.SHA256, 4, appraisaltest.EventEFIBootApplication, []byte("second"), []byte("path"))
	replay.log.Events = append(replay.log.Events, evidence.Event{PCR: 4, Type: extra.Type, Data: extra.Data,
		Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: extra.Digest}})
	table := StageList{
		measuredClaim("loader", StageMeasured, 4, 2, "sha256", events[at(t, events, 4, 2)].Digest),
		measuredClaim("kernel", StageMeasured, 4, 3, "sha256", extra.Digest),
	}
	if _, boot, _ := appraiseUEFI(replay, table); !boot.Affirms() {
		t.Fatalf("boot = %+v, want the stage table's events left to it", boot)
	}
	delete(replay.registers, 7)
	replay.hidden = []int{7}
	firmware, _, failures := appraiseUEFI(replay)
	hidden := claimsOn(firmware, 7)
	if len(failures) > 0 || len(hidden) != 1 || hidden[0].Class != StageUnclassified || hidden[0].Position != nil {
		t.Fatalf("claims on the hidden register = %+v (%v), want one unclassified by register alone", hidden, failures)
	}
	if firmware, _, _ = appraiseUEFI(replay, StageList{{Class: StageUnlisted, Register: u32(7)}}); len(claimsOn(firmware, 7)) != 0 {
		t.Fatal("a register the stage table reports is reported twice")
	}
}

// A launch log that takes out of the replay every register that marks a log
// as a PC's leaves those registers reported. A log that is not a PC's stays
// without a claim, whatever other register is hidden.
func TestUEFI_HiddenMarkersAreReported(t *testing.T) {
	// board is a replay of one event on PCR 10, with hidden left out.
	board := func(hidden ...int) *bootReplay {
		event := appraisaltest.DataEvent(crypto.SHA256, 10, appraisaltest.EventIPL, []byte("other"))
		return &bootReplay{
			log: &evidence.EventLog{Events: []evidence.Event{{PCR: 10, Type: event.Type, Data: event.Data,
				Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: event.Digest}}}},
			bank: tpm2.TPMAlgSHA256, registers: map[int][]byte{10: nil}, hidden: hidden,
		}
	}
	assertHidden := func(t *testing.T, layer string, got StageList, pcrs ...uint32) {
		t.Helper()
		if len(got) != len(pcrs) || got.Affirms() {
			t.Fatalf("%s claims = %+v, want PCRs %v unclassified", layer, got, pcrs)
		}
		for i, pcr := range pcrs {
			if c := got[i]; c.Class != StageUnclassified || c.Register == nil || *c.Register != pcr || c.Position != nil || c.Digest != nil {
				t.Fatalf("%s claim %d = %+v, want PCR %d unclassified by register alone", layer, i, c, pcr)
			}
		}
	}
	t.Run("EveryClaimRegister", func(t *testing.T) {
		firmware, boot, failures := appraiseUEFI(board(0, 2, 4, 7, 9, 11, 12))
		if len(failures) > 0 {
			t.Fatalf("failures = %v, want none", failures)
		}
		assertHidden(t, "firmware", firmware, 0, 2, 7)
		assertHidden(t, "boot", boot, 4, 9, 11, 12)
	})
	// A replayed event of these registers is the boot layer's, so a hidden
	// one is too.
	t.Run("FirmwareRegistersWithNoFirmwareClaim", func(t *testing.T) {
		firmware, boot, failures := appraiseUEFI(board(1, 3, 5, 6))
		if len(failures) > 0 {
			t.Fatalf("failures = %v, want none", failures)
		}
		if firmware != nil {
			t.Fatalf("firmware claims = %+v, want none", firmware)
		}
		assertHidden(t, "boot", boot, 1, 3, 5, 6)
	})
	t.Run("OnlyTheUnifiedKernelImage", func(t *testing.T) {
		firmware, boot, _ := appraiseUEFI(board(11))
		assertHidden(t, "boot", boot, 11)
		if firmware != nil {
			t.Fatalf("firmware claims = %+v, want none", firmware)
		}
	})
	t.Run("AStageTableReportsThem", func(t *testing.T) {
		firmware, boot, _ := appraiseUEFI(board(0), StageList{{Class: StageUnlisted, Register: u32(0)}})
		if firmware != nil || boot != nil {
			t.Fatalf("claims = %+v %+v, want the register reported once", firmware, boot)
		}
	})
	t.Run("AnotherPlatform", func(t *testing.T) {
		for _, replay := range []*bootReplay{board(), board(int(launchPCR))} {
			firmware, boot, failures := appraiseUEFI(replay)
			if firmware != nil || boot != nil || failures != nil {
				t.Fatalf("hidden %v: claims %+v %+v, failures %v; want none", replay.hidden, firmware, boot, failures)
			}
		}
	})
}

// Past the bounds, events are unclassified and collapse by register: a log
// cannot grow the result without end, nor lose an event silently.
func TestUEFI_ClaimsAreBounded(t *testing.T) {
	replay := func(count int, value []byte) *bootReplay {
		events := []appraisaltest.LogEvent{}
		for range count {
			events = append(events, appraisaltest.DataEvent(crypto.SHA256, 7, appraisaltest.EventEFIVariableAuthority,
				appraisaltest.UEFIVariable(appraisaltest.EFIImageSecurityDatabase, "db", value)))
		}
		out := &bootReplay{log: &evidence.EventLog{}, bank: tpm2.TPMAlgSHA256, registers: map[int][]byte{7: nil}}
		for _, ev := range append([]appraisaltest.LogEvent{appraisaltest.DataEvent(crypto.SHA256, 7, appraisaltest.EventSeparator, make([]byte, 4))}, events...) {
			out.log.Events = append(out.log.Events, evidence.Event{PCR: 7, Type: ev.Type, Data: ev.Data,
				Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: ev.Digest}})
		}
		return out
	}
	t.Run("Count", func(t *testing.T) {
		firmware, _, failures := appraiseUEFI(replay(maxUEFIClaims+maxUnlistedStages+1, []byte("signer")))
		if len(failures) > 0 || len(firmware) != maxUEFIClaims+1 || firmware.Affirms() {
			t.Fatalf("%d claims, failures %v; want %d and one for the rest", len(firmware), failures, maxUEFIClaims)
		}
		if rest := firmware[maxUEFIClaims]; rest.Class != StageUnclassified || rest.Register == nil || *rest.Register != 7 || rest.Position != nil {
			t.Fatalf("the claim for the rest = %+v, want PCR 7 unclassified by register alone", rest)
		}
	})
	t.Run("Contents", func(t *testing.T) {
		firmware, _, _ := appraiseUEFI(replay(3, make([]byte, maxUEFIContents/2)))
		if len(firmware) != 3 || firmware[1].Class != StageMeasured || firmware[2].Class != StageUnclassified || firmware[2].Contents != nil {
			t.Fatalf("%d claims, want two measured and one unclassified", len(firmware))
		}
	})
}

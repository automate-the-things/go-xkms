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
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// bootStage is one event of a test boot: the stage it is, the layer the
// stage table puts it in, the register it extends and the byte its digest
// repeats. text is the text the event carries, when it is not the default,
// and eventType its event type, when it is not. bound makes the event's
// digest the digest of its text, as firmware measures a variable.
type bootStage struct {
	name      string
	layer     uint64
	pcr       uint32
	fill      byte
	text      string
	eventType uint32
	bound     bool
}

// digest is the digest of hash the stage's event carries.
func (s bootStage) digest(hash crypto.Hash) []byte {
	if !s.bound {
		return stageDigest(hash, s.fill)
	}
	h := hash.New()
	h.Write([]byte(s.text))
	return h.Sum(nil)
}

// genuineBoot is the boot the stage tables describe, in the order the
// firmware measures it: two stages extend PCR 0, one each PCR 4 and PCR 7.
var genuineBoot = []bootStage{
	{name: "boot-rom-loader", layer: 0, pcr: 0, fill: 0x01},
	{name: "trusted-firmware", layer: 0, pcr: 0, fill: 0x02},
	{name: "secure-boot-policy", layer: 0, pcr: 7, fill: 0x07},
	{name: "kernel", layer: 1, pcr: 4, fill: 0x04},
}

// stageDigest is the digest of hash an event filled with fill carries.
func stageDigest(hash crypto.Hash, fill byte) []byte {
	return bytes.Repeat([]byte{fill}, hash.Size())
}

// bootLog builds the event log of stages in one bank and the registers it
// leaves.
func bootLog(hash crypto.Hash, stages []bootStage) ([]byte, map[uint32][]byte) {
	events := make([]appraisaltest.LogEvent, len(stages))
	for i, stage := range stages {
		events[i] = appraisaltest.LogEvent{PCR: stage.pcr, Digest: stage.digest(hash), Data: []byte(stage.text), Type: stage.eventType}
	}
	return appraisaltest.BootEventLogBank(hash, events)
}

// stageEntries is the stage table of stages: each stage's position is its
// place among the stages extending the same register.
func stageEntries(banks []crypto.Hash, stages []bootStage) []appraisaltest.StageEntry {
	ordinals := map[uint32]uint64{}
	entries := make([]appraisaltest.StageEntry, len(stages))
	for i, stage := range stages {
		pcr := stage.pcr
		digests := map[crypto.Hash][]byte{}
		for _, hash := range banks {
			digests[hash] = stage.digest(hash)
		}
		entries[i] = appraisaltest.StageEntry{Stage: stage.name, Layer: stage.layer, PCR: &pcr, Ordinal: ordinals[pcr], Digests: digests}
		ordinals[pcr]++
	}
	return entries
}

// putStageTable stores, under name, the final registers of the genuine boot
// in every bank of banks and the stage table entries, signed by the
// endorsed reference signer.
func (w *verifierWorld) putStageTable(t *testing.T, name string, banks []crypto.Hash, entries []appraisaltest.StageEntry) {
	t.Helper()
	w.putStageTableOf(t, name, banks, genuineBoot, entries)
}

// putStageTableOf is putStageTable with the final registers of boot.
func (w *verifierWorld) putStageTableOf(t *testing.T, name string, banks []crypto.Hash, boot []bootStage, entries []appraisaltest.StageEntry) {
	t.Helper()
	var finals []appraisaltest.PCRDigest
	for _, hash := range banks {
		_, pcrs := bootLog(hash, boot)
		for idx, value := range pcrs {
			finals = append(finals, appraisaltest.PCRDigest{Index: idx, Hash: hash, Value: value})
		}
	}
	corim, err := appraisaltest.SignCoRIMStages(finals, entries, w.signerKey, []*x509.Certificate{w.signerCert})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: name, SignedCoRIM: corim}); err != nil {
		t.Fatalf("PutReferenceValues(%s): %v", name, err)
	}
}

// appraiseBoot quotes the registers a device's log leaves, in the bank of
// hash, and appraises the quote and the log against the reference values
// name.
func (w *verifierWorld) appraiseBoot(t *testing.T, hash crypto.Hash, stages []bootStage, name string) *AttestationResult {
	t.Helper()
	eventLog, pcrs := bootLog(hash, stages)
	return w.appraiseLog(t, hash, eventLog, pcrs, name)
}

// appraiseLog appraises a quote over pcrs in the bank of hash, with
// eventLog, against the reference values name.
func (w *verifierWorld) appraiseLog(t *testing.T, hash crypto.Hash, eventLog []byte, pcrs map[uint32][]byte, name string) *AttestationResult {
	t.Helper()
	nonce := []byte("boot-stage-nonce")
	quote, err := appraisaltest.SignQuoteBank(w.ak, hash, pcrs, nonce)
	if err != nil {
		t.Fatal(err)
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(),
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            nonce,
		PCRs:             pcrs,
		EventLog:         eventLog,
		ReferenceValues:  name,
	})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	return result
}

// checkOf returns the result's check called name.
func checkOf(t *testing.T, result *AttestationResult, name string) AppraisalCheck {
	t.Helper()
	for _, check := range result.Checks {
		if check.Name == name {
			return check
		}
	}
	t.Fatalf("result has no %s check: %+v", name, result.Checks)
	return AppraisalCheck{}
}

// withStage returns stages with the one called name replaced by
// replacement, or removed when replacement is nil.
func withStage(stages []bootStage, name string, replacement *bootStage) []bootStage {
	var out []bootStage
	for _, stage := range stages {
		if stage.name != name {
			out = append(out, stage)
		} else if replacement != nil {
			out = append(out, *replacement)
		}
	}
	return out
}

// assertVerifiedBoot fails unless the result is verified with the event
// log and the baseline passing.
func assertVerifiedBoot(t *testing.T, result *AttestationResult) {
	t.Helper()
	if !result.Verified {
		t.Fatalf("result = %+v, want verified", result.Checks)
	}
	for _, name := range []string{AppraisalCheckEventLog, AppraisalCheckBaseline} {
		if check := checkOf(t, result, name); check.Outcome != AppraisalPass {
			t.Fatalf("%s = %+v, want pass", name, check)
		}
	}
}

// assertUnaffirmedBoot fails unless the log and the stage table's events
// replayed and matched, yet the result is not verified: its baseline is
// absent, not forged, for a reason naming every one of names. A caller that
// admits on Verified alone must not admit a boot whose stages do not affirm.
func assertUnaffirmedBoot(t *testing.T, result *AttestationResult, names ...string) {
	t.Helper()
	if result.Verified || result.CryptographicFailure {
		t.Fatalf("result = %+v, want unverified without a cryptographic failure", result.Checks)
	}
	if check := checkOf(t, result, AppraisalCheckEventLog); check.Outcome != AppraisalPass {
		t.Fatalf("event log = %+v, want pass", check)
	}
	baseline := checkOf(t, result, AppraisalCheckBaseline)
	if baseline.Outcome != AppraisalAbsent || !strings.Contains(baseline.Reason, "does not affirm") {
		t.Fatalf("baseline = %+v, want absent: the stages do not affirm", baseline)
	}
	for _, name := range names {
		if !strings.Contains(baseline.Reason, name) {
			t.Fatalf("baseline reason %q does not name %q", baseline.Reason, name)
		}
	}
}

// assertStageRefused fails unless the log replayed and the baseline is
// forged for a reason naming every one of names.
func assertStageRefused(t *testing.T, result *AttestationResult, names ...string) {
	t.Helper()
	if result.Verified {
		t.Fatalf("result = %+v, want refused", result.Checks)
	}
	if check := checkOf(t, result, AppraisalCheckEventLog); check.Outcome != AppraisalPass {
		t.Fatalf("event log = %+v, want pass: the device's own log replays", check)
	}
	baseline := checkOf(t, result, AppraisalCheckBaseline)
	if baseline.Outcome != AppraisalForged {
		t.Fatalf("baseline = %+v, want forged", baseline)
	}
	for _, name := range names {
		if !strings.Contains(baseline.Reason, name) {
			t.Fatalf("baseline reason %q does not name %q", baseline.Reason, name)
		}
	}
}

var sha256Only = []crypto.Hash{crypto.SHA256}

// An event whose digest differs from the one the stage table signs is
// refused by the stage's name, though the device's log replays to its
// quote.
func TestComponents_AlteredEventIsForged(t *testing.T) {
	w := newHostWorld(t)
	w.putStageTable(t, "stages", sha256Only, stageEntries(sha256Only, genuineBoot))

	t.Run("GenuineBootIsJudged", func(t *testing.T) {
		assertVerifiedBoot(t, w.appraiseBoot(t, crypto.SHA256, genuineBoot, "stages"))
	})
	t.Run("AlteredStageIsNamed", func(t *testing.T) {
		altered := withStage(genuineBoot, "trusted-firmware", &bootStage{name: "trusted-firmware", pcr: 0, fill: 0xEE})
		assertStageRefused(t, w.appraiseBoot(t, crypto.SHA256, altered, "stages"), "trusted-firmware")
	})
}

// Two events of one register in the other order replay to a quote of their
// own, but neither sits at the position the stage table signs.
func TestComponents_SwappedEventsAreRefused(t *testing.T) {
	w := newHostWorld(t)
	w.putStageTable(t, "stages", sha256Only, stageEntries(sha256Only, genuineBoot))

	swapped := append([]bootStage{genuineBoot[1], genuineBoot[0]}, genuineBoot[2:]...)
	assertStageRefused(t, w.appraiseBoot(t, crypto.SHA256, swapped, "stages"), "boot-rom-loader", "trusted-firmware")
}

// A stage the table names and the log lacks is refused by its name; a
// table that names stages cannot be judged without a log at all.
func TestComponents_MissingEventIsNamed(t *testing.T) {
	w := newHostWorld(t)
	w.putStageTable(t, "stages", sha256Only, stageEntries(sha256Only, genuineBoot))

	t.Run("MissingStage", func(t *testing.T) {
		missing := withStage(genuineBoot, "trusted-firmware", nil)
		result := w.appraiseBoot(t, crypto.SHA256, missing, "stages")
		assertStageRefused(t, result, "trusted-firmware")
		if reason := checkOf(t, result, AppraisalCheckBaseline).Reason; !strings.Contains(reason, "missing") {
			t.Fatalf("baseline reason %q does not say the event is missing", reason)
		}
	})
	t.Run("NoEventLog", func(t *testing.T) {
		_, pcrs := bootLog(crypto.SHA256, genuineBoot)
		result := w.appraiseLog(t, crypto.SHA256, nil, pcrs, "stages")
		baseline := checkOf(t, result, AppraisalCheckBaseline)
		if result.Verified || baseline.Outcome != AppraisalAbsent || !strings.Contains(baseline.Reason, "event log") {
			t.Fatalf("baseline = %+v, want absent for want of an event log", baseline)
		}
		if result.CryptographicFailure {
			t.Fatalf("a missing event log is not a cryptographic failure: %+v", result.Checks)
		}
	})
	t.Run("NoEventLogAndWrongFinalValues", func(t *testing.T) {
		// The components cannot be judged without a log, but the signed
		// quote still proves a final PCR the table rejects: forged.
		altered := withStage(genuineBoot, "kernel", &bootStage{name: "kernel", layer: 1, pcr: 4, fill: 0xEE})
		_, pcrs := bootLog(crypto.SHA256, altered)
		result := w.appraiseLog(t, crypto.SHA256, nil, pcrs, "stages")
		baseline := checkOf(t, result, AppraisalCheckBaseline)
		if result.Verified || baseline.Outcome != AppraisalForged || !result.CryptographicFailure {
			t.Fatalf("baseline = %+v, cryptographic failure %v; want forged", baseline, result.CryptographicFailure)
		}
		if result.FirmwareStages != nil || result.BootStages != nil {
			t.Fatalf("a refused boot made stage claims: %+v %+v", result.FirmwareStages, result.BootStages)
		}
	})
}

// A StartupLocality event after an extend of PCR 0 would let the quote vouch
// only for the events after it: quote appraisal refuses the log as forged
// before any stage claim is made, so the hidden event is never measured.
func TestStages_LateStartupLocalityMakesNoClaim(t *testing.T) {
	w := newHostWorld(t)
	w.putStageTable(t, "stages", sha256Only, stageEntries(sha256Only, genuineBoot))

	locality := uint8(3)
	events := []appraisaltest.LogEvent{
		{PCR: 0, Digest: stageDigest(crypto.SHA256, 0x66), Data: []byte("hidden loader")},
		{StartupLocality: &locality},
	}
	for _, stage := range genuineBoot {
		events = append(events, appraisaltest.LogEvent{PCR: stage.pcr, Digest: stageDigest(crypto.SHA256, stage.fill), Data: []byte(stage.text)})
	}
	eventLog, pcrs := appraisaltest.BootEventLogBank(crypto.SHA256, events)
	result := w.appraiseLog(t, crypto.SHA256, eventLog, pcrs, "stages")

	check := checkOf(t, result, AppraisalCheckEventLog)
	if result.Verified || check.Outcome != AppraisalForged || !strings.Contains(check.Reason, "startup locality") {
		t.Fatalf("event log = %+v, want forged for a late startup locality", check)
	}
	if result.FirmwareStages != nil || result.BootStages != nil {
		t.Fatalf("a refused log made stage claims: %+v %+v", result.FirmwareStages, result.BootStages)
	}
}

// The component and final-value checks of one baseline are judged each on
// its own and joined: a proven mismatch in either is forged, with both
// reasons when both prove one.
func TestMergeBaseline(t *testing.T) {
	pass := AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalPass}
	absent := absentCheck(AppraisalCheckBaseline, "no log")
	forgedStage := AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalForged, Reason: "stage kernel"}
	forgedFinal := AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalForged, Reason: "PCR 4"}
	for _, tc := range []struct {
		name              string
		components, final AppraisalCheck
		want              AppraisalOutcome
		reasons           []string
	}{
		{"BothPass", pass, pass, AppraisalPass, nil},
		{"ComponentsAbsent", absent, pass, AppraisalAbsent, []string{"no log"}},
		{"ComponentsAbsentFinalForged", absent, forgedFinal, AppraisalForged, []string{"PCR 4"}},
		{"ComponentsForgedFinalPass", forgedStage, pass, AppraisalForged, []string{"stage kernel"}},
		{"BothForged", forgedStage, forgedFinal, AppraisalForged, []string{"stage kernel", "PCR 4"}},
		{"FinalAbsent", pass, absent, AppraisalAbsent, []string{"no log"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := mergeBaseline(tc.components, tc.final)
			if got.Outcome != tc.want || got.Name != AppraisalCheckBaseline {
				t.Fatalf("mergeBaseline = %+v, want %s", got, tc.want)
			}
			for _, reason := range tc.reasons {
				if !strings.Contains(got.Reason, reason) {
					t.Fatalf("reason %q does not hold %q", got.Reason, reason)
				}
			}
		})
	}
}

// A stored stage table whose entry the verifier cannot place (here an OID
// key, which upload refuses) is never skipped at appraisal: the baseline is
// absent, not passing.
func TestComponents_EntryItCannotPlaceIsNotSkipped(t *testing.T) {
	zero := uint64(0)
	manifest := &refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{{
		Environment: refvalue.Environment{Model: "rom", Layer: &zero, Index: &zero},
		Measurements: []refvalue.Measurement{{
			Key:     refvalue.MeasurementKey{Kind: refvalue.KeyKindOID, String: "1.2.3.4"},
			Digests: []refvalue.Digest{{Algorithm: 1, Value: stageDigest(crypto.SHA256, 0xB0)}},
		}},
	}}}
	replay := &bootReplay{log: &evidence.EventLog{}, bank: tpm2.TPMAlgSHA256, registers: map[int][]byte{}}
	if got := judgeComponents(manifest, crypto.SHA256, replay); got.Outcome != AppraisalAbsent || !strings.Contains(got.Reason, "neither a register") {
		t.Fatalf("judgeComponents = %+v, want absent naming the key", got)
	}
}

// A stored stage table is held to upload's digest rules in every bank at
// appraisal: one written past PutReferenceValues with valid SHA-256 entries
// and two SHA-384 digests for one measurement does not verify a SHA-256
// quote, though its SHA-256 entries match the log.
func TestComponents_StoredTableWithMalformedDigestInAnotherBank(t *testing.T) {
	whole := variableData(10, []byte{1})
	sum := sha256.Sum256(whole)
	replay := func() *bootReplay { return variableReplay(7, evEFIVariableDriverConfig, sum[:], whole) }
	valid := []refvalue.ReferenceValue{stageEntry("secure-boot", 7, 0, sum[:])}
	if got := judgeComponents(&refvalue.Manifest{ReferenceValues: valid}, crypto.SHA256, replay()); got.Outcome != AppraisalPass {
		t.Fatalf("judgeComponents of the well-formed table = %+v, want pass", got)
	}
	a, b := sha512.Sum384([]byte("a")), sha512.Sum384([]byte("b"))
	for name, extra := range map[string][]refvalue.Digest{
		"TwoOfOneHash": {{Algorithm: swid.Sha384, Value: a[:]}, {Algorithm: swid.Sha384, Value: b[:]}},
		"WrongLength":  {{Algorithm: swid.Sha384, Value: []byte{1, 2, 3}}},
	} {
		t.Run(name, func(t *testing.T) {
			entry := stageEntry("secure-boot", 7, 0, sum[:])
			entry.Measurements[0].Digests = append(entry.Measurements[0].Digests, extra...)
			manifest := &refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{entry}}
			if got := judgeComponents(manifest, crypto.SHA256, replay()); got.Outcome != AppraisalAbsent {
				t.Fatalf("judgeComponents = %+v, want absent: upload refuses this table", got)
			}
		})
	}
}

// A stage table carrying SHA-256 and SHA-384 digests judges a quote of
// either bank against that bank's digests.
func TestComponents_BothBanks(t *testing.T) {
	both := []crypto.Hash{crypto.SHA256, crypto.SHA384}
	w := newHostWorld(t)
	w.putStageTable(t, "stages", both, stageEntries(both, genuineBoot))

	altered := withStage(genuineBoot, "kernel", &bootStage{name: "kernel", layer: 1, pcr: 4, fill: 0xEE})
	for _, hash := range both {
		t.Run(hash.String(), func(t *testing.T) {
			assertVerifiedBoot(t, w.appraiseBoot(t, hash, genuineBoot, "stages"))
			assertStageRefused(t, w.appraiseBoot(t, hash, altered, "stages"), "kernel")
		})
	}

	t.Run("TableWithoutTheQuotedBank", func(t *testing.T) {
		w.putStageTable(t, "sha256-stages", sha256Only, stageEntries(sha256Only, genuineBoot))
		result := w.appraiseBoot(t, crypto.SHA384, genuineBoot, "sha256-stages")
		if baseline := checkOf(t, result, AppraisalCheckBaseline); result.Verified || baseline.Outcome != AppraisalAbsent {
			t.Fatalf("baseline = %+v, want absent: the table holds no SHA-384 values", baseline)
		}
	})
}

// A table that covers every stage in SHA-256 and only some in SHA-384 is
// judged in SHA-384 by the stages it covers: an event that differs from its
// signed SHA-384 digest is forged and named, though another stage has no
// SHA-384 digest and the final values admit the quoted registers.
func TestComponents_MissingDigestDoesNotHideMismatch(t *testing.T) {
	both := []crypto.Hash{crypto.SHA256, crypto.SHA384}
	w := newHostWorld(t)
	entries := stageEntries(both, genuineBoot)
	delete(entries[0].Digests, crypto.SHA384)
	altered := withStage(genuineBoot, "kernel", &bootStage{name: "kernel", layer: 1, pcr: 4, fill: 0xEE})
	w.putStageTableOf(t, "partial", both, altered, entries)

	result := w.appraiseBoot(t, crypto.SHA384, altered, "partial")
	assertStageRefused(t, result, "kernel")
	if !result.CryptographicFailure {
		t.Fatalf("result = %+v, want a cryptographic failure", result.Checks)
	}

	t.Run("UncoveredStageAloneIsAbsent", func(t *testing.T) {
		w.putStageTableOf(t, "partial-genuine", both, genuineBoot, entries)
		result := w.appraiseBoot(t, crypto.SHA384, genuineBoot, "partial-genuine")
		baseline := checkOf(t, result, AppraisalCheckBaseline)
		if result.Verified || baseline.Outcome != AppraisalAbsent || !strings.Contains(baseline.Reason, "boot-rom-loader") {
			t.Fatalf("baseline = %+v, want absent naming the uncovered stage", baseline)
		}
	})
}

// A stage with no digest in the quoted bank still has a signed register and
// position. A log that replays that register and ends before the position
// proves the event missing: forged and named, though the final values
// admit the quoted registers, never absent for want of a digest.
func TestComponents_MissingDigestDoesNotHideMissingEvent(t *testing.T) {
	both := []crypto.Hash{crypto.SHA256, crypto.SHA384}
	w := newHostWorld(t)
	entries := stageEntries(both, genuineBoot)
	delete(entries[1].Digests, crypto.SHA384)
	missing := withStage(genuineBoot, "trusted-firmware", nil)
	w.putStageTableOf(t, "partial-missing", both, missing, entries)

	result := w.appraiseBoot(t, crypto.SHA384, missing, "partial-missing")
	assertStageRefused(t, result, `stage "trusted-firmware" (PCR 0 event 1) is missing from the event log`)
	if !result.CryptographicFailure {
		t.Fatalf("result = %+v, want a cryptographic failure", result.Checks)
	}
}

// u32 returns a pointer to v.
func u32(v uint32) *uint32 { return &v }

// measuredStage is the claim a stage of the boot makes once its event
// matches the table: measured, at its register and position, with the
// digest the log holds.
func measuredStage(hash crypto.Hash, stage bootStage, position uint32) StageClaim {
	return StageClaim{
		Stage: stage.name, Class: StageMeasured, Register: u32(stage.pcr), Position: u32(position),
		Algorithm: stageAlgorithm(hash), Digest: stage.digest(hash),
	}
}

// assertStages fails unless got holds want, in order.
func assertStages(t *testing.T, layer string, got, want StageList) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s stages = %+v, want %+v", layer, got, want)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.Stage != w.Stage || g.Class != w.Class || g.Algorithm != w.Algorithm || g.Report != w.Report ||
			!bytes.Equal(g.Digest, w.Digest) || !sameU32(g.Register, w.Register) || !sameU32(g.Position, w.Position) {
			t.Fatalf("%s stage %d = %+v, want %+v", layer, i, g, w)
		}
	}
}

func sameU32(a, b *uint32) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

// stageAlgorithm is the name a stage claim gives the bank of hash.
func stageAlgorithm(hash crypto.Hash) string {
	if hash == crypto.SHA384 {
		return "sha384"
	}
	return "sha256"
}

// Every stage the table names makes one claim, in the layer the table puts
// it in, once the quote, the replay and the baseline pass. A document
// without a stage table, and a boot whose stage is altered, make none.
func TestStages_OneClaimPerStage(t *testing.T) {
	both := []crypto.Hash{crypto.SHA256, crypto.SHA384}
	w := newHostWorld(t)
	w.putStageTable(t, "stages", both, stageEntries(both, genuineBoot))
	w.putStageTable(t, "registers-only", both, nil)

	for _, hash := range both {
		t.Run(hash.String(), func(t *testing.T) {
			result := w.appraiseBoot(t, hash, genuineBoot, "stages")
			assertVerifiedBoot(t, result)
			assertStages(t, "firmware", result.FirmwareStages, StageList{
				measuredStage(hash, genuineBoot[0], 0),
				measuredStage(hash, genuineBoot[1], 1),
				measuredStage(hash, genuineBoot[2], 0),
			})
			assertStages(t, "boot", result.BootStages, StageList{measuredStage(hash, genuineBoot[3], 0)})
			if !result.FirmwareStages.Affirms() || !result.BootStages.Affirms() {
				t.Fatalf("stages of a boot the table names in full do not affirm: %+v %+v", result.FirmwareStages, result.BootStages)
			}
		})
	}
	t.Run("RegistersOnly", func(t *testing.T) {
		result := w.appraiseBoot(t, crypto.SHA256, genuineBoot, "registers-only")
		assertVerifiedBoot(t, result)
		if result.FirmwareStages != nil || result.BootStages != nil {
			t.Fatalf("a document without a stage table made stage claims: %+v %+v", result.FirmwareStages, result.BootStages)
		}
	})
	t.Run("AlteredStageMakesNoClaim", func(t *testing.T) {
		altered := withStage(genuineBoot, "kernel", &bootStage{name: "kernel", layer: 1, pcr: 4, fill: 0xEE})
		result := w.appraiseBoot(t, crypto.SHA256, altered, "stages")
		assertStageRefused(t, result, "kernel")
		if result.FirmwareStages != nil || result.BootStages != nil {
			t.Fatalf("a refused boot made stage claims: %+v %+v", result.FirmwareStages, result.BootStages)
		}
	})
}

// An event no entry names, in a boot whose registers the document still
// signs, is reported by its register and position, never by a stage name,
// and its layer does not affirm. That is a different answer from an
// altered stage, which refuses the boot by the stage's name.
func TestStages_UnlistedEventDoesNotAffirm(t *testing.T) {
	unexpected := bootStage{name: "unexpected", pcr: 0, fill: 0x0E}
	boot := append(append([]bootStage{}, genuineBoot[:2]...), append([]bootStage{unexpected}, genuineBoot[2:]...)...)
	w := newHostWorld(t)
	w.putStageTableOf(t, "stages", sha256Only, boot, stageEntries(sha256Only, genuineBoot))

	result := w.appraiseBoot(t, crypto.SHA256, boot, "stages")
	assertUnaffirmedBoot(t, result, "PCR 0 event 2 is unlisted")
	assertStages(t, "firmware", result.FirmwareStages, StageList{
		measuredStage(crypto.SHA256, genuineBoot[0], 0),
		measuredStage(crypto.SHA256, genuineBoot[1], 1),
		{Class: StageUnlisted, Register: u32(0), Position: u32(2), Algorithm: "sha256", Digest: stageDigest(crypto.SHA256, unexpected.fill)},
		measuredStage(crypto.SHA256, genuineBoot[2], 0),
	})
	if result.FirmwareStages.Affirms() {
		t.Fatalf("firmware stages with an unlisted event affirm: %+v", result.FirmwareStages)
	}
	if !result.BootStages.Affirms() {
		t.Fatalf("boot stages affirm no more for an unlisted firmware event: %+v", result.BootStages)
	}

	t.Run("AlteredIsAnotherAnswer", func(t *testing.T) {
		altered := withStage(boot, "trusted-firmware", &bootStage{name: "trusted-firmware", pcr: 0, fill: 0xEE})
		result := w.appraiseBoot(t, crypto.SHA256, altered, "stages")
		assertStageRefused(t, result, "trusted-firmware")
		if reason := checkOf(t, result, AppraisalCheckBaseline).Reason; strings.Contains(reason, "event 2") {
			t.Fatalf("altered stage reported with the unlisted event: %q", reason)
		}
	})
}

// A stage only the hardware root vouches for is an entry with no register.
// It is never measured, and a passing AK chain alone (every quote that
// reaches the stages has one) binds no boot stage to the device: the stage
// is absent, with no digest, and its layer does not affirm.
func TestStages_CoveredByReportIsNeverMeasured(t *testing.T) {
	rom := appraisaltest.StageEntry{Stage: "boot-rom", Layer: 0, Digests: map[crypto.Hash][]byte{crypto.SHA256: stageDigest(crypto.SHA256, 0xB0)}}
	w := newHostWorld(t)
	w.putStageTable(t, "stages", sha256Only, append([]appraisaltest.StageEntry{rom}, stageEntries(sha256Only, genuineBoot)...))

	result := w.appraiseBoot(t, crypto.SHA256, genuineBoot, "stages")
	assertUnaffirmedBoot(t, result, `stage "boot-rom" is absent`)
	if check := checkOf(t, result, AppraisalCheckAKCertificate); check.Outcome != AppraisalPass {
		t.Fatalf("ak certificate = %+v, want pass: the AK chain alone must not endorse", check)
	}
	if result.FirmwareStages.Affirms() {
		t.Fatalf("firmware stages affirm with a stage no report binds: %+v", result.FirmwareStages)
	}
	assertStages(t, "firmware", result.FirmwareStages, StageList{
		{Stage: "boot-rom", Class: StageAbsent},
		measuredStage(crypto.SHA256, genuineBoot[0], 0),
		measuredStage(crypto.SHA256, genuineBoot[1], 1),
		measuredStage(crypto.SHA256, genuineBoot[2], 0),
	})

	t.Run("NoVerifiedReport", func(t *testing.T) {
		zero := uint64(0)
		manifest := &refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{{
			Environment:  refvalue.Environment{Model: "boot-rom", Layer: &zero, Index: &zero},
			Measurements: []refvalue.Measurement{{Digests: []refvalue.Digest{{Algorithm: 1, Value: stageDigest(crypto.SHA256, 0xB0)}}}},
		}}}
		replay := &bootReplay{log: &evidence.EventLog{}, bank: tpm2.TPMAlgSHA256, registers: map[int][]byte{}}
		firmware, boot := judgeStages(manifest, crypto.SHA256, replay)
		assertStages(t, "firmware", firmware, StageList{{Stage: "boot-rom", Class: StageAbsent}})
		if boot != nil || firmware.Affirms() {
			t.Fatalf("stages = %+v %+v, want an absent firmware stage that does not affirm", firmware, boot)
		}
	})
}

// The text an event carries proves nothing, so it never decides which
// stage the event is: events whose text names other stages make the same
// claims, and an unlisted event whose text names a stage is still unlisted.
func TestStages_TextOfTheEventIsIgnored(t *testing.T) {
	w := newHostWorld(t)
	w.putStageTable(t, "stages", sha256Only, stageEntries(sha256Only, genuineBoot))
	want := StageList{
		measuredStage(crypto.SHA256, genuineBoot[0], 0),
		measuredStage(crypto.SHA256, genuineBoot[1], 1),
		measuredStage(crypto.SHA256, genuineBoot[2], 0),
	}

	t.Run("MisleadingText", func(t *testing.T) {
		misled := append([]bootStage{}, genuineBoot...)
		for i := range misled {
			misled[i].text = genuineBoot[len(genuineBoot)-1-i].name
		}
		result := w.appraiseBoot(t, crypto.SHA256, misled, "stages")
		assertVerifiedBoot(t, result)
		assertStages(t, "firmware", result.FirmwareStages, want)
	})
	t.Run("UnlistedEventNamingAStage", func(t *testing.T) {
		impostor := bootStage{name: "impostor", pcr: 7, fill: 0x7E, text: "secure-boot-policy"}
		boot := append(append([]bootStage{}, genuineBoot...), impostor)
		w.putStageTableOf(t, "impostor", sha256Only, boot, stageEntries(sha256Only, genuineBoot))
		result := w.appraiseBoot(t, crypto.SHA256, boot, "impostor")
		assertUnaffirmedBoot(t, result, "PCR 7 event 1 is unlisted")
		assertStages(t, "firmware", result.FirmwareStages, append(want,
			StageClaim{Class: StageUnlisted, Register: u32(7), Position: u32(1), Algorithm: "sha256", Digest: stageDigest(crypto.SHA256, impostor.fill)}))
	})
}

// The quote and the replay do not prove an event's type: a stage is placed
// by its register and position alone, so relabelling an event changes no
// stage claim. A type the event cannot carry (a variable type on data that
// is no variable, or EV_NO_ACTION on an extended event) is refused with no
// claim at all, never with the event's claim changed or moved.
func TestStages_EventTypeIsNeverRead(t *testing.T) {
	const (
		evSeparator       uint32 = 0x00000004
		evSCRTMVersion    uint32 = 0x00000008
		evIPL             uint32 = 0x0000000D
		evBootApplication uint32 = 0x80000003
		evBootDriver      uint32 = 0x80000004
		evFirmwareBlob    uint32 = 0x80000008
		evUnknown         uint32 = 0x12345678
	)
	both := []crypto.Hash{crypto.SHA256, crypto.SHA384}
	plainTypes := []uint32{evSeparator, evSCRTMVersion, evIPL, evBootApplication, evBootDriver, evFirmwareBlob, evUnknown}
	variableTypes := []uint32{evEFIVariableDriverConfig, evEFIVariableBoot, evEFIVariableBoot2, evEFIVariableAuthority}

	// The Secure Boot policy is a variable whose digest covers its data, and
	// the last event of PCR 4 is one the stage table does not name.
	boot := append([]bootStage{}, genuineBoot...)
	const variable = 2
	boot[variable].text, boot[variable].bound = string(globalVariableData("SecureBoot", []byte{1})), true
	listed := boot
	boot = append(append([]bootStage{}, boot...), bootStage{pcr: 4, fill: 0x44})

	w := newHostWorld(t)
	w.putStageTableOf(t, "stages", both, boot, stageEntries(both, listed))
	relabelled := func(i int, eventType uint32) []bootStage {
		out := append([]bootStage{}, boot...)
		out[i].eventType = eventType
		return out
	}

	for _, hash := range both {
		t.Run(hash.String(), func(t *testing.T) {
			firmware := StageList{measuredStage(hash, boot[0], 0), measuredStage(hash, boot[1], 1), measuredStage(hash, boot[variable], 0)}
			unlisted := measuredStage(hash, boot[4], 1)
			unlisted.Class = StageUnlisted
			bootLayer := StageList{measuredStage(hash, boot[3], 0), unlisted}

			for i := range boot {
				types := plainTypes
				if i == variable {
					types = append(append([]uint32{}, plainTypes...), variableTypes...)
				}
				for _, eventType := range types {
					result := w.appraiseBoot(t, hash, relabelled(i, eventType), "stages")
					assertUnaffirmedBoot(t, result, "PCR 4 event 1 is unlisted")
					assertStages(t, "firmware", result.FirmwareStages, firmware)
					assertStages(t, "boot", result.BootStages, bootLayer)
				}
			}
			for i := range boot {
				if i == variable {
					continue
				}
				for _, eventType := range variableTypes {
					result := w.appraiseBoot(t, hash, relabelled(i, eventType), "stages")
					assertStageRefused(t, result, "does not parse")
					if result.FirmwareStages != nil || result.BootStages != nil {
						t.Fatalf("event %d as type %#x made stage claims: %+v %+v", i, eventType, result.FirmwareStages, result.BootStages)
					}
				}
			}
			for i := range boot {
				result := w.appraiseBoot(t, hash, relabelled(i, evidence.EventNoAction), "stages")
				if check := checkOf(t, result, AppraisalCheckEventLog); result.Verified || check.Outcome != AppraisalForged {
					t.Fatalf("event %d as EV_NO_ACTION: event log = %+v, want forged", i, check)
				}
				if result.FirmwareStages != nil || result.BootStages != nil {
					t.Fatalf("event %d as EV_NO_ACTION made stage claims: %+v %+v", i, result.FirmwareStages, result.BootStages)
				}
			}
		})
	}
}

// A register the quote lacks leaves the final values absent, but a register
// it does prove wrong is forged first: a missing PCR never hides a proven
// mismatch, whether the set differs or a launch register is unquoted.
func TestFinalValues_MissingPCRDoesNotHideMismatch(t *testing.T) {
	good := stageDigest(crypto.SHA256, 0x07)
	wrong := stageDigest(crypto.SHA256, 0xEE)
	reference := map[int][][]byte{0: {stageDigest(crypto.SHA256, 0x01)}, 4: {stageDigest(crypto.SHA256, 0x04)}, 7: {good}}
	proven := map[int][]byte{0: wrong, 7: good}

	check, divergences := comparePCRs(proven, reference, true)
	if check.Outcome != AppraisalForged || len(divergences) != 1 || divergences[0].Index != 0 {
		t.Fatalf("comparePCRs = %+v, %+v; want forged on PCR 0", check, divergences)
	}
	// A register-only baseline is judged as before stage tables: a quote
	// that lacks a register the reference names is absent, not forged.
	if check, _ := comparePCRBaseline(proven, reference); check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "does not equal") {
		t.Fatalf("comparePCRBaseline = %+v, want absent for the incomplete quote", check)
	}
	proven[0] = reference[0][0]
	if check, _ := comparePCRs(proven, reference, true); check.Outcome != AppraisalAbsent {
		t.Fatalf("comparePCRs without a mismatch = %+v, want absent for the missing PCR 4", check)
	}

	t.Run("UnquotedLaunchRegister", func(t *testing.T) {
		_, finals := bootLog(crypto.SHA256, genuineBoot)
		record := &refvalue.Manifest{}
		for idx, value := range finals {
			record.ReferenceValues = append(record.ReferenceValues, refvalue.ReferenceValue{Measurements: []refvalue.Measurement{{
				Key:     refvalue.MeasurementKey{Kind: refvalue.KeyKindUint, Uint: uint64(idx), String: strconv.Itoa(int(idx))},
				Digests: []refvalue.Digest{{Algorithm: 1, Value: value}},
			}}})
		}
		altered := withStage(genuineBoot, "kernel", &bootStage{name: "kernel", layer: 1, pcr: 4, fill: 0xEE})
		_, pcrs := bootLog(crypto.SHA256, altered)
		quoted := make(map[int][]byte, len(pcrs))
		for idx, value := range pcrs {
			quoted[int(idx)] = value
		}
		exclude := judgedRegisters{launch: map[int]bool{10: true}}
		check, _ := compareFinalValues(record, crypto.SHA256, quoted, &HostEvidence{}, exclude, true)
		if check.Outcome != AppraisalForged || !strings.Contains(check.Reason, "[4]") {
			t.Fatalf("compareFinalValues = %+v, want forged on PCR 4 though launch PCR 10 is unquoted", check)
		}
		if check, _ := compareFinalValues(record, crypto.SHA256, quoted, &HostEvidence{}, exclude, false); check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "launch PCR 10") {
			t.Fatalf("compareFinalValues of a register-only baseline = %+v, want absent for the unquoted launch PCR 10, as before stage tables", check)
		}
		_, pcrs = bootLog(crypto.SHA256, genuineBoot)
		for idx, value := range pcrs {
			quoted[int(idx)] = value
		}
		if check, _ := compareFinalValues(record, crypto.SHA256, quoted, &HostEvidence{}, exclude, true); check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, "launch PCR 10") {
			t.Fatalf("compareFinalValues = %+v, want absent for the unquoted launch PCR 10", check)
		}
	})
	t.Run("StageTableWithoutLogOrOnePCR", func(t *testing.T) {
		w := newHostWorld(t)
		w.putStageTable(t, "stages", sha256Only, stageEntries(sha256Only, genuineBoot))
		altered := withStage(genuineBoot, "kernel", &bootStage{name: "kernel", layer: 1, pcr: 4, fill: 0xEE})
		_, pcrs := bootLog(crypto.SHA256, altered)
		delete(pcrs, 7)
		result := w.appraiseLog(t, crypto.SHA256, nil, pcrs, "stages")
		if baseline := checkOf(t, result, AppraisalCheckBaseline); result.Verified || baseline.Outcome != AppraisalForged {
			t.Fatalf("baseline = %+v, want forged: the quote proves PCR 4 wrong though it lacks PCR 7", baseline)
		}
	})
}

// A register the submitted launch log alone calls a launch register is left
// out of the boot replay. Its boot events were never proven, so the stage
// list reports it unlisted and the firmware layer does not affirm; a
// register the Appraiser configures is left to the launch-log check.
func TestStages_SubmittedLaunchRegisterIsNotDropped(t *testing.T) {
	raw, pcrs := bootLog(crypto.SHA256, genuineBoot)
	log, err := evidence.ParseEventLog(raw)
	if err != nil {
		t.Fatal(err)
	}
	proven := map[int][]byte{}
	for idx, value := range pcrs {
		proven[int(idx)] = value
	}
	if got := undeclaredLaunchRegisters(proven, []uint32{4, 10}, []uint32{10}); !slices.Equal(got, []int{4}) {
		t.Fatalf("undeclaredLaunchRegisters = %v, want [4]", got)
	}
	if got := undeclaredLaunchRegisters(proven, []uint32{4}, []uint32{4}); got != nil {
		t.Fatalf("undeclaredLaunchRegisters with PCR 4 configured = %v, want none", got)
	}
	// A quoted register the boot log records no event for is still hidden:
	// the submitter wrote the log, and one that drops a register's events
	// must not drop the register from the verdict.
	proven[10] = stageDigest(crypto.SHA256, 0x0A)
	if got := undeclaredLaunchRegisters(proven, []uint32{10}, nil); !slices.Equal(got, []int{10}) {
		t.Fatalf("undeclaredLaunchRegisters for a register with no boot event = %v, want [10]", got)
	}

	zero := uint64(0)
	var rvs []refvalue.ReferenceValue
	ordinals := map[uint32]uint64{}
	for _, stage := range genuineBoot[:3] {
		ordinal := ordinals[stage.pcr]
		ordinals[stage.pcr]++
		rvs = append(rvs, refvalue.ReferenceValue{
			Environment: refvalue.Environment{Model: stage.name, Layer: &zero, Index: &ordinal},
			Measurements: []refvalue.Measurement{{
				Key:     refvalue.MeasurementKey{Kind: refvalue.KeyKindUint, Uint: uint64(stage.pcr), String: strconv.Itoa(int(stage.pcr))},
				Digests: []refvalue.Digest{{Algorithm: 1, Value: stageDigest(crypto.SHA256, stage.fill)}},
			}},
		})
	}
	manifest := &refvalue.Manifest{ReferenceValues: rvs}
	registers := map[int][]byte{0: proven[0], 7: proven[7]}
	replay := &bootReplay{log: log, bank: tpm2.TPMAlgSHA256, registers: registers}
	if firmware, _ := judgeStages(manifest, crypto.SHA256, replay); !firmware.Affirms() {
		t.Fatalf("firmware stages = %+v, want affirming before the hidden register is known", firmware)
	}
	replay.hidden = undeclaredLaunchRegisters(proven, []uint32{4}, nil)
	firmware, _ := judgeStages(manifest, crypto.SHA256, replay)
	if firmware.Affirms() {
		t.Fatalf("firmware stages = %+v, affirm with PCR 4's boot events unreplayed", firmware)
	}
	i := slices.IndexFunc(firmware, func(c StageClaim) bool { return c.Register != nil && *c.Register == 4 })
	if i < 0 || firmware[i].Class != StageUnlisted || firmware[i].Position != nil || firmware[i].Digest != nil {
		t.Fatalf("firmware stages = %+v, want PCR 4 unlisted by register alone", firmware)
	}
}

// A launch log submitted with a quote takes its register out of the boot
// replay; through AppraiseQuote, that register is an unlisted firmware
// claim by register alone, the baseline is absent and the result is not
// verified.
func TestAppraiseQuote_SubmittedLaunchRegisterIsUnlisted(t *testing.T) {
	w := newHostWorld(t)
	raw, pcrs := bootLog(crypto.SHA256, genuineBoot)
	launchLog, launched := realLaunchLog(t)
	pcrs[launchPCR] = launched
	var finals []appraisaltest.PCRDigest
	for idx, value := range pcrs {
		finals = append(finals, appraisaltest.PCRDigest{Index: idx, Hash: crypto.SHA256, Value: value})
	}
	corim, err := appraisaltest.SignCoRIMStages(finals, stageEntries(sha256Only, genuineBoot), w.signerKey, []*x509.Certificate{w.signerCert})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "stages", SignedCoRIM: corim}); err != nil {
		t.Fatalf("PutReferenceValues: %v", err)
	}
	req := launchQuoteRequest(w.hostEvidence(t, pcrs, "stages"), launchLog)
	req.EventLog = raw
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if result.Verified {
		t.Fatalf("result verified with PCR %d's boot events left out by the submitted launch log: %+v", launchPCR, result.Checks)
	}
	if baseline := checkOf(t, result, AppraisalCheckBaseline); baseline.Outcome != AppraisalAbsent {
		t.Fatalf("baseline = %+v, want absent", baseline)
	}
	i := slices.IndexFunc(result.FirmwareStages, func(c StageClaim) bool { return c.Register != nil && *c.Register == launchPCR })
	if i < 0 {
		t.Fatalf("firmware stages = %+v, want PCR %d unlisted", result.FirmwareStages, launchPCR)
	}
	if c := result.FirmwareStages[i]; c.Class != StageUnlisted || c.Stage != "" || c.Position != nil || c.Digest != nil {
		t.Fatalf("firmware stage %+v, want PCR %d unlisted by register alone", c, launchPCR)
	}
}

// A launch register a trusted caller names to AppraiseHost is judged by the
// reference values' final value, as before stage tables: only a register
// the submitted launch log alone calls a launch register hides its boot
// events. A boot whose stages and final values match is verified.
func TestStages_CallerLaunchRegisterIsNotHidden(t *testing.T) {
	w := newHostWorld(t)
	raw, pcrs := bootLog(crypto.SHA256, genuineBoot)
	pcrs[launchPCR] = appraisaltest.ExtendSHA256(make([]byte, sha256.Size), stageDigest(crypto.SHA256, 0x16))
	var finals []appraisaltest.PCRDigest
	for idx, value := range pcrs {
		finals = append(finals, appraisaltest.PCRDigest{Index: idx, Hash: crypto.SHA256, Value: value})
	}
	corim, err := appraisaltest.SignCoRIMStages(finals, stageEntries(sha256Only, genuineBoot), w.signerKey, []*x509.Certificate{w.signerCert})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "stages", SignedCoRIM: corim}); err != nil {
		t.Fatalf("PutReferenceValues: %v", err)
	}
	ev := w.hostEvidence(t, pcrs, "stages")
	ev.EventLog = raw
	ev.LaunchPCRs = []uint32{launchPCR}
	appraisal, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
	if err != nil {
		t.Fatalf("AppraiseHost: %v", err)
	}
	if !appraisal.Verified || len(appraisal.Failures) != 0 {
		t.Fatalf("appraisal = %+v, want verified: PCR %d is a launch register the caller names", appraisal, launchPCR)
	}
}

// stageEntry is one stage table entry on register pcr at position pos with
// a SHA-256 digest.
func stageEntry(name string, pcr uint64, pos uint64, digest []byte) refvalue.ReferenceValue {
	zero := uint64(0)
	return refvalue.ReferenceValue{
		Environment: refvalue.Environment{Model: name, Layer: &zero, Index: &pos},
		Measurements: []refvalue.Measurement{{
			Key:     refvalue.MeasurementKey{Kind: refvalue.KeyKindUint, Uint: pcr, String: strconv.FormatUint(pcr, 10)},
			Digests: []refvalue.Digest{{Algorithm: 1, Value: digest}},
		}},
	}
}

// variableData builds a UEFI_VARIABLE_DATA with a name of nameChars UTF-16
// characters and the given data.
func variableData(nameChars int, data []byte) []byte {
	out := make([]byte, 32, 32+2*nameChars+len(data))
	binary.LittleEndian.PutUint64(out[16:24], uint64(nameChars))
	binary.LittleEndian.PutUint64(out[24:32], uint64(len(data)))
	out = append(out, make([]byte, 2*nameChars)...)
	return append(out, data...)
}

func TestComponents_MalformedVariableEventMakesNoClaim(t *testing.T) {
	whole := variableData(10, []byte{1})
	sum := sha256.Sum256(whole)
	digest := sum[:]
	components := []refvalue.Component{{PCR: 7, Ordinal: 0, Digest: digest, Stage: "secure-boot"}}
	replayOf := func(data []byte) *bootReplay {
		return variableReplay(7, evEFIVariableDriverConfig, digest, data)
	}
	if got := compareComponents(components, replayOf(whole)); got.Outcome != AppraisalPass {
		t.Fatalf("compareComponents of a well-formed variable = %+v, want pass", got)
	}
	for name, data := range map[string][]byte{
		"Short":    whole[:20],
		"Trailing": append(bytes.Clone(whole), 0),
		"NoName":   variableData(0, []byte{1}),
		"Truncate": whole[:len(whole)-1],
	} {
		t.Run(name, func(t *testing.T) {
			got := compareComponents(components, replayOf(data))
			if got.Outcome != AppraisalForged || !strings.Contains(got.Reason, "PCR 7 event 0 does not parse") {
				t.Fatalf("compareComponents = %+v, want forged naming the variable event", got)
			}
		})
	}
}

// variableReplay is a replay of one EFI variable event of eventType on
// register pcr, recorded with digest.
func variableReplay(pcr int, eventType uint32, digest, data []byte) *bootReplay {
	log := &evidence.EventLog{Events: []evidence.Event{{
		PCR: pcr, Type: eventType, Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: digest}, Data: data,
	}}}
	return &bootReplay{log: log, bank: tpm2.TPMAlgSHA256, registers: map[int][]byte{pcr: {}}}
}

// A well-formed variable event whose data its recorded digest does not
// bind is not the variable that was measured: the replay proves the digest
// only. It fails the baseline by register and position, like one that does
// not parse. Only a boot option variable may bind its data alone (see
// TestComponents_VariableCheckKeysOnTheVariable); this one is not.
func TestComponents_VariableDataMustMatchItsDigest(t *testing.T) {
	whole := variableData(10, []byte{1, 2, 3})
	wholeSum, dataSum := sha256.Sum256(whole), sha256.Sum256([]byte{1, 2, 3})
	other := sha256.Sum256(variableData(10, []byte{9}))
	for name, tc := range map[string]struct {
		eventType uint32
		digest    []byte
		pass      bool
	}{
		"DriverConfigWhole":    {evEFIVariableDriverConfig, wholeSum[:], true},
		"AuthorityWhole":       {evEFIVariableAuthority, wholeSum[:], true},
		"Boot2Whole":           {evEFIVariableBoot2, wholeSum[:], true},
		"BootWhole":            {evEFIVariableBoot, wholeSum[:], true},
		"BootDataOnly":         {evEFIVariableBoot, dataSum[:], false},
		"DriverConfigOther":    {evEFIVariableDriverConfig, other[:], false},
		"DriverConfigDataOnly": {evEFIVariableDriverConfig, dataSum[:], false},
		"Boot2DataOnly":        {evEFIVariableBoot2, dataSum[:], false},
		"BootOther":            {evEFIVariableBoot, other[:], false},
	} {
		t.Run(name, func(t *testing.T) {
			components := []refvalue.Component{{PCR: 7, Ordinal: 0, Digest: tc.digest, Stage: "secure-boot"}}
			got := compareComponents(components, variableReplay(7, tc.eventType, tc.digest, whole))
			if tc.pass {
				if got.Outcome != AppraisalPass {
					t.Fatalf("compareComponents = %+v, want pass", got)
				}
				return
			}
			if got.Outcome != AppraisalForged || !strings.Contains(got.Reason, "PCR 7 event 0 does not match its recorded digest") {
				t.Fatalf("compareComponents = %+v, want forged naming the variable event", got)
			}
		})
	}
}

// globalVariableData builds a UEFI_VARIABLE_DATA of the EFI global variable
// name with the given data.
func globalVariableData(name string, data []byte) []byte {
	out := variableData(len(name), data)
	copy(out, []byte{0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C})
	for i, c := range name {
		binary.LittleEndian.PutUint16(out[32+2*i:], uint16(c))
	}
	return out
}

// Whether an event is an EFI variable, and which digest binds it, is read
// from the variable, never from the event type the caller submitted: the
// replay authenticates the digest, not the type. A variable sent as another
// type is still bound to its digest, and only BootOrder or Boot#### of the
// EFI global variable GUID, in PCR 1, may bind its data alone, whatever its
// type.
func TestComponents_VariableCheckKeysOnTheVariable(t *testing.T) {
	const evIPL uint32 = 0x0000000D
	payload := []byte{1, 2, 3}
	dataSum := sha256.Sum256(payload)
	plain := variableData(10, payload)
	plainSum := sha256.Sum256(plain)
	optionSum := sha256.Sum256(globalVariableData("Boot0001", payload))
	other := sha256.Sum256(variableData(10, []byte{9}))
	for name, tc := range map[string]struct {
		pcr       int
		eventType uint32
		data      []byte
		digest    []byte
		pass      bool
	}{
		"RelabelledVariableBound":       {1, evIPL, plain, plainSum[:], true},
		"RelabelledVariableUnbound":     {1, evIPL, plain, other[:], false},
		"RelabelledVariableDataOnly":    {1, evIPL, plain, dataSum[:], false},
		"BootOptionDataOnly":            {1, evEFIVariableBoot, globalVariableData("Boot0001", payload), dataSum[:], true},
		"BootOrderDataOnly":             {1, evEFIVariableBoot, globalVariableData("BootOrder", payload), dataSum[:], true},
		"RelabelledBootOptionDataOnly":  {1, evIPL, globalVariableData("Boot000A", payload), dataSum[:], true},
		"BootTypeOtherVariableDataOnly": {1, evEFIVariableBoot, globalVariableData("SecureBoot", payload), dataSum[:], false},
		"BootNameOtherGUIDDataOnly":     {1, evEFIVariableBoot, variableData(8, payload), dataSum[:], false},
		"LowerCaseBootOptionDataOnly":   {1, evEFIVariableBoot, globalVariableData("Boot000a", payload), dataSum[:], false},
		"BootOptionDataOnlyInPCR7":      {7, evEFIVariableBoot, globalVariableData("Boot0001", payload), dataSum[:], false},
		"BootOptionWholeInPCR7":         {7, evEFIVariableBoot, globalVariableData("Boot0001", payload), optionSum[:], true},
		"BootOrderDataOnlyInPCR5":       {5, evEFIVariableBoot, globalVariableData("BootOrder", payload), dataSum[:], false},
	} {
		t.Run(name, func(t *testing.T) {
			components := []refvalue.Component{{PCR: tc.pcr, Ordinal: 0, Digest: tc.digest, Stage: "secure-boot"}}
			got := compareComponents(components, variableReplay(tc.pcr, tc.eventType, tc.digest, tc.data))
			if tc.pass {
				if got.Outcome != AppraisalPass {
					t.Fatalf("compareComponents = %+v, want pass", got)
				}
				return
			}
			if got.Outcome != AppraisalForged || !strings.Contains(got.Reason, "PCR "+strconv.Itoa(tc.pcr)+" event 0 does not match its recorded digest") {
				t.Fatalf("compareComponents = %+v, want forged naming the variable event", got)
			}
		})
	}
}

func TestStageTableFault_OneMeasurementPerEntry(t *testing.T) {
	digest := stageDigest(crypto.SHA256, 0x01)
	both := stageEntry("boot-rom", 0, 0, digest)
	both.Measurements = append(both.Measurements, refvalue.Measurement{Key: refvalue.MeasurementKey{Kind: refvalue.KeyKindNone}})
	if err := stageTableFault(&refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{both}}); !errors.Is(err, errStageMeasurements) {
		t.Fatalf("stageTableFault of an entry both measured and vouched for = %v, want %v", err, errStageMeasurements)
	}
	two := stageEntry("loader", 0, 0, digest)
	two.Measurements = append(two.Measurements, stageEntry("loader", 4, 0, digest).Measurements...)
	if err := stageTableFault(&refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{two}}); !errors.Is(err, errStageMeasurements) {
		t.Fatalf("stageTableFault of an entry on two registers = %v, want %v", err, errStageMeasurements)
	}
	if err := stageTableFault(&refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{stageEntry("loader", 0, 0, digest)}}); err != nil {
		t.Fatalf("stageTableFault of one entry = %v, want nil", err)
	}
}

// One stage of one layer is either vouched for by the hardware root or
// measured in the log, never both: a table naming it both ways is refused
// at upload and when a stored table is appraised.
func TestStageTableFault_OneSourcePerStage(t *testing.T) {
	digest := stageDigest(crypto.SHA256, 0x01)
	zero, one := uint64(0), uint64(1)
	vouched := refvalue.ReferenceValue{
		Environment:  refvalue.Environment{Model: "loader", Layer: &zero, Index: &zero},
		Measurements: []refvalue.Measurement{{Digests: []refvalue.Digest{{Algorithm: 1, Value: digest}}}},
	}
	measured := stageEntry("loader", 0, 0, digest)
	for _, rvs := range [][]refvalue.ReferenceValue{{vouched, measured}, {measured, vouched}} {
		if err := stageTableFault(&refvalue.Manifest{ReferenceValues: rvs}); !errors.Is(err, errStageSource) {
			t.Fatalf("stageTableFault of a stage both vouched for and measured = %v, want %v", err, errStageSource)
		}
		if check := judgeComponents(&refvalue.Manifest{ReferenceValues: rvs}, crypto.SHA256, nil); check.Outcome != AppraisalAbsent || !strings.Contains(check.Reason, errStageSource.Error()) {
			t.Fatalf("judgeComponents of a stored table naming one stage both ways = %+v, want absent", check)
		}
	}
	otherLayer := measured
	otherLayer.Environment.Layer = &one
	if err := stageTableFault(&refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{vouched, otherLayer}}); err != nil {
		t.Fatalf("stageTableFault of one name in two layers = %v, want nil", err)
	}

	w := newHostWorld(t)
	rom := appraisaltest.StageEntry{Stage: genuineBoot[0].name, Layer: 0, Digests: map[crypto.Hash][]byte{crypto.SHA256: stageDigest(crypto.SHA256, 0xB0)}}
	_, pcrs := bootLog(crypto.SHA256, genuineBoot)
	var finals []appraisaltest.PCRDigest
	for idx, value := range pcrs {
		finals = append(finals, appraisaltest.PCRDigest{Index: idx, Hash: crypto.SHA256, Value: value})
	}
	corim, err := appraisaltest.SignCoRIMStages(finals, append([]appraisaltest.StageEntry{rom}, stageEntries(sha256Only, genuineBoot)...), w.signerKey, []*x509.Certificate{w.signerCert})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "stages", SignedCoRIM: corim}); !errors.Is(err, errStageSource) {
		t.Fatalf("PutReferenceValues of a stage both vouched for and measured = %v, want %v", err, errStageSource)
	}
}

func TestStages_ResultSizeIsBounded(t *testing.T) {
	var rvs []refvalue.ReferenceValue
	for i := 0; i <= maxStageEntries; i++ {
		rvs = append(rvs, stageEntry("stage-"+strconv.Itoa(i), 0, uint64(i), stageDigest(crypto.SHA256, 0x01)))
	}
	if err := stageTableFault(&refvalue.Manifest{ReferenceValues: rvs}); !errors.Is(err, errStageCount) {
		t.Fatalf("stageTableFault of %d entries = %v, want %v", len(rvs), err, errStageCount)
	}
	long := stageEntry(strings.Repeat("s", maxStageName+1), 0, 0, stageDigest(crypto.SHA256, 0x01))
	if err := stageTableFault(&refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{long}}); !errors.Is(err, errStageNameLength) {
		t.Fatalf("stageTableFault of a long name = %v, want %v", err, errStageNameLength)
	}

	// A log of many events no entry names makes a bounded number of claims,
	// and its layer still does not affirm.
	const events = 5000
	digest := stageDigest(crypto.SHA256, 0x01)
	log := &evidence.EventLog{}
	for i := 0; i < events; i++ {
		log.Events = append(log.Events, evidence.Event{PCR: 0, Type: 1, Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: digest}})
	}
	replay := &bootReplay{log: log, bank: tpm2.TPMAlgSHA256, registers: map[int][]byte{0: {}}}
	manifest := &refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{stageEntry("loader", 0, 0, digest)}}
	firmware, boot := judgeStages(manifest, crypto.SHA256, replay)
	if n := len(firmware) + len(boot); n > maxStageEntries+maxUnlistedStages {
		t.Fatalf("judgeStages made %d claims for %d events, want at most %d", n, events, maxStageEntries+maxUnlistedStages)
	}
	if firmware.Affirms() {
		t.Fatalf("firmware stages affirm with %d unlisted events", events-1)
	}
	if len(firmware) != 2 || firmware[0].Class != StageMeasured || firmware[1].Class != StageUnlisted || firmware[1].Position != nil || firmware[1].Digest != nil {
		t.Fatalf("firmware stages = %+v, want the measured stage, then PCR 0 unlisted by register alone", firmware)
	}
}

// Each claim that keeps a layer from affirming is named in the baseline's
// reason, a claim by register alone by its register.
func TestUnaffirmedStages(t *testing.T) {
	firmware := StageList{
		{Stage: "boot-rom", Class: StageAbsent},
		measuredStage(crypto.SHA256, genuineBoot[0], 0),
		{Class: StageUnlisted, Register: u32(4)},
	}
	boot := StageList{{Class: StageUnlisted, Register: u32(9), Position: u32(3)}}
	got := unaffirmedStages(firmware, boot)
	want := []string{`stage "boot-rom" is absent`, "events on PCR 4 are unlisted", "the event at PCR 9 event 3 is unlisted"}
	if !slices.Equal(got, want) {
		t.Fatalf("unaffirmedStages = %q, want %q", got, want)
	}
	if got := unaffirmedStages(firmware[1:2], nil); got != nil {
		t.Fatalf("unaffirmedStages of measured stages = %q, want none", got)
	}
}

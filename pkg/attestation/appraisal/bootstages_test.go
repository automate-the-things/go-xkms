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
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// bootStage is one event of a test boot: the stage it is, the layer the
// stage table puts it in, the register it extends and the byte its digest
// repeats.
type bootStage struct {
	name  string
	layer uint64
	pcr   uint32
	fill  byte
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
		events[i] = appraisaltest.LogEvent{PCR: stage.pcr, Digest: stageDigest(hash, stage.fill)}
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
			digests[hash] = stageDigest(hash, stage.fill)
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
	var finals []appraisaltest.PCRDigest
	for _, hash := range banks {
		_, pcrs := bootLog(hash, genuineBoot)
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
	})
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

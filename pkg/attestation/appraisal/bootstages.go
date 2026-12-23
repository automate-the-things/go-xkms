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
	"crypto/subtle"
	"sort"
	"strconv"
	"strings"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// This file judges a stage table: signed reference values whose components
// (refvalue.Component) each name one boot event by its register and its
// position among the events extended into that register. A stage is found
// by register and position only, never by the text the event carries: the
// replay proves an event's digest, register and order, not its text.

// bootReplay is an event log whose replay reproduced the quoted boot
// registers in bank. Only such a log is compared with a stage table.
type bootReplay struct {
	log       *evidence.EventLog
	bank      tpm2.TPMAlgID
	registers map[int][]byte
}

// eventDigests returns, per replayed register, the digests in the replayed
// bank of the events the log extends into it, in order. EV_NO_ACTION events
// extend nothing and are not counted, as evidence.Substitution counts.
func (r *bootReplay) eventDigests() map[int][][]byte {
	out := make(map[int][][]byte, len(r.registers))
	for _, ev := range r.log.Events {
		if ev.Type == evidence.EventNoAction {
			continue
		}
		if _, replayed := r.registers[ev.PCR]; !replayed {
			continue
		}
		out[ev.PCR] = append(out[ev.PCR], ev.Digests[r.bank])
	}
	return out
}

// maxNamedStages bounds how many stages one baseline reason names.
const maxNamedStages = 8

// compareComponents compares each component with the event the replayed log
// holds at its position. An event whose digest differs from the signed one,
// or that the log does not hold, is forged and named by its stage. A
// component on a register the replay did not reproduce cannot be judged, so
// it is absent, as is every component when no log replayed.
func compareComponents(components []refvalue.Component, replay *bootReplay) AppraisalCheck {
	if replay == nil {
		return absentCheck(AppraisalCheckBaseline, "the reference values name boot events, and no event log replayed to the quote to compare them with")
	}
	sorted := sortedComponents(components)
	events := replay.eventDigests()
	var forged, absent []string
	for _, c := range sorted {
		if _, replayed := replay.registers[c.PCR]; !replayed {
			absent = append(absent, stageLabel(c)+" is on a register the event log did not replay")
			continue
		}
		recorded := events[c.PCR]
		if c.Ordinal >= len(recorded) {
			forged = append(forged, stageLabel(c)+" is missing from the event log")
			continue
		}
		if subtle.ConstantTimeCompare(recorded[c.Ordinal], c.Digest) != 1 {
			forged = append(forged, stageLabel(c)+" differs from its signed digest")
		}
	}
	switch {
	case len(forged) > 0:
		return AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalForged, Reason: joinStages(forged)}
	case len(absent) > 0:
		return absentCheck(AppraisalCheckBaseline, joinStages(absent))
	}
	return AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalPass}
}

// sortedComponents returns components ordered by register, then
// position, so a reason lists stages in a stable order.
func sortedComponents(components []refvalue.Component) []refvalue.Component {
	sorted := append([]refvalue.Component(nil), components...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].PCR != sorted[j].PCR {
			return sorted[i].PCR < sorted[j].PCR
		}
		return sorted[i].Ordinal < sorted[j].Ordinal
	})
	return sorted
}

// stageLabel names a component: its stage, and where the stage table puts
// it.
func stageLabel(c refvalue.Component) string {
	position := "PCR " + strconv.Itoa(c.PCR) + " event " + strconv.Itoa(c.Ordinal)
	if c.Stage == "" {
		return "the event at " + position
	}
	return "stage " + strconv.Quote(c.Stage) + " (" + position + ")"
}

// joinStages joins at most maxNamedStages findings into one reason.
func joinStages(findings []string) string {
	if len(findings) > maxNamedStages {
		more := len(findings) - maxNamedStages
		findings = append(findings[:maxNamedStages:maxNamedStages], "and "+strconv.Itoa(more)+" more")
	}
	return strings.Join(findings, "; ")
}

// judgeableComponents reports why a CoRIM's components could never be
// judged, or nil when at least one reference bank yields them. A bank a
// component holds no digest for is judged absent at appraisal; a register
// outside the bank, a position past any log or an ambiguous digest is
// refused here, as it was before components were judged.
func judgeableComponents(manifest *refvalue.Manifest) error {
	var first error
	for _, hash := range referenceBanks {
		_, err := manifest.ComponentDigests(hash)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return first
}

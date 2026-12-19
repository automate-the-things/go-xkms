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
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"slices"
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
	// hidden are quoted registers the boot log records events for that
	// the replay left out only because the submitted launch log calls them
	// launch registers (see undeclaredLaunchRegisters).
	hidden []int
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
// undeclaredLaunchRegisters returns, in order, the quoted registers that
// launchPCRs takes out of the boot replay although the Appraiser does not
// configure them as launch registers and the boot log records events for
// them. Only the submitted launch log put them there, so their boot events
// were never compared with the quote: a stage claim must not leave them out
// as though there were none.
func undeclaredLaunchRegisters(log *evidence.EventLog, proven map[int][]byte, launchPCRs, configured []uint32) []int {
	var hidden []int
	for _, pcr := range launchPCRs {
		idx := int(pcr)
		if _, quoted := proven[idx]; !quoted || slices.Contains(configured, pcr) || slices.Contains(hidden, idx) {
			continue
		}
		for _, ev := range log.Events {
			if ev.PCR == idx && ev.Type != evidence.EventNoAction {
				hidden = append(hidden, idx)
				break
			}
		}
	}
	slices.Sort(hidden)
	return hidden
}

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
// judged, or nil when at least one reference bank yields them and signs
// the final value of every register they name. A bank a
// component holds no digest for is judged absent at appraisal; a register
// outside the bank, a position past any log or an ambiguous digest is
// refused here, as it was before components were judged.
// The reasons a stage table's entry is refused: one the verifier cannot
// place, one that names no stage, one at a position no event log can hold,
// and two that name one event.
var (
	errStageKey       = errors.New("a stage table entry is keyed by neither a register nor absent")
	errStageName      = errors.New("a stage table entry names no stage")
	errStagePosition  = errors.New("a stage table entry's position is past any event log")
	errStageDuplicate = errors.New("two stage table entries name the same event")
)

// stageTableFault reports why the stage table entries of manifest (its
// reference values with an index) could never be judged, or nil. Each entry
// names its stage (the environment's class model): a stage claim is made
// under that name, so a claim with none would say only that something ran.
// Each measurement is keyed by a register (an event) or by nothing (a stage
// only the hardware root vouches for); a file path or any other key names no
// event and would drop out of the appraisal unjudged. A position must be one
// a parsed event log can hold, and no two entries name one register and
// position.
func stageTableFault(manifest *refvalue.Manifest) error {
	seen := map[[2]uint64]bool{}
	for _, rv := range manifest.ReferenceValues {
		env := rv.Environment
		if env.Index == nil {
			continue
		}
		position := *env.Index
		if strings.TrimSpace(env.Model) == "" {
			return fmt.Errorf("%w: the entry at position %d", errStageName, position)
		}
		if position >= evidence.MaxEvents {
			return fmt.Errorf("%w: stage %q is at position %d, and a log holds at most %d events", errStagePosition, env.Model, position, evidence.MaxEvents)
		}
		for _, meas := range rv.Measurements {
			switch meas.Key.Kind {
			case refvalue.KeyKindNone:
			case refvalue.KeyKindUint:
				place := [2]uint64{meas.Key.Uint, position}
				if seen[place] {
					return fmt.Errorf("%w: PCR %d event %d", errStageDuplicate, meas.Key.Uint, position)
				}
				seen[place] = true
			default:
				return fmt.Errorf("%w: stage %q is keyed by %s", errStageKey, env.Model, strconv.Quote(meas.Key.Kind))
			}
		}
	}
	return nil
}

func judgeableComponents(manifest *refvalue.Manifest) error {
	if err := stageTableFault(manifest); err != nil {
		return err
	}
	var first error
	for _, hash := range referenceBanks {
		components, err := manifest.ComponentDigests(hash)
		if err == nil {
			err = finalValuesCover(manifest, hash, components)
		}
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// errNoCommonBank refuses a stage table no bank can appraise: a quote is
// appraised in one bank, where both the components and the final values of
// their registers must be signed.
var errNoCommonBank = errors.New("no reference bank holds both the stage table's components and the final values of their registers")

// finalValuesCover reports why the final values hash selects do not cover
// every register a component names, or nil when they do.
func finalValuesCover(manifest *refvalue.Manifest, hash crypto.Hash, components []refvalue.Component) error {
	finals, err := manifest.PCRDigests(hash)
	if err != nil {
		return err
	}
	var missing []string
	for _, c := range sortedComponents(components) {
		if _, signed := finals[c.PCR]; !signed {
			missing = append(missing, "PCR "+strconv.Itoa(c.PCR))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: %s has no %s final value", errNoCommonBank, strings.Join(slices.Compact(missing), ", "), bankName(hash))
	}
	return nil
}

// The classes of a stage claim.
const (
	// StageMeasured is a stage whose event the replayed log holds, at the
	// register and position the stage table names, with the signed digest.
	StageMeasured = "measured"
	// StageEndorsed is a stage only the hardware root vouches for, with the
	// verified hardware report that binds it to the device named in the
	// claim. It is never measured. No check of this verifier makes it yet:
	// a passing AK or EK chain certifies the TPM, not a boot stage.
	StageEndorsed = "endorsed"
	// StageAbsent is a stage only the hardware root vouches for, in an
	// appraisal that holds no verified report binding it to the device.
	StageAbsent = "absent"
	// StageUnlisted is an event the replayed log holds that no entry of the
	// stage table names. It is reported by register and position only.
	StageUnlisted = "unlisted"
)

// StageClaim is one stage of a boot. Register and Position place a
// measured or unlisted event; a stage the hardware root vouches for has
// neither. Algorithm names the bank of Digest ("sha256", "sha384", ...).
// Report names the check whose verified report vouches for an endorsed
// stage.
type StageClaim struct {
	Stage     string  `json:"stage,omitempty"`
	Class     string  `json:"class"`
	Register  *uint32 `json:"register,omitempty"`
	Position  *uint32 `json:"position,omitempty"`
	Algorithm string  `json:"algorithm,omitempty"`
	Digest    []byte  `json:"digest,omitempty"`
	Report    string  `json:"report,omitempty"`
}

// StageList is the stages of one layer: the ones the hardware root vouches
// for first, in table order, then every event by register and position.
type StageList []StageClaim

// Affirms reports whether every stage of the list is measured or endorsed:
// an unlisted event or an absent stage leaves its layer unaffirmed.
func (l StageList) Affirms() bool {
	for _, c := range l {
		if c.Class != StageMeasured && c.Class != StageEndorsed {
			return false
		}
	}
	return true
}

// stageLayerFirmware is the stage table layer (the class layer of an entry)
// whose stages are firmware stages. Every other layer, and an entry with no
// layer, is a boot stage.
const stageLayerFirmware = 0

// placedStage is a stage claim with the table layer and place it sorts by.
type placedStage struct {
	claim    StageClaim
	firmware bool
	root     bool
	pcr, pos int
}

// judgeStages turns a stage table whose components compareComponents passed
// against replay into the claims of the firmware and the boot layer. Every
// event of every replayed register makes one claim: a named one is measured
// under its stage, any other is unlisted, in the layer of the named event
// before it on its register (or after it, or the firmware layer when the
// register has none). An entry with no register is absent: no verified
// report binds it to the device. Stages are found by register and
// position, never by event text.
func judgeStages(manifest *refvalue.Manifest, bank crypto.Hash, replay *bootReplay) (firmware, boot StageList) {
	if replay == nil {
		return nil, nil
	}
	algorithm := bankName(bank)
	events := replay.eventDigests()
	named := map[[2]int]bool{}
	var placed []placedStage
	for _, rv := range manifest.ReferenceValues {
		env := rv.Environment
		if env.Index == nil {
			continue
		}
		inFirmware := env.Layer != nil && *env.Layer == stageLayerFirmware
		for _, meas := range rv.Measurements {
			switch meas.Key.Kind {
			case refvalue.KeyKindNone:
				// No check of this verifier verifies a hardware report that
				// names a boot stage: the AK and EK chains certify the TPM,
				// not what its boot ROM ran. Such a stage is absent.
				placed = append(placed, placedStage{claim: StageClaim{Stage: env.Model, Class: StageAbsent}, firmware: inFirmware, root: true})
			case refvalue.KeyKindUint:
				// compareComponents passed, so the log holds this event.
				pcr, pos, ok := eventPlace(meas.Key.Uint, *env.Index)
				if !ok || pos >= len(events[pcr]) {
					continue
				}
				named[[2]int{pcr, pos}] = inFirmware
				placed = append(placed, placedStage{
					claim:    measuredClaim(env.Model, StageMeasured, pcr, pos, algorithm, events[pcr][pos]),
					firmware: inFirmware, pcr: pcr, pos: pos,
				})
			}
		}
	}
	placed = append(placed, unlistedStages(events, named, algorithm)...)
	// A register whose boot events the replay left out for the submitted
	// launch log's sake is reported unlisted, by register alone: none of
	// its events was proven, so none is placed or measured.
	for _, pcr := range replay.hidden {
		var register uint32
		if pcr >= 0 && pcr <= math.MaxInt32 {
			register = uint32(pcr)
		}
		placed = append(placed, placedStage{claim: StageClaim{Class: StageUnlisted, Register: &register}, firmware: true, pcr: pcr})
	}
	sort.SliceStable(placed, func(i, j int) bool {
		a, b := placed[i], placed[j]
		if a.root != b.root {
			return a.root
		}
		if a.pcr != b.pcr {
			return a.pcr < b.pcr
		}
		return a.pos < b.pos
	})
	for _, p := range placed {
		if p.firmware {
			firmware = append(firmware, p.claim)
		} else {
			boot = append(boot, p.claim)
		}
	}
	return firmware, boot
}

// unlistedStages returns the events no entry names, each in the layer of
// the named event nearest before it on its register, or of the first named
// one after it, or the firmware layer on a register with none.
func unlistedStages(events map[int][][]byte, named map[[2]int]bool, algorithm string) []placedStage {
	var out []placedStage
	for pcr, recorded := range events {
		inFirmware := true
		for pos := range recorded {
			if layer, ok := named[[2]int{pcr, pos}]; ok {
				inFirmware = layer
				break
			}
		}
		for pos, digest := range recorded {
			if layer, ok := named[[2]int{pcr, pos}]; ok {
				inFirmware = layer
				continue
			}
			out = append(out, placedStage{
				claim:    measuredClaim("", StageUnlisted, pcr, pos, algorithm, digest),
				firmware: inFirmware, pcr: pcr, pos: pos,
			})
		}
	}
	return out
}

// measuredClaim is the claim of the event at position pos of register pcr.
func measuredClaim(stage, class string, pcr, pos int, algorithm string, digest []byte) StageClaim {
	var register, position uint32
	if pcr >= 0 && pcr <= math.MaxInt32 {
		register = uint32(pcr)
	}
	if pos >= 0 && pos <= math.MaxInt32 {
		position = uint32(pos)
	}
	return StageClaim{
		Stage: stage, Class: class, Register: &register, Position: &position,
		Algorithm: algorithm, Digest: bytes.Clone(digest),
	}
}

// eventPlace converts an entry's register and position to indices of the
// replayed events, reporting false for any a bank or log cannot hold.
func eventPlace(register, position uint64) (int, int, bool) {
	if register >= maxQuotedPCRs || position > math.MaxInt32 {
		return 0, 0, false
	}
	return int(register), int(position), true
}

// bankName names a PCR bank's hash as a stage claim's algorithm.
func bankName(bank crypto.Hash) string {
	switch bank {
	case crypto.SHA256:
		return "sha256"
	case crypto.SHA384:
		return "sha384"
	case crypto.SHA512:
		return "sha512"
	}
	return bank.String()
}

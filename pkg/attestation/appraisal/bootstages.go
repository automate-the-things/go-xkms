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
	"encoding/binary"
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
	// hidden are quoted registers the replay left out only because the
	// submitted launch log calls them launch registers (see
	// undeclaredLaunchRegisters).
	hidden []int
	// judged are the findings the stage table's own judgment put in a
	// forged baseline, each named or counted in its reason (see
	// joinStages).
	judged []string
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

// undeclaredLaunchRegisters returns, in order, the quoted registers that
// launchPCRs takes out of the boot replay although the Appraiser does not
// configure them as launch registers. Only the submitted launch log put them
// there, so the quote's value of each was never compared with any boot
// event: a stage claim must not leave them out as though there were none.
// Whether the boot log records events for such a register does not matter:
// the submitter writes both logs, and a log that drops a register's events
// proves nothing about what extended it.
func undeclaredLaunchRegisters(proven map[int][]byte, launchPCRs, configured []uint32) []int {
	var hidden []int
	for _, pcr := range launchPCRs {
		idx := int(pcr)
		if _, quoted := proven[idx]; !quoted || slices.Contains(configured, pcr) || slices.Contains(hidden, idx) {
			continue
		}
		hidden = append(hidden, idx)
	}
	slices.Sort(hidden)
	return hidden
}

// maxNamedStages bounds how many stages one baseline reason names.
const maxNamedStages = 8

// compareComponents compares each component with the event the replayed log
// holds at its position. An event whose digest differs from the signed one,
// or that the log does not hold, is forged and named by its stage. A
// component on a register the replay did not reproduce cannot be judged, so
// it is absent, as is every component when no log replayed. A component
// without a digest (its stage has none in the bank) is checked for presence
// only, and its caller names it as uncovered. A replayed EFI
// variable event whose data does not parse fails the check too, named by its
// place: it makes no stage claim, measured or unlisted.
func compareComponents(components []refvalue.Component, replay *bootReplay) AppraisalCheck {
	if replay == nil {
		return absentCheck(AppraisalCheckBaseline, "the reference values name boot events, and no event log replayed to the quote to compare them with")
	}
	sorted := sortedComponents(components)
	events := replay.eventDigests()
	var forged, absent []string
	for _, c := range sorted {
		if _, replayed := replay.registers[c.PCR]; !replayed {
			if c.Digest != nil {
				absent = append(absent, stageLabel(c)+" is on a register the event log did not replay")
			}
			continue
		}
		recorded := events[c.PCR]
		if c.Ordinal >= len(recorded) {
			forged = append(forged, stageLabel(c)+" is missing from the event log")
			continue
		}
		if c.Digest == nil {
			// A stage with no digest in the bank: its presence is all
			// that can be judged.
			continue
		}
		if subtle.ConstantTimeCompare(recorded[c.Ordinal], c.Digest) != 1 {
			forged = append(forged, stageLabel(c)+" differs from its signed digest")
		}
	}
	forged = append(forged, malformedVariables(replay)...)
	switch {
	case len(forged) > 0:
		replay.judged = forged
		return AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalForged, Reason: joinStages(forged)}
	case len(absent) > 0:
		return absentCheck(AppraisalCheckBaseline, joinStages(absent))
	}
	return AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalPass}
}

// The EFI variable event types (TCG PC Client Platform Firmware Profile):
// their event data is a UEFI_VARIABLE_DATA structure.
const (
	evEFIVariableDriverConfig uint32 = 0x80000001
	evEFIVariableBoot         uint32 = 0x80000002
	evEFIVariableBoot2        uint32 = 0x8000000C
	evEFIVariableAuthority    uint32 = 0x800000E0
)

// malformedVariables names, by register and position, each EFI variable
// event on a replayed register whose data is not a UEFI_VARIABLE_DATA
// structure.
func malformedVariables(replay *bootReplay) []string {
	var out []string
	positions := map[int]int{}
	for _, ev := range replay.log.Events {
		if ev.Type == evidence.EventNoAction {
			continue
		}
		if _, replayed := replay.registers[ev.PCR]; !replayed {
			continue
		}
		pos := positions[ev.PCR]
		positions[ev.PCR]++
		// The replay does not authenticate the submitted type: data that is
		// a UEFI_VARIABLE_DATA is a variable whatever type it was sent as.
		if !variableType(ev.Type) && !variableDataParses(ev.Data) {
			continue
		}
		place := "the EFI variable event at PCR " + strconv.Itoa(ev.PCR) + " event " + strconv.Itoa(pos)
		switch {
		case !variableDataParses(ev.Data):
			out = append(out, place+" does not parse")
		case bindingOf(ev, replay.bank, func(digest []byte, bank tpm2.TPMAlgID) bool {
			return variableDataBound(ev.PCR, ev.Data, digest, bank)
		}) != bound:
			out = append(out, place+" does not match its recorded digest")
		}
	}
	return out
}

// variableDataBound reports whether the recorded digest of a parsed EFI
// variable event of register pcr, in bank, is the digest of its data: the
// replay proves the digest, not the data, so data the digest does not bind is
// not the variable that was measured. The digest covers the whole
// UEFI_VARIABLE_DATA. The profile measures a boot option variable in PCR 1 by
// its value alone, so there that digest is accepted as well; it does not
// cover the vendor and the name, so no other register accepts it. Which form
// applies is read from the register and the variable, never from the
// submitted event type.
func variableDataBound(pcr int, data, digest []byte, bank tpm2.TPMAlgID) bool {
	hash, err := tpm2.TPMIAlgHash(bank).Hash()
	if err != nil || !hash.Available() {
		return false
	}
	sum := func(b []byte) []byte {
		h := hash.New()
		h.Write(b)
		return h.Sum(nil)
	}
	if subtle.ConstantTimeCompare(sum(data), digest) == 1 {
		return true
	}
	if pcr != pcrBootOptions || !bootOptionVariable(data) {
		return false
	}
	// variableDataParses passed: the variable's data is the tail of data.
	dataLen := binary.LittleEndian.Uint64(data[24:32])
	return subtle.ConstantTimeCompare(sum(data[uint64(len(data))-dataLen:]), digest) == 1
}

// pcrBootOptions is the register the profile measures boot option variables
// into.
const pcrBootOptions = 1

// variableType reports whether eventType is an EFI variable event type.
func variableType(eventType uint32) bool {
	switch eventType {
	case evEFIVariableDriverConfig, evEFIVariableBoot, evEFIVariableBoot2, evEFIVariableAuthority:
		return true
	}
	return false
}

// efiGlobalVariable is EFI_GLOBAL_VARIABLE
// (8BE4DF61-93CA-11D2-AA0D-00E098032B8C) as a UEFI_VARIABLE_DATA encodes it.
var efiGlobalVariable = []byte{0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C}

// bootOptionVariable reports whether data, a parsed UEFI_VARIABLE_DATA, is
// the EFI global variable BootOrder or Boot#### (four upper-case hex
// digits): the variables EV_EFI_VARIABLE_BOOT measures by their data alone.
func bootOptionVariable(data []byte) bool {
	if !bytes.Equal(data[:16], efiGlobalVariable) {
		return false
	}
	nameLen := binary.LittleEndian.Uint64(data[16:24])
	raw := data[32 : 32+2*nameLen]
	name := make([]byte, 0, nameLen)
	for i := 0; i < len(raw); i += 2 {
		c := binary.LittleEndian.Uint16(raw[i:])
		if c > 0x7F {
			return false
		}
		name = append(name, byte(c))
	}
	if string(name) == "BootOrder" {
		return true
	}
	if len(name) != 8 || string(name[:4]) != "Boot" {
		return false
	}
	for _, c := range name[4:] {
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// variableDataParses reports whether data is exactly one UEFI_VARIABLE_DATA:
// a 16-byte vendor GUID, the name's length in UTF-16 characters and the
// data's length in bytes (both little-endian uint64), a non-empty name, then
// the data, with nothing after it.
func variableDataParses(data []byte) bool {
	const header = 16 + 8 + 8
	if len(data) < header {
		return false
	}
	nameLen := binary.LittleEndian.Uint64(data[16:24])
	dataLen := binary.LittleEndian.Uint64(data[24:32])
	rest := uint64(len(data) - header)
	if nameLen == 0 || nameLen > rest/2 {
		return false
	}
	return rest-2*nameLen == dataLen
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
// place, one that names no stage or a name too long to report, one at a
// position no event log can hold, two that name one event, one that does not
// carry exactly one measurement, and a table with more entries than a result
// can report.
var (
	errStageKey          = errors.New("a stage table entry is keyed by neither a register nor absent")
	errStageName         = errors.New("a stage table entry names no stage")
	errStageNameLength   = errors.New("a stage table entry's name is too long")
	errStagePosition     = errors.New("a stage table entry's position is past any event log")
	errStageDuplicate    = errors.New("two stage table entries name the same event")
	errStageSource       = errors.New("a stage is both covered by the hardware root and measured in the log")
	errStageMeasurements = errors.New("a stage table entry does not carry exactly one measurement")
	errStageCount        = errors.New("the stage table has too many entries")
)

// maxStageEntries bounds the entries of one stage table, and maxStageName
// the length of an entry's stage name: each entry makes a claim in the
// result, which every transport must be able to return.
const (
	maxStageEntries = 1024
	maxStageName    = 128
)

// maxUnlistedStages bounds the unlisted events a result names one by one.
// Past it, the unlisted events of each register and layer make one claim by
// register alone, so a log of many events cannot grow the result past what a
// transport returns; the layer is unaffirmed either way.
const maxUnlistedStages = 256

// stageTableFault reports why the stage table entries of manifest (its
// reference values with an index) could never be judged, or nil. Each entry
// names its stage (the environment's class model): a stage claim is made
// under that name, so a claim with none would say only that something ran.
// Each measurement is keyed by a register (an event) or by nothing (a stage
// only the hardware root vouches for); a file path or any other key names no
// event and would drop out of the appraisal unjudged. A position must be one
// a parsed event log can hold, and no two entries name one register and
// position. An entry carries exactly one measurement: one stage is either
// an event or a stage only the hardware root vouches for, never both, and
// never two events. A table holds at most maxStageEntries entries, each
// named in at most maxStageName bytes.
func stageTableFault(manifest *refvalue.Manifest) error {
	seen := map[[2]uint64]bool{}
	// keyed is, per layer and stage name, whether an entry of that stage
	// names a register: one stage is never both vouched for and measured.
	type layerStage struct {
		firmware bool
		name     string
	}
	keyed := map[layerStage]bool{}
	entries := 0
	for _, rv := range manifest.ReferenceValues {
		env := rv.Environment
		if env.Index == nil {
			continue
		}
		entries++
		if entries > maxStageEntries {
			return fmt.Errorf("%w: at most %d", errStageCount, maxStageEntries)
		}
		position := *env.Index
		if strings.TrimSpace(env.Model) == "" {
			return fmt.Errorf("%w: the entry at position %d", errStageName, position)
		}
		if len(env.Model) > maxStageName {
			return fmt.Errorf("%w: the entry at position %d has a name of %d bytes, at most %d", errStageNameLength, position, len(env.Model), maxStageName)
		}
		if len(rv.Measurements) != 1 {
			return fmt.Errorf("%w: stage %q carries %d", errStageMeasurements, env.Model, len(rv.Measurements))
		}
		if position >= evidence.MaxEvents {
			return fmt.Errorf("%w: stage %q is at position %d, and a log holds at most %d events", errStagePosition, env.Model, position, evidence.MaxEvents)
		}
		for _, meas := range rv.Measurements {
			stage := layerStage{firmware: env.Layer != nil && *env.Layer == stageLayerFirmware, name: env.Model}
			if register, ok := keyed[stage]; ok && register != (meas.Key.Kind == refvalue.KeyKindUint) {
				return fmt.Errorf("%w: stage %q", errStageSource, env.Model)
			}
			keyed[stage] = meas.Key.Kind == refvalue.KeyKindUint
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
	if err := componentDigestFault(manifest); err != nil {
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

// componentDigestFault reports a stage table entry's digest no bank could
// use: one of a reference bank's hash whose length is not that hash's, or two
// of one hash in one measurement. A bank an entry holds no digest for is
// judged absent at appraisal, but a malformed digest is refused at upload in
// every bank, even when another bank yields every component: a quote in its
// bank would otherwise find the stored table unusable.
func componentDigestFault(manifest *refvalue.Manifest) error {
	for _, rv := range manifest.ReferenceValues {
		if rv.Environment.Index == nil {
			continue
		}
		for _, meas := range rv.Measurements {
			seen := map[crypto.Hash]bool{}
			for _, d := range meas.Digests {
				hash, ok := d.Hash()
				if !ok || !slices.Contains(referenceBanks, hash) {
					continue
				}
				if len(d.Value) != hash.Size() {
					return fmt.Errorf("%w: stage %q has a %s digest of %d bytes", refvalue.ErrDigestLength, rv.Environment.Model, bankName(hash), len(d.Value))
				}
				if seen[hash] {
					return fmt.Errorf("%w: stage %q has more than one %s digest", refvalue.ErrComponentDigest, rv.Environment.Model, bankName(hash))
				}
				seen[hash] = true
			}
		}
	}
	return nil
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
	// Contents are the bytes measured, for a PC or UEFI claim that reports
	// them: the value of a Secure Boot variable or authority, the command
	// line (UTF-16 with its terminating zero, except a unified kernel
	// image's own section) or the PCR policy signer's public key. They hash
	// to the event's digest, alone or as part of the variable. SecureBoot,
	// PK, KEK, db or dbx claimed without contents was measured empty.
	Contents []byte `json:"contents,omitempty"`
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
	unlisted := unlistedStages(events, named, algorithm)
	if len(unlisted) > maxUnlistedStages {
		unlisted = collapseUnlisted(unlisted)
	}
	placed = append(placed, unlisted...)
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

// collapseUnlisted reports unlisted events, or a PC log's unclassified ones,
// by register and layer alone: one claim of their class, with no position or
// digest, for the events of each register in each layer, placed where the
// first of them stands. The events given are all of one class.
func collapseUnlisted(unlisted []placedStage) []placedStage {
	type group struct {
		pcr      int
		firmware bool
	}
	first := map[group]int{}
	var out []placedStage
	for _, p := range unlisted {
		g := group{pcr: p.pcr, firmware: p.firmware}
		if i, ok := first[g]; ok {
			if p.pos < out[i].pos {
				out[i].pos = p.pos
			}
			continue
		}
		first[g] = len(out)
		out = append(out, placedStage{
			claim:    StageClaim{Class: p.claim.Class, Register: p.claim.Register},
			firmware: p.firmware, pcr: p.pcr, pos: p.pos,
		})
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

// unaffirmedStages names each claim of firmware and boot that is neither
// measured nor endorsed: an unlisted event by its register (and position,
// when it has one), an absent stage by its name.
func unaffirmedStages(firmware, boot StageList) []string {
	var out []string
	for _, c := range append(append(StageList(nil), firmware...), boot...) {
		switch {
		case c.Class == StageMeasured || c.Class == StageEndorsed:
		case c.Stage != "":
			out = append(out, "stage "+strconv.Quote(c.Stage)+" is "+c.Class)
		case c.Register != nil && c.Position != nil:
			out = append(out, "the event at PCR "+strconv.FormatUint(uint64(*c.Register), 10)+" event "+strconv.FormatUint(uint64(*c.Position), 10)+" is "+c.Class)
		case c.Register != nil:
			out = append(out, "events on PCR "+strconv.FormatUint(uint64(*c.Register), 10)+" are "+c.Class)
		default:
			out = append(out, "an event is "+c.Class)
		}
	}
	return out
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

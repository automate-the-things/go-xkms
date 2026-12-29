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
	"crypto/subtle"
	"encoding/binary"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
)

// This file makes the claims of a PC or UEFI platform from its replayed TCG
// event log, with no stage table. The replay proves each event's digest,
// register and order. It proves neither the event's data nor its type, so:
//
//   - an event is classed by its register, its place before or after the
//     register's separator, its digest, and data that hashes to its digest;
//   - contents are read only from data that hashes to the digest in every
//     bank the log carries;
//   - an event type that disagrees with the class so found fails the check,
//     and never changes the class.

// StageUnclassified is an event of a PC or UEFI log that what the replay
// authenticates does not place in a stage. It is reported by register and
// position, and its layer does not affirm.
const StageUnclassified = "unclassified"

// The stages of the PC and UEFI claims. A unified kernel image's sections
// are named UEFIStageSectionPrefix followed by the section's name, such as
// "uki.linux".
const (
	UEFIStageFirstMeasurement = "first-measurement"
	UEFIStageFirmware         = "firmware"
	UEFIStageOptionROM        = "option-rom"
	UEFIStageSecureBoot       = "secure-boot"
	UEFIStagePlatformKey      = "secure-boot-pk"
	UEFIStageKeyExchangeKey   = "secure-boot-kek"
	UEFIStageSignatureDB      = "secure-boot-db"
	UEFIStageForbiddenDB      = "secure-boot-dbx"
	UEFIStageSecureBootConfig = "secure-boot-configuration"
	// UEFIStageSecureBootAuthority is a variable measured in PCR 7 after the
	// register's separator: db, or any variable other than SecureBoot, PK,
	// KEK and dbx. The claim alone does not show that the variable verified
	// an image.
	UEFIStageSecureBootAuthority = "secure-boot-authority"
	UEFIStageUnifiedKernelImage  = "unified-kernel-image"
	UEFIStageSectionPrefix       = "uki"
	UEFIStagePCRPolicySigner     = "pcr-policy-signer"
	UEFIStageKernel              = "kernel"
	UEFIStageCommandLine         = "command-line"
	UEFIStageInitrd              = "initrd"
)

// The registers the claims are read from.
const (
	pcrFirmware     = 0
	pcrOptionROM    = 2
	pcrBootManager  = 4
	pcrSecureBoot   = 7
	pcrLastFirmware = 7
	pcrKernelFiles  = 9
	pcrUnifiedImage = 11
	pcrKernelConfig = 12
)

// The event types compared with an event's class.
const (
	evSeparator             uint32 = 0x00000004
	evSCRTMContents         uint32 = 0x00000007
	evSCRTMVersion          uint32 = 0x00000008
	evEFIBootApplication    uint32 = 0x80000003
	evEFIBootServicesDriver uint32 = 0x80000004
	evEFIRuntimeDriver      uint32 = 0x80000005
)

// maxUEFIClaims bounds the measured claims of one appraisal, and
// maxUEFIContents the bytes of contents they carry together, so a log cannot
// grow the result past what a transport returns. An event past either bound
// is unclassified.
const (
	maxUEFIClaims   = 1024
	maxUEFIContents = 512 << 10
)

// efiImageSecurityDatabase is EFI_IMAGE_SECURITY_DATABASE_GUID
// (D719B2CB-3D3A-4596-A3BC-DAD00E67656F), the vendor of db and dbx, as a
// UEFI_VARIABLE_DATA encodes it.
var efiImageSecurityDatabase = []byte{0xCB, 0xB2, 0x19, 0xD7, 0x3A, 0x3D, 0x96, 0x45, 0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F}

// separatorValues are the data of an EV_SEPARATOR event that ends the
// firmware's measurements into a register.
var separatorValues = [][]byte{{0, 0, 0, 0}, {0xFF, 0xFF, 0xFF, 0xFF}}

// bootActions are the action strings firmware measures into PCR 4 around a
// boot attempt. They name no image.
var bootActions = [][]byte{
	[]byte("Calling EFI Application from Boot Option"),
	[]byte("Returning from EFI Application from Boot Option"),
}

// imageSections are the sections of a unified kernel image its stub measures
// into PCR 11.
var imageSections = []string{
	".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb", ".dtbauto",
	".hwids", ".uname", ".sbat", ".pcrpkey", ".profile", ".efifw",
}

const (
	sectionCommandLine  = ".cmdline"
	sectionPolicySigner = ".pcrpkey"
	sectionKernel       = ".linux"
	sectionInitrd       = ".initrd"
)

// uefiEvent is one event of a replayed register at its position.
type uefiEvent struct {
	evidence.Event
	pos    int
	digest []byte
}

// binding is how an event's recorded digests relate to bytes.
type binding int

const (
	// unbound bytes hash to none of the event's digests.
	unbound binding = iota
	// split bytes hash to some of the event's digests and not to all, or
	// the quoted bank's digest is not one of those they hash to.
	split
	// bound bytes hash to the event's digest in every bank it carries.
	bound
)

// bindingOf compares each digest of ev with the bytes, in the bank of that
// digest. A bank whose hash this build does not hold is not compared, except
// the quoted one: bytes it cannot be compared with are not bound.
func bindingOf(ev evidence.Event, quoted tpm2.TPMAlgID, matches func(digest []byte, bank tpm2.TPMAlgID) bool) binding {
	matched, differs, quotedMatched := 0, 0, false
	for bank, digest := range ev.Digests {
		hash, err := tpm2.TPMIAlgHash(bank).Hash()
		if err != nil || !hash.Available() {
			continue
		}
		if !matches(digest, bank) {
			differs++
			continue
		}
		matched++
		quotedMatched = quotedMatched || bank == quoted
	}
	switch {
	case matched == 0:
		return unbound
	case differs > 0 || !quotedMatched:
		return split
	}
	return bound
}

// digestIs reports whether digest is the digest of data in bank.
func digestIs(data, digest []byte, bank tpm2.TPMAlgID) bool {
	hash, err := tpm2.TPMIAlgHash(bank).Hash()
	if err != nil || !hash.Available() {
		return false
	}
	h := hash.New()
	h.Write(data)
	return subtle.ConstantTimeCompare(h.Sum(nil), digest) == 1
}

// uefiAppraisal collects the claims and the failures of one log.
type uefiAppraisal struct {
	bank      tpm2.TPMAlgID
	algorithm string
	events    map[int][]uefiEvent
	// reported are the events a stage table's claims already name.
	reported     map[[2]int]bool
	claims       []placedStage
	unclassified []placedStage
	failures     []string
	contents     int
}

// appraiseUEFI makes the PC and UEFI claims of a replayed log, and names
// each event that fails the check. A log with a failure makes no claim. A
// log that no separator and no unified kernel image marks as a PC or UEFI
// one makes neither, apart from its malformed variable events, and the
// hidden registers when one of them could have held the mark. An event
// that stages already name, or that a stage table left unlisted, is not
// reported a second time as unclassified.
func appraiseUEFI(replay *bootReplay, stages ...StageList) (firmware, boot StageList, failures []string) {
	if replay == nil {
		return nil, nil, nil
	}
	hash, err := tpm2.TPMIAlgHash(replay.bank).Hash()
	if err != nil {
		return nil, nil, nil
	}
	u := &uefiAppraisal{
		bank: replay.bank, algorithm: bankName(hash),
		events: replay.uefiEvents(), reported: map[[2]int]bool{},
		failures: malformedVariables(replay),
	}
	if !u.uefiLog() {
		if len(u.failures) > 0 || !hidesMarker(replay.hidden) {
			return nil, nil, u.failures
		}
		// The registers that would mark the log are among the hidden ones:
		// whether it is a PC's was not proven, so they are reported.
		u.hiddenRegisters(replay.hidden, stages)
		return u.lists()
	}
	for _, list := range stages {
		for _, c := range list {
			if c.Register != nil && c.Position != nil {
				u.reported[[2]int{int(*c.Register), int(*c.Position)}] = true
			}
		}
	}
	u.firmwareImages(pcrFirmware)
	u.firmwareImages(pcrOptionROM)
	u.secureBoot()
	sections := u.unifiedImageSections()
	u.bootManager(len(sections) > 0)
	u.kernelInputs(sections)
	u.hiddenRegisters(replay.hidden, stages)
	if len(u.failures) > 0 {
		return nil, nil, u.failures
	}
	return u.lists()
}

// judgeUEFI makes result's PC and UEFI claims from replay and returns the
// baseline with what they found. A log that fails the check makes the
// baseline forged, and a forged baseline leaves no claim of any stage.
func judgeUEFI(replay *bootReplay, baseline AppraisalCheck, result *AttestationResult) AppraisalCheck {
	firmware, boot, failures := appraiseUEFI(replay, result.FirmwareStages, result.BootStages)
	if found := unreportedFailures(replay, failures); len(found) > 0 {
		baseline = mergeBaseline(baseline, AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalForged, Reason: joinStages(found)})
	}
	if baseline.Outcome == AppraisalForged {
		result.FirmwareStages, result.BootStages = nil, nil
		return baseline
	}
	result.UEFIFirmware, result.UEFIBoot = firmware, boot
	return baseline
}

// unreportedFailures returns failures without repeats and without those the
// stage table's judgment of replay already reported: it names malformed
// variables too. The findings themselves are compared, never the baseline's
// reason, which names only the first of them and may quote one in another.
func unreportedFailures(replay *bootReplay, failures []string) []string {
	if len(failures) == 0 {
		return nil
	}
	reported := make(map[string]bool, len(replay.judged)+len(failures))
	for _, finding := range replay.judged {
		reported[finding] = true
	}
	var found []string
	for _, failure := range failures {
		if !reported[failure] {
			reported[failure] = true
			found = append(found, failure)
		}
	}
	return found
}

// uefiEvents returns the events of each replayed register, in order.
func (r *bootReplay) uefiEvents() map[int][]uefiEvent {
	out := make(map[int][]uefiEvent, len(r.registers))
	for _, ev := range r.log.Events {
		if ev.Type == evidence.EventNoAction {
			continue
		}
		if _, replayed := r.registers[ev.PCR]; !replayed {
			continue
		}
		out[ev.PCR] = append(out[ev.PCR], uefiEvent{Event: ev, pos: len(out[ev.PCR]), digest: ev.Digests[r.bank]})
	}
	return out
}

// uefiLog reports whether a digest of the log marks it as a PC or UEFI one:
// a separator in a firmware register, or a unified kernel image's section
// name in PCR 11.
func (u *uefiAppraisal) uefiLog() bool {
	for pcr := 0; pcr <= pcrLastFirmware; pcr++ {
		if u.separator(pcr) >= 0 {
			return true
		}
	}
	for _, ev := range u.events[pcrUnifiedImage] {
		if u.sectionNamed(ev) != "" {
			return true
		}
	}
	return false
}

// hidesMarker reports whether a hidden register is one uefiLog reads: a
// firmware register, or PCR 11.
func hidesMarker(hidden []int) bool {
	return slices.ContainsFunc(hidden, func(pcr int) bool {
		return pcr <= pcrLastFirmware || pcr == pcrUnifiedImage
	})
}

// isSeparator reports whether the event's digest is a separator's.
func (u *uefiAppraisal) isSeparator(ev uefiEvent) bool {
	for _, value := range separatorValues {
		if digestIs(value, ev.digest, u.bank) {
			return true
		}
	}
	return false
}

// separator returns the position of the first separator of register pcr, or
// -1 when it has none.
func (u *uefiAppraisal) separator(pcr int) int {
	for _, ev := range u.events[pcr] {
		if u.isSeparator(ev) {
			return ev.pos
		}
	}
	return -1
}

// checkSeparators fails a separator whose data or type is not a
// separator's, and an event sent as a separator whose digest is not one's.
func (u *uefiAppraisal) checkSeparators(pcr int) {
	for _, ev := range u.events[pcr] {
		switch {
		case !u.isSeparator(ev):
			if ev.Type == evSeparator {
				u.failType(ev)
			}
		case ev.Type != evSeparator:
			u.failType(ev)
		case u.dataBinding(ev) != bound:
			u.failData(ev)
		}
	}
}

// dataBinding compares the event's digests with its whole data.
func (u *uefiAppraisal) dataBinding(ev uefiEvent) binding {
	return bindingOf(ev.Event, u.bank, func(digest []byte, bank tpm2.TPMAlgID) bool {
		return digestIs(ev.Data, digest, bank)
	})
}

// firmwareImages classes the events of PCR 0 (the first measurement, then
// firmware) and PCR 2 (option ROMs). Only what stands before the separator
// was measured by the firmware.
func (u *uefiAppraisal) firmwareImages(pcr int) {
	u.checkSeparators(pcr)
	separator := u.separator(pcr)
	for _, ev := range u.events[pcr] {
		if ev.pos == separator {
			continue
		}
		if ev.pos > separator {
			u.leaveUnclassified(ev)
			continue
		}
		stage := UEFIStageOptionROM
		if pcr == pcrFirmware {
			stage = UEFIStageFirmware
			if ev.pos == 0 {
				stage = UEFIStageFirstMeasurement
			}
		}
		if typeDisagrees(pcr, ev.Type) {
			u.failType(ev)
			continue
		}
		u.measured(stage, ev, nil)
	}
}

// typeDisagrees reports whether an event type names the other of firmware
// and option ROM than the register does: a driver or an application in PCR
// 0, the firmware's own root of trust in PCR 2.
func typeDisagrees(pcr int, eventType uint32) bool {
	if pcr == pcrFirmware {
		switch eventType {
		case evEFIBootApplication, evEFIBootServicesDriver, evEFIRuntimeDriver:
			return true
		}
		return false
	}
	return eventType == evSCRTMContents || eventType == evSCRTMVersion
}

// secureBoot classes the events of PCR 7. The variables before the separator
// are the Secure Boot configuration. One after it is claimed as an authority,
// unless it is SecureBoot, PK, KEK or dbx, which is left unclassified; the
// claim alone does not show that the variable verified an image.
// malformedVariables has failed each variable event that does not parse or
// that its data does not hash to.
func (u *uefiAppraisal) secureBoot() {
	u.checkSeparators(pcrSecureBoot)
	separator := u.separator(pcrSecureBoot)
	events := u.events[pcrSecureBoot]
	count := map[string]int{}
	// unread is set by an event before the separator whose data is neither a
	// variable nor what was measured: it may be another value of any of them.
	unread := false
	for _, ev := range events {
		switch {
		case ev.pos >= separator:
		case variableDataParses(ev.Data):
			count[secureBootStage(ev.Data)]++
		case u.dataBinding(ev) != bound:
			unread = true
		}
	}
	for _, ev := range events {
		if ev.pos == separator {
			continue
		}
		if separator < 0 || !variableDataParses(ev.Data) {
			u.leaveUnclassified(ev)
			continue
		}
		stage, value := secureBootStage(ev.Data), variableValue(ev.Data)
		if ev.pos > separator {
			switch {
			case stage != UEFIStageSecureBootConfig && stage != UEFIStageSignatureDB:
				// A configuration variable measured again after the
				// separator verified no image.
				u.leaveUnclassified(ev)
			case ev.Type == evEFIVariableDriverConfig:
				u.failType(ev)
			default:
				u.measured(UEFIStageSecureBootAuthority, ev, value)
			}
			continue
		}
		switch {
		case ev.Type == evEFIVariableAuthority:
			u.failType(ev)
		case stage == UEFIStageSecureBootConfig:
			u.measured(stage, ev, nil)
		case unread || count[stage] > 1:
			// Two values of one variable, or an event that may be the
			// second: none is the state.
			u.leaveUnclassified(ev)
		case stage == UEFIStageSecureBoot && len(value) > 0 && (len(value) > 1 || value[0] > 1):
			u.fail(ev, "holds no Secure Boot state")
		default:
			u.measured(stage, ev, value)
		}
	}
}

// secureBootStage is the stage of a parsed variable by its vendor GUID and
// name, or UEFIStageSecureBootConfig for one with no stage of its own.
func secureBootStage(data []byte) string {
	name := variableName(data)
	switch {
	case bytes.Equal(data[:16], efiGlobalVariable):
		switch name {
		case "SecureBoot":
			return UEFIStageSecureBoot
		case "PK":
			return UEFIStagePlatformKey
		case "KEK":
			return UEFIStageKeyExchangeKey
		}
	case bytes.Equal(data[:16], efiImageSecurityDatabase):
		switch name {
		case "db":
			return UEFIStageSignatureDB
		case "dbx":
			return UEFIStageForbiddenDB
		}
	}
	return UEFIStageSecureBootConfig
}

// variableName returns the name of a parsed UEFI_VARIABLE_DATA.
func variableName(data []byte) string {
	nameLen := binary.LittleEndian.Uint64(data[16:24])
	return string(utf16.Decode(utf16Units(data[32 : 32+2*nameLen])))
}

// variableValue returns the variable's data in a parsed UEFI_VARIABLE_DATA.
func variableValue(data []byte) []byte {
	nameLen := binary.LittleEndian.Uint64(data[16:24])
	return data[32+2*nameLen:]
}

// utf16Units splits little-endian UTF-16 bytes of even length.
func utf16Units(raw []byte) []uint16 {
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	return units
}

// sectionNamed returns the unified kernel image section whose name the
// event's digest covers (the name and its terminating zero), or "".
func (u *uefiAppraisal) sectionNamed(ev uefiEvent) string {
	for _, section := range imageSections {
		if digestIs(append([]byte(section), 0), ev.digest, u.bank) {
			return section
		}
	}
	return ""
}

// unifiedImageSections classes the events of PCR 11: the stub of a unified
// kernel image measures each section as its name, then its contents. It
// returns the contents event of each section it classed. With no section
// name the register holds nothing this verifier knows.
func (u *uefiAppraisal) unifiedImageSections() map[string]uefiEvent {
	events := u.events[pcrUnifiedImage]
	names := make([]string, len(events))
	count := map[string]int{}
	for i, ev := range events {
		// The event after a name is that section's contents, whatever its
		// digest is.
		if i > 0 && names[i-1] != "" {
			continue
		}
		names[i] = u.sectionNamed(ev)
		count[names[i]]++
	}
	sections := map[string]uefiEvent{}
	for i, ev := range events {
		section := ""
		if i > 0 {
			section = names[i-1]
		}
		if section == "" {
			// A name is reported with its contents, or by itself when it
			// has none or stands beside another of the same section.
			if names[i] == "" || count[names[i]] > 1 || i+1 == len(events) {
				u.leaveUnclassified(ev)
			}
			continue
		}
		if count[section] > 1 {
			u.leaveUnclassified(ev)
			continue
		}
		stage := UEFIStageSectionPrefix + section
		var contents []byte
		if section == sectionPolicySigner || section == sectionCommandLine {
			switch u.dataBinding(ev) {
			case bound:
				contents = ev.Data
			case split:
				u.failData(ev)
				continue
			case unbound:
				// The stub writes the section's name beside the digest.
				// Anything else presents itself as contents.
				if text, ok := utf16Text(ev.Data); len(ev.Data) > 0 && (!ok || text != section) {
					u.failData(ev)
					continue
				}
			}
		}
		if section == sectionPolicySigner {
			stage = UEFIStagePCRPolicySigner
		}
		sections[section] = ev
		u.measured(stage, ev, contents)
	}
	return sections
}

// bootManager classes the events of PCR 4. Each digest is over a loaded
// image, and nothing the replay authenticates tells a driver from a boot
// loader. One case is decided: when a unified kernel image measured its
// sections and one image alone was loaded after the separator, it is that
// image. The text of an image event is never read.
func (u *uefiAppraisal) bootManager(unified bool) {
	u.checkSeparators(pcrBootManager)
	separator := u.separator(pcrBootManager)
	var before, after []uefiEvent
	for _, ev := range u.events[pcrBootManager] {
		switch {
		case ev.pos == separator || u.isBootAction(ev):
		case separator < 0 || ev.pos < separator:
			before = append(before, ev)
		default:
			after = append(after, ev)
		}
	}
	if unified && len(after) == 1 && !u.isSeparator(after[0]) {
		image := after[0]
		after = nil
		switch image.Type {
		case evEFIBootServicesDriver, evEFIRuntimeDriver:
			u.failType(image)
		default:
			u.measured(UEFIStageUnifiedKernelImage, image, nil)
		}
	}
	for _, ev := range append(before, after...) {
		u.leaveUnclassified(ev)
	}
}

// isBootAction reports whether the event's digest is a boot action's.
func (u *uefiAppraisal) isBootAction(ev uefiEvent) bool {
	for _, action := range bootActions {
		if digestIs(action, ev.digest, u.bank) {
			return true
		}
	}
	return false
}

// kernelInputs classes the events of PCR 9 and 12. A command line is UTF-16
// text that hashes to its digest. A kernel or an initrd is an event whose
// digest is that of the unified kernel image's section: the digest is over
// the file, and the log holds only a description of it.
func (u *uefiAppraisal) kernelInputs(sections map[string]uefiEvent) {
	events := append(append([]uefiEvent(nil), u.events[pcrKernelFiles]...), u.events[pcrKernelConfig]...)
	isText := make([]bool, len(events))
	lines := map[string][]byte{}
	for i, ev := range events {
		if _, ok := utf16Text(ev.Data); ok && u.dataBinding(ev) == bound {
			isText[i] = true
			lines[string(ev.digest)] = ev.Data
		}
	}
	for i, ev := range events {
		text, ok := utf16Text(ev.Data)
		switch {
		case isText[i]:
			u.measured(UEFIStageCommandLine, ev, ev.Data)
			continue
		case u.dataBinding(ev) == split, ok && !strings.HasSuffix(text, initrdDescription):
			// Text that presents itself as a command line, and is not the
			// one that was measured.
			u.failData(ev)
			continue
		}
		if section, found := sections[sectionKernel]; found && bytes.Equal(section.digest, ev.digest) {
			u.measured(UEFIStageKernel, ev, nil)
			continue
		}
		if section, found := sections[sectionInitrd]; found && bytes.Equal(section.digest, ev.digest) {
			u.measured(UEFIStageInitrd, ev, nil)
			continue
		}
		// The kernel measures the command line it was given into PCR 9
		// under a description: the digest is that of the text itself.
		if line, found := lines[string(ev.digest)]; found {
			u.measured(UEFIStageCommandLine, ev, line)
			continue
		}
		u.leaveUnclassified(ev)
	}
}

// initrdDescription ends the text the stub writes beside the digest of an
// initrd it built ("Credentials initrd", "System extension initrd").
const initrdDescription = " initrd"

// utf16Text returns data as text when it is non-empty UTF-16 ended by its
// only zero.
func utf16Text(data []byte) (string, bool) {
	if len(data) < 4 || len(data)%2 != 0 {
		return "", false
	}
	units := utf16Units(data)
	for i, unit := range units {
		if (unit == 0) != (i == len(units)-1) {
			return "", false
		}
	}
	return string(utf16.Decode(units[:len(units)-1])), true
}

// measured adds the claim of an event under its stage. contents are the
// authenticated bytes the claim carries, if any.
func (u *uefiAppraisal) measured(stage string, ev uefiEvent, contents []byte) {
	if len(u.claims) >= maxUEFIClaims || len(contents) > maxUEFIContents-u.contents {
		u.leaveUnclassified(ev)
		return
	}
	u.contents += len(contents)
	claim := measuredClaim(stage, StageMeasured, ev.PCR, ev.pos, u.algorithm, ev.digest)
	claim.Contents = bytes.Clone(contents)
	u.claims = append(u.claims, placedStage{claim: claim, firmware: firmwareRegister(ev.PCR), pcr: ev.PCR, pos: ev.pos})
}

// leaveUnclassified reports an event by its place alone, unless a stage
// table's claims already do.
func (u *uefiAppraisal) leaveUnclassified(ev uefiEvent) {
	if u.reported[[2]int{ev.PCR, ev.pos}] {
		return
	}
	u.unclassified = append(u.unclassified, placedStage{
		claim:    measuredClaim("", StageUnclassified, ev.PCR, ev.pos, u.algorithm, ev.digest),
		firmware: firmwareRegister(ev.PCR), pcr: ev.PCR, pos: ev.pos,
	})
}

// hiddenRegisters reports, by register alone, each quoted register that only
// the submitted launch log took out of the replay: none of its events was
// proven, and leaving it out unsaid would let a submitter drop the Secure
// Boot state from the firmware claims. A register the stages already report
// so is not reported again.
func (u *uefiAppraisal) hiddenRegisters(hidden []int, stages []StageList) {
	said := map[uint32]bool{}
	for _, list := range stages {
		for _, c := range list {
			if c.Register != nil && c.Position == nil && c.Class == StageUnlisted {
				said[*c.Register] = true
			}
		}
	}
	for _, pcr := range hidden {
		claim := measuredClaim("", StageUnclassified, pcr, 0, "", nil)
		if said[*claim.Register] {
			continue
		}
		claim.Position = nil
		u.claims = append(u.claims, placedStage{claim: claim, firmware: firmwareRegister(pcr), pcr: pcr})
	}
}

// firmwareRegister reports whether a register's claims are the firmware
// layer's.
func firmwareRegister(pcr int) bool {
	return pcr == pcrFirmware || pcr == pcrOptionROM || pcr == pcrSecureBoot
}

func (u *uefiAppraisal) fail(ev uefiEvent, reason string) {
	u.failures = append(u.failures, "the event at PCR "+strconv.Itoa(ev.PCR)+" event "+strconv.Itoa(ev.pos)+" "+reason)
}

func (u *uefiAppraisal) failType(ev uefiEvent) {
	u.fail(ev, "has an event type that disagrees with what was measured")
}

func (u *uefiAppraisal) failData(ev uefiEvent) {
	u.fail(ev, "has data that does not match its recorded digest")
}

// lists returns the claims of the firmware and the boot layer by register
// and position.
func (u *uefiAppraisal) lists() (firmware, boot StageList, failures []string) {
	unclassified := u.unclassified
	if len(unclassified) > maxUnlistedStages {
		unclassified = collapseUnlisted(unclassified)
	}
	placed := append(append([]placedStage(nil), u.claims...), unclassified...)
	sort.SliceStable(placed, func(i, j int) bool {
		if placed[i].pcr != placed[j].pcr {
			return placed[i].pcr < placed[j].pcr
		}
		return placed[i].pos < placed[j].pos
	})
	for _, p := range placed {
		if p.firmware {
			firmware = append(firmware, p.claim)
		} else {
			boot = append(boot, p.claim)
		}
	}
	return firmware, boot, nil
}

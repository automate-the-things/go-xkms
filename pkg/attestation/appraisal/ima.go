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
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// The os layer: the list of files the Linux kernel measured (IMA), proven
// against the quoted register 10 and compared file by file with the signed
// reference values (docs/plans/3213.md). An entry of a measured buffer names
// no file: it is compared with the signed buffer names only, and no signed
// folder excuses it. Which of the two an entry measures is read from its
// quoted data, never from the list's template name (imaEntryKind). A name those
// data contradict (imaTemplateContradicts), and data that are neither a file's
// nor a buffer's, refuse an anchored list.
//
// The list is anchored only when a verified quote selects register 10, the
// register is not at its reset value, and the list replays to it. Then the
// entries up to the quoted value are judged and the claim is measured; any
// later entries are counted, not judged. An unanchored list (the register
// at reset, not quoted, or no verified quote) is still compared, so its
// failures are reported, but its claim is declared and its check never
// passes.

// imaBootAggregate is the path of the list's first entry, the digest of the
// boot registers.
const imaBootAggregate = "boot_aggregate"

// The values of IMAMeasurements.BootAggregate.
const (
	// imaBootMatched: the list's boot_aggregate equals the digest of the
	// quoted registers 0 to 9, so the list belongs to this boot.
	imaBootMatched = "matched"
	// imaBootDiffers: it does not.
	imaBootDiffers = "differs"
	// imaBootMissing: the list's first register 10 entry is not a
	// boot_aggregate.
	imaBootMissing = "missing"
	// imaBootNotCompared: the list has a boot_aggregate the quote cannot
	// confirm: its digest is not in the quoted bank, or the quote lacks one
	// of registers 0 to 9.
	imaBootNotCompared = "not_compared"
)

// The claim classes an IMAMeasurements carries.
const (
	imaClassMeasured = "measured"
	imaClassDeclared = "declared"
)

// imaBootRegisters is the number of registers, from 0, boot_aggregate
// covers in a SHA-256, SHA-384 or SHA-512 bank: the kernel hashes registers
// 0 to 7 and, for any bank but SHA-1, 8 and 9
// (security/integrity/ima/ima_crypto.c, ima_calc_boot_aggregate_tfm).
const imaBootRegisters = 10

// The signatures the kernel records in a sig field: it takes them from an
// extended attribute, whose first byte is its type
// (security/integrity/integrity.h, enum evm_ima_xattr_type) and whose size
// Linux bounds (include/uapi/linux/limits.h, XATTR_SIZE_MAX). An attribute of
// another type, a plain digest for one, is not recorded: the field stays empty
// (security/integrity/ima/ima_template_lib.c, ima_eventsig_init and
// ima_eventevmsig_init).
const (
	imaXattrDigsig         = 3 // EVM_IMA_XATTR_DIGSIG
	imaXattrPortableDigsig = 5 // EVM_XATTR_PORTABLE_DIGSIG
	imaXattrVerityDigsig   = 6 // IMA_VERITY_DIGSIG
	imaMaxXattrSize        = 64 << 10
)

// imaKind is what an entry measures, a file or a buffer, as far as its data
// show it.
type imaKind int

const (
	// imaKindUndecided: the entry's data fits a file and a buffer alike.
	imaKindUndecided imaKind = iota
	imaKindFile
	imaKindBuffer
	// imaKindNeither: the entry's data fits neither, so the kernel did not
	// record it.
	imaKindNeither
)

// imaEntryKind reports what the entry measures, from its template data alone.
// The list's template name is not covered by the quote, and ima-sig and
// ima-buf data have the same three fields, so either name can be written over
// the other; the result is the same under both. The two readings are decided
// apart. The field fits a file when it is empty or a signature
// (imaMaxXattrSize and the types beside it). It fits a buffer when it is not
// empty, since the kernel records no empty buffer, and its digest is the
// entry's own; a digest this process cannot compute rules no buffer out. An
// entry both fit is imaKindUndecided, one neither fits imaKindNeither. The
// other templates have field counts of their own and measure files.
func imaEntryKind(e *evidence.IMAEntry) imaKind {
	var field []byte
	switch e.Template {
	case evidence.IMATemplateNG, evidence.IMATemplateModsig:
		return imaKindFile
	case evidence.IMATemplateSig:
		field = e.Signature
	case evidence.IMATemplateBuf:
		field = e.Buffer
	default:
		return imaKindUndecided
	}
	if len(field) == 0 {
		return imaKindFile
	}
	file := false
	switch field[0] {
	case imaXattrDigsig, imaXattrPortableDigsig, imaXattrVerityDigsig:
		file = len(field) <= imaMaxXattrSize
	}
	buffer := true
	if e.FileHash.Available() {
		h := e.FileHash.New()
		h.Write(field)
		buffer = bytes.Equal(h.Sum(nil), e.FileDigest)
	}
	switch {
	case file && buffer:
		return imaKindUndecided
	case file:
		return imaKindFile
	case buffer:
		return imaKindBuffer
	}
	return imaKindNeither
}

// imaTemplateContradicts reports whether the entry's data show that its
// template name was written over: under ima-sig a measured buffer, under
// ima-buf a file's signature. A file with an empty third field contradicts
// neither name, since a measurement rule may name the template its files are
// recorded under (template=). An undecided entry contradicts neither name
// either, and one of imaKindNeither is refused whatever its name.
func imaTemplateContradicts(e *evidence.IMAEntry, kind imaKind) bool {
	switch e.Template {
	case evidence.IMATemplateSig:
		return kind == imaKindBuffer
	case evidence.IMATemplateBuf:
		return kind == imaKindFile && len(e.Buffer) > 0
	}
	return false
}

// maxIMANamedPaths bounds each list of paths an appraisal names: a busy
// host lists more files than a result should carry, and the counts carry
// the rest.
const maxIMANamedPaths = 32

// maxIMAReasonPaths is the number of paths a check's reason names.
const maxIMAReasonPaths = 5

// maxIMANamedBytes bounds the bytes of the paths each list of an appraisal
// names (Forged, Unknown, Uncompared, ViolationPathsListed), whatever their
// number: a path is up to evidence.MaxIMAPath bytes, and a result is
// stored, returned and signed. Each list has its own budget, so the paths
// one list names never leave another, Forged above all, without room for
// its first path, which always fits: imaPath writes a path in at most
// three times evidence.MaxIMAPath bytes. A path over the budget is counted
// in Omitted, never named.
const maxIMANamedBytes = 16 << 10

// maxIMAReasonPathBytes bounds each path a check's reason quotes; a longer
// one is cut and marked with "...".
const maxIMAReasonPathBytes = 256

// IMAMeasurements is the os layer's evidence, the claim ima_measurements:
// what the appraisal of an IMA measurement list found. It holds counts and
// the paths of the files that did not affirm, never the list itself.
type IMAMeasurements struct {
	// Class is "measured" when a verified quote anchors the list,
	// "declared" otherwise: the claim classes of the claims registry, which
	// this package cannot import (the registry's tests import this package).
	Class string `json:"class"`
	// Unanchored is set when no verified quote proves the list.
	Unanchored bool `json:"unanchored,omitempty"`
	// Entries is the number of entries in the list; when the list holds
	// an UnsupportedTemplate, the number up to and including the first
	// entry of it, where the parse stops (that entry is counted in
	// Unjudged, and the rest of the list is not read).
	Entries int `json:"entries"`
	// Proven is the number of register 10 entries the quoted value proves,
	// from the start of the list to the point it reaches the quoted value;
	// Unjudged the number of entries after that point, or of the whole list
	// when it is unanchored. OtherRegister counts entries of another
	// register before that point: register 10 proves nothing about them, so
	// they are not judged and the list's coverage is incomplete.
	Proven        int `json:"proven"`
	Unjudged      int `json:"unjudged"`
	OtherRegister int `json:"other_register,omitempty"`
	// Matched is the number of files and measured buffers whose digest
	// equals the signed one; Excused the number of unlisted files in a folder the signed
	// reference values excuse.
	Matched int `json:"matched"`
	Excused int `json:"excused,omitempty"`
	// BootAggregate says whether the list is tied to the quoted boot: its
	// first register 10 entry, boot_aggregate, compared with the quoted
	// registers 0 to 9. "matched", "differs", "missing" (no such entry) or
	// "not_compared" (its digest is not in the quoted bank, or the quote
	// lacks one of the registers); empty when the list is not judged. Only
	// "matched" lets the check pass.
	BootAggregate string `json:"boot_aggregate,omitempty"`
	// A measured buffer is named by its recorded name in
	// the lists below, as a file is by its path.
	// Forged names files whose digest differs from the signed one, Unknown
	// files the signed reference values do not list (or list under several
	// paths the recorded name may stand for, with digests the entry matches
	// only some of) and entries whose data does not show whether they
	// measure a file or a buffer, because it fits both or neither (these are
	// never looked up, so they are named whatever reference values there
	// are), Uncompared files whose
	// digest algorithm they state no digest in. Each names at most 32
	// paths; Omitted counts the paths left out. Every path an appraisal
	// names is in its imaPath form: each '%' and each byte that is not
	// valid UTF-8 written %XX, which url.PathUnescape reverses.
	Forged     []string `json:"forged,omitempty"`
	Unknown    []string `json:"unknown,omitempty"`
	Uncompared []string `json:"uncompared,omitempty"`
	// Violations counts the entries in which the kernel recorded that it
	// could not measure a file. A violation extends a fixed value whatever
	// its path, so the quote proves that it occurred, never which file it
	// names: ViolationPathsListed are the paths as the list supplies them,
	// at most 32, unauthenticated.
	Violations           int      `json:"violations,omitempty"`
	ViolationPathsListed []string `json:"violation_paths_listed,omitempty"`
	Omitted              int      `json:"omitted,omitempty"`
	// UnsupportedTemplate names the first template the Verifier does not
	// read (it reads ima-ng, ima-sig, ima-modsig and ima-buf) when the list
	// holds one: the list is then not judged, and its check is absent, not forged.
	UnsupportedTemplate string `json:"unsupported_template,omitempty"`
}

// imaAppraisal carries an IMA list from its replay, before the boot
// baseline, to its comparison with the signed files after it.
type imaAppraisal struct {
	log    *evidence.IMALog
	replay *evidence.IMAReplay
	// judged is set when the list replays to a verified quote's register
	// 10: only then is the register left out of the fixed comparison.
	judged bool
	// unanchored says why the list is not anchored.
	unanchored string
	// failed is the check of a list that is malformed or does not replay.
	failed *AppraisalCheck
	// unsupported is set when the list goes on past its judged prefix with
	// an entry of a template this Verifier does not read: the check then
	// never passes, and says why.
	unsupported  string
	measurements *IMAMeasurements
	quote        *evidence.Quote
	bank         crypto.Hash
	proven       map[int][]byte
}

// replayIMA parses list and proves it against register 10 of the verified
// quote, when there is one.
func replayIMA(list []byte, quote *evidence.Quote, proven map[int][]byte) *imaAppraisal {
	a := &imaAppraisal{
		measurements: &IMAMeasurements{Class: imaClassDeclared, Unanchored: true},
		quote:        quote,
		proven:       proven,
	}
	log, err := evidence.ParseIMA(list)
	var unsupported *evidence.IMATemplateError
	switch {
	case errors.As(err, &unsupported):
		// A list of a template this Verifier does not read (the legacy
		// ima, for one) may be genuine: nothing in it contradicts the
		// quote, so it is unsupported, not forged. Register 10 stays in the fixed
		// comparison, unless the entries before it reach the quoted
		// value: that proven prefix is judged, and the unsupported
		// suffix is reported beside it (#3395).
		// The parse stops at the unsupported entry: the counts cover the
		// entries up to it and the entry itself, which is never judged.
		read := unsupported.Entry + 1
		a.measurements.UnsupportedTemplate = unsupported.Template
		a.measurements.Entries, a.measurements.Unjudged = read, read
		check := absentCheck(AppraisalCheckIMALog, "unsupported: "+err.Error())
		a.failed = &check
		if log == nil {
			return a
		}
		prefix := replayIMAPrefix(log, quote, proven)
		if !prefix.judged {
			return a
		}
		prefix.measurements.UnsupportedTemplate = unsupported.Template
		prefix.measurements.Entries = read
		prefix.measurements.Unjudged += read - len(log.Entries)
		prefix.unsupported = "unsupported: " + err.Error() + "; the entries before it reach the quoted value and are judged, the rest of the list was not read"
		return prefix
	case errors.Is(err, evidence.ErrIMALimit), errors.Is(err, evidence.ErrIMAUnavailable):
		// The Verifier's own bound, or a hash this process refuses
		// (GODEBUG=fips140=only), says nothing about the list: it is not
		// judged, never forged.
		check := absentCheck(AppraisalCheckIMALog, "not evaluated: "+err.Error())
		a.failed = &check
		return a
	case err != nil:
		a.failed = &AppraisalCheck{Name: AppraisalCheckIMALog, Outcome: AppraisalForged, Reason: err.Error()}
		return a
	}
	a.log = log
	return a.anchor(quote, proven)
}

// replayIMAPrefix replays the entries parsed before an unsupported
// template; its result is used only when it is judged.
func replayIMAPrefix(log *evidence.IMALog, quote *evidence.Quote, proven map[int][]byte) *imaAppraisal {
	a := &imaAppraisal{
		measurements: &IMAMeasurements{Class: imaClassDeclared, Unanchored: true},
		quote:        quote,
		proven:       proven,
		log:          log,
	}
	return a.anchor(quote, proven)
}

// anchor replays the parsed list to the quoted register 10 and records
// whether it is judged, unanchored or forged.
func (a *imaAppraisal) anchor(quote *evidence.Quote, proven map[int][]byte) *imaAppraisal {
	log := a.log
	a.measurements.Entries = len(log.Entries)
	a.measurements.Unjudged = len(log.Entries)

	value, quoted := proven[evidence.IMAPCR]
	switch {
	case quote == nil:
		a.unanchored = "unanchored: no verified quote"
		return a
	case !quoted || !slices.Contains(quote.Selected, evidence.IMAPCR):
		a.unanchored = "unanchored: the quote does not select register 10"
		return a
	}
	bank, err := tpm2.TPMIAlgHash(quote.Bank).Hash()
	if err != nil {
		a.unanchored = "unanchored: the quoted bank names no supported hash"
		return a
	}
	a.bank = bank
	r, err := log.Replay(bank, evidence.IMAPCR, value)
	switch {
	case errors.Is(err, evidence.ErrIMAReplay):
		a.failed = &AppraisalCheck{Name: AppraisalCheckIMALog, Outcome: AppraisalForged, Reason: err.Error()}
		return a
	case err != nil:
		a.unanchored = "unanchored: " + err.Error()
		return a
	case r.Unanchored || r.Proven == 0:
		// Register 10 is left out of the fixed comparison only for a list
		// that proves at least one extension of it.
		a.unanchored = "unanchored: register 10 is at its reset value"
		return a
	}
	a.replay, a.judged = r, true
	m := a.measurements
	m.Class, m.Unanchored = imaClassMeasured, false
	m.Proven, m.Unjudged, m.OtherRegister = r.Proven, r.Unjudged, r.OtherRegister
	return a
}

// judge compares the list's files with the signed reference values
// (manifest; nil when none verified), sets the os claims on result, and
// returns the ima-log check.
func (a *imaAppraisal) judge(manifest *refvalue.Manifest, result *AttestationResult) AppraisalCheck {
	result.IMAMeasurements = a.measurements
	if a.failed != nil {
		return *a.failed
	}
	// What the quote establishes (the list's boot_aggregate against the
	// quoted registers, and the violations it proves) is judged whatever
	// the reference values: only the file comparisons need them.
	files, folders, refs := osFilePolicy(manifest)
	if len(folders) > 0 {
		result.IMAPolicyExceptions = folders
	}

	entries := a.log.Entries
	if a.judged {
		entries = entries[:a.replay.Prefix]
	}
	// Signed buffers are compared even when the manifest carries no file
	// policy beside them (osFilePolicy).
	c := &imaCounts{m: a.measurements, compareFiles: refs == "", compareBuffers: refs == "" || len(files) > 0}
	excusing := folderSet(folders)
	byName := filesByName(files)
	m := a.measurements
	first := true
	for i := range entries {
		e := &entries[i]
		if e.PCR != evidence.IMAPCR {
			continue
		}
		if first && a.judged {
			m.BootAggregate = imaBootMissing
		}
		// A violation's data is not proven, so it contradicts no name; the
		// kernel records one for a file only.
		kind := imaKindFile
		if !e.Violation {
			kind = imaEntryKind(e)
			switch {
			case kind == imaKindNeither:
				c.neither.add(e.Path)
			case imaTemplateContradicts(e, kind):
				c.contradicted.add(e.Path)
			}
		}
		// A buffer's name is chosen by whoever has it measured (a keyring's
		// description, for one), so a buffer is never the boot_aggregate.
		if first && e.Path == imaBootAggregate && !e.Violation && kind == imaKindFile {
			first = false
			if a.judged {
				m.BootAggregate = a.bootAggregate(e)
			}
			continue
		}
		first = false
		c.file(e, kind, byName, excusing)
	}

	switch {
	case !a.judged:
		if refs != "" {
			reason := a.unanchored + "; " + refs
			switch {
			case c.compareBuffers:
				reason += c.summary()
			case c.undecided.total > 0:
				reason += "; " + c.undecidedReason()
			}
			return absentCheck(AppraisalCheckIMALog, strings.Join(append([]string{reason}, c.refusals()...), "; "))
		}
		return absentCheck(AppraisalCheckIMALog, strings.Join(append([]string{a.unanchored + c.summary()}, c.refusals()...), "; "))
	case m.BootAggregate == imaBootDiffers || c.contradicted.total > 0 || c.neither.total > 0 || c.forged > 0:
		var parts []string
		if m.BootAggregate == imaBootDiffers {
			parts = append(parts, "boot_aggregate does not match the quoted registers 0 to 9")
		}
		parts = append(parts, c.refusals()...)
		if c.forged > 0 {
			parts = append(parts, "files or buffers differ from the signed reference values: "+namePaths(m.Forged, c.forged))
		}
		return AppraisalCheck{Name: AppraisalCheckIMALog, Outcome: AppraisalForged, Reason: strings.Join(parts, "; ")}
	case refs != "" || m.BootAggregate != imaBootMatched || c.files == 0 || c.unlisted.total > 0 || c.undecided.total > 0 || c.uncompared > 0 || c.violations > 0 || m.OtherRegister > 0:
		var parts []string
		if refs != "" {
			parts = append(parts, refs)
		}
		if refs == "" && c.files == 0 {
			// boot_aggregate alone ties the list to the boot; it judges
			// no file, so nothing affirms the os executables.
			parts = append(parts, "the proven list names no file after boot_aggregate, so no file was judged")
		}
		switch m.BootAggregate {
		case imaBootMissing:
			parts = append(parts, "the list's first register 10 entry is not boot_aggregate, so nothing ties it to the quoted boot")
		case imaBootNotCompared:
			parts = append(parts, "boot_aggregate was not compared (its digest is not in the quoted bank, or the quote lacks one of registers 0 to 9), so nothing ties the list to the quoted boot")
		}
		if c.unlisted.total > 0 {
			parts = append(parts, "files or buffers the signed reference values do not list: "+c.unlisted.String())
		}
		if c.undecided.total > 0 {
			parts = append(parts, c.undecidedReason())
		}
		if c.uncompared > 0 {
			parts = append(parts, "files or buffers without a signed digest in their algorithm: "+namePaths(m.Uncompared, c.uncompared))
		}
		if c.violations > 0 {
			parts = append(parts, strconv.Itoa(c.violations)+" entries in which the kernel could not measure a file; the list, not the quote, names them: "+namePaths(m.ViolationPathsListed, c.violations))
		}
		if m.OtherRegister > 0 {
			parts = append(parts, strconv.Itoa(m.OtherRegister)+" entries of another register before the quoted value, which register 10 does not prove, are not judged")
		}
		if a.unsupported != "" {
			parts = append(parts, a.unsupported)
		}
		return absentCheck(AppraisalCheckIMALog, strings.Join(parts, "; "))
	case a.unsupported != "":
		return absentCheck(AppraisalCheckIMALog, a.unsupported+c.summary())
	}
	return AppraisalCheck{Name: AppraisalCheckIMALog, Outcome: AppraisalPass, Reason: c.summary()[2:]}
}

// osFilePolicy returns the signed os file policy of manifest (nil when
// none verified): its files, buffers and folders, or why there is none to
// compare a list with. A manifest without os-layer file or folder entries
// carries no file policy, so it never authorizes a list to replace register
// 10's signed value (verifier.go keeps the register in the fixed
// comparison). One that names buffers alone is such a manifest: its buffers
// are returned beside the reason, and the list's buffers are still compared
// with them.
func osFilePolicy(manifest *refvalue.Manifest) (map[string]refvalue.File, []string, string) {
	if manifest == nil {
		return nil, nil, "not evaluated: no signed reference values"
	}
	files, err := manifest.Files()
	if err != nil {
		return nil, nil, "reference values: " + err.Error()
	}
	folders, err := manifest.Folders()
	if err != nil {
		return nil, nil, "reference values: " + err.Error()
	}
	if len(files) == 0 && len(folders) == 0 {
		return nil, nil, reasonNoFilePolicy
	}
	isFile := func(f refvalue.File) bool { return !f.IsBuffer() }
	buffersOnly := len(folders) == 0 && !slices.ContainsFunc(slices.Collect(maps.Values(files)), isFile)
	// The os entries apply only to the one platform the register entries
	// name: with two, the attester may be the one they were not signed
	// for, so the policy is not evaluated and register 10 stays in the
	// fixed comparison.
	if err := manifest.BindFilePolicy(); err != nil {
		return nil, nil, "not evaluated: " + err.Error()
	}
	if buffersOnly {
		return files, nil, reasonNoFilePolicy
	}
	return files, folders, ""
}

// reasonNoFilePolicy is the ima-log check's reason when the signed
// reference values name no os file or folder.
const reasonNoFilePolicy = "not evaluated: the signed reference values carry no os file policy, so register 10 is compared with its signed value"

// hasOSFilePolicy reports whether manifest carries a usable os file
// policy, the one thing that lets a judged list replace register 10's
// signed value in the fixed comparison.
func hasOSFilePolicy(manifest *refvalue.Manifest) bool {
	_, _, why := osFilePolicy(manifest)
	return why == ""
}

// bootAggregate compares the judged list's boot_aggregate with the quoted
// registers 0 to 9. It returns imaBootMatched or imaBootDiffers, or
// imaBootNotCompared when the entry's digest is not in the quoted bank or
// the quote lacks one of the registers.
func (a *imaAppraisal) bootAggregate(e *evidence.IMAEntry) string {
	if e.FileHash != a.bank {
		return imaBootNotCompared
	}
	h := a.bank.New()
	for idx := range imaBootRegisters {
		value, ok := a.proven[idx]
		if !ok {
			return imaBootNotCompared
		}
		h.Write(value)
	}
	if !bytes.Equal(h.Sum(nil), e.FileDigest) {
		return imaBootDiffers
	}
	return imaBootMatched
}

// imaCounts counts the compared files by outcome.
type imaCounts struct {
	m                              *IMAMeasurements
	forged, uncompared, violations int
	// unlisted are the entries looked up without one signed answer, and
	// undecided those whose data fits a file and a buffer alike, which are
	// not looked up, whatever reference values there are; m.Unknown names both.
	unlisted, undecided imaNamed
	// contradicted are the entries whose data contradicts their template
	// name; each is also compared as what its data show. neither are those
	// whose data fits neither a file nor a buffer: they are not looked up, and
	// m.Unknown names them too.
	contradicted, neither imaNamed
	// files is the number of file entries compared after boot_aggregate;
	// a buffer is no file, so it is not counted.
	files int
	// compareFiles and compareBuffers say which entries there are signed
	// reference values to compare with; compareFiles implies compareBuffers.
	compareFiles, compareBuffers bool
	// named is the bytes of the paths each list of m names.
	named map[*[]string]int
}

// imaNamed counts entries a check's reason names, and holds the paths of the
// first maxIMAReasonPaths of them.
type imaNamed struct {
	paths []string
	total int
}

func (n *imaNamed) add(path string) {
	n.total++
	if len(n.paths) < maxIMAReasonPaths {
		n.paths = append(n.paths, imaPath(path))
	}
}

func (n *imaNamed) String() string { return namePaths(n.paths, n.total) }

// refusals names the entries the kernel did not record as the list gives them,
// one reason for each kind of fault: those whose data contradicts their
// template name, and those whose data fits neither a file nor a buffer.
func (c *imaCounts) refusals() []string {
	var parts []string
	if c.contradicted.total > 0 {
		parts = append(parts, "the template name contradicts the entry's own data: "+c.contradicted.String())
	}
	if c.neither.total > 0 {
		parts = append(parts, "the entry's own data is neither a file's nor a measured buffer's: "+c.neither.String())
	}
	return parts
}

// undecidedReason names the entries whose data fits a file and a buffer
// alike. It speaks of the signed reference values only when there are some to
// look an entry up in.
func (c *imaCounts) undecidedReason() string {
	reason := "entries that could be a file or a measured buffer by their data"
	if c.compareBuffers {
		reason += ", so they were not looked up in the signed reference values"
	}
	return reason + ": " + c.undecided.String()
}

// file compares one entry, of a file or of a measured buffer as kind says,
// with the signed files, buffers and folders. A file or a buffer there are no signed
// reference values for (compareFiles, compareBuffers) is not judged. The
// violations, which the quote proves, always are, and an entry whose data does
// not show one kind is always named in m.Unknown.
func (c *imaCounts) file(e *evidence.IMAEntry, kind imaKind, files map[imaKey][]refvalue.File, folders map[string]bool) {
	m := c.m
	if e.Violation {
		// The kernel records a violation for a file only.
		c.files++
		c.violations++
		m.Violations++
		c.name(&m.ViolationPathsListed, e.Path)
		return
	}
	buffer := kind == imaKindBuffer
	switch kind {
	case imaKindFile:
		c.files++
		if !c.compareFiles {
			return
		}
	case imaKindBuffer:
		if !c.compareBuffers {
			return
		}
	case imaKindNeither:
		// Nothing signed describes it, even when its digest is a signed
		// file's: judge refuses the list for it.
		c.name(&m.Unknown, e.Path)
		return
	default:
		// Read as a file and as a buffer the entry has two verdicts: a
		// signed key or folder of one kind never judges the other. Neither
		// affirms it.
		c.undecided.add(e.Path)
		c.name(&m.Unknown, e.Path)
		return
	}
	candidates := files[imaKey{name: e.Path, buffer: buffer}]
	if len(candidates) == 0 {
		// A folder allows unlisted files, never a buffer, whatever its name.
		if !buffer && excused(folders, e.Path) {
			m.Excused++
			return
		}
		c.unlisted.add(e.Path)
		c.name(&m.Unknown, e.Path)
		return
	}
	// The recorded name may stand for several signed paths (imaName): the
	// entry matches only when it matches each of them, and is forged only
	// when it differs from each. Any other mix leaves it unknown which
	// signed file the entry is, so it is not affirmed (#3255).
	var matched, differs, uncompared int
	for _, f := range candidates {
		var want []byte
		ok := false
		switch e.FileHash {
		case crypto.SHA256, crypto.SHA384, crypto.SHA512:
			want, ok = f.Digest(e.FileHash)
		}
		switch {
		case !ok:
			uncompared++
		case !bytes.Equal(want, e.FileDigest):
			differs++
		default:
			matched++
		}
	}
	switch len(candidates) {
	case matched:
		m.Matched++
	case differs:
		c.forged++
		c.name(&m.Forged, e.Path)
	case uncompared:
		c.uncompared++
		c.name(&m.Uncompared, e.Path)
	default:
		c.unlisted.add(e.Path)
		c.name(&m.Unknown, e.Path)
	}
}

// name adds path to list, or counts it as omitted when list is full.
func (c *imaCounts) name(list *[]string, path string) {
	path = imaPath(path)
	if len(*list) < maxIMANamedPaths && c.named[list]+len(path) <= maxIMANamedBytes {
		if c.named == nil {
			c.named = make(map[*[]string]int, 4)
		}
		c.named[list] += len(path)
		*list = append(*list, path)
		return
	}
	c.m.Omitted++
}

// summary describes the comparison, after a "; ".
func (c *imaCounts) summary() string {
	m := c.m
	s := "; " + strconv.Itoa(m.Matched) + " files and buffers match the signed reference values"
	if m.Excused > 0 {
		s += ", " + strconv.Itoa(m.Excused) + " are in signed folders"
	}
	if n := c.forged + c.unlisted.total + c.uncompared + c.violations; n > 0 {
		s += ", " + strconv.Itoa(n) + " do not"
	}
	if c.undecided.total > 0 {
		s += "; " + strconv.Itoa(c.undecided.total) + " could be a file or a measured buffer by their data and were not looked up"
	}
	if !m.Unanchored && m.Unjudged > 0 {
		s += "; " + strconv.Itoa(m.Unjudged) + " entries after the quoted value are not judged"
	}
	return s
}

// excused reports whether path is inside one of the signed folders, each
// an absolute path ending in "/". Paths are compared exactly. folders is
// indexed once (folderSet), and only the directory prefixes of path, each
// ending in "/", are looked up: the work is bounded by the path's length,
// whatever the number of signed folders. A path with a ".." component
// may name a file outside the folder its prefix names, so no folder
// excuses it.
func excused(folders map[string]bool, path string) bool {
	if len(folders) == 0 || hasParentComponent(path) {
		return false
	}
	for i := 0; i < len(path); i++ {
		if path[i] == '/' && folders[path[:i+1]] {
			return true
		}
	}
	return false
}

// hasParentComponent reports whether path has a ".." component.
func hasParentComponent(path string) bool {
	for component := range strings.SplitSeq(path, "/") {
		if component == ".." {
			return true
		}
	}
	return false
}

// maxFolderUnderscores bounds the underscores of a folder name folderSet
// can see fully signed: 2^16 signed variants of one folder.
const maxFolderUnderscores = 16

// imaName is the name the kernel records for path. Linux IMA writes an
// entry's n-ng field through ima_write_template_field_data, which replaces
// every space of a string field with "_" before the field is serialized
// and extended: the recorded name stands for each path that differs from
// it only by a space where it has "_", and a path with a space is never
// recorded as itself.
func imaName(path string) string {
	return strings.ReplaceAll(path, " ", "_")
}

// imaKey is what an entry is looked up by: its recorded name, and whether
// it is a measured buffer or a file. A signed file never judges a
// buffer that bears its path, nor a signed buffer a file of its name.
type imaKey struct {
	name   string
	buffer bool
}

// filesByName indexes the signed files by the name the kernel records for
// each (imaName): one name holds every signed path it may stand for. A
// signed buffer is indexed as signed: its key is the recorded name itself.
func filesByName(files map[string]refvalue.File) map[imaKey][]refvalue.File {
	out := make(map[imaKey][]refvalue.File, len(files))
	for path, f := range files {
		key := imaKey{name: path, buffer: f.IsBuffer()}
		if !key.buffer {
			key.name = imaName(path)
		}
		out[key] = append(out[key], f)
	}
	return out
}

// folderSet indexes the signed folders for excused, by the name the kernel
// records for each (imaName). A recorded folder name with k underscores
// stands for 2^k paths, each "_" a space or itself: the name excuses only
// when every one of them is a signed folder, so a folder signed with an
// underscore never excuses the files of a distinct space-named directory,
// nor one signed with a space those of its underscore twin. A name of over
// maxFolderUnderscores underscores never excuses.
func folderSet(folders []string) map[string]bool {
	variants := make(map[string]int, len(folders))
	for _, f := range slices.Compact(slices.Sorted(slices.Values(folders))) {
		variants[imaName(f)]++
	}
	set := make(map[string]bool, len(variants))
	for name, signed := range variants {
		if k := strings.Count(name, "_"); k <= maxFolderUnderscores && signed == 1<<k {
			set[name] = true
		}
	}
	return set
}

// namePaths quotes the first paths of named; total is how many there are.
func namePaths(named []string, total int) string {
	n := min(len(named), maxIMAReasonPaths)
	quoted := make([]string, n)
	for i, p := range named[:n] {
		if len(p) > maxIMAReasonPathBytes {
			p = p[:maxIMAReasonPathBytes] + "..."
		}
		quoted[i] = strconv.Quote(p)
	}
	s := strings.Join(quoted, ", ")
	if total > n {
		s += " and " + strconv.Itoa(total-n) + " more"
	}
	return s
}

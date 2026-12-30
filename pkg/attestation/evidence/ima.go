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

package evidence

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// The Linux kernel's integrity measurement list (IMA), in its binary form
// (securityfs ima/binary_runtime_measurements). Each entry is, in the byte
// order the kernel writes with ima_canonical_fmt (little-endian):
//
//	u32  register (PCR) the entry was extended into
//	[20] SHA-1 template digest
//	u32  template name length, then the name
//	u32  template data length, then the data
//
// For the templates this package reads the template data is a series of
// fields, each a u32 length then its bytes. Every one starts with d-ng
// ("<algo>:\0" then the digest) and n-ng (the name with its terminating
// NUL); ima-sig adds sig, ima-modsig adds sig, d-modsig (as d-ng, the
// digest of the file without its appended signature) and modsig (that
// signature), and ima-buf adds buf (the measured buffer). The kernel writes
// d-modsig and modsig empty for a file without an appended signature.
// The kernel extends each bank with the bank's hash of the template data;
// a violation entry carries an all-zero template digest and is extended as
// all 0xFF bytes. The SHA-1 template digest in the list is checked against
// the template data of every other entry (a list whose recorded digest
// was altered is malformed), and recognises a violation; the replay never
// reads it: every digest is computed again in the bank that was quoted.

// Limits on a measurement list.
const (
	// IMAPCR is the register the kernel extends by default.
	IMAPCR = 10
	// MaxIMASize bounds the size of a measurement list in bytes.
	MaxIMASize = 64 << 20
	// MaxIMAEntries bounds the number of entries in a measurement list.
	MaxIMAEntries = 1_000_000
	// MaxIMAPath bounds an entry's path (its n-ng field) in bytes, its
	// terminating NUL included: the kernel's PATH_MAX. A longer one is
	// malformed, so no single path can hold the list's whole size budget.
	MaxIMAPath = 4096

	imaTemplateDigestSize = 20
	imaMaxTemplateName    = 255
	imaMaxPCR             = 23
)

// The templates whose data the parser reads.
const (
	IMATemplateNG     = "ima-ng"
	IMATemplateSig    = "ima-sig"
	IMATemplateModsig = "ima-modsig"
	// IMATemplateBuf is the template of a measured buffer, not of a file:
	// its entry's Path is the buffer's name (kexec-cmdline, for one).
	IMATemplateBuf = "ima-buf"
)

// imaTemplateFields is the number of fields of each template the parser
// reads.
var imaTemplateFields = map[string]int{
	IMATemplateNG:     2,
	IMATemplateSig:    3,
	IMATemplateModsig: 5,
	IMATemplateBuf:    3,
}

var (
	// ErrIMAMalformed reports a measurement list that cannot be parsed.
	ErrIMAMalformed = errors.New("evidence: malformed IMA measurement list")

	// ErrIMALimit reports a measurement list over MaxIMASize or
	// MaxIMAEntries: a bound of this package, which says nothing about
	// whether the list is genuine.
	ErrIMALimit = errors.New("evidence: IMA measurement list is over the parser's limits")

	// ErrIMATemplate reports an entry whose template is not ima-ng,
	// ima-sig, ima-modsig or ima-buf; the error names the template.
	ErrIMATemplate = errors.New("evidence: IMA template is not ima-ng, ima-sig, ima-modsig or ima-buf")

	// ErrIMAReplay reports a list in which no point reaches the quoted
	// register value: an entry was altered, removed or moved.
	ErrIMAReplay = errors.New("evidence: no point in the IMA measurement list reaches the quoted register")

	// ErrIMAUnavailable reports a list this process cannot check: the
	// SHA-1 its template digests need is refused (GODEBUG=fips140=only).
	// It says nothing about whether the list is genuine.
	ErrIMAUnavailable = errors.New("evidence: IMA measurement list cannot be checked in this process")

	// ErrIMABank reports a bank the replay does not compute, or a quoted
	// value of the wrong length for its bank.
	ErrIMABank = errors.New("evidence: IMA replay needs a SHA-256, SHA-384 or SHA-512 register value")
)

// IMATemplateError is the ErrIMATemplate of one entry: it names the entry
// and its template, so a caller can report a genuine list of an
// unsupported template (the legacy ima, for one) as unsupported, not as
// forged.
type IMATemplateError struct {
	// Entry is the entry's position in the list, from 0.
	Entry int
	// Template is the entry's template name, as the list supplies it.
	Template string
}

func (e *IMATemplateError) Error() string {
	return ErrIMATemplate.Error() + ": entry " + strconv.Itoa(e.Entry) + ": template " + strconv.Quote(e.Template)
}

// Unwrap makes errors.Is(err, ErrIMATemplate) hold.
func (e *IMATemplateError) Unwrap() error { return ErrIMATemplate }

// imaFileHash names the file digest algorithms of a d-ng field.
var imaFileHash = map[string]crypto.Hash{
	"sha1":   crypto.SHA1,
	"sha256": crypto.SHA256,
	"sha384": crypto.SHA384,
	"sha512": crypto.SHA512,
}

// IMAEntry is one entry of a measurement list.
type IMAEntry struct {
	// PCR is the register the entry was extended into.
	PCR int
	// Template is the template name, one of the IMATemplate constants, as
	// the list supplies it. Neither the entry's template digest nor the
	// register covers it: Kind says what the entry measures.
	Template string
	// Data is the template data, which the register's bank hashes.
	Data []byte
	// FileHashName is the file digest's algorithm as the kernel names it;
	// FileHash is that algorithm, or 0 when it is not SHA-1 or SHA-2.
	FileHashName string
	FileHash     crypto.Hash
	// FileDigest is the digest of the file, its appended signature
	// included, or of the buffer of an ima-buf entry.
	FileDigest []byte
	// Path is the file's path, or the buffer's name in an ima-buf entry,
	// exactly as the kernel wrote it.
	Path string
	// Signature is the signature field of an ima-sig or ima-modsig entry,
	// empty when the file carries none; nil for the other templates.
	Signature []byte
	// ModsigHashName, ModsigHash and ModsigDigest are, in an ima-modsig
	// entry of a file with an appended signature, the digest of the file
	// without that signature, named as FileHashName and FileHash name the
	// file's; Modsig is the signature. All are zero otherwise. None of them
	// is verified against the file or the signature.
	ModsigHashName string
	ModsigHash     crypto.Hash
	ModsigDigest   []byte
	Modsig         []byte
	// Buffer is the measured buffer of an ima-buf entry, as the list
	// records it; nil for the other templates.
	Buffer []byte
	// Violation is set when the kernel could not know the file's digest (the
	// file was open for writing while it was read).
	Violation bool
}

// IMAEntryKind is what an entry measures: a file or a buffer.
type IMAEntryKind int

const (
	// IMAKindUnknown: the entry's data fits a file and a buffer alike.
	IMAKindUnknown IMAEntryKind = iota
	// IMAKindFile: the entry measures a file.
	IMAKindFile
	// IMAKindBuffer: the entry measures a buffer.
	IMAKindBuffer
)

// Kind reports what the entry measures, from its template data alone. The
// list's template name is not covered by the quote, and ima-sig and ima-buf
// data have the same three fields, so either name can be written over the
// other; the result is the same under both. A file's third field is empty or
// a signature the kernel took from an extended attribute, whose first byte
// is its type. A buffer's is the measured buffer, which the kernel never
// records empty and whose digest is the entry's own. An entry both fit is
// IMAKindUnknown. The other templates have field counts of their own and
// measure files.
func (e *IMAEntry) Kind() IMAEntryKind {
	var field []byte
	switch e.Template {
	case IMATemplateNG, IMATemplateModsig:
		return IMAKindFile
	case IMATemplateSig:
		field = e.Signature
	case IMATemplateBuf:
		field = e.Buffer
	default:
		return IMAKindUnknown
	}
	if len(field) == 0 {
		return IMAKindFile
	}
	// A digest this process cannot compute rules nothing out.
	if e.FileHash.Available() {
		h := e.FileHash.New()
		h.Write(field)
		if !bytes.Equal(h.Sum(nil), e.FileDigest) {
			return IMAKindFile
		}
	}
	switch field[0] {
	case imaXattrDigsig, imaXattrPortableDigsig, imaXattrVerityDigsig:
		return IMAKindUnknown
	}
	return IMAKindBuffer
}

// The types of the signatures the kernel records in a sig field
// (security/integrity/integrity.h, enum evm_ima_xattr_type).
const (
	imaXattrDigsig         = 3 // EVM_IMA_XATTR_DIGSIG
	imaXattrPortableDigsig = 5 // EVM_XATTR_PORTABLE_DIGSIG
	imaXattrVerityDigsig   = 6 // IMA_VERITY_DIGSIG
)

// IMALog is a parsed measurement list.
type IMALog struct {
	Entries []IMAEntry
}

// IMAReplay is the result of replaying a list against a quoted register.
type IMAReplay struct {
	// Unanchored is set when the register is at its reset value and the
	// list is not empty: the kernel never extended the register, so no
	// entry is proven, whichever registers the entries name.
	Unanchored bool
	// Prefix is the number of entries, from the start of the list, up to
	// and including the one at which the register reaches the quoted value.
	Prefix int
	// Proven is the number of entries of the register within the prefix:
	// the entries the quoted value proves. It is at least 1 when the
	// replay succeeds and the list is not unanchored.
	Proven int
	// OtherRegister counts the entries of another register within the
	// prefix: this register proves nothing about them, so they are neither
	// proven nor judged, and the list's coverage is incomplete.
	OtherRegister int
	// Unjudged is the number of entries after the prefix.
	Unjudged int
	// Violations is the number of proven violation entries. The quote
	// proves that each occurred: a violation extends a fixed value.
	Violations int
	// ViolationPaths are the paths the list gives for those violations. A
	// violation extends the fixed value whatever its template data, so the
	// quote does not prove these paths: they are as the list supplies them.
	ViolationPaths []string
}

// ParseIMA parses the kernel's binary measurement list. It refuses a list
// over MaxIMASize bytes or MaxIMAEntries entries (ErrIMALimit), an empty list, and any
// template but ima-ng, ima-sig, ima-modsig and ima-buf. On an entry of
// another template the error is an *IMATemplateError and, when entries precede it, the log of
// those entries is returned with it; on any other error the log is nil.
// A process that refuses SHA-1 (GODEBUG=fips140=only) cannot check the
// template digests: the error is then ErrIMAUnavailable, never a panic.
func ParseIMA(data []byte) (*IMALog, error) {
	return parseIMA(data, MaxIMASize, MaxIMAEntries)
}

func parseIMA(data []byte, maxSize, maxEntries int) (*IMALog, error) {
	if len(data) > maxSize {
		return nil, &errs.Detail{Err: ErrIMALimit, Detail: "list is larger than " + strconv.Itoa(maxSize) + " bytes"}
	}
	if len(data) == 0 {
		return nil, imaFail(0, 0, "list is empty")
	}
	r := &imaReader{data: data}
	log := &IMALog{}
	for r.off < len(r.data) {
		if len(log.Entries) >= maxEntries {
			return nil, &errs.Detail{Err: ErrIMALimit, Detail: "list holds more than " + strconv.Itoa(maxEntries) + " entries"}
		}
		e, err := r.entry(len(log.Entries))
		if err != nil {
			// An entry of a template this package does not read ends the
			// parse; the entries before it are returned with the error, so
			// a caller can still judge a prefix the quote proves (#3395).
			var unsupported *IMATemplateError
			if errors.As(err, &unsupported) && len(log.Entries) > 0 {
				return log, err
			}
			return nil, err
		}
		log.Entries = append(log.Entries, *e)
	}
	return log, nil
}

// imaReader reads a measurement list.
type imaReader struct {
	data []byte
	off  int
}

func imaFail(offset, entry int, reason string) error {
	return &errs.Detail{Err: ErrIMAMalformed, Detail: "entry " + strconv.Itoa(entry) + " at byte " + strconv.Itoa(offset) + ": " + reason}
}

// bytes reads n bytes.
func (r *imaReader) bytes(n int, entry int, what string) ([]byte, error) {
	if n < 0 || n > len(r.data)-r.off {
		return nil, imaFail(r.off, entry, what+" runs past the end of the list")
	}
	b := r.data[r.off : r.off+n]
	r.off += n
	return b, nil
}

// u32 reads a little-endian u32 as an int.
func (r *imaReader) u32(entry int, what string) (int, error) {
	b, err := r.bytes(4, entry, what)
	if err != nil {
		return 0, err
	}
	v := binary.LittleEndian.Uint32(b)
	if uint64(v) > uint64(len(r.data)) {
		// Larger than the whole list: never a valid length or register.
		return 0, imaFail(r.off-4, entry, what+" is out of range")
	}
	return int(v), nil
}

// entry reads one entry.
func (r *imaReader) entry(n int) (*IMAEntry, error) {
	start := r.off
	pcr, err := r.u32(n, "register")
	if err != nil {
		return nil, err
	}
	if pcr > imaMaxPCR {
		return nil, imaFail(start, n, "register "+strconv.Itoa(pcr)+" is out of range")
	}
	digest, err := r.bytes(imaTemplateDigestSize, n, "template digest")
	if err != nil {
		return nil, err
	}
	nameLen, err := r.u32(n, "template name length")
	if err != nil {
		return nil, err
	}
	if nameLen == 0 || nameLen > imaMaxTemplateName {
		return nil, imaFail(start, n, "template name length "+strconv.Itoa(nameLen)+" is out of range")
	}
	name, err := r.bytes(nameLen, n, "template name")
	if err != nil {
		return nil, err
	}
	// The template is checked before any of its data is read: the legacy
	// ima template writes its digest where ima-ng writes the data length,
	// so its bytes must never be read as one.
	fields, ok := imaTemplateFields[string(name)]
	if !ok {
		return nil, &IMATemplateError{Entry: n, Template: string(name)}
	}
	dataLen, err := r.u32(n, "template data length")
	if err != nil {
		return nil, err
	}
	data, err := r.bytes(dataLen, n, "template data")
	if err != nil {
		return nil, err
	}
	// The entry owns its template data: Data and every field below are
	// slices of this copy, never of the caller's buffer, so reusing the
	// buffer cannot change what the replay hashes or what was reported.
	data = bytes.Clone(data)
	e := &IMAEntry{
		PCR:       pcr,
		Template:  string(name),
		Data:      data,
		Violation: isZero(digest),
	}
	if err := e.parseFields(data, fields, start, n); err != nil {
		return nil, err
	}
	if e.Violation {
		return e, nil
	}
	sum, err := imaTemplateDigest(data)
	if err != nil {
		return nil, &errs.Detail{Err: ErrIMAUnavailable, Detail: "entry " + strconv.Itoa(n) + " at byte " + strconv.Itoa(start) + ": " + err.Error()}
	}
	if !bytes.Equal(digest, sum) {
		// The kernel writes the SHA-1 of the template data: a recorded
		// digest that differs from it was altered, even when the replay
		// in the quoted bank, which never reads it, still passes (#3471).
		return nil, imaFail(start, n, "template digest is not the SHA-1 of the template data")
	}
	return e, nil
}

// imaTemplateDigest is the SHA-1 of template data, the digest the kernel
// records for an entry that is not a violation. crypto/x509, which this
// package imports, registers SHA-1. It returns an error, never a panic,
// when this process refuses SHA-1.
func imaTemplateDigest(data []byte) (sum []byte, err error) {
	// Under GODEBUG=fips140=only the SHA-1 digest panics at Sum
	// (docs/fips/README.md): the refusal is returned here, so an ordinary
	// list is reported as not evaluated instead of ending the process.
	defer func() {
		if r := recover(); r != nil {
			sum, err = nil, fmt.Errorf("the SHA-1 template digest is unavailable in this process: %v", r)
		}
	}()
	h := crypto.SHA1.New()
	h.Write(data)
	return h.Sum(nil), nil
}

// digestField reads a digest field, d-ng or d-modsig: the algorithm's name,
// ":", a NUL and the digest, whose length must be the algorithm's when it is
// one this package knows (hash is 0 otherwise).
func digestField(field []byte, what string, start, n int) (name string, hash crypto.Hash, digest []byte, err error) {
	algo, digest, ok := bytes.Cut(field, []byte{':', 0})
	if !ok || len(algo) == 0 {
		return "", 0, nil, imaFail(start, n, what+" field does not name its algorithm")
	}
	name = string(algo)
	if h, known := imaFileHash[name]; known {
		if len(digest) != h.Size() {
			return "", 0, nil, imaFail(start, n, what+" digest length does not match "+name)
		}
		hash = h
	}
	return name, hash, digest, nil
}

// parseFields reads the fields of data, the template data of e.Template.
func (e *IMAEntry) parseFields(data []byte, fields, start, n int) error {
	fr := &imaReader{data: data}
	var values [5][]byte
	for i := range fields {
		l, err := fr.u32(n, "template field length")
		if err != nil {
			return imaFail(start, n, "template data: "+err.Error())
		}
		v, err := fr.bytes(l, n, "template field")
		if err != nil {
			return imaFail(start, n, "template data: "+err.Error())
		}
		values[i] = v
	}
	if fr.off != len(data) {
		return imaFail(start, n, "template data holds bytes after its fields")
	}

	var err error
	if e.FileHashName, e.FileHash, e.FileDigest, err = digestField(values[0], "d-ng", start, n); err != nil {
		return err
	}

	if len(values[1]) > MaxIMAPath {
		return imaFail(start, n, "n-ng field is over "+strconv.Itoa(MaxIMAPath)+" bytes")
	}
	path, ok := bytes.CutSuffix(values[1], []byte{0})
	if !ok || len(path) == 0 || bytes.IndexByte(path, 0) >= 0 {
		return imaFail(start, n, "n-ng field is not a NUL-terminated name")
	}
	e.Path = string(path)
	switch e.Template {
	case IMATemplateSig:
		e.Signature = values[2]
	case IMATemplateBuf:
		e.Buffer = values[2]
	case IMATemplateModsig:
		e.Signature = values[2]
		// The kernel writes the two fields of an appended signature
		// together, or both empty.
		if (len(values[3]) == 0) != (len(values[4]) == 0) {
			return imaFail(start, n, "d-modsig and modsig fields are not both present")
		}
		if len(values[3]) == 0 {
			return nil
		}
		if e.ModsigHashName, e.ModsigHash, e.ModsigDigest, err = digestField(values[3], "d-modsig", start, n); err != nil {
			return err
		}
		e.Modsig = values[4]
	}
	return nil
}

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Replay extends register pcr, from its reset value, with each entry of
// that register, in the bank of hash, and finds the point at which it
// reaches quoted. Entries up to that point are proven; later ones are only
// counted. A register at its reset value with entries for it is unanchored.
// No point reaching quoted is ErrIMAReplay.
func (l *IMALog) Replay(hash crypto.Hash, pcr int, quoted []byte) (*IMAReplay, error) {
	switch hash {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512:
	default:
		return nil, &errs.Detail{Err: ErrIMABank, Detail: hash.String()}
	}
	if len(quoted) != hash.Size() {
		return nil, &errs.Detail{Err: ErrIMABank, Detail: "quoted value is " + strconv.Itoa(len(quoted)) + " bytes, " + hash.String() + " is " + strconv.Itoa(hash.Size())}
	}

	value := ResetValue(pcr, hash.Size())
	if bytes.Equal(value, quoted) {
		// The register was never extended, so it proves no entry: of its
		// own, or of another register. Only an empty list is consistent.
		if len(l.Entries) > 0 {
			return &IMAReplay{Unanchored: true, Unjudged: len(l.Entries)}, nil
		}
		return &IMAReplay{}, nil
	}

	invalid := bytes.Repeat([]byte{0xFF}, hash.Size())
	h := hash.New()
	for i, e := range l.Entries {
		if e.PCR != pcr {
			continue
		}
		digest := invalid
		if !e.Violation {
			h.Reset()
			h.Write(e.Data)
			digest = h.Sum(nil)
		}
		h.Reset()
		h.Write(value)
		h.Write(digest)
		value = h.Sum(value[:0])
		if bytes.Equal(value, quoted) {
			return l.proven(i+1, pcr), nil
		}
	}
	return nil, ErrIMAReplay
}

// proven reports the entries of register pcr among the first n as proven.
func (l *IMALog) proven(n, pcr int) *IMAReplay {
	r := &IMAReplay{Prefix: n, Unjudged: len(l.Entries) - n}
	for _, e := range l.Entries[:n] {
		if e.PCR != pcr {
			r.OtherRegister++
			continue
		}
		r.Proven++
		if e.Violation {
			r.Violations++
			r.ViolationPaths = append(r.ViolationPaths, e.Path)
		}
	}
	return r
}

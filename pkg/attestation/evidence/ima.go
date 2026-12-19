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
// For the templates ima-ng and ima-sig the template data is a series of
// fields, each a u32 length then its bytes: d-ng ("<algo>:\0" then the file
// digest), n-ng (the path with its terminating NUL) and, for ima-sig, sig.
// The kernel extends each bank with the bank's hash of the template data;
// a violation entry carries an all-zero template digest and is extended as
// all 0xFF bytes. The SHA-1 template digest in the list is never used here
// except to recognise a violation: every digest is computed again in the
// bank that was quoted.

// Limits on a measurement list.
const (
	// IMAPCR is the register the kernel extends by default.
	IMAPCR = 10
	// MaxIMASize bounds the size of a measurement list in bytes.
	MaxIMASize = 64 << 20
	// MaxIMAEntries bounds the number of entries in a measurement list.
	MaxIMAEntries = 1_000_000

	imaTemplateDigestSize = 20
	imaMaxTemplateName    = 255
	imaMaxPCR             = 23
)

// The templates whose data the parser reads.
const (
	IMATemplateNG  = "ima-ng"
	IMATemplateSig = "ima-sig"
)

var (
	// ErrIMAMalformed reports a measurement list that cannot be parsed, or
	// that is over MaxIMASize or MaxIMAEntries.
	ErrIMAMalformed = errors.New("evidence: malformed IMA measurement list")

	// ErrIMATemplate reports an entry whose template is not ima-ng or
	// ima-sig; the error names the template.
	ErrIMATemplate = errors.New("evidence: IMA template is not ima-ng or ima-sig")

	// ErrIMAReplay reports a list in which no point reaches the quoted
	// register value: an entry was altered, removed or moved.
	ErrIMAReplay = errors.New("evidence: no point in the IMA measurement list reaches the quoted register")

	// ErrIMABank reports a bank the replay does not compute, or a quoted
	// value of the wrong length for its bank.
	ErrIMABank = errors.New("evidence: IMA replay needs a SHA-256, SHA-384 or SHA-512 register value")
)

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
	// Template is the template name, ima-ng or ima-sig.
	Template string
	// Data is the template data, which the register's bank hashes.
	Data []byte
	// FileHashName is the file digest's algorithm as the kernel names it;
	// FileHash is that algorithm, or 0 when it is not SHA-1 or SHA-2.
	FileHashName string
	FileHash     crypto.Hash
	// FileDigest is the file's digest.
	FileDigest []byte
	// Path is the file's path, exactly as the kernel wrote it.
	Path string
	// Signature is the ima-sig signature field; nil for ima-ng.
	Signature []byte
	// Violation is set when the kernel could not know the file's digest (the
	// file was open for writing while it was read).
	Violation bool
}

// IMALog is a parsed measurement list.
type IMALog struct {
	Entries []IMAEntry
}

// IMAReplay is the result of replaying a list against a quoted register.
type IMAReplay struct {
	// Unanchored is set when the register is at its reset value and the
	// list holds entries for it: the kernel never extended the register, so
	// no entry is proven.
	Unanchored bool
	// Proven is the number of entries, from the start of the list, up to
	// and including the one at which the register reaches the quoted value.
	Proven int
	// OtherRegister counts the proven entries of another register: they are
	// within the proven part of the list, and this register proves nothing
	// about them.
	OtherRegister int
	// Unjudged is the number of entries after the proven ones.
	Unjudged int
	// Violations lists the paths of the proven violation entries.
	Violations []string
}

// ParseIMA parses the kernel's binary measurement list. It refuses a list
// over MaxIMASize bytes or MaxIMAEntries entries, an empty list, and any
// template but ima-ng and ima-sig.
func ParseIMA(data []byte) (*IMALog, error) {
	return parseIMA(data, MaxIMASize, MaxIMAEntries)
}

func parseIMA(data []byte, maxSize, maxEntries int) (*IMALog, error) {
	if len(data) > maxSize {
		return nil, imaFail(0, 0, "list is larger than "+strconv.Itoa(maxSize)+" bytes")
	}
	if len(data) == 0 {
		return nil, imaFail(0, 0, "list is empty")
	}
	r := &imaReader{data: data}
	log := &IMALog{}
	for r.off < len(r.data) {
		if len(log.Entries) >= maxEntries {
			return nil, imaFail(r.off, len(log.Entries), "list holds more than "+strconv.Itoa(maxEntries)+" entries")
		}
		e, err := r.entry(len(log.Entries))
		if err != nil {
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
	dataLen, err := r.u32(n, "template data length")
	if err != nil {
		return nil, err
	}
	data, err := r.bytes(dataLen, n, "template data")
	if err != nil {
		return nil, err
	}
	e := &IMAEntry{
		PCR:       pcr,
		Template:  string(name),
		Data:      data,
		Violation: isZero(digest),
	}
	var fields int
	switch e.Template {
	case IMATemplateNG:
		fields = 2
	case IMATemplateSig:
		fields = 3
	default:
		return nil, &errs.Detail{Err: ErrIMATemplate, Detail: "entry " + strconv.Itoa(n) + ": template " + strconv.Quote(e.Template)}
	}
	if err := e.parseFields(data, fields, start, n); err != nil {
		return nil, err
	}
	return e, nil
}

// parseFields reads the d-ng, n-ng and, for ima-sig, sig fields of data.
func (e *IMAEntry) parseFields(data []byte, fields, start, n int) error {
	fr := &imaReader{data: data}
	var values [3][]byte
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

	algo, digest, ok := bytes.Cut(values[0], []byte{':', 0})
	if !ok || len(algo) == 0 {
		return imaFail(start, n, "d-ng field does not name its algorithm")
	}
	e.FileHashName = string(algo)
	if h, known := imaFileHash[e.FileHashName]; known {
		if len(digest) != h.Size() {
			return imaFail(start, n, "file digest length does not match "+e.FileHashName)
		}
		e.FileHash = h
	}
	e.FileDigest = digest

	path, ok := bytes.CutSuffix(values[1], []byte{0})
	if !ok || len(path) == 0 || bytes.IndexByte(path, 0) >= 0 {
		return imaFail(start, n, "n-ng field is not a NUL-terminated name")
	}
	e.Path = string(path)
	if fields == 3 {
		e.Signature = values[2]
		if e.Signature == nil {
			e.Signature = []byte{}
		}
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
		for _, e := range l.Entries {
			if e.PCR == pcr {
				return &IMAReplay{Unanchored: true, Unjudged: len(l.Entries)}, nil
			}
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

// proven reports the first n entries as proven against register pcr.
func (l *IMALog) proven(n, pcr int) *IMAReplay {
	r := &IMAReplay{Proven: n, Unjudged: len(l.Entries) - n}
	for _, e := range l.Entries[:n] {
		switch {
		case e.PCR != pcr:
			r.OtherRegister++
		case e.Violation:
			r.Violations = append(r.Violations, e.Path)
		}
	}
	return r
}

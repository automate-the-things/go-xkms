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
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// imaTestEntry describes one entry of a test measurement list.
type imaTestEntry struct {
	pcr       uint32
	template  string
	algo      string
	digest    []byte
	path      string
	sig       []byte
	violation bool
	// modsigDigest and modsig are ima-modsig's d-modsig field, whole, and
	// its modsig field; buf is ima-buf's.
	modsigDigest, modsig, buf []byte
}

// imaField encodes one template field: its little-endian length and data.
func imaField(data []byte) []byte {
	out := binary.LittleEndian.AppendUint32(nil, uint32(len(data)))
	return append(out, data...)
}

// imaTemplateData encodes the template data of e as the kernel writes it.
func imaTemplateData(e imaTestEntry) []byte {
	d := append([]byte(e.algo+":\x00"), e.digest...)
	data := imaField(d)
	data = append(data, imaField(append([]byte(e.path), 0))...)
	switch e.template {
	case "ima-sig":
		data = append(data, imaField(e.sig)...)
	case "ima-modsig":
		data = append(data, imaField(e.sig)...)
		data = append(data, imaField(e.modsigDigest)...)
		data = append(data, imaField(e.modsig)...)
	case "ima-buf":
		data = append(data, imaField(e.buf)...)
	}
	return data
}

// encodeIMA encodes entries as the kernel's binary measurement list.
func encodeIMA(entries ...imaTestEntry) []byte {
	var out []byte
	for _, e := range entries {
		data := imaTemplateData(e)
		out = binary.LittleEndian.AppendUint32(out, e.pcr)
		if e.violation {
			out = append(out, make([]byte, 20)...)
		} else {
			// The SHA-1 template digest of the template data, as the
			// kernel writes it.
			h := crypto.SHA1.New()
			h.Write(data)
			out = append(out, h.Sum(nil)...)
		}
		out = binary.LittleEndian.AppendUint32(out, uint32(len(e.template)))
		out = append(out, e.template...)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(data)))
		out = append(out, data...)
	}
	return out
}

// imaExtend computes the register value the entries extend from the reset
// value in the bank of hash, the way the kernel extends it.
func imaExtend(hash crypto.Hash, entries ...imaTestEntry) []byte {
	value := make([]byte, hash.Size())
	for _, e := range entries {
		var digest []byte
		if e.violation {
			digest = bytes.Repeat([]byte{0xFF}, hash.Size())
		} else {
			h := hash.New()
			h.Write(imaTemplateData(e))
			digest = h.Sum(nil)
		}
		h := hash.New()
		h.Write(value)
		h.Write(digest)
		value = h.Sum(nil)
	}
	return value
}

func imaFile(path string) imaTestEntry {
	sum := sha256.Sum256([]byte(path))
	return imaTestEntry{pcr: IMAPCR, template: "ima-ng", algo: "sha256", digest: sum[:], path: path}
}

// imaModsigFile is the entry of a kernel module with a signature in its
// extended attributes and another appended to it.
func imaModsigFile(path string) imaTestEntry {
	e := imaFile(path)
	unsigned := sha256.Sum256([]byte("module"))
	e.template = "ima-modsig"
	e.sig = []byte{0x03, 0x02}
	e.modsigDigest = append([]byte("sha256:\x00"), unsigned[:]...)
	e.modsig = []byte("pkcs7")
	return e
}

// imaBuffer is the entry of a measured buffer.
func imaBuffer(name string, buf []byte) imaTestEntry {
	e := imaFile(name)
	sum := sha256.Sum256(buf)
	e.template, e.digest, e.buf = "ima-buf", sum[:], buf
	return e
}

func imaTestList() []imaTestEntry {
	boot := imaFile("boot_aggregate")
	sig := imaFile("/usr/bin/signed tool")
	sig.template = "ima-sig"
	sig.sig = []byte{0x03, 0x02, 0x04, 0x01}
	return []imaTestEntry{boot, imaFile("/usr/lib/systemd/systemd"), sig, imaFile("/usr/bin/bash")}
}

func TestIMA_AlteredRemovedOrMovedEntryIsRefused(t *testing.T) {
	list := imaTestList()
	quoted := imaExtend(crypto.SHA256, list...)

	altered := append([]imaTestEntry(nil), list...)
	altered[2].path = "/usr/bin/other tool"
	removed := append(append([]imaTestEntry(nil), list[:1]...), list[2:]...)
	moved := []imaTestEntry{list[0], list[2], list[1], list[3]}
	digest := append([]imaTestEntry(nil), list...)
	digest[1].digest = bytes.Repeat([]byte{0x5A}, sha256.Size)

	for name, entries := range map[string][]imaTestEntry{
		"altered path": altered, "altered digest": digest, "removed": removed, "moved": moved,
	} {
		t.Run(name, func(t *testing.T) {
			log, err := ParseIMA(encodeIMA(entries...))
			if err != nil {
				t.Fatalf("ParseIMA: %v", err)
			}
			_, err = log.Replay(crypto.SHA256, IMAPCR, quoted)
			if !errors.Is(err, ErrIMAReplay) {
				t.Fatalf("Replay err = %v, want ErrIMAReplay", err)
			}
		})
	}

	log, err := ParseIMA(encodeIMA(list...))
	if err != nil {
		t.Fatalf("ParseIMA: %v", err)
	}
	r, err := log.Replay(crypto.SHA256, IMAPCR, quoted)
	if err != nil {
		t.Fatalf("Replay of the unaltered list: %v", err)
	}
	if r.Proven != len(list) || r.Prefix != len(list) || r.Unjudged != 0 || r.Unanchored {
		t.Fatalf("replay = %+v", r)
	}
	if got := log.Entries[2]; got.Template != "ima-sig" || got.Path != "/usr/bin/signed tool" || !bytes.Equal(got.Signature, list[2].sig) ||
		got.FileHash != crypto.SHA256 || !bytes.Equal(got.FileDigest, list[2].digest) {
		t.Fatalf("entry 2 = %+v", got)
	}
}

// TestIMA_AlteredTemplateDigestIsRefused: the replay never reads the
// recorded SHA-1 template digest, so a change confined to it is caught by
// comparing it with the template data's SHA-1 (#3471).
func TestIMA_AlteredTemplateDigestIsRefused(t *testing.T) {
	list := imaTestList()
	data := encodeIMA(list...)
	if _, err := ParseIMA(data); err != nil {
		t.Fatalf("ParseIMA of the genuine list: %v", err)
	}
	// The second entry's template digest starts after the first entry
	// and the second entry's register.
	second := len(encodeIMA(list[0])) + 4
	for _, offset := range []int{4, second, second + 19} {
		altered := bytes.Clone(data)
		altered[offset] ^= 0x01
		if _, err := ParseIMA(altered); !errors.Is(err, ErrIMAMalformed) {
			t.Fatalf("ParseIMA with byte %d of a template digest altered: err = %v, want ErrIMAMalformed", offset, err)
		}
	}
}

func TestIMA_LongerListIsProvenToTheQuote(t *testing.T) {
	list := imaTestList()
	log, err := ParseIMA(encodeIMA(list...))
	if err != nil {
		t.Fatalf("ParseIMA: %v", err)
	}
	r, err := log.Replay(crypto.SHA256, IMAPCR, imaExtend(crypto.SHA256, list[:2]...))
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if r.Proven != 2 || r.Prefix != 2 || r.Unjudged != 2 || r.Unanchored {
		t.Fatalf("replay = %+v, want 2 proven and 2 unjudged", r)
	}

	// A register at its reset value with a list present is unanchored: no
	// entry is proven, and it is no error.
	r, err = log.Replay(crypto.SHA256, IMAPCR, make([]byte, sha256.Size))
	if err != nil {
		t.Fatalf("Replay at the reset value: %v", err)
	}
	if !r.Unanchored || r.Proven != 0 || r.Unjudged != len(list) {
		t.Fatalf("replay at the reset value = %+v", r)
	}

	// An entry of another register is not proven by this one.
	other := imaFile("/opt/other-register")
	other.pcr = 11
	mixed := []imaTestEntry{list[0], other, list[1]}
	log, err = ParseIMA(encodeIMA(mixed...))
	if err != nil {
		t.Fatalf("ParseIMA: %v", err)
	}
	r, err = log.Replay(crypto.SHA256, IMAPCR, imaExtend(crypto.SHA256, list[0], list[1]))
	if err != nil {
		t.Fatalf("Replay with another register: %v", err)
	}
	// The prefix reaches past the other register's entry, but that entry
	// is not counted as proven.
	if r.Prefix != 3 || r.Proven != 2 || r.OtherRegister != 1 || r.Unjudged != 0 {
		t.Fatalf("replay with another register = %+v, want prefix 3, 2 proven, 1 other", r)
	}
}

// TestIMA_ResetRegisterNeverProvesAnything: a register at its reset value
// was never extended, so a list holding only entries of other registers is
// unanchored too, never an empty successful replay.
func TestIMA_ResetRegisterNeverProvesAnything(t *testing.T) {
	other := imaFile("/opt/other-register")
	other.pcr = 11
	log, err := ParseIMA(encodeIMA(other, other))
	if err != nil {
		t.Fatalf("ParseIMA: %v", err)
	}
	r, err := log.Replay(crypto.SHA256, IMAPCR, make([]byte, sha256.Size))
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if !r.Unanchored || r.Proven != 0 || r.Prefix != 0 || r.Unjudged != 2 {
		t.Fatalf("replay of other registers at reset = %+v, want unanchored", r)
	}
	// Against a register that is not at reset, a list without one of its
	// entries reaches no point: refused.
	if _, err := log.Replay(crypto.SHA256, IMAPCR, imaExtend(crypto.SHA256, imaFile("/x"))); !errors.Is(err, ErrIMAReplay) {
		t.Fatalf("Replay without an entry of the register: err = %v, want ErrIMAReplay", err)
	}
}

func TestIMA_Violation(t *testing.T) {
	list := imaTestList()
	v := imaFile("/var/log/open-for-write.log")
	v.digest = make([]byte, sha256.Size)
	v.violation = true
	list = append(list[:2], append([]imaTestEntry{v}, list[2:]...)...)

	log, err := ParseIMA(encodeIMA(list...))
	if err != nil {
		t.Fatalf("ParseIMA: %v", err)
	}
	if !log.Entries[2].Violation || log.Entries[1].Violation {
		t.Fatal("violation entry not marked, or another entry marked")
	}
	r, err := log.Replay(crypto.SHA256, IMAPCR, imaExtend(crypto.SHA256, list...))
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if r.Violations != 1 || len(r.ViolationPaths) != 1 || r.ViolationPaths[0] != v.path {
		t.Fatalf("violations = %d %q, want 1 [%q]", r.Violations, r.ViolationPaths, v.path)
	}

	// The occurrence is proven, the path is not: a violation extends a
	// fixed value, so the same quote replays with another path in it.
	renamed := append([]imaTestEntry(nil), list...)
	renamed[2].path = "/etc/shadow"
	log2, err := ParseIMA(encodeIMA(renamed...))
	if err != nil {
		t.Fatalf("ParseIMA: %v", err)
	}
	r2, err := log2.Replay(crypto.SHA256, IMAPCR, imaExtend(crypto.SHA256, list...))
	if err != nil || r2.Violations != 1 || r2.ViolationPaths[0] != "/etc/shadow" {
		t.Fatalf("renamed violation = %+v, %v; want it replayed with the list's path", r2, err)
	}

	// A violation after the quote is not judged, so not reported.
	r, err = log.Replay(crypto.SHA256, IMAPCR, imaExtend(crypto.SHA256, list[:2]...))
	if err != nil || r.Violations != 0 || len(r.ViolationPaths) != 0 {
		t.Fatalf("replay before the violation = %+v, %v", r, err)
	}
}

func TestIMA_SHA256AndSHA384Banks(t *testing.T) {
	list := imaTestList()
	log, err := ParseIMA(encodeIMA(list...))
	if err != nil {
		t.Fatalf("ParseIMA: %v", err)
	}
	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		r, err := log.Replay(hash, IMAPCR, imaExtend(hash, list...))
		if err != nil {
			t.Fatalf("Replay(%v): %v", hash, err)
		}
		if r.Proven != len(list) {
			t.Fatalf("Replay(%v) proved %d of %d", hash, r.Proven, len(list))
		}
	}
	// The SHA-256 value does not replay in the SHA-384 bank.
	if _, err := log.Replay(crypto.SHA384, IMAPCR, imaExtend(crypto.SHA256, list...)); err == nil {
		t.Fatal("a SHA-256 value was accepted in the SHA-384 bank")
	}
	if _, err := log.Replay(crypto.SHA1, IMAPCR, make([]byte, 20)); !errors.Is(err, ErrIMABank) {
		t.Fatalf("SHA-1 bank err = %v, want ErrIMABank", err)
	}
}

func TestIMA_UnknownTemplateIsNamed(t *testing.T) {
	// The kernel's legacy ima record has no outer data length: the SHA-1
	// file digest follows the name, then the path's length and the path
	// without its NUL (ima_fs.c, ima_measurements_show). Digest bytes that
	// read as an impossible length must not hide the template's name.
	legacy := binary.LittleEndian.AppendUint32(nil, IMAPCR)
	legacy = append(legacy, bytes.Repeat([]byte{0x11}, 20)...)
	legacy = binary.LittleEndian.AppendUint32(legacy, 3)
	legacy = append(legacy, "ima"...)
	legacy = append(legacy, bytes.Repeat([]byte{0xFE}, 20)...)
	legacy = binary.LittleEndian.AppendUint32(legacy, uint32(len("/usr/bin/bash")))
	legacy = append(legacy, "/usr/bin/bash"...)
	_, err := ParseIMA(append(encodeIMA(imaFile("boot_aggregate")), legacy...))
	if !errors.Is(err, ErrIMATemplate) || !strings.Contains(err.Error(), `"ima"`) {
		t.Fatalf("legacy ima entry: err = %v, want ErrIMATemplate naming it", err)
	}

	for _, name := range []string{"ima-ngv2", "ima-sigv2"} {
		e := imaFile("/usr/bin/bash")
		e.template = name
		_, err := ParseIMA(encodeIMA(imaFile("boot_aggregate"), e))
		if !errors.Is(err, ErrIMATemplate) || !strings.Contains(err.Error(), `"`+name+`"`) {
			t.Fatalf("template %s: err = %v, want ErrIMATemplate naming it", name, err)
		}
		var te *IMATemplateError
		if !errors.As(err, &te) || te.Template != name || te.Entry != 1 {
			t.Fatalf("template %s: err = %#v, want IMATemplateError of entry 1", name, err)
		}
	}
}

// TestIMA_UnknownTemplateReturnsThePrefix: the entries parsed before an
// unsupported template are returned with the error (#3395); a list whose
// first entry is unsupported returns none.
func TestIMA_UnknownTemplateReturnsThePrefix(t *testing.T) {
	e := imaFile("/usr/bin/bash")
	e.template = "ima-ngv2"
	log, err := ParseIMA(encodeIMA(imaFile("boot_aggregate"), imaFile("/usr/bin/ls"), e))
	var unsupported *IMATemplateError
	if !errors.As(err, &unsupported) || unsupported.Entry != 2 {
		t.Fatalf("err = %v, want the template error of entry 2", err)
	}
	if log == nil || len(log.Entries) != 2 || log.Entries[1].Path != "/usr/bin/ls" {
		t.Fatalf("log = %+v, want the two entries before it", log)
	}
	if log, err := ParseIMA(encodeIMA(e)); !errors.Is(err, ErrIMATemplate) || log != nil {
		t.Fatalf("first entry unsupported: log = %+v, err = %v", log, err)
	}
}

// parseOne parses a list of boot_aggregate and e and returns e's entry.
func parseOne(t *testing.T, e imaTestEntry) (IMAEntry, error) {
	t.Helper()
	log, err := ParseIMA(encodeIMA(imaFile("boot_aggregate"), e))
	if err != nil {
		if log != nil {
			t.Fatalf("a refused list returned a log: %+v", log)
		}
		return IMAEntry{}, err
	}
	return log.Entries[1], nil
}

// TestIMA_ModsigEntryIsParsed: an ima-modsig entry carries the file's own
// digest, its signature, the digest without the appended signature and that
// signature; the last two are empty, together, for a file without one.
func TestIMA_ModsigEntryIsParsed(t *testing.T) {
	module := imaModsigFile("/usr/lib/modules/6.1/a.ko")
	got, err := parseOne(t, module)
	if err != nil {
		t.Fatalf("ParseIMA: %v", err)
	}
	unsigned := sha256.Sum256([]byte("module"))
	if got.Template != IMATemplateModsig || got.Path != module.path || got.FileHash != crypto.SHA256 || !bytes.Equal(got.FileDigest, module.digest) ||
		!bytes.Equal(got.Signature, module.sig) || !bytes.Equal(got.Modsig, module.modsig) || got.Buffer != nil ||
		got.ModsigHashName != "sha256" || got.ModsigHash != crypto.SHA256 || !bytes.Equal(got.ModsigDigest, unsigned[:]) {
		t.Fatalf("entry = %+v", got)
	}

	plain := imaFile("/usr/bin/bash")
	plain.template = "ima-modsig"
	got, err = parseOne(t, plain)
	if err != nil {
		t.Fatalf("without an appended signature: %v", err)
	}
	if !bytes.Equal(got.FileDigest, plain.digest) || got.Signature == nil || len(got.Signature) != 0 ||
		got.Modsig != nil || got.ModsigDigest != nil || got.ModsigHash != 0 || got.ModsigHashName != "" {
		t.Fatalf("entry without an appended signature = %+v", got)
	}

	// An algorithm this package does not know is named, not refused, as in
	// a d-ng field.
	other := module
	other.modsigDigest = []byte("sm3:\x00digest")
	if got, err = parseOne(t, other); err != nil || got.ModsigHashName != "sm3" || got.ModsigHash != 0 || string(got.ModsigDigest) != "digest" {
		t.Fatalf("unknown algorithm: entry = %+v, err = %v", got, err)
	}

	for name, change := range map[string]func(*imaTestEntry){
		"digest without a signature":  func(e *imaTestEntry) { e.modsig = nil },
		"signature without a digest":  func(e *imaTestEntry) { e.modsigDigest = nil },
		"digest names no algorithm":   func(e *imaTestEntry) { e.modsigDigest = []byte("digest") },
		"digest of the wrong length":  func(e *imaTestEntry) { e.modsigDigest = e.modsigDigest[:20] },
		"file digest, wrong length":   func(e *imaTestEntry) { e.digest = e.digest[:20] },
		"path over the bound":         func(e *imaTestEntry) { e.path = "/" + strings.Repeat("a", MaxIMAPath) },
		"path with a NUL byte within": func(e *imaTestEntry) { e.path = "/usr/\x00bin" },
	} {
		t.Run(name, func(t *testing.T) {
			e := module
			change(&e)
			if _, err := parseOne(t, e); !errors.Is(err, ErrIMAMalformed) {
				t.Fatalf("err = %v, want ErrIMAMalformed", err)
			}
		})
	}
	refuseFieldCount(t, module, 5)
}

// TestIMA_BufEntryIsParsed: an ima-buf entry carries the buffer's name, its
// digest and the buffer.
func TestIMA_BufEntryIsParsed(t *testing.T) {
	cmdline := imaBuffer("kexec-cmdline", []byte("root=/dev/sda1 quiet"))
	got, err := parseOne(t, cmdline)
	if err != nil {
		t.Fatalf("ParseIMA: %v", err)
	}
	if got.Template != IMATemplateBuf || got.Path != "kexec-cmdline" || got.FileHash != crypto.SHA256 || !bytes.Equal(got.FileDigest, cmdline.digest) ||
		!bytes.Equal(got.Buffer, cmdline.buf) || got.Signature != nil || got.Modsig != nil || got.ModsigDigest != nil {
		t.Fatalf("entry = %+v", got)
	}

	for name, change := range map[string]func(*imaTestEntry){
		"digest of the wrong length": func(e *imaTestEntry) { e.digest = e.digest[:20] },
		"no name":                    func(e *imaTestEntry) { e.path = "" },
		"name over the bound":        func(e *imaTestEntry) { e.path = strings.Repeat("a", MaxIMAPath) },
	} {
		t.Run(name, func(t *testing.T) {
			e := cmdline
			change(&e)
			if _, err := parseOne(t, e); !errors.Is(err, ErrIMAMalformed) {
				t.Fatalf("err = %v, want ErrIMAMalformed", err)
			}
		})
	}
	refuseFieldCount(t, cmdline, 3)
}

// refuseFieldCount checks that e's template data with its last field
// removed, or with one more field than its template's fields, is malformed.
// TestIMA_KindIsReadFromTheQuotedData: what an entry measures is read from
// its template data, so the template name, which the quote does not cover,
// never changes it.
func TestIMA_KindIsReadFromTheQuotedData(t *testing.T) {
	sum := func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
	signature := []byte{0x03, 0x02, 0x04, 0x01}
	for name, tc := range map[string]struct {
		algo          string
		digest, field []byte
		want          IMAEntryKind
	}{
		"file, no signature":          {"sha256", sum([]byte("bash")), nil, IMAKindFile},
		"empty file, no signature":    {"sha256", sum(nil), nil, IMAKindFile},
		"signed file":                 {"sha256", sum([]byte("bash")), signature, IMAKindFile},
		"buffer":                      {"sha256", sum([]byte("quiet")), []byte("quiet"), IMAKindBuffer},
		"either, IMA signature":       {"sha256", sum(signature), signature, IMAKindUnknown},
		"either, EVM signature":       {"sha256", sum([]byte{5, 2}), []byte{5, 2}, IMAKindUnknown},
		"either, fs-verity signature": {"sha256", sum([]byte{6, 2}), []byte{6, 2}, IMAKindUnknown},
		// The digest cannot be computed again, so it excludes no buffer.
		"unknown algorithm, signature": {"sm3", sum([]byte("bash")), signature, IMAKindUnknown},
		"unknown algorithm, buffer":    {"sm3", sum([]byte("quiet")), []byte("quiet"), IMAKindBuffer},
		"unknown algorithm, no field":  {"sm3", sum([]byte("bash")), nil, IMAKindFile},
	} {
		t.Run(name, func(t *testing.T) {
			e := imaTestEntry{pcr: IMAPCR, algo: tc.algo, digest: tc.digest, path: "/usr/bin/bash", sig: tc.field, buf: tc.field}
			for _, template := range []string{IMATemplateSig, IMATemplateBuf} {
				e.template = template
				got, err := parseOne(t, e)
				if err != nil {
					t.Fatalf("%s: ParseIMA: %v", template, err)
				}
				if got.Kind() != tc.want {
					t.Errorf("%s: Kind = %d, want %d", template, got.Kind(), tc.want)
				}
			}
		})
	}

	for _, e := range []imaTestEntry{imaFile("/usr/bin/bash"), imaModsigFile("/a.ko")} {
		got, err := parseOne(t, e)
		if err != nil || got.Kind() != IMAKindFile {
			t.Errorf("%s: Kind = %d, %v; want a file", e.template, got.Kind(), err)
		}
	}
	if got := (&IMAEntry{Template: "other"}).Kind(); got != IMAKindUnknown {
		t.Errorf("another template: Kind = %d, want unknown", got)
	}
}

func refuseFieldCount(t *testing.T, e imaTestEntry, fields int) {
	t.Helper()
	whole := imaTemplateData(e)
	end := 0
	for range fields - 1 {
		end += 4 + int(binary.LittleEndian.Uint32(whole[end:]))
	}
	for name, data := range map[string][]byte{
		"one field less": whole[:end],
		"one field more": append(bytes.Clone(whole), imaField([]byte("x"))...),
	} {
		h := crypto.SHA1.New()
		h.Write(data)
		list := binary.LittleEndian.AppendUint32(nil, e.pcr)
		list = append(list, h.Sum(nil)...)
		list = append(list, imaField([]byte(e.template))...)
		list = append(list, imaField(data)...)
		if _, err := ParseIMA(list); !errors.Is(err, ErrIMAMalformed) {
			t.Fatalf("%s, %s: err = %v, want ErrIMAMalformed", e.template, name, err)
		}
	}
}

// TestIMA_ModsigAndBufReplayInTheQuotedBank: the entries of both templates
// extend the quoted bank as the others do, and a change to a field only
// they carry is refused.
func TestIMA_ModsigAndBufReplayInTheQuotedBank(t *testing.T) {
	list := append(imaTestList(), imaModsigFile("/usr/lib/modules/6.1/a.ko"), imaBuffer("kexec-cmdline", []byte("quiet")), imaFile("/usr/bin/ls"))
	log, err := ParseIMA(encodeIMA(list...))
	if err != nil {
		t.Fatalf("ParseIMA: %v", err)
	}
	signature := append([]imaTestEntry(nil), list...)
	signature[4].modsig = []byte("other")
	buffer := append([]imaTestEntry(nil), list...)
	buffer[5].buf = []byte("other")
	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		quoted := imaExtend(hash, list...)
		r, err := log.Replay(hash, IMAPCR, quoted)
		if err != nil || r.Proven != len(list) || r.Unjudged != 0 {
			t.Fatalf("Replay(%v) = %+v, %v; want %d proven", hash, r, err, len(list))
		}
		for name, entries := range map[string][]imaTestEntry{"signature": signature, "buffer": buffer} {
			altered, err := ParseIMA(encodeIMA(entries...))
			if err != nil {
				t.Fatalf("altered %s: ParseIMA: %v", name, err)
			}
			if _, err := altered.Replay(hash, IMAPCR, quoted); !errors.Is(err, ErrIMAReplay) {
				t.Fatalf("altered %s, %v: err = %v, want ErrIMAReplay", name, hash, err)
			}
		}
	}
}

// TestIMA_PathLengthIsBounded: a path of PATH_MAX bytes, its NUL included,
// is read; one byte more is malformed, so a single path never holds the
// list's whole size budget.
func TestIMA_PathLengthIsBounded(t *testing.T) {
	longest := "/" + strings.Repeat("a", MaxIMAPath-2)
	log, err := ParseIMA(encodeIMA(imaFile("boot_aggregate"), imaFile(longest)))
	if err != nil || log.Entries[1].Path != longest {
		t.Fatalf("path of %d bytes: err = %v", MaxIMAPath-1, err)
	}
	if _, err := ParseIMA(encodeIMA(imaFile("boot_aggregate"), imaFile(longest+"a"))); !errors.Is(err, ErrIMAMalformed) {
		t.Fatalf("path of %d bytes: err = %v, want ErrIMAMalformed", MaxIMAPath, err)
	}
}

func TestIMA_Limits(t *testing.T) {
	data := encodeIMA(imaTestList()...)
	// A limit is the Verifier's own bound, not a fault of the list.
	if _, err := parseIMA(data, len(data)-1, MaxIMAEntries); !errors.Is(err, ErrIMALimit) || errors.Is(err, ErrIMAMalformed) {
		t.Fatalf("over the size limit: err = %v, want ErrIMALimit", err)
	}
	if _, err := parseIMA(data, MaxIMASize, 3); !errors.Is(err, ErrIMALimit) || errors.Is(err, ErrIMAMalformed) {
		t.Fatalf("over the entry limit: err = %v, want ErrIMALimit", err)
	}
	if _, err := parseIMA(data, len(data), 4); err != nil {
		t.Fatalf("at the limits: %v", err)
	}
	if _, err := ParseIMA(nil); !errors.Is(err, ErrIMAMalformed) {
		t.Fatalf("empty list: err = %v", err)
	}
	for cut := 1; cut < len(data); cut += 7 {
		if _, err := ParseIMA(data[:cut]); !errors.Is(err, ErrIMAMalformed) {
			t.Fatalf("list cut at %d: err = %v", cut, err)
		}
	}
}

// imaFIPSOnlyList names the file of a precomputed list that the child
// process of TestIMA_FIPSOnlyIsNotEvaluatedNotAPanic parses.
const imaFIPSOnlyList = "XKMS_TEST_IMA_FIPS_ONLY_LIST"

// Under GODEBUG=fips140=only SHA-1 panics at Sum; a list whose quoted bank
// and file digests are all SHA-256 is then reported as not evaluated, and
// the process lives. The setting is read once at start, so the test runs
// itself again with it, on a list precomputed in this process.
func TestIMA_FIPSOnlyIsNotEvaluatedNotAPanic(t *testing.T) {
	if path := os.Getenv(imaFIPSOnlyList); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		log, err := ParseIMA(data)
		if !errors.Is(err, ErrIMAUnavailable) || log != nil {
			t.Fatalf("ParseIMA under fips140=only: log = %v, err = %v, want ErrIMAUnavailable", log, err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "ima.bin")
	if err := os.WriteFile(path, encodeIMA(imaTestList()...), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestIMA_FIPSOnlyIsNotEvaluatedNotAPanic$", "-test.count=1")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", imaFIPSOnlyList+"="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child under fips140=only: %v\n%s", err, out)
	}
}

// imaRefusal reports whether err is one of the refusals ParseIMA
// documents: anything else is a parser defect.
func imaRefusal(err error) bool {
	for _, class := range []error{ErrIMAMalformed, ErrIMATemplate, ErrIMALimit, ErrIMAUnavailable} {
		if errors.Is(err, class) {
			return true
		}
	}
	return false
}

// The fuzz target accepts every refusal ParseIMA documents, its limits
// among them.
func TestIMA_FuzzAcceptsEveryDocumentedRefusal(t *testing.T) {
	_, err := parseIMA(encodeIMA(imaTestList()...), MaxIMASize, 1)
	if !errors.Is(err, ErrIMALimit) {
		t.Fatalf("parse over one entry: err = %v, want ErrIMALimit", err)
	}
	if !imaRefusal(err) {
		t.Fatalf("the fuzz target refuses the limit error %v", err)
	}
	if imaRefusal(errors.New("other")) {
		t.Fatal("the fuzz target accepts an undocumented error")
	}
}

func FuzzParseIMA(f *testing.F) {
	list := imaTestList()
	f.Add(encodeIMA(list...))
	v := imaFile("/tmp/v")
	v.violation = true
	f.Add(encodeIMA(list[0], v))
	f.Add(encodeIMA(list[2]))
	f.Add(encodeIMA(list[0], imaModsigFile("/usr/lib/modules/6.1/a.ko")))
	f.Add(encodeIMA(list[0], imaBuffer("kexec-cmdline", []byte("root=/dev/sda1"))))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		log, err := ParseIMA(data)
		if err != nil {
			if !imaRefusal(err) {
				t.Fatalf("unexpected error class: %v", err)
			}
			return
		}
		for _, e := range log.Entries {
			switch e.Template {
			case "ima-ng", "ima-sig", "ima-modsig", "ima-buf":
			default:
				t.Fatalf("template %q accepted", e.Template)
			}
		}
		_, _ = log.Replay(crypto.SHA256, IMAPCR, make([]byte, sha256.Size))
		_, _ = log.Replay(crypto.SHA384, IMAPCR, bytes.Repeat([]byte{1}, crypto.SHA384.Size()))
	})
}

// A parsed list owns its bytes: reusing the caller's buffer changes neither
// what the replay hashes nor any reported field.
func TestIMA_ParsedEntriesDoNotAliasTheInput(t *testing.T) {
	list := imaTestList()
	data := encodeIMA(list...)
	log, err := ParseIMA(data)
	if err != nil {
		t.Fatalf("ParseIMA: %v", err)
	}
	for i := range data {
		data[i] = 0xA5
	}
	got := log.Entries[2]
	if got.Path != list[2].path || !bytes.Equal(got.FileDigest, list[2].digest) || !bytes.Equal(got.Signature, list[2].sig) ||
		!bytes.Equal(got.Data, imaTemplateData(list[2])) {
		t.Fatalf("entry 2 changed with the source buffer: %+v", got)
	}
	r, err := log.Replay(crypto.SHA256, IMAPCR, imaExtend(crypto.SHA256, list...))
	if err != nil || r.Proven != len(list) {
		t.Fatalf("replay after the source buffer was reused = %+v, %v", r, err)
	}
}

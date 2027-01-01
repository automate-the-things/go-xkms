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
	if e.template == "ima-sig" {
		data = append(data, imaField(e.sig)...)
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

	for _, name := range []string{"ima-buf", "ima-modsig"} {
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
	e.template = "ima-buf"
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
			if e.Template != "ima-ng" && e.Template != "ima-sig" {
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

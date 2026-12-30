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

package appraisaltest

import (
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/corim/comid"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// imaTemplateDigestSize is the size of a list entry's template digest.
const imaTemplateDigestSize = 20

// IMAEntry is one entry of a test IMA measurement list, template ima-ng
// unless Template names another, with a SHA-256 file digest, extended into
// register 10.
type IMAEntry struct {
	// PCR is the register the entry names; 0 means register 10. Only
	// register 10's entries extend the returned register value.
	PCR    uint32
	Path   string
	Digest []byte
	// Violation writes the entry the kernel writes for a file it could not
	// measure: zero template digest, zero file digest.
	Violation bool
	// Template is "" (ima-ng), "ima-sig", "ima-modsig" or "ima-buf".
	Template string
	// Signature is the signature field of an ima-sig entry; nil for a file
	// without one.
	Signature []byte
	// ModsigDigest is the SHA-256 of an ima-modsig entry's file without its
	// appended signature, Modsig that signature; both nil for a file
	// without one.
	ModsigDigest, Modsig []byte
	// Buffer is the measured buffer of an ima-buf entry.
	Buffer []byte
}

// IMAFile is the entry for a file of the given content.
func IMAFile(path string, content []byte) IMAEntry {
	sum := sha256.Sum256(content)
	return IMAEntry{Path: path, Digest: sum[:]}
}

// IMAModsigFile is the ima-modsig entry for a file of the given content with
// signature appended to it: the file's digest covers both.
func IMAModsigFile(path string, content, signature []byte) IMAEntry {
	e := IMAFile(path, slices.Concat(content, signature))
	sum := sha256.Sum256(content)
	e.Template, e.ModsigDigest, e.Modsig = "ima-modsig", sum[:], signature
	return e
}

// IMABuffer is the ima-buf entry for a measured buffer. FileFor(name,
// buffer) is its signed entry, name with "_" for each space.
func IMABuffer(name string, buffer []byte) IMAEntry {
	e := IMAFile(name, buffer)
	e.Template, e.Buffer = "ima-buf", buffer
	return e
}

// IMABootAggregate is the list's first entry: the SHA-256 over registers 0
// to 9 of the SHA-256 bank, as the kernel computes it for a non-SHA-1 bank.
func IMABootAggregate(pcrs map[uint32][]byte) IMAEntry {
	h := sha256.New()
	for idx := range uint32(10) {
		h.Write(pcrs[idx])
	}
	return IMAEntry{Path: "boot_aggregate", Digest: h.Sum(nil)}
}

// FileFor is the signed SHA-256 file entry for a file of the given content.
func FileFor(path string, content []byte) FileDigest {
	sum := sha256.Sum256(content)
	return FileDigest{Path: path, Hash: crypto.SHA256, Value: sum[:]}
}

// imaField is one length-prefixed template field.
func imaField(data []byte) []byte {
	return append(binary.LittleEndian.AppendUint32(nil, uint32(len(data))), data...)
}

// IMAList encodes entries as the kernel's binary measurement list and
// returns it with the SHA-256 value of register 10 after them.
func IMAList(entries ...IMAEntry) (list, pcr10 []byte) {
	pcr10 = make([]byte, sha256.Size)
	for _, e := range entries {
		digest := e.Digest
		if e.Violation {
			digest = make([]byte, sha256.Size)
		}
		data := imaField(append([]byte("sha256:\x00"), digest...))
		// The kernel writes the n-ng field through
		// ima_write_template_field_data, which replaces each space of a
		// string field with "_" before the field is extended.
		data = append(data, imaField(append([]byte(strings.ReplaceAll(e.Path, " ", "_")), 0))...)
		template := e.Template
		switch template {
		case "":
			template = "ima-ng"
		case "ima-sig":
			data = append(data, imaField(e.Signature)...)
		case "ima-modsig":
			var digest []byte
			if e.Modsig != nil {
				digest = append([]byte("sha256:\x00"), e.ModsigDigest...)
			}
			// No signature in the file's extended attributes (sig).
			data = slices.Concat(data, imaField(nil), imaField(digest), imaField(e.Modsig))
		case "ima-buf":
			data = append(data, imaField(e.Buffer)...)
		}

		// The list's 20-byte template digest is the SHA-1 of the template
		// data, as the kernel writes it (zero for a violation); the
		// register extends by the SHA-256 of the same data.
		recorded := make([]byte, imaTemplateDigestSize)
		extend := make([]byte, sha256.Size)
		for i := range extend {
			extend[i] = 0xFF
		}
		if !e.Violation {
			// crypto/x509, linked into every user of this package,
			// registers SHA-1.
			h1 := crypto.SHA1.New()
			h1.Write(data)
			copy(recorded, h1.Sum(nil))
			sum := sha256.Sum256(data)
			extend = sum[:]
		}
		pcr := e.PCR
		if pcr == 0 {
			pcr = 10
		}
		if pcr == 10 {
			pcr10 = ExtendSHA256(pcr10, extend)
		}

		list = binary.LittleEndian.AppendUint32(list, pcr)
		list = append(list, recorded...)
		list = append(list, imaField([]byte(template))...)
		list = append(list, imaField(data)...)
	}
	return list, pcr10
}

// addFileEntries adds one reference value to c with a keyless measurement
// per file and per folder, and returns their paths in order: Veraison's
// builder has no text measurement key, so withPathKeys sets them on the
// encoding. index, when not nil, is the os environment's index.
func addFileEntries(c *comid.Comid, files []FileDigest, folders []string, index *uint64) ([]string, error) {
	if len(files) == 0 && len(folders) == 0 {
		return nil, nil
	}
	measurements := comid.NewMeasurements()
	var paths []string
	for _, f := range files {
		alg, ok := swidHashAlgs[f.Hash]
		if !ok {
			return nil, &FixtureError{Step: "file digest " + f.Hash.String()}
		}
		m := &comid.Measurement{}
		m.AddDigest(alg, f.Value)
		if f.MinSVN != nil {
			m.SetMinSVN(*f.MinSVN)
		}
		measurements.AddMeasurement(m)
		paths = append(paths, f.Path)
	}
	for _, folder := range folders {
		if !strings.HasSuffix(folder, "/") {
			return nil, &FixtureError{Step: "folder " + folder + " does not end in /"}
		}
		m := &comid.Measurement{}
		m.SetRawValueBytes(folderValue, nil)
		measurements.AddMeasurement(m)
		paths = append(paths, folder)
	}
	class := comid.NewClassOID("1.3.6.1.4.1.29377.200.1")
	class.SetVendor("Example Vendor").SetModel("Example OS").SetLayer(refvalue.LayerOS)
	if index != nil {
		class.SetIndex(*index)
	}
	if c.AddReferenceValue(comid.ReferenceValue{Environment: comid.Environment{Class: class}, Measurements: *measurements}) == nil {
		return nil, &FixtureError{Step: "file reference value"}
	}
	return paths, nil
}

// withPathKeys sets the key of each keyless measurement of a CoMID, in
// order, to the next path: the CoRIM text measurement key.
func withPathKeys(body []byte, paths []string) ([]byte, error) {
	var m map[any]any
	if err := cbor.Unmarshal(body, &m); err != nil {
		return nil, &FixtureError{Step: "comid decode", Cause: err}
	}
	triples, ok := m[uint64(4)].(map[any]any)
	if !ok {
		return nil, &FixtureError{Step: "comid has no triples"}
	}
	rvs, ok := triples[uint64(0)].([]any)
	if !ok {
		return nil, &FixtureError{Step: "comid has no reference values"}
	}
	next := 0
	for _, rv := range rvs {
		triple, ok := rv.([]any)
		if !ok || len(triple) != 2 {
			return nil, &FixtureError{Step: "reference value triple"}
		}
		ms, ok := triple[1].([]any)
		if !ok {
			return nil, &FixtureError{Step: "reference value measurements"}
		}
		for _, meas := range ms {
			mm, ok := meas.(map[any]any)
			if !ok {
				return nil, &FixtureError{Step: "measurement"}
			}
			if _, keyed := mm[uint64(0)]; keyed {
				continue
			}
			if next == len(paths) {
				return nil, &FixtureError{Step: "more keyless measurements than paths"}
			}
			mm[uint64(0)] = paths[next]
			next++
		}
	}
	if next != len(paths) {
		return nil, &FixtureError{Step: "fewer keyless measurements than paths"}
	}
	out, err := cbor.Marshal(m)
	if err != nil {
		return nil, &FixtureError{Step: "comid encode", Cause: err}
	}
	return out, nil
}

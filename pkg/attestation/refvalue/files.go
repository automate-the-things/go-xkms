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

package refvalue

import (
	"bytes"
	"crypto"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// File entries. A measurement whose key is a text string (the CoRIM
// measured-element-type tstr) names a file by its absolute path, and its
// digests are the file's expected SHA-256, SHA-384 or SHA-512 digests: the
// files an operating system's integrity measurement list (IMA) may list,
// signed in the same CoRIM as the registers. A text key with no leading "/"
// names a measured buffer instead (an ima-buf entry of the list: the
// kernel's command line at a kexec, a key added to a keyring) by the name
// the kernel records, and its digests are the buffer's: a path is absolute,
// so the two are never mistaken for each other. A path key is never a register:
// PCRDigests and ComponentDigests read uint keys only.
//
// The Veraison decoder reads only tagged and uint measurement keys, so a
// CoMID's text keys are taken out of its encoding before that decoder sees
// it and set again on the decoded measurements (pathKeys). A path key that
// also ends in "/" names a folder in which files the document does not list are
// allowed (Folders), not a file.

// KeyKindPath is the kind of a text measurement key: it names a file or
// folder by path, or a measured buffer by name.
const KeyKindPath = "path"

// LayerOS is the environment class layer of the operating system's file
// entries: the os layer's place in the claim registry's layer order
// (hardware 0, firmware 1, boot 2, os 3). Files and Folders read path keys
// only from reference values whose environment names this layer, so a file
// or folder signed for another layer or environment never judges, or
// excuses, a file of the operating system under appraisal.
const LayerOS uint64 = 3

// inOSLayer reports whether rv's environment is the os layer.
func inOSLayer(rv ReferenceValue) bool {
	return rv.Environment.Layer != nil && *rv.Environment.Layer == LayerOS
}

// oneOSEnvironment refuses a manifest whose os-layer file and folder
// entries are scoped to one class index, instance or group (scoped), or are
// signed for two distinct environments (another class,
// vendor, model, index, instance or group). The Verifier cannot yet tell which
// environment a measurement list belongs to, so pooling them would let a
// folder signed for one excuse an unknown file of the other.
func (m *Manifest) oneOSEnvironment() error {
	var first *Environment
	for i := range m.ReferenceValues {
		rv := &m.ReferenceValues[i]
		if !inOSLayer(*rv) || !hasPathKey(rv.Measurements) {
			continue
		}
		if scoped(rv.Environment) {
			return &errs.Detail{Err: ErrFileEntry, Detail: "file entries are signed for one class index, instance or group of the os environment; the Verifier cannot yet match an index, instance or group to the attester under appraisal, so it refuses them rather than apply them to every attester"}
		}
		if first == nil {
			first = &rv.Environment
			continue
		}
		if !sameEnvironment(*first, rv.Environment) {
			return &errs.Detail{Err: ErrFileEntry, Detail: "file entries are signed for two distinct os environments; one manifest may name files of one os environment only"}
		}
	}
	return nil
}

// scoped reports whether env names a class index, an instance or a group:
// a policy the signer restricted to one clone of the class, one device, or
// the devices of one group (#3395 for the index). Nothing
// in the evidence ties the attester under appraisal to either, so a file
// policy of such an environment would authorize files on any attester of
// the tenant.
func scoped(env Environment) bool {
	return env.Index != nil || env.Instance != "" || len(env.InstanceBytes) > 0 || env.Group != "" || len(env.GroupBytes) > 0
}

// hasPathKey reports whether any of ms names a file or folder.
func hasPathKey(ms []Measurement) bool {
	for _, meas := range ms {
		if meas.Key.Kind == KeyKindPath {
			return true
		}
	}
	return false
}

// sameEnvironment reports whether a and b identify one environment.
func sameEnvironment(a, b Environment) bool {
	same := func(x, y *uint64) bool { return (x == nil) == (y == nil) && (x == nil || *x == *y) }
	return a.ClassID == b.ClassID && a.ClassIDType == b.ClassIDType &&
		a.Vendor == b.Vendor && a.Model == b.Model &&
		same(a.Layer, b.Layer) && same(a.Index, b.Index) &&
		a.Instance == b.Instance && a.InstanceType == b.InstanceType &&
		bytes.Equal(a.InstanceBytes, b.InstanceBytes) &&
		a.Group == b.Group && a.GroupType == b.GroupType &&
		bytes.Equal(a.GroupBytes, b.GroupBytes)
}

// ErrFilePolicyUnbound reports a manifest whose os file policy the
// Verifier cannot bind to the attester under appraisal: see
// Manifest.BindFilePolicy.
var ErrFilePolicyUnbound = errors.New("refvalue: the os file policy is not bound to one platform")

// BindFilePolicy reports whether the manifest's os file and folder entries
// can be applied to the attester whose registers it judges. Nothing in the
// evidence names the attester's operating system class, vendor or model,
// and PCRDigests pools the register values of every environment, so the
// one binding the Verifier has is the signed document itself: when its
// register (PCR) entries name one platform environment, an attester whose
// quoted registers match them is that platform, and the os entries signed
// beside them are its policy. A manifest whose register entries name two
// or more environments leaves it unknown which platform the attester is,
// and a folder or file signed for one platform's operating system could
// then affirm the other's: it is refused with ErrFilePolicyUnbound, and
// the policy is left unevaluated.
func (m *Manifest) BindFilePolicy() error {
	var first *Environment
	for i := range m.ReferenceValues {
		rv := &m.ReferenceValues[i]
		if rv.Environment.Index != nil || !hasUintKey(rv.Measurements) {
			continue // a component's digests, or no register entry
		}
		if first == nil {
			first = &rv.Environment
			continue
		}
		if !samePlatform(*first, rv.Environment) {
			return &errs.Detail{Err: ErrFilePolicyUnbound, Detail: "the register entries name two or more platform environments, and the Verifier cannot tell which of them the attester is"}
		}
	}
	return nil
}

// hasUintKey reports whether any of ms is keyed by a register index.
func hasUintKey(ms []Measurement) bool {
	for _, meas := range ms {
		if meas.Key.Kind == KeyKindUint {
			return true
		}
	}
	return false
}

// samePlatform reports whether a and b identify one platform: one class,
// vendor and model, an instance and group alike. The layer is not
// compared, so one platform may sign its firmware and boot registers as
// environments of their own layers.
func samePlatform(a, b Environment) bool {
	a.Layer, b.Layer = nil, nil
	return sameEnvironment(a, b)
}

// ErrFileEntry reports a file or buffer entry that is not usable: a path or
// name that is empty, holds a NUL byte, is longer than any path an IMA entry
// names or is listed twice, no SHA-256, SHA-384 or SHA-512 digest (or
// two different digests of one algorithm), or a value other than its
// digests (a security version number, a version, flags, a raw value, ...:
// a condition no IMA entry establishes).
var ErrFileEntry = errors.New("refvalue: file entry is not usable")

// File is the expected content of one file, or of one measured buffer.
type File struct {
	// Path is the file's absolute path, or the buffer's name as the kernel
	// records it (with "_" for each space), exactly as signed.
	Path    string
	digests map[crypto.Hash][]byte
}

// IsBuffer reports whether the entry names a measured buffer, not a file:
// its key has no leading "/". It is compared with the buffers a list
// measures only, and a file with its files only.
func (f File) IsBuffer() bool {
	return !strings.HasPrefix(f.Path, "/")
}

// Digest returns the file's expected digest under hash, or false when the
// document states none.
func (f File) Digest(hash crypto.Hash) ([]byte, bool) {
	d, ok := f.digests[hash]
	return bytes.Clone(d), ok
}

// Files returns the manifest's file and buffer entries of the os layer
// (LayerOS) by path or name (File.IsBuffer tells them apart). Paths are
// compared exactly. A path listed twice, in one reference value or in two,
// is refused, as is an entry without a SHA-256, SHA-384 or
// SHA-512 digest. Path keys of another layer are not read, and path keys
// signed for two distinct os-layer environments are refused.
func (m *Manifest) Files() (map[string]File, error) {
	if err := m.oneOSEnvironment(); err != nil {
		return nil, err
	}
	out := make(map[string]File)
	for _, rv := range m.ReferenceValues {
		if !inOSLayer(rv) {
			continue
		}
		for _, meas := range rv.Measurements {
			if meas.Key.Kind != KeyKindPath || isFolderKey(meas.Key.String) {
				continue
			}
			f, err := fileEntry(meas)
			if err != nil {
				return nil, err
			}
			if _, dup := out[f.Path]; dup {
				return nil, &errs.Detail{Err: ErrFileEntry, Detail: strconv.Quote(f.Path) + " is listed twice"}
			}
			out[f.Path] = f
		}
	}
	return out, nil
}

// fileEntry converts one path-keyed measurement.
func fileEntry(meas Measurement) (File, error) {
	path := meas.Key.String
	f := File{Path: path, digests: make(map[crypto.Hash][]byte)}
	kind := "file "
	if f.IsBuffer() {
		kind = "buffer "
	}
	if reason := unmeasurablePath(path, maxFilePath); reason != "" {
		return File{}, &errs.Detail{Err: ErrFileEntry, Detail: kind + reason}
	}
	if meas.SVN != nil || meas.MinSVN != nil || meas.RawValue != nil || meas.otherValues {
		// An IMA entry carries a path and a digest only: a condition the
		// signer attached to a file would never be applied, and its
		// digest alone would pass (#3471).
		return File{}, &errs.Detail{Err: ErrFileEntry, Detail: kind + boundedQuote(path) + " states a value other than its digests, which no IMA entry establishes"}
	}
	for _, d := range meas.Digests {
		h, ok := d.Hash()
		if !ok {
			continue
		}
		if len(d.Value) != h.Size() {
			return File{}, &errs.Detail{Err: ErrDigestLength, Detail: kind + strconv.Quote(path)}
		}
		if prev, seen := f.digests[h]; seen && !bytes.Equal(prev, d.Value) {
			return File{}, &errs.Detail{Err: ErrFileEntry, Detail: strconv.Quote(path) + " has two " + h.String() + " digests"}
		}
		f.digests[h] = bytes.Clone(d.Value)
	}
	if len(f.digests) == 0 {
		return File{}, &errs.Detail{Err: ErrFileEntry, Detail: strconv.Quote(path) + " has no SHA-256, SHA-384 or SHA-512 digest"}
	}
	return f, nil
}

// Folders returns, sorted, the folders the manifest names in which files it
// does not list are allowed: path keys that start and end with "/" (one with
// no leading "/" names a buffer, whatever its last byte). A folder carries no
// digest (a CoRIM measurement needs a value, so it carries one the Verifier
// does not read). A folder that is "/" (it would excuse
// every file), holds a NUL byte or is too long for any path it excuses
// to fit an IMA entry, is not clean (an empty, "." or ".." element: a folder
// excuses the paths that begin with it, compared exactly), carries a digest
// or any value but its raw value (a security version number, a version,
// flags, a raw-value mask, ...: a condition no folder applies) or is listed
// twice is refused. Like Files, it reads the os layer (LayerOS)
// only: a folder signed for another layer excuses nothing.
func (m *Manifest) Folders() ([]string, error) {
	if err := m.oneOSEnvironment(); err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var out []string
	for _, rv := range m.ReferenceValues {
		if !inOSLayer(rv) {
			continue
		}
		for _, meas := range rv.Measurements {
			path := meas.Key.String
			if meas.Key.Kind != KeyKindPath || !isFolderKey(path) {
				continue
			}
			switch {
			case path == "/":
				return nil, &errs.Detail{Err: ErrFileEntry, Detail: "folder \"/\" would excuse every file"}
			case unmeasurablePath(path, maxFolderPath) != "":
				return nil, &errs.Detail{Err: ErrFileEntry, Detail: "folder " + unmeasurablePath(path, maxFolderPath)}
			case !cleanFolder(path):
				return nil, &errs.Detail{Err: ErrFileEntry, Detail: "folder " + strconv.Quote(path) + " is not a clean path (an empty, \".\" or \"..\" element)"}
			case len(meas.Digests) > 0:
				return nil, &errs.Detail{Err: ErrFileEntry, Detail: "folder " + strconv.Quote(path) + " carries a digest"}
			case meas.SVN != nil || meas.MinSVN != nil || meas.otherValues:
				// A folder excuses its files unconditionally: a condition
				// the signer attached to it would never be applied.
				return nil, &errs.Detail{Err: ErrFileEntry, Detail: "folder " + strconv.Quote(path) + " states a value other than its raw value, which no folder applies"}
			case seen[path]:
				return nil, &errs.Detail{Err: ErrFileEntry, Detail: "folder " + strconv.Quote(path) + " is listed twice"}
			}
			seen[path] = true
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out, nil
}

// isFolderKey reports whether the text key names a folder: an absolute path
// that ends in "/".
func isFolderKey(key string) bool {
	return strings.HasPrefix(key, "/") && strings.HasSuffix(key, "/")
}

// cleanFolder reports whether folder, an absolute path ending in "/", has
// no empty, "." or ".." element.
func cleanFolder(folder string) bool {
	for _, elem := range strings.Split(strings.TrimSuffix(folder[1:], "/"), "/") {
		if elem == "" || elem == "." || elem == ".." {
			return false
		}
	}
	return true
}

// The longest file path an IMA entry names: the parser's bound on an
// entry's n-ng field (evidence.MaxIMAPath) less its terminating NUL. A
// folder excuses the paths that begin with it and name one more element,
// so the longest usable folder is one byte shorter (#3471).
const (
	maxFilePath   = evidence.MaxIMAPath - 1
	maxFolderPath = maxFilePath - 1
)

// unmeasurablePath returns why no IMA entry the parser accepts can name
// path (a NUL byte, or more than limit bytes), or "" when one can. The
// reason quotes the path's start only, so it stays bounded.
func unmeasurablePath(path string, limit int) string {
	switch {
	case strings.IndexByte(path, 0) >= 0:
		return boundedQuote(path) + " contains a NUL byte, which no IMA entry's path holds"
	case len(path) > limit:
		return boundedQuote(path) + " is over " + strconv.Itoa(limit) + " bytes, longer than any path an IMA entry names"
	}
	return ""
}

// boundedQuote quotes path, its first 64 bytes only when it is longer.
func boundedQuote(path string) string {
	const shown = 64
	if len(path) <= shown {
		return strconv.Quote(path)
	}
	return strconv.Quote(path[:shown]) + "..."
}

// CoMID map keys (draft-ietf-rats-corim) the path keys are found under.
const (
	comidKeyTriples         = 4
	triplesKeyReferenceVals = 0
	measurementKeyMkey      = 0
	cborMajorText           = 3
)

// pathKeyMode decodes the parts of a CoMID that can carry path keys, with
// the bounds of wellformedMode and duplicate map keys refused.
var pathKeyMode = func() cbor.DecMode {
	dm, err := cbor.DecOptions{
		MaxArrayElements: maxCBORItems,
		MaxMapPairs:      maxCBORItems,
		MaxNestedLevels:  32,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}()

// pathKeys takes the text measurement keys out of a CoMID's reference-value
// triples. It returns the CoMID without them and, per triple, the path of
// each measurement ("" for one without a path key). A CoMID with no path key
// is returned unchanged with nil paths; one whose shape it cannot follow is
// too, and the Veraison decoder judges it.
func pathKeys(body []byte) ([]byte, [][]string, error) {
	var top map[int64]cbor.RawMessage
	if pathKeyMode.Unmarshal(body, &top) != nil {
		return body, nil, nil
	}
	var triples map[int64]cbor.RawMessage
	if pathKeyMode.Unmarshal(top[comidKeyTriples], &triples) != nil {
		return body, nil, nil
	}
	var rts []cbor.RawMessage
	if pathKeyMode.Unmarshal(triples[triplesKeyReferenceVals], &rts) != nil {
		return body, nil, nil
	}

	paths := make([][]string, len(rts))
	found := false
	for i, rt := range rts {
		var triple []cbor.RawMessage
		if pathKeyMode.Unmarshal(rt, &triple) != nil || len(triple) != 2 {
			return body, nil, nil
		}
		var measurements []map[int64]cbor.RawMessage
		if pathKeyMode.Unmarshal(triple[1], &measurements) != nil {
			return body, nil, nil
		}
		paths[i] = make([]string, len(measurements))
		changed := false
		for j, meas := range measurements {
			key, ok := meas[measurementKeyMkey]
			if !ok || len(key) == 0 || key[0]>>5 != cborMajorText {
				continue
			}
			var path string
			if err := pathKeyMode.Unmarshal(key, &path); err != nil {
				return nil, nil, &errs.Joined{Lead: ErrMalformed, Cause: err}
			}
			if path == "" {
				return nil, nil, &errs.Detail{Err: ErrFileEntry, Detail: "empty path key"}
			}
			delete(meas, measurementKeyMkey)
			paths[i][j] = path
			changed = true
		}
		if !changed {
			continue
		}
		found = true
		enc, err := cbor.Marshal(measurements)
		if err != nil {
			return nil, nil, &errs.Joined{Lead: ErrMalformed, Cause: err}
		}
		triple[1] = enc
		if rts[i], err = cbor.Marshal(triple); err != nil {
			return nil, nil, &errs.Joined{Lead: ErrMalformed, Cause: err}
		}
	}
	if !found {
		return body, nil, nil
	}

	var err error
	if triples[triplesKeyReferenceVals], err = cbor.Marshal(rts); err != nil {
		return nil, nil, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	if top[comidKeyTriples], err = cbor.Marshal(triples); err != nil {
		return nil, nil, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	out, err := cbor.Marshal(top)
	if err != nil {
		return nil, nil, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	return out, paths, nil
}

// setPathKeys sets the path keys pathKeys took out on the decoded reference
// values of one CoMID.
func setPathKeys(rvs []ReferenceValue, paths [][]string) {
	for i := range rvs {
		if i >= len(paths) {
			return
		}
		for j := range rvs[i].Measurements {
			if j < len(paths[i]) && paths[i][j] != "" {
				rvs[i].Measurements[j].Key = MeasurementKey{Kind: KeyKindPath, String: paths[i][j]}
			}
		}
	}
}

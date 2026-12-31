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
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	cose "github.com/veraison/go-cose"
	"github.com/veraison/swid"
)

// testFile is one expected file of a test CoRIM.
type testFile struct {
	path    string
	digests []swid.HashEntry
}

func sha256File(path string) testFile {
	sum := sha256.Sum256([]byte(path))
	return testFile{path: path, digests: []swid.HashEntry{{HashAlgID: swid.Sha256, HashValue: sum[:]}}}
}

// fileReferenceValue builds a reference value whose measurements are the
// files, without their keys: Veraison's builder has no text key, so
// withPathKeys adds them to the encoding.
func fileReferenceValue(t *testing.T, index *uint64, files ...testFile) comid.ReferenceValue {
	t.Helper()
	class := comid.NewClassOID("1.3.6.1.4.1.29377.200.1")
	class.SetVendor("Example Vendor").SetModel("Example OS").SetLayer(LayerOS)
	if index != nil {
		class.SetIndex(*index)
	}
	measurements := comid.NewMeasurements()
	for _, f := range files {
		m := &comid.Measurement{}
		for _, d := range f.digests {
			m.AddDigest(d.HashAlgID, d.HashValue)
		}
		if len(f.digests) == 0 {
			// A folder: a CoRIM measurement needs a value.
			m.SetRawValueBytes([]byte("unknown files allowed"), nil)
		}
		measurements.AddMeasurement(m)
	}
	return comid.ReferenceValue{Environment: comid.Environment{Class: class}, Measurements: *measurements}
}

// withPathKeys sets the key of each keyless measurement of a CoMID, in
// order, to the next path: the CoRIM text measurement key.
func withPathKeys(t *testing.T, body []byte, paths []string) []byte {
	t.Helper()
	var m map[any]any
	if err := cbor.Unmarshal(body, &m); err != nil {
		t.Fatalf("comid decode: %v", err)
	}
	triples, ok := m[uint64(4)].(map[any]any)
	if !ok {
		t.Fatal("comid has no triples")
	}
	rvs, ok := triples[uint64(0)].([]any)
	if !ok {
		t.Fatal("comid has no reference values")
	}
	next := 0
	for _, rv := range rvs {
		for _, meas := range rv.([]any)[1].([]any) {
			mm := meas.(map[any]any)
			if _, keyed := mm[uint64(0)]; keyed {
				continue
			}
			mm[uint64(0)] = paths[next]
			next++
		}
	}
	if next != len(paths) {
		t.Fatalf("set %d path keys, want %d", next, len(paths))
	}
	out, err := cbor.Marshal(m)
	if err != nil {
		t.Fatalf("comid encode: %v", err)
	}
	return out
}

// signFiles signs a CoRIM whose CoMID carries rvs, the keyless measurements
// of which are keyed with paths, and verifies it.
func signFiles(t *testing.T, paths []string, rvs ...comid.ReferenceValue) *Manifest {
	t.Helper()
	c := comid.NewComid().SetTagIdentity("os-files", 0)
	for _, rv := range rvs {
		c = c.AddReferenceValue(rv)
		if c == nil {
			t.Fatal("comid builder rejected a reference value")
		}
	}
	body, err := c.ToCBOR()
	if err != nil {
		t.Fatalf("comid cbor: %v", err)
	}
	u := corim.NewUnsignedCorim().SetID("os-files-1")
	u.Tags = append(u.Tags, corim.Tag(append(bytes.Clone(corim.ComidTag), withPathKeys(t, body, paths)...)))
	payload, err := u.ToCBOR()
	if err != nil {
		t.Fatalf("unsigned corim cbor: %v", err)
	}
	key := newKey(t, elliptic.P256())
	signed, err := Sign(context.Background(), payload, key, cose.AlgorithmES256, testSignerName)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	m, err := VerifySigned(signed, VerifyOptions{PublicKey: key.Public(), Now: fixedNow})
	if err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	return m
}

func TestFiles_RoundTrip(t *testing.T) {
	bash := sha256File("/usr/bin/bash")
	sum384 := sha512.Sum384([]byte("/usr/bin/bash"))
	bash.digests = append(bash.digests, swid.HashEntry{HashAlgID: swid.Sha384, HashValue: sum384[:]})
	spaced := sha256File("/usr/lib/a file with spaces")
	accented := sha256File("/opt/données/run")

	paths := []string{bash.path, spaced.path, accented.path}
	m := signFiles(t, paths,
		fileReferenceValue(t, nil, bash, spaced),
		fileReferenceValue(t, nil, accented))

	files, err := m.Files()
	if err != nil {
		t.Fatalf("Files: %v", err)
	}
	if len(files) != 3 {
		t.Fatalf("Files returned %d entries, want 3", len(files))
	}
	for _, f := range []testFile{bash, spaced, accented} {
		got, ok := files[f.path]
		if !ok || got.Path != f.path {
			t.Fatalf("file %q missing: %v", f.path, files)
		}
		if d, ok := got.Digest(crypto.SHA256); !ok || !bytes.Equal(d, f.digests[0].HashValue) {
			t.Fatalf("file %q SHA-256 = %x", f.path, d)
		}
	}
	if d, ok := files[bash.path].Digest(crypto.SHA384); !ok || !bytes.Equal(d, sum384[:]) {
		t.Fatalf("SHA-384 digest = %x", d)
	}
	if _, ok := files[spaced.path].Digest(crypto.SHA384); ok {
		t.Fatal("a SHA-384 digest that was never signed")
	}
	// Paths are compared exactly: the kernel's text form would write the
	// space as "_", the signed path keeps it.
	if _, ok := files["/usr/lib/a_file_with_spaces"]; ok {
		t.Fatal("a path matched with its spaces rewritten")
	}
	// The result must not alias the manifest.
	d, _ := files[bash.path].Digest(crypto.SHA256)
	d[0] ^= 0xff
	again, _ := m.Files()
	if d2, _ := again[bash.path].Digest(crypto.SHA256); d2[0] == d[0] {
		t.Fatal("Files aliases the manifest's digest")
	}
}

func TestFiles_SamePathTwiceIsRefused(t *testing.T) {
	bash := sha256File("/usr/bin/bash")
	other := sha256File("/usr/bin/bash")
	other.digests[0].HashValue = bytes.Repeat([]byte{0x5A}, sha256.Size)

	for name, rvs := range map[string][]comid.ReferenceValue{
		"one reference value":  {fileReferenceValue(t, nil, bash, other)},
		"two reference values": {fileReferenceValue(t, nil, bash), fileReferenceValue(t, nil, other)},
	} {
		t.Run(name, func(t *testing.T) {
			m := signFiles(t, []string{bash.path, other.path}, rvs...)
			_, err := m.Files()
			if !errors.Is(err, ErrFileEntry) {
				t.Fatalf("Files err = %v, want ErrFileEntry", err)
			}
		})
	}
}

func TestFiles_BadEntriesAreRefused(t *testing.T) {
	truncatedOnly := testFile{path: "/usr/bin/old", digests: []swid.HashEntry{{HashAlgID: swid.Sha256_128, HashValue: make([]byte, 16)}}}

	for name, tc := range map[string]struct {
		file testFile
		want error
	}{
		"no SHA-2 digest":         {truncatedOnly, ErrFileEntry},
		"buffer, no SHA-2 digest": {testFile{path: "kexec-cmdline", digests: truncatedOnly.digests}, ErrFileEntry},
		"buffer with a NUL":       {sha256File("kexec\x00cmdline"), ErrFileEntry},
		"buffer name too long":    {sha256File(strings.Repeat("a", maxFilePath+1)), ErrFileEntry},
	} {
		t.Run(name, func(t *testing.T) {
			m := signFiles(t, []string{tc.file.path}, fileReferenceValue(t, nil, tc.file))
			if _, err := m.Files(); !errors.Is(err, tc.want) {
				t.Fatalf("Files err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestFiles_BufferKeyIsNoPath: a text key with no leading "/" names a
// measured buffer. It is read beside the files, told apart from them, and
// is never a folder or a register.
func TestFiles_BufferKeyIsNoPath(t *testing.T) {
	bash := sha256File("/usr/bin/bash")
	cmdline := sha256File("kexec-cmdline")
	keyring := sha256File(".builtin_trusted_keys")
	slash := sha256File("keyring/")
	m := signFiles(t, []string{bash.path, cmdline.path, keyring.path, slash.path}, fileReferenceValue(t, nil, bash, cmdline, keyring, slash))

	files, err := m.Files()
	if err != nil || len(files) != 4 {
		t.Fatalf("Files = %v, %v; want the file and the three buffers", files, err)
	}
	for _, tc := range []struct {
		entry  testFile
		buffer bool
	}{{bash, false}, {cmdline, true}, {keyring, true}, {slash, true}} {
		got := files[tc.entry.path]
		if got.Path != tc.entry.path || got.IsBuffer() != tc.buffer {
			t.Fatalf("%q = %+v, buffer %t; want buffer %t", tc.entry.path, got, got.IsBuffer(), tc.buffer)
		}
		if d, ok := got.Digest(crypto.SHA256); !ok || !bytes.Equal(d, tc.entry.digests[0].HashValue) {
			t.Fatalf("%q SHA-256 = %x, %t", tc.entry.path, d, ok)
		}
	}
	if folders, err := m.Folders(); err != nil || len(folders) != 0 {
		t.Fatalf("Folders = %q, %v; want none", folders, err)
	}
	if pcrs, err := m.PCRDigests(crypto.SHA256); err != nil || len(pcrs) != 0 {
		t.Fatalf("PCRDigests = %v, %v; want none", pcrs, err)
	}

	twice := signFiles(t, []string{cmdline.path, cmdline.path}, fileReferenceValue(t, nil, cmdline, cmdline))
	if _, err := twice.Files(); !errors.Is(err, ErrFileEntry) {
		t.Fatalf("a buffer listed twice: err = %v, want ErrFileEntry", err)
	}
}

func TestFiles_NotReadAsRegisters(t *testing.T) {
	zero := uint64(0)
	f1 := sha256File("/usr/bin/bash")
	f2 := sha256File("/usr/bin/ls")
	m := signFiles(t, []string{f1.path, f2.path},
		fileReferenceValue(t, nil, f1),
		fileReferenceValue(t, &zero, f2))

	for _, rv := range m.ReferenceValues {
		if k := rv.Measurements[0].Key; k.Kind != KeyKindPath || k.Uint != 0 {
			t.Fatalf("file key = %+v, want kind %q", k, KeyKindPath)
		}
	}
	pcrs, err := m.PCRDigests(crypto.SHA256)
	if err != nil || len(pcrs) != 0 {
		t.Fatalf("PCRDigests = %v, %v; want none", pcrs, err)
	}
	components, err := m.ComponentDigests(crypto.SHA256)
	if err != nil || len(components) != 0 {
		t.Fatalf("ComponentDigests = %v, %v; want none", components, err)
	}

	// And a register is never read as a file.
	key := newKey(t, elliptic.P256())
	pcrManifest, err := VerifySigned(signCoRIM(t, signOptions{alg: cose.AlgorithmES256, key: key}), VerifyOptions{PublicKey: key.Public(), Now: fixedNow})
	if err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	files, err := pcrManifest.Files()
	if err != nil || len(files) != 0 {
		t.Fatalf("Files of a register manifest = %v, %v; want none", files, err)
	}
}

func TestFiles_Folders(t *testing.T) {
	bash := sha256File("/usr/bin/bash")
	data := testFile{path: "/var/lib/data/"}
	cache := testFile{path: "/var/cache/"}
	m := signFiles(t, []string{bash.path, data.path, cache.path},
		fileReferenceValue(t, nil, bash, data),
		fileReferenceValue(t, nil, cache))

	files, err := m.Files()
	if err != nil {
		t.Fatalf("Files: %v", err)
	}
	if len(files) != 1 || files[bash.path].Path != bash.path {
		t.Fatalf("Files = %v, want only %s", files, bash.path)
	}
	folders, err := m.Folders()
	if err != nil {
		t.Fatalf("Folders: %v", err)
	}
	if len(folders) != 2 || folders[0] != "/var/cache/" || folders[1] != "/var/lib/data/" {
		t.Fatalf("Folders = %q, want [/var/cache/ /var/lib/data/]", folders)
	}

	// File and folder entries signed for another layer, or with no layer,
	// are out of the os layer's scope: they neither list nor excuse a file.
	other := fileReferenceValue(t, nil, sha256File("/usr/bin/other"), testFile{path: "/opt/"})
	other.Environment.Class.SetLayer(LayerOS - 1)
	unscoped := fileReferenceValue(t, nil, testFile{path: "/srv/"})
	unscoped.Environment.Class.Layer = nil
	m = signFiles(t, []string{bash.path, "/usr/bin/other", "/opt/", "/srv/"},
		fileReferenceValue(t, nil, bash), other, unscoped)
	files, err = m.Files()
	if err != nil || len(files) != 1 || files[bash.path].Path != bash.path {
		t.Fatalf("Files with another layer = %v, %v; want only %s", files, err, bash.path)
	}
	folders, err = m.Folders()
	if err != nil || len(folders) != 0 {
		t.Fatalf("Folders with another layer = %q, %v; want none", folders, err)
	}

	for name, tc := range map[string][]testFile{
		"folder with a digest": {sha256File("/var/lib/data/")},
		"folder twice":         {data, data},
		// With no leading "/" the key names a buffer, which needs a digest.
		"relative folder": {{path: "var/lib/"}},
		// "/" would excuse every file; a folder is compared as a prefix,
		// so it must be clean.
		"root folder":         {{path: "/"}},
		"empty element":       {{path: "/var//lib/"}},
		"dot element":         {{path: "/var/./lib/"}},
		"dot-dot element":     {{path: "/var/lib/../"}},
		"dot-dot at root":     {{path: "/../"}},
		"file without digest": {{path: "/usr/bin/ls"}},
	} {
		t.Run(name, func(t *testing.T) {
			paths := make([]string, len(tc))
			for i, f := range tc {
				paths[i] = f.path
			}
			m := signFiles(t, paths, fileReferenceValue(t, nil, tc...))
			_, filesErr := m.Files()
			_, foldersErr := m.Folders()
			if !errors.Is(filesErr, ErrFileEntry) && !errors.Is(foldersErr, ErrFileEntry) {
				t.Fatalf("Files err = %v, Folders err = %v, want ErrFileEntry", filesErr, foldersErr)
			}
		})
	}
}

// TestFiles_FolderWithOtherValuesIsRefused: a folder carries a raw value
// that is not read and nothing else. A folder whose measurement also
// states a security version number, a version, flags, a raw-value mask or
// any other value the Verifier does not apply to a folder is refused, so a
// condition the signer attached never turns into an unconditional
// exception.
func TestFiles_FolderWithOtherValuesIsRefused(t *testing.T) {
	folder := testFile{path: "/var/lib/data/"}
	for name, set := range map[string]func(*comid.Measurement){
		"svn":            func(m *comid.Measurement) { m.SetSVN(2) },
		"min svn":        func(m *comid.Measurement) { m.SetMinSVN(2) },
		"version":        func(m *comid.Measurement) { m.SetVersion("1.2.3", swid.VersionSchemeSemVer) },
		"flags":          func(m *comid.Measurement) { m.SetFlagsTrue(comid.FlagIsConfigured) },
		"raw value mask": func(m *comid.Measurement) { m.SetRawValueBytes([]byte("unknown files allowed"), []byte{0xff}) },
		"serial number":  func(m *comid.Measurement) { m.SetSerialNumber("A1") },
	} {
		t.Run(name, func(t *testing.T) {
			rv := fileReferenceValue(t, nil, folder)
			set(&rv.Measurements[0])
			m := signFiles(t, []string{folder.path}, rv)
			if folders, err := m.Folders(); !errors.Is(err, ErrFileEntry) {
				t.Fatalf("Folders = %q, %v; want ErrFileEntry", folders, err)
			}
		})
	}
}

// TestFiles_FileWithOtherValuesIsRefused: an IMA entry carries a path and
// a digest only, so a file whose measurement also states a security
// version number, a version, flags, a raw value or any other condition is
// refused: its digest alone would otherwise pass (#3471).
func TestFiles_FileWithOtherValuesIsRefused(t *testing.T) {
	file := sha256File("/usr/bin/bash")
	for name, set := range map[string]func(*comid.Measurement){
		"svn":           func(m *comid.Measurement) { m.SetSVN(2) },
		"min svn":       func(m *comid.Measurement) { m.SetMinSVN(2) },
		"version":       func(m *comid.Measurement) { m.SetVersion("1.2.3", swid.VersionSchemeSemVer) },
		"flags":         func(m *comid.Measurement) { m.SetFlagsTrue(comid.FlagIsConfigured) },
		"raw value":     func(m *comid.Measurement) { m.SetRawValueBytes([]byte("content"), nil) },
		"serial number": func(m *comid.Measurement) { m.SetSerialNumber("A1") },
	} {
		t.Run(name, func(t *testing.T) {
			rv := fileReferenceValue(t, nil, file)
			set(&rv.Measurements[0])
			m := signFiles(t, []string{file.path}, rv)
			if files, err := m.Files(); !errors.Is(err, ErrFileEntry) {
				t.Fatalf("Files = %v, %v; want ErrFileEntry", files, err)
			}
		})
	}
}

// TestFiles_PathsNoIMAEntryNamesAreRefused: the IMA parser refuses a path
// with a NUL byte or longer than 4095 bytes, so a file or folder signed
// with one could never match an entry and is refused; the longest path
// an entry names is kept (#3471).
func TestFiles_PathsNoIMAEntryNamesAreRefused(t *testing.T) {
	long := "/" + strings.Repeat("a", maxFilePath-1)
	for name, tc := range map[string]testFile{
		"file with a NUL":       sha256File("/usr/bin/ba\x00sh"),
		"file over the bound":   sha256File(long + "b"),
		"folder with a NUL":     {path: "/opt/a\x00b/"},
		"folder over the bound": {path: long[:maxFolderPath] + "/"},
	} {
		t.Run(name, func(t *testing.T) {
			m := signFiles(t, []string{tc.path}, fileReferenceValue(t, nil, tc))
			_, filesErr := m.Files()
			_, foldersErr := m.Folders()
			if !errors.Is(filesErr, ErrFileEntry) && !errors.Is(foldersErr, ErrFileEntry) {
				t.Fatalf("Files err = %v, Folders err = %v, want ErrFileEntry", filesErr, foldersErr)
			}
		})
	}

	longest := sha256File(long)
	folder := testFile{path: long[:maxFolderPath-1] + "/"}
	m := signFiles(t, []string{longest.path, folder.path}, fileReferenceValue(t, nil, longest, folder))
	if files, err := m.Files(); err != nil || len(files) != 1 {
		t.Fatalf("Files of a %d-byte path = %d entries, %v; want it kept", len(long), len(files), err)
	}
	if folders, err := m.Folders(); err != nil || len(folders) != 1 {
		t.Fatalf("Folders of a %d-byte folder = %q, %v; want it kept", len(folder.path), folders, err)
	}
}

// TestFiles_TwoOSEnvironmentsAreRefused: file and folder entries signed for
// two os-layer environments that differ in model, class or instance are
// refused, by Files and by Folders, so a folder signed for one never
// excuses a file of the other. Two reference values of one environment
// are pooled.
func TestFiles_TwoOSEnvironmentsAreRefused(t *testing.T) {
	bash := sha256File("/usr/bin/bash")
	folder := testFile{path: "/opt/"}
	same := signFiles(t, []string{bash.path, folder.path},
		fileReferenceValue(t, nil, bash), fileReferenceValue(t, nil, folder))
	if _, err := same.Files(); err != nil {
		t.Fatalf("Files of one environment: %v", err)
	}
	if _, err := same.Folders(); err != nil {
		t.Fatalf("Folders of one environment: %v", err)
	}
	for name, change := range map[string]func(*comid.ReferenceValue){
		"model": func(rv *comid.ReferenceValue) { rv.Environment.Class.SetModel("Other OS") },
		"class id": func(rv *comid.ReferenceValue) {
			rv.Environment.Class.ClassID = comid.NewClassOID("1.3.6.1.4.1.29377.200.2").ClassID
		},
		"index": func(rv *comid.ReferenceValue) { rv.Environment.Class.SetIndex(1) },
		// A group identifier is part of the environment (CoRIM
		// environment-map key 2): a folder of one group never excuses a
		// file of another (#3376).
		"group": func(rv *comid.ReferenceValue) {
			rv.Environment.Group = comid.MustNewUUIDGroup("31fb5abf-023e-4992-aa4e-95f9c1503bfa")
		},
	} {
		t.Run(name, func(t *testing.T) {
			other := fileReferenceValue(t, nil, folder)
			change(&other)
			m := signFiles(t, []string{bash.path, folder.path}, fileReferenceValue(t, nil, bash), other)
			if _, err := m.Files(); !errors.Is(err, ErrFileEntry) {
				t.Fatalf("Files err = %v, want ErrFileEntry", err)
			}
			if _, err := m.Folders(); !errors.Is(err, ErrFileEntry) {
				t.Fatalf("Folders err = %v, want ErrFileEntry", err)
			}
		})
	}
}

// bindingManifest is a manifest whose register entries are signed for the
// platforms given, beside one os environment's folder.
func bindingManifest(platforms ...Environment) *Manifest {
	os := LayerOS
	m := &Manifest{ReferenceValues: []ReferenceValue{{
		Environment:  Environment{ClassID: "os", ClassIDType: "oid", Vendor: "Vendor", Model: "OS", Layer: &os},
		Measurements: []Measurement{{Key: MeasurementKey{Kind: KeyKindPath, String: "/opt/"}}},
	}}}
	for _, p := range platforms {
		m.ReferenceValues = append(m.ReferenceValues, ReferenceValue{
			Environment:  p,
			Measurements: []Measurement{{Key: MeasurementKey{Kind: KeyKindUint, Uint: 0}, Digests: []Digest{{Algorithm: 1, Value: make([]byte, 32)}}}},
		})
	}
	return m
}

// The os file policy binds to the attester only through the one platform
// the register entries name: register entries of two platforms leave the
// attester's platform, and so its os policy, unknown.
func TestBindFilePolicy_RegistersOfOnePlatformOnly(t *testing.T) {
	firmware, boot := uint64(1), uint64(2)
	a := Environment{ClassID: "platform-a", ClassIDType: "oid", Vendor: "Vendor", Model: "A", Layer: &firmware}
	aBoot := a
	aBoot.Layer = &boot
	b := Environment{ClassID: "platform-b", ClassIDType: "oid", Vendor: "Vendor", Model: "B", Layer: &firmware}
	for name, platforms := range map[string][]Environment{
		"no registers":             nil,
		"one platform":             {a},
		"one platform, two layers": {a, aBoot},
	} {
		if err := bindingManifest(platforms...).BindFilePolicy(); err != nil {
			t.Fatalf("%s: BindFilePolicy = %v, want nil", name, err)
		}
	}
	m := bindingManifest(a, b)
	if err := m.BindFilePolicy(); !errors.Is(err, ErrFilePolicyUnbound) {
		t.Fatalf("two platforms: BindFilePolicy = %v, want ErrFilePolicyUnbound", err)
	}
	// The folder itself stays well formed: the refusal is the binding's.
	if _, err := m.Folders(); err != nil {
		t.Fatalf("Folders = %v", err)
	}
}

// TestConvertEnvironment_KeepsTheGroup keeps the signed group identifier
// and its type, so two environments of distinct groups never compare equal
// (#3376).
func TestConvertEnvironment_KeepsTheGroup(t *testing.T) {
	class := comid.NewClassOID("1.3.6.1.4.1.29377.200.1")
	a := convertEnvironment(comid.Environment{Class: class, Group: comid.MustNewUUIDGroup("31fb5abf-023e-4992-aa4e-95f9c1503bfa")})
	if a.GroupType != "uuid" || a.Group != "31fb5abf-023e-4992-aa4e-95f9c1503bfa" || len(a.GroupBytes) != 16 {
		t.Fatalf("group = %q %q %x", a.GroupType, a.Group, a.GroupBytes)
	}
	b := convertEnvironment(comid.Environment{Class: class, Group: comid.MustNewUUIDGroup("8d0d3e9e-1f4c-4e8e-9a54-2b8d6b5e7a01")})
	none := convertEnvironment(comid.Environment{Class: class})
	if sameEnvironment(a, b) || sameEnvironment(a, none) || !sameEnvironment(a, a) {
		t.Fatal("environments of distinct groups compare equal")
	}
}

// TestFiles_InstanceOrGroupScopedPolicyIsRefused refuses os file and folder
// entries signed for one class index, one instance or one group: the Verifier cannot match
// either to the attester, so the policy would apply to every device of the
// tenant (#3376).
func TestFiles_InstanceOrGroupScopedPolicyIsRefused(t *testing.T) {
	bash := sha256File("/usr/bin/bash")
	folder := testFile{path: "/opt/"}
	for name, scope := range map[string]func(*comid.ReferenceValue){
		"instance": func(rv *comid.ReferenceValue) {
			inst, err := comid.NewBytesInstance([]byte{0xde, 0xad, 0xbe, 0xef})
			if err != nil {
				t.Fatal(err)
			}
			rv.Environment.Instance = inst
		},
		"group": func(rv *comid.ReferenceValue) {
			rv.Environment.Group = comid.MustNewUUIDGroup("31fb5abf-023e-4992-aa4e-95f9c1503bfa")
		},
		// A class index names one clone of the class; nothing in the
		// evidence binds the attester to it (#3395).
		"index": func(rv *comid.ReferenceValue) {
			rv.Environment.Class.SetIndex(1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			rv := fileReferenceValue(t, nil, bash, folder)
			scope(&rv)
			m := signFiles(t, []string{bash.path, folder.path}, rv)
			if _, err := m.Files(); !errors.Is(err, ErrFileEntry) {
				t.Fatalf("Files err = %v, want ErrFileEntry", err)
			}
			if _, err := m.Folders(); !errors.Is(err, ErrFileEntry) {
				t.Fatalf("Folders err = %v, want ErrFileEntry", err)
			}
		})
	}
}

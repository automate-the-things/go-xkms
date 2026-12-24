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

package enclaveprovider

import (
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/internal/publicsurface"
)

// The sealed-blob golden is the public-surface-stability guard for the
// sealed-blob format (docs/SPEC.md row public-surface-stability): a version 1
// envelope of each purpose, sealed from fullSealedData under testKey, is
// committed in testdata/envelope-golden. New code must read each golden
// (decode, verify the tag, recover every field) and must still write it byte
// for byte, so a changed field order, length prefix, magic, version, purpose
// byte, tag derivation or metadata encoding fails the build. Before
// the release-candidate freeze the format may change: regenerate with
// -update-envelope-golden.
var updateEnvelopeGolden = flag.Bool("update-envelope-golden", false,
	"rewrite pkg/enclaveprovider/testdata/envelope-golden from fullSealedData")

const envelopeGoldenDir = "testdata/envelope-golden"

const envelopeGoldenHeader = `# Golden sealed blob (enclave provider envelope, version 1, purpose %q) of
# docs/SPEC.md row public-surface-stability: fullSealedData sealed under
# testKey by pkg/enclaveprovider/envelope_golden_test.go, as hex, 32 bytes a
# line, each line prefixed with its byte offset. Regenerate with
# -update-envelope-golden; from the release-candidate freeze new code must
# still read this blob.

`

// envelopeGoldenPurposes names each purpose's golden file.
var envelopeGoldenPurposes = []struct {
	name string
	p    purpose
}{
	{"protected-key", purposeKey},
	{"sealed-root", purposeRoot},
}

// renderBlob renders blob as offset-prefixed hex lines of 32 bytes, so a
// golden mismatch names the region that changed.
func renderBlob(blob []byte) []string {
	var lines []string
	for off := 0; off < len(blob); off += 32 {
		end := min(off+32, len(blob))
		lines = append(lines, fmt.Sprintf("%04x %s", off, hex.EncodeToString(blob[off:end])))
	}
	return lines
}

// parseBlob reverses renderBlob, refusing a line whose offset is not where
// the blob has reached.
func parseBlob(lines []string) ([]byte, error) {
	var blob []byte
	for _, line := range lines {
		off, data, ok := strings.Cut(line, " ")
		if !ok || off != fmt.Sprintf("%04x", len(blob)) {
			return nil, fmt.Errorf("golden line %q is not at offset %04x", line, len(blob))
		}
		b, err := hex.DecodeString(data)
		if err != nil {
			return nil, fmt.Errorf("golden line %q: %w", line, err)
		}
		blob = append(blob, b...)
	}
	return blob, nil
}

// checkEnvelopeGolden reads the golden at path and checks that it decodes
// for p, verifies under key and yields want, and that encoding want for p
// reproduces it byte for byte.
func checkEnvelopeGolden(path string, p purpose, key []byte) error {
	lines, err := publicsurface.ReadGolden(path)
	if err != nil {
		return err
	}
	golden, err := parseBlob(lines)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", publicsurface.ErrSurfaceChanged, path, err)
	}
	env, err := decodeEnvelope(golden, p)
	if err != nil {
		return fmt.Errorf("%w: new code cannot decode the golden %s: %w", publicsurface.ErrSurfaceChanged, path, err)
	}
	if err := env.verify(key); err != nil {
		return fmt.Errorf("%w: the tag of the golden %s does not verify: %w", publicsurface.ErrSurfaceChanged, path, err)
	}
	if want := fullSealedData(); !reflect.DeepEqual(want, env.sealed) {
		return fmt.Errorf("%w: the golden %s decodes to other fields than fullSealedData", publicsurface.ErrSurfaceChanged, path)
	}
	got, err := encodeEnvelope(p, fullSealedData(), key)
	if err != nil {
		return fmt.Errorf("encode the golden fields: %w", err)
	}
	if err := publicsurface.Check("sealed blob "+filepath.Base(path), lines, renderBlob(got)); err != nil {
		return err
	}
	if !bytes.Equal(golden, got) {
		return fmt.Errorf("%w: sealed blob %s: bytes differ from the golden", publicsurface.ErrSurfaceChanged, path)
	}
	return nil
}

func TestEnvelopeGolden_NewCodeReadsAndWritesEachGolden(t *testing.T) {
	for _, g := range envelopeGoldenPurposes {
		t.Run(g.name, func(t *testing.T) {
			path := filepath.Join(envelopeGoldenDir, g.name+".hex")
			if *updateEnvelopeGolden {
				blob, err := encodeEnvelope(g.p, fullSealedData(), testKey)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(envelopeGoldenDir, 0o750); err != nil {
					t.Fatal(err)
				}
				if err := publicsurface.WriteGolden(path, fmt.Sprintf(envelopeGoldenHeader, g.name), renderBlob(blob)); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := checkEnvelopeGolden(path, g.p, testKey); err != nil {
				t.Fatalf("an incompatible change of the sealed-blob format (docs/SPEC.md row public-surface-stability); "+
					"before the release-candidate freeze regenerate with -update-envelope-golden: %v", err)
			}
		})
	}
}

// TestEnvelopeGolden_RefusesAChangedFormat proves the guard fails: a golden
// with one byte changed, a golden of the other purpose, a golden under
// another key, a truncated golden and a missing golden are each refused.
func TestEnvelopeGolden_RefusesAChangedFormat(t *testing.T) {
	blob, err := encodeEnvelope(purposeKey, fullSealedData(), testKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := publicsurface.WriteGolden(path, "", renderBlob(b)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if err := checkEnvelopeGolden(write("ok.hex", blob), purposeKey, testKey); err != nil {
		t.Fatalf("an unchanged blob must match its golden: %v", err)
	}

	// refusedAt asserts that err is a changed-surface refusal raised by the
	// stage that owns the defect (stage), not by a later comparison that
	// would also fail if that stage were skipped.
	refusedAt := func(what string, err, stage error) {
		t.Helper()
		if !errors.Is(err, publicsurface.ErrSurfaceChanged) {
			t.Fatalf("%s must be refused as a changed surface, got %v", what, err)
		}
		if !errors.Is(err, stage) {
			t.Fatalf("%s must be refused with %v, got %v", what, stage, err)
		}
	}

	// A changed byte of the backend field: the tag no longer verifies.
	changed := bytes.Clone(blob)
	changed[len(envelopeMagic)+2+4] ^= 0x01
	refusedAt("a changed byte", checkEnvelopeGolden(write("changed.hex", changed), purposeKey, testKey), ErrEnvelopeTag)
	// A valid blob of other fields: it decodes and verifies, but is not the golden.
	fields := fullSealedData()
	fields.KeyVersion++
	other, err := encodeEnvelope(purposeKey, fields, testKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkEnvelopeGolden(write("fields.hex", other), purposeKey, testKey); !errors.Is(err, publicsurface.ErrSurfaceChanged) {
		t.Fatalf("a golden of other fields must be refused, got %v", err)
	}
	refusedAt("a golden of another purpose", checkEnvelopeGolden(write("purpose.hex", blob), purposeRoot, testKey), ErrWrongPurpose)
	otherKey := bytes.Repeat([]byte{0x24}, len(testKey))
	refusedAt("a golden under another key", checkEnvelopeGolden(write("key.hex", blob), purposeKey, otherKey), ErrEnvelopeTag)
	if err := checkEnvelopeGolden(write("short.hex", blob[:len(blob)-1]), purposeKey, testKey); !errors.Is(err, publicsurface.ErrSurfaceChanged) {
		t.Fatalf("a truncated golden must be refused, got %v", err)
	}
	if err := checkEnvelopeGolden(filepath.Join(dir, "missing.hex"), purposeKey, testKey); err == nil {
		t.Fatal("a missing golden must be refused")
	}
}

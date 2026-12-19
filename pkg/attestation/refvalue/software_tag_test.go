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
	"crypto/elliptic"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// payloadTag is a concise-swid-tag whose payload (6) is the given map.
func payloadTag(t *testing.T, payload map[int]any) []byte {
	t.Helper()
	mode, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	body, err := mode.Marshal(map[int]any{
		0:  "image",
		12: 0,
		1:  "tfw",
		2:  map[int]any{31: "tfw", 33: 1},
		6:  payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func payloadFile(name string, seed byte) map[int]any {
	return map[int]any{24: name, 7: []any{1, bytes.Repeat([]byte{seed}, 32)}}
}

// A reference whose payload measures a file inside a directory cannot be
// read as the flat file list SoftwareTag carries: dropping the nested file
// would let evidence that lacks it match (#3268).
func TestSoftwareTagFromCoSWID_NestedFilesRefused(t *testing.T) {
	t.Run("a file inside a directory", func(t *testing.T) {
		body := payloadTag(t, map[int]any{
			17: []any{payloadFile("fw", 0x22)},
			16: []any{map[int]any{24: "lib", 26: map[int]any{17: []any{payloadFile("app", 0x33)}}}},
		})
		if _, err := SoftwareTagFromCoSWID(body); !errors.Is(err, ErrMalformed) {
			t.Fatalf("SoftwareTagFromCoSWID error = %v, want ErrMalformed", err)
		}
	})

	t.Run("a file two directories down", func(t *testing.T) {
		inner := map[int]any{24: "b", 26: map[int]any{17: []any{payloadFile("app", 0x33)}}}
		body := payloadTag(t, map[int]any{
			17: []any{payloadFile("fw", 0x22)},
			16: []any{map[int]any{24: "a", 26: map[int]any{16: []any{inner}}}},
		})
		if _, err := SoftwareTagFromCoSWID(body); !errors.Is(err, ErrMalformed) {
			t.Fatalf("SoftwareTagFromCoSWID error = %v, want ErrMalformed", err)
		}
	})

	t.Run("top-level files only", func(t *testing.T) {
		tag, err := SoftwareTagFromCoSWID(payloadTag(t, map[int]any{
			17: []any{payloadFile("fw", 0x22), payloadFile("app", 0x33)},
		}))
		if err != nil {
			t.Fatalf("SoftwareTagFromCoSWID: %v", err)
		}
		if len(tag.Files) != 2 {
			t.Fatalf("files = %d, want 2", len(tag.Files))
		}
	})
}

// A CoRIM whose CoSWID measures a file inside a directory serves appraisals
// other than a DICE layer's: Sign accepts it and VerifySigned reads it, and
// the tag is no software reference, so an image naming its tag-id finds none
// rather than matching on the top-level files (#3268).
func TestNestedFilesInACoSWIDPayloadAreNoSoftwareReference(t *testing.T) {
	wrap := func(body []byte) []byte {
		t.Helper()
		embedded := append([]byte{0xd9, 0x01, 0xf9}, body...)
		out, err := cbor.Marshal(map[int]any{0: "x", 1: []any{embedded}})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	nested := payloadTag(t, map[int]any{
		17: []any{payloadFile("fw", 0x22)},
		16: []any{map[int]any{24: "lib", 26: map[int]any{17: []any{payloadFile("app", 0x33)}}}},
	})
	flat := payloadTag(t, map[int]any{17: []any{payloadFile("fw", 0x22), payloadFile("app", 0x33)}})
	flatTag, err := SoftwareTagFromCoSWID(flat)
	if err != nil {
		t.Fatalf("SoftwareTagFromCoSWID: %v", err)
	}
	for name, tc := range map[string]struct {
		body  []byte
		tags  int
		files int
	}{
		"a nested file":   {nested, 1, 0},
		"top-level files": {flat, 1, 2},
	} {
		t.Run(name, func(t *testing.T) {
			key := newKey(t, elliptic.P256())
			signed, err := Sign(context.Background(), wrap(tc.body), key, cose.AlgorithmES256, testSignerName)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			m, err := VerifySigned(signed, VerifyOptions{PublicKey: key.Public()})
			if err != nil {
				t.Fatalf("VerifySigned: %v", err)
			}
			if len(m.SoftwareTags) != tc.tags {
				t.Fatalf("software tags = %d, want %d", len(m.SoftwareTags), tc.tags)
			}
			// The tag keeps its tag-id, so a reference sharing it stays
			// ambiguous, and a nested tag keeps none of its top-level files,
			// so evidence naming them finds no reference.
			tag := m.SoftwareTags[0]
			if !bytes.Equal(tag.TagID, flatTag.TagID) {
				t.Fatalf("tag-id = %x, want %x", tag.TagID, flatTag.TagID)
			}
			if len(tag.Files) != tc.files {
				t.Fatalf("files = %d, want %d", len(tag.Files), tc.files)
			}
		})
	}
}

// A CoSWID that is no layer reference still holds its tag-id: a reference
// sharing it is ambiguous, so VerifySigned lists every CoSWID under that
// tag-id, a non-reference one with no files, and the image's lookup finds
// more than one candidate, here or beside another manifest's one copy,
// rather than the reference alone. The rest of the signed CoRIM, another
// reference included, still verifies.
func TestSoftwareReferenceTagIDSharedWithANonReferenceIsRefused(t *testing.T) {
	retag := func(body []byte, id string) []byte {
		t.Helper()
		var m map[int]any
		if err := cbor.Unmarshal(body, &m); err != nil {
			t.Fatal(err)
		}
		m[0] = id
		mode, err := cbor.CoreDetEncOptions().EncMode()
		if err != nil {
			t.Fatal(err)
		}
		out, err := mode.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	wrap := func(bodies ...[]byte) []byte {
		t.Helper()
		var tags []any
		for _, body := range bodies {
			tags = append(tags, append([]byte{0xd9, 0x01, 0xf9}, body...))
		}
		out, err := cbor.Marshal(map[int]any{0: "x", 1: tags})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	flat := payloadTag(t, map[int]any{17: []any{payloadFile("fw", 0x22), payloadFile("app", 0x33)}})
	nested := payloadTag(t, map[int]any{
		17: []any{payloadFile("fw", 0x22)},
		16: []any{map[int]any{24: "lib", 26: map[int]any{17: []any{payloadFile("app", 0x44)}}}},
	})
	fileless := payloadTag(t, map[int]any{})
	for name, tc := range map[string]struct {
		corim []byte
		tags  int
		err   error
	}{
		"a nested tag with the reference's tag-id":    {wrap(flat, nested), 2, nil},
		"a nested tag after the reference":            {wrap(nested, flat), 2, nil},
		"a file-less tag with the reference's tag-id": {wrap(flat, fileless), 2, nil},
		"two references with one tag-id":              {wrap(flat, flat), 2, nil},
		"a shared tag-id beside another reference":    {wrap(flat, retag(flat, "other"), fileless), 3, nil},
		"a nested tag with its own tag-id":            {wrap(flat, retag(nested, "other")), 2, nil},
	} {
		t.Run(name, func(t *testing.T) {
			key := newKey(t, elliptic.P256())
			signed, err := Sign(context.Background(), tc.corim, key, cose.AlgorithmES256, testSignerName)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			m, err := VerifySigned(signed, VerifyOptions{PublicKey: key.Public()})
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("VerifySigned error = %v, want %v", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("VerifySigned: %v", err)
			}
			if len(m.SoftwareTags) != tc.tags {
				t.Fatalf("software tags = %d, want %d", len(m.SoftwareTags), tc.tags)
			}
		})
	}
}


// A CoSWID that carries evidence and no payload states no reference values:
// it shares the reference's tag-id by design, so VerifySigned does not list
// it beside the reference, and the reference stays the one candidate.
func TestEvidenceOnlyCoSWIDIsNoSoftwareReference(t *testing.T) {
	mode, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := mode.Marshal(map[int]any{
		0:  "image",
		12: 0,
		1:  "tfw",
		2:  map[int]any{31: "tfw", 33: 1},
		3:  map[int]any{17: []any{payloadFile("fw", 0x22), payloadFile("app", 0x33)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	flat := payloadTag(t, map[int]any{17: []any{payloadFile("fw", 0x22), payloadFile("app", 0x33)}})
	for name, bodies := range map[string][][]byte{
		"evidence before the reference": {evidence, flat},
		"evidence after the reference":  {flat, evidence},
	} {
		t.Run(name, func(t *testing.T) {
			var tags []any
			for _, body := range bodies {
				tags = append(tags, append([]byte{0xd9, 0x01, 0xf9}, body...))
			}
			corim, err := cbor.Marshal(map[int]any{0: "x", 1: tags})
			if err != nil {
				t.Fatal(err)
			}
			key := newKey(t, elliptic.P256())
			signed, err := Sign(context.Background(), corim, key, cose.AlgorithmES256, testSignerName)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			m, err := VerifySigned(signed, VerifyOptions{PublicKey: key.Public()})
			if err != nil {
				t.Fatalf("VerifySigned: %v", err)
			}
			if len(m.SoftwareTags) != 1 || len(m.SoftwareTags[0].Files) != 2 {
				t.Fatalf("software tags = %+v, want the one reference with 2 files", m.SoftwareTags)
			}
		})
	}
}

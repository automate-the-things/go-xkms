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
	for name, tc := range map[string]struct {
		body []byte
		tags int
	}{
		"a nested file":   {nested, 0},
		"top-level files": {flat, 1},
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
		})
	}
}

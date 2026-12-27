// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package hsslms

import (
	"bytes"
	"crypto/fips140"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/bits"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// vector is one test case of an RFC.
type vector struct {
	publicKey, message, signature []byte
}

// readVector reads a file of testdata: "name = hex" lines and # comments.
func readVector(t *testing.T, name string) vector {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string][]byte{}
	for line := range strings.Lines(string(data)) {
		field, value, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if !ok {
			continue
		}
		if fields[field], err = hex.DecodeString(value); err != nil {
			t.Fatalf("%s: field %s: %v", name, field, err)
		}
	}
	v := vector{publicKey: fields["pub"], message: fields["msg"], signature: fields["sig"]}
	if len(v.publicKey) == 0 || len(v.message) == 0 || len(v.signature) == 0 {
		t.Fatalf("%s: a field is missing", name)
	}
	return v
}

// verifyEncoded parses the public key and verifies with it.
func verifyEncoded(publicKey, message, signature []byte) error {
	pk, err := ParsePublicKey(publicKey)
	if err != nil {
		return err
	}
	return Verify(pk, message, signature)
}

// refusedInFIPSMode reports whether the suite runs in FIPS mode, where every
// key is refused, and asserts that refusal.
func refusedInFIPSMode(t *testing.T) bool {
	t.Helper()
	if !fips140.Enabled() {
		return false
	}
	v := readVector(t, "rfc8554-test-case-1.txt")
	if err := verifyEncoded(v.publicKey, v.message, v.signature); !errors.Is(err, ErrFIPSMode) {
		t.Fatalf("in FIPS mode: error = %v, want ErrFIPSMode", err)
	}
	return true
}

// changed returns a copy of data with one bit of byte i flipped.
func changed(data []byte, i int) []byte {
	out := bytes.Clone(data)
	out[i] ^= 0x01
	return out
}

// checkVector verifies the vector, and refuses it after a change of one byte of
// its message, its signature or its public key.
func checkVector(t *testing.T, name string) {
	t.Helper()
	v := readVector(t, name)
	if err := verifyEncoded(v.publicKey, v.message, v.signature); err != nil {
		t.Fatalf("the signature of the RFC does not verify: %v", err)
	}
	for i := range v.message {
		if err := verifyEncoded(v.publicKey, changed(v.message, i), v.signature); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("message byte %d changed: error = %v, want ErrInvalidSignature", i, err)
		}
	}
	for i := range v.publicKey {
		err := verifyEncoded(changed(v.publicKey, i), v.message, v.signature)
		// The first 12 bytes are the level count and the two type codes.
		if i >= 12 && !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("public key byte %d changed: error = %v, want ErrInvalidSignature", i, err)
		}
		if err == nil {
			t.Errorf("public key byte %d changed: the signature verifies", i)
		}
	}
	// 7 is prime to every field size, so the bytes tried move through the
	// fields; a hash chain is as short as 24 bytes and is never stepped over.
	for i := 0; i < len(v.signature); i += 7 {
		if err := verifyEncoded(v.publicKey, v.message, changed(v.signature, i)); err == nil {
			t.Errorf("signature byte %d changed: the signature verifies", i)
		}
	}
	end := len(v.signature) - 1
	if err := verifyEncoded(v.publicKey, v.message, changed(v.signature, end)); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("last signature byte changed: error = %v, want ErrInvalidSignature", err)
	}
}

// TestVerify_RFC8554Vectors is the row's acceptance for HSS/LMS: both
// signatures of RFC 8554 Appendix F verify, and neither does after a change of
// one byte.
func TestVerify_RFC8554Vectors(t *testing.T) {
	if refusedInFIPSMode(t) {
		return
	}
	for _, name := range []string{"rfc8554-test-case-1.txt", "rfc8554-test-case-2.txt"} {
		t.Run(name, func(t *testing.T) {
			checkVector(t, name)
		})
	}
}

// TestVerify_RFC9858Vectors does the same with the vectors of RFC 9858 Appendix
// A, which use the other three hash functions.
func TestVerify_RFC9858Vectors(t *testing.T) {
	if refusedInFIPSMode(t) {
		return
	}
	for _, name := range []string{
		"rfc9858-sha256-192.txt",
		"rfc9858-sha256-192-w4.txt",
		"rfc9858-shake256-192.txt",
		"rfc9858-shake256-256.txt",
	} {
		t.Run(name, func(t *testing.T) {
			checkVector(t, name)
		})
	}
}

// TestParsePublicKey_Fields reads the fields of a public key back.
func TestParsePublicKey_Fields(t *testing.T) {
	if refusedInFIPSMode(t) {
		return
	}
	encoded := readVector(t, "rfc8554-test-case-2.txt").publicKey
	pk, err := ParsePublicKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if pk.Levels() != 2 || pk.LMSType() != LMSSHA256M32H10 || pk.LMOTSType() != LMOTSSHA256N32W4 {
		t.Errorf("got %d levels, %v, %v, want 2, LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4", pk.Levels(), pk.LMSType(), pk.LMOTSType())
	}
}

// TestParsePublicKey_KeepsNoReference verifies with a key after the caller has
// overwritten the encoding it was parsed from.
func TestParsePublicKey_KeepsNoReference(t *testing.T) {
	if refusedInFIPSMode(t) {
		return
	}
	v := readVector(t, "rfc8554-test-case-1.txt")
	pk, err := ParsePublicKey(v.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	clear(v.publicKey)
	if err := Verify(pk, v.message, v.signature); err != nil {
		t.Errorf("after the caller overwrote the encoding: %v", err)
	}
}

// testKey is an HSS private key for tests: one leaf of one tree per level, with
// made-up nodes for the rest of the tree. It signs one message.
type testKey struct {
	lmsType    LMSType
	lmotsType  LMOTSType
	identifier []byte
	leaf       uint32
}

func newTestKey(lmsType LMSType, lmotsType LMOTSType, leaf uint32) testKey {
	return testKey{lmsType: lmsType, lmotsType: lmotsType, identifier: bytes.Repeat([]byte{0x5a}, 16), leaf: leaf}
}

// start is the secret start of a chain.
func (k testKey) start(chain int) []byte {
	return lmotsParameterSets[k.lmotsType].hash.sum([]byte("start"), k.identifier, u32(chain))
}

// node is the made-up sibling on the path at a height.
func (k testKey) node(height int) []byte {
	return lmsParameterSets[k.lmsType].hash.sum([]byte("node"), k.identifier, u32(height))
}

func u32(v int) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(v))
}

// walk advances a chain from one position to another.
func (k testKey) walk(value []byte, chain, from, to int) []byte {
	hash := lmotsParameterSets[k.lmotsType].hash
	for j := from; j < to; j++ {
		value = hash.sum(k.identifier, u32(int(k.leaf)), []byte{byte(chain >> 8), byte(chain), byte(j)}, value)
	}
	return value
}

// public returns the encoded LMS public key.
func (k testKey) public() []byte {
	params := lmotsParameterSets[k.lmotsType]
	hash := params.hash
	input := append(append(bytes.Clone(k.identifier), u32(int(k.leaf))...), 0x80, 0x80)
	for i := range int(params.chains) {
		input = append(input, k.walk(k.start(i), i, 0, 1<<params.width-1)...)
	}
	height := lmsParameterSets[k.lmsType].height
	number := 1<<height | int(k.leaf)
	value := hash.sum(k.identifier, u32(number), []byte{0x82, 0x82}, hash.sum(input))
	for i := range height {
		pair := [][]byte{value, k.node(i)}
		if k.leaf>>i&1 == 1 {
			pair[0], pair[1] = pair[1], pair[0]
		}
		value = hash.sum(k.identifier, u32(number>>(i+1)), []byte{0x83, 0x83}, pair[0], pair[1])
	}
	out := append(u32(int(k.lmsType)), u32(int(k.lmotsType))...)
	return append(append(out, k.identifier...), value...)
}

// sign returns the encoded LMS signature over message. It reads the digits
// from a string of bits, not with the code under test.
func (k testKey) sign(message []byte) []byte {
	params := lmotsParameterSets[k.lmotsType]
	randomizer := bytes.Repeat([]byte{0xc3}, params.hash.size)
	digest := params.hash.sum(k.identifier, u32(int(k.leaf)), []byte{0x81, 0x81}, randomizer, message)

	var digits []int
	split := func(data []byte) {
		for _, b := range data {
			for left := 8 - params.width; left >= 0; left -= params.width {
				digits = append(digits, int(b)>>left%(1<<params.width))
			}
		}
	}
	split(digest)
	checksum := 0
	for _, d := range digits {
		checksum += 1<<params.width - 1 - d
	}
	checksum <<= params.shift
	split([]byte{byte(checksum >> 8), byte(checksum)})

	out := append(u32(int(k.leaf)), u32(int(k.lmotsType))...)
	out = append(out, randomizer...)
	for i := range int(params.chains) {
		out = append(out, k.walk(k.start(i), i, 0, digits[i])...)
	}
	out = append(out, u32(int(k.lmsType))...)
	for i := range lmsParameterSets[k.lmsType].height {
		out = append(out, k.node(i)...)
	}
	return out
}

// signHSS returns the encoded HSS public key and signature of a key with one
// testKey per level.
func signHSS(message []byte, keys ...testKey) (publicKey, signature []byte) {
	publicKey = append(u32(len(keys)), keys[0].public()...)
	signature = u32(len(keys) - 1)
	for i, key := range keys[:len(keys)-1] {
		next := keys[i+1].public()
		signature = append(append(signature, key.sign(next)...), next...)
	}
	return publicKey, append(signature, keys[len(keys)-1].sign(message)...)
}

// TestVerify_EveryParameterSet verifies a signature with each LMS and each
// LM-OTS set, at the first and the last leaf of the tree, and refuses it over
// another message. The RFCs have vectors for six of the pairs.
func TestVerify_EveryParameterSet(t *testing.T) {
	if refusedInFIPSMode(t) {
		return
	}
	message := []byte("image")
	check := func(lmsType LMSType, lmotsType LMOTSType) {
		t.Run(lmsType.String()+"/"+lmotsType.String(), func(t *testing.T) {
			for _, leaf := range []uint32{0, 1<<lmsParameterSets[lmsType].height - 1} {
				publicKey, signature := signHSS(message, newTestKey(lmsType, lmotsType, leaf))
				if err := verifyEncoded(publicKey, message, signature); err != nil {
					t.Errorf("leaf %d: %v", leaf, err)
				}
				if err := verifyEncoded(publicKey, []byte("other"), signature); !errors.Is(err, ErrInvalidSignature) {
					t.Errorf("leaf %d, another message: error = %v, want ErrInvalidSignature", leaf, err)
				}
			}
		})
	}
	for lmotsType, lmots := range lmotsParameterSets {
		for lmsType, lms := range lmsParameterSets {
			// Each LM-OTS set at height 5, and each LMS set at width 4.
			if lms.hash == lmots.hash && (lms.height == 5 || lmots.width == 4) {
				check(lmsType, lmotsType)
			}
		}
	}
}

// TestVerify_Levels verifies at 1 to 8 levels, and refuses a change of a public
// key below the top.
func TestVerify_Levels(t *testing.T) {
	if refusedInFIPSMode(t) {
		return
	}
	message := []byte("image")
	for levels := 1; levels <= MaxLevels; levels++ {
		keys := make([]testKey, levels)
		for i := range keys {
			keys[i] = newTestKey(LMSSHA256M24H5, LMOTSSHA256N24W4, uint32(i))
		}
		publicKey, signature := signHSS(message, keys...)
		if err := verifyEncoded(publicKey, message, signature); err != nil {
			t.Errorf("%d levels: %v", levels, err)
		}
		if levels == 1 {
			continue
		}
		// The last byte of the root of level 1 is the byte before the
		// signature by level 1.
		root := 4 + len(keys[0].sign(nil)) + len(keys[1].public()) - 1
		if err := verifyEncoded(publicKey, message, changed(signature, root)); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("%d levels, signed public key changed: error = %v, want ErrInvalidSignature", levels, err)
		}
	}
}

// TestVerify_OneHashFunction refuses a key that mixes hash functions (SP
// 800-208 section 4), in one tree and between levels, although each signature
// in it is good.
func TestVerify_OneHashFunction(t *testing.T) {
	if refusedInFIPSMode(t) {
		return
	}
	message := []byte("image")

	oneTree := newTestKey(LMSSHA256M32H5, LMOTSSHAKEN32W8, 0)
	publicKey, _ := signHSS(message, oneTree)
	if _, err := ParsePublicKey(publicKey); !errors.Is(err, ErrUnsupportedParameterSet) {
		t.Errorf("two hash functions in one tree: error = %v, want ErrUnsupportedParameterSet", err)
	}

	top := newTestKey(LMSSHA256M32H5, LMOTSSHA256N32W8, 0)
	for _, below := range []testKey{
		newTestKey(LMSSHAKEM32H5, LMOTSSHAKEN32W8, 0),
		newTestKey(LMSSHA256M24H5, LMOTSSHA256N24W8, 0),
	} {
		publicKey, signature := signHSS(message, top, below)
		if err := verifyEncoded(publicKey, message, signature); !errors.Is(err, ErrUnsupportedParameterSet) {
			t.Errorf("%v below %v: error = %v, want ErrUnsupportedParameterSet", below.lmsType, top.lmsType, err)
		}
	}
	publicKey, signature := signHSS(message, top, newTestKey(LMSSHA256M32H10, LMOTSSHA256N32W4, 0))
	if err := verifyEncoded(publicKey, message, signature); err != nil {
		t.Errorf("two parameter sets with one hash function: %v", err)
	}
}

// TestVerify_RefusesMalformed gives truncated and extended input, unknown type
// codes and wrong level counts, and gets the typed refusal of each.
func TestVerify_RefusesMalformed(t *testing.T) {
	if refusedInFIPSMode(t) {
		return
	}
	v := readVector(t, "rfc8554-test-case-1.txt")
	pk, err := ParsePublicKey(v.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	// put returns a copy of data with a 32-bit value at an offset.
	put := func(data []byte, offset int, value uint32) []byte {
		out := bytes.Clone(data)
		binary.BigEndian.PutUint32(out[offset:], value)
		return out
	}

	for n := range v.publicKey {
		if _, err := ParsePublicKey(v.publicKey[:n]); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("public key cut to %d bytes: error = %v, want ErrInvalidPublicKey", n, err)
		}
	}
	for n := range v.signature {
		if err := Verify(pk, v.message, v.signature[:n]); !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("signature cut to %d bytes: error = %v, want ErrMalformedSignature", n, err)
		}
	}

	for name, tc := range map[string]struct {
		publicKey []byte
		want      error
	}{
		"a byte after the end": {append(bytes.Clone(v.publicKey), 0), ErrInvalidPublicKey},
		"no levels":            {put(v.publicKey, 0, 0), ErrInvalidPublicKey},
		"9 levels":             {put(v.publicKey, 0, 9), ErrInvalidPublicKey},
		"2^32-1 levels":        {put(v.publicKey, 0, 0xffffffff), ErrInvalidPublicKey},
		"LMS type 0":           {put(v.publicKey, 4, 0), ErrUnsupportedParameterSet},
		"LMS type 4":           {put(v.publicKey, 4, 4), ErrUnsupportedParameterSet},
		"LMS type 0x19":        {put(v.publicKey, 4, 0x19), ErrUnsupportedParameterSet},
		"LM-OTS type 0":        {put(v.publicKey, 8, 0), ErrUnsupportedParameterSet},
		"LM-OTS type 0x11":     {put(v.publicKey, 8, 0x11), ErrUnsupportedParameterSet},
	} {
		if _, err := ParsePublicKey(tc.publicKey); !errors.Is(err, tc.want) {
			t.Errorf("public key with %s: error = %v, want %v", name, err, tc.want)
		}
	}

	// Offsets in the signature: the level count, then the LMS signature of the
	// top tree (H5, W8), then the public key of level 1.
	const (
		leaf      = 4
		lmotsType = leaf + 4
		lmsType   = lmotsType + 4 + 32 + 34*32
		nextKey   = lmsType + 4 + 5*32
	)
	for name, tc := range map[string]struct {
		signature []byte
		want      error
	}{
		"a byte after the end":          {append(bytes.Clone(v.signature), 0), ErrMalformedSignature},
		"one level":                     {put(v.signature, 0, 0), ErrMalformedSignature},
		"three levels":                  {put(v.signature, 0, 2), ErrMalformedSignature},
		"2^32 levels":                   {put(v.signature, 0, 0xffffffff), ErrMalformedSignature},
		"a leaf outside the tree":       {put(v.signature, leaf, 32), ErrMalformedSignature},
		"unknown LM-OTS type":           {put(v.signature, lmotsType, 0x11), ErrMalformedSignature},
		"another LM-OTS type":           {put(v.signature, lmotsType, uint32(LMOTSSHAKEN32W8)), ErrMalformedSignature},
		"unknown LMS type":              {put(v.signature, lmsType, 0), ErrMalformedSignature},
		"another LMS type":              {put(v.signature, lmsType, uint32(LMSSHAKEM32H5)), ErrMalformedSignature},
		"unknown LMS type at level 1":   {put(v.signature, nextKey, 0), ErrUnsupportedParameterSet},
		"unknown LM-OTS type, level 1":  {put(v.signature, nextKey+4, 0), ErrUnsupportedParameterSet},
		"the signature of another tree": {readVector(t, "rfc8554-test-case-2.txt").signature, ErrMalformedSignature},
	} {
		if err := Verify(pk, v.message, tc.signature); !errors.Is(err, tc.want) {
			t.Errorf("signature with %s: error = %v, want %v", name, err, tc.want)
		}
	}

	for name, key := range map[string]*PublicKey{"nil": nil, "zero": {}} {
		if err := Verify(key, v.message, v.signature); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("%s public key: error = %v, want ErrInvalidPublicKey", name, err)
		}
	}
}

// TestLMOTSParameterSets computes p and ls of each set from its n and w by RFC
// 8554 Appendix B.
func TestLMOTSParameterSets(t *testing.T) {
	if len(lmotsParameterSets) != 16 || len(lmsParameterSets) != 20 {
		t.Errorf("%d LM-OTS sets and %d LMS sets, want 16 and 20", len(lmotsParameterSets), len(lmsParameterSets))
	}
	for lmotsType, params := range lmotsParameterSets {
		u := 8 * params.hash.size / params.width
		v := (bits.Len(uint((1<<params.width-1)*u)) + params.width - 1) / params.width
		if int(params.chains) != u+v || params.shift != 16-v*params.width {
			t.Errorf("%v: p = %d, ls = %d, want %d, %d", lmotsType, params.chains, params.shift, u+v, 16-v*params.width)
		}
	}
}

// TestTypeNames checks that an unknown code is named as one.
func TestTypeNames(t *testing.T) {
	for got, want := range map[string]string{
		LMSSHAKEM24H25.String():   "LMS_SHAKE_M24_H25",
		LMSType(0x19).String():    "unknown LMS type 0x19",
		LMOTSSHAKEN24W8.String():  "LMOTS_SHAKE_N24_W8",
		LMOTSType(0x11).String():  "unknown LM-OTS type 0x11",
		LMOTSSHA256N32W1.String(): "LMOTS_SHA256_N32_W1",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

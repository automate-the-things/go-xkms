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
	"runtime"
	"slices"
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
	identifier, root := bytes.Repeat([]byte{0xa5}, 16), bytes.Repeat([]byte{0x5a}, 32)
	oneLevel := slices.Concat(u32(1), u32(0x06), u32(0x04), identifier, root)
	twoLevels := readVector(t, "rfc8554-test-case-2.txt").publicKey
	for _, tc := range []struct {
		encoded   []byte
		levels    uint32
		lmsType   lmsCode
		lmotsType lmotsCode
	}{
		{oneLevel, 1, lmsSHA256M32H10, lmotsSHA256N32W8},
		{twoLevels, 2, lmsSHA256M32H10, lmotsSHA256N32W4},
	} {
		pk, err := ParsePublicKey(tc.encoded)
		if err != nil {
			t.Fatalf("%d levels: %v", tc.levels, err)
		}
		if pk.levels != tc.levels || pk.top.lmsType != tc.lmsType || pk.top.lmotsType != tc.lmotsType {
			t.Errorf("got %d levels, %v, %v, want %d, %v, %v", pk.levels, pk.top.lmsType, pk.top.lmotsType, tc.levels, tc.lmsType, tc.lmotsType)
		}
		if !bytes.Equal(pk.top.identifier, tc.encoded[12:28]) || !bytes.Equal(pk.top.root, tc.encoded[28:]) {
			t.Errorf("%d levels: got identifier %x and root %x of the key %x", tc.levels, pk.top.identifier, pk.top.root, tc.encoded)
		}
	}
}

// TestParsePublicKey_RefusesLargeInputWithoutCopy refuses a key with 64 MiB
// after its end, and allocates nothing of that size to do it.
func TestParsePublicKey_RefusesLargeInputWithoutCopy(t *testing.T) {
	if refusedInFIPSMode(t) {
		return
	}
	const excess, limit = 64 << 20, 1 << 20
	encoded := make([]byte, 60+excess)
	copy(encoded, readVector(t, "rfc8554-test-case-1.txt").publicKey)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := ParsePublicKey(encoded)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("error = %v, want ErrInvalidPublicKey", err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > limit {
		t.Errorf("%d bytes allocated to refuse %d bytes, want at most %d", allocated, len(encoded), limit)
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
	lmsType    lmsCode
	lmotsType  lmotsCode
	identifier []byte
	leaf       uint32
}

func newTestKey(lmsType lmsCode, lmotsType lmotsCode, leaf uint32) testKey {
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
	check := func(lmsType lmsCode, lmotsType lmotsCode) {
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
	for levels := 1; levels <= maxLevels; levels++ {
		keys := make([]testKey, levels)
		for i := range keys {
			keys[i] = newTestKey(lmsSHA256M24H5, lmotsSHA256N24W4, uint32(i))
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

	oneTree := newTestKey(lmsSHA256M32H5, lmotsSHAKEN32W8, 0)
	publicKey, _ := signHSS(message, oneTree)
	if _, err := ParsePublicKey(publicKey); !errors.Is(err, ErrUnsupportedParameterSet) {
		t.Errorf("two hash functions in one tree: error = %v, want ErrUnsupportedParameterSet", err)
	}

	top := newTestKey(lmsSHA256M32H5, lmotsSHA256N32W8, 0)
	for _, below := range []testKey{
		newTestKey(lmsSHAKEM32H5, lmotsSHAKEN32W8, 0),
		newTestKey(lmsSHA256M24H5, lmotsSHA256N24W8, 0),
	} {
		publicKey, signature := signHSS(message, top, below)
		if err := verifyEncoded(publicKey, message, signature); !errors.Is(err, ErrUnsupportedParameterSet) {
			t.Errorf("%v below %v: error = %v, want ErrUnsupportedParameterSet", below.lmsType, top.lmsType, err)
		}
	}
	publicKey, signature := signHSS(message, top, newTestKey(lmsSHA256M32H10, lmotsSHA256N32W4, 0))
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
		"unknown LM-OTS type":           {put(v.signature, lmotsType, 0x11), ErrUnsupportedParameterSet},
		"another LM-OTS type":           {put(v.signature, lmotsType, uint32(lmotsSHAKEN32W8)), ErrMalformedSignature},
		"unknown LMS type":              {put(v.signature, lmsType, 0), ErrUnsupportedParameterSet},
		"another LMS type":              {put(v.signature, lmsType, uint32(lmsSHAKEM32H5)), ErrMalformedSignature},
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

// TestVerify_ParsesAllLevelsFirst gives a signature of two levels whose first
// level is well formed and wrong, and whose last level is truncated. The
// refusal is the one of the truncation: no level is verified before the last
// one is parsed.
func TestVerify_ParsesAllLevelsFirst(t *testing.T) {
	if refusedInFIPSMode(t) {
		return
	}
	v := readVector(t, "rfc8554-test-case-1.txt")
	// The level count, the leaf number and the LM-OTS type are before the
	// randomizer of the first level. Its signature (H5, W8) and the public key
	// of the next level are before the last level.
	const (
		randomizer = 4 + 4 + 4
		lastLevel  = randomizer + 32 + 34*32 + 4 + 5*32 + 4 + 4 + 16 + 32
	)
	wrong := changed(v.signature, randomizer)
	if err := verifyEncoded(v.publicKey, v.message, wrong); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("first level wrong, last level whole: error = %v, want ErrInvalidSignature", err)
	}
	for n := lastLevel; n < len(wrong); n++ {
		if err := verifyEncoded(v.publicKey, v.message, wrong[:n]); !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("first level wrong, cut to %d bytes: error = %v, want ErrMalformedSignature", n, err)
		}
	}
}

// TestParameterSets_MatchRFCs compares the tables of the package with the
// tables of the RFCs, written out here by hand: RFC 8554 tables 1 and 2 with
// the codes of its section 8, and RFC 9858 tables 1 and 2.
func TestParameterSets_MatchRFCs(t *testing.T) {
	var (
		sha256256 = hashFunction{shake: false, size: 32}
		sha256192 = hashFunction{shake: false, size: 24}
		shake256  = hashFunction{shake: true, size: 32}
		shake192  = hashFunction{shake: true, size: 24}
	)

	// Name, hash function with its output length n, w, p, ls.
	lmots := map[uint32]lmotsParameters{
		0x01: {"LMOTS_SHA256_N32_W1", sha256256, 1, 265, 7},
		0x02: {"LMOTS_SHA256_N32_W2", sha256256, 2, 133, 6},
		0x03: {"LMOTS_SHA256_N32_W4", sha256256, 4, 67, 4},
		0x04: {"LMOTS_SHA256_N32_W8", sha256256, 8, 34, 0},
		0x05: {"LMOTS_SHA256_N24_W1", sha256192, 1, 200, 8},
		0x06: {"LMOTS_SHA256_N24_W2", sha256192, 2, 101, 6},
		0x07: {"LMOTS_SHA256_N24_W4", sha256192, 4, 51, 4},
		0x08: {"LMOTS_SHA256_N24_W8", sha256192, 8, 26, 0},
		0x09: {"LMOTS_SHAKE_N32_W1", shake256, 1, 265, 7},
		0x0a: {"LMOTS_SHAKE_N32_W2", shake256, 2, 133, 6},
		0x0b: {"LMOTS_SHAKE_N32_W4", shake256, 4, 67, 4},
		0x0c: {"LMOTS_SHAKE_N32_W8", shake256, 8, 34, 0},
		0x0d: {"LMOTS_SHAKE_N24_W1", shake192, 1, 200, 8},
		0x0e: {"LMOTS_SHAKE_N24_W2", shake192, 2, 101, 6},
		0x0f: {"LMOTS_SHAKE_N24_W4", shake192, 4, 51, 4},
		0x10: {"LMOTS_SHAKE_N24_W8", shake192, 8, 26, 0},
	}
	if len(lmotsParameterSets) != len(lmots) {
		t.Errorf("%d LM-OTS sets, want %d", len(lmotsParameterSets), len(lmots))
	}
	for code, want := range lmots {
		if got := lmotsParameterSets[lmotsCode(code)]; got != want {
			t.Errorf("LM-OTS type %#x: got %+v, want %+v", code, got, want)
		}
	}

	// Name, hash function with its output length m, h.
	lms := map[uint32]lmsParameters{
		0x05: {"LMS_SHA256_M32_H5", sha256256, 5},
		0x06: {"LMS_SHA256_M32_H10", sha256256, 10},
		0x07: {"LMS_SHA256_M32_H15", sha256256, 15},
		0x08: {"LMS_SHA256_M32_H20", sha256256, 20},
		0x09: {"LMS_SHA256_M32_H25", sha256256, 25},
		0x0a: {"LMS_SHA256_M24_H5", sha256192, 5},
		0x0b: {"LMS_SHA256_M24_H10", sha256192, 10},
		0x0c: {"LMS_SHA256_M24_H15", sha256192, 15},
		0x0d: {"LMS_SHA256_M24_H20", sha256192, 20},
		0x0e: {"LMS_SHA256_M24_H25", sha256192, 25},
		0x0f: {"LMS_SHAKE_M32_H5", shake256, 5},
		0x10: {"LMS_SHAKE_M32_H10", shake256, 10},
		0x11: {"LMS_SHAKE_M32_H15", shake256, 15},
		0x12: {"LMS_SHAKE_M32_H20", shake256, 20},
		0x13: {"LMS_SHAKE_M32_H25", shake256, 25},
		0x14: {"LMS_SHAKE_M24_H5", shake192, 5},
		0x15: {"LMS_SHAKE_M24_H10", shake192, 10},
		0x16: {"LMS_SHAKE_M24_H15", shake192, 15},
		0x17: {"LMS_SHAKE_M24_H20", shake192, 20},
		0x18: {"LMS_SHAKE_M24_H25", shake192, 25},
	}
	if len(lmsParameterSets) != len(lms) {
		t.Errorf("%d LMS sets, want %d", len(lmsParameterSets), len(lms))
	}
	for code, want := range lms {
		if got := lmsParameterSets[lmsCode(code)]; got != want {
			t.Errorf("LMS type %#x: got %+v, want %+v", code, got, want)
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
		lmsSHAKEM24H25.String():   "LMS_SHAKE_M24_H25",
		lmsCode(0x19).String():    "unknown LMS type 0x19",
		lmotsSHAKEN24W8.String():  "LMOTS_SHAKE_N24_W8",
		lmotsCode(0x11).String():  "unknown LM-OTS type 0x11",
		lmotsSHA256N32W1.String(): "LMOTS_SHA256_N32_W1",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

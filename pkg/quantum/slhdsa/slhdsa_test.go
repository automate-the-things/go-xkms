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

package slhdsa

import (
	"bytes"
	"crypto/fips140"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// fips205Sizes is FIPS 205, Table 2: the encoded sizes of every parameter set,
// written out so that the test does not take them from the code it checks. The
// private key is twice the public key.
var fips205Sizes = []struct {
	set       ParameterSet
	name      string
	publicKey int
	signature int
}{
	{SHA2_128s, "SLH-DSA-SHA2-128s", 32, 7856},
	{SHAKE_128s, "SLH-DSA-SHAKE-128s", 32, 7856},
	{SHA2_128f, "SLH-DSA-SHA2-128f", 32, 17088},
	{SHAKE_128f, "SLH-DSA-SHAKE-128f", 32, 17088},
	{SHA2_192s, "SLH-DSA-SHA2-192s", 48, 16224},
	{SHAKE_192s, "SLH-DSA-SHAKE-192s", 48, 16224},
	{SHA2_192f, "SLH-DSA-SHA2-192f", 48, 35664},
	{SHAKE_192f, "SLH-DSA-SHAKE-192f", 48, 35664},
	{SHA2_256s, "SLH-DSA-SHA2-256s", 64, 29792},
	{SHAKE_256s, "SLH-DSA-SHAKE-256s", 64, 29792},
	{SHA2_256f, "SLH-DSA-SHA2-256f", 64, 49856},
	{SHAKE_256f, "SLH-DSA-SHAKE-256f", 64, 49856},
}

// hexBytes decodes the hexadecimal strings of the ACVP files.
type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) error {
	decoded, err := hex.DecodeString(string(text))
	if err != nil {
		return err
	}
	*h = decoded
	return nil
}

// readVectors decodes one file of testdata/.
func readVectors(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, into))
}

// refusedUnderFIPS reports whether this process runs in FIPS mode, after
// asserting that the package refuses there. The suite also runs whole under
// GODEBUG=fips140=only (make test-fips), where no other assertion can hold.
func refusedUnderFIPS(t *testing.T) bool {
	t.Helper()
	if !fips140.Enabled() {
		return false
	}
	requireFIPSRefusals(t)
	return true
}

// generate returns an instance holding a new key pair.
func generate(t *testing.T, set ParameterSet) *SLHDSA {
	t.Helper()
	s, err := New(set)
	require.NoError(t, err)
	t.Cleanup(s.Clean)
	publicKey, err := s.GenerateKeyPair()
	require.NoError(t, err)
	require.Len(t, publicKey, set.PublicKeySize())
	return s
}

// export returns the encoded private key of an instance that holds one.
func export(t *testing.T, s *SLHDSA) []byte {
	t.Helper()
	secretKey, err := s.ExportSecretKey()
	require.NoError(t, err)
	require.Len(t, secretKey, s.set.SecretKeySize())
	return secretKey
}

// requireVerdict asserts what Verify answers without an error.
func requireVerdict(t *testing.T, want bool, key *PublicKey, message, signature, contextString []byte) {
	t.Helper()
	got, err := key.Verify(message, signature, contextString)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

// flipped returns a copy of b with one bit of byte i changed.
func flipped(b []byte, i int) []byte {
	out := bytes.Clone(b)
	out[i] ^= 0x01
	return out
}

// TestVerify_ReferenceVectors holds Verify to the verdict NIST recorded for
// every case of the pure SLH-DSA-SHA2-128s group of its ACVP sigVer vectors
// (see testdata/README.md): changed messages, signatures and keys, and
// signatures one byte too short or too long, beside the valid ones.
func TestVerify_ReferenceVectors(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	var vectors struct {
		ParameterSet       ParameterSet `json:"parameterSet"`
		SignatureInterface string       `json:"signatureInterface"`
		PreHash            string       `json:"preHash"`
		Tests              []struct {
			ID         int      `json:"tcId"`
			TestPassed *bool    `json:"testPassed"`
			PublicKey  hexBytes `json:"pk"`
			Context    hexBytes `json:"context"`
			Message    hexBytes `json:"message"`
			Signature  hexBytes `json:"signature"`
		} `json:"tests"`
	}
	readVectors(t, "acvp-sigver-sha2-128s.json", &vectors)
	require.Equal(t, SHA2_128s, vectors.ParameterSet)
	require.Equal(t, "external", vectors.SignatureInterface)
	require.Equal(t, "pure", vectors.PreHash)
	require.Len(t, vectors.Tests, 14)

	valid := 0
	for _, tc := range vectors.Tests {
		t.Run(fmt.Sprintf("tcId=%d", tc.ID), func(t *testing.T) {
			require.NotNil(t, tc.TestPassed)
			key, err := ParsePublicKey(vectors.ParameterSet, tc.PublicKey)
			require.NoError(t, err)
			requireVerdict(t, *tc.TestPassed, key, tc.Message, tc.Signature, tc.Context)
			if *tc.TestPassed {
				valid++
				// The context string is part of what is signed.
				requireVerdict(t, false, key, tc.Message, tc.Signature, nil)
			}
		})
	}
	require.Equal(t, 2, valid, "valid cases in the group")
}

// TestCreate_ReferenceKeys restores one ACVP keyGen key of every parameter set.
// Create computes the public root again, so this ties each name to the right
// algorithm, which a round trip through one mapping cannot.
func TestCreate_ReferenceKeys(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	var vectors struct {
		Tests []struct {
			ParameterSet ParameterSet `json:"parameterSet"`
			SecretKey    hexBytes     `json:"sk"`
			PublicKey    hexBytes     `json:"pk"`
		} `json:"tests"`
	}
	readVectors(t, "acvp-keygen.json", &vectors)

	seen := map[ParameterSet]bool{}
	for _, tc := range vectors.Tests {
		seen[tc.ParameterSet] = true
		t.Run(tc.ParameterSet.String(), func(t *testing.T) {
			t.Parallel()
			s, err := Create(tc.ParameterSet, tc.SecretKey)
			require.NoError(t, err)
			defer s.Clean()

			assert.Equal(t, tc.ParameterSet, s.PublicKey().ParameterSet())
			publicKey, err := s.PublicKey().Bytes()
			require.NoError(t, err)
			assert.Equal(t, []byte(tc.PublicKey), publicKey)
			assert.Equal(t, []byte(tc.SecretKey), export(t, s))
		})
	}
	require.Len(t, seen, len(fips205Sizes), "one key of every parameter set")
}

// TestSignVerify_RoundTrip signs with a generated key of every parameter set,
// and with the key restored from its export, and refuses every change.
func TestSignVerify_RoundTrip(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	message, contextString := []byte("boot chain manifest"), []byte("firmware")
	for _, tc := range fips205Sizes {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			signer := generate(t, tc.set)
			signature, err := signer.Sign(message, contextString)
			require.NoError(t, err)
			require.Len(t, signature, tc.signature)

			encoded, err := signer.PublicKey().Bytes()
			require.NoError(t, err)
			key, err := ParsePublicKey(tc.set, encoded)
			require.NoError(t, err)

			requireVerdict(t, true, key, message, signature, contextString)
			requireVerdict(t, false, key, flipped(message, 0), signature, contextString)
			requireVerdict(t, false, key, message, signature, flipped(contextString, 0))
			requireVerdict(t, false, key, message, flipped(signature, 0), contextString)
			requireVerdict(t, false, key, message, flipped(signature, len(signature)-1), contextString)
			requireVerdict(t, false, key, message, signature[:len(signature)-1], contextString)
			requireVerdict(t, false, key, message, nil, contextString)

			other, err := ParsePublicKey(tc.set, flipped(encoded, len(encoded)-1))
			require.NoError(t, err)
			requireVerdict(t, false, other, message, signature, contextString)
		})
	}
}

// TestSign_RestoredKey signs with a key restored from its export; the original
// public key verifies it, with an empty message and context as well.
func TestSign_RestoredKey(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	original := generate(t, SHA2_128f)
	restored, err := Create(SHA2_128f, export(t, original))
	require.NoError(t, err)
	defer restored.Clean()

	signature, err := restored.Sign(nil, nil)
	require.NoError(t, err)
	requireVerdict(t, true, original.PublicKey(), nil, signature, nil)
}

// TestSign_IsHedged proves each signature takes fresh randomness.
func TestSign_IsHedged(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	s := generate(t, SHA2_128f)
	first, err := s.Sign([]byte("m"), nil)
	require.NoError(t, err)
	second, err := s.Sign([]byte("m"), nil)
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
}

// TestSign_Concurrent signs from several goroutines with one key.
func TestSign_Concurrent(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	s := generate(t, SHA2_128f)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			message := []byte{byte(i)}
			signature, err := s.Sign(message, nil)
			if !assert.NoError(t, err) {
				return
			}
			ok, err := s.PublicKey().Verify(message, signature, nil)
			assert.NoError(t, err)
			assert.True(t, ok)
		})
	}
	wg.Wait()
}

// TestContextLimit accepts a context of 255 bytes and refuses one of 256, for
// signing and for verification.
func TestContextLimit(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	s := generate(t, SHA2_128f)
	longest := make([]byte, MaxContextSize)
	signature, err := s.Sign([]byte("m"), longest)
	require.NoError(t, err)
	requireVerdict(t, true, s.PublicKey(), []byte("m"), signature, longest)

	tooLong := make([]byte, MaxContextSize+1)
	refused, err := s.Sign([]byte("m"), tooLong)
	require.ErrorIs(t, err, ErrContextTooLong)
	assert.Nil(t, refused)
	ok, err := s.PublicKey().Verify([]byte("m"), signature, tooLong)
	require.ErrorIs(t, err, ErrContextTooLong)
	assert.False(t, ok)
}

// TestGenerateKeyPair_ReplacesTheKey proves a second call leaves nothing of the
// first key behind.
func TestGenerateKeyPair_ReplacesTheKey(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	s := generate(t, SHA2_128f)
	firstKey, firstSecret := s.PublicKey(), export(t, s)

	second, err := s.GenerateKeyPair()
	require.NoError(t, err)
	assert.NotEqual(t, firstSecret, export(t, s))
	current, err := s.PublicKey().Bytes()
	require.NoError(t, err)
	assert.Equal(t, second, current)

	signature, err := s.Sign([]byte("m"), nil)
	require.NoError(t, err)
	requireVerdict(t, true, s.PublicKey(), []byte("m"), signature, nil)
	requireVerdict(t, false, firstKey, []byte("m"), signature, nil)
}

// TestCreate_RefusesInvalidKeys covers a wrong size and a private key whose
// public half, the seed or the root, is not its own.
func TestCreate_RefusesInvalidKeys(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	secret := export(t, generate(t, SHA2_128f))
	n := len(secret) / 4
	for name, bad := range map[string][]byte{
		"nil":             nil,
		"short":           secret[:len(secret)-1],
		"long":            append(bytes.Clone(secret), 0),
		"other secret":    flipped(secret, 0),
		"other seed":      flipped(secret, 2*n),
		"other root":      flipped(secret, 3*n),
		"root's last bit": flipped(secret, len(secret)-1),
	} {
		t.Run(name, func(t *testing.T) {
			s, err := Create(SHA2_128f, bad)
			require.ErrorIs(t, err, ErrInvalidSecretKey)
			assert.Nil(t, s)
		})
	}
}

// TestParsePublicKey_RefusesWrongSizes covers the sizes around the right one
// and the size of another parameter set.
func TestParsePublicKey_RefusesWrongSizes(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	for _, size := range []int{0, 31, 33, SHA2_192s.PublicKeySize()} {
		key, err := ParsePublicKey(SHA2_128s, make([]byte, size))
		require.ErrorIs(t, err, ErrInvalidPublicKey, "%d bytes", size)
		assert.Nil(t, key)
	}
}

// TestUnknownParameterSet refuses a name outside FIPS 205, the empty name and
// another spelling at every constructor.
func TestUnknownParameterSet(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	for _, set := range []ParameterSet{"", "SLH-DSA-SHA2-512s", "slh-dsa-sha2-128s", "ML-DSA-65"} {
		_, err := New(set)
		require.ErrorIs(t, err, ErrInvalidParameterSet, "New(%q)", set)
		_, err = Create(set, nil)
		require.ErrorIs(t, err, ErrInvalidParameterSet, "Create(%q)", set)
		_, err = ParsePublicKey(set, nil)
		require.ErrorIs(t, err, ErrInvalidParameterSet, "ParsePublicKey(%q)", set)

		assert.Zero(t, set.PublicKeySize())
		assert.Zero(t, set.SecretKeySize())
		assert.Zero(t, set.SignatureSize())
	}
}

// TestParameterSet_Sizes holds the names and sizes to FIPS 205, Table 2.
func TestParameterSet_Sizes(t *testing.T) {
	require.Len(t, circlIDs, len(fips205Sizes))
	for _, tc := range fips205Sizes {
		assert.Equal(t, tc.name, tc.set.String())
		assert.Equal(t, tc.publicKey, tc.set.PublicKeySize(), tc.name)
		assert.Equal(t, 2*tc.publicKey, tc.set.SecretKeySize(), tc.name)
		assert.Equal(t, tc.signature, tc.set.SignatureSize(), tc.name)
	}
}

// requireHoldsNoKey asserts that every operation of an instance without a key
// refuses.
func requireHoldsNoKey(t *testing.T, s *SLHDSA) {
	t.Helper()
	signature, err := s.Sign([]byte("m"), nil)
	require.ErrorIs(t, err, ErrNotInitialized)
	assert.Nil(t, signature)
	secretKey, err := s.ExportSecretKey()
	require.ErrorIs(t, err, ErrNotInitialized)
	assert.Nil(t, secretKey)
	assert.Nil(t, s.PublicKey())
}

// TestWithoutAKey covers a nil, a zero, a new and a cleaned instance, and a nil
// and a zero public key.
func TestWithoutAKey(t *testing.T) {
	for _, s := range []*SLHDSA{nil, {}} {
		requireHoldsNoKey(t, s)
		_, err := s.GenerateKeyPair()
		require.ErrorIs(t, err, ErrNotInitialized)
		s.Clean()
	}
	for _, key := range []*PublicKey{nil, {}} {
		ok, err := key.Verify([]byte("m"), nil, nil)
		require.ErrorIs(t, err, ErrNotInitialized)
		assert.False(t, ok)
		_, err = key.Bytes()
		require.ErrorIs(t, err, ErrNotInitialized)
		assert.Empty(t, key.ParameterSet())
	}
	if refusedUnderFIPS(t) {
		return
	}

	fresh, err := New(SHA2_128f)
	require.NoError(t, err)
	requireHoldsNoKey(t, fresh)

	cleaned := generate(t, SHA2_128f)
	cleaned.Clean()
	cleaned.Clean()
	requireHoldsNoKey(t, cleaned)
}

// TestExportSecretKey_AfterTheSecretIsDestroyed neither exports nor signs once
// the sealed key cannot be opened: the instance keeps no other copy. Both
// errors name the cause, which is not that the instance never had a key.
func TestExportSecretKey_AfterTheSecretIsDestroyed(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	s := generate(t, SHA2_128f)
	s.secret.Destroy()

	var destroyed *secure.NilSecretError
	secretKey, err := s.ExportSecretKey()
	require.ErrorAs(t, err, &destroyed)
	require.NotErrorIs(t, err, ErrNotInitialized)
	assert.Nil(t, secretKey)

	signature, err := s.Sign([]byte("m"), nil)
	require.ErrorIs(t, err, ErrSignatureFailed)
	require.ErrorAs(t, err, &destroyed)
	require.NotErrorIs(t, err, ErrNotInitialized)
	assert.Nil(t, signature)
}

// TestSign_RefusesADamagedSecret signs nothing when the sealed bytes are not a
// private key of the parameter set.
func TestSign_RefusesADamagedSecret(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	s := generate(t, SHA2_128f)
	damaged, err := secure.NewSecret(t.Context(), export(t, s)[1:])
	require.NoError(t, err)
	s.secret.Destroy()
	s.secret = damaged

	signature, err := s.Sign([]byte("m"), nil)
	require.ErrorIs(t, err, ErrSignatureFailed)
	assert.Nil(t, signature)
}

// errEntropy is the failure failingReader reports.
var errEntropy = errors.New("entropy source exhausted")

// failingReader is an entropy source that fails every read of one of the given
// sizes and passes any other on. The locked buffer that holds the opened key
// draws its canary from the same source, in another size, and a failure there
// ends the process.
type failingReader struct {
	sizes []int
	next  io.Reader
}

func (r failingReader) Read(p []byte) (int, error) {
	if slices.Contains(r.sizes, len(p)) {
		return 0, errEntropy
	}
	return r.next.Read(p)
}

// TestEntropyFailure proves that neither key generation nor signing goes on
// with bytes the random source did not fill, and that a failed generation
// keeps the key the instance had. It replaces crypto/rand.Reader, so it must
// not run in parallel.
func TestEntropyFailure(t *testing.T) {
	if refusedUnderFIPS(t) {
		return
	}
	s := generate(t, SHA2_128f)
	before := export(t, s)

	original := rand.Reader
	// Key generation reads three seeds at once, signing reads one.
	seedSize := SHA2_128f.PublicKeySize() / 2
	rand.Reader = failingReader{sizes: []int{3 * seedSize, seedSize}, next: original}
	publicKey, generateErr := s.GenerateKeyPair()
	signature, signErr := s.Sign([]byte("m"), nil)
	rand.Reader = original

	require.ErrorIs(t, generateErr, ErrKeyGenerationFailed)
	require.ErrorIs(t, generateErr, errEntropy)
	assert.Nil(t, publicKey)
	require.ErrorIs(t, signErr, ErrSignatureFailed)
	require.ErrorIs(t, signErr, errEntropy)
	assert.Nil(t, signature)
	assert.Equal(t, before, export(t, s))
}

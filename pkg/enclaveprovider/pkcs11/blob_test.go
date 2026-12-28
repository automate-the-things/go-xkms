package pkcs11

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	enclave "github.com/jeremyhahn/go-enclave"
)

// testBlob is a well-formed blob for a key of keyLen bytes. No token sealed it.
func testBlob(id []byte, keyLen int) []byte {
	return append(blobHeader(id), bytes.Repeat([]byte{0x5a}, nonceBytes+keyLen+tagBytes)...)
}

// TestBlob_RoundTrip: a blob is taken apart into what it was made of, for the
// shortest and the longest CKA_ID and key.
func TestBlob_RoundTrip(t *testing.T) {
	for _, idLen := range []int{1, 3, maxKeyID} {
		for _, keyLen := range []int{1, enclave.RootKeyBytes, maxKeyBytes} {
			id := bytes.Repeat([]byte{0xc3}, idLen)
			nonce, ciphertext := bytes.Repeat([]byte{1}, nonceBytes), bytes.Repeat([]byte{2}, keyLen+tagBytes)
			header := append([]byte{1, 0, 0, 0x10, 0x87, byte(idLen)}, id...)
			require.Equal(t, header, blobHeader(id))

			b, err := parseBlob(bytes.Join([][]byte{header, nonce, ciphertext}, nil))
			require.NoError(t, err)
			require.Equal(t, sealedBlob{header: header, id: id, nonce: nonce, ciphertext: ciphertext}, b)
			require.Equal(t, keyLen, b.keyLen())
			require.LessOrEqual(t, len(purposeKey.data(header)), maxDataBytes)
			require.LessOrEqual(t, len(purposeRoot.data(header)), maxDataBytes)
		}
	}
}

// TestBlob_Refused: what is not such a blob is refused as not authentic.
func TestBlob_Refused(t *testing.T) {
	id := []byte{0xa1, 0x00, 0xb2}
	good := testBlob(id, enclave.RootKeyBytes)
	_, err := parseBlob(good)
	require.NoError(t, err)
	with := func(at int, value byte) []byte {
		blob := bytes.Clone(good)
		blob[at] = value
		return blob
	}
	for name, tc := range map[string]struct {
		blob   []byte
		reason string
	}{
		"nothing":                       {nil, "too short"},
		"no length of the identifier":   {good[:blobHeaderBytes-1], "too short"},
		"a header and no more":          {good[:blobHeaderBytes+len(id)], "too short"},
		"no key":                        {testBlob(id, 0), "too short"},
		"a key too long":                {testBlob(id, maxKeyBytes+1), "too long"},
		"version 0":                     {with(0, 0), "version 0"},
		"version 2":                     {with(0, 2), "version 2"},
		"another mechanism":             {with(4, 0x82), "mechanism 0x1082"},
		"a mechanism of a vendor":       {with(1, 0x80), "mechanism 0x80001087"},
		"no identifier":                 {with(blobHeaderBytes-1, 0), "names no key"},
		"an identifier past the end":    {with(blobHeaderBytes-1, 255), "too short"},
		"an identifier up to the nonce": {with(blobHeaderBytes-1, byte(len(id)+enclave.RootKeyBytes)), "too short"},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := parseBlob(tc.blob)
			require.ErrorIs(t, err, enclave.ErrSealedAuthentication)
			require.ErrorContains(t, err, tc.reason)
			require.Zero(t, b)
		})
	}
}

// FuzzParseBlob: whatever storage hands back, parseBlob does not panic and
// does not write it. It refuses it as not authentic, or its parts are the blob.
func FuzzParseBlob(f *testing.F) {
	good := testBlob([]byte{0xa1, 0x00, 0xb2}, enclave.RootKeyBytes)
	for n := range len(good) + 1 {
		f.Add(bytes.Clone(good[:n]))
	}
	for i := range blobHeaderBytes {
		changed := bytes.Clone(good)
		changed[i] ^= 0xff
		f.Add(changed)
	}
	f.Add(testBlob(bytes.Repeat([]byte{1}, maxKeyID), maxKeyBytes))
	f.Add(testBlob([]byte{1}, maxKeyBytes+1))

	f.Fuzz(func(t *testing.T, blob []byte) {
		before := bytes.Clone(blob)
		b, err := parseBlob(blob)
		require.True(t, bytes.Equal(before, blob), "the blob was written")
		if err != nil {
			require.ErrorIs(t, err, enclave.ErrSealedAuthentication)
			require.Zero(t, b)
			return
		}
		require.Equal(t, blob, bytes.Join([][]byte{b.header, b.nonce, b.ciphertext}, nil))
		require.Equal(t, blobHeader(b.id), b.header)
		require.Len(t, b.nonce, nonceBytes)
		require.GreaterOrEqual(t, b.keyLen(), 1)
		require.LessOrEqual(t, b.keyLen(), maxKeyBytes)
	})
}

// TestEnclaveBlobGolden_PKCS11 holds the blob to the one in
// testdata/blob-golden (docs/SPEC.md row public-surface-stability): later code
// has to open it, and to seal the same key with the same nonce to the same
// bytes. The file says what it was made of. It is never made anew: another
// form of the blob gets another version and another file.
func TestEnclaveBlobGolden_PKCS11(t *testing.T) {
	text, err := os.ReadFile("testdata/blob-golden/key-blob-v1.hex")
	require.NoError(t, err)
	var digits strings.Builder
	for line := range strings.Lines(string(text)) {
		if !strings.HasPrefix(line, "#") {
			digits.WriteString(strings.TrimSpace(line))
		}
	}
	golden, err := hex.DecodeString(digits.String())
	require.NoError(t, err)

	key := make([]byte, enclave.RootKeyBytes)
	for i := range key {
		key[i] = byte(i)
	}
	nonce := [nonceBytes]byte{0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb}

	token := openFake(t, newFake(), fakeConfig(t))
	sealed, err := token.sealWith(context.Background(), purposeKey, nonce, key)
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(golden), hex.EncodeToString(sealed))

	opened := make([]byte, len(key))
	require.NoError(t, token.KeyProtector().Unprotect(context.Background(), golden, opened))
	require.Equal(t, key, opened)
}

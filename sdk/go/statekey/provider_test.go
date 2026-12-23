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

package statekey

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// fakeKeys is a key service holding one versioned AES-256-GCM key per name.
type fakeKeys struct {
	keys       map[string][][]byte
	decrypts   int
	encryptErr error
	plaintext  []byte // when set, Decrypt returns it instead
}

func newFakeKeys(t *testing.T, names ...string) *fakeKeys {
	t.Helper()
	f := &fakeKeys{keys: map[string][][]byte{}}
	for _, name := range names {
		f.rotate(t, name)
	}
	return f
}

func (f *fakeKeys) rotate(t *testing.T, name string) {
	t.Helper()
	k := make([]byte, 32)
	_, err := rand.Read(k)
	require.NoError(t, err)
	f.keys[name] = append(f.keys[name], k)
}

func gcm(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func (f *fakeKeys) Encrypt(_ context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	if f.encryptErr != nil {
		return nil, f.encryptErr
	}
	versions, ok := f.keys[req.KeyID]
	if !ok {
		return nil, errors.New("key not found")
	}
	aead := gcm(versions[len(versions)-1])
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, nonce, req.Plaintext, req.AdditionalData)
	cut := len(sealed) - aead.Overhead()
	return &transport.EncryptResponse{
		Ciphertext: sealed[:cut], Nonce: nonce, Tag: sealed[cut:], KeyVersion: uint32(len(versions)),
	}, nil
}

func (f *fakeKeys) Decrypt(_ context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	f.decrypts++
	if f.plaintext != nil {
		return &transport.DecryptResponse{Plaintext: f.plaintext, KeyVersion: req.KeyVersion}, nil
	}
	versions, ok := f.keys[req.KeyID]
	if !ok || req.KeyVersion == 0 || int(req.KeyVersion) > len(versions) {
		return nil, errors.New("key version not found")
	}
	aead := gcm(versions[req.KeyVersion-1])
	plain, err := aead.Open(nil, req.Nonce, append(append([]byte{}, req.Ciphertext...), req.Tag...), req.AdditionalData)
	if err != nil {
		return nil, err
	}
	return &transport.DecryptResponse{Plaintext: plain, KeyVersion: req.KeyVersion}, nil
}

// call runs the provider and returns its answer, or the error with what it
// wrote.
func call(t *testing.T, svc KeyService, cfg Config, in string) (*Output, string, error) {
	t.Helper()
	var out bytes.Buffer
	err := Run(context.Background(), svc, cfg, strings.NewReader(in), &out)
	if err != nil {
		return nil, out.String(), err
	}
	sc := bufio.NewScanner(&out)
	require.True(t, sc.Scan(), "no header line")
	var h Header
	require.NoError(t, json.Unmarshal(sc.Bytes(), &h))
	assert.Equal(t, Header{Magic: Magic, Version: 1}, h)
	require.True(t, sc.Scan(), "no answer line")
	var answer Output
	require.NoError(t, json.Unmarshal(sc.Bytes(), &answer))
	assert.False(t, sc.Scan(), "data after the answer")
	return &answer, "", nil
}

// metaInput is the input OpenTofu sends back for a stored answer.
func metaInput(t *testing.T, m *Metadata) string {
	t.Helper()
	raw, err := json.Marshal(Meta{ExternalData: m})
	require.NoError(t, err)
	return string(raw)
}

func headerOnly(t *testing.T, written string) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(written), "\n")
	assert.Len(t, lines, 1, "a refusal writes the header and no keys")
	assert.NotContains(t, written, "encryption_key")
}

func TestRun_NullInputGivesWrappedEncryptionKey(t *testing.T) {
	svc := newFakeKeys(t, "state")
	answer, _, err := call(t, svc, Config{KeyID: "state"}, "null\n")
	require.NoError(t, err)

	assert.Len(t, answer.Keys.EncryptionKey, 32)
	assert.Empty(t, answer.Keys.DecryptionKey)
	m := answer.Meta.ExternalData
	require.NotNil(t, m)
	assert.Equal(t, MetadataVersion, m.Version)
	assert.Equal(t, "state", m.KeyID)
	assert.Equal(t, uint32(1), m.KeyVersion)
	assert.Equal(t, "AES-256-GCM", m.DataKey)
	assert.NotContains(t, string(m.Ciphertext), string(answer.Keys.EncryptionKey), "the data key is stored only wrapped")
	assert.Zero(t, svc.decrypts)
}

func TestRun_StoredMetadataGivesTheDataKeyBack(t *testing.T) {
	svc := newFakeKeys(t, "state")
	first, _, err := call(t, svc, Config{KeyID: "state"}, "null")
	require.NoError(t, err)

	second, _, err := call(t, svc, Config{KeyID: "state"}, metaInput(t, first.Meta.ExternalData))
	require.NoError(t, err)
	assert.Equal(t, first.Keys.EncryptionKey, second.Keys.DecryptionKey)
	assert.NotEqual(t, first.Keys.EncryptionKey, second.Keys.EncryptionKey, "each answer has a fresh data key")
}

func TestRun_RotationNeedsNoChange(t *testing.T) {
	svc := newFakeKeys(t, "state")
	cfg := Config{KeyID: "state"}
	before, _, err := call(t, svc, cfg, "null")
	require.NoError(t, err)
	require.Equal(t, uint32(1), before.Meta.ExternalData.KeyVersion)

	svc.rotate(t, "state")

	after, _, err := call(t, svc, cfg, metaInput(t, before.Meta.ExternalData))
	require.NoError(t, err)
	assert.Equal(t, before.Keys.EncryptionKey, after.Keys.DecryptionKey, "a file wrapped before the rotation still decrypts")
	assert.Equal(t, uint32(2), after.Meta.ExternalData.KeyVersion, "new files wrap under the new version")

	again, _, err := call(t, svc, cfg, metaInput(t, after.Meta.ExternalData))
	require.NoError(t, err)
	assert.Equal(t, after.Keys.EncryptionKey, again.Keys.DecryptionKey)
}

func TestRun_DataKeyAlgorithms(t *testing.T) {
	for name, size := range dataKeySizes {
		t.Run(name, func(t *testing.T) {
			svc := newFakeKeys(t, "state")
			cfg := Config{KeyID: "state", DataKey: name}
			first, _, err := call(t, svc, cfg, "null")
			require.NoError(t, err)
			assert.Len(t, first.Keys.EncryptionKey, size)
			assert.Equal(t, name, first.Meta.ExternalData.DataKey)
			second, _, err := call(t, svc, cfg, metaInput(t, first.Meta.ExternalData))
			require.NoError(t, err)
			assert.Equal(t, first.Keys.EncryptionKey, second.Keys.DecryptionKey)
		})
	}
}

func TestRun_ConfigRefusals(t *testing.T) {
	svc := newFakeKeys(t, "state")
	for name, tc := range map[string]struct {
		cfg  Config
		want error
	}{
		"no key":           {Config{}, ErrKeyIDRequired},
		"unknown data key": {Config{KeyID: "state", DataKey: "AES-512-GCM"}, ErrUnknownDataKey},
		"near name":        {Config{KeyID: "state", DataKey: "aes-256-gcm"}, ErrUnknownDataKey},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := Run(context.Background(), svc, tc.cfg, strings.NewReader("null"), &out)
			require.ErrorIs(t, err, tc.want)
			assert.Empty(t, out.String())
		})
	}
}

func TestRun_InputRefusals(t *testing.T) {
	svc := newFakeKeys(t, "state")
	good, _, err := call(t, svc, Config{KeyID: "state"}, "null")
	require.NoError(t, err)
	stored := *good.Meta.ExternalData

	edit := func(f func(m *Metadata)) string {
		m := stored
		f(&m)
		return metaInput(t, &m)
	}
	for name, tc := range map[string]struct {
		in   string
		want error
	}{
		"empty":               {"", ErrMalformedInput},
		"not json":            {"{", ErrMalformedInput},
		"no external_data":    {`{}`, ErrMalformedInput},
		"null external_data":  {`{"external_data":null}`, ErrMalformedInput},
		"unknown field":       {`{"external_data":{},"other":1}`, ErrMalformedInput},
		"trailing data":       {metaInput(t, &stored) + " null", ErrMalformedInput},
		"trailing brace":      {metaInput(t, &stored) + "}", ErrMalformedInput},
		"trailing bracket":    {metaInput(t, &stored) + "]", ErrMalformedInput},
		"unknown inner field": {strings.Replace(metaInput(t, &stored), `"version":1`, `"version":1,"x":1`, 1), ErrMalformedInput},
		"no ciphertext":       {edit(func(m *Metadata) { m.Ciphertext = nil }), ErrMalformedInput},
		"unknown version":     {edit(func(m *Metadata) { m.Version = 2 }), ErrUnknownMetadataVersion},
		"other key":           {edit(func(m *Metadata) { m.KeyID = "other" }), ErrKeyMismatch},
		"unknown data key":    {edit(func(m *Metadata) { m.DataKey = "DES" }), ErrUnknownDataKey},
		"tampered ciphertext": {edit(func(m *Metadata) {
			m.Ciphertext = append([]byte{m.Ciphertext[0] ^ 1}, m.Ciphertext[1:]...)
		}), ErrUnwrapFailed},
		"algorithm swapped":   {edit(func(m *Metadata) { m.DataKey = "AES-128-GCM" }), ErrUnwrapFailed},
		"unknown key version": {edit(func(m *Metadata) { m.KeyVersion = 7 }), ErrUnwrapFailed},
		"too large":           {strings.Repeat(" ", MaxInput+1), ErrInputTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			_, written, err := call(t, svc, Config{KeyID: "state"}, tc.in)
			require.ErrorIs(t, err, tc.want)
			headerOnly(t, written)
		})
	}
}

func TestRun_KeyMismatchNeverCallsTheKeyService(t *testing.T) {
	svc := newFakeKeys(t, "state", "other")
	good, _, err := call(t, svc, Config{KeyID: "other"}, "null")
	require.NoError(t, err)
	_, _, err = call(t, svc, Config{KeyID: "state"}, metaInput(t, good.Meta.ExternalData))
	require.ErrorIs(t, err, ErrKeyMismatch)
	assert.Zero(t, svc.decrypts)
}

func TestRun_WrongUnwrappedLengthRefused(t *testing.T) {
	svc := newFakeKeys(t, "state")
	good, _, err := call(t, svc, Config{KeyID: "state"}, "null")
	require.NoError(t, err)
	svc.plaintext = make([]byte, 16)
	_, written, err := call(t, svc, Config{KeyID: "state"}, metaInput(t, good.Meta.ExternalData))
	require.ErrorIs(t, err, ErrDataKeySize)
	headerOnly(t, written)
}

func TestRun_WrapFailureRefused(t *testing.T) {
	svc := newFakeKeys(t, "state")
	svc.encryptErr = errors.New("permission denied")
	_, written, err := call(t, svc, Config{KeyID: "state"}, "null")
	require.ErrorIs(t, err, ErrWrapFailed)
	assert.ErrorContains(t, err, "permission denied")
	headerOnly(t, written)

	_, written, err = call(t, newFakeKeys(t, "state"), Config{KeyID: "missing"}, "null")
	require.ErrorIs(t, err, ErrWrapFailed)
	headerOnly(t, written)
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestRun_RandomFailureRefused(t *testing.T) {
	_, written, err := call(t, newFakeKeys(t, "state"), Config{KeyID: "state", Rand: failingReader{}}, "null")
	require.ErrorContains(t, err, "no entropy")
	headerOnly(t, written)
}

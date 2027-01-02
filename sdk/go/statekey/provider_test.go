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
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// errDecryptFailed is xkmsd's answer over gRPC to a decryption that failed.
var errDecryptFailed = errors.New("rpc error: code = Internal desc = keystore: decryption failed: cipher: message authentication failed")

// fakeKeys is a key service holding one versioned AES-256-GCM key per name.
type fakeKeys struct {
	fakePolicy
	keys       map[string][][]byte
	algorithm  string // the algorithm GetKey names
	gets       int
	encrypts   int
	decrypts   int
	encryptErr error
	plaintext  []byte // when set, Decrypt returns it instead
	noVersion  bool   // when set, Encrypt answers no key version
}

func newFakeKeys(t *testing.T, names ...string) *fakeKeys {
	t.Helper()
	f := &fakeKeys{keys: map[string][][]byte{}, algorithm: "aes256-gcm"}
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

// calls is the number of calls the key service got.
func (f *fakeKeys) calls() int {
	return f.gets + f.encrypts + f.decrypts + f.discoveries + f.policyReads
}

func (f *fakeKeys) GetKey(_ context.Context, backend, keyID string) (*transport.GetKeyResponse, error) {
	f.gets++
	if _, ok := f.keys[keyID]; !ok {
		return nil, errors.New("key not found")
	}
	return keyNamed(backend, keyID, f.algorithm), nil
}

func keyNamed(backend, keyID, algorithm string) *transport.GetKeyResponse {
	return &transport.GetKeyResponse{KeyInfo: transport.KeyInfo{Backend: backend, KeyID: keyID, Algorithm: algorithm}}
}

func (f *fakeKeys) Encrypt(_ context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	f.encrypts++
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
	version := uint32(len(versions))
	if f.noVersion {
		version = 0
	}
	return &transport.EncryptResponse{
		Ciphertext: sealed[:cut], Nonce: nonce, Tag: sealed[cut:], KeyVersion: version,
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
		return nil, errDecryptFailed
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
	svc.gets, svc.encrypts, svc.decrypts, svc.discoveries = 0, 0, 0, 0
	_, _, err = call(t, svc, Config{KeyID: "state"}, metaInput(t, good.Meta.ExternalData))
	require.ErrorIs(t, err, ErrKeyMismatch)
	assert.Zero(t, svc.calls())
}

func TestRun_MetadataWithoutKeyVersionNeverCallsTheKeyService(t *testing.T) {
	svc := newFakeKeys(t, "state")
	good, _, err := call(t, svc, Config{KeyID: "state"}, "null")
	require.NoError(t, err)
	versioned := metaInput(t, good.Meta.ExternalData)
	require.Contains(t, versioned, `"key_version":1,`)
	svc.gets, svc.encrypts, svc.decrypts, svc.discoveries = 0, 0, 0, 0
	for name, in := range map[string]string{
		"absent": strings.Replace(versioned, `"key_version":1,`, "", 1),
		"zero":   strings.Replace(versioned, `"key_version":1,`, `"key_version":0,`, 1),
		"null":   strings.Replace(versioned, `"key_version":1,`, `"key_version":null,`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			_, written, err := call(t, svc, Config{KeyID: "state"}, in)
			require.ErrorIs(t, err, ErrMalformedInput)
			assert.ErrorContains(t, err, "key version")
			headerOnly(t, written)
			assert.Zero(t, svc.calls(), "the refusal comes before any service call")
		})
	}
}

func TestRun_AnswerWithoutKeyVersionRefused(t *testing.T) {
	svc := newFakeKeys(t, "state")
	svc.noVersion = true
	_, written, err := call(t, svc, Config{KeyID: "state"}, "null")
	require.ErrorIs(t, err, ErrWrapFailed)
	assert.ErrorContains(t, err, "key version")
	headerOnly(t, written)
}

// rsaKeys is a key service over one RSA key: like xkmsd's Encrypt with an RSA
// key, it drops the additional data without a word.
type rsaKeys struct {
	fakePolicy
	key          *rsa.PrivateKey
	algorithm    string // the algorithm GetKey names
	firstDecrypt error  // when set, the first Decrypt answers it
	encrypts     int
	decrypts     int
}

func newRSAKeys(t *testing.T, algorithm string) *rsaKeys {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return &rsaKeys{key: key, algorithm: algorithm}
}

func (r *rsaKeys) GetKey(_ context.Context, backend, keyID string) (*transport.GetKeyResponse, error) {
	return keyNamed(backend, keyID, r.algorithm), nil
}

func (r *rsaKeys) Encrypt(_ context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	r.encrypts++
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &r.key.PublicKey, req.Plaintext, nil)
	if err != nil {
		return nil, err
	}
	return &transport.EncryptResponse{Ciphertext: ciphertext, KeyVersion: 1}, nil
}

func (r *rsaKeys) Decrypt(_ context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	if r.decrypts++; r.decrypts == 1 && r.firstDecrypt != nil {
		return nil, r.firstDecrypt
	}
	plaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, r.key, req.Ciphertext, nil)
	if err != nil {
		return nil, err
	}
	return &transport.DecryptResponse{Plaintext: plaintext, KeyVersion: 1}, nil
}

// decryptHook is fakeKeys with its Decrypt replaced.
type decryptHook struct {
	*fakeKeys
	decrypt func(req *transport.DecryptRequest) (*transport.DecryptResponse, error)
}

func (d decryptHook) Decrypt(_ context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	return d.decrypt(req)
}

func TestRun_KeyThatIgnoresAdditionalDataRefused(t *testing.T) {
	svc := newRSAKeys(t, "RSA")
	_, written, err := call(t, svc, Config{KeyID: "state"}, "null")
	require.ErrorIs(t, err, ErrWrapFailed)
	assert.ErrorContains(t, err, "does not authenticate")
	headerOnly(t, written)
	assert.Zero(t, svc.encrypts, "the refusal comes before the data key is sent")
}

// A backend may name an authenticated cipher and still drop the additional
// data: the decrypt under other additional data finds it.
func TestRun_CipherThatDropsAdditionalDataRefused(t *testing.T) {
	svc := newRSAKeys(t, "aes256-gcm")
	_, written, err := call(t, svc, Config{KeyID: "state"}, "null")
	require.ErrorIs(t, err, ErrWrapFailed)
	assert.ErrorContains(t, err, "does not authenticate")
	headerOnly(t, written)
	assert.Equal(t, 1, svc.encrypts)
}

// A server fault that passes, on the first decrypt of the check alone, looks
// like a failed decryption on the transports that withhold the cause. It must
// not let a key pass that ignores the additional data.
func TestRun_PassingFaultIsNoProofOfTheBinding(t *testing.T) {
	for _, text := range withheldTexts {
		t.Run(text, func(t *testing.T) {
			svc := newRSAKeys(t, "aes256-gcm")
			svc.firstDecrypt = errors.New(text)
			_, written, err := call(t, svc, Config{KeyID: "state"}, "null")
			assert.Greater(t, svc.decrypts, 1, "the check goes past the injected fault")
			require.ErrorIs(t, err, ErrWrapFailed)
			assert.ErrorContains(t, err, "does not authenticate")
			headerOnly(t, written)
		})
	}
}

func TestRun_KeyAlgorithmDecides(t *testing.T) {
	for _, algorithm := range []string{
		"aes128-gcm", "aes192-gcm", "aes256-gcm", "chacha20-poly1305", "xchacha20-poly1305",
	} {
		t.Run("accepted "+algorithm, func(t *testing.T) {
			svc := newFakeKeys(t, "state")
			svc.algorithm = algorithm
			_, _, err := call(t, svc, Config{KeyID: "state"}, "null")
			require.NoError(t, err)
		})
	}
	for _, algorithm := range []string{
		"", "RSA", "ECDSA", "Ed25519", "X25519", "aes256-cbc", "aes256-gcm-other", "unknown",
	} {
		t.Run("refused "+algorithm, func(t *testing.T) {
			svc := newFakeKeys(t, "state")
			svc.algorithm = algorithm
			_, written, err := call(t, svc, Config{KeyID: "state"}, "null")
			require.ErrorIs(t, err, ErrWrapFailed)
			headerOnly(t, written)
			assert.Zero(t, svc.encrypts)
		})
	}
}

// keyHook is fakeKeys with its GetKey replaced.
type keyHook struct {
	*fakeKeys
	getKey func(backend, keyID string) (*transport.GetKeyResponse, error)
}

func (k keyHook) GetKey(_ context.Context, backend, keyID string) (*transport.GetKeyResponse, error) {
	return k.getKey(backend, keyID)
}

func TestRun_UnreadableKeyRefused(t *testing.T) {
	denied := errors.New("rpc error: code = PermissionDenied desc = permission denied: keys:get")
	for name, cause := range map[string]error{"error": denied, "empty response": nil} {
		t.Run(name, func(t *testing.T) {
			keys := newFakeKeys(t, "state")
			svc := keyHook{keys, func(string, string) (*transport.GetKeyResponse, error) { return nil, cause }}
			_, written, err := call(t, svc, Config{KeyID: "state"}, "null")
			require.ErrorIs(t, err, ErrWrapFailed)
			if cause != nil {
				require.ErrorIs(t, err, cause)
			}
			headerOnly(t, written)
			assert.Zero(t, keys.encrypts)
		})
	}
}

// The stored data key is unwrapped before the key is read, and the key read is
// the configured one.
func TestRun_UnwrapNeedsNoKeyRead(t *testing.T) {
	keys := newFakeKeys(t, "state")
	cfg := Config{Backend: "software", KeyID: "state"}
	first, _, err := call(t, keys, cfg, "null")
	require.NoError(t, err)
	keys.encrypts, keys.decrypts = 0, 0
	svc := keyHook{keys, func(backend, keyID string) (*transport.GetKeyResponse, error) {
		assert.Equal(t, "software", backend)
		assert.Equal(t, "state", keyID)
		assert.Equal(t, 1, keys.decrypts, "the stored data key is unwrapped by now")
		return keyNamed(backend, keyID, "aes256-gcm"), nil
	}}
	second, _, err := call(t, svc, cfg, metaInput(t, first.Meta.ExternalData))
	require.NoError(t, err)
	assert.Equal(t, first.Keys.EncryptionKey, second.Keys.DecryptionKey)
}

// A failing Decrypt alone does not prove the binding: the new wrap must also
// give its data key back under its own additional data.
func TestRun_UnprovenBindingRefused(t *testing.T) {
	keys := newFakeKeys(t, "state")
	own := additionalData("state", DefaultDataKey)
	for name, tc := range map[string]struct {
		decrypt func(*transport.DecryptRequest) (*transport.DecryptResponse, error)
		cause   error
	}{
		"every decrypt fails": {
			decrypt: func(*transport.DecryptRequest) (*transport.DecryptResponse, error) { return nil, errDecryptFailed },
			cause:   errDecryptFailed,
		},
		"empty response": {
			decrypt: func(req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
				if bytes.Equal(req.AdditionalData, own) {
					return nil, nil
				}
				return nil, errDecryptFailed
			},
		},
		"another data key": {
			decrypt: func(req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
				if bytes.Equal(req.AdditionalData, own) {
					return &transport.DecryptResponse{Plaintext: make([]byte, 32)}, nil
				}
				return nil, errDecryptFailed
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, written, err := call(t, decryptHook{keys, tc.decrypt}, Config{KeyID: "state"}, "null")
			require.ErrorIs(t, err, ErrWrapFailed)
			if tc.cause != nil {
				require.ErrorIs(t, err, tc.cause)
			}
			headerOnly(t, written)
		})
	}
}

// firstDecryptFails is a key service whose first Decrypt, the one under other
// additional data, answers err; every later one works.
func firstDecryptFails(keys *fakeKeys, err error) decryptHook {
	calls := 0
	return decryptHook{keys, func(req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
		if calls++; calls == 1 {
			return nil, err
		}
		return keys.Decrypt(context.Background(), req)
	}}
}

func TestRun_DecryptFailureProvesTheBinding(t *testing.T) {
	for name, text := range map[string]string{
		"grpc and unix": errDecryptFailed.Error(),
		"embedded":      "keystore: decryption failed: cipher: message authentication failed",
		"rest and quic": "server error: internal server error",
		"mcp":           "rpc error -32603 (Internal): xkms: internal error",
	} {
		t.Run(name, func(t *testing.T) {
			svc := firstDecryptFails(newFakeKeys(t, "state"), errors.New(text))
			answer, _, err := call(t, svc, Config{KeyID: "state"}, "null")
			require.NoError(t, err)
			assert.Len(t, answer.Keys.EncryptionKey, 32)
		})
	}
}

// Where the transport withholds the cause, the decrypt under other additional
// data is done again after the one that works, and its error counts like the
// first one's.
func TestRun_WithheldCauseIsCheckedAgain(t *testing.T) {
	own := additionalData("state", DefaultDataKey)
	denied := errors.New("server error: permission denied")
	for _, text := range withheldTexts {
		for name, last := range map[string]error{"refused again": errors.New(text), "another error": denied} {
			t.Run(text+"/"+name, func(t *testing.T) {
				keys := newFakeKeys(t, "state")
				var order []bool // whether each decrypt named the wrap's own additional data
				svc := decryptHook{keys, func(req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
					order = append(order, bytes.Equal(req.AdditionalData, own))
					switch len(order) {
					case 1:
						return nil, errors.New(text)
					case 2:
						return keys.Decrypt(context.Background(), req)
					}
					return nil, last
				}}
				answer, written, err := call(t, svc, Config{KeyID: "state"}, "null")
				assert.Equal(t, []bool{false, true, false}, order)
				if errors.Is(last, denied) {
					require.ErrorIs(t, err, ErrWrapFailed)
					require.ErrorIs(t, err, denied)
					headerOnly(t, written)
					return
				}
				require.NoError(t, err)
				assert.Len(t, answer.Keys.EncryptionKey, 32)
			})
		}
	}
}

func TestRun_OtherDecryptErrorIsReturned(t *testing.T) {
	for name, cause := range map[string]error{
		"permission over grpc": errors.New("rpc error: code = PermissionDenied desc = permission denied: keys:decrypt"),
		"permission over rest": errors.New("server error: permission denied"),
		"permission over mcp":  errors.New("rpc error -32003 (PermissionDenied): permission denied"),
		"unavailable":          errors.New("rpc error: code = Unavailable desc = connection refused"),
		"other internal fault": errors.New("rpc error: code = Internal desc = audit sink failed"),
		"cancelled":            fmt.Errorf("request failed: %w", context.Canceled),
		"timeout":              fmt.Errorf("keystore: decryption failed: %w", context.DeadlineExceeded),
	} {
		t.Run(name, func(t *testing.T) {
			svc := firstDecryptFails(newFakeKeys(t, "state"), cause)
			_, written, err := call(t, svc, Config{KeyID: "state"}, "null")
			require.ErrorIs(t, err, ErrWrapFailed)
			require.ErrorIs(t, err, cause)
			headerOnly(t, written)
		})
	}
}

// A context that ends during the check is returned whatever the transport
// made of it.
func TestRun_CancelledContextIsReturned(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	keys := newFakeKeys(t, "state")
	svc := decryptHook{keys, func(*transport.DecryptRequest) (*transport.DecryptResponse, error) {
		cancel()
		return nil, errDecryptFailed
	}}
	var out bytes.Buffer
	err := Run(ctx, svc, Config{KeyID: "state"}, strings.NewReader("null"), &out)
	require.ErrorIs(t, err, ErrWrapFailed)
	require.ErrorIs(t, err, context.Canceled)
	headerOnly(t, out.String())
}

// Each encrypt and decrypt is one use of the go-xkms key, as
// docs/state-key-provider states them for a key's usage limit.
func TestRun_KeyUses(t *testing.T) {
	svc := newFakeKeys(t, "state")
	first, _, err := call(t, svc, Config{KeyID: "state"}, "null")
	require.NoError(t, err)
	assert.Equal(t, 1, svc.gets)
	assert.Equal(t, 1, svc.encrypts)
	assert.Equal(t, 2, svc.decrypts)

	svc.gets, svc.encrypts, svc.decrypts = 0, 0, 0
	_, _, err = call(t, svc, Config{KeyID: "state"}, metaInput(t, first.Meta.ExternalData))
	require.NoError(t, err)
	assert.Equal(t, 1, svc.gets)
	assert.Equal(t, 1, svc.encrypts)
	assert.Equal(t, 3, svc.decrypts)
}

func TestRun_BindingCheckNamesTheNewVersion(t *testing.T) {
	keys := newFakeKeys(t, "state")
	keys.rotate(t, "state")
	var seen []*transport.DecryptRequest
	svc := decryptHook{keys, func(req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
		seen = append(seen, req)
		return keys.Decrypt(context.Background(), req)
	}}
	_, _, err := call(t, svc, Config{Backend: "software", KeyID: "state"}, "null")
	require.NoError(t, err)
	require.Len(t, seen, 2)
	assert.NotEqual(t, seen[0].AdditionalData, seen[1].AdditionalData)
	for _, req := range seen {
		assert.Equal(t, uint32(2), req.KeyVersion)
		assert.Equal(t, "software", req.Backend)
	}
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

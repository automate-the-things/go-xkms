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

package xkms

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// updateKeyBlobGolden regenerates the key-blob golden fixture. The key blob
// is a stored format (SPEC row public-surface-stability): a key wrapped
// before an upgrade must unwrap after it. Before the version 1
// release-candidate freeze the format may change: regenerate with -update.
// From the freeze an incompatible change needs a new format number.
var updateKeyBlobGolden = flag.Bool("update", false,
	"regenerate the key-blob golden fixture under testdata/stored-format")

// keyBlobGoldenPath is the key blob KeyWrapProvider.Wrap writes, format 1.
const keyBlobGoldenPath = "testdata/stored-format/key-blob-v1.json"

const (
	keyBlobGoldenKeyRef     = "tenant-a/wrap-key"
	keyBlobGoldenNonceMode  = "random"
	keyBlobGoldenKeyVersion = uint32(3)
)

var (
	keyBlobGoldenDEK        = bytes.Repeat([]byte{0x5a}, 32)
	keyBlobGoldenCiphertext = bytes.Repeat([]byte{0xc1}, 32)
	keyBlobGoldenNonce      = bytes.Repeat([]byte{0x0e}, 12)
	keyBlobGoldenTag        = bytes.Repeat([]byte{0x7a}, 16)
)

// goldenKeyWrapCipher stands in for the key service: Encrypt returns fixed
// bytes, so the blob is reproducible, and Decrypt refuses any request whose
// fields differ from the ones Encrypt returned.
type goldenKeyWrapCipher struct{}

func (goldenKeyWrapCipher) Encrypt(_ context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	if req.KeyID != keyBlobGoldenKeyRef || !bytes.Equal(req.AdditionalData, keyWrapAAD(keyBlobGoldenKeyRef)) {
		return nil, errors.New("golden cipher: unexpected encrypt request")
	}
	return &transport.EncryptResponse{
		Ciphertext:   keyBlobGoldenCiphertext,
		Nonce:        keyBlobGoldenNonce,
		Tag:          keyBlobGoldenTag,
		GCMNonceMode: keyBlobGoldenNonceMode,
		KeyVersion:   keyBlobGoldenKeyVersion,
	}, nil
}

func (goldenKeyWrapCipher) Decrypt(_ context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	switch {
	case req.KeyID != keyBlobGoldenKeyRef,
		!bytes.Equal(req.AdditionalData, []byte("go-xkms/keywrap/v1:"+keyBlobGoldenKeyRef)),
		!bytes.Equal(req.Ciphertext, keyBlobGoldenCiphertext),
		!bytes.Equal(req.Nonce, keyBlobGoldenNonce),
		!bytes.Equal(req.Tag, keyBlobGoldenTag),
		req.GCMNonceMode != keyBlobGoldenNonceMode,
		req.KeyVersion != keyBlobGoldenKeyVersion:
		return nil, errors.New("golden cipher: decrypt request does not match the golden blob")
	}
	return &transport.DecryptResponse{Plaintext: keyBlobGoldenDEK, KeyVersion: req.KeyVersion}, nil
}

func goldenKeyWrapProvider() *KeyWrapProvider {
	p := NewKeyWrapProvider("software")
	p.Bind(goldenKeyWrapCipher{})
	return p
}

// TestKeyBlobGolden_WrapWritesTheGoldenBlob pins the bytes Wrap writes.
func TestKeyBlobGolden_WrapWritesTheGoldenBlob(t *testing.T) {
	blob, err := goldenKeyWrapProvider().Wrap(context.Background(), keyBlobGoldenKeyRef, keyBlobGoldenDEK)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if *updateKeyBlobGolden {
		if err := os.MkdirAll(filepath.Dir(keyBlobGoldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyBlobGoldenPath, append(blob, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	golden := readStoredFormatGolden(t, keyBlobGoldenPath)
	if !bytes.Equal(blob, golden) {
		t.Fatalf("the key blob Wrap writes changed:\n got  %s\n want %s\n"+
			"before the release-candidate freeze regenerate with -update", blob, golden)
	}
}

// TestKeyBlobGolden_DecodesTheGoldenBlob decodes the committed blob with the
// current code: each envelope field, then a full Unwrap.
func TestKeyBlobGolden_DecodesTheGoldenBlob(t *testing.T) {
	golden := readStoredFormatGolden(t, keyBlobGoldenPath)

	var env keyWrapEnvelope
	if err := json.Unmarshal(golden, &env); err != nil {
		t.Fatalf("decode key blob: %v", err)
	}
	if env.Format != 1 {
		t.Errorf("format = %d, want 1", env.Format)
	}
	if env.KeyVersion != keyBlobGoldenKeyVersion {
		t.Errorf("key version = %d, want %d", env.KeyVersion, keyBlobGoldenKeyVersion)
	}
	if !bytes.Equal(env.Nonce, keyBlobGoldenNonce) {
		t.Errorf("nonce = %x, want %x", env.Nonce, keyBlobGoldenNonce)
	}
	if !bytes.Equal(env.Tag, keyBlobGoldenTag) {
		t.Errorf("tag = %x, want %x", env.Tag, keyBlobGoldenTag)
	}
	if env.GCMNonceMode != keyBlobGoldenNonceMode {
		t.Errorf("gcm nonce mode = %q, want %q", env.GCMNonceMode, keyBlobGoldenNonceMode)
	}
	if !bytes.Equal(env.Ciphertext, keyBlobGoldenCiphertext) {
		t.Errorf("ciphertext = %x, want %x", env.Ciphertext, keyBlobGoldenCiphertext)
	}

	dek, err := goldenKeyWrapProvider().Unwrap(context.Background(), keyBlobGoldenKeyRef, golden)
	if err != nil {
		t.Fatalf("Unwrap of the golden key blob: %v", err)
	}
	if !bytes.Equal(dek, keyBlobGoldenDEK) {
		t.Fatalf("unwrapped DEK = %x, want %x", dek, keyBlobGoldenDEK)
	}
}

// keyBlobSoftwareGoldenPath is a key blob the software backend wrote, through
// Wrap, under the fixed test wrapping key keyBlobSoftwareWrapKey: format 1.
// The software backend's nonce is random, so this blob is written once and
// kept; -update rewrites it only before the release-candidate freeze.
const keyBlobSoftwareGoldenPath = "testdata/stored-format/key-blob-v1-software.json"

// keyBlobSoftwareKeyRef names the imported test wrapping key.
const keyBlobSoftwareKeyRef = "golden-wrap"

var (
	// keyBlobSoftwareWrapKey is the AES-256 test wrapping key, imported
	// into the software backend; a test key, it protects nothing.
	keyBlobSoftwareWrapKey = bytes.Repeat([]byte{0x42}, 32)
	keyBlobSoftwareDEK     = bytes.Repeat([]byte{0x5a}, 32)
)

// importGoldenWrapKey returns a provider bound to a key service whose
// software backend holds keyMaterial, imported by BYOK as the AES-256 key
// keyBlobSoftwareKeyRef.
func importGoldenWrapKey(t *testing.T, keyMaterial []byte) *KeyWrapProvider {
	t.Helper()
	svc := setupDeriveService(t)
	ctx := context.Background()

	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	importer, ok := importBackendFor(b)
	require.True(t, ok, "the software backend imports keys")

	req := &transport.ImportKeyRequest{
		Backend:   "software",
		KeyID:     keyBlobSoftwareKeyRef,
		KeyType:   "aes",
		KeySize:   256,
		Algorithm: string(backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256),
	}
	attrs, err := buildImportKeyAttributes(req, "software", b.Type())
	require.NoError(t, err)
	params, err := importer.GetImportParameters(ctx, attrs, backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256)
	require.NoError(t, err)
	wrapped, err := importer.WrapKey(ctx, keyMaterial, params)
	require.NoError(t, err)
	req.WrappedKeyMaterial = wrapped.WrappedKey
	req.ImportToken = wrapped.ImportToken
	_, err = svc.ImportKey(ctx, req)
	require.NoError(t, err)

	p := NewKeyWrapProvider("software")
	p.Bind(svc)
	return p
}

// TestKeyBlobGolden_SoftwareBackendUnwrapsTheCommittedBlob unwraps the exact
// committed bytes of a blob the software backend wrote, through the real
// backend's decryption under the fixed test wrapping key. A change that
// leaves existing wrapped keys unreadable fails here, which a round trip
// through the current writer cannot show.
//
// The blob carries an explicit GCM nonce, which only the arbitrary-IV GCM
// construction opens; GODEBUG=fips140=only refuses that construction, so
// under it the check runs in a fips140=off child.
func TestKeyBlobGolden_SoftwareBackendUnwrapsTheCommittedBlob(t *testing.T) {
	if !keyBlobGoldenUnderFIPS140(t, "off") {
		return
	}
	p := importGoldenWrapKey(t, keyBlobSoftwareWrapKey)
	ctx := context.Background()

	if *updateKeyBlobGolden {
		blob, err := p.Wrap(ctx, keyBlobSoftwareKeyRef, keyBlobSoftwareDEK)
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(filepath.Dir(keyBlobSoftwareGoldenPath), 0o750))
		require.NoError(t, os.WriteFile(keyBlobSoftwareGoldenPath, append(blob, '\n'), 0o600))
	}
	golden := readStoredFormatGolden(t, keyBlobSoftwareGoldenPath)

	var env keyWrapEnvelope
	require.NoError(t, json.Unmarshal(golden, &env))
	require.EqualValues(t, keyWrapFormat, env.Format, "format")

	dek, err := p.Unwrap(ctx, keyBlobSoftwareKeyRef, golden)
	require.NoError(t, err, "the software backend no longer unwraps a committed key blob")
	require.Equal(t, keyBlobSoftwareDEK, dek)
}

// TestKeyBlobGolden_SoftwareBlobNeedsItsWrappingKey shows the committed blob
// is real ciphertext: under any other wrapping key the backend refuses it.
// It runs outside fips140=only for the reason the unwrap test above does, so
// the refusal comes from the wrong key and not from the regime.
func TestKeyBlobGolden_SoftwareBlobNeedsItsWrappingKey(t *testing.T) {
	if !keyBlobGoldenUnderFIPS140(t, "off") {
		return
	}
	p := importGoldenWrapKey(t, bytes.Repeat([]byte{0x43}, 32))
	golden := readStoredFormatGolden(t, keyBlobSoftwareGoldenPath)

	_, err := p.Unwrap(context.Background(), keyBlobSoftwareKeyRef, golden)
	var failed *KeyWrapUnwrapFailedError
	require.ErrorAs(t, err, &failed)
}

// keyBlobSoftwareFIPSGoldenPath is a key blob the software backend wrote,
// through Wrap, under GODEBUG=fips140=only, the setting a FIPS deployment
// runs with. fips140=only refuses the explicit-nonce GCM construction, so
// the backend writes the random-nonce form instead: a different stored
// shape from keyBlobSoftwareGoldenPath, kept and checked on its own.
const keyBlobSoftwareFIPSGoldenPath = "testdata/stored-format/key-blob-v1-software-fips.json"

// TestKeyBlobGolden_SoftwareBackendUnwrapsTheCommittedFIPSBlob runs in a
// GODEBUG=fips140=only child. There it checks that Wrap still writes the
// shape of the committed FIPS blob (format number and GCM nonce mode), and
// that the backend unwraps the committed bytes under the fixed test
// wrapping key and refuses them under any other key.
func TestKeyBlobGolden_SoftwareBackendUnwrapsTheCommittedFIPSBlob(t *testing.T) {
	if !keyBlobGoldenUnderFIPS140(t, "only") {
		return
	}
	require.True(t, fips140.Enforced(), "GODEBUG=fips140=only was not honored")
	p := importGoldenWrapKey(t, keyBlobSoftwareWrapKey)
	ctx := context.Background()

	written, err := p.Wrap(ctx, keyBlobSoftwareKeyRef, keyBlobSoftwareDEK)
	require.NoError(t, err, "Wrap under fips140=only")
	if *updateKeyBlobGolden {
		require.NoError(t, os.MkdirAll(filepath.Dir(keyBlobSoftwareFIPSGoldenPath), 0o750))
		require.NoError(t, os.WriteFile(keyBlobSoftwareFIPSGoldenPath, append(written, '\n'), 0o600))
	}
	golden := readStoredFormatGolden(t, keyBlobSoftwareFIPSGoldenPath)

	var got, want keyWrapEnvelope
	require.NoError(t, json.Unmarshal(written, &got))
	require.NoError(t, json.Unmarshal(golden, &want))
	require.EqualValues(t, keyWrapFormat, want.Format, "format of the committed FIPS blob")
	require.Equal(t, want.Format, got.Format, "the format Wrap writes under fips140=only changed")
	require.Equal(t, want.GCMNonceMode, got.GCMNonceMode,
		"the GCM nonce mode Wrap writes under fips140=only changed")
	require.Equal(t, len(want.Nonce) == 0, len(got.Nonce) == 0,
		"whether Wrap under fips140=only stores the nonce on its own changed")

	assertFIPSKeyBlobUnwraps(t, p)
}

// TestKeyBlobGolden_SoftwareBackendUnwrapsTheFIPSBlobWithFIPSOff proves the
// random-nonce blob a FIPS-only deployment writes stays readable, and still
// needs its wrapping key, when the same store is later opened with
// fips140=off: the success and wrong-key checks hold in both modes.
func TestKeyBlobGolden_SoftwareBackendUnwrapsTheFIPSBlobWithFIPSOff(t *testing.T) {
	if !runUnderFIPS140(t, "off") {
		return
	}
	assertFIPSKeyBlobUnwraps(t, importGoldenWrapKey(t, keyBlobSoftwareWrapKey))
}

// assertFIPSKeyBlobUnwraps checks the committed random-nonce blob: p (holding
// the golden wrapping key) returns the golden DEK, and a provider holding a
// different key under the same reference refuses it.
func assertFIPSKeyBlobUnwraps(t *testing.T, p *KeyWrapProvider) {
	t.Helper()
	ctx := context.Background()
	golden := readStoredFormatGolden(t, keyBlobSoftwareFIPSGoldenPath)

	var env keyWrapEnvelope
	require.NoError(t, json.Unmarshal(golden, &env))
	require.Equal(t, string(types.GCMNonceModeRandom), env.GCMNonceMode,
		"the committed FIPS blob must not select the explicit-nonce mode")

	dek, err := p.Unwrap(ctx, keyBlobSoftwareKeyRef, golden)
	require.NoError(t, err, "the software backend no longer unwraps the committed random-nonce key blob")
	require.Equal(t, keyBlobSoftwareDEK, dek)

	other := importGoldenWrapKey(t, bytes.Repeat([]byte{0x43}, 32))
	_, err = other.Unwrap(ctx, keyBlobSoftwareKeyRef, golden)
	var failed *KeyWrapUnwrapFailedError
	require.ErrorAs(t, err, &failed, "the committed random-nonce blob must need its wrapping key")
}

// TestKeyBlobGolden_ExplicitBlobRefusedUnderFIPSOnly pins the mode-dependent
// expectation of the explicit-nonce fixture: the blob omits "m", which selects
// the explicit-nonce GCM mode, and the software backend refuses that mode for
// decryption under fips140=only even with the right wrapping key.
func TestKeyBlobGolden_ExplicitBlobRefusedUnderFIPSOnly(t *testing.T) {
	if !runUnderFIPS140(t, "only") {
		return
	}
	require.True(t, fips140.Enforced(), "GODEBUG=fips140=only was not honored")
	golden := readStoredFormatGolden(t, keyBlobSoftwareGoldenPath)
	var env keyWrapEnvelope
	require.NoError(t, json.Unmarshal(golden, &env))
	require.Empty(t, env.GCMNonceMode, "the explicit-nonce fixture omits m")

	p := importGoldenWrapKey(t, keyBlobSoftwareWrapKey)
	_, err := p.Unwrap(context.Background(), keyBlobSoftwareKeyRef, golden)
	require.Error(t, err, "fips140=only must refuse an explicit-nonce key blob")
}

// keyBlobGoldenUnderFIPS140 is runUnderFIPS140 for the key-blob golden
// tests: when the test must run in a GODEBUG=fips140=<mode> child, the
// child also gets -update, so the fixture is regenerated where it is
// written and -update is never dropped on the way.
func keyBlobGoldenUnderFIPS140(t *testing.T, mode string) bool {
	t.Helper()
	inProcess := os.Getenv("XKMS_FIPS_SUBPROCESS") == mode || (mode == "off" && !fips140.Enabled())
	if !*updateKeyBlobGolden || inProcess {
		return runUnderFIPS140(t, mode)
	}
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GODEBUG=") || strings.HasPrefix(kv, "XKMS_FIPS_SUBPROCESS=") {
			continue
		}
		env = append(env, kv)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-update")
	cmd.Env = append(env, "XKMS_FIPS_SUBPROCESS="+mode, "GODEBUG=fips140="+mode)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "fips140=%s -update child failed:\n%s", mode, out)
	require.Contains(t, string(out), "--- PASS: "+t.Name(), "fips140=%s -update child:\n%s", mode, out)
	return false
}

// TestKeyBlobGolden_SoftwareBlobTestsPassUnderFIPSOnly runs the two
// software-backend key-blob golden tests in a child under
// GODEBUG=fips140=only, the setting a FIPS deployment runs with: both must
// pass there, with the committed blob still checked.
func TestKeyBlobGolden_SoftwareBlobTestsPassUnderFIPSOnly(t *testing.T) {
	tests := []string{
		"TestKeyBlobGolden_SoftwareBackendUnwrapsTheCommittedBlob",
		"TestKeyBlobGolden_SoftwareBlobNeedsItsWrappingKey",
	}
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GODEBUG=") || strings.HasPrefix(kv, "XKMS_FIPS_SUBPROCESS=") {
			continue
		}
		env = append(env, kv)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^("+strings.Join(tests, "|")+")$", "-test.v")
	cmd.Env = append(env, "GODEBUG=fips140=only")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "fips140=only child failed:\n%s", out)
	for _, name := range tests {
		require.Contains(t, string(out), "--- PASS: "+name, "fips140=only child:\n%s", out)
	}
}

func readStoredFormatGolden(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update): %v", path, err)
	}
	return bytes.TrimSuffix(b, []byte("\n"))
}

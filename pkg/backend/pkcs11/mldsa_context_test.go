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

//go:build pkcs11

package pkcs11

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"encoding/binary"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// signAdditionalContext is CK_SIGN_ADDITIONAL_CONTEXT as a token reads it
// (PKCS#11 v3.2 section 6.67.5). It is stated here a second time, in Go, so the
// layout the cgo file builds is checked against something other than itself.
type signAdditionalContext struct {
	hedgeVariant uint
	context      unsafe.Pointer
	contextLen   uint
}

// signContextLayout is where a token of a platform reads the fields of
// CK_SIGN_ADDITIONAL_CONTEXT. CK_ULONG is an unsigned long: four bytes on
// Windows, where Cryptoki packs the structure, and as wide as a pointer
// elsewhere.
func signContextLayout(goos string) (ulong, context, length, size int) {
	const pointer = int(unsafe.Sizeof(uintptr(0)))
	ulong = pointer
	if goos == "windows" {
		ulong = 4
	}
	return ulong, ulong, ulong + pointer, 2*ulong + pointer
}

// readSignContext reads a structure laid out for this platform. It reports
// false when raw is not one.
func readSignContext(raw []byte) (parameter signAdditionalContext, ok bool) {
	ulong, contextAt, lengthAt, size := signContextLayout(runtime.GOOS)
	if len(raw) != size {
		return parameter, false
	}
	readULong := func(offset int) uint {
		var field [8]byte
		copy(field[:], raw[offset:offset+ulong])
		return uint(binary.LittleEndian.Uint64(field[:]))
	}
	parameter.hedgeVariant = readULong(0)
	parameter.contextLen = readULong(lengthAt)
	pointerField := unsafe.Slice((*byte)(unsafe.Pointer(&parameter.context)), unsafe.Sizeof(parameter.context))
	copy(pointerField, raw[contextAt:lengthAt])
	return parameter, true
}

// TestSignContextLayout checks the size and the offsets of the structure the
// backend builds against those of each platform.
func TestSignContextLayout(t *testing.T) {
	type layout struct{ ulong, context, length, size int }
	pointer := int(unsafe.Sizeof(uintptr(0)))
	for goos, want := range map[string]layout{
		"windows": {ulong: 4, context: 4, length: 4 + pointer, size: 8 + pointer},
		"linux":   {ulong: pointer, context: pointer, length: 2 * pointer, size: 3 * pointer},
		"darwin":  {ulong: pointer, context: pointer, length: 2 * pointer, size: 3 * pointer},
	} {
		var got layout
		got.ulong, got.context, got.length, got.size = signContextLayout(goos)
		assert.Equal(t, want, got, goos)
	}

	require.NoError(t, withMLDSAMechanism(CKM_ML_DSA, "tls", func(mechanism *pkcs11.Mechanism) error {
		parameter, ok := readSignContext(mechanism.Parameter)
		require.True(t, ok, "the parameter is %d bytes on %s", len(mechanism.Parameter), runtime.GOOS)
		assert.EqualValues(t, ckhHedgePreferred, parameter.hedgeVariant)
		require.EqualValues(t, len("tls"), parameter.contextLen)
		assert.Equal(t, "tls", string(unsafe.Slice((*byte)(parameter.context), parameter.contextLen)))
		return nil
	}))
}

// signInitCall is what one C_SignInit was given.
type signInitCall struct {
	mechanism    uint
	hasParameter bool
	hedgeVariant uint
	context      string
}

// recordSignInitCalls replaces C_SignInit with one that reads the ML-DSA parameter
// the way a token does, while the call runs, and then refuses the operation:
// SoftHSM holds no ML-DSA key to go on with.
func recordSignInitCalls(t *testing.T) *[]signInitCall {
	t.Helper()
	var calls []signInitCall
	prev := ctxSignInit
	ctxSignInit = func(_ *pkcs11.Ctx, _ pkcs11.SessionHandle, mechanisms []*pkcs11.Mechanism, _ pkcs11.ObjectHandle) error {
		if !assert.Len(t, mechanisms, 1) {
			return pkcs11.Error(pkcs11.CKR_ARGUMENTS_BAD)
		}
		call := signInitCall{mechanism: mechanisms[0].Mechanism}
		if raw := mechanisms[0].Parameter; len(raw) > 0 {
			parameter, ok := readSignContext(raw)
			if !assert.True(t, ok, "the parameter must be one CK_SIGN_ADDITIONAL_CONTEXT") {
				return pkcs11.Error(pkcs11.CKR_MECHANISM_PARAM_INVALID)
			}
			call.hasParameter = true
			call.hedgeVariant = parameter.hedgeVariant
			call.context = string(unsafe.Slice((*byte)(parameter.context), parameter.contextLen))
		}
		calls = append(calls, call)
		return pkcs11.Error(pkcs11.CKR_KEY_HANDLE_INVALID)
	}
	t.Cleanup(func() { ctxSignInit = prev })
	return &calls
}

// newMLDSATestSigner returns the wrapper the backend builds for an ML-DSA-65
// key pair, over a real session pool. A P-256 pair stands in for the key on the
// token: the signer looks its key up before C_SignInit.
func newMLDSATestSigner(t *testing.T, label string) crypto.Signer {
	t.Helper()
	b := newProvisionedBackend(t, label)
	attrs := standInMLDSA(t, b, readPoint)
	_, err := b.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	signer, err := b.Signer(context.Background(), attrs)
	require.NoError(t, err)
	return signer
}

// newSoftwareMLDSASigner returns the handle the software backend gives for an
// ML-DSA-65 key.
func newSoftwareMLDSASigner(t *testing.T) crypto.Signer {
	t.Helper()
	b, err := quantum.New(storage.New())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	attrs := &types.KeyAttributes{
		CN:                "software-mldsa",
		KeyType:           types.KeyTypeSigning,
		StoreType:         types.StoreQuantum,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65},
	}
	_, err = b.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	signer, err := b.Signer(context.Background(), attrs)
	require.NoError(t, err)
	return signer
}

// TestMLDSAContextParameter proves the context a caller names in
// *mldsa.Options reaches C_SignInit as CK_SIGN_ADDITIONAL_CONTEXT, that a call
// without a context sends no parameter, and that a context FIPS 204 does not
// allow never reaches the token.
func TestMLDSAContextParameter(t *testing.T) {
	signer := newMLDSATestSigner(t, "mldsa-context")

	for name, tc := range map[string]struct {
		opts crypto.SignerOpts
		want signInitCall
	}{
		"nil-options":     {nil, signInitCall{mechanism: CKM_ML_DSA}},
		"no-hash":         {crypto.Hash(0), signInitCall{mechanism: CKM_ML_DSA}},
		"nil-mldsa":       {(*mldsa.Options)(nil), signInitCall{mechanism: CKM_ML_DSA}},
		"empty-context":   {&mldsa.Options{}, signInitCall{mechanism: CKM_ML_DSA}},
		"context":         {&mldsa.Options{Context: "xkms/test"}, signInitCall{mechanism: CKM_ML_DSA, hasParameter: true, context: "xkms/test"}},
		"nul-in-context":  {&mldsa.Options{Context: "a\x00b\x00"}, signInitCall{mechanism: CKM_ML_DSA, hasParameter: true, context: "a\x00b\x00"}},
		"longest-context": {&mldsa.Options{Context: strings.Repeat("c", 255)}, signInitCall{mechanism: CKM_ML_DSA, hasParameter: true, context: strings.Repeat("c", 255)}},
	} {
		t.Run(name, func(t *testing.T) {
			calls := recordSignInitCalls(t)
			signature, err := signer.Sign(nil, []byte("message"), tc.opts)
			require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_KEY_HANDLE_INVALID))
			assert.Nil(t, signature)
			assert.Equal(t, []signInitCall{tc.want}, *calls)
		})
	}

	t.Run("context-too-long", func(t *testing.T) {
		calls := recordSignInitCalls(t)
		signature, err := signer.Sign(nil, []byte("message"), &mldsa.Options{Context: strings.Repeat("c", 256)})
		require.ErrorIs(t, err, quantum.ErrSigningFailed)
		assert.Nil(t, signature)
		assert.Empty(t, *calls, "the token must not be called")
	})
}

// TestMLDSASigner_ChecksUnderItsContext proves the signature the token returns is
// checked under the context string it was asked for, and is not returned when
// that check fails.
func TestMLDSASigner_ChecksUnderItsContext(t *testing.T) {
	signer := newMLDSATestSigner(t, "mldsa-check")
	signWithECDSA(t)
	var checked []string
	var refusal error
	prev := quantumVerifier
	quantumVerifier = func(value []byte) (func(message, signature []byte, contextString string) error, error) {
		verify, err := prev(value)
		return func(message, signature []byte, contextString string) error {
			checked = append(checked, contextString)
			if refusal != nil {
				return refusal
			}
			return verify(message, signature, contextString)
		}, err
	}
	t.Cleanup(func() { quantumVerifier = prev })

	for _, opts := range []crypto.SignerOpts{nil, &mldsa.Options{Context: "xkms/test"}} {
		signature, err := signer.Sign(nil, []byte("message"), opts)
		require.NoError(t, err)
		assert.NotEmpty(t, signature)
	}
	assert.Equal(t, []string{"", "xkms/test"}, checked)

	refusal = errToken
	signature, err := signer.Sign(nil, []byte("message"), &mldsa.Options{Context: "xkms/test"})
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
	require.ErrorIs(t, err, errToken)
	assert.Nil(t, signature)
}

// TestMLDSASigner_RefusesHash proves options that name a hash are refused
// before the token is called, with the error the software signer returns for
// the same call.
func TestMLDSASigner_RefusesHash(t *testing.T) {
	signer := newMLDSATestSigner(t, "mldsa-hash")
	digest := make([]byte, crypto.SHA256.Size())

	software := newSoftwareMLDSASigner(t)

	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA512} {
		t.Run(hash.String(), func(t *testing.T) {
			calls := recordSignInitCalls(t)
			signature, err := signer.Sign(nil, digest, hash)
			require.ErrorIs(t, err, quantum.ErrSigningFailed)
			assert.Nil(t, signature)
			assert.Empty(t, *calls, "the token must not be called")

			_, softwareErr := software.Sign(nil, digest, hash)
			require.Error(t, softwareErr)
			assert.Equal(t, softwareErr.Error(), err.Error())
		})
	}

	t.Run("ml-kem-is-refused-as-a-kem", func(t *testing.T) {
		kem := &pkcs11MLDSASigner{algorithm: "ML-KEM-768", family: quantumFamilyMLKEM}
		_, err := kem.Sign(nil, digest, crypto.SHA256)
		require.ErrorIs(t, err, ErrUnsupportedKeyAlgorithm)
	})
}

//go:build tpm_simulator
// +build tpm_simulator

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC

package tpm2

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCanSeal(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	// TPM2 should be able to seal when properly initialized
	tpm2, ok := tpm.(*TPM2)
	assert.True(t, ok)
	assert.True(t, tpm2.CanSeal())
}

func TestCanSeal_NilTransport(t *testing.T) {
	// Create an uninitialized TPM2 struct
	tpm2 := &TPM2{
		transport: nil,
	}

	// Should return false when transport is nil
	assert.False(t, tpm2.CanSeal())
}

// TestSeal_NilOptions verifies that Seal with nil opts uses Platform SRK defaults
// and succeeds on a provisioned TPM.
func TestSeal_NilOptions(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	ctx := context.Background()
	sealed, err := tpm2Instance.Seal(ctx, []byte("test data"), nil)
	require.NoError(t, err)
	assert.NotNil(t, sealed)
	assert.Equal(t, types.BackendTypeTPM2, sealed.Backend)
	assert.NotEmpty(t, sealed.KeyID)
	assert.Equal(t, "platform-sealing-key", sealed.KeyID)
}

// TestSeal_NilKeyAttributes verifies that Seal with nil KeyAttributes uses
// Platform SRK defaults and succeeds on a provisioned TPM.
func TestSeal_NilKeyAttributes(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	ctx := context.Background()
	opts := &types.SealOptions{
		KeyAttributes: nil,
	}
	sealed, err := tpm2Instance.Seal(ctx, []byte("test data"), opts)
	require.NoError(t, err)
	assert.NotNil(t, sealed)
	assert.Equal(t, types.BackendTypeTPM2, sealed.Backend)
	assert.Equal(t, "platform-sealing-key", sealed.KeyID)
}

// TestSeal_NilOptions_RoundTrip verifies that seal with nil opts produces data
// that can be unsealed with nil opts.
func TestSeal_NilOptions_RoundTrip(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	ctx := context.Background()
	data := []byte("roundtrip with defaults")

	sealed, err := tpm2Instance.Seal(ctx, data, nil)
	require.NoError(t, err)
	require.NotNil(t, sealed)

	// Unseal with nil opts -- should use KeyID from sealed data
	unsealed, err := tpm2Instance.Unseal(ctx, sealed, nil)
	require.NoError(t, err)
	assert.Equal(t, data, unsealed)
}

func TestUnseal_NilSealedData(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	ctx := context.Background()
	_, err := tpm2Instance.Unseal(ctx, nil, nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrNilSealedData)
}

func TestUnseal_WrongBackendType(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	ctx := context.Background()
	sealed := &types.SealedData{
		Backend: "wrong-backend",
	}
	opts := &types.UnsealOptions{}
	_, err := tpm2Instance.Unseal(ctx, sealed, opts)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrSealedDataBackendMismatch)
}

// TestUnseal_NilOptions verifies that Unseal with nil opts uses Platform SRK
// defaults and the KeyID from sealed data.
func TestUnseal_NilOptions(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	// First seal some data to get valid sealed blobs
	ctx := context.Background()
	data := []byte("unseal nil opts test")
	sealed, err := tpm2Instance.Seal(ctx, data, nil)
	require.NoError(t, err)

	// Unseal with nil opts
	unsealed, err := tpm2Instance.Unseal(ctx, sealed, nil)
	require.NoError(t, err)
	assert.Equal(t, data, unsealed)
}

// TestUnseal_NilKeyAttributes verifies that Unseal with nil KeyAttributes
// uses Platform SRK defaults and the KeyID from sealed data.
func TestUnseal_NilKeyAttributes(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	// First seal some data to get valid sealed blobs
	ctx := context.Background()
	data := []byte("unseal nil key attrs test")
	sealed, err := tpm2Instance.Seal(ctx, data, nil)
	require.NoError(t, err)

	// Unseal with nil KeyAttributes
	opts := &types.UnsealOptions{
		KeyAttributes: nil,
	}
	unsealed, err := tpm2Instance.Unseal(ctx, sealed, opts)
	require.NoError(t, err)
	assert.Equal(t, data, unsealed)
}

func TestUnseal_NoBackendAvailable(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	// Save and clear backend
	originalBackend := tpm2Instance.backend
	tpm2Instance.backend = nil
	defer func() { tpm2Instance.backend = originalBackend }()

	ctx := context.Background()
	sealed := &types.SealedData{
		Backend:    types.BackendTypeTPM2,
		TPMPublic:  nil, // No blobs provided
		TPMPrivate: nil,
	}
	opts := &types.UnsealOptions{
		KeyAttributes: &types.KeyAttributes{
			CN: "test-key",
		},
		Backend: nil, // No backend override
	}
	_, err := tpm2Instance.Unseal(ctx, sealed, opts)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrNoStorageBackend)
}

func TestSeal_NoBackendAvailable(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	// Save and clear backend
	originalBackend := tpm2Instance.backend
	tpm2Instance.backend = nil
	defer func() { tpm2Instance.backend = originalBackend }()

	ctx := context.Background()
	opts := &types.SealOptions{
		KeyAttributes: &types.KeyAttributes{
			CN: "test-key",
		},
		Backend: nil, // No backend override
	}
	_, err := tpm2Instance.Seal(ctx, []byte("test data"), opts)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrNoStorageBackend)
}

func TestSeal_InvalidBackendType(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	ctx := context.Background()
	opts := &types.SealOptions{
		KeyAttributes: &types.KeyAttributes{
			CN: "test-key",
		},
		Backend: "not-a-valid-backend", // Wrong type
	}
	_, err := tpm2Instance.Seal(ctx, []byte("test data"), opts)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidSealBackend)
}

func TestUnseal_InvalidBackendType(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	ctx := context.Background()
	sealed := &types.SealedData{
		Backend: types.BackendTypeTPM2,
	}
	opts := &types.UnsealOptions{
		KeyAttributes: &types.KeyAttributes{
			CN: "test-key",
		},
		Backend: "not-a-valid-backend", // Wrong type
	}
	_, err := tpm2Instance.Unseal(ctx, sealed, opts)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidSealBackend)
}

// TestSealWithNilData tests that Seal generates a random key when data is nil
func TestSealWithNilData(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance := tpm.(*TPM2)

	ssrkAttrs, err := tpm.SSRKAttributes()
	require.NoError(t, err)

	ctx := context.Background()
	opts := &types.SealOptions{
		KeyAttributes: &types.KeyAttributes{
			CN:       "test-seal-nil-data",
			Parent:   ssrkAttrs,
			Password: mustPassword(t, []byte("test-pass")),
		},
	}

	sealed, err := tpm2Instance.Seal(ctx, nil, opts)
	require.NoError(t, err)
	assert.NotNil(t, sealed)
}

// TestUnsealWithProvidedBlobs tests the Seal/Unseal roundtrip
func TestUnsealWithProvidedBlobs(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance := tpm.(*TPM2)

	ssrkAttrs, err := tpm.SSRKAttributes()
	require.NoError(t, err)

	// First seal some data
	ctx := context.Background()
	data := []byte("data for blob unseal test")
	sealOpts := &types.SealOptions{
		KeyAttributes: &types.KeyAttributes{
			CN:       "test-unseal-blobs",
			Parent:   ssrkAttrs,
			Password: mustPassword(t, []byte("test-pass")),
		},
	}

	sealed, err := tpm2Instance.Seal(ctx, data, sealOpts)
	require.NoError(t, err)

	// Now unseal using the blobs directly
	unsealOpts := &types.UnsealOptions{
		KeyAttributes: &types.KeyAttributes{
			CN:       "test-unseal-blobs",
			Parent:   ssrkAttrs,
			Password: mustPassword(t, []byte("test-pass")),
		},
	}

	unsealed, err := tpm2Instance.Unseal(ctx, sealed, unsealOpts)
	require.NoError(t, err)
	assert.Equal(t, data, unsealed)
}

// TestDefaultSealKeyAttributes verifies the default key attributes helper
// uses the Platform SRK, binds a passwordless seal to the Platform SRK's own
// policy, and leaves a password-protected seal to its password alone.
func TestDefaultSealKeyAttributes(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	srkAttrs, err := tpm2Instance.PlatformSRKAttributes()
	require.NoError(t, err)
	require.Equal(t, types.TPMPolicyPlatform, srkAttrs.TPMPolicy)

	attrs, err := tpm2Instance.defaultSealKeyAttributes(&types.SealOptions{})
	require.NoError(t, err)
	assert.Equal(t, "platform-sealing-key", attrs.CN)
	assert.NotNil(t, attrs.Parent)
	assert.Equal(t, types.TPMPolicyPlatform, attrs.TPMPolicy,
		"a seal without a password must be bound to the parent's policy")

	attrs, err = tpm2Instance.defaultSealKeyAttributes(&types.SealOptions{Password: mustPassword(t, []byte("pw"))})
	require.NoError(t, err)
	assert.Empty(t, attrs.TPMPolicy,
		"a seal with a password is protected by the password alone")

	attrs, err = tpm2Instance.defaultSealKeyAttributes(&types.SealOptions{AuthPolicy: make([]byte, 32)})
	require.NoError(t, err)
	assert.Empty(t, attrs.TPMPolicy,
		"a seal with its own AuthPolicy digest is protected by that policy alone")
}

// TestDefaultSealKeyAttributes_NoPlatformSRK verifies the error when no
// Platform SRK is configured. defaultSealKeyAttributes never falls back to
// the SSRK (see its doc comment), so the surfaced error is the Platform
// SRK's own configuration error, wrapped by defaultSealKeyAttributes.
func TestDefaultSealKeyAttributes_NoPlatformSRK(t *testing.T) {
	tpm2Instance := &TPM2{
		config: &Config{},
	}

	_, err := tpm2Instance.defaultSealKeyAttributes(&types.SealOptions{})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrInvalidPlatformSRKConfiguration))
}

// TestDefaultUnsealKeyAttributes verifies the default unseal key attributes
// helper uses the Platform SRK.
func TestDefaultUnsealKeyAttributes(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()

	tpm2Instance, ok := tpm.(*TPM2)
	assert.True(t, ok)

	attrs, err := tpm2Instance.defaultUnsealKeyAttributes("my-sealed-key")
	require.NoError(t, err)
	assert.NotNil(t, attrs)
	assert.Equal(t, "my-sealed-key", attrs.CN)
	assert.NotNil(t, attrs.Parent)
}

// TestDefaultUnsealKeyAttributes_NoPlatformSRK verifies the error when no
// Platform SRK is configured. defaultUnsealKeyAttributes never falls back to
// the SSRK (see its doc comment), so the surfaced error is the Platform
// SRK's own configuration error, wrapped by defaultUnsealKeyAttributes.
func TestDefaultUnsealKeyAttributes_NoPlatformSRK(t *testing.T) {
	tpm2Instance := &TPM2{
		config: &Config{},
	}

	_, err := tpm2Instance.defaultUnsealKeyAttributes("some-key")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrInvalidPlatformSRKConfiguration))
}

// TestSeal_Unseal_OptsPassword_RoundTrip proves the SealOptions.Password and
// UnsealOptions.Password fields -- distinct from KeyAttributes.Password --
// are applied to the key attributes rather than being read and discarded.
// keyAttrs itself carries no password, so the round trip can only succeed if
// Seal actually copied opts.Password onto it before sealing, and Unseal did
// the same before unsealing.
func TestSeal_Unseal_OptsPassword_RoundTrip(t *testing.T) {
	_, tpm := createSim(t, false)
	defer func() { _ = tpm.Close() }()
	tpm2Instance := tpm.(*TPM2)

	ssrkAttrs, err := tpm.SSRKAttributes()
	require.NoError(t, err)

	ctx := context.Background()
	data := []byte("opts-password-round-trip")

	sealed, err := tpm2Instance.Seal(ctx, data, &types.SealOptions{
		KeyAttributes: &types.KeyAttributes{CN: "opts-password-key", Parent: ssrkAttrs},
		Password:      mustPassword(t, []byte("opts-level-password")),
	})
	require.NoError(t, err)

	_, err = tpm2Instance.Unseal(ctx, sealed, &types.UnsealOptions{
		KeyAttributes: &types.KeyAttributes{CN: "opts-password-key", Parent: ssrkAttrs},
		Password:      mustPassword(t, []byte("wrong-password")),
	})
	require.Error(t, err, "the wrong password must not unseal data protected by SealOptions.Password")

	got, err := tpm2Instance.Unseal(ctx, sealed, &types.UnsealOptions{
		KeyAttributes: &types.KeyAttributes{CN: "opts-password-key", Parent: ssrkAttrs},
		Password:      mustPassword(t, []byte("opts-level-password")),
	})
	require.NoError(t, err)
	assert.Equal(t, data, got)
}

// TestResolveSealAuth_UnreadablePlatformPasswordFails checks that a TPM-backed
// password whose secret cannot be unsealed fails the seal with
// ErrPlatformPasswordUnavailable and leaves the caller's password in place,
// instead of standing in an empty credential for it.
func TestResolveSealAuth_UnreadablePlatformPasswordFails(t *testing.T) {
	unreadable := func() *PlatformPassword {
		return testPlatformPassword(nil, errors.New("unseal failed"))
	}

	t.Run("key password unreadable", func(t *testing.T) {
		pw := unreadable()
		keyAttrs := &types.KeyAttributes{CN: "key", Password: pw}
		_, restore, err := resolveSealAuth(keyAttrs)
		require.ErrorIs(t, err, ErrPlatformPasswordUnavailable)
		assert.Same(t, pw, keyAttrs.Password, "the original password must stay in place")
		restore()
		assert.Same(t, pw, keyAttrs.Password)
	})

	t.Run("parent password unreadable", func(t *testing.T) {
		pw := unreadable()
		parent := &types.KeyAttributes{CN: "parent", Password: pw}
		keyPw := testPlatformPassword([]byte("key-secret"), nil)
		keyAttrs := &types.KeyAttributes{CN: "key", Password: keyPw, Parent: parent}
		_, restore, err := resolveSealAuth(keyAttrs)
		require.ErrorIs(t, err, ErrPlatformPasswordUnavailable)
		assert.Same(t, keyPw, keyAttrs.Password, "the key password must stay in place")
		assert.Same(t, parent, keyAttrs.Parent, "the parent must stay in place")
		assert.Same(t, pw, keyAttrs.Parent.Password, "the parent password must stay in place")
		restore()
		assert.Same(t, keyPw, keyAttrs.Password)
		assert.Same(t, parent, keyAttrs.Parent)
	})

	t.Run("readable password resolves to the same bytes", func(t *testing.T) {
		pw := testPlatformPassword([]byte("platform-secret"), nil)
		parentPw := testPlatformPassword([]byte("parent-secret"), nil)
		parent := &types.KeyAttributes{CN: "parent", Password: parentPw}
		keyAttrs := &types.KeyAttributes{CN: "key", Password: pw, Parent: parent}
		op, restore, err := resolveSealAuth(keyAttrs)
		require.NoError(t, err)
		require.NotSame(t, keyAttrs, op, "the operation runs on its own copy")

		_, stillPlatform := op.Password.(*PlatformPassword)
		assert.False(t, stillPlatform, "the resolved password must replace the TPM-backed one")
		assert.Equal(t, []byte("platform-secret"), passwordBytes(t, op.Password))
		assert.Equal(t, []byte("parent-secret"), passwordBytes(t, op.Parent.Password))
		assert.Same(t, pw, keyAttrs.Password, "the caller's attributes are never changed")
		assert.Same(t, parent, keyAttrs.Parent)
		assert.Same(t, parentPw, parent.Password)

		restore()
		assert.Same(t, pw, keyAttrs.Password)
		assert.Same(t, parent, keyAttrs.Parent)
	})

	t.Run("nothing to resolve runs on the caller's attributes", func(t *testing.T) {
		keyAttrs := &types.KeyAttributes{CN: "key"}
		op, restore, err := resolveSealAuth(keyAttrs)
		require.NoError(t, err)
		assert.Same(t, keyAttrs, op)
		restore()
	})
}

func testPlatformPassword(data []byte, unsealErr error) *PlatformPassword {
	return NewPlatformPassword(slog.Default(),
		freshUnsealTPM{&mockTPMForPassword{unsealData: data, unsealErr: unsealErr}},
		&types.KeyAttributes{CN: "platform-password", KeyType: types.KeyTypeHMAC},
		&mockKeyBackendForPassword{}).(*PlatformPassword)
}

// freshUnsealTPM returns a new copy of the sealed secret on every unseal, as
// a TPM does, so one resolution's wipe never reaches another's bytes.
type freshUnsealTPM struct{ *mockTPMForPassword }

func (f freshUnsealTPM) UnsealKey(keyAttrs *types.KeyAttributes, backend store.KeyBackend) ([]byte, error) {
	b, err := f.mockTPMForPassword.UnsealKey(keyAttrs, backend)
	return append([]byte(nil), b...), err
}

func (f freshUnsealTPM) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	b, err := f.mockTPMForPassword.Unseal(ctx, sealed, opts)
	return append([]byte(nil), b...), err
}

func passwordBytes(t *testing.T, pw types.Password) []byte {
	t.Helper()
	var got []byte
	require.NoError(t, pw.WithBytes(func(b []byte) error {
		got = append([]byte(nil), b...)
		return nil
	}))
	return got
}

// TestResolveSealAuth_SharedAttributesKeepEachOperationsPassword checks the
// review's interleaving: two operations share one KeyAttributes; the first
// one's release must not wipe the password the second is still using, and
// the second must resolve its own instead of reading the first's stand-in.
func TestResolveSealAuth_SharedAttributesKeepEachOperationsPassword(t *testing.T) {
	shared := &types.KeyAttributes{CN: "key", Password: testPlatformPassword([]byte("platform-secret"), nil)}

	opA, doneA, err := resolveSealAuth(shared)
	require.NoError(t, err)
	opB, doneB, err := resolveSealAuth(shared)
	require.NoError(t, err)
	require.NotSame(t, opA.Password, opB.Password, "each operation resolves its own password")

	doneA()
	assert.Equal(t, []byte("platform-secret"), passwordBytes(t, opB.Password),
		"the first operation's release must not wipe the second's password")
	doneB()
}

// TestResolveSealAuth_ConcurrentOperationsOnSharedAttributes runs resolve
// and release on shared attributes from several goroutines under -race.
func TestResolveSealAuth_ConcurrentOperationsOnSharedAttributes(t *testing.T) {
	tpmAttrs := &types.TPMAttributes{}
	shared := &types.KeyAttributes{
		CN:            "key",
		Password:      testPlatformPassword([]byte("platform-secret"), nil),
		TPMAttributes: tpmAttrs,
		SealData:      types.NewSealData([]byte("data")),
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				op, done, err := resolveSealAuth(shared)
				if err != nil {
					t.Error(err)
					return
				}
				if got := passwordBytes(t, op.Password); string(got) != "platform-secret" {
					t.Errorf("operation sealed with %q", got)
				}
				done()
			}
		}()
	}
	wg.Wait()
}

// TestResolveSealAuth_CopiesBackWhatTheOperationCreates checks that the
// TPMAttributes and SealData a seal creates on its copy reach the caller.
func TestResolveSealAuth_CopiesBackWhatTheOperationCreates(t *testing.T) {
	keyAttrs := &types.KeyAttributes{CN: "key", Password: testPlatformPassword([]byte("platform-secret"), nil)}
	op, done, err := resolveSealAuth(keyAttrs)
	require.NoError(t, err)
	op.TPMAttributes = &types.TPMAttributes{}
	op.SealData = types.NewSealData([]byte("generated"))
	done()
	assert.Same(t, op.TPMAttributes, keyAttrs.TPMAttributes)
	assert.Same(t, op.SealData, keyAttrs.SealData)
}

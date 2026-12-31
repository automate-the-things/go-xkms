//go:build tpm_simulator

package tpm2

import (
	"context"
	"sync"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// meetingSource unseals pin like pinSource. While meet is set, each read first
// waits there for the others.
type meetingSource struct {
	pinSource
	meet func()
}

// UnsealKey implements TrustedPlatformModule.
func (m *meetingSource) UnsealKey(attrs *types.KeyAttributes, backend store.KeyBackend) ([]byte, error) {
	if m.meet != nil {
		m.meet()
	}
	return m.pinSource.UnsealKey(attrs, backend)
}

// TestSealKey_SharedAttributesSealOneSecret seals twice at the same time with
// one caller's attributes, which name no seal data, and without overwrite. The
// storage parent is not in the TPM, so the password of its own parent is the
// last thing each seal reads before it takes the operation lock: both seals are
// held there together. One seal must win, and the caller must hold the secret
// that is stored.
func TestSealKey_SharedAttributesSealOneSecret(t *testing.T) {
	f := newPolicyFixture(t)
	tpm := f.h.TPM
	source := &meetingSource{pinSource: pinSource{pin: "platform-srk-pin"}}
	backed := func(source TrustedPlatformModule) types.Password {
		return NewPlatformPassword(f.h.Logger, source, &types.KeyAttributes{CN: "source"}, f.h.Backend)
	}

	srk := *f.srk
	srk.Password = backed(source)
	storage := &types.KeyAttributes{
		CN:            "shared-storage",
		KeyAlgorithm:  srk.KeyAlgorithm,
		KeyType:       types.KeyTypeStorage,
		Parent:        &srk,
		Password:      mustPassword(t, []byte("storage-pin")),
		StoreType:     types.StoreTPM2,
		TPMAttributes: &types.TPMAttributes{Hierarchy: tpm2.TPMRHOwner},
	}
	require.NoError(t, tpm.CreateStorageKey(storage, f.h.Backend))
	private, err := f.h.Backend.Get(storage, store.FSEXT_PRIVATE_BLOB)
	require.NoError(t, err)
	public, err := f.h.Backend.Get(storage, store.FSEXT_PUBLIC_BLOB)
	require.NoError(t, err)
	storage.TPMAttributes.PrivateKeyBlob = private
	storage.TPMAttributes.BPublic = tpm2.BytesAs2B[tpm2.TPMTPublic](public)

	shared := sealedKeyAttrsUnder(storage, "shared-seal", backed(&pinSource{pin: "object-pin"}))
	shared.TPMPolicy = ""

	var both sync.WaitGroup
	both.Add(2)
	source.meet = func() {
		both.Done()
		both.Wait()
	}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := tpm.SealKey(shared, f.h.Backend, false)
			results <- err
		}()
	}
	var failed []error
	withinDeadline(t, "two seals", func() error {
		for range 2 {
			if err := <-results; err != nil {
				failed = append(failed, err)
			}
		}
		return nil
	})
	source.meet = nil

	require.Len(t, failed, 1, "one seal stores the object, the other must not overwrite it")
	require.NotNil(t, shared.SealData)
	stored, err := tpm.UnsealKey(shared, f.h.Backend)
	require.NoError(t, err)
	assert.Equal(t, stored, shared.SealData.Bytes(), "the caller holds a secret that is not the stored one")
}

// TestSealKey_FailedSaveKeepsTheCallersSealData seals under a name that is
// taken, without overwrite. The caller named no seal data and must not receive
// the secret that was generated and never stored.
func TestSealKey_FailedSaveKeepsTheCallersSealData(t *testing.T) {
	h := newSimHarness(t, nil)
	for name, password := range map[string]types.Password{
		"password in memory": mustPassword(t, []byte("seal-pin")),
		"password in a TPM": NewPlatformPassword(h.Logger, &pinSource{pin: "seal-pin"},
			&types.KeyAttributes{CN: "source"}, h.Backend),
	} {
		t.Run(name, func(t *testing.T) {
			first := sealedKeyAttrs(t, h, "taken", false, password)
			_, err := h.TPM.SealKey(first, h.Backend, true)
			require.NoError(t, err)

			again := sealedKeyAttrs(t, h, "taken", false, password)
			_, err = h.TPM.SealKey(again, h.Backend, false)
			require.Error(t, err)
			assert.Nil(t, again.SealData, "the generated secret was never stored")
		})
	}
}

// TestSharedAttributes_OutputsAreReadUnderTheLock starts each operation while
// the holder of the operation lock writes the seal data and the TPM attributes
// of the attributes they share, as a seal does. The TPM-backed passwords make
// the operation work on a copy: under -race a copy of those two fields made
// before the lock is taken is reported.
func TestSharedAttributes_OutputsAreReadUnderTheLock(t *testing.T) {
	f := newPolicyFixture(t)
	tpm := f.h.TPM
	backed := func(pin string) types.Password {
		return NewPlatformPassword(f.h.Logger, &pinSource{pin: pin},
			&types.KeyAttributes{CN: "source"}, f.h.Backend)
	}
	srk := *f.srk
	srk.Password = backed("platform-srk-pin")
	shared := sealedKeyAttrsUnder(&srk, "shared-outputs", backed("object-pin"))
	shared.TPMPolicy = ""
	ctx := context.Background()
	sealed, err := tpm.Seal(ctx, []byte("shared secret"), &types.SealOptions{KeyAttributes: shared})
	require.NoError(t, err)

	flush := func(loaded *tpm2.LoadResponse, err error) error {
		if err == nil {
			tpm.Flush(loaded.ObjectHandle)
		}
		return err
	}
	closeSession := func(_ tpm2.Session, closer func() error, err error) error {
		if err != nil {
			return err
		}
		return closer()
	}
	for name, op := range map[string]func() error{
		"SealKey": func() error {
			_, err := tpm.SealKey(shared, f.h.Backend, true)
			return err
		},
		"UnsealKey": func() error {
			_, err := tpm.UnsealKey(shared, f.h.Backend)
			return err
		},
		"Unseal blobs": func() error {
			_, err := tpm.Unseal(ctx, sealed, &types.UnsealOptions{KeyAttributes: shared})
			return err
		},
		"LoadKeyPair": func() error {
			return flush(tpm.LoadKeyPair(shared, nil, f.h.Backend))
		},
		"LoadKeyPairFromBlobs": func() error {
			return flush(tpm.LoadKeyPairFromBlobs(shared, nil, sealed.TPMPublic, sealed.TPMPrivate))
		},
		"CreateSession": func() error {
			return closeSession(tpm.CreateSession(shared))
		},
		"CreateKeySession": func() error {
			return closeSession(tpm.CreateKeySession(shared))
		},
	} {
		t.Run(name, func(t *testing.T) {
			secret := types.NewSealData([]byte("written under the lock"))
			unlock := tpm.lockSessions()
			done := make(chan error, 1)
			go func() { done <- op() }()
			attributes := *shared.TPMAttributes
			shared.SealData = secret
			shared.TPMAttributes = &attributes
			unlock()
			withinDeadline(t, name, func() error { return <-done })
			assert.Same(t, &attributes, shared.TPMAttributes, "the operation replaced attributes written before it")
			assert.Equal(t, secret, shared.SealData)
		})
	}
}

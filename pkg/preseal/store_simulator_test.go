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

//go:build tpm_simulator

package preseal

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmblobtest"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// simulatorPlatformPCR is a boot PCR in the default sealing set the
// simulator's platform policy reads.
var simulatorPlatformPCR = pkgtpm2.DefaultPlatformPCRs()[0]

// openSimulator provisions a fresh in-process simulator whose Platform SRK
// carries the platform policy over the default sealing set. The simulator is a
// process-wide singleton, so these tests never run in parallel.
func openSimulator(t *testing.T) *tpm2backend.Backend {
	t.Helper()
	backend, err := tpm2backend.NewBackend(&tpm2backend.Config{
		UseSimulator:    true,
		Keys:            tpmblobtest.New(t),
		CN:              "preseal-simulator",
		PlatformPCRs:    pkgtpm2.DefaultPlatformPCRs(),
		PlatformPCRBank: pkgtpm2.PCRBankSHA256,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, backend.Close()) })
	return backend
}

// TestStore_SimulatorRoundTripsUnderThePlatformPolicy proves a PIN sealed
// under the Platform SRK and the platform policy is released unchanged,
// from a reopened store, while the platform PCRs are unchanged.
func TestStore_SimulatorRoundTripsUnderThePlatformPolicy(t *testing.T) {
	ctx := context.Background()
	tpm := openSimulator(t).TPM()
	dir := t.TempDir()

	store, err := Open(tpm, dir, nil)
	require.NoError(t, err)
	require.NoError(t, store.Put(ctx, PKCS11PIN, []byte("1234")))
	require.NoError(t, store.Close())

	reopened, err := Open(tpm, dir, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })

	pin, err := reopened.Get(ctx, PKCS11PIN)
	require.NoError(t, err)
	require.Equal(t, []byte("1234"), pin)

	require.NoError(t, reopened.Put(ctx, PKCS11PIN, []byte("87654321")))
	pin, err = reopened.Get(ctx, PKCS11PIN)
	require.NoError(t, err)
	require.Equal(t, []byte("87654321"), pin, "resealing must replace the PIN")
}

// attributesTPM is a TPM that keeps the key attributes of every seal, which the
// TPM library writes the plaintext to.
type attributesTPM struct {
	TPM
	cancelled bool
	attrs     []*types.KeyAttributes
}

func (a *attributesTPM) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	a.attrs = append(a.attrs, opts.KeyAttributes)
	if a.cancelled {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		ctx = cancelled
	}
	return a.TPM.Seal(ctx, data, opts)
}

// TestStore_SimulatorKeepsNoCopyOfTheWrappingKey proves the copy of the
// wrapping key the TPM library makes is cleared when Put returns, whether the
// TPM sealed the key or failed.
func TestStore_SimulatorKeepsNoCopyOfTheWrappingKey(t *testing.T) {
	ctx := context.Background()
	tpm := &attributesTPM{TPM: openSimulator(t).TPM()}
	store, err := New(tpm, storage.NewMemory(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	require.NoError(t, store.Put(ctx, "sealed", []byte("a secret")))
	tpm.cancelled = true
	require.ErrorIs(t, store.Put(ctx, "failed", []byte("a secret")), context.Canceled)

	require.Len(t, tpm.attrs, 2)
	for _, attrs := range tpm.attrs {
		require.NotNil(t, attrs.SealData, "the TPM library copies the key into the attributes")
		require.Equal(t, make([]byte, 32), attrs.SealData.Bytes())
	}
}

// TestStore_SimulatorKeepsTheCloudCredentialDocuments proves the credential
// document of each cloud provider, longer than a TPM object holds, comes back
// unchanged from a reopened store, and that one is not read under the name of
// another.
func TestStore_SimulatorKeepsTheCloudCredentialDocuments(t *testing.T) {
	ctx := context.Background()
	tpm := openSimulator(t).TPM()
	dir := t.TempDir()
	documents := providerDocuments(t)

	store, err := Open(tpm, dir, nil)
	require.NoError(t, err)
	for name, document := range documents {
		require.NoError(t, store.Put(ctx, name, document), name)
	}
	require.NoError(t, store.Close())

	reopened, err := Open(tpm, dir, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	for name, document := range documents {
		got, err := reopened.Get(ctx, name)
		require.NoError(t, err, name)
		require.Equal(t, document, got, name)
	}

	const gcp, azure = "platform-store/platform/gcpkms-credential", "platform-store/platform/azurekv-credential"
	record, err := reopened.records.Get(ctx, gcp)
	require.NoError(t, err)
	require.NoError(t, reopened.records.Put(ctx, azure, record))
	_, err = reopened.Get(ctx, "platform/azurekv-credential")
	var unsealErr *UnsealError
	require.ErrorAs(t, err, &unsealErr)
}

// TestStore_SimulatorRefusesAfterThePlatformChanges proves a PCR change on
// the platform policy's PCR makes the TPM refuse the PIN with a typed
// error, rather than releasing it or failing opaquely.
func TestStore_SimulatorRefusesAfterThePlatformChanges(t *testing.T) {
	ctx := context.Background()
	tpm := openSimulator(t).TPM()

	store, err := New(tpm, storage.NewMemory(), nil)
	require.NoError(t, err)
	require.NoError(t, store.Put(ctx, PKCS11PIN, []byte("1234")))

	require.NoError(t, tpm.ExtendPCR(int(simulatorPlatformPCR), "sha256", []byte("a different boot")))

	_, err = store.Get(ctx, PKCS11PIN)
	var refused *RefusedError
	require.ErrorAs(t, err, &refused)
	require.Equal(t, PKCS11PIN, refused.Name)
}

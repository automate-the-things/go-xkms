// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package backendkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"testing"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/tenantca"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/phone"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// declaredProvider is a software provider that declares whether it exports
// keys and reports no custody, as the cloud KMS backends do.
type declaredProvider struct {
	types.KeyProvider
	exports bool
}

func (p declaredProvider) Capabilities() types.Capabilities {
	c := p.KeyProvider.Capabilities()
	c.Export = p.exports
	return c
}

// reportingProvider also reports the custody of a key, as PKCS#11 and TPM 2.0
// do, and keeps the attributes it was asked about.
type reportingProvider struct {
	declaredProvider
	custody types.KeyCustodyReport
	err     error
	asked   *types.KeyAttributes
}

func (p *reportingProvider) KeyCustody(_ context.Context, attrs *types.KeyAttributes) (types.KeyCustodyReport, error) {
	p.asked = attrs
	return p.custody, p.err
}

func softwareProvider(t *testing.T) types.KeyProvider {
	t.Helper()
	p, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	return p
}

func serviceOver(t *testing.T, p types.KeyProvider) (*Service, xkms.Backend) {
	t.Helper()
	base, err := xkms.New(&xkms.BackendConfig{Backend: p, CertStorage: storage.New()})
	require.NoError(t, err)
	return serviceOn("here", base), base
}

// ownedBackend is a backend with the server it is on, as the server hands it
// out.
type ownedBackend struct {
	xkms.Backend
	owner string
}

func (b ownedBackend) KeyOwner() string { return b.owner }

func serviceOn(owner string, base xkms.Backend) *Service {
	return New(func() (xkms.Backend, error) { return ownedBackend{base, owner}, nil })
}

const inspectionID = kms.TenantInspectionCAIDPrefix + "1"

// softwareIdentity is the identity of the fixtures' unnamed software backend.
const softwareIdentity = "software@here"

// A backend that can release the key, or that cannot say it does not, is
// refused, and no key stays in it.
func TestCreateNonExportableCAKey_Refused(t *testing.T) {
	errToken := errors.New("token did not answer")
	sw := func(t *testing.T) declaredProvider { return declaredProvider{KeyProvider: softwareProvider(t)} }
	for name, provider := range map[string]func(*testing.T) types.KeyProvider{
		"software backend": softwareProvider,
		"exports, no custody report": func(t *testing.T) types.KeyProvider {
			return declaredProvider{KeyProvider: softwareProvider(t), exports: true}
		},
		"reports exportable": func(t *testing.T) types.KeyProvider {
			return &reportingProvider{declaredProvider: sw(t), custody: types.KeyCustodyReport{StorageClass: types.StorageLocalHardware, Exportability: types.KeyExportable}}
		},
		"reports unknown": func(t *testing.T) types.KeyProvider {
			return &reportingProvider{declaredProvider: sw(t), custody: types.KeyCustodyReport{StorageClass: types.StorageLocalHardware, Exportability: types.KeyExportabilityUnknown}}
		},
		"reports no exportability": func(t *testing.T) types.KeyProvider {
			return &reportingProvider{declaredProvider: sw(t), custody: types.KeyCustodyReport{StorageClass: types.StorageLocalHardware}}
		},
		"custody read fails": func(t *testing.T) types.KeyProvider {
			return &reportingProvider{declaredProvider: sw(t), custody: types.KeyCustodyReport{StorageClass: types.StorageLocalHardware, Exportability: types.KeyNonExportable}, err: errToken}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			svc, base := serviceOver(t, provider(t))
			signer, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, softwareIdentity, "", nil)
			require.ErrorIs(t, err, kms.ErrKeyExportable)
			assert.Nil(t, signer)
			if name == "custody read fails" {
				require.ErrorIs(t, err, errToken)
			}
			keys, err := base.ListKeys(ctx)
			require.NoError(t, err)
			assert.Empty(t, keys, "a refused key must not stay in the backend")
		})
	}
}

// A backend that holds the key as non-exportable gets a key of the algorithm
// asked for, that signs until the CA is deleted.
func TestCreateNonExportableCAKey_Accepted(t *testing.T) {
	for name, provider := range map[string]func(*testing.T) types.KeyProvider{
		"declares no export": func(t *testing.T) types.KeyProvider {
			return declaredProvider{KeyProvider: softwareProvider(t)}
		},
		"reports non-exportable": func(t *testing.T) types.KeyProvider {
			return &reportingProvider{declaredProvider: declaredProvider{KeyProvider: softwareProvider(t), exports: true}, custody: types.KeyCustodyReport{StorageClass: types.StorageLocalHardware, Exportability: types.KeyNonExportable}}
		},
		"reports non-exportable in software": func(t *testing.T) types.KeyProvider {
			return &reportingProvider{declaredProvider: declaredProvider{KeyProvider: softwareProvider(t)}, custody: types.KeyCustodyReport{StorageClass: types.StorageSoftware, Exportability: types.KeyNonExportable}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			p := provider(t)
			svc, _ := serviceOver(t, p)
			signer, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, softwareIdentity, "ECDSA-P384", nil)
			require.NoError(t, err)
			pub, ok := signer.Public().(*ecdsa.PublicKey)
			require.True(t, ok, "key is %T", signer.Public())
			assert.Equal(t, elliptic.P384(), pub.Curve)
			if r, ok := p.(*reportingProvider); ok {
				require.NotNil(t, r.asked)
				assert.Equal(t, KeyName("acme", inspectionID), r.asked.CN)
				assert.Equal(t, "acme", r.asked.TenantID, "custody must be read of the tenant's own key")
			}

			digest := sha256.Sum256([]byte("signs"))
			sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.NoError(t, err)
			assert.True(t, ecdsa.VerifyASN1(pub, digest[:], sig))

			require.NoError(t, svc.DeleteCA(ctx, "acme", inspectionID))
			_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.ErrorIs(t, err, kms.ErrKeyNotFound)
		})
	}
}

// unlistedProvider leaves every key out of its listing, as a backend does
// that could not read a key's data, and fails its deletions with deleteErr.
type unlistedProvider struct {
	declaredProvider
	deleteErr error
}

func (*unlistedProvider) ListKeys(context.Context) ([]*types.KeyAttributes, error) { return nil, nil }

func (p *unlistedProvider) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if p.deleteErr != nil {
		return p.deleteErr
	}
	return p.declaredProvider.DeleteKey(ctx, attrs)
}

// The key is deleted by what it was made with, listed or not, and only the
// backend's own answer says that it is gone.
func TestDeleteNonExportableCAKey_Confirmed(t *testing.T) {
	errToken := errors.New("token did not answer")
	for _, algorithm := range []string{"", "ECDSA-P384", "RSA-2048", "Ed25519"} {
		t.Run("algorithm "+algorithm, func(t *testing.T) {
			ctx := context.Background()
			p := &unlistedProvider{declaredProvider: declaredProvider{KeyProvider: softwareProvider(t)}}
			svc, _ := serviceOver(t, p)
			held := func() int {
				t.Helper()
				keys, err := p.KeyProvider.ListKeys(ctx)
				require.NoError(t, err)
				return len(keys)
			}
			at, full, err := svc.NonExportableBackend(ctx, "acme", algorithm)
			require.NoError(t, err)
			assert.Equal(t, softwareIdentity, at)
			_, err = svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, at, full, nil)
			require.NoError(t, err)
			require.Equal(t, 1, held())

			p.deleteErr = errToken
			require.ErrorIs(t, svc.DeleteNonExportableCAKey(ctx, "acme", inspectionID, at, full, ""), errToken)
			p.deleteErr = nil
			require.ErrorIs(t, svc.DeleteNonExportableCAKey(ctx, "acme", inspectionID, "software:other", full, ""), kms.ErrKeyBackendChanged)
			require.Equal(t, 1, held())

			require.NoError(t, svc.DeleteNonExportableCAKey(ctx, "acme", inspectionID, at, full, ""))
			assert.Zero(t, held())
			require.NoError(t, svc.DeleteNonExportableCAKey(ctx, "acme", inspectionID, at, full, ""), "the backend says it holds no such key")
		})
	}
}

// limitedProvider declares only the given keys.
type limitedProvider struct {
	declaredProvider
	declared types.KeyAlgorithms
}

func (p limitedProvider) Capabilities() types.Capabilities {
	c := p.declaredProvider.Capabilities()
	c.KeyAlgorithms = p.declared
	return c
}

// An algorithm the backend does not declare is refused before a key is made.
func TestNonExportableBackend_Undeclared(t *testing.T) {
	ctx := context.Background()
	svc, _ := serviceOver(t, limitedProvider{
		declaredProvider: declaredProvider{KeyProvider: softwareProvider(t)},
		declared:         types.KeyAlgorithms{ECDSACurves: []string{"P-384"}, RSAKeySizes: []int{3072}},
	})
	for _, algorithm := range []string{"ECDSA-P384", "RSA-3072"} {
		_, _, err := svc.NonExportableBackend(ctx, "acme", algorithm)
		require.NoError(t, err, algorithm)
	}
	for _, algorithm := range []string{"", "ECDSA-P521", "RSA-2048", "Ed25519"} {
		_, _, err := svc.NonExportableBackend(ctx, "acme", algorithm)
		require.ErrorIs(t, err, kms.ErrInvalidInput, "algorithm %q", algorithm)
	}
}

func TestCreateNonExportableCAKey_DefaultAndBadAlgorithm(t *testing.T) {
	ctx := context.Background()
	svc, base := serviceOver(t, declaredProvider{KeyProvider: softwareProvider(t)})
	_, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, softwareIdentity, "ECDSA-P999", nil)
	require.ErrorIs(t, err, kms.ErrInvalidInput)
	keys, err := base.ListKeys(ctx)
	require.NoError(t, err)
	require.Empty(t, keys)

	signer, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, softwareIdentity, "", nil)
	require.NoError(t, err)
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.Equal(t, elliptic.P256(), pub.Curve)
}

// The authority's key is listed under a purpose of its own, never as an
// intermediate, and under a name no user operation (an export) may address.
func TestInspectionCAKey_PurposeAndReservedName(t *testing.T) {
	ctx := context.Background()
	svc, _ := serviceOver(t, declaredProvider{KeyProvider: softwareProvider(t)})
	_, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, softwareIdentity, "", nil)
	require.NoError(t, err)
	keys, err := svc.ListSigningKeys(ctx, "acme")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, kms.KeyPurposeTenantInspectionCA, keys[0].Purpose)
	assert.True(t, tenantca.IsKeyName(KeyName("acme", inspectionID)))
}

// deferredProvider is a backend of a type that only schedules a deletion.
type deferredProvider struct {
	declaredProvider
	at types.BackendType
}

func (p deferredProvider) Type() types.BackendType { return p.at }

// A backend whose deletion is not final gets no such key. One that has a key
// from before is asked to delete it, and no answer of it, not even that it
// shows the key no longer, is taken for the end of the key.
func TestNonExportableBackend_DeletionDeferred(t *testing.T) {
	for _, at := range []types.BackendType{types.BackendTypeAWSKMS, types.BackendTypeGCPKMS, types.BackendTypeAzureKV} {
		t.Run(string(at), func(t *testing.T) {
			ctx := context.Background()
			svc, base := serviceOver(t, deferredProvider{declaredProvider: declaredProvider{KeyProvider: softwareProvider(t)}, at: at})
			identity, full := string(at), "ECDSA-P-256"
			_, _, err := svc.NonExportableBackend(ctx, "acme", "")
			require.ErrorIs(t, err, kms.ErrKeyDeletionDeferred)
			_, err = svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, identity, full, nil)
			require.ErrorIs(t, err, kms.ErrKeyDeletionDeferred)
			keys, err := base.ListKeys(ctx)
			require.NoError(t, err)
			require.Empty(t, keys, "nothing may be made in a backend that is refused")

			b, err := svc.inspectionView("acme", inspectionID, identity)
			require.NoError(t, err)
			spec, err := parseAlgorithm(full)
			require.NoError(t, err)
			_, err = svc.createKeyIn(ctx, b, "acme", inspectionID, spec, nil)
			require.NoError(t, err)
			keys, err = base.ListKeys(ctx)
			require.NoError(t, err)
			require.Len(t, keys, 1)
			for range 2 {
				require.ErrorIs(t, svc.DeleteNonExportableCAKey(ctx, "acme", inspectionID, identity, full, ""), kms.ErrKeyDeletionDeferred)
				keys, err = base.ListKeys(ctx)
				require.NoError(t, err)
				assert.Empty(t, keys, "the deletion was asked for")
			}
		})
	}
}

// cloudProvider is a deferredProvider that also says whether its key is
// destroyed, as AWS KMS and Google Cloud KMS do. The name of a key leads to it
// no more once its deletion is scheduled.
type cloudProvider struct {
	deferredProvider
	// id is what the name of the key leads to.
	id        string
	idErr     error
	destroyed bool
	answerErr error
	deletes   int
	// asked are the IDs KeyDestroyed was called with.
	asked []string
	// tenant is the owner of the key KeyDestructionID was asked for.
	tenant string
}

func (p *cloudProvider) KeyDestructionID(_ context.Context, attrs *types.KeyAttributes) (string, error) {
	p.tenant = attrs.TenantID
	if p.idErr != nil {
		return "", p.idErr
	}
	if p.deletes > 0 && p.id == "" {
		return "", backend.ErrKeyNotFound
	}
	return p.id, nil
}

func (p *cloudProvider) KeyDestroyed(_ context.Context, id string) (bool, error) {
	p.asked = append(p.asked, id)
	return p.destroyed, p.answerErr
}

func (p *cloudProvider) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	p.deletes++
	p.id = ""
	return p.deferredProvider.DeleteKey(ctx, attrs)
}

// A key in a backend that only schedules a deletion is deleted once the
// provider says so of the key that was recorded, and of no other.
func TestDeleteNonExportableCAKey_ProviderConfirms(t *testing.T) {
	const full, recorded = "ECDSA-P-256", "provider-key-1"
	ctx := context.Background()
	errDown := errors.New("provider down")
	for _, at := range []types.BackendType{types.BackendTypeAWSKMS, types.BackendTypeGCPKMS} {
		t.Run(string(at), func(t *testing.T) {
			identity := string(at)
			p := &cloudProvider{deferredProvider: deferredProvider{declaredProvider: declaredProvider{KeyProvider: softwareProvider(t)}, at: at}, id: recorded}
			svc, base := serviceOver(t, p)
			b, err := svc.inspectionView("acme", inspectionID, identity)
			require.NoError(t, err)
			spec, err := parseAlgorithm(full)
			require.NoError(t, err)
			_, err = svc.createKeyIn(ctx, b, "acme", inspectionID, spec, nil)
			require.NoError(t, err)
			remove := func(id string) error {
				return svc.DeleteNonExportableCAKey(ctx, "acme", inspectionID, identity, full, id)
			}

			// Nothing is scheduled while the key could not be asked for later.
			require.ErrorIs(t, remove(""), kms.ErrKeyDeletionDeferred)
			require.ErrorIs(t, remove("provider-key-0"), ErrOtherProviderKey)
			p.idErr = errDown
			require.ErrorIs(t, remove(recorded), errDown)
			_, err = svc.ProviderKeyID(ctx, "acme", inspectionID, identity, full)
			require.ErrorIs(t, err, errDown)
			p.idErr, p.answerErr = nil, errDown
			require.ErrorIs(t, remove(recorded), errDown)
			p.answerErr = nil
			assert.Zero(t, p.deletes)
			keys, err := base.ListKeys(ctx)
			require.NoError(t, err)
			require.Len(t, keys, 1)

			_, err = svc.ProviderKeyID(ctx, "acme", inspectionID, "other", full)
			require.ErrorIs(t, err, kms.ErrKeyBackendChanged)
			id, err := svc.ProviderKeyID(ctx, "acme", inspectionID, identity, full)
			require.NoError(t, err)
			assert.Equal(t, recorded, id)
			assert.Equal(t, "acme", p.tenant)

			// Scheduled: gone by name, not for good.
			for range 2 {
				require.ErrorIs(t, remove(recorded), kms.ErrKeyDeletionDeferred)
			}
			assert.Equal(t, 2, p.deletes)
			id, err = svc.ProviderKeyID(ctx, "acme", inspectionID, identity, full)
			require.NoError(t, err)
			assert.Empty(t, id, "the name leads to no key any more")
			p.answerErr = errDown
			require.ErrorIs(t, remove(recorded), errDown)
			p.answerErr, p.destroyed = nil, true
			require.ErrorIs(t, remove(""), kms.ErrKeyDeletionDeferred, "no ID was recorded")
			require.NoError(t, remove(recorded))
			for _, id := range p.asked {
				assert.Equal(t, recorded, id)
			}
		})
	}
}

// movingProvider deletes by its own ID, and the name of its key leads to
// another key once the first was checked.
type movingProvider struct {
	*cloudProvider
	deleted []string
	tenants []string
}

func (p *movingProvider) KeyDestroyed(ctx context.Context, id string) (bool, error) {
	p.id = "provider-key-2"
	return p.cloudProvider.KeyDestroyed(ctx, id)
}

func (p *movingProvider) DeleteKeyByID(_ context.Context, attrs *types.KeyAttributes, id string) error {
	p.deleted, p.tenants = append(p.deleted, id), append(p.tenants, attrs.TenantID)
	return nil
}

// The provider is told to delete the key that was checked, not the one the
// name leads to by then. That key is not in the way of the later calls, up to
// the one that finds the recorded key destroyed.
func TestDeleteNonExportableCAKey_DeletesTheKeyChecked(t *testing.T) {
	p := &movingProvider{cloudProvider: &cloudProvider{deferredProvider: deferredProvider{declaredProvider: declaredProvider{KeyProvider: softwareProvider(t)}, at: types.BackendTypeAWSKMS}, id: "provider-key-1"}}
	svc, _ := serviceOver(t, p)
	err := svc.DeleteNonExportableCAKey(context.Background(), "acme", inspectionID, "awskms", "ECDSA-P-256", "provider-key-1")
	require.ErrorIs(t, err, kms.ErrKeyDeletionDeferred)
	assert.Equal(t, []string{"provider-key-1"}, p.deleted)
	assert.Equal(t, []string{"acme"}, p.tenants)
	require.Equal(t, "provider-key-2", p.id, "the name leads to another key")

	remove := func(id string) error {
		return svc.DeleteNonExportableCAKey(context.Background(), "acme", inspectionID, "awskms", "ECDSA-P-256", id)
	}
	require.ErrorIs(t, remove("provider-key-1"), kms.ErrKeyDeletionDeferred, "still pending")
	p.answerErr = errors.New("provider down")
	require.ErrorIs(t, remove("provider-key-1"), p.answerErr)
	require.ErrorIs(t, remove(""), kms.ErrKeyDeletionDeferred, "no ID was recorded")
	assert.Len(t, p.deleted, 2, "nothing is deleted without an answer")
	p.answerErr, p.destroyed = nil, true
	require.NoError(t, remove("provider-key-1"))
	for _, ids := range [][]string{p.asked, p.deleted} {
		for _, id := range ids {
			assert.Equal(t, "provider-key-1", id)
		}
	}
	assert.Zero(t, p.deletes, "nothing is deleted by name")
}

// A provider that names no key gives nothing to ask for later.
func TestProviderKeyID_NoneGiven(t *testing.T) {
	ctx := context.Background()
	declared := declaredProvider{KeyProvider: softwareProvider(t)}
	svc, _ := serviceOver(t, &cloudProvider{deferredProvider: deferredProvider{declaredProvider: declared, at: types.BackendTypeAWSKMS}})
	_, err := svc.ProviderKeyID(ctx, "acme", inspectionID, "awskms", "")
	require.ErrorContains(t, err, "gave the key no ID")
	_, err = svc.ProviderKeyID(ctx, "acme", inspectionID, "awskms", "ECDSA-P999")
	require.ErrorIs(t, err, kms.ErrInvalidInput)

	// A backend that deletes at once, or cannot say, needs none.
	for identity, p := range map[string]types.KeyProvider{
		softwareIdentity:                 declared,
		string(types.BackendTypeAzureKV): deferredProvider{declaredProvider: declared, at: types.BackendTypeAzureKV},
	} {
		svc, _ := serviceOver(t, p)
		id, err := svc.ProviderKeyID(ctx, "acme", inspectionID, identity, "")
		require.NoError(t, err)
		assert.Empty(t, id)
	}
}

// curveDevice is a TPM that answers only which curves it has.
type curveDevice struct {
	pkgtpm2.TrustedPlatformModule
	curves []string
	err    error
}

func (d curveDevice) SupportedECCCurves() ([]string, error) { return d.curves, d.err }

// tpmLike keeps the blobs of its keys as the TPM 2.0 backend does, and loads a
// key before it deletes it: the private blob first, then the public one.
type tpmLike struct {
	declaredProvider
	device pkgtpm2.TrustedPlatformModule
	blobs  *store.BlobStore
	parent error
}

func (p *tpmLike) TPM() pkgtpm2.TrustedPlatformModule { return p.device }
func (p *tpmLike) KeyBackend() store.KeyBackend       { return p.blobs }

func (p *tpmLike) DeleteKey(_ context.Context, attrs *types.KeyAttributes) error {
	if p.parent != nil {
		return p.parent
	}
	keys, err := p.blobs.Tenant(attrs.TenantID)
	if err != nil {
		return err
	}
	for _, ext := range []types.FSExtension{store.FSEXT_PRIVATE_BLOB, store.FSEXT_PUBLIC_BLOB} {
		if _, err := keys.Get(attrs, ext); err != nil {
			return err
		}
	}
	return keys.Delete(attrs)
}

func newTPMLike(t *testing.T) *tpmLike {
	t.Helper()
	blobs, err := store.NewBackendBlobStore(slog.New(slog.DiscardHandler), storage.New())
	require.NoError(t, err)
	return &tpmLike{declaredProvider: declaredProvider{KeyProvider: softwareProvider(t)}, blobs: blobs}
}

// A TPM answers a second deletion with "blob not found". That says the key is
// gone only when neither of its blobs is left, and only of this key's blobs.
func TestDeleteNonExportableCAKey_TPMKeyAbsent(t *testing.T) {
	ctx := context.Background()
	p := newTPMLike(t)
	svc, _ := serviceOver(t, p)
	del := func() error {
		return svc.DeleteNonExportableCAKey(ctx, "acme", inspectionID, softwareIdentity, "ECDSA-P256", "")
	}
	attrs := &types.KeyAttributes{CN: KeyName("acme", inspectionID), TenantID: "acme"}
	keys, err := p.blobs.Tenant("acme")
	require.NoError(t, err)
	save := func(ext types.FSExtension) {
		t.Helper()
		require.NoError(t, keys.Save(attrs, []byte("blob"), ext, false))
	}

	require.NoError(t, del(), "a key that was never made")
	save(store.FSEXT_PRIVATE_BLOB)
	save(store.FSEXT_PUBLIC_BLOB)
	require.NoError(t, del())
	require.NoError(t, del(), "a key deleted before")

	save(store.FSEXT_PUBLIC_BLOB)
	require.ErrorIs(t, del(), store.ErrBlobNotFound, "the public blob is left")
	require.NoError(t, keys.Delete(attrs))
	save(store.FSEXT_PRIVATE_BLOB)
	require.ErrorIs(t, del(), store.ErrBlobNotFound, "the private blob is left")
	require.NoError(t, keys.Delete(attrs))

	_, p.parent = keys.Get(&types.KeyAttributes{CN: "parent", TenantID: "acme"}, store.FSEXT_PRIVATE_BLOB)
	require.ErrorIs(t, p.parent, store.ErrBlobNotFound)
	require.ErrorIs(t, del(), store.ErrBlobNotFound, "the blob missed is not the key's")
}

// A curve the TPM does not have is refused before a key is made, and a TPM
// that does not answer is not taken for one without it.
func TestNonExportableBackend_DeviceCurves(t *testing.T) {
	ctx := context.Background()
	errDevice := errors.New("device did not answer")
	p := newTPMLike(t)
	svc, _ := serviceOver(t, p)

	p.device = curveDevice{curves: []string{"NIST P-256", "BN P-256"}}
	for _, algorithm := range []string{"", "RSA-2048"} {
		_, _, err := svc.NonExportableBackend(ctx, "acme", algorithm)
		require.NoError(t, err, "algorithm %q", algorithm)
	}
	_, _, err := svc.NonExportableBackend(ctx, "acme", "ECDSA-P384")
	require.ErrorIs(t, err, kms.ErrInvalidInput)

	p.device = curveDevice{err: errDevice}
	_, _, err = svc.NonExportableBackend(ctx, "acme", "ECDSA-P384")
	require.ErrorIs(t, err, errDevice)
	require.NotErrorIs(t, err, kms.ErrInvalidInput)

	p.device = nil
	_, _, err = svc.NonExportableBackend(ctx, "acme", "ECDSA-P384")
	require.ErrorIs(t, err, ErrBackendUnavailable)
}

// tenantBoundTPM is a tpmLike that makes the keys of each tenant in a TPM of
// the tenant's own.
type tenantBoundTPM struct{ *tpmLike }

func (tenantBoundTPM) TenantBoundSealing() bool { return true }

// tenantTPMBackend offers the TPMs of its tenants beside the backend.
type tenantTPMBackend struct {
	xkms.Backend
	open func(tenantID string) (pkgtpm2.TrustedPlatformModule, func() error, error)
}

func (tenantTPMBackend) KeyOwner() string { return "here" }

func (b tenantTPMBackend) TenantTPM(_ context.Context, tenantID string) (pkgtpm2.TrustedPlatformModule, func() error, error) {
	return b.open(tenantID)
}

// The key of a tenant with a TPM of its own is made there, so that one's curves
// count, whichever the host's TPM has.
func TestNonExportableBackend_TenantTPMCurves(t *testing.T) {
	ctx := context.Background()
	errOpen, errClose, errCurves := errors.New("scope"), errors.New("close"), errors.New("curves")
	p256, p384 := []string{"NIST P-256"}, []string{"NIST P-384"}
	for name, tc := range map[string]struct {
		host     []string
		own      pkgtpm2.TrustedPlatformModule
		openErr  error
		closeErr error
		want     error
		released int
	}{
		"tenant's alone has the curve": {host: p256, own: curveDevice{curves: p384}, released: 1},
		"host's alone has the curve":   {host: p384, own: curveDevice{curves: p256}, want: kms.ErrInvalidInput, released: 1},
		"tenant's does not answer":     {host: p384, own: curveDevice{err: errCurves}, want: errCurves, released: 1},
		"tenant's cannot be opened":    {host: p384, openErr: errOpen, want: errOpen},
		"tenant's cannot be closed":    {host: p384, own: curveDevice{curves: p384}, closeErr: errClose, want: errClose, released: 1},
		"tenant's is not offered":      {host: p256},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTPMLike(t)
			p.device = curveDevice{curves: tc.host}
			_, base := serviceOver(t, tenantBoundTPM{p})
			released := 0
			svc := NewForBackend(tenantTPMBackend{Backend: base, open: func(tenantID string) (pkgtpm2.TrustedPlatformModule, func() error, error) {
				assert.Equal(t, "acme", tenantID)
				return tc.own, func() error { released++; return tc.closeErr }, tc.openErr
			}})
			_, full, err := svc.NonExportableBackend(ctx, "acme", "ECDSA-P384")
			assert.Equal(t, tc.released, released)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "ECDSA-P-384", full)
		})
	}

	p := newTPMLike(t)
	p.device = curveDevice{curves: p256}
	svc, _ := serviceOver(t, tenantBoundTPM{p})
	_, _, err := svc.NonExportableBackend(ctx, "acme", "ECDSA-P384")
	require.NoError(t, err, "the host's TPM does not answer for the tenant's")
}

// A key is found and named whatever the backend declares to generate today,
// with the identity of the backend it was read from, and from one view of it.
func TestHeldKey(t *testing.T) {
	ctx := context.Background()
	p := declaredProvider{KeyProvider: softwareProvider(t)}
	first, base := serviceOver(t, p)
	made := map[string]crypto.PublicKey{}
	for i, algorithm := range []string{"ECDSA-P-384", "RSA-3072", "Ed25519"} {
		signer, err := first.CreateNonExportableCAKey(ctx, "acme", fmt.Sprintf("%s%d", inspectionID, i), softwareIdentity, algorithm, nil)
		require.NoError(t, err)
		made[algorithm] = signer.Public()
	}
	_, today := serviceOver(t, limitedProvider{declaredProvider: p, declared: types.KeyAlgorithms{RSAKeySizes: []int{2048}}})
	_, other := serviceOver(t, declaredProvider{KeyProvider: softwareProvider(t)})
	views := 0
	svc := New(func() (xkms.Backend, error) {
		views++
		if views%2 == 0 {
			return other, nil
		}
		return ownedBackend{today, "here"}, nil
	})
	for i, algorithm := range []string{"ECDSA-P-384", "RSA-3072", "Ed25519"} {
		views = 0
		held, err := svc.HeldKey(ctx, "acme", fmt.Sprintf("%s%d", inspectionID, i))
		require.NoError(t, err)
		assert.Equal(t, softwareIdentity, held.Backend)
		assert.Equal(t, "software", held.Unplaced)
		assert.Equal(t, algorithm, held.Algorithm)
		assert.Equal(t, made[algorithm], held.Public)
		assert.Equal(t, 1, views, "the key and its backend come from one view")
	}

	_, err := NewForBackend(base).HeldKey(ctx, "globex", inspectionID+"0")
	require.ErrorIs(t, err, kms.ErrKeyNotFound, "another tenant's key")
	_, err = NewForBackend(base).HeldKey(ctx, "", inspectionID)
	require.ErrorIs(t, err, kms.ErrInvalidInput)
	_, err = New(nil).HeldKey(ctx, "acme", inspectionID)
	require.ErrorIs(t, err, ErrBackendUnavailable)
}

// Two servers may configure a backend alike and each have a device of its own
// behind it. A key made on the one is destroyed there and nowhere else: that
// the other does not find it says nothing.
func TestDeleteNonExportableCAKey_AnotherServersDevice(t *testing.T) {
	ctx := context.Background()
	for name, servers := range map[string][2]string{"named servers": {"node-1", "node-2"}, "servers without a name": {"", ""}} {
		t.Run(name, func(t *testing.T) {
			var on [2]*Service
			var devices [2]xkms.Backend
			for i, server := range servers {
				_, devices[i] = serviceOver(t, declaredProvider{KeyProvider: softwareProvider(t)})
				on[i] = serviceOn(server, devices[i])
			}
			recorded, algorithm, err := on[0].NonExportableBackend(ctx, "acme", "ECDSA-P256")
			require.NoError(t, err)
			_, err = on[0].CreateNonExportableCAKey(ctx, "acme", inspectionID, recorded, algorithm, nil)
			require.NoError(t, err)

			require.ErrorIs(t, on[1].DeleteNonExportableCAKey(ctx, "acme", inspectionID, recorded, algorithm, ""), kms.ErrKeyBackendChanged)
			held, err := on[0].HeldKey(ctx, "acme", inspectionID)
			require.NoError(t, err, "the key is still there")
			assert.Equal(t, recorded, held.Backend)
			require.NoError(t, on[0].DeleteNonExportableCAKey(ctx, "acme", inspectionID, recorded, algorithm, ""))
			keys, err := devices[0].ListKeys(ctx)
			require.NoError(t, err)
			assert.Empty(t, keys)
		})
	}
}

// A record that names no server is good for the one that holds the key.
func TestDeleteNonExportableCAKey_ServerNotRecorded(t *testing.T) {
	ctx := context.Background()
	svc, _ := serviceOver(t, declaredProvider{KeyProvider: softwareProvider(t)})
	_, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, "software", "ECDSA-P-256", nil)
	require.NoError(t, err)
	require.NoError(t, svc.DeleteNonExportableCAKey(ctx, "acme", inspectionID, "software", "ECDSA-P-256", ""))
	require.ErrorIs(t, svc.DeleteNonExportableCAKey(ctx, "acme", inspectionID, "software", "ECDSA-P-256", ""), kms.ErrKeyBackendChanged)
}

// failingProvider makes no key.
type failingProvider struct {
	declaredProvider
	err error
}

func (p failingProvider) GenerateKey(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, p.err
}

// A device that turns out not to make such a key is told from one that failed.
func TestCreateNonExportableCAKey_NotMadeByDevice(t *testing.T) {
	for name, tc := range map[string]struct {
		err     error
		lacking bool
	}{
		"algorithm":          {backend.ErrInvalidAlgorithm, true},
		"TPM algorithm":      {pkgtpm2.ErrAlgorithmNotSupported, true},
		"TPM curve":          {fmt.Errorf("create: %w", gotpm.TPMRCCurve), true},
		"TPM lists no curve": {fmt.Errorf("create: %w", pkgtpm2.ErrCurveNotSupported), true},
		"phone algorithm":    {phone.ErrUnsupportedAlgorithm, true},
		"device failed":      {errors.New("device did not answer"), false},
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := serviceOver(t, failingProvider{declaredProvider: declaredProvider{KeyProvider: softwareProvider(t)}, err: tc.err})
			_, err := svc.CreateNonExportableCAKey(context.Background(), "acme", inspectionID, softwareIdentity, "ECDSA-P384", nil)
			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, tc.lacking, errors.Is(err, kms.ErrInvalidInput))
		})
	}
}

// A request for a key whose time ran out is uncertain, unless the backend says
// that its device was not asked.
func TestCreateNonExportableCAKey_TimeRanOut(t *testing.T) {
	for _, ended := range []error{context.Canceled, context.DeadlineExceeded} {
		for err, want := range map[error]bool{ended: true, phone.NotSent(ended): false} {
			svc, _ := serviceOver(t, failingProvider{declaredProvider: declaredProvider{KeyProvider: softwareProvider(t)}, err: err})
			_, err := svc.CreateNonExportableCAKey(context.Background(), "acme", inspectionID, softwareIdentity, "ECDSA-P384", nil)
			require.ErrorIs(t, err, ended)
			var known interface{ OutcomeUnknown() bool }
			require.ErrorAs(t, err, &known)
			assert.Equal(t, want, known.OutcomeUnknown())
		}
	}
}

// A certificate stored under the key's name goes with the key.
func TestDeleteNonExportableCAKey_StoredCertificate(t *testing.T) {
	ctx := context.Background()
	svc, _ := serviceOver(t, declaredProvider{KeyProvider: softwareProvider(t)})
	signer, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, softwareIdentity, "", nil)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	b, err := svc.tenant("acme", inspectionID)
	require.NoError(t, err)
	name := KeyName("acme", inspectionID)
	require.NoError(t, b.SaveCert(ctx, name, cert))

	require.NoError(t, svc.DeleteNonExportableCAKey(ctx, "acme", inspectionID, softwareIdentity, "ECDSA-P256", ""))
	ok, err := b.CertExists(ctx, name)
	require.NoError(t, err)
	assert.False(t, ok)
}

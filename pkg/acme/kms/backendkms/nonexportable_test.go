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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/tenantca"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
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
	return NewForBackend(base), base
}

const inspectionID = kms.TenantInspectionCAIDPrefix + "1"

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
			signer, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, "")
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
			signer, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, "ECDSA-P384")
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

func TestCreateNonExportableCAKey_DefaultAndBadAlgorithm(t *testing.T) {
	ctx := context.Background()
	svc, base := serviceOver(t, declaredProvider{KeyProvider: softwareProvider(t)})
	_, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, "ECDSA-P999")
	require.ErrorIs(t, err, kms.ErrInvalidInput)
	keys, err := base.ListKeys(ctx)
	require.NoError(t, err)
	require.Empty(t, keys)

	signer, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, "")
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
	_, err := svc.CreateNonExportableCAKey(ctx, "acme", inspectionID, "")
	require.NoError(t, err)
	keys, err := svc.ListSigningKeys(ctx, "acme")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, kms.KeyPurposeTenantInspectionCA, keys[0].Purpose)
	assert.True(t, tenantca.IsKeyName(KeyName("acme", inspectionID)))
}

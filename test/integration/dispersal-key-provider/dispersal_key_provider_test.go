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

//go:build integration && pkcs11

// Package dispersalkeyprovider drives SPEC row dispersal-key-provider over a
// real PKCS#11 token from outside the provider's package: a key generated in
// the token is no manifest key without custody claims a verification
// established, which no caller can state and nothing in go-xkms computes yet.
// The wrapping and shredding of an accepted token key are tested in
// pkg/keyprovider/dispersal with the build tag pkcs11.
package dispersalkeyprovider

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/dispersal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// siliconToken stands in for a hardware token over SoftHSM: the custody the
// backend reads from the token object is kept, and only SoftHSM's "held in
// software" is read as a hardware token's "held in hardware".
type siliconToken struct{ *pkcs11.Backend }

func (s siliconToken) KeyCustody(ctx context.Context, attrs *types.KeyAttributes) (types.KeyCustodyReport, error) {
	r, err := s.Backend.KeyCustody(ctx, attrs)
	if r.StorageClass == types.StorageSoftware {
		r.StorageClass = types.StorageLocalHardware
	}
	return r, err
}

// token opens a fresh SoftHSM token through the PKCS#11 backend.
func token(t *testing.T, label string) *pkcs11.Backend {
	t.Helper()
	tok := softhsmtest.Provision(t, label)
	b, err := pkcs11.NewBackend(&pkcs11.Config{
		Library:     tok.Library,
		TokenLabel:  tok.Label,
		PIN:         secrettest.Literal(t, []byte(tok.UserPIN)),
		SOPIN:       secrettest.Literal(t, []byte(tok.SOPIN)),
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	})
	require.NoError(t, err)
	require.NoError(t, b.Login())
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	return b
}

// tokenKey generates a P-256 key in the token and returns its attributes and
// public half; the private half stays in the token.
func tokenKey(t *testing.T, b *pkcs11.Backend, cn string) (*types.KeyAttributes, *ecdh.PublicKey) {
	t.Helper()
	attrs := &types.KeyAttributes{
		CN:            cn,
		KeyType:       backend.KEY_TYPE_TLS,
		StoreType:     backend.STORE_PKCS11,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	_, err := b.GenerateECDSAWithCurve(attrs, elliptic.P256())
	require.NoError(t, err)
	der, err := b.GetPublicKeyBytes(attrs)
	require.NoError(t, err)
	parsed, err := x509.ParsePKIXPublicKey(der)
	require.NoError(t, err)
	pub, err := parsed.(*ecdsa.PublicKey).ECDH()
	require.NoError(t, err)
	return attrs, pub
}

// TestUnverifiedCustodyIsRefused: a token key whose backend reports it sealed
// in hardware is no manifest key by that report. A caller holds only empty
// custody claims, which prove nothing, so the key is refused and stays in the
// token.
func TestUnverifiedCustodyIsRefused(t *testing.T) {
	ctx := t.Context()
	b := token(t, "dispersal-unproven")
	ka := siliconToken{b}
	attrs, pub := tokenKey(t, b, "dispersal-unproven-p256")

	report, err := ka.KeyCustody(ctx, attrs)
	require.NoError(t, err)
	require.Equal(t, types.StorageLocalHardware, report.StorageClass)
	require.Equal(t, types.KeyNonExportable, report.Exportability)

	mk, err := dispersal.NewBackendManifestKey(ctx, ka, attrs, pub, dispersal.CustodyClaims{})
	require.ErrorIs(t, err, dispersal.ErrCustodyUnproven)
	require.Nil(t, mk)
	_, err = b.KeyCustody(ctx, attrs)
	require.NoError(t, err, "the refused key stays in the token")
}

// TestManifestKeyNeverLeavesBackend: the manifest key is a non-extractable
// token key and the provider holds no copy of it: a key the token holds in
// software, or one marked exportable, is refused as a manifest key.
func TestManifestKeyNeverLeavesBackend(t *testing.T) {
	ctx := t.Context()
	b := token(t, "dispersal-custody")
	attrs, pub := tokenKey(t, b, "dispersal-custody-p256")

	custody, err := b.KeyCustody(ctx, attrs)
	require.NoError(t, err)
	require.Equal(t, types.KeyNonExportable, custody.Exportability, "the token key is not extractable")

	_, err = dispersal.NewBackendManifestKey(ctx, b, attrs, pub, dispersal.CustodyClaims{})
	require.ErrorIs(t, err, dispersal.ErrNotHardwareBacked, "a software token is not a hardware backend")

	exportable := *attrs
	exportable.Exportable = true
	_, err = dispersal.NewBackendManifestKey(ctx, siliconToken{b}, &exportable, pub, dispersal.CustodyClaims{})
	require.ErrorIs(t, err, dispersal.ErrManifestKeyExportable)
}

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

package dispersal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSoftwareTokenRefused is the second finding of #3119: a PKCS#11
// backend reports itself hardware-backed for every module and a SoftHSM key
// carries the four sealing attributes, yet the key lives in software. The
// provider refuses it as not hardware-backed.
func TestSoftwareTokenRefused(t *testing.T) {
	tok := softhsmtest.Provision(t, "dispersal-softhsm")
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
	require.True(t, b.Capabilities().HardwareBacked, "the backend's capabilities do not tell SoftHSM apart")

	attrs := &types.KeyAttributes{
		CN:            "dispersal-softhsm-p256",
		KeyType:       backend.KEY_TYPE_TLS,
		StoreType:     backend.STORE_PKCS11,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	_, err = b.GenerateECDSAWithCurve(attrs, elliptic.P256())
	require.NoError(t, err)
	der, err := b.GetPublicKeyBytes(attrs)
	require.NoError(t, err)
	parsed, err := x509.ParsePKIXPublicKey(der)
	require.NoError(t, err)
	pub, err := parsed.(*ecdsa.PublicKey).ECDH()
	require.NoError(t, err)

	custody, err := b.KeyCustody(t.Context(), attrs)
	require.NoError(t, err)
	require.Equal(t, types.StorageSoftware, custody.StorageClass)
	require.Equal(t, types.KeyNonExportable, custody.Exportability)

	mk, err := NewBackendManifestKey(t.Context(), b, attrs, pub, measuredCustody(pub))
	require.ErrorIs(t, err, ErrNotHardwareBacked)
	require.Nil(t, mk)
}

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

//go:build tpm_simulator

package dispersal

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmblobtest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// siliconTPM stands in for a hardware TPM over the simulator: the custody
// the backend reads from the TPM object is kept, and only the simulator's
// "held in software" is read as the silicon's "held in hardware".
type siliconTPM struct{ *tpm2.Backend }

func (s siliconTPM) KeyCustody(ctx context.Context, attrs *types.KeyAttributes) (types.KeyCustodyReport, error) {
	r, err := s.Backend.KeyCustody(ctx, attrs)
	if r.StorageClass == types.StorageSoftware {
		r.StorageClass = types.StorageLocalHardware
	}
	return r, err
}

// TestTPMManifestReopens is the third finding of #3119: a TPM-backed
// manifest key reports its custody from the TPM object its ECDH and
// deletion use, so a manifest wrapped to it opens again through a manifest
// key and provider built anew over the same TPM key.
func TestTPMManifestReopens(t *testing.T) {
	b, err := tpm2.NewBackend(&tpm2.Config{UseSimulator: true, Keys: tpmblobtest.New(t)})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, b.Close()) })

	attrs := &types.KeyAttributes{
		CN:            "dispersal-tpm-p256",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	key, err := b.GenerateKey(t.Context(), attrs)
	require.NoError(t, err)
	signer, ok := key.(crypto.Signer)
	require.True(t, ok, "GenerateKey returned %T", key)
	pub, err := signer.Public().(*ecdsa.PublicKey).ECDH()
	require.NoError(t, err)

	// The simulator holds the key in software and is refused as is.
	_, err = NewBackendManifestKey(t.Context(), b, attrs, pub, measuredCustody(pub))
	require.ErrorIs(t, err, ErrNotHardwareBacked)

	// A TPM's report alone, without measured claims, is refused too.
	ka := siliconTPM{b}
	_, err = NewBackendManifestKey(t.Context(), ka, attrs, pub, CustodyClaims{})
	require.ErrorIs(t, err, ErrCustodyUnproven)

	mk, err := NewBackendManifestKey(t.Context(), ka, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	p, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	data := []byte("a manifest wrapped to a TPM key opens after a restart")
	m := disperse(t, p, objectIDTest, data)

	reopened, err := NewBackendManifestKey(t.Context(), ka, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	p2, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: reopened})
	require.NoError(t, err)
	got, err := reassemble(t.Context(), p2, m)
	require.NoError(t, err)
	require.Equal(t, data, got)

	require.NoError(t, p2.Shred(t.Context()))
	_, err = ka.KeyCustody(t.Context(), attrs)
	require.Error(t, err, "the shredded key is gone from the TPM")
}

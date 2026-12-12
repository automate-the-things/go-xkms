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

package xkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// lateMaterialSigner reports the public key that passed admission but signs
// with other material, as a TPM signer does when its key blobs are replaced
// between the public-key check and the sign.
type lateMaterialSigner struct {
	crypto.Signer
	pub crypto.PublicKey
}

func (s lateMaterialSigner) Public() crypto.PublicKey { return s.pub }

// replacedMaterialProvider hands out lateMaterialSigner once replaced is set.
type replacedMaterialProvider struct {
	types.KeyProvider
	replaced    atomic.Bool
	replacement crypto.Signer
}

func (p *replacedMaterialProvider) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	s, err := p.KeyProvider.Signer(ctx, attrs)
	if err != nil || !p.replaced.Load() {
		return s, err
	}
	return lateMaterialSigner{Signer: p.replacement, pub: s.Public()}, nil
}

func TestRepositorySigner_RefusesASignatureFromOtherMaterial(t *testing.T) {
	svc, _, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	replacement, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	factory, ok := GetBackendFactory(BackendSoftware)
	require.True(t, ok)
	inner, err := factory(map[string]interface{}{"key_dir": "memory"})
	require.NoError(t, err)
	provider := &replacedMaterialProvider{KeyProvider: inner, replacement: replacement}
	b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	svc.backends["software"] = b

	generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)
	signer, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)

	digest := make([]byte, 32)
	provider.replaced.Store(true)
	_, err = signer.Sign(rand.Reader, digest, crypto.SHA256)
	require.Error(t, err, "a signature from material other than the admitted public key is returned")
}

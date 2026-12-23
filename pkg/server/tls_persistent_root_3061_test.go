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

package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// handleCA answers a TLS certificate lookup as the TPM 2.0 backend does:
// attributes that name a persistent handle get the key at that handle, the
// CA's own, and others get the TLS server key.
type handleCA struct {
	mockTrustedCA
	root crypto.PrivateKey
}

func (h *handleCA) TLSCertificate(_ context.Context, attrs *types.KeyAttributes) (tls.Certificate, error) {
	cert := h.tlsCert
	if attrs.TPMAttributes != nil && attrs.TPMAttributes.PersistentHandle != 0 {
		cert.PrivateKey = h.root
	}
	return cert, nil
}

// TestBuildTLSConfig_CAKeyAtPersistentHandle: when the CA key is kept at a
// persistent TPM handle, the server certificate is paired with its own key
// and not with the key at the CA's handle, which would sign handshakes no
// client can verify (go-xkms#3061).
func TestBuildTLSConfig_CAKeyAtPersistentHandle(t *testing.T) {
	served, leaf := generateSelfSignedCert(t)
	root, _ := generateSelfSignedCert(t)

	s := newMinimalServer(t, &config.Config{
		TLS: config.TLSConfig{Enabled: true, ServerCN: "localhost"},
		CA: &ca.MultiIdentityCAConfig{Identity: []ca.Identity{{
			Keys: []*types.KeyConfig{{
				KeyAlgorithm:        types.AlgorithmECDSA,
				StoreType:           types.StoreTPM2,
				TPMPersistentHandle: 0x81000120,
			}},
		}}},
	})
	s.ca = &handleCA{
		mockTrustedCA: mockTrustedCA{initialized: true, tlsCert: served},
		root:          root.PrivateKey,
	}

	cfg, err := s.buildTLSConfig()
	require.NoError(t, err)
	require.Len(t, cfg.Certificates, 1)
	signer, ok := cfg.Certificates[0].PrivateKey.(crypto.Signer)
	require.True(t, ok)
	want, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, want.Equal(signer.Public()), "the served certificate must be signed for by its own key")
}

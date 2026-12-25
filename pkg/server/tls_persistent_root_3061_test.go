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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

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

// newP384ServerCert returns a self-signed P-384 server certificate with its key.
func newP384ServerCert(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// TestBuildTLSConfig_CAKeyAtPersistentHandle: when the CA key is kept at a
// persistent TPM handle, the server certificate is paired with its own key
// and not with the key at the CA's handle, which would sign handshakes no
// client can verify (go-xkms#3061). A P-256 certificate is served from the
// first lookup; a P-384 one, whose key an operator made, is served from the
// second, which starts from the attributes of the CA's key.
func TestBuildTLSConfig_CAKeyAtPersistentHandle(t *testing.T) {
	tests := []struct {
		name       string
		serverCert func(*testing.T) (tls.Certificate, *x509.Certificate)
	}{
		{name: "P-256 server certificate", serverCert: generateSelfSignedCert},
		{name: "P-384 server certificate", serverCert: newP384ServerCert},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			served, leaf := tt.serverCert(t)
			root, _ := tt.serverCert(t)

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
			assert.Equal(t, served.Certificate, cfg.Certificates[0].Certificate, "the server must present its own certificate")
			signer, ok := cfg.Certificates[0].PrivateKey.(crypto.Signer)
			require.True(t, ok)
			want, ok := leaf.PublicKey.(*ecdsa.PublicKey)
			require.True(t, ok)
			assert.True(t, want.Equal(signer.Public()), "the served certificate must be signed for by its own key")
			rootSigner, ok := root.PrivateKey.(crypto.Signer)
			require.True(t, ok)
			assert.False(t, want.Equal(rootSigner.Public()), "the CA key must differ from the server key")
		})
	}
}

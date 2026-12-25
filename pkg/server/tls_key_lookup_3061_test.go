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
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestEnsureTLSServerCert_FailedLoadWithoutAdoption requires a stored
// certificate that does not load to be replaced only when its key is proven
// gone. A key service that does not answer proves nothing (go-xkms#3061).
func TestEnsureTLSServerCert_FailedLoadWithoutAdoption(t *testing.T) {
	unreachable := errors.New("key service unreachable")
	for name, tc := range map[string]struct {
		custody         types.KeyCustodyMode
		adoptErr        error
		getErr, signErr error
		want            error // nil when the certificate is replaced
	}{
		"local custody, the certificate does not load": {
			custody: types.KeyCustodyModeLocal,
			want:    unreachable,
		},
		"key lookup unanswered": {
			custody:  types.KeyCustodyModeExternal,
			adoptErr: backendpkg.ErrNotSupported,
			getErr:   unreachable,
			want:     unreachable,
		},
		"public key unreadable": {
			custody:  types.KeyCustodyModeExternal,
			adoptErr: backendpkg.ErrNotSupported,
			getErr:   &xkms.ErrPublicKeyExtraction{Algorithm: "retrieved"},
			signErr:  unreachable,
			want:     unreachable,
		},
		"key destroyed": {
			custody:  types.KeyCustodyModeExternal,
			adoptErr: backendpkg.ErrNotSupported,
			getErr:   &xkms.ErrPublicKeyExtraction{Algorithm: "retrieved"},
			signErr:  backenderr.ErrKeyDestroyed,
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, issuer := newRemoteKeyServer(t)
			s.config.CA.Identity[0].Keys[0].Custody = tc.custody
			stored := storedCert3061(t, s, issuer.backend.key)
			issuer.stored = stored
			issuer.loadErr = unreachable
			issuer.backend.record = true
			issuer.backend.adoptErr = tc.adoptErr
			issuer.backend.getErr, issuer.backend.signErr = tc.getErr, tc.signErr

			err := s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
			if tc.want == nil {
				require.NoError(t, err)
				require.NotEqual(t, stored.Raw, issuer.stored.Raw, "a certificate without a key is replaced")
				return
			}
			var op *ErrTLSCertOp
			require.ErrorAs(t, err, &op)
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, stored.Raw, issuer.stored.Raw, "the CA keeps the certificate")
			require.Equal(t, stored.Raw, issuer.backend.cert.Raw, "the backend keeps the certificate")
		})
	}
}

// TestEnsureTLSServerCert_InconclusiveKeyLookup requires the start to end
// before a certificate is issued when the backend cannot say whether it has
// the TLS server key. A backend that does not support the lookup starts.
func TestEnsureTLSServerCert_InconclusiveKeyLookup(t *testing.T) {
	unreachable := errors.New("key service unreachable")
	for name, tc := range map[string]struct{ getErr, want error }{
		"unreachable":          {getErr: unreachable, want: unreachable},
		"lookup not supported": {getErr: backendpkg.ErrNotSupported},
	} {
		t.Run(name, func(t *testing.T) {
			s, issuer := newRemoteKeyServer(t)
			s.config.CA.Identity[0].Keys[0].Custody = types.KeyCustodyModeLocal
			issuer.backend.getErr = tc.getErr

			err := s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
			if tc.want == nil {
				require.NoError(t, err)
				require.NotNil(t, issuer.stored)
				return
			}
			var op *ErrTLSCertOp
			require.ErrorAs(t, err, &op)
			require.ErrorIs(t, err, tc.want)
			require.ErrorContains(t, err, `"test-cn"`)
			require.Nil(t, issuer.stored, "no certificate is issued")
		})
	}
}

// errWrongAlgorithm is AWS KMS's refusal of a signing algorithm the key does
// not have.
var errWrongAlgorithm = errors.New("the signing algorithm is incompatible with the key")

// kmsLikeCA finds the TLS server key by its name alone and signs with the
// algorithm of the attributes it was looked up by, as AWS KMS does.
type kmsLikeCA struct {
	mockTrustedCA
}

func (c *kmsLikeCA) TLSCertificate(_ context.Context, attrs *types.KeyAttributes) (tls.Certificate, error) {
	cert := c.tlsCert
	cert.PrivateKey = kmsLikeSigner{Signer: cert.PrivateKey.(crypto.Signer), algorithm: attrs.KeyAlgorithm}
	return cert, nil
}

type kmsLikeSigner struct {
	crypto.Signer
	algorithm x509.PublicKeyAlgorithm
}

func (k kmsLikeSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	_, isEC := k.Public().(*ecdsa.PublicKey)
	if isEC != (k.algorithm == x509.ECDSA) {
		return nil, errWrongAlgorithm
	}
	return k.Signer.Sign(random, digest, opts)
}

// TestBuildTLSConfig_RSACA requires a server under an RSA CA to complete a
// handshake with the ECDSA key its certificate is issued for, and with an
// RSA key an operator made for it under the same name (go-xkms#3061).
func TestBuildTLSConfig_RSACA(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for name, key := range map[string]crypto.Signer{
		"issued ECDSA key": newKey3061(t),
		"operator RSA key": rsaKey,
	} {
		t.Run(name, func(t *testing.T) {
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      pkix.Name{CommonName: "test-cn"},
				DNSNames:     []string{"test-cn"},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
			require.NoError(t, err)
			leaf, err := x509.ParseCertificate(der)
			require.NoError(t, err)

			s := newMinimalServer(t, &config.Config{
				TLS: config.TLSConfig{Enabled: true, ServerCN: "test-cn"},
				CA: &ca.MultiIdentityCAConfig{Identity: []ca.Identity{{
					Keys: []*types.KeyConfig{{
						KeyAlgorithm: types.AlgorithmRSA,
						StoreType:    types.StoreAWSKMS,
						RSAConfig:    &types.RSAConfig{KeySize: 2048},
					}},
				}}},
			})
			s.ctx = t.Context()
			s.ca = &kmsLikeCA{mockTrustedCA: mockTrustedCA{
				initialized: true,
				tlsCert:     tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf},
			}}
			cfg, err := s.buildTLSConfig()
			require.NoError(t, err)

			serverConn, clientConn := net.Pipe()
			served := make(chan error, 1)
			go func() {
				served <- errors.Join(tls.Server(serverConn, cfg).HandshakeContext(t.Context()), serverConn.Close())
			}()
			roots := x509.NewCertPool()
			roots.AddCert(leaf)
			clientErr := tls.Client(clientConn, &tls.Config{
				RootCAs: roots, ServerName: "test-cn", MinVersion: tls.VersionTLS13,
			}).HandshakeContext(t.Context())
			require.NoError(t, clientConn.Close())
			require.NoError(t, <-served)
			require.NoError(t, clientErr)
		})
	}
}

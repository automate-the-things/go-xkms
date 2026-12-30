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

package server

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"testing"

	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	clustercapkg "github.com/jeremyhahn/go-xkms/pkg/trust/clusterca"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// keyDeliveryInfo stands in for go-qrdb's canonical delivery context.
var keyDeliveryInfo = []byte("tenant=t1/database=d1/shard=1/replica=2/target=7")

// keyDeliveryNodeKey generates the Raft node key the way cluster ACME does
// (ECDSA P-256 signing key) on a software backend and returns it with the
// TLS certificate that carries its signer.
func keyDeliveryNodeKey(t *testing.T) (*clustercapkg.NodeKey, *tls.Certificate, *ecdsa.PublicKey) {
	t.Helper()
	kp, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	attrs := &types.KeyAttributes{
		CN:            "raft-node-7",
		StoreType:     types.ParseStoreType(string(kp.Type())),
		KeyType:       types.KeyTypeSigning,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	_, err = kp.GenerateKey(t.Context(), attrs)
	require.NoError(t, err)
	signer, err := kp.Signer(t.Context(), attrs)
	require.NoError(t, err)
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	return &clustercapkg.NodeKey{Provider: kp, Attributes: attrs}, &tls.Certificate{PrivateKey: signer}, pub
}

// sealKeyDelivery seals pt as a go-qrdb peer does: DHKEM(P-256),
// HKDF-SHA256, AES-256-GCM, to the recipient's certificate key.
func sealKeyDelivery(t *testing.T, to *ecdh.PublicKey, pt []byte) []byte {
	t.Helper()
	pk, err := hpke.NewDHKEMPublicKey(to)
	require.NoError(t, err)
	ct, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), keyDeliveryInfo, pt)
	require.NoError(t, err)
	return ct
}

// A payload a peer seals to the node's Raft certificate key opens through
// the decrypter, whose key agreement runs in the node key's backend.
func TestQRDBKeyDelivery_OpensPayloadSealedToRaftCertificateKey(t *testing.T) {
	s := clusterRuntimeTestServer(t)
	nodeKey, cert, pub := keyDeliveryNodeKey(t)
	s.raftNodeKey = nodeKey

	dec, err := s.qrdbKeyDeliveryDecrypter(t.Context(), &qrdbnode.RaftMTLSConfig{Certificate: cert})
	require.NoError(t, err)
	require.NotNil(t, dec, "a backend node key yields a decrypter")

	dhPub, err := pub.ECDH()
	require.NoError(t, err)
	tenantKey := []byte("tenant barrier root key, 32 byte")
	got, err := hpke.Open(dec, hpke.HKDFSHA256(), hpke.AES256GCM(), keyDeliveryInfo, sealKeyDelivery(t, dhPub, tenantKey))
	require.NoError(t, err)
	assert.Equal(t, tenantKey, got)
}

// A payload sealed to another node's key is refused.
func TestQRDBKeyDelivery_RefusesPayloadForAnotherKey(t *testing.T) {
	s := clusterRuntimeTestServer(t)
	nodeKey, cert, _ := keyDeliveryNodeKey(t)
	s.raftNodeKey = nodeKey

	dec, err := s.qrdbKeyDeliveryDecrypter(t.Context(), &qrdbnode.RaftMTLSConfig{Certificate: cert})
	require.NoError(t, err)
	require.NotNil(t, dec)

	other, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, err = hpke.Open(dec, hpke.HKDFSHA256(), hpke.AES256GCM(), keyDeliveryInfo,
		sealKeyDelivery(t, other.PublicKey(), []byte("another node's tenant key")))
	require.Error(t, err)
}

// A standalone node (no Raft mTLS), operator PEM files (no Certificate) and
// a node without a backend node key (IDevID) get no decrypter: go-qrdb keeps
// its own behavior.
func TestQRDBKeyDelivery_NoBackendNodeKeyPassesNoDecrypter(t *testing.T) {
	s := clusterRuntimeTestServer(t)
	nodeKey, cert, _ := keyDeliveryNodeKey(t)

	dec, err := s.qrdbKeyDeliveryDecrypter(t.Context(), &qrdbnode.RaftMTLSConfig{Certificate: cert})
	require.NoError(t, err)
	assert.Nil(t, dec, "no node key (IDevID)")

	s.raftNodeKey = nodeKey
	dec, err = s.qrdbKeyDeliveryDecrypter(t.Context(), nil)
	require.NoError(t, err)
	assert.Nil(t, dec, "standalone node")

	dec, err = s.qrdbKeyDeliveryDecrypter(t.Context(), &qrdbnode.RaftMTLSConfig{Cert: []byte("pem"), Key: []byte("pem")})
	require.NoError(t, err)
	assert.Nil(t, dec, "operator PEM files")
}

// noAgreementProvider hides the backend's key agreement, as a backend that
// only signs would.
type noAgreementProvider struct{ types.KeyProvider }

// A node key whose backend runs no key agreement, or a certificate key that
// is not the P-256 key peers seal to, yields no decrypter and no boot error:
// no software key is derived in its place.
func TestQRDBKeyDelivery_KeyWithoutAgreementPassesNoDecrypter(t *testing.T) {
	s := clusterRuntimeTestServer(t)
	nodeKey, cert, pub := keyDeliveryNodeKey(t)
	s.raftNodeKey = &clustercapkg.NodeKey{Provider: noAgreementProvider{nodeKey.Provider}, Attributes: nodeKey.Attributes}

	dec, err := s.qrdbKeyDeliveryDecrypter(t.Context(), &qrdbnode.RaftMTLSConfig{Certificate: cert})
	require.NoError(t, err)
	assert.Nil(t, dec)

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, err = newQRDBKeyDeliveryDecrypter(t.Context(), nodeKey, &p384.PublicKey)
	require.ErrorIs(t, err, errKeyDeliveryKeyType)

	_, err = newQRDBKeyDeliveryDecrypter(t.Context(), s.raftNodeKey, pub)
	require.ErrorIs(t, err, errKeyDeliveryNoAgreement)
}

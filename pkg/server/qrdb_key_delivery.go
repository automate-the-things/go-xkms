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
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/tls"
	"errors"
	"fmt"

	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"

	clustercapkg "github.com/jeremyhahn/go-xkms/pkg/trust/clusterca"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// p256SharedSecretLen is the length of a P-256 ECDH shared secret (the
// X coordinate), which DHKEM(P-256) feeds to its own HKDF.
const p256SharedSecretLen = 32

var (
	// errKeyDeliveryKeyType: go-qrdb peers seal deliveries with
	// DHKEM(P-256), so only an ECDSA P-256 certificate key can open them.
	errKeyDeliveryKeyType = errors.New("key delivery: the Raft certificate key is not an ECDSA P-256 key")

	// errKeyDeliveryNoAgreement: the node key's backend runs no key agreement.
	errKeyDeliveryNoAgreement = errors.New("key delivery: the Raft node key backend runs no ECDH key agreement")

	// errKeyDeliveryPeerCurve: a sender key on another curve than the node key.
	errKeyDeliveryPeerCurve = errors.New("key delivery: sender key is not on the node key's curve")
)

// backendKeyExchanger is an ecdh.KeyExchanger whose private half stays in a
// key backend (software, TPM, PKCS#11): ECDH runs there as raw key agreement
// (KDFAlgorithmRaw), so the private key never enters this process.
type backendKeyExchanger struct {
	ctx   context.Context
	ka    types.KeyAgreementProvider
	attrs *types.KeyAttributes
	pub   *ecdh.PublicKey
}

// PublicKey returns the node key's public half.
func (k *backendKeyExchanger) PublicKey() *ecdh.PublicKey { return k.pub }

// Curve returns the node key's curve.
func (k *backendKeyExchanger) Curve() ecdh.Curve { return k.pub.Curve() }

// ECDH returns the raw shared secret with peer, computed by the backend.
func (k *backendKeyExchanger) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	if peer == nil || peer.Curve() != k.pub.Curve() {
		return nil, errKeyDeliveryPeerCurve
	}
	return k.ka.DeriveKeyECDH(k.ctx, k.attrs, peer.Bytes(), &types.KDFParams{
		Algorithm: types.KDFAlgorithmRaw,
		KeyLength: p256SharedSecretLen,
	})
}

// newQRDBKeyDeliveryDecrypter builds the HPKE decrypter go-qrdb opens
// delivered tenant keys with, over the backend key nodeKey names. pub is the
// public key of the Raft certificate: peers seal to it, so it must be the
// public half of nodeKey. The key agreement is probed once here, so a key
// its backend will not run ECDH on (a TPM signing-only key) fails at boot,
// not at the first delivery.
func newQRDBKeyDeliveryDecrypter(ctx context.Context, nodeKey *clustercapkg.NodeKey, pub crypto.PublicKey) (hpke.PrivateKey, error) {
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return nil, errKeyDeliveryKeyType
	}
	dhPub, err := ecPub.ECDH()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errKeyDeliveryKeyType, err)
	}
	ka, ok := nodeKey.Provider.(types.KeyAgreementProvider)
	if !ok {
		return nil, errKeyDeliveryNoAgreement
	}
	kx := &backendKeyExchanger{ctx: ctx, ka: ka, attrs: nodeKey.Attributes, pub: dhPub}
	if _, err := kx.ECDH(dhPub); err != nil {
		return nil, fmt.Errorf("%w: %w", errKeyDeliveryNoAgreement, err)
	}
	return hpke.NewDHKEMPrivateKey(kx)
}

// raftCertificatePublicKey returns the public key a Raft certificate
// certifies: the parsed leaf's when present, else the signer's.
func raftCertificatePublicKey(cert *tls.Certificate) crypto.PublicKey {
	if cert.Leaf != nil {
		return cert.Leaf.PublicKey
	}
	if signer, ok := cert.PrivateKey.(crypto.Signer); ok {
		return signer.Public()
	}
	return nil
}

// qrdbKeyDeliveryDecrypter is the embeddednode KeyDeliveryResolver: it gives
// go-qrdb a decrypter whose key agreement runs in the backend that holds the
// Raft node key (go-xkms#2083). It returns no decrypter, and go-qrdb keeps
// its own, when the Raft mTLS came from operator PEM files (go-qrdb derives
// the decrypter from the PEM key) or when this node has no backend node key
// (the signing-only IDevID key). A node key that cannot run key agreement is
// logged and left to go-qrdb, which then turns the cluster key plane off
// with its own warning: no software key is derived in its place.
func (s *Server) qrdbKeyDeliveryDecrypter(ctx context.Context, mtls *qrdbnode.RaftMTLSConfig) (hpke.PrivateKey, error) {
	if mtls == nil || mtls.Certificate == nil || s.raftNodeKey == nil {
		return nil, nil
	}
	dec, err := newQRDBKeyDeliveryDecrypter(ctx, s.raftNodeKey, raftCertificatePublicKey(mtls.Certificate))
	if err != nil {
		s.logger.Warn("key delivery: the Raft node key cannot open delivered tenant keys", "error", err)
		return nil, nil
	}
	return dec, nil
}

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

// Package tlog is the transparency log go-xkms keeps as a CA service, on
// go-qrdb's verifiable-log type (pkg/vlog). It holds no log, tree or proof
// code: go-qrdb keeps the log; this package supplies what only the CA has,
// starting with the key that signs the log's heads.
package tlog

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// keyRefPrefix starts every key reference this provider records: the
// SHA-256 of the CA key's SubjectPublicKeyInfo follows it in hex.
const keyRefPrefix = "ca-spki-sha256:"

// CA is the issuing CA a log's heads are signed by: the CA identity's
// crypto.Signer and the certificate that certifies its key. ca.TrustedCA
// satisfies it, and so does go-qrdb's cakey.Provider shape the cluster CA
// exposes. The private key is used only through the Signer; no key bytes
// are read.
type CA interface {
	Signer(ctx context.Context) (crypto.Signer, error)
	CACertificate() (*x509.Certificate, error)
}

// CAResolver returns the CA that signs a log's heads, resolved on each use
// so a CA bound after the node starts, or a rotated CA key, is picked up. A
// nil CA with a nil error means none is bound yet.
type CAResolver func(ctx context.Context) (CA, error)

// CAUnboundError is returned while no CA is bound: the node is built before
// the CA, whose stores live in it.
type CAUnboundError struct{}

func (e *CAUnboundError) Error() string {
	return "tlog: no CA is bound to sign log heads yet"
}

// UnsupportedKeyError is returned when the CA's key cannot sign a head of
// the requested type. go-qrdb accepts Ed25519 and ECDSA P-256 heads only.
type UnsupportedKeyError struct {
	// CA is the subject common name of the CA whose key was asked.
	CA string
	// Key names the CA key's algorithm, e.g. "RSA-2048" or "ECDSA P-384".
	Key string
	// Requested is the signature type the log asked for.
	Requested qrdbsdk.HeadSignatureType
}

func (e *UnsupportedKeyError) Error() string {
	return fmt.Sprintf("tlog: the key of CA %q is %s, which cannot sign a %s log head (go-qrdb accepts %s and %s)",
		e.CA, e.Key, e.Requested, qrdbsdk.HeadSignatureEd25519, qrdbsdk.HeadSignatureECDSAP256SHA256)
}

// KeyRefMismatchError is returned when a log asks for a key that is no
// longer the CA's key: the CA key was rotated, and the log must rotate its
// head key to the new CA key before it signs again.
type KeyRefMismatchError struct {
	CA      string
	Want    string
	Current string
}

func (e *KeyRefMismatchError) Error() string {
	return fmt.Sprintf("tlog: log key %s is not the current key of CA %q (%s): rotate the log key",
		e.Want, e.CA, e.Current)
}

// HeadSignerProvider is go-qrdb's qrdbsdk.HeadSignerProvider over the CA key:
// passed to the node with node.WithHeadSignerProvider, every head the node
// signs is signed by the CA's crypto.Signer. CreateKey makes no key; it
// records the CA's public key, referenced by its SPKI hash, as the log's key
// at the requested version, so the log key's versions follow the CA key's.
type HeadSignerProvider struct {
	resolve CAResolver
}

var _ qrdbsdk.HeadSignerProvider = (*HeadSignerProvider)(nil)

// NewHeadSignerProvider returns the provider signing with the CA resolve
// returns.
func NewHeadSignerProvider(resolve CAResolver) *HeadSignerProvider {
	return &HeadSignerProvider{resolve: resolve}
}

// CreateKey records the CA key as the log's key at req.Version. It refuses a
// CA key that cannot sign heads of req.Type. No key record is returned: the
// CA key never leaves the CA.
func (p *HeadSignerProvider) CreateKey(ctx context.Context, req qrdbsdk.HeadSignerCreateKeyRequest) (qrdbsdk.HeadSignerCreatedKey, error) {
	signer, cert, err := p.caKey(ctx)
	if err != nil {
		return qrdbsdk.HeadSignerCreatedKey{}, err
	}
	if _, err := signatureType(cert, signer.Public(), req.Type); err != nil {
		return qrdbsdk.HeadSignerCreatedKey{}, err
	}
	ref, err := keyRef(signer.Public())
	if err != nil {
		return qrdbsdk.HeadSignerCreatedKey{}, err
	}
	return qrdbsdk.HeadSignerCreatedKey{Ref: ref, Public: signer.Public()}, nil
}

// HeadSigner returns the signer over the CA key req.KeyRef names. It refuses
// when the CA's current key is not that key.
func (p *HeadSignerProvider) HeadSigner(ctx context.Context, req qrdbsdk.HeadSignerRequest) (qrdbsdk.HeadSigner, error) {
	signer, cert, err := p.caKey(ctx)
	if err != nil {
		return nil, err
	}
	ref, err := keyRef(signer.Public())
	if err != nil {
		return nil, err
	}
	if ref != req.KeyRef {
		return nil, &KeyRefMismatchError{CA: cert.Subject.CommonName, Want: req.KeyRef, Current: ref}
	}
	typ, err := signatureType(cert, signer.Public(), "")
	if err != nil {
		return nil, err
	}
	name := keyName(req)
	hash, err := qrdbsdk.HeadKeyHash(name, signer.Public())
	if err != nil {
		return nil, fmt.Errorf("tlog: key hash of CA %q: %w", cert.Subject.CommonName, err)
	}
	return &HeadSigner{name: name, hash: hash, version: req.KeyVersion, typ: typ, signer: signer}, nil
}

// caKey resolves the CA's signer and certificate and checks the certificate
// certifies the signer's key.
func (p *HeadSignerProvider) caKey(ctx context.Context) (crypto.Signer, *x509.Certificate, error) {
	if p == nil || p.resolve == nil {
		return nil, nil, &CAUnboundError{}
	}
	ca, err := p.resolve(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("tlog: resolve CA: %w", err)
	}
	if ca == nil {
		return nil, nil, &CAUnboundError{}
	}
	signer, err := ca.Signer(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("tlog: CA signer: %w", err)
	}
	cert, err := ca.CACertificate()
	if err != nil {
		return nil, nil, fmt.Errorf("tlog: CA certificate: %w", err)
	}
	if signer == nil || cert == nil {
		return nil, nil, &CAUnboundError{}
	}
	if !publicKeysEqual(signer.Public(), cert.PublicKey) {
		return nil, nil, fmt.Errorf("tlog: the signer of CA %q does not hold the key its certificate certifies",
			cert.Subject.CommonName)
	}
	return signer, cert, nil
}

// HeadSigner is a qrdbsdk.HeadSigner over the CA's crypto.Signer.
type HeadSigner struct {
	name    string
	hash    uint32
	version uint32
	typ     qrdbsdk.HeadSignatureType
	signer  crypto.Signer
}

var _ qrdbsdk.HeadSigner = (*HeadSigner)(nil)

// Name is the key name the checkpoint's signature line carries.
func (s *HeadSigner) Name() string { return s.name }

// KeyHash is the signed-note key ID of the CA key under Name.
func (s *HeadSigner) KeyHash() uint32 { return s.hash }

// KeyVersion is the log key version this CA key is recorded at.
func (s *HeadSigner) KeyVersion() uint32 { return s.version }

// SignatureType is the type of the signatures Sign returns.
func (s *HeadSigner) SignatureType() qrdbsdk.HeadSignatureType { return s.typ }

// Public is the CA's public key.
func (s *HeadSigner) Public() crypto.PublicKey { return s.signer.Public() }

// Sign signs the checkpoint body msg with the CA key: Ed25519 over msg, or
// ASN.1 DER ECDSA over its SHA-256 digest.
func (s *HeadSigner) Sign(_ context.Context, msg []byte) ([]byte, error) {
	var (
		sig []byte
		err error
	)
	switch s.typ {
	case qrdbsdk.HeadSignatureEd25519:
		sig, err = s.signer.Sign(rand.Reader, msg, crypto.Hash(0))
	case qrdbsdk.HeadSignatureECDSAP256SHA256:
		digest := sha256.Sum256(msg)
		sig, err = s.signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	default:
		return nil, fmt.Errorf("tlog: signature type %q", s.typ)
	}
	if err != nil {
		return nil, fmt.Errorf("tlog: sign log head: %w", err)
	}
	return sig, nil
}

// signatureType is the head signature type the CA key signs. A non-empty
// want must match it.
func signatureType(cert *x509.Certificate, pub crypto.PublicKey, want qrdbsdk.HeadSignatureType) (qrdbsdk.HeadSignatureType, error) {
	var got qrdbsdk.HeadSignatureType
	switch k := pub.(type) {
	case ed25519.PublicKey:
		got = qrdbsdk.HeadSignatureEd25519
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			got = qrdbsdk.HeadSignatureECDSAP256SHA256
		}
	}
	if got == "" || (want != "" && got != want) {
		if want == "" {
			want = got
		}
		return "", &UnsupportedKeyError{CA: cert.Subject.CommonName, Key: keyAlgorithm(pub), Requested: want}
	}
	return got, nil
}

// keyAlgorithm names a public key's algorithm for an error.
func keyAlgorithm(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return "Ed25519"
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	default:
		return fmt.Sprintf("%T", pub)
	}
}

// keyRef is the reference recorded for the CA key: the SHA-256 of its
// SubjectPublicKeyInfo.
func keyRef(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("tlog: encode CA public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return keyRefPrefix + hex.EncodeToString(sum[:]), nil
}

// keyName is the signed-note key name of a log's head key: the log's
// tenant, database and log names, which go-qrdb restricts to characters a
// key name allows.
func keyName(req qrdbsdk.HeadSignerRequest) string {
	parts := make([]string, 0, 3)
	for _, s := range []string{req.TenantID, req.Database, req.Log} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "/")
}

// publicKeysEqual compares two public keys by their PKIX encoding.
func publicKeysEqual(a, b crypto.PublicKey) bool {
	da, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false
	}
	db, err := x509.MarshalPKIXPublicKey(b)
	if err != nil {
		return false
	}
	return bytes.Equal(da, db)
}

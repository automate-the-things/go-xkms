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

package dsse

import (
	"crypto"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// SignOptions says how a Signer signs.
type SignOptions struct {
	// Algorithm is the signature algorithm. It is required: this package
	// has no default.
	Algorithm cryptoagility.Name

	// KeyID names the key and its version in each signature. It may be
	// empty where the key is found another way.
	KeyID string

	// Use is what the document is, for the policies. It is required.
	Use cryptoagility.Use

	// Operator and Tenant are the crypto policies in force; a nil one
	// limits nothing.
	Operator, Tenant *cryptoagility.Policy
}

// Signer signs envelopes with one key handle and one algorithm.
type Signer struct {
	handle    crypto.Signer
	publicKey crypto.PublicKey
	name      cryptoagility.Name
	algorithm algorithm
	keyID     string
}

// NewSigner returns a Signer of handle's key. It does not use the key. An
// algorithm the key or its backend does not sign with is ErrAlgorithm, one
// outside a policy cryptoagility.ErrNoAllowedAlgorithm.
func NewSigner(handle crypto.Signer, opts SignOptions) (*Signer, error) {
	if isNil(handle) {
		return nil, &errs.Detail{Err: ErrUnsupportedKey, Detail: "no signer"}
	}
	publicKey, err := standardKey(handle.Public())
	if err != nil {
		return nil, err
	}
	alg, err := algorithmFor(opts.Algorithm, publicKey)
	if err != nil {
		return nil, err
	}
	if !backendSigns(handle, alg) {
		return nil, &errs.Detail{Err: ErrAlgorithm, Detail: "the key's backend does not sign " + string(opts.Algorithm)}
	}
	if err := permit(opts.Use, opts.Algorithm, publicKey, time.Time{}, opts.Operator, opts.Tenant); err != nil {
		return nil, err
	}
	return &Signer{handle: handle, publicKey: publicKey, name: opts.Algorithm, algorithm: alg, keyID: opts.KeyID}, nil
}

// isNil reports a handle that is nil, or that holds the nil value of its
// type, such as a nil *ecdsa.PrivateKey: its methods may panic.
func isNil(handle crypto.Signer) bool {
	if handle == nil {
		return true
	}
	switch value := reflect.ValueOf(handle); value.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return value.IsNil()
	}
	return false
}

// backendSigns is false for a handle that says its backend fixes another
// padding or another hash than alg's: SignsPSSWith says it for RSA-PSS, and
// SignsPKCS1v15 and SignsPKCS1v15With for PKCS#1 v1.5. A handle that says
// nothing, and one that fixes RSA-PSS but has no SignsPSSWith, is found out
// by Sign, which checks what it returns.
func backendSigns(handle crypto.Signer, alg algorithm) bool {
	if alg.key != types.AlgorithmRSA {
		return true
	}
	if alg.pss {
		if p, ok := handle.(interface{ SignsPSSWith(crypto.Hash) bool }); ok {
			return p.SignsPSSWith(alg.hash)
		}
		return !fixesPKCS1v15(handle)
	}
	if p, ok := handle.(interface{ SignsPKCS1v15() bool }); ok && !p.SignsPKCS1v15() {
		return false
	}
	if p, ok := handle.(interface{ SignsPKCS1v15With(crypto.Hash) bool }); ok && !p.SignsPKCS1v15With(alg.hash) {
		return false
	}
	return true
}

// fixesPKCS1v15 reports a handle that signs PKCS#1 v1.5 with some hashes and
// not with others: its key's one scheme is fixed, so it signs no RSA-PSS.
func fixesPKCS1v15(handle crypto.Signer) bool {
	padding, ok := handle.(interface{ SignsPKCS1v15() bool })
	if !ok || !padding.SignsPKCS1v15() {
		return false
	}
	hashes, ok := handle.(interface{ SignsPKCS1v15With(crypto.Hash) bool })
	return ok && (!hashes.SignsPKCS1v15With(crypto.SHA256) ||
		!hashes.SignsPKCS1v15With(crypto.SHA384) || !hashes.SignsPKCS1v15With(crypto.SHA512))
}

// SignStatement signs a copy of statement that names the Signer's algorithm.
func (s *Signer) SignStatement(statement Statement) (*Envelope, error) {
	statement.SignatureAlgorithm = s.name
	payload, err := json.Marshal(statement)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrInvalidStatement, Cause: err}
	}
	return s.Sign(PayloadTypeInToto, payload)
}

// Sign signs payload, a JSON object whose top-level member
// signatureAlgorithm names the Signer's algorithm; any other payload is
// ErrAlgorithm and does not use the key. A signature that does not verify,
// as one of a backend that fixes another padding, is ErrSigningFailed.
func (s *Signer) Sign(payloadType string, payload []byte) (*Envelope, error) {
	name, _, err := namedAlgorithm(payload)
	if err != nil {
		return nil, err
	}
	if name != s.name {
		return nil, &errs.Detail{Err: ErrAlgorithm, Detail: "payload names " + strconv.Quote(string(name)) + ", the signer signs " + string(s.name)}
	}
	digest := s.algorithm.digest(PAE(payloadType, payload))
	signature, err := s.handle.Sign(rand.Reader, digest, s.algorithm.signerOpts())
	if err != nil {
		return nil, &errs.Joined{Lead: ErrSigningFailed, Cause: err}
	}
	if err := s.algorithm.verify(s.publicKey, digest, signature); err != nil {
		return nil, &errs.Joined{Lead: ErrSigningFailed, Detail: "the signature is not " + string(s.name), Cause: err}
	}
	return &Envelope{
		PayloadType: payloadType,
		Payload:     payload,
		Signatures:  []Signature{{KeyID: s.keyID, Sig: signature}},
	}, nil
}

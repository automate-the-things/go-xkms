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

package image

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/encoding/jwk"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	// statementTypeV01 is the in-toto statement type cosign writes; it is
	// accepted when verifying.
	statementTypeV01 = "https://in-toto.io/Statement/v0.1"

	// PredicateTypeCosign is cosign's custom predicate type, the type
	// cosign verify-attestation checks when given no --type.
	PredicateTypeCosign = "https://cosign.sigstore.dev/attestation/v1"
)

// cosignPredicate is cosign's custom predicate, which wraps arbitrary data.
type cosignPredicate struct {
	Data      string `json:"Data"`
	Timestamp string `json:"Timestamp"`
}

// envelopeAlgorithm returns the algorithm an envelope by publicKey is signed
// with when nothing says another: PKCS#1 v1.5 over SHA-256 for RSA, which is
// also cosign's and that of every envelope made before the statement named
// its algorithm (a new one takes signingAlgorithms'), and for ECDSA the digest
// that matches the curve, cosign's per-curve default (SHA-256 for P-256,
// SHA-384 for P-384, SHA-512 for P-521), so a strict backend such as Azure
// Key Vault (ES384 for P-384) signs it.
func envelopeAlgorithm(publicKey crypto.PublicKey) (cryptoagility.Name, error) {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		return cryptoagility.Name(types.SigSHA256WithRSA), nil
	case *ecdsa.PublicKey:
		switch key.Curve {
		case elliptic.P224(), elliptic.P256():
			// P-224 has always been signed and verified over SHA-256.
			return cryptoagility.Name(types.SigECDSAWithSHA256), nil
		case elliptic.P384():
			return cryptoagility.Name(types.SigECDSAWithSHA384), nil
		case elliptic.P521():
			return cryptoagility.Name(types.SigECDSAWithSHA512), nil
		}
		name := "ecdsa: unknown curve"
		if key.Curve != nil {
			name = "ecdsa " + key.Curve.Params().Name
		}
		return "", &errs.Detail{Err: ErrUnsupportedKey, Detail: name}
	case ed25519.PublicKey:
		return cryptoagility.Name(types.SigEd25519), nil
	}
	return "", &errs.Detail{Err: ErrUnsupportedKey, Detail: fmt.Sprintf("%T", publicKey)}
}

// signingAlgorithms returns the algorithms a new envelope by publicKey may be
// signed with, the preferred one first: envelopeAlgorithm's, and for RSA then
// the longer digests and RSA-PSS, which cosign does not verify.
func signingAlgorithms(publicKey crypto.PublicKey) ([]cryptoagility.Name, error) {
	name, err := envelopeAlgorithm(publicKey)
	if err != nil {
		return nil, err
	}
	names := []cryptoagility.Name{name}
	if _, ok := publicKey.(*rsa.PublicKey); ok {
		names = append(names,
			cryptoagility.Name(types.SigSHA384WithRSA),
			cryptoagility.Name(types.SigSHA512WithRSA),
			cryptoagility.Name(types.SigSHA256WithRSAPSS),
			cryptoagility.Name(types.SigSHA384WithRSAPSS),
			cryptoagility.Name(types.SigSHA512WithRSAPSS),
		)
	}
	return names, nil
}

// newEnvelopeSigner returns the envelope signer of handle's key with the
// first of signingAlgorithms that the key's backend signs and both policies
// permit. It does not use the key. When there is none the error matches
// dsse.ErrAlgorithm or cryptoagility.ErrNoAllowedAlgorithm, or both.
//
// The keyid it writes is the public key's jwk.SPKIKeyID. No backend's handle
// says its key's name and version, and each version of a key has a public key
// of its own, so this names both.
func newEnvelopeSigner(handle crypto.Signer, operator, tenant *cryptoagility.Policy) (*dsse.Signer, error) {
	names, err := signingAlgorithms(handle.Public())
	if err != nil {
		return nil, err
	}
	keyID, err := jwk.SPKIKeyID(handle.Public())
	if err != nil {
		return nil, &errs.Joined{Lead: ErrUnsupportedKey, Cause: err}
	}
	var refusals []error
	for _, name := range names {
		signer, err := dsse.NewSigner(handle, dsse.SignOptions{
			Algorithm: name,
			KeyID:     keyID,
			Use:       cryptoagility.UseSignedDocument,
			Operator:  operator,
			Tenant:    tenant,
		})
		if err == nil {
			return signer, nil
		}
		if !errors.Is(err, dsse.ErrAlgorithm) && !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) {
			return nil, err
		}
		refusals = append(refusals, err)
	}
	return nil, errors.Join(refusals...)
}

// unnamedAlgorithms returns the algorithms an envelope by publicKey is
// verified with when its statement names none, as cosign's do not and those
// made before the statement named its algorithm: envelopeAlgorithm's, and
// for ECDSA also SHA-256, which every curve signed with before the per-curve
// digest.
func unnamedAlgorithms(publicKey crypto.PublicKey) ([]cryptoagility.Name, error) {
	name, err := envelopeAlgorithm(publicKey)
	if err != nil {
		return nil, err
	}
	names := []cryptoagility.Name{name}
	const older = cryptoagility.Name(types.SigECDSAWithSHA256)
	if _, ok := publicKey.(*ecdsa.PublicKey); ok && !slices.Contains(names, older) {
		names = append(names, older)
	}
	return names, nil
}

// verifyImageEnvelope returns nil when any of env's signatures verifies under
// publicKey and the crypto policies permit it (dsse.Verify), with the
// algorithm its statement names, or unnamedAlgorithms' when it names none.
func verifyImageEnvelope(env *dsse.Envelope, publicKey crypto.PublicKey, operator, tenant *cryptoagility.Policy) error {
	unnamed, err := unnamedAlgorithms(publicKey)
	if err != nil {
		return err
	}
	_, err = dsse.Verify(env, publicKey, dsse.VerifyOptions{
		Use:      cryptoagility.UseSignedDocument,
		Operator: operator,
		Tenant:   tenant,
		Unnamed:  unnamed,
	})
	return err
}

// newStatement returns the in-toto statement about the image name@digest.
func newStatement(name, digest, predicateType string, predicate json.RawMessage) (*dsse.Statement, error) {
	algorithm, encoded, ok := splitDigest(digest)
	if !ok {
		return nil, &errs.Detail{Err: ErrInvalidDigest, Detail: strconv.Quote(digest)}
	}
	return &dsse.Statement{
		Type:          dsse.StatementTypeV1,
		Subject:       []dsse.Subject{{Name: name, Digest: map[string]string{algorithm: encoded}}},
		PredicateType: predicateType,
		Predicate:     predicate,
	}, nil
}

// namesDigest reports whether digest is among the statement's subjects.
func namesDigest(statement *dsse.Statement, digest string) bool {
	algorithm, encoded, ok := splitDigest(digest)
	if !ok {
		return false
	}
	for _, subject := range statement.Subject {
		if subject.Digest[algorithm] == encoded {
			return true
		}
	}
	return false
}

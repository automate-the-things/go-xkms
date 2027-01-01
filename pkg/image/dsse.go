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
	"fmt"
	"slices"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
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

// envelopeAlgorithm returns the algorithm publicKey signs an image's
// envelope with: PKCS#1 v1.5 over SHA-256 for RSA, and for ECDSA the digest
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

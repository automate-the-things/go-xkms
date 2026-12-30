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

package config

import (
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// ErrAttestationResults is returned for an attestation.results section the
// Verifier cannot build a result issuer from.
var ErrAttestationResults = errors.New("config: invalid attestation.results")

// AttestationResultsConfig configures the Verifier's signed per-layer
// attestation results (pkg/attestation/results): after each appraisal the
// Verifier signs one result per layer with the key this names.
//
// The key is named by reference, never carried: it stays in its xkms key
// store backend and every result is signed through that backend's
// crypto.Signer, so its private bytes are never read from a file into the
// process.
type AttestationResultsConfig struct {
	// Issuer is the "iss" of every result, the name relying parties know
	// the Verifier by.
	Issuer string `yaml:"issuer"`
	// Backend is the registered key store backend that holds the key;
	// empty is the default backend.
	Backend string `yaml:"backend,omitempty"`
	// KeyID is the key's name in Backend.
	KeyID string `yaml:"key_id"`
	// SignatureAlgorithm is the cryptoagility signature name the key signs
	// under, such as "ECDSA-SHA256" or "Ed25519".
	SignatureAlgorithm string `yaml:"signature_algorithm"`
	// Lifetime is how long a result stays valid; zero is
	// results.DefaultLifetime.
	Lifetime time.Duration `yaml:"lifetime,omitempty"`
}

// ResultKeyResolver returns the crypto.Signer of the key keyID names in the
// key store backend (empty: the default backend). The signer signs inside
// the backend; the resolver never hands out key bytes.
type ResultKeyResolver func(backend, keyID string) (crypto.Signer, error)

// ResultIssuer builds the results.Issuer attestation.results configures,
// signing through the backend key resolve returns; nil, nil when the section
// is absent. A section that names no usable key is an error, so a bad
// configuration stops startup rather than failing every appraisal.
//
// Each policy given, the operator's and the tenant's, limits the
// configured signature algorithm (use signed-document,
// docs/crypto-agility/engineering.md section 4): one outside a policy is
// refused with cryptoagility.ErrNoAllowedAlgorithm before the key signs
// anything. With none given, or a nil one, every algorithm the build
// supports is accepted; an invalid policy is an error.
func (a *AttestationConfig) ResultIssuer(resolve ResultKeyResolver, policies ...*cryptoagility.Policy) (*results.Issuer, error) {
	if a == nil || a.Results == nil {
		return nil, nil
	}
	r := a.Results
	if r.Issuer == "" || r.KeyID == "" || r.SignatureAlgorithm == "" {
		return nil, fmt.Errorf("%w: issuer, key_id and signature_algorithm are required", ErrAttestationResults)
	}
	if r.Lifetime < 0 {
		return nil, fmt.Errorf("%w: lifetime %s is negative", ErrAttestationResults, r.Lifetime)
	}
	if resolve == nil {
		return nil, fmt.Errorf("%w: no key store to resolve key_id %q in", ErrAttestationResults, r.KeyID)
	}
	key, err := resolve(r.Backend, r.KeyID)
	if err != nil {
		return nil, fmt.Errorf("%w: key_id %q: %w", ErrAttestationResults, r.KeyID, err)
	}
	if key == nil {
		return nil, fmt.Errorf("%w: key_id %q resolved to no signer", ErrAttestationResults, r.KeyID)
	}
	name := cryptoagility.Name(r.SignatureAlgorithm)
	if err := permitResultSignature(name, key.Public(), policies); err != nil {
		return nil, fmt.Errorf("%w: signature_algorithm: %w", ErrAttestationResults, err)
	}
	iss, err := results.NewIssuer(r.Issuer, key, name, results.WithLifetime(r.Lifetime))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAttestationResults, err)
	}
	return iss, nil
}

// permitResultSignature refuses new signatures under name with publicKey
// that a policy listing signed documents does not allow. Every policy is
// validated first, so an invalid one never counts as no policy.
func permitResultSignature(name cryptoagility.Name, publicKey crypto.PublicKey, policies []*cryptoagility.Policy) error {
	for _, p := range policies {
		if err := p.Validate(); err != nil {
			return err
		}
	}
	const use = cryptoagility.UseSignedDocument
	for _, p := range policies {
		if !cryptoagility.ListsUse(use, p, nil) {
			continue
		}
		// The minimums judge the key itself, not only the name.
		key, err := cryptoagility.KeyFromPublic(publicKey)
		if err != nil {
			return fmt.Errorf("%w: %w", cryptoagility.ErrNoAllowedAlgorithm, err)
		}
		allowed, err := cryptoagility.Allowed(use, cryptoagility.NewSet(name), p, nil, key)
		if err != nil {
			return fmt.Errorf("%w: %w", cryptoagility.ErrNoAllowedAlgorithm, err)
		}
		if !allowed.Contains(name) {
			return fmt.Errorf("%w: %s %q with the configured key", cryptoagility.ErrNoAllowedAlgorithm, use, name)
		}
	}
	return nil
}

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
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// ErrAttestationResults is returned for an attestation.results section the
// Verifier cannot build a result issuer from.
var ErrAttestationResults = errors.New("config: invalid attestation.results")

// AttestationResultsConfig configures the Verifier's signed per-layer
// attestation results (pkg/attestation/results): after each appraisal the
// Verifier signs one result per layer with this key.
type AttestationResultsConfig struct {
	// Issuer is the "iss" of every result, the name relying parties know
	// the Verifier by.
	Issuer string `yaml:"issuer"`
	// KeyFile is the PEM private key (PKCS#8, SEC 1 or PKCS#1) the
	// Verifier signs results with.
	KeyFile string `yaml:"key_file"`
	// SignatureAlgorithm is the cryptoagility signature name the key signs
	// under, such as "ECDSA-SHA256" or "Ed25519".
	SignatureAlgorithm string `yaml:"signature_algorithm"`
	// Lifetime is how long a result stays valid; zero is
	// results.DefaultLifetime.
	Lifetime time.Duration `yaml:"lifetime,omitempty"`
}

// ResultIssuer builds the Verifier's result issuer. A nil attestation
// section or one without results answers nil: the Verifier then appraises
// without issuing results.
func (a *AttestationConfig) ResultIssuer() (*results.Issuer, error) {
	if a == nil || a.Results == nil {
		return nil, nil
	}
	r := a.Results
	if r.Issuer == "" || r.KeyFile == "" || r.SignatureAlgorithm == "" {
		return nil, fmt.Errorf("%w: issuer, key_file and signature_algorithm are required", ErrAttestationResults)
	}
	if r.Lifetime < 0 {
		return nil, fmt.Errorf("%w: lifetime %s is negative", ErrAttestationResults, r.Lifetime)
	}
	key, err := loadResultsKey(r.KeyFile)
	if err != nil {
		return nil, err
	}
	iss, err := results.NewIssuer(r.Issuer, key, cryptoagility.Name(r.SignatureAlgorithm), results.WithLifetime(r.Lifetime))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAttestationResults, err)
	}
	return iss, nil
}

func loadResultsKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: key_file: %w", ErrAttestationResults, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%w: key_file %s holds no PEM block", ErrAttestationResults, path)
	}
	var key any
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("%w: key_file %s holds a %q block, not a private key", ErrAttestationResults, path, block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: key_file %s: %w", ErrAttestationResults, path, err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: key_file %s does not hold a signing key", ErrAttestationResults, path)
	}
	return signer, nil
}

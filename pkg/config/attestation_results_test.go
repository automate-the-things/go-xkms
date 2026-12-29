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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// storeSigner stands in for a key store backend's crypto.Signer: it signs
// with a key it never hands out, as a backend does.
type storeSigner struct{ key crypto.Signer }

func (s storeSigner) Public() crypto.PublicKey { return s.key.Public() }

func (s storeSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(r, digest, opts)
}

// keyStore is a ResultKeyResolver over one key named backend/keyID; it
// records the reference it was asked for.
type keyStore struct {
	backend, keyID string
	signer         crypto.Signer
	asked          []string
}

func (k *keyStore) resolve(backend, keyID string) (crypto.Signer, error) {
	k.asked = append(k.asked, backend+"/"+keyID)
	if backend != k.backend || keyID != k.keyID {
		return nil, errors.New("key not found")
	}
	return k.signer, nil
}

func p256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	// local-keygen-ok: stands in for the key the key store backend holds.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestAttestationResults_YAML(t *testing.T) {
	var cfg Config
	src := []byte(`
attestation:
  results:
    issuer: xkms-verifier
    backend: pkcs11
    key_id: verifier-results
    signature_algorithm: ECDSA-SHA256
    lifetime: 10m
`)
	if err := yaml.Unmarshal(src, &cfg); err != nil {
		t.Fatal(err)
	}
	r := cfg.Attestation.Results
	if r == nil || r.Issuer != "xkms-verifier" || r.Backend != "pkcs11" || r.KeyID != "verifier-results" ||
		r.SignatureAlgorithm != "ECDSA-SHA256" || r.Lifetime != 10*time.Minute {
		t.Fatalf("attestation.results = %+v", r)
	}
}

// The key is configured by reference only: a key_file naming a private key
// on disk is not a field of attestation.results.
func TestAttestationResults_NoKeyFile(t *testing.T) {
	src := []byte("issuer: v\nkey_file: /etc/xkms/results.key\nsignature_algorithm: ECDSA-SHA256\n")
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true)
	var r AttestationResultsConfig
	if err := dec.Decode(&r); err == nil {
		t.Fatalf("key_file decoded into %+v; want an unknown-field error", r)
	}
}

func TestAttestationResults_AbsentBuildsNoIssuer(t *testing.T) {
	store := &keyStore{}
	var nilCfg *AttestationConfig
	for _, a := range []*AttestationConfig{nilCfg, {}} {
		iss, err := a.ResultIssuer(store.resolve)
		if err != nil || iss != nil {
			t.Fatalf("ResultIssuer() = %v, %v; want none", iss, err)
		}
	}
	if len(store.asked) != 0 {
		t.Fatalf("absent section resolved keys %v", store.asked)
	}
}

// The issuer signs through the signer the key store resolves for the
// configured backend and key id.
func TestAttestationResults_SignsThroughKeyStore(t *testing.T) {
	key := p256Key(t)
	store := &keyStore{backend: "pkcs11", keyID: "verifier-results", signer: storeSigner{key}}
	a := &AttestationConfig{Results: &AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "pkcs11", KeyID: "verifier-results",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256), Lifetime: time.Hour,
	}}
	iss, err := a.ResultIssuer(store.resolve)
	if err != nil || iss == nil {
		t.Fatalf("ResultIssuer() = %v, %v", iss, err)
	}
	if len(store.asked) != 1 || store.asked[0] != "pkcs11/verifier-results" {
		t.Fatalf("resolved %v, want pkcs11/verifier-results once", store.asked)
	}
	ar := &appraisal.AttestationResult{Checks: []appraisal.AppraisalCheck{
		{Name: appraisal.AppraisalCheckAKCertificate, Outcome: appraisal.AppraisalPass},
	}}
	tokens, err := iss.IssueResults("tenant-a", ar)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("IssueResults = %v, %v", tokens, err)
	}
	r, err := results.Verify(tokens[0], &key.PublicKey, cryptoagility.Name(types.SigECDSAWithSHA256), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if r.Issuer != "xkms-verifier" || r.ExpiresAt-r.IssuedAt != int64(time.Hour/time.Second) {
		t.Fatalf("result = %+v, want issuer xkms-verifier valid for the configured hour", r)
	}
}

// An empty backend asks the key store for its default backend.
func TestAttestationResults_DefaultBackend(t *testing.T) {
	store := &keyStore{keyID: "verifier-results", signer: storeSigner{p256Key(t)}}
	a := &AttestationConfig{Results: &AttestationResultsConfig{
		Issuer: "v", KeyID: "verifier-results", SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	if iss, err := a.ResultIssuer(store.resolve); err != nil || iss == nil {
		t.Fatalf("ResultIssuer() = %v, %v", iss, err)
	}
	if len(store.asked) != 1 || store.asked[0] != "/verifier-results" {
		t.Fatalf("resolved %v, want the default backend's verifier-results", store.asked)
	}
}

func TestAttestationResults_Refusals(t *testing.T) {
	ec := &keyStore{keyID: "ec", signer: storeSigner{p256Key(t)}}
	// local-keygen-ok: a key of the wrong type for the configured algorithm.
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed := &keyStore{keyID: "ed", signer: storeSigner{edKey}}
	nilSigner := &keyStore{keyID: "ec"}
	es256 := string(types.SigECDSAWithSHA256)
	cases := map[string]struct {
		cfg     AttestationResultsConfig
		resolve ResultKeyResolver
	}{
		"no issuer":       {AttestationResultsConfig{KeyID: "ec", SignatureAlgorithm: es256}, ec.resolve},
		"no key id":       {AttestationResultsConfig{Issuer: "v", SignatureAlgorithm: es256}, ec.resolve},
		"no algorithm":    {AttestationResultsConfig{Issuer: "v", KeyID: "ec"}, ec.resolve},
		"negative life":   {AttestationResultsConfig{Issuer: "v", KeyID: "ec", SignatureAlgorithm: es256, Lifetime: -time.Second}, ec.resolve},
		"no key store":    {AttestationResultsConfig{Issuer: "v", KeyID: "ec", SignatureAlgorithm: es256}, nil},
		"key not found":   {AttestationResultsConfig{Issuer: "v", KeyID: "absent", SignatureAlgorithm: es256}, ec.resolve},
		"wrong backend":   {AttestationResultsConfig{Issuer: "v", Backend: "tpm2", KeyID: "ec", SignatureAlgorithm: es256}, ec.resolve},
		"no signer":       {AttestationResultsConfig{Issuer: "v", KeyID: "ec", SignatureAlgorithm: es256}, nilSigner.resolve},
		"key misfits alg": {AttestationResultsConfig{Issuer: "v", KeyID: "ed", SignatureAlgorithm: es256}, ed.resolve},
		"unknown alg":     {AttestationResultsConfig{Issuer: "v", KeyID: "ec", SignatureAlgorithm: "no-such-alg"}, ec.resolve},
	}
	for name, c := range cases {
		c := c
		t.Run(name, func(t *testing.T) {
			iss, err := (&AttestationConfig{Results: &c.cfg}).ResultIssuer(c.resolve)
			if !errors.Is(err, ErrAttestationResults) || iss != nil {
				t.Fatalf("ResultIssuer() = %v, %v; want ErrAttestationResults", iss, err)
			}
		})
	}
}

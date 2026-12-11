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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func writeKey(t *testing.T, blockType string, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "results.key")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func p256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	// local-keygen-ok: stands in for the operator's result-signing key file.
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
    key_file: /etc/xkms/results.key
    signature_algorithm: ECDSA-SHA256
    lifetime: 10m
`)
	if err := yaml.Unmarshal(src, &cfg); err != nil {
		t.Fatal(err)
	}
	r := cfg.Attestation.Results
	if r == nil || r.Issuer != "xkms-verifier" || r.KeyFile != "/etc/xkms/results.key" ||
		r.SignatureAlgorithm != "ECDSA-SHA256" || r.Lifetime != 10*time.Minute {
		t.Fatalf("attestation.results = %+v", r)
	}
}

func TestAttestationResults_AbsentBuildsNoIssuer(t *testing.T) {
	var nilCfg *AttestationConfig
	for _, a := range []*AttestationConfig{nilCfg, {}} {
		iss, err := a.ResultIssuer()
		if err != nil || iss != nil {
			t.Fatalf("ResultIssuer() = %v, %v; want none", iss, err)
		}
	}
}

func TestAttestationResults_IssuesVerifiableResults(t *testing.T) {
	key := p256Key(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	a := &AttestationConfig{Results: &AttestationResultsConfig{
		Issuer: "xkms-verifier", KeyFile: writeKey(t, "PRIVATE KEY", der),
		SignatureAlgorithm: string(types.SigECDSAWithSHA256), Lifetime: time.Hour,
	}}
	iss, err := a.ResultIssuer()
	if err != nil || iss == nil {
		t.Fatalf("ResultIssuer() = %v, %v", iss, err)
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

func TestAttestationResults_SEC1Key(t *testing.T) {
	der, err := x509.MarshalECPrivateKey(p256Key(t))
	if err != nil {
		t.Fatal(err)
	}
	a := &AttestationConfig{Results: &AttestationResultsConfig{
		Issuer: "v", KeyFile: writeKey(t, "EC PRIVATE KEY", der),
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	if iss, err := a.ResultIssuer(); err != nil || iss == nil {
		t.Fatalf("ResultIssuer() = %v, %v", iss, err)
	}
}

func TestAttestationResults_Refusals(t *testing.T) {
	ecDER, err := x509.MarshalPKCS8PrivateKey(p256Key(t))
	if err != nil {
		t.Fatal(err)
	}
	ecFile := writeKey(t, "PRIVATE KEY", ecDER)
	// local-keygen-ok: a key of the wrong type for the configured algorithm.
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatal(err)
	}
	es256 := string(types.SigECDSAWithSHA256)
	cases := map[string]AttestationResultsConfig{
		"no issuer":       {KeyFile: ecFile, SignatureAlgorithm: es256},
		"no key file":     {Issuer: "v", SignatureAlgorithm: es256},
		"no algorithm":    {Issuer: "v", KeyFile: ecFile},
		"negative life":   {Issuer: "v", KeyFile: ecFile, SignatureAlgorithm: es256, Lifetime: -time.Second},
		"missing file":    {Issuer: "v", KeyFile: filepath.Join(t.TempDir(), "none"), SignatureAlgorithm: es256},
		"not PEM":         {Issuer: "v", KeyFile: writeRaw(t, "not pem"), SignatureAlgorithm: es256},
		"certificate":     {Issuer: "v", KeyFile: writeKey(t, "CERTIFICATE", []byte{1}), SignatureAlgorithm: es256},
		"bad DER":         {Issuer: "v", KeyFile: writeKey(t, "PRIVATE KEY", []byte{1, 2, 3}), SignatureAlgorithm: es256},
		"key misfits alg": {Issuer: "v", KeyFile: writeKey(t, "PRIVATE KEY", edDER), SignatureAlgorithm: es256},
		"unknown alg":     {Issuer: "v", KeyFile: ecFile, SignatureAlgorithm: "no-such-alg"},
	}
	for name, c := range cases {
		c := c
		t.Run(name, func(t *testing.T) {
			iss, err := (&AttestationConfig{Results: &c}).ResultIssuer()
			if !errors.Is(err, ErrAttestationResults) || iss != nil {
				t.Fatalf("ResultIssuer() = %v, %v; want ErrAttestationResults", iss, err)
			}
		})
	}
}

func writeRaw(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "raw.key")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

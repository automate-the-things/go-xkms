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

//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// cliCryptoPolicy is the part of `xkmsctl crypto-policy get -o json` the
// test reads.
type cliCryptoPolicy struct {
	Scope    string          `json:"scope"`
	Revision uint64          `json:"revision"`
	Policy   json.RawMessage `json:"policy"`
}

// cliTenantCryptoPolicyRevision reads the caller's tenant policy revision
// through xkmsctl.
func cliTenantCryptoPolicyRevision(t *testing.T, cfg *TestConfig) uint64 {
	t.Helper()
	return cliTenantCryptoPolicy(t, cfg).Revision
}

// cliTenantCryptoPolicy reads the caller's tenant policy through xkmsctl.
func cliTenantCryptoPolicy(t *testing.T, cfg *TestConfig) cliCryptoPolicy {
	t.Helper()
	stdout, stderr, err := execCLI(t, cfg, "-o", "json", "crypto-policy", "get", "--scope", "tenant")
	if err != nil {
		t.Fatalf("crypto-policy get: %v\nstderr: %s", err, stderr)
	}
	var got cliCryptoPolicy
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &got); err != nil {
		t.Fatalf("crypto-policy get printed no policy: %v\nstdout: %s", err, stdout)
	}
	if got.Scope != "tenant" {
		t.Fatalf("crypto-policy get scope = %q, want tenant", got.Scope)
	}
	return got
}

// cliSetTenantCryptoPolicy writes doc as the caller's tenant policy over
// revision through xkmsctl.
func cliSetTenantCryptoPolicy(t *testing.T, cfg *TestConfig, revision uint64, doc string) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), fmt.Sprintf("policy-%d.json", revision))
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write policy file: %v", err)
	}
	_, stderr, err := execCLI(t, cfg, "crypto-policy", "set", "--scope", "tenant",
		"--revision", strconv.FormatUint(revision, 10), "--file", path)
	if err != nil {
		return fmt.Errorf("%w: %s", err, stderr)
	}
	return nil
}

// cliNoRSASignedDocumentPolicy allows Ed25519 and the ECDSA signatures for
// signed documents, and so no RSA signature.
const cliNoRSASignedDocumentPolicy = `{"uses":[{"use":"signed-document","allowed":["Ed25519","ECDSA-SHA256","ECDSA-SHA384","ECDSA-SHA512"]}]}`

// TestCLICryptoPolicyRefusesKeyOnEveryTransport sets a tenant policy through
// xkmsctl that allows no RSA signature for signed documents, then checks that
// an RSA key is refused on every remote transport and an Ed25519 key is not.
// The caller is in the system tenant, whose policy also judges the service's
// own CA key, so the policy keeps the ECDSA signatures of the integration
// server's P-256 CA (config.test.yaml): a policy that locked the CA out would
// itself be refused. The policy is cleared again when the test ends.
func TestCLICryptoPolicyRefusesKeyOnEveryTransport(t *testing.T) {
	cfg := LoadTestConfig()
	requireCLI(t, cfg)
	if !isUnixSocketAvailable(t, cfg) {
		t.Fatal("Unix socket server required for CLI tests. Run: make integration-test (uses Docker)")
	}

	keyDir := t.TempDir()
	// The tenant's own policy is put back as it was when the test ends.
	original := cliTenantCryptoPolicy(t, cfg)
	start := original.Revision
	restore := `{"uses":[]}`
	if p := strings.TrimSpace(string(original.Policy)); p != "" && p != "null" {
		restore = p
	}
	if err := cliSetTenantCryptoPolicy(t, cfg, start,
		cliNoRSASignedDocumentPolicy); err != nil {
		t.Fatalf("crypto-policy set: %v", err)
	}
	t.Cleanup(func() {
		if err := cliSetTenantCryptoPolicy(t, cfg, start+1, restore); err != nil {
			t.Errorf("restore the tenant crypto policy: %v", err)
		}
	})
	if got := cliTenantCryptoPolicyRevision(t, cfg); got != start+1 {
		t.Fatalf("revision after set = %d, want %d", got, start+1)
	}

	for _, proto := range RemoteProtocols() {
		t.Run(string(proto), func(t *testing.T) {
			if !cfg.IsProtocolAvailable(t, proto) {
				t.Fatalf("Server not available for protocol %s - server must be running", proto)
			}
			rsaID := fmt.Sprintf("policy-rsa-%s-%d", proto, testTimestamp())
			stdout, stderr, err := execCLIWithProtocol(t, cfg, proto,
				"key", "generate", rsaID,
				"--backend", "software",
				"--key-type", "rsa",
				"--key-algorithm", "rsa",
				"--key-size", "2048",
				"--key-dir", keyDir)
			requireRefused(t, err, fmt.Sprintf("[%s] RSA key generation under a policy that allows no RSA signature must be refused\nstdout: %s", proto, stdout))
			// The refusal is the policy's, carried as a validation
			// error, not an internal fault or an argument parse failure.
			if !strings.Contains(stderr, "no allowed algorithm") {
				t.Fatalf("[%s] RSA key refused, but not by the crypto policy: %v\nstderr: %s", proto, err, stderr)
			}
			if strings.Contains(strings.ToLower(stderr), "internal") {
				t.Fatalf("[%s] policy refusal classified as an internal error\nstderr: %s", proto, stderr)
			}

			edID := fmt.Sprintf("policy-ed25519-%s-%d", proto, testTimestamp())
			if _, stderr, err := execCLIWithProtocol(t, cfg, proto,
				"key", "generate", edID,
				"--backend", "software",
				"--key-type", "ed25519",
				"--key-algorithm", "ed25519",
				"--key-dir", keyDir); err != nil {
				t.Fatalf("[%s] Ed25519 key refused under a policy that allows Ed25519: %v\nstderr: %s", proto, err, stderr)
			}
			t.Cleanup(func() {
				_, _, _ = execCLI(t, cfg, "key", "delete", edID, "--backend", "software", "--key-type", "ed25519", "--key-dir", keyDir)
			})
		})
	}
}

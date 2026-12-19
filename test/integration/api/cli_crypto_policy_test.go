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
	Scope    string `json:"scope"`
	Revision uint64 `json:"revision"`
}

// cliTenantCryptoPolicyRevision reads the caller's tenant policy revision
// through xkmsctl.
func cliTenantCryptoPolicyRevision(t *testing.T, cfg *TestConfig) uint64 {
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
	return got.Revision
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

// TestCLICryptoPolicyRefusesKeyOnEveryTransport sets a tenant policy through
// xkmsctl that allows only Ed25519 for signed documents, then checks that an
// RSA key is refused on every remote transport and an Ed25519 key is not.
// The policy is cleared again when the test ends.
func TestCLICryptoPolicyRefusesKeyOnEveryTransport(t *testing.T) {
	cfg := LoadTestConfig()
	requireCLI(t, cfg)
	if !isUnixSocketAvailable(t, cfg) {
		t.Fatal("Unix socket server required for CLI tests. Run: make integration-test (uses Docker)")
	}

	keyDir := t.TempDir()
	start := cliTenantCryptoPolicyRevision(t, cfg)
	if err := cliSetTenantCryptoPolicy(t, cfg, start,
		`{"uses":[{"use":"signed-document","allowed":["Ed25519"]}]}`); err != nil {
		t.Fatalf("crypto-policy set: %v", err)
	}
	t.Cleanup(func() {
		if err := cliSetTenantCryptoPolicy(t, cfg, start+1, `{"uses":[]}`); err != nil {
			t.Errorf("clear the tenant crypto policy: %v", err)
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
			if err == nil {
				t.Fatalf("[%s] RSA key generated under an Ed25519-only policy\nstdout: %s", proto, stdout)
			}
			t.Logf("[%s] RSA key refused: %s", proto, strings.TrimSpace(stderr))

			edID := fmt.Sprintf("policy-ed25519-%s-%d", proto, testTimestamp())
			if _, stderr, err := execCLIWithProtocol(t, cfg, proto,
				"key", "generate", edID,
				"--backend", "software",
				"--key-type", "ed25519",
				"--key-algorithm", "ed25519",
				"--key-dir", keyDir); err != nil {
				t.Fatalf("[%s] Ed25519 key refused under an Ed25519 policy: %v\nstderr: %s", proto, err, stderr)
			}
			t.Cleanup(func() {
				_, _, _ = execCLI(t, cfg, "key", "delete", edID, "--backend", "software", "--key-type", "ed25519", "--key-dir", keyDir)
			})
		})
	}
}

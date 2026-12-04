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
	"encoding/base64"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// TestSSHKeysSign_Algorithm drives xkmsctl ssh keys sign --algorithm against a running server.
func TestSSHKeysSign_Algorithm(t *testing.T) {
	cfg := LoadTestConfig()
	requireCLI(t, cfg)

	for _, proto := range []ProtocolType{ProtocolREST, ProtocolGRPC, ProtocolMCP} {
		t.Run(string(proto), func(t *testing.T) {
			if !cfg.IsProtocolAvailable(t, proto) {
				t.Fatalf("server not available for protocol %s", proto)
			}
			owner := sshOwner(t)
			run := func(args ...string) (string, string, error) {
				t.Helper()
				return execCLIWithProtocol(t, cfg, proto, append([]string{"ssh", "keys"}, args...)...)
			}
			newKey := func(keyType string, extra ...string) (string, gossh.PublicKey) {
				t.Helper()
				name := "sign-alg-" + string(proto) + "-" + keyType + "-" + sshRunSuffix
				args := append([]string{"generate", "--scope", "user", "--owner", owner, "--name", name, "--type", keyType}, extra...)
				if out, errOut, err := run(args...); err != nil {
					t.Fatalf("generate %s: %v\nstdout: %s\nstderr: %s", keyType, err, out, errOut)
				}
				t.Cleanup(func() {
					_, _, _ = run("delete", "--scope", "user", "--owner", owner, "--name", name)
				})
				out, errOut, err := run("export", "--scope", "user", "--owner", owner, "--name", name)
				if err != nil {
					t.Fatalf("export %s: %v\nstderr: %s", name, err, errOut)
				}
				pub, _, _, _, err := gossh.ParseAuthorizedKey([]byte(strings.TrimSpace(out)))
				if err != nil {
					t.Fatalf("parse exported key %q: %v", out, err)
				}
				return name, pub
			}
			sign := func(name, data string, algorithm ...string) (*gossh.Signature, string, error) {
				t.Helper()
				args := []string{"sign", "--scope", "user", "--owner", owner, "--name", name, "--data", data}
				if len(algorithm) > 0 {
					args = append(args, "--algorithm", algorithm[0])
				}
				out, errOut, err := run(args...)
				if err != nil {
					return nil, out + errOut, err
				}
				sig := &gossh.Signature{}
				for _, line := range strings.Split(out, "\n") {
					if v, ok := strings.CutPrefix(line, "Format: "); ok {
						sig.Format = strings.TrimSpace(v)
					}
					if v, ok := strings.CutPrefix(line, "Signature: "); ok {
						blob, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
						if derr != nil {
							t.Fatalf("decode signature %q: %v", v, derr)
						}
						sig.Blob = blob
					}
				}
				return sig, out, nil
			}

			data := "sign-algorithm-" + string(proto)
			rsaName, rsaPub := newKey("rsa", "--bits", "2048")
			for _, alg := range []string{gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSASHA512} {
				sig, out, err := sign(rsaName, data, alg)
				if err != nil {
					t.Fatalf("sign --algorithm %s: %v\n%s", alg, err, out)
				}
				if sig.Format != alg {
					t.Errorf("sign --algorithm %s format = %q", alg, sig.Format)
				}
				if err := rsaPub.Verify([]byte(data), sig); err != nil {
					t.Errorf("sign --algorithm %s does not verify: %v", alg, err)
				}
			}

			sig, out, err := sign(rsaName, data)
			if err != nil {
				t.Fatalf("sign without --algorithm: %v\n%s", err, out)
			}
			if sig.Format != gossh.KeyAlgoRSASHA512 {
				t.Errorf("sign without --algorithm format = %q, want %q", sig.Format, gossh.KeyAlgoRSASHA512)
			}
			if err := rsaPub.Verify([]byte(data), sig); err != nil {
				t.Errorf("sign without --algorithm does not verify: %v", err)
			}

			edName, _ := newKey("ed25519")
			_, out, err = sign(edName, data, gossh.KeyAlgoRSASHA256)
			if err == nil {
				t.Fatalf("ed25519 key signed with %s; want a refusal\n%s", gossh.KeyAlgoRSASHA256, out)
			}
			if !strings.Contains(out, gossh.KeyAlgoRSASHA256) {
				t.Errorf("refusal does not name %s: %s", gossh.KeyAlgoRSASHA256, out)
			}
		})
	}
}

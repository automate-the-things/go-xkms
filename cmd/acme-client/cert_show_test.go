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

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// runCertCommand runs cmd for the specification "web" as one process of its
// own would: it reads the configuration anew, and its service ends with it.
// A nil spec leaves "web" out of the configuration.
func runCertCommand(t *testing.T, cmd *cobra.Command, directory, trust, state string, spec map[string]interface{}) (string, error) {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	setDefaults()
	viper.Set("logging.level", "error")
	viper.Set("storage.options.path", state)
	viper.Set("accounts", map[string]interface{}{
		"trusted-ca": map[string]interface{}{
			"directory":     directory,
			"email":         "test@example.com",
			"key":           map[string]interface{}{"algorithm": "ECDSA", "store": "software"},
			"trusted_roots": []string{trust},
		},
	})
	if spec != nil {
		viper.Set("certificates", map[string]interface{}{"web": spec})
	}

	out := &bytes.Buffer{}
	cmd.SetContext(context.Background())
	cmd.SetOut(out)
	cmd.SetErr(out)
	err := cmd.RunE(cmd, []string{"web"})
	return out.String(), err
}

// webSpec is the certificate specification "web".
func webSpec() map[string]interface{} {
	return map[string]interface{}{
		"account":   "trusted-ca",
		"subject":   map[string]interface{}{"cn": "example.com"},
		"key":       map[string]interface{}{"algorithm": "ECDSA", "store": "software"},
		"challenge": "http-01",
	}
}

// TestCertShow_UnreadableStoreFails: a store that cannot be read makes the
// command fail. It does not print the specification as if nothing were issued.
func TestCertShow_UnreadableStoreFails(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runCertCommand(t, certShowCmd, "https://ca.example.com/directory", "", filepath.Join(file, "state"), webSpec())
	if err == nil {
		t.Fatalf("cert show succeeded over a store that cannot be read: %q", out)
	}
	if strings.Contains(out, "not yet issued") {
		t.Errorf("cert show reports the certificate as not issued: %q", out)
	}
}

// TestCertShow_RecordWithoutSpecification: a later command shows the
// certificate an earlier one issued, with its specification and after the
// specification was removed.
func TestCertShow_RecordWithoutSpecification(t *testing.T) {
	server := newFakeACMEServer(t, "example.com")
	defer server.Close()
	directory, trust, state := server.URL+"/directory", fakeServerTrustPEM(server), t.TempDir()

	if _, err := runCertCommand(t, certRequestCmd, directory, trust, state, webSpec()); err != nil {
		t.Fatalf("cert request: %v", err)
	}

	out, err := runCertCommand(t, certShowCmd, directory, trust, state, webSpec())
	if err != nil {
		t.Fatalf("cert show: %v", err)
	}
	for _, want := range []string{"Status: issued", "Challenge: http-01", "example.com", "trusted-ca"} {
		if !strings.Contains(out, want) {
			t.Errorf("cert show does not print %q: %q", want, out)
		}
	}

	out, err = runCertCommand(t, certShowCmd, directory, trust, state, nil)
	if err != nil {
		t.Fatalf("cert show without the specification: %v", err)
	}
	for _, want := range []string{"Status: issued", "example.com", "trusted-ca", "no longer in the configuration"} {
		if !strings.Contains(out, want) {
			t.Errorf("cert show without the specification does not print %q: %q", want, out)
		}
	}
	if strings.Contains(out, "Challenge:") {
		t.Errorf("cert show names a challenge no specification sets: %q", out)
	}
}

// TestCertRequest_SaysThatTheKeyIsNotKept: a request with no deploy section
// says that the private key ends with the command. One that deploys the key
// does not.
func TestCertRequest_SaysThatTheKeyIsNotKept(t *testing.T) {
	server := newFakeACMEServer(t, "example.com")
	defer server.Close()
	directory, trust := server.URL+"/directory", fakeServerTrustPEM(server)
	const notKept = "private key was not kept"

	for _, cmd := range []*cobra.Command{certRequestCmd, certRenewCmd} {
		out, err := runCertCommand(t, cmd, directory, trust, t.TempDir(), webSpec())
		if err != nil {
			t.Fatalf("cert %s: %v", cmd.Name(), err)
		}
		if !strings.Contains(out, notKept) {
			t.Errorf("cert %s does not say that the key is not kept: %q", cmd.Name(), out)
		}

		spec, target := webSpec(), t.TempDir()
		spec["deploy"] = map[string]interface{}{
			"cert_path": filepath.Join(target, "cert.pem"),
			"key_path":  filepath.Join(target, "key.pem"),
		}
		out, err = runCertCommand(t, cmd, directory, trust, t.TempDir(), spec)
		if err != nil {
			t.Fatalf("cert %s with a deploy section: %v", cmd.Name(), err)
		}
		if strings.Contains(out, notKept) {
			t.Errorf("cert %s says that a deployed key is not kept: %q", cmd.Name(), out)
		}
		if _, err := os.Stat(filepath.Join(target, "key.pem")); err != nil {
			t.Errorf("cert %s did not deploy the key: %v", cmd.Name(), err)
		}
	}
}

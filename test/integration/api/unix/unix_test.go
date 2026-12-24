//go:build integration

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

// Package unix provides Unix socket integration tests for go-xkms.
// These tests verify that all CLI commands work correctly when using the Unix socket protocol.
package unix

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/test/integration/api/commands"
)

// TestUnix_Health tests the Unix socket health endpoint
func TestUnix_Health(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	stdout, stderr, err := runner.RunCommandWithProtocol(t, commands.ProtocolUnix, "backends", "list")
	if err != nil {
		t.Logf("stdout: %s", stdout)
		t.Logf("stderr: %s", stderr)
		t.Fatalf("Unix socket server not available - server must be running: %v", err)
	}

	output := stdout + stderr
	if output == "" {
		t.Fatal("No output from Unix socket server")
	}
	t.Logf("Unix socket health check passed")
}

// TestUnix_AllCommands runs all CLI commands via Unix socket protocol
func TestUnix_AllCommands(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	keyDir := commands.CreateTempKeyDir(t)
	runner = runner.WithKeyDir(keyDir).WithBackend("software")

	enabledTags := []string{"integration", "frost"}

	results := runner.RunAllCommandsForProtocol(t, commands.ProtocolUnix, enabledTags)

	passed := 0
	failed := 0
	overSocket := 0
	for _, r := range results {
		// Local commands (version, embedded FROST) never touch the socket,
		// and a server command counts only once it passed: the runner fails
		// one the CLI answered with its help instead of dispatching it.
		if r.Command.RequiresServer && r.Passed {
			overSocket++
		}
		if r.Passed {
			passed++
		} else {
			failed++
			t.Errorf("FAILED: %s - %s", r.Command.Name, r.Message)
		}
	}

	t.Logf("Unix Socket Protocol: %d passed, %d failed", passed, failed)
	if overSocket == 0 {
		t.Error("no server command ran over the Unix socket protocol")
	}
}

// TestUnix_CertificateRetrieval saves a certificate over the socket, then
// retrieves it with the catalog's cert get and tls get, which the command
// sweep skips because each needs a certificate saved first.
func TestUnix_CertificateRetrieval(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)
	runner = runner.WithKeyDir(commands.CreateTempKeyDir(t)).WithBackend("software")

	keyID := commands.GenerateUniqueKeyID("unix-cert")
	certPEM := selfSignedPEM(t, keyID)
	certFile := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(certFile, []byte(certPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	gen := catalogCommand(t, "key-generate-ecdsa")
	if r := runner.RunCommandTest(t, commands.ProtocolUnix, gen, map[string]string{"Key ID": keyID}); !r.Passed {
		t.Fatalf("key generate %s: %s\nstdout: %s\nstderr: %s", keyID, r.Message, r.Stdout, r.Stderr)
	}
	save := commands.CommandDefinition{
		Name:            "cert-save",
		Category:        commands.CategoryCert,
		Command:         []string{"cert", "save"},
		RequiresBackend: true,
		RequiresKeyDir:  true,
		RequiresServer:  true,
		RequiredArgs: []commands.ArgDefinition{
			{Value: keyID, Description: "Key ID", IsPositional: true},
			{Value: certFile, Description: "Certificate file", IsPositional: true},
		},
		ExpectedOutputContains: []string{keyID},
	}
	if r := runner.RunCommandTest(t, commands.ProtocolUnix, save, nil); !r.Passed {
		t.Fatalf("cert save %s: %s\nstdout: %s\nstderr: %s", keyID, r.Message, r.Stdout, r.Stderr)
	}

	want := map[string][]string{
		"cert-get": {strings.TrimSpace(certPEM)},
		"tls-get":  {"Subject: CN=" + keyID, strings.TrimSpace(certPEM)},
	}
	for _, name := range []string{"cert-get", "tls-get"} {
		r := runner.RunCommandTest(t, commands.ProtocolUnix, catalogCommand(t, name), map[string]string{"Key ID": keyID})
		if !r.Passed {
			t.Errorf("%s %s: %s\nstdout: %s\nstderr: %s", name, keyID, r.Message, r.Stdout, r.Stderr)
			continue
		}
		for _, s := range want[name] {
			if !strings.Contains(r.Stdout, s) {
				t.Errorf("%s %s: stdout lacks %q\nstdout: %s", name, keyID, s, r.Stdout)
			}
		}
	}
}

// catalogCommand returns the catalog command named name.
// TestUnix_UserDeleteFreesThumbprint binds a thumbprint, deletes its user and
// binds the same thumbprint to another user. The command sweep binds a
// thumbprint of its own in every pass, so only this test fails when a delete
// returns with the binding still held.
func TestUnix_UserDeleteFreesThumbprint(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	run := func(name string, overrides map[string]string) *commands.TestResult {
		t.Helper()
		return runner.RunCommandTest(t, commands.ProtocolUnix, catalogCommand(t, name), overrides)
	}
	must := func(name string, overrides map[string]string) {
		t.Helper()
		if r := run(name, overrides); !r.Passed {
			t.Fatalf("%s %s: %s\nstdout: %s\nstderr: %s", name, overrides["Username"], r.Message,
				commands.RedactOutput(r.Stdout), commands.RedactOutput(r.Stderr))
		}
	}
	register := func(username string) {
		t.Helper()
		must("user-register", map[string]string{"Username": username, "email": username + "@example.com"})
	}

	first := commands.GenerateUniqueKeyID("it-rebind-first")
	second := commands.GenerateUniqueKeyID("it-rebind-second")
	thumbprint := commands.CertThumbprint(first)
	register(first)
	firstDeleted := false
	t.Cleanup(func() {
		if !firstDeleted {
			run("user-delete", map[string]string{"Username": first})
		}
	})
	register(second)
	t.Cleanup(func() { must("user-delete", map[string]string{"Username": second}) })

	must("user-bind-cert", map[string]string{"Username": first, "thumbprint": thumbprint})
	// The first user holds the thumbprint: without this refusal the rebind
	// below would pass whether or not the delete freed it.
	r := run("user-bind-cert", map[string]string{"Username": second, "thumbprint": thumbprint})
	if r.Passed || !strings.Contains(r.Stdout+r.Stderr, "already bound") {
		t.Fatalf("binding a held thumbprint to a second user: passed=%v, want an already-bound refusal\nstdout: %s\nstderr: %s",
			r.Passed, commands.RedactOutput(r.Stdout), commands.RedactOutput(r.Stderr))
	}

	must("user-delete", map[string]string{"Username": first})
	firstDeleted = true
	must("user-bind-cert", map[string]string{"Username": second, "thumbprint": thumbprint})
}

func catalogCommand(t *testing.T, name string) commands.CommandDefinition {
	t.Helper()
	for _, cmd := range commands.AllCommands() {
		if cmd.Name == name {
			return cmd
		}
	}
	t.Fatalf("the command catalog has no %s", name)
	return commands.CommandDefinition{}
}

// selfSignedPEM returns a self-signed certificate for cn, generated now.
func selfSignedPEM(t *testing.T, cn string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

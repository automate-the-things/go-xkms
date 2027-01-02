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

// Package integration provides integration tests for go-xkms API protocols.
// These tests verify that all CLI commands work consistently across all supported
// protocols: REST, gRPC, QUIC, MCP, and Unix socket.
package integration

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/test/integration/api/commands"
)

// enabledBuildTags returns the matrix tag set: the optional families (frost,
// fido2) the CLI binary under test was built with.
func enabledBuildTags(t testing.TB) []string {
	t.Helper()
	return commands.CompiledTags(func(subcommand string) bool { return subcommandCompiled(t, subcommand) })
}

// subcommandCompiled reports whether the CLI binary was built with the
// optional subcommand (frost, fido2), as commands.SubcommandCompiled decides
// from its --help. A probe that gave no answer, or failed for another reason
// than an absent command, fails the test: the family would be left out unseen.
func subcommandCompiled(t testing.TB, subcommand string) bool {
	t.Helper()
	runner := commands.NewTestRunner()
	stdout, stderr, err := runner.RunCommand(t, subcommand, "--help")
	compiled, err := commands.SubcommandCompiled(subcommand, stdout+stderr, err)
	if err != nil {
		t.Fatalf("probe of the %s commands: %v", subcommand, err)
	}
	return compiled
}

// TestProtocolParity_Version tests the version command across all protocols
func TestProtocolParity_Version(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	for _, protocol := range commands.CLIProtocols() {
		t.Run(string(protocol), func(t *testing.T) {
			// Version doesn't need server connection
			stdout, stderr, err := runner.RunCommandWithProtocol(t, protocol, "version")
			if err != nil {
				t.Logf("stderr: %s", stderr)
			}
			assertNoError(t, err, "Version command failed")

			output := stdout + stderr
			assertNotEmpty(t, output, "Version output should not be empty")
			t.Logf("[%s] Version: %s", protocol, strings.TrimSpace(output))
		})
	}
}

// TestProtocolParity_BackendsList tests listing backends across all protocols
func TestProtocolParity_BackendsList(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	protocols := commands.CLIProtocols()

	for _, protocol := range protocols {
		t.Run(string(protocol), func(t *testing.T) {
			if !isProtocolAvailable(t, runner, protocol) {
				t.Fatalf("Protocol %s not available - server must be running", protocol)
			}

			stdout, stderr, err := runner.RunCommandWithProtocol(t, protocol, "backends", "list")
			if err != nil {
				t.Logf("stdout: %s", stdout)
				t.Logf("stderr: %s", stderr)
				t.Fatalf("[%s] backends list failed: %v", protocol, err)
			}

			output := stdout + stderr
			assertContains(t, output, "software", "Should list software backend")
			t.Logf("[%s] Backends: %s", protocol, strings.TrimSpace(output))
		})
	}
}

// TestProtocolParity_KeyLifecycle tests the complete key lifecycle across all protocols
func TestProtocolParity_KeyLifecycle(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	protocols := commands.CLIProtocols()
	keyDir := commands.CreateTempKeyDir(t)
	runner = runner.WithKeyDir(keyDir).WithBackend("software")

	for _, protocol := range protocols {
		t.Run(string(protocol), func(t *testing.T) {
			if !isProtocolAvailable(t, runner, protocol) {
				t.Fatalf("Protocol %s not available - server must be running", protocol)
			}

			keyID := commands.GenerateUniqueKeyID(fmt.Sprintf("test-%s", protocol))

			// Step 1: Generate key
			t.Run("generate", func(t *testing.T) {
				args := []string{
					"key", "generate", keyID,
					"--backend", "software",
					"--key-dir", keyDir,
					"--key-type", "ecdsa",
					"--key-algorithm", "ecdsa",
					"--curve", "P-256",
				}
				stdout, stderr, err := runner.RunCommandWithProtocol(t, protocol, args...)
				if err != nil {
					t.Logf("stdout: %s", stdout)
					t.Logf("stderr: %s", stderr)
					t.Fatalf("Key generation failed: %v", err)
				}
				t.Logf("[%s] Generated key: %s", protocol, keyID)
			})

			// Step 2: List keys
			t.Run("list", func(t *testing.T) {
				args := []string{
					"key", "list",
					"--backend", "software",
					"--key-dir", keyDir,
				}
				stdout, stderr, err := runner.RunCommandWithProtocol(t, protocol, args...)
				if err != nil {
					t.Logf("stdout: %s", stdout)
					t.Logf("stderr: %s", stderr)
					t.Fatalf("Key list failed: %v", err)
				}
				assertContains(t, stdout+stderr, keyID, "Key should be in list")
			})

			// Step 3: Sign data
			t.Run("sign", func(t *testing.T) {
				args := []string{
					"key", "sign", keyID, "test data to sign",
					"--backend", "software",
					"--key-dir", keyDir,
					"--hash", "sha256",
				}
				stdout, stderr, err := runner.RunCommandWithProtocol(t, protocol, args...)
				if err != nil {
					t.Logf("stdout: %s", stdout)
					t.Logf("stderr: %s", stderr)
					t.Fatalf("Sign failed: %v", err)
				}
				signature := strings.TrimSpace(stdout)
				assertNotEmpty(t, signature, "Signature should not be empty")
				t.Logf("[%s] Signature length: %d", protocol, len(signature))
			})

			// Step 4: Delete key
			t.Run("delete", func(t *testing.T) {
				args := []string{
					"key", "delete", keyID,
					"--backend", "software",
					"--key-dir", keyDir,
					"--key-type", "ecdsa",
				}
				stdout, stderr, err := runner.RunCommandWithProtocol(t, protocol, args...)
				if protocol == commands.ProtocolEmbedded {
					// commands.ReasonEmbeddedNoKeyPolicies: the embedded
					// service refuses the delete it cannot schedule.
					requireRefused(t, err, fmt.Sprintf("[%s] key delete must be refused (%s)", protocol, commands.ReasonEmbeddedNoKeyPolicies))
					if !strings.Contains(stdout+stderr, commands.EmbeddedNoKeyPoliciesError) {
						t.Fatalf("[%s] key delete: want the refusal %q (%s), got err=%v\nstdout: %s\nstderr: %s",
							protocol, commands.EmbeddedNoKeyPoliciesError, commands.ReasonEmbeddedNoKeyPolicies, err, stdout, stderr)
					}
					return
				}
				if err != nil {
					t.Logf("stdout: %s", stdout)
					t.Logf("stderr: %s", stderr)
					t.Fatalf("Delete failed: %v", err)
				}
				t.Logf("[%s] Deleted key: %s", protocol, keyID)
			})
		})
	}
}

// TestAllCommandsAllProtocols runs all defined commands across all protocols
func TestAllCommandsAllProtocols(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	enabledTags := enabledBuildTags(t)
	protocols := commands.CLIProtocols()

	// Create results summary
	type protocolResults struct {
		protocol commands.ProtocolType
		passed   int
		failed   int
		skipped  int
	}

	allResults := make(map[commands.ProtocolType]*protocolResults)

	for _, protocol := range protocols {
		allResults[protocol] = &protocolResults{protocol: protocol}

		t.Run(string(protocol), func(t *testing.T) {
			if !isProtocolAvailable(t, runner, protocol) {
				t.Fatalf("Protocol %s not available - server must be running", protocol)
				return
			}

			keyDir := commands.CreateTempKeyDir(t)
			localRunner := runner.WithKeyDir(keyDir).WithBackend("software")

			// Name every (family, transport) cell that runs no command.
			for _, family := range commands.CommandFamilies() {
				cell := commands.MatrixCellFor(family, protocol, enabledTags)
				if cell.Runs == 0 {
					allResults[protocol].skipped++
					t.Logf("Skipped cell (%s, %s): %s", family, protocol, cell.Reason)
				}
			}

			results := localRunner.RunAllCommandsForProtocol(t, protocol, enabledTags)

			var failedNames []string
			for _, result := range results {
				if result.Passed {
					allResults[protocol].passed++
					continue
				}
				allResults[protocol].failed++
				failedNames = append(failedNames, result.Command.Name)
			}

			// A failed command fails the test.
			//
			// This used to tally results and print a summary with t.Logf and
			// nothing else, so the subtest passed no matter how many commands
			// failed -- sixteen REST failures, every one of them
			// "server error: unauthorized", reported green. test/integration's
			// own conventions require each command to be confirmed against each
			// protocol, and a run that cannot fail confirms nothing.
			if len(failedNames) > 0 {
				t.Errorf("%d of %d commands failed on %s: %s",
					len(failedNames), len(results), protocol, strings.Join(failedNames, ", "))
			}
		})
	}

	// Print summary
	t.Log("\n=== Protocol Parity Summary ===")
	for _, protocol := range protocols {
		r := allResults[protocol]
		t.Logf("[%s] Passed: %d, Failed: %d, Skipped cells: %d",
			protocol, r.passed, r.failed, r.skipped)
	}
}

// Helper functions

func isProtocolAvailable(t *testing.T, runner *commands.TestRunner, protocol commands.ProtocolType) bool {
	t.Helper()

	// Each probe retries within serverProbeWindow, so one slow answer from a
	// busy server does not fail the test (#3220).
	switch protocol {
	case commands.ProtocolEmbedded:
		return true // Embedded mode is always available
	case commands.ProtocolUnix:
		return probeServer(t, "unix socket "+runner.UnixSocketPath, func() error {
			return checkUnixSocketExists(runner.UnixSocketPath)
		})
	case commands.ProtocolREST:
		return probeServer(t, "REST "+runner.RESTBaseURL, func() error {
			return checkHTTPEndpoint(runner.RESTBaseURL + "/health")
		})
	case commands.ProtocolGRPC:
		return probeServer(t, "gRPC "+runner.GRPCAddr, func() error {
			return checkTCPEndpoint(runner.GRPCAddr)
		})
	case commands.ProtocolQUIC:
		return probeServer(t, "QUIC "+runner.QUICBaseURL, func() error {
			return checkQUICEndpoint(t, runner.QUICBaseURL)
		})
	case commands.ProtocolMCP:
		return probeServer(t, "MCP "+runner.MCPAddr, func() error {
			return checkTCPEndpoint(runner.MCPAddr)
		})
	default:
		return false
	}
}

func checkUnixSocketExists(socketPath string) error {
	if _, err := os.Stat(socketPath); err != nil {
		return &errs.Wrapped{Msg: "stat unix socket " + socketPath, Err: err}
	}
	return nil
}

func checkHTTPEndpoint(url string) error {
	caFile := os.Getenv("KEYSTORE_TLS_CA")
	if caFile == "" {
		caFile = "/etc/xkms/certs/ca.crt"
	}
	pool := x509.NewCertPool()
	if caPEM, err := os.ReadFile(caFile); err == nil {
		pool.AppendCertsFromPEM(caPEM)
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: pool,
			},
		},
	}
	defer client.CloseIdleConnections()
	resp, err := client.Get(url) //nolint:noctx // simple health check
	if err != nil {
		return &errs.Wrapped{Msg: "health probe", Err: err}
	}
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return &errs.Message{Msg: fmt.Sprintf("GET %s: status %d", url, resp.StatusCode)}
	}
	return nil
}

func checkQUICEndpoint(t testing.TB, baseURL string) error {
	t.Helper()
	// QUIC uses HTTP/3 over UDP — standard HTTP/TCP clients can't reach it.
	// Probe the server via the CLI with a lightweight backends list command that
	// requires an actual server round-trip.
	runner := commands.NewTestRunner()
	binPath := runner.CLIBinPath
	if _, err := os.Stat(binPath); err != nil {
		return &errs.Wrapped{Msg: "stat CLI " + binPath, Err: err}
	}
	caFile := os.Getenv("KEYSTORE_TLS_CA")
	if caFile == "" {
		caFile = "/etc/xkms/certs/ca.crt"
	}
	host := strings.TrimPrefix(strings.TrimPrefix(baseURL, "https://"), "http://")
	args := append([]string{"--server", "quic://" + host, "--tls-ca", caFile}, clientCertArgs()...)
	if stdout, stderr, err := runner.RunCommand(t, append(args, "backends", "list")...); err != nil {
		return &errs.Wrapped{Msg: "backends list over quic://" + host + ": " + strings.TrimSpace(stdout+stderr), Err: err}
	}
	return nil
}

func checkTCPEndpoint(addr string) error {
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return &errs.Wrapped{Msg: "tcp probe", Err: err}
	}
	conn.Close()
	return nil
}

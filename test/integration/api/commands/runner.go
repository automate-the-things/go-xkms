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

package commands

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// ProtocolType represents the communication protocol
type ProtocolType string

const (
	ProtocolUnix     ProtocolType = "unix"
	ProtocolREST     ProtocolType = "rest"
	ProtocolGRPC     ProtocolType = "grpc"
	ProtocolQUIC     ProtocolType = "quic"
	ProtocolMCP      ProtocolType = "mcp"
	ProtocolEmbedded ProtocolType = "embedded"
)

const (
	// defaultCommandTimeout is the deadline of one CLI command when the
	// runner sets none. It leaves room for an RSA key on a slow runner.
	defaultCommandTimeout = 2 * time.Minute
	// commandWaitDelay bounds the wait for the output pipes once the command
	// has exited or was ended: a child it left behind can hold them open.
	commandWaitDelay = 5 * time.Second
)

// AllProtocols returns the protocols of the per-protocol command tests.
// The CLI matrix uses CLIProtocols, which also covers MCP.
func AllProtocols() []ProtocolType {
	return []ProtocolType{ProtocolUnix, ProtocolREST, ProtocolGRPC, ProtocolQUIC, ProtocolEmbedded}
}

// CLIProtocols returns every SDK transport the CLI matrix runs over
// (docs/SPEC.md row cli-protocol-matrix): the network transports, MCP
// (JSON-RPC 2.0 over TCP through the SDK MCP client transport) and embedded
// (in-process, --transport embedded).
func CLIProtocols() []ProtocolType {
	return []ProtocolType{ProtocolUnix, ProtocolREST, ProtocolGRPC, ProtocolQUIC, ProtocolMCP, ProtocolEmbedded}
}

// RemoteProtocols returns protocols that require a remote server connection.
// Excludes embedded mode which runs locally without a server.
// MCP is excluded due to SDK transport / server protocol mismatch (HTTP vs JSON-RPC).
func RemoteProtocols() []ProtocolType {
	return []ProtocolType{ProtocolUnix, ProtocolREST, ProtocolGRPC, ProtocolQUIC}
}

// LocalProtocols returns protocols that run locally without a server.
func LocalProtocols() []ProtocolType {
	return []ProtocolType{ProtocolEmbedded}
}

// TestRunner provides utilities for running CLI commands in tests
type TestRunner struct {
	CLIBinPath     string
	UnixSocketPath string
	RESTBaseURL    string
	GRPCAddr       string
	QUICBaseURL    string
	MCPAddr        string
	KeyDir         string
	Backend        string
	// Timeout is the deadline of each CLI command; zero or less means
	// defaultCommandTimeout, never no deadline.
	Timeout   time.Duration
	Verbose   bool
	TLSCACert string
	// ClientCert, ClientKey and Token identify the caller on every remote
	// transport: the server refuses anonymous (adaptive) auth. The API stack
	// supplies the first-boot admin credential through KEYSTORE_TLS_CERT/KEY.
	ClientCert string
	ClientKey  string
	Token      string

	// embeddedKeyDir is the temporary key directory of a runner without a
	// KeyDir; see embeddedKeyDirPath.
	embeddedKeyDir string
}

// NewTestRunner creates a new test runner with default configuration
func NewTestRunner() *TestRunner {
	projectRoot := getProjectRoot()
	defaultCLIPath := filepath.Join(projectRoot, "build", "bin", "xkmsctl")

	return &TestRunner{
		CLIBinPath:     getEnv("KEYSTORE_CLI_BIN", defaultCLIPath),
		UnixSocketPath: getEnv("KEYSTORE_UNIX_SOCKET", "/var/run/xkms/xkms.sock"),
		RESTBaseURL:    getEnv("KEYSTORE_REST_URL", "http://localhost:8443"),
		GRPCAddr:       getEnv("KEYSTORE_GRPC_ADDR", "localhost:9443"),
		QUICBaseURL:    getEnv("KEYSTORE_QUIC_URL", "https://localhost:8444"),
		MCPAddr:        getEnv("KEYSTORE_MCP_ADDR", "localhost:9444"),
		KeyDir:         "",
		Backend:        "software",
		Timeout:        defaultCommandTimeout,
		Verbose:        getEnv("VERBOSE", "") != "",
		TLSCACert:      getEnv("KEYSTORE_TLS_CA", "/etc/xkms/certs/ca.crt"),
		ClientCert:     getEnv("KEYSTORE_TLS_CERT", ""),
		ClientKey:      getEnv("KEYSTORE_TLS_KEY", ""),
		Token:          getEnv("KEYSTORE_TOKEN", ""),
	}
}

// WithKeyDir sets a custom key directory
func (r *TestRunner) WithKeyDir(keyDir string) *TestRunner {
	r.KeyDir = keyDir
	return r
}

// WithBackend sets a custom backend
func (r *TestRunner) WithBackend(backend string) *TestRunner {
	r.Backend = backend
	return r
}

// WithTimeout sets the deadline of each CLI command
func (r *TestRunner) WithTimeout(timeout time.Duration) *TestRunner {
	r.Timeout = timeout
	return r
}

// GetServerURL returns the server URL for a protocol.
// Returns empty string for embedded protocol (which uses --local flag instead).
func (r *TestRunner) GetServerURL(protocol ProtocolType) string {
	switch protocol {
	case ProtocolUnix:
		return "unix://" + r.UnixSocketPath
	case ProtocolREST:
		return r.RESTBaseURL
	case ProtocolGRPC:
		return "grpcs://" + r.GRPCAddr
	case ProtocolQUIC:
		return "quic://" + strings.TrimPrefix(strings.TrimPrefix(r.QUICBaseURL, "https://"), "http://")
	case ProtocolMCP:
		// The integration server serves MCP on its TLS listener (tls.enabled
		// in config.test.yaml); mcp:// would make the SDK speak plaintext.
		return "mcps://" + r.MCPAddr
	case ProtocolEmbedded:
		// Embedded mode uses --local flag, no server URL needed
		return ""
	default:
		return ""
	}
}

// IsEmbeddedProtocol returns true if the protocol is embedded (local) mode
func IsEmbeddedProtocol(protocol ProtocolType) bool {
	return protocol == ProtocolEmbedded
}

// IsRemoteProtocol returns true if the protocol requires a remote server
func IsRemoteProtocol(protocol ProtocolType) bool {
	return protocol != ProtocolEmbedded
}

// IsCLIAvailable checks if the CLI binary is available
func (r *TestRunner) IsCLIAvailable(t *testing.T) bool {
	t.Helper()

	if _, err := os.Stat(r.CLIBinPath); os.IsNotExist(err) {
		return false
	}

	_, _, err := r.runBinary("", "version")
	if err != nil {
		t.Logf("CLI version check: %v", err)
	}
	return err == nil
}

// RequireCLI checks if CLI is available and skips the test if not.
// Integration tests run in Docker where CLI is built automatically.
func (r *TestRunner) RequireCLI(t *testing.T) {
	t.Helper()

	if !r.IsCLIAvailable(t) {
		t.Fatal("CLI binary not available. Run 'make build' for local testing or use 'make integration-test-cli' for Docker-based tests.")
	}
}

// RunCommand executes a CLI command and returns stdout, stderr, and error.
// A command that runs past r.Timeout is ended; the error then names the
// command, with its credentials masked, and the limit, and wraps
// context.DeadlineExceeded. A command that exits non-zero returns its
// *exec.ExitError unchanged, unless its output was not collected to its end.
func (r *TestRunner) RunCommand(t testing.TB, args ...string) (string, string, error) {
	t.Helper()

	return r.runCommandInput(t, "", args...)
}

// runCommandInput is RunCommand for a command that reads stdin.
func (r *TestRunner) runCommandInput(t testing.TB, stdin string, args ...string) (string, string, error) {
	t.Helper()

	stdout, stderr, err := r.runBinary(stdin, args...)

	if r.Verbose {
		t.Logf("Command: %s %s", r.CLIBinPath, strings.Join(redactArgs(args), " "))
		t.Logf("Stdout: %s", redactOutput(stdout))
		t.Logf("Stderr: %s", redactOutput(stderr))
	}

	return stdout, stderr, err
}

// runBinary runs the CLI binary under the runner's deadline, with stdin as its
// standard input, and returns what it printed, also when it was ended.
func (r *TestRunner) runBinary(stdin string, args ...string) (string, string, error) {
	limit := r.Timeout
	if limit <= 0 {
		limit = defaultCommandTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()

	cmd := exec.CommandContext(ctx, r.CLIBinPath, args...)
	cmd.WaitDelay = commandWaitDelay
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}

	var stdout, stderr outputCapture
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	return stdout.buf.String(), stderr.buf.String(), r.commandError(ctx, limit, args, err, errors.Join(stdout.err, stderr.err))
}

// outputCapture keeps what a command writes to one of its output pipes, and
// the error that stopped the read before the end of the output. os/exec drops
// that error when the command also exits with a failure code.
type outputCapture struct {
	buf bytes.Buffer
	err error
}

func (c *outputCapture) Write(p []byte) (int, error) { return c.buf.Write(p) }

// ReadFrom is what os/exec copies the pipe with.
func (c *outputCapture) ReadFrom(pipe io.Reader) (int64, error) {
	n, err := c.buf.ReadFrom(pipe)
	c.err = err
	return n, err
}

// commandError names the command in the error of one that was ended at its
// deadline or whose output was not collected to its end; outputErr is the
// error of that collection. Every other error is returned as it is, the exit
// status of a failed command included. The error of a failed command with
// incomplete output holds its exit status as text only, so it is never read
// as a refusal.
func (r *TestRunner) commandError(ctx context.Context, limit time.Duration, args []string, err, outputErr error) error {
	if err == nil {
		return nil
	}
	// A command that exited by itself has an exit code; one ended by a
	// signal has -1.
	var exitErr *exec.ExitError
	exited := errors.As(err, &exitErr) && exitErr.ExitCode() >= 0
	if exited && outputErr == nil {
		return err
	}
	line := strings.Join(redactArgs(append([]string{r.CLIBinPath}, args...)), " ")
	switch {
	case exited:
		// os/exec closes the pipes when commandWaitDelay is over.
		if errors.Is(outputErr, os.ErrClosed) {
			outputErr = exec.ErrWaitDelay
		}
		return fmt.Errorf("command %q ended with %v, but its output was not collected to its end: %w", line, err, outputErr)
	case errors.Is(err, exec.ErrWaitDelay):
		return fmt.Errorf("command %q exited, but its output was still held open %s later: %w", line, commandWaitDelay, err)
	case ctx.Err() != nil:
		return fmt.Errorf("command %q did not finish within its limit of %s and was ended: %w", line, limit, ctx.Err())
	}
	return err
}

// secretFlags are the CLI flags whose values are credentials or secrets the
// suite stores; verbose logs and the error of a command that was ended show
// the flag name and a placeholder instead of the value.
var secretFlags = []string{
	"--token", "--password", "--pin", "--so-pin", "--secret",
	"--new-pin", "--current-pin", "--passphrase", "--recovery-code",
	"--credential-hex", "--access-token", "--value",
	"--refresh-token", "--id-token", "--client-secret",
	"--pkcs11-pin", "--user-pin", "--key-hex", "--owner-auth",
}

// redactArgs returns a copy of args with every credential flag value
// replaced, in both the "--flag value" and the "--flag=value" form.
func redactArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out); i++ {
		for _, flag := range secretFlags {
			if out[i] == flag && i+1 < len(out) {
				out[i+1] = "[REDACTED]"
				i++
				break
			}
			if strings.HasPrefix(out[i], flag+"=") {
				out[i] = flag + "=[REDACTED]"
				break
			}
		}
	}
	return out
}

// secretOutputs match the secrets a command prints; group 1 is the label
// kept. They cover the EAB MAC key of "acme eab create", the one-time
// activation invitation of "user register" (token and link, which carries
// the token), and the vault recovery code of "password vault enroll" and
// "recover", each in its text and its JSON form (go-xkms#3282).
var secretOutputs = []*regexp.Regexp{
	regexp.MustCompile(`(MAC Key:[ \t]*|"mac_key"[ \t]*:[ \t]*")[^\s"]+`),
	regexp.MustCompile(`(?m)(^[ \t]*(?:Token|Link):[ \t]*)\S+`),
	regexp.MustCompile(`("(?:invite_token|invite_url|token|url|recovery_code|recoveryCode)"[ \t]*:[ \t]*")[^"]*`),
	regexp.MustCompile(`(RECOVERY CODE =+\r?\n[ \t]*)\S+`),
}

// redactOutput masks the secrets in command output before it is logged.
func redactOutput(s string) string {
	for _, re := range secretOutputs {
		s = re.ReplaceAllString(s, "${1}[REDACTED]")
	}
	return s
}

// RedactOutput masks the credentials a command printed, for a workflow that
// logs command output; the caller keeps the original for its own use.
func RedactOutput(s string) string { return redactOutput(s) }

// RedactArgs masks the credential flag values of a command line, for a
// workflow that logs it.
func RedactArgs(args []string) []string { return redactArgs(args) }

// RunCommandWithProtocol executes a CLI command with a specific protocol
func (r *TestRunner) RunCommandWithProtocol(t testing.TB, protocol ProtocolType, args ...string) (string, string, error) {
	t.Helper()

	return r.RunCommand(t, r.protocolArgs(protocol, args)...)
}

// protocolArgs prefixes args with the flags that select protocol: the
// server URL and TLS CA for a network transport, or --transport embedded
// and a key directory for embedded (each once: a RequiresLocal command
// already carries --transport embedded, a RequiresKeyDir one its --key-dir).
func (r *TestRunner) protocolArgs(protocol ProtocolType, args []string) []string {
	prefixArgs := []string{}

	if protocol == ProtocolEmbedded {
		if !slices.Contains(args, "--transport") {
			prefixArgs = append(prefixArgs, "--transport", "embedded")
		}
		if !slices.Contains(args, "--key-dir") {
			prefixArgs = append(prefixArgs, "--key-dir", r.embeddedKeyDirPath())
		}
		return append(prefixArgs, args...)
	}

	serverURL := r.GetServerURL(protocol)
	if serverURL != "" {
		prefixArgs = append(prefixArgs, "--server", serverURL)
	}

	// Add TLS options for protocols that use TLS (Unix socket, REST with
	// HTTPS, gRPC, QUIC, MCP over mcps://).
	needsTLS := protocol == ProtocolUnix ||
		protocol == ProtocolREST && strings.HasPrefix(r.RESTBaseURL, "https://") ||
		protocol == ProtocolGRPC ||
		protocol == ProtocolQUIC ||
		protocol == ProtocolMCP

	if needsTLS && r.TLSCACert != "" {
		prefixArgs = append(prefixArgs, "--tls-ca", r.TLSCACert)
	}

	// Client credentials go to every remote transport; a value the
	// command already carries wins.
	for _, cred := range []struct{ flag, value string }{
		{"--tls-cert", r.ClientCert},
		{"--tls-key", r.ClientKey},
		{"--token", r.Token},
	} {
		if cred.value != "" && !slices.Contains(args, cred.flag) {
			prefixArgs = append(prefixArgs, cred.flag, cred.value)
		}
	}

	return append(prefixArgs, args...)
}

// embeddedKeyDirPath returns the runner's KeyDir or, without one, a temporary
// directory made on first use and kept for the runner's life. The CLI's own
// default is relative to the working directory, so an embedded command without
// --key-dir would write its keystore into the source tree. The directory is
// left to the system's temporary-file cleanup: a runner outlives the subtests
// that share it, so no single test can remove it.
func (r *TestRunner) embeddedKeyDirPath() string {
	if r.KeyDir != "" {
		return r.KeyDir
	}
	if r.embeddedKeyDir == "" {
		dir, err := os.MkdirTemp("", "xkms-it-keys-")
		if err != nil {
			panic(fmt.Sprintf("test runner: no temporary key directory: %v", err))
		}
		r.embeddedKeyDir = dir
	}
	return r.embeddedKeyDir
}

// BuildCommandArgs builds the full argument list for a command definition
func (r *TestRunner) BuildCommandArgs(cmd CommandDefinition, overrides map[string]string) []string {
	args := make([]string, 0)

	// Add --transport embedded first if required (for FROST and other embedded-only commands)
	if cmd.RequiresLocal {
		args = append(args, "--transport", "embedded")
	}

	// Add key directory if required (before command for local mode)
	if cmd.RequiresKeyDir && r.KeyDir != "" {
		args = append(args, "--key-dir", r.KeyDir)
	}

	// Add command parts
	args = append(args, cmd.Command...)

	// Add backend if required
	if cmd.RequiresBackend && r.Backend != "" {
		args = append(args, "--backend", r.Backend)
	}

	// Add required positional args
	for _, arg := range cmd.RequiredArgs {
		switch {
		case arg.IsPositional:
			value := arg.Value
			if override, ok := overrides[arg.Flag]; ok {
				value = override
			} else if override, ok := overrides[arg.Description]; ok {
				value = override
			}
			args = append(args, value)
		case arg.IsBoolean:
			args = append(args, "--"+arg.Flag)
		default:
			value := arg.Value
			if override, ok := overrides[arg.Flag]; ok {
				value = override
			}
			args = append(args, "--"+arg.Flag, value)
		}
	}

	// Add optional args if provided in overrides
	//
	// A boolean flag is emitted bare, and is emitted whether or not it appears
	// in the overrides: it carries no value, so an empty Value is the normal
	// case for one rather than a signal that it was left unset. The flag names
	// this used to test for -- "dealer" and "local" -- matched no command
	// definition in this package, so every boolean argument fell through to the
	// value-carrying branch and was either dropped or passed a value the flag
	// does not accept.
	for _, arg := range cmd.OptionalArgs {
		if arg.IsBoolean {
			args = append(args, "--"+arg.Flag)
			continue
		}
		if value, ok := overrides[arg.Flag]; ok {
			args = append(args, "--"+arg.Flag, value)
		} else if arg.Value != "" {
			// Use default value
			args = append(args, "--"+arg.Flag, arg.Value)
		}
	}

	return args
}

// ExecuteCommand runs a command definition and returns output
func (r *TestRunner) ExecuteCommand(t *testing.T, cmd CommandDefinition, overrides map[string]string) (string, string, error) {
	t.Helper()

	args := r.BuildCommandArgs(cmd, overrides)
	return r.runCommandInput(t, cmd.stdin, args...)
}

// ExecuteCommandWithProtocol runs a command with a specific protocol
func (r *TestRunner) ExecuteCommandWithProtocol(t testing.TB, protocol ProtocolType, cmd CommandDefinition, overrides map[string]string) (string, string, error) {
	t.Helper()

	args := r.BuildCommandArgs(cmd, overrides)
	return r.runCommandInput(t, cmd.stdin, r.protocolArgs(protocol, args)...)
}

// TestResult represents the result of running a command test
type TestResult struct {
	Command  CommandDefinition
	Protocol ProtocolType
	Stdout   string
	Stderr   string
	Error    error
	Duration time.Duration
	Passed   bool
	Message  string
}

// RunCommandTest runs a single command test and returns the result
func (r *TestRunner) RunCommandTest(t testing.TB, protocol ProtocolType, cmd CommandDefinition, overrides map[string]string) *TestResult {
	t.Helper()

	start := time.Now()
	stdout, stderr, err := r.ExecuteCommandWithProtocol(t, protocol, cmd, overrides)
	duration := time.Since(start)

	result := &TestResult{
		Command:  cmd,
		Protocol: protocol,
		Stdout:   stdout,
		Stderr:   stderr,
		Error:    err,
		Duration: duration,
		Passed:   err == nil,
		Message:  "",
	}

	switch {
	case cmd.refusal != "":
		if other := Refusal(err); other != nil {
			result.Passed = false
			result.Message = fmt.Sprintf("Command was not refused: %v", other)
			break
		}
		result.Passed = strings.Contains(stdout+stderr, cmd.refusal)
		if !result.Passed {
			result.Message = fmt.Sprintf("Refusal missing expected content: %s", cmd.refusal)
		}
	case err != nil:
		result.Message = fmt.Sprintf("Command failed: %v", err)
	case cmd.RequiresServer && printedHelp(stdout+stderr):
		// The CLI prints its help and exits 0 for a verb it does not
		// register: the command never reached the server.
		result.Passed = false
		result.Message = fmt.Sprintf("the CLI printed its help for %q: no such command, nothing was sent to the server", strings.Join(cmd.Command, " "))
	default:
		// Check expected output
		for _, expected := range cmd.ExpectedOutputContains {
			if !strings.Contains(stdout+stderr, expected) {
				result.Passed = false
				result.Message = fmt.Sprintf("Output missing expected content: %s", expected)
				break
			}
		}
	}

	return result
}

// printedHelp reports whether out is the CLI's help for a command group,
// which it prints, with exit status 0, for a subcommand it does not register.
func printedHelp(out string) bool {
	return strings.Contains(out, "Available Commands:")
}

// RunAllCommandsForProtocol runs all applicable commands for a protocol
func (r *TestRunner) RunAllCommandsForProtocol(t *testing.T, protocol ProtocolType, enabledTags []string) []*TestResult {
	t.Helper()

	var results []*TestResult

	// Generate unique key IDs for this test run to avoid conflicts
	runID := time.Now().UnixNano()
	keyIDs := uniqueKeyIDs(runID)

	// Track signature from key-sign for use in key-verify
	var capturedSignature string

	// Per-run work dir for file arguments, seeded with raw AES-256 material
	// for key wrap/import (#2321 slice f).
	workDir := t.TempDir()
	material := make([]byte, 32)
	if _, err := rand.Read(material); err != nil {
		t.Fatalf("key material: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, MatrixKeyMaterialFile), material, 0o600); err != nil {
		t.Fatalf("write key material: %v", err)
	}
	if err := SeedTLSCertificates(workDir); err != nil {
		t.Fatalf("seed TLS certificates: %v", err)
	}
	if err := seedTLSPeerCSR(workDir); err != nil {
		t.Fatalf("seed tls-peer request: %v", err)
	}
	if err := seedDocumentSigningCSR(workDir); err != nil {
		t.Fatalf("seed document-signing request: %v", err)
	}
	if err := SeedAdminCertificate(workDir); err != nil {
		t.Fatalf("seed admin certificate: %v", err)
	}
	if err := SeedTenantAdminCertificate(workDir); err != nil {
		t.Fatalf("seed tenant admin certificate: %v", err)
	}

	// Commands that passed in this run; a SetupSteps command runs only after
	// all its steps passed.
	passed := map[string]bool{}
	// Values passed cells captured from their output, by CaptureAs
	// placeholder (e.g. the EAB key ID eab create prints).
	captured := map[string]string{}

	for _, cmd := range AllCommands() {
		// Skip commands this cell cannot run, naming the reason
		if reason, skip := SkipReason(cmd, protocol, enabledTags); skip {
			t.Logf("Skipping (%s, %s) %s: %s", cmd.Category, protocol, cmd.Name, reason)
			continue
		}
		if step, ok := failedSetupStep(cmd, passed); ok {
			t.Logf("Skipping (%s, %s) %s: setup step %s did not pass", cmd.Category, protocol, cmd.Name, step)
			continue
		}
		// A Prepare step that fails fails the cell: it never runs, and is
		// never reported as a skip.
		if msg, ok := r.runPrepare(cmd, captured); !ok {
			t.Errorf("(%s, %s) %s: %s", cmd.Category, protocol, cmd.Name, msg)
			results = append(results, &TestResult{Command: cmd, Protocol: protocol, Message: msg})
			passed[cmd.Name] = false
			continue
		}
		// A step that passed but captured no value is a failed setup: the
		// cell never calls the server with the placeholder.
		if step, ok := pendingCapture(cmd, captured); ok {
			t.Logf("Skipping (%s, %s) %s: setup step %s did not pass (no captured value)", cmd.Category, protocol, cmd.Name, step)
			continue
		}

		overrides := commandOverrides(cmd, protocol, runID, keyIDs, workDir, captured)

		// For key-verify, use the captured signature from key-sign
		if cmd.Name == "key-verify" && capturedSignature != "" {
			overrides["Signature"] = capturedSignature
		}

		// A command that needs no server (version, fido2 list-devices, ...)
		// runs in the parent test, not a subtest.
		if !cmd.RequiresServer {
			if result := r.runNoServerCommand(t, protocol, cmd, overrides); result != nil {
				results = append(results, result)
				passed[cmd.Name] = result.Passed
			}
			continue
		}

		t.Run(cmd.Name, func(t *testing.T) {
			result := r.RunCommandTest(t, protocol, cmd, overrides)
			if reason, skip := unsupportedOnBackend(cmd, result); skip {
				t.Skipf("(%s, %s) %s: %s", cmd.Category, protocol, cmd.Name, reason)
			}
			if result.Passed && cmd.VerifyOutput != nil {
				if err := cmd.VerifyOutput(workDir); err != nil {
					result.Passed = false
					result.Message = fmt.Sprintf("output check: %v", err)
					t.Errorf("(%s, %s) %s: %s", cmd.Category, protocol, cmd.Name, result.Message)
				}
			}
			if result.Passed && cmd.VerifyStdout != nil {
				if err := cmd.VerifyStdout(workDir, result.Stdout); err != nil {
					result.Passed = false
					result.Message = fmt.Sprintf("output check: %v", err)
					t.Errorf("(%s, %s) %s: %s", cmd.Category, protocol, cmd.Name, result.Message)
				}
			}
			if result.Passed && cmd.Capture != nil {
				value, err := cmd.Capture(result.Stdout)
				if err != nil {
					result.Passed = false
					result.Message = fmt.Sprintf("capture %s: %v", cmd.CaptureAs, err)
					t.Errorf("(%s, %s) %s: %s", cmd.Category, protocol, cmd.Name, result.Message)
				} else {
					captured[cmd.CaptureAs] = value
				}
			}
			results = append(results, result)
			passed[cmd.Name] = result.Passed

			// Capture signature from key-sign output for use in key-verify
			if cmd.Name == "key-sign" && result.Passed {
				// The signature should be in the stdout, extract it
				sig := strings.TrimSpace(result.Stdout)
				if sig != "" {
					capturedSignature = sig
				}
			}

			logFailedCommand(t, result)
		})
	}

	return results
}

// runNoServerCommand runs a command that needs no server. A failure whose
// output names something this host lacks (unsupportedOnBackend) is logged as
// a named skip and returns nil: the cell has no result. Any other failure
// keeps its result and logs its message and output.
func (r *TestRunner) runNoServerCommand(t *testing.T, protocol ProtocolType, cmd CommandDefinition, overrides map[string]string) *TestResult {
	t.Helper()

	result := r.RunCommandTest(t, protocol, cmd, overrides)
	if reason, skip := unsupportedOnBackend(cmd, result); skip {
		t.Logf("Skipping (%s, %s) %s: %s", cmd.Category, protocol, cmd.Name, reason)
		return nil
	}
	logFailedCommand(t, result)
	return result
}

// logFailedCommand logs the message and redacted output of a failed command.
func logFailedCommand(t *testing.T, result *TestResult) {
	t.Helper()

	if result.Passed {
		return
	}
	t.Logf("Command %s failed: %s", result.Command.Name, result.Message)
	t.Logf("Stdout: %s", redactOutput(result.Stdout))
	t.Logf("Stderr: %s", redactOutput(result.Stderr))
}

// commandOverrides builds the per-cell argument overrides for cmd: unique
// key IDs, a per-protocol CA common name, work-dir file paths and the values
// earlier cells captured (an arg whose Value is a captured placeholder).
func commandOverrides(cmd CommandDefinition, protocol ProtocolType, runID int64, keyIDs map[string]string, workDir string, captured map[string]string) map[string]string {
	overrides := make(map[string]string)
	for _, arg := range cmd.RequiredArgs {
		// BuildCommandArgs reads a positional override by description and a
		// flagged one by flag name (ssh keys --name, frost --key-id).
		if arg.Description == "Key ID" {
			if uniqueID, ok := keyIDs[arg.Value]; ok {
				key := arg.Flag
				if arg.IsPositional {
					key = arg.Description
				}
				overrides[key] = uniqueID
			}
		}
		// Make CA issue CN unique per protocol+run to avoid "certificate
		// already exists". Including the protocol prevents collisions when two
		// RunAllCommandsForProtocol calls share a runID (coarse clock).
		if arg.Flag == "cn" && cmd.Category == CategoryCA {
			// BuildCommandArgs reads non-positional overrides by flag.
			overrides[arg.Flag] = fmt.Sprintf("%s-%s-%d", arg.Value, protocol, runID)
		}
		// A TPM policy name is unique per tenant, so every policy command uses the per protocol+run name.
		if arg.IsPositional && arg.Description == "Policy name" && cmd.Category == CategoryPolicy {
			overrides[arg.Description] = fmt.Sprintf("%s-%s-%d", arg.Value, protocol, runID)
		}
		if strings.Contains(arg.Value, MatrixWorkDir) {
			key := arg.Flag
			if arg.IsPositional {
				key = arg.Description
			}
			overrides[key] = strings.ReplaceAll(arg.Value, MatrixWorkDir, workDir)
		}
	}
	// Create-chain identifiers get a per-transport name, keyed the way
	// BuildCommandArgs reads overrides (positional by description).
	names := perTransportNames(protocol, runID)
	for _, arg := range append(slices.Clone(cmd.RequiredArgs), cmd.OptionalArgs...) {
		name, ok := names[arg.Value]
		if !ok {
			continue
		}
		key := arg.Flag
		if arg.IsPositional {
			key = arg.Description
		}
		overrides[key] = name
	}
	for _, arg := range append(slices.Clone(cmd.RequiredArgs), cmd.OptionalArgs...) {
		value, ok := captured[arg.Value]
		if !ok {
			continue
		}
		key := arg.Flag
		if arg.IsPositional {
			key = arg.Description
		}
		overrides[key] = value
	}
	return overrides
}

// pendingCapture reports the command whose captured value cmd names but no
// earlier cell captured; the cell then fails its setup instead of calling
// the server with the placeholder.
func pendingCapture(cmd CommandDefinition, captured map[string]string) (string, bool) {
	for _, arg := range append(slices.Clone(cmd.RequiredArgs), cmd.OptionalArgs...) {
		if !strings.HasPrefix(arg.Value, capturePlaceholderPrefix) {
			continue
		}
		if _, ok := captured[arg.Value]; ok {
			continue
		}
		for _, producer := range AllCommands() {
			if producer.CaptureAs == arg.Value {
				return producer.Name, true
			}
		}
		return arg.Value, true
	}
	return "", false
}

// runPrepare runs cmd's Prepare step, if any, and stores the values it
// returns in captured. It reports false with the failure on an error or on
// an empty value; a cell never runs on a value its setup did not produce.
func (r *TestRunner) runPrepare(cmd CommandDefinition, captured map[string]string) (string, bool) {
	if cmd.Prepare == nil {
		return "", true
	}
	values, err := cmd.Prepare(context.Background(), r)
	if err != nil {
		return fmt.Sprintf("setup: %v", err), false
	}
	if len(values) == 0 {
		return "setup: prepare returned no value", false
	}
	for placeholder, value := range values {
		if value == "" {
			return fmt.Sprintf("setup: prepare returned an empty %s", placeholder), false
		}
		captured[placeholder] = value
	}
	return "", true
}

// Helper functions

func getProjectRoot() string {
	// Walk up from the working directory (go test runs in the package
	// directory) to the module root. runtime.Caller is not used: under
	// -trimpath (#2309) it yields the module path, not a disk path.
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// CreateTempKeyDir creates a temporary key directory for tests
func CreateTempKeyDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	return dir
}

// GenerateUniqueKeyID generates a unique key ID for tests
func GenerateUniqueKeyID(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
}

// uniqueKeyIDs maps each key identifier that appears literally in a command
// definition to a per-run unique one.
//
// The suite runs every command against every protocol in a single process, so a
// literal identifier is created by the first protocol and then collides on the
// remaining five with "key already exists". A command whose key ID is missing
// from this map therefore passes exactly once and fails five times, which reads
// as a protocol-specific defect rather than a test-fixture one.
//
// TestEveryKeyIDIsUniquified pins the correspondence, so a new command
// definition that forgets an entry fails in the unit suite rather than ten
// minutes into a container run.
func uniqueKeyIDs(runID int64) map[string]string {
	return map[string]string{
		"test-rsa-key":     fmt.Sprintf("test-rsa-key-%d", runID),
		"test-ecdsa-key":   fmt.Sprintf("test-ecdsa-key-%d", runID),
		"test-ed25519-key": fmt.Sprintf("test-ed25519-key-%d", runID),
		"test-key":         fmt.Sprintf("test-rsa-key-%d", runID), // Use RSA key for sign/verify/delete
		"frost-test-key":   fmt.Sprintf("frost-test-key-%d", runID),
		"frost-dealer-key": fmt.Sprintf("frost-dealer-key-%d", runID),

		"test-symmetric-exportable":  fmt.Sprintf("test-symmetric-exportable-%d", runID),
		"test-symmetric-sensitive":   fmt.Sprintf("test-symmetric-sensitive-%d", runID),
		"test-import-key":            fmt.Sprintf("test-import-key-%d", runID),
		"test-reimported-exportable": fmt.Sprintf("test-reimported-exportable-%d", runID),
		"it-tpm2-policy-key":         fmt.Sprintf("it-tpm2-policy-key-%d", runID),
		matrixSSHKey:                 fmt.Sprintf("%s-%d", matrixSSHKey, runID),
		matrixTLSKey:                 fmt.Sprintf("%s-%d", matrixTLSKey, runID),
	}
}

// perTransportNames maps each literal create-chain identifier (tenant,
// user, OIDC credential, backend credential) to a name unique to the
// protocol and run, so the chains of two transports never collide on the
// shared server. The email keeps its domain. The client-certificate thumbprint,
// which belongs to one user of a tenant, becomes a SHA-256 digest of the
// protocol and run.
func perTransportNames(protocol ProtocolType, runID int64) map[string]string {
	thumbprint := sha256.Sum256(fmt.Appendf(nil, "it-cert-%s-%d", protocol, runID))
	names := map[string]string{
		baseCertThumbprint:    base64.RawURLEncoding.EncodeToString(thumbprint[:]),
		"it-user@example.com": fmt.Sprintf("it-user-%s-%d@example.com", protocol, runID),
	}
	for _, base := range []string{"it-tenant", "it-user", "it-oidc", "it-credential", "it-admin", "it-tenant-admin"} {
		names[base] = fmt.Sprintf("%s-%s-%d", base, protocol, runID)
	}
	return names
}

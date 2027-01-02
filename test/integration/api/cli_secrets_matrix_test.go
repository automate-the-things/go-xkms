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

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/test/integration/api/commands"
)

// Skip reasons of the secrets cells that cannot run in the integration
// stack (row #2321 slice d).
const (
	skipPasskey = "needs a FIDO2 security key attached to the CLI host; " +
		"the integration stack has none"
	skipRecoveryCode = "the vault was initialized before this run, so its " +
		"one-time recovery code was never shown to the test"
	skipEmbeddedSession = "the embedded transport starts a fresh in-process " +
		"server per invocation, so the vault session opened by " +
		"\"password unlock\" does not outlive that command"
	skipPIVToken = "the backend needs a physical PIV token for this verb"
)

// secretsState carries what one transport's workflow leaves for the next:
// the vault's current one-time recovery code.
type secretsState struct {
	recoveryCode string
}

// secretsWorkflow runs the password, pin and piv commands of the CLI
// matrix on one transport, each after the steps it needs
// (commands.SecretsSetupOrder).
type secretsWorkflow struct {
	runner   *commands.TestRunner
	protocol commands.ProtocolType
	state    *secretsState
}

// TestCLISecretsMatrix runs every password, pin and piv verb on every CLI
// transport through cfg.CreateClient; a cell that cannot run names why.
func TestCLISecretsMatrix(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)
	runner = runner.WithBackend("software")
	state := &secretsState{}

	for _, protocol := range commands.CLIProtocols() {
		t.Run(string(protocol), func(t *testing.T) {
			if !isProtocolAvailable(t, runner, protocol) {
				t.Fatalf("Protocol %s not available - server must be running", protocol)
			}
			if gap := runnerIdentityGap(runner, protocol); gap != "" {
				t.Fatalf("[%s] the secrets workflows need an authenticated caller: %s", protocol, gap)
			}
			w := &secretsWorkflow{runner: runner, protocol: protocol, state: state}
			t.Run("password", w.family(commands.CategoryPassword, w.password))
			t.Run("pin", w.family(commands.CategoryPIN, w.pin))
			t.Run("piv", w.family(commands.CategoryPIV, w.piv))
		})
	}
}

// runnerIdentityGap returns why the runner cannot authenticate on protocol, or
// "" when it can: a remote transport needs a client certificate and key that
// exist, or a token; the embedded transport runs in-process and needs none.
func runnerIdentityGap(r *commands.TestRunner, protocol commands.ProtocolType) string {
	if protocol == commands.ProtocolEmbedded || r.Token != "" {
		return ""
	}
	if r.ClientCert == "" || r.ClientKey == "" {
		return "no client certificate and key (KEYSTORE_TLS_CERT, KEYSTORE_TLS_KEY) and no token (KEYSTORE_TOKEN)"
	}
	for _, f := range []string{r.ClientCert, r.ClientKey} {
		if _, err := os.Stat(f); err != nil {
			return "client credential file unreadable: " + err.Error()
		}
	}
	return ""
}

// authRefusal reports whether a command's output is the server refusing an
// unauthenticated or unauthorized caller.
func authRefusal(output string) bool {
	out := strings.ToLower(output)
	for _, marker := range []string{
		"unauthenticated", "permissiondenied", "permission denied",
		"401 unauthorized", "403 forbidden", "authentication required",
	} {
		if strings.Contains(out, marker) {
			return true
		}
	}
	return false
}

// family wraps a workflow so a transport that lacks the family's services
// (commands.SecretsWorkflowSkip) is skipped with its reason before any cell
// runs.
func (w *secretsWorkflow) family(category commands.CommandCategory, run func(*testing.T)) func(*testing.T) {
	return func(t *testing.T) {
		if reason, skip := commands.SecretsWorkflowSkip(category, w.protocol); skip {
			t.Skip(reason)
		}
		run(t)
	}
}

// command returns the matrix command name.
func (w *secretsWorkflow) command(t testing.TB, name string) commands.CommandDefinition {
	t.Helper()
	cmd, ok := commands.SecretsCommand(name)
	if !ok {
		t.Fatalf("no secrets command %q", name)
	}
	return cmd
}

// exec runs a command outside a cell: a setup or cleanup step.
func (w *secretsWorkflow) exec(t testing.TB, cmd commands.CommandDefinition, overrides map[string]string) *commands.TestResult {
	t.Helper()
	result := w.runner.RunCommandTest(t, w.protocol, cmd, overrides)
	if !result.Passed {
		t.Logf("[%s] %s: %s\nstdout: %s\nstderr: %s", w.protocol, cmd.Name, result.Message, commands.RedactOutput(result.Stdout), commands.RedactOutput(result.Stderr))
	}
	return result
}

// cell runs one matrix cell as a subtest and returns its stdout and whether
// it ran and passed. Each override set is tried in turn; the first that
// passes is the cell's result.
func (w *secretsWorkflow) cell(t *testing.T, name string, variants ...map[string]string) (string, bool) {
	t.Helper()
	cmd := w.command(t, name)
	if len(variants) == 0 {
		variants = []map[string]string{nil}
	}
	var stdout string
	passed := false
	t.Run(name, func(t *testing.T) {
		var last *commands.TestResult
		for _, overrides := range variants {
			last = w.exec(t, cmd, overrides)
			if last.Passed {
				stdout, passed = last.Stdout, true
				return
			}
		}
		if authRefusal(last.Stdout + last.Stderr) {
			t.Fatalf("[%s] %s was refused as unauthenticated or unauthorized: %s\nstderr: %s",
				w.protocol, name, last.Message, last.Stderr)
		}
		w.skipKnown(t, cmd, last)
		t.Fatalf("[%s] %s failed: %s\nstdout: %s\nstderr: %s",
			w.protocol, name, last.Message, commands.RedactOutput(last.Stdout), commands.RedactOutput(last.Stderr))
	})
	return stdout, passed
}

// skipKnown skips a failed cell whose failure is one of the named
// environment limits rather than a defect. A command that ended without an
// answer of its own names none, whatever it printed before.
func (w *secretsWorkflow) skipKnown(t testing.TB, cmd commands.CommandDefinition, result *commands.TestResult) {
	t.Helper()
	if result.NoAnswer() {
		return
	}
	output := strings.ToLower(result.Stdout + result.Stderr)
	if cmd.Category == commands.CategoryPassword && w.protocol == commands.ProtocolEmbedded &&
		strings.Contains(output, "locked") {
		t.Skip(skipEmbeddedSession)
	}
	if reason, skip := commands.PIVSkipReason(output); cmd.Category == commands.CategoryPIV && skip {
		t.Skipf("%s: %s", reason, strings.TrimSpace(result.Stderr))
	}
	if cmd.Category == commands.CategoryPIV &&
		(strings.Contains(output, "physical") || strings.Contains(output, "smart card")) {
		t.Skipf("%s: %s", skipPIVToken, strings.TrimSpace(result.Stderr))
	}
}

// vaultSetup leaves the caller's personal vault initialized and locked, so
// the password-unlock cell runs from the same state whatever an earlier
// transport or run left: an open session (the first enrollment and a
// recovery open one, and a run that stops before "password lock" leaves it
// open) is locked first. A vault with no factor is initialized by the first
// enrollment, which shows the recovery code once and opens the session, so
// the session is locked again. A cleanup locks the session the workflow
// opens, so the next transport or run starts locked too.
func (w *secretsWorkflow) vaultSetup(t testing.TB) {
	t.Helper()
	lock := w.command(t, "password-lock")
	lockQuietly := func() {
		// "Already locked" is the state wanted; a lock that fails for any
		// other reason shows up as the unlock cell's failure.
		w.runner.RunCommandTest(t, w.protocol, lock, nil)
	}
	t.Cleanup(lockQuietly)
	lockQuietly()

	unlock := w.exec(t, w.command(t, "password-unlock"), nil)
	switch {
	case unlock.Passed:
	case !unlock.NoAnswer() && commands.VaultNotInitialized(unlock.Stdout+unlock.Stderr):
		result := w.exec(t, w.command(t, "password-vault-enroll"), map[string]string{
			"passphrase": commands.SecretsVaultPassphrase,
			"label":      "it-matrix-first",
		})
		if !result.Passed {
			t.Fatalf("[%s] vault initialization failed: %s", w.protocol, result.Message)
		}
		w.state.recoveryCode = w.setupField(t, "password-vault-enroll", "recoverycode", result.Stdout, true)
	default:
		t.Fatalf("[%s] the vault has a factor but the matrix passphrase does not unlock it: %s\nstdout: %s\nstderr: %s",
			w.protocol, unlock.Message, commands.RedactOutput(unlock.Stdout), commands.RedactOutput(unlock.Stderr))
	}
	if result := w.exec(t, lock, nil); !result.Passed {
		t.Fatalf("[%s] locking the vault before the unlock cell failed: %s", w.protocol, result.Message)
	}
}

// skipCell records a cell that cannot run, with its reason.
func skipCell(t *testing.T, name, reason string) {
	t.Helper()
	t.Run(name, func(t *testing.T) { t.Skip(reason) })
}

// setupFailer is the part of testing.TB the setup output checks use.
type setupFailer interface {
	Helper()
	Fatalf(format string, args ...any)
}

// setupID returns the "id" a setup cell printed. A setup cell that exited
// zero must print valid JSON with a nonempty ID; when it does not, the
// workflow stops here, so its dependent cells are never skipped for a cell
// that passed. A cell that failed already failed its subtest.
func (w *secretsWorkflow) setupID(t setupFailer, name, out string, passed bool) string {
	t.Helper()
	return w.setupField(t, name, "id", out, passed)
}

// setupField is setupID for any JSON field: a passing producer cell must
// print the field nonempty, or the workflow stops here with its stdout.
func (w *secretsWorkflow) setupField(t setupFailer, name, field, out string, passed bool) string {
	t.Helper()
	if !passed {
		return ""
	}
	value := jsonValue(out, field)
	if value == "" {
		t.Fatalf("[%s] %s exited zero without a JSON response carrying a nonempty %s\nstdout: %s",
			w.protocol, name, field, commands.RedactOutput(out))
	}
	return value
}

func (w *secretsWorkflow) password(t *testing.T) {
	w.cell(t, "password-vault-status")

	w.vaultSetup(t)
	skipCell(t, "password-unlock-passkey", skipPasskey)
	if _, ok := w.cell(t, "password-unlock"); !ok {
		return
	}
	w.cell(t, "password-status")
	w.cell(t, "password-access-mode")

	out, added := w.cell(t, "password-add")
	entryID := w.setupID(t, "password-add", out, added)
	entry := map[string]string{commands.ArgEntryID: entryID}
	if entryID != "" {
		w.cell(t, "password-get", entry)
		w.cell(t, "password-list")
		w.cell(t, "password-update", entry)
	} else {
		for _, name := range []string{"password-get", "password-list", "password-update"} {
			skipCell(t, name, "needs the entry ID \"password add\" returns, and that cell failed")
		}
	}
	w.cell(t, "password-generate")

	skipCell(t, "password-vault-enroll-passkey", skipPasskey)
	out, enrolled := w.cell(t, "password-vault-enroll")
	if factorID := w.setupID(t, "password-vault-enroll", out, enrolled); factorID != "" {
		out, rotated := w.cell(t, "password-vault-rotate", map[string]string{"factor-id": factorID})
		if rotatedID := w.setupID(t, "password-vault-rotate", out, rotated); rotatedID != "" {
			w.cell(t, "password-vault-remove", map[string]string{"factor-id": rotatedID})
		} else {
			skipCell(t, "password-vault-remove", "needs the factor ID \"password vault rotate\" returns, and that cell failed")
		}
	} else {
		skipCell(t, "password-vault-rotate", "needs the factor ID \"password vault enroll\" returns, and that cell failed")
		skipCell(t, "password-vault-remove", "needs the factor ID \"password vault enroll\" returns, and that cell failed")
	}

	skipCell(t, "password-vault-recover-passkey", skipPasskey)
	if w.state.recoveryCode == "" {
		skipCell(t, "password-vault-recover", skipRecoveryCode)
	} else if out, ok := w.cell(t, "password-vault-recover",
		map[string]string{"recovery-code": w.state.recoveryCode}); ok {
		// The old code stops working; the next transport uses the new one.
		w.state.recoveryCode = w.setupField(t, "password-vault-recover", "recoverycode", out, true)
		if recoveredID := jsonValue(out, "id"); recoveredID != "" {
			w.exec(t, w.command(t, "password-vault-remove"), map[string]string{"factor-id": recoveredID})
		}
	}

	if entryID != "" {
		w.cell(t, "password-delete", entry)
	} else {
		skipCell(t, "password-delete", "needs the entry ID \"password add\" returns, and that cell failed")
	}
	w.cell(t, "password-lock")
}

func (w *secretsWorkflow) pin(t *testing.T) {
	soChange := w.command(t, "pin-so-change")
	userChange := w.command(t, "pin-user-change")
	restoreSO := func(t testing.TB) bool {
		t.Helper()
		return w.exec(t, soChange, map[string]string{
			"current-pin": commands.SecretsSOPINAlt,
			"new-pin":     commands.SecretsSOPIN,
		}).Passed
	}
	restoreUser := func(t testing.TB) bool {
		t.Helper()
		// A run that stopped after failed verifies can leave the user PIN
		// locked out; the SO PIN, now the matrix PIN, clears that first.
		w.exec(t, w.command(t, "pin-lockout-reset"), nil)
		return w.exec(t, userChange, map[string]string{
			"current-pin": commands.SecretsUserPINAlt,
			"new-pin":     commands.SecretsUserPIN,
		}).Passed
	}

	if !w.pinSet(t, "pin-so-set", "pin-so-verify", restoreSO) {
		return
	}
	w.cell(t, "pin-so-verify")
	if _, changed := w.cell(t, "pin-so-change"); changed && !restoreSO(t) {
		t.Fatalf("[%s] restoring the SO PIN failed", w.protocol)
	}

	if !w.pinSet(t, "pin-user-set", "pin-user-verify", restoreUser) {
		return
	}
	w.cell(t, "pin-user-verify")
	if _, changed := w.cell(t, "pin-user-change"); changed && !restoreUser(t) {
		t.Fatalf("[%s] restoring the user PIN failed", w.protocol)
	}
	w.cell(t, "pin-lockout")
	w.cell(t, "pin-lockout-reset")
}

// pinSet runs a set cell (pin-so-set or pin-user-set) so the cells after it
// start from the matrix PIN whatever an earlier transport or run left. The
// PIN service has no reset verb: on a stack whose PIN is unset the set must
// pass; on one whose PIN is set it must be refused as already set
// (commands.PINAlreadySet), the verb's answer through this transport, and
// the PIN must then verify as the matrix PIN, after restore moves it back
// from the alternate PIN a change cell of an interrupted run leaves. Any
// other outcome fails the cell.
func (w *secretsWorkflow) pinSet(t *testing.T, set, verify string, restore func(testing.TB) bool) bool {
	t.Helper()
	ok := false
	t.Run(set, func(t *testing.T) { ok = w.pinSetCell(t, set, verify, restore) })
	return ok
}

// pinSetCell is the cell pinSet runs. Only a verify that ran to its end says
// whether the PIN is the matrix PIN: one that gave no answer fails the cell,
// before the restore and after it.
func (w *secretsWorkflow) pinSetCell(t testing.TB, set, verify string, restore func(testing.TB) bool) bool {
	t.Helper()
	cmd := w.command(t, set)
	check := w.command(t, verify)
	result := w.exec(t, cmd, nil)
	if result.Passed {
		return true
	}
	output := result.Stdout + result.Stderr
	if authRefusal(output) {
		t.Fatalf("[%s] %s was refused as unauthenticated or unauthorized: %s\nstderr: %s",
			w.protocol, set, result.Message, result.Stderr)
	}
	if result.NoAnswer() || !commands.PINAlreadySet(output) {
		w.skipKnown(t, cmd, result)
		t.Fatalf("[%s] %s failed: %s\nstdout: %s\nstderr: %s",
			w.protocol, set, result.Message, commands.RedactOutput(result.Stdout), commands.RedactOutput(result.Stderr))
	}
	verified := func() bool {
		t.Helper()
		result := w.exec(t, check, nil)
		if result.NoAnswer() {
			t.Fatalf("[%s] %s after %s gave no answer: %s\nstdout: %s\nstderr: %s", w.protocol, verify, set,
				result.Message, commands.RedactOutput(result.Stdout), commands.RedactOutput(result.Stderr))
		}
		return result.Passed
	}
	if verified() || (restore(t) && verified()) {
		t.Logf("[%s] %s: the PIN was already set and the set was refused as already set; it verifies as the matrix PIN", w.protocol, set)
		return true
	}
	t.Fatalf("[%s] %s: the PIN is already set to neither the matrix PIN nor the alternate PIN a change cell leaves; "+
		"the PIN service has no reset, so the workflow needs a stack whose PIN store it set", w.protocol, set)
	return false
}

func (w *secretsWorkflow) piv(t *testing.T) {
	all := []string{"piv-generate", "piv-get", "piv-csr", "piv-export", "piv-store", "piv-import", "piv-delete"}
	slots := []string{commands.SecretsPIVSlot, commands.SecretsPIVStoreSlot, commands.SecretsPIVImportSlot}

	// The workflow writes slots 9a, 9c and 9d. It runs only when "piv list"
	// shows them empty, and its cleanup deletes only what this run wrote, so
	// a certificate it did not create is never removed.
	listed, ok := w.cell(t, "piv-list")
	if !ok {
		for _, name := range all {
			skipCell(t, name, "needs \"piv list\" to show the matrix slots empty, and that cell failed")
		}
		return
	}
	occupied, err := commands.PIVOccupiedSlots(listed, slots...)
	if err != nil {
		t.Errorf("[%s] piv-list passed but its output is not a slot list: %v\nstdout: %s", w.protocol, err, listed)
		return
	}
	if len(occupied) > 0 {
		for _, name := range all {
			skipCell(t, name, fmt.Sprintf("slots %v already hold a certificate or key this run did not create; the PIV workflow needs a disposable PIV store with slots %v empty", occupied, slots))
		}
		return
	}
	remove := w.command(t, "piv-delete")
	var written []string
	t.Cleanup(func() {
		for _, slot := range written {
			w.exec(t, remove, map[string]string{commands.ArgPIVSlot: slot})
		}
	})
	wrote := func(slot string, ok bool) {
		if ok {
			written = append(written, slot)
		}
	}

	_, generated := w.cell(t, "piv-generate")
	wrote(commands.SecretsPIVSlot, generated)
	if !generated {
		for _, name := range []string{"piv-get", "piv-csr", "piv-export", "piv-store", "piv-import", "piv-delete"} {
			skipCell(t, name, "needs the key \"piv generate\" creates, and that cell failed")
		}
		return
	}
	w.cell(t, "piv-get")
	w.cell(t, "piv-csr")
	out, exported := w.cell(t, "piv-export")

	certFile := ""
	if exported {
		// A passing export must print a certificate that parses; malformed
		// output fails the workflow instead of skipping its dependents.
		cert, err := commands.PIVExportCertificate(out)
		if err != nil {
			t.Errorf("[%s] piv-export passed but printed no valid certificate: %v\nstdout: %s", w.protocol, err, out)
		} else {
			certFile = filepath.Join(t.TempDir(), "piv.pem")
			if err := os.WriteFile(certFile, cert, 0o600); err != nil {
				t.Fatalf("write %s: %v", certFile, err)
			}
		}
	}
	if certFile == "" {
		reason := "needs the certificate \"piv export\" prints, and that cell failed"
		if exported {
			reason = "needs the certificate \"piv export\" prints, and its output is not a valid certificate"
		}
		skipCell(t, "piv-store", reason)
		skipCell(t, "piv-import", reason)
	} else {
		_, stored := w.cell(t, "piv-store", map[string]string{"cert-file": certFile})
		wrote(commands.SecretsPIVStoreSlot, stored)
		_, imported := w.cell(t, "piv-import", map[string]string{"cert-file": certFile})
		wrote(commands.SecretsPIVImportSlot, imported)
	}
	if _, deleted := w.cell(t, "piv-delete"); deleted {
		written = slices.DeleteFunc(written, func(s string) bool { return s == commands.SecretsPIVSlot })
	}
}

// jsonValue returns the first string or number in the JSON object of output
// whose key, lower-cased and without '_' or '-', is name.
func jsonValue(output, name string) string {
	start, end := strings.Index(output, "{"), strings.LastIndex(output, "}")
	if start < 0 || end <= start {
		return ""
	}
	var doc any
	if err := json.Unmarshal([]byte(output[start:end+1]), &doc); err != nil {
		return ""
	}
	return findJSONValue(doc, name)
}

func findJSONValue(doc any, name string) string {
	switch v := doc.(type) {
	case map[string]any:
		for key, value := range v {
			norm := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(key))
			if norm != name {
				continue
			}
			switch s := value.(type) {
			case string:
				return s
			case float64:
				return strconv.FormatFloat(s, 'f', -1, 64)
			}
		}
		for _, value := range v {
			if found := findJSONValue(value, name); found != "" {
				return found
			}
		}
	case []any:
		for _, value := range v {
			if found := findJSONValue(value, name); found != "" {
				return found
			}
		}
	}
	return ""
}

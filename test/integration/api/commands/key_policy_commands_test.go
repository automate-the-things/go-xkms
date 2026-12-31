//go:build integration

package commands

import (
	"slices"
	"strings"
	"testing"
)

// keyPolicyVerbs is the verb set row #2321 slice (f) requires in the CLI
// matrix: the key lifecycle verbs beyond generate/list/info/sign/verify/delete
// and the full TPM policy verb set but "tpm policy update", which needs a
// CoRIM signed under a reference signer the integration xkmsd lacks (see
// PolicyCommands).
var keyPolicyVerbs = [][]string{
	{"key", "rotate"},
	{"key", "import"},
	{"key", "export"},
	{"key", "get-import-params"},
	{"key", "wrap"},
	{"key", "unwrap"},
	{"key", "attest"},
	{"key", "versions"},
	{"key", "rotate-all"},
	{"key", "version", "enable"},
	{"key", "version", "disable"},
	{"key", "version", "retire"},
	{"key", "version", "enable-all"},
	{"key", "version", "disable-all"},
	{"key", "policy"},
	{"tpm", "policy", "create"},
	{"tpm", "policy", "list"},
	{"tpm", "policy", "get"},
	{"tpm", "policy", "verify"},
	{"tpm", "policy", "objects"},
	{"tpm", "policy", "revoke"},
	{"tpm", "policy", "describe"},
	{"tpm", "policy", "auto-unseal"},
	{"tpm", "policy", "delete"},
	{"tpm", "authority", "rotate"},
}

func TestKeyPolicyVerbsDeclared(t *testing.T) {
	declared := map[string]bool{}
	for _, def := range AllCommands() {
		declared[strings.Join(def.Command, " ")] = true
	}
	for _, verb := range keyPolicyVerbs {
		if !declared[strings.Join(verb, " ")] {
			t.Errorf("xkmsctl %s has no command definition in the CLI matrix", strings.Join(verb, " "))
		}
	}
}

// TestKeyPolicySetupDeclared fails when a key or policy command needs setup
// but names no setup step (it would only ever be skipped), or names a step
// that does not run before it in the one ordered pass.
func TestKeyPolicySetupDeclared(t *testing.T) {
	position := map[string]int{}
	all := AllCommands()
	for i, def := range all {
		position[def.Name] = i
	}
	lastPolicy := ""
	for i, def := range all {
		if def.Category != CategoryKey && def.Category != CategoryPolicy {
			continue
		}
		if def.Category == CategoryPolicy {
			lastPolicy = def.Name
		}
		if def.RequiresSetup && len(def.SetupSteps) == 0 {
			t.Errorf("%s requires setup but declares no SetupSteps", def.Name)
		}
		for _, step := range def.SetupSteps {
			at, ok := position[step]
			if !ok {
				t.Errorf("%s: setup step %q is not a declared command", def.Name, step)
				continue
			}
			if at >= i {
				t.Errorf("%s: setup step %q runs after it", def.Name, step)
			}
		}
	}
	if lastPolicy != "tpm-policy-delete" {
		t.Errorf("tpm-policy-delete must be the last policy command, got %s", lastPolicy)
	}
}

// TestKeyPolicyLooksUpATPMKey pins key-policy's setup to a TPM2 key: the
// lookup reads the TPM policy assignment registry, which only the tpm2
// backend writes, so a software key answers ErrNotAssigned on every
// transport.
func TestKeyPolicyLooksUpATPMKey(t *testing.T) {
	byName := map[string]CommandDefinition{}
	for _, def := range AllCommands() {
		byName[def.Name] = def
	}
	policy, ok := byName["key-policy"]
	if !ok {
		t.Fatal("key-policy is not declared")
	}
	if len(policy.SetupSteps) != 1 {
		t.Fatalf("key-policy SetupSteps = %v, want one TPM2 key generation", policy.SetupSteps)
	}
	setup, ok := byName[policy.SetupSteps[0]]
	if !ok {
		t.Fatalf("setup step %q is not declared", policy.SetupSteps[0])
	}
	runner := NewTestRunner().WithBackend("software")
	args := runner.BuildCommandArgs(setup, nil)
	if !containsPair(args, "--backend", "tpm2") || containsPair(args, "--backend", "software") {
		t.Errorf("setup %s args %v: want --backend tpm2 and no runner backend", setup.Name, args)
	}
	keyID := policy.RequiredArgs[0].Value
	if !slices.Contains(args, keyID) {
		t.Errorf("setup %s args %v do not generate key-policy's key %q", setup.Name, args, keyID)
	}
}

// containsPair reports whether args holds flag immediately followed by value.
func containsPair(args []string, flag, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}

// TestKeyPolicyCellsPerTransport checks every verb has a cell on each CLI
// transport that either runs or is skipped with a named reason, and that no
// key or policy command is skipped for RequiresSetup alone.
func TestKeyPolicyCellsPerTransport(t *testing.T) {
	tags := []string{"frost"}
	for _, protocol := range CLIProtocols() {
		for _, verb := range keyPolicyVerbs {
			joined := strings.Join(verb, " ")
			found := false
			for _, def := range AllCommands() {
				if strings.Join(def.Command, " ") != joined {
					continue
				}
				found = true
				reason, skip := SkipReason(def, protocol, tags)
				if skip && reason == "" {
					t.Errorf("(%s, %s) %s skipped without a reason", def.Category, protocol, def.Name)
				}
				// No verb may skip for RequiresSetup alone (skipChain); named
				// capability skips (no policy service, no embedded key
				// versions, the embedded import ceremony) are explicit.
				if skip && def.RequiresSetup && reason == skipChain {
					t.Errorf("(%s, %s) %s skipped for setup: %s", def.Category, protocol, def.Name, reason)
				}
			}
			if !found {
				t.Errorf("(%s) xkmsctl %s has no cell", protocol, joined)
			}
		}
	}
}

// TestPolicyCellsRunOnServerTransports: the API fixture enables the tpm2
// simulator backend (config.test.yaml backends.tpm2), so xkmsd installs the
// TPM policy service (pkg/server/backend_tpm2.go initTPMPolicyService) and
// every server transport serves the policy family. Only embedded, whose
// service installs no policy service, skips it, with a named reason.
func TestPolicyCellsRunOnServerTransports(t *testing.T) {
	tags := []string{"frost"}
	policyCells := 0
	for _, def := range AllCommands() {
		if def.Category != CategoryPolicy {
			continue
		}
		policyCells++
		for _, protocol := range CLIProtocols() {
			reason, skip := MatrixSkipReason(def, protocol, tags)
			if protocol == ProtocolEmbedded {
				if !skip || reason != ReasonEmbeddedNoPolicyService {
					t.Errorf("(policy, embedded) %s: skip=%v reason=%q, want %q",
						def.Name, skip, reason, ReasonEmbeddedNoPolicyService)
				}
				continue
			}
			if skip {
				t.Errorf("(policy, %s) %s skipped: %s", protocol, def.Name, reason)
			}
		}
	}
	if policyCells == 0 {
		t.Fatal("no policy cells declared")
	}
}

// TestUnsupportedOnBackendSkipsAttest checks key attest on a backend without
// attestation becomes a named skip, and a pass is never skipped.
func TestUnsupportedOnBackendSkipsAttest(t *testing.T) {
	var attest CommandDefinition
	for _, def := range KeyCommands() {
		if def.Name == "key-attest" {
			attest = def
		}
	}
	if attest.Name == "" {
		t.Fatal("key-attest not declared")
	}
	reason, skip := unsupportedOnBackend(attest, &TestResult{Stderr: "error: attestation not supported by backend software"})
	if !skip || reason == "" {
		t.Errorf("unsupported attest not skipped with a reason: %q %v", reason, skip)
	}
	if _, skip := unsupportedOnBackend(attest, &TestResult{Passed: true}); skip {
		t.Error("passing attest skipped")
	}
	if _, skip := unsupportedOnBackend(attest, &TestResult{Stderr: "connection refused"}); skip {
		t.Error("unrelated failure skipped")
	}
}

func TestFailedSetupStep(t *testing.T) {
	def := CommandDefinition{SetupSteps: []string{"a", "b"}}
	if step, ok := failedSetupStep(def, map[string]bool{"a": true}); !ok || step != "b" {
		t.Errorf("got %q %v, want b", step, ok)
	}
	if _, ok := failedSetupStep(def, map[string]bool{"a": true, "b": true}); ok {
		t.Error("all steps passed but reported failed")
	}
}

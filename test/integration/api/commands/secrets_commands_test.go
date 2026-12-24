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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestPIVExportCertificate: the certificate "piv export" prints must decode
// as PEM and parse as X.509; malformed output is an error, so the matrix
// fails instead of skipping the cells that need the certificate.
func TestPIVExportCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "piv"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	valid := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	got, err := PIVExportCertificate("slot 9a:\n" + valid)
	if err != nil {
		t.Fatalf("valid export: %v", err)
	}
	if block, _ := pem.Decode(got); block == nil || string(block.Bytes) != string(der) {
		t.Fatalf("valid export: got %q, want the exported certificate", got)
	}

	for name, out := range map[string]string{
		"no PEM":         "exported\n",
		"truncated PEM":  "-----BEGIN CERTIFICATE-----\nMIIB\n",
		"not X.509":      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})),
		"wrong PEM type": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	} {
		if _, err := PIVExportCertificate(out); err == nil {
			t.Errorf("%s: PIVExportCertificate accepted %q", name, out)
		}
	}
}

// secretsFamilyVerbs lists every password, pin and piv verb that row #2321
// slice (d) puts in the CLI family x transport matrix.
var secretsFamilyVerbs = map[CommandCategory][]string{
	CategoryPassword: {
		"password unlock", "password status", "password add", "password get",
		"password list", "password update", "password access-mode",
		"password generate", "password lock", "password delete",
		"password vault status", "password vault enroll", "password vault rotate",
		"password vault recover", "password vault remove",
	},
	CategoryPIN: {
		"pin so-set", "pin so-verify", "pin so-change", "pin user-set",
		"pin user-verify", "pin user-change", "pin lockout", "pin lockout-reset",
	},
	CategoryPIV: {
		"piv list", "piv generate", "piv get", "piv csr", "piv export",
		"piv store", "piv import", "piv delete",
	},
}

func TestSecretsFamiliesCoverEveryVerb(t *testing.T) {
	for category, verbs := range secretsFamilyVerbs {
		got := map[string]CommandDefinition{}
		for _, cmd := range CommandsByCategory(category) {
			got[strings.Join(cmd.Command, " ")] = cmd
		}
		for _, verb := range verbs {
			cmd, ok := got[verb]
			if !ok {
				t.Errorf("%s: verb %q has no matrix command", category, verb)
				continue
			}
			if !cmd.RequiresServer {
				t.Errorf("%s: %q must run through the server (cfg.CreateClient)", category, verb)
			}
		}
	}
}

func TestSecretsFamiliesInAllCommands(t *testing.T) {
	seen := map[CommandCategory]int{}
	for _, cmd := range AllCommands() {
		seen[cmd.Category]++
	}
	for category, verbs := range secretsFamilyVerbs {
		if seen[category] != len(verbs) {
			t.Errorf("AllCommands: %s has %d commands, want %d", category, seen[category], len(verbs))
		}
	}
}

// TestSecretsMatrixCells checks that every password, pin and piv family has a
// cell on each of the six transports, and that a cell with no standalone run
// names why.
func TestSecretsMatrixCells(t *testing.T) {
	for category := range secretsFamilyVerbs {
		if !slices.Contains(CommandFamilies(), category) {
			t.Errorf("CommandFamilies() misses %s", category)
		}
		for _, protocol := range CLIProtocols() {
			cell := MatrixCellFor(category, protocol, []string{"frost"})
			if cell.Runs == 0 && cell.Reason == "" {
				t.Errorf("(%s, %s): no run and no reason", category, protocol)
			}
			for _, cmd := range CommandsByCategory(category) {
				if reason, skip := SkipReason(cmd, protocol, nil); skip && reason == "" {
					t.Errorf("(%s, %s) %s: skipped without a reason", category, protocol, cmd.Name)
				}
			}
		}
	}
}

func TestSecretsSetupOrder(t *testing.T) {
	order := SecretsSetupOrder()
	index := map[string]int{}
	for i, name := range order {
		index[name] = i
	}
	before := [][2]string{
		{"pin-so-set", "pin-user-set"},
		{"pin-so-set", "pin-so-verify"},
		{"pin-user-set", "pin-user-verify"},
		{"password-unlock", "password-add"},
		{"password-add", "password-get"},
		{"password-add", "password-delete"},
		{"piv-generate", "piv-csr"},
		{"piv-generate", "piv-export"},
		{"piv-generate", "piv-delete"},
	}
	for _, pair := range before {
		a, okA := index[pair[0]]
		b, okB := index[pair[1]]
		if !okA || !okB {
			t.Errorf("setup order misses %q or %q", pair[0], pair[1])
			continue
		}
		if a >= b {
			t.Errorf("setup order: %q must run before %q", pair[0], pair[1])
		}
	}
	for category := range secretsFamilyVerbs {
		for _, cmd := range CommandsByCategory(category) {
			if _, ok := index[cmd.Name]; !ok {
				t.Errorf("setup order misses %q", cmd.Name)
			}
		}
	}
}

func TestPIVSkipReasonNamesMissingManager(t *testing.T) {
	for _, output := range []string{
		"Error: piv manager not initialized",
		"rpc error: code = FailedPrecondition desc = PIV manager not initialized",
	} {
		reason, skip := PIVSkipReason(output)
		if !skip || !strings.Contains(reason, "PIV manager") {
			t.Errorf("PIVSkipReason(%q) = %q, %v; want a skip naming the PIV manager", output, reason, skip)
		}
	}
	if reason, skip := PIVSkipReason("Error: slot 9a is empty"); skip {
		t.Errorf("PIVSkipReason skips an unrelated failure: %q", reason)
	}
}

// TestUnsupportedOnBackendSkipsPIVWithoutManager checks that the all-commands
// runner skips a PIV cell whose server or embedded service has no PIV
// manager, naming why, and still fails any other PIV error.
func TestUnsupportedOnBackendSkipsPIVWithoutManager(t *testing.T) {
	var pivList CommandDefinition
	for _, def := range PIVCommands() {
		if def.Name == "piv-list" {
			pivList = def
		}
	}
	if pivList.Name == "" {
		t.Fatal("piv-list not declared")
	}
	reason, skip := unsupportedOnBackend(pivList, &TestResult{Stderr: "Error: failed to list PIV slots: piv manager not initialized"})
	if !skip || !strings.Contains(reason, "PIV manager") {
		t.Errorf("piv-list without a PIV manager: got %q, %v; want a skip naming the PIV manager", reason, skip)
	}
	if _, skip := unsupportedOnBackend(pivList, &TestResult{Stderr: "Error: slot 9a is empty"}); skip {
		t.Error("unrelated PIV failure skipped")
	}
	if _, skip := unsupportedOnBackend(pivList, &TestResult{Passed: true}); skip {
		t.Error("passing piv-list skipped")
	}
}

// TestPINAlreadySet checks that the PIN workflow tells the PIN service's
// already-set refusal, as each transport prints it, from any other set
// failure.
func TestPINAlreadySet(t *testing.T) {
	for _, output := range []string{
		"Error: failed to set SO PIN: pin: PIN already set, use Change instead",
		"rpc error: code = AlreadyExists desc = pin: PIN already set, use Change instead",
		`{"error":"pin: PIN already set, use Change instead"}`,
	} {
		if !PINAlreadySet(output) {
			t.Errorf("PINAlreadySet(%q) = false, want true", output)
		}
	}
	for _, output := range []string{
		"Error: pin: PIN too short",
		"Error: pin: invalid current PIN",
		"rpc error: code = Unauthenticated desc = pin: SO PIN required",
	} {
		if PINAlreadySet(output) {
			t.Errorf("PINAlreadySet(%q) = true, want false", output)
		}
	}
}

// TestVaultNotInitialized checks that the password workflow tells a vault
// with no enrolled factor, as each transport prints it, from an unlock the
// vault refuses for any other reason.
func TestVaultNotInitialized(t *testing.T) {
	for _, output := range []string{
		"rpc error: code = FailedPrecondition desc = staticpw: personal vault has no enrolled factor",
		`Error: {"error":"No vault factor is enrolled: enroll a passphrase or passkey first"}`,
	} {
		if !VaultNotInitialized(output) {
			t.Errorf("VaultNotInitialized(%q) = false, want true", output)
		}
	}
	for _, output := range []string{
		"rpc error: code = Unauthenticated desc = staticpw: vault credential rejected",
		"rpc error: code = FailedPrecondition desc = store is already unlocked",
		`Error: {"error":"Store is already unlocked"}`,
	} {
		if VaultNotInitialized(output) {
			t.Errorf("VaultNotInitialized(%q) = true, want false", output)
		}
	}
}

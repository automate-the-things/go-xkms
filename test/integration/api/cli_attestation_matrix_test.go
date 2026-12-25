//go:build integration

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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/test/integration/api/commands"
)

// TestCLIAttestationMatrix runs the attestation family in order on every
// transport as one disposable chain: it stores a reference-signer
// endorsement (a pinned public key), lists it, stores reference values
// signed under it, lists and reads them back, then deletes both. Names are
// per transport and run; whatever a failed step leaves behind is deleted.
func TestCLIAttestationMatrix(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	for _, protocol := range commands.CLIProtocols() {
		t.Run(string(protocol), func(t *testing.T) {
			suffix := fmt.Sprintf("%s-%d", protocol, time.Now().UnixNano())
			signerName := "it-reference-signer-" + suffix
			valuesName := "it-reference-values-" + suffix
			signerFile, corimFile := writeReferenceSigner(t)

			endorsed, stored := false, false
			t.Cleanup(func() {
				if stored {
					deleteAttestationRecord(t, runner, protocol, "attestation-reference-values-delete", valuesName)
				}
				if endorsed {
					deleteAttestationRecord(t, runner, protocol, "attestation-endorsement-delete", signerName)
				}
			})

			step := func(t *testing.T, cmd commands.CommandDefinition) (map[string]string, string) {
				switch cmd.Name {
				case "attestation-endorsement-put":
					return map[string]string{"Endorsement name": signerName, "public-key": signerFile}, ""
				case "attestation-endorsement-delete":
					return map[string]string{"Endorsement name": signerName}, ""
				case "attestation-reference-values-put":
					return map[string]string{"Reference values name": valuesName, "corim": corimFile}, ""
				case "attestation-reference-values-get", "attestation-reference-values-delete":
					return map[string]string{"Reference values name": valuesName}, ""
				}
				return nil, ""
			}
			check := func(t *testing.T, res *commands.TestResult) {
				want := ""
				switch res.Command.Name {
				case "attestation-endorsement-put":
					endorsed = true
				case "attestation-reference-values-put":
					stored = true
				case "attestation-endorsement-list", "attestation-endorsement-list-kind":
					want = signerName
				case "attestation-reference-values-list", "attestation-reference-values-get":
					want = valuesName
				case "attestation-reference-values-delete":
					stored = false
				case "attestation-endorsement-delete":
					endorsed = false
				}
				if want != "" && !strings.Contains(res.Stdout, want) {
					t.Fatalf("%s does not show %s: %s", res.Command.Name, want, commands.RedactOutput(res.Stdout))
				}
			}
			runWorkflowCell(t, runner, protocol, commands.CategoryAttestation, step, check)
		})
	}
}

// writeReferenceSigner writes a fresh signer's public key and a CoRIM signed
// by it, and returns the two paths.
func writeReferenceSigner(t *testing.T) (string, string) {
	t.Helper()
	signer, err := appraisaltest.NewAuthority("it reference signer")
	if err != nil {
		t.Fatalf("reference signer: %v", err)
	}
	pub, err := signer.PublicKeyPEM()
	if err != nil {
		t.Fatalf("reference signer public key: %v", err)
	}
	signed, err := appraisaltest.SignCoRIM(appraisaltest.PCRValues(0, 7), signer.Key, nil)
	if err != nil {
		t.Fatalf("sign CoRIM: %v", err)
	}
	dir := t.TempDir()
	signerFile := filepath.Join(dir, "reference-signer.pem")
	corimFile := filepath.Join(dir, "reference-values.corim")
	if err := os.WriteFile(signerFile, pub, 0o600); err != nil {
		t.Fatalf("write signer key: %v", err)
	}
	if err := os.WriteFile(corimFile, signed, 0o600); err != nil {
		t.Fatalf("write CoRIM: %v", err)
	}
	return signerFile, corimFile
}

// deleteAttestationRecord runs the attestation delete step name on name, for
// cleanup after a failed step.
func deleteAttestationRecord(t *testing.T, runner *commands.TestRunner, protocol commands.ProtocolType, step, name string) {
	t.Helper()
	for _, cmd := range commands.CommandsByCategory(commands.CategoryAttestation) {
		if cmd.Name != step {
			continue
		}
		overrides := map[string]string{"Endorsement name": name, "Reference values name": name}
		if _, stderr, err := runner.ExecuteCommandWithProtocol(t, protocol, cmd, overrides); err != nil {
			t.Errorf("cleanup: %s %s: %v: %s", step, name, err, commands.RedactOutput(stderr))
		}
		return
	}
	t.Errorf("cleanup: no attestation command %s", step)
}

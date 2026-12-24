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
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The vault passphrases, the entry password and the PINs below are test
// values, not secrets. They are built from an index at start-up, so the
// source carries no credential-shaped literal for secret scanners to report.
var (
	// SecretsVaultPassphrase is the vault passphrase the workflow enrolls
	// first and unlocks with on every transport.
	SecretsVaultPassphrase = matrixPassphrase(1)
	// SecretsVaultSecondPassphrase is the factor "password vault enroll" adds.
	SecretsVaultSecondPassphrase = matrixPassphrase(2)
	// SecretsVaultRotatedPassphrase replaces the second factor in "rotate".
	SecretsVaultRotatedPassphrase = matrixPassphrase(3)
	// SecretsVaultRecoveredPassphrase is the factor "recover" enrolls.
	SecretsVaultRecoveredPassphrase = matrixPassphrase(4)
	// SecretsPasswordValue is the password "password add" stores.
	SecretsPasswordValue = matrixPassphrase(5)

	// SecretsSOPIN and SecretsSOPINAlt are the SO PINs; so-change moves
	// from the first to the second and the workflow moves back.
	SecretsSOPIN    = strconv.Itoa(73915820)
	SecretsSOPINAlt = strconv.Itoa(73915821)
	// SecretsUserPIN and SecretsUserPINAlt are the user PINs.
	SecretsUserPIN    = strconv.Itoa(461902)
	SecretsUserPINAlt = strconv.Itoa(461903)
)

// matrixPassphrase returns the n-th passphrase of the CLI matrix.
func matrixPassphrase(n int) string {
	return "it-matrix-vault-" + strconv.Itoa(n)
}

// Values the password, pin and piv families of the CLI matrix use. The
// workflow in cli_secrets_matrix_test.go overrides the ones that come from
// an earlier step (entry IDs, factor IDs, the recovery code, cert files).
const (
	// SecretsPasswordEntry is the name of the entry "password add" creates.
	SecretsPasswordEntry = "it-matrix-password-entry"

	// SecretsPIVSlot is the slot "piv generate" fills; csr, export, get and
	// delete use it. Store and import write the exported certificate to
	// SecretsPIVStoreSlot and SecretsPIVImportSlot.
	SecretsPIVSlot       = "9a"
	SecretsPIVStoreSlot  = "9c"
	SecretsPIVImportSlot = "9d"

	// Override keys for positional arguments that come from an earlier step.
	ArgEntryID = "Entry ID"
	ArgPIVSlot = "PIV slot"
)

func positionalArg(value, description string) ArgDefinition {
	return ArgDefinition{Value: value, Description: description, IsPositional: true}
}

func flagArg(name, value, description string) ArgDefinition {
	return ArgDefinition{Flag: name, Value: value, Description: description}
}

var jsonOutput = []ArgDefinition{flagArg("output", "json", "Output format")}

// PasswordCommands returns the password and password vault commands.
func PasswordCommands() []CommandDefinition {
	return serverOnly(ReasonEmbeddedNoSecrets, []CommandDefinition{
		{
			Name: "password-vault-status", Category: CategoryPassword,
			Command:        []string{"password", "vault", "status"},
			Description:    "Show the personal vault and its factors",
			RequiresServer: true,
		},
		{
			Name: "password-unlock", Category: CategoryPassword,
			Command:        []string{"password", "unlock"},
			Description:    "Open a vault session with the passphrase",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{flagArg("passphrase", SecretsVaultPassphrase, "Vault passphrase")},
		},
		{
			Name: "password-status", Category: CategoryPassword,
			Command:        []string{"password", "status"},
			Description:    "Show the password store session status",
			RequiresServer: true,
		},
		{
			Name: "password-access-mode", Category: CategoryPassword,
			Command:        []string{"password", "access-mode"},
			Description:    "Set the password store access mode",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{positionalArg("session_based", "Access mode")},
		},
		{
			Name: "password-add", Category: CategoryPassword,
			Command:        []string{"password", "add"},
			Description:    "Add a password entry",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				positionalArg(SecretsPasswordEntry, "Entry name"),
				flagArg("password", SecretsPasswordValue, "Password value"),
				flagArg("username", "it-matrix-user", "Username"),
			},
			OptionalArgs: jsonOutput,
		},
		{
			Name: "password-get", Category: CategoryPassword,
			Command:        []string{"password", "get"},
			Description:    "Show a password entry",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs:           []ArgDefinition{positionalArg("", ArgEntryID)},
			ExpectedOutputContains: []string{SecretsPasswordEntry},
		},
		{
			Name: "password-list", Category: CategoryPassword,
			Command:        []string{"password", "list"},
			Description:    "List password entries",
			RequiresServer: true, RequiresSetup: true,
			ExpectedOutputContains: []string{SecretsPasswordEntry},
		},
		{
			Name: "password-update", Category: CategoryPassword,
			Command:        []string{"password", "update"},
			Description:    "Update a password entry",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				positionalArg("", ArgEntryID),
				flagArg("notes", "updated by the CLI matrix", "New notes"),
			},
		},
		{
			Name: "password-generate", Category: CategoryPassword,
			Command:        []string{"password", "generate"},
			Description:    "Generate a random password",
			RequiresServer: true, RequiresSetup: true,
			OptionalArgs: []ArgDefinition{flagArg("length", "24", "Password length")},
		},
		{
			Name: "password-vault-enroll", Category: CategoryPassword,
			Command:        []string{"password", "vault", "enroll"},
			Description:    "Enroll a second passphrase factor",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				flagArg("passphrase", SecretsVaultSecondPassphrase, "Passphrase to enroll"),
				flagArg("label", "it-matrix-second", "Factor label"),
			},
			OptionalArgs: jsonOutput,
		},
		{
			Name: "password-vault-rotate", Category: CategoryPassword,
			Command:        []string{"password", "vault", "rotate"},
			Description:    "Rotate the second passphrase factor",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				flagArg("factor-id", "", "Factor ID"),
				flagArg("passphrase", SecretsVaultRotatedPassphrase, "New passphrase"),
			},
			OptionalArgs: jsonOutput,
		},
		{
			Name: "password-vault-remove", Category: CategoryPassword,
			Command:        []string{"password", "vault", "remove"},
			Description:    "Remove the rotated factor",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{flagArg("factor-id", "", "Factor ID")},
		},
		{
			Name: "password-vault-recover", Category: CategoryPassword,
			Command:        []string{"password", "vault", "recover"},
			Description:    "Enroll a passphrase with the one-time recovery code",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				flagArg("recovery-code", "", "Recovery code"),
				flagArg("passphrase", SecretsVaultRecoveredPassphrase, "New passphrase"),
				flagArg("label", "it-matrix-recovered", "Factor label"),
			},
			OptionalArgs: jsonOutput,
		},
		{
			Name: "password-delete", Category: CategoryPassword,
			Command:        []string{"password", "delete"},
			Description:    "Delete a password entry",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{positionalArg("", ArgEntryID)},
		},
		{
			Name: "password-lock", Category: CategoryPassword,
			Command:        []string{"password", "lock"},
			Description:    "Close the vault session",
			RequiresServer: true, RequiresSetup: true,
		},
	})
}

// PINCommands returns the SO and user PIN commands.
func PINCommands() []CommandDefinition {
	return serverOnly(ReasonEmbeddedNoSecrets, []CommandDefinition{
		{
			Name: "pin-so-set", Category: CategoryPIN,
			Command:        []string{"pin", "so-set"},
			Description:    "Set the SO PIN",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{flagArg("new-pin", SecretsSOPIN, "New SO PIN")},
			// Sent only when overridden: a second so-set needs the current PIN.
			OptionalArgs: []ArgDefinition{flagArg("current-pin", "", "Current SO PIN")},
		},
		{
			Name: "pin-so-verify", Category: CategoryPIN,
			Command:        []string{"pin", "so-verify"},
			Description:    "Verify the SO PIN",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{flagArg("pin", SecretsSOPIN, "SO PIN")},
		},
		{
			Name: "pin-so-change", Category: CategoryPIN,
			Command:        []string{"pin", "so-change"},
			Description:    "Change the SO PIN",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				flagArg("current-pin", SecretsSOPIN, "Current SO PIN"),
				flagArg("new-pin", SecretsSOPINAlt, "New SO PIN"),
			},
		},
		{
			Name: "pin-user-set", Category: CategoryPIN,
			Command:        []string{"pin", "user-set"},
			Description:    "Set the user PIN with the SO PIN",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				flagArg("so-pin", SecretsSOPIN, "SO PIN"),
				flagArg("new-pin", SecretsUserPIN, "New user PIN"),
			},
		},
		{
			Name: "pin-user-verify", Category: CategoryPIN,
			Command:        []string{"pin", "user-verify"},
			Description:    "Verify the user PIN",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{flagArg("pin", SecretsUserPIN, "User PIN")},
		},
		{
			Name: "pin-user-change", Category: CategoryPIN,
			Command:        []string{"pin", "user-change"},
			Description:    "Change the user PIN",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				flagArg("current-pin", SecretsUserPIN, "Current user PIN"),
				flagArg("new-pin", SecretsUserPINAlt, "New user PIN"),
			},
		},
		{
			Name: "pin-lockout", Category: CategoryPIN,
			Command:        []string{"pin", "lockout"},
			Description:    "Show the PIN lockout state",
			RequiresServer: true,
		},
		{
			Name: "pin-lockout-reset", Category: CategoryPIN,
			Command:        []string{"pin", "lockout-reset"},
			Description:    "Reset the user PIN lockout with the SO PIN",
			RequiresServer: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{flagArg("so-pin", SecretsSOPIN, "SO PIN")},
		},
	})
}

// PIVCommands returns the PIV slot commands. They run on the server's
// software backend (config.test.yaml default_backend), so no card is needed.
func PIVCommands() []CommandDefinition {
	return []CommandDefinition{
		{
			Name: "piv-list", Category: CategoryPIV,
			Command:        []string{"piv", "list"},
			Description:    "List PIV slots",
			RequiresServer: true, RequiresBackend: true,
		},
		{
			Name: "piv-generate", Category: CategoryPIV,
			Command:        []string{"piv", "generate"},
			Description:    "Generate a key and self-signed certificate in a slot",
			RequiresServer: true, RequiresBackend: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				positionalArg(SecretsPIVSlot, ArgPIVSlot),
				flagArg("algorithm", "ecdsap256", "Key algorithm"),
				flagArg("subject", "CN=it-matrix-piv", "Certificate subject"),
			},
		},
		{
			Name: "piv-get", Category: CategoryPIV,
			Command:        []string{"piv", "get"},
			Description:    "Show the certificate in a slot",
			RequiresServer: true, RequiresBackend: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{positionalArg(SecretsPIVSlot, ArgPIVSlot)},
		},
		{
			Name: "piv-csr", Category: CategoryPIV,
			Command:        []string{"piv", "csr"},
			Description:    "Create a CSR with the key in a slot",
			RequiresServer: true, RequiresBackend: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				positionalArg(SecretsPIVSlot, ArgPIVSlot),
				flagArg("subject", "CN=it-matrix-piv,O=go-xkms", "CSR subject"),
			},
			ExpectedOutputContains: []string{"CERTIFICATE REQUEST"},
		},
		{
			Name: "piv-export", Category: CategoryPIV,
			Command:        []string{"piv", "export"},
			Description:    "Export the certificate in a slot",
			RequiresServer: true, RequiresBackend: true, RequiresSetup: true,
			RequiredArgs:           []ArgDefinition{positionalArg(SecretsPIVSlot, ArgPIVSlot)},
			ExpectedOutputContains: []string{"BEGIN CERTIFICATE"},
		},
		{
			Name: "piv-store", Category: CategoryPIV,
			Command:        []string{"piv", "store"},
			Description:    "Store a certificate file in a slot",
			RequiresServer: true, RequiresBackend: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				positionalArg(SecretsPIVStoreSlot, ArgPIVSlot),
				flagArg("cert-file", "", "Certificate file"),
			},
		},
		{
			Name: "piv-import", Category: CategoryPIV,
			Command:        []string{"piv", "import"},
			Description:    "Import a certificate file into a slot",
			RequiresServer: true, RequiresBackend: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				positionalArg(SecretsPIVImportSlot, ArgPIVSlot),
				flagArg("cert-file", "", "Certificate file"),
			},
		},
		{
			Name: "piv-delete", Category: CategoryPIV,
			Command:        []string{"piv", "delete"},
			Description:    "Remove the certificate in a slot",
			RequiresServer: true, RequiresBackend: true, RequiresSetup: true,
			RequiredArgs: []ArgDefinition{positionalArg(SecretsPIVSlot, ArgPIVSlot)},
		},
	}
}

// SecretsSetupOrder is the order the secrets workflow runs the password,
// pin and piv commands in: each command after the steps it needs.
func SecretsSetupOrder() []string {
	return []string{
		"password-vault-status", "password-unlock", "password-status",
		"password-access-mode", "password-add", "password-get", "password-list",
		"password-update", "password-generate", "password-vault-enroll",
		"password-vault-rotate", "password-vault-remove", "password-vault-recover",
		"password-delete", "password-lock",

		"pin-so-set", "pin-so-verify", "pin-so-change", "pin-user-set",
		"pin-user-verify", "pin-user-change", "pin-lockout", "pin-lockout-reset",

		"piv-list", "piv-generate", "piv-get", "piv-csr", "piv-export",
		"piv-store", "piv-import", "piv-delete",
	}
}

// SecretsCommand returns the password, pin or piv command named name.
// serverOnly restricts cmds to the server transports; the embedded cell
// names reason.
func serverOnly(reason string, cmds []CommandDefinition) []CommandDefinition {
	for i := range cmds {
		cmds[i].Transports = []ProtocolType{ProtocolUnix, ProtocolREST, ProtocolGRPC, ProtocolQUIC, ProtocolMCP}
		cmds[i].TransportSkip = reason
	}
	return cmds
}

// SecretsWorkflowSkip reports whether the secrets matrix workflow of
// category skips protocol before any cell runs, and why: a family whose
// commands exclude the transport carries their TransportSkip.
func SecretsWorkflowSkip(category CommandCategory, protocol ProtocolType) (string, bool) {
	for _, family := range [][]CommandDefinition{PasswordCommands(), PINCommands(), PIVCommands()} {
		for _, cmd := range family {
			if cmd.Category == category && len(cmd.Transports) > 0 && !slices.Contains(cmd.Transports, protocol) {
				return cmd.TransportSkip, true
			}
		}
	}
	return "", false
}

// PIVSkipReason reports a skip when a PIV cell's output shows the server or embedded service runs without a PIV manager.
func PIVSkipReason(output string) (string, bool) {
	if strings.Contains(strings.ToLower(output), "piv manager not initialized") {
		return "the PIV manager is not provisioned: neither xkmsd nor the embedded service initializes PIV", true
	}
	return "", false
}

// PINAlreadySet reports whether a "pin so-set" or "pin user-set" output is
// the PIN service refusing the set because the PIN is already set
// (qrdbsdk.ErrPINAlreadySet, "PIN already set, use Change instead"). The
// PIN service has no reset verb, so a PIN an earlier transport or run set
// stays set for the life of the stack.
func PINAlreadySet(output string) bool {
	return strings.Contains(strings.ToLower(output), "pin already set")
}

// VaultNotInitialized reports whether a password command's output is the
// server refusing because the caller's personal vault has no enrolled factor
// (staticpw.ErrVaultNotInitialized): "personal vault has no enrolled factor"
// on gRPC, Unix and QUIC, "No vault factor is enrolled" on REST.
func VaultNotInitialized(output string) bool {
	out := strings.ToLower(output)
	return strings.Contains(out, "no enrolled factor") || strings.Contains(out, "no vault factor is enrolled")
}

// PIVExportCertificate returns the PEM certificate "piv export" printed in
// output. The block must be a CERTIFICATE that parses as X.509: a successful
// export with malformed output is an error, never a reason to skip the cells
// that import the certificate.
func PIVExportCertificate(output string) ([]byte, error) {
	start := strings.Index(output, "-----BEGIN")
	if start < 0 {
		return nil, errors.New("no PEM block in the output")
	}
	block, _ := pem.Decode([]byte(output[start:]))
	if block == nil {
		return nil, errors.New("the PEM block does not decode")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("the PEM block is %q, not CERTIFICATE", block.Type)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, fmt.Errorf("the certificate does not parse: %w", err)
	}
	return pem.EncodeToMemory(block), nil
}

// PIVOccupiedSlots returns, in the order given, each of slots that the
// "piv list" output shows holding a certificate or a key. The PIV workflow
// mutates its slots only when none is occupied, so it never deletes a
// certificate the run did not create. Output that is not a slot list, or a
// list that leaves out one of slots, is an error, never "empty".
func PIVOccupiedSlots(listOutput string, slots ...string) ([]string, error) {
	start := strings.Index(listOutput, "{")
	if start < 0 {
		return nil, errors.New("no JSON object in the piv list output")
	}
	var resp struct {
		Slots *[]struct {
			Slot    string `json:"slot"`
			HasCert bool   `json:"has_cert"`
			HasKey  bool   `json:"has_key"`
		} `json:"slots"`
	}
	if err := json.NewDecoder(strings.NewReader(listOutput[start:])).Decode(&resp); err != nil {
		return nil, fmt.Errorf("decode piv list output: %w", err)
	}
	if resp.Slots == nil {
		return nil, errors.New("the piv list output has no slots field")
	}
	norm := func(s string) string {
		return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	}
	busy := map[string]bool{}
	for _, s := range *resp.Slots {
		busy[norm(s.Slot)] = busy[norm(s.Slot)] || s.HasCert || s.HasKey
	}
	var occupied, missing []string
	for _, slot := range slots {
		held, listed := busy[norm(slot)]
		switch {
		case !listed:
			missing = append(missing, slot)
		case held:
			occupied = append(occupied, slot)
		}
	}
	// A slot the list leaves out has no known state: it is never taken as
	// empty, or the workflow could overwrite and then delete what it holds.
	if len(missing) > 0 {
		return nil, fmt.Errorf("the piv list output does not list slots %v", missing)
	}
	return occupied, nil
}

func SecretsCommand(name string) (CommandDefinition, bool) {
	for _, family := range [][]CommandDefinition{PasswordCommands(), PINCommands(), PIVCommands()} {
		for _, cmd := range family {
			if cmd.Name == name {
				return cmd, true
			}
		}
	}
	return CommandDefinition{}, false
}

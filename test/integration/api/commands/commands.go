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

// Package commands provides a centralized definition of all CLI commands
// for integration testing across all protocols. This ensures API parity
// between REST, gRPC, QUIC, MCP, and Unix socket interfaces.
package commands

// CommandCategory represents a category of commands
type CommandCategory string

const (
	CategoryBackend  CommandCategory = "backend"
	CategoryKey      CommandCategory = "key"
	CategoryCert     CommandCategory = "cert"
	CategoryTLS      CommandCategory = "tls"
	CategoryFrost    CommandCategory = "frost"
	CategoryFIDO2    CommandCategory = "fido2"
	CategoryUser     CommandCategory = "user"
	CategoryAdmin    CommandCategory = "admin"
	CategoryVersion  CommandCategory = "version"
	CategoryBackends CommandCategory = "backends"
	CategorySealing  CommandCategory = "sealing"
	CategoryCA       CommandCategory = "ca"
	CategoryPolicy   CommandCategory = "policy"
)

// CommandDefinition defines a CLI command with its arguments and expected behavior
type CommandDefinition struct {
	// Name is the human-readable name of this command
	Name string

	// Category is the command category
	Category CommandCategory

	// Command is the CLI command parts (e.g., []string{"key", "generate"})
	Command []string

	// RequiredArgs are arguments that must be provided
	RequiredArgs []ArgDefinition

	// OptionalArgs are arguments that may be provided
	OptionalArgs []ArgDefinition

	// Description describes what this command does
	Description string

	// RequiresBackend indicates if this command needs a backend parameter
	RequiresBackend bool

	// RequiresKeyDir indicates if this command needs a key directory
	RequiresKeyDir bool

	// RequiresServer indicates if this command requires a server connection
	RequiresServer bool

	// RequiresLocal indicates if this command needs --local flag (no server connection)
	RequiresLocal bool

	// BuildTags are build tags required for this command (e.g., "frost")
	BuildTags []string

	// RequiresSetup indicates this command needs prior setup (e.g., key must exist)
	// Commands with RequiresSetup=true are skipped in standalone tests but run in workflow tests
	RequiresSetup bool

	// ExpectedOutputContains are strings that should be in successful output
	ExpectedOutputContains []string
}

// ArgDefinition defines a command argument
type ArgDefinition struct {
	// Flag is the flag name (without --)
	Flag string

	// Value is the default/example value
	Value string

	// Description describes the argument
	Description string

	// IsPositional indicates if this is a positional argument
	IsPositional bool

	// IsBoolean marks a flag that takes no value, so the runner emits "--flag"
	// rather than "--flag <value>". Without it a boolean argument has to carry a
	// non-empty Value to be emitted at all, and that Value is then passed to a
	// flag that accepts none.
	IsBoolean bool
}

// AllCommands returns all CLI commands for testing
func AllCommands() []CommandDefinition {
	return append(append(append(append(append(append(append(append(append(
		BackendCommands(),
		KeyCommands()...),
		CertCommands()...),
		TLSCommands()...),
		FrostCommands()...),
		FIDO2Commands()...),
		SealingCommands()...),
		CACommands()...),
		PolicyCommands()...),
		VersionCommands()...)
}

// VersionCommands returns version-related commands
func VersionCommands() []CommandDefinition {
	return []CommandDefinition{
		{
			Name:                   "version",
			Category:               CategoryVersion,
			Command:                []string{"version"},
			Description:            "Show version information",
			RequiresServer:         false,
			ExpectedOutputContains: []string{"version"},
		},
	}
}

// BackendCommands returns backend-related commands
func BackendCommands() []CommandDefinition {
	return []CommandDefinition{
		{
			Name:                   "backends-list",
			Category:               CategoryBackends,
			Command:                []string{"backends", "list"},
			Description:            "List available backends",
			RequiresServer:         true,
			ExpectedOutputContains: []string{"software"},
		},
	}
}

// KeyCommands returns key management commands
func KeyCommands() []CommandDefinition {
	return []CommandDefinition{
		{
			Name:            "key-generate-rsa",
			Category:        CategoryKey,
			Command:         []string{"key", "generate"},
			Description:     "Generate RSA signing key",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-rsa-key", Description: "Key ID", IsPositional: true},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "key-type", Value: "rsa", Description: "Key type"},
				{Flag: "key-algorithm", Value: "rsa", Description: "Algorithm"},
				{Flag: "key-size", Value: "2048", Description: "Key size"},
			},
		},
		{
			Name:            "key-generate-ecdsa",
			Category:        CategoryKey,
			Command:         []string{"key", "generate"},
			Description:     "Generate ECDSA signing key",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-ecdsa-key", Description: "Key ID", IsPositional: true},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "key-type", Value: "ecdsa", Description: "Key type"},
				{Flag: "key-algorithm", Value: "ecdsa", Description: "Algorithm"},
				{Flag: "curve", Value: "P-256", Description: "Curve"},
			},
		},
		{
			Name:            "key-generate-ed25519",
			Category:        CategoryKey,
			Command:         []string{"key", "generate"},
			Description:     "Generate Ed25519 signing key",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-ed25519-key", Description: "Key ID", IsPositional: true},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "key-type", Value: "ed25519", Description: "Key type"},
				{Flag: "key-algorithm", Value: "ed25519", Description: "Algorithm"},
			},
		},
		// The protection flags are exercised here because they are the only key
		// attributes the CLI can set that change what the daemon will later
		// release. --exportable and --sensitive are independent: a sensitive key
		// may still be wrapped out under another key, but its plaintext is never
		// returned. Generating with both set proves the pair survives every
		// transport, which is where a field added to the request struct but not
		// mapped in one transport's handler would show up.
		{
			Name:            "key-generate-symmetric-exportable",
			Category:        CategoryKey,
			Command:         []string{"key", "generate"},
			Description:     "Generate an exportable symmetric key",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-symmetric-exportable", Description: "Key ID", IsPositional: true},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "key-type", Value: "symmetric", Description: "Key type"},
				{Flag: "key-size", Value: "256", Description: "Key size"},
				{Flag: "exportable", Value: "", Description: "Allow export", IsBoolean: true},
			},
		},
		{
			Name:            "key-generate-symmetric-sensitive",
			Category:        CategoryKey,
			Command:         []string{"key", "generate"},
			Description:     "Generate a sensitive symmetric key whose plaintext is never released",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-symmetric-sensitive", Description: "Key ID", IsPositional: true},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "key-type", Value: "symmetric", Description: "Key type"},
				{Flag: "key-size", Value: "256", Description: "Key size"},
				{Flag: "exportable", Value: "", Description: "Allow wrapping", IsBoolean: true},
				{Flag: "sensitive", Value: "", Description: "Never release plaintext", IsBoolean: true},
			},
		},
		{
			Name:            "key-list",
			Category:        CategoryKey,
			Command:         []string{"key", "list"},
			Description:     "List keys in backend",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
		},
		{
			Name:            "key-get",
			Category:        CategoryKey,
			Command:         []string{"key", "get"},
			Description:     "Show key information",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-key", Description: "Key ID", IsPositional: true},
			},
			ExpectedOutputContains: []string{"Key Information:", "CN:"},
		},
		{
			Name:            "key-sign",
			Category:        CategoryKey,
			Command:         []string{"key", "sign"},
			Description:     "Sign data with key",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-key", Description: "Key ID", IsPositional: true},
				{Flag: "", Value: "test data to sign", Description: "Data", IsPositional: true},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "hash", Value: "SHA-256", Description: "Hash algorithm"},
			},
		},
		{
			Name:            "key-verify",
			Category:        CategoryKey,
			Command:         []string{"key", "verify"},
			Description:     "Verify signature",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-key", Description: "Key ID", IsPositional: true},
				{Flag: "", Value: "test data to sign", Description: "Data", IsPositional: true},
				// Use valid base64 placeholder - will fail verification but won't cause decode error
				{Flag: "", Value: "dGVzdHNpZ25hdHVyZQ==", Description: "Signature", IsPositional: true},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "hash", Value: "SHA-256", Description: "Hash algorithm"},
			},
		},
		{
			Name:            "key-delete",
			Category:        CategoryKey,
			Command:         []string{"key", "delete"},
			Description:     "Delete a key",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-key", Description: "Key ID", IsPositional: true},
			},
		},
	}
}

// CertCommands returns certificate-related commands
func CertCommands() []CommandDefinition {
	return []CommandDefinition{
		{
			Name:            "cert-list",
			Category:        CategoryCert,
			Command:         []string{"cert", "list"},
			Description:     "List certificates",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
		},
		{
			Name:            "cert-get",
			Category:        CategoryCert,
			Command:         []string{"cert", "get"},
			Description:     "Retrieve a saved certificate",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-key", Description: "Key ID", IsPositional: true},
			},
			// A certificate must be saved under the key ID first: the
			// protocol suites provision one and run this with its ID.
			RequiresSetup:          true,
			ExpectedOutputContains: []string{"-----BEGIN CERTIFICATE-----"},
		},
	}
}

// TLSCommands returns TLS-related commands
func TLSCommands() []CommandDefinition {
	return []CommandDefinition{
		{
			Name:            "tls-get",
			Category:        CategoryTLS,
			Command:         []string{"tls", "get"},
			Description:     "Get TLS certificate bundle",
			RequiresBackend: true,
			RequiresKeyDir:  true,
			RequiresServer:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-key", Description: "Key ID", IsPositional: true},
			},
			// As cert-get: needs a certificate saved under the key ID.
			RequiresSetup:          true,
			ExpectedOutputContains: []string{"TLS Certificate:", "-----BEGIN CERTIFICATE-----"},
		},
	}
}

// FrostCommands returns FROST threshold signature commands
// NOTE: FROST commands are local-only operations that work directly with the FROST backend.
// They do not require server connections - they use local file storage for key packages.
// These command definitions are for testing the CLI argument parsing and local operations.
//
// Commands included:
// - frost-keygen-participant: Generate key for a single participant
// - frost-keygen-dealer: Generate all participant keys (trusted dealer mode)
// - frost-list: List all FROST keys
// - frost-info: Show FROST key details
// - frost-delete: Delete a FROST key
//
// Signing ceremony commands (round1, round2, aggregate, verify) are tested as
// workflow tests in frost_parity_test.go since they require coordinated state.
func FrostCommands() []CommandDefinition {
	return []CommandDefinition{
		// Keygen - Participant mode
		{
			Name:           "frost-keygen-participant",
			Category:       CategoryFrost,
			Command:        []string{"frost", "keygen"},
			Description:    "Generate FROST key (participant mode)",
			RequiresKeyDir: true,
			RequiresServer: false,
			RequiresLocal:  true,
			BuildTags:      []string{"frost"},
			RequiredArgs: []ArgDefinition{
				{Flag: "key-id", Value: "frost-test-key", Description: "Key ID"},
				{Flag: "threshold", Value: "2", Description: "Threshold"},
				{Flag: "total", Value: "3", Description: "Total participants"},
				{Flag: "participant-id", Value: "1", Description: "Participant ID"},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "algorithm", Value: "FROST-Ed25519-SHA512", Description: "Algorithm"},
			},
		},
		// Keygen - Dealer mode (generates all participant keys)
		{
			Name:           "frost-keygen-dealer",
			Category:       CategoryFrost,
			Command:        []string{"frost", "keygen"},
			Description:    "Generate FROST keys (dealer mode)",
			RequiresKeyDir: true,
			RequiresServer: false,
			RequiresLocal:  true,
			BuildTags:      []string{"frost"},
			// Every package is encrypted to a participant recipient key
			// (--recipient), which `frost recipient` must create first:
			// exercised by frost_parity_test.go's dealer workflows.
			RequiresSetup: true,
			RequiredArgs: []ArgDefinition{
				{Flag: "key-id", Value: "frost-dealer-key", Description: "Key ID"},
				{Flag: "threshold", Value: "2", Description: "Threshold"},
				{Flag: "total", Value: "3", Description: "Total participants"},
				{Flag: "export-dir", Value: "/tmp/frost-packages", Description: "Export directory"},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "algorithm", Value: "FROST-Ed25519-SHA512", Description: "Algorithm"},
				{Flag: "participants", Value: "alice,bob,charlie", Description: "Participant names"},
			},
		},
		// List keys
		{
			Name:           "frost-list",
			Category:       CategoryFrost,
			Command:        []string{"frost", "list"},
			Description:    "List FROST keys",
			RequiresKeyDir: true,
			RequiresServer: false,
			RequiresLocal:  true,
			BuildTags:      []string{"frost"},
		},
		// Info - show key details (requires key to exist first)
		{
			Name:           "frost-info",
			Category:       CategoryFrost,
			Command:        []string{"frost", "info"},
			Description:    "Show FROST key details",
			RequiresKeyDir: true,
			RequiresServer: false,
			RequiresLocal:  true,
			BuildTags:      []string{"frost"},
			RequiresSetup:  true, // Requires key to exist
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "frost-test-key", Description: "Key ID", IsPositional: true},
			},
		},
		// Delete key (requires key to exist first)
		{
			Name:           "frost-delete",
			Category:       CategoryFrost,
			Command:        []string{"frost", "delete"},
			Description:    "Delete FROST key",
			RequiresKeyDir: true,
			RequiresServer: false,
			RequiresLocal:  true,
			BuildTags:      []string{"frost"},
			RequiresSetup:  true, // Requires key to exist
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "frost-test-key", Description: "Key ID", IsPositional: true},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "force", Value: "", Description: "Skip confirmation"},
			},
		},
	}
}

// FIDO2Commands returns FIDO2/WebAuthn-related commands
// These commands interact with FIDO2 security keys (YubiKey, etc.)
func FIDO2Commands() []CommandDefinition {
	return []CommandDefinition{
		// List devices
		{
			Name:                   "fido2-list-devices",
			Category:               CategoryFIDO2,
			Command:                []string{"fido2", "list-devices"},
			Description:            "List connected FIDO2 security keys",
			RequiresServer:         false,
			RequiresLocal:          true,
			BuildTags:              []string{"fido2"},
			ExpectedOutputContains: []string{},
		},
		// Wait for device
		{
			Name:           "fido2-wait-device",
			Category:       CategoryFIDO2,
			Command:        []string{"fido2", "wait-device"},
			Description:    "Wait for a FIDO2 device to be connected",
			RequiresServer: false,
			RequiresLocal:  true,
			BuildTags:      []string{"fido2"},
			OptionalArgs: []ArgDefinition{
				{Flag: "timeout", Value: "30s", Description: "Timeout for device wait"},
			},
		},
		// Register credential
		{
			Name:           "fido2-register",
			Category:       CategoryFIDO2,
			Command:        []string{"fido2", "register"},
			Description:    "Register a new FIDO2 credential",
			RequiresServer: false,
			RequiresLocal:  true,
			BuildTags:      []string{"fido2"},
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "testuser", Description: "Username", IsPositional: true},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "rp-id", Value: "go-xkms.local", Description: "Relying party ID"},
				{Flag: "rp-name", Value: "Go xKMS Test", Description: "Relying party name"},
				{Flag: "display-name", Value: "Test User", Description: "User display name"},
				{Flag: "timeout", Value: "60s", Description: "User presence timeout"},
				{Flag: "device", Value: "", Description: "Specific device path"},
				{Flag: "user-verification", Value: "", Description: "Require PIN verification"},
			},
		},
		// Authenticate
		{
			Name:           "fido2-authenticate",
			Category:       CategoryFIDO2,
			Command:        []string{"fido2", "authenticate"},
			Description:    "Authenticate using a registered FIDO2 credential",
			RequiresServer: false,
			RequiresLocal:  true,
			BuildTags:      []string{"fido2"},
			RequiresSetup:  true, // Requires credential to be registered first
			RequiredArgs: []ArgDefinition{
				{Flag: "credential-id", Value: "", Description: "Credential ID from registration"},
				{Flag: "salt", Value: "", Description: "Salt from registration"},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "rp-id", Value: "go-xkms.local", Description: "Relying party ID"},
				{Flag: "timeout", Value: "60s", Description: "User presence timeout"},
				{Flag: "device", Value: "", Description: "Specific device path"},
				{Flag: "user-verification", Value: "", Description: "Require PIN verification"},
				{Flag: "hex", Value: "", Description: "Output in hex instead of base64"},
			},
		},
		// Device info
		{
			Name:           "fido2-info",
			Category:       CategoryFIDO2,
			Command:        []string{"fido2", "info"},
			Description:    "Show information about a connected FIDO2 device",
			RequiresServer: false,
			RequiresLocal:  true,
			BuildTags:      []string{"fido2"},
			OptionalArgs: []ArgDefinition{
				{Flag: "device", Value: "", Description: "Specific device path"},
			},
		},
	}
}

// SealingCommands returns sealing-related commands for data protection
// These commands use the backend's sealing mechanism to protect data
func SealingCommands() []CommandDefinition {
	return []CommandDefinition{
		{
			Name:            "seal",
			Category:        CategorySealing,
			Command:         []string{"seal"},
			Description:     "Seal data using backend's sealing mechanism",
			RequiresBackend: true,
			RequiresServer:  true,
			RequiresSetup:   true, // Requires a key to be generated first
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "test-data-to-seal", Description: "Data to seal", IsPositional: true},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "key-id", Value: "", Description: "Key ID for sealing (required for software backend)"},
				{Flag: "aad", Value: "", Description: "Additional authenticated data"},
				{Flag: "output", Value: "", Description: "Output format (json/base64)"},
			},
		},
		{
			Name:            "unseal",
			Category:        CategorySealing,
			Command:         []string{"unseal"},
			Description:     "Unseal previously sealed data",
			RequiresBackend: true,
			RequiresServer:  true,
			RequiresSetup:   true, // Requires sealed data from seal operation
			RequiredArgs: []ArgDefinition{
				{Flag: "ciphertext", Value: "", Description: "Sealed ciphertext (base64)", IsPositional: false},
				{Flag: "nonce", Value: "", Description: "Nonce from seal operation", IsPositional: false},
				{Flag: "tag", Value: "", Description: "Authentication tag from seal operation", IsPositional: false},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "aad", Value: "", Description: "Additional authenticated data (must match seal)"},
			},
		},
		{
			Name:                   "can-seal",
			Category:               CategorySealing,
			Command:                []string{"can-seal"},
			Description:            "Check if backend supports sealing operations",
			RequiresBackend:        false, // Optional - checks default if not specified
			RequiresServer:         true,
			ExpectedOutputContains: []string{"can_seal"},
		},
	}
}

// PolicyCommands returns TPM policy management commands.
//
// These manage named TPM policies (pkg/tpmpolicy) through xkmsctl's
// "tpm policy" verb group, served on every transport. Every command but
// tpm-policy-create depends on the "it-tpm-policy" policy that command
// creates, so they carry RequiresSetup like the sealing workflow's
// unseal/can-seal above. The policy has a current and a next branch, as the
// row's image-update flow uses, and verify expects both to match and be
// approved.
//
// "tpm policy update" is not listed: a pcr policy moves only through a CoRIM
// signed under the server's reference signer, and the integration xkmsd has
// neither a signer nor a CoRIM. The signed update is proved against the TPM
// simulator in pkg/tpm2/policy (TestService_UpdateBranchFromReferenceValues)
// and xkey (TestTPMPolicyCommands_LocalSignedBranchUpdate).
func PolicyCommands() []CommandDefinition {
	return []CommandDefinition{
		{
			Name:           "tpm-policy-create",
			Category:       CategoryPolicy,
			Command:        []string{"tpm", "policy", "create"},
			Description:    "Create a two-branch TPM policy (current, next) over the live PCR values",
			RequiresServer: true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "it-tpm-policy", Description: "Policy name", IsPositional: true},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "branch", Value: "name=current;pcr=sha256:23", Description: "Current branch"},
				{Flag: "branch", Value: "name=next;pcr=sha256:23", Description: "Next branch"},
			},
			ExpectedOutputContains: []string{"it-tpm-policy"},
		},
		{
			Name:                   "tpm-policy-list",
			Category:               CategoryPolicy,
			Command:                []string{"tpm", "policy", "list"},
			Description:            "List TPM policies",
			RequiresServer:         true,
			RequiresSetup:          true,
			ExpectedOutputContains: []string{"it-tpm-policy"},
		},
		{
			Name:           "tpm-policy-get",
			Category:       CategoryPolicy,
			Command:        []string{"tpm", "policy", "get"},
			Description:    "Show a TPM policy",
			RequiresServer: true,
			RequiresSetup:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "it-tpm-policy", Description: "Policy name", IsPositional: true},
			},
			ExpectedOutputContains: []string{"it-tpm-policy"},
		},
		{
			Name:           "tpm-policy-verify",
			Category:       CategoryPolicy,
			Command:        []string{"tpm", "policy", "verify"},
			Description:    "Compare a TPM policy with the live PCR values",
			RequiresServer: true,
			RequiresSetup:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "it-tpm-policy", Description: "Policy name", IsPositional: true},
			},
			ExpectedOutputContains: []string{
				"Branch current: PCRs match, approved: true",
				"Branch next: PCRs match, approved: true",
			},
		},
		{
			Name:           "tpm-policy-objects",
			Category:       CategoryPolicy,
			Command:        []string{"tpm", "policy", "objects"},
			Description:    "List the objects bound to a TPM policy",
			RequiresServer: true,
			RequiresSetup:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "it-tpm-policy", Description: "Policy name", IsPositional: true},
			},
			ExpectedOutputContains: []string{"it-tpm-policy"},
		},
		{
			Name:           "tpm-policy-delete",
			Category:       CategoryPolicy,
			Command:        []string{"tpm", "policy", "delete"},
			Description:    "Delete a TPM policy",
			RequiresServer: true,
			RequiresSetup:  true,
			RequiredArgs: []ArgDefinition{
				{Flag: "", Value: "it-tpm-policy", Description: "Policy name", IsPositional: true},
			},
		},
	}
}

// CACommands returns Certificate Authority commands
// These commands interact with the XKMS Certificate Authority for certificate lifecycle management.
// All CA commands require a server connection.
func CACommands() []CommandDefinition {
	return []CommandDefinition{
		// Bundle - get CA certificate bundle
		{
			Name:                   "ca-bundle",
			Category:               CategoryCA,
			Command:                []string{"ca", "bundle"},
			Description:            "Get CA certificate bundle in PEM format",
			RequiresServer:         true,
			ExpectedOutputContains: []string{"CERTIFICATE"},
		},
		// Certificate - get CA certificate info
		{
			Name:           "ca-certificate",
			Category:       CategoryCA,
			Command:        []string{"ca", "certificate"},
			Description:    "Get CA certificate info",
			RequiresServer: true,
			OptionalArgs: []ArgDefinition{
				{Flag: "identity", Value: "", Description: "CA identity/CN (empty for default CA)"},
			},
			ExpectedOutputContains: []string{"CA Certificate", "Subject"},
		},
		// Issue - issue a new certificate
		{
			Name:           "ca-issue",
			Category:       CategoryCA,
			Command:        []string{"ca", "issue"},
			Description:    "Issue a new certificate from the CA",
			RequiresServer: true,
			RequiredArgs: []ArgDefinition{
				{Flag: "cn", Value: "test.example.com", Description: "Common name for the certificate"},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "profile", Value: "server", Description: "Certificate profile"},
				{Flag: "org", Value: "Test Org", Description: "Organization name"},
				{Flag: "sans", Value: "DNS:test.example.com", Description: "Subject alternative names"},
				{Flag: "validity", Value: "365", Description: "Validity period in days"},
				{Flag: "algorithm", Value: "ecdsa-p256", Description: "Key algorithm"},
				{Flag: "output", Value: "", Description: "Output file for certificate PEM"},
			},
		},
		// Sign CSR - sign a certificate signing request
		{
			Name:           "ca-sign-csr",
			Category:       CategoryCA,
			Command:        []string{"ca", "sign-csr"},
			Description:    "Sign a Certificate Signing Request",
			RequiresServer: true,
			RequiresSetup:  true, // Requires a CSR file
			RequiredArgs: []ArgDefinition{
				{Flag: "csr", Value: "request.pem", Description: "Path to CSR PEM file"},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "profile", Value: "server", Description: "Certificate profile"},
				{Flag: "validity", Value: "365", Description: "Validity period in days"},
				{Flag: "output", Value: "", Description: "Output file for signed certificate PEM"},
			},
		},
		// Revoke - revoke a certificate
		{
			Name:           "ca-revoke",
			Category:       CategoryCA,
			Command:        []string{"ca", "revoke"},
			Description:    "Revoke a certificate by serial number",
			RequiresServer: true,
			RequiresSetup:  true, // Requires a valid serial number
			RequiredArgs: []ArgDefinition{
				{Flag: "serial", Value: "01AB23CD", Description: "Certificate serial number in hex"},
			},
			OptionalArgs: []ArgDefinition{
				{Flag: "reason", Value: "0", Description: "RFC 5280 revocation reason code"},
			},
		},
		// CRL - generate certificate revocation list
		{
			Name:           "ca-crl",
			Category:       CategoryCA,
			Command:        []string{"ca", "crl"},
			Description:    "Generate a Certificate Revocation List",
			RequiresServer: true,
			OptionalArgs: []ArgDefinition{
				{Flag: "output", Value: "", Description: "Output file for CRL PEM"},
			},
			ExpectedOutputContains: []string{"CRL"},
		},
		// Status - check certificate revocation status
		{
			Name:           "ca-status",
			Category:       CategoryCA,
			Command:        []string{"ca", "status"},
			Description:    "Check certificate revocation status",
			RequiresServer: true,
			RequiresSetup:  true, // Requires a valid serial number
			RequiredArgs: []ArgDefinition{
				{Flag: "serial", Value: "01AB23CD", Description: "Certificate serial number in hex"},
			},
		},
	}
}

// CommandsByCategory returns commands filtered by category
func CommandsByCategory(category CommandCategory) []CommandDefinition {
	var result []CommandDefinition
	for _, cmd := range AllCommands() {
		if cmd.Category == category {
			result = append(result, cmd)
		}
	}
	return result
}

// CommandsRequiringBuildTag returns commands that require a specific build tag
func CommandsRequiringBuildTag(tag string) []CommandDefinition {
	var result []CommandDefinition
	for _, cmd := range AllCommands() {
		for _, t := range cmd.BuildTags {
			if t == tag {
				result = append(result, cmd)
				break
			}
		}
	}
	return result
}

// CommandsWithoutBuildTags returns commands that don't require special build tags
func CommandsWithoutBuildTags() []CommandDefinition {
	var result []CommandDefinition
	for _, cmd := range AllCommands() {
		if len(cmd.BuildTags) == 0 {
			result = append(result, cmd)
		}
	}
	return result
}

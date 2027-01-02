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
	"fmt"
	"slices"
	"strings"
)

// CommandFamilies returns every xkmsctl command family of the CLI matrix
// (docs/SPEC.md row cli-protocol-matrix), in a stable order.
func CommandFamilies() []CommandCategory {
	return []CommandCategory{
		CategoryVersion, CategoryBackends, CategoryBackend, CategoryKey,
		CategoryCert, CategoryTLS, CategoryFrost, CategoryFIDO2,
		CategoryUser, CategoryAdmin, CategorySealing, CategoryCA,
		CategoryPolicy, CategoryTenant, CategoryAuth, CategoryCredential,
		CategoryOIDC, CategoryPassword, CategoryPIN, CategoryPIV,
		CategoryPlatform, CategoryServer, CategoryAlgorithms,
		CategoryCluster, CategoryRebalance, CategoryBootstrap, CategoryACME,
		CategorySSH, CategoryPKCS11, CategoryAttestation, CategoryCryptoPolicy,
		CategoryTransparencyLog,
	}
}

// MatrixCell is one (family, transport) cell of the CLI matrix: the number
// of commands that run in it, and why none run when Runs is zero.
type MatrixCell struct {
	Family   CommandCategory
	Protocol ProtocolType
	Runs     int
	Reason   string
}

// Skip reasons shared by command definitions and their tests.
const (
	// ReasonQRDBControlPlane: cluster and rebalance drive go-qrdb's own
	// control-plane SDK, which xkmsd serves on its unix socket and gRPC
	// server only (cmd/xkmsctl/cluster.go newQRDBControlTransport).
	ReasonQRDBControlPlane = "qrdb control-plane SDK: unix and grpc/grpcs only"

	// ReasonNoSDKTransport: the command uses no SDK client (local key and
	// certificate tooling, or its own bootstrap channel), so it runs once, on
	// the embedded cell.
	ReasonNoSDKTransport = "no SDK transport (local or own bootstrap channel)"

	// ReasonLocalOnly: a RequiresLocal command always runs with --transport
	// embedded (BuildCommandArgs), so a remote cell would only repeat the
	// embedded run and report it as remote coverage.
	ReasonLocalOnly = "local command (--transport embedded): embedded cell only"

	// ReasonEmbeddedNoCA: the embedded service (sdk/go/embedded.go) sets up
	// software key and certificate storage only and installs no CA, so the
	// ca verbs reach servicer_ca.go's getCA guard there.
	ReasonEmbeddedNoCA = "embedded service installs no CA (sdk/go/embedded.go)"

	// ReasonEmbeddedNoSecrets: the embedded service (sdk/go/embedded.go)
	// installs no password-store or PIN manager, so the password and pin
	// verbs return ErrNotConfigured there.
	ReasonEmbeddedNoSecrets = "embedded service installs no password store or PIN manager (sdk/go/embedded.go)"

	// ReasonEmbeddedNoPlatformStore: the embedded service (sdk/go/embedded.go)
	// installs no platform seal store, so SealStorePut and the other platform
	// verbs return ErrNotConfigured there.
	ReasonEmbeddedNoPlatformStore = "embedded service installs no platform seal store (sdk/go/embedded.go)"
	// ReasonNoPlatformStore: no cell has a platform seal store. The API
	// fixture's credentials.seal_strategy is barrier because xkmsd refuses
	// passphrase (no passphrase source) and tpm2 needs an enrolled Platform
	// SRK (pkg/server/platform_store.go buildPlatformSealer).
	ReasonNoPlatformStore = ReasonEmbeddedNoPlatformStore + "; the API fixture installs none either: " +
		"credentials.seal_strategy is barrier since xkmsd has no passphrase source and tpm2 needs " +
		"an enrolled Platform SRK (pkg/server/platform_store.go)"

	// ReasonEmbeddedNoPolicyService: the embedded service (sdk/go/embedded.go)
	// installs no TPM policy service, so tpm policy create, and every verb
	// that needs the policy it creates, cannot run there. The server
	// transports run them: the API fixture enables the tpm2 simulator
	// backend and xkmsd installs the policy service over it
	// (pkg/server/backend_tpm2.go initTPMPolicyService).
	ReasonEmbeddedNoPolicyService = "embedded service installs no TPM policy service (sdk/go/embedded.go)"

	// ReasonEmbeddedNoKeyVersions: sdk/go/embedded.go wires key and
	// certificate storage only, with no key version (rotation) service.
	ReasonEmbeddedNoKeyVersions = "embedded service installs no key version (rotation) service (sdk/go/embedded.go)"

	// ReasonEmbeddedNoKeyPolicies: key delete schedules the deletion in the
	// key-policy store (pkg/xkms/servicer_key.go DeleteKey), and refuses it
	// without one. xkmsctl's embedded service (cmd/xkmsctl/config.go) sets
	// no EmbeddedServiceConfig.KeyPolicies: the store needs a go-qrdb DAO
	// factory (pkg/keypolicy.NewStore) the local CLI does not have.
	ReasonEmbeddedNoKeyPolicies = "embedded service installs no key policy store, and key delete schedules the deletion there (sdk/go/embedded.go)"

	// EmbeddedNoKeyPoliciesError is the refusal the embedded key delete
	// returns (pkg/xkms.ErrKeyPoliciesNotConfigured).
	EmbeddedNoKeyPoliciesError = "subsystem not configured: key policy store"

	// ReasonEmbeddedNoAdmin, ReasonEmbeddedNoTenant, ReasonEmbeddedNoUser and
	// ReasonEmbeddedNoCredential name the account and credential services
	// sdk/go/embedded.go does not install.
	ReasonEmbeddedNoAdmin = "embedded service installs no admin store (sdk/go/embedded.go)"

	// ReasonACMENoTransport: xkmsctl acme takes --acme-transport rest, grpc,
	// quic or mcp (cmd/xkmsctl/acme.go), so unix and embedded cannot reach
	// the ACME admin API.
	ReasonACMENoTransport = "the acme CLI reaches the ACME admin API over rest, grpc, quic or mcp only (cmd/xkmsctl/acme.go)"

	// ReasonACMEAdminRESTOnly: xkmsd mounts the ACME admin routes on its
	// unified REST listener only (cmd/xkmsd/admin.go finalizeAdminModule);
	// the grpc, quic and mcp ACME admin adapters have no server in xkmsd
	// (docs/acme-issuance/api.md, "Transport adapters").
	ReasonACMEAdminRESTOnly = "xkmsd serves the ACME admin API on its REST listener only; grpc, quic and mcp have no ACME admin server in xkmsd (docs/acme-issuance/api.md)"

	// ReasonACMENoOrder: cert get/revoke need the certificate of a finalized
	// ACME order; the integration stack runs no challenge responder, so no
	// order is validated and no certificate serial exists to name. (account
	// get/disable run on an account the runner registers, prepareACMEAccount.)
	ReasonACMENoOrder = "needs the certificate of a finalized ACME order; the integration stack runs no challenge responder, so no certificate serial exists"

	ReasonEmbeddedNoTenant     = "embedded service installs no tenant store (sdk/go/embedded.go)"
	ReasonEmbeddedNoUser       = "embedded service installs no user store (sdk/go/embedded.go)"
	ReasonEmbeddedNoCredential = "embedded service installs no credential service (sdk/go/embedded.go)"

	// ReasonEmbeddedNoOIDC: sdk/go/embedded.go installs no OIDC credential
	// service, so oidc verbs return ErrNotConfigured there.
	ReasonEmbeddedNoOIDC = "embedded service installs no OIDC service (sdk/go/embedded.go)"

	// ReasonEmbeddedNoBootstrap: sdk/go/embedded.go runs no bootstrap
	// listener, so bootstrap show-keys has no keys to report there.
	ReasonEmbeddedNoBootstrap = "embedded service runs no bootstrap listener (sdk/go/embedded.go)"

	// ReasonEmbeddedImportCeremony: each embedded CLI call starts a fresh
	// SoftwareBackend, so the import token one step mints is gone by the
	// next and the unwrap/import ceremony cannot complete.
	ReasonEmbeddedImportCeremony = "embedded CLI calls each start a fresh SoftwareBackend: the import token does not survive between steps"
)

// serverTransports are the transports that reach a running xkmsd.
var serverTransports = []ProtocolType{ProtocolUnix, ProtocolREST, ProtocolGRPC, ProtocolQUIC, ProtocolMCP}

// limitToServer restricts def to the server transports; embedded cells skip
// with reason.
func limitToServer(def CommandDefinition, reason string) CommandDefinition {
	def.Transports = slices.Clone(serverTransports)
	def.TransportSkip = reason
	return def
}

// ReasonCredentialRESTOnly names the credential skip off REST: the
// credential verbs send their request to <--server>/api/v1/credentials over
// HTTPS (cmd/xkmsctl/credential.go), so a unix, grpcs, quic or mcps server
// URL is refused as an unsupported scheme, and embedded installs no
// credential service.
const ReasonCredentialRESTOnly = "xkmsctl credential calls the REST credential routes over HTTPS only (cmd/xkmsctl/credential.go); " + ReasonEmbeddedNoCredential

// ReasonUserNoWebAuthnCredential names the user credentials skip:
// ListUserCredentials reports WebAuthn credentials only
// (pkg/xkms/servicer_user.go), the fixture user enrolls none, and the CLI
// exits non-zero on an empty list.
const ReasonUserNoWebAuthnCredential = "the fixture user enrolls no WebAuthn credential, the only kind ListUserCredentials reports (pkg/xkms/servicer_user.go); xkmsctl user credentials exits non-zero on an empty list"

// limitToREST restricts def to the REST transport; every other cell skips
// with reason.
func limitToREST(def CommandDefinition, reason string) CommandDefinition {
	def.Transports = []ProtocolType{ProtocolREST}
	def.TransportSkip = reason
	return def
}

// SkipReason reports whether the standalone run (RunAllCommandsForProtocol)
// skips cmd on protocol, and why. enabledTags are the build tags the test
// binary was built with. A Workflow command is left to its workflow test.
// CAParitySkip reports whether the CA parity tests (ca_parity_test.go) skip
// protocol, and why. It applies the CACommands transport restriction, so a
// transport that serves no CA (embedded: ReasonEmbeddedNoCA) is skipped
// before any ca verb runs.
func CAParitySkip(protocol ProtocolType) (string, bool) {
	for _, cmd := range CACommands() {
		if len(cmd.Transports) > 0 && !slices.Contains(cmd.Transports, protocol) {
			return cmd.TransportSkip, true
		}
	}
	return "", false
}

func SkipReason(cmd CommandDefinition, protocol ProtocolType, enabledTags []string) (string, bool) {
	if reason, skip := MatrixSkipReason(cmd, protocol, enabledTags); skip {
		return reason, true
	}
	if cmd.Workflow != "" {
		return "runs in order in " + cmd.Workflow, true
	}
	return "", false
}

// MatrixSkipReason reports whether cmd's (family, protocol) cell runs it at
// all, in the standalone run or in its Workflow test, and why not.
// optionalFamilyTags maps each optional build tag a command definition can
// require to the xkmsctl subcommand that exists only when the binary was
// built with it.
var optionalFamilyTags = []struct{ tag, command string }{
	{tag: "frost", command: "frost"},
	{tag: "fido2", command: "fido2"},
}

// CompiledTags returns the matrix tag set: "integration" plus every optional
// tag whose subcommand probe reports compiled into the CLI binary. probe
// receives the subcommand name (e.g. "fido2").
func CompiledTags(probe func(command string) bool) []string {
	tags := []string{"integration"}
	for _, opt := range optionalFamilyTags {
		if probe(opt.command) {
			tags = append(tags, opt.tag)
		}
	}
	return tags
}

func MatrixSkipReason(cmd CommandDefinition, protocol ProtocolType, enabledTags []string) (string, bool) {
	for _, tag := range cmd.BuildTags {
		if !slices.Contains(enabledTags, tag) {
			return fmt.Sprintf("requires build tags %v", cmd.BuildTags), true
		}
	}
	if cmd.Skip != "" {
		return cmd.Skip, true
	}
	if reason, skip := acmeTransportSkip(cmd, protocol); skip {
		return reason, true
	}
	if cmd.Unsupported != "" {
		return cmd.Unsupported, true
	}
	if len(cmd.Transports) > 0 && !slices.Contains(cmd.Transports, protocol) {
		return cmd.TransportSkip, true
	}
	if cmd.RequiresLocal && protocol != ProtocolEmbedded {
		return ReasonLocalOnly, true
	}
	if cmd.RequiresSetup && cmd.Workflow == "" && len(cmd.SetupSteps) == 0 && cmd.Prepare == nil {
		return skipChain, true
	}
	return "", false
}

// acmeTransportSkip reports why an acme cell cannot run on protocol: the
// CLI has no unix or embedded ACME admin transport, and xkmsd serves the
// ACME admin API on REST only.
func acmeTransportSkip(cmd CommandDefinition, protocol ProtocolType) (string, bool) {
	if cmd.Category != CategoryACME {
		return "", false
	}
	switch protocol {
	case ProtocolREST:
		return "", false
	case ProtocolUnix, ProtocolEmbedded:
		return ReasonACMENoTransport, true
	default:
		return ReasonACMEAdminRESTOnly, true
	}
}

// failedSetupStep returns the first SetupSteps entry of cmd that has not
// passed in this run.
func failedSetupStep(cmd CommandDefinition, passed map[string]bool) (string, bool) {
	for _, step := range cmd.SetupSteps {
		if !passed[step] {
			return step, true
		}
	}
	return "", false
}

// unsupportedOnBackend reports a failed result whose output carries one of
// cmd.SkipWhenOutputContains: the backend lacks the capability, so the cell
// is skipped with cmd.SkipWhenReason. A PIV command is also skipped when the
// server or embedded service runs without a PIV manager (PIVSkipReason). A
// command that ended without an answer of its own (NoAnswer) is never
// skipped, whatever it printed before.
func unsupportedOnBackend(cmd CommandDefinition, result *TestResult) (string, bool) {
	if result.Passed || result.NoAnswer() {
		return "", false
	}
	output := result.Stdout + result.Stderr
	for _, marker := range cmd.SkipWhenOutputContains {
		if strings.Contains(output, marker) {
			return cmd.SkipWhenReason, true
		}
	}
	if cmd.Category == CategoryPIV {
		return PIVSkipReason(output)
	}
	return "", false
}

// WorkflowSkipReason is unsupportedOnBackend for workflow cells: a failed
// result whose output names a capability the backend or fixture lacks is a
// named skip, not a failure.
func WorkflowSkipReason(cmd CommandDefinition, result *TestResult) (string, bool) {
	return unsupportedOnBackend(cmd, result)
}

// MatrixCellFor computes the cell of family on protocol.
func MatrixCellFor(family CommandCategory, protocol ProtocolType, enabledTags []string) MatrixCell {
	cell := MatrixCell{Family: family, Protocol: protocol}
	var reasons []string
	for _, cmd := range AllCommands() {
		if cmd.Category != family {
			continue
		}
		reason, skip := MatrixSkipReason(cmd, protocol, enabledTags)
		if !skip {
			cell.Runs++
			continue
		}
		reasons = append(reasons, cmd.Name+": "+reason)
	}
	switch {
	case cell.Runs > 0:
	case len(reasons) == 0:
		cell.Reason = "no command definitions in AllCommands yet (#2321 slice g)"
	default:
		cell.Reason = strings.Join(reasons, "; ")
	}
	return cell
}

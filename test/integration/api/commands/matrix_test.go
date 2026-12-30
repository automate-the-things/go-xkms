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
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestCLIProtocols_CoversEverySDKTransport pins the SDK transport list of
// docs/SPEC.md (cli-protocol-matrix): embedded, unix, gRPC, QUIC, REST, MCP.
func TestCLIProtocols_CoversEverySDKTransport(t *testing.T) {
	want := []ProtocolType{ProtocolEmbedded, ProtocolUnix, ProtocolGRPC, ProtocolQUIC, ProtocolREST, ProtocolMCP}
	got := CLIProtocols()
	for _, p := range want {
		if !slices.Contains(got, p) {
			t.Errorf("CLIProtocols() = %v, missing %s", got, p)
		}
	}
	if len(got) != len(want) {
		t.Errorf("CLIProtocols() = %v, want exactly %v", got, want)
	}
}

// TestCompiledTags checks that the matrix tag set names every optional
// family the CLI binary was built with, fido2 included (#2321 gap 5), and
// leaves out the ones it lacks.
func TestCompiledTags(t *testing.T) {
	all := CompiledTags(func(string) bool { return true })
	for _, tag := range []string{"integration", "frost", "fido2"} {
		if !slices.Contains(all, tag) {
			t.Errorf("CompiledTags(all) = %v, missing %s", all, tag)
		}
	}

	none := CompiledTags(func(string) bool { return false })
	if !slices.Equal(none, []string{"integration"}) {
		t.Errorf("CompiledTags(none) = %v, want [integration]", none)
	}

	onlyFIDO2 := CompiledTags(func(command string) bool { return command == "fido2" })
	if !slices.Contains(onlyFIDO2, "fido2") || slices.Contains(onlyFIDO2, "frost") {
		t.Errorf("CompiledTags(fido2 only) = %v", onlyFIDO2)
	}

	// With fido2 compiled in, every FIDO2 verb that needs an authenticator
	// names that gap; list-devices runs on its embedded cell (it lists none).
	for _, cmd := range FIDO2Commands() {
		r, skip := MatrixSkipReason(cmd, ProtocolUnix, all)
		if cmd.Name == "fido2-list-devices" {
			r, skip = MatrixSkipReason(cmd, ProtocolEmbedded, all)
			if skip {
				t.Errorf("fido2-list-devices skipped with fido2 compiled: %s", r)
			}
			continue
		}
		if !skip || r != skipFIDO2 {
			t.Errorf("%s: skip=%v reason=%q, want %q", cmd.Name, skip, r, skipFIDO2)
		}
	}

	// Every tag a command definition requires is either probed or always on,
	// so no cell is skipped only because the tag set forgot it.
	known := CompiledTags(func(string) bool { return true })
	for _, cmd := range AllCommands() {
		for _, tag := range cmd.BuildTags {
			if !slices.Contains(known, tag) && tag != "gui" {
				t.Errorf("%s requires tag %q, which CompiledTags never reports", cmd.Name, tag)
			}
		}
	}
}

// TestMatrix_EverySkippedCellHasReason walks every (family, transport) cell
// of the matrix: a cell either runs at least one command or names why it
// is skipped.
func TestMatrix_EverySkippedCellHasReason(t *testing.T) {
	allTags := []string{"frost", "fido2"}
	for _, family := range CommandFamilies() {
		for _, protocol := range CLIProtocols() {
			cell := MatrixCellFor(family, protocol, allTags)
			if cell.Runs > 0 {
				continue
			}
			if cell.Reason == "" {
				t.Errorf("cell (%s, %s) runs no command and names no reason", family, protocol)
			}
		}
	}
}

// TestMatrix_SkipReasons checks the per-command skip decisions.
func TestMatrix_SkipReasons(t *testing.T) {
	setup := CommandDefinition{Name: "x", Category: CategoryCA, RequiresSetup: true}
	if r, skip := SkipReason(setup, ProtocolMCP, nil); !skip || r == "" {
		t.Errorf("RequiresSetup command: skip=%v reason=%q", skip, r)
	}

	tagged := CommandDefinition{Name: "y", Category: CategoryFrost, BuildTags: []string{"frost"}}
	if r, skip := SkipReason(tagged, ProtocolEmbedded, nil); !skip || r == "" {
		t.Errorf("tagged command without tag: skip=%v reason=%q", skip, r)
	}
	if _, skip := SkipReason(tagged, ProtocolEmbedded, []string{"frost"}); skip {
		t.Error("tagged command with its tag must run")
	}

	plain := CommandDefinition{Name: "z", Category: CategoryKey}
	for _, p := range CLIProtocols() {
		if r, skip := SkipReason(plain, p, nil); skip {
			t.Errorf("key command skipped on %s: %s", p, r)
		}
	}
}

// TestMatrix_ACMEAndAdminFamilies checks that every acme and admin
// subcommand has a matrix cell on every transport that runs or names its
// skip reason (#2321 slice b).
func TestMatrix_ACMEAndAdminFamilies(t *testing.T) {
	want := map[string]bool{
		"acme account list": false, "acme account get": false, "acme account disable": false,
		"acme cert list": false, "acme cert get": false, "acme cert revoke": false,
		"acme eab create": false, "acme eab get": false, "acme eab delete": false, "acme eab list": false,
		"acme status": false, "acme stats": false, "acme gui": false,
		"admin create": false, "admin list": false, "admin get": false, "admin disable": false,
		"admin enable": false, "admin delete": false, "admin status": false,
	}
	for _, cmd := range AllCommands() {
		key := strings.Join(cmd.Command, " ")
		if _, ok := want[key]; !ok {
			continue
		}
		want[key] = true
		for _, p := range CLIProtocols() {
			if r, skip := SkipReason(cmd, p, nil); skip && r == "" {
				t.Errorf("%s on %s skipped without a reason", key, p)
			}
		}
	}
	for key, found := range want {
		if !found {
			t.Errorf("%s has no matrix entry", key)
		}
	}

	// Every admin cell, the create/get/disable/enable/delete chain and the
	// read-only list/status, runs on every server transport and skips only
	// embedded, which installs no admin store.
	adminCells := map[string]bool{
		"admin-create": false, "admin-get": false, "admin-disable": false, "admin-enable": false,
		"admin-delete": false, "admin-list": false, "admin-status": false,
	}
	for _, cmd := range AdminCommands() {
		if _, ok := adminCells[cmd.Name]; !ok {
			continue
		}
		adminCells[cmd.Name] = true
		for _, p := range CLIProtocols() {
			r, skip := SkipReason(cmd, p, nil)
			if p == ProtocolEmbedded {
				if !skip || r != ReasonEmbeddedNoAdmin {
					t.Errorf("%s on embedded: skip=%v reason=%q, want %q", cmd.Name, skip, r, ReasonEmbeddedNoAdmin)
				}
				continue
			}
			if skip {
				t.Errorf("%s skipped on %s: %s", cmd.Name, p, r)
			}
		}
	}
	for name, found := range adminCells {
		if !found {
			t.Errorf("%s is not an admin cell", name)
		}
	}

	explicit := CommandDefinition{Name: "w", Category: CategoryACME, Skip: "no ACME admin API"}
	if r, skip := SkipReason(explicit, ProtocolREST, nil); !skip || r != "no ACME admin API" {
		t.Errorf("explicit skip: skip=%v reason=%q", skip, r)
	}
}

// TestMatrix_ACMECellsRunOnACMETransports: the acme admin cells pass
// --acme-transport rest and run on REST, the one transport xkmsd serves the
// ACME admin API on; grpc, quic and mcp skip with ReasonACMEAdminRESTOnly,
// unix and embedded (no --acme-transport for them) with ReasonACMENoTransport.
func TestMatrix_ACMECellsRunOnACMETransports(t *testing.T) {
	// The read cells need no identifier and run; the EAB chain runs with the
	// key ID eab create prints; the account cells run on the account the
	// runner registers; the certificate cells need a finalized ACME order.
	cells := map[string]string{
		"acme-account-list": "", "acme-cert-list": "", "acme-status": "", "acme-stats": "",
		"acme-account-get": "", "acme-account-disable": "",
		"acme-cert-get": ReasonACMENoOrder, "acme-cert-revoke": ReasonACMENoOrder,
		"acme-eab-create": "", "acme-eab-get": "",
		"acme-eab-list": "", "acme-eab-delete": "",
	}
	found := map[string]bool{}
	for _, cmd := range ACMECommands() {
		wantREST, ok := cells[cmd.Name]
		if !ok {
			continue
		}
		found[cmd.Name] = true
		transport := ""
		for _, arg := range cmd.RequiredArgs {
			if arg.Flag == "acme-transport" {
				transport = arg.Value
			}
		}
		if transport != "rest" {
			t.Errorf("%s: --acme-transport %q, want rest", cmd.Name, transport)
		}
		for _, p := range CLIProtocols() {
			r, skip := SkipReason(cmd, p, nil)
			want := ReasonACMEAdminRESTOnly
			switch p {
			case ProtocolREST:
				want = wantREST
			case ProtocolUnix, ProtocolEmbedded:
				want = ReasonACMENoTransport
			}
			if want == "" {
				if skip {
					t.Errorf("%s skipped on %s: %s", cmd.Name, p, r)
				}
				continue
			}
			if !skip || r != want {
				t.Errorf("%s on %s: skip=%v reason=%q, want %q", cmd.Name, p, skip, r, want)
			}
		}
	}
	for name := range cells {
		if !found[name] {
			t.Errorf("%s has no ACMECommands entry", name)
		}
	}
	for _, cmd := range ACMECommands() {
		if cmd.Name != "acme-gui" {
			continue
		}
		for _, p := range CLIProtocols() {
			if r, skip := SkipReason(cmd, p, nil); !skip || r == ReasonACMENoTransport || r == "" {
				t.Errorf("acme-gui on %s: skip=%v reason=%q, want its own reason", p, skip, r)
			}
		}
	}
}

// TestMatrix_ACMEEABChainOrder checks one ordered pass makes the tenant, then
// the EAB key, then reads and deletes that key, before the tenant goes.
func TestMatrix_ACMEEABChainOrder(t *testing.T) {
	pos := map[string]int{}
	defs := map[string]CommandDefinition{}
	for i, cmd := range AllCommands() {
		pos[cmd.Name] = i
		defs[cmd.Name] = cmd
	}
	for _, name := range []string{"tenant-create", "tenant-delete", "acme-eab-create", "acme-eab-get", "acme-eab-list", "acme-eab-delete"} {
		if _, ok := pos[name]; !ok {
			t.Fatalf("%s is not in AllCommands", name)
		}
	}
	for _, name := range []string{"acme-eab-get", "acme-eab-list", "acme-eab-delete"} {
		if pos[name] <= pos["acme-eab-create"] {
			t.Errorf("%s runs before acme-eab-create", name)
		}
		if name != "acme-eab-delete" && pos[name] >= pos["acme-eab-delete"] {
			t.Errorf("%s runs after acme-eab-delete", name)
		}
	}
	if pos["acme-eab-create"] <= pos["tenant-create"] {
		t.Errorf("acme-eab-create runs before tenant-create")
	}
	if pos["acme-eab-delete"] >= pos["tenant-delete"] {
		t.Errorf("acme-eab-delete runs after tenant-delete")
	}
	wantSteps := map[string][]string{
		"acme-eab-create": {"tenant-create"},
		"acme-eab-get":    {"tenant-create", "acme-eab-create"},
		"acme-eab-list":   {"tenant-create", "acme-eab-create"},
		"acme-eab-delete": {"tenant-create", "acme-eab-create"},
	}
	for name, steps := range wantSteps {
		def := defs[name]
		hasTenant := false
		for _, arg := range append(append([]ArgDefinition{}, def.RequiredArgs...), def.OptionalArgs...) {
			if arg.Flag == "tenant" && arg.Value == "it-tenant" {
				hasTenant = true
			}
		}
		if !hasTenant {
			t.Errorf("%s carries no --tenant it-tenant", name)
		}
		if strings.Join(def.SetupSteps, ",") != strings.Join(steps, ",") {
			t.Errorf("%s SetupSteps = %v, want %v", name, def.SetupSteps, steps)
		}
	}
}

// TestMatrix_AccountFamilies checks that every tenant, user, auth, credential
// and oidc subcommand of row #2321 slice (c) has a definition, that each
// family is a matrix row, and that every cell of it runs or names a reason.
func TestMatrix_AccountFamilies(t *testing.T) {
	want := map[CommandCategory][]string{
		CategoryTenant: {
			"tenant create", "tenant list", "tenant show",
			"tenant update-entitlements", "tenant update-quotas", "tenant delete",
		},
		CategoryUser: {
			"user register", "user login", "user list", "user get", "user update",
			"user disable", "user enable", "user status", "user credentials",
			"user bind-cert", "user delete", "user invite redeem",
		},
		CategoryAuth: {
			"auth login", "auth factor list", "auth factor add", "auth factor remove",
			"auth factor rotate", "auth factor relabel",
		},
		CategoryCredential: {
			"credential submit", "credential list", "credential strategy", "credential rotate",
		},
		CategoryOIDC: {
			"oidc templates", "oidc create", "oidc import", "oidc list", "oidc get",
			"oidc token", "oidc refresh", "oidc login", "oidc delete",
		},
	}
	have := map[string]CommandDefinition{}
	for _, cmd := range AllCommands() {
		have[strings.Join(cmd.Command, " ")] = cmd
	}
	for family, cmds := range want {
		if !slices.Contains(CommandFamilies(), family) {
			t.Errorf("family %s is not a matrix row", family)
		}
		for _, c := range cmds {
			def, ok := have[c]
			if !ok {
				t.Errorf("no definition for %q", c)
				continue
			}
			if def.Category != family {
				t.Errorf("%q: category %s, want %s", c, def.Category, family)
			}
		}
		for _, p := range CLIProtocols() {
			cell := MatrixCellFor(family, p, nil)
			if cell.Runs == 0 && cell.Reason == "" {
				t.Errorf("cell (%s, %s) neither runs nor names a reason", family, p)
			}
		}
	}

	skipped := CommandDefinition{Name: "w", Category: CategoryOIDC, Skip: "browser flow"}
	if r, skip := SkipReason(skipped, ProtocolREST, nil); !skip || r != "browser flow" {
		t.Errorf("Skip command: skip=%v reason=%q", skip, r)
	}
}

// sliceEVerbs lists every xkmsctl verb of #2321 slice (e) by family: each
// must have a command definition, and so a cell on every transport.
var sliceEVerbs = map[CommandCategory][][]string{
	CategoryPlatform: {
		{"platform", "put"}, {"platform", "get"}, {"platform", "delete"},
		{"platform", "list"}, {"platform", "reseal"}, {"platform", "status"},
	},
	CategoryServer:     {{"status"}},
	CategoryAlgorithms: {{"algorithms"}},
	CategoryCluster: {
		{"cluster", "status"}, {"cluster", "members"}, {"cluster", "add"}, {"cluster", "remove"},
	},
	CategoryRebalance: {
		{"rebalance", "stats"}, {"rebalance", "plan"}, {"rebalance", "execute"}, {"rebalance", "report"},
	},
	CategoryBootstrap: {
		{"bootstrap", "auto"}, {"bootstrap", "show-keys"},
		{"bootstrap", "noise", "generate-key"}, {"bootstrap", "noise", "show-key"},
		{"bootstrap", "noise", "show-spki-pin"}, {"bootstrap", "noise", "generate-p256-key"},
		{"bootstrap", "noise", "show-p256-key"},
		{"bootstrap", "dane", "generate-tlsa"}, {"bootstrap", "dane", "verify-tlsa"},
		{"bootstrap", "dane", "show-tlsa"},
		{"bootstrap", "spki", "show-pin"},
	},
}

// TestMatrix_SliceEFamilies: every slice (e) verb has a definition in its
// family, the family is in the matrix, and on every transport the verb runs
// or names why it cannot.
func TestMatrix_SliceEFamilies(t *testing.T) {
	allTags := []string{"frost", "fido2"}
	for family, verbs := range sliceEVerbs {
		if !slices.Contains(CommandFamilies(), family) {
			t.Errorf("family %s is not in CommandFamilies", family)
		}
		defs := CommandsByCategory(family)
		for _, verb := range verbs {
			var found []CommandDefinition
			for _, def := range defs {
				if slices.Equal(def.Command, verb) {
					found = append(found, def)
				}
			}
			if len(found) == 0 {
				t.Errorf("family %s: no command definition for %v", family, verb)
				continue
			}
			for _, def := range found {
				for _, p := range CLIProtocols() {
					if r, skip := MatrixSkipReason(def, p, allTags); skip && r == "" {
						t.Errorf("(%s, %s) %s skipped without a reason", family, p, def.Name)
					}
				}
			}
		}
	}
}

// TestMatrix_SliceETransports pins which transports each slice (e) family
// runs on, and the reason every other cell names.
func TestMatrix_SliceETransports(t *testing.T) {
	allTags := []string{"frost", "fido2"}
	runsOn := func(family CommandCategory, p ProtocolType) MatrixCell {
		return MatrixCellFor(family, p, allTags)
	}
	for _, p := range CLIProtocols() {
		if cell := runsOn(CategoryPlatform, p); p == ProtocolEmbedded {
			if cell.Runs != 0 || !strings.Contains(cell.Reason, ReasonEmbeddedNoPlatformStore) {
				t.Errorf("(platform, embedded): runs=%d reason=%q, want the no-platform-store reason", cell.Runs, cell.Reason)
			}
		} else if cell.Runs != 0 || !strings.Contains(cell.Reason, "credentials.seal_strategy") {
			// The API fixture has no startable platform store strategy, so
			// the server cells name it (TestMatrix_FixtureServicesDeclared).
			t.Errorf("(platform, %s): runs=%d reason=%q, want the fixture seal-strategy reason", p, cell.Runs, cell.Reason)
		}
		for _, family := range []CommandCategory{CategoryServer, CategoryAlgorithms} {
			if cell := runsOn(family, p); cell.Runs != len(sliceEVerbs[family]) {
				t.Errorf("(%s, %s): %d of %d verbs run (%s)", family, p, cell.Runs, len(sliceEVerbs[family]), cell.Reason)
			}
		}
		for _, family := range []CommandCategory{CategoryCluster, CategoryRebalance} {
			cell := runsOn(family, p)
			switch p {
			case ProtocolUnix, ProtocolGRPC:
				if cell.Runs != len(sliceEVerbs[family]) {
					t.Errorf("(%s, %s): %d of %d verbs run (%s)", family, p, cell.Runs, len(sliceEVerbs[family]), cell.Reason)
				}
			default:
				if cell.Runs != 0 || !strings.Contains(cell.Reason, ReasonQRDBControlPlane) {
					t.Errorf("(%s, %s): runs=%d reason=%q, want the control-plane reason", family, p, cell.Runs, cell.Reason)
				}
			}
		}

		// Bootstrap: show-keys is an SDK call and runs on every server
		// transport (embedded runs no bootstrap listener); the local verbs
		// run once, on the embedded cell, and name the reason elsewhere.
		for _, def := range CommandsByCategory(CategoryBootstrap) {
			r, skip := MatrixSkipReason(def, p, allTags)
			sdk := slices.Equal(def.Command, []string{"bootstrap", "show-keys"})
			switch {
			case sdk && p == ProtocolEmbedded && (!skip || r != ReasonEmbeddedNoBootstrap):
				t.Errorf("(bootstrap, %s) %s: skip=%v reason %q, want %q", p, def.Name, skip, r, ReasonEmbeddedNoBootstrap)
			case sdk && p != ProtocolEmbedded && skip:
				t.Errorf("(bootstrap, %s) %s skipped: %s", p, def.Name, r)
			case !sdk && def.Unsupported == "" && p == ProtocolEmbedded && skip:
				t.Errorf("(bootstrap, %s) %s skipped: %s", p, def.Name, r)
			case !sdk && p != ProtocolEmbedded && r != ReasonNoSDKTransport && def.Unsupported == "":
				t.Errorf("(bootstrap, %s) %s: reason %q, want %q", p, def.Name, r, ReasonNoSDKTransport)
			}
		}
	}
}

// secretVerbs lists every "xkmsctl secret" verb.
var secretVerbs = []string{
	"put", "get", "list", "versions", "describe", "metadata", "delete", "undelete",
	"destroy", "purge", "rotate", "rotation-policy get", "rotation-policy set",
}

// TestMatrix_SecretFamily checks that every secret verb runs on the four
// transports that serve the secrets service, names the reason on the others,
// and that the chain starts with put and ends with purge.
func TestMatrix_SecretFamily(t *testing.T) {
	defs := SecretCommands()
	var got []string
	for _, def := range defs {
		got = append(got, strings.Join(def.Command[1:], " "))
	}
	if got[0] != "put" || got[len(got)-1] != "purge" {
		t.Errorf("chain runs %v, want put first and purge last", got)
	}
	if want := slices.Sorted(slices.Values(secretVerbs)); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Errorf("secret verbs = %v, want %v", got, want)
	}
	for _, p := range CLIProtocols() {
		served := slices.Contains([]ProtocolType{ProtocolUnix, ProtocolREST, ProtocolGRPC, ProtocolMCP}, p)
		for _, def := range defs {
			r, skip := MatrixSkipReason(def, p, nil)
			if skip == served || skip && r != ReasonNoSecretsTransport {
				t.Errorf("(secret, %s) %s: skip=%v reason=%q", p, def.Name, skip, r)
			}
		}
	}
}

// TestMatrix_SecretOutputChecks checks that the output checks of the chain
// refuse a wrong value, a readable file and a wrong state.
func TestMatrix_SecretOutputChecks(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(MatrixKeyMaterialFile, "value", 0o600)
	write(matrixSecretFile, "value", 0o600)
	if err := verifySecretFile(dir); err != nil {
		t.Errorf("same value: %v", err)
	}
	write(matrixSecretFile, "value", 0o644)
	if err := verifySecretFile(dir); !errors.Is(err, errMatrixSecretMode) {
		t.Errorf("readable file: %v", err)
	}
	write(matrixSecretFile, "other", 0o600)
	if err := verifySecretFile(dir); !errors.Is(err, errMatrixSecretValue) {
		t.Errorf("other value: %v", err)
	}
	if err := verifySecretState("", `{"current_version":2,"metadata":{"env":"it"}}`); err != nil {
		t.Errorf("state: %v", err)
	}
	if err := verifySecretState("", `{"current_version":2}`); !errors.Is(err, errMatrixSecretState) {
		t.Errorf("state without metadata: %v", err)
	}
}

// TestMatrix_CryptoPolicyFamily pins the crypto-policy cells: both get
// scopes run on every server transport, set is a named skip, and embedded,
// which installs no crypto policy store, names that reason.
// TestMatrix_CredentialCellsRESTOnly: the credential verbs call the REST
// credential routes over HTTPS, so their cells run on REST and every other
// transport (where the CLI refuses the server URL's scheme) skips naming why.
func TestMatrix_CredentialCellsRESTOnly(t *testing.T) {
	defs := map[string]CommandDefinition{}
	for _, def := range AllCommands() {
		defs[def.Name] = def
	}
	for _, name := range []string{"credential-submit", "credential-list", "credential-strategy"} {
		def, ok := defs[name]
		if !ok {
			t.Fatalf("no definition for %s", name)
		}
		for _, p := range CLIProtocols() {
			r, skip := MatrixSkipReason(def, p, nil)
			if p == ProtocolREST {
				if skip {
					t.Errorf("(%s, rest) skips: %s", name, r)
				}
				continue
			}
			if p == ProtocolEmbedded && !strings.Contains(r, "credential service (sdk/go/embedded.go)") {
				t.Errorf("(%s, embedded): reason %q does not name the missing credential service", name, r)
			}
			if !skip || r != ReasonCredentialRESTOnly {
				t.Errorf("(%s, %s): skip=%v reason=%q, want the REST-only reason", name, p, skip, r)
			}
		}
	}
}

// TestMatrix_UserCredentialCells: user bind-cert passes a base64url SHA-256
// SPKI thumbprint (the user store refuses any other form), and user
// credentials names the no-WebAuthn-credential skip for the CLI's only
// output on the fixture user.
func TestMatrix_UserCredentialCells(t *testing.T) {
	defs := map[string]CommandDefinition{}
	for _, def := range AllCommands() {
		defs[def.Name] = def
	}
	bind := defs["user-bind-cert"]
	var thumb string
	for _, a := range bind.RequiredArgs {
		if a.Flag == "thumbprint" {
			thumb = a.Value
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(thumb)
	if err != nil || len(raw) != sha256.Size {
		t.Errorf("user-bind-cert --thumbprint %q is not a base64url SHA-256 digest (err=%v, %d bytes)", thumb, err, len(raw))
	}
	creds := defs["user-credentials"]
	if !slices.Contains(creds.SkipWhenOutputContains, "has no credentials") || creds.SkipWhenReason != ReasonUserNoWebAuthnCredential {
		t.Errorf("user-credentials: SkipWhenOutputContains=%v SkipWhenReason=%q, want the no-WebAuthn-credential skip", creds.SkipWhenOutputContains, creds.SkipWhenReason)
	}
}

// TestMatrix_UserBindCertThumbprintPerRun: a thumbprint binds one user, and
// go test runs the protocol packages side by side against one server, so
// every transport and every run binds a digest of its own.
func TestMatrix_UserBindCertThumbprintPerRun(t *testing.T) {
	cmd := matrixCommand(t, "user-bind-cert")
	holder := map[string]string{}
	for _, p := range serverCellTransports {
		for _, runID := range []int64{1, 2} {
			cell := fmt.Sprintf("%s run %d", p, runID)
			argv := (&TestRunner{}).BuildCommandArgs(cmd, commandOverrides(cmd, p, runID, uniqueKeyIDs(runID), t.TempDir(), nil))
			i := slices.Index(argv, "--thumbprint")
			if i < 0 || i+1 >= len(argv) {
				t.Fatalf("%s: argv %q passes no --thumbprint", cell, argv)
			}
			thumb := argv[i+1]
			if raw, err := base64.RawURLEncoding.DecodeString(thumb); err != nil || len(raw) != sha256.Size {
				t.Errorf("%s: --thumbprint %q is not a base64url SHA-256 digest (err=%v, %d bytes)", cell, thumb, err, len(raw))
			}
			if other, taken := holder[thumb]; taken {
				t.Errorf("%s binds the thumbprint %s binds: %q", cell, other, thumb)
			}
			holder[thumb] = cell
		}
	}
}

func TestMatrix_CryptoPolicyFamily(t *testing.T) {
	if !slices.Contains(CommandFamilies(), CategoryCryptoPolicy) {
		t.Fatalf("family %s is not in CommandFamilies", CategoryCryptoPolicy)
	}
	verbs := map[string]bool{}
	for _, def := range CommandsByCategory(CategoryCryptoPolicy) {
		verbs[strings.Join(def.Command, " ")] = true
	}
	for _, v := range []string{"crypto-policy get", "crypto-policy set"} {
		if !verbs[v] {
			t.Errorf("no definition for %q", v)
		}
	}
	for _, p := range CLIProtocols() {
		cell := MatrixCellFor(CategoryCryptoPolicy, p, nil)
		if p == ProtocolEmbedded {
			if cell.Runs != 0 || !strings.Contains(cell.Reason, ReasonEmbeddedNoCryptoPolicy) {
				t.Errorf("(crypto-policy, embedded): runs=%d reason=%q, want the no-store reason", cell.Runs, cell.Reason)
			}
			continue
		}
		if cell.Runs != 2 {
			t.Errorf("(crypto-policy, %s): %d verbs run, want both get scopes", p, cell.Runs)
		}
	}
	for _, def := range CommandsByCategory(CategoryCryptoPolicy) {
		for _, p := range CLIProtocols() {
			r, skip := MatrixSkipReason(def, p, nil)
			if def.Name == "crypto-policy-set" && (!skip || r != ReasonCryptoPolicySetSharedServer) {
				t.Errorf("(%s, %s): skip=%v reason=%q, want the shared-server reason", def.Name, p, skip, r)
			}
			if skip && r == "" {
				t.Errorf("(%s, %s) skipped without a reason", def.Name, p)
			}
		}
	}
}

// TestMatrix_WorkflowCommands: a workflow command is counted as a run in the
// matrix but left out of the standalone run, which names its workflow.
func TestMatrix_WorkflowCommands(t *testing.T) {
	wf := CommandDefinition{Name: "w", Category: CategoryPlatform, Workflow: "TestCLIPlatformMatrix"}
	if _, skip := MatrixSkipReason(wf, ProtocolREST, nil); skip {
		t.Error("workflow command must count as a matrix run")
	}
	if r, skip := SkipReason(wf, ProtocolREST, nil); !skip || !strings.Contains(r, "TestCLIPlatformMatrix") {
		t.Errorf("standalone run of a workflow command: skip=%v reason=%q", skip, r)
	}
	only := CommandDefinition{Name: "o", Category: CategoryCluster, Transports: []ProtocolType{ProtocolUnix}, TransportSkip: "because"}
	if r, skip := MatrixSkipReason(only, ProtocolMCP, nil); !skip || r != "because" {
		t.Errorf("transport-restricted command on mcp: skip=%v reason=%q", skip, r)
	}
	if _, skip := MatrixSkipReason(only, ProtocolUnix, nil); skip {
		t.Error("transport-restricted command must run on its transport")
	}
	never := CommandDefinition{Name: "n", Category: CategoryBootstrap, Unsupported: "no DNS"}
	if r, skip := MatrixSkipReason(never, ProtocolEmbedded, nil); !skip || r != "no DNS" {
		t.Errorf("unsupported command: skip=%v reason=%q", skip, r)
	}
}

// TestRunCommandWithProtocol_EmbeddedArgs checks the embedded prefix:
// one --transport embedded and the runner's key directory.
func TestRunCommandWithProtocol_EmbeddedArgs(t *testing.T) {
	r := &TestRunner{KeyDir: "/tmp/k"}
	got := r.protocolArgs(ProtocolEmbedded, []string{"--transport", "embedded", "frost", "list"})
	want := []string{"--key-dir", "/tmp/k", "--transport", "embedded", "frost", "list"}
	if !slices.Equal(got, want) {
		t.Errorf("protocolArgs(embedded) = %v, want %v", got, want)
	}

	got = r.protocolArgs(ProtocolEmbedded, []string{"version"})
	want = []string{"--transport", "embedded", "--key-dir", "/tmp/k", "version"}
	if !slices.Equal(got, want) {
		t.Errorf("protocolArgs(embedded) = %v, want %v", got, want)
	}

	// The integration server serves MCP over TLS: the runner must use
	// mcps:// and pass the test CA, or the SDK speaks plaintext HTTP.
	r.MCPAddr = "localhost:9444"
	r.TLSCACert = "/etc/xkms/certs/ca.crt"
	got = r.protocolArgs(ProtocolMCP, []string{"version"})
	want = []string{"--server", "mcps://localhost:9444", "--tls-ca", "/etc/xkms/certs/ca.crt", "version"}
	if !slices.Equal(got, want) {
		t.Errorf("protocolArgs(mcp) = %v, want %v", got, want)
	}
}

// TestCACommands_EmbeddedCellNamesNoCA checks the CA family on the embedded
// transport: the embedded service (sdk/go/embedded.go) installs no CA, so
// every CA cell there is skipped with ReasonEmbeddedNoCA, while the server
// transports still run the verbs that need no setup.
func TestCACommands_EmbeddedCellNamesNoCA(t *testing.T) {
	cmds := CACommands()
	if len(cmds) == 0 {
		t.Fatal("CACommands() is empty")
	}
	for _, def := range cmds {
		r, skip := MatrixSkipReason(def, ProtocolEmbedded, nil)
		if !skip || r != ReasonEmbeddedNoCA {
			t.Errorf("(ca, embedded) %s: skip=%v reason=%q, want %q", def.Name, skip, r, ReasonEmbeddedNoCA)
		}
		for _, p := range []ProtocolType{ProtocolUnix, ProtocolREST, ProtocolGRPC, ProtocolQUIC, ProtocolMCP} {
			r, skip := MatrixSkipReason(def, p, nil)
			if !def.RequiresSetup && skip {
				t.Errorf("(ca, %s) %s skipped: %s", p, def.Name, r)
			}
			if r == ReasonEmbeddedNoCA {
				t.Errorf("(ca, %s) %s carries the embedded reason", p, def.Name)
			}
		}
	}
}

// serverCellTransports are the five transports that reach a running xkmsd.
var serverCellTransports = []ProtocolType{ProtocolUnix, ProtocolREST, ProtocolGRPC, ProtocolQUIC, ProtocolMCP}

// matrixCommand returns the matrix definition of name.
func matrixCommand(t *testing.T, name string) CommandDefinition {
	t.Helper()
	for _, def := range AllCommands() {
		if def.Name == name {
			return def
		}
	}
	t.Fatalf("no matrix command %q", name)
	return CommandDefinition{}
}

// fixtureValue walks a dotted key through the parsed fixture config.
func fixtureValue(cfg map[string]any, key string) any {
	var cur any = cfg
	for _, part := range strings.Split(key, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}

// TestMatrix_FixtureServicesDeclared checks that every command family the
// integration-test-api-parity target runs on server transports (Platform,
// Secrets, Bootstrap) either finds its service enabled in config.test.yaml or
// skips with a reason that names the missing config key. A family that hits a
// service the fixture never starts fails instead of reporting why.
func TestMatrix_FixtureServicesDeclared(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "config.test.yaml"))
	if err != nil {
		t.Fatalf("read fixture config: %v", err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse fixture config: %v", err)
	}
	type need struct {
		key     string
		enabled bool
		cmds    []CommandDefinition
		secrets CommandCategory
	}
	seal, _ := fixtureValue(cfg, "credentials.seal_strategy").(string)
	pinOn, _ := fixtureValue(cfg, "pin.enabled").(bool)
	// Server.Start starts the bootstrap listener on protocols.noise, bound to server.noise_port.
	noiseOn, _ := fixtureValue(cfg, "protocols.noise").(bool)
	noisePort, _ := fixtureValue(cfg, "server.noise_port").(int)
	noiseOn = noiseOn && noisePort > 0
	needs := []need{
		{key: "pin.enabled", enabled: pinOn, cmds: PINCommands(), secrets: CategoryPIN},
		// manual and barrier both leave the platform store uninstalled
		// (pkg/server/platform_store.go).
		{key: "credentials.seal_strategy", enabled: seal != "" && seal != "manual" && seal != "barrier", cmds: PlatformCommands()},
		{key: "protocols.noise", enabled: noiseOn, cmds: []CommandDefinition{matrixCommand(t, "bootstrap-show-keys")}},
	}
	for _, n := range needs {
		if len(n.cmds) == 0 {
			t.Fatalf("%s: no commands", n.key)
		}
		for _, p := range serverCellTransports {
			if n.secrets != "" {
				r, skip := SecretsWorkflowSkip(n.secrets, p)
				if !n.enabled && (!skip || !strings.Contains(r, n.key)) {
					t.Errorf("(%s, %s) secrets workflow: skip=%v reason=%q, want a reason naming %s", n.secrets, p, skip, r, n.key)
				}
				if n.enabled && skip && strings.Contains(r, n.key) {
					t.Errorf("(%s, %s) skips for %s although the fixture enables it", n.secrets, p, n.key)
				}
			}
			for _, def := range n.cmds {
				r, skip := MatrixSkipReason(def, p, nil)
				if !n.enabled && (!skip || !strings.Contains(r, n.key)) {
					t.Errorf("(%s, %s) %s: skip=%v reason=%q, want a reason naming %s", def.Category, p, def.Name, skip, r, n.key)
				}
				if n.enabled && skip && strings.Contains(r, n.key) {
					t.Errorf("(%s, %s) %s skips for %s although the fixture enables it", def.Category, p, def.Name, n.key)
				}
			}
		}
	}
}

// TestMatrix_EmbeddedCellsNameMissingSubsystem checks the commands whose
// service sdk/go/embedded.go does not wire (it installs key and certificate
// storage only) skip on embedded with a reason naming that subsystem, and
// still run on the server transports. The credential verbs, which run on
// REST alone, are TestMatrix_CredentialCellsRESTOnly's.
func TestMatrix_EmbeddedCellsNameMissingSubsystem(t *testing.T) {
	cases := map[string]string{
		"key-rotate":              "key version",
		"key-versions":            "key version",
		"key-version-disable":     "key version",
		"key-version-enable":      "key version",
		"key-version-disable-all": "key version",
		"key-version-enable-all":  "key version",
		"key-version-retire":      "key version",
		"admin-list":              "admin",
		"tenant-list":             "tenant",
		"user-list":               "user",
		"admin-status":            "admin",
		"user-status":             "user",
		"oidc-list":               "OIDC",
		"bootstrap-show-keys":     "bootstrap",
	}
	for name, subsystem := range cases {
		def := matrixCommand(t, name)
		r, skip := MatrixSkipReason(def, ProtocolEmbedded, nil)
		if !skip || !strings.Contains(r, subsystem) || !strings.Contains(r, "sdk/go/embedded.go") {
			t.Errorf("(%s, embedded) %s: skip=%v reason=%q, want a reason naming the %s subsystem", def.Category, name, skip, r, subsystem)
		}
		for _, p := range serverCellTransports {
			r, skip := MatrixSkipReason(def, p, nil)
			if skip && strings.Contains(r, "sdk/go/embedded.go") {
				t.Errorf("(%s, %s) %s carries the embedded reason %q", def.Category, p, name, r)
			}
			if skip && !def.RequiresSetup {
				t.Errorf("(%s, %s) %s skipped: %s", def.Category, p, name, r)
			}
		}
	}
}

// TestMatrix_EmbeddedImportCeremonySkipped checks the import ceremony runs on
// the server transports only: each embedded CLI call starts a fresh
// SoftwareBackend, so the import token one step mints is gone by the next.
func TestMatrix_EmbeddedImportCeremonySkipped(t *testing.T) {
	for _, name := range []string{"key-unwrap", "key-get-import-params-for-import", "key-wrap-for-import", "key-import", "key-import-exported"} {
		def := matrixCommand(t, name)
		if r, skip := MatrixSkipReason(def, ProtocolEmbedded, nil); !skip || r != ReasonEmbeddedImportCeremony {
			t.Errorf("(key, embedded) %s: skip=%v reason=%q, want %q", name, skip, r, ReasonEmbeddedImportCeremony)
		}
		for _, p := range serverCellTransports {
			if r, _ := MatrixSkipReason(def, p, nil); r == ReasonEmbeddedImportCeremony {
				t.Errorf("(key, %s) %s carries the embedded import reason", p, name)
			}
		}
	}
}

// TestMatrix_FIDO2ListNoHidrawIsNamedSkip checks the fixture limit (no
// hidraw class on the CLI host) skips fido2 list-devices with a named
// reason, and any other failure still fails the cell.
func TestMatrix_FIDO2ListNoHidrawIsNamedSkip(t *testing.T) {
	def := matrixCommand(t, "fido2-list-devices")
	noClass := &TestResult{Stderr: "Error: failed to read hidraw devices: open /sys/class/hidraw: no such file or directory"}
	if r, skip := unsupportedOnBackend(def, noClass); !skip || r != ReasonFixtureNoHidraw {
		t.Errorf("no hidraw class: skip=%v reason=%q, want %q", skip, r, ReasonFixtureNoHidraw)
	}
	for _, stderr := range []string{
		"Error: failed to open HID device",
		"Error: failed to read hidraw devices: open /sys/class/hidraw: permission denied",
	} {
		if r, skip := unsupportedOnBackend(def, &TestResult{Stderr: stderr}); skip {
			t.Errorf("%q skipped with %q, want a failure", stderr, r)
		}
	}
}

// TestMatrix_FIDO2ListNoHidrawSkipsWithoutServer runs the no-server branch of
// the matrix loop against a stub CLI (#3726): a host without
// /sys/class/hidraw is a named skip with no result, any other fido2
// list-devices failure stays a failed result.
func TestMatrix_FIDO2ListNoHidrawSkipsWithoutServer(t *testing.T) {
	def := matrixCommand(t, "fido2-list-devices")
	if def.RequiresServer {
		t.Fatal("fido2-list-devices requires a server: this test covers the no-server branch")
	}
	for _, tc := range []struct {
		name     string
		stderr   string
		wantSkip bool
	}{
		{"no hidraw class", "Error: failed to list FIDO2 devices: failed to read hidraw devices: open /sys/class/hidraw: no such file or directory", true},
		{"other failure", "Error: failed to open HID device", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := filepath.Join(t.TempDir(), "xkmsctl")
			script := "#!/bin/sh\necho '" + tc.stderr + "' >&2\nexit 1\n"
			if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
				t.Fatalf("write stub CLI: %v", err)
			}
			r := NewTestRunner()
			r.CLIBinPath = stub

			result := r.runNoServerCommand(t, ProtocolEmbedded, def, map[string]string{})
			if tc.wantSkip {
				if result != nil {
					t.Errorf("no hidraw class gave a result (passed=%v, %s), want a named skip", result.Passed, result.Message)
				}
				return
			}
			if result == nil {
				t.Fatal("other failure was skipped, want a failed result")
			}
			if result.Passed {
				t.Error("other failure passed, want Passed false")
			}
		})
	}
}

// embeddedLoopStubEnv names the stub CLI for TestMatrix_EmbeddedLoopHelper,
// and embeddedLoopWantEnv the number of fido2-list-devices results it wants.
const (
	embeddedLoopStubEnv = "XKMS_TEST_EMBEDDED_LOOP_STUB"
	embeddedLoopWantEnv = "XKMS_TEST_EMBEDDED_LOOP_WANT"
)

// TestMatrix_EmbeddedLoopHelper is the child process of
// TestMatrix_EmbeddedLoopFIDO2List: it runs the whole embedded matrix loop
// against the stub CLI and checks the recorded fido2-list-devices results.
func TestMatrix_EmbeddedLoopHelper(t *testing.T) {
	stub := os.Getenv(embeddedLoopStubEnv)
	if stub == "" {
		t.Skip("child process of TestMatrix_EmbeddedLoopFIDO2List")
	}
	r := NewTestRunner().WithKeyDir(t.TempDir())
	r.CLIBinPath = stub

	recorded := 0
	for _, result := range r.RunAllCommandsForProtocol(t, ProtocolEmbedded, []string{"integration", "fido2"}) {
		if result.Command.Name != "fido2-list-devices" {
			continue
		}
		recorded++
		if result.Passed {
			t.Error("fido2-list-devices passed, want a failed result")
		}
	}
	if got, want := strconv.Itoa(recorded), os.Getenv(embeddedLoopWantEnv); got != want {
		t.Errorf("fido2-list-devices results = %s, want %s", got, want)
	}
}

// TestMatrix_EmbeddedLoopFIDO2List drives RunAllCommandsForProtocol on the
// embedded protocol with a stub CLI (#3726). A missing hidraw class directory
// records no fido2-list-devices result and logs the reason; any other error,
// permission denied on that directory included, records one failed result and
// logs its message, stdout and stderr. The loop runs in a child process, whose
// verbose output is the test log checked here.
func TestMatrix_EmbeddedLoopFIDO2List(t *testing.T) {
	const (
		stubStdout  = "stub fido2 stdout"
		skipLine    = "fido2-list-devices: " + ReasonFixtureNoHidraw
		failureLine = "Command fido2-list-devices failed: Command failed: "
	)
	for _, tc := range []struct {
		name       string
		stderr     string
		wantResult string
		wantLog    []string
		notLog     []string
	}{
		{
			name:       "missing directory",
			stderr:     "Error: failed to list FIDO2 devices: failed to read hidraw devices: open /sys/class/hidraw: no such file or directory",
			wantResult: "0",
			wantLog:    []string{skipLine},
			notLog:     []string{failureLine},
		},
		{
			name:       "permission denied",
			stderr:     "Error: failed to list FIDO2 devices: failed to read hidraw devices: open /sys/class/hidraw: permission denied",
			wantResult: "1",
			wantLog:    []string{failureLine, "Stdout: " + stubStdout},
			notLog:     []string{skipLine},
		},
		{
			name:       "other error",
			stderr:     "Error: failed to open HID device",
			wantResult: "1",
			wantLog:    []string{failureLine, "Stdout: " + stubStdout},
			notLog:     []string{skipLine},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := filepath.Join(t.TempDir(), "xkmsctl")
			script := "#!/bin/sh\ncase \"$*\" in\n*'fido2 list-devices'*)\n" +
				"echo '" + stubStdout + "'\necho '" + tc.stderr + "' >&2\n;;\nesac\nexit 1\n"
			if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
				t.Fatalf("write stub CLI: %v", err)
			}

			child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMatrix_EmbeddedLoopHelper$", "-test.v")
			child.Env = append(os.Environ(), embeddedLoopStubEnv+"="+stub, embeddedLoopWantEnv+"="+tc.wantResult)
			out, err := child.CombinedOutput()
			log := string(out)
			if err != nil {
				t.Fatalf("embedded matrix loop: %v\n%s", err, log)
			}
			wantLog := tc.wantLog
			if tc.wantResult != "0" {
				wantLog = append(wantLog, "Stderr: "+tc.stderr)
			}
			for _, want := range wantLog {
				if !strings.Contains(log, want) {
					t.Errorf("test log lacks %q:\n%s", want, log)
				}
			}
			for _, unwanted := range tc.notLog {
				if strings.Contains(log, unwanted) {
					t.Errorf("test log has %q:\n%s", unwanted, log)
				}
			}
		})
	}
}

// TestMatrix_ClusterNoShardIsNamedSkip checks a node that hosts no Raft
// shard (the standalone compose fixture) skips every cluster and rebalance
// command with a named reason, using the errors CI saw, and any other
// failure still fails the cell.
func TestMatrix_ClusterNoShardIsNamedSkip(t *testing.T) {
	noShard := map[string]string{
		"cluster-status":  "Error: failed to list cluster members: sdk: shard not found in membership view: 1",
		"rebalance-stats": "Error: GetShardStats: rpc error: code = Internal desc = get shard stats 1 failed: shard not loaded: 1",
	}
	for _, def := range AllCommands() {
		if def.Category != CategoryCluster && def.Category != CategoryRebalance {
			continue
		}
		stderr, ok := noShard[def.Name]
		if !ok {
			stderr = noShard["cluster-status"]
		}
		if r, skip := WorkflowSkipReason(def, &TestResult{Stderr: stderr}); !skip || r != ReasonFixtureNoShard {
			t.Errorf("%s with no shard: skip=%v reason=%q, want %q", def.Name, skip, r, ReasonFixtureNoShard)
		}
		if r, skip := WorkflowSkipReason(def, &TestResult{Stderr: "Error: connection refused"}); skip {
			t.Errorf("%s: other failure skipped with %q", def.Name, r)
		}
		if _, skip := WorkflowSkipReason(def, &TestResult{Passed: true, Stdout: "shard not loaded"}); skip {
			t.Errorf("%s: a passing result skipped", def.Name)
		}
	}
	if _, ok := noShard["cluster-status"]; !ok || len(CommandsByCategory(CategoryCluster)) == 0 {
		t.Fatal("no cluster commands")
	}
}

// TestMatrix_AuthRotateNamesReplacement checks auth factor rotate passes the
// replacement factor's --type and --label, which the CLI requires.
func TestMatrix_AuthRotateNamesReplacement(t *testing.T) {
	def := matrixCommand(t, "auth-factor-rotate")
	argv := (&TestRunner{}).BuildCommandArgs(def, nil)
	for _, flag := range []string{"--type", "--label", "--user", "--credential-hex"} {
		i := slices.Index(argv, flag)
		if i < 0 || i+1 >= len(argv) || argv[i+1] == "" {
			t.Errorf("auth-factor-rotate argv %v has no %s value", argv, flag)
		}
	}
}

// TestMatrix_AttestationIsDisposableChain checks the attestation family runs
// as one ordered chain in its workflow: the endorsement put first, the
// reference values put, read and delete under it, the endorsement delete last.
func TestMatrix_AttestationIsDisposableChain(t *testing.T) {
	var names []string
	for _, cmd := range CommandsByCategory(CategoryAttestation) {
		if cmd.Workflow != WorkflowAttestation {
			t.Errorf("%s runs outside %s", cmd.Name, WorkflowAttestation)
		}
		names = append(names, cmd.Name)
	}
	order := []string{
		"attestation-endorsement-put",
		"attestation-reference-values-put",
		"attestation-reference-values-get",
		"attestation-reference-values-delete",
		"attestation-endorsement-delete",
	}
	last := -1
	for _, name := range order {
		i := slices.Index(names, name)
		if i < 0 {
			t.Fatalf("attestation family %v has no %s", names, name)
		}
		if i < last {
			t.Errorf("%s at %d runs before the step it follows (at %d)", name, i, last)
		}
		last = i
	}
	if names[len(names)-1] != "attestation-endorsement-delete" {
		t.Errorf("attestation family ends with %s, want the endorsement delete", names[len(names)-1])
	}
}

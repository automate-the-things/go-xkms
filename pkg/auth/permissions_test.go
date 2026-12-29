// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package auth

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAudit_NoCrossTenantRead pins go-qrdb's audit contract that QueryAudit
// relies on: there is no cross-tenant audit permission (go-qrdb v0.28 removed
// audit:read:cross), so every caller, the system tenant included, reads only
// its own tenant's events. Should a cross-tenant read reappear upstream this
// fails, and the service's own-tenant confinement must be revisited.
func TestAudit_NoCrossTenantRead(t *testing.T) {
	assert.False(t, qrdbsdk.IsPermissionRegistered(qrdbsdk.PermissionAuditRead+":cross"))
	assert.True(t, qrdbsdk.IsPermissionRegistered(qrdbsdk.PermissionAuditRead))
	assert.True(t, qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAuditor, qrdbsdk.PermissionAuditRead))
}

// TestBuiltInRoles_DEKAndEnrollmentGrants pins which built-in role holds which
// data-encryption-key and tenant-enrollment permission. go-qrdb decides these
// grants and go-xkms deploys them unchanged, so a go-qrdb bump that gives one
// to another role, takes one away, or adds a permission or a role must fail
// here and be reviewed. The roles and the permissions are read from go-qrdb's
// registry; only the expected grants are stated here.
func TestBuiltInRoles_DEKAndEnrollmentGrants(t *testing.T) {
	want := map[string][]string{
		qrdbsdk.PermissionRoleAdmin: {
			"dek:create", "dek:destroy", "dek:disable", "dek:list",
			"dek:retire", "dek:rewrap", "dek:rotate", "dek:status",
			"tenants:set_enrollment", "tenants:set_enrollment:cross",
		},
		qrdbsdk.PermissionRoleOperator: {
			"dek:decrypt", "dek:encrypt", "dek:list", "dek:rewrap", "dek:status",
		},
		qrdbsdk.PermissionRoleSO:      {"tenants:set_enrollment"},
		qrdbsdk.PermissionRoleUser:    {"dek:decrypt", "dek:encrypt"},
		qrdbsdk.PermissionRoleAuditor: {},
		qrdbsdk.RoleNameTenantAgent:   {},
	}

	pinned := map[string]bool{}
	for _, perms := range want {
		for _, p := range perms {
			pinned[p] = true
		}
	}
	registered := dekAndEnrollmentPermissions(qrdbsdk.AllPermissions())
	assert.Len(t, registered, len(pinned), "go-qrdb registers %v", registered)
	for _, p := range registered {
		assert.True(t, pinned[p], "%s is registered but no role is pinned to it", p)
	}

	assert.Empty(t, grantDifferences(want, qrdbsdk.BuiltInRoles("tenant-a")))

	// The tenant-agent role is built in only outside the system tenant.
	delete(want, qrdbsdk.RoleNameTenantAgent)
	assert.Empty(t, grantDifferences(want, qrdbsdk.BuiltInRoles("")), "system tenant")
}

// TestGrantDifferences_RoleSet proves the comparison above covers the set of
// roles and not only the roles go-qrdb returns: a role missing from the system
// tenant is reported, and so is one nobody pinned.
func TestGrantDifferences_RoleSet(t *testing.T) {
	want := map[string][]string{}
	roles := qrdbsdk.BuiltInRoles("")
	for _, r := range roles {
		want[r.Name] = dekAndEnrollmentPermissions(r.Permissions)
	}
	require.Empty(t, grantDifferences(want, roles))

	for i, r := range roles {
		without := append(append([]*qrdbsdk.Role{}, roles[:i]...), roles[i+1:]...)
		assert.Len(t, grantDifferences(want, without), 1, "%s is missing", r.Name)
	}
	extra := append(append([]*qrdbsdk.Role{}, roles...), &qrdbsdk.Role{Name: "unpinned"})
	assert.Len(t, grantDifferences(want, extra), 1, "a role nobody pinned")
}

// grantDifferences compares the data-encryption-key and enrollment grants of
// roles with want, by role name, and describes each difference: another set of
// grants, a role that is missing, or a role want does not name.
func grantDifferences(want map[string][]string, roles []*qrdbsdk.Role) []string {
	diffs := []string{}
	seen := map[string]bool{}
	for _, r := range roles {
		seen[r.Name] = true
		grants, pinned := want[r.Name]
		got := dekAndEnrollmentPermissions(r.Permissions)
		switch {
		case !pinned:
			diffs = append(diffs, fmt.Sprintf("%s is not pinned, holds %v", r.Name, got))
		case !slices.Equal(grants, got):
			diffs = append(diffs, fmt.Sprintf("%s holds %v, want %v", r.Name, got, grants))
		}
	}
	for name := range want {
		if !seen[name] {
			diffs = append(diffs, name+" is missing")
		}
	}
	sort.Strings(diffs)
	return diffs
}

// TestDEKAndEnrollmentPermissions_Wildcards keeps the filter above from
// letting a wildcard through unseen: one that can reach a pinned family is
// reported wherever its "*" stands, and one that cannot is not.
func TestDEKAndEnrollmentPermissions_Wildcards(t *testing.T) {
	for _, p := range []string{
		"*", "*:list", "d*", "de*", "dek*", "dek:*", "dek:de*",
		"tenants*", "tenants:*", "tenants:set_*", "tenants:set_enrollment*",
		"tenants:set_enrollment:*",
	} {
		assert.Equal(t, []string{p}, dekAndEnrollmentPermissions([]string{p}), p)
	}
	for _, p := range []string{
		"keys:*", "ke*", "tenants:l*", "tenants:set_quotas*", "tenants:set_quotas",
	} {
		assert.Empty(t, dekAndEnrollmentPermissions([]string{p}), p)
	}
}

// dekAndEnrollmentPermissions returns, sorted, the members of perms that act
// on data-encryption keys or on a tenant's enrollment, with every wildcard that
// could include them: one whose text before its first "*" begins a family's
// name, as "de*" and "tenants:set_*" do, counts wherever the "*" stands.
func dekAndEnrollmentPermissions[P ~string](perms []P) []string {
	out := []string{}
	for _, perm := range perms {
		p := string(perm)
		stem, _, wildcard := strings.Cut(p, "*")
		for _, family := range []string{"dek:", "tenants:set_enrollment"} {
			if strings.HasPrefix(p, family) || wildcard && strings.HasPrefix(family, stem) {
				out = append(out, p)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// TestVocabulary_NoGoQRDBFamilyNames proves permissions.go declares no
// Resource* or Action* name that belongs to one of the eight go-qrdb
// permission families row #2610 moves to the SDK's constants (keys, certs,
// users, roles, passwords, ssh, pin, piv; docs/SPEC.md). Every gate in them
// names a qrdbsdk.Permission* constant, so a local name for one of them could
// only drift from go-qrdb's own vocabulary. The families' permissions are
// taken from go-qrdb's registry (qrdbsdk.AllPermissions), not from a list
// kept here, so an action go-qrdb adds to a family is covered at once. The
// check reads the source, so a re-added constant fails here even before any
// gate uses it.
func TestVocabulary_NoGoQRDBFamilyNames(t *testing.T) {
	resources, actions := declaredVocabulary(t)
	require.NotEmpty(t, resources, "permissions.go must still declare the xkms-owned resources")
	assert.Empty(t, rowFamilyDuplicates(resources, actions, rowFamilyPermissions(t)))
}

// TestVocabulary_FamiliesComeFromTheRegistry proves the check covers every
// action go-qrdb registers in the row's families, including one no list in
// this file names: users:add_cert_binding is a go-qrdb permission, so a
// local ActionAddCertBinding is reported as a duplicate.
func TestVocabulary_FamiliesComeFromTheRegistry(t *testing.T) {
	families := rowFamilyPermissions(t)
	assert.Contains(t, families, qrdbsdk.PermissionUsersAddCertBinding)
	for _, p := range families {
		assert.True(t, rowFamilies[qrdbsdk.PermissionResource(p)], "%s is outside the row's families", p)
	}

	resources, actions, err := vocabularyFromSource("cert_binding.go", `package auth

const (
	ResourceTPMPolicy    = "tpm_policy"
	ActionAddCertBinding = "add_cert_binding"
)
`)
	require.NoError(t, err)
	assert.Equal(t, []string{
		`ActionAddCertBinding = "add_cert_binding" is a go-qrdb family action no xkms-owned resource uses: gate on the qrdbsdk.Permission* constant instead`,
	}, rowFamilyDuplicates(resources, actions, families))
}

// The xkms-only actions of the row's families are not in go-qrdb's
// registry, so the registry-derived check alone would let a removed
// Action* constant for them return. Each is declared once, as a whole
// permission, by the package that checks it.
func TestVocabulary_NoXKMSOwnedRowActions(t *testing.T) {
	for _, p := range rowFamilyPermissions(t) {
		_, owned := wholePermissionActions[qrdbsdk.PermissionAction(p)]
		assert.False(t, owned, "%s: go-qrdb now registers this action; drop it from wholePermissionActions", p)
	}

	resources, actions, err := vocabularyFromSource("restored.go", `package auth

const (
	ResourceTPMPolicy      = "tpm_policy"
	ActionService          = "service"
	ActionIssueService     = "issue_service"
	ActionAdministerShared = "administer_shared"
	ActionMigrate          = "migrate"
)
`)
	require.NoError(t, err)
	assert.Equal(t, []string{
		`ActionAdministerShared = "administer_shared" is declared as the whole permission xkms.PermissionPasswordsAdministerShared: gate on it instead`,
		`ActionIssueService = "issue_service" is declared as the whole permission xkms.PermissionCertsIssueService: gate on it instead`,
		`ActionMigrate = "migrate" is declared as the whole permission xkms.PermissionKeysMigrate: gate on it instead`,
		`ActionService = "service" is declared as the whole permission sshtenancy.PermissionService: gate on it instead`,
	}, rowFamilyDuplicates(resources, actions, rowFamilyPermissions(t)))
}

// TestVocabulary_KeepsTheExportsOutsideTheRow proves permissions.go still
// exports the names of the go-qrdb families row #2610 does not move (audit,
// the ACME administration objects, the CA hierarchy, backup, admin:status
// and acme_accounts:disable): their gates name the qrdbsdk.Permission*
// constant, but removing the exported names would break callers outside the
// row's scope.
func TestVocabulary_KeepsTheExportsOutsideTheRow(t *testing.T) {
	resources, actions := declaredVocabulary(t)
	for name, value := range map[string]string{
		"ResourceAudit":        "audit",
		"ResourceACMEAccounts": "acme_accounts",
		"ResourceACMEOrders":   "acme_orders",
		"ResourceACMEEAB":      "acme_eab",
		"ResourceCA":           "ca",
		"ResourceBackup":       "backup",
	} {
		assert.Equal(t, value, resources[name], "permissions.go must keep exporting %s", name)
	}
	for name, value := range map[string]string{
		"ActionStatus":  "status",
		"ActionDisable": "disable",
		"ActionRestore": "restore",
	} {
		assert.Equal(t, value, actions[name], "permissions.go must keep exporting %s", name)
	}
}

// The RBAC guide tells callers which retained exports no gate names, so a
// reader can tell them from the SDK permissions the routes use.
func TestVocabulary_GuideNamesTheRetainedExports(t *testing.T) {
	guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "rbac", "engineering.md"))
	require.NoError(t, err)
	for _, name := range []string{
		"ResourceACMEAccounts", "ResourceACMEOrders", "ResourceACMEEAB", "ResourceCA",
		"ResourceAudit", "ActionDisable", "ActionStatus",
	} {
		assert.Contains(t, string(guide), "`"+name+"`", "docs/rbac/engineering.md must name the retained export %s", name)
	}
	assert.NotContains(t, string(guide), "`pkg/auth` declares no constant for them",
		"docs/rbac/engineering.md must not say the retained ACME and CA exports are absent")
}

// The RBAC guide splits the resource constants permissions.go keeps into
// names go-qrdb's registry already knows and names it does not, because
// only the latter can carry a scope xkms registers.
func TestVocabulary_GuideSplitsRetainedResourcesByRegistry(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "rbac", "engineering.md"))
	require.NoError(t, err)
	mirrored, local := guideResourceLists(t, string(raw))

	registry := map[string]bool{}
	for _, p := range qrdbsdk.AllPermissions() {
		registry[qrdbsdk.PermissionResource(p)] = true
	}
	resources, _ := declaredVocabulary(t)
	var wantMirrored, wantLocal []string
	for _, value := range resources {
		if registry[value] {
			wantMirrored = append(wantMirrored, value)
		} else {
			wantLocal = append(wantLocal, value)
		}
	}
	sort.Strings(wantMirrored)
	sort.Strings(wantLocal)
	assert.Equal(t, wantMirrored, mirrored, "docs/rbac/engineering.md: %s", guideMirroredLabel)
	assert.Equal(t, wantLocal, local, "docs/rbac/engineering.md: %s", guideLocalLabel)
}

const (
	guideMirroredLabel = "**Retained resource constants go-qrdb's registry also names:**"
	guideLocalLabel    = "**Resource constants go-qrdb's registry does not name:**"
)

// guideResourceLists returns the backticked names of the two labelled
// resource paragraphs of the RBAC guide, sorted.
func guideResourceLists(t *testing.T, guide string) (mirrored, local []string) {
	t.Helper()
	paragraph := func(label string) []string {
		i := strings.Index(guide, label)
		require.GreaterOrEqual(t, i, 0, "docs/rbac/engineering.md lacks %q", label)
		text := guide[i+len(label):]
		if end := strings.Index(text, "\n\n"); end >= 0 {
			text = text[:end]
		}
		if end := strings.Index(text, "."); end >= 0 {
			text = text[:end]
		}
		var names []string
		for _, part := range strings.Split(text, "`")[1:] {
			if part = strings.TrimSpace(part); part != "" && !strings.ContainsAny(part, ", ") {
				names = append(names, part)
			}
		}
		sort.Strings(names)
		return names
	}
	return paragraph(guideMirroredLabel), paragraph(guideLocalLabel)
}

// rowFamilies are the go-qrdb permission families row #2610 moves to the
// SDK's constants (docs/SPEC.md).
var rowFamilies = map[string]bool{
	"keys": true, "certs": true, "users": true, "roles": true,
	"passwords": true, "ssh": true, "pin": true, "piv": true,
}

// rowFamilyPermissions returns every permission go-qrdb registers in
// rowFamilies.
func rowFamilyPermissions(t *testing.T) []qrdbsdk.Permission {
	t.Helper()
	var perms []qrdbsdk.Permission
	for _, p := range qrdbsdk.AllPermissions() {
		if rowFamilies[qrdbsdk.PermissionResource(p)] {
			perms = append(perms, p)
		}
	}
	require.NotEmpty(t, perms, "go-qrdb registers no permission in the row's families")
	return perms
}

// sharedVerbs maps each generic verb a row family also uses to the
// xkms-owned or out-of-row resource it stays declared for; that resource
// must be declared too.
var sharedVerbs = map[string]string{
	"sign":    "attestation_signing_keys",
	"verify":  "tpm_policy",
	"create":  "tpm_policy",
	"rotate":  "tpm_policy",
	"delete":  "tpm_policy",
	"list":    "tpm_policy",
	"get":     "tpm_policy",
	"import":  "trust_roots",
	"revoke":  "tpm_policy",
	"read":    "bootstrap",
	"update":  "tpm_policy",
	"disable": "acme_accounts",
}

// wholePermissionActions are the xkms-only actions of the row's families,
// each mapped to the whole permission that declares it. pkg/auth declares
// no Action* constant for them.
var wholePermissionActions = map[string]string{
	"service":           "sshtenancy.PermissionService",
	"issue_service":     "xkms.PermissionCertsIssueService",
	"migrate":           "xkms.PermissionKeysMigrate",
	"administer_shared": "xkms.PermissionPasswordsAdministerShared",
}

// rowFamilyDuplicates returns one message, sorted by name, for each
// Resource* or Action* in resources and actions that duplicates a name of
// the families' permissions.
func rowFamilyDuplicates(resources, actions map[string]string, families []qrdbsdk.Permission) []string {
	familyResources := map[string]bool{}
	familyActions := map[string]bool{}
	for _, p := range families {
		familyResources[qrdbsdk.PermissionResource(p)] = true
		familyActions[qrdbsdk.PermissionAction(p)] = true
	}
	declared := map[string]bool{}
	var found []string
	for name, value := range resources {
		declared[value] = true
		if familyResources[value] {
			found = append(found, fmt.Sprintf("%s = %q duplicates a go-qrdb permission family: gate on the qrdbsdk.Permission* constant instead", name, value))
		}
	}
	for name, value := range actions {
		if whole, ok := wholePermissionActions[value]; ok {
			found = append(found, fmt.Sprintf("%s = %q is declared as the whole permission %s: gate on it instead", name, value, whole))
			continue
		}
		if !familyActions[value] {
			continue
		}
		owner, ok := sharedVerbs[value]
		switch {
		case !ok:
			found = append(found, fmt.Sprintf("%s = %q is a go-qrdb family action no xkms-owned resource uses: gate on the qrdbsdk.Permission* constant instead", name, value))
		case !declared[owner]:
			found = append(found, fmt.Sprintf("%s = %q is kept for %s, which permissions.go no longer declares", name, value, owner))
		}
	}
	sort.Strings(found)
	return found
}

// declaredVocabulary type-checks permissions.go and returns its Resource*
// and Action* string constants by name, failing t on any it cannot evaluate.
func declaredVocabulary(t *testing.T) (resources, actions map[string]string) {
	t.Helper()
	resources, actions, err := vocabularyFromSource("permissions.go", nil)
	require.NoError(t, err)
	return resources, actions
}

// TestDeclaredVocabulary_ResolvesAliasedConstants proves the vocabulary
// check sees a Resource* or Action* name however its value is spelled: a
// constant aliasing another constant is resolved to its string, and a
// declaration the check cannot evaluate fails it rather than being skipped.
func TestDeclaredVocabulary_ResolvesAliasedConstants(t *testing.T) {
	resources, actions, err := vocabularyFromSource("alias.go", `package auth

const keysResource = "keys"

const (
	ResourceKeys = keysResource
	ActionWrap   = "w" + "rap"
)
`)
	require.NoError(t, err)
	assert.Equal(t, "keys", resources["ResourceKeys"], "an aliased resource must be resolved to its value")
	assert.Equal(t, "wrap", actions["ActionWrap"], "a constant expression must be evaluated")

	for name, src := range map[string]string{
		"undeclared alias":    "package auth\n\nconst ResourceKeys = elsewhere\n",
		"non-string value":    "package auth\n\nconst ActionWrap = 7\n",
		"variable, not const": "package auth\n\nvar ResourceKeys = \"keys\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := vocabularyFromSource("bad.go", src)
			assert.Error(t, err, "a Resource*/Action* declaration the check cannot resolve must fail it")
		})
	}
}

// vocabularyFromSource parses filename (or src, when non-nil) and returns its
// Resource* and Action* string constants by name.
func vocabularyFromSource(filename string, src any) (resources, actions map[string]string, err error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, nil, err
	}
	// permissions.go imports nothing, so the file type-checks on its own and
	// every constant, aliased or computed, is evaluated by the compiler's
	// own rules. An unresolvable declaration is a type error.
	pkg, err := (&types.Config{}).Check(file.Name.Name, fset, []*ast.File{file}, nil)
	if err != nil {
		return nil, nil, err
	}

	resources, actions = map[string]string{}, map[string]string{}
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		var into map[string]string
		switch {
		case strings.HasPrefix(name, "Resource"):
			into = resources
		case strings.HasPrefix(name, "Action"):
			into = actions
		default:
			continue
		}
		c, ok := scope.Lookup(name).(*types.Const)
		if !ok || c.Val().Kind() != constant.String {
			return nil, nil, fmt.Errorf("%s: %s is not a string constant the vocabulary check can evaluate", filename, name)
		}
		into[name] = constant.StringVal(c.Val())
	}
	return resources, actions, nil
}

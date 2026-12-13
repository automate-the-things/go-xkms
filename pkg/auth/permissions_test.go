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

// TestVocabulary_NoGoQRDBFamilyNames proves permissions.go declares no
// Resource* or Action* name that belongs to a permission family go-qrdb's
// SDK re-exports (row #2610). Every keys:*, certs:*, users:*, roles:*,
// passwords:*, ssh:*, pin:*, piv:*, audit:*, acme_accounts:*, acme_orders:*,
// acme_eab:*, ca:*, backup:* and admin:status gate names a
// qrdbsdk.Permission* constant, so a local name for one of them could only
// drift from go-qrdb's own vocabulary. The check reads the source, so a
// re-added constant fails here even before any gate uses it.
func TestVocabulary_NoGoQRDBFamilyNames(t *testing.T) {
	families := []qrdbsdk.Permission{
		qrdbsdk.PermissionKeysSign, qrdbsdk.PermissionKeysVerify, qrdbsdk.PermissionKeysEncrypt,
		qrdbsdk.PermissionKeysDecrypt, qrdbsdk.PermissionKeysWrap, qrdbsdk.PermissionKeysUnwrap,
		qrdbsdk.PermissionKeysCreate, qrdbsdk.PermissionKeysRotate, qrdbsdk.PermissionKeysDelete,
		qrdbsdk.PermissionKeysList, qrdbsdk.PermissionKeysGet, qrdbsdk.PermissionKeysImport,
		qrdbsdk.PermissionKeysExport, qrdbsdk.PermissionKeysDerive,
		qrdbsdk.PermissionPasswordsRead, qrdbsdk.PermissionPasswordsWrite, qrdbsdk.PermissionPasswordsDelete,
		qrdbsdk.PermissionPasswordsGenerate, qrdbsdk.PermissionPasswordsLock, qrdbsdk.PermissionPasswordsUnlock,
		qrdbsdk.PermissionPasswordsOverrideOwnership,
		qrdbsdk.PermissionCertsIssue, qrdbsdk.PermissionCertsEnroll, qrdbsdk.PermissionCertsDelegate,
		qrdbsdk.PermissionCertsRevoke, qrdbsdk.PermissionCertsList, qrdbsdk.PermissionCertsRead,
		qrdbsdk.PermissionUsersCreate, qrdbsdk.PermissionUsersRead, qrdbsdk.PermissionUsersUpdate,
		qrdbsdk.PermissionUsersDelete, qrdbsdk.PermissionUsersList, qrdbsdk.PermissionUsersEnable,
		qrdbsdk.PermissionUsersDisable, qrdbsdk.PermissionUsersInvite,
		qrdbsdk.PermissionRolesCreate, qrdbsdk.PermissionRolesRead, qrdbsdk.PermissionRolesUpdate,
		qrdbsdk.PermissionRolesDelete, qrdbsdk.PermissionRolesList, qrdbsdk.PermissionRolesAssign,
		qrdbsdk.PermissionRolesUnassign,
		qrdbsdk.PermissionPINRead, qrdbsdk.PermissionPINWrite,
		qrdbsdk.PermissionPIVRead, qrdbsdk.PermissionPIVWrite, qrdbsdk.PermissionPIVUse, qrdbsdk.PermissionPIVDelete,
		qrdbsdk.PermissionSSHRead, qrdbsdk.PermissionSSHWrite, qrdbsdk.PermissionSSHDelete,
		qrdbsdk.PermissionAuditRead, qrdbsdk.PermissionAuditQuery, qrdbsdk.PermissionAuditStream,
		qrdbsdk.PermissionAdminStatus,
		qrdbsdk.PermissionACMEAccountsList, qrdbsdk.PermissionACMEAccountsRead, qrdbsdk.PermissionACMEAccountsDisable,
		qrdbsdk.PermissionACMEOrdersList, qrdbsdk.PermissionACMEOrdersRead,
		qrdbsdk.PermissionACMEEABList, qrdbsdk.PermissionACMEEABRead, qrdbsdk.PermissionACMEEABCreate,
		qrdbsdk.PermissionACMEEABDelete,
		qrdbsdk.PermissionCACreate, qrdbsdk.PermissionCAList, qrdbsdk.PermissionCARead, qrdbsdk.PermissionCAUpdate,
		qrdbsdk.PermissionBackupCreate, qrdbsdk.PermissionBackupDelete, qrdbsdk.PermissionBackupList,
		qrdbsdk.PermissionBackupRead, qrdbsdk.PermissionBackupRestore, qrdbsdk.PermissionBackupVerify,
	}
	familyResources := map[string]bool{}
	familyActions := map[string]bool{}
	for _, p := range families {
		familyResources[qrdbsdk.PermissionResource(p)] = true
		familyActions[qrdbsdk.PermissionAction(p)] = true
	}
	// admin is a go-qrdb family, but admin:capabilities is xkms's own, so
	// permissions.go keeps the admin resource for it; admin:status is not
	// declared (no "status" action), so it cannot be spelled locally.
	xkmsOwnedFamilyResources := map[string]bool{keptAdminResource: true}
	// A generic verb a go-qrdb family also uses stays declared only for the
	// xkms-owned resource it serves; the resource must be declared too.
	sharedVerbs := map[string]string{
		"sign":   "attestation_signing_keys",
		"verify": "tpm_policy",
		"create": "tpm_policy",
		"rotate": "tpm_policy",
		"delete": "tpm_policy",
		"list":   "tpm_policy",
		"get":    "tpm_policy",
		"import": "trust_roots",
		"revoke": "tpm_policy",
		"read":   "bootstrap",
		"update": "tpm_policy",
	}

	resources, actions := declaredVocabulary(t)
	require.NotEmpty(t, resources, "permissions.go must still declare the xkms-owned resources")
	declared := map[string]bool{}
	for name, value := range resources {
		declared[value] = true
		assert.False(t, familyResources[value] && !xkmsOwnedFamilyResources[name],
			"%s = %q duplicates a go-qrdb permission family: gate on the qrdbsdk.Permission* constant instead", name, value)
	}
	for name, value := range actions {
		if !familyActions[value] {
			continue
		}
		owner, ok := sharedVerbs[value]
		if assert.True(t, ok, "%s = %q is a go-qrdb family action no xkms-owned resource uses: gate on the qrdbsdk.Permission* constant instead", name, value) {
			assert.True(t, declared[owner], "%s = %q is kept for %s, which permissions.go no longer declares", name, value, owner)
		}
	}
	assert.NotContains(t, actions, "ActionStatus", "admin:status is go-qrdb's: gate on qrdbsdk.PermissionAdminStatus")
	assert.NotContains(t, resources, "ResourceAudit", "audit:* is go-qrdb's: gate on qrdbsdk.PermissionAudit*")
}

// keptAdminResource names the one go-qrdb family resource permissions.go
// keeps, for the xkms-owned admin:capabilities.
const keptAdminResource = "ResourceAdmin"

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

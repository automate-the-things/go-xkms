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

package apimodule

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// minModulePermissions is a discovery floor, borrowed from go-qrdb's own
// scope gate. Every assertion below is inside a loop over
// modulePermissions(), and an empty loop reports success — so the gate first
// insists the derived set is at least as large as it was when the gate was
// written. Measured 2026-09-29 (tpm_policy:* replaced policy:*, and
// tenants:set_tpm_mode was added): 85. Re-measured 2026-10-04 after the
// barrier, custody, backup, audit and init-ceremony surfaces moved to go-qrdb's
// own API: 70. Re-measured 2026-10-08 after the REST cluster routes, which
// re-hosted go-qrdb's AdminService, were deleted: admin:status and
// admin:peers went with them, both still declared by go-qrdb itself: 69. Raise it when
// the API surface grows; a drop below it is a red run, which is the point.
const minModulePermissions = 69

// upstreamDeclared records which of this module's permissions already had a
// scope BEFORE RegisterRoleGrants ran — that is, the ones go-qrdb declares
// itself. It is captured in init() because RegisterRoleGrants is a sync.Once
// reached from NewModule, so any test that constructs a module would
// otherwise blur the two layers together and make the ownership assertion in
// TestModuleDeclaresOnlyItsOwnScopes unable to fail.
//
// init() rather than TestMain: the snapshot needs only to precede the first
// test, and claiming TestMain for the whole package to take it would put a
// package-wide hook in the way of the next person who needs one.
var (
	upstreamDeclared map[qrdbsdk.Permission]qrdbsdk.PermissionScope
	// upstreamDuty is the duty go-qrdb alone gives each module permission,
	// taken in the same snapshot, before xkms declares any.
	upstreamDuty        map[qrdbsdk.Permission]qrdbsdk.PermissionDuty
	upstreamSnapshotErr error
)

func init() {
	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		upstreamSnapshotErr = err
		return
	}
	ctx := context.Background()
	upstreamDeclared = map[qrdbsdk.Permission]qrdbsdk.PermissionScope{}
	upstreamDuty = map[qrdbsdk.Permission]qrdbsdk.PermissionDuty{}
	for _, p := range modulePermissions() {
		upstreamDuty[p] = qrdbsdk.LookupPermissionDuty(p)
		scope, err := resolver.Scope(ctx, p)
		if err != nil {
			continue // undeclared upstream; xkms must declare it
		}
		upstreamDeclared[p] = scope
	}
}

// TestEveryModulePermissionDeclaresItsScope is the build gate for
// go-qrdb#504: no permission this module contributes may reach the authorizer
// without a declared tenancy scope.
//
// Before go-qrdb v0.19.0-alpha an unscoped permission was silently admitted
// as ScopeSelf. It is now refused, and rbac.ListPermissions — the path token
// issuance walks — fails on the FIRST unscoped permission an identity holds,
// so a single omission does not deny one call, it denies login. Four of this
// module's permissions were undeclared when go-quicbaas v0.11.0-alpha adopted
// go-xkms v0.14.0-alpha, and every login for a role carrying keys:read was
// rejected with "permission: no scope declared for keys:read".
//
// The gate reads scopes back through the SDK's per-tenant scope store, the
// same resolution path the RBAC authorizer uses, so it asserts what the
// authorizer sees rather than what a registry happens to hold.
func TestEveryModulePermissionDeclaresItsScope(t *testing.T) {
	if upstreamSnapshotErr != nil {
		t.Fatalf("upstream scope snapshot failed: %v", upstreamSnapshotErr)
	}

	// The module's own declarations land in the process-global layer here.
	RegisterRoleGrants()

	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}

	perms := modulePermissions()
	if len(perms) < minModulePermissions {
		t.Fatalf("modulePermissions() returned %d permissions, below the floor of %d — the surface shrank or derivation is broken, and an empty loop would pass every check below", len(perms), minModulePermissions)
	}

	ctx := context.Background()
	var undeclared []string
	counts := map[qrdbsdk.PermissionScope]int{}
	for _, p := range perms {
		scope, err := resolver.Scope(ctx, p)
		if err != nil {
			var undeclaredErr *qrdbsdk.PermissionUndeclaredScopeError
			if !errors.As(err, &undeclaredErr) {
				t.Errorf("Scope(%q): unexpected error type %T: %v", p, err, err)
				continue
			}
			undeclared = append(undeclared, string(p))
			continue
		}
		if !scope.Valid() {
			t.Errorf("Scope(%q) = %v, which is not a valid scope", p, scope)
			continue
		}
		counts[scope]++
	}

	sort.Strings(undeclared)
	if len(undeclared) > 0 {
		t.Fatalf("%d permission(s) this module contributes have no declared scope — the authorizer refuses each, and token issuance fails for every identity holding one. Declare each by name in module_scopes.go:\n  %s",
			len(undeclared), strings.Join(undeclared, "\n  "))
	}

	t.Logf("module scope declarations: total=%d self=%d cross=%d tenantOnly=%d (xkms-owned=%d, go-qrdb-owned=%d)",
		len(perms),
		counts[qrdbsdk.PermissionScopeSelf],
		counts[qrdbsdk.PermissionScopeCross],
		counts[qrdbsdk.PermissionScopeTenantOnly],
		len(ownedScopedPermissions()),
		len(upstreamDeclared))
}

// TestModuleDeclaresOnlyItsOwnScopes keeps the ownership boundary: xkms
// declares the scope of the permissions go-qrdb does not, and of nothing
// else.
//
// RegisterPermissionScope overwrites, and xkms registers after go-qrdb's
// package init(). A declaration here for a name go-qrdb already declares
// would therefore not be a harmless duplicate — it would replace an upstream
// decision with a local one, silently, forever. If go-qrdb later narrows
// certs:revoke to tenant-only, an xkms entry for it would widen it straight
// back to self, which is the exact fail-open go-qrdb#504 closed.
func TestModuleDeclaresOnlyItsOwnScopes(t *testing.T) {
	if upstreamSnapshotErr != nil {
		t.Fatalf("upstream scope snapshot failed: %v", upstreamSnapshotErr)
	}

	var overrides []string
	for _, p := range ownedScopedPermissions() {
		if scope, ok := upstreamDeclared[p]; ok {
			overrides = append(overrides, string(p)+" (go-qrdb declares it "+scope.String()+")")
		}
	}
	sort.Strings(overrides)
	if len(overrides) > 0 {
		t.Fatalf("%d scope declaration(s) in module_scopes.go overwrite a go-qrdb decision — remove them, go-qrdb owns those names:\n  %s",
			len(overrides), strings.Join(overrides, "\n  "))
	}
}

// TestModuleScopeDeclarationsAreAllContributed is the other direction: every
// permission module_scopes.go declares must be one this module actually
// contributes. A declaration for a name that is not in modulePermissions() is
// a typo or a stale entry, and either one hides a real omission behind a gate
// that looks green.
func TestModuleScopeDeclarationsAreAllContributed(t *testing.T) {
	contributed := map[qrdbsdk.Permission]struct{}{}
	for _, p := range modulePermissions() {
		contributed[p] = struct{}{}
	}

	var strays []string
	for _, p := range ownedScopedPermissions() {
		if _, ok := contributed[p]; !ok {
			strays = append(strays, string(p))
		}
	}
	sort.Strings(strays)
	if len(strays) > 0 {
		t.Fatalf("%d scope declaration(s) name a permission this module does not contribute:\n  %s",
			len(strays), strings.Join(strays, "\n  "))
	}
}

// TestUndeclaredPermissionHasNoScope proves the gate above can fail. A scope
// gate whose resolver answered a scope for everything — including a name no
// layer ever declared — would pass over the very regression it exists to
// catch, so the negative case is asserted explicitly: an undeclared
// permission must surface the authorizer's own error, not a scope.
func TestUndeclaredPermissionHasNoScope(t *testing.T) {
	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}

	const never = qrdbsdk.Permission("xkms-scope-gate-never-declared:read")
	scope, err := resolver.Scope(context.Background(), never)
	if err == nil {
		t.Fatalf("Scope(%q) = %v, want an undeclared-scope error: a resolver that answers for an undeclared permission cannot detect a missing declaration", never, scope)
	}
	var undeclaredErr *qrdbsdk.PermissionUndeclaredScopeError
	if !errors.As(err, &undeclaredErr) {
		t.Fatalf("Scope(%q) error = %T (%v), want *qrdbsdk.PermissionUndeclaredScopeError — the RBAC authorizer denies on that type", never, err, err)
	}
	if undeclaredErr.Permission != never {
		t.Errorf("error names permission %q, want %q", undeclaredErr.Permission, never)
	}
}

// ownedScopedPermissions is every permission module_scopes.go declares, of
// any scope.
func ownedScopedPermissions() []qrdbsdk.Permission {
	return append(selfScopedPermissions(), crossScopedPermissions()...)
}

// TestTenantTPMModeIsCrossScoped proves tenants:set_tpm_mode resolves to
// ScopeCross, so only a system-tenant identity can hold it, while the
// tpm_policy:* family resolves to ScopeSelf.
func TestTenantTPMModeIsCrossScoped(t *testing.T) {
	RegisterRoleGrants()
	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}
	ctx := context.Background()

	scope, err := resolver.Scope(ctx, qrdbsdk.Permission("tenants:set_tpm_mode"))
	if err != nil {
		t.Fatalf("Scope(tenants:set_tpm_mode): %v", err)
	}
	if scope != qrdbsdk.PermissionScopeCross {
		t.Fatalf("tenants:set_tpm_mode scope = %v, want cross", scope)
	}
	scope, err = resolver.Scope(ctx, qrdbsdk.Permission("tpm_policy:create"))
	if err != nil {
		t.Fatalf("Scope(tpm_policy:create): %v", err)
	}
	if scope != qrdbsdk.PermissionScopeSelf {
		t.Fatalf("tpm_policy:create scope = %v, want self", scope)
	}
}

// TestSSHServiceIsSelfScopedAndGranted proves ssh:service, the below-gate
// permission a service-scoped SSH address requires, is contributed, resolves
// to ScopeSelf like ssh:read/write/delete, and is granted to Admin -- without
// the grant no role could ever reach a service-scoped asset.
func TestSSHServiceIsSelfScopedAndGranted(t *testing.T) {
	RegisterRoleGrants()
	perm := qrdbsdk.Permission("ssh:service")

	found := false
	for _, p := range modulePermissions() {
		found = found || p == perm
	}
	if !found {
		t.Fatalf("modulePermissions() omits %s", perm)
	}

	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}
	scope, err := resolver.Scope(context.Background(), perm)
	if err != nil {
		t.Fatalf("Scope(%s): %v", perm, err)
	}
	if scope != qrdbsdk.PermissionScopeSelf {
		t.Fatalf("%s scope = %v, want self", perm, scope)
	}
	if !qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, perm) {
		t.Fatalf("Admin does not hold %s", perm)
	}
	if qrdbsdk.HasPermissionRoleGrant(qrdbsdk.RoleNameSO, perm) {
		t.Fatalf("SO must not hold %s", perm)
	}
}

// TestAttestationVerdictsListIsSelfScopedAndAdminOnly pins the permission of
// the verdict listing (go-xkms#3652), which no route names: registered,
// self-scoped, held by Admin and by no lesser built-in role.
func TestAttestationVerdictsListIsSelfScopedAndAdminOnly(t *testing.T) {
	RegisterRoleGrants()
	const perm = qrdbsdk.Permission("attestation_verdicts:list")
	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}
	scope, err := resolver.Scope(context.Background(), perm)
	if err != nil {
		t.Fatalf("Scope(%s): %v", perm, err)
	}
	if scope != qrdbsdk.PermissionScopeSelf {
		t.Fatalf("%s scope = %v, want self", perm, scope)
	}
	if !qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, perm) {
		t.Fatalf("Admin does not hold %s", perm)
	}
	for _, role := range []string{qrdbsdk.RoleNameSO, qrdbsdk.PermissionRoleOperator, qrdbsdk.PermissionRoleUser, qrdbsdk.PermissionRoleAuditor} {
		if qrdbsdk.HasPermissionRoleGrant(role, perm) {
			t.Fatalf("%s must not hold %s", role, perm)
		}
	}
}

// TestTrustWritePermissionsAreCrossScopedAndAdminOnly pins the trust write
// verbs go-quicbaas gates (go-xkms#1674): no xkms route names them, yet they
// must be registered, cross-scoped and governance duty, held by Admin like
// trust_roots:import, and held by no role that lacks the trust_roots writes.
func TestTrustWritePermissionsAreCrossScopedAndAdminOnly(t *testing.T) {
	RegisterRoleGrants()
	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}

	registered := map[qrdbsdk.Permission]bool{}
	for _, p := range modulePermissions() {
		registered[p] = true
	}

	for _, perm := range []qrdbsdk.Permission{"trust:publish_dane", "trust:auto_import_aia"} {
		if !registered[perm] {
			t.Fatalf("modulePermissions() omits %s", perm)
		}
		scope, err := resolver.Scope(context.Background(), perm)
		if err != nil {
			t.Fatalf("Scope(%s): %v", perm, err)
		}
		if scope != qrdbsdk.PermissionScopeCross {
			t.Fatalf("%s scope = %v, want cross", perm, scope)
		}
		if duty := qrdbsdk.LookupPermissionDuty(perm); duty != qrdbsdk.PermissionDutyGovernance {
			t.Fatalf("%s duty = %v, want governance", perm, duty)
		}
		if !qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, perm) {
			t.Fatalf("Admin does not hold %s", perm)
		}
		for _, role := range []string{qrdbsdk.PermissionRoleOperator, qrdbsdk.PermissionRoleUser, qrdbsdk.PermissionRoleAuditor} {
			if qrdbsdk.HasPermissionRoleGrant(role, perm) {
				t.Fatalf("%s must not hold %s", role, perm)
			}
		}
	}
}

// TestUnknownTrustActionIsNotRegistered is the negative case: only the two
// declared trust write actions exist, so an undeclared trust:* name has no
// scope and no role holds it.
func TestUnknownTrustActionIsNotRegistered(t *testing.T) {
	RegisterRoleGrants()
	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}
	perm := qrdbsdk.Permission("trust:publish")
	if _, err := resolver.Scope(context.Background(), perm); err == nil {
		t.Fatalf("Scope(%s) succeeded for an undeclared permission", perm)
	}
	if qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, perm) {
		t.Fatalf("Admin holds undeclared %s", perm)
	}
}

// TestDevicePermissionsAreSelfScopedAndAdminOnly pins the device-share-policy
// family: each device:* permission is registered, ScopeSelf (the device
// registry is tenant-scoped), governance duty, and granted to Admin only.
// Owner holds it through go-qrdb's registration, not through an xkms grant;
// the Security Officer who seals xkey's policy is the tenant Admin role, so SO
// carries no grant.
func TestDevicePermissionsAreSelfScopedAndAdminOnly(t *testing.T) {
	RegisterRoleGrants()
	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}

	registered := map[qrdbsdk.Permission]bool{}
	for _, p := range modulePermissions() {
		registered[p] = true
	}
	all := map[qrdbsdk.Permission]bool{}
	for _, p := range qrdbsdk.AllPermissions() {
		all[p] = true
	}

	for _, perm := range []qrdbsdk.Permission{"device:pair", "device:revoke", "device:share", "device:sync"} {
		if !registered[perm] {
			t.Fatalf("modulePermissions() omits %s", perm)
		}
		scope, err := resolver.Scope(context.Background(), perm)
		if err != nil {
			t.Fatalf("Scope(%s): %v", perm, err)
		}
		if scope != qrdbsdk.PermissionScopeSelf {
			t.Fatalf("%s scope = %v, want self", perm, scope)
		}
		if duty := qrdbsdk.LookupPermissionDuty(perm); duty != qrdbsdk.PermissionDutyGovernance {
			t.Fatalf("%s duty = %v, want governance", perm, duty)
		}
		if !qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, perm) {
			t.Fatalf("Admin does not hold %s", perm)
		}
		for _, role := range []string{qrdbsdk.PermissionRoleOperator, qrdbsdk.PermissionRoleUser, qrdbsdk.PermissionRoleAuditor, qrdbsdk.PermissionRoleSO} {
			if qrdbsdk.HasPermissionRoleGrant(role, perm) {
				t.Fatalf("%s must not hold %s", role, perm)
			}
		}
		if qrdbsdk.HasPermissionRoleGrant(qrdbsdk.RoleNameOwner, perm) {
			t.Fatalf("Owner must not carry an xkms grant for %s", perm)
		}
		if !all[perm] {
			t.Fatalf("AllPermissions() omits %s: Owner does not hold it through go-qrdb", perm)
		}
	}
}

// TestDeviceFamilyFeedsScopeAndDuty holds the device family to one list:
// devicePermissions() names exactly the four device permissions, go-qrdb
// declares the scope of each (ScopeSelf) so module_scopes.go declares none of
// them, and the governance list carries every one of them once.
func TestDeviceFamilyFeedsScopeAndDuty(t *testing.T) {
	want := []qrdbsdk.Permission{"device:pair", "device:revoke", "device:share", "device:sync"}
	got := devicePermissions()
	if len(got) != len(want) {
		t.Fatalf("devicePermissions() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("devicePermissions()[%d] = %s, want %s", i, got[i], want[i])
		}
	}

	if upstreamSnapshotErr != nil {
		t.Fatalf("upstream scope snapshot failed: %v", upstreamSnapshotErr)
	}
	for _, p := range want {
		if scope, ok := upstreamDeclared[p]; !ok || scope != qrdbsdk.PermissionScopeSelf {
			t.Fatalf("go-qrdb declares %s scope = %v (declared %v), want self", p, scope, ok)
		}
	}
	owned := map[qrdbsdk.Permission]bool{}
	for _, p := range ownedScopedPermissions() {
		owned[p] = true
	}
	for _, p := range want {
		if owned[p] {
			t.Fatalf("module_scopes.go declares %s, whose scope go-qrdb owns", p)
		}
	}

	count := map[qrdbsdk.Permission]int{}
	for _, p := range governancePermissions() {
		count[p]++
	}
	for _, p := range want {
		if count[p] != 1 {
			t.Fatalf("governancePermissions() carries %s %d times, want once", p, count[p])
		}
	}
}

// TestUnknownDeviceActionIsNotRegistered pins that only the declared device
// actions are registered: an undeclared one has no scope and no grant.
func TestUnknownDeviceActionIsNotRegistered(t *testing.T) {
	RegisterRoleGrants()
	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}
	perm := qrdbsdk.Permission("device:delete")
	if _, err := resolver.Scope(context.Background(), perm); err == nil {
		t.Fatalf("Scope(%s) succeeded for an undeclared permission", perm)
	}
	if qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, perm) {
		t.Fatalf("Admin holds undeclared %s", perm)
	}
}

// TestCertsIssueServiceIsSelfScopedAndAdminOnly proves certs:issue_service,
// the below-gate permission SignCSR requires for the svc SPIFFE kind
// (go-xkms#1659), is registered, self-scoped, held by Admin, and granted to
// no role that does not administer the CA or the tenant.
func TestCertsIssueServiceIsSelfScopedAndAdminOnly(t *testing.T) {
	RegisterRoleGrants()
	perm := qrdbsdk.Permission("certs:issue_service")

	found := false
	for _, p := range modulePermissions() {
		found = found || p == perm
	}
	if !found {
		t.Fatalf("modulePermissions() omits %s", perm)
	}

	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}
	scope, err := resolver.Scope(context.Background(), perm)
	if err != nil {
		t.Fatalf("Scope(%s): %v", perm, err)
	}
	if scope != qrdbsdk.PermissionScopeSelf {
		t.Fatalf("%s scope = %v, want self", perm, scope)
	}
	if !qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, perm) {
		t.Fatalf("Admin does not hold %s", perm)
	}
	for _, role := range []string{qrdbsdk.PermissionRoleOperator, qrdbsdk.PermissionRoleUser, qrdbsdk.PermissionRoleAuditor, qrdbsdk.RoleNameSO} {
		if qrdbsdk.HasPermissionRoleGrant(role, perm) {
			t.Fatalf("%s must not hold %s", role, perm)
		}
	}
}

// TestEndorsePermissionIsSelfScopedAndAdminOnly proves the endorse
// permission, acme_endorsements:approve (go-xkms#2616), which the ACME admin
// approve route gates on, is registered in go-qrdb's registry by the module,
// self-scoped, of no governance duty, held by Admin (and Owner through
// registration) and by no other role.
//
// acme_endorsements:waive_evidence (go-xkms#2819), which a change of a
// tenant's waive_endorse_evidence setting needs, is registered the same way.
func TestEndorsePermissionIsSelfScopedAndAdminOnly(t *testing.T) {
	for _, perm := range []qrdbsdk.Permission{"acme_endorsements:approve", "acme_endorsements:waive_evidence"} {
		t.Run(string(perm), func(t *testing.T) { requireSelfScopedAndAdminOnly(t, perm) })
	}
}

func requireSelfScopedAndAdminOnly(t *testing.T, perm qrdbsdk.Permission) {
	t.Helper()
	RegisterRoleGrants()

	found := false
	for _, p := range modulePermissions() {
		found = found || p == perm
	}
	if !found {
		t.Fatalf("modulePermissions() omits %s", perm)
	}
	if !qrdbsdk.IsPermissionRegistered(perm) {
		t.Fatalf("%s is not in go-qrdb's registry", perm)
	}

	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}
	scope, err := resolver.Scope(context.Background(), perm)
	if err != nil {
		t.Fatalf("Scope(%s): %v", perm, err)
	}
	if scope != qrdbsdk.PermissionScopeSelf {
		t.Fatalf("%s scope = %v, want self", perm, scope)
	}
	if duty := qrdbsdk.LookupPermissionDuty(perm); duty == qrdbsdk.PermissionDutyGovernance {
		t.Fatalf("%s duty = governance: the Security Officer could be granted it", perm)
	}
	if !qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, perm) {
		t.Fatalf("Admin does not hold %s", perm)
	}
	for _, role := range []string{qrdbsdk.PermissionRoleOperator, qrdbsdk.PermissionRoleUser, qrdbsdk.PermissionRoleAuditor, qrdbsdk.PermissionRoleSO} {
		if qrdbsdk.HasPermissionRoleGrant(role, perm) {
			t.Fatalf("%s must not hold %s", role, perm)
		}
	}
	all := map[qrdbsdk.Permission]bool{}
	for _, p := range qrdbsdk.AllPermissions() {
		all[p] = true
	}
	if !all[perm] {
		t.Fatalf("AllPermissions() omits %s: Owner does not hold it through go-qrdb", perm)
	}
}

// TestConfigureDevicesPermissionIsSelfScopedAndAdminOnly proves the
// configure-devices permission, acme_device_configurations:configure
// (go-xkms#2615), which the ACME admin device-configuration routes gate on,
// is registered in go-qrdb's registry by the module, self-scoped, of no
// governance duty, held by Admin (and Owner through registration) and by no
// other role.
func TestConfigureDevicesPermissionIsSelfScopedAndAdminOnly(t *testing.T) {
	RegisterRoleGrants()
	perm := qrdbsdk.Permission("acme_device_configurations:configure")

	found := false
	for _, p := range modulePermissions() {
		found = found || p == perm
	}
	if !found {
		t.Fatalf("modulePermissions() omits %s", perm)
	}
	if !qrdbsdk.IsPermissionRegistered(perm) {
		t.Fatalf("%s is not in go-qrdb's registry", perm)
	}

	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}
	scope, err := resolver.Scope(context.Background(), perm)
	if err != nil {
		t.Fatalf("Scope(%s): %v", perm, err)
	}
	if scope != qrdbsdk.PermissionScopeSelf {
		t.Fatalf("%s scope = %v, want self", perm, scope)
	}
	if duty := qrdbsdk.LookupPermissionDuty(perm); duty == qrdbsdk.PermissionDutyGovernance {
		t.Fatalf("%s duty = governance: the Security Officer could be granted it", perm)
	}
	if !qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, perm) {
		t.Fatalf("Admin does not hold %s", perm)
	}
	for _, role := range []string{qrdbsdk.PermissionRoleOperator, qrdbsdk.PermissionRoleUser, qrdbsdk.PermissionRoleAuditor, qrdbsdk.PermissionRoleSO} {
		if qrdbsdk.HasPermissionRoleGrant(role, perm) {
			t.Fatalf("%s must not hold %s", role, perm)
		}
	}
	all := map[qrdbsdk.Permission]bool{}
	for _, p := range qrdbsdk.AllPermissions() {
		all[p] = true
	}
	if !all[perm] {
		t.Fatalf("AllPermissions() omits %s: Owner does not hold it through go-qrdb", perm)
	}
}

// TestSharedPasswordOverrideIsSelfScopedAdminAndSO proves the shared-password
// override is a registered permission confined to the caller's tenant, of
// governance duty, held by Admin and SO (and Owner through go-qrdb's
// registration) and by no other role.
func TestSharedPasswordOverrideIsSelfScopedAdminAndSO(t *testing.T) {
	RegisterRoleGrants()
	perm := qrdbsdk.Permission("passwords:administer_shared")

	found := false
	for _, p := range modulePermissions() {
		found = found || p == perm
	}
	if !found {
		t.Fatalf("modulePermissions() omits %s", perm)
	}

	resolver, err := testutil.NewPermissionScopeResolver()
	if err != nil {
		t.Fatalf("NewPermissionScopeResolver: %v", err)
	}
	scope, err := resolver.Scope(context.Background(), perm)
	if err != nil {
		t.Fatalf("Scope(%s): %v", perm, err)
	}
	if scope != qrdbsdk.PermissionScopeSelf {
		t.Fatalf("%s scope = %v, want self", perm, scope)
	}
	if duty := qrdbsdk.LookupPermissionDuty(perm); duty != qrdbsdk.PermissionDutyGovernance {
		t.Fatalf("%s duty = %v, want governance", perm, duty)
	}
	for _, role := range []string{qrdbsdk.PermissionRoleAdmin, qrdbsdk.PermissionRoleSO} {
		if !qrdbsdk.HasPermissionRoleGrant(role, perm) {
			t.Fatalf("%s does not hold %s", role, perm)
		}
	}
	for _, role := range []string{qrdbsdk.PermissionRoleOperator, qrdbsdk.PermissionRoleUser, qrdbsdk.PermissionRoleAuditor} {
		if qrdbsdk.HasPermissionRoleGrant(role, perm) {
			t.Fatalf("%s must not hold %s", role, perm)
		}
	}

	// Owner holds it through go-qrdb's registration, not a role grant. The
	// service refuses the override to Owner all the same (it stays with Admin
	// and SO): TestCheckSharedPasswordOwnership_OwnerRefused in
	// pkg/xkms/servicer_password_owner_test.go.
	if qrdbsdk.HasPermissionRoleGrant(qrdbsdk.RoleNameOwner, perm) {
		t.Fatalf("Owner must hold %s through registration, not a role grant", perm)
	}
	inAll := false
	for _, p := range qrdbsdk.AllPermissions() {
		inAll = inAll || p == perm
	}
	if !inAll {
		t.Fatalf("AllPermissions() omits %s", perm)
	}
}

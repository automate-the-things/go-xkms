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

//go:build !integration

package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// unprivilegedRole names a role that is not a canonical go-qrdb role and so
// holds no permission. Every canonical role carries admin:status since
// go-qrdb v0.40, so the status routes need a non-canonical caller to prove the
// gate still refuses one without the grant.
const unprivilegedRole = "unprivileged"

// errTestDenied is the deny sentinel the test RBAC client returns, standing in
// for qrdb's PermissionDeniedError.
var errTestDenied = errors.New("test: permission denied")

// qrdbRoleRBAC resolves authorization against go-qrdb's canonical built-in
// roles. Using the real role definitions means these tests fail if a grant is
// ever dropped from qrdb's admin, operator, or auditor role. A held role
// matches a built-in role by its ID (qrdbsdk.SystemRoleID for the identity's
// tenant) only, as go-qrdb's RBAC resolves Identity.Roles: a role name on the
// identity confers nothing.
type qrdbRoleRBAC struct {
	requested []string
}

func (q *qrdbRoleRBAC) Authorize(_ context.Context, id *qrdbtransport.Identity, resource, action string) error {
	want := resource + ":" + action
	q.requested = append(q.requested, want)

	if id == nil {
		return errTestDenied
	}
	held := make(map[string]struct{}, len(id.Roles))
	for _, r := range id.Roles {
		held[r] = struct{}{}
	}
	for _, r := range qrdbsdk.BuiltInRoles(id.TenantID) {
		if _, ok := held[r.ID]; !ok {
			continue
		}
		for _, p := range r.Permissions {
			if string(p) == want {
				return nil
			}
			if strings.HasSuffix(string(p), ":*") && strings.TrimSuffix(string(p), ":*") == resource {
				return nil
			}
		}
	}
	return errTestDenied
}

func (q *qrdbRoleRBAC) ListPermissions(_ context.Context, _ *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (q *qrdbRoleRBAC) ListOwnPermissions(ctx context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return q.ListPermissions(ctx, nil)
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newTestGate returns a PermissionGate backed by qrdb's canonical role
// definitions, plus the recording client behind it.
func newTestGate() (*admin.PermissionGate, *qrdbRoleRBAC) {
	client := &qrdbRoleRBAC{}
	return admin.NewPermissionGate(auth.NewAuthorizer(client), testLogger()), client
}

// okHandler records that the handler ran.
func okHandler(ran *bool) grpc.UnaryHandler {
	return func(ctx context.Context, req interface{}) (interface{}, error) {
		*ran = true
		return "ok", nil
	}
}

// TestAdminRPCPermissions_EveryRPCDeclaresItsPermission is the table test over
// the AdminService descriptor: every RPC carries a well-formed
// (qrdb.v1.permission) option with exactly the grant it should require. An RPC
// added without the option is denied at runtime; this test makes that visible
// at build time.
func TestAdminRPCPermissions_EveryRPCDeclaresItsPermission(t *testing.T) {
	expected := map[string]qrdbsdk.Permission{
		adminv1.AdminService_CreateKubernetesClusterCAs_FullMethodName: "ca:create",
		adminv1.AdminService_GetKubernetesClusterCAs_FullMethodName:    "ca:read",
		adminv1.AdminService_RotateKubernetesClusterCAs_FullMethodName: "ca:update",
		adminv1.AdminService_SweepKubernetesClusterCAs_FullMethodName:  "ca:update",
		adminv1.AdminService_DeleteKubernetesClusterCAs_FullMethodName: "ca:update",

		adminv1.AdminService_CreateTenant_FullMethodName:       "tenants:create",
		adminv1.AdminService_UpdateTenant_FullMethodName:       "tenants:update",
		adminv1.AdminService_UpdateTenantStatus_FullMethodName: "tenants:update",
		adminv1.AdminService_DeleteTenant_FullMethodName:       "tenants:delete",
		adminv1.AdminService_GetTenant_FullMethodName:          "tenants:read",
		adminv1.AdminService_ListTenants_FullMethodName:        "tenants:list",
		adminv1.AdminService_CreateEAB_FullMethodName:          "acme_eab:create",
		adminv1.AdminService_DeleteEAB_FullMethodName:          "acme_eab:delete",
		adminv1.AdminService_GetEAB_FullMethodName:             "acme_eab:read",
		adminv1.AdminService_ListEABs_FullMethodName:           "acme_eab:list",
		adminv1.AdminService_CreateTenantRole_FullMethodName:   "roles:create",
		adminv1.AdminService_UpdateTenantRole_FullMethodName:   "roles:update",
		adminv1.AdminService_DeleteTenantRole_FullMethodName:   "roles:delete",
		adminv1.AdminService_GetTenantRole_FullMethodName:      "roles:read",
		adminv1.AdminService_ListTenantRoles_FullMethodName:    "roles:list",
		adminv1.AdminService_CreateTenantUser_FullMethodName:   "users:create",
		adminv1.AdminService_UpdateTenantUser_FullMethodName:   "users:update",
		adminv1.AdminService_DeleteTenantUser_FullMethodName:   "users:delete",
		adminv1.AdminService_GetTenantUser_FullMethodName:      "users:read",
		adminv1.AdminService_ListTenantUsers_FullMethodName:    "users:list",
		adminv1.AdminService_RevokeCertificate_FullMethodName:  "certs:revoke",
		adminv1.AdminService_GetCertificate_FullMethodName:     "certs:read",
		adminv1.AdminService_ListCertificates_FullMethodName:   "certs:list",
		adminv1.AdminService_ListAccounts_FullMethodName:       "acme_accounts:list",
		adminv1.AdminService_GetAccount_FullMethodName:         "acme_accounts:read",
		adminv1.AdminService_DisableAccount_FullMethodName:     "acme_accounts:disable",
		adminv1.AdminService_ListOrders_FullMethodName:         "acme_orders:list",
		adminv1.AdminService_GetOrder_FullMethodName:           "acme_orders:read",
		adminv1.AdminService_GetStatus_FullMethodName:          "admin:status",
		adminv1.AdminService_GetStats_FullMethodName:           "admin:status",
	}

	for full, want := range expected {
		t.Run(full, func(t *testing.T) {
			got, ok := adminRPCPermissions[full]
			require.True(t, ok, "method %s declares no (qrdb.v1.permission)", full)
			assert.Equal(t, want, got)
			_, err := qrdbsdk.ParsePermission(string(got))
			assert.NoError(t, err, "method %s declares a malformed permission", full)
		})
	}
	assert.Len(t, adminRPCPermissions, len(expected))
}

// TestAdminRPCPermissions_MatchesServiceDescriptorExactly verifies the
// permissions derived from the descriptor cover every method and stream the
// generated AdminService_ServiceDesc actually dispatches, and nothing else, so
// the dispatch table and the descriptor the permissions are read from cannot
// drift apart.
func TestAdminRPCPermissions_MatchesServiceDescriptorExactly(t *testing.T) {
	serviceName := adminv1.AdminService_ServiceDesc.ServiceName

	declared := make(map[string]struct{})
	for _, m := range adminv1.AdminService_ServiceDesc.Methods {
		declared["/"+serviceName+"/"+m.MethodName] = struct{}{}
	}
	for _, s := range adminv1.AdminService_ServiceDesc.Streams {
		declared["/"+serviceName+"/"+s.StreamName] = struct{}{}
	}
	require.NotEmpty(t, declared, "service descriptor must declare at least one method")

	for full := range declared {
		perm, ok := adminRPCPermissions[full]
		assert.True(t, ok, "service method %s declares no (qrdb.v1.permission)", full)
		assert.NotEmpty(t, qrdbsdk.PermissionResource(perm), "method %s has an empty resource", full)
		assert.NotEmpty(t, qrdbsdk.PermissionAction(perm), "method %s has an empty action", full)
	}

	for full := range adminRPCPermissions {
		assert.Contains(t, declared, full, "adminRPCPermissions has an entry for %s, which the service descriptor does not declare", full)
	}
}

// TestAdminRPCPermissions_DescriptorGatesEveryListener proves the standalone
// ACME admin gRPC interceptor and MCP dispatcher declare for each
// AdminService method exactly the permission the unified xkmsd listener
// declares: the qrdb.v1.permission option of api/proto/admin.proto, which
// qrdb's chain reads both for the unified gRPC service and for the MCP tools
// go-qrdb derives from it. It proves descriptor agreement only, not the same
// effective decision: a system-tenant caller of ListTenants is asked for
// another permission than the declared one
// (TestAdminRPCPermissions_OnlyListTenantsDepartsFromDescriptor,
// TestListTenants_EffectivePermissionsPerListener).
func TestAdminRPCPermissions_DescriptorGatesEveryListener(t *testing.T) {
	declared := descriptorPermissions(adminv1.File_api_proto_admin_proto)
	require.Len(t, declared, len(adminv1.AdminService_ServiceDesc.Methods))
	assert.Equal(t, declared, adminRPCPermissions, "the standalone gate must be the descriptor option, as on the unified listener")
}

// TestAdminRPCPermissions_OnlyListTenantsDepartsFromDescriptor bounds the
// descriptor agreement above to what it proves. callerPermission, which the
// standalone gRPC interceptor and MCP dispatcher authorize with, asks every
// caller for the declared permission, except a system-tenant caller of
// ListTenants, which it asks for tenants:list:cross.
func TestAdminRPCPermissions_OnlyListTenantsDepartsFromDescriptor(t *testing.T) {
	require.NotEmpty(t, adminRPCPermissions)
	system := listTenantsIdentity(qrdbsdk.SystemTenantID)
	confined := listTenantsIdentity("tenant-a")
	for full, declared := range adminRPCPermissions {
		got, mapped := callerPermission(confined, full)
		require.True(t, mapped, full)
		assert.Equal(t, declared, got, "%s: a confined caller is gated by the descriptor", full)

		want := declared
		if full == adminv1.AdminService_ListTenants_FullMethodName {
			want = qrdbsdk.PermissionTenantsListCross
			require.NotEqual(t, declared, want, "ListTenants must depart from its descriptor for a system-tenant caller")
		}
		got, mapped = callerPermission(system, full)
		require.True(t, mapped, full)
		assert.Equal(t, want, got, "%s: a system-tenant caller", full)
	}
}

// TestListTenants_EffectivePermissionsPerListener compares what ListTenants
// effectively requires on each listener, not what it declares: the standalone
// interceptor in front of the real service, against the descriptor's
// permission in front of the same service, which is how the unified listener
// reaches it. A confined caller needs tenants:list on both. A system-tenant
// caller needs tenants:list:cross on both and, on the unified listener,
// the declared tenants:list as well, so a role holding only
// tenants:list:cross is admitted on the standalone listener alone. No role is
// admitted on the unified listener and refused on the standalone one. The
// difference is kept on purpose (docs/acme-issuance/api.md);
// TestUnifiedAPIServer_E2E_ListTenantsGrants (pkg/server) runs the real
// unified listeners.
func TestListTenants_EffectivePermissionsPerListener(t *testing.T) {
	full := adminv1.AdminService_ListTenants_FullMethodName
	declared := adminRPCPermissions[full]
	cross := qrdbsdk.PermissionTenantsListCross

	service := func(gate *admin.PermissionGate) grpc.UnaryHandler {
		srv := NewAdminServiceServer(&mockAdminService{}, &mockTenantService{pagination: &admin.Pagination{}},
			newTestLogger(), WithPermissionGate(gate))
		return func(ctx context.Context, _ any) (any, error) {
			return srv.ListTenants(ctx, &adminv1.ListTenantsRequest{})
		}
	}
	standalone := func(ctx context.Context, gate *admin.PermissionGate) error {
		_, err := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())(
			ctx, nil, &grpc.UnaryServerInfo{FullMethod: full}, service(gate))
		return err
	}
	unified := func(ctx context.Context, gate *admin.PermissionGate) error {
		if err := gate.Authorize(ctx, qrdbsdk.PermissionResource(declared), qrdbsdk.PermissionAction(declared)); err != nil {
			return err
		}
		_, err := service(gate)(ctx, nil)
		return err
	}

	for _, tc := range []struct {
		name       string
		tenant     string
		grants     []qrdbsdk.Permission
		standalone bool
		unified    bool
	}{
		{"system tenant with both", qrdbsdk.SystemTenantID, []qrdbsdk.Permission{declared, cross}, true, true},
		{"system tenant with the cross grant only", qrdbsdk.SystemTenantID, []qrdbsdk.Permission{cross}, true, false},
		{"system tenant with the declared grant only", qrdbsdk.SystemTenantID, []qrdbsdk.Permission{declared}, false, false},
		{"system tenant with neither", qrdbsdk.SystemTenantID, nil, false, false},
		{"confined caller with the declared grant", "tenant-a", []qrdbsdk.Permission{declared}, true, true},
		{"confined caller with the cross grant only", "tenant-a", []qrdbsdk.Permission{cross}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for listener, want := range map[string]struct {
				call     func(context.Context, *admin.PermissionGate) error
				admitted bool
			}{
				"standalone": {standalone, tc.standalone},
				"unified":    {unified, tc.unified},
			} {
				gate, _ := grantsGate(tc.grants...)
				err := want.call(listTenantsIdentity(tc.tenant), gate)
				if want.admitted {
					assert.NoError(t, err, "%s listener", listener)
				} else {
					assert.Error(t, err, "%s listener", listener)
				}
			}
		})
	}
}

// TestAdminRPCVocabulary_OptionsNameTheSDKConstant validates
// api/proto/admin.proto against go-qrdb's vocabulary: the qrdb.v1.permission
// option of every AdminService method must equal the qrdbsdk.Permission*
// constant adminRPCVocabulary names for it, so the descriptor that gates
// every listener carries go-qrdb's names. A renamed option is reported.
func TestAdminRPCVocabulary_OptionsNameTheSDKConstant(t *testing.T) {
	declared := descriptorPermissions(adminv1.File_api_proto_admin_proto)
	assert.Empty(t, adminVocabularyMismatches(declared, adminRPCVocabulary))

	renamed := map[string]qrdbsdk.Permission{}
	for full, perm := range adminRPCVocabulary {
		renamed[full] = perm
	}
	renamed[adminv1.AdminService_CreateEAB_FullMethodName] = "acme_eab:issue"
	delete(renamed, adminv1.AdminService_GetStats_FullMethodName)
	assert.Equal(t, []string{
		adminv1.AdminService_CreateEAB_FullMethodName,
		adminv1.AdminService_GetStats_FullMethodName,
	}, adminVocabularyMismatches(declared, renamed))
}

// The generated descriptor lags api/proto/admin.proto until it is
// regenerated, so the source options are checked as well: against the SDK
// vocabulary, and against the descriptor that gates the listeners.
func TestAdminRPCVocabulary_SourceProtoMatches(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "api", "proto", "admin.proto"))
	require.NoError(t, err)
	src := string(raw)

	fromSource, err := sourceProtoPermissions(src)
	require.NoError(t, err)
	assert.Empty(t, adminVocabularyMismatches(fromSource, adminRPCVocabulary),
		"api/proto/admin.proto options must name the SDK constants in adminRPCVocabulary")
	assert.Empty(t, adminVocabularyMismatches(fromSource, descriptorPermissions(adminv1.File_api_proto_admin_proto)),
		"api/proto/admin.proto and the generated adminv1 descriptor differ: run make proto")

	const option = `option (qrdb.v1.permission) = "acme_eab:create";`
	require.Equal(t, 1, strings.Count(src, option))
	edited, err := sourceProtoPermissions(strings.Replace(src, option, `option (qrdb.v1.permission) = "acme_eab:issue";`, 1))
	require.NoError(t, err)
	assert.Equal(t, []string{adminv1.AdminService_CreateEAB_FullMethodName}, adminVocabularyMismatches(edited, adminRPCVocabulary))

	for name, replacement := range map[string]string{
		"dropped":                 "",
		"line comment":            "// " + option,
		"block comment":           "/* " + option + " */",
		"multiline block comment": "/*\n    " + option + "\n    */",
	} {
		t.Run(name, func(t *testing.T) {
			edited, err := sourceProtoPermissions(strings.Replace(src, option, replacement, 1))
			require.NoError(t, err)
			assert.Equal(t, qrdbsdk.Permission(""), edited[adminv1.AdminService_CreateEAB_FullMethodName])
			assert.Equal(t, []string{adminv1.AdminService_CreateEAB_FullMethodName}, adminVocabularyMismatches(edited, adminRPCVocabulary))
			assert.Equal(t, []string{adminv1.AdminService_CreateEAB_FullMethodName},
				adminVocabularyMismatches(edited, descriptorPermissions(adminv1.File_api_proto_admin_proto)),
				"a stale descriptor must not hide a commented-out option")
		})
	}
}

func TestSourceProtoPermissions_ParsesTheProtobufLanguage(t *testing.T) {
	perms, err := sourceProtoPermissions(`syntax = "proto3";
package a.b; // trailing comment with option (qrdb.v1.permission) = "x:y";
/* service Hidden { rpc Gone(R) returns (R) { option (qrdb.v1.permission) = "x:y"; } } */
service S {
  option (qrdb.v1.permission) = "service:level";
  rpc One(stream R) returns (R) { option (qrdb.v1.permission) = 'one:read'; }
  rpc Two(R) returns (R);
  rpc Three(R) returns (R) { option deprecated = true; }
}
message R { string s = 1 [(qrdb.v1.permission) = "field:level"]; }
`)
	require.NoError(t, err)
	assert.Equal(t, map[string]qrdbsdk.Permission{
		"/a.b.S/One":   "one:read",
		"/a.b.S/Two":   "",
		"/a.b.S/Three": "",
	}, perms)

	for name, src := range map[string]string{
		"unterminated block comment": "package a; /* service S {}",
		"unterminated string":        `package a; service S { rpc A(R) returns (R) { option (qrdb.v1.permission) = "a:b; } }`,
		"unbalanced braces":          "package a; service S { rpc A(R) returns (R) {",
		"no rpc":                     "package a; service S {}",
		"twice": `package a; service S { rpc A(R) returns (R) {
			option (qrdb.v1.permission) = "a:b"; option (qrdb.v1.permission) = "a:c"; } }`,
	} {
		_, err := sourceProtoPermissions(src)
		assert.Error(t, err, name)
	}
}

// TestDescriptorPermissions_SkipsMethodsWithoutTheOption verifies a method
// that declares no (qrdb.v1.permission) is left out of the derived table, so
// the interceptor denies it rather than admitting it with an empty grant. The
// gRPC health service declares Check and Watch without the option.
func TestDescriptorPermissions_SkipsMethodsWithoutTheOption(t *testing.T) {
	require.Equal(t, 1, healthpb.File_grpc_health_v1_health_proto.Services().Len())
	assert.Empty(t, descriptorPermissions(healthpb.File_grpc_health_v1_health_proto))
}

// grpcAuthzCase pairs a gRPC method with the grant it must request and with a
// canonical qrdb role that does and does not hold it.
type grpcAuthzCase struct {
	method      string
	resource    string
	action      string
	allowedRole string
	deniedRole  string
}

// grpcPermCase builds a grpcAuthzCase for a method gated on one whole qrdb
// permission constant, split into its resource and action the way qrdb
// splits it.
func grpcPermCase(method string, p qrdbsdk.Permission, allowedRole, deniedRole string) grpcAuthzCase {
	return grpcAuthzCase{
		method:      method,
		resource:    qrdbsdk.PermissionResource(p),
		action:      qrdbsdk.PermissionAction(p),
		allowedRole: allowedRole,
		deniedRole:  deniedRole,
	}
}

var grpcAuthzCases = []grpcAuthzCase{
	{adminv1.AdminService_CreateTenant_FullMethodName, auth.ResourceTenants, auth.ActionCreate, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameAuditor},
	{adminv1.AdminService_UpdateTenant_FullMethodName, auth.ResourceTenants, auth.ActionUpdate, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameAuditor},
	{adminv1.AdminService_UpdateTenantStatus_FullMethodName, auth.ResourceTenants, auth.ActionUpdate, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameAuditor},
	{adminv1.AdminService_DeleteTenant_FullMethodName, auth.ResourceTenants, auth.ActionDelete, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameOperator},
	{adminv1.AdminService_GetTenant_FullMethodName, auth.ResourceTenants, auth.ActionRead, qrdbsdk.RoleNameAuditor, qrdbsdk.RoleNameUser},
	{adminv1.AdminService_ListTenants_FullMethodName, auth.ResourceTenants, auth.ActionList, qrdbsdk.RoleNameAuditor, qrdbsdk.RoleNameUser},

	grpcPermCase(adminv1.AdminService_CreateKubernetesClusterCAs_FullMethodName, qrdbsdk.PermissionCACreate, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameAuditor),
	grpcPermCase(adminv1.AdminService_GetKubernetesClusterCAs_FullMethodName, qrdbsdk.PermissionCARead, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameUser),
	grpcPermCase(adminv1.AdminService_RotateKubernetesClusterCAs_FullMethodName, qrdbsdk.PermissionCAUpdate, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameAuditor),
	grpcPermCase(adminv1.AdminService_SweepKubernetesClusterCAs_FullMethodName, qrdbsdk.PermissionCAUpdate, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameAuditor),
	grpcPermCase(adminv1.AdminService_DeleteKubernetesClusterCAs_FullMethodName, qrdbsdk.PermissionCAUpdate, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameAuditor),

	grpcPermCase(adminv1.AdminService_CreateEAB_FullMethodName, qrdbsdk.PermissionACMEEABCreate, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameOperator),
	grpcPermCase(adminv1.AdminService_DeleteEAB_FullMethodName, qrdbsdk.PermissionACMEEABDelete, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameOperator),
	grpcPermCase(adminv1.AdminService_GetEAB_FullMethodName, qrdbsdk.PermissionACMEEABRead, qrdbsdk.RoleNameOperator, qrdbsdk.RoleNameUser),
	grpcPermCase(adminv1.AdminService_ListEABs_FullMethodName, qrdbsdk.PermissionACMEEABList, qrdbsdk.RoleNameOperator, qrdbsdk.RoleNameUser),

	{adminv1.AdminService_CreateTenantRole_FullMethodName, "roles", auth.ActionCreate, qrdbsdk.RoleNameSO, qrdbsdk.RoleNameUser},
	{adminv1.AdminService_UpdateTenantRole_FullMethodName, "roles", auth.ActionUpdate, qrdbsdk.RoleNameSO, qrdbsdk.RoleNameUser},
	{adminv1.AdminService_DeleteTenantRole_FullMethodName, "roles", auth.ActionDelete, qrdbsdk.RoleNameSO, qrdbsdk.RoleNameAdmin},
	{adminv1.AdminService_GetTenantRole_FullMethodName, "roles", auth.ActionRead, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameUser},
	{adminv1.AdminService_ListTenantRoles_FullMethodName, "roles", auth.ActionList, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameUser},

	{adminv1.AdminService_CreateTenantUser_FullMethodName, "users", auth.ActionCreate, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameAuditor},
	{adminv1.AdminService_UpdateTenantUser_FullMethodName, "users", auth.ActionUpdate, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameAuditor},
	{adminv1.AdminService_DeleteTenantUser_FullMethodName, "users", auth.ActionDelete, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameOperator},
	{adminv1.AdminService_GetTenantUser_FullMethodName, "users", auth.ActionRead, qrdbsdk.RoleNameAuditor, qrdbsdk.RoleNameUser},
	{adminv1.AdminService_ListTenantUsers_FullMethodName, "users", auth.ActionList, qrdbsdk.RoleNameAuditor, qrdbsdk.RoleNameUser},

	{adminv1.AdminService_RevokeCertificate_FullMethodName, "certs", auth.ActionRevoke, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameAuditor},
	{adminv1.AdminService_GetCertificate_FullMethodName, "certs", auth.ActionRead, qrdbsdk.RoleNameAuditor, qrdbsdk.RoleNameUser},
	{adminv1.AdminService_ListCertificates_FullMethodName, "certs", auth.ActionList, qrdbsdk.RoleNameAuditor, qrdbsdk.RoleNameUser},

	grpcPermCase(adminv1.AdminService_ListAccounts_FullMethodName, qrdbsdk.PermissionACMEAccountsList, qrdbsdk.RoleNameOperator, qrdbsdk.RoleNameUser),
	grpcPermCase(adminv1.AdminService_GetAccount_FullMethodName, qrdbsdk.PermissionACMEAccountsRead, qrdbsdk.RoleNameOperator, qrdbsdk.RoleNameUser),
	grpcPermCase(adminv1.AdminService_DisableAccount_FullMethodName, qrdbsdk.PermissionACMEAccountsDisable, qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameOperator),

	grpcPermCase(adminv1.AdminService_ListOrders_FullMethodName, qrdbsdk.PermissionACMEOrdersList, qrdbsdk.RoleNameOperator, qrdbsdk.RoleNameUser),
	grpcPermCase(adminv1.AdminService_GetOrder_FullMethodName, qrdbsdk.PermissionACMEOrdersRead, qrdbsdk.RoleNameOperator, qrdbsdk.RoleNameUser),

	{adminv1.AdminService_GetStatus_FullMethodName, auth.ResourceAdmin, "status", qrdbsdk.RoleNameOperator, unprivilegedRole},
	{adminv1.AdminService_GetStats_FullMethodName, auth.ResourceAdmin, "status", qrdbsdk.RoleNameOperator, unprivilegedRole},
}

// TestUnaryAuthorizationInterceptor_RequestsExactPermission verifies each method
// asks the authorizer for exactly the resource:action its table entry declares.
func TestUnaryAuthorizationInterceptor_RequestsExactPermission(t *testing.T) {
	for _, tc := range grpcAuthzCases {
		t.Run(tc.method, func(t *testing.T) {
			gate, client := newTestGate()
			interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())

			ctx := auth.WithIdentity(context.Background(), &auth.Identity{
				Subject: "tester", TenantID: "t1", Roles: []string{qrdbsdk.SystemRoleID("t1", tc.allowedRole)},
			})

			ran := false
			_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: tc.method}, okHandler(&ran))

			require.NoError(t, err)
			assert.True(t, ran)
			assert.Equal(t, []string{tc.resource + ":" + tc.action}, client.requested)
		})
	}
}

// TestUnaryAuthorizationInterceptor_DeniesWithoutGrant verifies each method is
// refused when the caller's canonical role lacks its grant, and that the
// handler never runs.
func TestUnaryAuthorizationInterceptor_DeniesWithoutGrant(t *testing.T) {
	for _, tc := range grpcAuthzCases {
		t.Run(tc.method, func(t *testing.T) {
			gate, _ := newTestGate()
			interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())

			ctx := auth.WithIdentity(context.Background(), &auth.Identity{
				Subject: "tester", TenantID: "t1", Roles: []string{qrdbsdk.SystemRoleID("t1", tc.deniedRole)},
			})

			ran := false
			_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: tc.method}, okHandler(&ran))

			require.Error(t, err)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			assert.False(t, ran, "handler must not run on denial")
		})
	}
}

// TestUnaryAuthorizationInterceptor_TCPWithoutIdentityIsDenied is the fail-open
// regression test. The previous interceptor passed every call with no peer
// credentials — that is, every TCP call — straight to the handler, on the
// assumption that "TLS client certificate authentication handles authorization
// at a different layer". No such layer existed.
func TestUnaryAuthorizationInterceptor_TCPWithoutIdentityIsDenied(t *testing.T) {
	gate, _ := newTestGate()
	interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())

	for _, method := range []string{
		adminv1.AdminService_DeleteTenant_FullMethodName,
		adminv1.AdminService_RevokeCertificate_FullMethodName,
		adminv1.AdminService_CreateTenantUser_FullMethodName,
		adminv1.AdminService_ListCertificates_FullMethodName,
	} {
		t.Run(method, func(t *testing.T) {
			ran := false
			_, err := interceptor(context.Background(), nil,
				&grpc.UnaryServerInfo{FullMethod: method}, okHandler(&ran))

			require.Error(t, err)
			assert.Equal(t, codes.Unauthenticated, status.Code(err))
			assert.False(t, ran)
		})
	}
}

// TestUnaryAuthorizationInterceptor_UnixPeerCredentialsResolveIdentity verifies
// a Unix-socket caller's kernel-reported credentials are mapped to canonical
// qrdb roles and evaluated by the authorizer.
func TestUnaryAuthorizationInterceptor_UnixPeerCredentialsResolveIdentity(t *testing.T) {
	gate, client := newTestGate()
	interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())

	// root -> admin, which holds certs:revoke.
	ctx := context.WithValue(context.Background(), peerCredentialsKey{},
		&PeerCredentials{PID: 1, UID: 0, GID: 0})

	ran := false
	_, err := interceptor(ctx, nil,
		&grpc.UnaryServerInfo{FullMethod: adminv1.AdminService_RevokeCertificate_FullMethodName}, okHandler(&ran))

	require.NoError(t, err)
	assert.True(t, ran)
	assert.Equal(t, []string{"certs:revoke"}, client.requested)
}

// TestUnaryAuthorizationInterceptor_UnmappedPeerIsDenied verifies a local peer
// that matches no role mapping entry reaches nothing.
func TestUnaryAuthorizationInterceptor_UnmappedPeerIsDenied(t *testing.T) {
	gate, _ := newTestGate()
	interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())

	ctx := context.WithValue(context.Background(), peerCredentialsKey{},
		&PeerCredentials{PID: 2, UID: 4242, GID: 4242})

	ran := false
	_, err := interceptor(ctx, nil,
		&grpc.UnaryServerInfo{FullMethod: adminv1.AdminService_ListCertificates_FullMethodName}, okHandler(&ran))

	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.False(t, ran)
}

// TestUnaryAuthorizationInterceptor_UnmappedMethodIsDenied verifies a method
// with no permission mapping is denied rather than admitted. The previous
// interceptor defaulted an unlisted method to the viewer role and served it.
func TestUnaryAuthorizationInterceptor_UnmappedMethodIsDenied(t *testing.T) {
	gate, client := newTestGate()
	interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "root", TenantID: "", Roles: []string{qrdbsdk.SystemRoleID("", qrdbsdk.RoleNameAdmin)},
	})

	ran := false
	_, err := interceptor(ctx, nil,
		&grpc.UnaryServerInfo{FullMethod: "/admin.v1.AdminService/SomeFutureMethod"}, okHandler(&ran))

	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Contains(t, err.Error(), admin.ErrOperationUnmapped.Error())
	assert.False(t, ran)
	assert.Empty(t, client.requested, "an unmapped method must not reach the authorizer")
}

// TestUnaryAuthorizationInterceptor_RealFullMethodIsAuthorized is the go-xkms#743
// regression: the hand-kept method table used to be keyed by
// "/admin.v1.AdminService/..." literals, but the FullMethod a real gRPC call carries is
// "/trustedca.admin.v1.AdminService/..." (the generated
// adminv1.AdminService_RevokeCertificate_FullMethodName). With the stale
// literal keys every admin gRPC call was denied regardless of the caller's
// role, because info.FullMethod never matched a table entry. This test drives
// the interceptor with the actual generated constant, not a hand-typed
// string, so a regression to the wrong key space fails here.
func TestUnaryAuthorizationInterceptor_RealFullMethodIsAuthorized(t *testing.T) {
	const wrongLegacyKey = "/admin.v1.AdminService/RevokeCertificate"
	require.NotEqual(t, wrongLegacyKey, adminv1.AdminService_RevokeCertificate_FullMethodName,
		"the generated FullMethodName must differ from the retired literal key space")

	gate, client := newTestGate()
	interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "tester", TenantID: "t1", Roles: []string{qrdbsdk.SystemRoleID("t1", qrdbsdk.RoleNameAdmin)},
	})

	ran := false
	_, err := interceptor(ctx, nil,
		&grpc.UnaryServerInfo{FullMethod: adminv1.AdminService_RevokeCertificate_FullMethodName}, okHandler(&ran))

	require.NoError(t, err)
	assert.True(t, ran)
	assert.Equal(t, []string{"certs:revoke"}, client.requested)
}

// TestUnaryAuthorizationInterceptor_RealServiceUnknownMethodIsDenied verifies
// that a FullMethod on the real "trustedca.admin.v1.AdminService" service
// name, but naming a method the service does not implement, is still denied
// rather than admitted.
func TestUnaryAuthorizationInterceptor_RealServiceUnknownMethodIsDenied(t *testing.T) {
	gate, client := newTestGate()
	interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "root", TenantID: "", Roles: []string{qrdbsdk.SystemRoleID("", qrdbsdk.RoleNameAdmin)},
	})

	ran := false
	_, err := interceptor(ctx, nil,
		&grpc.UnaryServerInfo{FullMethod: "/trustedca.admin.v1.AdminService/SomeFutureMethod"}, okHandler(&ran))

	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Contains(t, err.Error(), admin.ErrOperationUnmapped.Error())
	assert.False(t, ran)
	assert.Empty(t, client.requested, "an unmapped method must not reach the authorizer")
}

// TestUnaryAuthorizationInterceptor_NilRoleMappingUsesDefaults verifies the
// constructor substitutes the default mapping rather than leaving a nil deref
// or an implicit allow.
func TestUnaryAuthorizationInterceptor_NilRoleMappingUsesDefaults(t *testing.T) {
	gate, _ := newTestGate()
	interceptor := UnaryAuthorizationInterceptor(nil, gate, nil)

	ctx := context.WithValue(context.Background(), peerCredentialsKey{},
		&PeerCredentials{PID: 1, UID: 0, GID: 0})

	ran := false
	_, err := interceptor(ctx, nil,
		&grpc.UnaryServerInfo{FullMethod: adminv1.AdminService_ListCertificates_FullMethodName}, okHandler(&ran))

	require.NoError(t, err)
	assert.True(t, ran)
}

// TestUnaryAuthorizationInterceptor_NilGateDenies verifies an unwired gate fails
// closed rather than serving the whole admin surface.
func TestUnaryAuthorizationInterceptor_NilGateDenies(t *testing.T) {
	interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), nil, testLogger())

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "root", Roles: []string{qrdbsdk.SystemRoleID("", qrdbsdk.RoleNameAdmin)},
	})

	ran := false
	_, err := interceptor(ctx, nil,
		&grpc.UnaryServerInfo{FullMethod: adminv1.AdminService_ListCertificates_FullMethodName}, okHandler(&ran))

	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.False(t, ran)
}

// TestUnaryAuthorizationInterceptor_HandlerErrorPropagates verifies an
// authorized call's handler error is returned unchanged.
func TestUnaryAuthorizationInterceptor_HandlerErrorPropagates(t *testing.T) {
	gate, _ := newTestGate()
	interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "root", TenantID: "t1", Roles: []string{qrdbsdk.SystemRoleID("t1", qrdbsdk.RoleNameAdmin)},
	})

	sentinel := errors.New("handler failed")
	_, err := interceptor(ctx, nil,
		&grpc.UnaryServerInfo{FullMethod: adminv1.AdminService_ListCertificates_FullMethodName},
		func(context.Context, interface{}) (interface{}, error) { return nil, sentinel })

	require.ErrorIs(t, err, sentinel)
}

// TestUnaryAuthorizationInterceptor_QRDBAdminReachesGRPCSurface is the
// unification regression on the gRPC transport: a caller holding qrdb's
// canonical admin role reaches the ACME admin gRPC methods an Admin should
// reach, and revoking that role removes access.
func TestUnaryAuthorizationInterceptor_QRDBAdminReachesGRPCSurface(t *testing.T) {
	// SO-exclusive role mutation stays with the Security Officer.
	soOnly := map[string]bool{
		adminv1.AdminService_CreateTenantRole_FullMethodName: true,
		adminv1.AdminService_UpdateTenantRole_FullMethodName: true,
		adminv1.AdminService_DeleteTenantRole_FullMethodName: true,
	}

	for method := range adminRPCPermissions {
		if soOnly[method] {
			continue
		}
		t.Run(method, func(t *testing.T) {
			gate, _ := newTestGate()
			interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())

			granted := auth.WithIdentity(context.Background(), &auth.Identity{
				Subject: "someone", TenantID: "t1", Roles: []string{qrdbsdk.SystemRoleID("t1", qrdbsdk.RoleNameAdmin)},
			})
			ran := false
			_, err := interceptor(granted, nil, &grpc.UnaryServerInfo{FullMethod: method}, okHandler(&ran))
			require.NoError(t, err, "qrdb admin must reach %s", method)
			assert.True(t, ran)

			revoked := auth.WithIdentity(context.Background(), &auth.Identity{
				Subject: "someone", TenantID: "t1", Roles: nil,
			})
			ran = false
			_, err = interceptor(revoked, nil, &grpc.UnaryServerInfo{FullMethod: method}, okHandler(&ran))
			require.Error(t, err, "revoking the role must remove access to %s", method)
			assert.False(t, ran)
		})
	}
}

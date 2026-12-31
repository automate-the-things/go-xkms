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

package grpc

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbv1 "github.com/jeremyhahn/go-qrdb/sdk/go/proto/qrdb/v1"

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// keystoreServiceFullName is the proto full name of the service whose method
// options carry the unified server's permission annotations.
const keystoreServiceFullName = "xkms.v1.KeystoreService"

// goldenProtoPermissions expands the golden gate table onto proto RPC names.
// The table keys gates by the method that HOLDS the authorize call, which is
// the RPC name itself for every entry (go-xkms#1249 removed the last
// exception, the shared setUserEnabled helper, by giving EnableUser and
// DisableUser their own authorize call sites and their own qrdb-native
// permissions).
func goldenProtoPermissions(t *testing.T) map[string]string {
	t.Helper()
	expanded := make(map[string]string, len(goldenRPCPermissions))
	for method, perm := range goldenRPCPermissions {
		expanded[method] = perm
	}
	for method, perm := range interceptorOnlyRPCs {
		_, dup := goldenRPCPermissions[method]
		require.False(t, dup, "%s is both handler-gated and interceptor-only", method)
		expanded[method] = perm
	}
	return expanded
}

// TestInterceptorOnlyRPCs_EachHoldsItsOwnPermission pins the review finding on
// PR #3446: each interceptor-only RPC names its own xkms-owned keys:*
// permission (the pkg/xkms constant), shared with no other RPC and with no
// go-qrdb permission, so a role granted keys:create, keys:get, keys:verify,
// keys:derive or keys:delete reaches none of them, and granting one of them
// grants no key operation.
func TestInterceptorOnlyRPCs_EachHoldsItsOwnPermission(t *testing.T) {
	want := map[string]qrdbsdk.Permission{
		"Health":                   xkms.PermissionKeysHealth,
		"Algorithms":               xkms.PermissionKeysAlgorithms,
		"DeriveKeyECDHSecure":      xkms.PermissionKeysDeriveECDHSecure,
		"UseResidentKey":           xkms.PermissionKeysUseResident,
		"DestroyResidentKey":       xkms.PermissionKeysDestroyResident,
		"GenerateEphemeralECDH":    xkms.PermissionKeysGenerateEphemeralECDH,
		"BeginRegistration":        xkms.PermissionKeysWebAuthnBeginRegistration,
		"FinishRegistration":       xkms.PermissionKeysWebAuthnFinishRegistration,
		"BeginAuthentication":      xkms.PermissionKeysWebAuthnBeginAuthentication,
		"FinishAuthentication":     xkms.PermissionKeysWebAuthnFinishAuthentication,
		"GetInvite":                xkms.PermissionKeysInviteGet,
		"BeginInviteRegistration":  xkms.PermissionKeysInviteBeginRegistration,
		"FinishInviteRegistration": xkms.PermissionKeysInviteFinishRegistration,
		"ActivateInvitePIV":        xkms.PermissionKeysInviteActivatePIV,
	}
	require.Len(t, interceptorOnlyRPCs, len(want))

	qrdbOwned := make(map[qrdbsdk.Permission]bool)
	for _, p := range qrdbsdk.AllPermissions() {
		qrdbOwned[p] = true
	}
	annotated := make(map[string]string)
	methods := keystoreMethodDescriptors(t)
	for i := 0; i < methods.Len(); i++ {
		if perm, ok := methodPermissionOption(t, methods.Get(i)); ok {
			annotated[string(methods.Get(i).Name())] = perm
		}
	}

	seen := make(map[qrdbsdk.Permission]string, len(want))
	for method, perm := range want {
		assert.Equal(t, string(perm), interceptorOnlyRPCs[method], "%s: golden entry", method)
		assert.Equal(t, string(perm), annotated[method], "%s: proto option", method)
		assert.Equal(t, "keys", qrdbsdk.PermissionResource(perm), "%s: keys family", method)
		assert.False(t, qrdbOwned[perm], "%s: %s must not be a go-qrdb permission", method, perm)
		if other, dup := seen[perm]; dup {
			t.Errorf("%s and %s share %s", method, other, perm)
		}
		seen[perm] = method
		for other, otherPerm := range annotated {
			if other != method {
				assert.NotEqual(t, string(perm), otherPerm, "%s's permission is also held by %s", method, other)
			}
		}
	}
}

// keystoreMethodDescriptors returns every RPC method descriptor of the
// KeystoreService via the protobuf registry — the same reflection path the
// unified server's authorization interceptor resolves permissions through.
func keystoreMethodDescriptors(t *testing.T) protoreflect.MethodDescriptors {
	t.Helper()
	desc, err := protoregistry.GlobalFiles.FindDescriptorByName(keystoreServiceFullName)
	require.NoError(t, err, "KeystoreService must be resolvable via protoregistry")
	svc, ok := desc.(protoreflect.ServiceDescriptor)
	require.True(t, ok, "%s must be a service descriptor", keystoreServiceFullName)
	return svc.Methods()
}

// methodPermissionOption reads the qrdb.v1.permission method option, returning
// ("", false) when the RPC is unannotated.
func methodPermissionOption(t *testing.T, m protoreflect.MethodDescriptor) (string, bool) {
	t.Helper()
	opts, ok := m.Options().(*descriptorpb.MethodOptions)
	if !ok || opts == nil {
		return "", false
	}
	if !proto.HasExtension(opts, qrdbv1.E_Permission) {
		return "", false
	}
	perm, ok := proto.GetExtension(opts, qrdbv1.E_Permission).(string)
	require.True(t, ok, "method %s: qrdb.v1.permission must be a string option", m.Name())
	return perm, true
}

// TestRPCPermissions_ProtoOptionMatchesGoldenTable locks the proto
// option (qrdb.v1.permission) annotations to the golden in-handler gate table,
// in both directions:
//
//   - every golden gate's RPC carries the option with the SAME
//     resource:action value (the unified server's reflection interceptor
//     enforces exactly what the legacy in-handler gate enforces), and
//   - every annotated RPC has a golden entry (an annotation cannot appear or
//     drift without the wire contract recording it).
//
// This is the descriptor-side counterpart of
// TestRPCPermissions_MatchWireContract: that test pins the in-handler gates to
// the golden table; this one pins the proto annotations to the same table, so
// the two enforcement paths cannot diverge. On mismatch the failure names the
// method.
func TestRPCPermissions_ProtoOptionMatchesGoldenTable(t *testing.T) {
	golden := goldenProtoPermissions(t)
	methods := keystoreMethodDescriptors(t)

	annotated := make(map[string]string, methods.Len())
	for i := 0; i < methods.Len(); i++ {
		m := methods.Get(i)
		if perm, ok := methodPermissionOption(t, m); ok {
			annotated[string(m.Name())] = perm
		}
	}

	require.Len(t, annotated, len(golden),
		"annotated RPC count must match the golden gate table (an option was added or removed without updating the wire contract)")

	for method, want := range golden {
		got, ok := annotated[method]
		require.True(t, ok, "method %q has a golden gate but no option (qrdb.v1.permission) annotation", method)
		assert.Equal(t, want, got, "method %q: proto option diverges from the golden gate", method)
	}

	for method, got := range annotated {
		want, ok := golden[method]
		require.True(t, ok, "method %q carries option (qrdb.v1.permission) = %q without a golden gate entry", method, got)
		assert.Equal(t, want, got, "method %q", method)
	}
}

// TestRPCPermissions_NoRPCIsUnannotated pins the complement: every
// KeystoreService RPC carries the proto option. go-qrdb refuses to start a
// module that leaves an RPC unannotated and outside PublicGRPCMethods, and
// the keystore module lists no public RPC, so an RPC cannot join the
// ungated surface at all.
func TestRPCPermissions_NoRPCIsUnannotated(t *testing.T) {
	methods := keystoreMethodDescriptors(t)
	for i := 0; i < methods.Len(); i++ {
		m := methods.Get(i)
		_, hasOption := methodPermissionOption(t, m)
		assert.True(t, hasOption,
			"method %q has no option (qrdb.v1.permission); xkmsd would refuse to start", m.Name())
	}
}

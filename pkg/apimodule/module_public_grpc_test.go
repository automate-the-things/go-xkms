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

package apimodule

import (
	"fmt"
	"testing"

	qrdbv1 "github.com/jeremyhahn/go-qrdb/sdk/go/proto/qrdb/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestModule_PublicGRPCMethods_AdmitsUnannotatedLogin pins the rule the
// unified listener applies: a KeystoreService RPC with no
// (qrdb.v1.permission) option is default-denied by qrdb's reflection
// interceptor unless PublicGRPCMethods lists it. The passkey login RPCs are
// how an unauthenticated caller obtains a token, so each must be
// unannotated and listed, or login is unreachable over the listener.
func TestModule_PublicGRPCMethods_AdmitsUnannotatedLogin(t *testing.T) {
	m, err := NewModule(func() *xkms.XKMSService { return nil })
	require.NoError(t, err)
	public := map[string]bool{}
	for _, name := range m.PublicGRPCMethods() {
		public[name] = true
	}

	svc := xkmsv1.File_pkg_api_grpc_proto_xkmsv1_xkms_proto.Services().ByName("KeystoreService")
	require.NotNil(t, svc)
	for _, rpc := range []string{"BeginAuthentication", "FinishAuthentication"} {
		md := svc.Methods().ByName(protoreflect.Name(rpc))
		require.NotNil(t, md, rpc)
		perm, _ := proto.GetExtension(md.Options(), qrdbv1.E_Permission).(string)
		assert.Empty(t, perm, "%s carries a permission; drop it from PublicGRPCMethods", rpc)
		full := fmt.Sprintf("/%s/%s", svc.FullName(), rpc)
		assert.True(t, public[full], "%s is default-denied on the unified listener", full)
	}
}

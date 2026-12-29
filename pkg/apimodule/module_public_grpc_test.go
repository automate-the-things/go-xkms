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

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestModule_PublicGRPCMethods_EveryRPCCarriesAPermission pins the rule the
// unified listener applies: go-qrdb refuses to start a module whose RPC has
// no (qrdb.v1.permission) option and is not in PublicGRPCMethods, and the
// keystore plane lists none. So every KeystoreService RPC, the passkey login
// and invitation RPCs included, must carry a permission.
func TestModule_PublicGRPCMethods_EveryRPCCarriesAPermission(t *testing.T) {
	m, err := NewModule(func() *xkms.XKMSService { return nil })
	require.NoError(t, err)
	require.Empty(t, m.PublicGRPCMethods())

	svc := xkmsv1.File_pkg_api_grpc_proto_xkmsv1_xkms_proto.Services().ByName("KeystoreService")
	require.NotNil(t, svc)
	methods := svc.Methods()
	for i := 0; i < methods.Len(); i++ {
		md := methods.Get(i)
		perm, _ := proto.GetExtension(md.Options(), qrdbv1.E_Permission).(string)
		assert.NotEmpty(t, perm, "%s has no permission; go-qrdb refuses to start the module",
			fmt.Sprintf("/%s/%s", svc.FullName(), md.Name()))
	}
}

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

package xkms

import (
	"context"
	"reflect"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// sdkCeremonyUsers is a host's node user service, typed only through the
// SDK's ServiceModuleCeremonyUserService.
type sdkCeremonyUsers struct{}

var _ ServiceModuleCeremonyUserService = sdkCeremonyUsers{}

func (sdkCeremonyUsers) GetUser(context.Context, uint64) (*qrdbsdk.User, error) { return nil, nil }

func (sdkCeremonyUsers) GetUserByEmail(context.Context, string, string) (*qrdbsdk.User, error) {
	return nil, nil
}

func (sdkCeremonyUsers) GetUserByUsername(context.Context, string, string) (*qrdbsdk.User, error) {
	return nil, nil
}

func (sdkCeremonyUsers) UpdateUser(context.Context, *qrdbsdk.UpdateUserRequest) (*qrdbsdk.User, error) {
	return nil, nil
}

func (sdkCeremonyUsers) AddCertBinding(context.Context, uint64, string, int64) (*qrdbsdk.User, error) {
	return nil, nil
}

func sdkCeremonyUserService() ServiceModuleCeremonyUserService { return sdkCeremonyUsers{} }

// A host composing through the SDK alone enables tenant login on an
// authentication-enforcing embedded node by handing the module its node's
// user service (go-xkms#2319).
func TestServiceModule_CeremonyUserServiceThroughSDK(t *testing.T) {
	module, err := NewServiceModule(func() *pkgxkms.XKMSService { return nil },
		WithServiceModuleCeremonyUserService(sdkCeremonyUserService),
	)
	require.NoError(t, err)
	require.NotNil(t, module)

	field := reflect.ValueOf(module).Elem().FieldByName("ceremonyUserService")
	require.True(t, field.IsValid(), "module has no ceremony user service slot")
	require.False(t, field.IsNil(), "option did not set the ceremony user service")
	assert.Equal(t, reflect.ValueOf(sdkCeremonyUserService).Pointer(), field.Pointer(),
		"module uses a different ceremony user service callback")
}

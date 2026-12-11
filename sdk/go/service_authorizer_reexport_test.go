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

package xkms

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestReexport_NewServiceAuthorizer pins the service authorizer constructor,
// so xkey wires XKMSService.SetAuthorizer through sdk/go.
func TestReexport_NewServiceAuthorizer(t *testing.T) {
	require.Equal(t, reflect.ValueOf(auth.NewAuthorizer).Pointer(), reflect.ValueOf(NewServiceAuthorizer).Pointer())
	require.IsType(t, (*auth.Authorizer)(nil), NewServiceAuthorizer(nil))
}

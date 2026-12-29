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
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if reflect.ValueOf(NewService).Pointer() != reflect.ValueOf(grpc.NewService).Pointer() {
		t.Error("NewService is not pkg/api/grpc.NewService")
	}
	if reflect.ValueOf(TenantStreamInterceptor).Pointer() != reflect.ValueOf(grpc.TenantStreamInterceptor).Pointer() {
		t.Error("TenantStreamInterceptor is not pkg/api/grpc.TenantStreamInterceptor")
	}
	if reflect.ValueOf(TenantUnaryInterceptor).Pointer() != reflect.ValueOf(grpc.TenantUnaryInterceptor).Pointer() {
		t.Error("TenantUnaryInterceptor is not pkg/api/grpc.TenantUnaryInterceptor")
	}
	if reflect.ValueOf(WithLocalTrust).Pointer() != reflect.ValueOf(grpc.WithLocalTrust).Pointer() {
		t.Error("WithLocalTrust is not pkg/api/grpc.WithLocalTrust")
	}
}

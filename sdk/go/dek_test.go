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

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// TestDEKReexportsAreGoQRDBTypes pins that the sdk/go DEK names are aliases
// of go-qrdb's DEKClient surface, so a go-qrdb client satisfies them as is.
func TestDEKReexportsAreGoQRDBTypes(t *testing.T) {
	cases := []struct {
		name string
		got  reflect.Type
		want reflect.Type
	}{
		{"DEKClient", reflect.TypeOf((*DEKClient)(nil)).Elem(), reflect.TypeOf((*qrdbtransport.DEKClient)(nil)).Elem()},
		{"DEKRequest", reflect.TypeOf(DEKRequest{}), reflect.TypeOf(qrdbtransport.TenantDEKRequest{})},
		{"DEKRetireRequest", reflect.TypeOf(DEKRetireRequest{}), reflect.TypeOf(qrdbtransport.TenantDEKRetireRequest{})},
		{"DEKEncryptRequest", reflect.TypeOf(DEKEncryptRequest{}), reflect.TypeOf(qrdbtransport.TenantDEKEncryptRequest{})},
		{"DEKEncryptResponse", reflect.TypeOf(DEKEncryptResponse{}), reflect.TypeOf(qrdbtransport.TenantDEKEncryptResponse{})},
		{"DEKDecryptRequest", reflect.TypeOf(DEKDecryptRequest{}), reflect.TypeOf(qrdbtransport.TenantDEKDecryptRequest{})},
		{"DEKDecryptResponse", reflect.TypeOf(DEKDecryptResponse{}), reflect.TypeOf(qrdbtransport.TenantDEKDecryptResponse{})},
		{"DEKRewrapRequest", reflect.TypeOf(DEKRewrapRequest{}), reflect.TypeOf(qrdbtransport.TenantDEKRewrapRequest{})},
		{"DEKRewrapResponse", reflect.TypeOf(DEKRewrapResponse{}), reflect.TypeOf(qrdbtransport.TenantDEKRewrapResponse{})},
		{"DEKStatusResponse", reflect.TypeOf(DEKStatusResponse{}), reflect.TypeOf(qrdbtransport.TenantDEKStatusResponse{})},
		{"DEKVersion", reflect.TypeOf(DEKVersion{}), reflect.TypeOf(qrdbtransport.TenantDEKVersion{})},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s = %v, want alias of %v", tc.name, tc.got, tc.want)
		}
	}
}

// TestDEKClientAcceptsGoQRDBClient pins that a go-qrdb DEKClient value is
// usable where the sdk/go DEKClient is expected, with no adapter.
func TestDEKClientAcceptsGoQRDBClient(t *testing.T) {
	var qc qrdbtransport.DEKClient
	var c DEKClient = qc
	if c != nil {
		t.Fatalf("nil go-qrdb DEKClient converted to non-nil %T", c)
	}
}

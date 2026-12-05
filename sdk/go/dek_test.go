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
	c := DEKClient(qc)
	if c != nil {
		t.Fatalf("nil go-qrdb DEKClient converted to non-nil %T", c)
	}
}

// TestDEKRequestsAreTenantScoped pins that every keyring request names its
// tenant through an optional tenant_id field (empty = caller's own tenant).
func TestDEKRequestsAreTenantScoped(t *testing.T) {
	for _, typ := range []reflect.Type{
		reflect.TypeOf(DEKRequest{}),
		reflect.TypeOf(DEKRetireRequest{}),
		reflect.TypeOf(DEKEncryptRequest{}),
		reflect.TypeOf(DEKDecryptRequest{}),
		reflect.TypeOf(DEKRewrapRequest{}),
	} {
		f, ok := typ.FieldByName("TenantID")
		if !ok {
			t.Errorf("%v has no TenantID field", typ)
			continue
		}
		if f.Type.Kind() != reflect.String {
			t.Errorf("%v.TenantID is %v, want string", typ, f.Type)
		}
		if got := f.Tag.Get("json"); got != "tenant_id,omitempty" {
			t.Errorf("%v.TenantID json tag = %q, want %q", typ, got, "tenant_id,omitempty")
		}
	}
}

// TestDEKMetadataCarriesNoKeyMaterial pins that keyring status and version
// metadata hold no byte fields, so no key can leave the server through them.
func TestDEKMetadataCarriesNoKeyMaterial(t *testing.T) {
	for _, typ := range []reflect.Type{
		reflect.TypeOf(DEKStatusResponse{}),
		reflect.TypeOf(DEKVersion{}),
	} {
		for i := 0; i < typ.NumField(); i++ {
			if f := typ.Field(i); containsBytes(f.Type, map[reflect.Type]bool{}) {
				t.Errorf("%v.%s (%v) can carry raw bytes", typ, f.Name, f.Type)
			}
		}
	}
}

// TestDEKRewrapReturnsNoPlaintext pins that a rewrap response carries only
// ciphertext and versions.
func TestDEKRewrapReturnsNoPlaintext(t *testing.T) {
	typ := reflect.TypeOf(DEKRewrapResponse{})
	want := map[string]bool{"Ciphertext": true, "FromVersion": true, "ToVersion": true}
	for i := 0; i < typ.NumField(); i++ {
		if name := typ.Field(i).Name; !want[name] {
			t.Errorf("DEKRewrapResponse has unexpected field %s", name)
		}
	}
}

// containsBytes reports whether t is, or transitively holds, a byte slice or array.
func containsBytes(t reflect.Type, seen map[reflect.Type]bool) bool {
	if seen[t] {
		return false
	}
	seen[t] = true
	switch t.Kind() {
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return true
		}
		return containsBytes(t.Elem(), seen)
	case reflect.Pointer:
		return containsBytes(t.Elem(), seen)
	case reflect.Map:
		return containsBytes(t.Key(), seen) || containsBytes(t.Elem(), seen)
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if t.Field(i).IsExported() && containsBytes(t.Field(i).Type, seen) {
				return true
			}
		}
	}
	return false
}

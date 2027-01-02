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
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// exportedPackages adds to pkgs the package of every named type reachable
// from t through its exported fields, methods and element types.
func exportedPackages(t reflect.Type, seen map[reflect.Type]bool, pkgs map[string]bool) {
	if seen[t] {
		return
	}
	seen[t] = true
	if t.PkgPath() != "" {
		pkgs[t.PkgPath()] = true
	}
	for i := range t.NumMethod() {
		exportedPackages(t.Method(i).Type, seen, pkgs)
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Chan:
		exportedPackages(t.Elem(), seen, pkgs)
	case reflect.Map:
		exportedPackages(t.Key(), seen, pkgs)
		exportedPackages(t.Elem(), seen, pkgs)
	case reflect.Struct:
		for i := range t.NumField() {
			if f := t.Field(i); f.IsExported() {
				exportedPackages(f.Type, seen, pkgs)
			}
		}
	case reflect.Func:
		for i := range t.NumIn() {
			exportedPackages(t.In(i), seen, pkgs)
		}
		for i := range t.NumOut() {
			exportedPackages(t.Out(i), seen, pkgs)
		}
	}
}

// TestCredentialSourceExports_NoProviderSDKType pins that a consumer of the
// credential source needs no provider SDK: every type its exported surface
// reaches is the standard library's or go-xkms's own.
func TestCredentialSourceExports_NoProviderSDKType(t *testing.T) {
	pkgs := make(map[string]bool)
	seen := make(map[reflect.Type]bool)
	for _, exported := range []reflect.Type{
		reflect.TypeFor[CredentialSource](),
		reflect.TypeFor[*CloudCredential](),
		reflect.TypeFor[CloudProvider](),
		reflect.TypeFor[*CloudAuthError](),
		reflect.TypeOf(NewFederationCredentialSource),
	} {
		exportedPackages(exported, seen, pkgs)
	}

	for pkg := range pkgs {
		host, _, _ := strings.Cut(pkg, "/")
		if strings.Contains(host, ".") && !strings.HasPrefix(pkg, "github.com/jeremyhahn/go-xkms/") {
			t.Errorf("the credential source exports a type of %s", pkg)
		}
	}
	// The walk reached a method's parameters and a struct's fields.
	for _, pkg := range []string{"context", "time", "github.com/jeremyhahn/go-xkms/pkg/types"} {
		if !pkgs[pkg] {
			t.Errorf("the walk did not reach package %s: %v", pkg, pkgs)
		}
	}
}

func TestCloudAuthError_ThroughTheSDK(t *testing.T) {
	var err error = &CloudAuthError{Provider: "aws", Account: "prod"}
	if !errors.Is(err, ErrCloudAuthentication) {
		t.Errorf("%v does not match ErrCloudAuthentication", err)
	}
	if errors.Is(err, ErrNoCredentialSource) {
		t.Errorf("%v matches ErrNoCredentialSource", err)
	}
}

// cloudResponseError is a provider error that exports what it was sent.
type cloudResponseError struct{ Body string }

func (e *cloudResponseError) Error() string { return "refused: " + e.Body }

func TestCloudAuthError_JSONLeavesCauseOut(t *testing.T) {
	err := &CloudAuthError{Provider: "aws", Account: "prod", Err: &cloudResponseError{Body: "hunter2"}}
	encoded, jsonErr := json.Marshal(err)
	if jsonErr != nil {
		t.Fatal(jsonErr)
	}
	if out := string(encoded); strings.Contains(out, "hunter2") || !strings.Contains(out, `"prod"`) {
		t.Errorf("JSON = %s, want the account without the cause", out)
	}
	var cause *cloudResponseError
	if !errors.As(err, &cause) || cause.Body != "hunter2" {
		t.Errorf("errors.As found %+v, want the cause", cause)
	}
}

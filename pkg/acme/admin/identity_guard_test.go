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

package admin

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// adminIdentityOpenMethods lists the admin service methods that serve a
// request with no caller identity on purpose. Every other method of the
// TenantAwareService interface refuses such a request with
// auth.ErrUnauthenticated before it reads its request or any dependency.
var adminIdentityOpenMethods = map[string]string{}

// callAdminWithoutIdentity calls method name on recv with an identity-free
// context and zero-valued arguments (a pointer argument gets a pointer to a
// zero value). A panic is reported as an error: a guarded method returns
// before it touches anything.
func callAdminWithoutIdentity(recv reflect.Value, name string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panicked: %v", r)
		}
	}()
	fn := recv.MethodByName(name)
	ft := fn.Type()
	args := []reflect.Value{reflect.ValueOf(context.Background())}
	for i := 1; i < ft.NumIn(); i++ {
		in := ft.In(i)
		switch {
		case ft.IsVariadic() && i == ft.NumIn()-1:
			args = append(args, reflect.Zero(in))
		case in.Kind() == reflect.Pointer:
			args = append(args, reflect.New(in.Elem()))
		default:
			args = append(args, reflect.Zero(in))
		}
	}
	var outs []reflect.Value
	if ft.IsVariadic() {
		outs = fn.CallSlice(args)
	} else {
		outs = fn.Call(args)
	}
	last := outs[len(outs)-1]
	if last.IsNil() {
		return nil
	}
	return last.Interface().(error)
}

// TestIdentityGuard_EveryAdminServiceMethod walks every method of the
// TenantAwareService interface (the ACME admin service and its tenant
// service) and requires each one not in adminIdentityOpenMethods to refuse a
// context with no identity first. The service carries no dependency: a
// method that reads its CA, storage, tenant DAO, go-qrdb client or logger
// before its guard answers otherwise or panics, and fails. A new method that
// is neither guarded nor listed fails here.
func TestIdentityGuard_EveryAdminServiceMethod(t *testing.T) {
	ctxType := reflect.TypeOf((*context.Context)(nil)).Elem()
	iface := reflect.TypeOf((*TenantAwareService)(nil)).Elem()
	recv := reflect.ValueOf(&TenantAwareAdminService{AdminService: &AdminService{}})
	seen := map[string]bool{}
	for i := 0; i < iface.NumMethod(); i++ {
		m := iface.Method(i)
		seen[m.Name] = true
		if m.Type.NumIn() == 0 || m.Type.In(0) != ctxType {
			t.Errorf("%s takes no context: it cannot check its caller", m.Name)
			continue
		}
		if _, ok := adminIdentityOpenMethods[m.Name]; ok {
			continue
		}
		err := callAdminWithoutIdentity(recv, m.Name)
		if !errors.Is(err, auth.ErrUnauthenticated) {
			t.Errorf("%s served a request with no identity: err = %v", m.Name, err)
		}
	}
	for name := range adminIdentityOpenMethods {
		if !seen[name] {
			t.Errorf("allowlist names %s, which is not a service method", name)
		}
	}
}

// TestTenantIAM_AnotherTenantRefused proves every tenant role and user method
// refuses a tenant-scoped caller naming another tenant, and that the refusal
// is go-qrdb's own: go-xkms makes no tenant decision there.
func TestTenantIAM_AnotherTenantRefused(t *testing.T) {
	ctx := callerCtx(boundTenantA)
	svc := reflect.ValueOf(newBindingFixture(t).svc)
	for _, name := range []string{
		"CreateTenantRole", "GetTenantRole", "ListTenantRoles", "UpdateTenantRole", "DeleteTenantRole",
		"CreateTenantUser", "GetTenantUser", "ListTenantUsers", "UpdateTenantUser", "DeleteTenantUser",
	} {
		fn := svc.MethodByName(name)
		ft := fn.Type()
		args := []reflect.Value{reflect.ValueOf(ctx), reflect.ValueOf(boundTenantB)}
		for i := 2; i < ft.NumIn(); i++ {
			if ft.In(i).Kind() == reflect.Pointer {
				args = append(args, reflect.New(ft.In(i).Elem()))
			} else {
				// A role or user ID. It parses as either, so the call
				// reaches go-qrdb.
				args = append(args, reflect.ValueOf("1"))
			}
		}
		outs := fn.Call(args)
		err, _ := outs[len(outs)-1].Interface().(error)
		var denied *qrdbsdk.PermissionDeniedError
		if !errors.As(err, &denied) {
			t.Errorf("%s served tenant-b to a tenant-a caller: err = %v", name, err)
		}
	}
}

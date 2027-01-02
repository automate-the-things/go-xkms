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

package embedded

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

var (
	ctxType = reflect.TypeOf((*context.Context)(nil)).Elem()
	errType = reflect.TypeOf((*error)(nil)).Elem()
)

// transportCallMethods lists the exported methods of *Transport that take a
// context first and return an error last: every call that reaches the
// service on a caller's behalf.
func transportCallMethods() []reflect.Method {
	typ := reflect.TypeOf(&Transport{})
	var out []reflect.Method
	for i := 0; i < typ.NumMethod(); i++ {
		m := typ.Method(i)
		ft := m.Type
		if ft.NumIn() < 2 || ft.In(1) != ctxType || ft.NumOut() == 0 || ft.Out(ft.NumOut()-1) != errType {
			continue
		}
		out = append(out, m)
	}
	return out
}

// callUnauthenticated calls m on tr with context.Background() and zero
// arguments and reports whether the service refused it as unauthenticated.
// A panic past the service's identity check means the call carried an
// identity, so it counts as not refused.
func callUnauthenticated(tr *Transport, m reflect.Method) (refused bool, desc string) {
	ft := m.Type
	args := []reflect.Value{reflect.ValueOf(tr), reflect.ValueOf(context.Background())}
	for i := 2; i < ft.NumIn(); i++ {
		in := ft.In(i)
		if ft.IsVariadic() && i == ft.NumIn()-1 {
			break
		}
		if in.Kind() == reflect.Pointer {
			args = append(args, reflect.New(in.Elem()))
			continue
		}
		args = append(args, reflect.Zero(in))
	}
	var out []reflect.Value
	func() {
		defer func() {
			if r := recover(); r != nil {
				desc = fmt.Sprintf("panic: %v", r)
			}
		}()
		out = m.Func.Call(args)
	}()
	if out == nil {
		return false, desc
	}
	errVal := out[len(out)-1]
	if errVal.IsNil() {
		return false, "nil error"
	}
	err, _ := errVal.Interface().(error)
	return errors.Is(err, auth.ErrUnauthenticated), err.Error()
}

// TestCallContext_EveryMethodCarriesTheCaller proves every transport method
// hands the service the transport's caller: a transport with a default caller
// over a service that checks identity first has no method the service
// refuses as unauthenticated, while the same calls over a transport built
// with New are refused.
func TestCallContext_EveryMethodCarriesTheCaller(t *testing.T) {
	caller := &auth.Identity{Subject: "embedded-host", TenantID: qrdbsdk.SystemTenantID}
	withCaller, err := newWithCaller(&xkms.XKMSService{}, caller)
	require.NoError(t, err)
	without, err := New(&xkms.XKMSService{})
	require.NoError(t, err)

	methods := transportCallMethods()
	require.NotEmpty(t, methods)

	var dropped []string
	refusedWithout := 0
	for _, m := range methods {
		if refused, desc := callUnauthenticated(withCaller, m); refused {
			dropped = append(dropped, m.Name+": "+desc)
		}
		if refused, _ := callUnauthenticated(without, m); refused {
			refusedWithout++
		}
	}
	sort.Strings(dropped)
	require.Empty(t, dropped, "methods that reach the service without the transport's caller")
	require.NotZero(t, refusedWithout, "a transport with no caller must be refused by the service")
}

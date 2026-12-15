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

package auth

import (
	"reflect"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	qrdbembedded "github.com/jeremyhahn/go-qrdb/sdk/go/transport/embedded"
)

// CallerScopedLister is implemented by an RBAC client that wraps another and
// declares whether its ListOwnPermissions answers for the identity bound on
// the request context. A wrapper reports IsCallerScoped of the client it
// wraps.
type CallerScopedLister interface {
	CallerScopedListing() bool
}

// embeddedTransportPkg is the package of go-qrdb's in-process transport. Its
// RBAC client type is unexported, so it is recognised by package.
var embeddedTransportPkg = reflect.TypeOf(qrdbembedded.Transport{}).PkgPath()

// IsCallerScoped reports whether rbac's ListOwnPermissions answers for the
// identity bound on the request context: go-qrdb's embedded RBAC client,
// which reads the caller from the context, or a CallerScopedLister that
// declares so. Every go-qrdb network transport answers for the connection's
// authenticated principal instead, and anything unrecognised is refused.
func IsCallerScoped(rbac qrdbtransport.RBACClient) bool {
	if rbac == nil {
		return false
	}
	if c, ok := rbac.(CallerScopedLister); ok {
		return c.CallerScopedListing()
	}
	t := reflect.TypeOf(rbac)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.PkgPath() == embeddedTransportPkg
}

// rbacClientType names rbac's dynamic type for NotCallerScopedError.
func rbacClientType(rbac qrdbtransport.RBACClient) string {
	if rbac == nil {
		return "<nil>"
	}
	return reflect.TypeOf(rbac).String()
}

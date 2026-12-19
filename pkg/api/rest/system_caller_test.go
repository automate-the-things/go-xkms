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

package rest

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// systemCallerCtx returns a context carrying an explicit system-tenant
// identity. The service refuses a context with no identity (#2664), so a
// test that calls it as the platform binds one, as an authenticated
// transport does.
func systemCallerCtx() context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "system@test", TenantID: qrdbsdk.SystemTenantID,
	})
}

// systemCallerRequest returns an httptest request whose context carries the
// system-tenant identity of systemCallerCtx, as the authentication
// middleware binds for a platform caller; a handler test that calls the
// service as the platform builds its request with it.
func systemCallerRequest(method, target string, body io.Reader) *http.Request {
	return httptest.NewRequest(method, target, body).WithContext(systemCallerCtx())
}

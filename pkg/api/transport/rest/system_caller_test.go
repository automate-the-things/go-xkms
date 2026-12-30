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
	"net/http"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// bindSystemCaller binds an explicit system-tenant identity on every
// request, as the server's authentication middleware does for a platform
// caller. The service refuses a context with no identity (#2664), so a test
// server that mounts the handlers without that middleware binds one here.
func bindSystemCaller(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := auth.WithIdentity(r.Context(), &auth.Identity{
			Subject: "system@test", TenantID: qrdbsdk.SystemTenantID,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

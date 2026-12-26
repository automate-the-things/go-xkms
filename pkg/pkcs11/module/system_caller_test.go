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

package module_test

import (
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// systemCaller returns an explicit system-tenant identity. The service
// refuses a context with no identity (#2664), so a test fixture that reaches
// an in-process service as the platform names this identity on its embedded
// transport (embedded.NewAs), as a host that owns the service does.
func systemCaller() *auth.Identity {
	return &auth.Identity{Subject: "system@test", TenantID: qrdbsdk.SystemTenantID}
}

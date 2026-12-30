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
	"github.com/jeremyhahn/go-xkms/internal/platformcaller"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// systemCaller returns an explicit system-tenant identity. The service
// refuses a context with no identity (#2664), so a test fixture that reaches
// an in-process service as the platform binds this identity on the call's
// context, or opens its client with internal/platformcaller under the same
// subject, as a host that owns the service does.
func systemCaller() *auth.Identity {
	return platformcaller.Identity("system@test")
}

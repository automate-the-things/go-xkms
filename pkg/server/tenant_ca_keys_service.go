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

package server

import (
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
)

// TenantCAKeys returns the server's one tenant CA key service: tenant root and
// intermediate CA keys and certificates, held in the server's default backend
// and addressed by tenant and CA identifier. It is built on the first call and
// the same instance is returned on every call, so ACME, the tenant admin
// service and XKMSService sign with the same keys. The backend is resolved on
// each use, so the service may be built before the backends are loaded.
func (s *Server) TenantCAKeys() *backendkms.Service {
	s.caKeyServiceOnce.Do(func() {
		s.caKeyService = backendkms.New(s.tenantCAKeyBackend)
	})
	return s.caKeyService
}

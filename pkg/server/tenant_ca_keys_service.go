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
	"context"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TenantCAKeys returns the server's one tenant CA key service: tenant root and
// intermediate CA keys and certificates, held in the server's default backend
// and addressed by tenant and CA identifier. It is built on the first call and
// the same instance is returned on every call, so ACME, the tenant admin
// service and XKMSService sign with the same keys. The backend is resolved on
// each use, so the service may be built before the backends are loaded.
func (s *Server) TenantCAKeys() *backendkms.Service {
	s.caKeyServiceOnce.Do(func() {
		s.caKeyService = backendkms.New(func() (xkms.Backend, error) {
			name, b, err := s.namedTenantCAKeyBackend()
			if err != nil {
				return nil, err
			}
			return namedKeyBackend{Backend: b, name: name, server: s}, nil
		})
	})
	return s.caKeyService
}

// namedKeyBackend is a key backend with the name it is configured under, by
// which the key service tells one backend from another of the same type.
type namedKeyBackend struct {
	xkms.Backend
	name   string
	server *Server
}

// NamedKeyBackend returns the backend and its name to the key service.
func (b namedKeyBackend) NamedKeyBackend() (string, xkms.Backend) { return b.name, b.Backend }

// KeyOwner names this server among those that share its tenant records, for the
// key service to tell on which of them a key is held: by its cluster node ID,
// which no other member has and which stays the same, or as the only one. It is
// empty when the records are in a remote datastore, where other servers may
// share them and nothing tells one from the other.
func (b namedKeyBackend) KeyOwner() string {
	switch cfg := b.server.config; {
	case cfg == nil || !strings.EqualFold(cfg.Datastore.Mode, "standalone"):
		return ""
	case cfg.Cluster.Enabled:
		return "node-" + strconv.FormatUint(cfg.Cluster.NodeID, 10)
	}
	return "standalone"
}

// TenantTPM returns the TPM that makes the keys of tenantID, for the key service
// to ask what keys it makes: the tenant's virtual TPM where it has one, else the
// one the backend uses. It makes no scope for a tenant that has none yet, whose
// first key does. The returned function closes the TPM. Without a TPM policy
// service it returns nil: tenants have no TPM of their own.
func (b namedKeyBackend) TenantTPM(ctx context.Context, tenantID string) (pkgtpm2.TrustedPlatformModule, func() error, error) {
	policies := b.server.TPMPolicyService()
	if policies == nil {
		return nil, nil, nil
	}
	mode, err := policies.Mode(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	switch mode {
	case tpmpolicy.ModeNone:
		return nil, nil, tpmpolicy.ErrTPMModeNone
	case tpmpolicy.ModeVTPM:
		// Only a scope that is there has this mode: it is opened, not made.
	default:
		host, ok := b.KeyProvider().(interface {
			TPM() pkgtpm2.TrustedPlatformModule
		})
		if !ok || host.TPM() == nil {
			return nil, nil, nil
		}
		return host.TPM(), func() error { return nil }, nil
	}
	scope, err := policies.ScopeTPM(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	return scope.TPM, scope.Close, nil
}

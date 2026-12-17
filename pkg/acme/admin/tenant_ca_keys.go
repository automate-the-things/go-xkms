// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package admin

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
)

// ErrTenantCAKeysNotConfigured is returned when a tenant CA would be made or
// loaded without a tenant CA key service: a tenant CA key is never made in
// process memory.
var ErrTenantCAKeysNotConfigured = errors.New("admin: no tenant CA key service is configured")

// SetTenantCAKeys sets the key service that holds tenant CA keys and
// certificates. xkmsd passes the instance the server builds, the same one
// the ACME handlers and XKMSService use.
func (s *TenantAwareAdminService) SetTenantCAKeys(keys kms.TenantCAKeys) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.caKeys = keys
}

func (s *TenantAwareAdminService) tenantCAKeys() kms.TenantCAKeys {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.caKeys
}

// createCAKey generates a tenant CA's key in the key service's backend.
func (s *TenantAwareAdminService) createCAKey(ctx context.Context, tenantID, caID string, algo x509.PublicKeyAlgorithm) (crypto.Signer, error) {
	keys := s.tenantCAKeys()
	if keys == nil {
		return nil, ErrTenantCAKeysNotConfigured
	}
	signer, err := keys.CreateCAKey(ctx, tenantID, caID, algo)
	if err != nil {
		return nil, fmt.Errorf("admin: create tenant %s CA %s key: %w", tenantID, caID, err)
	}
	return signer, nil
}

// discardCAKey removes the key and certificate of a CA whose creation
// failed, so no unusable key is left behind in the backend.
func (s *TenantAwareAdminService) discardCAKey(ctx context.Context, tenantID, caID string) {
	keys := s.tenantCAKeys()
	if keys == nil {
		return
	}
	if err := keys.DeleteCA(ctx, tenantID, caID); err != nil {
		s.logger.Error("failed to discard the key of a refused tenant CA",
			slog.String("tenant_id", tenantID),
			slog.String("ca_id", caID),
			slog.String("error", err.Error()))
	}
}

// loadTenantCAs loads a tenant's CAs into the cache from the tenant record
// and the key service when the cache does not hold them yet, as after a
// restart. A CA the tenant record names whose key or certificate cannot be
// read is an error, never a silent fallback to another CA.
func (s *TenantAwareAdminService) loadTenantCAs(ctx context.Context, tenantID string) error {
	s.mu.RLock()
	_, cached := s.tenantCAs[tenantID]
	keys := s.caKeys
	s.mu.RUnlock()
	if cached || keys == nil || s.tenantDAO == nil {
		return nil
	}
	tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	if err != nil || tenant == nil {
		// A tenant without a local record has no CAs to load.
		s.logger.Debug("no tenant record to load CAs from",
			slog.String("tenant_id", tenantID),
			slog.Any("error", err))
		return nil
	}
	if tenant.RootCA == nil && len(tenant.IntermediateCAs) == 0 {
		return nil
	}

	entry := &tenantCAEntry{intermediateCAs: make(map[string]*tenantIntermediateCAEntry)}
	if tenant.RootCA != nil {
		cert, err := keys.CACertificate(ctx, tenantID, kms.TenantRootCAID)
		if err != nil {
			return fmt.Errorf("admin: load tenant %s root CA certificate: %w", tenantID, err)
		}
		signer, err := keys.CASigner(ctx, tenantID, kms.TenantRootCAID)
		if err != nil {
			return fmt.Errorf("admin: load tenant %s root CA key: %w", tenantID, err)
		}
		entry.rootCA, entry.rootSigner = cert, signer
	}
	for _, ica := range tenant.IntermediateCAs {
		if ica == nil || ica.ID == "" {
			continue
		}
		cert, err := keys.CACertificate(ctx, tenantID, ica.ID)
		if err != nil {
			return fmt.Errorf("admin: load tenant %s CA %s certificate: %w", tenantID, ica.ID, err)
		}
		loaded := &tenantIntermediateCAEntry{cert: cert}
		if ica.Status == entities.CAStatusActive {
			signer, err := keys.CASigner(ctx, tenantID, ica.ID)
			if err != nil {
				return fmt.Errorf("admin: load tenant %s CA %s key: %w", tenantID, ica.ID, err)
			}
			loaded.signer = signer
		}
		entry.intermediateCAs[ica.ID] = loaded
	}
	if _, ok := entry.intermediateCAs[tenant.DefaultIntermediateCAID]; ok {
		entry.defaultIntCA = tenant.DefaultIntermediateCAID
	}

	s.mu.Lock()
	if _, raced := s.tenantCAs[tenantID]; !raced {
		s.tenantCAs[tenantID] = entry
	}
	s.mu.Unlock()
	return nil
}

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
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
)

// ErrTenantCAKeysNotConfigured is returned when a tenant CA would be made or
// loaded without a tenant CA key service: a tenant CA key is never made in
// process memory.
var ErrTenantCAKeysNotConfigured = errors.New("admin: no tenant CA key service is configured")

// ErrTenantCAKeyMissing is returned when a tenant's record names a CA whose
// key or certificate is not in the key service, as for a CA made before
// tenant CA keys lived in a backend, and no other tenant CA can sign. The
// tenant never falls back to the global CA: the CA is created again.
var ErrTenantCAKeyMissing = errors.New("admin: the tenant's CA key is not in the key service; create the CA again")

// isMissingCAKey reports whether err says a tenant CA key or certificate is
// absent from the key service, as opposed to the service failing to read it.
func isMissingCAKey(err error) bool {
	return errors.Is(err, kms.ErrKeyNotFound) || errors.Is(err, kms.ErrNotFound)
}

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
	signer, err := keys.CreateCAKey(ctx, tenantID, caID, algo.String(), nil)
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
	// A cancelled request still discards the key it made.
	if err := keys.DeleteCA(context.WithoutCancel(ctx), tenantID, caID); err != nil {
		s.logger.Error("failed to discard the key of a refused tenant CA",
			slog.String("tenant_id", tenantID),
			slog.String("ca_id", caID),
			slog.String("error", err.Error()))
	}
}

// tenantCAKeyInventory names every CA of tenantID whose key the backend may
// hold: the root, each intermediate its record or the cache names, and its
// inspection authority. It is read before the tenant's deletion, while its
// record still exists. A record that cannot be read is an error: it may name
// CAs that nothing else does.
func (s *TenantAwareAdminService) tenantCAKeyInventory(ctx context.Context, tenantID string) ([]string, error) {
	caIDs := map[string]struct{}{kms.TenantRootCAID: {}}
	s.mu.RLock()
	if entry, ok := s.tenantCAs[tenantID]; ok {
		for id := range entry.intermediateCAs {
			caIDs[id] = struct{}{}
		}
		for id := range entry.missingCAs {
			caIDs[id] = struct{}{}
		}
	}
	s.mu.RUnlock()
	if s.tenantDAO != nil {
		tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
		switch {
		case err != nil && !isNotFoundError(err):
			return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to read the tenant record for its CA keys: %s", err)
		case tenant != nil:
			for _, ica := range tenant.IntermediateCAs {
				if ica != nil && ica.ID != "" {
					caIDs[ica.ID] = struct{}{}
				}
			}
			if ica := tenant.InspectionCA; ica != nil && ica.ID != "" {
				caIDs[ica.ID] = struct{}{}
			}
		}
	}
	ids := make([]string, 0, len(caIDs))
	for id := range caIDs {
		ids = append(ids, id)
	}
	return ids, nil
}

// releaseTenantCAKeys removes the key and certificate of each CA in caIDs,
// the inventory of a tenant whose deletion has committed. A tenant made
// again under the same ID starts with no CA key. Best-effort, as the tenant
// release is: a failure is logged.
func (s *TenantAwareAdminService) releaseTenantCAKeys(ctx context.Context, tenantID string, caIDs []string) {
	keys := s.tenantCAKeys()
	if keys == nil {
		return
	}
	for _, id := range caIDs {
		if err := keys.DeleteCA(ctx, tenantID, id); err != nil {
			s.logger.Error("failed to delete the key of a deleted tenant's CA",
				slog.String("tenant_id", tenantID),
				slog.String("ca_id", id),
				slog.String("error", err.Error()))
		}
	}
}

// loadTenantCAs loads a tenant's CAs into the cache from the tenant record
// and the key service when the cache does not hold them yet, as after a
// restart. A CA the record names whose key or certificate the key service
// does not hold (a CA made before tenant CA keys lived in a backend) is
// skipped with a warning and marked missing, so it can be created again;
// GetTenantSigningCA refuses rather than fall back to the global CA while
// no other tenant CA can sign. Any other read failure is an error.
func (s *TenantAwareAdminService) loadTenantCAs(ctx context.Context, tenantID string) error {
	s.mu.RLock()
	_, cached := s.tenantCAs[tenantID]
	keys := s.caKeys
	s.mu.RUnlock()
	if cached || keys == nil || s.tenantDAO == nil {
		return nil
	}
	tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	if err != nil && !isNotFoundError(err) {
		// The record may name CAs of the tenant's own: without it the
		// tenant must not fall back to the global CA.
		return fmt.Errorf("read tenant %s record: %w", tenantID, err)
	}
	if tenant == nil {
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
	missing := func(caID string, err error) {
		s.logger.Warn("tenant CA has no key in the key service; it cannot sign until it is created again",
			slog.String("tenant_id", tenantID),
			slog.String("ca_id", caID),
			slog.String("error", err.Error()))
		entry.markMissing(caID)
	}
	if tenant.RootCA != nil {
		cert, signer, err := loadCA(ctx, keys, tenantID, kms.TenantRootCAID, true)
		switch {
		case isMissingCAKey(err):
			missing(kms.TenantRootCAID, err)
		case err != nil:
			return err
		default:
			entry.rootCA, entry.rootSigner = cert, signer
		}
	}
	for _, ica := range tenant.IntermediateCAs {
		if ica == nil || ica.ID == "" {
			continue
		}
		// A Kubernetes CA signs for its cluster only: it never joins the
		// CAs the tenant's other certificates are issued from.
		if entities.IsKubernetesCAPurpose(ica.Purpose) {
			continue
		}
		cert, signer, err := loadCA(ctx, keys, tenantID, ica.ID, ica.Status == entities.CAStatusActive)
		switch {
		case isMissingCAKey(err):
			missing(ica.ID, err)
		case err != nil:
			return err
		default:
			entry.intermediateCAs[ica.ID] = &tenantIntermediateCAEntry{cert: cert, signer: signer}
		}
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

// loadCA reads a tenant CA's certificate and, when withSigner, its signer.
func loadCA(ctx context.Context, keys kms.TenantCAKeys, tenantID, caID string, withSigner bool) (*x509.Certificate, crypto.Signer, error) {
	cert, err := keys.CACertificate(ctx, tenantID, caID)
	if err != nil {
		return nil, nil, fmt.Errorf("admin: load tenant %s CA %s certificate: %w", tenantID, caID, err)
	}
	if !withSigner {
		return cert, nil, nil
	}
	signer, err := keys.CASigner(ctx, tenantID, caID)
	if err != nil {
		return nil, nil, fmt.Errorf("admin: load tenant %s CA %s key: %w", tenantID, caID, err)
	}
	return cert, signer, nil
}

// markMissing records that the tenant record names caID but the key service
// holds no key or certificate for it. The caller holds s.mu or owns entry.
func (e *tenantCAEntry) markMissing(caID string) {
	if e.missingCAs == nil {
		e.missingCAs = make(map[string]struct{})
	}
	e.missingCAs[caID] = struct{}{}
}

// isMissing reports whether caID was marked missing. The caller holds s.mu.
func (e *tenantCAEntry) isMissing(caID string) bool {
	_, ok := e.missingCAs[caID]
	return ok
}

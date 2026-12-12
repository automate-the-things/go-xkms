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

package deviceconfig

import (
	"context"
	"crypto"
	"fmt"
	"net"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// namespace is the go-qrdb entity type of device configurations.
const namespace = "acme:device-configurations"

// Store keeps device configurations on a go-qrdb DAO. Every read is
// scoped to a tenant: a configuration of one tenant is never returned
// to, or deleted by, another.
type Store struct {
	dao qrdbsdk.GenericDAO[*DeviceConfiguration]
}

// NewStore returns a Store over the default database of daos.
func NewStore(daos *qrdbsdk.DAOFactory) (*Store, error) {
	d, err := dao.New(daos, "", namespace,
		func() *DeviceConfiguration { return &DeviceConfiguration{} })
	if err != nil {
		return nil, err
	}
	return &Store{dao: d}, nil
}

// Put validates cfg, derives its entity ID from the tenant, the MAC and
// the EK digest, and stores it. A configuration already stored for the
// same tenant, MAC and EK (in either EK form) is refused with a
// *DuplicateConfigurationError.
func (s *Store) Put(ctx context.Context, cfg *DeviceConfiguration) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	cfg.SetEntityID(entities.StringToEntityID(naturalKey(cfg.TenantID, cfg.MAC, cfg.ekDigest())))
	stored, err := s.dao.SaveIfAbsent(ctx, cfg)
	if err != nil {
		return fmt.Errorf("deviceconfig: store configuration: %w", err)
	}
	if !stored {
		return &DuplicateConfigurationError{TenantID: cfg.TenantID, MAC: cfg.MAC}
	}
	return nil
}

// Get returns the configuration with id when it belongs to tenantID, or
// ErrNoConfiguration.
func (s *Store) Get(ctx context.Context, tenantID string, id uint64) (*DeviceConfiguration, error) {
	cfg, err := s.dao.Get(ctx, id)
	if err != nil {
		if qrdbsdk.IsDAONotFound(err) {
			return nil, ErrNoConfiguration
		}
		return nil, fmt.Errorf("deviceconfig: get configuration: %w", err)
	}
	if tenantID == "" || cfg.TenantID != tenantID {
		return nil, ErrNoConfiguration
	}
	return cfg, nil
}

// Delete removes the configuration with id when it belongs to tenantID,
// or returns ErrNoConfiguration.
func (s *Store) Delete(ctx context.Context, tenantID string, id uint64) error {
	cfg, err := s.Get(ctx, tenantID, id)
	if err != nil {
		return err
	}
	if err := s.dao.Delete(ctx, cfg); err != nil {
		return fmt.Errorf("deviceconfig: delete configuration: %w", err)
	}
	return nil
}

// Lookup returns the configuration tenantID defined for the device with
// endorsement key ekPub and hardware address mac, or ErrNoConfiguration
// when the tenant defined none for that EK and MAC.
func (s *Store) Lookup(ctx context.Context, tenantID string, ekPub crypto.PublicKey, mac net.HardwareAddr) (*DeviceConfiguration, error) {
	if tenantID == "" || len(mac) != macLength {
		return nil, ErrNoConfiguration
	}
	digest, err := DigestEK(ekPub)
	if err != nil {
		return nil, ErrNoConfiguration
	}
	id := entities.StringToEntityID(naturalKey(tenantID, mac.String(), digest))
	cfg, err := s.Get(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	// The ID is a hash: confirm the record is the device asked for.
	if !cfg.Matches(ekPub, mac) {
		return nil, ErrNoConfiguration
	}
	return cfg, nil
}

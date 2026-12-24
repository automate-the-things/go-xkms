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

package objstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
)

var (
	// ErrNoBindingKeySealer is returned when an external account binding with
	// a MAC key is written, or its MAC key is opened, on a factory that has no
	// sealer: the key is never stored in the clear.
	ErrNoBindingKeySealer = errors.New("objstore: no sealer for external account binding MAC keys")

	// ErrBindingKeyNotSealed is returned when a stored binding carries no
	// encrypted MAC key. Such a binding is minted again.
	ErrBindingKeyNotSealed = errors.New("objstore: external account binding has no encrypted MAC key; mint the binding again")

	// ErrBindingKeyMismatch is returned when an encrypted MAC key was sealed
	// for another binding than the one that carries it.
	ErrBindingKeyMismatch = errors.New("objstore: encrypted MAC key belongs to another external account binding")

	// errTenantBarrierNotLoaded is returned when a MAC key is sealed for a
	// tenant that has a barrier of its own which this node has not loaded.
	errTenantBarrierNotLoaded = errors.New("objstore: the tenant's barrier is not loaded on this node")
)

// BindingKeySealer encrypts the MAC key of an external account binding for
// the store. A sealed key opens only for the tenant and key identifier it was
// sealed for.
type BindingKeySealer interface {
	SealBindingKey(ctx context.Context, tenantID, kid, macKey string) ([]byte, error)
	OpenBindingKey(tenantID, kid string, sealed []byte) (string, error)
}

// Option configures a Factory.
type Option func(*Factory)

// WithBindingKeySealer sets the sealer of external account binding MAC keys.
// Without one, a binding with a MAC key cannot be written.
func WithBindingKeySealer(sealer BindingKeySealer) Option {
	return func(f *Factory) { f.bindingKeys = sealer }
}

// barrierKeySealer seals binding MAC keys on the server's barriers.
type barrierKeySealer struct {
	registry *seal.BarrierRegistry
}

// NewBarrierKeySealer returns the BindingKeySealer over a barrier registry. A
// tenant with a barrier of its own has its keys sealed there; the shared
// store's keys, and those of a tenant without a barrier, are sealed on the
// system barrier. The sealed key records which, so a tenant barrier that is
// registered later does not strand an earlier key, and one that is sealed,
// not loaded or gone is an error, never a fall back to the system barrier.
func NewBarrierKeySealer(registry *seal.BarrierRegistry) (BindingKeySealer, error) {
	if registry == nil || registry.SystemBarrier() == nil {
		return nil, seal.ErrNilSystemBarrier
	}
	return &barrierKeySealer{registry: registry}, nil
}

// sealedBindingKey is the stored form of an encrypted MAC key.
type sealedBindingKey struct {
	// TenantBarrier reports that the tenant's own barrier sealed the key.
	TenantBarrier bool   `json:"tenantBarrier,omitempty"`
	Ciphertext    []byte `json:"ciphertext"`
}

// bindingKeyPlaintext is what is encrypted: the MAC key with the binding it
// belongs to, so a ciphertext copied to another record does not open there.
type bindingKeyPlaintext struct {
	TenantID string `json:"tenantId"`
	KID      string `json:"kid"`
	MACKey   string `json:"macKey"`
}

// sealingBarrier returns the barrier a new key of tenantID is sealed on and
// whether it is the tenant's own. The registry reports ErrTenantNotFound both
// for a tenant without a barrier and for one whose barrier is not loaded; only
// a tenant the registry holds no state for uses the system barrier.
func (s *barrierKeySealer) sealingBarrier(ctx context.Context, tenantID string) (*seal.Barrier, bool, error) {
	if scope.IsSystem(tenantID) {
		return s.registry.SystemBarrier(), false, nil
	}
	tb, err := s.registry.Tenant(tenantID)
	if err == nil {
		return tb.Barrier(), true, nil
	}
	if !errors.Is(err, seal.ErrTenantNotFound) {
		return nil, false, fmt.Errorf("objstore: barrier of tenant %q: %w", tenantID, err)
	}
	exists, err := s.registry.HasTenantState(ctx, tenantID)
	if err != nil {
		return nil, false, fmt.Errorf("objstore: look up barrier of tenant %q: %w", tenantID, err)
	}
	if exists {
		return nil, false, fmt.Errorf("tenant %q: %w", tenantID, errTenantBarrierNotLoaded)
	}
	return s.registry.SystemBarrier(), false, nil
}

func (s *barrierKeySealer) SealBindingKey(ctx context.Context, tenantID, kid, macKey string) ([]byte, error) {
	barrier, ofTenant, err := s.sealingBarrier(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(bindingKeyPlaintext{TenantID: tenantID, KID: kid, MACKey: macKey})
	if err != nil {
		return nil, fmt.Errorf("objstore: encode MAC key of binding %q: %w", kid, err)
	}
	defer clear(plaintext)
	ciphertext, err := barrier.Encrypt(plaintext)
	if err != nil {
		return nil, fmt.Errorf("objstore: encrypt MAC key of binding %q: %w", kid, err)
	}
	return json.Marshal(sealedBindingKey{TenantBarrier: ofTenant, Ciphertext: ciphertext})
}

func (s *barrierKeySealer) OpenBindingKey(tenantID, kid string, sealed []byte) (string, error) {
	var envelope sealedBindingKey
	if err := json.Unmarshal(sealed, &envelope); err != nil {
		return "", fmt.Errorf("objstore: decode encrypted MAC key of binding %q: %w", kid, err)
	}
	barrier := s.registry.SystemBarrier()
	if envelope.TenantBarrier {
		tb, err := s.registry.Tenant(tenantID)
		if err != nil {
			return "", fmt.Errorf("objstore: barrier of tenant %q: %w", tenantID, err)
		}
		barrier = tb.Barrier()
	}
	data, err := barrier.Decrypt(envelope.Ciphertext)
	if err != nil {
		return "", fmt.Errorf("objstore: decrypt MAC key of binding %q: %w", kid, err)
	}
	defer clear(data)
	var plaintext bindingKeyPlaintext
	if err := json.Unmarshal(data, &plaintext); err != nil {
		return "", fmt.Errorf("objstore: decode MAC key of binding %q: %w", kid, err)
	}
	if plaintext.TenantID != tenantID || plaintext.KID != kid {
		return "", ErrBindingKeyMismatch
	}
	return plaintext.MACKey, nil
}

// bindingDAO is the external account binding DAO. Every write encrypts the
// MAC key first; a read leaves it encrypted, and OpenMACKey opens it.
type bindingDAO struct {
	qrdbsdk.GenericDAO[*entities.ExternalAccountBinding]
	sealer BindingKeySealer
}

var _ storage.BindingKeyOpener = (*bindingDAO)(nil)

func newBindingDAO(daos *qrdbsdk.DAOFactory, entityType string, sealer BindingKeySealer) (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	inner, err := dao.New(daos, "", entityType,
		func() *entities.ExternalAccountBinding { return &entities.ExternalAccountBinding{} })
	if err != nil {
		return nil, err
	}
	return &bindingDAO{GenericDAO: inner, sealer: sealer}, nil
}

// sealKey sets the encrypted MAC key of a binding that has a key and no
// encrypted form yet. A binding's key never changes, so an encrypted form is
// kept: a compare-and-swap then compares equal bytes.
func (d *bindingDAO) sealKey(ctx context.Context, binding *entities.ExternalAccountBinding) error {
	if binding == nil || binding.MACKey == "" || len(binding.SealedMACKey) > 0 {
		return nil
	}
	if d.sealer == nil {
		return ErrNoBindingKeySealer
	}
	sealed, err := d.sealer.SealBindingKey(ctx, binding.TenantID, binding.ID, binding.MACKey)
	if err != nil {
		return err
	}
	binding.SealedMACKey = sealed
	return nil
}

func (d *bindingDAO) Save(ctx context.Context, binding *entities.ExternalAccountBinding) error {
	if err := d.sealKey(ctx, binding); err != nil {
		return err
	}
	return d.GenericDAO.Save(ctx, binding)
}

func (d *bindingDAO) SaveWithCondition(ctx context.Context, binding *entities.ExternalAccountBinding, cond qrdbsdk.Condition) error {
	if err := d.sealKey(ctx, binding); err != nil {
		return err
	}
	return d.GenericDAO.SaveWithCondition(ctx, binding, cond)
}

func (d *bindingDAO) SaveIfAbsent(ctx context.Context, binding *entities.ExternalAccountBinding) (bool, error) {
	if err := d.sealKey(ctx, binding); err != nil {
		return false, err
	}
	return d.GenericDAO.SaveIfAbsent(ctx, binding)
}

func (d *bindingDAO) CompareAndSwap(ctx context.Context, expected, next *entities.ExternalAccountBinding) (bool, error) {
	if err := d.sealKey(ctx, next); err != nil {
		return false, err
	}
	return d.GenericDAO.CompareAndSwap(ctx, expected, next)
}

// OpenMACKey returns the base64url MAC key of a stored binding.
func (d *bindingDAO) OpenMACKey(binding *entities.ExternalAccountBinding) (string, error) {
	if len(binding.SealedMACKey) == 0 {
		return "", ErrBindingKeyNotSealed
	}
	if d.sealer == nil {
		return "", ErrNoBindingKeySealer
	}
	return d.sealer.OpenBindingKey(binding.TenantID, binding.ID, binding.SealedMACKey)
}

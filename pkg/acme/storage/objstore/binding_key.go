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
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

var (
	// ErrNoBindingKeySealer is returned when an external account binding with
	// a MAC key is written, or its MAC key is opened, on a factory that has no
	// sealer: the key is never stored in the clear.
	ErrNoBindingKeySealer = errors.New("objstore: no sealer for external account binding MAC keys")

	// ErrBindingKeyNotSealed is returned when a stored binding carries no
	// encrypted MAC key. Such a binding is minted again.
	ErrBindingKeyNotSealed = errors.New("objstore: external account binding has no encrypted MAC key; mint the binding again")

	// ErrNoKeyring is returned by NewKeyringKeySealer without a keyring or
	// without the service context its calls run on.
	ErrNoKeyring = errors.New("objstore: no data-encryption keyring for external account binding MAC keys")
)

// BindingKeySealer encrypts the MAC key of an external account binding for
// the store. A sealed key opens only for the tenant and key identifier it was
// sealed for.
type BindingKeySealer interface {
	SealBindingKey(ctx context.Context, tenantID, kid, macKey string) ([]byte, error)
	OpenBindingKey(ctx context.Context, tenantID, kid string, sealed []byte) (string, error)
}

// Option configures a Factory.
type Option func(*Factory)

// WithBindingKeySealer sets the sealer of external account binding MAC keys.
// Without one, a binding with a MAC key cannot be written.
func WithBindingKeySealer(sealer BindingKeySealer) Option {
	return func(f *Factory) { f.bindingKeys = sealer }
}

// bindingKeyPurpose separates the associated data of a binding's MAC key from
// that of anything else encrypted under the same keyring.
const bindingKeyPurpose = "go-xkms/acme/external-account-binding/mac-key/v1"

// keyringKeySealer encrypts binding MAC keys under go-qrdb's data-encryption
// keyring of the system tenant.
type keyringKeySealer struct {
	keyring        transport.DEKClient
	serviceContext func(context.Context) (context.Context, error)
}

// NewKeyringKeySealer returns the BindingKeySealer over go-qrdb's
// data-encryption keyring. Every binding record, a tenant's included, is in
// the system tenant's store, so the system tenant's keyring encrypts its key;
// serviceContext binds a call to the node's service principal there. The
// keyring is replicated, so any node opens what any node encrypted. A keyring
// that cannot be read is an error, never a fall back to another key.
func NewKeyringKeySealer(keyring transport.DEKClient, serviceContext func(context.Context) (context.Context, error)) (BindingKeySealer, error) {
	if keyring == nil || serviceContext == nil {
		return nil, ErrNoKeyring
	}
	return &keyringKeySealer{keyring: keyring, serviceContext: serviceContext}, nil
}

// bindingKeyAAD is the associated data of a MAC key: the binding it belongs
// to, so a ciphertext copied to another record does not open there.
func bindingKeyAAD(tenantID, kid string) ([]byte, error) {
	return json.Marshal([]string{bindingKeyPurpose, tenantID, kid})
}

func (s *keyringKeySealer) SealBindingKey(ctx context.Context, tenantID, kid, macKey string) ([]byte, error) {
	aad, err := bindingKeyAAD(tenantID, kid)
	if err != nil {
		return nil, fmt.Errorf("objstore: associated data of binding %q: %w", kid, err)
	}
	ctx, err = s.serviceContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("objstore: service context to encrypt MAC key of binding %q: %w", kid, err)
	}
	plaintext := []byte(macKey)
	defer clear(plaintext)
	sealed, err := s.keyring.TenantDEKEncrypt(ctx, &transport.TenantDEKEncryptRequest{
		TenantID:  qrdbsdk.SystemTenantID,
		Plaintext: plaintext,
		AAD:       aad,
	})
	if err != nil {
		return nil, fmt.Errorf("objstore: encrypt MAC key of binding %q: %w", kid, err)
	}
	return sealed.Ciphertext, nil
}

func (s *keyringKeySealer) OpenBindingKey(ctx context.Context, tenantID, kid string, sealed []byte) (string, error) {
	aad, err := bindingKeyAAD(tenantID, kid)
	if err != nil {
		return "", fmt.Errorf("objstore: associated data of binding %q: %w", kid, err)
	}
	ctx, err = s.serviceContext(ctx)
	if err != nil {
		return "", fmt.Errorf("objstore: service context to decrypt MAC key of binding %q: %w", kid, err)
	}
	opened, err := s.keyring.TenantDEKDecrypt(ctx, &transport.TenantDEKDecryptRequest{
		TenantID:   qrdbsdk.SystemTenantID,
		Ciphertext: sealed,
		AAD:        aad,
	})
	if err != nil {
		return "", fmt.Errorf("objstore: decrypt MAC key of binding %q: %w", kid, err)
	}
	defer clear(opened.Plaintext)
	return string(opened.Plaintext), nil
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
func (d *bindingDAO) OpenMACKey(ctx context.Context, binding *entities.ExternalAccountBinding) (string, error) {
	if len(binding.SealedMACKey) == 0 {
		return "", ErrBindingKeyNotSealed
	}
	if d.sealer == nil {
		return "", ErrNoBindingKeySealer
	}
	return d.sealer.OpenBindingKey(ctx, binding.TenantID, binding.ID, binding.SealedMACKey)
}

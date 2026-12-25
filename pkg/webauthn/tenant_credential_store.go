// Copyright (c) 2025 Jeremy Hahn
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

package webauthn

import (
	"context"
	"errors"
)

// tenantCredentialStore is a tenant relying party's credential store: new
// credentials are written to the tenant's own store, and a credential an
// earlier release kept in the deployment-wide table stays readable, usable
// and removable from there until it is deleted (go-xkms#2319). A credential
// ID present in either store cannot be registered again.
type tenantCredentialStore struct {
	tenant CredentialStore
	legacy CredentialStore
}

// Save stores a new credential in the tenant store.
func (s *tenantCredentialStore) Save(ctx context.Context, cred *Credential) error {
	if cred == nil || len(cred.ID) == 0 {
		return ErrInvalidCredential
	}
	if _, err := s.legacy.GetByCredentialID(ctx, cred.ID); err == nil {
		return ErrCredentialAlreadyExists
	} else if !errors.Is(err, ErrCredentialNotFound) {
		return err
	}
	return s.tenant.Save(ctx, cred)
}

// GetByUserID returns the user's credentials from both stores.
func (s *tenantCredentialStore) GetByUserID(ctx context.Context, userID []byte) ([]*Credential, error) {
	own, err := s.tenant.GetByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	old, err := s.legacy.GetByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	return append(own, old...), nil
}

// GetByCredentialID reads the tenant store first, then the legacy table.
func (s *tenantCredentialStore) GetByCredentialID(ctx context.Context, credID []byte) (*Credential, error) {
	cred, err := s.tenant.GetByCredentialID(ctx, credID)
	if !errors.Is(err, ErrCredentialNotFound) {
		return cred, err
	}
	return s.legacy.GetByCredentialID(ctx, credID)
}

// holder returns the store that holds credID.
func (s *tenantCredentialStore) holder(ctx context.Context, credID []byte) (CredentialStore, error) {
	_, err := s.tenant.GetByCredentialID(ctx, credID)
	if err == nil {
		return s.tenant, nil
	}
	if !errors.Is(err, ErrCredentialNotFound) {
		return nil, err
	}
	return s.legacy, nil
}

// Update updates the credential in the store that holds it.
func (s *tenantCredentialStore) Update(ctx context.Context, cred *Credential) error {
	if cred == nil || len(cred.ID) == 0 {
		return ErrInvalidCredential
	}
	store, err := s.holder(ctx, cred.ID)
	if err != nil {
		return err
	}
	return store.Update(ctx, cred)
}

// UpdateSignCount updates the sign counter in the store that holds cred.
func (s *tenantCredentialStore) UpdateSignCount(ctx context.Context, cred *Credential, checked uint32) error {
	if cred == nil || len(cred.ID) == 0 {
		return ErrInvalidCredential
	}
	store, err := s.holder(ctx, cred.ID)
	if err != nil {
		return err
	}
	return store.UpdateSignCount(ctx, cred, checked)
}

// Delete removes the credential from the store that holds it.
func (s *tenantCredentialStore) Delete(ctx context.Context, credID []byte) error {
	store, err := s.holder(ctx, credID)
	if err != nil {
		return err
	}
	return store.Delete(ctx, credID)
}

// DeleteByUserID removes the user's credentials from both stores.
func (s *tenantCredentialStore) DeleteByUserID(ctx context.Context, userID []byte) error {
	if err := s.tenant.DeleteByUserID(ctx, userID); err != nil {
		return err
	}
	return s.legacy.DeleteByUserID(ctx, userID)
}

var _ CredentialStore = (*tenantCredentialStore)(nil)

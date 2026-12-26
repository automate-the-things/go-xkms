// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package usb

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// JSON-RPC method names of the password vault verbs: the servicer verbs
// verbatim. The phone matches them, so they are wire format.
const (
	methodPasswordVaultStatus       = "PasswordVaultStatus"
	methodPasswordVaultEnroll       = "PasswordVaultEnroll"
	methodPasswordVaultRotate       = "PasswordVaultRotate"
	methodPasswordVaultRemoveFactor = "PasswordVaultRemoveFactor"
	methodPasswordVaultRecover      = "PasswordVaultRecover"
)

// Password Vault Operations
//
// A phone that refuses with a vault error code makes each of these return a
// *VaultError; a phone that does not serve the verb, an ErrRequestFailed
// carrying its code and message.

// PasswordVaultStatus describes the vault of the paired phone's user.
func (t *Transport) PasswordVaultStatus(ctx context.Context) (*transport.PasswordVaultStatusResponse, error) {
	var resp transport.PasswordVaultStatusResponse
	if err := t.Request(ctx, methodPasswordVaultStatus, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// PasswordVaultEnroll enrolls a vault factor. The first enrollment
// initializes the vault, and only its response carries the recovery code.
func (t *Transport) PasswordVaultEnroll(ctx context.Context, req *transport.PasswordVaultEnrollRequest) (*transport.PasswordVaultEnrollResponse, error) {
	var resp transport.PasswordVaultEnrollResponse
	if err := t.Request(ctx, methodPasswordVaultEnroll, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// PasswordVaultRotate replaces a factor's secret with a new one of the same
// type.
func (t *Transport) PasswordVaultRotate(ctx context.Context, req *transport.PasswordVaultRotateRequest) (*transport.PasswordVaultEnrollResponse, error) {
	var resp transport.PasswordVaultEnrollResponse
	if err := t.Request(ctx, methodPasswordVaultRotate, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// PasswordVaultRemoveFactor removes a vault factor.
func (t *Transport) PasswordVaultRemoveFactor(ctx context.Context, req *transport.PasswordVaultRemoveFactorRequest) error {
	return t.Request(ctx, methodPasswordVaultRemoveFactor, req, nil)
}

// PasswordVaultRecover enrolls a new factor with the one-time recovery code
// and returns the code that replaces it.
func (t *Transport) PasswordVaultRecover(ctx context.Context, req *transport.PasswordVaultRecoverRequest) (*transport.PasswordVaultEnrollResponse, error) {
	var resp transport.PasswordVaultEnrollResponse
	if err := t.Request(ctx, methodPasswordVaultRecover, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

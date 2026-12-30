// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package usb

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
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

// vaultRequest performs a vault verb and decodes its result into resp, or
// only checks the result when resp is nil. The result must be a JSON object,
// the empty one included: a missing or null result is no success.
func (t *Transport) vaultRequest(ctx context.Context, method string, req, resp any) error {
	var result json.RawMessage
	if err := t.Request(ctx, method, req, &result); err != nil {
		return err
	}
	if !bytes.HasPrefix(result, []byte("{")) {
		return &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "the result of " + method + " is not an object"}
	}
	if resp == nil {
		return nil
	}
	if err := json.Unmarshal(result, resp); err != nil {
		return &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "failed to unmarshal response: " + err.Error()}
	}
	return nil
}

// vaultFactorRequest performs a vault verb whose result is an enrolled
// factor, and refuses a result without one.
func (t *Transport) vaultFactorRequest(ctx context.Context, method string, req any) (*transport.PasswordVaultEnrollResponse, error) {
	var resp transport.PasswordVaultEnrollResponse
	if err := t.vaultRequest(ctx, method, req, &resp); err != nil {
		return nil, err
	}
	if resp.Factor.ID == "" || resp.Factor.Factor == "" {
		return nil, &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "the result of " + method + " has no factor"}
	}
	return &resp, nil
}

// Password Vault Operations
//
// A phone that refuses with a vault error code makes each of these return a
// *VaultError; a phone that does not serve the verb, an ErrRequestFailed
// carrying its code and message. The phone may ask its user first, so each
// waits userVerbTimeout for the answer. An answer that is not a complete
// success is ErrInvalidResponse: these verbs change what opens the vault, and
// a recovery spends the code it was given.

// PasswordVaultStatus describes the vault of the paired phone's user.
func (t *Transport) PasswordVaultStatus(ctx context.Context) (*transport.PasswordVaultStatusResponse, error) {
	var resp transport.PasswordVaultStatusResponse
	if err := t.vaultRequest(ctx, methodPasswordVaultStatus, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// PasswordVaultEnroll enrolls a vault factor. The first enrollment
// initializes the vault, and only its response carries the recovery code.
func (t *Transport) PasswordVaultEnroll(ctx context.Context, req *transport.PasswordVaultEnrollRequest) (*transport.PasswordVaultEnrollResponse, error) {
	return t.vaultFactorRequest(ctx, methodPasswordVaultEnroll, req)
}

// PasswordVaultRotate replaces a factor's secret with a new one of the same
// type.
func (t *Transport) PasswordVaultRotate(ctx context.Context, req *transport.PasswordVaultRotateRequest) (*transport.PasswordVaultEnrollResponse, error) {
	return t.vaultFactorRequest(ctx, methodPasswordVaultRotate, req)
}

// PasswordVaultRemoveFactor removes a vault factor.
func (t *Transport) PasswordVaultRemoveFactor(ctx context.Context, req *transport.PasswordVaultRemoveFactorRequest) error {
	return t.vaultRequest(ctx, methodPasswordVaultRemoveFactor, req, nil)
}

// PasswordVaultRecover enrolls a new factor with the one-time recovery code
// and returns the code that replaces it. A result without that code is
// refused: the caller would be left without a recovery code and not know it.
func (t *Transport) PasswordVaultRecover(ctx context.Context, req *transport.PasswordVaultRecoverRequest) (*transport.PasswordVaultEnrollResponse, error) {
	resp, err := t.vaultFactorRequest(ctx, methodPasswordVaultRecover, req)
	if err != nil {
		return nil, err
	}
	if resp.RecoveryCode == "" {
		return nil, &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "the result of " + methodPasswordVaultRecover + " has no recovery code"}
	}
	return resp, nil
}

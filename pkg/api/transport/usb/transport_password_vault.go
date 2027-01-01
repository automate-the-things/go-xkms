// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package usb

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/staticpw"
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

// factorResult is the result of a vault verb that enrolls a factor.
type factorResult struct {
	transport.PasswordVaultEnrollResponse

	// Code takes the recovery_code member in place of the response's own
	// field, which is empty for a member that is missing, empty or null, and
	// keeps the last of several.
	Code recoveryCodeMember `json:"recovery_code"`
}

// recoveryCodeMember is the recovery_code member of a result. encoding/json
// matches the name without regard to case and decodes each member that
// matches, a null one included, into the same value, so count is the number
// of them.
type recoveryCodeMember struct {
	count int
	code  string // of the first member
	err   error  // from decoding code
}

// UnmarshalJSON records a member. It leaves every refusal to the caller.
func (m *recoveryCodeMember) UnmarshalJSON(data []byte) error {
	m.count++
	if m.count == 1 {
		m.err = json.Unmarshal(data, &m.code)
	}
	return nil
}

// vaultFactorRequest performs a vault verb whose result is an enrolled
// factor, and refuses a result without one or with more than one recovery_code
// member. hasCode reports whether the result has that member, whatever its
// value.
func (t *Transport) vaultFactorRequest(ctx context.Context, method string, req any) (resp *transport.PasswordVaultEnrollResponse, hasCode bool, err error) {
	var result factorResult
	if err := t.vaultRequest(ctx, method, req, &result); err != nil {
		return nil, false, err
	}
	if result.Code.count > 1 {
		return nil, false, &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "the result of " + method + " names the recovery code twice"}
	}
	if err := result.Code.err; err != nil {
		return nil, false, &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "failed to unmarshal the recovery code: " + err.Error()}
	}
	resp, hasCode = &result.PasswordVaultEnrollResponse, result.Code.count == 1
	resp.RecoveryCode = result.Code.code
	if resp.Factor.ID == "" || resp.Factor.Factor == "" {
		return nil, false, &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "the result of " + method + " has no factor"}
	}
	return resp, hasCode, nil
}

// Password Vault Operations
//
// A phone that refuses with a vault error code makes each of these return a
// *VaultError; a phone that does not serve the verb, an ErrRequestFailed
// carrying its code and message. The phone may ask its user first, so each
// has userVerbTimeout for the whole exchange. An answer that is not a complete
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
// initializes the vault, and only its response carries the recovery code. A
// result may omit the code; one that is there and not in the vault's format,
// an empty or null one included, is refused.
func (t *Transport) PasswordVaultEnroll(ctx context.Context, req *transport.PasswordVaultEnrollRequest) (*transport.PasswordVaultEnrollResponse, error) {
	resp, hasCode, err := t.vaultFactorRequest(ctx, methodPasswordVaultEnroll, req)
	if err != nil {
		return nil, err
	}
	if hasCode {
		if err := checkRecoveryCode(methodPasswordVaultEnroll, resp.RecoveryCode, ""); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// PasswordVaultRotate replaces a factor's secret with a new one of the same
// type.
func (t *Transport) PasswordVaultRotate(ctx context.Context, req *transport.PasswordVaultRotateRequest) (*transport.PasswordVaultEnrollResponse, error) {
	resp, _, err := t.vaultFactorRequest(ctx, methodPasswordVaultRotate, req)
	return resp, err
}

// PasswordVaultRemoveFactor removes a vault factor.
func (t *Transport) PasswordVaultRemoveFactor(ctx context.Context, req *transport.PasswordVaultRemoveFactorRequest) error {
	return t.vaultRequest(ctx, methodPasswordVaultRemoveFactor, req, nil)
}

// PasswordVaultRecover enrolls a new factor with the one-time recovery code
// and returns the code that replaces it. A result without that code, with one
// that is not in the vault's format, or with the spent one is refused: the
// caller would be left without a usable recovery code and not know it.
func (t *Transport) PasswordVaultRecover(ctx context.Context, req *transport.PasswordVaultRecoverRequest) (*transport.PasswordVaultEnrollResponse, error) {
	resp, _, err := t.vaultFactorRequest(ctx, methodPasswordVaultRecover, req)
	if err != nil {
		return nil, err
	}
	if resp.RecoveryCode == "" {
		return nil, &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "the result of " + methodPasswordVaultRecover + " has no recovery code"}
	}
	var spent string
	if req != nil {
		spent = req.RecoveryCode
	}
	if err := checkRecoveryCode(methodPasswordVaultRecover, resp.RecoveryCode, spent); err != nil {
		return nil, err
	}
	return resp, nil
}

// checkRecoveryCode refuses the recovery code of a verb's result when it is
// not in the vault's format or is the spent code, however that was typed. The
// error holds neither.
func checkRecoveryCode(method, code, spent string) error {
	secret, asIssued := staticpw.ParseRecoveryCode(code)
	defer clear(secret)
	if !asIssued {
		return &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "the recovery code in the result of " + method + " is not in the vault's format"}
	}
	spentSecret, _ := staticpw.ParseRecoveryCode(spent)
	defer clear(spentSecret)
	if subtle.ConstantTimeCompare(secret, spentSecret) == 1 {
		return &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "the recovery code in the result of " + method + " is the spent one"}
	}
	return nil
}

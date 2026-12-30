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

package usb_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/usb"
)

// vaultClient is the vault part of transport.Client in the SDK's own types.
type vaultClient interface {
	PasswordVaultStatus(ctx context.Context) (*transport.PasswordVaultStatusResponse, error)
	PasswordVaultEnroll(ctx context.Context, req *transport.PasswordVaultEnrollRequest) (*transport.PasswordVaultEnrollResponse, error)
	PasswordVaultRotate(ctx context.Context, req *transport.PasswordVaultRotateRequest) (*transport.PasswordVaultEnrollResponse, error)
	PasswordVaultRemoveFactor(ctx context.Context, req *transport.PasswordVaultRemoveFactorRequest) error
	PasswordVaultRecover(ctx context.Context, req *transport.PasswordVaultRecoverRequest) (*transport.PasswordVaultEnrollResponse, error)
}

var (
	_ vaultClient = transport.Client(nil)
	_ vaultClient = (*usb.Transport)(nil)
)

// TestVaultVerbsOnTheSDKTransport calls the five vault verbs through the
// SDK's Transport and types. No phone is attached, so each refuses with
// ErrNotConnected, as PasswordStoreUnlock does, and returns no result; the
// exchange with a phone is tested in pkg/api/transport/usb.
func TestVaultVerbsOnTheSDKTransport(t *testing.T) {
	tr, err := usb.New()
	if err != nil {
		t.Fatalf("usb.New: %v", err)
	}
	ctx := context.Background()
	cred := transport.PasswordVaultCredential{Factor: "passphrase", Passphrase: "example-passphrase-not-a-secret"}

	unlockErr := tr.PasswordStoreUnlock(ctx, &transport.PasswordStoreUnlockRequest{PasswordVaultCredential: cred})
	if !errors.Is(unlockErr, usb.ErrNotConnected) {
		t.Fatalf("PasswordStoreUnlock = %v, want usb.ErrNotConnected", unlockErr)
	}

	verbs := map[string]func() (bool, error){
		"PasswordVaultStatus": func() (bool, error) {
			resp, err := tr.PasswordVaultStatus(ctx)
			return resp != nil, err
		},
		"PasswordVaultEnroll": func() (bool, error) {
			resp, err := tr.PasswordVaultEnroll(ctx, &transport.PasswordVaultEnrollRequest{PasswordVaultCredential: cred})
			return resp != nil, err
		},
		"PasswordVaultRotate": func() (bool, error) {
			resp, err := tr.PasswordVaultRotate(ctx, &transport.PasswordVaultRotateRequest{FactorID: "1", PasswordVaultCredential: cred})
			return resp != nil, err
		},
		"PasswordVaultRemoveFactor": func() (bool, error) {
			return false, tr.PasswordVaultRemoveFactor(ctx, &transport.PasswordVaultRemoveFactorRequest{FactorID: "1"})
		},
		"PasswordVaultRecover": func() (bool, error) {
			resp, err := tr.PasswordVaultRecover(ctx, &transport.PasswordVaultRecoverRequest{RecoveryCode: "AAAA", PasswordVaultCredential: cred})
			return resp != nil, err
		},
	}
	for name, call := range verbs {
		t.Run(name, func(t *testing.T) {
			hasResult, err := call()
			if !errors.Is(err, unlockErr) {
				t.Errorf("error = %v, want %v", err, unlockErr)
			}
			if hasResult {
				t.Error("a result came with the error")
			}
		})
	}
}

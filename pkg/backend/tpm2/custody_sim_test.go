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

//go:build tpm_simulator

package tpm2

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestKeyCustodyReadsTheECDHObject: the custody of a TPM-generated ECDH key
// is read from the object DeriveKeyECDH loads; on the simulator the sealed
// key is reported as held in software, and a deleted key has no custody.
func TestKeyCustodyReadsTheECDHObject(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()

	attrs := &types.KeyAttributes{
		CN:            "custody-ecdh",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	if _, err := backend.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	got, err := backend.KeyCustody(ctx, attrs)
	if err != nil {
		t.Fatalf("KeyCustody: %v", err)
	}
	if got != types.KeyCustodySoftwareNonExportable {
		t.Fatalf("KeyCustody = %v, want %v", got, types.KeyCustodySoftwareNonExportable)
	}

	if err := backend.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if got, err := backend.KeyCustody(ctx, attrs); err == nil {
		t.Fatalf("KeyCustody after DeleteKey = %v, want an error", got)
	}
}


// TestKeyCustodyFollowsTheLoadingTPM: a backend over a reused simulator TPM
// (NewBackendWithTPM, no backend Config) judges custody from the TPM that
// loads the key, so a simulator-backed key is not hardware (#3131).
func TestKeyCustodyFollowsTheLoadingTPM(t *testing.T) {
	outer := simSigningBackend(t)
	ctx := context.Background()

	reused, err := NewBackendWithTPM(&ExternalTPMConfig{TPM: outer.tpm, KeyBackend: outer.keyBackend})
	if err != nil {
		t.Fatalf("NewBackendWithTPM: %v", err)
	}
	if reused.config != nil {
		t.Fatalf("NewBackendWithTPM config = %v, want nil", reused.config)
	}

	attrs := &types.KeyAttributes{
		CN:            "custody-reused-sim",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	if _, err := reused.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	got, err := reused.KeyCustody(ctx, attrs)
	if err != nil {
		t.Fatalf("KeyCustody: %v", err)
	}
	if got != types.KeyCustodySoftwareNonExportable {
		t.Fatalf("KeyCustody = %v, want %v", got, types.KeyCustodySoftwareNonExportable)
	}
}

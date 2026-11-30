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

package software

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// exportToRSAOAEP exports a fresh Ed25519 key to an RSA-OAEP wrapping key of the given size.
func exportToRSAOAEP(t *testing.T, cn string, wrapBits int) error {
	t.Helper()
	be, _ := createTestBackend(t)
	defer func() { _ = be.Close() }()

	attrs := createEd25519Attrs(cn)
	attrs.Exportable = true
	if _, err := be.GenerateKey(context.Background(), attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	wrapKey, err := rsa.GenerateKey(rand.Reader, wrapBits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(%d) failed: %v", wrapBits, err)
	}
	dstParams := &backend.ImportParameters{
		WrappingPublicKey: &wrapKey.PublicKey,
		Algorithm:         backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
	}
	_, err = be.(backend.ImportExportBackend).ExportKeyTo(context.Background(), attrs, dstParams)
	return err
}

// TestExportKeyTo_RSAOAEPWrappingKeyBelowMinimumIsRefused proves an RSA-OAEP
// wrapping key below the RSA minimum is refused with the key-size error.
func TestExportKeyTo_RSAOAEPWrappingKeyBelowMinimumIsRefused(t *testing.T) {
	err := exportToRSAOAEP(t, "export-to-oaep-weak.example", 1024)
	if err == nil {
		t.Fatal("expected ExportKeyTo to refuse a 1024-bit RSA-OAEP wrapping key, got nil")
	}
	var sizeErr *types.RSAKeySizeError
	if !errors.As(err, &sizeErr) {
		t.Fatalf("expected *types.RSAKeySizeError, got %v", err)
	}
	if sizeErr.Requested != 1024 {
		t.Errorf("RSAKeySizeError.Requested = %d, want 1024", sizeErr.Requested)
	}
}

// TestExportKeyTo_RSAOAEPWrappingKeyAtMinimumIsAccepted proves an RSA-OAEP
// wrapping key at the RSA minimum still wraps.
func TestExportKeyTo_RSAOAEPWrappingKeyAtMinimumIsAccepted(t *testing.T) {
	if err := exportToRSAOAEP(t, "export-to-oaep-min.example", types.RSAKeySize2048); err != nil {
		t.Fatalf("ExportKeyTo with a %d-bit RSA-OAEP wrapping key failed: %v", types.RSAKeySize2048, err)
	}
}

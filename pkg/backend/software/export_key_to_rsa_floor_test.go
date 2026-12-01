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
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// readCountingStorage counts storage reads once armed, so a test can prove
// a refused export never reads key material.
type readCountingStorage struct {
	storage.Backend

	armed atomic.Bool
	reads atomic.Int64
}

func (s *readCountingStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if s.armed.Load() {
		s.reads.Add(1)
	}
	return s.Backend.Get(ctx, key)
}

func (s *readCountingStorage) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
	if s.armed.Load() {
		s.reads.Add(1)
	}
	return s.Backend.Scan(ctx, prefix, fn)
}

// oaepWrappingAlgorithms are the RSA-OAEP algorithms the size floor covers.
var oaepWrappingAlgorithms = []backend.WrappingAlgorithm{
	backend.WrappingAlgorithmRSAES_OAEP_SHA_1,
	backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
}

// exportToRSAOAEP exports a fresh Ed25519 key to an RSA-OAEP wrapping key of
// the given size and algorithm. It returns the number of storage reads the
// export call made and the export error.
func exportToRSAOAEP(t *testing.T, cn string, wrapBits int, alg backend.WrappingAlgorithm) (int64, error) {
	t.Helper()
	keyStorage := &readCountingStorage{Backend: storage.New()}
	be, err := NewBackend(&Config{KeyStorage: keyStorage})
	if err != nil {
		t.Fatalf("NewBackend failed: %v", err)
	}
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
		Algorithm:         alg,
	}
	keyStorage.armed.Store(true)
	_, err = be.(backend.ImportExportBackend).ExportKeyTo(context.Background(), attrs, dstParams)
	keyStorage.armed.Store(false)
	return keyStorage.reads.Load(), err
}

// TestExportKeyTo_RSAOAEPWrappingKeyBelowMinimumIsRefused proves an RSA-OAEP
// wrapping key below the RSA minimum is refused with the key-size error, for
// every OAEP algorithm, before any key material is read from storage.
func TestExportKeyTo_RSAOAEPWrappingKeyBelowMinimumIsRefused(t *testing.T) {
	for _, alg := range oaepWrappingAlgorithms {
		t.Run(alg.String(), func(t *testing.T) {
			reads, err := exportToRSAOAEP(t, "export-to-oaep-weak.example", 1024, alg)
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
			if reads != 0 {
				t.Errorf("refused export read storage %d times, want 0 (key material must not be read)", reads)
			}
		})
	}
}

// TestExportKeyTo_RSAOAEPWrappingKeyAtMinimumIsAccepted proves an RSA-OAEP
// wrapping key at the RSA minimum still wraps for every OAEP algorithm, and
// that the read counter observes the key-material read an accepted export makes.
func TestExportKeyTo_RSAOAEPWrappingKeyAtMinimumIsAccepted(t *testing.T) {
	for _, alg := range oaepWrappingAlgorithms {
		t.Run(alg.String(), func(t *testing.T) {
			reads, err := exportToRSAOAEP(t, "export-to-oaep-min.example", types.RSAKeySize2048, alg)
			if err != nil {
				t.Fatalf("ExportKeyTo with a %d-bit RSA-OAEP wrapping key failed: %v", types.RSAKeySize2048, err)
			}
			if reads == 0 {
				t.Error("accepted export made no storage read; the read counter does not see key-material reads")
			}
		})
	}
}

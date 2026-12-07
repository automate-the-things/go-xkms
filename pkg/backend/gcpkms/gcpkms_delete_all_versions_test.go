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

//go:build gcpkms

package gcpkms

import (
	"context"
	"crypto"
	"errors"
	"sync"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"

	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
)

// rotatedKeyFake is a GCP fake holding a rotated asymmetric key: two
// ENABLED versions. DestroyCryptoKeyVersion moves the named version to
// DESTROY_SCHEDULED, and ListCryptoKeyVersions reports the current states.
func rotatedKeyFake() *MockKMSClient {
	var mu sync.Mutex
	states := map[string]kmspb.CryptoKeyVersion_CryptoKeyVersionState{}
	order := []string{}
	return &MockKMSClient{
		ListCryptoKeyVersionsFunc: func(ctx context.Context, req *kmspb.ListCryptoKeyVersionsRequest, opts ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
			mu.Lock()
			defer mu.Unlock()
			if len(order) == 0 {
				for _, id := range []string{"1", "2"} {
					name := req.Parent + "/cryptoKeyVersions/" + id
					order = append(order, name)
					states[name] = kmspb.CryptoKeyVersion_ENABLED
				}
			}
			out := make([]*kmspb.CryptoKeyVersion, 0, len(order))
			for _, name := range order {
				out = append(out, &kmspb.CryptoKeyVersion{
					Name:      name,
					State:     states[name],
					Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
				})
			}
			return out, nil
		},
		DestroyCryptoKeyVersionFunc: func(ctx context.Context, req *kmspb.DestroyCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
			mu.Lock()
			defer mu.Unlock()
			states[req.Name] = kmspb.CryptoKeyVersion_DESTROY_SCHEDULED
			return &kmspb.CryptoKeyVersion{Name: req.Name, State: kmspb.CryptoKeyVersion_DESTROY_SCHEDULED}, nil
		},
	}
}

// isKeyMissing reports whether err says the logical key can no longer be
// resolved to a usable version.
func isKeyMissing(err error) bool {
	return errors.Is(err, backenderr.ErrKeyDestroyed) ||
		errors.Is(err, backend.ErrKeyNotFound) ||
		errors.Is(err, ErrNoUsableVersion)
}

// TestDeleteKeyRotatedKeyStopsSigning checks that deleting a rotated
// asymmetric key leaves no older ENABLED version for Sign or Signer to fall
// back to.
func TestDeleteKeyRotatedKeyStopsSigning(t *testing.T) {
	mockClient := rotatedKeyFake()
	b := newAlgorithmTestBackend(t, mockClient)
	attrs := rsaAttrs(2048)
	ctx := context.Background()

	if got, want := signedVersionName(t, b, mockClient, attrs), testCryptoKeyName+"/cryptoKeyVersions/2"; got != want {
		t.Fatalf("Sign() before delete used version %q, want %q", got, want)
	}

	if err := b.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey() error = %v", err)
	}

	if _, err := b.Sign(attrs, make([]byte, 32), crypto.SHA256); !isKeyMissing(err) {
		t.Errorf("Sign() after DeleteKey error = %v, want a key-missing error", err)
	}
	if _, err := b.Signer(ctx, attrs); !isKeyMissing(err) {
		t.Errorf("Signer() after DeleteKey error = %v, want a key-missing error", err)
	}
}

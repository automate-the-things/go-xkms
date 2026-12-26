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

package xkms

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	pkgembed "github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestXKMSSigner_Sign_BindsTheCheckedStore checks that every request an
// XKMSSigner sends names the store KeyStore reported (#2620), so the service
// can refuse a backend that is no longer that store; a signer whose store
// could not be read binds none.
func TestXKMSSigner_Sign_BindsTheCheckedStore(t *testing.T) {
	pubPEM, _ := generateTestPublicKeyPEM(t)
	cases := []struct {
		name string
		info *transport.BackendInfo
		want string
	}{
		{name: "tpm2", info: &transport.BackendInfo{ID: "hsm", Type: "tpm2"}, want: "tpm2"},
		{name: "software", info: &transport.BackendInfo{ID: "hsm", Type: "software"}, want: "software"},
		{name: "backend not reported", info: nil, want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sent *transport.SignRequest
			client := &mockCryptoClient{
				getKeyFn: func(_ context.Context, _, _ string) (*transport.GetKeyResponse, error) {
					return &transport.GetKeyResponse{PublicKeyPEM: pubPEM}, nil
				},
				getBackendFn: func(_ context.Context, _ string) (*transport.BackendInfo, error) {
					return tc.info, nil
				},
				signFn: func(_ context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
					sent = req
					return &transport.SignResponse{Signature: []byte("sig")}, nil
				},
			}
			signer, err := NewXKMSSigner(client, "hsm", "release")
			if err != nil {
				t.Fatalf("NewXKMSSigner() error: %v", err)
			}
			digest := sha256.Sum256([]byte("image"))
			if _, err := signer.Sign(nil, digest[:], crypto.SHA256); err != nil {
				t.Fatalf("Sign() error: %v", err)
			}
			if sent == nil || sent.KeyStore != tc.want {
				t.Fatalf("SignRequest.KeyStore = %v, want %q", sent, tc.want)
			}
		})
	}
}

// relabelledProvider is a key provider that reports another store type.
type relabelledProvider struct {
	types.KeyProvider
	store types.BackendType
}

func (p relabelledProvider) Type() types.BackendType { return p.store }

// relabelledBackend is a registered backend whose key provider reports
// another store type, standing in for a TPM backend in an embedded service.
type relabelledBackend struct {
	pkgxkms.Backend
	store types.BackendType
}

func (b relabelledBackend) KeyProvider() types.KeyProvider {
	return relabelledProvider{KeyProvider: b.Backend.KeyProvider(), store: b.store}
}

// TestXKMSSigner_RetainedSignerRefusesAReplacedStore is the regression the
// image-signing review asked for (#2620): an XKMSSigner obtained while its
// backend name pointed to a TPM backend is admitted by NewImageSigner as a
// KMS key, and once a software backend holding the same key ID is registered
// under that name, the retained signer signs nothing, so an image is never
// signed in software by a signer admitted as a KMS.
func TestXKMSSigner_RetainedSignerRefusesAReplacedStore(t *testing.T) {
	defer Reset()
	service, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: t.TempDir(), BackendName: "hsm", KeyUseAudit: audittest.Discard{}})
	if err != nil {
		t.Fatalf("NewEmbeddedService() error: %v", err)
	}
	// The embedder runs as the platform: NewXKMSSigner reads the key with no
	// request context, so the in-process client binds the caller.
	client, err := pkgembed.NewAs(service, &auth.Identity{Subject: "system@test", TenantID: qrdbsdk.SystemTenantID})
	if err != nil {
		t.Fatalf("NewAs() error: %v", err)
	}
	ctx := context.Background()
	software, err := pkgxkms.GetBackend("hsm")
	if err != nil {
		t.Fatalf("GetBackend(hsm) error: %v", err)
	}
	tpm := relabelledBackend{Backend: software, store: types.BackendType(types.StoreTPM2)}
	if err := pkgxkms.RegisterServiceBackend("hsm", tpm); err != nil {
		t.Fatalf("RegisterServiceBackend(tpm) error: %v", err)
	}
	if _, err := client.GenerateKey(ctx, &transport.GenerateKeyRequest{KeyID: "release", Backend: "hsm", Algorithm: "ecdsa", Curve: "P-256"}); err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}

	signer, err := NewXKMSSigner(client, "hsm", "release")
	if err != nil {
		t.Fatalf("NewXKMSSigner() error: %v", err)
	}
	if got := signer.KeyStore(); got != types.StoreTPM2 {
		t.Fatalf("KeyStore() = %q, want tpm2", got)
	}
	if _, err := NewImageSigner(&ImageSignerConfig{Signer: signer}); !errors.Is(err, ErrImageCertificateRequired) {
		t.Fatalf("NewImageSigner() error = %v, want the KMS key admitted (ErrImageCertificateRequired next)", err)
	}
	digest := sha256.Sum256([]byte("image"))
	if _, err := signer.Sign(nil, digest[:], crypto.SHA256); err != nil {
		t.Fatalf("Sign() on the TPM backend error: %v", err)
	}

	if err := pkgxkms.RegisterServiceBackend("hsm", software); err != nil {
		t.Fatalf("RegisterServiceBackend(software) error: %v", err)
	}
	if _, err := signer.Sign(nil, digest[:], crypto.SHA256); !errors.Is(err, pkgxkms.ErrKeyStoreChanged) {
		t.Fatalf("Sign() after a software backend replaced the TPM one: error = %v, want ErrKeyStoreChanged", err)
	}

	if err := pkgxkms.RegisterServiceBackend("hsm", tpm); err != nil {
		t.Fatalf("RegisterServiceBackend(tpm) error: %v", err)
	}
	if _, err := signer.Sign(nil, digest[:], crypto.SHA256); err != nil {
		t.Fatalf("Sign() with the TPM backend registered again error: %v", err)
	}
}

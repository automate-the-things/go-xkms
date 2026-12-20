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

//go:build azurekv

package azurekv

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// rotateAfterCheck is a mock vault that, once armed, rotates a key right
// after the next latest-version lookup and tags the new version as another
// tenant's. It records the version each key operation was asked for.
type rotateAfterCheck struct {
	*MockKeyVaultClient
	armed    bool
	versions map[string]string
}

func (r *rotateAfterCheck) GetKey(ctx context.Context, name, version string, options *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error) {
	resp, err := r.MockKeyVaultClient.GetKey(ctx, name, version, options)
	if err == nil && r.armed && version == "" {
		r.armed = false
		rot, rerr := r.MockKeyVaultClient.RotateKey(ctx, name, nil)
		if rerr != nil {
			return resp, rerr
		}
		v, perr := parseKeyVersion(*rot.Key.KID)
		if perr != nil {
			return resp, perr
		}
		if _, uerr := r.MockKeyVaultClient.UpdateKey(ctx, name, v, azkeys.UpdateKeyParameters{Tags: withOwnerTags(nil, "tenant-b")}, nil); uerr != nil {
			return resp, uerr
		}
	}
	return resp, err
}

func (r *rotateAfterCheck) Sign(ctx context.Context, name, version string, p azkeys.SignParameters, o *azkeys.SignOptions) (azkeys.SignResponse, error) {
	r.versions["Sign"] = version
	return r.MockKeyVaultClient.Sign(ctx, name, version, p, o)
}

func (r *rotateAfterCheck) Verify(ctx context.Context, name, version string, p azkeys.VerifyParameters, o *azkeys.VerifyOptions) (azkeys.VerifyResponse, error) {
	r.versions["Verify"] = version
	return r.MockKeyVaultClient.Verify(ctx, name, version, p, o)
}

func (r *rotateAfterCheck) GetPublicKey(ctx context.Context, name, version string) ([]byte, error) {
	r.versions["GetPublicKey"] = version
	return r.MockKeyVaultClient.GetPublicKey(ctx, name, version)
}

// TestVersionPin_UseIsTheCheckedVersion: each operation that uses a key
// passes Key Vault the version whose owner tags it checked. The vault is
// rotated, and the new version tagged as another tenant's, between the
// check and the use; the use must still be the checked version (go-xkms#3292).
func TestVersionPin_UseIsTheCheckedVersion(t *testing.T) {
	ctx := context.Background()
	mock := &rotateAfterCheck{MockKeyVaultClient: NewMockKeyVaultClient(), versions: map[string]string{}}
	b, err := NewBackendWithClients(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, mock, NewMockSecretsClient())
	if err != nil {
		t.Fatalf("NewBackendWithClients() error = %v", err)
	}
	digest := sha256.Sum256([]byte("version pin"))

	ops := []struct {
		name, call string
		run        func(cn string) error
	}{
		{"Sign", "Sign", func(cn string) error {
			_, err := b.Sign(tenantAttrs(cn, "tenant-a"), digest[:])
			return err
		}},
		{"Verify", "Verify", func(cn string) error {
			attrs := tenantAttrs(cn, "tenant-a")
			sig, err := b.Sign(attrs, digest[:])
			if err != nil {
				return err
			}
			mock.armed = true
			return b.Verify(attrs, digest[:], sig)
		}},
		{"Get(public)", "GetPublicKey", func(cn string) error {
			_, err := b.Get(tenantAttrs(cn, "tenant-a"), backend.FSEXT_PUBLIC_PEM)
			return err
		}},
		{"Signer", "GetPublicKey", func(cn string) error {
			s, err := b.Signer(ctx, tenantAttrs(cn, "tenant-a"))
			if err != nil {
				return err
			}
			if got := s.(*azurekvSigner).version; got != "1" {
				t.Errorf("Signer pinned version %q, want the checked version 1", got)
			}
			return nil
		}},
		{"Decrypter", "GetPublicKey", func(cn string) error {
			d, err := b.Decrypter(ctx, tenantAttrs(cn, "tenant-a"))
			if err != nil {
				return err
			}
			if got := d.(*azurekvDecrypter).version; got != "1" {
				t.Errorf("Decrypter pinned version %q, want the checked version 1", got)
			}
			return nil
		}},
	}
	for i, op := range ops {
		t.Run(op.name, func(t *testing.T) {
			cn := "pinned-" + string(rune('a'+i))
			if _, err := b.CreateKey(tenantAttrs(cn, "tenant-a")); err != nil {
				t.Fatalf("CreateKey error = %v", err)
			}
			delete(mock.versions, op.call)
			mock.armed = op.name != "Verify"
			if err := op.run(cn); err != nil {
				t.Fatalf("%s error = %v", op.name, err)
			}
			if mock.armed {
				t.Fatalf("%s never looked the key up", op.name)
			}
			if got := mock.versions[op.call]; got != "1" {
				t.Errorf("%s asked Key Vault for version %q, want the checked version 1", op.name, got)
			}
		})
	}
}

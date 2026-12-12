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

//go:build awskms

package awskms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestCreateKey_SameNameInTwoTenantsKeepsBothKeys: two tenants creating a
// key with the same common name each keep their own KMS key. The second
// CreateKey must not replace the first tenant's metadata record, and each
// tenant's Signer must sign with the KMS key ID created for that tenant.
func TestCreateKey_SameNameInTwoTenantsKeepsBothKeys(t *testing.T) {
	pub, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&pub.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	created := 0
	aliases := map[string]string{}
	b, err := NewBackendWithClient(&Config{
		Region:      "us-east-1",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, &MockKMSClient{
		CreateKeyFunc: func(ctx context.Context, params *kms.CreateKeyInput, optFns ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			created++
			return &kms.CreateKeyOutput{
				KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String(fmt.Sprintf("kms-key-%d", created))},
			}, nil
		},
		CreateAliasFunc: func(ctx context.Context, params *kms.CreateAliasInput, optFns ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
			name := aws.ToString(params.AliasName)
			if _, taken := aliases[name]; taken {
				return nil, fmt.Errorf("alias %s already exists", name)
			}
			aliases[name] = aws.ToString(params.TargetKeyId)
			return &kms.CreateAliasOutput{}, nil
		},
		GetPublicKeyFunc: func(ctx context.Context, params *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
			return &kms.GetPublicKeyOutput{KeyId: params.KeyId, PublicKey: der}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewBackendWithClient() error = %v", err)
	}

	attrsFor := func(tenant string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:           "shared-signer",
			TenantID:     tenant,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_AWSKMS,
			KeyAlgorithm: x509.ECDSA,
		}
	}
	keyIDs := map[string]string{}
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		id, err := b.CreateKey(attrsFor(tenant))
		if err != nil {
			t.Fatalf("CreateKey(%s) error = %v", tenant, err)
		}
		keyIDs[tenant] = id
	}
	if keyIDs["tenant-a"] == keyIDs["tenant-b"] {
		t.Fatalf("both tenants got KMS key %s", keyIDs["tenant-a"])
	}
	if len(aliases) != 2 {
		t.Errorf("aliases = %v, want one per tenant", aliases)
	}

	for tenant, want := range keyIDs {
		s, err := b.Signer(context.Background(), attrsFor(tenant))
		if err != nil {
			t.Fatalf("Signer(%s) error = %v", tenant, err)
		}
		if got := s.(*kmsSigner).keyID; got != want {
			t.Errorf("Signer(%s) signs with %s, want %s", tenant, got, want)
		}
	}

	listed, err := b.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	tenants := map[string]bool{}
	for _, ka := range listed {
		if ka.CN != "shared-signer" {
			t.Errorf("ListKeys reported CN %q, want the common name", ka.CN)
		}
		tenants[ka.TenantID] = true
	}
	if !tenants["tenant-a"] || !tenants["tenant-b"] {
		t.Errorf("ListKeys tenants = %v, want both", tenants)
	}

	// Creating the same name again in the same tenant must not silently
	// replace the key that tenant already authorizes and signs with.
	if _, err := b.CreateKey(attrsFor("tenant-a")); err == nil {
		t.Error("CreateKey replaced tenant-a's existing key")
	}
}

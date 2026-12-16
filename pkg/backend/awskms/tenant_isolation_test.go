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

//go:build awskms

package awskms

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// tenantKMS is a KMS double that creates a distinct key per CreateKey call,
// resolves aliases to the key they target, and records the key ID each
// operation was sent to, so a test can tell which tenant's key a call used.
type tenantKMS struct {
	mu      sync.Mutex
	next    int
	keys    map[string]bool
	aliases map[string]string
	tags    map[string][]kmstypes.Tag
	used    map[string][]string // operation -> key IDs, in call order
	pub     []byte
}

func newTenantKMS(t *testing.T) *tenantKMS {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return &tenantKMS{
		keys:    map[string]bool{},
		aliases: map[string]string{},
		tags:    map[string][]kmstypes.Tag{},
		used:    map[string][]string{},
		pub:     pub,
	}
}

// resolve maps a key ID or alias to a key ID, recording the operation.
func (k *tenantKMS) resolve(op string, id *string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	keyID := aws.ToString(id)
	if target, ok := k.aliases[keyID]; ok {
		keyID = target
	}
	if !k.keys[keyID] {
		return "", &kmstypes.NotFoundException{Message: aws.String("no key " + aws.ToString(id))}
	}
	k.used[op] = append(k.used[op], keyID)
	return keyID, nil
}

func (k *tenantKMS) last(t *testing.T, op string) string {
	t.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	ids := k.used[op]
	if len(ids) == 0 {
		t.Fatalf("no %s call reached KMS", op)
	}
	return ids[len(ids)-1]
}

func (k *tenantKMS) client() *MockKMSClient {
	return &MockKMSClient{
		CreateKeyFunc: func(_ context.Context, in *kms.CreateKeyInput, _ ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			k.mu.Lock()
			defer k.mu.Unlock()
			k.next++
			id := fmt.Sprintf("kms-key-%d", k.next)
			k.keys[id] = true
			k.tags[id] = in.Tags
			return &kms.CreateKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String(id)}}, nil
		},
		CreateAliasFunc: func(_ context.Context, in *kms.CreateAliasInput, _ ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
			k.mu.Lock()
			defer k.mu.Unlock()
			name := aws.ToString(in.AliasName)
			if _, taken := k.aliases[name]; taken {
				return nil, &kmstypes.AlreadyExistsException{Message: aws.String(name)}
			}
			k.aliases[name] = aws.ToString(in.TargetKeyId)
			return &kms.CreateAliasOutput{}, nil
		},
		DescribeKeyFunc: func(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
			id, err := k.resolve("describe", in.KeyId)
			if err != nil {
				return nil, err
			}
			return &kms.DescribeKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String(id)}}, nil
		},
		GetPublicKeyFunc: func(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
			id, err := k.resolve("public", in.KeyId)
			if err != nil {
				return nil, err
			}
			return &kms.GetPublicKeyOutput{KeyId: aws.String(id), PublicKey: k.pub}, nil
		},
		SignFunc: func(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
			if _, err := k.resolve("sign", in.KeyId); err != nil {
				return nil, err
			}
			return &kms.SignOutput{Signature: []byte("sig")}, nil
		},
		DecryptFunc: func(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
			if _, err := k.resolve("decrypt", in.KeyId); err != nil {
				return nil, err
			}
			return &kms.DecryptOutput{Plaintext: []byte("plaintext")}, nil
		},
		RotateKeyOnDemandFunc: func(_ context.Context, in *kms.RotateKeyOnDemandInput, _ ...func(*kms.Options)) (*kms.RotateKeyOnDemandOutput, error) {
			if _, err := k.resolve("rotate", in.KeyId); err != nil {
				return nil, err
			}
			return &kms.RotateKeyOnDemandOutput{}, nil
		},
		ScheduleKeyDeletionFunc: func(_ context.Context, in *kms.ScheduleKeyDeletionInput, _ ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
			// A key pending deletion still resolves, as in KMS.
			if _, err := k.resolve("delete", in.KeyId); err != nil {
				return nil, err
			}
			return &kms.ScheduleKeyDeletionOutput{}, nil
		},
	}
}

type tenantFixture struct {
	kms     *tenantKMS
	backend *Backend
	config  *Config
}

func newTenantFixture(t *testing.T) *tenantFixture {
	t.Helper()
	k := newTenantKMS(t)
	config := &Config{Region: "us-east-1", KeyStorage: storage.New(), CertStorage: storage.New()}
	b, err := NewBackendWithClient(config, &tenantAliasClient{MockKMSClient: k.client(), k: k})
	if err != nil {
		t.Fatalf("NewBackendWithClient: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return &tenantFixture{kms: k, backend: b, config: config}
}

const sharedCN = "shared-name"

func signingAttrs(tenant string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:            sharedCN,
		TenantID:      tenant,
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     backend.STORE_AWSKMS,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
}

func encryptionAttrs(tenant string) *types.KeyAttributes {
	a := signingAttrs(tenant)
	a.KeyType = backend.KEY_TYPE_ENCRYPTION
	return a
}

func symmetricAttrs(tenant string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:                 sharedCN,
		TenantID:           tenant,
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_AWSKMS,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
}

// createPair creates the same CN in tenant-a and tenant-b and returns the
// two KMS key IDs, which must differ.
func (f *tenantFixture) createPair(t *testing.T, attrs func(string) *types.KeyAttributes) (string, string) {
	t.Helper()
	idA, err := f.backend.CreateKey(attrs("tenant-a"))
	if err != nil {
		t.Fatalf("CreateKey(tenant-a): %v", err)
	}
	idB, err := f.backend.CreateKey(attrs("tenant-b"))
	if err != nil {
		t.Fatalf("CreateKey(tenant-b): %v", err)
	}
	if idA == idB {
		t.Fatalf("CreateKey: tenant-a and tenant-b share KMS key %s for CN %s", idA, sharedCN)
	}
	return idA, idB
}

// tenantAliasClient adds DeleteAlias, which Delete needs to release a key's
// alias and the exported KMSClient contract does not list.
type tenantAliasClient struct {
	*MockKMSClient
	k *tenantKMS
}

func (c *tenantAliasClient) DeleteAlias(_ context.Context, in *kms.DeleteAliasInput, _ ...func(*kms.Options)) (*kms.DeleteAliasOutput, error) {
	c.k.mu.Lock()
	defer c.k.mu.Unlock()
	name := aws.ToString(in.AliasName)
	if _, ok := c.k.aliases[name]; !ok {
		return nil, &kmstypes.NotFoundException{Message: aws.String(name)}
	}
	delete(c.k.aliases, name)
	return &kms.DeleteAliasOutput{}, nil
}

// TestTenantIsolation_Create proves the same CN in two tenants creates two
// KMS keys, each under its tenant's alias and tagged with its tenant.
func TestTenantIsolation_Create(t *testing.T) {
	f := newTenantFixture(t)
	idA, idB := f.createPair(t, signingAttrs)

	for tenant, id := range map[string]string{"tenant-a": idA, "tenant-b": idB} {
		alias := "alias/xkms-tenant/" + tenant + "/" + sharedCN
		if got := f.kms.aliases[alias]; got != id {
			t.Errorf("alias %s targets %q, want %s", alias, got, id)
		}
		tagged := false
		for _, tag := range f.kms.tags[id] {
			if aws.ToString(tag.TagKey) == "TenantID" && aws.ToString(tag.TagValue) == tenant {
				tagged = true
			}
		}
		if !tagged {
			t.Errorf("key %s carries no TenantID=%s tag: %v", id, tenant, f.kms.tags[id])
		}
	}

	// The unscoped (single-tenant) namespace stays its own third key.
	idNone, err := f.backend.CreateKey(signingAttrs(""))
	if err != nil {
		t.Fatalf("CreateKey(no tenant): %v", err)
	}
	if idNone == idA || idNone == idB {
		t.Fatalf("CreateKey(no tenant) = %s, shares a tenant's key", idNone)
	}
	if got := f.kms.aliases["alias/"+sharedCN]; got != idNone {
		t.Errorf("alias/%s targets %q, want %s", sharedCN, got, idNone)
	}
}

// TestTenantIsolation_CreateSymmetric proves GenerateSymmetricKey creates
// the same CN in two tenants as two keys instead of refusing the second as
// already existing.
func TestTenantIsolation_CreateSymmetric(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	if _, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs("tenant-a")); err != nil {
		t.Fatalf("GenerateSymmetricKey(tenant-a): %v", err)
	}
	if _, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs("tenant-b")); err != nil {
		t.Fatalf("GenerateSymmetricKey(tenant-b): %v", err)
	}
	if _, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs("tenant-a")); !errors.Is(err, backend.ErrKeyAlreadyExists) {
		t.Fatalf("GenerateSymmetricKey(tenant-a again) error = %v, want ErrKeyAlreadyExists", err)
	}

	keyA, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs("tenant-a"))
	if err != nil {
		t.Fatalf("GetSymmetricKey(tenant-a): %v", err)
	}
	keyB, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs("tenant-b"))
	if err != nil {
		t.Fatalf("GetSymmetricKey(tenant-b): %v", err)
	}
	a, b := keyA.(*awsKMSSymmetricKey).keyID, keyB.(*awsKMSSymmetricKey).keyID
	if a == b {
		t.Fatalf("GetSymmetricKey: both tenants resolve to KMS key %s", a)
	}
	if _, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs("tenant-c")); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetSymmetricKey(tenant-c) error = %v, want ErrKeyNotFound", err)
	}
}

// TestTenantIsolation_Get proves GetKey resolves each tenant's CN to its
// own key and refuses a tenant that has no key of that name.
func TestTenantIsolation_Get(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	if _, err := f.backend.CreateKey(signingAttrs("tenant-b")); err != nil {
		t.Fatalf("CreateKey(tenant-b): %v", err)
	}
	if _, err := f.backend.GetKey(ctx, signingAttrs("tenant-a")); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetKey(tenant-a) before tenant-a created the key: error = %v, want ErrKeyNotFound", err)
	}

	idA, err := f.backend.CreateKey(signingAttrs("tenant-a"))
	if err != nil {
		t.Fatalf("CreateKey(tenant-a): %v", err)
	}
	idB := f.kms.aliases["alias/xkms-tenant/tenant-b/"+sharedCN]
	for tenant, want := range map[string]string{"tenant-a": idA, "tenant-b": idB} {
		if _, err := f.backend.GetKey(ctx, signingAttrs(tenant)); err != nil {
			t.Fatalf("GetKey(%s): %v", tenant, err)
		}
		if got := f.kms.last(t, "describe"); got != want {
			t.Errorf("GetKey(%s) described %s, want %s", tenant, got, want)
		}
		if _, err := f.backend.Get(signingAttrs(tenant), backend.FSEXT_PUBLIC_PEM); err != nil {
			t.Fatalf("Get(%s, public): %v", tenant, err)
		}
		if got := f.kms.last(t, "public"); got != want {
			t.Errorf("Get(%s, public) read %s, want %s", tenant, got, want)
		}
	}
}

// TestTenantIsolation_Sign proves a signer for each tenant signs with that
// tenant's key.
func TestTenantIsolation_Sign(t *testing.T) {
	f := newTenantFixture(t)
	idA, idB := f.createPair(t, signingAttrs)
	digest := make([]byte, 32)
	for tenant, want := range map[string]string{"tenant-a": idA, "tenant-b": idB} {
		signer, err := f.backend.Signer(context.Background(), signingAttrs(tenant))
		if err != nil {
			t.Fatalf("Signer(%s): %v", tenant, err)
		}
		if _, err := signer.Sign(rand.Reader, digest, crypto.SHA256); err != nil {
			t.Fatalf("Sign(%s): %v", tenant, err)
		}
		if got := f.kms.last(t, "sign"); got != want {
			t.Errorf("Sign(%s) used KMS key %s, want %s", tenant, got, want)
		}
	}
}

// TestTenantIsolation_Decrypt proves a decrypter for each tenant decrypts
// with that tenant's key.
func TestTenantIsolation_Decrypt(t *testing.T) {
	f := newTenantFixture(t)
	idA, idB := f.createPair(t, encryptionAttrs)
	for tenant, want := range map[string]string{"tenant-a": idA, "tenant-b": idB} {
		dec, err := f.backend.Decrypter(context.Background(), encryptionAttrs(tenant))
		if err != nil {
			t.Fatalf("Decrypter(%s): %v", tenant, err)
		}
		if _, err := dec.Decrypt(rand.Reader, []byte("ciphertext"), nil); err != nil {
			t.Fatalf("Decrypt(%s): %v", tenant, err)
		}
		if got := f.kms.last(t, "decrypt"); got != want {
			t.Errorf("Decrypt(%s) used KMS key %s, want %s", tenant, got, want)
		}
	}
}

// TestTenantIsolation_Rotate proves RotateKey rotates the caller tenant's
// key, not another tenant's key of the same name.
func TestTenantIsolation_Rotate(t *testing.T) {
	f := newTenantFixture(t)
	idA, idB := f.createPair(t, signingAttrs)
	for tenant, want := range map[string]string{"tenant-a": idA, "tenant-b": idB} {
		if err := f.backend.RotateKey(context.Background(), signingAttrs(tenant)); err != nil {
			t.Fatalf("RotateKey(%s): %v", tenant, err)
		}
		if got := f.kms.last(t, "rotate"); got != want {
			t.Errorf("RotateKey(%s) rotated KMS key %s, want %s", tenant, got, want)
		}
	}
}

// TestTenantIsolation_Delete proves deleting a tenant's key schedules only
// that key for deletion and leaves the other tenant's key of the same name.
func TestTenantIsolation_Delete(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	idA, idB := f.createPair(t, signingAttrs)
	if err := f.backend.DeleteKey(ctx, signingAttrs("tenant-a")); err != nil {
		t.Fatalf("DeleteKey(tenant-a): %v", err)
	}
	if got := f.kms.last(t, "delete"); got != idA {
		t.Fatalf("DeleteKey(tenant-a) deleted KMS key %s, want %s", got, idA)
	}
	f.kms.mu.Lock()
	_, aliasA := f.kms.aliases["alias/xkms-tenant/tenant-a/"+sharedCN]
	targetB := f.kms.aliases["alias/xkms-tenant/tenant-b/"+sharedCN]
	f.kms.mu.Unlock()
	if aliasA {
		t.Errorf("DeleteKey(tenant-a) kept tenant-a's alias")
	}
	if targetB != idB {
		t.Errorf("tenant-b's alias targets %q after tenant-a's delete, want %s", targetB, idB)
	}
	if _, err := f.backend.GetKey(ctx, signingAttrs("tenant-b")); err != nil {
		t.Fatalf("GetKey(tenant-b) after tenant-a's delete: %v", err)
	}
	if got := f.kms.last(t, "describe"); got != idB {
		t.Errorf("GetKey(tenant-b) described %s, want %s", got, idB)
	}
	if _, err := f.backend.GetKey(ctx, signingAttrs("tenant-a")); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetKey(tenant-a) after delete: error = %v, want ErrKeyNotFound", err)
	}
}

// TestTenantIsolation_ListKeys proves ListKeys reports each key with the
// tenant that owns it, so a tenant-scoped view can list only its own.
func TestTenantIsolation_ListKeys(t *testing.T) {
	f := newTenantFixture(t)
	f.createPair(t, signingAttrs)
	if _, err := f.backend.CreateKey(signingAttrs("")); err != nil {
		t.Fatalf("CreateKey(no tenant): %v", err)
	}
	keys, err := f.backend.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if k.CN != sharedCN {
			t.Errorf("ListKeys reported CN %q, want %q", k.CN, sharedCN)
		}
		seen[k.TenantID] = true
	}
	if len(keys) != 3 || !seen["tenant-a"] || !seen["tenant-b"] || !seen[""] {
		t.Fatalf("ListKeys tenants = %v (%d keys), want tenant-a, tenant-b and unscoped", seen, len(keys))
	}
}

// TestTenantIsolation_Refusals proves the backend refuses a tenant ID that
// cannot name a namespace, an unscoped name inside the reserved tenant
// namespace (which would otherwise resolve a tenant's key), and a metadata
// record bound to another tenant.
func TestTenantIsolation_Refusals(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	idA, _ := f.createPair(t, signingAttrs)

	t.Run("invalid tenant ID", func(t *testing.T) {
		for _, tenant := range []string{"a/b", "..", "a:b"} {
			if _, err := f.backend.CreateKey(signingAttrs(tenant)); !errors.Is(err, backend.ErrInvalidAttributes) {
				t.Errorf("CreateKey(tenant %q) error = %v, want ErrInvalidAttributes", tenant, err)
			}
			if _, err := f.backend.GetKey(ctx, signingAttrs(tenant)); !errors.Is(err, backend.ErrInvalidAttributes) {
				t.Errorf("GetKey(tenant %q) error = %v, want ErrInvalidAttributes", tenant, err)
			}
		}
	})

	t.Run("unscoped name in tenant namespace", func(t *testing.T) {
		spoof := signingAttrs("")
		spoof.CN = "xkms-tenant/tenant-a/" + sharedCN
		if _, err := f.backend.Signer(ctx, spoof); !errors.Is(err, backend.ErrInvalidAttributes) {
			t.Fatalf("Signer(%s) error = %v, want ErrInvalidAttributes", spoof.CN, err)
		}
		if _, err := f.backend.CreateKey(spoof); !errors.Is(err, backend.ErrInvalidAttributes) {
			t.Fatalf("CreateKey(%s) error = %v, want ErrInvalidAttributes", spoof.CN, err)
		}
	})

	t.Run("record bound to another tenant", func(t *testing.T) {
		record, err := json.Marshal(map[string]interface{}{"key_id": idA, "tenant_id": "tenant-a"})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := storage.SaveKey(ctx, f.config.KeyStorage, "xkms-tenant/tenant-c/"+sharedCN, record); err != nil {
			t.Fatalf("seed: %v", err)
		}
		if _, err := f.backend.Signer(ctx, signingAttrs("tenant-c")); !errors.Is(err, ErrMetadataStorage) {
			t.Fatalf("Signer(tenant-c) on tenant-a's record: error = %v, want ErrMetadataStorage", err)
		}
		// An unscoped record carrying a tenant_id is refused the same way.
		if err := storage.SaveKey(ctx, f.config.KeyStorage, "copied", record); err != nil {
			t.Fatalf("seed: %v", err)
		}
		copied := signingAttrs("")
		copied.CN = "copied"
		if _, err := f.backend.Signer(ctx, copied); !errors.Is(err, ErrMetadataStorage) {
			t.Fatalf("Signer(copied) on tenant-a's record: error = %v, want ErrMetadataStorage", err)
		}
	})
}

// A single-tenant key created since tenant binding is stored under the bare
// CN too, but carries tenant_bound: a tenant with no key of that name must
// not fall back to it, while it still resolves for the single-tenant caller.
func TestTenantIsolation_PreBindingFallbackRefusesBoundRecords(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	if _, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs("")); err != nil {
		t.Fatalf("GenerateSymmetricKey(single-tenant): %v", err)
	}
	if _, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs("")); err != nil {
		t.Fatalf("GetSymmetricKey(single-tenant): %v", err)
	}
	if _, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs("tenant-a")); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetSymmetricKey(tenant-a) over a single-tenant key: error = %v, want ErrKeyNotFound", err)
	}
	if _, err := f.backend.SymmetricEncrypter(ctx, symmetricAttrs("tenant-a")); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("SymmetricEncrypter(tenant-a) over a single-tenant key: error = %v, want ErrKeyNotFound", err)
	}
}

// A pre-binding record found through the fallback must not be shadowed: a
// tenant generating the same name is refused, and deleting it releases the
// bare record and the alias the key was given then.
func TestTenantIsolation_PreBindingRecordLifecycle(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	legacyID, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs(""))
	if err != nil {
		t.Fatalf("GenerateSymmetricKey: %v", err)
	}
	keyID := legacyID.(*awsKMSSymmetricKey).keyID
	// Rewrite the record as one stored before tenant binding.
	meta, err := json.Marshal(map[string]interface{}{"key_id": keyID, "algorithm": string(types.SymmetricAES256GCM)})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveKey(ctx, f.config.KeyStorage, sharedCN, meta); err != nil {
		t.Fatal(err)
	}
	if _, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs("tenant-a")); !errors.Is(err, backend.ErrKeyAlreadyExists) {
		t.Fatalf("GenerateSymmetricKey(tenant-a) over its pre-binding key: error = %v, want ErrKeyAlreadyExists", err)
	}
	if err := f.backend.DeleteKey(ctx, symmetricAttrs("tenant-a")); err != nil {
		t.Fatalf("DeleteKey(tenant-a): %v", err)
	}
	if got := f.kms.last(t, "delete"); got != keyID {
		t.Fatalf("DeleteKey(tenant-a) deleted %s, want the pre-binding key %s", got, keyID)
	}
	if exists, err := storage.KeyExists(ctx, f.config.KeyStorage, sharedCN); err != nil || exists {
		t.Fatalf("pre-binding record after delete: exists=%v err=%v, want removed", exists, err)
	}
	f.kms.mu.Lock()
	_, aliasKept := f.kms.aliases["alias/"+sharedCN]
	f.kms.mu.Unlock()
	if aliasKept {
		t.Error("DeleteKey(tenant-a) kept the pre-binding alias")
	}
}

// A CN in the reserved namespace never falls back: its bare ID is another
// tenant's scoped record.
func TestTenantIsolation_ReservedCNNeverFallsBack(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	if _, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs("tenant-b")); err != nil {
		t.Fatalf("GenerateSymmetricKey(tenant-b): %v", err)
	}
	spoof := symmetricAttrs("tenant-a")
	spoof.CN = tenantKeySegment + "/tenant-b/" + sharedCN
	if _, err := f.backend.GetSymmetricKey(ctx, spoof); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetSymmetricKey(tenant-a, %s): error = %v, want ErrKeyNotFound", spoof.CN, err)
	}
}

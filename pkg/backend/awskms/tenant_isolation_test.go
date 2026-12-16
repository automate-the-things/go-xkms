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
	"strings"
	"sync"
	"testing"
	"time"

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

// A key stored under its bare CN (a single-tenant key, or a tenant's key
// created before tenant binding, whose record has no tenant_id) never
// resolves for a tenant: tenant-c can neither use, rotate, nor delete it,
// and its own key of that name is a new, distinct key.
func TestTenantIsolation_UnscopedKeyNeverResolvesForTenant(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	asym, err := f.backend.CreateKey(signingAttrs(""))
	if err != nil {
		t.Fatalf("CreateKey(single-tenant): %v", err)
	}
	sym := symmetricAttrs("")
	sym.CN = "legacy-secret"
	symKey, err := f.backend.GenerateSymmetricKey(ctx, sym)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey(single-tenant): %v", err)
	}
	symID := symKey.(*awsKMSSymmetricKey).keyID
	// Rewrite both records as ones stored before tenant binding: no
	// tenant_id, no other marker. The operator lists them as its own
	// (OperatorKeys), so they are no tenant's key: a tenant's lookup of
	// that name is not found, never ErrUnassignedLegacyKey.
	f.config.OperatorKeys = []string{sharedCN, sym.CN}
	for cn, keyID := range map[string]string{sharedCN: asym, sym.CN: symID} {
		meta, err := json.Marshal(map[string]interface{}{"key_id": keyID, "cn": cn})
		if err != nil {
			t.Fatal(err)
		}
		if err := storage.SaveKey(ctx, f.config.KeyStorage, cn, meta); err != nil {
			t.Fatal(err)
		}
	}

	tenant := signingAttrs("tenant-c")
	if _, err := f.backend.GetKey(ctx, tenant); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("GetKey(tenant-c) over an unscoped key: error = %v, want ErrKeyNotFound", err)
	}
	if _, err := f.backend.Signer(ctx, tenant); err == nil {
		t.Errorf("Signer(tenant-c) over an unscoped key: no error")
	}
	if _, err := f.backend.Decrypter(ctx, tenant); err == nil {
		t.Errorf("Decrypter(tenant-c) over an unscoped key: no error")
	}
	if err := f.backend.RotateKey(ctx, tenant); err == nil {
		t.Errorf("RotateKey(tenant-c) over an unscoped key: no error")
	}
	tenantSym := symmetricAttrs("tenant-c")
	tenantSym.CN = sym.CN
	if _, err := f.backend.GetSymmetricKey(ctx, tenantSym); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("GetSymmetricKey(tenant-c) over an unscoped key: error = %v, want ErrKeyNotFound", err)
	}
	if _, err := f.backend.SymmetricEncrypter(ctx, tenantSym); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("SymmetricEncrypter(tenant-c) over an unscoped key: error = %v, want ErrKeyNotFound", err)
	}
	_ = f.backend.DeleteKey(ctx, tenant)
	_ = f.backend.DeleteKey(ctx, tenantSym)
	f.kms.mu.Lock()
	for _, op := range []string{"sign", "decrypt", "rotate", "delete", "public", "describe"} {
		for _, id := range f.kms.used[op] {
			if id == asym || id == symID {
				t.Errorf("tenant-c's %s reached the unscoped key %s", op, id)
			}
		}
	}
	aliasAsym := f.kms.aliases["alias/"+sharedCN]
	aliasSym := f.kms.aliases["alias/"+sym.CN]
	f.kms.mu.Unlock()
	if aliasAsym != asym || aliasSym != symID {
		t.Errorf("unscoped aliases after tenant-c's deletes: %q, %q; want %s, %s", aliasAsym, aliasSym, asym, symID)
	}
	for _, cn := range []string{sharedCN, sym.CN} {
		if exists, err := storage.KeyExists(ctx, f.config.KeyStorage, cn); err != nil || !exists {
			t.Errorf("unscoped record %s after tenant-c's delete: exists=%v err=%v, want kept", cn, exists, err)
		}
	}

	// tenant-c's own key of that name is distinct, and the unscoped keys
	// still resolve for the single-tenant caller.
	own, err := f.backend.GenerateSymmetricKey(ctx, tenantSym)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey(tenant-c): %v", err)
	}
	if got := own.(*awsKMSSymmetricKey).keyID; got == symID {
		t.Fatalf("GenerateSymmetricKey(tenant-c) returned the unscoped key %s", got)
	}
	if _, err := f.backend.GetSymmetricKey(ctx, sym); err != nil {
		t.Fatalf("GetSymmetricKey(single-tenant): %v", err)
	}
	if _, err := f.backend.GetKey(ctx, signingAttrs("")); err != nil {
		t.Fatalf("GetKey(single-tenant): %v", err)
	}
}

// A tenant cannot write a metadata record through Save: the record names the
// KMS key the tenant's operations use, so a saved one could point it at
// another tenant's key.
func TestTenantIsolation_SaveRefusedForTenant(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	idA, _ := f.createPair(t, signingAttrs)
	record := []byte(fmt.Sprintf(`{"key_id":%q,"tenant_id":"tenant-c"}`, idA))
	for _, overwrite := range []bool{false, true} {
		if err := f.backend.Save(signingAttrs("tenant-c"), record, backend.FSEXT_PRIVATE_BLOB, overwrite); !errors.Is(err, backend.ErrNotSupported) {
			t.Fatalf("Save(tenant-c, overwrite=%v) error = %v, want ErrNotSupported", overwrite, err)
		}
	}
	if exists, err := storage.KeyExists(ctx, f.config.KeyStorage, "xkms-tenant/tenant-c/"+sharedCN); err != nil || exists {
		t.Fatalf("tenant-c record after refused Save: exists=%v err=%v", exists, err)
	}
	if _, err := f.backend.Signer(ctx, signingAttrs("tenant-c")); err == nil {
		t.Fatal("Signer(tenant-c) after refused Save: no error")
	}
	// Overwriting tenant-a's own record is refused too.
	if err := f.backend.Save(signingAttrs("tenant-a"), []byte(`{"key_id":"other"}`), backend.FSEXT_PRIVATE_BLOB, true); !errors.Is(err, backend.ErrNotSupported) {
		t.Fatalf("Save(tenant-a, overwrite) error = %v, want ErrNotSupported", err)
	}
	signer, err := f.backend.Signer(ctx, signingAttrs("tenant-a"))
	if err != nil {
		t.Fatalf("Signer(tenant-a): %v", err)
	}
	if _, err := signer.Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err != nil {
		t.Fatalf("Sign(tenant-a): %v", err)
	}
	if got := f.kms.last(t, "sign"); got != idA {
		t.Fatalf("Sign(tenant-a) used %s, want %s", got, idA)
	}
}

// A CN with a path segment that could leave the tenant's namespace is
// refused before any record or KMS key is touched.
func TestTenantIsolation_CNPathSegmentsRefused(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	if _, err := f.backend.CreateKey(signingAttrs("")); err != nil {
		t.Fatalf("CreateKey(single-tenant): %v", err)
	}
	for _, tc := range []struct{ tenant, cn string }{
		{"tenant-a", "../../" + sharedCN},
		{"tenant-a", "../tenant-b/" + sharedCN},
		{"tenant-a", "./" + sharedCN},
		{"tenant-a", "a/../" + sharedCN},
		{"tenant-a", "/" + sharedCN},
		{"tenant-a", sharedCN + "/"},
		{"tenant-a", "a//" + sharedCN},
		{"tenant-a", `..\` + sharedCN},
		{"tenant-a", ""},
		{"", "a/../" + sharedCN},
		{"", ".."},
		{"", "/" + sharedCN},
		{"", "a//" + sharedCN},
		{"", sharedCN + "/"},
		{"", "/" + tenantKeySegment + "/tenant-a/" + sharedCN},
		{"", strings.ToUpper(tenantKeySegment) + "/tenant-a/" + sharedCN},
		{"", "Xkms-Tenant"},
	} {
		attrs := signingAttrs(tc.tenant)
		attrs.CN = tc.cn
		if _, err := f.backend.CreateKey(attrs); !errors.Is(err, backend.ErrInvalidAttributes) {
			t.Errorf("CreateKey(tenant %q, cn %q) error = %v, want ErrInvalidAttributes", tc.tenant, tc.cn, err)
		}
		if _, err := f.backend.GetKey(ctx, attrs); !errors.Is(err, backend.ErrInvalidAttributes) {
			t.Errorf("GetKey(tenant %q, cn %q) error = %v, want ErrInvalidAttributes", tc.tenant, tc.cn, err)
		}
		if err := f.backend.DeleteKey(ctx, attrs); !errors.Is(err, backend.ErrInvalidAttributes) {
			t.Errorf("DeleteKey(tenant %q, cn %q) error = %v, want ErrInvalidAttributes", tc.tenant, tc.cn, err)
		}
	}
	f.kms.mu.Lock()
	created := f.kms.next
	f.kms.mu.Unlock()
	if created != 1 {
		t.Fatalf("KMS keys created = %d, want only the single-tenant one", created)
	}
}

// A key created before tenant binding resolves for the one tenant
// Config.LegacyTenantKeys assigns it to, and for no other; that tenant cannot
// hide it behind a new key, lists it as its own, and deletes it under the
// lock on its bare CN.
func TestTenantIsolation_LegacyTenantKeys(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	f.config.LegacyTenantKeys = map[string]string{sharedCN: "tenant-a"}
	legacyKey, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs(""))
	if err != nil {
		t.Fatalf("GenerateSymmetricKey: %v", err)
	}
	keyID := legacyKey.(*awsKMSSymmetricKey).keyID
	// Rewrite the record as one stored before tenant binding.
	meta, err := json.Marshal(map[string]interface{}{"key_id": keyID, "algorithm": string(types.SymmetricAES256GCM)})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveKey(ctx, f.config.KeyStorage, sharedCN, meta); err != nil {
		t.Fatal(err)
	}

	enc, err := f.backend.SymmetricEncrypter(ctx, symmetricAttrs("tenant-a"))
	if err != nil {
		t.Fatalf("SymmetricEncrypter(tenant-a): %v", err)
	}
	if got := enc.(*awsKMSSymmetricEncrypter).keyID; got != keyID {
		t.Fatalf("SymmetricEncrypter(tenant-a) key = %s, want the legacy key %s", got, keyID)
	}
	if _, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs("tenant-b")); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetSymmetricKey(tenant-b) over tenant-a's legacy key: error = %v, want ErrKeyNotFound", err)
	}
	if _, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs("tenant-a")); !errors.Is(err, backend.ErrKeyAlreadyExists) {
		t.Fatalf("GenerateSymmetricKey(tenant-a) over its legacy key: error = %v, want ErrKeyAlreadyExists", err)
	}
	if _, err := f.backend.CreateKey(signingAttrs("tenant-a")); !errors.Is(err, backend.ErrKeyAlreadyExists) {
		t.Fatalf("CreateKey(tenant-a) over its legacy key: error = %v, want ErrKeyAlreadyExists", err)
	}

	keys, err := f.backend.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	var owners []string
	for _, k := range keys {
		if k.CN == sharedCN {
			owners = append(owners, k.TenantID)
		}
	}
	if len(owners) != 1 || owners[0] != "tenant-a" {
		t.Fatalf("ListKeys tenants of %s = %q, want [tenant-a]", sharedCN, owners)
	}
	// ListKeys decides the listed tenant under the lifecycle locks of the
	// tenant's scoped ID and of the bare CN.
	f.backend.leaseWait = 50 * time.Millisecond
	for _, id := range []string{keyRef{tenant: "tenant-a", cn: sharedCN}.id(), sharedCN} {
		held, err := f.backend.lockLifecycle(ctx, id)
		if err != nil {
			t.Fatalf("lock %s: %v", id, err)
		}
		if _, err := f.backend.ListKeys(ctx); !errors.Is(err, errLifecycleBusy) {
			t.Errorf("ListKeys while %s is locked: error = %v, want errLifecycleBusy", id, err)
		}
		if err := held.Unlock(ctx); err != nil {
			t.Fatalf("unlock: %v", err)
		}
	}
	f.backend.leaseWait = 0

	// The operator (no tenant) keeps its access to the assigned record.
	if _, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs("")); err != nil {
		t.Fatalf("GetSymmetricKey(no tenant) of the assigned legacy key: %v", err)
	}

	// Delete takes the lock on the bare CN the record lives at.
	f.backend.leaseWait = 50 * time.Millisecond
	held, err := f.backend.lockLifecycle(ctx, sharedCN)
	if err != nil {
		t.Fatalf("lock %s: %v", sharedCN, err)
	}
	if err := f.backend.DeleteKey(ctx, symmetricAttrs("tenant-a")); !errors.Is(err, errLifecycleBusy) {
		t.Fatalf("DeleteKey(tenant-a) while %s is locked: error = %v, want errLifecycleBusy", sharedCN, err)
	}
	f.kms.mu.Lock()
	deletes := len(f.kms.used["delete"])
	f.kms.mu.Unlock()
	if deletes != 0 {
		t.Fatalf("DeleteKey(tenant-a) reached KMS while %s was locked", sharedCN)
	}
	if err := held.Unlock(ctx); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	if err := f.backend.DeleteKey(ctx, symmetricAttrs("tenant-b")); err == nil {
		f.kms.mu.Lock()
		deletes = len(f.kms.used["delete"])
		f.kms.mu.Unlock()
		if deletes != 0 {
			t.Fatal("DeleteKey(tenant-b) deleted tenant-a's legacy key")
		}
	}
	if err := f.backend.DeleteKey(ctx, symmetricAttrs("tenant-a")); err != nil {
		t.Fatalf("DeleteKey(tenant-a): %v", err)
	}
	if got := f.kms.last(t, "delete"); got != keyID {
		t.Fatalf("DeleteKey(tenant-a) deleted %s, want the legacy key %s", got, keyID)
	}
	if exists, err := storage.KeyExists(ctx, f.config.KeyStorage, sharedCN); err != nil || exists {
		t.Fatalf("legacy record after delete: exists=%v err=%v, want removed", exists, err)
	}
	f.kms.mu.Lock()
	_, aliasKept := f.kms.aliases["alias/"+sharedCN]
	f.kms.mu.Unlock()
	if aliasKept {
		t.Error("DeleteKey(tenant-a) kept the legacy alias")
	}
}

// Even for a CN Config.LegacyTenantKeys assigns to a tenant, a bare record
// written since tenant binding (it carries tenant_bound) is the unscoped
// caller's key and never resolves for the tenant.
func TestTenantIsolation_LegacyTenantKeysRefusesBoundRecord(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	f.config.LegacyTenantKeys = map[string]string{sharedCN: "tenant-a"}
	if _, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs("")); err != nil {
		t.Fatalf("GenerateSymmetricKey(single-tenant): %v", err)
	}
	if _, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs("tenant-a")); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetSymmetricKey(tenant-a) over a bound single-tenant key: error = %v, want ErrKeyNotFound", err)
	}
	if _, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs("")); err != nil {
		t.Fatalf("GetSymmetricKey(single-tenant): %v", err)
	}
}

// Config.Validate refuses a LegacyTenantKeys entry that names no valid
// tenant or no valid unscoped key name.
func TestTenantIsolation_LegacyTenantKeysValidated(t *testing.T) {
	for _, m := range []map[string]string{
		{sharedCN: ""},
		{sharedCN: "a/b"},
		{"": "tenant-a"},
		{"../" + sharedCN: "tenant-a"},
		{tenantKeySegment + "/tenant-b/" + sharedCN: "tenant-a"},
	} {
		config := &Config{Region: "us-east-1", KeyStorage: storage.New(), CertStorage: storage.New(), LegacyTenantKeys: m}
		if _, err := NewBackendWithClient(config, &MockKMSClient{}); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("NewBackendWithClient(LegacyTenantKeys %q) error = %v, want ErrInvalidConfig", m, err)
		}
	}
}

// A CN in the reserved namespace never resolves another tenant's scoped
// record for the caller.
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

// A key stored under its bare CN before tenant binding that
// Config.LegacyTenantKeys assigns to no tenant never looks missing to a
// tenant: lookups and creates of that CN fail closed with
// ErrUnassignedLegacyKey, so a get-or-create caller cannot hide it.
func TestTenantIsolation_UnassignedLegacyKeyRefused(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	meta, err := json.Marshal(map[string]interface{}{"key_id": "pre-upgrade-key", "algorithm": string(types.SymmetricAES256GCM)})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveKey(ctx, f.config.KeyStorage, sharedCN, meta); err != nil {
		t.Fatal(err)
	}
	want := func(op string, err error) {
		t.Helper()
		if !errors.Is(err, ErrUnassignedLegacyKey) || errors.Is(err, backend.ErrKeyNotFound) {
			t.Errorf("%s(tenant-a) error = %v, want ErrUnassignedLegacyKey and not ErrKeyNotFound", op, err)
		}
	}
	_, err = f.backend.GetKey(ctx, signingAttrs("tenant-a"))
	want("GetKey", err)
	_, err = f.backend.GetSymmetricKey(ctx, symmetricAttrs("tenant-a"))
	want("GetSymmetricKey", err)
	_, err = f.backend.CreateKey(signingAttrs("tenant-a"))
	want("CreateKey", err)
	_, err = f.backend.GenerateSymmetricKey(ctx, symmetricAttrs("tenant-a"))
	want("GenerateSymmetricKey", err)
	_, err = f.backend.Get(signingAttrs("tenant-a"), backend.FSEXT_PRIVATE_BLOB)
	want("Get(FSEXT_PRIVATE_BLOB)", err)
	f.kms.mu.Lock()
	created := f.kms.next
	f.kms.mu.Unlock()
	if created != 0 {
		t.Fatalf("KMS keys created = %d, want none", created)
	}

	// Once assigned, the blob path resolves it for that tenant alone.
	f.config.LegacyTenantKeys = map[string]string{sharedCN: "tenant-a"}
	data, err := f.backend.Get(signingAttrs("tenant-a"), backend.FSEXT_PRIVATE_BLOB)
	if err != nil || string(data) != string(meta) {
		t.Fatalf("Get(tenant-a, FSEXT_PRIVATE_BLOB) = %q, %v; want the legacy record", data, err)
	}
	if _, err := f.backend.Get(signingAttrs("tenant-b"), backend.FSEXT_PUBLIC_BLOB); !errors.Is(err, backend.ErrFileNotFound) {
		t.Fatalf("Get(tenant-b, FSEXT_PUBLIC_BLOB) error = %v, want ErrFileNotFound", err)
	}
}


// A bare record stored before tenant binding that the operator lists in
// Config.OperatorKeys is the operator's: a tenant's lookup of that name is
// not found (no ErrUnassignedLegacyKey, which would tell the tenant the
// name exists), the tenant may create its own key of that name, and the
// operator's key stays its own.
func TestTenantIsolation_OperatorKeysNeverTenants(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	opKey, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs(""))
	if err != nil {
		t.Fatalf("GenerateSymmetricKey(operator): %v", err)
	}
	opID := opKey.(*awsKMSSymmetricKey).keyID
	meta, err := json.Marshal(map[string]interface{}{"key_id": opID, "algorithm": string(types.SymmetricAES256GCM)})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveKey(ctx, f.config.KeyStorage, sharedCN, meta); err != nil {
		t.Fatal(err)
	}
	// Unlisted, it is refused as an unassigned legacy key.
	if _, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs("tenant-a")); !errors.Is(err, ErrUnassignedLegacyKey) {
		t.Fatalf("GetSymmetricKey(tenant-a) before operator_keys: error = %v, want ErrUnassignedLegacyKey", err)
	}

	f.config.OperatorKeys = []string{sharedCN}
	if _, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs("tenant-a")); !errors.Is(err, backend.ErrKeyNotFound) || errors.Is(err, ErrUnassignedLegacyKey) {
		t.Fatalf("GetSymmetricKey(tenant-a) over an operator key: error = %v, want ErrKeyNotFound only", err)
	}
	if _, err := f.backend.GetKey(ctx, signingAttrs("tenant-a")); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetKey(tenant-a) over an operator key: error = %v, want ErrKeyNotFound", err)
	}
	own, err := f.backend.GenerateSymmetricKey(ctx, symmetricAttrs("tenant-a"))
	if err != nil {
		t.Fatalf("GenerateSymmetricKey(tenant-a) beside an operator key: %v", err)
	}
	if got := own.(*awsKMSSymmetricKey).keyID; got == opID {
		t.Fatalf("GenerateSymmetricKey(tenant-a) returned the operator key %s", got)
	}
	if err := f.backend.DeleteKey(ctx, symmetricAttrs("tenant-a")); err != nil {
		t.Fatalf("DeleteKey(tenant-a): %v", err)
	}
	if got := f.kms.last(t, "delete"); got == opID {
		t.Fatal("DeleteKey(tenant-a) deleted the operator key")
	}
	got, err := f.backend.GetSymmetricKey(ctx, symmetricAttrs(""))
	if err != nil || got.(*awsKMSSymmetricKey).keyID != opID {
		t.Fatalf("GetSymmetricKey(operator) = %v, %v; want the operator key %s", got, err, opID)
	}
}

// Config.Validate refuses an OperatorKeys entry that is no valid unscoped
// key name or that LegacyTenantKeys also assigns to a tenant.
func TestTenantIsolation_OperatorKeysValidated(t *testing.T) {
	for _, tc := range []struct {
		op     []string
		legacy map[string]string
	}{
		{op: []string{""}},
		{op: []string{"../" + sharedCN}},
		{op: []string{"/" + sharedCN}},
		{op: []string{tenantKeySegment + "/tenant-a/" + sharedCN}},
		{op: []string{sharedCN}, legacy: map[string]string{sharedCN: "tenant-a"}},
	} {
		config := &Config{Region: "us-east-1", KeyStorage: storage.New(), CertStorage: storage.New(), OperatorKeys: tc.op, LegacyTenantKeys: tc.legacy}
		if _, err := NewBackendWithClient(config, &MockKMSClient{}); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("NewBackendWithClient(OperatorKeys %q, LegacyTenantKeys %q) error = %v, want ErrInvalidConfig", tc.op, tc.legacy, err)
		}
	}
	config := &Config{Region: "us-east-1", KeyStorage: storage.New(), CertStorage: storage.New(), OperatorKeys: []string{sharedCN}}
	b, err := NewBackendWithClient(config, &MockKMSClient{})
	if err != nil {
		t.Fatalf("NewBackendWithClient(OperatorKeys %q): %v", config.OperatorKeys, err)
	}
	_ = b.Close()
}

// A bare record carrying a tenant_id, at a CN Config.LegacyTenantKeys
// assigns to that very tenant, is refused with ErrMetadataStorage: it is
// never resolved for the tenant and never reported as not found.
func TestTenantIsolation_LegacyRecordWithTenantIDRefused(t *testing.T) {
	f := newTenantFixture(t)
	ctx := context.Background()
	f.config.LegacyTenantKeys = map[string]string{sharedCN: "tenant-a"}
	for _, owner := range []string{"tenant-a", "tenant-b"} {
		meta, err := json.Marshal(map[string]interface{}{"key_id": "k-" + owner, "tenant_id": owner, "algorithm": string(types.SymmetricAES256GCM)})
		if err != nil {
			t.Fatal(err)
		}
		if err := storage.SaveKey(ctx, f.config.KeyStorage, sharedCN, meta); err != nil {
			t.Fatal(err)
		}
		_, err = f.backend.GetSymmetricKey(ctx, symmetricAttrs("tenant-a"))
		if !errors.Is(err, ErrMetadataStorage) || errors.Is(err, backend.ErrKeyNotFound) {
			t.Errorf("GetSymmetricKey(tenant-a) over a bare record of %s: error = %v, want ErrMetadataStorage", owner, err)
		}
	}
}

//go:build gcpkms

package gcpkms

import (
	"bytes"
	"context"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestListKeys_TenantSymmetricKeyIsUsable: a tenant's symmetric key is
// listed with its AES-256-GCM algorithm, and the listed attributes alone
// get the key and encrypt and decrypt with it under that tenant.
func TestListKeys_TenantSymmetricKeyIsUsable(t *testing.T) {
	ctx := context.Background()
	b, _, _ := tenantCheckBackend(t)
	sym := &types.KeyAttributes{CN: "tenant-sym", TenantID: "tenant-a", KeyType: backend.KEY_TYPE_ENCRYPTION, StoreType: backend.STORE_GCPKMS, SymmetricAlgorithm: types.SymmetricAES256GCM}
	if _, err := b.GenerateSymmetricKey(ctx, sym); err != nil {
		t.Fatalf("GenerateSymmetricKey error = %v", err)
	}

	keys, err := b.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys error = %v", err)
	}
	var listed *types.KeyAttributes
	for _, k := range keys {
		if k.CN == sym.CN {
			listed = k
		}
	}
	if listed == nil {
		t.Fatalf("ListKeys = %v, want %q listed", keys, sym.CN)
	}
	if listed.TenantID != "tenant-a" {
		t.Errorf("listed TenantID = %q, want tenant-a", listed.TenantID)
	}
	if listed.SymmetricAlgorithm != types.SymmetricAES256GCM {
		t.Fatalf("listed SymmetricAlgorithm = %q, want %q", listed.SymmetricAlgorithm, types.SymmetricAES256GCM)
	}

	if _, err := b.GetSymmetricKey(ctx, listed); err != nil {
		t.Fatalf("GetSymmetricKey(listed) error = %v", err)
	}
	enc, err := b.SymmetricEncrypter(ctx, listed)
	if err != nil {
		t.Fatalf("SymmetricEncrypter(listed) error = %v", err)
	}
	plaintext := []byte("tenant symmetric round trip")
	sealed, err := enc.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt error = %v", err)
	}
	got, err := enc.Decrypt(sealed, nil)
	if err != nil {
		t.Fatalf("Decrypt error = %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("Decrypt = %q, want %q", got, plaintext)
	}
}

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

//go:build gcpkms

package gcpkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
)

// plantEmptyImportTarget plants a pre-provisioned CryptoKey with no version
// and no labels, as an operator makes an import target outside go-xkms.
func plantEmptyImportTarget(b *Backend, client *MockKMSClient, cn string) string {
	name := b.cryptoKeyName(cn)
	if client.keys == nil {
		client.keys = make(map[string]*kmspb.CryptoKey)
	}
	if client.versions == nil {
		client.versions = make(map[string][]*kmspb.CryptoKeyVersion)
	}
	client.keys[name] = &kmspb.CryptoKey{
		Name:       name,
		Purpose:    kmspb.CryptoKey_ASYMMETRIC_SIGN,
		ImportOnly: true,
		VersionTemplate: &kmspb.CryptoKeyVersionTemplate{
			Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
		},
	}
	client.versions[name] = []*kmspb.CryptoKeyVersion{}
	return name
}

// The first import into an empty, unlabelled, pre-provisioned target works
// once a system administrator has bound the target with AdoptKey, which
// writes the owner labels alone and no record; before that binding the
// import is refused and nothing reaches Cloud KMS (docs/plans/3292.md n4,
// go-xkms#3292 review round 9, finding 4).
func TestAdoptKey_EmptyImportTarget(t *testing.T) {
	ctx := context.Background()
	b, client, config := tenantCheckBackend(t)
	name := plantEmptyImportTarget(b, client, "target")

	imports := 0
	client.ImportCryptoKeyVersionFunc = func(ctx context.Context, req *kmspb.ImportCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
		imports++
		return &kmspb.CryptoKeyVersion{
			Name:      req.Parent + "/cryptoKeyVersions/1",
			State:     kmspb.CryptoKeyVersion_ENABLED,
			Algorithm: req.Algorithm,
		}, nil
	}
	wrapped := &backend.WrappedKeyMaterial{
		ImportToken: []byte("projects/test-project/locations/us-central1/keyRings/test-keyring/importJobs/job"),
		Algorithm:   backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
		WrappedKey:  []byte{1},
	}
	attrs := tenantAttrs("target", "")

	if err := b.ImportKey(ctx, attrs, wrapped); !errors.Is(err, ErrKeyTenantMismatch) && !errors.Is(err, backend.ErrKeyNotAdopted) {
		t.Fatalf("ImportKey into an unbound target error = %v, want it refused as not ours", err)
	}
	if imports != 0 {
		t.Fatalf("a refused import reached Cloud KMS %d times", imports)
	}

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AdoptKey(ctx, attrs, other.Public()); !errors.Is(err, ErrAdoptedKeyMismatch) {
		t.Fatalf("AdoptKey of an empty target with an expected key error = %v, want ErrAdoptedKeyMismatch", err)
	}
	if hasOurLabel(client.keys[name].Labels) {
		t.Fatal("a refused adoption labelled the target")
	}

	if err := b.AdoptKey(ctx, attrs, nil); err != nil {
		t.Fatalf("AdoptKey of an empty import target: %v", err)
	}
	if !hasOurLabel(client.keys[name].Labels) {
		t.Fatal("the adopted target carries no owner labels")
	}
	if recordExists(t, config, "target") {
		t.Fatal("binding an empty target wrote a metadata record")
	}
	if err := b.AdoptKey(ctx, attrs, nil); err != nil {
		t.Fatalf("a retried AdoptKey of the bound target: %v", err)
	}
	if err := b.ImportKey(ctx, tenantAttrs("target", "tenant-b"), wrapped); !errors.Is(err, ErrKeyTenantMismatch) {
		t.Fatalf("ImportKey by another tenant error = %v, want ErrKeyTenantMismatch", err)
	}

	if err := b.ImportKey(ctx, attrs, wrapped); err != nil {
		t.Fatalf("the first ImportKey into the bound target: %v", err)
	}
	if imports != 1 {
		t.Fatalf("the import reached Cloud KMS %d times, want 1", imports)
	}
	if !recordExists(t, config, "target") {
		t.Fatal("the import wrote no metadata record")
	}
}

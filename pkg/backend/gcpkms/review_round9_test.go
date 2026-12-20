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
	"maps"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
)

// The first import into a pre-provisioned, empty and unlabelled CryptoKey
// (go-xkms#3292 plan n4, review round 9): ImportKey refuses the unlabelled
// target, AdoptKey binds it with the owner labels only, and the owner's
// import then succeeds and writes the record; another tenant's import is
// still refused.
func TestAdoptKey_BindsAnEmptyImportTarget(t *testing.T) {
	ctx := context.Background()
	wrapped := &backend.WrappedKeyMaterial{
		ImportToken: []byte("projects/test-project/locations/us-central1/keyRings/test-keyring/importJobs/job"),
		Algorithm:   backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
		WrappedKey:  []byte{1},
	}
	for _, tenant := range []string{"", "tenant-a"} {
		t.Run("tenant "+tenant, func(t *testing.T) {
			b, client, config := tenantCheckBackend(t)
			const cn = "import-target"
			client.PutEmptyCryptoKey(&kmspb.CryptoKey{
				Name:            b.cryptoKeyName(cn),
				Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
				VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256},
				ImportOnly:      true,
			})
			imports := 0
			client.ImportCryptoKeyVersionFunc = func(ctx context.Context, req *kmspb.ImportCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
				imports++
				return &kmspb.CryptoKeyVersion{Name: req.Parent + "/cryptoKeyVersions/1", State: kmspb.CryptoKeyVersion_ENABLED, Algorithm: req.Algorithm}, nil
			}
			attrs := tenantAttrs(cn, tenant)

			if err := b.ImportKey(ctx, attrs, wrapped); !errors.Is(err, ErrKeyTenantMismatch) {
				t.Fatalf("ImportKey into an unlabelled target = %v, want ErrKeyTenantMismatch", err)
			}

			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if err := b.AdoptKey(ctx, attrs, other.Public()); !errors.Is(err, ErrAdoptedKeyMismatch) {
				t.Fatalf("AdoptKey of an empty target with an expected key = %v, want ErrAdoptedKeyMismatch", err)
			}
			if len(labelsOf(t, b, client, cn)) != 0 {
				t.Fatal("a refused adoption labelled the target")
			}

			if err := b.AdoptKey(ctx, attrs, nil); err != nil {
				t.Fatalf("AdoptKey of an empty target = %v", err)
			}
			if got, want := labelsOf(t, b, client, cn), ownerLabels(nil, tenant); !maps.Equal(got, want) {
				t.Fatalf("labels after adoption = %v, want %v", got, want)
			}
			if recordExists(t, config, cn) {
				t.Fatal("binding an empty target wrote a record: the import writes it")
			}
			if err := b.AdoptKey(ctx, attrs, nil); err != nil {
				t.Fatalf("AdoptKey retry over the bound empty target = %v", err)
			}

			if err := b.ImportKey(ctx, tenantAttrs(cn, "tenant-b"), wrapped); !errors.Is(err, ErrKeyTenantMismatch) {
				t.Fatalf("another tenant's ImportKey = %v, want ErrKeyTenantMismatch", err)
			}
			if imports != 0 {
				t.Fatalf("refused imports reached Cloud KMS %d times", imports)
			}
			if err := b.ImportKey(ctx, attrs, wrapped); err != nil {
				t.Fatalf("the owner's first ImportKey = %v", err)
			}
			if imports != 1 || !recordExists(t, config, cn) {
				t.Fatalf("the owner's import: %d imports, record %v; want 1 and a record", imports, recordExists(t, config, cn))
			}
		})
	}
}

// A CryptoKey with versions is never bound as an empty target: a failed
// version listing refuses the adoption and writes no label.
func TestAdoptKey_EmptyTargetListingFailureRefused(t *testing.T) {
	b, client, _ := tenantCheckBackend(t)
	const cn = "import-target-unlisted"
	client.PutEmptyCryptoKey(&kmspb.CryptoKey{
		Name:            b.cryptoKeyName(cn),
		Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
		VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256},
	})
	client.ListCryptoKeyVersionsFunc = func(ctx context.Context, req *kmspb.ListCryptoKeyVersionsRequest, opts ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
		return nil, errors.New("listing unavailable")
	}
	if err := b.AdoptKey(context.Background(), tenantAttrs(cn, ""), nil); !errors.Is(err, ErrKeyRetrievalFailed) {
		t.Fatalf("AdoptKey with a failed listing = %v, want ErrKeyRetrievalFailed", err)
	}
	if len(labelsOf(t, b, client, cn)) != 0 {
		t.Fatal("a refused adoption labelled the target")
	}
}

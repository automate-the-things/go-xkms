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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Row ca-continuity (#3061), slice 2: a key that lives in KMS outlives the
// metadata record that names it. After the record is lost, AdoptKey finds
// the key again by its fixed alias, checks it is the key asked for, and
// writes the record back, so a CA starting on an empty store signs with the
// same remote key rather than creating another one.

var _ types.KeyAdopter = (*Backend)(nil)

// describeAs makes the fake report the key's spec and usage, as real KMS
// does in DescribeKey.
func describeAs(fake *aliasKMS, spec awstypes.KeySpec, usage awstypes.KeyUsageType) {
	describe := fake.DescribeKeyFunc
	fake.DescribeKeyFunc = func(ctx context.Context, params *kms.DescribeKeyInput, optFns ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
		out, err := describe(ctx, params, optFns...)
		if err != nil {
			return nil, err
		}
		out.KeyMetadata.KeySpec = spec
		out.KeyMetadata.KeyUsage = usage
		return out, nil
	}
}

func adoptAttrs(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{CN: cn, KeyType: backend.KEY_TYPE_SIGNING, KeyAlgorithm: x509.ECDSA, StoreType: backend.STORE_AWSKMS}
}

func TestAdoptKey_AfterMetadataLoss(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	describeAs(fake, awstypes.KeySpecEccNistP256, awstypes.KeyUsageTypeSignVerify)
	attrs := adoptAttrs("continuity-root")

	before := newAliasReleaseBackend(t, fake)
	keyID, err := before.CreateKey(attrs)
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	signer, err := before.Signer(ctx, attrs)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}

	// The metadata store is wiped; the key stays in KMS.
	after := newAliasReleaseBackend(t, fake)
	if _, err := after.GetKey(ctx, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetKey() on the wiped store error = %v, want ErrKeyNotFound", err)
	}
	if err := after.AdoptKey(ctx, attrs, nil); err != nil {
		t.Fatalf("AdoptKey: %v", err)
	}
	if _, err := after.GetKey(ctx, attrs); err != nil {
		t.Fatalf("GetKey() after AdoptKey: %v", err)
	}
	adopted, err := after.Signer(ctx, attrs)
	if err != nil {
		t.Fatalf("Signer() after AdoptKey: %v", err)
	}
	if got := adopted.(*kmsSigner).keyID; got != keyID {
		t.Fatalf("adopted key ID = %q, want the original %q", got, keyID)
	}
	pub, ok := signer.Public().(interface{ Equal(x crypto.PublicKey) bool })
	if !ok || !pub.Equal(adopted.Public()) {
		t.Fatal("the adopted key's public key differs from the original")
	}
	fake.mu.Lock()
	created := fake.next
	fake.mu.Unlock()
	if created != 1 {
		t.Fatalf("KMS keys created = %d, want 1: adoption must not create a key", created)
	}
	if err := after.AdoptKey(ctx, attrs, nil); err != nil {
		t.Fatalf("second AdoptKey on a key with a record: %v", err)
	}
}

func TestAdoptKey_WrongAlgorithmRefused(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		spec  awstypes.KeySpec
		usage awstypes.KeyUsageType
	}{
		{"other algorithm", awstypes.KeySpecRsa2048, awstypes.KeyUsageTypeSignVerify},
		{"other curve", awstypes.KeySpecEccNistP384, awstypes.KeyUsageTypeSignVerify},
		{"other usage", awstypes.KeySpecEccNistP256, awstypes.KeyUsageTypeEncryptDecrypt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newAliasKMS(t)
			describeAs(fake, tc.spec, tc.usage)
			attrs := adoptAttrs("continuity-root")
			if _, err := newAliasReleaseBackend(t, fake).CreateKey(attrs); err != nil {
				t.Fatalf("CreateKey: %v", err)
			}

			after := newAliasReleaseBackend(t, fake)
			if err := after.AdoptKey(ctx, attrs, nil); !errors.Is(err, ErrAdoptedKeyMismatch) {
				t.Fatalf("AdoptKey error = %v, want ErrAdoptedKeyMismatch", err)
			}
			if _, err := after.GetKey(ctx, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
				t.Fatalf("GetKey() after a refused adoption error = %v, want ErrKeyNotFound: no record is written", err)
			}
		})
	}
}

func TestAdoptKey_NoRemoteKey(t *testing.T) {
	fake := newAliasKMS(t)
	b := newAliasReleaseBackend(t, fake)
	if err := b.AdoptKey(context.Background(), adoptAttrs("never-created"), nil); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("AdoptKey error = %v, want ErrKeyNotFound", err)
	}
}

// notComparable is a public key with no Equal method.
type notComparable struct{}

// TestAdoptKey_ExpectedPublicKey (go-xkms#3292 review round 8): AdoptKey
// compares the KMS key's public key with expected before it writes the
// record. The matching key is adopted; another key, or an expected key with
// no Equal method, is refused with ErrAdoptedKeyMismatch and leaves the
// metadata record absent.
func TestAdoptKey_ExpectedPublicKey(t *testing.T) {
	ctx := context.Background()
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	setup := func(t *testing.T) (*Backend, *types.KeyAttributes, crypto.PublicKey) {
		t.Helper()
		fake := newAliasKMS(t)
		describeAs(fake, awstypes.KeySpecEccNistP256, awstypes.KeyUsageTypeSignVerify)
		attrs := adoptAttrs("expected-root")
		before := newAliasReleaseBackend(t, fake)
		if _, err := before.CreateKey(attrs); err != nil {
			t.Fatalf("CreateKey: %v", err)
		}
		signer, err := before.Signer(ctx, attrs)
		if err != nil {
			t.Fatalf("Signer: %v", err)
		}
		return newAliasReleaseBackend(t, fake), attrs, signer.Public()
	}

	t.Run("matching key adopted", func(t *testing.T) {
		after, attrs, pub := setup(t)
		if err := after.AdoptKey(ctx, attrs, pub); err != nil {
			t.Fatalf("AdoptKey with the matching key: %v", err)
		}
		if _, err := after.GetKey(ctx, attrs); err != nil {
			t.Fatalf("GetKey() after AdoptKey: %v", err)
		}
	})

	t.Run("retry over a written record checks the expected key", func(t *testing.T) {
		after, attrs, pub := setup(t)
		if err := after.AdoptKey(ctx, attrs, pub); err != nil {
			t.Fatalf("AdoptKey with the matching key: %v", err)
		}
		if err := after.AdoptKey(ctx, attrs, other.Public()); !errors.Is(err, ErrAdoptedKeyMismatch) {
			t.Fatalf("AdoptKey retry with another key error = %v, want ErrAdoptedKeyMismatch", err)
		}
		if err := after.AdoptKey(ctx, attrs, notComparable{}); !errors.Is(err, ErrAdoptedKeyMismatch) {
			t.Fatalf("AdoptKey retry with a key without Equal error = %v, want ErrAdoptedKeyMismatch", err)
		}
		if err := after.AdoptKey(ctx, attrs, pub); err != nil {
			t.Fatalf("AdoptKey retry with the matching key: %v", err)
		}
		if err := after.AdoptKey(ctx, attrs, nil); err != nil {
			t.Fatalf("AdoptKey retry with no expected key: %v", err)
		}
	})

	for name, expected := range map[string]crypto.PublicKey{
		"other key refused":         other.Public(),
		"key without Equal refused": notComparable{},
	} {
		t.Run(name, func(t *testing.T) {
			after, attrs, _ := setup(t)
			if err := after.AdoptKey(ctx, attrs, expected); !errors.Is(err, ErrAdoptedKeyMismatch) {
				t.Fatalf("AdoptKey error = %v, want ErrAdoptedKeyMismatch", err)
			}
			if _, err := after.GetKey(ctx, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
				t.Fatalf("GetKey() after a refused adoption error = %v, want ErrKeyNotFound: no record is written", err)
			}
		})
	}
}

func TestGenerateKey_ExternalCustodyFailsWithoutAlias(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	refuse := errors.New("AccessDeniedException: kms:CreateAlias")
	fake.CreateAliasFunc = func(ctx context.Context, params *kms.CreateAliasInput, optFns ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
		return nil, refuse
	}
	attrs := adoptAttrs("continuity-root")
	attrs.Custody = types.KeyCustodyModeExternal

	b := newAliasReleaseBackend(t, fake)
	if _, err := b.CreateKey(attrs); !errors.Is(err, refuse) {
		t.Fatalf("CreateKey error = %v, want the CreateAlias failure: an external key with no alias cannot be found again", err)
	}
	if _, err := b.GetKey(ctx, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetKey() after the failed create error = %v, want ErrKeyNotFound", err)
	}

	// A key in local custody keeps today's behaviour: the alias is optional.
	local := adoptAttrs("local-key")
	if _, err := newAliasReleaseBackend(t, fake).CreateKey(local); err != nil {
		t.Fatalf("CreateKey in local custody: %v", err)
	}
}

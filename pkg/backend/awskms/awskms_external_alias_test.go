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
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// apiRefusal is an answer of AWS KMS that has no type of its own in the SDK.
type apiRefusal struct{ code string }

func (e *apiRefusal) Error() string     { return e.code + ": made up for this test" }
func (e *apiRefusal) ErrorCode() string { return e.code }

func externalSymmetricAttrs(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN: cn, KeyType: backend.KEY_TYPE_ENCRYPTION, StoreType: backend.STORE_AWSKMS,
		SymmetricAlgorithm: types.SymmetricAES256GCM, Custody: types.KeyCustodyModeExternal,
	}
}

// scheduledKeys returns the IDs of the keys scheduled for deletion.
func scheduledKeys(fake *aliasKMS) []string {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	ids := []string{}
	for id := range fake.pending {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// A failed CreateAlias does not tell whether the alias was made, so only the
// key the alias does not name may be scheduled for deletion.
func TestExternalCustody_FailedAliasDeletesOnlyAnUnnamedKey(t *testing.T) {
	const cn = "external-wrap"
	lost := errors.New("connection reset before the answer came")
	lookupFault := errors.New("lookup fault")
	denied := &apiRefusal{code: "AccessDeniedException"}

	type createAlias = func(context.Context, *kms.CreateAliasInput, ...func(*kms.Options)) (*kms.CreateAliasOutput, error)
	refuseWith := func(err error) func(*aliasKMS, context.CancelFunc) {
		return func(fake *aliasKMS, _ context.CancelFunc) {
			fake.CreateAliasFunc = func(context.Context, *kms.CreateAliasInput, ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
				return nil, err
			}
		}
	}
	// madeThen carries out the call and answers with what after returns.
	madeThen := func(after func(made createAlias, ctx context.Context, in *kms.CreateAliasInput, cancel context.CancelFunc) error) func(*aliasKMS, context.CancelFunc) {
		return func(fake *aliasKMS, cancel context.CancelFunc) {
			made := fake.CreateAliasFunc
			fake.CreateAliasFunc = func(ctx context.Context, in *kms.CreateAliasInput, opts ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
				if _, err := made(ctx, in, opts...); err != nil {
					return nil, err
				}
				return nil, after(made, ctx, in, cancel)
			}
		}
	}
	failLookup := func(fake *aliasKMS) {
		fake.DescribeKeyFunc = func(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
			return nil, lookupFault
		}
	}

	cases := []struct {
		name      string
		setup     func(*aliasKMS, context.CancelFunc)
		wantErr   []error // none: the creation succeeds
		wantNamed bool    // the error names the key and the alias
		scheduled []string
	}{
		{
			name: "alias made, answer lost",
			setup: madeThen(func(createAlias, context.Context, *kms.CreateAliasInput, context.CancelFunc) error {
				return lost
			}),
		},
		{
			name: "alias made, retry finds it taken",
			setup: madeThen(func(made createAlias, ctx context.Context, in *kms.CreateAliasInput, _ context.CancelFunc) error {
				_, err := made(ctx, in)
				return err
			}),
		},
		{
			name: "alias made, caller's context ended",
			setup: madeThen(func(_ createAlias, ctx context.Context, _ *kms.CreateAliasInput, cancel context.CancelFunc) error {
				cancel()
				return context.Canceled
			}),
		},
		{
			name: "another process's key holds the alias",
			setup: func(fake *aliasKMS, _ context.CancelFunc) {
				fake.pub["key-of-another-process"] = nil
				fake.aliases["alias/"+cn] = "key-of-another-process"
			},
			wantErr:   []error{backend.ErrKeyAlreadyExists},
			scheduled: []string{"key-1"},
		},
		{
			name: "lookup fails",
			setup: func(fake *aliasKMS, cancel context.CancelFunc) {
				refuseWith(denied)(fake, cancel)
				failLookup(fake)
			},
			wantErr:   []error{denied, lookupFault},
			wantNamed: true,
		},
		{
			name: "lookup answers without a key",
			setup: func(fake *aliasKMS, cancel context.CancelFunc) {
				refuseWith(denied)(fake, cancel)
				fake.DescribeKeyFunc = func(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
					return &kms.DescribeKeyOutput{}, nil
				}
			},
			wantErr:   []error{denied, ErrMalformedResponse},
			wantNamed: true,
		},
		{
			name:      "answer lost, no alias seen",
			setup:     refuseWith(lost),
			wantErr:   []error{lost},
			wantNamed: true,
		},
		{
			name:      "fault inside AWS KMS, no alias seen",
			setup:     refuseWith(&awstypes.KMSInternalException{}),
			wantNamed: true,
			wantErr:   []error{},
		},
		{
			name:      "alias taken, not visible yet",
			setup:     refuseWith(&awstypes.AlreadyExistsException{}),
			wantErr:   []error{backend.ErrKeyAlreadyExists},
			wantNamed: true,
		},
		{
			name:      "plain refusal",
			setup:     refuseWith(denied),
			wantErr:   []error{denied},
			scheduled: []string{"key-1"},
		},
	}
	creators := []struct {
		name   string
		create func(context.Context, *Backend) error
	}{
		{name: "symmetric", create: func(ctx context.Context, b *Backend) error {
			_, err := b.GenerateSymmetricKey(ctx, externalSymmetricAttrs(cn))
			return err
		}},
		{name: "asymmetric", create: func(_ context.Context, b *Backend) error {
			attrs := adoptAttrs(cn)
			attrs.Custody = types.KeyCustodyModeExternal
			_, err := b.CreateKey(attrs)
			return err
		}},
	}
	for _, creator := range creators {
		for _, tc := range cases {
			t.Run(creator.name+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				fake := newAliasKMS(t)
				tc.setup(fake, cancel)
				lookup := fake.DescribeKeyFunc
				fake.DescribeKeyFunc = func(ctx context.Context, in *kms.DescribeKeyInput, opts ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
					if err := ctx.Err(); err != nil {
						return nil, err
					}
					if _, bounded := ctx.Deadline(); !bounded {
						t.Error("the alias lookup has no deadline")
					}
					return lookup(ctx, in, opts...)
				}

				err := creator.create(ctx, newAliasReleaseBackend(t, fake))
				if tc.wantErr == nil && err != nil {
					t.Fatalf("create error = %v, want success: the alias names the new key", err)
				}
				if tc.wantErr != nil && err == nil {
					t.Fatal("create succeeded, want an error")
				}
				for _, want := range tc.wantErr {
					if !errors.Is(err, want) {
						t.Errorf("create error = %v, want it to match %v", err, want)
					}
				}
				if tc.wantNamed && (!strings.Contains(err.Error(), "key-1") || !strings.Contains(err.Error(), "alias/"+cn)) {
					t.Errorf("create error = %v, want it to name key-1 and alias/%s", err, cn)
				}
				if got := scheduledKeys(fake); !slices.Equal(got, tc.scheduled) {
					t.Errorf("keys scheduled for deletion = %v, want %v", got, tc.scheduled)
				}
			})
		}
	}
}

func TestGenerateSymmetricKey_KeyTypeTagIsReadable(t *testing.T) {
	fake := newAliasKMS(t)
	create := fake.CreateKeyFunc
	tags := map[string]string{}
	fake.CreateKeyFunc = func(ctx context.Context, in *kms.CreateKeyInput, opts ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
		for _, tag := range in.Tags {
			tags[aws.ToString(tag.TagKey)] = aws.ToString(tag.TagValue)
		}
		return create(ctx, in, opts...)
	}
	attrs := externalSymmetricAttrs("tagged")
	if _, err := newAliasReleaseBackend(t, fake).GenerateSymmetricKey(context.Background(), attrs); err != nil {
		t.Fatalf("GenerateSymmetricKey: %v", err)
	}
	if got, want := tags["KeyType"], attrs.KeyType.String(); got != want {
		t.Fatalf("KeyType tag = %q, want %q", got, want)
	}
}

func TestAdoptKey_SymmetricKeyHasAEADLimits(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	describeAs(fake, awstypes.KeySpecSymmetricDefault, awstypes.KeyUsageTypeEncryptDecrypt)
	fake.EncryptFunc = func(context.Context, *kms.EncryptInput, ...func(*kms.Options)) (*kms.EncryptOutput, error) {
		return &kms.EncryptOutput{CiphertextBlob: []byte("sealed")}, nil
	}
	attrs := externalSymmetricAttrs("limited")
	if _, err := newAliasReleaseBackend(t, fake).GenerateSymmetricKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateSymmetricKey: %v", err)
	}

	for name, limits := range map[string]*types.AEADOptions{"own": {BytesTracking: true, BytesTrackingLimit: 64}, "default": nil} {
		t.Run(name, func(t *testing.T) {
			adopted := *attrs
			adopted.AEADOptions = limits
			want := limits
			if want == nil {
				want = types.DefaultAEADOptions()
			}
			b := newAliasReleaseBackend(t, fake)
			if err := b.AdoptKey(ctx, &adopted); err != nil {
				t.Fatalf("AdoptKey: %v", err)
			}
			got, err := b.tracker.GetAEADOptions(attrs.ID())
			if err != nil || got == nil {
				t.Fatalf("AEAD options after AdoptKey = %v, %v, want those of the key", got, err)
			}
			if got.BytesTrackingLimit != want.BytesTrackingLimit || got.BytesTracking != want.BytesTracking {
				t.Fatalf("AEAD options after AdoptKey = %+v, want %+v", got, want)
			}

			encrypter, err := b.SymmetricEncrypter(ctx, attrs)
			if err != nil {
				t.Fatalf("SymmetricEncrypter: %v", err)
			}
			if _, err := encrypter.Encrypt(make([]byte, 64), nil); err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			if count, err := b.tracker.GetBytesEncrypted(attrs.ID()); err != nil || count != 64 {
				t.Fatalf("byte count after one write = %d, %v, want 64", count, err)
			}
			if _, err := encrypter.Encrypt([]byte{1}, nil); (err != nil) != (limits != nil) {
				t.Fatalf("write past 64 bytes: %v, want it refused only by the key's own limit", err)
			}
		})
	}
}

func TestAdoptKey_KeepsHeldAEADOptionsAndCount(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	describeAs(fake, awstypes.KeySpecSymmetricDefault, awstypes.KeyUsageTypeEncryptDecrypt)
	attrs := externalSymmetricAttrs("counted")
	if _, err := newAliasReleaseBackend(t, fake).GenerateSymmetricKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateSymmetricKey: %v", err)
	}

	b := newAliasReleaseBackend(t, fake)
	held := &types.AEADOptions{BytesTracking: true, BytesTrackingLimit: 100}
	if err := b.tracker.SetAEADOptions(attrs.ID(), held); err != nil {
		t.Fatalf("SetAEADOptions: %v", err)
	}
	if err := b.tracker.IncrementBytes(attrs.ID(), 40); err != nil {
		t.Fatalf("IncrementBytes: %v", err)
	}
	// The first call adopts the key, the second finds its record.
	for range 2 {
		if err := b.AdoptKey(ctx, attrs); err != nil {
			t.Fatalf("AdoptKey: %v", err)
		}
		opts, err := b.tracker.GetAEADOptions(attrs.ID())
		if err != nil || opts == nil || opts.BytesTrackingLimit != held.BytesTrackingLimit {
			t.Fatalf("AEAD options after AdoptKey = %+v, %v, want the held %+v", opts, err, held)
		}
		if count, err := b.tracker.GetBytesEncrypted(attrs.ID()); err != nil || count != 40 {
			t.Fatalf("byte count after AdoptKey = %d, %v, want the held 40", count, err)
		}
	}
}

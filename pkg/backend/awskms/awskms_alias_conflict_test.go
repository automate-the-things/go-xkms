//go:build awskms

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

package awskms

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestGenerateKey_AliasTakenByAnotherDeployment covers two deployments that
// create a key of the same name in one account. The one that must find its key
// by the alias again fails with ErrKeyAlreadyExists, records nothing and
// schedules the deletion of the key it made, and of no other. For any other
// caller the alias stays optional (go-xkms#3061).
func TestGenerateKey_AliasTakenByAnotherDeployment(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	first := newAliasReleaseBackend(t, fake)
	if _, err := first.GenerateKey(ctx, adoptAttrs("tls-server")); err != nil {
		t.Fatalf("first deployment: %v", err)
	}

	strict := adoptAttrs("tls-server")
	strict.Custody = types.KeyCustodyModeExternal
	second := newAliasReleaseBackend(t, fake)
	_, err := second.GenerateKey(ctx, strict)
	if !errors.Is(err, backend.ErrKeyAlreadyExists) {
		t.Fatalf("GenerateKey() error = %v, want ErrKeyAlreadyExists", err)
	}
	var taken *awstypes.AlreadyExistsException
	if !errors.As(err, &taken) {
		t.Fatalf("GenerateKey() error = %v, want the answer of the service in its chain", err)
	}
	if len(fake.pending) != 1 || !fake.pending["key-2"] {
		t.Fatalf("keys pending deletion = %v, want only key-2, which the losing create made", fake.pending)
	}
	if _, err := second.GetKey(ctx, strict); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetKey() after the lost create error = %v, want ErrKeyNotFound", err)
	}
	if _, err := first.Signer(ctx, adoptAttrs("tls-server")); err != nil {
		t.Fatalf("the first deployment's key: %v", err)
	}

	optional := newAliasReleaseBackend(t, fake)
	if _, err := optional.GenerateKey(ctx, adoptAttrs("tls-server")); err != nil {
		t.Fatalf("a caller for which the alias is optional: %v", err)
	}
	if len(fake.pending) != 1 {
		t.Fatalf("keys pending deletion = %v, want no further one", fake.pending)
	}
}

// TestGenerateKey_AliasAndCleanupFail covers a key that gets neither its
// alias nor its deletion. The error carries both causes and the ID of the key
// left behind, and the next create deletes that key before it makes another
// one, so failing starts do not pile up keys (go-xkms#3061).
func TestGenerateKey_AliasAndCleanupFail(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		aliasErr error
		want     error
	}{
		"alias denied": {aliasErr: errors.New("no kms:CreateAlias")},
		"alias taken":  {aliasErr: &awstypes.AlreadyExistsException{}, want: backend.ErrKeyAlreadyExists},
	} {
		t.Run(name, func(t *testing.T) {
			denied := errors.New("no kms:ScheduleKeyDeletion")
			fake := newAliasKMS(t)
			createAlias, schedule := fake.CreateAliasFunc, fake.ScheduleKeyDeletionFunc
			fake.CreateAliasFunc = func(context.Context, *kms.CreateAliasInput, ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
				return nil, tc.aliasErr
			}
			fake.ScheduleKeyDeletionFunc = func(context.Context, *kms.ScheduleKeyDeletionInput, ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
				return nil, denied
			}
			attrs := adoptAttrs("tls-server")
			attrs.Custody = types.KeyCustodyModeExternal
			b := newAliasReleaseBackend(t, fake)

			_, err := b.GenerateKey(ctx, attrs)
			if !errors.Is(err, tc.aliasErr) || !errors.Is(err, denied) {
				t.Fatalf("GenerateKey() error = %v, want both %v and %v", err, tc.aliasErr, denied)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("GenerateKey() error = %v, want %v", err, tc.want)
			}
			if !strings.Contains(err.Error(), "key-1") {
				t.Fatalf("GenerateKey() error = %v, want the ID of the key left behind", err)
			}

			if _, err := b.GenerateKey(ctx, attrs); !errors.Is(err, denied) || !strings.Contains(err.Error(), "key-1") {
				t.Fatalf("second GenerateKey() error = %v, want the deletion of key-1 to fail again", err)
			}
			if fake.next != 1 {
				t.Fatalf("%d keys were made, want no further one while the first is left behind", fake.next)
			}
			if keys, err := b.ListKeys(ctx); err != nil || len(keys) != 0 {
				t.Fatalf("ListKeys() = %v, %v, want no key", keys, err)
			}

			fake.CreateAliasFunc, fake.ScheduleKeyDeletionFunc = createAlias, schedule
			for range 2 {
				if _, err := b.GenerateKey(ctx, attrs); err != nil && !errors.Is(err, backend.ErrKeyAlreadyExists) {
					t.Fatalf("GenerateKey() with the permissions: %v", err)
				}
			}
			if !fake.pending["key-1"] || fake.pending["key-2"] {
				t.Fatalf("keys pending deletion = %v, want key-1 and not the named key-2", fake.pending)
			}
		})
	}
}

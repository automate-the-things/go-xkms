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
	"testing"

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

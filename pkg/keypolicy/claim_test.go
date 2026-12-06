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

package keypolicy

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

func TestClaimIsExclusiveAcrossStores(t *testing.T) {
	daos := testutil.NewMemoryDAOFactory()
	nodeA, err := NewStore(daos)
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := NewStore(daos)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now()

	release, err := nodeA.Claim(ctx, "", "software", "k1", now)
	if err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if _, err := nodeB.Claim(ctx, "", "software", "k1", now); !errors.Is(err, ErrDeletionInProgress) {
		t.Fatalf("claim held by another store: err = %v, want ErrDeletionInProgress", err)
	}
	if _, err := nodeB.Claim(ctx, "acme", "software", "k1", now); err != nil {
		t.Fatalf("another tenant's key is claimed independently: %v", err)
	}
	release()
	releaseB, err := nodeB.Claim(ctx, "", "software", "k1", now)
	if err != nil {
		t.Fatalf("claim after release: %v", err)
	}
	releaseB()
}

func TestClaimExpiredIsTakenOver(t *testing.T) {
	daos := testutil.NewMemoryDAOFactory()
	nodeA, err := NewStore(daos)
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := NewStore(daos)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now()

	releaseA, err := nodeA.Claim(ctx, "", "software", "k1", now)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(ClaimTTL + time.Second)
	releaseB, err := nodeB.Claim(ctx, "", "software", "k1", later)
	if err != nil {
		t.Fatalf("expired claim: err = %v, want a takeover", err)
	}
	releaseA()
	if _, err := nodeA.Claim(ctx, "", "software", "k1", later); !errors.Is(err, ErrDeletionInProgress) {
		t.Fatalf("a stale holder's release frees only its own claim: err = %v", err)
	}
	releaseB()
}

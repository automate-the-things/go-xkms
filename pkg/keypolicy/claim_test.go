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

func TestClaimAfterManyExpiredHolders(t *testing.T) {
	store, err := NewStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	at := time.Now()

	// Each holder stops without releasing; the next takes its claim over.
	for holder := 0; holder < 17; holder++ {
		if _, err := store.Claim(ctx, "", "software", "k1", at); err != nil {
			t.Fatalf("holder %d: %v", holder, err)
		}
		at = at.Add(ClaimTTL + time.Second)
	}
	release, err := store.Claim(ctx, "", "software", "k1", at)
	if err != nil {
		t.Fatalf("claim after 17 stopped holders: %v", err)
	}
	if _, err := store.Claim(ctx, "", "software", "k1", at); !errors.Is(err, ErrDeletionInProgress) {
		t.Fatalf("the claim taken over is held: err = %v", err)
	}
	release()
	release, err = store.Claim(ctx, "", "software", "k1", at)
	if err != nil {
		t.Fatalf("claim after release: %v", err)
	}
	release()
}

func TestClaimCollapsesAnExpiredChain(t *testing.T) {
	store, err := NewStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	at := time.Now()
	name, err := recordName("", "software", "k1")
	if err != nil {
		t.Fatal(err)
	}

	// Earlier releases took an expired claim over by storing a successor
	// under name@<token of the claim taken over>; seed such a chain, every
	// holder stopped.
	expired := at.Add(-time.Minute).Unix()
	at0, tokens := name, []string{"t0", "t1", "t2", "t3"}
	for _, token := range tokens {
		stored, err := store.claims.SaveIfAbsent(ctx, &claimEntity{Name: at0, Token: token, ExpiresAt: expired})
		if err != nil || !stored {
			t.Fatalf("seed %s: stored=%v err=%v", at0, stored, err)
		}
		at0 = name + "@" + token
	}

	release, err := store.Claim(ctx, "", "software", "k1", at)
	if err != nil {
		t.Fatalf("claim over an expired chain: %v", err)
	}
	if n, err := store.claims.Count(ctx); err != nil || n != 1 {
		t.Fatalf("claim records held = %d (err %v), want 1", n, err)
	}
	release()
	if n, err := store.claims.Count(ctx); err != nil || n != 0 {
		t.Fatalf("claim records after release = %d (err %v), want 0", n, err)
	}
}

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

package appraisal

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// embeddingListStore is a store adapter that embeds the trust-root store:
// it reports the store's list positions but has no snapshot method.
type embeddingListStore struct {
	*truststore.DAOStore
}

// failingPositionsStore is an embedding adapter whose list positions cannot
// be read.
type failingPositionsStore struct {
	*truststore.DAOStore
}

var errPositionsUnreadable = errors.New("list positions unreadable")

func (failingPositionsStore) RootListPositions() ([]truststore.RootListPosition, error) {
	return nil, errPositionsUnreadable
}

// A verdict judged through an adapter embedding the trust-root store
// reports the signed list that decided it, as the store itself does: list 1
// withdraws the ak-root and list 2 carries it again.
func TestVerifier_EmbeddingAdapterReportsTheListPosition(t *testing.T) {
	w, store, auth := newListedWorld(t)
	w.withPlatformRoots(t, embeddingListStore{DAOStore: store})

	check := func(wantSeq uint64, wantVerified bool) {
		t.Helper()
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, w.quoteRequest(t))
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		if result.Verified != wantVerified {
			t.Fatalf("verified=%v under list %d, want %v", result.Verified, wantSeq, wantVerified)
		}
		if len(result.TrustRootLists) != 1 || result.TrustRootLists[0].Sequence != wantSeq {
			t.Fatalf("appraisal reported list positions %+v, want list %d", result.TrustRootLists, wantSeq)
		}
	}
	check(1, false)
	if _, err := store.ApplyRootList(w.ctx, auth.authority(), auth.list(t, 2, w.akCA.Certificate)); err != nil {
		t.Fatal(err)
	}
	check(2, true)
}

// An adapter whose list positions cannot be read fails the appraisal: a
// list-governed verdict is never reported without its position.
func TestVerifier_EmbeddingAdapterPositionErrorFailsTheAppraisal(t *testing.T) {
	w, store, _ := newListedWorld(t)
	w.withPlatformRoots(t, failingPositionsStore{DAOStore: store})

	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, w.quoteRequest(t))
	if !errors.Is(err, errPositionsUnreadable) {
		t.Fatalf("AppraiseQuote = %+v, %v; want the position read error", result, err)
	}
}

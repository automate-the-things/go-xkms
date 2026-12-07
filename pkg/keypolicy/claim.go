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
	"crypto/rand"
	"encoding/hex"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

const (
	// ClaimTTL is how long a claim whose holder stopped keeps other holders out.
	ClaimTTL = 15 * time.Minute

	// claimEntityType is the DAO entity type of a key's purge/cancel claim.
	claimEntityType = "key_policy_claims"

	// maxClaimAttempts bounds the retries of a claim that other contenders
	// take or release between its reads.
	maxClaimAttempts = 16
)

// claimEntity is the datastore claim one purge or cancellation holds on a key.
type claimEntity struct {
	ID        uint64 `json:"id"`
	Name      string `json:"name"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
}

// EntityID returns the entity's unique identifier.
func (c *claimEntity) EntityID() uint64 { return c.ID }

// SetEntityID sets the entity's unique identifier.
func (c *claimEntity) SetEntityID(id uint64) { c.ID = id }

func newClaimEntity() *claimEntity { return &claimEntity{} }

func newClaimDAO(daos *qrdbsdk.DAOFactory) (qrdbsdk.GenericDAO[*claimEntity], error) {
	return dao.New(daos, DatabaseName, claimEntityType, newClaimEntity,
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
}

// Claim takes the datastore-wide claim on the key of tenant, backend and
// keyID, which the purge and the cancellation of its deletion both hold, so
// at most one of them acts on the key across every node sharing the
// datastore. It returns ErrDeletionInProgress while another holder's claim
// is live. A claim older than ClaimTTL is taken over by atomically swapping
// it for the new one in place, so exactly one contender takes over a
// stopped holder, and however many holders stop, the key keeps one claim.
func (s *Store) Claim(ctx context.Context, tenant, backend, keyID string, now time.Time) (release func(), err error) {
	name, err := recordName(tenant, backend, keyID)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, &StoreError{Op: "claim", Key: name, Err: err}
	}
	token := hex.EncodeToString(raw)

	for attempt := 0; attempt < maxClaimAttempts; attempt++ {
		claim := &claimEntity{Name: name, Token: token, ExpiresAt: now.Add(ClaimTTL).Unix()}
		stored, err := s.claims.SaveIfAbsent(ctx, claim)
		if err != nil {
			return nil, &StoreError{Op: "claim", Key: name, Err: err}
		}
		if stored {
			return s.releaser(claim), nil
		}
		held, err := s.claims.GetByNaturalKey(ctx, name)
		if qrdbsdk.IsDAONotFound(err) {
			continue
		}
		if err != nil {
			return nil, &StoreError{Op: "claim", Key: name, Err: err}
		}
		if now.Unix() < held.ExpiresAt {
			return nil, ErrDeletionInProgress
		}
		claim.ID = held.ID
		swapped, err := s.claims.CompareAndSwap(ctx, held, claim)
		if err != nil {
			return nil, &StoreError{Op: "claim", Key: name, Err: err}
		}
		if swapped {
			return s.releaser(claim), nil
		}
	}
	return nil, ErrDeletionInProgress
}

// releaser returns the release of claim: it deletes the claim only while it
// is still the one stored, so a holder whose claim was taken over never
// frees its successor's.
func (s *Store) releaser(claim *claimEntity) func() {
	return func() {
		held := *claim
		_, _ = s.claims.DeleteIfMatch(context.Background(), &held)
	}
}

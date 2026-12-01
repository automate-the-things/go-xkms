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

	// maxClaimHops bounds the walk past claims whose holders stopped.
	maxClaimHops = 16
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

// successorName is the claim name that takes over the expired claim token held.
func successorName(name, token string) string { return name + "@" + token }

// Claim takes the datastore-wide claim on the key of tenant, backend and
// keyID, which the purge and the cancellation of its deletion both hold, so
// at most one of them acts on the key across every node sharing the
// datastore. It returns ErrDeletionInProgress while another holder's claim
// is live. A claim older than ClaimTTL is taken over by atomically creating
// its successor, so exactly one contender takes over a stopped holder.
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

	at := name
	for hop := 0; hop < maxClaimHops; hop++ {
		claim := &claimEntity{Name: at, Token: token, ExpiresAt: now.Add(ClaimTTL).Unix()}
		stored, err := s.claims.SaveIfAbsent(ctx, claim)
		if err != nil {
			return nil, &StoreError{Op: "claim", Key: at, Err: err}
		}
		if stored {
			return func() { s.releaseClaim(at, token) }, nil
		}
		held, err := s.claims.GetByNaturalKey(ctx, at)
		if qrdbsdk.IsDAONotFound(err) {
			continue
		}
		if err != nil {
			return nil, &StoreError{Op: "claim", Key: at, Err: err}
		}
		if now.Unix() < held.ExpiresAt {
			return nil, ErrDeletionInProgress
		}
		at = successorName(name, held.Token)
	}
	return nil, ErrDeletionInProgress
}

// releaseClaim removes the claim at name held under token, unless a
// successor has taken it over, which would then be reachable again.
func (s *Store) releaseClaim(name, token string) {
	ctx := context.Background()
	if _, err := s.claims.GetByNaturalKey(ctx, successorName(name, token)); !qrdbsdk.IsDAONotFound(err) {
		return
	}
	held, err := s.claims.GetByNaturalKey(ctx, name)
	if err != nil || held.Token != token {
		return
	}
	_ = s.claims.Delete(ctx, held)
}

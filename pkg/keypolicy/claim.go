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

	// maxChainLinks bounds the walk of a chain of successor claims stored
	// by earlier releases, which refused a claim past 16 links.
	maxChainLinks = 64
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
// A takeover also removes the chain of successor claims earlier releases
// stored after an expired claim.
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
			return s.releaser(claim, nil), nil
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
		chain, err := s.expiredChain(ctx, name, held.Token, now)
		if err != nil {
			return nil, err
		}
		claim.ID = held.ID
		swapped, err := s.claims.CompareAndSwap(ctx, held, claim)
		if err != nil {
			return nil, &StoreError{Op: "claim", Key: name, Err: err}
		}
		if swapped {
			return s.releaser(claim, s.deleteLinks(chain)), nil
		}
	}
	return nil, ErrDeletionInProgress
}

// chainedName is the name under which earlier releases stored the claim
// that took over the expired claim held under token. Claims are now taken
// over in place; chainedName only finds such records to remove them.
func chainedName(name, token string) string { return name + "@" + token }

// expiredChain returns the successor claims that earlier releases chained
// after the expired claim held under token, so a takeover collapses the
// whole chain into the one claim it stores. It returns
// ErrDeletionInProgress when a link is still live: that holder still acts
// on the key.
func (s *Store) expiredChain(ctx context.Context, name, token string, now time.Time) ([]*claimEntity, error) {
	var chain []*claimEntity
	for link := 0; link < maxChainLinks; link++ {
		at := chainedName(name, token)
		held, err := s.claims.GetByNaturalKey(ctx, at)
		if qrdbsdk.IsDAONotFound(err) {
			return chain, nil
		}
		if err != nil {
			return nil, &StoreError{Op: "claim", Key: at, Err: err}
		}
		if now.Unix() < held.ExpiresAt {
			return nil, ErrDeletionInProgress
		}
		chain = append(chain, held)
		token = held.Token
	}
	return chain, nil
}

// deleteLinks removes each chained claim still stored as read, and returns
// those it could not remove.
func (s *Store) deleteLinks(chain []*claimEntity) []*claimEntity {
	var left []*claimEntity
	for _, link := range chain {
		if _, err := s.claims.DeleteIfMatch(context.Background(), link); err != nil {
			left = append(left, link)
		}
	}
	return left
}

// releaser returns the release of claim: it deletes the claim only while it
// is still the one stored, so a holder whose claim was taken over never
// frees its successor's. It also removes the chained claims the takeover
// could not, so a release leaves no record of the key's claim behind.
func (s *Store) releaser(claim *claimEntity, chain []*claimEntity) func() {
	return func() {
		held := *claim
		_, _ = s.claims.DeleteIfMatch(context.Background(), &held)
		s.deleteLinks(chain)
	}
}

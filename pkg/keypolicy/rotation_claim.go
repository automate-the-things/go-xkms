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
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// rotationClaimEntityType is the DAO entity type of a rotation claim.
const rotationClaimEntityType = "key_rotation_claims"

// RotationClaim is the DAO entity of the rotation lease of one key. Name is
// its natural key, so every node contends for the same record; Owner names
// the holder and ExpiresAt (Unix seconds) ends the lease.
//
// Each node compares ExpiresAt with its own wall clock, so the lease only
// excludes other nodes while their clocks stay within the lease length minus
// the longest rotation of one key of the holder's clock. A node whose clock
// runs further ahead can take an unexpired lease over early; the version
// record's compare-and-swap (keyversion.Store.CompareAndPut) and the policy
// record's compare-and-swap still refuse the stale holder's write, so an
// early takeover costs a failed rotation, never a corrupted record.
type RotationClaim struct {
	ID        uint64 `json:"id"`
	Name      string `json:"name"`
	Owner     string `json:"owner"`
	ExpiresAt int64  `json:"expires_at"`
}

// EntityID implements dao.Entity.
func (c *RotationClaim) EntityID() uint64 { return c.ID }

// SetEntityID implements dao.Entity.
func (c *RotationClaim) SetEntityID(id uint64) { c.ID = id }

func newRotationClaim() *RotationClaim { return &RotationClaim{} }

func newRotationClaimDAO(daos *qrdbsdk.DAOFactory) (qrdbsdk.GenericDAO[*RotationClaim], error) {
	return dao.New(daos, DatabaseName, rotationClaimEntityType, newRotationClaim,
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
}

// claimAttempts bounds the retries of a claim whose lease record changes underneath it.
const claimAttempts = 8

// loadClaim returns the stored lease of a key, or nil when there is none.
func (s *Store) loadClaim(ctx context.Context, name string) (*RotationClaim, error) {
	stored, err := s.rotationClaims.GetByNaturalKey(ctx, name)
	if qrdbsdk.IsDAONotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, &StoreError{Op: "load rotation claim", Key: name, Err: err}
	}
	return stored, nil
}

// ClaimRotation takes the rotation lease of a key for owner until now+lease.
// The lease is one record per key: it is created with one atomic create and
// an expired lease is taken over with one compare-and-swap, so of every
// store sharing the datastore -- every node -- at most one owner holds it
// at a time. It reports false while another owner's lease is live.
func (s *Store) ClaimRotation(ctx context.Context, tenant, backend, keyID, owner string, now time.Time, lease time.Duration) (bool, error) {
	name, err := recordName(tenant, backend, keyID)
	if err != nil {
		return false, err
	}
	expires := now.Add(lease).Unix()
	for attempt := 0; attempt < claimAttempts; attempt++ {
		created, err := s.rotationClaims.SaveIfAbsent(ctx, &RotationClaim{Name: name, Owner: owner, ExpiresAt: expires})
		if err != nil {
			return false, &StoreError{Op: "claim rotation", Key: name, Err: err}
		}
		if created {
			return true, nil
		}
		stored, err := s.loadClaim(ctx, name)
		if err != nil {
			return false, err
		}
		if stored == nil {
			continue
		}
		if stored.ExpiresAt > now.Unix() {
			return false, nil
		}
		taken := &RotationClaim{ID: stored.ID, Name: name, Owner: owner, ExpiresAt: expires}
		swapped, err := s.rotationClaims.CompareAndSwap(ctx, stored, taken)
		if err != nil {
			return false, &StoreError{Op: "take over rotation claim", Key: name, Err: err}
		}
		if swapped {
			return true, nil
		}
	}
	return false, nil
}

// HoldsRotation reports whether owner still holds a live rotation lease of
// the key at now.
func (s *Store) HoldsRotation(ctx context.Context, tenant, backend, keyID, owner string, now time.Time) (bool, error) {
	name, err := recordName(tenant, backend, keyID)
	if err != nil {
		return false, err
	}
	stored, err := s.loadClaim(ctx, name)
	if err != nil || stored == nil {
		return false, err
	}
	return stored.Owner == owner && stored.ExpiresAt > now.Unix(), nil
}

// ReleaseRotation removes owner's rotation lease of a key. A lease another
// owner has taken over, or no lease at all, is left alone without error.
func (s *Store) ReleaseRotation(ctx context.Context, tenant, backend, keyID, owner string) error {
	name, err := recordName(tenant, backend, keyID)
	if err != nil {
		return err
	}
	stored, err := s.loadClaim(ctx, name)
	if err != nil || stored == nil || stored.Owner != owner {
		return err
	}
	if _, err := s.rotationClaims.DeleteIfMatch(ctx, stored); err != nil {
		return &StoreError{Op: "release rotation", Key: name, Err: err}
	}
	return nil
}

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
	"strconv"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// claimEntityType is the DAO entity type of a rotation claim.
const claimEntityType = "key_rotation_claims"

// RotationClaim is the DAO entity of one claimed rotation: a key, the
// deadline being rotated and the lease epoch of the claim. Name is its
// natural key, so a second claim of the same rotation finds the first one.
type RotationClaim struct {
	ID   uint64 `json:"id"`
	Name string `json:"name"`
}

// EntityID returns the entity's unique identifier.
func (c *RotationClaim) EntityID() uint64 { return c.ID }

// SetEntityID sets the entity's unique identifier.
func (c *RotationClaim) SetEntityID(id uint64) { c.ID = id }

func newRotationClaim() *RotationClaim { return &RotationClaim{} }

func newClaimDAO(daos *qrdbsdk.DAOFactory) (qrdbsdk.GenericDAO[*RotationClaim], error) {
	return dao.New(daos, DatabaseName, claimEntityType, newRotationClaim,
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
}

// claimName names the claim of the rotation of a key due at deadline during
// lease epoch epoch.
func claimName(tenant, backend, keyID string, deadline, epoch int64) (string, error) {
	name, err := recordName(tenant, backend, keyID)
	if err != nil {
		return "", err
	}
	return name + "|" + strconv.FormatInt(deadline, 10) + "|" + strconv.FormatInt(epoch, 10), nil
}

// ClaimRotation claims the rotation of a key due at deadline for lease epoch
// epoch. The claim is one atomic create on the datastore, so of every store
// sharing it -- every node -- exactly one caller gets true. A claim never
// released lapses with its epoch: the next epoch is a new claim.
func (s *Store) ClaimRotation(ctx context.Context, tenant, backend, keyID string, deadline, epoch int64) (bool, error) {
	name, err := claimName(tenant, backend, keyID, deadline, epoch)
	if err != nil {
		return false, err
	}
	claimed, err := s.claims.SaveIfAbsent(ctx, &RotationClaim{Name: name})
	if err != nil {
		return false, &StoreError{Op: "claim rotation", Key: name, Err: err}
	}
	return claimed, nil
}

// ReleaseRotation removes a claim ClaimRotation granted; a missing claim is
// not an error.
func (s *Store) ReleaseRotation(ctx context.Context, tenant, backend, keyID string, deadline, epoch int64) error {
	name, err := claimName(tenant, backend, keyID, deadline, epoch)
	if err != nil {
		return err
	}
	stored, err := s.claims.GetByNaturalKey(ctx, name)
	if qrdbsdk.IsDAONotFound(err) {
		return nil
	}
	if err == nil {
		err = s.claims.Delete(ctx, stored)
	}
	if err != nil {
		return &StoreError{Op: "release rotation", Key: name, Err: err}
	}
	return nil
}

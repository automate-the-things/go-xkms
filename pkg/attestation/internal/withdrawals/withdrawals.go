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

// Package withdrawals hands the platform trust-root withdrawals and the
// tenant's revoked TPM endorsement intermediates an appraisal.Appraiser
// applies to an appraiser built on its anchors (the vTPM appraisal),
// without a public operation that enumerates them: the
// appraisal package registers its reader here, and only the attestation
// packages can import this one.
package withdrawals

import (
	"context"
	"crypto/x509"
	"errors"
)

// ErrNoReader is returned when no appraiser registered its reader.
var ErrNoReader = errors.New("withdrawals: no platform trust-root withdrawal reader registered")

// Snapshot is one read of an appraiser's platform trust-root store: the
// fingerprints it holds in quarantine or has removed, and the positions
// of the root lists they were read with.
type Snapshot struct {
	// Owner is the appraiser the snapshot was read for.
	Owner any
	// Withdrawn holds the quarantined and removed fingerprints.
	Withdrawn map[string]struct{}
	// Positions are the list positions, in the appraiser's own type.
	Positions any
}

var reader func(ctx context.Context, appraiser any) (Snapshot, error)

// Register sets the reader of an appraiser's withdrawals. The appraisal
// package calls it once, at init.
func Register(read func(ctx context.Context, appraiser any) (Snapshot, error)) {
	reader = read
}

// PlatformRoots reads the platform trust-root store of appraiser afresh:
// the certificates it holds in quarantine or has removed, with the list
// positions they were read with. The read runs under ctx, the appraisal's
// context.
func PlatformRoots(ctx context.Context, appraiser any) (Snapshot, error) {
	if reader == nil {
		return Snapshot{}, ErrNoReader
	}
	return reader(ctx, appraiser)
}

type snapshotKey struct{}

// WithSnapshot returns ctx carrying snap: an appraisal its Owner runs
// under the returned context judges by snap rather than read the store
// again, so the checks of one appraisal span a single store state.
func WithSnapshot(ctx context.Context, snap Snapshot) context.Context {
	return context.WithValue(ctx, snapshotKey{}, snap)
}

// SnapshotFor returns the snapshot ctx carries for owner, if any.
func SnapshotFor(ctx context.Context, owner any) (Snapshot, bool) {
	snap, ok := ctx.Value(snapshotKey{}).(Snapshot)
	if !ok || snap.Owner != owner {
		return Snapshot{}, false
	}
	return snap, true
}

var tenantReader func(ctx context.Context, appraiser any, tenant string) ([]*x509.Certificate, error)

// RegisterTenantEndorsements sets the reader of the TPM endorsement
// intermediates an appraiser's tenant records revoke. The appraisal package
// calls it once, at init.
func RegisterTenantEndorsements(read func(ctx context.Context, appraiser any, tenant string) ([]*x509.Certificate, error)) {
	tenantReader = read
}

// RevokedTenantEndorsementIntermediates returns the TPM endorsement
// intermediates the tenant's records revoke, as appraiser resolves them at
// this call: an EK one of them issued establishes nothing.
func RevokedTenantEndorsementIntermediates(ctx context.Context, appraiser any, tenant string) ([]*x509.Certificate, error) {
	if tenantReader == nil {
		return nil, ErrNoReader
	}
	return tenantReader(ctx, appraiser, tenant)
}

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
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// afterReadDAO runs onRead once, right after the first natural-key read it
// serves, so a test can place another writer between a read and the write
// that follows it.
type afterReadDAO struct {
	qrdbsdk.GenericDAO[*Entity]
	onRead func()
}

func (d *afterReadDAO) GetByNaturalKey(ctx context.Context, name string) (*Entity, error) {
	e, err := d.GenericDAO.GetByNaturalKey(ctx, name)
	if hook := d.onRead; hook != nil {
		d.onRead = nil
		hook()
	}
	return e, err
}

// A Put that keeps a stored condition which does not validate never
// writes it back over a valid condition another writer stored after Put
// read the record: the kept condition is the one stored when the write
// lands, or the write is refused.
func TestStorePutKeepsNoConditionReplacedMeanwhile(t *testing.T) {
	ctx := context.Background()
	s, raw := newTestStore(t)

	bad := validCondition()
	bad.MinRootClass = claims.RootVirtual // no boundary named
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, Release: bad}
	name, err := recordName("acme", rec.Backend, rec.KeyID)
	require.NoError(t, err)
	require.NoError(t, raw.Save(ctx, &Entity{Name: name, Record: *rec}))

	stored, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	revoked := stored.Clone()
	revoked.Status = StatusRevoked

	corrected := stored.Clone()
	corrected.Policy.Release = validCondition()
	s.records = &afterReadDAO{GenericDAO: s.records, onRead: func() {
		require.NoError(t, raw.Save(ctx, &Entity{Name: name, Record: *corrected}))
	}}

	var invalid *InvalidReleaseConditionError
	require.ErrorAs(t, s.Put(ctx, "acme", revoked), &invalid,
		"the kept condition is no longer the stored one")

	after, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	assert.Equal(t, validCondition(), after.Policy.Release, "the corrected condition stays")
}

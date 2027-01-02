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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

const (
	// DatabaseName is the go-qrdb database key-policy records live in. A
	// composition root opens it on the datastore before calling NewStore.
	DatabaseName = "keypolicy"

	// entityType is the DAO entity type of a key-policy record.
	entityType = "key_policies"

	// SystemTenant is the tenant segment of the system tenant's records.
	SystemTenant = "system"

	// listPageSize is the page size List reads records in.
	listPageSize = 1000
)

// Store persists key-policy records, one Entity per key, through a go-qrdb
// DAO.
//
// Changes to one key's record are serialized in-process through Lock. The
// store records the keys this node's backends hold, so it has one writer per
// key.
type Store struct {
	records qrdbsdk.GenericDAO[*Entity]
	claims  qrdbsdk.GenericDAO[*claimEntity]

	// swaps is the record DAO guarded writes go through: it compares the
	// bytes a record is stored in (storedBytesStore).
	swaps qrdbsdk.GenericDAO[*Entity]

	// locks holds one *sync.Mutex per record name.
	locks sync.Map
}

// NewStore returns a Store whose DAO daos builds over DatabaseName.
func NewStore(daos *qrdbsdk.DAOFactory) (*Store, error) {
	if daos == nil {
		return nil, ErrNilDAOFactory
	}
	records, err := newRecordDAO(daos)
	if err != nil {
		return nil, &StoreError{Op: "open", Key: DatabaseName, Err: err}
	}
	claims, err := newClaimDAO(daos)
	if err != nil {
		return nil, &StoreError{Op: "open", Key: DatabaseName, Err: err}
	}
	swaps := records
	if kv, ok := daos.KVStoreForPartition(DatabaseName, 0).(qrdbsdk.AtomicKVStore); ok {
		if swaps, err = newRecordDAO(dao.NewStoreFactory(storedBytesStore{kv})); err != nil {
			return nil, &StoreError{Op: "open", Key: DatabaseName, Err: err}
		}
	}
	return &Store{records: records, claims: claims, swaps: swaps}, nil
}

// newRecordDAO builds the record DAO: entity IDs derive from Name.
func newRecordDAO(daos *qrdbsdk.DAOFactory) (qrdbsdk.GenericDAO[*Entity], error) {
	return dao.New(daos, DatabaseName, entityType, newEntity,
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
}

// storedBytesStore is the store under the DAO of guarded record writes. That
// DAO names the expected record by its encoding, but a record another
// writer stored in another spelling (whitespace, an unescaped <, another
// field order) decodes to the same record and never has those bytes.
type storedBytesStore struct {
	qrdbsdk.AtomicKVStore
}

// CompareAndSwap stores next while the record under key is the one expected
// encodes, in whatever bytes it is stored: the guard of the write is the
// bytes read back, so a write that lands in between still fails it, and a
// deletion that does too. A record with a member this build has no field
// for is refused with an error, since next would drop the member. A release
// condition next leaves as it was is stored in the bytes it had
// (keepReleaseBytes).
func (s storedBytesStore) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	swapped, err := s.AtomicKVStore.CompareAndSwap(ctx, key, expected, next)
	if swapped || err != nil {
		return swapped, err
	}
	stored, err := s.Get(ctx, key)
	if qrdbsdk.IsNotFound(err) {
		// Deleted since the first swap. Some stores answer an absent key
		// with this error, others with no value.
		return false, nil
	}
	if err != nil || stored == nil || bytes.Equal(stored, expected) {
		return false, err
	}
	var e Entity
	if err := json.Unmarshal(stored, &e); err != nil {
		return false, err
	}
	enc, err := json.Marshal(&e)
	if err != nil || !bytes.Equal(enc, expected) {
		return false, err
	}
	type plain Entity
	dec := json.NewDecoder(bytes.NewReader(stored))
	dec.DisallowUnknownFields()
	if err := dec.Decode(new(plain)); err != nil {
		return false, err
	}
	if next, err = keepReleaseBytes(&e, next); err != nil {
		return false, err
	}
	return s.AtomicKVStore.CompareAndSwap(ctx, key, stored, next)
}

// keepReleaseBytes returns next, the encoding of the record that replaces
// stored, with stored's release condition in the bytes it was read in when
// next holds the same condition. json.Marshal respells those bytes: it drops
// whitespace and escapes <, > and &. A member this build has no field for is
// compared by its bytes (ReleaseCondition.equal), so a respelled one would be
// another condition to a caller that still holds the record it read. That
// goes for a document that names release more than once too: its condition is
// one object with every occurrence's values in their own bytes
// (wholeCondition), which replaces them all.
func keepReleaseBytes(stored *Entity, next []byte) ([]byte, error) {
	if stored.Policy == nil || stored.Policy.Release == nil || !stored.Policy.Release.unchanged() {
		return next, nil
	}
	enc, err := json.Marshal(stored)
	if err != nil {
		return nil, err
	}
	// Both are read from an encoding, so both spell an unknown member as
	// json.Marshal does.
	var was, is Entity
	if err := errors.Join(json.Unmarshal(enc, &was), json.Unmarshal(next, &is)); err != nil {
		return nil, err
	}
	if is.Policy == nil || !was.Policy.Release.equal(is.Policy.Release) {
		return next, nil
	}
	start, end, err := memberSpan(next, "policy", "release")
	if err != nil {
		return nil, err
	}
	return slices.Concat(next[:start], stored.Policy.Release.stored, next[end:]), nil
}

// memberSpan returns where the value at path, a chain of member names, starts
// and ends in doc, a JSON object json.Marshal encoded that has it.
func memberSpan(doc []byte, path ...string) (start, end int, err error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	var value json.RawMessage
	for _, name := range path {
		if _, err := dec.Token(); err != nil { // the opening brace
			return 0, 0, err
		}
		for {
			member, err := dec.Token()
			if err != nil {
				return 0, 0, err
			}
			if member == name {
				break
			}
			if err := dec.Decode(&value); err != nil {
				return 0, 0, err
			}
		}
	}
	if err := dec.Decode(&value); err != nil {
		return 0, 0, err
	}
	end = int(dec.InputOffset())
	return end - len(value), end, nil
}

// TenantSegment returns the tenant segment records of tenant are stored
// under: SystemTenant for the empty (system) tenant, tenant otherwise.
func TenantSegment(tenant string) string {
	if tenant == "" {
		return SystemTenant
	}
	return tenant
}

// recordName returns the natural key of the record of keyID in backend for
// tenant: "{tenant}/{backend}/{keyID}".
func recordName(tenant, backend, keyID string) (string, error) {
	segment := TenantSegment(tenant)
	if err := storage.ValidateTenantID(segment); err != nil {
		return "", &InvalidRecordKeyError{Field: "tenant", Value: tenant}
	}
	if !validSegment(backend) {
		return "", &InvalidRecordKeyError{Field: "backend", Value: backend}
	}
	if !validSegment(keyID) {
		return "", &InvalidRecordKeyError{Field: "key ID", Value: keyID}
	}
	return segment + "/" + backend + "/" + keyID, nil
}

// validSegment reports whether s can be one segment of a record name.
func validSegment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\x00")
}

// Load returns the record of keyID in backend for tenant. A key with no
// stored record has the implicit one (Implicit), and found reports false.
func (s *Store) Load(ctx context.Context, tenant, backend, keyID string) (rec *Record, found bool, err error) {
	name, err := recordName(tenant, backend, keyID)
	if err != nil {
		return nil, false, err
	}
	stored, err := s.records.GetByNaturalKey(ctx, name)
	if qrdbsdk.IsDAONotFound(err) {
		return Implicit(keyID, backend), false, nil
	}
	if err != nil {
		return nil, false, &StoreError{Op: "get", Key: name, Err: err}
	}
	return &stored.Record, true, nil
}

// errUsesLowered is the cause of a Put refused for counting fewer uses than
// the stored record.
var errUsesLowered = errors.New("the record counts fewer uses than the stored one; load it again")

// errStoredMeanwhile is the cause of a Put refused because another writer
// stored the first record of its key: the same already-exists error the
// datastore reports, so qrdbsdk.IsDatabaseErrorCode recognises it.
var errStoredMeanwhile = qrdbsdk.ErrorAlreadyExists("put", "key policy record")

// Put stores rec as the record of its key for tenant. A record whose
// release condition does not validate (validRelease) is refused with an
// *InvalidReleaseConditionError and the stored record is left as it was.
//
// While rec or the stored record has a release condition, a Put gives no
// release back: a rec that counts fewer uses than are stored may be a copy
// read before the last release was counted, and is refused, with a
// *StoreError when its own condition validates. Only CompareAndPut names the
// record the release was counted in. Every write lands only over the record
// it was judged against, so it neither takes off a use counted nor removes
// or restores a condition another writer changed after the read.
//
// Of two writers that both found no record, the one that loses is refused
// with a *StoreError of code qrdbsdk.ErrAlreadyExists, and the record the
// other stored stays: the caller loads it and decides afresh.
func (s *Store) Put(ctx context.Context, tenant string, rec *Record) error {
	if rec == nil {
		return ErrNilRecord
	}
	name, err := recordName(tenant, rec.Backend, rec.KeyID)
	if err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		stored, err := s.records.GetByNaturalKey(ctx, name)
		if err != nil && !qrdbsdk.IsDAONotFound(err) {
			return &StoreError{Op: "put", Key: name, Err: err}
		}
		written, err := s.putOver(ctx, name, stored, rec, err == nil)
		if written || err != nil {
			return err
		}
	}
}

// putOver writes rec under name in place of stored, the record a Put read,
// or of none when found is false. written is false, with a nil error, when
// another writer changed the record since.
func (s *Store) putOver(ctx context.Context, name string, stored *Entity, rec *Record, found bool) (written bool, err error) {
	next := &Entity{Name: name, Record: *rec}
	switch {
	case !found:
		if err := validRelease(nil, rec); err != nil {
			return false, err
		}
		written, err = s.records.SaveIfAbsent(ctx, next)
		if err == nil && !written {
			err = errStoredMeanwhile
		}
	default:
		if err := validRelease(&stored.Record, rec); err != nil {
			return false, err
		}
		if (hasRelease(rec) || hasRelease(&stored.Record)) && rec.Usage.Uses < stored.Usage.Uses {
			if hasRelease(rec) {
				if err := rec.Policy.Release.validateWrite(); err != nil {
					return false, err
				}
			}
			return false, &StoreError{Op: "put", Key: name, Err: errUsesLowered}
		}
		next.ID = stored.ID
		written, err = s.swaps.CompareAndSwap(ctx, stored, next)
	}
	if err != nil {
		return false, &StoreError{Op: "put", Key: name, Err: err}
	}
	return written, nil
}

// hasRelease reports whether rec has a release condition.
func hasRelease(rec *Record) bool {
	return rec.Policy != nil && rec.Policy.Release != nil
}

// CompareAndPut stores next only while the stored record still equals
// expected, as one guarded write. A nil expected means no record is stored,
// as Load reports with found false. swapped is false, with a nil error, when
// another writer changed the record since expected was read; the caller
// loads it again and decides afresh. A next that sets or changes the
// release condition to one that does not validate is refused as Put
// refuses it, before any write; a write that leaves expected's condition as
// it was and only counts a use, disables or revokes (keepsUnderCondition)
// is not judged on it, while one that changes anything else or re-enables
// the key is.
func (s *Store) CompareAndPut(ctx context.Context, tenant string, expected, next *Record) (swapped bool, err error) {
	if next == nil {
		return false, ErrNilRecord
	}
	name, err := recordName(tenant, next.Backend, next.KeyID)
	if err != nil {
		return false, err
	}
	if err := validRelease(expected, next); err != nil {
		return false, err
	}
	if expected == nil {
		stored, err := s.records.SaveIfAbsent(ctx, &Entity{Name: name, Record: *next})
		if err != nil {
			return false, &StoreError{Op: "put", Key: name, Err: err}
		}
		return stored, nil
	}
	// The read only finds the record's ID; the swap compares the stored
	// record against expected itself.
	current, err := s.records.GetByNaturalKey(ctx, name)
	if qrdbsdk.IsDAONotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, &StoreError{Op: "get", Key: name, Err: err}
	}
	swapped, err = s.swaps.CompareAndSwap(ctx,
		&Entity{ID: current.ID, Name: name, Record: *expected},
		&Entity{ID: current.ID, Name: name, Record: *next})
	if err != nil {
		return false, &StoreError{Op: "put", Key: name, Err: err}
	}
	return swapped, nil
}

// validRelease refuses next when its release condition does not validate
// (validateWrite: ReleaseCondition.Validate, the check the releaser
// applies, and a vTPM boundary named once), so every
// write path stores only a condition the releaser can judge. A condition
// that does not validate is kept only while it is prev's, the
// record next replaces (nil when none is stored), and only by a write that
// changes nothing but what keepsUnderCondition allows. A write that
// re-enables a key under such a condition, or edits its policy, is refused
// for it. A record without a release condition is not checked.
func validRelease(prev, next *Record) error {
	if !hasRelease(next) {
		return nil
	}
	if prev != nil && prev.Policy != nil && prev.Policy.Release.equal(next.Policy.Release) &&
		keepsUnderCondition(prev, next) {
		return nil
	}
	return next.Policy.Release.validateWrite()
}

// keepsUnderCondition reports whether next, a record with the release
// condition of prev, differs from it only in what may still be written under
// a condition that does not validate:
//
//   - usage accounting: the counters as a use, a given-back release or a new
//     key version moves them (accountsUse), the rotation schedule that uses
//     and rotations move, and the usage base a given-back release lowers;
//   - the claim of a deletion, which only takes the key out of use;
//   - the state of a key next retires (disabled, revoked, pending deletion);
//   - the creation time and owner of a record that had none.
//
// Every other field, a new one included, must be prev's.
func keepsUnderCondition(prev, next *Record) bool {
	want := prev.Clone()
	want.UpdatedAt, want.LastUsedAt = next.UpdatedAt, next.LastUsedAt
	if accountsUse(prev, next) {
		want.Usage, want.OperationCounts = next.Usage, next.OperationCounts
	}
	want.Deleting, want.DeletingOwner = next.Deleting, next.DeletingOwner
	want.DeletingSince, want.DeletingVersion = next.DeletingSince, next.DeletingVersion
	want.Policy.UsesBase = min(prev.Policy.UsesBase, next.Policy.UsesBase)
	want.Policy.Release = next.Policy.Release
	if want.Rotation != nil && next.Rotation != nil && !postpones(prev.Rotation, next.Rotation) {
		want.Rotation.NextRotation, want.Rotation.Deadline = next.Rotation.NextRotation, next.Rotation.Deadline
		want.Rotation.SkippedUntil = next.Rotation.SkippedUntil
		want.Rotation.ScheduledVersion = next.Rotation.ScheduledVersion
	}
	if retiring(next.Status) {
		want.Status, want.PriorStatus = next.Status, next.PriorStatus
		want.RevokeReason, want.DeletionDate = next.RevokeReason, next.DeletionDate
	}
	if prev.CreatedAt == 0 {
		want.CreatedAt, want.Owner = next.CreatedAt, next.Owner
	}
	if len(want.Tags) == 0 && len(next.Tags) == 0 {
		want.Tags = next.Tags
	}
	return reflect.DeepEqual(want, next)
}

// accountsUse reports whether the counters of next are those of prev after
// uses of the key (Record.UseMetered, ChargeSafety), after one release given
// back, or after either under a newer version of the key material, which
// starts the safety counters from zero (Record.Material). Bytes are charged
// only with an operation, both counted from zero under a newer version. Any
// other change lets a key at its limit be used again, or spends its limit for
// no use of it: moving the base the safety limit counts from
// (Usage.RestartSafety), lowering a counter, or going back to an older
// version.
func accountsUse(prev, next *Record) bool {
	was, is := prev.Usage, next.Usage
	if is.Version > was.Version {
		was = Usage{Uses: was.Uses, Version: is.Version}
	}
	if is.Version != was.Version || is.OperationsBase != was.OperationsBase || is.BytesBase != was.BytesBase ||
		is.Operations < was.Operations || is.Bytes < was.Bytes ||
		is.Bytes != was.Bytes && is.Operations == was.Operations {
		return false
	}
	counts := maps.Clone(prev.OperationCounts)
	if is.Uses < was.Uses {
		if was.Uses--; is != was || counts[OpReleaseKey] == 0 {
			return false
		}
		if counts[OpReleaseKey]--; counts[OpReleaseKey] == 0 {
			delete(counts, OpReleaseKey)
		}
		return maps.Equal(counts, next.OperationCounts)
	}
	// No operation may be counted beyond the uses. A use counted for no
	// operation only spends the limit.
	uses := is.Uses - was.Uses
	for op, n := range counts {
		if next.OperationCounts[op] < n {
			return false
		}
	}
	for op, n := range next.OperationCounts {
		if n-counts[op] > uses {
			return false
		}
		uses -= n - counts[op]
	}
	return true
}

// postpones reports whether next moves the deadline rotation_required
// enforces past prev's without a rotation to a later key version.
func postpones(prev, next *Rotation) bool {
	was, is := prev.RequiredBy(), next.RequiredBy()
	return was > 0 && (is <= 0 || is > was) && next.ScheduledVersion <= prev.ScheduledVersion
}

// retiring reports whether status leaves a key releasing nothing.
func retiring(status Status) bool {
	switch status {
	case StatusDisabled, StatusRevoked, StatusPendingDeletion:
		return true
	}
	return false
}

// Delete removes the record of keyID in backend for tenant. An absent record
// is not an error.
func (s *Store) Delete(ctx context.Context, tenant, backend, keyID string) error {
	name, err := recordName(tenant, backend, keyID)
	if err != nil {
		return err
	}
	stored, err := s.records.GetByNaturalKey(ctx, name)
	if qrdbsdk.IsDAONotFound(err) {
		return nil
	}
	if err == nil {
		err = s.records.Delete(ctx, stored)
	}
	if err != nil {
		return &StoreError{Op: "delete", Key: name, Err: err}
	}
	return nil
}

// List returns every record of tenant, ordered by backend and key ID.
func (s *Store) List(ctx context.Context, tenant string) ([]*Record, error) {
	segment := TenantSegment(tenant)
	if err := storage.ValidateTenantID(segment); err != nil {
		return nil, &InvalidRecordKeyError{Field: "tenant", Value: tenant}
	}
	prefix := segment + "/"
	var records []*Record
	err := s.records.ForEachPage(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: listPageSize}, func(page qrdbsdk.PageResult[*Entity]) error {
		for _, e := range page.Entities {
			if strings.HasPrefix(e.Name, prefix) {
				records = append(records, &e.Record)
			}
		}
		return nil
	})
	if err != nil {
		return nil, &StoreError{Op: "list", Key: prefix, Err: err}
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].Backend != records[j].Backend {
			return records[i].Backend < records[j].Backend
		}
		return records[i].KeyID < records[j].KeyID
	})
	return records, nil
}

// Tenants returns, sorted, each tenant holding at least one record; the
// system tenant is reported as "".
func (s *Store) Tenants(ctx context.Context) ([]string, error) {
	seen := map[string]struct{}{}
	err := s.records.ForEachPage(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: listPageSize}, func(page qrdbsdk.PageResult[*Entity]) error {
		for _, e := range page.Entities {
			segment, _, ok := strings.Cut(e.Name, "/")
			if !ok {
				continue
			}
			if segment == SystemTenant {
				segment = ""
			}
			seen[segment] = struct{}{}
		}
		return nil
	})
	if err != nil {
		return nil, &StoreError{Op: "list", Key: "tenants", Err: err}
	}
	tenants := make([]string, 0, len(seen))
	for tenant := range seen {
		tenants = append(tenants, tenant)
	}
	sort.Strings(tenants)
	return tenants, nil
}

// Lock acquires the lock serializing changes to the record of keyID in
// backend for tenant and returns the function that releases it. A use of a
// tracked key holds it from reading the record until its count is written,
// so two uses never count as one.
func (s *Store) Lock(tenant, backend, keyID string) (unlock func()) {
	k := TenantSegment(tenant) + "/" + backend + "/" + keyID
	actual, _ := s.locks.LoadOrStore(k, &sync.Mutex{})
	mu := actual.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

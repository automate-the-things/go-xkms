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
	"reflect"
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
	return &Store{records: records, claims: claims}, nil
}

// newRecordDAO builds the record DAO: entity IDs derive from Name.
func newRecordDAO(daos *qrdbsdk.DAOFactory) (qrdbsdk.GenericDAO[*Entity], error) {
	return dao.New(daos, DatabaseName, entityType, newEntity,
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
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

// Put stores rec as the record of its key for tenant. A record whose
// release condition breaks the write rules (validRelease) is refused with
// an *InvalidReleaseConditionError and the stored record is left as it was.
func (s *Store) Put(ctx context.Context, tenant string, rec *Record) error {
	if rec == nil {
		return ErrNilRecord
	}
	name, err := recordName(tenant, rec.Backend, rec.KeyID)
	if err != nil {
		return err
	}
	if rec.Policy == nil || rec.Policy.Release == nil || rec.Policy.Release.validAtWrite() == nil {
		if err := s.records.Save(ctx, &Entity{Name: name, Record: *rec}); err != nil {
			return &StoreError{Op: "put", Key: name, Err: err}
		}
		return nil
	}
	// A condition that breaks the write rules is kept only while it is the
	// stored one, such as on a revocation: the write lands only over the
	// record it was judged against, so it never restores the condition
	// over one another writer stored after the read.
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		stored, err := s.records.GetByNaturalKey(ctx, name)
		if qrdbsdk.IsDAONotFound(err) {
			return validRelease(nil, rec)
		}
		if err != nil {
			return &StoreError{Op: "get", Key: name, Err: err}
		}
		if err := validRelease(&stored.Record, rec); err != nil {
			return err
		}
		swapped, err := s.records.CompareAndSwap(ctx, stored,
			&Entity{ID: stored.ID, Name: name, Record: *rec})
		if err != nil {
			return &StoreError{Op: "put", Key: name, Err: err}
		}
		if swapped {
			return nil
		}
	}
}

// CompareAndPut stores next only while the stored record still equals
// expected, as one guarded write. A nil expected means no record is stored,
// as Load reports with found false. swapped is false, with a nil error, when
// another writer changed the record since expected was read; the caller
// loads it again and decides afresh. A next that sets or changes the
// release condition to one that breaks the write rules is refused as Put
// refuses it, before any write; a write that leaves expected's condition as
// it was and the key no more usable (a usage count, a disable or a
// revocation) is not judged on it, while one that re-enables the key is.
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
	// bytes against expected itself.
	current, err := s.records.GetByNaturalKey(ctx, name)
	if qrdbsdk.IsDAONotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, &StoreError{Op: "get", Key: name, Err: err}
	}
	swapped, err = s.records.CompareAndSwap(ctx,
		&Entity{ID: current.ID, Name: name, Record: *expected},
		&Entity{ID: current.ID, Name: name, Record: *next})
	if err != nil {
		return false, &StoreError{Op: "put", Key: name, Err: err}
	}
	return swapped, nil
}

// validRelease refuses next when its release condition breaks the write
// rules (ReleaseCondition.validAtWrite: the root class and vTPM boundary
// rules and an age that fits a duration), so every write path stores only
// a condition the releaser can judge; the rest of Validate, an omitted
// evidence age among it, is judged at release. A condition that breaks
// the write rules is kept only while it is prev's, the
// record next replaces (nil when none is stored), and only by a write that
// leaves the key no more usable: one that keeps prev's status (a usage
// count) or retires the key (disabled, revoked, pending deletion). A write
// that re-enables a key under such a condition is refused for it. A record
// without a release condition is not checked.
func validRelease(prev, next *Record) error {
	if next.Policy == nil || next.Policy.Release == nil {
		return nil
	}
	if prev != nil && prev.Policy != nil && reflect.DeepEqual(prev.Policy.Release, next.Policy.Release) &&
		(next.Status == prev.Status || retiring(next.Status)) {
		return nil
	}
	return next.Policy.Release.validAtWrite()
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

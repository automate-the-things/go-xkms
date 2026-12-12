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
	"encoding/json"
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

	// rotationClaims holds the rotation claims, one atomic create each.
	rotationClaims qrdbsdk.GenericDAO[*RotationClaim]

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
	rotationClaims, err := newRotationClaimDAO(daos)
	if err != nil {
		return nil, &StoreError{Op: "open", Key: DatabaseName, Err: err}
	}
	return &Store{records: records, claims: claims, rotationClaims: rotationClaims}, nil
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

// Put stores rec as the record of its key for tenant.
func (s *Store) Put(ctx context.Context, tenant string, rec *Record) error {
	if rec == nil {
		return ErrNilRecord
	}
	name, err := recordName(tenant, rec.Backend, rec.KeyID)
	if err != nil {
		return err
	}
	if err := s.records.Save(ctx, &Entity{Name: name, Record: *rec}); err != nil {
		return &StoreError{Op: "put", Key: name, Err: err}
	}
	return nil
}

// updateAttempts bounds the retries of an Update whose record changes underneath it.
const updateAttempts = 8

// Update applies change to the stored record of keyID in backend for tenant
// and writes the result with one compare-and-swap against the record it
// read, so a record another store sharing the datastore -- another node --
// wrote in between is never overwritten: on a conflict the record is read
// again and change applied to the newer one. change gets a copy of the
// record and reports whether to write it. An absent record stays absent.
// Update reports whether it wrote the record.
func (s *Store) Update(ctx context.Context, tenant, backend, keyID string, change func(rec *Record) bool) (bool, error) {
	name, err := recordName(tenant, backend, keyID)
	if err != nil {
		return false, err
	}
	for attempt := 0; attempt < updateAttempts; attempt++ {
		stored, err := s.records.GetByNaturalKey(ctx, name)
		if qrdbsdk.IsDAONotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, &StoreError{Op: "get", Key: name, Err: err}
		}
		next := &Entity{ID: stored.ID, Name: stored.Name}
		if err := cloneRecord(&stored.Record, &next.Record); err != nil {
			return false, &StoreError{Op: "update", Key: name, Err: err}
		}
		if !change(&next.Record) {
			return false, nil
		}
		swapped, err := s.records.CompareAndSwap(ctx, stored, next)
		if err != nil {
			return false, &StoreError{Op: "update", Key: name, Err: err}
		}
		if swapped {
			return true, nil
		}
	}
	return false, &StoreError{Op: "update", Key: name, Err: ErrUpdateConflict}
}

// cloneRecord deep-copies src into dst.
func cloneRecord(src, dst *Record) error {
	b, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

// CompareAndPut stores next only while the stored record still equals
// expected, as one guarded write. A nil expected means no record is stored,
// as Load reports with found false. swapped is false, with a nil error, when
// another writer changed the record since expected was read; the caller
// loads it again and decides afresh.
func (s *Store) CompareAndPut(ctx context.Context, tenant string, expected, next *Record) (swapped bool, err error) {
	if next == nil {
		return false, ErrNilRecord
	}
	name, err := recordName(tenant, next.Backend, next.KeyID)
	if err != nil {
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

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

package migration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

const (
	// DatabaseName is the go-qrdb database key-migration records live in. A
	// composition root opens it on the datastore before calling NewStore.
	DatabaseName = "keymigration"

	// entityType is the DAO entity type of a key-migration record.
	entityType = "key_migrations"

	// systemTenant is the tenant segment of the system tenant's records.
	systemTenant = "system"

	// idBytes is the length of a migration ID before hex encoding.
	idBytes = 16

	// listPageSize is how many records List reads at a time.
	listPageSize = 100

	// MaxKeys is how many keys one plan holds: the plan is one record.
	MaxKeys = 1000
)

// errIDTaken reports a new migration ID that already names a record.
var errIDTaken = errors.New("the migration ID is taken")

// Record is one key migration: the request it was planned from and, for
// each selected key, how it moves. A run follows the record as it was made.
type Record struct {
	// ID names the migration within its tenant. Store.Create sets it.
	ID string `json:"migration_id"`

	// TenantID is the tenant whose keys the plan names, empty for the
	// system tenant. Store.Create sets it.
	TenantID string `json:"tenant_id,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`

	Request

	// Keys are the selected keys, ordered by backend and key ID.
	Keys []Key `json:"keys"`
}

// Entity is the DAO entity of one Record. Name, "{tenant}/{migration ID}",
// is its natural key: the entity ID is derived from it.
type Entity struct {
	EID    uint64 `json:"id"`
	Name   string `json:"name"`
	Record Record `json:"record"`
}

// EntityID returns the entity's unique identifier.
func (e *Entity) EntityID() uint64 { return e.EID }

// SetEntityID sets the entity's unique identifier.
func (e *Entity) SetEntityID(id uint64) { e.EID = id }

func newEntity() *Entity { return &Entity{} }

// Store persists key-migration records, each under its tenant, through a
// go-qrdb DAO.
type Store struct {
	records qrdbsdk.GenericDAO[*Entity]
}

// NewStore returns a Store whose DAO daos builds over DatabaseName.
func NewStore(daos *qrdbsdk.DAOFactory) (*Store, error) {
	if daos == nil {
		return nil, ErrNilDAOFactory
	}
	records, err := dao.New(daos, DatabaseName, entityType, newEntity,
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
	if err != nil {
		return nil, &StoreError{Op: "open", Key: DatabaseName, Err: err}
	}
	return &Store{records: records}, nil
}

// tenantPrefix returns the prefix of the names of tenant's records.
func tenantPrefix(tenant string) (string, error) {
	segment := tenant
	if segment == "" {
		segment = systemTenant
	}
	if err := storage.ValidateTenantID(segment); err != nil {
		return "", &InvalidRecordKeyError{Field: "tenant", Value: tenant}
	}
	return segment + "/", nil
}

// recordName returns the natural key of tenant's migration id. An ID is the
// hex text NewID returns, so no other text reaches the name.
func recordName(tenant, id string) (string, error) {
	prefix, err := tenantPrefix(tenant)
	if err != nil {
		return "", err
	}
	if !validID(id) {
		return "", &InvalidRecordKeyError{Field: "migration ID", Value: id}
	}
	return prefix + id, nil
}

// validID reports whether id has the form of an ID NewID returns.
func validID(id string) bool {
	raw, err := hex.DecodeString(id)
	return err == nil && len(raw) == idBytes && id == strings.ToLower(id)
}

// NewID returns a fresh migration ID.
func NewID() (string, error) {
	raw := make([]byte, idBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", &StoreError{Op: "name", Key: DatabaseName, Err: err}
	}
	return hex.EncodeToString(raw), nil
}

// Create stores rec as a new migration of tenant under rec.ID (NewID), and
// sets its TenantID. It never replaces a stored record.
func (s *Store) Create(ctx context.Context, tenant string, rec *Record) error {
	if rec == nil {
		return ErrNilRecord
	}
	name, err := recordName(tenant, rec.ID)
	if err != nil {
		return err
	}
	rec.TenantID = tenant
	stored, err := s.records.SaveIfAbsent(ctx, &Entity{Name: name, Record: *rec})
	if err != nil {
		return &StoreError{Op: "create", Key: name, Err: err}
	}
	if !stored {
		return &StoreError{Op: "create", Key: name, Err: errIDTaken}
	}
	return nil
}

// Load returns tenant's migration id, or a *NotFoundError, also for text
// that is no migration ID.
func (s *Store) Load(ctx context.Context, tenant, id string) (*Record, error) {
	if !validID(id) {
		return nil, &NotFoundError{ID: id}
	}
	name, err := recordName(tenant, id)
	if err != nil {
		return nil, err
	}
	stored, err := s.records.GetByNaturalKey(ctx, name)
	if qrdbsdk.IsDAONotFound(err) {
		return nil, &NotFoundError{ID: id}
	}
	if err != nil {
		return nil, &StoreError{Op: "get", Key: name, Err: err}
	}
	return &stored.Record, nil
}

// List returns every migration of tenant, the newest first.
func (s *Store) List(ctx context.Context, tenant string) ([]*Record, error) {
	prefix, err := tenantPrefix(tenant)
	if err != nil {
		return nil, err
	}
	records := []*Record{}
	err = s.records.ForEachPage(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: listPageSize}, func(page qrdbsdk.PageResult[*Entity]) error {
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
		if !records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].CreatedAt.After(records[j].CreatedAt)
		}
		return records[i].ID < records[j].ID
	})
	return records, nil
}

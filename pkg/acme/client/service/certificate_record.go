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

package service

import (
	"context"
	"crypto/x509"
	"errors"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

const (
	// issuedCertificatesEntity is the DAO entity type of the records of a
	// client without a tenant. The client library keeps its own entities
	// under "acme:" in the same store.
	issuedCertificatesEntity = "acme:issued-certificates"

	// tenantStatePrefix and a tenant's ID are the key prefix the storage
	// factory gives that tenant's accounts and certificates. The tenant's
	// records lie under it too.
	tenantStatePrefix = "acme/tenants/"

	// tenantIssuedCertificatesEntity names the records below that prefix.
	tenantIssuedCertificatesEntity = "/issued-certificates"
)

// errEmptyRecord reports a record that holds no certificate.
var errEmptyRecord = errors.New("the record holds no certificate")

// issuedCertificateRecord is what the client keeps between runs of the
// certificate it issued last for one certificate specification. It never holds
// a private key: the storage block may name an object store in a cloud.
type issuedCertificateRecord struct {
	ID uint64 `json:"id"`

	// Name is the specification's name, and the record's natural key: the ID
	// derives from it, and the DAO checks it on every write and read.
	Name string `json:"name"`

	// Account is the name of the account the certificate was issued under,
	// which the specification may no longer give.
	Account string `json:"account"`

	// Certificate is the issued certificate, and Chain the certificates the
	// server sent after it, in the server's order. All are DER.
	Certificate []byte   `json:"certificate"`
	Chain       [][]byte `json:"chain,omitempty"`

	IssuedAt   time.Time  `json:"issued_at"`
	DeployedAt *time.Time `json:"deployed_at,omitempty"`

	// KeyReference names the certificate's key in its key store. It is empty
	// while the key ends with the process that made it.
	KeyReference string `json:"key_reference,omitempty"`
}

// EntityID returns the record's ID.
func (r *issuedCertificateRecord) EntityID() uint64 { return r.ID }

// SetEntityID sets the record's ID.
func (r *issuedCertificateRecord) SetEntityID(id uint64) { r.ID = id }

// newIssuedCertificateRecord returns the record of the chain, the issued
// certificate first, that the server sent for the specification name.
func newIssuedCertificateRecord(name, account string, chain []*x509.Certificate) *issuedCertificateRecord {
	rec := &issuedCertificateRecord{
		Name:        name,
		Account:     account,
		Certificate: chain[0].Raw,
		IssuedAt:    chain[0].NotBefore.UTC(),
	}
	for _, c := range chain[1:] {
		rec.Chain = append(rec.Chain, c.Raw)
	}
	return rec
}

// certificates decodes the record's certificates, the issued one first.
func (r *issuedCertificateRecord) certificates() ([]*x509.Certificate, error) {
	if len(r.Certificate) == 0 {
		return nil, errEmptyRecord
	}
	chain := make([]*x509.Certificate, 0, 1+len(r.Chain))
	for _, der := range append([][]byte{r.Certificate}, r.Chain...) {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		chain = append(chain, cert)
	}
	return chain, nil
}

// issuedCertificateStore is the DAO of the records over the store the storage
// block names. It is opened for one use and closed after it. The engine lets
// several handles, of one process or of many, open one location, and each
// reads what the others wrote.
type issuedCertificateStore struct {
	backend xkmsstorage.Backend
	records qrdbsdk.GenericDAO[*issuedCertificateRecord]
}

// openIssuedCertificates opens the records of the client cfg describes, under
// its tenant's prefix when it has a tenant.
func openIssuedCertificates(cfg *Config) (*issuedCertificateStore, error) {
	entityType := issuedCertificatesEntity
	if cfg.TenantID != "" {
		if err := xkmsstorage.ValidateTenantID(cfg.TenantID); err != nil {
			return nil, err
		}
		entityType = tenantStatePrefix + cfg.TenantID + tenantIssuedCertificatesEntity
	}

	backend, err := createStateBackend(cfg.Storage)
	if err != nil {
		return nil, err
	}
	kv, err := kvadapter.New(backend)
	if err != nil {
		return nil, errors.Join(err, backend.Close())
	}
	records, err := dao.New(dao.NewStoreFactory(kv), "", entityType,
		func() *issuedCertificateRecord { return &issuedCertificateRecord{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
	if err != nil {
		return nil, errors.Join(err, backend.Close())
	}
	return &issuedCertificateStore{backend: backend, records: records}, nil
}

// load returns the record of name, or nil when there is none.
func (s *issuedCertificateStore) load(ctx context.Context, name string) (*issuedCertificateRecord, error) {
	rec, err := s.records.GetByNaturalKey(ctx, name)
	if qrdbsdk.IsDAONotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// save writes rec in place of the record its name has. It always has the DAO
// derive the ID from the name: only then does the DAO refuse to write over the
// record of another name.
func (s *issuedCertificateStore) save(ctx context.Context, rec *issuedCertificateRecord) error {
	rec.ID = 0
	return s.records.Save(ctx, rec)
}

// markDeployed sets the deploy time of the record stored, as load returned it.
// It reports false, and writes nothing, when another process has replaced or
// deleted that record since.
func (s *issuedCertificateStore) markDeployed(ctx context.Context, stored *issuedCertificateRecord, at time.Time) (bool, error) {
	next := *stored
	at = at.UTC()
	next.DeployedAt = &at
	return s.records.CompareAndSwap(ctx, stored, &next)
}

// remove deletes the record stored, as load returned it. A record that another
// process has written in its place since stays.
func (s *issuedCertificateStore) remove(ctx context.Context, stored *issuedCertificateRecord) error {
	_, err := s.records.DeleteIfMatch(ctx, stored)
	return err
}

// close releases the store.
func (s *issuedCertificateStore) close() error {
	return s.backend.Close()
}

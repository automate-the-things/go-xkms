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
	"bytes"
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

	// recordAttempts is how often a guarded change of a record is tried when
	// other processes write to the same record meanwhile.
	recordAttempts = 10

	// deploymentClaimsEntity and tenantDeploymentClaimsEntity are the same two
	// names for the deployment claims.
	deploymentClaimsEntity       = "acme:deployment-claims"
	tenantDeploymentClaimsEntity = "/deployment-claims"

	// deploymentClaimLease is how long a deployment claim counts after its
	// holder last renewed it. A holder that died renews nothing, so its claim
	// ends with the lease.
	deploymentClaimLease = time.Minute

	// deploymentClaimAttempts is how often a claim is tried. Two processes that
	// claim at the same moment both withdraw and try again.
	deploymentClaimAttempts = 5

	// deploymentClaimPause is the shortest wait between two attempts.
	deploymentClaimPause = 50 * time.Millisecond

	// deploymentClaimPage is how many claims are read at first.
	deploymentClaimPage = 100
)

// openStateBackend opens the store of the records in this file. A test replaces
// it to watch or to fail what is done to the store.
var openStateBackend = createStateBackend

// errEmptyRecord reports a record that holds no certificate.
var errEmptyRecord = errors.New("the record holds no certificate")

// errRecordKeepsChanging reports a record that other processes wrote to at
// each of recordAttempts attempts to change it.
var errRecordKeepsChanging = errors.New("other processes keep writing the record")

// errStateLocked reports a lock on the client's state that another process did
// not give up in time.
var errStateLocked = errors.New("another process keeps the client state locked")

// errClaimNotRenewable reports a claim in a store that is in no directory of this
// host, where a renewal could write a claim again that another process deleted.
var errClaimNotRenewable = errors.New("a store without a local directory has no renewal that is safe across processes, so the work must end within the first lease of its claim")

// errRevocationUnsettled says how a revocation without a known outcome ends.
var errRevocationUnsettled = errors.New("revoking the certificate again or ordering its replacement asks the server for the outcome")

// localStateDir returns the directory of the store cfg names, and false for a
// store that is in none on this host.
func localStateDir(cfg StorageConfig) (string, bool) {
	engine := stateEngineConfig(cfg)
	dir := engine.Options["path"]
	return dir, engine.Provider == "local" && dir != ""
}

// pendingRevocation is a revocation whose outcome is not recorded.
type pendingRevocation struct {
	Reason      int       `json:"reason"`
	RequestedAt time.Time `json:"requested_at"`
}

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

	// PendingRevocation is set before the server is asked to revoke the
	// certificate, and stays until its answer is known and the record is
	// cleaned up. The certificate may be revoked, so it is not deployed.
	PendingRevocation *pendingRevocation `json:"pending_revocation,omitempty"`

	// RevokedAt is set on the record of a certificate that the server has
	// revoked, when the record could not be deleted. The record then stands for
	// no certificate that may be deployed.
	RevokedAt *time.Time `json:"revoked_at,omitempty"`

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
	backend, records, err := openClientRecords(cfg, issuedCertificatesEntity, tenantIssuedCertificatesEntity,
		"Name", func() *issuedCertificateRecord { return &issuedCertificateRecord{} })
	if err != nil {
		return nil, err
	}
	return &issuedCertificateStore{backend: backend, records: records}, nil
}

// openClientRecords opens the store of the client cfg describes and the DAO of
// one of its entities, whose ID derives from the field naturalKey. The entity
// type is entity, or tenantEntity below the prefix of the client's tenant.
func openClientRecords[T qrdbsdk.Entity](cfg *Config, entity, tenantEntity, naturalKey string, newEntity func() T) (xkmsstorage.Backend, qrdbsdk.GenericDAO[T], error) {
	if cfg.TenantID != "" {
		if err := xkmsstorage.ValidateTenantID(cfg.TenantID); err != nil {
			return nil, nil, err
		}
		entity = tenantStatePrefix + cfg.TenantID + tenantEntity
	}

	backend, err := openStateBackend(cfg.Storage)
	if err != nil {
		return nil, nil, err
	}
	kv, err := kvadapter.New(backend)
	if err != nil {
		return nil, nil, errors.Join(err, backend.Close())
	}
	records, err := dao.New(dao.NewStoreFactory(kv), "", entity, newEntity,
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator(naturalKey)))
	if err != nil {
		return nil, nil, errors.Join(err, backend.Close())
	}
	return backend, records, nil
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

// remove deletes the record of the certificate in stored, as load returned it,
// also when another process has changed other fields of that record since. The
// record of another certificate, written in its place, stays.
func (s *issuedCertificateStore) remove(ctx context.Context, stored *issuedCertificateRecord) error {
	return s.whileIssued(ctx, stored, s.records.DeleteIfMatch)
}

// markRevoked sets the time of the revocation on the record of the certificate
// in stored, as load returned it. As with remove, the record of another
// certificate stays as it is.
func (s *issuedCertificateStore) markRevoked(ctx context.Context, stored *issuedCertificateRecord, at time.Time) error {
	at = at.UTC()
	return s.whileIssued(ctx, stored, func(ctx context.Context, stored *issuedCertificateRecord) (bool, error) {
		next := *stored
		next.RevokedAt = &at
		return s.records.CompareAndSwap(ctx, stored, &next)
	})
}

// setPending sets the pending revocation on the record of the certificate in
// stored, or takes it away when pending is nil. As with remove, the record of
// another certificate stays as it is.
func (s *issuedCertificateStore) setPending(ctx context.Context, stored *issuedCertificateRecord, pending *pendingRevocation) error {
	return s.whileIssued(ctx, stored, func(ctx context.Context, stored *issuedCertificateRecord) (bool, error) {
		next := *stored
		next.PendingRevocation = pending
		return s.records.CompareAndSwap(ctx, stored, &next)
	})
}

// whileIssued calls change with the record stored until it reports that it
// changed something. After a miss it reads the record again and gives up,
// without an error, when that is gone or holds another certificate.
func (s *issuedCertificateStore) whileIssued(ctx context.Context, stored *issuedCertificateRecord, change func(context.Context, *issuedCertificateRecord) (bool, error)) error {
	for range recordAttempts {
		changed, err := change(ctx, stored)
		if err != nil || changed {
			return err
		}
		current, err := s.load(ctx, stored.Name)
		if err != nil {
			return err
		}
		if current == nil || !bytes.Equal(current.Certificate, stored.Certificate) {
			return nil
		}
		stored = current
	}
	return errRecordKeepsChanging
}

// close releases the store.
func (s *issuedCertificateStore) close() error {
	return s.backend.Close()
}

// deploymentClaim says that one holder changes the record of a specification or
// the files of its certificate: it orders, deploys or revokes. Each holder
// writes a record of its own: the store's guarded writes exclude only the callers
// of one open handle, not another process, so no claim may depend on them. On a
// local store, certificateManager.exclusively makes the taking and the renewal of
// a claim one step for other processes. On any other store a claim is taken the
// same way and never renewed: it ends with its first lease.
type deploymentClaim struct {
	ID uint64 `json:"id"`

	// Holder is a random value and the record's natural key.
	Holder string `json:"holder"`

	// Name is the specification's name.
	Name string `json:"name"`

	// Expires is when the claim ends unless its holder renews it.
	Expires time.Time `json:"expires"`
}

// EntityID returns the claim's ID.
func (c *deploymentClaim) EntityID() uint64 { return c.ID }

// SetEntityID sets the claim's ID.
func (c *deploymentClaim) SetEntityID(id uint64) { c.ID = id }

// withDeploymentClaims runs use on the claims of the client cfg describes.
func withDeploymentClaims(cfg *Config, use func(qrdbsdk.GenericDAO[*deploymentClaim]) error) error {
	backend, claims, err := openClientRecords(cfg, deploymentClaimsEntity, tenantDeploymentClaimsEntity,
		"Holder", func() *deploymentClaim { return &deploymentClaim{} })
	if err != nil {
		return err
	}
	return errors.Join(use(claims), backend.Close())
}

// takeClaim writes claim for the length of lease and reports whether it holds.
// It holds when no other live claim names the specification. The claim is
// written before the others are read, so of two processes at least one sees the
// other: both may withdraw, and never do both hold. A claim whose lease has
// passed is deleted.
func takeClaim(ctx context.Context, claims qrdbsdk.GenericDAO[*deploymentClaim], claim *deploymentClaim, lease time.Duration) (bool, error) {
	claim.Expires = time.Now().Add(lease).UTC()
	if err := claims.Save(ctx, claim); err != nil {
		return false, err
	}
	free, err := noOtherClaim(ctx, claims, claim)
	if err != nil || !free {
		return false, errors.Join(err, claims.Delete(context.WithoutCancel(ctx), claim))
	}
	return true, nil
}

// noOtherClaim reports whether claim is the only live claim of its name.
func noOtherClaim(ctx context.Context, claims qrdbsdk.GenericDAO[*deploymentClaim], claim *deploymentClaim) (bool, error) {
	all, err := allClaims(ctx, claims)
	if err != nil {
		return false, err
	}
	var expired []*deploymentClaim
	for _, other := range all {
		switch {
		case other.Name != claim.Name || other.Holder == claim.Holder:
		case time.Now().Before(other.Expires):
			return false, nil
		default:
			expired = append(expired, other)
		}
	}
	for _, other := range expired {
		deleted, err := claims.DeleteIfMatch(ctx, other)
		if err != nil {
			return false, err
		}
		if deleted {
			continue
		}
		// The claim changed after it was read: its holder may have renewed it.
		current, err := loadClaim(ctx, claims, other.Holder)
		if err != nil {
			return false, err
		}
		if current != nil && time.Now().Before(current.Expires) {
			return false, nil
		}
	}
	return true, nil
}

// allClaims reads every claim in one scan of the store. Pages read one after
// the other would skip a claim when one before it is deleted in between, so a
// page that turns out too small is read again as a whole.
func allClaims(ctx context.Context, claims qrdbsdk.GenericDAO[*deploymentClaim]) ([]*deploymentClaim, error) {
	for size := deploymentClaimPage; ; size *= 2 {
		found, err := claims.Page(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: size})
		if err != nil {
			return nil, err
		}
		if !found.HasMore {
			return found.Entities, nil
		}
	}
}

// loadClaim returns the stored claim of holder, or nil when there is none.
func loadClaim(ctx context.Context, claims qrdbsdk.GenericDAO[*deploymentClaim], holder string) (*deploymentClaim, error) {
	claim, err := claims.GetByNaturalKey(ctx, holder)
	if qrdbsdk.IsDAONotFound(err) {
		return nil, nil
	}
	return claim, err
}

// renewClaim extends claim by lease. A claim that is gone, whose lease has
// passed or that changed after it was read may have gone to another holder. It is
// not written again, and the error is a deploymentClaimLostError. The caller keeps
// other processes out meanwhile, see certificateManager.renewHeldClaim.
func renewClaim(ctx context.Context, claims qrdbsdk.GenericDAO[*deploymentClaim], claim *deploymentClaim, lease time.Duration) error {
	lost := deploymentClaimLostError{Name: claim.Name}
	stored, err := loadClaim(ctx, claims, claim.Holder)
	if err != nil {
		return err
	}
	if stored == nil || !time.Now().Before(stored.Expires) {
		return lost
	}
	next := *stored
	next.Expires = time.Now().Add(lease).UTC()
	swapped, err := claims.CompareAndSwap(ctx, stored, &next)
	if err != nil {
		return err
	}
	if !swapped {
		return lost
	}
	if !time.Now().Before(stored.Expires) {
		// The write came too late: another holder may have the claim already.
		return errors.Join(lost, claims.Delete(ctx, &next))
	}
	return nil
}

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package truststore

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"sync/atomic"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/internal/rootsnapshot"
)

// DatabaseName is the qrdb database that holds the platform trust roots.
const DatabaseName = "trust_roots"

// trustCertEntityType is the entity namespace of the trust roots.
const trustCertEntityType = "trust_certs"

// DAOStore is the platform's persisted trust-root store: a go-qrdb
// GenericDAO in the DatabaseName database. Each certificate is stored as a
// TrustCertEntity with a deterministic ID derived from its SHA-256
// fingerprint. Trust roots are public certificates, so no barrier
// encryption is needed.
type DAOStore struct {
	closed atomic.Bool
	dao    qrdbsdk.GenericDAO[*TrustCertEntity]
	idGen  *qrdbsdk.FieldHashGenerator
	// lists holds one signed root list record per purpose
	// (docs/SPEC.md trust-root-list-sync).
	lists     qrdbsdk.GenericDAO[*TrustRootListEntity]
	listIDGen *qrdbsdk.FieldHashGenerator
	// guard holds the one write guard every writer of the store takes
	// (lockWrites).
	guard      qrdbsdk.GenericDAO[*writeGuardEntity]
	guardIDGen *qrdbsdk.FieldHashGenerator
	// batch is the store the DAOs write to, when it applies guarded
	// batches, and guardKey the raw key of the guard record: every guarded
	// write commits only while that record is still its holder's
	// (saveGuarded).
	batch    qrdbsdk.MultiGuardedBatchKVStore
	guardKey string
	// revisionID names the store revision record every guarded batch of
	// root records rewrites (saveGuarded, storeRevision).
	revisionID uint64

	// Test hooks, nil outside tests: ownershipChecked runs after an
	// import, a removal or a reclassification has read the list records it
	// is judged by and before it writes; listRead runs after ApplyRootList
	// has read the held list and the purpose's records and before it
	// writes. Both run while the write guard is held. snapshotRead runs
	// after a snapshot has read the lists and before it reads the
	// individual records; snapshotPage runs after the snapshot has read
	// each page of individual records.
	ownershipChecked func()
	listRead         func()
	snapshotRead     func()
	snapshotPage     func()
	// certificatesRead runs after CertificatesByPurpose has read the
	// quarantined certificates and before it reads the withdrawals.
	certificatesRead func()
	// anchorsRead runs after GetByPurpose has read the roots of the
	// purpose and before it reads the quarantine.
	anchorsRead func()
	// seedRootRead runs after SeedConfig has read the record of each
	// config root it seeds.
	seedRootRead func()
	// guardLease, when set, replaces writeGuardLease (lockWrites).
	guardLease time.Duration
}

// NewDAOStore creates a DAOStore on the DatabaseName database of factory.
func NewDAOStore(factory *qrdbsdk.DAOFactory) (*DAOStore, error) {
	idGen := qrdbsdk.NewFieldHashGenerator("Fingerprint")

	trustDAO, err := dao.New(factory, DatabaseName, trustCertEntityType,
		func() *TrustCertEntity { return &TrustCertEntity{} },
		qrdbsdk.WithIDGenerator(idGen),
	)
	if err != nil {
		return nil, ErrDAOCreation{Cause: err}
	}

	listIDGen := qrdbsdk.NewFieldHashGenerator("Purpose")
	listDAO, err := dao.New(factory, DatabaseName, trustRootListEntityType,
		func() *TrustRootListEntity { return &TrustRootListEntity{} },
		qrdbsdk.WithIDGenerator(listIDGen),
	)
	if err != nil {
		return nil, ErrDAOCreation{Cause: err}
	}

	guardIDGen := qrdbsdk.NewFieldHashGenerator("Name")
	guardDAO, err := dao.New(factory, DatabaseName, writeGuardEntityType,
		func() *writeGuardEntity { return &writeGuardEntity{} },
		qrdbsdk.WithIDGenerator(guardIDGen),
	)
	if err != nil {
		return nil, ErrDAOCreation{Cause: err}
	}

	guardKey, err := entityKey(guardDAO, &writeGuardEntity{ID: guardIDGen.NextID(&writeGuardEntity{Name: writeGuardName}), Name: writeGuardName})
	if err != nil {
		return nil, ErrDAOCreation{Cause: err}
	}
	// The DAOs write to partition 0 of the database (pkg/dao.New): the
	// guarded batches go to the same store, and a store without them
	// could take no write, so it is refused here rather than at the first
	// write.
	batch, guarded := factory.KVStoreForPartition(DatabaseName, 0).(qrdbsdk.MultiGuardedBatchKVStore)
	if !guarded || batch == nil {
		return nil, ErrDAOCreation{Cause: errNoGuardedBatch}
	}

	return &DAOStore{
		dao:        trustDAO,
		idGen:      idGen,
		lists:      listDAO,
		listIDGen:  listIDGen,
		guard:      guardDAO,
		guardIDGen: guardIDGen,
		batch:      batch,
		guardKey:   guardKey,
		revisionID: guardIDGen.NextID(&writeGuardEntity{Name: revisionName}),
	}, nil
}

// computeID returns the deterministic entity ID for a fingerprint.
func (s *DAOStore) computeID(fingerprint string) uint64 {
	entity := &TrustCertEntity{Fingerprint: fingerprint}
	return s.idGen.NextID(entity)
}

// Add persists a trusted certificate. A nil opts, or an empty opts.Purpose,
// classifies the certificate from its contents (ClassifyCertificate); an
// unknown purpose is refused with ErrInvalidPurpose.
//
// The import writes against the effective root set, under the store's
// write guard (lockWrites), so the list records it is judged by cannot
// change before it commits. A certificate the effective set already holds,
// as a live record of its own or as a root a held signed list carries, is
// refused with ErrCertificateExists whatever purpose the import names:
// reclassify it with SetPurpose instead. Only an import that would add a
// root to a purpose a list replaced is refused with errRootListManaged:
// only a newer list adds to that purpose (docs/SPEC.md
// trust-root-list-sync). A record a list superseded (one of a purpose the
// list replaced) is not held: an import into an unmanaged purpose replaces
// it, and the list's withdrawal of the root from its own purpose stays.
func (s *DAOStore) Add(ctx context.Context, cert *x509.Certificate, opts *AddCertificateOptions) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}

	if cert == nil {
		return ErrInvalidCertificate
	}

	purpose := ClassifyCertificate(cert)
	var source string
	if opts != nil {
		if opts.Purpose != "" {
			purpose = opts.Purpose
		}
		// Source is provenance only: it never selects how a tombstone is
		// handled (startup seeding is SeedConfig).
		source = opts.Source
	}
	if !IsValidPurpose(purpose) {
		return ErrInvalidPurpose
	}

	ctx, unlock, err := s.lockWrites(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	fingerprint := Fingerprint(cert)
	entity := newTrustCertEntity(cert, purpose, source)
	entity.SetEntityID(s.computeID(entity.Fingerprint))
	// A write that lost to a writer outside the guard (a node of an older
	// build applying a list without it, during a rolling upgrade) reads the
	// lists and the record again and is judged again: the batch is guarded
	// on both as read (listGuards).
	for attempt := 0; attempt < maxConfigSeedAttempts; attempt++ {
		managed, listed, err := s.listedRoots(ctx)
		if err != nil {
			return err
		}
		// A root a held list carries is present, whatever purpose the
		// import names: an import never reclassifies it, and a quarantine
		// of it is the reclassification of SetPurpose, which the update
		// permission authorises (changeRecord). An import into
		// PurposeSynced is refused for it too, so the import permission
		// never withdraws an anchor.
		for _, root := range listed {
			if root.Fingerprint == fingerprint {
				return ErrCertificateExists
			}
		}
		// A held quarantine list does not replace the roots quarantined
		// one by one: a root no list carries may still be imported into
		// quarantine.
		quarantine := purpose == PurposeSynced
		if list, replaced := managed[purpose]; replaced && !quarantine {
			// Refused only once the record shows the import would add a
			// root: a held root is skipped below whatever purpose it
			// names.
			existing, err := s.dao.Get(ctx, entity.EntityID())
			switch {
			case qrdbsdk.IsDAONotFound(err):
			case err != nil:
				return &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust root %s: %w", fingerprint, err)}
			case !isTombstone(existing) && refuseSuperseded(managed, existing) == nil:
				return ErrCertificateExists
			}
			return &DetailError{Err: errRootListManaged, Detail: fmt.Sprintf(": the %s roots are replaced by list %d", purpose, list.Sequence)}
		}
		lists, err := s.listGuards(ctx, managed)
		if err != nil {
			return err
		}
		if s.ownershipChecked != nil {
			s.ownershipChecked()
		}

		existing, err := s.dao.Get(ctx, entity.EntityID())
		write := entity
		var judged qrdbsdk.KVGuard
		switch {
		case qrdbsdk.IsDAONotFound(err):
			judged, err = expectAbsent(s.dao, entity)
		case err != nil:
			return &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust root %s: %w", fingerprint, err)}
		case !isTombstone(existing) && refuseSuperseded(managed, existing) == nil:
			return ErrCertificateExists
		default:
			// An operator adding back a removed root restores it, and an
			// import into an unmanaged purpose replaces a record a list
			// superseded. A removed config root stays a config root:
			// removing it again leaves a tombstone. The write swaps
			// against the record judged.
			next := *entity
			next.ConfigSeeded = existing.ConfigSeeded
			write = &next
			judged, err = expectStored(ctx, s, s.dao, existing)
		}
		if err != nil {
			return err
		}
		applied, err := saveGuarded(ctx, s, s.dao, append(lists, judged), write)
		if err != nil || applied {
			return err
		}
	}
	return ErrStoreConflict
}

// listGuards guards a write on the list records its ownership check read:
// each purpose's list as read, or its absence. A list applied after the
// check, even by a writer that takes no write guard (a node of an older
// build during a rolling upgrade), refuses the batch, and the write is
// judged again against it.
func (s *DAOStore) listGuards(ctx context.Context, managed map[CertPurpose]*TrustRootListEntity) ([]qrdbsdk.KVGuard, error) {
	purposes := make([]CertPurpose, 0, len(validPurposes)+len(managed))
	for purpose := range validPurposes {
		purposes = append(purposes, purpose)
	}
	for purpose := range managed {
		if !validPurposes[purpose] {
			purposes = append(purposes, purpose)
		}
	}
	sort.Slice(purposes, func(i, j int) bool { return purposes[i] < purposes[j] })
	guards := make([]qrdbsdk.KVGuard, 0, len(purposes)+1)
	for _, purpose := range purposes {
		var guard qrdbsdk.KVGuard
		var err error
		if list, held := managed[purpose]; held {
			guard, err = expectStored(ctx, s, s.lists, list)
		} else {
			absent := &TrustRootListEntity{Purpose: string(purpose)}
			absent.SetEntityID(s.rootListID(purpose))
			guard, err = expectAbsent(s.lists, absent)
		}
		if err != nil {
			return nil, err
		}
		guards = append(guards, guard)
	}
	return guards, nil
}

// newTrustCertEntity builds the stored record of cert (its ID unset).
func newTrustCertEntity(cert *x509.Certificate, purpose CertPurpose, source string) *TrustCertEntity {
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: pemBlockType, Bytes: cert.Raw})
	return &TrustCertEntity{
		Fingerprint: Fingerprint(cert),
		Purpose:     string(purpose),
		Subject:     cert.Subject.String(),
		Issuer:      cert.Issuer.String(),
		Algorithm:   algorithmName(cert.PublicKeyAlgorithm),
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
		PEM:         string(pemBytes),
		Source:      source,
		AddedAt:     time.Now().UTC(),
	}
}

// ConfigRoot is one root the attestation config file lists, with the
// purpose its format anchors.
type ConfigRoot struct {
	Cert    *x509.Certificate
	Purpose CertPurpose
}

// SeedConfig imports the attestation config file's roots at startup. It is
// distinct from Add: a root the store holds is left as stored (its current
// purpose, a quarantine included, wins) and only marked as a config root;
// a removed config root's tombstone refuses the seed, so the removal
// persists across restarts, and a root a held signed list carries is left
// to the list. Every root is validated before any write, and the seed's
// writes commit in one guarded batch, so a rejected seed publishes nothing
// to the other nodes.
func (s *DAOStore) SeedConfig(ctx context.Context, roots []ConfigRoot) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}
	for _, root := range roots {
		if root.Cert == nil {
			return ErrInvalidCertificate
		}
		if !IsAnchorPurpose(root.Purpose) {
			return ErrNotAnchorPurpose
		}
	}
	// Each attempt reads the config roots' records without the write
	// guard, however many there are, and takes the guard only to judge
	// them by the held lists and commit (commitSeed): the lease bounds the
	// commit, never the reads. The writes are guarded on the records as
	// read, so a record that changed after its read refuses the batch and
	// the seed reads it again.
	for attempt := 0; attempt < maxConfigSeedAttempts; attempt++ {
		var writes []*TrustCertEntity
		var judged []qrdbsdk.KVGuard
		seen := make(map[string]struct{}, len(roots))
		for _, root := range roots {
			fingerprint := Fingerprint(root.Cert)
			if _, dup := seen[fingerprint]; dup {
				continue
			}
			seen[fingerprint] = struct{}{}
			write, guard, err := s.seedConfigRoot(ctx, root.Cert, root.Purpose)
			if err != nil && !errors.Is(err, ErrCertificateExists) {
				return err
			}
			if s.seedRootRead != nil {
				s.seedRootRead()
			}
			if write != nil {
				writes = append(writes, write)
				judged = append(judged, guard)
			}
		}
		applied, err := s.commitSeed(ctx, writes, judged)
		if err != nil || applied {
			return err
		}
	}
	return ErrConfigSeedConflict
}

// commitSeed commits the seed's writes, each guarded by judged at the same
// index, under the write guard, so a first signed list of a purpose reads
// every record the seed creates in it. A root a held list carries is held
// by the list: seeding it would grant the certificate a second purpose, so
// it is left to the list. Every write commits in one guarded batch, also
// guarded on the list records judged (listGuards): a seed that fails, or
// runs past its lease, publishes nothing, and applied=false reports a
// record or list that changed since it was read.
func (s *DAOStore) commitSeed(ctx context.Context, writes []*TrustCertEntity, judged []qrdbsdk.KVGuard) (bool, error) {
	ctx, unlock, err := s.lockWrites(ctx)
	if err != nil {
		return false, err
	}
	defer unlock()
	managed, listed, err := s.listedRoots(ctx)
	if err != nil {
		return false, err
	}
	guards, err := s.listGuards(ctx, managed)
	if err != nil {
		return false, err
	}
	carried := make(map[string]struct{}, len(listed))
	for _, root := range listed {
		carried[root.Fingerprint] = struct{}{}
	}
	kept := make([]*TrustCertEntity, 0, len(writes))
	for i, write := range writes {
		if _, held := carried[write.Fingerprint]; held {
			continue
		}
		kept = append(kept, write)
		guards = append(guards, judged[i])
	}
	return saveGuarded(ctx, s, s.dao, guards, kept...)
}

// seedConfigRoot judges one config root against its stored record and
// returns the record the seed writes, if any: a new record for a missing
// root (nil error), or a live root's record marked as a config root
// (ErrCertificateExists). A root already marked, or a removed config root
// whose tombstone refuses the seed, returns no record and
// ErrCertificateExists. It writes nothing: SeedConfig commits the records.
func (s *DAOStore) seedConfigRoot(ctx context.Context, cert *x509.Certificate, purpose CertPurpose) (*TrustCertEntity, qrdbsdk.KVGuard, error) {
	entity := newTrustCertEntity(cert, purpose, SourceConfig)
	entity.ConfigSeeded = true
	entity.SetEntityID(s.computeID(entity.Fingerprint))

	existing, err := s.dao.Get(ctx, entity.EntityID())
	switch {
	case qrdbsdk.IsDAONotFound(err):
		judged, err := expectAbsent(s.dao, entity)
		if err != nil {
			return nil, qrdbsdk.KVGuard{}, err
		}
		return entity, judged, nil
	case err != nil:
		return nil, qrdbsdk.KVGuard{}, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust root %s: %w", entity.Fingerprint, err)}
	case isTombstone(existing) || existing.ConfigSeeded:
		return nil, qrdbsdk.KVGuard{}, ErrCertificateExists
	}
	// A live root keeps its record; it is recorded as a config root, so
	// removing it leaves a tombstone.
	judged, err := expectStored(ctx, s, s.dao, existing)
	if err != nil {
		return nil, qrdbsdk.KVGuard{}, err
	}
	marked := *existing
	marked.ConfigSeeded = true
	return &marked, judged, ErrCertificateExists
}

// ImportPEM adds every certificate of a PEM bundle with opts (see Add),
// counting the ones the store already holds as skipped.
func (s *DAOStore) ImportPEM(ctx context.Context, pemData []byte, opts *AddCertificateOptions) (ImportResult, error) {
	return importPEM(daoImporter{ctx: ctx, store: s}, pemData, opts)
}

// maxConfigSeedAttempts bounds the retries of a guarded write whose judged
// record changed: each loss means another writer changed the record, so a
// run of losses this long is reported, never retried forever.
const maxConfigSeedAttempts = 16

// ErrConfigSeedConflict reports that the config seed lost every one of its
// bounded attempts to writers outside the guard.
var ErrConfigSeedConflict = errors.New("truststore: config seed lost every compare-and-swap")

// ErrStoreConflict reports an import or purpose change that lost every
// compare-and-swap to concurrent writers, or a guarded write the storage
// refused because the writer's write guard had passed to another writer;
// nothing was written.
var ErrStoreConflict = errors.New("truststore: write lost every compare-and-swap")

// errNoGuardedBatch reports a storage that cannot write a root record and
// the store revision in one guarded batch (qrdbsdk.MultiGuardedBatchKVStore).
var errNoGuardedBatch = errors.New("truststore: the trust-root storage has no guarded batches")

// daoImporter adapts DAOStore.Add to the context-free certificateImporter
// importPEM drives, binding the import's context.
type daoImporter struct {
	ctx   context.Context
	store *DAOStore
}

// AddCertificateWithOptions adds cert through the DAOStore.
func (d daoImporter) AddCertificateWithOptions(cert *x509.Certificate, opts *AddCertificateOptions) error {
	return d.store.Add(d.ctx, cert, opts)
}

// SetPurpose reclassifies the certificate fingerprint as purpose and returns
// its updated metadata. Setting PurposeSynced quarantines it: the root stays
// listed but Anchors no longer returns it. A record of a purpose a held
// signed list replaced, a move into such a purpose and a root only a list
// holds are refused with errRootListManaged: only a newer list changes
// those roots (docs/SPEC.md trust-root-list-sync). A record of another
// purpose is changed even when a list of another purpose carries the same
// certificate: that list's grant is left as it is. A quarantine is never
// refused: it withdraws the root from every purpose, a root a held list of
// any purpose carries included, and a root only a list holds is
// quarantined by a record of its own.
func (s *DAOStore) SetPurpose(ctx context.Context, fingerprint string, purpose CertPurpose) (*CertMetadata, error) {
	if s.closed.Load() {
		return nil, ErrStoreClosed
	}
	if err := validateFingerprint(fingerprint); err != nil {
		return nil, err
	}
	if !IsValidPurpose(purpose) {
		return nil, ErrInvalidPurpose
	}
	next, err := s.changeRecord(ctx, fingerprint, purpose, func(entity *TrustCertEntity) *TrustCertEntity {
		next := *entity
		next.Purpose = string(purpose)
		return &next
	})
	if err != nil {
		return nil, err
	}
	return entityToMetadata(next), nil
}

// changeRecord swaps the live record of fingerprint for the one next builds
// from it, judged by the held lists: a record of a purpose a list replaced,
// a move into such a purpose (into, when set) and a root only a list holds
// are refused with errRootListManaged, except for a quarantine (into
// PurposeSynced), which is never refused. The check and the swap run under
// the store's write guard (lockWrites), so no list is applied, by any store
// instance, between the check and the commit: a change that passes is
// committed and stays, and one that fails, or whose check cannot be read,
// writes nothing.
func (s *DAOStore) changeRecord(ctx context.Context, fingerprint string, into CertPurpose, next func(*TrustCertEntity) *TrustCertEntity) (*TrustCertEntity, error) {
	ctx, unlock, err := s.lockWrites(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	id := s.computeID(fingerprint)
	// A swap that lost to a writer outside the guard (a node of an older
	// build applying a list without it, during a rolling upgrade) reads the
	// lists and the record again and is judged again: the batch is guarded
	// on both as read (listGuards).
	for attempt := 0; attempt < maxConfigSeedAttempts; attempt++ {
		managed, listed, err := s.listedRoots(ctx)
		if err != nil {
			return nil, err
		}
		// A quarantine always succeeds: it withdraws the root by its
		// fingerprint from every purpose, the roots a held list of any
		// purpose carries included (GetByPurpose, platformWithdrawals),
		// so it is never refused because a list carries the root or a
		// quarantine list is held. A removal is judged on the record
		// below: it withdraws the record's own grant, and a list carrying
		// the same certificate keeps its grant (docs/SPEC.md
		// trust-root-list-sync).
		quarantine := into == PurposeSynced
		if _, replaced := managed[into]; into != "" && !quarantine && replaced {
			return nil, &DetailError{Err: errRootListManaged, Detail: fmt.Sprintf(": the %s roots are replaced by a signed list", into)}
		}
		lists, err := s.listGuards(ctx, managed)
		if err != nil {
			return nil, err
		}
		if s.ownershipChecked != nil {
			s.ownershipChecked()
		}
		entity, err := s.dao.Get(ctx, id)
		if err != nil && !qrdbsdk.IsDAONotFound(err) {
			return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust root %s: %w", fingerprint, err)}
		}
		var judged qrdbsdk.KVGuard
		if err != nil || isTombstone(entity) {
			var carried *TrustCertEntity
			for _, root := range listed {
				if root.Fingerprint == fingerprint {
					carried = root
					break
				}
			}
			if carried == nil {
				return nil, ErrCertificateNotFound
			}
			if !quarantine {
				list := managed[CertPurpose(carried.Purpose)]
				return nil, &DetailError{Err: errRootListManaged, Detail: fmt.Sprintf(": %s is carried by the %s list %d", fingerprint, list.Purpose, list.Sequence)}
			}
			// A root only a list carries is quarantined by a record of
			// its own, written in place of the tombstone if there is one.
			own := *carried
			if err == nil {
				own.ConfigSeeded = entity.ConfigSeeded
				judged, err = expectStored(ctx, s, s.dao, entity)
			} else {
				judged, err = expectAbsent(s.dao, &own)
			}
			if err != nil {
				return nil, err
			}
			replacement := next(&own)
			applied, err := saveGuarded(ctx, s, s.dao, append(lists, judged), replacement)
			if err != nil {
				return nil, err
			}
			if applied {
				return replacement, nil
			}
			continue
		}
		if !quarantine {
			if err := refuseSuperseded(managed, entity); err != nil {
				return nil, err
			}
		}
		if into == "" && entity.Purpose == string(PurposeSynced) {
			// A removal leaves a tombstone, and a tombstone does not
			// withdraw a root a held list carries: removing a quarantined
			// root a list of any purpose carries would lift its quarantine
			// and give the list's grant back (GetByPurpose, the
			// attestation-key judgement), so the removal is refused.
			for _, root := range listed {
				if root.Fingerprint == fingerprint {
					list := managed[CertPurpose(root.Purpose)]
					return nil, &DetailError{Err: errRootListManaged, Detail: fmt.Sprintf(": %s is quarantined and carried by the %s list %d; removing it would lift the quarantine", fingerprint, list.Purpose, list.Sequence)}
				}
			}
		}
		judged, err = expectStored(ctx, s, s.dao, entity)
		if err != nil {
			return nil, err
		}
		replacement := next(entity)
		applied, err := saveGuarded(ctx, s, s.dao, append(lists, judged), replacement)
		if err != nil {
			return nil, err
		}
		if applied {
			return replacement, nil
		}
	}
	return nil, ErrStoreConflict
}

// Anchors returns the certificates of purpose for use as verification
// anchors. A purpose that anchors nothing (PurposeSynced, the quarantine)
// is refused with ErrNotAnchorPurpose, so a quarantined root can never
// anchor a chain.
func (s *DAOStore) Anchors(ctx context.Context, purpose CertPurpose) ([]*x509.Certificate, error) {
	if !IsAnchorPurpose(purpose) {
		return nil, ErrNotAnchorPurpose
	}
	return s.GetByPurpose(ctx, purpose)
}

// Get retrieves a trusted certificate by its SHA-256 fingerprint (hex-encoded).
// Returns the parsed x509.Certificate and its metadata. Like List it reads
// the effective root set: a root a held signed list carries is found with
// the list's purpose (Source "root-list"), and a root added one by one
// to a purpose a list replaced is not found.
func (s *DAOStore) Get(ctx context.Context, fingerprint string) (*x509.Certificate, *CertMetadata, error) {
	if s.closed.Load() {
		return nil, nil, ErrStoreClosed
	}

	if err := validateFingerprint(fingerprint); err != nil {
		return nil, nil, err
	}

	entity, err := s.effectiveRecord(ctx, fingerprint)
	if err != nil {
		return nil, nil, err
	}

	cert, parseErr := parsePEMBytes([]byte(entity.PEM))
	if parseErr != nil {
		return nil, nil, parseErr
	}

	meta := entityToMetadata(entity)

	return cert, meta, nil
}

// effectiveRecord returns the record of fingerprint in the effective root
// set, judged by one state of the lists: the lists are read again after the
// record, and the read is repeated when a list was applied in between, so a
// root a list takes over from its record between the two reads is never
// reported missing.
func (s *DAOStore) effectiveRecord(ctx context.Context, fingerprint string) (*TrustCertEntity, error) {
	entityID := s.computeID(fingerprint)
	for attempt := 0; attempt < maxSnapshotReads; attempt++ {
		lists, err := s.allRootLists(ctx)
		if err != nil {
			return nil, err
		}
		if s.snapshotRead != nil {
			s.snapshotRead()
		}
		entity, getErr := s.dao.Get(ctx, entityID)
		if getErr != nil && !qrdbsdk.IsDAONotFound(getErr) {
			return nil, getErr
		}
		after, err := s.allRootLists(ctx)
		if err != nil {
			return nil, err
		}
		if !sameLists(lists, after) {
			continue
		}
		managed, listed := s.rootsOfLists(lists)
		if getErr != nil || isTombstone(entity) {
			entity = nil
		} else if _, superseded := managed[CertPurpose(entity.Purpose)]; superseded {
			entity = nil
		}
		if entity != nil {
			return entity, nil
		}
		// A root a held list carries is current even when no record of
		// its own is (or a superseded one is).
		for _, root := range listed {
			if root.Fingerprint == fingerprint {
				return root, nil
			}
		}
		return nil, ErrCertificateNotFound
	}
	return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: errors.New("trust-root lists changed during every read")}
}

// GetByPurpose returns all trusted certificates matching the given purpose.
// A purpose whose roots a signed list replaced (ApplyRootList) returns the
// list's roots, and none added to it one by one. A quarantined root is
// returned for no purpose but PurposeSynced, whatever list carries it.
func (s *DAOStore) GetByPurpose(ctx context.Context, purpose CertPurpose) ([]*x509.Certificate, error) {
	if s.closed.Load() {
		return nil, ErrStoreClosed
	}
	// The purpose's roots and the quarantine are read apart, so the read
	// is made again until neither the lists it is judged by nor any root
	// record changed across it, as the appraisal snapshot is
	// (platformWithdrawals): a list grant read before a newer list dropped
	// the root and its quarantine record was removed is never returned
	// (docs/SPEC.md trust-root-list-sync).
	for attempt := 0; attempt < maxSnapshotReads; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		revision, err := s.storeRevision(ctx)
		if err != nil {
			return nil, err
		}
		lists, err := s.allRootLists(ctx)
		if err != nil {
			return nil, err
		}
		certs, err := s.getByPurposeOnce(ctx, purpose)
		if err != nil {
			return nil, err
		}
		after, err := s.allRootLists(ctx)
		if err != nil {
			return nil, err
		}
		revisionAfter, err := s.storeRevision(ctx)
		if err != nil {
			return nil, err
		}
		if revisionAfter == revision && sameLists(anchorLists(lists, purpose), anchorLists(after, purpose)) {
			return certs, nil
		}
	}
	return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: errors.New("trust-root lists changed during every read")}
}

// anchorLists returns the lists the roots of purpose are judged by: the
// purpose's own list and the quarantine list.
func anchorLists(lists []*TrustRootListEntity, purpose CertPurpose) []*TrustRootListEntity {
	judged := make([]*TrustRootListEntity, 0, 2)
	for _, list := range lists {
		if p := CertPurpose(list.Purpose); p == purpose || p == PurposeSynced {
			judged = append(judged, list)
		}
	}
	return judged
}

// getByPurposeOnce reads the roots of purpose and withdraws those held in
// quarantine, once; GetByPurpose checks that nothing changed across it.
func (s *DAOStore) getByPurposeOnce(ctx context.Context, purpose CertPurpose) ([]*x509.Certificate, error) {
	certs, fromList, err := s.purposeRoots(ctx, purpose)
	if err != nil || purpose == PurposeSynced || len(certs) == 0 {
		return certs, err
	}
	if s.anchorsRead != nil {
		s.anchorsRead()
	}
	// A quarantine withdraws a root from every purpose: a root a held list
	// of the purpose carries anchors nothing while it is quarantined. A
	// quarantine record is the root's one record, so roots read from the
	// records of the purpose are never quarantine records, and only the
	// quarantine list is read for them: the records are scanned again only
	// when a list supplied the roots.
	quarantined, err := s.quarantinedFingerprints(ctx, fromList)
	if err != nil {
		return nil, err
	}
	if len(quarantined) == 0 {
		return certs, nil
	}
	kept := certs[:0:0]
	for _, cert := range certs {
		if _, withdrawn := quarantined[Fingerprint(cert)]; !withdrawn {
			kept = append(kept, cert)
		}
	}
	return kept, nil
}

// purposeRoots reads the roots of purpose: the roots of the purpose's held
// list, or else its records. It reports whether a list supplied them.
func (s *DAOStore) purposeRoots(ctx context.Context, purpose CertPurpose) ([]*x509.Certificate, bool, error) {
	list, err := s.rootList(ctx, purpose)
	if err != nil {
		return nil, false, err
	}
	if list != nil {
		return parseRootPEMs(list.Roots), true, nil
	}
	if s.snapshotRead != nil {
		s.snapshotRead()
	}
	stored, err := s.storedByPurpose(ctx, purpose)
	if err != nil {
		return nil, false, err
	}
	// A first list applied during the record read may have let a record of
	// the purpose move elsewhere: the list's roots are read instead, so the
	// result is the old roots or the new, never a mix. A list record is
	// never removed, so a list absent after the read was absent throughout.
	list, err = s.rootList(ctx, purpose)
	if err != nil {
		return nil, false, err
	}
	if list != nil {
		return parseRootPEMs(list.Roots), true, nil
	}
	return stored, false, nil
}

// quarantinedFingerprints names every quarantined root: a record of the
// quarantine purpose and a root a held quarantine list carries. A
// quarantine list root that no longer parses fails the read rather than
// leave the root trusted. The records are scanned only when records is
// set: a caller filtering roots it read from records of another purpose
// needs the quarantine list alone.
func (s *DAOStore) quarantinedFingerprints(ctx context.Context, records bool) (map[string]struct{}, error) {
	quarantined := make(map[string]struct{})
	list, err := s.rootList(ctx, PurposeSynced)
	if err != nil {
		return nil, err
	}
	if list != nil {
		for i, root := range list.Roots {
			cert, parseErr := parsePEMBytes([]byte(root))
			if parseErr != nil {
				return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("%s list %d root %d: %w", list.Purpose, list.Sequence, i, parseErr)}
			}
			quarantined[Fingerprint(cert)] = struct{}{}
		}
	}
	if !records {
		return quarantined, nil
	}
	err = s.dao.ForEachPage(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 1000}, func(result qrdbsdk.PageResult[*TrustCertEntity]) error {
		for _, entity := range result.Entities {
			if !isTombstone(entity) && entity.Purpose == string(PurposeSynced) {
				quarantined[entity.Fingerprint] = struct{}{}
			}
		}
		return nil
	})
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust roots: %w", err)}
	}
	return quarantined, nil
}

// storedByPurpose returns the certificates of purpose stored one by one.
func (s *DAOStore) storedByPurpose(ctx context.Context, purpose CertPurpose) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate

	err := s.dao.ForEachPage(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 1000}, func(result qrdbsdk.PageResult[*TrustCertEntity]) error {
		for _, entity := range result.Entities {
			if entity.Purpose == string(purpose) {
				cert, parseErr := parsePEMBytes([]byte(entity.PEM))
				if parseErr != nil {
					continue
				}
				certs = append(certs, cert)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return certs, nil
}

// CertificatesByPurpose is GetByPurpose for the context-free PurposeLister
// read path the attestation and image verifiers appraise over. For
// PurposeSynced it returns the roots quarantine withdraws by the rule
// the platform trust-root snapshot applies (platformWithdrawals).
func (s *DAOStore) CertificatesByPurpose(purpose CertPurpose) ([]*x509.Certificate, error) {
	ctx := context.Background()
	if purpose != PurposeSynced {
		return s.GetByPurpose(ctx, purpose)
	}
	// The certificates and the quarantined fingerprints are separate
	// reads: a quarantine or a restore between them leaves a quarantined
	// fingerprint without a certificate read for it, and the reads are
	// made again. Only a record whose certificate does not parse fails
	// the read as such.
	var missing string
	for attempt := 0; attempt < maxSnapshotReads; attempt++ {
		kept, unseen, err := s.quarantinedCertificates(ctx)
		if err != nil {
			return nil, err
		}
		if unseen == "" {
			return kept, nil
		}
		missing = unseen
	}
	return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("quarantined root %s: no certificate read for it", missing)}
}

// quarantinedCertificates reads the certificates of the quarantined roots
// once. It returns a quarantined fingerprint no certificate was read for,
// or "" when every one was read; a quarantined root whose stored
// certificate does not parse fails the read, rather than leave a caller
// trusting the root.
func (s *DAOStore) quarantinedCertificates(ctx context.Context) ([]*x509.Certificate, string, error) {
	certs, err := s.GetByPurpose(ctx, PurposeSynced)
	if err != nil {
		return nil, "", err
	}
	// A root quarantined one by one stays quarantined beside a held
	// quarantine list, so its record's certificate is named too.
	unparsed := make(map[string]struct{})
	err = s.dao.ForEachPage(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 1000}, func(result qrdbsdk.PageResult[*TrustCertEntity]) error {
		for _, entity := range result.Entities {
			if entity.Purpose != string(PurposeSynced) {
				continue
			}
			cert, parseErr := parsePEMBytes([]byte(entity.PEM))
			if parseErr != nil {
				unparsed[entity.Fingerprint] = struct{}{}
				continue
			}
			certs = append(certs, cert)
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	if s.certificatesRead != nil {
		s.certificatesRead()
	}
	_, quarantined, _, err := s.platformWithdrawals(ctx)
	if err != nil {
		return nil, "", err
	}
	withdrawn := make(map[string]struct{}, len(quarantined))
	for _, fingerprint := range quarantined {
		withdrawn[fingerprint] = struct{}{}
	}
	kept := certs[:0:0]
	named := make(map[string]struct{}, len(quarantined))
	for _, cert := range certs {
		fingerprint := Fingerprint(cert)
		if _, dup := named[fingerprint]; dup {
			continue
		}
		if _, ok := withdrawn[fingerprint]; ok {
			kept = append(kept, cert)
			named[fingerprint] = struct{}{}
		}
	}
	for _, fingerprint := range quarantined {
		if _, ok := named[fingerprint]; ok {
			continue
		}
		if _, bad := unparsed[fingerprint]; bad {
			return nil, "", &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("quarantined root %s: stored certificate does not parse", fingerprint)}
		}
		return nil, fingerprint, nil
	}
	return kept, "", nil
}

// RemovedFingerprints returns the fingerprints of the roots removed from
// the store, across every purpose (removedAcross): Delete keeps each removed root as a tombstone and
// a signed list records the roots it withdrew, so a reader that holds the
// root from another source (a tenant endorsement) can see it is withdrawn.
// A tombstone of a root the tpm-manufacturer list carries is not reported:
// that list's grant holds for the attestation-key judgement this read
// serves (PlatformRootLister).
func (s *DAOStore) RemovedFingerprints() ([]string, error) {
	if s.closed.Load() {
		return nil, ErrStoreClosed
	}
	ctx := context.Background()
	for attempt := 0; attempt < maxSnapshotReads; attempt++ {
		lists, err := s.allRootLists(ctx)
		if err != nil {
			return nil, err
		}
		removed, err := s.removedAcross(ctx, lists)
		if err != nil {
			return nil, err
		}
		after, err := s.allRootLists(ctx)
		if err != nil {
			return nil, err
		}
		if sameLists(lists, after) {
			return removed, nil
		}
	}
	return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: errors.New("trust-root lists changed during every read")}
}

// removedAcross is the store-wide removal read RemovedFingerprints
// returns: the withdrawals of every signed list, whatever its purpose, and
// the tombstones of the roots the tpm-manufacturer list does not carry.
// Unlike the attestation-key judgement (platformWithdrawals), a list of one
// purpose dropping a root is reported though a list of another purpose
// carries it: a caller holding its own copy of the root learns it was
// withdrawn. A tombstone is hidden only while the tpm-manufacturer list
// carries the root, since RemovedFingerprints' reader judges attestation
// keys and that list speaks for that purpose alone; a list of another
// purpose carrying the root never hides the operator's removal.
func (s *DAOStore) removedAcross(ctx context.Context, lists []*TrustRootListEntity) ([]string, error) {
	carried := listCarried(lists, attestationKeyRootPurpose)
	var removed []string
	seen := make(map[string]struct{})
	add := func(fingerprint string) {
		if _, dup := seen[fingerprint]; dup {
			return
		}
		seen[fingerprint] = struct{}{}
		removed = append(removed, fingerprint)
	}
	for _, list := range lists {
		for _, fingerprint := range list.Withdrawn {
			add(fingerprint)
		}
	}
	err := s.dao.ForEachPage(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 1000}, func(result qrdbsdk.PageResult[*TrustCertEntity]) error {
		for _, entity := range result.Entities {
			if !isTombstone(entity) {
				continue
			}
			if _, current := carried[entity.Fingerprint]; !current {
				add(entity.Fingerprint)
			}
		}
		return nil
	})
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust roots: %w", err)}
	}
	return removed, nil
}

// init registers the platform trust-root snapshot reader with the internal
// rootsnapshot package: the snapshot is the appraisal's integration
// surface, not an exported operation, since sdk/go re-exports DAOStore by
// alias and the quarantine and removal state the appraisal reads is no
// client operation.
func init() {
	rootsnapshot.Register(func(ctx context.Context, store *DAOStore) (platformRootSnapshot, error) {
		if store == nil {
			return platformRootSnapshot{}, ErrStoreClosed
		}
		return store.platformRootSnapshot(ctx)
	})
}

// platformRootSnapshot is the platform trust-root store as one
// attestation-key appraisal judges by (rootsnapshot.Snapshot). Its
// withdrawals are those that bind PurposeTPMManufacturer: a list of
// another purpose neither adds nor cancels one. Quarantined names the
// roots held as PurposeSynced, a record's or the quarantine list's,
// whether or not the current PurposeTPMManufacturer list carries them (a
// list grant never lifts a quarantine). Removed names the roots the
// PurposeTPMManufacturer list withdrew, and the roots removed one by one
// or dropped by the quarantine list that the current
// PurposeTPMManufacturer list does not grant. Positions are those of the
// held quarantine list and attestation-key root list.
type platformRootSnapshot = rootsnapshot.Snapshot[RootListPosition]

// platformRootSnapshot reads the quarantined roots, the withdrawn
// fingerprints and the list positions an appraisal judges by. The list
// records are read once and both the positions and the list withdrawals
// come from that read: a list applied during the call is either wholly in
// the snapshot or wholly absent, never reported by one part and judged by
// the other (docs/SPEC.md trust-root-list-sync, #3105).
func (s *DAOStore) platformRootSnapshot(ctx context.Context) (platformRootSnapshot, error) {
	if s.closed.Load() {
		return platformRootSnapshot{}, ErrStoreClosed
	}
	lists, quarantined, removed, err := s.platformWithdrawals(ctx)
	if err != nil {
		return platformRootSnapshot{}, err
	}
	snap := platformRootSnapshot{Quarantined: quarantined, Removed: removed}
	for _, list := range lists {
		// Only the lists the judgement reads are reported: a list of
		// another purpose neither withdraws nor restores a root for it.
		if purpose := CertPurpose(list.Purpose); purpose == PurposeSynced || purpose == attestationKeyRootPurpose {
			snap.Positions = append(snap.Positions, list.position())
		}
	}
	return snap, nil
}

// attestationKeyRootPurpose is the purpose an attestation-key appraisal
// judges the platform trust roots by: its signed list is the one authority
// whose grants and withdrawals bind a tenant's ak-root endorsement.
const attestationKeyRootPurpose = PurposeTPMManufacturer

// maxSnapshotReads bounds the reads platformWithdrawals and
// effectiveEntities make of a store
// whose root lists keep changing under it.
const maxSnapshotReads = 5

// platformWithdrawals returns the held lists with the fingerprints
// quarantine withdraws and the fingerprints removed, all as of one state of
// the lists: the list records are read again after the individual records,
// and the whole read is repeated when a list was applied in between, so a
// tombstone written after a newer list is never judged against the older
// list.
func (s *DAOStore) platformWithdrawals(ctx context.Context) ([]*TrustRootListEntity, []string, []string, error) {
	for attempt := 0; attempt < maxSnapshotReads; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		// Every guarded write of root records advances the store revision
		// in its own batch: a revision unchanged across the read means no
		// root record changed between the record pages.
		before, err := s.storeRevision(ctx)
		if err != nil {
			return nil, nil, nil, err
		}
		lists, quarantined, removed, err := s.platformWithdrawalsOnce(ctx)
		if err != nil {
			return nil, nil, nil, err
		}
		after, err := s.allRootLists(ctx)
		if err != nil {
			return nil, nil, nil, err
		}
		revision, err := s.storeRevision(ctx)
		if err != nil {
			return nil, nil, nil, err
		}
		// Only the lists the judgement reads must hold still: a list of
		// another purpose neither withdraws nor restores a root for it.
		if revision == before && sameLists(judgedLists(lists), judgedLists(after)) {
			return judgedLists(lists), quarantined, removed, nil
		}
	}
	return nil, nil, nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: errors.New("trust-root lists changed during every read")}
}

// sameLists reports whether two reads of the list records hold the same
// lists at the same positions. Both reads are sorted by purpose.
func sameLists(a, b []*TrustRootListEntity) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].position() != b[i].position() {
			return false
		}
	}
	return true
}

// judgedLists returns the lists an attestation-key judgement reads: the
// quarantine list and the attestationKeyRootPurpose list.
func judgedLists(lists []*TrustRootListEntity) []*TrustRootListEntity {
	judged := make([]*TrustRootListEntity, 0, 2)
	for _, list := range lists {
		if purpose := CertPurpose(list.Purpose); purpose == PurposeSynced || purpose == attestationKeyRootPurpose {
			judged = append(judged, list)
		}
	}
	return judged
}

// platformWithdrawalsOnce reads the list records once and returns them
// with the fingerprints quarantine withdraws and the fingerprints removed,
// for an appraisal judged by attestationKeyRootPurpose. A withdrawal keeps
// its purpose (docs/SPEC.md trust-root-list-sync: an authority's list
// replaces one purpose):
//
//   - a root the attestationKeyRootPurpose list withdrew is removed; only a
//     newer list of that purpose restores it. A list of any other purpose
//     neither withdraws nor restores a root for this judgement;
//   - a removed record's tombstone and a root the quarantine list dropped
//     are withdrawn unless the current attestationKeyRootPurpose list
//     carries the root (listCarried);
//   - a quarantined root (the quarantine list's roots and the PurposeSynced
//     records) is withdrawn whatever list carries it: only the operator
//     lifts a quarantine.
func (s *DAOStore) platformWithdrawalsOnce(ctx context.Context) ([]*TrustRootListEntity, []string, []string, error) {
	lists, err := s.allRootLists(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	if s.snapshotRead != nil {
		s.snapshotRead()
	}
	carried := listCarried(lists, attestationKeyRootPurpose)
	var quarantined, removed []string
	seenQuarantined := make(map[string]struct{})
	seenRemoved := make(map[string]struct{})
	add := func(into *[]string, seen map[string]struct{}, fingerprint string) {
		if _, dup := seen[fingerprint]; dup {
			return
		}
		seen[fingerprint] = struct{}{}
		*into = append(*into, fingerprint)
	}
	unlessCarried := func(into *[]string, seen map[string]struct{}, fingerprint string) {
		if _, current := carried[fingerprint]; !current {
			add(into, seen, fingerprint)
		}
	}
	var syncedList *TrustRootListEntity
	for _, list := range lists {
		if CertPurpose(list.Purpose) == PurposeSynced {
			syncedList = list
			for _, fingerprint := range list.Withdrawn {
				unlessCarried(&removed, seenRemoved, fingerprint)
			}
			continue
		}
		if CertPurpose(list.Purpose) != attestationKeyRootPurpose {
			// Another authority's withdrawal speaks for its own purpose.
			continue
		}
		for _, fingerprint := range list.Withdrawn {
			add(&removed, seenRemoved, fingerprint)
		}
	}
	if syncedList != nil {
		// A quarantine list root that no longer parses cannot be named:
		// the read fails rather than leave it trusted.
		for i, root := range syncedList.Roots {
			cert, parseErr := parsePEMBytes([]byte(root))
			if parseErr != nil {
				return nil, nil, nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("%s list %d root %d: %w", syncedList.Purpose, syncedList.Sequence, i, parseErr)}
			}
			// A quarantine holds against every list: a
			// tpm-manufacturer list carrying the root never lifts it.
			add(&quarantined, seenQuarantined, Fingerprint(cert))
		}
	}
	err = s.dao.ForEachPage(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 1000}, func(result qrdbsdk.PageResult[*TrustCertEntity]) error {
		for _, entity := range result.Entities {
			if isTombstone(entity) {
				unlessCarried(&removed, seenRemoved, entity.Fingerprint)
				continue
			}
			// A quarantine record is named by its stored fingerprint, so
			// a record whose certificate no longer parses stays
			// quarantined. A held quarantine list never lifts it: a list
			// that did not account for it (a record of an older build)
			// would otherwise put the root back in use, and neither does
			// a tpm-manufacturer list that carries it.
			if entity.Purpose == string(PurposeSynced) {
				add(&quarantined, seenQuarantined, entity.Fingerprint)
			}
		}
		if s.snapshotPage != nil {
			s.snapshotPage()
		}
		return nil
	})
	if err != nil {
		return nil, nil, nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust roots: %w", err)}
	}
	return lists, quarantined, removed, nil
}

// List returns all trusted certificates sorted by subject name: the
// effective root set verification uses. The roots of a purpose a signed
// list replaced are the list's (Source "root-list", AddedAt when the
// list was applied); roots added one by one to that purpose are left out.
func (s *DAOStore) List(ctx context.Context) ([]*x509.Certificate, []*CertMetadata, error) {
	if s.closed.Load() {
		return nil, nil, ErrStoreClosed
	}

	entities, err := s.effectiveEntities(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 1000})
	if err != nil {
		return nil, nil, err
	}

	sort.SliceStable(entities, func(i, j int) bool {
		return entities[i].Subject < entities[j].Subject
	})

	certs := make([]*x509.Certificate, 0, len(entities))
	metas := make([]*CertMetadata, 0, len(entities))

	for _, entity := range entities {
		cert, parseErr := parsePEMBytes([]byte(entity.PEM))
		if parseErr != nil {
			continue
		}
		certs = append(certs, cert)
		metas = append(metas, entityToMetadata(entity))
	}

	return certs, metas, nil
}

// effectiveEntities returns the records of the effective root set: the live
// records of the purposes no held list replaced, in scan's order, then the
// roots the held lists carry, sorted by subject. The lists and the records
// are read as of one state of the lists: the list records are read again
// after the individual records, and the whole read is repeated when a list
// was applied in between, so no root is reported both from a replaced list
// and from a record its replacement allowed.
func (s *DAOStore) effectiveEntities(ctx context.Context, scan qrdbsdk.PageQuery) ([]*TrustCertEntity, error) {
	for attempt := 0; attempt < maxSnapshotReads; attempt++ {
		lists, err := s.allRootLists(ctx)
		if err != nil {
			return nil, err
		}
		if s.snapshotRead != nil {
			s.snapshotRead()
		}
		managed, listed := s.rootsOfLists(lists)
		// The quarantined fingerprints: the quarantine list's roots and
		// the quarantine records, as an anchor read withdraws them
		// (GetByPurpose).
		quarantined := make(map[string]struct{})
		for _, root := range listed {
			if CertPurpose(root.Purpose) == PurposeSynced {
				quarantined[root.Fingerprint] = struct{}{}
			}
		}
		var entities []*TrustCertEntity
		err = s.dao.ForEachPage(ctx, scan, func(result qrdbsdk.PageResult[*TrustCertEntity]) error {
			for _, entity := range result.Entities {
				if isTombstone(entity) {
					continue
				}
				if CertPurpose(entity.Purpose) == PurposeSynced {
					quarantined[entity.Fingerprint] = struct{}{}
				}
				// A root added one by one to a purpose a signed list
				// replaced anchors nothing: the list's roots are listed.
				if _, superseded := managed[CertPurpose(entity.Purpose)]; superseded {
					continue
				}
				entities = append(entities, entity)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		after, err := s.allRootLists(ctx)
		if err != nil {
			return nil, err
		}
		if sameLists(lists, after) {
			sort.SliceStable(listed, func(i, j int) bool { return listed[i].Subject < listed[j].Subject })
			// A quarantined root is listed under PurposeSynced only: the
			// grant of a list of another purpose, or a record the
			// quarantine list withdraws, anchors nothing while it is
			// quarantined, so the administrative view and its counts
			// agree with Anchors.
			return withoutQuarantined(append(entities, listed...), quarantined), nil
		}
	}
	return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: errors.New("trust-root lists changed during every read")}
}

// withoutQuarantined returns entities without the roots of a purpose other
// than PurposeSynced whose fingerprint is quarantined.
func withoutQuarantined(entities []*TrustCertEntity, quarantined map[string]struct{}) []*TrustCertEntity {
	if len(quarantined) == 0 {
		return entities
	}
	kept := entities[:0:0]
	for _, entity := range entities {
		if _, withdrawn := quarantined[entity.Fingerprint]; withdrawn && CertPurpose(entity.Purpose) != PurposeSynced {
			continue
		}
		kept = append(kept, entity)
	}
	return kept
}

// Delete removes a trusted certificate by its SHA-256 fingerprint.
//
// The record is replaced by a tombstone, never physically removed: a
// config import racing the removal (or the next Verifiers rebuild) then
// finds the tombstone and does not bring the withdrawn root back
// (docs/SPEC.md trust-roots: the store is authoritative). Every reader
// skips tombstones; an operator Add over one re-imports the root.
//
// A record of a purpose a held signed list replaced, and a root only a held
// list carries, are refused with errRootListManaged: only a newer list
// removes them. A record of another purpose is removed even when a list
// carries the same certificate: the removal withdraws the record's own
// grant, and the list keeps granting the root with its purpose. A
// quarantined root the tpm-manufacturer list carries is refused, since its
// removal would lift the quarantine.
func (s *DAOStore) Delete(ctx context.Context, fingerprint string) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}

	if err := validateFingerprint(fingerprint); err != nil {
		return err
	}
	_, err := s.changeRecord(ctx, fingerprint, "", func(entity *TrustCertEntity) *TrustCertEntity {
		tomb := &TrustCertEntity{Fingerprint: entity.Fingerprint, ConfigSeeded: entity.ConfigSeeded, Removed: true, AddedAt: time.Now().UTC()}
		tomb.SetEntityID(entity.EntityID())
		return tomb
	})
	return err
}

// Page retrieves a paginated set of trust certificate entities, ordered by
// query.SortField (a TrustCertEntity field name; Subject when empty) and
// query.SortOrder, the fingerprint breaking ties. A field the entity does
// not have, or one that cannot be ordered, is refused with
// errInvalidSortField.
func (s *DAOStore) Page(ctx context.Context, query qrdbsdk.PageQuery) (qrdbsdk.PageResult[*TrustCertEntity], error) {
	if s.closed.Load() {
		return qrdbsdk.PageResult[*TrustCertEntity]{}, ErrStoreClosed
	}
	if query.Page < 1 {
		query.Page = 1
	}
	if query.PageSize <= 0 {
		query.PageSize = defaultPageSize
	}

	// Paginate the effective root set List reads: a removed root's
	// tombstone and a root a signed list superseded are neither on a page
	// nor in Total, and a root a held list carries is, so a page is empty
	// only past the last current root.
	// The order applies to that whole set, the roots the lists carry
	// included, before it is cut into pages.
	live, err := s.effectiveEntities(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 1000})
	if err != nil {
		return qrdbsdk.PageResult[*TrustCertEntity]{}, err
	}
	if err := sortEntities(live, query.SortField, query.SortOrder == qrdbsdk.DAOSortDescending); err != nil {
		return qrdbsdk.PageResult[*TrustCertEntity]{}, err
	}

	result := qrdbsdk.PageResult[*TrustCertEntity]{
		Page:     query.Page,
		PageSize: query.PageSize,
		Total:    len(live),
		Entities: []*TrustCertEntity{},
	}
	start := (query.Page - 1) * query.PageSize
	if start < len(live) {
		end := min(start+query.PageSize, len(live))
		result.Entities = live[start:end]
		result.HasMore = end < len(live)
	}
	return result, nil
}

// errInvalidSortField reports a Page query whose SortField names no
// orderable TrustCertEntity field.
var errInvalidSortField = errors.New("truststore: invalid sort field")

// sortEntities orders entities by the TrustCertEntity field named field
// (Subject when empty), descending when descending is set, the fingerprint
// breaking ties.
func sortEntities(entities []*TrustCertEntity, field string, descending bool) error {
	if field == "" {
		field = "Subject"
	}
	sf, ok := reflect.TypeOf(TrustCertEntity{}).FieldByName(field)
	if !ok || !sf.IsExported() {
		return &DetailError{Err: errInvalidSortField, Detail: fmt.Sprintf(": %q", field)}
	}
	var less func(a, b reflect.Value) bool
	switch {
	case sf.Type == reflect.TypeOf(time.Time{}):
		less = func(a, b reflect.Value) bool { return a.Interface().(time.Time).Before(b.Interface().(time.Time)) }
	case sf.Type.Kind() == reflect.String:
		less = func(a, b reflect.Value) bool { return a.String() < b.String() }
	case sf.Type.Kind() == reflect.Bool:
		less = func(a, b reflect.Value) bool { return !a.Bool() && b.Bool() }
	case sf.Type.Kind() >= reflect.Int && sf.Type.Kind() <= reflect.Int64:
		less = func(a, b reflect.Value) bool { return a.Int() < b.Int() }
	case sf.Type.Kind() >= reflect.Uint && sf.Type.Kind() <= reflect.Uint64:
		less = func(a, b reflect.Value) bool { return a.Uint() < b.Uint() }
	default:
		return &DetailError{Err: errInvalidSortField, Detail: fmt.Sprintf(": %q cannot be ordered", field)}
	}
	sort.SliceStable(entities, func(i, j int) bool {
		a := reflect.ValueOf(entities[i]).Elem().FieldByIndex(sf.Index)
		b := reflect.ValueOf(entities[j]).Elem().FieldByIndex(sf.Index)
		if less(a, b) {
			return !descending
		}
		if less(b, a) {
			return descending
		}
		return entities[i].Fingerprint < entities[j].Fingerprint
	})
	return nil
}

// SourceConfig marks a root imported from the attestation config file.
const SourceConfig = "config"

// defaultPageSize is Page's size when the query names none.
const defaultPageSize = 50

// isTombstone reports whether entity is a removed config root's tombstone:
// no purpose and no PEM, so no read returns it and nothing anchors on it; it
// only stops the config import from adding the root again. The marker is
// the internal Removed flag, never the caller-supplied Source.
func isTombstone(entity *TrustCertEntity) bool {
	return entity != nil && entity.Removed
}

// Close marks the store as closed. The underlying DAO does not need
// explicit closing since its lifecycle is managed by the kvstore.
func (s *DAOStore) Close() error {
	s.closed.Store(true)
	return nil
}

// entityToMetadata converts a TrustCertEntity to CertMetadata.
func entityToMetadata(entity *TrustCertEntity) *CertMetadata {
	return &CertMetadata{
		Subject:     entity.Subject,
		Issuer:      entity.Issuer,
		Fingerprint: entity.Fingerprint,
		NotBefore:   entity.NotBefore,
		NotAfter:    entity.NotAfter,
		Algorithm:   entity.Algorithm,
		AddedAt:     entity.AddedAt,
		Purpose:     CertPurpose(entity.Purpose),
		Source:      entity.Source,
	}
}

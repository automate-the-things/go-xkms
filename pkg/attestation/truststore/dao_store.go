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
	"sort"
	"sync/atomic"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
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

	// Test hooks, nil outside tests: ownershipChecked runs after a removal
	// or reclassification has read the list records it is judged by and
	// before it writes; listRead runs after ApplyRootList has read the held
	// list and before it writes.
	ownershipChecked func()
	listRead         func()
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

	return &DAOStore{
		dao:       trustDAO,
		idGen:     idGen,
		lists:     listDAO,
		listIDGen: listIDGen,
	}, nil
}

// computeID returns the deterministic entity ID for a fingerprint.
func (s *DAOStore) computeID(fingerprint string) uint64 {
	entity := &TrustCertEntity{Fingerprint: fingerprint}
	return s.idGen.NextID(entity)
}

// Add persists a trusted certificate. A nil opts, or an empty opts.Purpose,
// classifies the certificate from its contents (ClassifyCertificate); an
// unknown purpose is refused with ErrInvalidPurpose. A certificate the store
// already holds is refused with ErrCertificateExists: reclassify it with
// SetPurpose instead. A root a held signed list carries is held too
// (ErrCertificateExists), and a root of a purpose a list replaced is
// refused with ErrRootListManaged: only a newer list adds to that purpose
// (docs/SPEC.md trust-root-list-sync).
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

	// The import writes against the effective root set: a root into a
	// purpose a signed list replaced would anchor nothing, and a root a
	// list holds is held, so it is skipped and keeps its purpose.
	managed, listed, err := s.listedRoots(ctx)
	if err != nil {
		return err
	}
	if list, replaced := managed[purpose]; replaced {
		return &DetailError{Err: ErrRootListManaged, Detail: fmt.Sprintf(": the %s roots are replaced by list %d", purpose, list.Sequence)}
	}
	fingerprint := Fingerprint(cert)
	for _, root := range listed {
		if root.Fingerprint == fingerprint {
			return ErrCertificateExists
		}
	}

	entity := newTrustCertEntity(cert, purpose, source)
	entity.SetEntityID(s.computeID(entity.Fingerprint))

	for attempt := 0; attempt < maxConfigSeedAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		existing, err := s.dao.Get(ctx, entity.EntityID())
		switch {
		case qrdbsdk.IsDAONotFound(err):
			stored, err := s.dao.SaveIfAbsent(ctx, entity)
			if err != nil {
				return err
			}
			if stored {
				return nil
			}
			// Another writer created the record since the read: re-read it.
			continue
		case err != nil:
			return err
		case !isTombstone(existing):
			return ErrCertificateExists
		}

		// An operator adding back a removed root restores it. A removed
		// config root stays a config root: removing it again leaves a
		// tombstone. The restore swaps against the tombstone read, so a
		// concurrent import or removal that wrote first wins and this one
		// re-reads.
		next := *entity
		next.ConfigSeeded = existing.ConfigSeeded
		swapped, err := s.dao.CompareAndSwap(ctx, existing, &next)
		if err != nil {
			return err
		}
		if swapped {
			return nil
		}
	}
	return ErrStoreConflict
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
// persists across restarts. Every root is validated before any write, and
// a write that fails rolls back the records this call created, so a
// rejected seed publishes nothing new to the other nodes.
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
	var created []*TrustCertEntity
	for _, root := range roots {
		entity, err := s.seedConfigRoot(ctx, root.Cert, root.Purpose)
		if err != nil && !errors.Is(err, ErrCertificateExists) {
			s.rollbackSeed(created)
			return err
		}
		if entity != nil {
			created = append(created, entity)
		}
	}
	return nil
}

// rollbackSeed removes the records a failed SeedConfig created, each only
// while it is still exactly what the seed wrote.
func (s *DAOStore) rollbackSeed(created []*TrustCertEntity) {
	ctx := context.Background()
	for _, entity := range created {
		_, _ = s.dao.DeleteIfMatch(ctx, entity)
	}
}

// seedConfigRoot seeds one config root, returning the record when this call
// created it. ErrCertificateExists reports a root already stored or removed.
func (s *DAOStore) seedConfigRoot(ctx context.Context, cert *x509.Certificate, purpose CertPurpose) (*TrustCertEntity, error) {
	entity := newTrustCertEntity(cert, purpose, SourceConfig)
	entity.ConfigSeeded = true
	entity.SetEntityID(s.computeID(entity.Fingerprint))

	existing, err := s.dao.Get(ctx, entity.EntityID())
	switch {
	case err == nil:
		// A removed config root's tombstone refuses the seed (the removal
		// persists). A live root keeps its record; it is recorded as a
		// config root, so removing it leaves a tombstone.
		if !isTombstone(existing) && !existing.ConfigSeeded {
			if err := s.markConfigSeeded(ctx, existing); err != nil {
				return nil, err
			}
		}
		return nil, ErrCertificateExists
	case !qrdbsdk.IsDAONotFound(err):
		return nil, err
	}

	// Seeding a missing root never replaces a record written since the read.
	stored, err := s.dao.SaveIfAbsent(ctx, entity)
	if err != nil {
		return nil, err
	}
	if stored {
		return entity, nil
	}
	current, err := s.dao.Get(ctx, entity.EntityID())
	switch {
	case qrdbsdk.IsDAONotFound(err):
	case err != nil:
		return nil, err
	case !isTombstone(current) && !current.ConfigSeeded:
		if err := s.markConfigSeeded(ctx, current); err != nil {
			return nil, err
		}
	}
	return nil, ErrCertificateExists
}

// ImportPEM adds every certificate of a PEM bundle with opts (see Add),
// counting the ones the store already holds as skipped.
func (s *DAOStore) ImportPEM(ctx context.Context, pemData []byte, opts *AddCertificateOptions) (ImportResult, error) {
	return importPEM(daoImporter{ctx: ctx, store: s}, pemData, opts)
}

// maxConfigSeedAttempts bounds markConfigSeeded's swap retries: each lost
// swap means another writer changed the record, so a run of losses this
// long is reported, never retried forever.
const maxConfigSeedAttempts = 16

// ErrConfigSeedConflict reports that markConfigSeeded lost every swap of
// its bounded retries.
var ErrConfigSeedConflict = errors.New("truststore: config seed lost every compare-and-swap")

// ErrStoreConflict reports an import or purpose change that lost every
// compare-and-swap to concurrent writers; the stored record is the winners'.
var ErrStoreConflict = errors.New("truststore: write lost every compare-and-swap")

// markConfigSeeded records that the config file lists a root the store
// already holds. It swaps only the record it read: a quarantine or delete
// another server made in between is never overwritten. On a conflict it
// re-reads, keeps the newer purpose and PEM, and seeds nothing once the root
// is deleted or tombstoned. It stops with ctx's error once ctx is done and
// with ErrConfigSeedConflict after maxConfigSeedAttempts lost swaps.
func (s *DAOStore) markConfigSeeded(ctx context.Context, current *TrustCertEntity) error {
	for attempt := 0; attempt < maxConfigSeedAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		next := *current
		next.ConfigSeeded = true
		swapped, err := s.dao.CompareAndSwap(ctx, current, &next)
		if err != nil {
			return err
		}
		if swapped {
			return nil
		}
		current, err = s.dao.Get(ctx, current.EntityID())
		switch {
		case qrdbsdk.IsDAONotFound(err):
			return nil
		case err != nil:
			return err
		case isTombstone(current) || current.ConfigSeeded:
			return nil
		}
	}
	return ErrConfigSeedConflict
}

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
// holds are refused with ErrRootListManaged: only a newer list changes
// those roots (docs/SPEC.md trust-root-list-sync). A record of another
// purpose is changed even when a list of another purpose carries the same
// certificate: that list's grant is left as it is.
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
// are refused with ErrRootListManaged. The storage offers no transaction
// over a record and a list, so the lists are read again after the swap: a
// list applied meanwhile to the record's purpose or to into undoes the
// swap and the change is refused, whichever store instance applied it.
func (s *DAOStore) changeRecord(ctx context.Context, fingerprint string, into CertPurpose, next func(*TrustCertEntity) *TrustCertEntity) (*TrustCertEntity, error) {
	managed, listed, err := s.listedRoots(ctx)
	if err != nil {
		return nil, err
	}
	if _, replaced := managed[into]; into != "" && replaced {
		return nil, &DetailError{Err: ErrRootListManaged, Detail: fmt.Sprintf(": the %s roots are replaced by a signed list", into)}
	}
	if s.ownershipChecked != nil {
		s.ownershipChecked()
	}

	id := s.computeID(fingerprint)
	for attempt := 0; attempt < maxConfigSeedAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entity, err := s.dao.Get(ctx, id)
		if err != nil && !qrdbsdk.IsDAONotFound(err) {
			return nil, err
		}
		if err != nil || isTombstone(entity) {
			for _, root := range listed {
				if root.Fingerprint == fingerprint {
					list := managed[CertPurpose(root.Purpose)]
					return nil, &DetailError{Err: ErrRootListManaged, Detail: fmt.Sprintf(": %s is carried by the %s list %d", fingerprint, list.Purpose, list.Sequence)}
				}
			}
			return nil, ErrCertificateNotFound
		}
		if err := refuseSuperseded(managed, entity); err != nil {
			return nil, err
		}
		// The change swaps against the record that passed the check: a
		// write since the read wins, and the next read is judged.
		replacement := next(entity)
		swapped, err := s.dao.CompareAndSwap(ctx, entity, replacement)
		if err != nil {
			return nil, err
		}
		if !swapped {
			continue
		}
		purposes := []CertPurpose{CertPurpose(entity.Purpose)}
		if into != "" {
			purposes = append(purposes, into)
		}
		list, err := s.listTookOver(ctx, managed, purposes)
		if err != nil {
			return nil, err
		}
		if list != nil {
			// Undo against the record written: a writer that changed it
			// since keeps its change.
			if _, err := s.dao.CompareAndSwap(ctx, replacement, entity); err != nil {
				return nil, err
			}
			return nil, &DetailError{Err: ErrRootListManaged, Detail: fmt.Sprintf(": the %s list %d was applied during the change", list.Purpose, list.Sequence)}
		}
		return replacement, nil
	}
	return nil, ErrStoreConflict
}

// listTookOver returns a list now held for one of purposes that managed,
// read before a change, did not hold, or nil.
func (s *DAOStore) listTookOver(ctx context.Context, managed map[CertPurpose]*TrustRootListEntity, purposes []CertPurpose) (*TrustRootListEntity, error) {
	for _, purpose := range purposes {
		if _, held := managed[purpose]; held {
			continue
		}
		list, err := s.rootList(ctx, purpose)
		if err != nil {
			return nil, err
		}
		if list != nil {
			return list, nil
		}
	}
	return nil, nil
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
// the list's purpose (Source SourceRootList), and a root added one by one
// to a purpose a list replaced is not found.
func (s *DAOStore) Get(ctx context.Context, fingerprint string) (*x509.Certificate, *CertMetadata, error) {
	if s.closed.Load() {
		return nil, nil, ErrStoreClosed
	}

	if err := validateFingerprint(fingerprint); err != nil {
		return nil, nil, err
	}

	managed, listed, err := s.listedRoots(ctx)
	if err != nil {
		return nil, nil, err
	}

	entityID := s.computeID(fingerprint)

	entity, err := s.dao.Get(ctx, entityID)
	if err != nil && !qrdbsdk.IsDAONotFound(err) {
		return nil, nil, err
	}
	if err != nil || isTombstone(entity) {
		entity = nil
	} else if _, superseded := managed[CertPurpose(entity.Purpose)]; superseded {
		entity = nil
	}
	// A root a held list carries is current even when no record of its
	// own is (or a superseded one is).
	if entity == nil {
		for _, root := range listed {
			if root.Fingerprint == fingerprint {
				entity = root
				break
			}
		}
	}
	if entity == nil {
		return nil, nil, ErrCertificateNotFound
	}

	cert, parseErr := parsePEMBytes([]byte(entity.PEM))
	if parseErr != nil {
		return nil, nil, parseErr
	}

	meta := entityToMetadata(entity)

	return cert, meta, nil
}

// GetByPurpose returns all trusted certificates matching the given purpose.
// A purpose whose roots a signed list replaced (ApplyRootList) returns the
// list's roots, and none added to it one by one.
func (s *DAOStore) GetByPurpose(ctx context.Context, purpose CertPurpose) ([]*x509.Certificate, error) {
	if s.closed.Load() {
		return nil, ErrStoreClosed
	}
	list, err := s.rootList(ctx, purpose)
	if err != nil {
		return nil, err
	}
	if list != nil {
		return parseRootPEMs(list.Roots), nil
	}
	return s.storedByPurpose(ctx, purpose)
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
// read path the attestation and image verifiers appraise over.
func (s *DAOStore) CertificatesByPurpose(purpose CertPurpose) ([]*x509.Certificate, error) {
	return s.GetByPurpose(context.Background(), purpose)
}

// RemovedFingerprints returns the fingerprints of the roots removed from
// the store: Delete keeps each as a tombstone, so a reader that holds the
// root from another source (a tenant endorsement) can see it is withdrawn.
func (s *DAOStore) RemovedFingerprints() ([]string, error) {
	if s.closed.Load() {
		return nil, ErrStoreClosed
	}
	// The roots a signed list replaced are withdrawn as well. A root a
	// current list carries is withdrawn by neither (listCarried).
	lists, err := s.allRootLists(context.Background())
	if err != nil {
		return nil, err
	}
	carried := listCarried(lists)
	var removed []string
	withdraw := func(fingerprint string) {
		if _, current := carried[fingerprint]; !current {
			removed = append(removed, fingerprint)
		}
	}
	err = s.dao.ForEachPage(context.Background(), qrdbsdk.PageQuery{Page: 1, PageSize: 1000}, func(result qrdbsdk.PageResult[*TrustCertEntity]) error {
		for _, entity := range result.Entities {
			if isTombstone(entity) {
				withdraw(entity.Fingerprint)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, list := range lists {
		for _, fingerprint := range list.Withdrawn {
			withdraw(fingerprint)
		}
	}
	return removed, nil
}

// PlatformRootSnapshot reads the quarantined roots, the withdrawn
// fingerprints and the list positions an appraisal judges by. The list
// records are read once and both the positions and the list withdrawals
// come from that read: a list applied during the call is either wholly in
// the snapshot or wholly absent, never reported by one part and judged by
// the other (docs/SPEC.md trust-root-list-sync, #3105).
func (s *DAOStore) PlatformRootSnapshot() (PlatformRootSnapshot, error) {
	if s.closed.Load() {
		return PlatformRootSnapshot{}, ErrStoreClosed
	}
	ctx := context.Background()
	lists, err := s.allRootLists(ctx)
	if err != nil {
		return PlatformRootSnapshot{}, err
	}
	carried := listCarried(lists)
	withdraw := func(into *[]string, fingerprint string) {
		if _, current := carried[fingerprint]; !current {
			*into = append(*into, fingerprint)
		}
	}
	var snap PlatformRootSnapshot
	var syncedList *TrustRootListEntity
	for _, list := range lists {
		snap.Positions = append(snap.Positions, list.position())
		for _, fingerprint := range list.Withdrawn {
			withdraw(&snap.Removed, fingerprint)
		}
		if CertPurpose(list.Purpose) == PurposeSynced {
			syncedList = list
		}
	}
	if syncedList != nil {
		// A quarantine list root that no longer parses cannot be named:
		// the snapshot fails rather than leave it trusted.
		for i, root := range syncedList.Roots {
			cert, parseErr := parsePEMBytes([]byte(root))
			if parseErr != nil {
				return PlatformRootSnapshot{}, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("%s list %d root %d: %w", syncedList.Purpose, syncedList.Sequence, i, parseErr)}
			}
			withdraw(&snap.Quarantined, Fingerprint(cert))
		}
	}
	err = s.dao.ForEachPage(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 1000}, func(result qrdbsdk.PageResult[*TrustCertEntity]) error {
		for _, entity := range result.Entities {
			if isTombstone(entity) {
				withdraw(&snap.Removed, entity.Fingerprint)
				continue
			}
			// A quarantine record is named by its stored fingerprint, so
			// a record whose certificate no longer parses stays
			// quarantined.
			if syncedList == nil && entity.Purpose == string(PurposeSynced) {
				withdraw(&snap.Quarantined, entity.Fingerprint)
			}
		}
		return nil
	})
	if err != nil {
		return PlatformRootSnapshot{}, err
	}
	return snap, nil
}

// List returns all trusted certificates sorted by subject name: the
// effective root set verification uses. The roots of a purpose a signed
// list replaced are the list's (Source SourceRootList, AddedAt when the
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
// roots the held lists carry, sorted by subject.
func (s *DAOStore) effectiveEntities(ctx context.Context, scan qrdbsdk.PageQuery) ([]*TrustCertEntity, error) {
	managed, listed, err := s.listedRoots(ctx)
	if err != nil {
		return nil, err
	}
	var entities []*TrustCertEntity
	err = s.dao.ForEachPage(ctx, scan, func(result qrdbsdk.PageResult[*TrustCertEntity]) error {
		for _, entity := range result.Entities {
			if isTombstone(entity) {
				continue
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
	sort.SliceStable(listed, func(i, j int) bool { return listed[i].Subject < listed[j].Subject })
	return append(entities, listed...), nil
}

// Delete removes a trusted certificate by its SHA-256 fingerprint.
//
// The record is replaced by a tombstone, never physically removed: a
// config import racing the removal (or the next Verifiers rebuild) then
// finds the tombstone and does not bring the withdrawn root back
// (docs/SPEC.md trust-roots: the store is authoritative). Every reader
// skips tombstones; an operator Add over one re-imports the root.
//
// A record of a purpose a held signed list replaced, and a root only a
// list holds, are refused with ErrRootListManaged: only a newer list
// removes them. Removing a record of another purpose withdraws that grant
// alone: a list of another purpose that carries the same certificate keeps
// granting it.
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

// Page retrieves a paginated set of trust certificate entities.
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
	scan := qrdbsdk.PageQuery{Page: 1, PageSize: 1000, SortOrder: query.SortOrder, SortField: query.SortField}
	live, err := s.effectiveEntities(ctx, scan)
	if err != nil {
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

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
	"fmt"
	"sort"
	"time"

	"github.com/jeremyhahn/go-qrdb/pkg/kvstore"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// trustRootListEntityType is the entity namespace of the signed root lists.
const trustRootListEntityType = "trust_root_lists"

// TrustRootListEntity is the one record of a purpose's signed root list.
// The whole list is one record, so a newer list replaces every root of the
// purpose in one compare-and-swap: a reader sees the old roots or the new,
// never a mix.
type TrustRootListEntity struct {
	ID        uint64    `json:"id"`
	Purpose   string    `json:"purpose" index:"unique"`
	Authority string    `json:"authority"`
	Sequence  uint64    `json:"sequence"`
	Digest    string    `json:"digest"`
	IssuedAt  time.Time `json:"issued_at"`
	AppliedAt time.Time `json:"applied_at"`
	// Roots are the PEM certificates the list carries.
	Roots []string `json:"roots"`
	// Withdrawn are the fingerprints of the purpose's earlier roots that no
	// list since carries: RemovedFingerprints reports them, as it does a
	// removed root's tombstone.
	Withdrawn []string `json:"withdrawn,omitempty"`
}

// EntityID returns the entity's unique identifier.
func (e *TrustRootListEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *TrustRootListEntity) SetEntityID(id uint64) { e.ID = id }

func (e *TrustRootListEntity) position() RootListPosition {
	return RootListPosition{
		Purpose:   CertPurpose(e.Purpose),
		Authority: e.Authority,
		Sequence:  e.Sequence,
		Digest:    e.Digest,
		IssuedAt:  e.IssuedAt,
	}
}

func (s *DAOStore) rootListID(purpose CertPurpose) uint64 {
	return s.listIDGen.NextID(&TrustRootListEntity{Purpose: string(purpose)})
}

// rootList returns the list record held for purpose, or nil when the
// purpose's roots never came from a list.
func (s *DAOStore) rootList(ctx context.Context, purpose CertPurpose) (*TrustRootListEntity, error) {
	entity, err := s.lists.Get(ctx, s.rootListID(purpose))
	if err != nil {
		if qrdbsdk.IsDAONotFound(err) {
			return nil, nil
		}
		return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("root list %s: %w", purpose, err)}
	}
	return entity, nil
}

// ApplyRootList replaces the roots of authority.Purpose with the roots of a
// signed list (a RootListEnvelope) and records the list's position. The
// list must be signed by the authority's key (ErrRootListUnsigned,
// ErrRootListAuthority) and carry a sequence above the list held for the
// purpose (ErrRootListStale). The replacement is one compare-and-swap of
// the purpose's list record, made under the store's write guard
// (lockWrites): no import, seed, removal or reclassification commits
// between the read of the purpose's records a first list withdraws and the
// list's commit, and a concurrent apply is judged against the list it
// wrote.
func (s *DAOStore) ApplyRootList(ctx context.Context, authority RootListAuthority, signed []byte) (RootListPosition, error) {
	if s.closed.Load() {
		return RootListPosition{}, ErrStoreClosed
	}
	verified, err := verifyRootList(authority, signed)
	if err != nil {
		return RootListPosition{}, err
	}
	purpose := verified.list.Purpose

	newRoots := make([]string, 0, len(verified.roots))
	carried := make(map[string]struct{}, len(verified.roots))
	for _, cert := range verified.roots {
		newRoots = append(newRoots, string(pem.EncodeToMemory(&pem.Block{Type: pemBlockType, Bytes: cert.Raw})))
		carried[Fingerprint(cert)] = struct{}{}
	}

	ctx, unlock, err := s.lockWrites(ctx)
	if err != nil {
		return RootListPosition{}, err
	}
	defer unlock()
	// A swap that lost to a writer outside the guard re-reads the held
	// list and is judged against it.
	for attempt := 0; attempt < maxConfigSeedAttempts; attempt++ {
		current, err := s.rootList(ctx, purpose)
		if err != nil {
			return RootListPosition{}, err
		}
		if s.listRead != nil {
			s.listRead()
		}
		if current != nil && verified.list.Sequence <= current.Sequence {
			return RootListPosition{}, &DetailError{Err: ErrRootListStale, Detail: fmt.Sprintf(": %s list %d offered, %d held", purpose, verified.list.Sequence, current.Sequence)}
		}

		// The roots this list replaces: the held list's, or the purpose's
		// individually added roots when no list was held before.
		// A record is named by its stored fingerprint, so a record whose
		// certificate no longer parses is withdrawn as well.
		var previous []string
		var withdrawn []string
		if current != nil {
			// Every held root must be named: a root that no longer parses
			// would otherwise drop out of the withdrawals, so the
			// replacement is refused instead.
			for i, root := range current.Roots {
				cert, parseErr := parsePEMBytes([]byte(root))
				if parseErr != nil {
					return RootListPosition{}, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("%s list %d root %d: %w", purpose, current.Sequence, i, parseErr)}
				}
				previous = append(previous, Fingerprint(cert))
			}
			withdrawn = current.Withdrawn
		} else {
			previous, err = s.storedFingerprints(ctx, purpose)
			if err != nil {
				return RootListPosition{}, err
			}
		}
		next := &TrustRootListEntity{
			Purpose:   string(purpose),
			Authority: verified.position.Authority,
			Sequence:  verified.list.Sequence,
			Digest:    verified.position.Digest,
			IssuedAt:  verified.position.IssuedAt,
			AppliedAt: time.Now().UTC(),
			Roots:     newRoots,
			Withdrawn: mergeWithdrawn(withdrawn, previous, carried),
		}
		next.SetEntityID(s.rootListID(purpose))

		var judged kvstore.Guard
		if current == nil {
			judged, err = expectAbsent(s.lists, next)
		} else {
			judged, err = expectStored(s.lists, current)
		}
		if err != nil {
			return RootListPosition{}, err
		}
		applied, err := saveGuarded(ctx, s, s.lists, []kvstore.Guard{judged}, next)
		if err != nil {
			return RootListPosition{}, err
		}
		if applied {
			return next.position(), nil
		}
	}
	return RootListPosition{}, ErrStoreConflict
}

// mergeWithdrawn returns the withdrawn fingerprints after a list carrying
// the carried roots replaces previous: every earlier root no longer
// carried, sorted, without duplicates.
func mergeWithdrawn(withdrawn, previous []string, carried map[string]struct{}) []string {
	set := make(map[string]struct{}, len(withdrawn)+len(previous))
	for _, fp := range withdrawn {
		set[fp] = struct{}{}
	}
	for _, fp := range previous {
		set[fp] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for fp := range set {
		if _, still := carried[fp]; !still {
			out = append(out, fp)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

// storedFingerprints returns the stored fingerprints of the live records of
// purpose.
func (s *DAOStore) storedFingerprints(ctx context.Context, purpose CertPurpose) ([]string, error) {
	var fingerprints []string
	err := s.dao.ForEachPage(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 1000}, func(result qrdbsdk.PageResult[*TrustCertEntity]) error {
		for _, entity := range result.Entities {
			if !isTombstone(entity) && entity.Purpose == string(purpose) {
				fingerprints = append(fingerprints, entity.Fingerprint)
			}
		}
		return nil
	})
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("%s roots: %w", purpose, err)}
	}
	return fingerprints, nil
}

// parseRootPEMs parses the PEM roots of a list record. Apply stores only
// parsed certificates, so a record that no longer parses anchors nothing
// and is passed over.
func parseRootPEMs(pems []string) []*x509.Certificate {
	certs := make([]*x509.Certificate, 0, len(pems))
	for _, p := range pems {
		cert, err := parsePEMBytes([]byte(p))
		if err != nil {
			continue
		}
		certs = append(certs, cert)
	}
	return certs
}

// RootListPosition returns the position of the list held for purpose and
// whether one is held.
func (s *DAOStore) RootListPosition(ctx context.Context, purpose CertPurpose) (RootListPosition, bool, error) {
	if s.closed.Load() {
		return RootListPosition{}, false, ErrStoreClosed
	}
	entity, err := s.rootList(ctx, purpose)
	if err != nil || entity == nil {
		return RootListPosition{}, false, err
	}
	return entity.position(), true, nil
}

// RootListPositions returns the positions of every list the store holds,
// sorted by purpose.
func (s *DAOStore) RootListPositions() ([]RootListPosition, error) {
	entities, err := s.allRootLists(context.Background())
	if err != nil {
		return nil, err
	}
	positions := make([]RootListPosition, 0, len(entities))
	for _, entity := range entities {
		positions = append(positions, entity.position())
	}
	return positions, nil
}

// allRootLists returns every list record, sorted by purpose.
func (s *DAOStore) allRootLists(ctx context.Context) ([]*TrustRootListEntity, error) {
	if s.closed.Load() {
		return nil, ErrStoreClosed
	}
	var entities []*TrustRootListEntity
	err := s.lists.ForEachPage(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 1000}, func(result qrdbsdk.PageResult[*TrustRootListEntity]) error {
		entities = append(entities, result.Entities...)
		return nil
	})
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("root lists: %w", err)}
	}
	sort.Slice(entities, func(i, j int) bool { return entities[i].Purpose < entities[j].Purpose })
	return entities, nil
}

// sourceRootList is the Source of a root a held signed list carries.
const sourceRootList = "root-list"

// listedRoots returns the purposes a held list replaced the roots of and
// the roots those lists carry, each as a record of its list's purpose
// added when the list was applied, for a write to be judged by. A held
// list an entry of which no longer parses fails the read (ErrStorageRead).
func (s *DAOStore) listedRoots(ctx context.Context) (map[CertPurpose]*TrustRootListEntity, []*TrustCertEntity, error) {
	lists, err := s.allRootLists(ctx)
	if err != nil {
		return nil, nil, err
	}
	// The writes judge a root by the roots the lists carry: an entry that
	// no longer parses cannot be told apart from the root written, so the
	// write is refused rather than the entry treated as absent.
	for _, list := range lists {
		for i, root := range list.Roots {
			if _, parseErr := parsePEMBytes([]byte(root)); parseErr != nil {
				return nil, nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("%s list %d root %d: %w", list.Purpose, list.Sequence, i, parseErr)}
			}
		}
	}
	managed, roots := s.rootsOfLists(lists)
	return managed, roots, nil
}

// rootsOfLists returns lists by purpose and the records of the roots they
// carry (Source "root-list", AddedAt when the list was applied).
func (s *DAOStore) rootsOfLists(lists []*TrustRootListEntity) (map[CertPurpose]*TrustRootListEntity, []*TrustCertEntity) {
	managed := make(map[CertPurpose]*TrustRootListEntity, len(lists))
	var roots []*TrustCertEntity
	for _, list := range lists {
		purpose := CertPurpose(list.Purpose)
		managed[purpose] = list
		for _, cert := range parseRootPEMs(list.Roots) {
			entity := newTrustCertEntity(cert, purpose, sourceRootList)
			entity.SetEntityID(s.computeID(entity.Fingerprint))
			entity.AddedAt = list.AppliedAt
			roots = append(roots, entity)
		}
	}
	return managed, roots
}

// listCarried returns the fingerprints of the roots the held list of
// purpose carries: the roots its authority currently grants. A grant speaks
// for its own purpose only (docs/SPEC.md trust-root-list-sync): it offsets a
// quarantine or removal of the root for a judgement made by that purpose,
// and the list of any other purpose neither offsets nor adds a withdrawal
// there. The quarantine purpose (PurposeSynced) grants nothing.
func listCarried(lists []*TrustRootListEntity, purpose CertPurpose) map[string]struct{} {
	carried := make(map[string]struct{})
	if purpose == PurposeSynced {
		return carried
	}
	for _, list := range lists {
		if CertPurpose(list.Purpose) != purpose {
			continue
		}
		for _, cert := range parseRootPEMs(list.Roots) {
			carried[Fingerprint(cert)] = struct{}{}
		}
	}
	return carried
}

// refuseSuperseded refuses with errRootListManaged a change to a root
// added one by one to a purpose a held list replaced.
func refuseSuperseded(managed map[CertPurpose]*TrustRootListEntity, entity *TrustCertEntity) error {
	if list, replaced := managed[CertPurpose(entity.Purpose)]; replaced {
		return &DetailError{Err: errRootListManaged, Detail: fmt.Sprintf(": the %s roots are replaced by list %d", list.Purpose, list.Sequence)}
	}
	return nil
}

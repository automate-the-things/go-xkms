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

package staticpw

import (
	"errors"
	"slices"
	"sort"
	"strings"
)

// ScopedStore is a composite Store that routes password operations to
// separate personal and shared DAOStores. Personal passwords are
// namespaced per-user, while shared passwords are visible tenant-wide.
//
// Get, Delete, and MoveToFolder try the personal store first, then fall
// back to the shared store. Add routes based on the password's Shared flag.
// List merges results from both stores.
//
// A ScopedStore built by NewLockedScopedStore has no personal store: the
// user's personal session is locked. Shared entries stay fully usable;
// every operation that needs the personal entries reports ErrStoreLocked,
// and a listing of all entries holds the shared ones only. The same holds,
// with ErrVaultFactorNotAllowed, while the tenant's rule does not allow the
// factor the session was opened with; the rule is asked at each operation.
// While the rule cannot be read, shared entries stay usable by ID or name and
// every operation that needs the personal ones returns the rule's error.
type ScopedStore struct {
	shared   *DAOStore
	personal *DAOStore // nil while the personal session is locked
	ownerID  string

	// gate is asked before each use of the personal store; nil allows it.
	gate func() error
}

// NewScopedStore creates a ScopedStore wrapping a shared and personal
// DAOStore. The ownerID is stamped on every password added through
// this store.
func NewScopedStore(shared *DAOStore, personal *DAOStore, ownerID string) (*ScopedStore, error) {
	if shared == nil || personal == nil {
		return nil, ErrNilStore
	}
	if !isValidUserID(ownerID) {
		return nil, ErrInvalidUserID
	}
	return &ScopedStore{
		shared:   shared,
		personal: personal,
		ownerID:  ownerID,
	}, nil
}

// NewLockedScopedStore creates the ScopedStore of a user whose personal
// session is locked: shared entries only.
func NewLockedScopedStore(shared *DAOStore, ownerID string) (*ScopedStore, error) {
	if shared == nil {
		return nil, ErrNilStore
	}
	if !isValidUserID(ownerID) {
		return nil, ErrInvalidUserID
	}
	return &ScopedStore{shared: shared, ownerID: ownerID}, nil
}

// PersonalLocked reports whether the user's personal session is locked.
func (s *ScopedStore) PersonalLocked() bool { return s.personal == nil }

// personalStore returns the personal store, or ErrStoreLocked, or the refusal
// of the tenant's rule. Every operation but Close reaches the personal store
// through it.
func (s *ScopedStore) personalStore() (*DAOStore, error) {
	if s.personal == nil {
		return nil, ErrStoreLocked
	}
	if s.gate != nil {
		if err := s.gate(); err != nil {
			return nil, err
		}
	}
	return s.personal, nil
}

// personalWithheld reports whether err, from personalStore, leaves the shared
// entries readable alone: the session is locked, or the tenant's rule does
// not allow it. Any other error refuses the operation.
func personalWithheld(err error) bool {
	return errors.Is(err, ErrStoreLocked) || errors.Is(err, ErrVaultFactorNotAllowed)
}

// sharedOrLocked runs op on the personal store when it is readable, then on
// the shared store. With the personal entries out of reach -- locked, withheld
// by the tenant's rule, or the rule not readable -- an entry the shared store
// does not hold may be a personal one, so its absence is the reason they are
// out of reach.
func (s *ScopedStore) sharedOrLocked(op func(*DAOStore) error) error {
	personal, unreachable := s.personalStore()
	if unreachable == nil {
		if err := op(personal); err == nil {
			return nil
		}
	}
	err := op(s.shared)
	if unreachable != nil && errors.Is(err, ErrPasswordNotFound) {
		return unreachable
	}
	return err
}

// Add stores a new password entry. If pw.Shared is true the entry goes to
// the shared store; otherwise it goes to the personal store. The OwnerID
// is always set to the current user.
func (s *ScopedStore) Add(pw *StaticPassword) error {
	pw.OwnerID = s.ownerID
	if pw.Shared {
		return s.shared.Add(pw)
	}
	personal, err := s.personalStore()
	if err != nil {
		return err
	}
	return personal.Add(pw)
}

// Get retrieves a password by ID or name. It checks the personal store
// first, falling back to the shared store.
func (s *ScopedStore) Get(idOrName string) (*StaticPassword, error) {
	var found *StaticPassword
	err := s.sharedOrLocked(func(b *DAOStore) error {
		pw, err := b.Get(idOrName)
		found = pw
		return err
	})
	if err != nil {
		return nil, err
	}
	return found, nil
}

// List returns all passwords the user can read now, sorted by name.
func (s *ScopedStore) List() ([]*StaticPassword, error) {
	return s.ListByScope(ScopeAll)
}

// ListByScope returns passwords filtered by scope. ScopePersonal returns
// only the user's personal passwords (ErrStoreLocked while locked,
// ErrVaultFactorNotAllowed while the tenant's rule withholds them);
// ScopeShared returns only shared passwords; ScopeAll returns the merged set,
// the shared ones only while the personal ones are locked or withheld. When
// the tenant's rule cannot be read, ScopeAll returns the shared ones together
// with the error, so the list is not taken for a complete one.
func (s *ScopedStore) ListByScope(scope PasswordScope) ([]*StaticPassword, error) {
	switch scope {
	case ScopePersonal:
		personal, err := s.personalStore()
		if err != nil {
			return nil, err
		}
		return personal.List()
	case ScopeShared:
		return s.shared.List()
	case ScopeAll:
		return s.mergedList()
	default:
		return nil, ErrInvalidScope
	}
}

// Update modifies an existing password. Shared passwords are updated in
// the shared store; personal passwords in the personal store. If the
// password's Shared flag cannot determine the store, it tries personal
// first, then shared.
func (s *ScopedStore) Update(pw *StaticPassword) error {
	if pw.Shared {
		return s.shared.Update(pw)
	}
	return s.sharedOrLocked(func(b *DAOStore) error { return b.Update(pw) })
}

// Delete removes a password by ID or name, looked up as Get does: the
// personal store first, then the shared store. The entry is deleted in the
// store it was found in; checks are asked about it first, as Store.Delete
// describes.
func (s *ScopedStore) Delete(idOrName string, checks ...func(*StaticPassword) error) error {
	return deleteEntry(s.locate, idOrName, false, checks)
}

// ForceDelete removes a password by ID or name, bypassing the read-only
// check. The entry is looked up as Get does.
func (s *ScopedStore) ForceDelete(idOrName string) error {
	return deleteEntry(s.locate, idOrName, true, nil)
}

// locate returns the entry idOrName names, looked up as Get does, with the
// store that holds it.
func (s *ScopedStore) locate(idOrName string) (*storedEntry, error) {
	var found *storedEntry
	err := s.sharedOrLocked(func(b *DAOStore) error {
		var err error
		found, err = b.locate(idOrName)
		return err
	})
	if err != nil {
		return nil, err
	}
	return found, nil
}

// ListByFolder returns entries from both stores within the folder and subfolders.
func (s *ScopedStore) ListByFolder(folderPath string) ([]*StaticPassword, error) {
	return s.mergeFrom(func(b *DAOStore) ([]*StaticPassword, error) { return b.ListByFolder(folderPath) })
}

// ListByFolderDirect returns entries from both stores directly in the folder,
// excluding subfolders.
func (s *ScopedStore) ListByFolderDirect(folderPath string) ([]*StaticPassword, error) {
	return s.mergeFrom(func(b *DAOStore) ([]*StaticPassword, error) { return b.ListByFolderDirect(folderPath) })
}

// ListFolders returns the deduplicated union of folder paths from both stores,
// or the shared store's with the error when the tenant's rule cannot be read.
func (s *ScopedStore) ListFolders() ([]string, error) {
	stores, incomplete := s.stores()
	unique := map[string]struct{}{}
	for _, b := range stores {
		folders, err := b.ListFolders()
		if err != nil {
			return nil, err
		}
		for _, f := range folders {
			unique[f] = struct{}{}
		}
	}

	folders := make([]string, 0, len(unique))
	for f := range unique {
		folders = append(folders, f)
	}
	sort.Strings(folders)
	return folders, incomplete
}

// CreateFolder delegates to the personal store.
func (s *ScopedStore) CreateFolder(path string) error {
	personal, err := s.personalStore()
	if err != nil {
		return err
	}
	return personal.CreateFolder(path)
}

// RemoveFolder delegates to the personal store.
func (s *ScopedStore) RemoveFolder(path string) error {
	personal, err := s.personalStore()
	if err != nil {
		return err
	}
	return personal.RemoveFolder(path)
}

// MoveToFolder moves a password to a new folder. Tries personal first,
// then shared.
func (s *ScopedStore) MoveToFolder(idOrName string, folderPath string) error {
	return s.sharedOrLocked(func(b *DAOStore) error { return b.MoveToFolder(idOrName, folderPath) })
}

// Close closes the underlying stores.
func (s *ScopedStore) Close() error {
	if s.personal == nil {
		return s.shared.Close()
	}
	return errors.Join(s.personal.Close(), s.shared.Close())
}

// stores returns the stores the user can read now: personal (unless locked or
// withheld by the tenant's rule), then shared. When the rule cannot be read it
// returns the shared store with that error: a listing over it is incomplete
// for a reason no status shows, so it must carry the error.
func (s *ScopedStore) stores() ([]*DAOStore, error) {
	personal, err := s.personalStore()
	switch {
	case err == nil:
		return []*DAOStore{personal, s.shared}, nil
	case personalWithheld(err):
		return []*DAOStore{s.shared}, nil
	default:
		return []*DAOStore{s.shared}, err
	}
}

// mergeFrom concatenates list over every readable store, sorted by name. The
// entries come with an error when the tenant's rule could not be read: they
// are then the shared ones only.
func (s *ScopedStore) mergeFrom(list func(*DAOStore) ([]*StaticPassword, error)) ([]*StaticPassword, error) {
	stores, incomplete := s.stores()
	var merged []*StaticPassword
	for _, b := range stores {
		entries, err := list(b)
		if err != nil {
			return nil, err
		}
		merged = slices.Concat(merged, entries)
	}
	sort.Slice(merged, func(i, j int) bool {
		return strings.ToLower(merged[i].Name) < strings.ToLower(merged[j].Name)
	})
	return merged, incomplete
}

// mergedList returns the union of both stores sorted by name.
func (s *ScopedStore) mergedList() ([]*StaticPassword, error) {
	return s.mergeFrom(func(b *DAOStore) ([]*StaticPassword, error) { return b.List() })
}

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
	"errors"
	"fmt"
)

var (
	// ErrNilDAOFactory is returned by NewStore without a DAO factory.
	ErrNilDAOFactory = errors.New("migration: a DAO factory is required")

	// ErrNilRecord is returned by Store.Create for a nil record.
	ErrNilRecord = errors.New("migration: record is nil")

	// ErrNoDestination reports a plan request that names no destination
	// backend.
	ErrNoDestination = errors.New("migration: a destination backend is required")

	// ErrNothingToMove reports a plan request whose source is its
	// destination and which names no new algorithm.
	ErrNothingToMove = errors.New("migration: the source backend is the destination and no new algorithm is named")

	// ErrInvalidAge reports a selector with a negative age.
	ErrInvalidAge = errors.New("migration: the age of a selector cannot be negative")

	// ErrNoKeysSelected reports a plan request that selects no key.
	ErrNoKeysSelected = errors.New("migration: no key matches the selection")

	// ErrNotFound is matched (errors.Is) by every *NotFoundError.
	ErrNotFound = errors.New("migration: key migration not found")
)

// NotFoundError reports a migration ID the tenant has no record of. A
// record of another tenant is reported the same way.
type NotFoundError struct {
	ID string
}

// Error implements the error interface.
func (e *NotFoundError) Error() string {
	return fmt.Sprintf("migration: key migration %q not found", e.ID)
}

// Is reports whether target is ErrNotFound.
func (e *NotFoundError) Is(target error) bool { return target == ErrNotFound }

// TooManyKeysError reports a selection of more keys than one plan holds.
type TooManyKeysError struct {
	Limit int
}

// Error implements the error interface.
func (e *TooManyKeysError) Error() string {
	return fmt.Sprintf("migration: the selection matches more than %d keys; narrow it by backend, algorithm, name prefix or age", e.Limit)
}

// InvalidRecordKeyError reports a value that cannot be part of a record
// name.
type InvalidRecordKeyError struct {
	Field string
	Value string
}

// Error implements the error interface.
func (e *InvalidRecordKeyError) Error() string {
	return fmt.Sprintf("migration: invalid %s %q", e.Field, e.Value)
}

// StoreError reports a failed operation on the record store.
type StoreError struct {
	Op  string
	Key string
	Err error
}

// Error implements the error interface.
func (e *StoreError) Error() string {
	return fmt.Sprintf("migration: %s %q: %v", e.Op, e.Key, e.Err)
}

// Unwrap returns the underlying error.
func (e *StoreError) Unwrap() error { return e.Err }

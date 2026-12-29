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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestScopedStore_CheckedDeleteStaysInItsScope proves a delete whose personal
// entry disappears after the check does not go on to the shared entry of the
// same name.
func TestScopedStore_CheckedDeleteStaysInItsScope(t *testing.T) {
	s := newTestScopedStore(t)
	require.NoError(t, s.Add(entry("same-name", false)))
	require.NoError(t, s.Add(entry("same-name", true)))

	asked := 0
	err := s.Delete("same-name", func(pw *StaticPassword) error {
		asked++
		assert.False(t, pw.Shared, "the personal entry is found first")
		return s.personal.Delete(pw.ID)
	})
	require.ErrorIs(t, err, ErrPasswordNotFound)
	assert.Equal(t, 1, asked)

	left, err := s.shared.Get("same-name")
	require.NoError(t, err, "the shared entry was not the one checked")
	assert.True(t, left.Shared)
}

// TestScopedStore_CheckedDeleteRefusesAReplacedEntry proves a delete does not
// remove an entry stored under the same ID after the check.
func TestScopedStore_CheckedDeleteRefusesAReplacedEntry(t *testing.T) {
	s := newTestScopedStore(t)
	require.NoError(t, s.Add(entry("team-entry", true)))

	err := s.Delete("team-entry", func(pw *StaticPassword) error {
		require.NoError(t, s.shared.Delete(pw.ID))
		other := entry("team-entry", true)
		other.OwnerID = "bob"
		return s.shared.Add(other)
	})
	var conflict *ConflictError
	require.ErrorAs(t, err, &conflict)
	assert.Equal(t, "delete", conflict.Op)

	left, err := s.shared.Get("team-entry")
	require.NoError(t, err)
	assert.Equal(t, "bob", left.OwnerID)
}

// TestStore_DeleteAsksEveryCheck proves the first refusal keeps the entry,
// and that an entry every check accepts is deleted.
func TestStore_DeleteAsksEveryCheck(t *testing.T) {
	errRefused := errors.New("refused")
	accept := func(*StaticPassword) error { return nil }
	refuse := func(*StaticPassword) error { return errRefused }

	scoped := newTestScopedStore(t)
	for name, store := range map[string]Store{"scoped": scoped, "single": newTestStore(t)} {
		require.NoError(t, store.Add(entry("kept-entry", false)), name)
		require.ErrorIs(t, store.Delete("kept-entry", accept, refuse), errRefused, name)
		_, err := store.Get("kept-entry")
		require.NoError(t, err, name)

		require.NoError(t, store.Delete("kept-entry", accept, accept), name)
		_, err = store.Get("kept-entry")
		require.ErrorIs(t, err, ErrPasswordNotFound, name)
		require.ErrorIs(t, store.Delete("kept-entry", refuse), ErrPasswordNotFound, name)
	}
}

// TestScopedStore_DeleteKeepsAReadOnlyPersonalEntry proves a read-only
// personal entry refuses the delete instead of passing it on to the shared
// entry of the same name.
func TestScopedStore_DeleteKeepsAReadOnlyPersonalEntry(t *testing.T) {
	s := newTestScopedStore(t)
	mine := entry("same-name", false)
	mine.ReadOnly = true
	require.NoError(t, s.Add(mine))
	require.NoError(t, s.Add(entry("same-name", true)))

	require.ErrorIs(t, s.Delete("same-name"), ErrPasswordReadOnly)
	_, err := s.shared.Get("same-name")
	require.NoError(t, err)
}

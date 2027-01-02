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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFactorRule_UnreadableRuleLeavesSharedEntries proves a rule that cannot
// be read withholds the personal entries only: a shared entry is read, changed
// and deleted, an entry the shared store does not hold answers the rule's
// error, and a listing of all entries carries that error with the shared ones.
func TestFactorRule_UnreadableRuleLeavesSharedEntries(t *testing.T) {
	mgr, book, _ := ruleFixture(t)
	enrollRule(t, mgr, ruleTenant, pass(t, ruleUser))
	store, ok := ruleStore(t, mgr, ruleTenant).(*ScopedStore)
	require.True(t, ok)
	personalID := addPersonal(t, store)
	filed := entry("shared-entry", true)
	filed.FolderPath = "team"
	require.NoError(t, store.Add(filed))
	require.NoError(t, store.Add(entry("another-shared", true)))
	book.fail(errRuleStore)

	got, err := store.Get("shared-entry")
	require.NoError(t, err)
	assert.Equal(t, "pw-shared-entry", got.Password)
	requireEntriesRefused(t, store, personalID, errRuleStore)
	_, err = store.Get("no-such-entry")
	require.ErrorIs(t, err, errRuleStore, "it may be a personal entry")

	names := func(entries []*StaticPassword) []string {
		out := make([]string, 0, len(entries))
		for _, e := range entries {
			out = append(out, e.Name)
		}
		return out
	}
	entries, err := store.ListByScope(ScopeShared)
	require.NoError(t, err)
	assert.Equal(t, []string{"another-shared", "shared-entry"}, names(entries))
	for name, list := range map[string]func() ([]*StaticPassword, error){
		"list":   store.List,
		"folder": func() ([]*StaticPassword, error) { return store.ListByFolder("") },
	} {
		entries, err := list()
		require.ErrorIs(t, err, errRuleStore, "%s must not look complete", name)
		assert.Equal(t, []string{"another-shared", "shared-entry"}, names(entries), name)
	}
	folders, err := store.ListFolders()
	require.ErrorIs(t, err, errRuleStore)
	assert.Equal(t, []string{"team"}, folders)

	require.NoError(t, store.MoveToFolder("shared-entry", "moved"))
	require.NoError(t, store.Delete("another-shared"))
	require.NoError(t, store.ForceDelete("shared-entry"))

	book.fail(nil)
	got, err = store.Get(personalID)
	require.NoError(t, err, "the personal entry is untouched")
	assert.Equal(t, "personal-entry", got.Name)
}

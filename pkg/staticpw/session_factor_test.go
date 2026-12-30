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
	"context"
	"errors"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func requireLocked(t *testing.T, mgr *TenantPasswordStoreManager, want bool) {
	t.Helper()
	locked, err := mgr.IsUserLocked(t.Context(), ruleTenant, ruleUser)
	require.NoError(t, err)
	require.Equal(t, want, locked)
}

// TestSessionFactor_FirstEnrolment proves the enrolment that starts a vault
// is not taken for a use of the enrolled key.
func TestSessionFactor_FirstEnrolment(t *testing.T) {
	t.Run("under key_with_pin", func(t *testing.T) {
		mgr, book, root := ruleFixture(t)
		book.set(ruleTenant, FactorRuleKeyWithPIN)
		holder, cred := root.pinCard(t)
		res := enrollRule(t, mgr, ruleTenant, cred)
		assert.NotEmpty(t, res.RecoveryCode)
		requireLocked(t, mgr, true)

		require.NoError(t, mgr.UnlockUser(t.Context(), ruleTenant, ruleUser, openWith(t, holder, res.Factor)))
		addPersonal(t, ruleStore(t, mgr, ruleTenant))
	})
	t.Run("under any, then key_with_pin", func(t *testing.T) {
		mgr, book, root := ruleFixture(t)
		holder, cred := root.pinCard(t)
		res := enrollRule(t, mgr, ruleTenant, cred)
		store := ruleStore(t, mgr, ruleTenant)
		id := addPersonal(t, store)

		book.set(ruleTenant, FactorRuleKeyWithPIN)
		requireEntriesRefused(t, store, id, ErrVaultFactorNotAllowed)
		require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
		require.NoError(t, mgr.UnlockUser(t.Context(), ruleTenant, ruleUser, openWith(t, holder, res.Factor)))
		_, err := ruleStore(t, mgr, ruleTenant).Get(id)
		require.NoError(t, err)
	})
}

// TestSessionFactor_Recovery proves a session the recovery code opened under
// the rule any does not pass key_with_pin for the key enrolled with it.
func TestSessionFactor_Recovery(t *testing.T) {
	mgr, book, root := ruleFixture(t)
	first := enrollRule(t, mgr, ruleTenant, pass(t, ruleUser))
	id := addPersonal(t, ruleStore(t, mgr, ruleTenant))
	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))

	holder, cred := root.pinCard(t)
	res, err := mgr.RecoverVault(t.Context(), ruleTenant, ruleUser, []byte(first.RecoveryCode), cred)
	require.NoError(t, err)
	store := ruleStore(t, mgr, ruleTenant)
	_, err = store.Get(id)
	require.NoError(t, err, "under any the recovery opens the session")

	book.set(ruleTenant, FactorRuleKeyWithPIN)
	requireEntriesRefused(t, store, id, ErrVaultFactorNotAllowed)
	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	require.NoError(t, mgr.UnlockUser(t.Context(), ruleTenant, ruleUser, openWith(t, holder, res.Factor)))
	_, err = ruleStore(t, mgr, ruleTenant).Get(id)
	require.NoError(t, err)
}

// TestSessionFactor_Rotation proves a rotation leaves the session the one the
// user's own factor opened, whatever the new factor proves.
func TestSessionFactor_Rotation(t *testing.T) {
	mgr, book, root := ruleFixture(t)
	ctx := t.Context()
	weak := newECHolder(t)
	first := enrollRule(t, mgr, ruleTenant, weak.enrollCred(t, FactorPIV))
	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, openWith(t, weak, first.Factor)))
	store := ruleStore(t, mgr, ruleTenant)
	id := addPersonal(t, store)

	holder, cred := root.pinCard(t)
	rotated, err := mgr.RotateFactor(ctx, ruleTenant, ruleUser, first.Factor.ID, cred)
	require.NoError(t, err)
	_, err = store.Get(id)
	require.NoError(t, err, "under any the session goes on")

	book.set(ruleTenant, FactorRuleKeyWithPIN)
	requireEntriesRefused(t, store, id, ErrVaultFactorNotAllowed)

	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, openWith(t, holder, rotated.Factor)))
	store = ruleStore(t, mgr, ruleTenant)
	_, err = store.Get(id)
	require.NoError(t, err)

	// A session a passing key opened goes on after that key is rotated.
	_, next := root.pinCard(t)
	_, err = mgr.RotateFactor(ctx, ruleTenant, ruleUser, rotated.Factor.ID, next)
	require.NoError(t, err)
	_, err = store.Get(id)
	require.NoError(t, err)
	requireLocked(t, mgr, false)
}

// openedByKey is a vault under rule with two factors that pass every rule, a
// card and the passkey "cred-1", opened with the card. It returns the store of
// the session and the ID of a personal entry in it.
func openedByKey(t *testing.T, mgr *TenantPasswordStoreManager, book *ruleBook, root *maker, rule FactorRule) (card, key *EnrollResult, store Store, id string) {
	t.Helper()
	book.set(ruleTenant, FactorRuleAny)
	holder, cred := root.pinCard(t)
	card = enrollRule(t, mgr, ruleTenant, cred)
	key = enrollRule(t, mgr, ruleTenant, root.pinPasskey(t, "cred-1", 7))
	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	book.set(ruleTenant, rule)
	require.NoError(t, mgr.UnlockUser(t.Context(), ruleTenant, ruleUser, openWith(t, holder, card.Factor)))
	store = ruleStore(t, mgr, ruleTenant)
	return card, key, store, addPersonal(t, store)
}

// requireHeldStoreEnded requires a store resolved before its session ended to
// read and write no personal entry, as after LockUser. personalID is the ID of
// a stored one.
func requireHeldStoreEnded(t *testing.T, store Store, personalID string) {
	t.Helper()
	held, ok := store.(*ScopedStore)
	require.True(t, ok)
	require.ErrorIs(t, held.Add(entry("late", false)), ErrStoreLocked)
	_, err := held.personal.Get(personalID)
	require.ErrorIs(t, err, ErrStoreLocked)
	_, err = held.ListByScope(ScopePersonal)
	require.ErrorIs(t, err, ErrStoreLocked)
	_, err = held.Get(personalID)
	require.Error(t, err)
}

// TestSessionFactor_OpeningFactorRemoved proves a session ends with the factor
// that opened it, under either rule, and the factor that remains opens the
// same entries.
func TestSessionFactor_OpeningFactorRemoved(t *testing.T) {
	for _, rule := range []FactorRule{FactorRuleAny, FactorRuleKeyWithPIN} {
		t.Run(string(rule), func(t *testing.T) {
			mgr, book, root := ruleFixture(t)
			card, key, store, id := openedByKey(t, mgr, book, root, rule)

			require.NoError(t, mgr.RemoveFactor(t.Context(), ruleTenant, ruleUser, card.Factor.ID))
			requireLocked(t, mgr, true)
			requireHeldStoreEnded(t, store, id)
			assert.Equal(t, []string{key.Factor.ID}, factorIDs(t, mgr))

			require.NoError(t, mgr.UnlockUser(t.Context(), ruleTenant, ruleUser, passkey(t, "cred-1", 7)))
			got, err := ruleStore(t, mgr, ruleTenant).Get(id)
			require.NoError(t, err)
			assert.Equal(t, "personal-entry", got.Name)
		})
	}
}

// TestSessionFactor_OtherFactorRemoved proves the removal of a factor that did
// not open the session leaves it open.
func TestSessionFactor_OtherFactorRemoved(t *testing.T) {
	for _, rule := range []FactorRule{FactorRuleAny, FactorRuleKeyWithPIN} {
		t.Run(string(rule), func(t *testing.T) {
			mgr, book, root := ruleFixture(t)
			_, key, store, id := openedByKey(t, mgr, book, root, rule)
			require.NoError(t, mgr.RemoveFactor(t.Context(), ruleTenant, ruleUser, key.Factor.ID))
			requireLocked(t, mgr, false)
			_, err := store.Get(id)
			require.NoError(t, err)
		})
	}
	t.Run("in the session of a first enrolment", func(t *testing.T) {
		mgr, _, _ := ruleFixture(t)
		first := enrollRule(t, mgr, ruleTenant, pass(t, ruleUser))
		enrollRule(t, mgr, ruleTenant, passkey(t, "cred-1", 7))
		store := ruleStore(t, mgr, ruleTenant)
		id := addPersonal(t, store)
		require.NoError(t, mgr.RemoveFactor(t.Context(), ruleTenant, ruleUser, first.Factor.ID))
		requireLocked(t, mgr, false)
		_, err := store.Get(id)
		require.NoError(t, err)
	})
}

// TestSessionFactor_RefusedRemoval proves a removal that is refused leaves the
// session open.
func TestSessionFactor_RefusedRemoval(t *testing.T) {
	for _, rule := range []FactorRule{FactorRuleAny, FactorRuleKeyWithPIN} {
		t.Run(string(rule), func(t *testing.T) {
			mgr, book, root := ruleFixture(t)
			card, key, store, id := openedByKey(t, mgr, book, root, rule)
			require.NoError(t, mgr.RemoveFactor(t.Context(), ruleTenant, ruleUser, key.Factor.ID))
			status, err := mgr.VaultStatus(t.Context(), ruleTenant, ruleUser)
			require.NoError(t, err)
			var recoveryID string
			for _, f := range status.Factors {
				if f.Type == FactorRecovery {
					recoveryID = f.ID
				}
			}
			require.NotEmpty(t, recoveryID)

			for factorID, want := range map[string]error{
				card.Factor.ID: ErrVaultLastFactor,
				recoveryID:     ErrVaultRecoveryFactor,
				"missing":      ErrVaultFactorNotFound,
			} {
				require.ErrorIs(t, mgr.RemoveFactor(t.Context(), ruleTenant, ruleUser, factorID), want)
				requireLocked(t, mgr, false)
				_, err := store.Get(id)
				require.NoError(t, err)
			}
		})
	}
}

// errSwapFailed is the failure failingSwaps reports.
var errSwapFailed = errors.New("swap failed")

// failingSwaps is every tenant's store; it replaces no record while broken.
type failingSwaps struct {
	*qrdbsdk.MemoryKVStore
	broken atomic.Bool
}

func (s *failingSwaps) Resolve(context.Context, string) (qrdbsdk.KVStore, error) { return s, nil }

func (s *failingSwaps) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	if s.broken.Load() {
		return false, errSwapFailed
	}
	return s.MemoryKVStore.CompareAndSwap(ctx, key, expected, next)
}

// TestSessionFactor_FailedSave proves a removal that was not stored leaves the
// session open, and the factor enrolled.
func TestSessionFactor_FailedSave(t *testing.T) {
	root := newMaker(t)
	book := &ruleBook{rules: map[string]FactorRule{}}
	book.file(root.cert)
	stores := &failingSwaps{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	mgr, err := NewTenantPasswordStoreManager(stores, newTestStore(t), WithPasskeyRelyingParty(testRelyingParty),
		WithVaultFactorRule(book.rule), WithAuthenticatorMakerRoots(book))
	require.NoError(t, err)
	card, key, store, id := openedByKey(t, mgr, book, root, FactorRuleKeyWithPIN)

	stores.broken.Store(true)
	require.ErrorIs(t, mgr.RemoveFactor(t.Context(), ruleTenant, ruleUser, card.Factor.ID), errSwapFailed)
	requireLocked(t, mgr, false)
	_, err = store.Get(id)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{card.Factor.ID, key.Factor.ID}, factorIDs(t, mgr))

	stores.broken.Store(false)
	require.NoError(t, mgr.RemoveFactor(t.Context(), ruleTenant, ruleUser, card.Factor.ID))
	requireLocked(t, mgr, true)
}

// TestSessionFactor_ReplacementRemoved proves the session of a rotated factor
// ends with the factor that took its place, also after a second rotation.
func TestSessionFactor_ReplacementRemoved(t *testing.T) {
	for _, rule := range []FactorRule{FactorRuleAny, FactorRuleKeyWithPIN} {
		t.Run(string(rule), func(t *testing.T) {
			mgr, book, root := ruleFixture(t)
			card, _, store, id := openedByKey(t, mgr, book, root, rule)
			current := card.Factor.ID
			for range 2 {
				_, next := root.pinCard(t)
				rotated, err := mgr.RotateFactor(t.Context(), ruleTenant, ruleUser, current, next)
				require.NoError(t, err)
				current = rotated.Factor.ID
				requireLocked(t, mgr, false)
			}

			require.NoError(t, mgr.RemoveFactor(t.Context(), ruleTenant, ruleUser, current))
			requireLocked(t, mgr, true)
			requireHeldStoreEnded(t, store, id)
		})
	}
}

// TestSessionFactor_RotatedToAWeakerKey proves a session does not pass
// key_with_pin for a key that was rotated to one without evidence.
func TestSessionFactor_RotatedToAWeakerKey(t *testing.T) {
	mgr, book, root := ruleFixture(t)
	card, _, store, id := openedByKey(t, mgr, book, root, FactorRuleAny)
	_, err := mgr.RotateFactor(t.Context(), ruleTenant, ruleUser, card.Factor.ID, newECHolder(t).enrollCred(t, FactorPIV))
	require.NoError(t, err)

	book.set(ruleTenant, FactorRuleKeyWithPIN)
	_, err = store.Get(id)
	require.Error(t, err)
	requireLocked(t, mgr, true)
}

// TestSessionFactor_OtherFactorRotated proves the rotation of a factor that did
// not open the session, and the removal of its replacement, leave it open.
func TestSessionFactor_OtherFactorRotated(t *testing.T) {
	mgr, book, root := ruleFixture(t)
	_, _, store, id := openedByKey(t, mgr, book, root, FactorRuleAny)
	_, other := root.pinCard(t)
	added := enrollRule(t, mgr, ruleTenant, other)
	rotated, err := mgr.RotateFactor(t.Context(), ruleTenant, ruleUser, added.Factor.ID, newECHolder(t).enrollCred(t, FactorPIV))
	require.NoError(t, err)
	requireLocked(t, mgr, false)
	require.NoError(t, mgr.RemoveFactor(t.Context(), ruleTenant, ruleUser, rotated.Factor.ID))
	requireLocked(t, mgr, false)
	_, err = store.Get(id)
	require.NoError(t, err)
}

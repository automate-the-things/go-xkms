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

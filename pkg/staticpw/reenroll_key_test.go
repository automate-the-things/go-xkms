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

	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
)

// TestReenrollKey_WithEvidence proves a key enrolled without evidence takes
// its own place once it comes with evidence that passes, under either rule.
func TestReenrollKey_WithEvidence(t *testing.T) {
	for _, rule := range []FactorRule{FactorRuleAny, FactorRuleKeyWithPIN} {
		t.Run(string(rule), func(t *testing.T) {
			mgr, book, root := ruleFixture(t)
			ctx := t.Context()
			holder, cred := root.pinCard(t)
			bare := cred
			bare.Attestation = nil
			bare.Label = "my card"
			first := enrollRule(t, mgr, ruleTenant, bare)
			id := addPersonal(t, ruleStore(t, mgr, ruleTenant))
			require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
			book.set(ruleTenant, rule)
			require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, openWith(t, holder, first.Factor)))

			cred.Label = ""
			res := enrollRule(t, mgr, ruleTenant, cred)
			assert.Equal(t, first.Factor.ID, res.Factor.ID)
			assert.Equal(t, first.Factor.CreatedAt, res.Factor.CreatedAt)
			assert.Equal(t, "my card", res.Factor.Label)
			assert.Empty(t, res.RecoveryCode)
			assert.Equal(t, []string{first.Factor.ID}, factorIDs(t, mgr))
			requireLocked(t, mgr, true)

			book.set(ruleTenant, FactorRuleKeyWithPIN)
			require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, openWith(t, holder, res.Factor)))
			_, err := ruleStore(t, mgr, ruleTenant).Get(id)
			require.NoError(t, err)

			// The factor has its evidence now: the same again adds nothing.
			_, err = mgr.EnrollFactor(ctx, ruleTenant, ruleUser, cred)
			require.ErrorIs(t, err, ErrVaultKeyExists)
			requireLocked(t, mgr, false)
		})
	}
}

// TestReenrollKey_WithoutBetterEvidence proves the same key stays refused when
// what it brings does not pass, and the session stays open.
func TestReenrollKey_WithoutBetterEvidence(t *testing.T) {
	mgr, book, root := ruleFixture(t)
	holder, cred := root.pinCard(t)
	_, other := root.pinCard(t)
	bare := cred
	bare.Attestation = nil
	first := enrollRule(t, mgr, ruleTenant, bare)
	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	require.NoError(t, mgr.UnlockUser(t.Context(), ruleTenant, ruleUser, openWith(t, holder, first.Factor)))

	noPIN, stranger, borrowed := bare, bare, bare
	noPIN.Attestation = root.attest(t, bare.PublicKey, pivcert.PINPolicyNever)
	stranger.Attestation = newMaker(t).attest(t, bare.PublicKey, pivcert.PINPolicyAlways)
	borrowed.Attestation = other.Attestation
	for _, rule := range []FactorRule{FactorRuleAny, FactorRuleKeyWithPIN} {
		book.set(ruleTenant, rule)
		for name, again := range map[string]VaultCredential{
			"no evidence": bare, "no PIN needed": noPIN, "a maker not filed": stranger, "another key's": borrowed,
		} {
			_, err := mgr.EnrollFactor(t.Context(), ruleTenant, ruleUser, again)
			require.ErrorIs(t, err, ErrVaultKeyExists, "%s under %s", name, rule)
			requireLocked(t, mgr, false)
		}
	}
	assert.Nil(t, storedKeyUse(t, mgr, first.Factor.ID))
}

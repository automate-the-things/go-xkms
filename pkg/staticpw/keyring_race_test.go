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
	"crypto/x509"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// twoServers are two managers over one tenant store, as two servers of one
// deployment are. Both ask book.
type twoServers struct {
	a, b *TenantPasswordStoreManager
	book *ruleBook
	root *maker

	mu      sync.Mutex
	between func()
}

func newTwoServers(t *testing.T) *twoServers {
	t.Helper()
	root := newMaker(t)
	s := &twoServers{
		book: &ruleBook{rules: map[string]FactorRule{}, roots: []*x509.Certificate{root.cert}},
		root: root,
	}
	first, stores := newTestManager(t)
	second, err := NewTenantPasswordStoreManager(stores, newTestStore(t), WithPasskeyRelyingParty(testRelyingParty))
	require.NoError(t, err)
	s.a, s.b = first, second
	WithVaultFactorRule(s.ruleOfA)(first)
	WithVaultFactorRule(s.book.rule)(second)
	for _, mgr := range []*TenantPasswordStoreManager{first, second} {
		WithAuthenticatorMakerRoots(s.book)(mgr)
	}
	return s
}

// ruleOfA is the rule function of a. A change reads the rule after the
// keyring and before it writes, so what onceBetween set runs in between.
func (s *twoServers) ruleOfA(ctx context.Context, tenantID string) (FactorRule, error) {
	s.mu.Lock()
	between := s.between
	s.between = nil
	s.mu.Unlock()
	if between != nil {
		between()
	}
	return s.book.rule(ctx, tenantID)
}

// onceBetween runs fn once, between the next read and write of a.
func (s *twoServers) onceBetween(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.between = fn
}

// unlock opens the vault on both servers, on a after its enrolments' session.
func (s *twoServers) unlock(t *testing.T, cred func() VaultCredential) {
	t.Helper()
	require.NoError(t, s.a.LockUser(ruleTenant, ruleUser))
	for _, mgr := range []*TenantPasswordStoreManager{s.a, s.b} {
		require.NoError(t, mgr.UnlockUser(t.Context(), ruleTenant, ruleUser, cred()))
	}
}

func factorIDs(t *testing.T, mgr *TenantPasswordStoreManager) []string {
	t.Helper()
	status, err := mgr.VaultStatus(t.Context(), ruleTenant, ruleUser)
	require.NoError(t, err)
	var ids []string
	for _, f := range status.Factors {
		if f.Type != FactorRecovery {
			ids = append(ids, f.ID)
		}
	}
	return ids
}

// TestTwoServers_LastTwoPassingFactors proves two servers that each remove
// one of the last two factors that pass leave one of them.
func TestTwoServers_LastTwoPassingFactors(t *testing.T) {
	s := newTwoServers(t)
	ctx := t.Context()
	passphrase := enrollRule(t, s.a, ruleTenant, pass(t, ruleUser))
	holder, cred := s.root.pinCard(t)
	first := enrollRule(t, s.a, ruleTenant, cred)
	second := enrollRule(t, s.a, ruleTenant, s.root.pinPasskey(t, "cred-1", 7))
	s.unlock(t, func() VaultCredential { return openWith(t, holder, first.Factor) })
	s.book.set(ruleTenant, FactorRuleKeyWithPIN)

	s.onceBetween(func() {
		assert.NoError(t, s.b.RemoveFactor(ctx, ruleTenant, ruleUser, second.Factor.ID))
	})
	err := s.a.RemoveFactor(ctx, ruleTenant, ruleUser, first.Factor.ID)
	require.ErrorIs(t, err, ErrVaultLastFactor)
	assert.ElementsMatch(t, []string{passphrase.Factor.ID, first.Factor.ID}, factorIDs(t, s.a))
	// The attempt that lost the race removed nothing, so its session goes on.
	requireLocked(t, s.a, false)
}

// TestTwoServers_OpeningFactorRemovedOnRetry proves a removal decided again
// after a lost race ends the session of the factor it removes.
func TestTwoServers_OpeningFactorRemovedOnRetry(t *testing.T) {
	s := newTwoServers(t)
	first := enrollRule(t, s.a, ruleTenant, pass(t, ruleUser))
	second := enrollRule(t, s.a, ruleTenant, passkey(t, "cred-1", 7))
	s.unlock(t, func() VaultCredential { return pass(t, ruleUser) })
	var third *EnrollResult
	s.onceBetween(func() {
		requireLocked(t, s.a, false)
		third = enrollRule(t, s.b, ruleTenant, passkey(t, "cred-2", 9))
	})
	require.NoError(t, s.a.RemoveFactor(t.Context(), ruleTenant, ruleUser, first.Factor.ID))
	requireLocked(t, s.a, true)
	assert.ElementsMatch(t, []string{second.Factor.ID, third.Factor.ID}, factorIDs(t, s.a))
}

// TestTwoServers_LastTwoFactors is the same for the last two factors of any
// kind, removed at the same time.
func TestTwoServers_LastTwoFactors(t *testing.T) {
	s := newTwoServers(t)
	first := enrollRule(t, s.a, ruleTenant, pass(t, ruleUser))
	second := enrollRule(t, s.a, ruleTenant, passkey(t, "cred-1", 7))
	s.unlock(t, func() VaultCredential { return pass(t, ruleUser) })

	errs := make([]error, 2)
	var wg sync.WaitGroup
	wg.Go(func() { errs[0] = s.a.RemoveFactor(t.Context(), ruleTenant, ruleUser, first.Factor.ID) })
	wg.Go(func() { errs[1] = s.b.RemoveFactor(t.Context(), ruleTenant, ruleUser, second.Factor.ID) })
	wg.Wait()

	require.Len(t, factorIDs(t, s.a), 1)
	if errs[0] == nil {
		errs[0], errs[1] = errs[1], errs[0]
	}
	require.ErrorIs(t, errs[0], ErrVaultLastFactor)
	require.NoError(t, errs[1])
}

// TestTwoServers_EveryChangeKeepsTheOther proves a change of one server is
// not lost under a change another server decided on the keyring before it.
func TestTwoServers_EveryChangeKeepsTheOther(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, s *twoServers, first *EnrollResult) error{
		"enroll": func(t *testing.T, s *twoServers, _ *EnrollResult) error {
			_, err := s.a.EnrollFactor(t.Context(), ruleTenant, ruleUser, passkey(t, "cred-a", 1))
			return err
		},
		"rotate": func(t *testing.T, s *twoServers, first *EnrollResult) error {
			_, err := s.a.RotateFactor(t.Context(), ruleTenant, ruleUser, first.Factor.ID, pass(t, "next"))
			return err
		},
		"recover": func(t *testing.T, s *twoServers, first *EnrollResult) error {
			_, err := s.a.RecoverVault(t.Context(), ruleTenant, ruleUser, []byte(first.RecoveryCode), passkey(t, "cred-a", 1))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTwoServers(t)
			first := enrollRule(t, s.a, ruleTenant, pass(t, ruleUser))
			require.NoError(t, s.b.UnlockUser(t.Context(), ruleTenant, ruleUser, pass(t, ruleUser)))

			var other *EnrollResult
			s.onceBetween(func() {
				var err error
				other, err = s.b.EnrollFactor(t.Context(), ruleTenant, ruleUser, passkey(t, "cred-b", 2))
				assert.NoError(t, err)
			})
			require.NoError(t, change(t, s, first))
			require.NotNil(t, other)
			assert.Contains(t, factorIDs(t, s.a), other.Factor.ID)
		})
	}
}

// TestTwoServers_FirstEnrolmentMintsOneKey proves the second of two first
// enrolments does not replace the vault the first one made.
func TestTwoServers_FirstEnrolmentMintsOneKey(t *testing.T) {
	s := newTwoServers(t)
	var id string
	s.onceBetween(func() {
		enrollRule(t, s.b, ruleTenant, pass(t, ruleUser))
		id = addPersonal(t, ruleStore(t, s.b, ruleTenant))
	})
	_, err := s.a.EnrollFactor(t.Context(), ruleTenant, ruleUser, passkey(t, "cred-a", 1))
	require.ErrorIs(t, err, ErrStoreLocked)

	require.NoError(t, s.a.UnlockUser(t.Context(), ruleTenant, ruleUser, pass(t, ruleUser)))
	_, err = ruleStore(t, s.a, ruleTenant).Get(id)
	require.NoError(t, err)
}

// TestTwoServers_RecoveryCodeWorksOnce proves one recovery code recovers the
// vault on one of two servers.
func TestTwoServers_RecoveryCodeWorksOnce(t *testing.T) {
	s := newTwoServers(t)
	code := enrollRule(t, s.a, ruleTenant, pass(t, ruleUser)).RecoveryCode
	s.onceBetween(func() {
		_, err := s.b.RecoverVault(t.Context(), ruleTenant, ruleUser, []byte(code), passkey(t, "cred-b", 2))
		assert.NoError(t, err)
	})
	_, err := s.a.RecoverVault(t.Context(), ruleTenant, ruleUser, []byte(code), passkey(t, "cred-a", 1))
	require.ErrorIs(t, err, ErrVaultCredentialRejected)
}

// TestChangeVault_GivesUp proves a change that keeps losing the race ends in
// a conflict and not in a loop.
func TestChangeVault_GivesUp(t *testing.T) {
	calls := 0
	_, err := changeVault(ruleUser, func() (*EnrollResult, error) {
		calls++
		return nil, errKeyringChanged
	})
	var conflict *ConflictError
	require.ErrorAs(t, err, &conflict)
	assert.Equal(t, maxAttempts, calls)
}

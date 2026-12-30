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

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// processStore is one CA process's own handle on a shared store. CAs with
// different handles do not share the issuance locks, as separate processes
// do not.
type processStore struct {
	storage.Backend
	storage.CompareAndSwapper
	storage.CompareAndDeleter
}

func newProcessStore(t *testing.T, shared storage.Backend) *processStore {
	t.Helper()
	swapper, ok := shared.(storage.CompareAndSwapper)
	require.True(t, ok)
	deleter, ok := shared.(storage.CompareAndDeleter)
	require.True(t, ok)
	return &processStore{Backend: shared, CompareAndSwapper: swapper, CompareAndDeleter: deleter}
}

// beforeStoreCertStore runs hook, once, before it stores a certificate.
type beforeStoreCertStore struct {
	certstore.CertStore
	hook func()
}

func (s *beforeStoreCertStore) StoreCertificate(cert *x509.Certificate) error {
	if hook := s.hook; hook != nil {
		s.hook = nil
		hook()
	}
	return s.CertStore.StoreCertificate(cert)
}

// meetingCertStore makes its first read of name wait until every other
// process of the meeting has read it too, so all of them judge the same state.
type meetingCertStore struct {
	certstore.CertStore
	name    string
	meeting *sync.WaitGroup
	once    sync.Once
}

func (s *meetingCertStore) GetCertificate(name string) (*x509.Certificate, error) {
	cert, err := s.CertStore.GetCertificate(name)
	if name == s.name {
		s.once.Do(func() {
			s.meeting.Done()
			s.meeting.Wait()
		})
	}
	return cert, err
}

// newCAProcesses returns two CAs with the same keys, certificates and
// records, each as a process of its own.
func newCAProcesses(t *testing.T) (*CA, *CA) {
	t.Helper()
	first, backend, certs := newClusterTestCA(t, defaultEndorsementTestConfig())
	second, err := reloadClusterTestCA(t, defaultEndorsementTestConfig(), backend, certs)
	require.NoError(t, err)
	shared := first.revocationStore
	first.revocationStore = newProcessStore(t, shared)
	second.revocationStore = newProcessStore(t, shared)
	require.NotSame(t, first.issuanceGuard(), second.issuanceGuard())
	return first, second
}

// pendingAK begins an AK activation of tenantID on ca for a certificate named
// cn and returns its completion.
func pendingAK(t *testing.T, ca *CA, tenantID, cn string) func() (*x509.Certificate, error) {
	t.Helper()
	secret := []byte("secret of " + tenantID)
	now := time.Now()
	id, err := ca.pendingAKActivations.put(&pendingEnrollment{
		request:      &CertificateRequest{TenantID: tenantID, Subject: Subject{CommonName: cn}},
		tenantID:     tenantID,
		secretDigest: sha256.Sum256(secret),
		expiresAt:    now.Add(time.Minute),
		akPublicKey:  generateTestECDSAKey(t).Public(),
	}, now)
	require.NoError(t, err)
	return func() (*x509.Certificate, error) {
		return ca.CompleteAKActivation(context.Background(), id, secret, tenantID)
	}
}

// requireStoredAK requires want to be the certificate ca reads under its name.
func requireStoredAK(t *testing.T, ca *CA, want *x509.Certificate) {
	t.Helper()
	stored, err := ca.storedCertificate(want.Subject.CommonName)
	require.NoError(t, err)
	require.NotNil(t, stored)
	require.Equal(t, want.Raw, stored.Raw, "an issued certificate was replaced by another tenant's")
}

// akNameClaimed reports whether a claim on name is stored.
func akNameClaimed(t *testing.T, ca *CA, name string) bool {
	t.Helper()
	_, claim, err := ca.akNameClaim(context.Background(), akNameStorageKey(name))
	require.NoError(t, err)
	return claim != nil
}

// The second process completes for another tenant after the first judged the
// name free and before it stored its certificate.
func TestAKActivation_NameTakenBetweenCheckAndStoreInAnotherProcess(t *testing.T) {
	first, second := newCAProcesses(t)
	completeFirst := pendingAK(t, first, "tenant-a", "ak-shared")
	completeSecond := pendingAK(t, second, "tenant-b", "ak-shared")

	var otherCert *x509.Certificate
	var otherErr error
	ran := false
	first.certStore = &beforeStoreCertStore{CertStore: first.certStore, hook: func() {
		ran = true
		otherCert, otherErr = completeSecond()
	}}
	cert, err := completeFirst()
	require.True(t, ran)
	require.NoError(t, err)
	assert.ErrorIs(t, otherErr, ErrCertificateAlreadyExists)
	assert.Nil(t, otherCert)
	requireStoredAK(t, second, cert)
}

func TestAKActivation_ConcurrentCompletionsInTwoProcesses(t *testing.T) {
	first, second := newCAProcesses(t)
	certStore := first.certStore
	for round := range 20 {
		cn := "ak-round-" + string(rune('a'+round))
		var meeting sync.WaitGroup
		meeting.Add(2)
		first.certStore = &meetingCertStore{CertStore: certStore, name: cn, meeting: &meeting}
		second.certStore = &meetingCertStore{CertStore: certStore, name: cn, meeting: &meeting}
		completions := []func() (*x509.Certificate, error){
			pendingAK(t, first, "tenant-a", cn),
			pendingAK(t, second, "tenant-b", cn),
		}
		certs, failures := make([]*x509.Certificate, 2), make([]error, 2)
		var wg sync.WaitGroup
		for i, complete := range completions {
			wg.Go(func() { certs[i], failures[i] = complete() })
		}
		wg.Wait()

		winner := 0
		if failures[0] != nil {
			winner = 1
		}
		require.NoError(t, failures[winner])
		require.ErrorIs(t, failures[1-winner], ErrCertificateAlreadyExists)
		requireStoredAK(t, first, certs[winner])
		requireStoredAK(t, second, certs[winner])
	}
}

// One tenant renews its certificate on any process.
func TestAKActivation_SameTenantReplacesItsCertificateInAnotherProcess(t *testing.T) {
	first, second := newCAProcesses(t)
	_, err := pendingAK(t, first, "tenant-a", "ak-renewed")()
	require.NoError(t, err)
	renewed, err := pendingAK(t, second, "tenant-a", "ak-renewed")()
	require.NoError(t, err)
	requireStoredAK(t, first, renewed)

	_, err = pendingAK(t, first, "tenant-b", "ak-renewed")()
	require.ErrorIs(t, err, ErrCertificateAlreadyExists)
	requireStoredAK(t, first, renewed)
}

// A name is free again once its certificate is revoked and removed; the
// removal of a certificate replaced before frees nothing.
func TestAKActivation_RemovedCertificateFreesItsName(t *testing.T) {
	ctx := context.Background()
	first, second := newCAProcesses(t)
	replaced, err := pendingAK(t, first, "tenant-a", "ak-freed")()
	require.NoError(t, err)
	current, err := pendingAK(t, first, "tenant-a", "ak-freed")()
	require.NoError(t, err)

	require.NoError(t, first.RevokeCert(ctx, replaced, RevokeOptions{DeleteKeys: true}))
	require.True(t, akNameClaimed(t, first, "ak-freed"))
	_, err = pendingAK(t, second, "tenant-b", "ak-freed")()
	require.ErrorIs(t, err, ErrCertificateAlreadyExists)
	requireStoredAK(t, first, current)

	require.NoError(t, first.RevokeCert(ctx, current, RevokeOptions{DeleteKeys: true}))
	require.False(t, akNameClaimed(t, first, "ak-freed"))
	other, err := pendingAK(t, second, "tenant-b", "ak-freed")()
	require.NoError(t, err)
	requireStoredAK(t, first, other)
}

// afterClaimStore runs hook once, after a claim on a name was stored.
type afterClaimStore struct {
	*processStore
	key  string
	hook func()
}

func (s *afterClaimStore) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	stored, err := s.processStore.PutIfAbsent(ctx, key, value)
	if key == s.key && stored && s.hook != nil {
		hook := s.hook
		s.hook = nil
		hook()
	}
	return stored, err
}

// A certificate that takes no claim, stored by another process during the
// claim, is kept, and the refused tenant's claim does not stay.
func TestAKActivation_CertificateStoredDuringTheClaimKept(t *testing.T) {
	first, second := newCAProcesses(t)
	var issued *x509.Certificate
	first.revocationStore = &afterClaimStore{
		processStore: newProcessStore(t, second.revocationStore),
		key:          akNameStorageKey("ak-ordinary"),
		hook:         func() { issued = issueTestCert(t, second, "ak-ordinary") },
	}
	cert, err := pendingAK(t, first, "tenant-b", "ak-ordinary")()
	require.ErrorIs(t, err, ErrCertificateAlreadyExists)
	assert.Nil(t, cert)
	require.NotNil(t, issued)
	requireStoredAK(t, first, issued)
	assert.False(t, akNameClaimed(t, first, "ak-ordinary"))
}

// claimFaultStore replaces the claim writes of a store.
type claimFaultStore struct {
	*processStore
	put  func() (bool, error)
	swap func() (bool, []byte, error)
}

func (s *claimFaultStore) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if s.put != nil {
		return s.put()
	}
	return s.processStore.PutIfAbsent(ctx, key, value)
}

func (s *claimFaultStore) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, []byte, error) {
	if s.swap != nil {
		return s.swap()
	}
	return s.processStore.CompareAndSwap(ctx, key, expected, next)
}

func (s *claimFaultStore) CompareAndDelete(context.Context, string, []byte) (bool, error) {
	return false, errClaimFault
}

var errClaimFault = errors.New("test: claim write failed")

// Without a claim that is certainly this tenant's nothing is stored.
func TestAKNameClaim_FaultsRefuse(t *testing.T) {
	ctx := context.Background()
	const name = "ak-faults"
	first, _ := newCAProcesses(t)
	held, err := pendingAK(t, first, "tenant-a", name)()
	require.NoError(t, err)
	working := first.revocationStore
	process := newProcessStore(t, working)
	key := akNameStorageKey(name)

	for label, tc := range map[string]struct {
		store storage.Backend
		want  error
	}{
		"claim not written":     {&claimFaultStore{processStore: process, put: func() (bool, error) { return false, errClaimFault }}, errClaimFault},
		"claim not read":        {&unreadableStore{Backend: working, match: func(k string) bool { return k == key }}, errUnreadable},
		"claim not taken over":  {&claimFaultStore{processStore: process, swap: func() (bool, []byte, error) { return false, nil, errClaimFault }}, errClaimFault},
		"claim always changing": {&claimFaultStore{processStore: process, swap: func() (bool, []byte, error) { return false, nil, nil }}, errAKNameContended},
		"no conditional swap":   {nonAtomicStore{working}, storage.ErrCompareAndSwapUnsupported},
	} {
		t.Run(label, func(t *testing.T) {
			first.revocationStore = tc.store
			defer func() { first.revocationStore = working }()
			require.ErrorIs(t, first.claimAKName(ctx, name, held.SerialNumber, nil, "tenant-a"), tc.want)
			_, err := pendingAK(t, first, "tenant-a", name)()
			require.ErrorIs(t, err, ErrStorageError)
			first.revocationStore = working
			requireStoredAK(t, first, held)
		})
	}
	for label, tc := range map[string]struct {
		store storage.Backend
		want  error
	}{
		"claim not read":        {&unreadableStore{Backend: working, match: func(k string) bool { return k == key }}, errUnreadable},
		"claim not deleted":     {&claimFaultStore{processStore: process}, errClaimFault},
		"no conditional delete": {nonAtomicStore{working}, storage.ErrCompareAndDeleteUnsupported},
	} {
		t.Run("release: "+label, func(t *testing.T) {
			first.revocationStore = tc.store
			defer func() { first.revocationStore = working }()
			require.ErrorIs(t, first.releaseAKName(ctx, name, held.SerialNumber), tc.want)
		})
	}
	t.Run("claim malformed", func(t *testing.T) {
		require.NoError(t, working.Put(ctx, key, []byte("{")))
		require.Error(t, first.claimAKName(ctx, name, held.SerialNumber, nil, "tenant-a"))
		require.Error(t, first.releaseAKName(ctx, name, held.SerialNumber))
	})
}

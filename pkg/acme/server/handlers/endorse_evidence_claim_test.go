// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build codec_json

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

var errAuthorizationStoreDown = errors.New("authorization store down")

// watchedAuthorizations wraps the authorization store: read, when set, runs
// after every listing, and save, when set, decides each write.
type watchedAuthorizations struct {
	storage.TenantAwareFactory
	read func()
	save func(*entities.ACMEAuthorization) error
}

func (f *watchedAuthorizations) AuthorizationDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	inner, err := f.TenantAwareFactory.AuthorizationDAO(accountID)
	if err != nil {
		return nil, err
	}
	return &watchedAuthorizationDAO{GenericDAO: inner, watch: f}, nil
}

type watchedAuthorizationDAO struct {
	qrdbsdk.GenericDAO[*entities.ACMEAuthorization]
	watch *watchedAuthorizations
}

func (d *watchedAuthorizationDAO) ForEachPage(ctx context.Context, q qrdbsdk.PageQuery, fn qrdbsdk.PagerFunc[*entities.ACMEAuthorization]) error {
	err := d.GenericDAO.ForEachPage(ctx, q, fn)
	if d.watch.read != nil {
		d.watch.read()
	}
	return err
}

func (d *watchedAuthorizationDAO) Save(ctx context.Context, authz *entities.ACMEAuthorization) error {
	if d.watch.save != nil {
		if err := d.watch.save(authz); err != nil {
			return err
		}
	}
	return d.GenericDAO.Save(ctx, authz)
}

func (d *watchedAuthorizationDAO) CompareAndSwap(ctx context.Context, stored, next *entities.ACMEAuthorization) (bool, error) {
	if d.watch.save != nil {
		if err := d.watch.save(next); err != nil {
			return false, err
		}
	}
	return d.GenericDAO.CompareAndSwap(ctx, stored, next)
}

// watch puts watchedAuthorizations over the setup's store.
func (e *endorseEvidenceSetup) watch(t *testing.T) *watchedAuthorizations {
	t.Helper()
	inner, ok := e.service.storageFactory.(storage.TenantAwareFactory)
	require.True(t, ok)
	watched := &watchedAuthorizations{TenantAwareFactory: inner}
	e.service.storageFactory = watched
	return watched
}

// countVerifications counts the evidence the hardware format is asked about.
func (e *endorseEvidenceSetup) countVerifications(t *testing.T) *atomic.Int32 {
	t.Helper()
	count := &atomic.Int32{}
	entry := testHardwareEntry()
	verify := entry.Verifier
	entry.Verifier = format.VerifierFunc(func(ctx context.Context, ev format.Evidence) (*format.Result, error) {
		count.Add(1)
		return verify.Verify(ctx, ev)
	})
	registry := format.NewRegistry()
	require.NoError(t, registry.Register(entry))
	e.service.endorseEvidence.Formats = registry
	return count
}

// request is the signed completion that carries evidence beside the secret.
func (e *endorseEvidenceSetup) request(t *testing.T, evidence interface{}) *http.Request {
	t.Helper()
	answer := completePayload(testActivationSecret)
	raw, err := json.Marshal(evidence)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &answer))
	return e.signed(t, answer)
}

func (e *endorseEvidenceSetup) signed(t *testing.T, payload map[string]interface{}) *http.Request {
	t.Helper()
	url := fmt.Sprintf("%s/acme/challenge/%d", e.service.baseRESTURI, e.authz.Challenges[0].ID)
	return createJWSRequest(t, e.service, e.key, url, payload, true, e.account.ID)
}

func (e *endorseEvidenceSetup) storedChallenge(t *testing.T) entities.ACMEChallenge {
	t.Helper()
	authzDAO, err := e.service.storageFactory.AuthorizationDAO(e.account.ID)
	require.NoError(t, err)
	stored, err := authzDAO.Get(context.Background(), e.authz.ID)
	require.NoError(t, err)
	return stored.Challenges[0]
}

// Two answers that both read the challenge pending: one claims it, and the
// other's evidence is never verified against the nonce.
func TestEndorse_TwoAnswersAtOnceVerifyEvidenceOnce(t *testing.T) {
	setup := newEndorseEvidenceSetup(t, true)
	verified := setup.countVerifications(t)
	resp, _ := setup.endorseChallengeSetup.post(t, beginPayload())
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	requests := []*http.Request{
		setup.request(t, setup.device.evidence(t, setup.nonce, setup.identifier)),
		setup.request(t, setup.device.evidence(t, setup.nonce, setup.identifier)),
	}
	var bothRead sync.WaitGroup
	bothRead.Add(len(requests))
	setup.watch(t).read = func() {
		bothRead.Done()
		bothRead.Wait()
	}

	var answers sync.WaitGroup
	for _, req := range requests {
		answers.Go(func() { setup.service.ChallengeHandler(httptest.NewRecorder(), req) })
	}
	answers.Wait()

	assert.EqualValues(t, 1, verified.Load(), "one nonce, one verification")
	stored := setup.storedChallenge(t)
	assert.Equal(t, common.StatusValid, stored.Status)
	assert.Empty(t, stored.Nonce)
}

// The nonce leaves storage before the evidence is verified, so an answer whose
// outcome cannot be stored has spent it all the same.
func TestEndorse_FailedLastSaveSpendsTheNonce(t *testing.T) {
	setup := newEndorseEvidenceSetup(t, true)
	resp, _ := setup.endorseChallengeSetup.post(t, beginPayload())
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	req := setup.request(t, setup.device.evidence(t, setup.nonce, setup.identifier))
	watched := setup.watch(t)
	watched.save = func(authz *entities.ACMEAuthorization) error {
		if authz.Status == common.StatusValid {
			return errAuthorizationStoreDown
		}
		return nil
	}

	resp = httptest.NewRecorder()
	setup.service.ChallengeHandler(resp, req)

	require.Equal(t, http.StatusInternalServerError, resp.Code, resp.Body.String())
	stored := setup.storedChallenge(t)
	assert.NotEqual(t, common.StatusValid, stored.Status)
	assert.Empty(t, stored.Nonce)

	watched.save = nil
	setup.reopen(t)
	_, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))
	assert.Equal(t, common.StatusInvalid, challenge.Status, "the nonce is not accepted again")
}

// A begin step that read the challenge before an answer claimed it does not
// write its stale copy, with the nonce in it, over the claim.
func TestEndorse_StaleBeginDoesNotRestoreTheNonce(t *testing.T) {
	setup := newEndorseEvidenceSetup(t, true)
	begin := setup.signed(t, beginPayload())
	ctx := context.Background()
	watched := setup.watch(t)
	watched.read = func() {
		watched.read = nil
		authzDAO, err := setup.service.storageFactory.AuthorizationDAO(setup.account.ID)
		require.NoError(t, err)
		stored, err := authzDAO.Get(ctx, setup.authz.ID)
		require.NoError(t, err)
		stored.Challenges[0].Status = common.StatusProcessing
		stored.Challenges[0].Nonce = ""
		require.NoError(t, authzDAO.Save(ctx, stored))
	}

	resp := httptest.NewRecorder()
	setup.service.ChallengeHandler(resp, begin)

	assert.Equal(t, http.StatusInternalServerError, resp.Code, resp.Body.String())
	stored := setup.storedChallenge(t)
	assert.Equal(t, common.StatusProcessing, stored.Status)
	assert.Empty(t, stored.Nonce)
}

// An answer whose EK activation lapsed decides nothing: the challenge is
// pending again, under a nonce of its own.
func TestEndorse_LapsedActivationReopensWithAFreshNonce(t *testing.T) {
	setup := newEndorseEvidenceSetup(t, true)
	setup.service.ca.(*activatingCA).completed = true

	resp, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, common.StatusPending, challenge.Status)
	assert.NotEmpty(t, challenge.Nonce)
	assert.NotEqual(t, setup.nonce, challenge.Nonce, "the spent nonce does not come back")
}

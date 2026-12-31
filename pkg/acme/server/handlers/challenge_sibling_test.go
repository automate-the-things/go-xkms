// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build codec_json

package handlers

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

const siblingChallengeID = 987654

// addSibling puts an http-01 challenge beside the endorse-01 one and returns a
// signed answer to it. verify decides that answer.
func (e *endorseEvidenceSetup) addSibling(t *testing.T, verify func() error) *http.Request {
	t.Helper()
	ctx := context.Background()
	authzDAO, err := e.service.storageFactory.AuthorizationDAO(e.account.ID)
	require.NoError(t, err)
	stored, err := authzDAO.Get(ctx, e.authz.ID)
	require.NoError(t, err)
	stored.Challenges = append(stored.Challenges, entities.ACMEChallenge{
		ID:              siblingChallengeID,
		Type:            common.ChallengeTypeHTTP01,
		Status:          common.StatusPending,
		Token:           "sibling-token",
		AccountID:       e.account.ID,
		AuthorizationID: e.authz.ID,
	})
	require.NoError(t, authzDAO.Save(ctx, stored))
	e.service.challengeMap = map[string]common.ChallengeVerifierFunc{
		common.ChallengeTypeHTTP01: func(_ *net.Resolver, _ common.CertificateAuthority, _, _, _, _ string) error {
			return verify()
		},
	}
	url := fmt.Sprintf("%s/acme/challenge/%d", e.service.baseRESTURI, siblingChallengeID)
	return createJWSRequest(t, e.service, e.key, url, map[string]interface{}{}, true, e.account.ID)
}

func (e *endorseEvidenceSetup) storedAuthorization(t *testing.T) *entities.ACMEAuthorization {
	t.Helper()
	authzDAO, err := e.service.storageFactory.AuthorizationDAO(e.account.ID)
	require.NoError(t, err)
	stored, err := authzDAO.Get(context.Background(), e.authz.ID)
	require.NoError(t, err)
	require.Len(t, stored.Challenges, 2)
	return stored
}

// An endorse-01 answer that runs from claim to outcome while a sibling is being
// verified keeps its result, and its nonce stays spent, however the sibling
// ends.
func TestChallenge_SiblingCompletionKeepsTheEndorseOutcome(t *testing.T) {
	for name, siblingErr := range map[string]error{"sibling validates": nil, "sibling fails": errors.New("no answer")} {
		t.Run(name, func(t *testing.T) {
			setup := newEndorseEvidenceSetup(t, true)
			resp, _ := setup.endorseChallengeSetup.post(t, beginPayload())
			require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
			endorse := setup.request(t, setup.device.evidence(t, setup.nonce, setup.identifier))
			sibling := setup.addSibling(t, func() error {
				endorsed := httptest.NewRecorder()
				setup.service.ChallengeHandler(endorsed, endorse)
				assert.Equal(t, http.StatusOK, endorsed.Code, endorsed.Body.String())
				return siblingErr
			})

			resp = httptest.NewRecorder()
			setup.service.ChallengeHandler(resp, sibling)

			require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
			stored := setup.storedAuthorization(t)
			assert.Equal(t, common.StatusValid, stored.Challenges[0].Status)
			assert.Empty(t, stored.Challenges[0].Nonce, "the spent nonce does not come back")
			assert.NotNil(t, stored.Challenges[0].DeviceAttestation)
			assert.Equal(t, common.StatusValid, stored.Status)
			want := common.StatusValid
			if siblingErr != nil {
				want = common.StatusInvalid
			}
			assert.Equal(t, want, stored.Challenges[1].Status, "the sibling has its own result")
		})
	}
}

// A sibling that read the authorization before the endorse-01 answer claimed
// its nonce does not write what it read.
func TestChallenge_StaleSiblingClaimKeepsTheNonceSpent(t *testing.T) {
	setup := newEndorseEvidenceSetup(t, true)
	verified := setup.countVerifications(t)
	resp, _ := setup.endorseChallengeSetup.post(t, beginPayload())
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	endorse := setup.request(t, setup.device.evidence(t, setup.nonce, setup.identifier))
	again := setup.request(t, setup.device.evidence(t, setup.nonce, setup.identifier))
	sibling := setup.addSibling(t, func() error { return nil })
	watched := setup.watch(t)
	watched.read = func() {
		watched.read = nil
		setup.service.ChallengeHandler(httptest.NewRecorder(), endorse)
	}

	resp = httptest.NewRecorder()
	setup.service.ChallengeHandler(resp, sibling)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	setup.service.ChallengeHandler(httptest.NewRecorder(), again)

	stored := setup.storedAuthorization(t)
	assert.EqualValues(t, 1, verified.Load(), "one nonce, one verification")
	assert.Equal(t, common.StatusValid, stored.Challenges[0].Status)
	assert.Empty(t, stored.Challenges[0].Nonce)
	assert.Equal(t, common.StatusValid, stored.Challenges[1].Status)
}

//go:build codec_json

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

package handlers

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// #2875: endorse-01 runs EK credential activation before it validates. The
// CA here stands in for pkg/ca's activation store, whose own tests cover the
// token's binding to the EK and the tenant and its single use.

const (
	testActivationChallengeID = "ek-activation-1"
	testActivationSecret      = "the-activated-secret"
)

var errTestActivationRefused = errors.New("activation refused")

// activatingCA answers BeginEKActivation with a fixed challenge and mints a
// token only for the secret it expects, from the tenant that began.
type activatingCA struct {
	*MockCA
	mu            sync.Mutex
	began         int
	ekPub         crypto.PublicKey
	activationKey []byte
	tenant        string
	completed     bool
	lapsed        error // what a completion is refused with, when set
}

func newActivatingCA() *activatingCA { return &activatingCA{MockCA: &MockCA{}} }

func (a *activatingCA) BeginEKActivation(_ context.Context, tenantID string, ekPub crypto.PublicKey, activationKey []byte) (*ca.EKActivationChallenge, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.began++
	a.ekPub, a.activationKey, a.tenant = ekPub, activationKey, tenantID
	return &ca.EKActivationChallenge{
		ChallengeID:     testActivationChallengeID,
		CredentialBlob:  []byte("credential-blob"),
		EncryptedSecret: []byte("encrypted-secret"),
		ExpiresAt:       time.Now().Add(time.Minute),
	}, nil
}

func (a *activatingCA) CompleteEKActivation(_ context.Context, challengeID string, secret []byte, tenantID string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lapsed != nil {
		return "", a.lapsed
	}
	if a.completed {
		// The CA's answer for an activation already consumed.
		return "", ca.ErrTCGEnrollmentNotFound
	}
	if a.began == 0 || challengeID != testActivationChallengeID ||
		string(secret) != testActivationSecret || tenantID != a.tenant {
		return "", errTestActivationRefused
	}
	a.completed = true
	return "token-for-" + challengeID, nil
}

func beginPayload() map[string]interface{} {
	return map[string]interface{}{"activationKey": base64.RawURLEncoding.EncodeToString([]byte("activation-key-public"))}
}

func completePayload(secret string) map[string]interface{} {
	return map[string]interface{}{
		"challengeId": testActivationChallengeID,
		"secret":      base64.RawURLEncoding.EncodeToString([]byte(secret)),
	}
}

// post answers the setup's endorse-01 challenge with payload.
func (e *endorseChallengeSetup) post(t *testing.T, payload map[string]interface{}) (*httptest.ResponseRecorder, entities.ACMEChallenge) {
	t.Helper()
	url := fmt.Sprintf("%s/acme/challenge/%d", e.service.baseRESTURI, e.authz.Challenges[0].ID)
	req := createJWSRequest(t, e.service, e.key, url, payload, true, e.account.ID)
	resp := httptest.NewRecorder()
	e.service.ChallengeHandler(resp, req)

	authzDAO, err := e.service.storageFactory.AuthorizationDAO(e.account.ID)
	require.NoError(t, err)
	stored, err := authzDAO.Get(context.Background(), e.authz.ID)
	require.NoError(t, err)
	return resp, stored.Challenges[0]
}

// The begin step answers with the TPM2_MakeCredential challenge built for the
// EK the binding authorizes, and leaves the challenge pending.
func TestChallengeHandler_Endorse01_BeginReturnsTheCredentialChallenge(t *testing.T) {
	setup := newEndorseChallengeSetup(t, hashOf)
	caHandle := setup.service.ca.(*activatingCA)

	resp, challenge := setup.post(t, beginPayload())

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, common.StatusPending, challenge.Status, "the begin step validates nothing")
	var body struct {
		Status       string                     `json:"status"`
		EKActivation endorseActivationChallenge `json:"ekActivation"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	assert.Equal(t, common.StatusPending, body.Status)
	assert.Equal(t, testActivationChallengeID, body.EKActivation.ChallengeID)
	assert.Equal(t, base64.RawURLEncoding.EncodeToString([]byte("credential-blob")), body.EKActivation.CredentialBlob)
	assert.Equal(t, base64.RawURLEncoding.EncodeToString([]byte("encrypted-secret")), body.EKActivation.EncryptedSecret)
	assert.NotEmpty(t, body.EKActivation.Expires)

	ekDER, err := base64.RawURLEncoding.DecodeString(setup.identifier)
	require.NoError(t, err)
	ekPub, err := x509.ParsePKIXPublicKey(ekDER)
	require.NoError(t, err)
	assert.Equal(t, ekPub, caHandle.ekPub, "the challenge is built against the bound EK")
	assert.Equal(t, []byte("activation-key-public"), caHandle.activationKey)
}

// The complete step validates the challenge and records the CA's token for
// finalization to spend.
func TestChallengeHandler_Endorse01_CompleteRecordsTheActivationToken(t *testing.T) {
	setup := newEndorseChallengeSetup(t, hashOf)

	resp, challenge := setup.run(t)

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, common.StatusValid, challenge.Status)
	require.NotNil(t, challenge.DeviceAttestation)
	assert.Equal(t, "token-for-"+testActivationChallengeID, challenge.DeviceAttestation.EKActivation)
}

// No endorse-01 challenge validates without a completed activation: not with
// an empty answer, not with a wrong secret, not with an answer that never
// began, and not with begin and complete fields mixed.
func TestChallengeHandler_Endorse01_RefusedWithoutActivation(t *testing.T) {
	tests := map[string]struct {
		begin   bool
		payload map[string]interface{}
	}{
		"empty answer":             {begin: true, payload: map[string]interface{}{}},
		"wrong secret":             {begin: true, payload: completePayload("another-secret")},
		"secret without beginning": {begin: false, payload: completePayload(testActivationSecret)},
		"begin and complete mixed": {begin: true, payload: map[string]interface{}{
			"activationKey": "AA", "challengeId": testActivationChallengeID, "secret": "AA",
		}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			setup := newEndorseChallengeSetup(t, hashOf)
			if tt.begin {
				resp, _ := setup.post(t, beginPayload())
				require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
			}

			_, challenge := setup.post(t, tt.payload)

			assert.NotEqual(t, common.StatusValid, challenge.Status)
			if challenge.DeviceAttestation != nil {
				assert.Empty(t, challenge.DeviceAttestation.EKActivation)
			}
		})
	}
}

// A completed activation is single use: answering a second time is refused by
// the CA, and the challenge is already valid, so nothing more is minted.
func TestChallengeHandler_Endorse01_SecondCompletionMintsNothing(t *testing.T) {
	setup := newEndorseChallengeSetup(t, hashOf)
	_, first := setup.run(t)
	require.Equal(t, common.StatusValid, first.Status)

	_, again := setup.post(t, completePayload(testActivationSecret))

	assert.Equal(t, common.StatusValid, again.Status)
	assert.Equal(t, first.DeviceAttestation.EKActivation, again.DeviceAttestation.EKActivation)
}

// The verifier refuses a CA that mints no token: an empty token would reach
// the CA's issuance as "no activation".
func TestNewEndorseVerifier_RefusesAnEmptyToken(t *testing.T) {
	attested, err := NewEndorseVerifier().VerifyAttested(nil, &MockCA{}, common.AttestationChallenge{
		IdentifierType: common.AuthzTypePermanentIdentifier, AuthorizedIdentity: "the-eab-identity",
		Payload:        mustJSON(t, completePayload(testActivationSecret)),
		EKActivationID: testActivationChallengeID,
	})
	assert.ErrorIs(t, err, ErrEndorseActivationRequired)
	assert.Nil(t, attested)
}

// A CA without EK activation cannot validate endorse-01.
func TestNewEndorseVerifier_RefusesACAWithoutActivation(t *testing.T) {
	attested, err := NewEndorseVerifier().VerifyAttested(nil, nil, common.AttestationChallenge{
		IdentifierType: common.AuthzTypePermanentIdentifier, AuthorizedIdentity: "the-eab-identity",
		Payload:        mustJSON(t, completePayload(testActivationSecret)),
		EKActivationID: testActivationChallengeID,
	})
	assert.ErrorIs(t, err, ErrEndorseActivationUnsupported)
	assert.Nil(t, attested)
}

// Finalize hands the CA the token the validated endorse-01 challenge
// recorded, and nothing when none is recorded (the CA then refuses).
func TestOrderFinalize_Endorse01_SpendsTheRecordedActivationToken(t *testing.T) {
	t.Run("the recorded token", func(t *testing.T) {
		f := newEndorse01Fixture(t)
		f.authz.Challenges[0].DeviceAttestation = &entities.DeviceAttestation{
			Format: common.ChallengeTypeEndorse01, EKActivation: "the-recorded-token",
		}
		authzDAO, err := f.service.storageFactory.AuthorizationDAO(f.account.ID)
		require.NoError(t, err)
		require.NoError(t, authzDAO.Save(context.Background(), f.authz))

		resp := f.finalize(t, createEndorse01CSR(t, &x509.CertificateRequest{}, endorse01CSRKey(t)))

		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		assert.Equal(t, "the-recorded-token", f.mockCA.lastEKActivation)
	})

	t.Run("no recorded token", func(t *testing.T) {
		f := newEndorse01Fixture(t)

		resp := f.finalize(t, createEndorse01CSR(t, &x509.CertificateRequest{}, endorse01CSRKey(t)))

		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		assert.Empty(t, f.mockCA.lastEKActivation)
	})
}

func mustJSON(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

// racingCA holds its first completion, the one of the answer that claimed the
// challenge, until release closes. A second completion would succeed at once.
type racingCA struct {
	*activatingCA
	calls   int
	entered chan struct{}
	release chan struct{}
}

func (r *racingCA) CompleteEKActivation(ctx context.Context, challengeID string, secret []byte, tenantID string) (string, error) {
	r.mu.Lock()
	r.calls++
	first := r.calls == 1
	r.mu.Unlock()
	if first {
		close(r.entered)
		<-r.release
	}
	return r.activatingCA.CompleteEKActivation(ctx, challengeID, secret, tenantID)
}

// Finding 1 of the #3613 review: a completion naming an activation that
// was not started on this ACME challenge is refused before the CA consumes
// anything, and the challenge stays pending.
func TestChallengeHandler_Endorse01_CompletionBoundToItsChallenge(t *testing.T) {
	setup := newEndorseChallengeSetup(t, hashOf)
	resp, began := setup.post(t, beginPayload())
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.Equal(t, testActivationChallengeID, began.EKActivationID)

	// Another challenge in the tenant started testActivationChallengeID;
	// this one is bound to its own activation.
	authzDAO, err := setup.service.storageFactory.AuthorizationDAO(setup.account.ID)
	require.NoError(t, err)
	stored, err := authzDAO.Get(context.Background(), setup.authz.ID)
	require.NoError(t, err)
	stored.Challenges[0].EKActivationID = "this-challenges-own-activation"
	require.NoError(t, authzDAO.Save(context.Background(), stored))

	resp, challenge := setup.post(t, completePayload(testActivationSecret))

	assert.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
	assert.Equal(t, common.StatusPending, challenge.Status)
	assert.Nil(t, challenge.DeviceAttestation)
	assert.False(t, setup.service.ca.(*activatingCA).completed, "the other challenge's activation is not consumed")

	// The verifier refuses the crossing too.
	_, err = completeEndorseActivation(newActivatingCA(), common.AttestationChallenge{
		Payload:        mustJSON(t, completePayload(testActivationSecret)),
		EKActivationID: "this-challenges-own-activation",
	})
	assert.ErrorIs(t, err, ErrEndorseActivationNotBound)
}

// Finding 5 of the #3613 review (retries): a second begin step on a
// challenge whose activation is live starts no second CA activation.
func TestChallengeHandler_Endorse01_OneLiveActivationPerChallenge(t *testing.T) {
	setup := newEndorseChallengeSetup(t, hashOf)
	resp, _ := setup.post(t, beginPayload())
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	resp, challenge := setup.post(t, beginPayload())

	assert.Equal(t, http.StatusBadRequest, resp.Code)
	assert.Equal(t, common.StatusPending, challenge.Status)
	assert.Equal(t, 1, setup.service.ca.(*activatingCA).began)
}

// Finding 2 of the #3613 review: a completion that comes while another holds
// the challenge writes nothing, so it cannot overwrite the winner's valid
// authorization and ready order.
func TestChallengeHandler_Endorse01_ConcurrentCompletionKeepsTheWinner(t *testing.T) {
	setup := newEndorseChallengeSetup(t, hashOf)
	racing := &racingCA{activatingCA: setup.service.ca.(*activatingCA), entered: make(chan struct{}), release: make(chan struct{})}
	setup.service.ca = racing
	resp, _ := setup.post(t, beginPayload())
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	winner := make(chan *httptest.ResponseRecorder)
	url := fmt.Sprintf("%s/acme/challenge/%d", setup.service.baseRESTURI, setup.authz.Challenges[0].ID)
	req := createJWSRequest(t, setup.service, setup.key, url, completePayload(testActivationSecret), true, setup.account.ID)
	go func() {
		rec := httptest.NewRecorder()
		setup.service.ChallengeHandler(rec, req)
		winner <- rec
	}()
	<-racing.entered

	lost, held := setup.post(t, completePayload(testActivationSecret))
	assert.Equal(t, http.StatusOK, lost.Code, lost.Body.String())
	assert.Equal(t, common.StatusProcessing, held.Status, "the second completion decides nothing")

	close(racing.release)
	won := <-winner
	require.Equal(t, http.StatusOK, won.Code, won.Body.String())
	assert.Equal(t, 1, racing.calls, "only the claiming completion reaches the CA")

	_, final := setup.post(t, nil)
	assert.Equal(t, common.StatusValid, final.Status)
	orderDAO, err := setup.service.storageFactory.OrderDAO(setup.account.ID)
	require.NoError(t, err)
	order, err := orderDAO.Get(context.Background(), setup.authz.OrderID)
	require.NoError(t, err)
	assert.Equal(t, common.StatusReady, order.Status)
}

// Finding 3 of the #3613 review: a POST-as-GET (zero-length payload) between
// the two steps reads the challenge and leaves the activation in progress.
func TestChallengeHandler_Endorse01_PostAsGetKeepsTheActivation(t *testing.T) {
	setup := newEndorseChallengeSetup(t, hashOf)
	resp, _ := setup.post(t, beginPayload())
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	url := fmt.Sprintf("%s/acme/challenge/%d", setup.service.baseRESTURI, setup.authz.Challenges[0].ID)
	rec := httptest.NewRecorder()
	setup.service.ChallengeHandler(rec, createJWSRequest(t, setup.service, setup.key, url, nil, true, setup.account.ID))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"status":"pending"`)

	resp, challenge := setup.post(t, completePayload(testActivationSecret))
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, common.StatusValid, challenge.Status)

	// A JSON {} answer is still refused.
	refused := newEndorseChallengeSetup(t, hashOf)
	_, challenge = refused.post(t, map[string]interface{}{})
	assert.Equal(t, common.StatusInvalid, challenge.Status)
}

// Finding 6 of the #3613 review: authorization reads (GET and POST-as-GET)
// never carry the CA activation token or the activation binding.
func TestAuthorization_Endorse01_ResponsesOmitTheActivationToken(t *testing.T) {
	setup := newEndorseChallengeSetup(t, hashOf)
	resp, challenge := setup.run(t)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.NotEmpty(t, challenge.DeviceAttestation.EKActivation)

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/", nil)
		if method == http.MethodGet {
			setup.service.authorizationGetHandler(rec, req, setup.account.ID, setup.authz.ID)
		} else {
			setup.service.authorizationPostHandler(rec, req, setup.account.ID, setup.authz.ID)
		}
		require.Equal(t, http.StatusOK, rec.Code, method)
		body := rec.Body.String()
		assert.NotContains(t, body, challenge.DeviceAttestation.EKActivation, method)
		assert.NotContains(t, body, "ek_activation", method)
		assert.NotContains(t, body, "device_attestation", method)
	}
}

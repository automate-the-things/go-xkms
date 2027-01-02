//go:build codec_json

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

package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
)

// TestNewAccount_SingleUseBindingBindsOneAccount: concurrent new-account
// requests that carry the same single-use binding persist one account.
func TestNewAccount_SingleUseBindingBindsOneAccount(t *testing.T) {
	f := newTenantScopeFixture(t)
	service := f.service

	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	expiresAt := time.Now().Add(24 * time.Hour)
	kid := entities.TenantBindingKeyID("tenant-claim", "claim-kid")
	require.NoError(t, f.tenantEABDAO(t, "tenant-claim").Save(context.Background(), &entities.ExternalAccountBinding{
		ID:                kid,
		MACKey:            base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm:      "HS256",
		ExternalAccountID: "ext-claim",
		Status:            entities.EABStatusActive,
		TenantID:          "tenant-claim",
		CreatedAt:         time.Now(),
		ExpiresAt:         &expiresAt,
	}))

	const n = 16
	url := service.baseRESTURI + "/acme/new-account"
	reqs := make([]*http.Request, n)
	for i := range reqs {
		key := generateTestKey(t)
		jwk := &jose.JSONWebKey{Key: key.PublicKey}
		reqs[i] = createJWSRequest(t, service, key, url, NewAccountRequest{
			TermsOfServiceAgreed:   true,
			ExternalAccountBinding: createCoverageEABJWS(t, macKey, kid, url, jwk),
		}, false, 0)
	}

	codes := make([]int, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range reqs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			resp := httptest.NewRecorder()
			service.NewAccountHandler(resp, reqs[i])
			codes[i] = resp.Code
		}(i)
	}
	close(start)
	wg.Wait()

	created := 0
	for _, c := range codes {
		if c == http.StatusCreated {
			created++
		}
	}
	require.Equal(t, 1, created, "a single-use binding authorized %d accounts (codes %v)", created, codes)
}

// claimRendezvousFactory is one server's view of a store it shares: its
// second read of a binding, the one its claim compares against, returns only
// once every server has made its own, so all of them hold the binding as
// active when they write.
type claimRendezvousFactory struct {
	storage.Factory
	reads   atomic.Int32
	claimed *sync.WaitGroup
}

func (f *claimRendezvousFactory) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	dao, err := f.Factory.ExternalAccountBindingDAO()
	if err != nil {
		return nil, err
	}
	return &claimRendezvousDAO{GenericDAO: dao, f: f}, nil
}

type claimRendezvousDAO struct {
	qrdbsdk.GenericDAO[*entities.ExternalAccountBinding]
	f *claimRendezvousFactory
}

func (d *claimRendezvousDAO) Get(ctx context.Context, id uint64) (*entities.ExternalAccountBinding, error) {
	binding, err := d.GenericDAO.Get(ctx, id)
	if d.f.reads.Add(1) == 2 {
		d.f.claimed.Done()
		d.f.claimed.Wait()
	}
	return binding, err
}

func (d *claimRendezvousDAO) OpenMACKey(ctx context.Context, binding *entities.ExternalAccountBinding) (string, error) {
	return d.GenericDAO.(storage.BindingKeyOpener).OpenMACKey(ctx, binding)
}

// TestNewAccount_TwoServersOneStoreCreateOneAccount: two servers on one store
// each take a new-account request of another key with the same binding, and
// both read the binding as active before either claims it. Exactly one
// account is created, the binding names it, and the other key is refused
// afterwards as well.
func TestNewAccount_TwoServersOneStoreCreateOneAccount(t *testing.T) {
	ctx := context.Background()
	shared := setupTestStorage(t)
	const kid = "two-servers-kid"
	saveActiveBinding(t, shared, kid)
	macKey := []byte("0123456789abcdef0123456789abcdef")

	const n = 2
	var claimed sync.WaitGroup
	claimed.Add(n)
	services := make([]*RestService, n)
	keys := make([]*TestKey, n)
	request := func(i int) *http.Request {
		url := services[i].baseRESTURI + "/acme/new-account"
		return createJWSRequest(t, services[i], keys[i], url, NewAccountRequest{
			TermsOfServiceAgreed: true,
			ExternalAccountBinding: createCoverageEABJWS(t, macKey, kid, url,
				&jose.JSONWebKey{Key: keys[i].PublicKey}),
		}, false, 0)
	}
	reqs := make([]*http.Request, n)
	for i := range services {
		service, _, cleanup := setupTestService(t)
		t.Cleanup(cleanup)
		service.storageFactory = &claimRendezvousFactory{Factory: shared, claimed: &claimed}
		service.externalAccountRequired = true
		services[i], keys[i] = service, generateTestKey(t)
		reqs[i] = request(i)
	}

	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range services {
		wg.Go(func() {
			resp := httptest.NewRecorder()
			services[i].NewAccountHandler(resp, reqs[i])
			codes[i] = resp.Code
		})
	}
	wg.Wait()

	winner := slices.Index(codes, http.StatusCreated)
	require.NotEqual(t, -1, winner, "one server creates its account (codes %v)", codes)
	loser := 1 - winner
	require.NotEqual(t, http.StatusCreated, codes[loser], "the other server refuses its own")

	accounts, err := shared.AccountDAO()
	require.NoError(t, err)
	count, err := accounts.Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, count, "the store holds one account")
	winnerID, err := AccountIDFromPublicKey(keys[winner].PublicKey)
	require.NoError(t, err)
	require.Equal(t, winnerID, storedBinding(t, shared, kid).AccountID)

	resp := httptest.NewRecorder()
	services[loser].NewAccountHandler(resp, request(loser))
	require.NotEqual(t, http.StatusCreated, resp.Code, "a used binding admits no second account")
}

// TestNewAccount_BindingWithoutEncryptedKeyRefused: a record that holds no
// encrypted MAC key (one written before keys were encrypted) admits nobody,
// not even a request whose MAC is computed under the empty key.
func TestNewAccount_BindingWithoutEncryptedKeyRefused(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	t.Cleanup(cleanup)
	service.storageFactory = setupTestStorage(t)
	service.externalAccountRequired = true
	dao, err := service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)
	require.NoError(t, dao.Save(context.Background(), &entities.ExternalAccountBinding{
		ID: "keyless", MACAlgorithm: "HS256", Status: entities.EABStatusActive,
	}))

	key := generateTestKey(t)
	url := service.baseRESTURI + "/acme/new-account"
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, createJWSRequest(t, service, key, url, NewAccountRequest{
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: createCoverageEABJWS(t, nil, "keyless", url, &jose.JSONWebKey{Key: key.PublicKey}),
	}, false, 0))
	require.Equal(t, http.StatusInternalServerError, resp.Code, resp.Body.String())
	problem := parseErrorResponse(t, resp)
	require.Equal(t, serverInternalType, problem.Type)
	require.Equal(t, "External account binding could not be checked", problem.Detail)
	require.Equal(t, entities.EABStatusActive, storedBinding(t, service.storageFactory, "keyless").Status)
}

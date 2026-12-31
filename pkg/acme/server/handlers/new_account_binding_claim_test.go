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
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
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

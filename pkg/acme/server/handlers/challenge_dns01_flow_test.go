//go:build codec_json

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

package handlers

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dns01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// recordingTXTResolver is the DNS a dns-01 flow test controls: it answers
// TXT lookups for the exact names in records and records every name asked.
type recordingTXTResolver struct {
	records map[string][]string
	queried []string
}

func (r *recordingTXTResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	r.queried = append(r.queried, name)
	if txt, ok := r.records[name]; ok {
		return txt, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// dns01TXTValue is the TXT value RFC 8555 Section 8.4 asks a client to
// publish for token, computed here from the account's JWK rather than by
// the server's own helper.
func dns01TXTValue(t *testing.T, key *TestKey, token string) string {
	t.Helper()
	thumbprint, err := key.JWK.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte(token + "." + base64.RawURLEncoding.EncodeToString(thumbprint)))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// runDNS01Flow creates an order for publisherTestName through newOrder,
// publishes the TXT record publish returns for the dns-01 challenge newOrder
// created, posts that challenge's URL to ChallengeHandler and returns the
// stored order, authorization and challenge with the resolver's queries.
// The server's dns-01 verifier is dns01.VerifyRecord against resolver.
func runDNS01Flow(t *testing.T, publish func(token, value string) map[string][]string) (
	*entities.ACMEOrder, *entities.ACMEAuthorization, entities.ACMEChallenge, []string, *httptest.ResponseRecorder,
) {
	t.Helper()
	service := setupPublisherService(t)
	resolver := &recordingTXTResolver{}
	service.challengeMap[common.ChallengeTypeDNS01] = func(_ *net.Resolver, _ common.CertificateAuthority, domain, port, token, keyAuth string) error {
		return dns01.VerifyRecord(resolver, domain, port, token, keyAuth)
	}
	key, account := svidAccount(t, service, "")

	resp := postNewOrder(t, service, key, account, NewOrderRequest{
		Identifiers: []entities.ACMEIdentifier{dnsIdentifier(publisherTestName)},
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	orderID := orderIDFromLocation(t, resp)

	_, authzs := orderAuthzs(t, service, account.ID, orderID)
	require.Len(t, authzs, 1)
	var offered *entities.ACMEChallenge
	for i := range authzs[0].Challenges {
		if authzs[0].Challenges[i].Type == common.ChallengeTypeDNS01 {
			offered = &authzs[0].Challenges[i]
		}
	}
	require.NotNil(t, offered, "newOrder offers dns-01 for a dns name")
	require.NotEmpty(t, offered.URL)
	require.NotEmpty(t, offered.Token)
	resolver.records = publish(offered.Token, dns01TXTValue(t, key, offered.Token))

	req := createJWSRequest(t, service, key, offered.URL, map[string]interface{}{}, true, account.ID)
	resp = httptest.NewRecorder()
	service.ChallengeHandler(resp, req)

	order, authzs := orderAuthzs(t, service, account.ID, orderID)
	require.Len(t, authzs, 1)
	for _, challenge := range authzs[0].Challenges {
		if challenge.ID == offered.ID {
			return order, authzs[0], challenge, resolver.queried, resp
		}
	}
	t.Fatalf("challenge %d is no longer on its authorization", offered.ID)
	return nil, nil, entities.ACMEChallenge{}, nil, nil
}

const dns01RecordName = "_acme-challenge." + publisherTestName + "."

// TestChallengeHandler_DNS01_ValidatesThroughNewOrderChallenge: the dns-01
// challenge newOrder returns, answered by a TXT record at the absolute
// _acme-challenge name, validates the challenge, its authorization and the
// order (review finding 2 of go-xkms#3629).
func TestChallengeHandler_DNS01_ValidatesThroughNewOrderChallenge(t *testing.T) {
	order, authz, challenge, queried, resp := runDNS01Flow(t, func(_, value string) map[string][]string {
		return map[string][]string{dns01RecordName: {value}}
	})

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, []string{dns01RecordName}, queried, "the server asks for the absolute name only")
	assert.Equal(t, common.StatusValid, challenge.Status)
	assert.NotEmpty(t, challenge.Validated)
	assert.Equal(t, common.StatusValid, authz.Status)
	assert.Equal(t, common.StatusReady, order.Status)
}

// TestChallengeHandler_DNS01_Refusals: a wrong TXT value, or the right one
// only under a resolver search domain, fails the challenge, its
// authorization and the order.
func TestChallengeHandler_DNS01_Refusals(t *testing.T) {
	tests := map[string]func(token, value string) map[string][]string{
		"another value": func(_, _ string) map[string][]string {
			return map[string][]string{dns01RecordName: {"not-the-key-authorization-digest"}}
		},
		"only under a search domain": func(_, value string) map[string][]string {
			return map[string][]string{"_acme-challenge." + publisherTestName + ".corp.example.": {value}}
		},
		"no record": func(_, _ string) map[string][]string { return nil },
	}
	for name, publish := range tests {
		t.Run(name, func(t *testing.T) {
			order, authz, challenge, queried, _ := runDNS01Flow(t, publish)

			assert.Equal(t, []string{dns01RecordName}, queried)
			assert.Equal(t, common.StatusInvalid, challenge.Status)
			assert.Empty(t, challenge.Validated)
			assert.Equal(t, common.StatusInvalid, authz.Status)
			assert.Equal(t, common.StatusInvalid, order.Status)
		})
	}
}

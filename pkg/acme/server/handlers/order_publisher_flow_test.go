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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/linter"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

const publisherTestName = "pkg.example.com"

// setupPublisherService returns a service backed by a real global CA.
func setupPublisherService(t *testing.T) *RestService {
	t.Helper()
	service, _, cleanup := setupTestService(t)
	t.Cleanup(cleanup)
	setCAWithLint(t, service, newSVIDRootCA(t), linter.PrivatePKIConfig())
	// Both http-01 and dns-01 can be offered for a dns name, so a publisher
	// order's dns-01-only offer is the order's own doing.
	pass := func(*net.Resolver, common.CertificateAuthority, string, string, string, string) error { return nil }
	service.challengeMap[common.ChallengeTypeHTTP01] = pass
	service.challengeMap[common.ChallengeTypeDNS01] = pass
	return service
}

func publisherOrderRequest(identifiers ...entities.ACMEIdentifier) NewOrderRequest {
	return NewOrderRequest{Profile: ca.ProfileNamePublisher, Identifiers: identifiers}
}

// orderAuthzs reads back the authorizations of order orderID.
func orderAuthzs(t *testing.T, service *RestService, accountID, orderID uint64) (*entities.ACMEOrder, []*entities.ACMEAuthorization) {
	t.Helper()
	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(accountID)
	require.NoError(t, err)
	order, err := orderDAO.Get(ctx, orderID)
	require.NoError(t, err)
	authzDAO, err := service.storageFactory.AuthorizationDAO(accountID)
	require.NoError(t, err)
	authzs := make([]*entities.ACMEAuthorization, 0, len(order.Authorizations))
	for _, url := range order.Authorizations {
		id, err := strconv.ParseUint(url[strings.LastIndex(url, "/")+1:], 10, 64)
		require.NoError(t, err)
		authz, err := authzDAO.Get(ctx, id)
		require.NoError(t, err)
		authzs = append(authzs, authz)
	}
	return order, authzs
}

// validatePublisherOrder marks the order's authorizations valid, each by a
// challenge of challengeType it is given, and the order ready, as a
// completed validation would.
func validatePublisherOrder(t *testing.T, service *RestService, accountID, orderID uint64, challengeType string) {
	t.Helper()
	ctx := context.Background()
	order, authzs := orderAuthzs(t, service, accountID, orderID)
	authzDAO, err := service.storageFactory.AuthorizationDAO(accountID)
	require.NoError(t, err)
	for _, authz := range authzs {
		authz.Status = common.StatusValid
		authz.Challenges = append(authz.Challenges, entities.ACMEChallenge{
			ID:     authz.ID + 1,
			Type:   challengeType,
			Status: common.StatusValid,
		})
		require.NoError(t, authzDAO.Save(ctx, authz))
	}
	order.Status = common.StatusReady
	orderDAO, err := service.storageFactory.OrderDAO(accountID)
	require.NoError(t, err)
	require.NoError(t, orderDAO.Save(ctx, order))
}

func TestDirectoryHandler_ListsPublisherProfile(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	resp := httptest.NewRecorder()
	service.DirectoryHandler(resp, httptest.NewRequest(http.MethodGet, "/acme/directory", nil))

	require.Equal(t, http.StatusOK, resp.Code)
	var directory common.Directory
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&directory))
	assert.Contains(t, directory.Meta.Profiles, ca.ProfileNamePublisher)
}

func TestPublisherOrder_OffersOnlyDNS01(t *testing.T) {
	service := setupPublisherService(t)
	key, account := svidAccount(t, service, "")

	resp := postNewOrder(t, service, key, account, publisherOrderRequest(dnsIdentifier(publisherTestName)))
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	order, authzs := orderAuthzs(t, service, account.ID, orderIDFromLocation(t, resp))
	assert.Equal(t, ca.ProfileNamePublisher, order.Profile)
	assert.Equal(t, common.StatusPending, order.Status)
	require.Len(t, authzs, 1)
	require.NotEmpty(t, authzs[0].Challenges)
	for _, challenge := range authzs[0].Challenges {
		assert.Equal(t, common.ChallengeTypeDNS01, challenge.Type)
	}
}

func TestPublisherOrder_NewOrderRefusals(t *testing.T) {
	tests := []struct {
		name        string
		identifiers []entities.ACMEIdentifier
		errType     string
	}{
		{"no identifier", nil, "malformed"},
		{"two names", []entities.ACMEIdentifier{dnsIdentifier("a.example.com"), dnsIdentifier("b.example.com")}, "malformed"},
		{"an IP address", []entities.ACMEIdentifier{{Type: common.AuthzTypeIP, Value: "192.0.2.1"}}, "malformed"},
		{"a wildcard", []entities.ACMEIdentifier{dnsIdentifier("*.example.com")}, "rejectedIdentifier"},
		{"an upper-case name", []entities.ACMEIdentifier{dnsIdentifier("Pkg.example.com")}, "malformed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := setupPublisherService(t)
			key, account := svidAccount(t, service, "")

			resp := postNewOrder(t, service, key, account, publisherOrderRequest(tt.identifiers...))
			require.NotEqual(t, http.StatusCreated, resp.Code)
			assert.Contains(t, resp.Body.String(), tt.errType)
		})
	}
}

func TestPublisherOrder_IssuesAfterDNS01(t *testing.T) {
	service := setupPublisherService(t)
	key, account := svidAccount(t, service, "")

	resp := postNewOrder(t, service, key, account, publisherOrderRequest(dnsIdentifier(publisherTestName)))
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	orderID := orderIDFromLocation(t, resp)
	validatePublisherOrder(t, service, account.ID, orderID, common.ChallengeTypeDNS01)

	resp = postFinalize(t, service, key, account, orderID, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: publisherTestName},
		DNSNames: []string{publisherTestName},
	})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	order, _ := orderAuthzs(t, service, account.ID, orderID)
	require.Equal(t, common.StatusValid, order.Status)
	leaf := issuedLeaf(t, service, order)
	assert.Equal(t, publisherTestName, leaf.Subject.CommonName)
	assert.Equal(t, []string{publisherTestName}, leaf.DNSNames)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, leaf.ExtKeyUsage)
	assert.Equal(t, x509.KeyUsageDigitalSignature, leaf.KeyUsage)

	// The stored record expires with the 365-day leaf, not after 90 days.
	certDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)
	stored, err := certDAO.Get(context.Background(), (&entities.ACMECertificate{Serial: leaf.SerialNumber.Text(16)}).EntityID())
	require.NoError(t, err)
	assert.True(t, stored.ExpiresAt.Equal(leaf.NotAfter), "stored expiry %s, leaf NotAfter %s", stored.ExpiresAt, leaf.NotAfter)
}

func TestPublisherOrder_FinalizeRefusesWithoutDNS01(t *testing.T) {
	service := setupPublisherService(t)
	key, account := svidAccount(t, service, "")

	resp := postNewOrder(t, service, key, account, publisherOrderRequest(dnsIdentifier(publisherTestName)))
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	orderID := orderIDFromLocation(t, resp)
	validatePublisherOrder(t, service, account.ID, orderID, common.ChallengeTypeHTTP01)

	resp = postFinalize(t, service, key, account, orderID, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: publisherTestName},
		DNSNames: []string{publisherTestName},
	})
	require.Equal(t, http.StatusUnauthorized, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "unauthorized")

	order, _ := orderAuthzs(t, service, account.ID, orderID)
	assert.Empty(t, order.Certificate, "no certificate is issued for a name dns-01 did not prove")
}

func TestPublisherOrder_FinalizeRefusesOtherNames(t *testing.T) {
	tests := []struct {
		name     string
		template *x509.CertificateRequest
	}{
		{"another DNS name", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "other.example.com"}, DNSNames: []string{"other.example.com"}}},
		{"a second DNS name", &x509.CertificateRequest{Subject: pkix.Name{CommonName: publisherTestName}, DNSNames: []string{publisherTestName, "other.example.com"}}},
		{"a common name other than the DNS name", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "other.example.com"}, DNSNames: []string{publisherTestName}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := setupPublisherService(t)
			key, account := svidAccount(t, service, "")
			resp := postNewOrder(t, service, key, account, publisherOrderRequest(dnsIdentifier(publisherTestName)))
			require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
			orderID := orderIDFromLocation(t, resp)
			validatePublisherOrder(t, service, account.ID, orderID, common.ChallengeTypeDNS01)

			resp = postFinalize(t, service, key, account, orderID, tt.template)
			require.NotEqual(t, http.StatusOK, resp.Code, resp.Body.String())

			order, _ := orderAuthzs(t, service, account.ID, orderID)
			assert.Empty(t, order.Certificate)
		})
	}
}

// A CSR the publisher profile refuses, here the authorized common name with
// no subjectAltName, is a badCSR before the order moves: the order stays
// ready, so the client retries with a corrected CSR and no new DNS-01.
func TestPublisherOrder_FinalizeRefusesCorrectableCSRAndStaysReady(t *testing.T) {
	service := setupPublisherService(t)
	key, account := svidAccount(t, service, "")
	resp := postNewOrder(t, service, key, account, publisherOrderRequest(dnsIdentifier(publisherTestName)))
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	orderID := orderIDFromLocation(t, resp)
	validatePublisherOrder(t, service, account.ID, orderID, common.ChallengeTypeDNS01)

	resp = postFinalize(t, service, key, account, orderID, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: publisherTestName},
	})
	require.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "badCSR")

	order, _ := orderAuthzs(t, service, account.ID, orderID)
	assert.Equal(t, common.StatusReady, order.Status, "a correctable CSR must not invalidate the order")
	assert.Empty(t, order.Certificate)
}

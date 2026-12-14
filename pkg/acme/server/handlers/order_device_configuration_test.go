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
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

const deviceConfigMAC = "02:00:5e:10:00:01"

var deviceConfigTemplate = []byte(`{"hostname":"edge-01"}`)

// newDeviceConfigStore builds a device configuration store over an
// in-memory go-qrdb DAO factory.
func newDeviceConfigStore(t *testing.T) *deviceconfig.Store {
	t.Helper()
	kv, err := kvadapter.New(storage.NewMemory())
	require.NoError(t, err)
	daos := qrdbsdk.NewDAOFactoryWithConfig(&qrdbsdk.DAOFactoryConfig{
		KVStoreProvider: func(uint64) qrdbsdk.KVStore { return kv },
	})
	store, err := deviceconfig.NewStore(daos)
	require.NoError(t, err)
	return store
}

// ekPublicKeyDER returns the PKIX DER of the public key of the EK
// certificate ekDER.
func ekPublicKeyDER(t *testing.T, ekDER []byte) []byte {
	t.Helper()
	ek, err := x509.ParseCertificate(ekDER)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(ek.PublicKey)
	require.NoError(t, err)
	return der
}

// withDeviceConfiguration gives the setup's service a store holding cfg.
func (e *enrollFinalizeSetup) withDeviceConfiguration(t *testing.T, cfg *deviceconfig.DeviceConfiguration) {
	t.Helper()
	store := newDeviceConfigStore(t)
	require.NoError(t, store.Put(context.Background(), cfg))
	e.service.deviceConfigurations = store
}

// downloadConfiguration POSTs {"mac": mac} to the order's
// device-configuration resource, signed by key for accountID.
func (e *enrollFinalizeSetup) downloadConfiguration(t *testing.T, mac string) *httptest.ResponseRecorder {
	t.Helper()
	return e.downloadConfigurationAs(t, e.accountKey, e.account.ID, mac)
}

func (e *enrollFinalizeSetup) downloadConfigurationAs(t *testing.T, key *TestKey, accountID uint64, mac string) *httptest.ResponseRecorder {
	t.Helper()
	payload := OrderDeviceConfigurationRequest{MAC: mac}
	url := fmt.Sprintf("%s/acme/orders/%d/device-configuration", e.service.baseRESTURI, e.order.ID)
	req := createJWSRequest(t, e.service, key, url, payload, true, accountID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", e.order.ID)})
	resp := httptest.NewRecorder()
	e.service.OrderDeviceConfigurationHandler(resp, req)
	return resp
}

func (e *enrollFinalizeSetup) deviceConfiguration(t *testing.T) *deviceconfig.DeviceConfiguration {
	t.Helper()
	return &deviceconfig.DeviceConfiguration{
		TenantID:    issuanceTenant(e.account),
		MAC:         deviceConfigMAC,
		EKPublicKey: ekPublicKeyDER(t, e.activatedEK),
		Template:    deviceConfigTemplate,
	}
}

func TestOrderDeviceConfiguration_EnrolledDeviceDownloadsItsConfiguration(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

	resp := setup.downloadConfiguration(t, deviceConfigMAC)

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, deviceConfigTemplate, resp.Body.Bytes())
}

func TestOrderDeviceConfiguration_NoMatchGetsNoTemplate(t *testing.T) {
	otherEK := selfSignedDER(t, "ek-other", big.NewInt(42), 365*24*time.Hour)

	tests := []struct {
		name   string
		mutate func(*enrollFinalizeSetup, *deviceconfig.DeviceConfiguration)
		mac    string
	}{
		{name: "different MAC", mac: "02:00:5e:10:00:02"},
		{name: "another tenant", mac: deviceConfigMAC, mutate: func(_ *enrollFinalizeSetup, cfg *deviceconfig.DeviceConfiguration) {
			cfg.TenantID = "another-tenant"
		}},
		{name: "another EK", mac: deviceConfigMAC, mutate: func(_ *enrollFinalizeSetup, cfg *deviceconfig.DeviceConfiguration) {
			cfg.EKPublicKey = ekPublicKeyDER(t, otherEK)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
			cfg := setup.deviceConfiguration(t)
			if tt.mutate != nil {
				tt.mutate(setup, cfg)
			}
			setup.withDeviceConfiguration(t, cfg)

			resp := setup.downloadConfiguration(t, tt.mac)

			assertNoDeviceConfiguration(t, resp)
		})
	}
}

// assertNoDeviceConfiguration checks resp is the no-configuration problem
// and carries no template.
func assertNoDeviceConfiguration(t *testing.T, resp *httptest.ResponseRecorder) {
	t.Helper()
	assert.NotEqual(t, http.StatusOK, resp.Code)
	assert.NotContains(t, resp.Body.String(), string(deviceConfigTemplate))
	assert.NotContains(t, resp.Body.String(), "edge-01")
}

func TestOrderDeviceConfiguration_NoConfigurationRoutesToEndorse01(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

	resp := setup.downloadConfiguration(t, "02:00:5e:10:00:02")

	body := resp.Body.String()
	assertNoDeviceConfiguration(t, resp)
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusNotFound)
	assert.Contains(t, body, common.ChallengeTypeEndorse01)

	mac, err := net.ParseMAC("02:00:5e:10:00:02")
	require.NoError(t, err)
	_, err = setup.service.orderDeviceConfiguration(context.Background(), setup.account, setup.order, mac)
	require.Error(t, err)
	assert.True(t, errors.Is(err, deviceconfig.ErrNoConfiguration), "got %v", err)
	var problem interface{ Problem() *entities.Error }
	require.True(t, errors.As(err, &problem), "got %T", err)
	assert.Equal(t, http.StatusNotFound, problem.Problem().Status)
}

func TestOrderDeviceConfiguration_NoStoreRoutesToEndorse01(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)

	resp := setup.downloadConfiguration(t, deviceConfigMAC)

	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusNotFound)
}

func TestOrderDeviceConfiguration_OnlyForEnroll01Orders(t *testing.T) {
	tests := []struct {
		name        string
		validatedBy string
	}{
		{name: "endorse-01 order", validatedBy: common.ChallengeTypeEndorse01},
		{name: "no validated attestation", validatedBy: common.ChallengeTypeHTTP01},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setup := newEnrollFinalizeSetup(t, tt.validatedBy, false)
			setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

			resp := setup.downloadConfiguration(t, deviceConfigMAC)

			assertNoDeviceConfiguration(t, resp)
			assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
		})
	}
}

func TestOrderDeviceConfiguration_AnotherAccountIsRefused(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))
	otherKey := generateTestKey(t)
	other := createTestAccount(t, setup.service, otherKey)

	resp := setup.downloadConfigurationAs(t, otherKey, other.ID, deviceConfigMAC)

	assertNoDeviceConfiguration(t, resp)
}

func TestOrderDeviceConfiguration_MalformedMACIsMalformed(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

	resp := setup.downloadConfiguration(t, "not-a-mac")

	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestOrderDeviceConfiguration_ReplayedNonceIsBadNonce(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

	url := fmt.Sprintf("%s/acme/orders/%d/device-configuration", setup.service.baseRESTURI, setup.order.ID)
	signed := createJWSRequest(t, setup.service, setup.accountKey, url,
		OrderDeviceConfigurationRequest{MAC: deviceConfigMAC}, true, setup.account.ID)
	body, err := io.ReadAll(signed.Body)
	require.NoError(t, err)

	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, url, bytes.NewReader(body))
		req.Header = signed.Header.Clone()
		req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", setup.order.ID)})
		resp := httptest.NewRecorder()
		setup.service.OrderDeviceConfigurationHandler(resp, req)
		return resp
	}

	first := send()
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())

	replayed := send()
	assertNoDeviceConfiguration(t, replayed)
	assertErrorType(t, replayed, common.ErrTypeBadNonce, http.StatusBadRequest)
}

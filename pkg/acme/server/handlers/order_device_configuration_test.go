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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	acmestorage "github.com/jeremyhahn/go-xkms/pkg/acme/storage"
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
	probe := setup.downloadConfiguration(t, deviceConfigMAC)
	require.Equal(t, http.StatusNoContent, probe.Code, probe.Body.String())
	finalized := setup.finalize(t, packTCGCSRWithAttestKey(t, enrollProdModel, enrollProdSerial, setup.activatedEK, setup.activatedIAK))
	require.Equal(t, http.StatusOK, finalized.Code, finalized.Body.String())

	resp := setup.downloadConfiguration(t, deviceConfigMAC)

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, deviceConfigTemplate, resp.Body.Bytes())
	assert.NotEmpty(t, resp.Header().Get("Replay-Nonce"), "RFC 8555 §6.5: a success carries a Replay-Nonce")
}

// setOrderStatus stores the setup's order with status.
func (e *enrollFinalizeSetup) setOrderStatus(t *testing.T, status string) {
	t.Helper()
	ctx := context.Background()
	orderDAO, err := e.service.storageFactory.OrderDAO(e.account.ID)
	require.NoError(t, err)
	stored, err := orderDAO.Get(ctx, e.order.ID)
	require.NoError(t, err)
	stored.Status = status
	require.NoError(t, orderDAO.Save(ctx, stored))
}

func (e *enrollFinalizeSetup) updateOrder(t *testing.T, mutate func(*entities.ACMEOrder)) {
	t.Helper()
	ctx := context.Background()
	orderDAO, err := e.service.storageFactory.OrderDAO(e.account.ID)
	require.NoError(t, err)
	stored, err := orderDAO.Get(ctx, e.order.ID)
	require.NoError(t, err)
	mutate(stored)
	require.NoError(t, orderDAO.Save(ctx, stored))
}

// A ready order has not been issued anything yet: it learns that a
// configuration exists (204, so the device finalizes enroll-01) and never
// receives the template.
func TestOrderDeviceConfiguration_ReadyOrderGetsNoTemplate(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

	resp := setup.downloadConfiguration(t, deviceConfigMAC)

	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())
	assert.Empty(t, resp.Body.Bytes())
	assert.NotEmpty(t, resp.Header().Get("Replay-Nonce"))
}

// An order that did not finalize successfully (refused by a pre-issuance
// hook, or not yet ready) never receives the template.
func TestOrderDeviceConfiguration_UnfinalizedOrderIsRefused(t *testing.T) {
	for _, status := range []string{common.StatusInvalid, common.StatusPending, common.StatusProcessing} {
		t.Run(status, func(t *testing.T) {
			setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
			setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))
			setup.setOrderStatus(t, status)

			resp := setup.downloadConfiguration(t, deviceConfigMAC)

			assertNoDeviceConfiguration(t, resp)
			assertErrorType(t, resp, common.ErrTypeOrderNotReady, common.OrderNotReady("").Status)
			assert.NotEmpty(t, resp.Header().Get("Replay-Nonce"))
		})
	}
}

// Evidence that cannot be read is a server error, never the
// no-configuration answer that sends a device to endorse-01.
func TestOrderDeviceConfiguration_UnreadableEvidenceIsAnError(t *testing.T) {
	t.Run("no activation record", func(t *testing.T) {
		setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, false)
		setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

		resp := setup.downloadConfiguration(t, deviceConfigMAC)

		assertNoDeviceConfiguration(t, resp)
		assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
	})
	t.Run("EK certificate does not parse", func(t *testing.T) {
		setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
		setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))
		mac, err := deviceconfig.ParseMAC(deviceConfigMAC)
		require.NoError(t, err)

		_, _, err = setup.service.resolveDeviceConfiguration(context.Background(), setup.account, setup.order,
			[]*entities.DeviceAttestation{{Format: "enroll-01", LeafDER: []byte("not a certificate")}}, mac)

		var evidence *ErrDeviceConfigurationEvidence
		require.ErrorAs(t, err, &evidence)
		assert.False(t, errors.Is(err, deviceconfig.ErrNoConfiguration))
		assert.Equal(t, http.StatusInternalServerError, evidence.Problem().Status)
	})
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

			// A ready order is probed, a finalized one downloads: neither
			// reports a match for another device.
			assertNoDeviceMatch(t, setup.downloadConfiguration(t, tt.mac))
			setup.setOrderStatus(t, common.StatusValid)
			assertNoDeviceMatch(t, setup.downloadConfiguration(t, tt.mac))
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

// assertNoDeviceMatch requires the typed no-configuration answer: a device
// that does not match is told so, never answered 204 (a ready order's match)
// or given a template.
func assertNoDeviceMatch(t *testing.T, resp *httptest.ResponseRecorder) {
	t.Helper()
	assertNoConfigurationProblem(t, resp)
	assertNoDeviceConfiguration(t, resp)
}

func TestOrderDeviceConfiguration_NoConfigurationRoutesToEndorse01(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

	resp := setup.downloadConfiguration(t, "02:00:5e:10:00:02")

	body := resp.Body.String()
	assertNoDeviceConfiguration(t, resp)
	assertNoConfigurationProblem(t, resp)
	assert.Contains(t, body, common.ChallengeTypeEndorse01)

	mac, err := net.ParseMAC("02:00:5e:10:00:02")
	require.NoError(t, err)
	_, _, err = setup.service.orderDeviceConfiguration(context.Background(), setup.account, setup.order, mac)
	require.Error(t, err)
	assert.True(t, errors.Is(err, deviceconfig.ErrNoConfiguration), "got %v", err)
	var problem interface{ Problem() *entities.Error }
	require.True(t, errors.As(err, &problem), "got %T", err)
	assert.Equal(t, http.StatusNotFound, problem.Problem().Status)
}

// assertNoConfigurationProblem checks resp is the no-configuration problem:
// 404 with its own problem type, so a client tells it from any other 404.
func assertNoConfigurationProblem(t *testing.T, resp *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusNotFound, resp.Code, resp.Body.String())
	assert.Equal(t, "application/problem+json", resp.Header().Get("Content-Type"))
	assert.Equal(t, deviceconfig.ProblemTypeNoConfiguration, parseErrorResponse(t, resp).Type)
	assert.NotEmpty(t, resp.Header().Get("Replay-Nonce"))
}

func TestOrderDeviceConfiguration_NoStoreRoutesToEndorse01(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)

	resp := setup.downloadConfiguration(t, deviceConfigMAC)

	assertNoConfigurationProblem(t, resp)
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

	for _, status := range []string{common.StatusReady, common.StatusValid} {
		setup.setOrderStatus(t, status)
		resp := setup.downloadConfigurationAs(t, otherKey, other.ID, deviceConfigMAC)

		// The order is not among the other account's orders.
		require.Equal(t, http.StatusBadRequest, resp.Code, "%s order: %s", status, resp.Body.String())
		assert.Contains(t, resp.Body.String(), "urn:ietf:params:acme:error:malformed")
		assert.NotContains(t, resp.Body.String(), string(deviceConfigTemplate))
	}
}

// An order past its expiry is neither probed nor served, whatever its
// stored status.
func TestOrderDeviceConfiguration_ExpiredOrderIsRefused(t *testing.T) {
	for _, status := range []string{common.StatusReady, common.StatusValid} {
		t.Run(status, func(t *testing.T) {
			setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
			setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))
			setup.setOrderStatus(t, status)
			setup.updateOrder(t, func(o *entities.ACMEOrder) {
				o.Expires = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
			})

			resp := setup.downloadConfiguration(t, deviceConfigMAC)

			require.Equal(t, http.StatusForbidden, resp.Code, resp.Body.String())
			assert.Contains(t, resp.Body.String(), "urn:ietf:params:acme:error:orderNotReady")
			assert.NotContains(t, resp.Body.String(), string(deviceConfigTemplate))
		})
	}
}

// An order whose enroll-01 evidence names more than one EK cannot say which
// device finalization bound, so it gets no configuration: a template is
// never released for another device that completed a challenge on it.
func TestOrderDeviceConfiguration_AmbiguousEvidenceIsRefused(t *testing.T) {
	otherEK := selfSignedDER(t, "ek-other", big.NewInt(42), 365*24*time.Hour)
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	other := setup.deviceConfiguration(t)
	other.EKPublicKey = ekPublicKeyDER(t, otherEK)
	setup.withDeviceConfiguration(t, other)

	first := append([]string(nil), setup.order.Authorizations...)
	authz := authorizeOrder(t, setup.service, setup.account, setup.order,
		entities.ACMEIdentifier{Type: common.AuthzTypePermanentIdentifier, Value: "device-b.example.com"},
		common.ChallengeTypeEnroll01)
	authz.Challenges[0].DeviceAttestation = &entities.DeviceAttestation{
		Format:             "enroll-01",
		DeviceIdentityType: common.AuthzTypePermanentIdentifier,
		LeafDER:            otherEK,
	}
	authzDAO, err := setup.service.storageFactory.AuthorizationDAO(setup.account.ID)
	require.NoError(t, err)
	require.NoError(t, authzDAO.Save(context.Background(), authz))
	second := setup.order.Authorizations
	require.Len(t, first, 1)
	setup.updateOrder(t, func(o *entities.ACMEOrder) { o.Authorizations = append(first, second...) })
	setup.setOrderStatus(t, common.StatusValid)

	resp := setup.downloadConfiguration(t, deviceConfigMAC)

	require.Equal(t, http.StatusInternalServerError, resp.Code, resp.Body.String())
	assert.NotContains(t, resp.Body.String(), string(deviceConfigTemplate))
}

func TestOrderDeviceConfiguration_MalformedMACIsMalformed(t *testing.T) {
	// An EUI-64 address names no configured device: it is malformed, not a miss.
	for _, mac := range []string{"not-a-mac", "02:00:5e:10:00:00:00:01", "02:00:5e:10:00"} {
		t.Run(mac, func(t *testing.T) {
			setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
			setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

			resp := setup.downloadConfiguration(t, mac)

			assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
			assert.NotEmpty(t, resp.Header().Get("Replay-Nonce"))
		})
	}
}

// Every spelling the store accepts names the same device.
func TestOrderDeviceConfiguration_EquivalentMACsMatch(t *testing.T) {
	for _, mac := range []string{"02005E100001", "02-00-5E-10-00-01", "0200.5e10.0001"} {
		t.Run(mac, func(t *testing.T) {
			setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
			setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

			resp := setup.downloadConfiguration(t, mac)

			assert.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())
		})
	}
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
	require.Equal(t, http.StatusNoContent, first.Code, first.Body.String())

	replayed := send()
	assertNoDeviceConfiguration(t, replayed)
	assertErrorType(t, replayed, common.ErrTypeBadNonce, http.StatusBadRequest)
	assert.NotEmpty(t, replayed.Header().Get("Replay-Nonce"), "a badNonce carries the nonce to retry with")
}

// tcgCSR is the activated TPM's finalize request.
func (e *enrollFinalizeSetup) tcgCSR(t *testing.T) []byte {
	t.Helper()
	return packTCGCSRWithAttestKey(t, enrollProdModel, enrollProdSerial, e.activatedEK, e.activatedIAK)
}

// storedOrder reads the order back from the order DAO.
func (e *enrollFinalizeSetup) storedOrder(t *testing.T) *entities.ACMEOrder {
	t.Helper()
	orderDAO, err := e.service.storageFactory.OrderDAO(e.account.ID)
	require.NoError(t, err)
	stored, err := orderDAO.Get(context.Background(), e.order.ID)
	require.NoError(t, err)
	return stored
}

// With a configuration store set, the ready-order check records the device
// it matched on the order, and finalize issues to that device.
func TestOrderFinalize_DeviceConfiguration_MatchedDeviceIsIssued(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

	probe := setup.downloadConfiguration(t, deviceConfigMAC)
	require.Equal(t, http.StatusNoContent, probe.Code, probe.Body.String())

	mac, err := deviceconfig.ParseMAC(deviceConfigMAC)
	require.NoError(t, err)
	ek, err := x509.ParseCertificate(setup.activatedEK)
	require.NoError(t, err)
	digest, err := deviceconfig.DigestEK(ek.PublicKey)
	require.NoError(t, err)
	match := setup.storedOrder(t).DeviceConfiguration
	require.NotNil(t, match, "the ready-order check records the matched device on the order")
	assert.Equal(t, mac.String(), match.MAC)
	assert.Equal(t, digest, match.EKDigest)

	resp := setup.finalize(t, setup.tcgCSR(t))
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
}

// A client that goes to finalize without the ready-order check has no
// matched device on its order: nothing is signed.
func TestOrderFinalize_DeviceConfiguration_UncheckedOrderIsRefused(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))

	resp := setup.finalize(t, setup.tcgCSR(t))

	require.Equal(t, http.StatusUnauthorized, resp.Code, resp.Body.String())
	assert.Equal(t, "urn:ietf:params:acme:error:unauthorized", parseErrorResponse(t, resp).Type)
	setup.assertStillReady(t)
}

// A device whose configuration was deleted after the ready-order check is
// not signed for: finalize looks the recorded match up again.
func TestOrderFinalize_DeviceConfiguration_DeletedConfigurationIsRefused(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	cfg := setup.deviceConfiguration(t)
	setup.withDeviceConfiguration(t, cfg)
	probe := setup.downloadConfiguration(t, deviceConfigMAC)
	require.Equal(t, http.StatusNoContent, probe.Code, probe.Body.String())

	require.NoError(t, setup.service.deviceConfigurations.Delete(context.Background(), cfg.TenantID, cfg.EntityID()))
	resp := setup.finalize(t, setup.tcgCSR(t))

	require.Equal(t, http.StatusNotFound, resp.Code, resp.Body.String())
	assert.Equal(t, deviceconfig.ProblemTypeNoConfiguration, parseErrorResponse(t, resp).Type)
	setup.assertStillReady(t)
}

// orderGetHookFactory runs hook once, right after the first order read: the
// probe's snapshot of the order, before it records its match.
type orderGetHookFactory struct {
	acmestorage.Factory
	mu   sync.Mutex
	hook func()
}

func (f *orderGetHookFactory) OrderDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	d, err := f.Factory.OrderDAO(accountID)
	if err != nil {
		return nil, err
	}
	return &orderGetHookDAO{GenericDAO: d, factory: f}, nil
}

func (f *orderGetHookFactory) takeHook() func() {
	f.mu.Lock()
	defer f.mu.Unlock()
	hook := f.hook
	f.hook = nil
	return hook
}

type orderGetHookDAO struct {
	qrdbsdk.GenericDAO[*entities.ACMEOrder]
	factory *orderGetHookFactory
}

func (d *orderGetHookDAO) Get(ctx context.Context, id uint64) (*entities.ACMEOrder, error) {
	order, err := d.GenericDAO.Get(ctx, id)
	if hook := d.factory.takeHook(); hook != nil {
		hook()
	}
	return order, err
}

// A finalize that lands while a repeated probe is in flight is never undone:
// the probe does not write its ready snapshot over the valid order.
func TestOrderDeviceConfiguration_ProbeDoesNotReopenAFinalizedOrder(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))
	const certURL = "https://acme.example.com/acme/cert/1"

	inner := setup.service.storageFactory
	setup.service.storageFactory = &orderGetHookFactory{Factory: inner, hook: func() {
		orderDAO, err := inner.OrderDAO(setup.account.ID)
		require.NoError(t, err)
		stored, err := orderDAO.Get(context.Background(), setup.order.ID)
		require.NoError(t, err)
		stored.Status = common.StatusValid
		stored.Certificate = certURL
		require.NoError(t, orderDAO.Save(context.Background(), stored))
	}}

	resp := setup.downloadConfiguration(t, deviceConfigMAC)

	require.Equal(t, http.StatusForbidden, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "urn:ietf:params:acme:error:orderNotReady")
	stored := setup.storedOrder(t)
	assert.Equal(t, common.StatusValid, stored.Status, "the probe reopened the finalized order")
	assert.Equal(t, certURL, stored.Certificate, "the probe dropped the issued certificate")
}

// A finalized order downloads only the configuration of the device its
// ready-order check matched, never another configuration of the same EK.
func TestOrderDeviceConfiguration_DownloadOnlyForTheRecordedDevice(t *testing.T) {
	const otherMAC = "02:00:5e:10:00:02"
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))
	other := setup.deviceConfiguration(t)
	other.MAC = otherMAC
	other.Template = []byte(`{"hostname":"edge-02"}`)
	require.NoError(t, setup.service.deviceConfigurations.Put(context.Background(), other))

	probe := setup.downloadConfiguration(t, deviceConfigMAC)
	require.Equal(t, http.StatusNoContent, probe.Code, probe.Body.String())
	finalized := setup.finalize(t, setup.tcgCSR(t))
	require.Equal(t, http.StatusOK, finalized.Code, finalized.Body.String())

	resp := setup.downloadConfiguration(t, otherMAC)
	require.Equal(t, http.StatusUnauthorized, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "urn:ietf:params:acme:error:unauthorized")
	assert.NotContains(t, resp.Body.String(), string(other.Template))

	resp = setup.downloadConfiguration(t, deviceConfigMAC)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, deviceConfigTemplate, resp.Body.Bytes())
}

// A valid order that recorded no match (finalized before any probe, or
// before the match was recorded at all) downloads no template.
func TestOrderDeviceConfiguration_ValidOrderWithoutRecordedMatchGetsNoTemplate(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))
	setup.setOrderStatus(t, common.StatusValid)

	resp := setup.downloadConfiguration(t, deviceConfigMAC)

	require.Equal(t, http.StatusUnauthorized, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "urn:ietf:params:acme:error:unauthorized")
	assert.NotContains(t, resp.Body.String(), string(deviceConfigTemplate))
}

// certificateOverKey returns a certificate for pub, signed by a fresh key:
// another certificate for an endorsement key, as a reissue with a new serial.
func certificateOverKey(t *testing.T, pub any, serial *big.Int) []byte {
	t.Helper()
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	notBefore := time.Now().Add(-time.Minute)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "ek-reissued"},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(365 * 24 * time.Hour),
	}
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "ek-issuer"}}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, pub, issuerKey)
	require.NoError(t, err)
	return der
}

// Two enroll-01 records whose certificates differ but certify one key name
// one EK: the device is matched, not refused as ambiguous.
func TestOrderDeviceConfiguration_TwoCertificatesOverOneKeyAreOneEK(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))
	activated, err := x509.ParseCertificate(setup.activatedEK)
	require.NoError(t, err)
	reissued := certificateOverKey(t, activated.PublicKey, big.NewInt(43))
	require.False(t, bytes.Equal(reissued, setup.activatedEK))

	first := append([]string(nil), setup.order.Authorizations...)
	authz := authorizeOrder(t, setup.service, setup.account, setup.order,
		entities.ACMEIdentifier{Type: common.AuthzTypePermanentIdentifier, Value: "device-b.example.com"},
		common.ChallengeTypeEnroll01)
	authz.Challenges[0].DeviceAttestation = &entities.DeviceAttestation{
		Format:             "enroll-01",
		DeviceIdentityType: common.AuthzTypePermanentIdentifier,
		LeafDER:            reissued,
	}
	authzDAO, err := setup.service.storageFactory.AuthorizationDAO(setup.account.ID)
	require.NoError(t, err)
	require.NoError(t, authzDAO.Save(context.Background(), authz))
	second := setup.order.Authorizations
	require.Len(t, first, 1)
	setup.updateOrder(t, func(o *entities.ACMEOrder) {
		o.Authorizations = append(first, second...)
		o.Status = common.StatusReady
	})

	resp := setup.downloadConfiguration(t, deviceConfigMAC)

	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())
}

// A device that passed the probe and let the order expire is issued nothing:
// finalize refuses an expired order as the probe and the download do.
func TestOrderFinalize_DeviceConfiguration_OrderExpiredAfterProbeIsRefused(t *testing.T) {
	setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
	setup.withDeviceConfiguration(t, setup.deviceConfiguration(t))
	probe := setup.downloadConfiguration(t, deviceConfigMAC)
	require.Equal(t, http.StatusNoContent, probe.Code, probe.Body.String())
	setup.updateOrder(t, func(o *entities.ACMEOrder) {
		o.Expires = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	})

	resp := setup.finalize(t, setup.tcgCSR(t))

	require.Equal(t, http.StatusForbidden, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "urn:ietf:params:acme:error:orderNotReady")
	setup.assertStillReady(t)
}

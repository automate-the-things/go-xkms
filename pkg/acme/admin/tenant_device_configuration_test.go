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

package admin

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// configureDevicesPermission is the configure-devices permission the
// device-configuration routes gate on.
const configureDevicesPermission = qrdbsdk.Permission("acme_device_configurations:configure")

// init registers the configure-devices permission the way the xkms module
// does at boot (pkg/apimodule RegisterRoleGrants:
// deviceConfigurationPermissions, ScopeSelf, the Admin grant), so
// qrdbRoleRBAC, which resolves the built-in roles, sees Admin holding it.
// pkg/apimodule's own tests prove the module registers it so.
func init() {
	qrdbsdk.RegisterPermissions(configureDevicesPermission)
	qrdbsdk.RegisterPermissionScope(qrdbsdk.PermissionScopeSelf, configureDevicesPermission)
	qrdbsdk.RegisterPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, configureDevicesPermission)
}

const deviceConfigMAC = "02:00:5e:10:26:15"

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

// deviceEK is a device's endorsement key: its public key and the PKIX DER a
// definition names it by.
func deviceEK(t *testing.T) (*ecdsa.PublicKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return &key.PublicKey, der
}

func deviceConfigHandlers(store DeviceConfigurationStore) *TenantHandlers {
	h := NewTenantHandlers(&mockTenantService{}, slog.Default())
	if store != nil {
		h.WithDeviceConfigurations(store)
	}
	return h
}

func defineBody(t *testing.T, req DefineDeviceConfigurationRequest) string {
	t.Helper()
	body, err := json.Marshal(req)
	require.NoError(t, err)
	return string(body)
}

func defineDeviceConfiguration(h *TenantHandlers, tenantID, body string, user *AuthenticatedUser) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/"+tenantID+"/device-configurations", bytes.NewBufferString(body))
	req = mux.SetURLVars(req, map[string]string{"id": tenantID})
	if user != nil {
		req = addUserToRequest(req, user)
	}
	w := httptest.NewRecorder()
	h.DefineTenantDeviceConfiguration(w, req)
	return w
}

func deleteDeviceConfiguration(h *TenantHandlers, tenantID, configID string, user *AuthenticatedUser) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/tenants/"+tenantID+"/device-configurations/"+configID, nil)
	req = mux.SetURLVars(req, map[string]string{"id": tenantID, "configId": configID})
	if user != nil {
		req = addUserToRequest(req, user)
	}
	w := httptest.NewRecorder()
	h.DeleteTenantDeviceConfiguration(w, req)
	return w
}

func lookupDeviceConfiguration(t *testing.T, store *deviceconfig.Store, tenantID string, ek *ecdsa.PublicKey) (*deviceconfig.DeviceConfiguration, error) {
	t.Helper()
	mac, err := net.ParseMAC(deviceConfigMAC)
	require.NoError(t, err)
	return store.Lookup(context.Background(), tenantID, ek, mac)
}

// TestDefineTenantDeviceConfiguration_ByEKPublicKey proves an admin defines
// the configuration enroll-01 looks up: the tenant the route reaches, the
// device's MAC and EK, and the template it downloads.
func TestDefineTenantDeviceConfiguration_ByEKPublicKey(t *testing.T) {
	store := newDeviceConfigStore(t)
	ek, der := deviceEK(t)

	w := defineDeviceConfiguration(deviceConfigHandlers(store), "tenant-1", defineBody(t, DefineDeviceConfigurationRequest{
		MAC: "02-00-5E-10-26-15", EKPublicKey: der, Template: []byte("hostname: dev-1\n"),
	}), createAdminUser("tenant-1"))

	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var resp DeviceConfigurationResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	digest := sha256.Sum256(der)
	assert.Equal(t, "tenant-1", resp.Tenant)
	assert.Equal(t, deviceConfigMAC, resp.MAC, "the MAC is stored in its canonical form")
	assert.Equal(t, hex.EncodeToString(digest[:]), resp.EKSHA256)
	assert.NotEmpty(t, resp.ID)

	cfg, err := lookupDeviceConfiguration(t, store, "tenant-1", ek)
	require.NoError(t, err)
	assert.Equal(t, []byte("hostname: dev-1\n"), cfg.Template)

	_, err = lookupDeviceConfiguration(t, store, "tenant-2", ek)
	assert.ErrorIs(t, err, deviceconfig.ErrNoConfiguration, "another tenant has no configuration for the device")
}

// TestDefineTenantDeviceConfiguration_ByEKDigest proves a device may be
// named by the SHA-256 of its EK instead of the key, and that a second
// definition for the same tenant, MAC and EK is refused as a conflict.
func TestDefineTenantDeviceConfiguration_ByEKDigest(t *testing.T) {
	store := newDeviceConfigStore(t)
	ek, der := deviceEK(t)
	digest := sha256.Sum256(der)
	body := defineBody(t, DefineDeviceConfigurationRequest{
		MAC: deviceConfigMAC, EKSHA256: hex.EncodeToString(digest[:]), Template: []byte("t"),
	})
	h := deviceConfigHandlers(store)

	w := defineDeviceConfiguration(h, "tenant-1", body, createAdminUser("tenant-1"))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	_, err := lookupDeviceConfiguration(t, store, "tenant-1", ek)
	require.NoError(t, err)

	again := defineDeviceConfiguration(h, "tenant-1", defineBody(t, DefineDeviceConfigurationRequest{
		MAC: deviceConfigMAC, EKPublicKey: der, Template: []byte("other"),
	}), createAdminUser("tenant-1"))
	assert.Equal(t, http.StatusConflict, again.Code, again.Body.String())
	cfg, err := lookupDeviceConfiguration(t, store, "tenant-1", ek)
	require.NoError(t, err)
	assert.Equal(t, []byte("t"), cfg.Template, "a refused definition replaces nothing")
}

// TestDefineTenantDeviceConfiguration_OtherTenantRefused proves a tenant's
// admin cannot define a configuration in another tenant: it is answered as a
// missing tenant and nothing is stored.
func TestDefineTenantDeviceConfiguration_OtherTenantRefused(t *testing.T) {
	store := newDeviceConfigStore(t)
	ek, der := deviceEK(t)

	w := defineDeviceConfiguration(deviceConfigHandlers(store), "tenant-1", defineBody(t, DefineDeviceConfigurationRequest{
		MAC: deviceConfigMAC, EKPublicKey: der, Template: []byte("t"),
	}), createAdminUser("tenant-2"))

	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	_, err := lookupDeviceConfiguration(t, store, "tenant-1", ek)
	assert.ErrorIs(t, err, deviceconfig.ErrNoConfiguration)
}

// TestDefineTenantDeviceConfiguration_Refusals proves every definition that
// does not name one device and a template is refused and stores nothing.
func TestDefineTenantDeviceConfiguration_Refusals(t *testing.T) {
	_, der := deviceEK(t)
	digest := sha256.Sum256(der)
	hexDigest := hex.EncodeToString(digest[:])

	for _, tc := range []struct {
		name string
		body string
		user *AuthenticatedUser
		want int
	}{
		{"unauthenticated", defineBody(t, DefineDeviceConfigurationRequest{MAC: deviceConfigMAC, EKPublicKey: der, Template: []byte("t")}), nil, http.StatusUnauthorized},
		{"not json", "{", createAdminUser("tenant-1"), http.StatusBadRequest},
		{"unknown field", `{"mac":"` + deviceConfigMAC + `","ek_sha_256":"` + hexDigest + `","template":"dA=="}`, createAdminUser("tenant-1"), http.StatusBadRequest},
		{"no MAC", defineBody(t, DefineDeviceConfigurationRequest{EKPublicKey: der, Template: []byte("t")}), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"bad MAC", defineBody(t, DefineDeviceConfigurationRequest{MAC: "02:00:5e:10:26", EKPublicKey: der, Template: []byte("t")}), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"EUI-64 MAC", defineBody(t, DefineDeviceConfigurationRequest{MAC: "02:00:5e:ff:fe:10:26:15", EKPublicKey: der, Template: []byte("t")}), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"no EK", defineBody(t, DefineDeviceConfigurationRequest{MAC: deviceConfigMAC, Template: []byte("t")}), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"both EK forms", defineBody(t, DefineDeviceConfigurationRequest{MAC: deviceConfigMAC, EKPublicKey: der, EKSHA256: hexDigest, Template: []byte("t")}), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"digest not hex", defineBody(t, DefineDeviceConfigurationRequest{MAC: deviceConfigMAC, EKSHA256: "zz" + hexDigest[2:], Template: []byte("t")}), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"short digest", defineBody(t, DefineDeviceConfigurationRequest{MAC: deviceConfigMAC, EKSHA256: hexDigest[:62], Template: []byte("t")}), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"EK not PKIX", defineBody(t, DefineDeviceConfigurationRequest{MAC: deviceConfigMAC, EKPublicKey: []byte("not a key"), Template: []byte("t")}), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"no template", defineBody(t, DefineDeviceConfigurationRequest{MAC: deviceConfigMAC, EKPublicKey: der}), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"template too large", defineBody(t, DefineDeviceConfigurationRequest{MAC: deviceConfigMAC, EKPublicKey: der, Template: make([]byte, maxDeviceConfigurationTemplate+1)}), createAdminUser("tenant-1"), http.StatusRequestEntityTooLarge},
		{"body too large", `{"mac":"` + strings.Repeat("0", maxDeviceConfigurationBody) + `"}`, createAdminUser("tenant-1"), http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &recordingDeviceConfigurations{}
			w := defineDeviceConfiguration(deviceConfigHandlers(store), "tenant-1", tc.body, tc.user)
			assert.Equal(t, tc.want, w.Code, w.Body.String())
			assert.Empty(t, store.puts, "a refused definition stores nothing")
		})
	}
}

// recordingDeviceConfigurations is a DeviceConfigurationStore that keeps what
// it is given, or fails every call with err.
type recordingDeviceConfigurations struct {
	puts    []*deviceconfig.DeviceConfiguration
	deletes []uint64
	err     error
}

func (s *recordingDeviceConfigurations) Put(_ context.Context, cfg *deviceconfig.DeviceConfiguration) error {
	if s.err != nil {
		return s.err
	}
	s.puts = append(s.puts, cfg)
	return nil
}

func (s *recordingDeviceConfigurations) Delete(_ context.Context, _ string, id uint64) error {
	if s.err != nil {
		return s.err
	}
	s.deletes = append(s.deletes, id)
	return nil
}

func (s *recordingDeviceConfigurations) Lookup(_ context.Context, tenantID string, ekPub crypto.PublicKey, mac net.HardwareAddr) (*deviceconfig.DeviceConfiguration, error) {
	if s.err != nil {
		return nil, s.err
	}
	for _, cfg := range s.puts {
		if cfg.TenantID == tenantID && cfg.Matches(ekPub, mac) {
			return cfg, nil
		}
	}
	return nil, deviceconfig.ErrNoConfiguration
}

// TestTenantDeviceConfiguration_StoreErrors proves a store that fails is a
// server error, and a host with no store answers 501, for both routes.
func TestTenantDeviceConfiguration_StoreErrors(t *testing.T) {
	_, der := deviceEK(t)
	body := defineBody(t, DefineDeviceConfigurationRequest{MAC: deviceConfigMAC, EKPublicKey: der, Template: []byte("t")})
	failing := &recordingDeviceConfigurations{err: errors.New("dao: bucket unreadable")}

	w := defineDeviceConfiguration(deviceConfigHandlers(failing), "tenant-1", body, createAdminUser("tenant-1"))
	assert.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
	assert.NotContains(t, w.Body.String(), "bucket unreadable")
	w = deleteDeviceConfiguration(deviceConfigHandlers(failing), "tenant-1", "42", createAdminUser("tenant-1"))
	assert.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

	w = defineDeviceConfiguration(deviceConfigHandlers(nil), "tenant-1", body, createAdminUser("tenant-1"))
	assert.Equal(t, http.StatusNotImplemented, w.Code, w.Body.String())
	w = deleteDeviceConfiguration(deviceConfigHandlers(nil), "tenant-1", "42", createAdminUser("tenant-1"))
	assert.Equal(t, http.StatusNotImplemented, w.Code, w.Body.String())
}

// TestDeleteTenantDeviceConfiguration proves an admin deletes the tenant's
// configuration, after which enroll-01 finds none, and that a configuration
// of another tenant is not found and stays.
func TestDeleteTenantDeviceConfiguration(t *testing.T) {
	store := newDeviceConfigStore(t)
	ek, der := deviceEK(t)
	h := deviceConfigHandlers(store)
	w := defineDeviceConfiguration(h, "tenant-1", defineBody(t, DefineDeviceConfigurationRequest{
		MAC: deviceConfigMAC, EKPublicKey: der, Template: []byte("t"),
	}), createAdminUser("tenant-1"))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var resp DeviceConfigurationResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))

	// Another tenant's admin, in its own tenant or in tenant-1, deletes nothing.
	other := deleteDeviceConfiguration(h, "tenant-2", resp.ID, createAdminUser("tenant-2"))
	assert.Equal(t, http.StatusNotFound, other.Code, other.Body.String())
	other = deleteDeviceConfiguration(h, "tenant-1", resp.ID, createAdminUser("tenant-2"))
	assert.Equal(t, http.StatusNotFound, other.Code, other.Body.String())
	_, err := lookupDeviceConfiguration(t, store, "tenant-1", ek)
	require.NoError(t, err, "a refused delete removes nothing")

	for _, bad := range []string{"abc", "0", "-1"} {
		w = deleteDeviceConfiguration(h, "tenant-1", bad, createAdminUser("tenant-1"))
		assert.Equal(t, http.StatusBadRequest, w.Code, bad)
	}
	w = deleteDeviceConfiguration(h, "tenant-1", resp.ID, nil)
	assert.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())

	w = deleteDeviceConfiguration(h, "tenant-1", resp.ID, createAdminUser("tenant-1"))
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	_, err = lookupDeviceConfiguration(t, store, "tenant-1", ek)
	assert.ErrorIs(t, err, deviceconfig.ErrNoConfiguration, "the device has no configuration once it is deleted")

	w = deleteDeviceConfiguration(h, "tenant-1", resp.ID, createAdminUser("tenant-1"))
	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}

// deviceConfigurationThroughGate sends method to path for tenant t1, as a
// caller of t1 whose role holds exactly grants, through the routes a
// standalone host registers behind the permission gate, with store as the
// host's configuration store.
func deviceConfigurationThroughGate(t *testing.T, store DeviceConfigurationStore, method, path, body string, grants ...string) *httptest.ResponseRecorder {
	t.Helper()
	held := map[string]bool{}
	for _, g := range grants {
		held[g] = true
	}
	gate := NewPermissionGate(auth.NewAuthorizer(&grantRBAC{grants: held}), discardLogger())
	router := mux.NewRouter()
	NewTenantHandlers(newAuthzMockTenantService(), discardLogger()).
		WithDeviceConfigurations(store).
		RegisterRoutes(router, nil, gate)

	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	user := &AuthenticatedUser{UserID: "admin-1", TenantID: "t1", Roles: []string{"device-admin"}}
	req = req.WithContext(withUser(req.Context(), user))

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestTenantDeviceConfiguration_NeedsTheConfigureDevicesPermission proves who
// may define or delete a device configuration is the configure-devices
// permission (#2615), checked through the authorizer: a caller holding the
// account binding or endorse grants is refused, and nothing reaches the
// store; a caller holding only acme_device_configurations:configure defines
// and deletes.
func TestTenantDeviceConfiguration_NeedsTheConfigureDevicesPermission(t *testing.T) {
	_, der := deviceEK(t)
	body := defineBody(t, DefineDeviceConfigurationRequest{MAC: deviceConfigMAC, EKPublicKey: der, Template: []byte("t")})
	const collection = "/api/v1/tenants/t1/device-configurations"
	const item = collection + "/42"

	for _, grants := range [][]string{nil, {"acme_eab:create", "acme_endorsements:approve", "device:pair"}} {
		store := &recordingDeviceConfigurations{}
		refused := deviceConfigurationThroughGate(t, store, http.MethodPost, collection, body, grants...)
		assert.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
		refused = deviceConfigurationThroughGate(t, store, http.MethodDelete, item, "", grants...)
		assert.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
		assert.Empty(t, store.puts)
		assert.Empty(t, store.deletes)
	}

	store := &recordingDeviceConfigurations{}
	allowed := deviceConfigurationThroughGate(t, store, http.MethodPost, collection, body, string(configureDevicesPermission))
	assert.Equal(t, http.StatusCreated, allowed.Code, allowed.Body.String())
	allowed = deviceConfigurationThroughGate(t, store, http.MethodDelete, item, "", string(configureDevicesPermission))
	assert.Equal(t, http.StatusNoContent, allowed.Code, allowed.Body.String())
	require.Len(t, store.puts, 1)
	assert.Equal(t, "t1", store.puts[0].TenantID)
	assert.Equal(t, []uint64{42}, store.deletes)
}

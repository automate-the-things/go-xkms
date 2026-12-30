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

package trustedca_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	trustedca "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	xkmsauth "github.com/jeremyhahn/go-xkms/sdk/go/auth"
)

// approverRBAC grants acme_endorsements:approve and nothing else.
type approverRBAC struct{}

func (approverRBAC) Authorize(_ context.Context, id *qrdbtransport.Identity, resource, action string) error {
	if id == nil || resource+":"+action != "acme_endorsements:approve" {
		return errors.New("denied")
	}
	return nil
}

func (approverRBAC) ListPermissions(context.Context, *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (approverRBAC) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

// hostAuth is a host's authentication middleware: every caller is admin-1 of
// tenant-1.
type hostAuth struct{}

func (hostAuth) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), trustedca.ACMEAdminUserContextKey,
			&trustedca.ACMEAdminUser{UserID: "admin-1", TenantID: "tenant-1"})
		ctx = xkmsauth.WithIdentity(ctx, &xkmsauth.Identity{Subject: "admin-1", TenantID: "tenant-1"})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// A host registers its hook and its observer through the SDK's names alone,
// and the approve route it serves asks the one before the approval is stored
// and tells the other after.
func TestSDK_EndorsementApprovalHooksDecideTheApproveRoute(t *testing.T) {
	store, err := trustedca.NewACMEEndorsementApprovalStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	shown, err := endorsement.NewRequest(&key.PublicKey, net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x03}, rand.Reader)
	require.NoError(t, err)
	encoded, err := shown.Encode()
	require.NoError(t, err)
	body, err := json.Marshal(map[string]string{"request": encoded})
	require.NoError(t, err)

	admit := false
	var told []trustedca.ACMEEndorsementApprovalEvent
	hooks := trustedca.NewACMEEndorsementApprovalHooks()
	require.ErrorIs(t, hooks.RegisterHook(nil), trustedca.ACMEErrNilEndorsementApprovalHook)
	require.NoError(t, hooks.RegisterHook(func(_ context.Context, req trustedca.ACMEEndorsementApprovalHookRequest) error {
		assert.Equal(t, trustedca.ACMEEndorser{Tenant: "tenant-1", Principal: "admin-1"}, req.Approver)
		assert.Equal(t, shown.EKPublic, req.Request.EKPublic)
		assert.Equal(t, trustedca.ACMEEndorsementBasisEndorsed, req.Basis)
		if !admit {
			return trustedca.ACMEDenyEndorsementApproval("not in the rack plan")
		}
		return nil
	}))
	require.NoError(t, hooks.RegisterObserver(func(_ context.Context, event trustedca.ACMEEndorsementApprovalEvent) {
		told = append(told, event)
	}))

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	router := mux.NewRouter()
	// The approve route calls no tenant service.
	trustedca.NewACMETenantHandlers(nil, logger).
		WithEndorsementApprovals(store).
		WithEndorsementApprovalHooks(hooks).
		RegisterRoutes(router, hostAuth{}, trustedca.NewACMEAdminPermissionGate(xkmsauth.NewAuthorizer(approverRBAC{}), logger))
	approve := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/tenants/tenant-1/endorsements", strings.NewReader(string(body))))
		return w
	}

	w := approve()
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "not in the rack plan")
	ek := sha256.Sum256(shown.EKPublic)
	_, err = store.ApprovalFor(t.Context(), "tenant-1", ek)
	require.ErrorIs(t, err, endorsement.ErrNoApproval, "a denied approval is not stored")
	assert.Empty(t, told)

	admit = true
	w = approve()
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	stored, err := store.ApprovalFor(t.Context(), "tenant-1", ek)
	require.NoError(t, err)
	require.Len(t, told, 1)
	assert.Equal(t, "admin-1", told[0].Approval.Principal)
	assert.Equal(t, stored.EKSHA256, told[0].Approval.EKSHA256)
	assert.Equal(t, shown.EKPublic, told[0].EKPublic)
	assert.Nil(t, told[0].DeviceConfiguration)
}

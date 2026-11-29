package rest

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestCredentialsList_RequiresListPermission proves GET /api/v1/credentials
// is gated by credentials:list: a session alone is refused, the grant admits.
func TestCredentialsList_RequiresListPermission(t *testing.T) {
	// Listing credentials is a system-tenant operation; the caller is an operator.
	authn := tenantScopedAuthenticator{tenantID: qrdbsdk.SystemTenantID}
	rbac := &routeAuthzRecordingClient{}
	server := newGatedRouteServer(t, rbac, authn, &mockTCGCAServicer{}, "")

	svc, err := xkms.Get()
	require.NoError(t, err)
	svc.SetCredentialService(credTestService(t))

	t.Run("without credentials:list", func(t *testing.T) {
		*rbac = routeAuthzRecordingClient{allowResource: "credentials", allowAction: "submit"}
		w := serveRoute(server, http.MethodGet, "/api/v1/credentials")
		assert.Equal(t, http.StatusForbidden, w.Code)
	})

	t.Run("with credentials:list", func(t *testing.T) {
		*rbac = routeAuthzRecordingClient{allowResource: "credentials", allowAction: "list"}
		w := serveRoute(server, http.MethodGet, "/api/v1/credentials")
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "credentials", rbac.gotResource)
		assert.Equal(t, "list", rbac.gotAction)
	})
}

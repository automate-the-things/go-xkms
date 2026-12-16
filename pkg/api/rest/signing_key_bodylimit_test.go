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

package rest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

const signReleaseCoRIMPath = "/api/v1/attestation/signing-keys/sign"

func signingKeyServer(t *testing.T, rbac qrdbtransport.RBACClient) *Server {
	t.Helper()
	server, err := NewServer(&Config{
		Authenticator:  auth.NewNoOpAuthenticator(),
		Backends:       map[string]xkms.Backend{"test": newMockKeyStore()},
		XKMSService:    signingKeyXKMS(t),
		EnableRBAC:     true,
		RBACAuthorizer: auth.NewAuthorizer(rbac),
	})
	require.NoError(t, err)
	return server
}

func signReleaseCoRIMRequest(t *testing.T, corimSize int) *http.Request {
	t.Helper()
	body, err := json.Marshal(appraisal.SignReleaseCoRIMRequest{Repository: "acme/app", CoRIM: make([]byte, corimSize)})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, signReleaseCoRIMPath, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// A release CoRIM is caller data: the sign route takes the data-plane bound,
// so a 1 MiB CoRIM (larger than the default bound once base64-encoded)
// reaches the handler, while the route keeps its permission gate.
func TestSigningKeySign_TakesTheBulkBodyBound(t *testing.T) {
	route := findRoute(t, http.MethodPost, signReleaseCoRIMPath)
	assert.Equal(t, BulkMaxBodyBytes, route.bodyLimit())
	assert.Equal(t, RouteAuthPermission, route.Auth)
	require.NotNil(t, route.Enabled, "the route keeps its enable guard")

	allowed := signingKeyServer(t, &recordingRBACClient{allowResource: auth.ResourceAttestationSigningKeys, allowAction: auth.ActionSign})
	w := httptest.NewRecorder()
	allowed.server.Handler.ServeHTTP(w, signReleaseCoRIMRequest(t, 1<<20))
	assert.NotEqual(t, http.StatusRequestEntityTooLarge, w.Code, "a 1 MiB CoRIM is within the bound")
	assert.NotEqual(t, http.StatusUnauthorized, w.Code)
	assert.NotEqual(t, http.StatusForbidden, w.Code)

	w = httptest.NewRecorder()
	allowed.server.Handler.ServeHTTP(w, signReleaseCoRIMRequest(t, int(BulkMaxBodyBytes)))
	assertTooLarge(t, w, BulkMaxBodyBytes)

	denied := signingKeyServer(t, denyingRBACClient{})
	w = httptest.NewRecorder()
	denied.server.Handler.ServeHTTP(w, signReleaseCoRIMRequest(t, 1<<20))
	assert.Equal(t, http.StatusForbidden, w.Code, "an unauthorised caller is still refused")
}

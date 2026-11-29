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

package apimodule

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/server/credentials"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/nodecreds"
)

// TestModule_HostMount_BarrierCredentialsUseNodeService proves a host that
// embeds xkms through apimodule with the barrier strategy has the credentials
// feature on, reading and writing through the node's credential service.
func TestModule_HostMount_BarrierCredentialsUseNodeService(t *testing.T) {
	var (
		h    *hostMount
		node credentials.NodeCredentials
	)
	h = newFullHostMountWithClient(t, newHostNodeClient(t),
		WithCredentialStrategy("barrier"),
		WithNodeCredentials(func() credentials.NodeCredentials {
			if node == nil {
				node = nodecreds.FromBarrier(t, h.registry.SystemBarrier())
			}
			return node
		}))
	_ = h.module.HostStores()
	require.NotNil(t, node)

	w := h.call(t, http.MethodGet, "/api/v1/credentials/strategy", "/api/v1/credentials/strategy", nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "barrier")

	value := base64.StdEncoding.EncodeToString([]byte("backend-credential-value"))
	w = h.call(t, http.MethodPost, "/api/v1/credentials/submit", "/api/v1/credentials/submit", nil,
		rest.CredentialSubmitRequest{Name: "hsm-pin", Value: value})
	require.Less(t, w.Code, 300, w.Body.String())

	w = h.call(t, http.MethodGet, "/api/v1/credentials", "/api/v1/credentials", nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var list rest.CredentialListResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	assert.Contains(t, list.Names, "hsm-pin")

	names, err := node.CredentialList(context.Background())
	require.NoError(t, err)
	assert.Contains(t, names, "hsm-pin")

	for _, reason := range h.module.HostStores().Disabled {
		var disabled *compose.FeatureDisabledError
		require.ErrorAs(t, reason, &disabled)
		assert.NotEqual(t, compose.FeatureCredentials, disabled.Feature, disabled.Missing)
	}
}

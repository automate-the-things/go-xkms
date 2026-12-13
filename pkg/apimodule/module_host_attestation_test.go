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
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// The self-built module registers the attestation Verifier routes, so its
// composition wires their appraiser: a call through the mounted route is
// served from the host's datastore, never answered "not configured".
func TestModule_HostMount_ServesTheAttestationVerifier(t *testing.T) {
	client := newHostNodeClient(t)
	h := mountLikeHost(t, client)
	h.svc.SetAuthorizer(auth.NewAuthorizer(nil))
	h.module.hostStores(h.svc)
	require.NotNil(t, h.svc.AttestationAppraiser())

	w := h.call(t, http.MethodGet, "/api/v1/attestation/endorsements", "/api/v1/attestation/endorsements", nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var listed appraisal.ListEndorsementsResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listed))
	require.Empty(t, listed.Endorsements)
}

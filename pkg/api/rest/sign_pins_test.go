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
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestKeyVersionREST_SignRefusesStalePins checks finding #3468 over REST:
// the key_version and signature_algorithm a caller checked reach the
// service, which refuses a version a rotation replaced, or another scheme,
// before it signs; the current version and its scheme sign.
func TestKeyVersionREST_SignRefusesStalePins(t *testing.T) {
	f := newKeyVersionRESTFixture(t)
	f.generate("k", "ecdsa")
	const route = "/api/v1/keys/k/sign?backend=software"

	w := f.serve(http.MethodPost, route, `{"data":"ZGF0YQ==","hash":"SHA-256","key_version":1,"signature_algorithm":"ECDSA-SHA256"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	f.rotate("k")
	for name, body := range map[string]string{
		"stale version": `{"data":"ZGF0YQ==","hash":"SHA-256","key_version":1,"signature_algorithm":"ECDSA-SHA256"}`,
		"other scheme":  `{"data":"ZGF0YQ==","hash":"SHA-256","key_version":2,"signature_algorithm":"ECDSA-SHA384"}`,
	} {
		w = f.serve(http.MethodPost, route, body)
		assert.Equal(t, http.StatusConflict, w.Code, "%s: %s", name, w.Body.String())
		assert.NotContains(t, w.Body.String(), `"signature"`, name)
	}

	w = f.serve(http.MethodPost, route, `{"data":"ZGF0YQ==","hash":"SHA-256","key_version":2,"signature_algorithm":"ECDSA-SHA256"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var signed SignResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &signed))
	assert.Equal(t, uint32(2), signed.KeyVersion)
	assert.Equal(t, "SHA-256", signed.Hash, "the response names the hash the signature covers")
}

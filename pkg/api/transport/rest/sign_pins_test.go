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
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestSign_CarriesTheCheckedVersionAndScheme checks finding #3468: the
// client sends SignRequest.KeyVersion and SignatureAlgorithm in the sign
// body, so the service can refuse a version or scheme the caller did not
// check before it signs, and omits both when they are unset.
func TestSign_CarriesTheCheckedVersionAndScheme(t *testing.T) {
	inner := newRESTMockServer(t)
	defer inner.Close()
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/sign") {
			raw, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			body := map[string]any{}
			require.NoError(t, json.Unmarshal(raw, &body))
			bodies = append(bodies, body)
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		inner.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	tr := connectToMockREST(t, srv)
	defer tr.Close()

	_, err := tr.Sign(context.Background(), &transport.SignRequest{
		KeyID: "test-key", Backend: "software", Data: []byte("d"), KeyVersion: 2, SignatureAlgorithm: "ECDSA-SHA256",
	})
	require.NoError(t, err)
	_, err = tr.Sign(context.Background(), &transport.SignRequest{KeyID: "test-key", Backend: "software", Data: []byte("d")})
	require.NoError(t, err)

	require.Len(t, bodies, 2)
	assert.Equal(t, float64(2), bodies[0]["key_version"])
	assert.Equal(t, "ECDSA-SHA256", bodies[0]["signature_algorithm"])
	assert.NotContains(t, bodies[1], "key_version")
	assert.NotContains(t, bodies[1], "signature_algorithm")
}

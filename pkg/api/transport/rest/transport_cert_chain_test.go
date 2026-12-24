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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestCertificateChain_WireFields pins the field names of the certificate
// chain route: the REST handler refuses a body without cert_chain_pem, and
// answers the chain under that name.
func TestCertificateChain_WireFields(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/certs/k1/chain" {
			if _, err := w.Write([]byte(`{"status":"ok"}`)); err != nil {
				t.Errorf("write response: %v", err)
			}
			return
		}
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode body: %v", err)
			}
		}
		if _, err := w.Write([]byte(`{"key_id":"k1","cert_chain_pem":["leaf","root"]}`)); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	defer srv.Close()
	tr := connectFullMock(t, srv)
	defer tr.Close()

	require.NoError(t, tr.SaveCertificateChain(context.Background(), &transport.SaveCertificateChainRequest{
		Backend: "software", KeyID: "k1", ChainPEM: []string{"leaf", "root"},
	}))
	assert.Equal(t, map[string]any{"backend": "software", "cert_chain_pem": []any{"leaf", "root"}}, body)

	got, err := tr.GetCertificateChain(context.Background(), "software", "k1")
	require.NoError(t, err)
	assert.Equal(t, &transport.GetCertificateChainResponse{KeyID: "k1", ChainPEM: []string{"leaf", "root"}}, got)
}

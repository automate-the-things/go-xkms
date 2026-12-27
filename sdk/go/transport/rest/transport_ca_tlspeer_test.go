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
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// TestSignCSR_SendsTLSPeerProfile checks the sign-csr body a Go SDK client
// sends: the tls-peer profile goes out unchanged under the wire name the
// server reads.
func TestSignCSR_SendsTLSPeerProfile(t *testing.T) {
	var got map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, http.StatusOK, map[string]string{"status": "healthy"})
	})
	mux.HandleFunc("/api/v1/ca/sign-csr", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode body: %v", err)
		}
		writeJSON(t, w, http.StatusOK, transport.SignCSRResponse{SerialNumber: "01"})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	ctx := context.Background()
	client, err := NewWithConfig(&transport.Config{Address: server.URL, TLSEnabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	resp, err := client.SignCSR(ctx, &transport.SignCSRRequest{
		CSRPEM: []byte("csr"), Profile: "tls-peer", ValidityDays: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.SerialNumber != "01" {
		t.Errorf("serial = %q, want 01", resp.SerialNumber)
	}
	want := map[string]any{"csr_pem": "Y3Ny", "profile": "tls-peer", "validity_days": float64(30)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("sign-csr body = %v, want %v", got, want)
	}
}

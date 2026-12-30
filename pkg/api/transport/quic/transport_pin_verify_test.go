// Copyright (c) 2025 Automate The Things, LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package quic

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

// TestVerifyPIN_SendsThePINFieldTheHandlerReads checks the SO and user PIN
// verify bodies carry the PIN in "pin", the one field the REST handler
// (rest.VerifyPINRequest) decodes; it answered "rest: missing pin" when the
// transport sent so_pin and user_pin (#3282, CI Integration shard 9).
func TestVerifyPIN_SendsThePINFieldTheHandlerReads(t *testing.T) {
	got := map[string]map[string]any{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body := map[string]any{}
			if json.NewDecoder(r.Body).Decode(&body) == nil {
				got[r.URL.Path] = body
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer srv.Close()
	tr := &Transport{config: transport.DefaultConfig(), httpClient: srv.Client(), baseURL: srv.URL, connected: true}
	ctx := context.Background()

	require.NoError(t, tr.VerifySOPIN(ctx, &transport.VerifySOPINRequest{SOPIN: "so-123456"}))
	require.NoError(t, tr.VerifyUserPIN(ctx, &transport.VerifyUserPINRequest{UserPIN: "user-1234"}))

	assert.Equal(t, map[string]any{"pin": "so-123456"}, got["/api/v1/pin/so/verify"])
	assert.Equal(t, map[string]any{"pin": "user-1234"}, got["/api/v1/pin/user/verify"])
}

// Copyright (c) 2025 Automate The Things, LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package quic

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestPasswordAddList_UseTheCollectionRootRoute checks password add and list
// reach the entries collection root pkg/api/rest/routes.go registers,
// "/api/v1/passwords/" (POST add, GET list), as the REST transport does. The
// QUIC transport sent "/api/v1/passwords", which matches no route, and
// "xkmsctl password add" over QUIC exited 1 where every other transport
// passed (#3272, CI Integration shard 9).
func TestPasswordAddList_UseTheCollectionRootRoute(t *testing.T) {
	got := map[string]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got[r.Method] = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			_, _ = w.Write([]byte(`{"id":"pw-1","name":"it"}`))
		default:
			_, _ = w.Write([]byte(`{"entries":[],"total":0}`))
		}
	}))
	defer srv.Close()
	tr := &Transport{config: transport.DefaultConfig(), httpClient: srv.Client(), baseURL: srv.URL, connected: true}
	ctx := context.Background()

	resp, err := tr.PasswordAdd(ctx, &transport.PasswordAddRequest{Name: "it", Password: "p"})
	require.NoError(t, err)
	assert.Equal(t, "pw-1", resp.ID)
	_, err = tr.PasswordList(ctx, &transport.PasswordListRequest{})
	require.NoError(t, err)

	assert.Equal(t, "/api/v1/passwords/", got[http.MethodPost])
	assert.Equal(t, "/api/v1/passwords/", got[http.MethodGet])
}

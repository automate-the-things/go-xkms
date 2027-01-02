// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package rest

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/admin"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

// TestKubernetesClusterCAs_OverREST sends each operation to its route and
// reads a 501 as unimplemented.
func TestKubernetesClusterCAs_OverREST(t *testing.T) {
	var got, body string
	code := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		got, body = r.Method+" "+r.URL.EscapedPath(), string(sent)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if code != http.StatusOK {
			_, err = io.WriteString(w, `{"type":"urn:trusted-ca:error:not-implemented","detail":"not built in","status":501}`)
		} else {
			_, err = io.WriteString(w, `{"cluster_name":"prod","cluster_ca":{"id":"ca-1"}}`)
		}
		assert.NoError(t, err)
	}))
	t.Cleanup(srv.Close)
	tr, err := NewTransport(&transport.Config{Address: srv.URL})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })

	ctx := context.Background()
	ca := admin.NewClient(tr).TenantCA()
	req := &admin.KubernetesClusterCAsRequest{ClusterName: "prod", ValidityYears: 3, KeyAlgorithm: "ECDSA-P384"}
	const clusters = "/api/v1/tenants/t1/kubernetes/clusters"
	for want, call := range map[string]func() (*admin.KubernetesClusterCAs, error){
		"POST " + clusters: func() (*admin.KubernetesClusterCAs, error) {
			return ca.CreateKubernetesClusterCAs(ctx, "t1", req)
		},
		"GET " + clusters + "/prod": func() (*admin.KubernetesClusterCAs, error) {
			return ca.GetKubernetesClusterCAs(ctx, "t1", "prod")
		},
		"POST " + clusters + "/prod/rotate": func() (*admin.KubernetesClusterCAs, error) {
			return ca.RotateKubernetesClusterCAs(ctx, "t1", req)
		},
		"POST " + clusters + "/prod/sweep": func() (*admin.KubernetesClusterCAs, error) {
			return ca.SweepKubernetesClusterCAs(ctx, "t1", "prod")
		},
		"DELETE " + clusters + "/prod": func() (*admin.KubernetesClusterCAs, error) {
			return nil, ca.DeleteKubernetesClusterCAs(ctx, "t1", "prod")
		},
	} {
		t.Run(want, func(t *testing.T) {
			code = http.StatusOK
			cas, err := call()
			require.NoError(t, err)
			assert.Equal(t, want, got)
			if cas != nil {
				require.NotNil(t, cas.ClusterCA)
				assert.Equal(t, "ca-1", cas.ClusterCA.ID)
			}
			if want[:4] == "POST" {
				wantBody := `{"tenantId":"t1","cluster_name":"prod","validity_years":3,"key_algorithm":"ECDSA-P384"}`
				if strings.HasSuffix(want, "/sweep") {
					wantBody = `{"tenantId":"t1","cluster_name":"prod"}`
				}
				assert.JSONEq(t, wantBody, body)
			}

			code = http.StatusNotImplemented
			_, err = call()
			assert.True(t, errors.IsUnimplemented(err), "want unimplemented, got %v", err)
		})
	}
}

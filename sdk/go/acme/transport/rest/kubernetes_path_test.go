// Copyright (c) 2025 Automate The Things, LLC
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
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

// kubernetesWire records the requests that are sent and answers each one.
type kubernetesWire struct{ sent []string }

func (k *kubernetesWire) RoundTrip(r *http.Request) (*http.Response, error) {
	k.sent = append(k.sent, r.Method+" "+r.URL.EscapedPath())
	return &http.Response{
		StatusCode: http.StatusOK, Request: r,
		Header: http.Header{"Content-Type": {"application/json"}},
		Body:   io.NopCloser(strings.NewReader("{}")),
	}, nil
}

// TestKubernetesClusterCAs_MalformedNameIsNotSent checks that a tenant ID or
// cluster name that a router could clean to another cluster's path is refused
// before anything is sent.
func TestKubernetesClusterCAs_MalformedNameIsNotSent(t *testing.T) {
	tr, err := NewTransport(&transport.Config{Address: "https://ca.example.test"})
	require.NoError(t, err)
	rt := tr.(*Transport)
	wire := &kubernetesWire{}
	rt.client = &http.Client{Transport: wire}
	send := func(method, tenantID, cluster string) error {
		_, err := rt.Request(context.Background(), "admin.tenant.ca", method,
			map[string]interface{}{"tenantId": tenantID, "cluster_name": cluster})
		return err
	}
	const clusters = "/api/v1/tenants/t1/kubernetes/clusters"
	for method, want := range map[string]string{
		"createKubernetesClusterCAs": "POST " + clusters,
		"getKubernetesClusterCAs":    "GET " + clusters + "/prod",
		"rotateKubernetesClusterCAs": "POST " + clusters + "/prod/rotate",
		"sweepKubernetesClusterCAs":  "POST " + clusters + "/prod/sweep",
		"deleteKubernetesClusterCAs": "DELETE " + clusters + "/prod",
	} {
		t.Run(method, func(t *testing.T) {
			wire.sent = nil
			refused := [][2]string{{"other/../t1", "prod"}, {"..", "prod"}}
			if method != "createKubernetesClusterCAs" {
				refused = append(refused, [][2]string{
					{"t1", "other/../prod"}, {"t1", ".."}, {"t1", "Prod"}, {"t1", "-prod"}, {"t1", strings.Repeat("a", 50)},
				}...)
			}
			for _, names := range refused {
				err := send(method, names[0], names[1])
				assert.True(t, errors.IsInvalidInput(err), "%q: %v", names, err)
			}
			assert.Empty(t, wire.sent)
			require.NoError(t, send(method, "t1", "prod"))
			assert.Equal(t, []string{want}, wire.sent)
		})
	}
}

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

package admin

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
)

// kubernetesCalls calls each Kubernetes cluster CA operation of client, by
// the transport method it must send.
func kubernetesCalls(client TenantCAClient, tenantID, cluster string) map[string]func() (*KubernetesClusterCAs, error) {
	ctx := context.Background()
	req := &KubernetesClusterCAsRequest{ClusterName: cluster, ValidityYears: 3, KeyAlgorithm: "ECDSA-P384"}
	return map[string]func() (*KubernetesClusterCAs, error){
		"createKubernetesClusterCAs": func() (*KubernetesClusterCAs, error) {
			return client.CreateKubernetesClusterCAs(ctx, tenantID, req)
		},
		"getKubernetesClusterCAs": func() (*KubernetesClusterCAs, error) {
			return client.GetKubernetesClusterCAs(ctx, tenantID, cluster)
		},
		"rotateKubernetesClusterCAs": func() (*KubernetesClusterCAs, error) {
			return client.RotateKubernetesClusterCAs(ctx, tenantID, req)
		},
		"sweepKubernetesClusterCAs": func() (*KubernetesClusterCAs, error) {
			return client.SweepKubernetesClusterCAs(ctx, tenantID, cluster)
		},
		"deleteKubernetesClusterCAs": func() (*KubernetesClusterCAs, error) {
			return nil, client.DeleteKubernetesClusterCAs(ctx, tenantID, cluster)
		},
	}
}

func TestTenantCAClient_KubernetesClusterCAs(t *testing.T) {
	var service, method string
	var sent interface{}
	client := newTenantCAClient(&mockTransport{requestFunc: func(_ context.Context, s, m string, req interface{}) (interface{}, error) {
		service, method, sent = s, m, req
		return map[string]interface{}{"cluster_name": "prod", "front_proxy_ca": map[string]interface{}{"id": "ca-2"},
			"pending_deletion": []interface{}{map[string]interface{}{"id": "ca-old"}}}, nil
	}})
	for want, call := range kubernetesCalls(client, "t1", "prod") {
		t.Run(want, func(t *testing.T) {
			cas, err := call()
			require.NoError(t, err)
			assert.Equal(t, []string{"admin.tenant.ca", want}, []string{service, method})
			wantReq := &kubernetesClusterTransportRequest{TenantID: "t1", ClusterName: "prod"}
			if want[0] == 'c' || want[0] == 'r' {
				wantReq.ValidityYears = 3
				wantReq.KeyAlgorithm = "ECDSA-P384"
			}
			assert.Equal(t, wantReq, sent)
			if want[0] != 'd' {
				assert.Equal(t, &KubernetesClusterCAs{ClusterName: "prod", FrontProxyCA: &KubernetesCAInfo{ID: "ca-2"},
					PendingDeletion: []*KubernetesCAInfo{{ID: "ca-old"}}}, cas)
			}
		})
	}
}

// TestTenantCAClient_KubernetesClusterCAs_RefusesNames checks that a name
// that could change the route is refused before anything is sent.
func TestTenantCAClient_KubernetesClusterCAs_RefusesNames(t *testing.T) {
	sent := false
	client := newTenantCAClient(&mockTransport{requestFunc: func(context.Context, string, string, interface{}) (interface{}, error) {
		sent = true
		return map[string]interface{}{}, nil
	}})
	for _, names := range [][2]string{{"", "prod"}, {"..", "prod"}, {"a/b", "prod"}, {"t1", ""}, {"t1", ".."}, {"t1", "a/b"}, {"t1", "a?b"}} {
		for method, call := range kubernetesCalls(client, names[0], names[1]) {
			_, err := call()
			assert.True(t, errors.IsInvalidInput(err), "%s %q: %v", method, names, err)
		}
	}
	_, err := client.CreateKubernetesClusterCAs(context.Background(), "t1", nil)
	assert.True(t, errors.IsInvalidInput(err))
	_, err = client.RotateKubernetesClusterCAs(context.Background(), "t1", nil)
	assert.True(t, errors.IsInvalidInput(err))
	assert.False(t, sent, "a refused name reached the transport")
}

func TestTenantCAClient_KubernetesClusterCAs_TransportError(t *testing.T) {
	for method, call := range kubernetesCalls(newTenantCAClient(newMockTransportWithError(errTestConflict)), "t1", "prod") {
		_, err := call()
		assert.ErrorIs(t, err, errTestConflict, method)
	}
}

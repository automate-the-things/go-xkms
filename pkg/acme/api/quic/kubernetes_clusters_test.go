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

package quic

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// kubernetesTransport answers every request with code and body and records
// the last one.
type kubernetesTransport struct {
	code int
	body any

	method, path, sent, authorization string
}

// RoundTrip implements http.RoundTripper.
func (k *kubernetesTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	k.method, k.path, k.authorization, k.sent = r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization"), ""
	if r.Body != nil {
		sent, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		k.sent = string(sent)
	}
	rec := httptest.NewRecorder()
	rec.WriteHeader(k.code)
	if err := json.NewEncoder(rec).Encode(k.body); err != nil {
		return nil, err
	}
	return rec.Result(), nil
}

func (k *kubernetesTransport) adapter() *Adapter {
	return &Adapter{baseURL: "https://xkms.test", authToken: "token", httpClient: &http.Client{Transport: k}}
}

// kubernetesCalls calls each Kubernetes cluster CA method of adapter.
func kubernetesCalls(adapter *Adapter) map[string]func() (*admin.KubernetesClusterCAs, error) {
	ctx := context.Background()
	req := &admin.KubernetesClusterCAsRequest{ClusterName: "prod", ValidityYears: 3}
	return map[string]func() (*admin.KubernetesClusterCAs, error){
		"create": func() (*admin.KubernetesClusterCAs, error) { return adapter.CreateKubernetesClusterCAs(ctx, "t1", req) },
		"get":    func() (*admin.KubernetesClusterCAs, error) { return adapter.GetKubernetesClusterCAs(ctx, "t1", "prod") },
		"rotate": func() (*admin.KubernetesClusterCAs, error) { return adapter.RotateKubernetesClusterCAs(ctx, "t1", req) },
		"delete": func() (*admin.KubernetesClusterCAs, error) {
			return nil, adapter.DeleteKubernetesClusterCAs(ctx, "t1", "prod")
		},
	}
}

func TestKubernetesClusterCAs_RequestAndAnswer(t *testing.T) {
	const clusters = "/api/v1/tenants/t1/kubernetes/clusters"
	const body = `{"cluster_name":"prod","validity_years":3}`
	want := &admin.KubernetesClusterCAs{ClusterName: "prod", ClusterCA: &admin.KubernetesCAInfo{ID: "ca-1"}}
	for op, sent := range map[string][3]string{
		"create": {http.MethodPost, clusters, body},
		"get":    {http.MethodGet, clusters + "/prod", ""},
		"rotate": {http.MethodPost, clusters + "/prod/rotate", body},
		"delete": {http.MethodDelete, clusters + "/prod", ""},
	} {
		t.Run(op, func(t *testing.T) {
			transport := &kubernetesTransport{code: http.StatusOK, body: want}
			got, err := kubernetesCalls(transport.adapter())[op]()
			require.NoError(t, err)
			assert.Equal(t, sent, [3]string{transport.method, transport.path, transport.sent})
			assert.Equal(t, "Bearer token", transport.authorization)
			if op != "delete" {
				assert.Equal(t, want, got)
			}
		})
	}
}

func TestKubernetesClusterCAs_TypedErrors(t *testing.T) {
	for _, refusal := range []error{
		admin.ErrKubernetesNotBuiltIn,
		admin.ErrKubernetesClusterExists,
		admin.ErrKubernetesClusterInterrupted,
		admin.ErrKubernetesClusterNotFound,
		admin.ErrTenantRootCANotFound,
	} {
		transport := &kubernetesTransport{code: http.StatusTeapot, body: admin.ProblemDetail{Detail: refusal.Error()}}
		for op, call := range kubernetesCalls(transport.adapter()) {
			_, err := call()
			assert.ErrorIs(t, err, refusal, op)
		}
	}
	for op, call := range kubernetesCalls((&kubernetesTransport{code: http.StatusNotFound, body: admin.ProblemDetail{Detail: "Tenant not found"}}).adapter()) {
		_, err := call()
		assert.ErrorIs(t, err, admin.ErrTenantNotFound, op)
	}
	for op, call := range kubernetesCalls((&kubernetesTransport{code: http.StatusInternalServerError, body: admin.ProblemDetail{Title: "Internal Server Error", Detail: "fixed text"}}).adapter()) {
		_, err := call()
		assert.True(t, caerrors.IsType(err, caerrors.ConnectionFailure), op)
		assert.ErrorContains(t, err, "fixed text", op)
	}
}

// TestKubernetesClusterCAs_NameStaysInItsPathSegment checks that a cluster or
// tenant name cannot reach another route.
func TestKubernetesClusterCAs_NameStaysInItsPathSegment(t *testing.T) {
	transport := &kubernetesTransport{code: http.StatusOK, body: struct{}{}}
	require.NoError(t, transport.adapter().DeleteKubernetesClusterCAs(context.Background(), "a/b", "../../eab"))
	assert.Equal(t, "/api/v1/tenants/a%2Fb/kubernetes/clusters/..%2F..%2Feab", transport.path)
}

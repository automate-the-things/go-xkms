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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/gorilla/mux"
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
	req := &admin.KubernetesClusterCAsRequest{ClusterName: "prod", ValidityYears: 3, KeyAlgorithm: "ECDSA-P384"}
	return map[string]func() (*admin.KubernetesClusterCAs, error){
		"create": func() (*admin.KubernetesClusterCAs, error) { return adapter.CreateKubernetesClusterCAs(ctx, "t1", req) },
		"get":    func() (*admin.KubernetesClusterCAs, error) { return adapter.GetKubernetesClusterCAs(ctx, "t1", "prod") },
		"rotate": func() (*admin.KubernetesClusterCAs, error) { return adapter.RotateKubernetesClusterCAs(ctx, "t1", req) },
		"sweep": func() (*admin.KubernetesClusterCAs, error) {
			return adapter.SweepKubernetesClusterCAs(ctx, "t1", "prod")
		},
		"delete": func() (*admin.KubernetesClusterCAs, error) {
			return nil, adapter.DeleteKubernetesClusterCAs(ctx, "t1", "prod")
		},
	}
}

func TestKubernetesClusterCAs_RequestAndAnswer(t *testing.T) {
	const clusters = "/api/v1/tenants/t1/kubernetes/clusters"
	const body = `{"cluster_name":"prod","validity_years":3,"key_algorithm":"ECDSA-P384"}`
	want := &admin.KubernetesClusterCAs{ClusterName: "prod", ClusterCA: &admin.KubernetesCAInfo{ID: "ca-1"},
		PendingDeletion: []*admin.KubernetesCAInfo{{ID: "ca-old"}}}
	for op, sent := range map[string][3]string{
		"create": {http.MethodPost, clusters, body},
		"get":    {http.MethodGet, clusters + "/prod", ""},
		"rotate": {http.MethodPost, clusters + "/prod/rotate", body},
		"sweep":  {http.MethodPost, clusters + "/prod/sweep", ""},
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
		admin.ErrKubernetesKeyAlgorithmNotAllowed,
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

// kubernetesRouter answers requests with the router of the tenant routes,
// whose tenant service records the cluster calls that reach it.
type kubernetesRouter struct {
	admin.TenantService
	router  *mux.Router
	sent    int
	reached []string
}

func newKubernetesRouter() *kubernetesRouter {
	k := &kubernetesRouter{router: mux.NewRouter()}
	admin.NewTenantHandlers(k, slog.New(slog.DiscardHandler)).RegisterAuthorizedRoutes(k.router, k, nil)
	return k
}

// Authenticate implements admin.AuthHandler with a caller of tenant t1.
func (k *kubernetesRouter) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := &admin.AuthenticatedUser{UserID: "operator", TenantID: "t1"}
		ctx := context.WithValue(r.Context(), admin.ContextKeyUser, user)
		next.ServeHTTP(w, r.WithContext(qrdbsdk.ContextWithTenant(ctx, "t1")))
	})
}

// RoundTrip implements http.RoundTripper.
func (k *kubernetesRouter) RoundTrip(r *http.Request) (*http.Response, error) {
	k.sent++
	rec := httptest.NewRecorder()
	k.router.ServeHTTP(rec, r)
	resp := rec.Result()
	resp.Request = r
	return resp, nil
}

func (k *kubernetesRouter) GetKubernetesClusterCAs(_ context.Context, tenantID, cluster string) (*admin.KubernetesClusterCAs, error) {
	k.reached = append(k.reached, "get "+tenantID+" "+cluster)
	return &admin.KubernetesClusterCAs{ClusterName: cluster}, nil
}

func (k *kubernetesRouter) RotateKubernetesClusterCAs(_ context.Context, tenantID string, req admin.KubernetesClusterCAsRequest) (*admin.KubernetesClusterCAs, error) {
	k.reached = append(k.reached, "rotate "+tenantID+" "+req.ClusterName)
	return &admin.KubernetesClusterCAs{ClusterName: req.ClusterName}, nil
}

func (k *kubernetesRouter) SweepKubernetesClusterCAs(_ context.Context, tenantID, cluster string) (*admin.KubernetesClusterCAs, error) {
	k.reached = append(k.reached, "sweep "+tenantID+" "+cluster)
	return &admin.KubernetesClusterCAs{ClusterName: cluster}, nil
}

func (k *kubernetesRouter) DeleteKubernetesClusterCAs(_ context.Context, tenantID, cluster string) error {
	k.reached = append(k.reached, "delete "+tenantID+" "+cluster)
	return nil
}

// TestKubernetesClusterCAs_MalformedNameReachesNoCluster checks against the
// real router that a name with dot segments is refused before it is sent: the
// router would clean it to another cluster's path and redirect there.
func TestKubernetesClusterCAs_MalformedNameReachesNoCluster(t *testing.T) {
	ctx := context.Background()
	for name, call := range map[string]func(*Adapter, string, string) error{
		"get": func(a *Adapter, tenantID, cluster string) error {
			_, err := a.GetKubernetesClusterCAs(ctx, tenantID, cluster)
			return err
		},
		"rotate": func(a *Adapter, tenantID, cluster string) error {
			_, err := a.RotateKubernetesClusterCAs(ctx, tenantID, &admin.KubernetesClusterCAsRequest{ClusterName: cluster})
			return err
		},
		"sweep": func(a *Adapter, tenantID, cluster string) error {
			_, err := a.SweepKubernetesClusterCAs(ctx, tenantID, cluster)
			return err
		},
		"delete": func(a *Adapter, tenantID, cluster string) error {
			return a.DeleteKubernetesClusterCAs(ctx, tenantID, cluster)
		},
	} {
		t.Run(name, func(t *testing.T) {
			k := newKubernetesRouter()
			adapter := &Adapter{baseURL: "https://xkms.test", httpClient: &http.Client{Transport: k}}
			for _, names := range [][2]string{
				{"t1", "other/../prod"}, {"t1", ".."}, {"t1", ""}, {"t1", "Prod"}, {"t1", "-prod"},
				{"t1", strings.Repeat("a", 50)}, {"other/../t1", "prod"}, {"..", "prod"}, {"", "prod"},
			} {
				err := call(adapter, names[0], names[1])
				assert.True(t, caerrors.IsType(err, caerrors.Malformed), "%q: %v", names, err)
			}
			assert.Zero(t, k.sent, "nothing is sent")
			assert.Empty(t, k.reached)
			require.NoError(t, call(adapter, "t1", "prod"))
			assert.Equal(t, []string{name + " t1 prod"}, k.reached)
		})
	}
	k := newKubernetesRouter()
	adapter := &Adapter{baseURL: "https://xkms.test", httpClient: &http.Client{Transport: k}}
	_, err := adapter.CreateKubernetesClusterCAs(ctx, "other/../t1", &admin.KubernetesClusterCAsRequest{ClusterName: "prod"})
	assert.True(t, caerrors.IsType(err, caerrors.Malformed), "%v", err)
	assert.Zero(t, k.sent, "nothing is sent")
}

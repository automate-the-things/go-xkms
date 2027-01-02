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

//go:build codec_json

package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// kubernetesRoute is one of the REST operations on a Kubernetes cluster's CAs.
type kubernetesRoute struct {
	op, method, path, body string
	code                   int
	serve                  func(*TenantHandlers, http.ResponseWriter, *http.Request)
}

const kubernetesClustersURL = "/api/v1/tenants/acme-corp/kubernetes/clusters"

var kubernetesRoutes = []kubernetesRoute{
	{"create", http.MethodPost, kubernetesClustersURL, `{"cluster_name":"prod","validity_years":3,"key_algorithm":"ECDSA-P384"}`, http.StatusCreated, (*TenantHandlers).CreateTenantKubernetesClusterCAs},
	{"get", http.MethodGet, kubernetesClustersURL + "/prod", "", http.StatusOK, (*TenantHandlers).GetTenantKubernetesClusterCAs},
	{"rotate", http.MethodPost, kubernetesClustersURL + "/prod/rotate", `{"validity_years":3,"key_algorithm":"ECDSA-P384"}`, http.StatusOK, (*TenantHandlers).RotateTenantKubernetesClusterCAs},
	{"sweep", http.MethodPost, kubernetesClustersURL + "/prod/sweep", "", http.StatusOK, (*TenantHandlers).SweepTenantKubernetesClusterCAs},
	{"delete", http.MethodDelete, kubernetesClustersURL + "/prod", "", http.StatusOK, (*TenantHandlers).DeleteTenantKubernetesClusterCAs},
}

// call serves the route with body as a user of tenant userTenant, or without
// a user when that is empty.
func (k kubernetesRoute) call(service *mockTenantService, log *bytes.Buffer, userTenant, body string) *httptest.ResponseRecorder {
	h := NewTenantHandlers(service, slog.New(slog.NewTextHandler(log, nil)))
	req := httptest.NewRequest(k.method, k.path, strings.NewReader(body))
	req = mux.SetURLVars(req, map[string]string{"id": "acme-corp", "cluster": "prod"})
	if userTenant != "" {
		req = addUserToRequest(req, createAdminUser(userTenant))
	}
	rec := httptest.NewRecorder()
	k.serve(h, rec, req)
	return rec
}

func TestKubernetesClusterHandlers_AnswerMatchesSpec(t *testing.T) {
	_, router := loadAdminAPISpecRouter(t)
	issued := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	cas := &KubernetesClusterCAs{
		ClusterName:  "prod",
		ClusterCA:    &KubernetesCAInfo{ID: "ca-1", Purpose: entities.CAPurposeKubernetesCluster, NotBefore: issued, NotAfter: issued.AddDate(3, 0, 0), CreatedAt: issued},
		FrontProxyCA: &KubernetesCAInfo{ID: "ca-2", Purpose: entities.CAPurposeKubernetesFrontProxy, NotBefore: issued, NotAfter: issued.AddDate(3, 0, 0), CreatedAt: issued},
	}
	for _, route := range kubernetesRoutes {
		t.Run(route.op, func(t *testing.T) {
			service := &mockTenantService{kubernetes: mockKubernetesClusters{cas: cas}}
			rec := route.call(service, &bytes.Buffer{}, "acme-corp", route.body)
			require.Equal(t, route.code, rec.Code)
			requireResponseMatchesSpec(t, router, route.method, route.path, rec)

			assert.Equal(t, route.op, service.kubernetes.op)
			assert.Equal(t, "acme-corp", service.kubernetes.tenantID)
			assert.Equal(t, "prod", service.kubernetes.cluster)
			if route.body != "" {
				assert.Equal(t, 3, service.kubernetes.validityYears)
				assert.Equal(t, "ECDSA-P384", service.kubernetes.keyAlgorithm)
			}
			if route.op != "delete" {
				var got KubernetesClusterCAs
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
				assert.Equal(t, *cas, got)
			}
		})
	}
}

func TestKubernetesClusterHandlers_Refusals(t *testing.T) {
	_, router := loadAdminAPISpecRouter(t)
	for _, tc := range []struct {
		err  error
		code int
	}{
		{ErrKubernetesNotBuiltIn, http.StatusNotImplemented},
		{ErrTenantCAKeysNotConfigured, http.StatusNotImplemented},
		{ErrIssuerPolicyNotConfigured, http.StatusNotImplemented},
		{ErrKubernetesClusterExists, http.StatusConflict},
		{ErrKubernetesClusterInterrupted, http.StatusConflict},
		{ErrKubernetesClusterNotFound, http.StatusNotFound},
		{ErrTenantRootCANotFound, http.StatusNotFound},
		{ErrTenantNotFound, http.StatusNotFound},
		{ErrKubernetesKeyAlgorithmNotAllowed, http.StatusBadRequest},
		{wrapInputError("cluster_name", "is empty"), http.StatusBadRequest},
	} {
		for _, route := range kubernetesRoutes {
			t.Run(route.op+"/"+tc.err.Error(), func(t *testing.T) {
				service := &mockTenantService{kubernetes: mockKubernetesClusters{err: fmt.Errorf("backend detail: %w", tc.err)}}
				rec := route.call(service, &bytes.Buffer{}, "acme-corp", route.body)
				require.Equal(t, tc.code, rec.Code)
				if tc.code != http.StatusConflict || route.method == http.MethodPost {
					requireResponseMatchesSpec(t, router, route.method, route.path, rec)
				}

				var problem ProblemDetail
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &problem))
				assert.NotContains(t, problem.Detail, "backend detail")
				typed := KubernetesClusterErrorFromMessage(problem.Detail)
				require.Error(t, typed, "a client adapter reads the refusal back")
				if tc.code != http.StatusBadRequest || errors.Is(tc.err, ErrKubernetesKeyAlgorithmNotAllowed) {
					assert.ErrorIs(t, typed, tc.err)
				}
			})
		}
	}
}

func TestKubernetesClusterHandlers_WithholdInternalError(t *testing.T) {
	for _, route := range kubernetesRoutes {
		t.Run(route.op, func(t *testing.T) {
			var log bytes.Buffer
			service := &mockTenantService{kubernetes: mockKubernetesClusters{err: errors.New("disk /dev/sda failed")}}
			rec := route.call(service, &log, "acme-corp", route.body)
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			assert.NotContains(t, rec.Body.String(), "/dev/sda")
			assert.Contains(t, log.String(), "disk /dev/sda failed")
		})
	}
}

// TestKubernetesClusterHandlers_ForeignTenant checks that a caller who may
// not reach the tenant is refused before the service or the body is looked at.
func TestKubernetesClusterHandlers_ForeignTenant(t *testing.T) {
	for _, route := range kubernetesRoutes {
		for userTenant, code := range map[string]int{"other-corp": http.StatusNotFound, "": http.StatusUnauthorized} {
			service := &mockTenantService{}
			rec := route.call(service, &bytes.Buffer{}, userTenant, "{")
			assert.Equal(t, code, rec.Code, route.op)
			assert.Empty(t, service.kubernetes.op, "%s reached the service", route.op)
		}
	}
}

func TestKubernetesClusterHandlers_MalformedBody(t *testing.T) {
	create, rotate := kubernetesRoutes[0], kubernetesRoutes[2]
	for name, tc := range map[string]struct {
		route kubernetesRoute
		body  string
	}{
		"create without a body":         {create, ""},
		"create with broken JSON":       {create, "{"},
		"rotate with broken JSON":       {rotate, "{"},
		"rotate names a second cluster": {rotate, `{"cluster_name":"staging"}`},
	} {
		t.Run(name, func(t *testing.T) {
			service := &mockTenantService{}
			assert.Equal(t, http.StatusBadRequest, tc.route.call(service, &bytes.Buffer{}, "acme-corp", tc.body).Code)
			assert.Empty(t, service.kubernetes.op)
		})
	}
	service := &mockTenantService{}
	assert.Equal(t, http.StatusOK, rotate.call(service, &bytes.Buffer{}, "acme-corp", "").Code, "a rotation needs no body")
	assert.Equal(t, "prod", service.kubernetes.cluster)
}

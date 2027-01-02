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

//go:build !integration

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// kubernetesMCPMethods names the method of each Kubernetes cluster CA
// operation.
var kubernetesMCPMethods = map[string]string{
	"create": "admin.createKubernetesClusterCAs",
	"get":    "admin.getKubernetesClusterCAs",
	"rotate": "admin.rotateKubernetesClusterCAs",
	"sweep":  "admin.sweepKubernetesClusterCAs",
	"delete": "admin.deleteKubernetesClusterCAs",
}

const kubernetesMCPParams = `{"tenantId":"t1","cluster_name":"prod","validity_years":3,"key_algorithm":"ECDSA-P384"}`

// kubernetesMCPCall sends one JSON-RPC request with params to server.
func kubernetesMCPCall(t *testing.T, server *MultiProtocolServer, method, params string) MCPResponse {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":%s,"id":1}`, method, params)
	rec := httptest.NewRecorder()
	server.handleMCP(rec, mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))))

	var resp MCPResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	return resp
}

func TestMCP_KubernetesClusterCAs_PassesRequestAndAnswer(t *testing.T) {
	for op, method := range kubernetesMCPMethods {
		t.Run(op, func(t *testing.T) {
			tenants := &mockTenantService{kubernetes: mockKubernetesClusters{cas: &admin.KubernetesClusterCAs{
				ClusterName: "prod", ClusterCA: &admin.KubernetesCAInfo{ID: "ca-1"},
			}}}
			resp := kubernetesMCPCall(t, newTestServer(&mockAdminService{}, tenants), method, kubernetesMCPParams)
			require.Nil(t, resp.Error)

			assert.Equal(t, op, tenants.kubernetes.op)
			assert.Equal(t, "t1", tenants.kubernetes.tenantID)
			assert.Equal(t, "prod", tenants.kubernetes.cluster)
			if op == "create" || op == "rotate" {
				assert.Equal(t, 3, tenants.kubernetes.validityYears)
				assert.Equal(t, "ECDSA-P384", tenants.kubernetes.keyAlgorithm)
			}
			result, ok := resp.Result.(map[string]any)
			require.True(t, ok, "result = %v", resp.Result)
			if op == "delete" {
				assert.Empty(t, result)
				return
			}
			assert.Equal(t, "prod", result["cluster_name"])
			ca, ok := result["cluster_ca"].(map[string]any)
			require.True(t, ok, "cluster_ca = %v", result["cluster_ca"])
			assert.Equal(t, "ca-1", ca["id"])
		})
	}
}

func TestMCP_KubernetesClusterCAs_Refusals(t *testing.T) {
	cases := []struct {
		err     error
		code    int
		message string
	}{
		{admin.ErrKubernetesNotBuiltIn, mcpCodeNotServed, "Not implemented"},
		{admin.ErrTenantCAKeysNotConfigured, mcpCodeNotServed, "Not implemented"},
		{admin.ErrIssuerPolicyNotConfigured, mcpCodeNotServed, "Not implemented"},
		{admin.ErrKubernetesClusterExists, -32004, "Conflict"},
		{admin.ErrKubernetesClusterInterrupted, -32004, "Conflict"},
		{admin.ErrKubernetesClusterNotFound, -32001, "Not found"},
		{admin.ErrTenantRootCANotFound, -32001, "Not found"},
		{admin.ErrTenantNotFound, -32001, "Not found"},
		{admin.ErrKubernetesKeyAlgorithmNotAllowed, -32602, "Invalid params"},
		{caerrors.MalformedError("admin: invalid input - cluster_name: is empty"), -32602, "Invalid params"},
	}
	for op, method := range kubernetesMCPMethods {
		for _, tc := range cases {
			t.Run(op+"/"+tc.err.Error(), func(t *testing.T) {
				tenants := &mockTenantService{kubernetes: mockKubernetesClusters{err: fmt.Errorf("backend detail: %w", tc.err)}}
				resp := kubernetesMCPCall(t, newTestServer(&mockAdminService{}, tenants), method, kubernetesMCPParams)
				require.NotNil(t, resp.Error)
				assert.Equal(t, tc.code, resp.Error.Code)
				assert.Equal(t, tc.message, resp.Error.Message)
				assert.Equal(t, tc.err.Error(), resp.Error.Data)
			})
		}
	}
}

func TestMCP_KubernetesClusterCAs_WithholdsInternalError(t *testing.T) {
	for op, method := range kubernetesMCPMethods {
		t.Run(op, func(t *testing.T) {
			var log bytes.Buffer
			tenants := &mockTenantService{kubernetes: mockKubernetesClusters{err: errors.New("disk /dev/sda failed")}}
			server := newTestServer(&mockAdminService{}, tenants)
			server.logger = slog.New(slog.NewTextHandler(&log, nil))
			resp := kubernetesMCPCall(t, server, method, kubernetesMCPParams)
			require.NotNil(t, resp.Error)
			assert.Equal(t, MCPError{Code: -32603, Message: "Internal error"}, *resp.Error)
			assert.Contains(t, log.String(), "disk /dev/sda failed")
		})
	}
}

func TestMCP_KubernetesClusterCAs_MalformedParams(t *testing.T) {
	for op, method := range kubernetesMCPMethods {
		tenants := &mockTenantService{}
		resp := kubernetesMCPCall(t, newTestServer(&mockAdminService{}, tenants), method, `{"tenantId":7}`)
		require.NotNil(t, resp.Error, op)
		assert.Equal(t, -32602, resp.Error.Code, op)
		assert.Empty(t, tenants.kubernetes.op, "malformed %s params reached the service", op)
	}
}

func TestMCP_KubernetesClusterCAs_NoTenantService(t *testing.T) {
	for op, method := range kubernetesMCPMethods {
		server := newTestServer(&mockAdminService{}, nil)
		server.tenantService = nil
		resp := kubernetesMCPCall(t, server, method, kubernetesMCPParams)
		require.NotNil(t, resp.Error, op)
		assert.Equal(t, -32603, resp.Error.Code, op)
	}
}

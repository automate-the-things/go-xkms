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

package mcp

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/api"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// kubernetesCalls calls each Kubernetes cluster CA method of an adapter for
// handler, by the JSON-RPC method it must send.
func kubernetesCalls(t *testing.T, handler *mockMCPHandler) map[string]func() (*admin.KubernetesClusterCAs, error) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	adapter, err := NewAdapter(&api.AdapterConfig{MCPAddr: strings.TrimPrefix(server.URL, "http://")})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, adapter.Close()) })

	ctx := context.Background()
	req := &admin.KubernetesClusterCAsRequest{ClusterName: "prod", ValidityYears: 3, KeyAlgorithm: "ECDSA-P384"}
	return map[string]func() (*admin.KubernetesClusterCAs, error){
		"admin.createKubernetesClusterCAs": func() (*admin.KubernetesClusterCAs, error) {
			return adapter.CreateKubernetesClusterCAs(ctx, "t1", req)
		},
		"admin.getKubernetesClusterCAs": func() (*admin.KubernetesClusterCAs, error) {
			return adapter.GetKubernetesClusterCAs(ctx, "t1", "prod")
		},
		"admin.rotateKubernetesClusterCAs": func() (*admin.KubernetesClusterCAs, error) {
			return adapter.RotateKubernetesClusterCAs(ctx, "t1", req)
		},
		"admin.sweepKubernetesClusterCAs": func() (*admin.KubernetesClusterCAs, error) {
			return adapter.SweepKubernetesClusterCAs(ctx, "t1", "prod")
		},
		"admin.deleteKubernetesClusterCAs": func() (*admin.KubernetesClusterCAs, error) {
			return nil, adapter.DeleteKubernetesClusterCAs(ctx, "t1", "prod")
		},
	}
}

func TestKubernetesClusterCAs_RequestAndAnswer(t *testing.T) {
	want := &admin.KubernetesClusterCAs{ClusterName: "prod", ClusterCA: &admin.KubernetesCAInfo{ID: "ca-1"}}
	handler := newMockMCPHandler(t)
	var gotMethod, gotParams string
	handler.validateParams = func(method string, params json.RawMessage) error {
		gotMethod, gotParams = method, string(params)
		return nil
	}
	for method, call := range kubernetesCalls(t, handler) {
		t.Run(method, func(t *testing.T) {
			handler.responses[method] = want
			got, err := call()
			require.NoError(t, err)
			assert.Equal(t, method, gotMethod)
			params := `{"tenantId":"t1","cluster_name":"prod"}`
			if strings.Contains(method, "create") || strings.Contains(method, "rotate") {
				params = `{"tenantId":"t1","cluster_name":"prod","validity_years":3,"key_algorithm":"ECDSA-P384"}`
			}
			assert.JSONEq(t, params, gotParams)
			if !strings.Contains(method, "delete") {
				assert.Equal(t, want, got)
			}
		})
	}
}

func TestKubernetesClusterCAs_TypedErrors(t *testing.T) {
	handler := newMockMCPHandler(t)
	for method, call := range kubernetesCalls(t, handler) {
		for _, refusal := range []error{
			admin.ErrKubernetesNotBuiltIn,
			admin.ErrKubernetesClusterExists,
			admin.ErrKubernetesClusterInterrupted,
			admin.ErrKubernetesKeyAlgorithmNotAllowed,
			admin.ErrKubernetesClusterNotFound,
			admin.ErrTenantRootCANotFound,
			admin.ErrTenantNotFound,
		} {
			handler.errors[method] = &JSONRPCError{Code: -32001, Message: "refused", Data: refusal.Error()}
			_, err := call()
			assert.ErrorIs(t, err, refusal, method)
		}

		handler.errors[method] = &JSONRPCError{Code: -32602, Message: "Invalid params", Data: "admin: invalid input - cluster_name: is empty"}
		_, err := call()
		assert.True(t, caerrors.IsType(err, caerrors.Malformed), "%s: %v", method, err)

		handler.errors[method] = &JSONRPCError{Code: -32603, Message: "Internal error"}
		_, err = call()
		assert.ErrorContains(t, err, "RPC error -32603: Internal error", method)
	}
}

// TestKubernetesRPCError_OtherMethod checks that the error of another method
// keeps its form.
func TestKubernetesRPCError_OtherMethod(t *testing.T) {
	assert.NoError(t, kubernetesRPCError("admin.getTenant", &JSONRPCError{Code: -32001, Data: admin.ErrTenantNotFound.Error()}))
}

// Copyright (c) 2025 Jeremy Hahn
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

//go:build integration

package bootstrap

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/rest"
)

// TestWaitForServerReady_WaitsForTheTenantService stands in for a unified
// listener whose readiness answers 200 before the tenant service is wired:
// the wait must not return until a tenant call succeeds.
func TestWaitForServerReady_WaitsForTheTenantService(t *testing.T) {
	const unwired = 3
	var tenantCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/tenants/" {
			if tenantCalls.Add(1) <= unwired {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"keystore: tenant service not configured"}`))
				return
			}
			_, _ = w.Write([]byte(`{"tenants":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	t.Cleanup(srv.Close)

	tr, err := rest.New(transport.WithAddress(srv.URL))
	if err != nil {
		t.Fatalf("create REST transport: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := tr.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	waitForServerReady(t, tr, 30*time.Second)
	if got := tenantCalls.Load(); got <= unwired {
		t.Fatalf("waitForServerReady returned after %d tenant calls, all refused: the tenant service was not yet wired", got)
	}
}

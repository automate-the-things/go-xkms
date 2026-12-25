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

package admin

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
)

// TestTenantCAClient_UpdateTenantStatus_RefusesUnsafeTenantID proves a tenant
// ID that could change which route the status PUT reaches is refused as
// invalid input before any request is dispatched.
func TestTenantCAClient_UpdateTenantStatus_RefusesUnsafeTenantID(t *testing.T) {
	for _, id := range []string{"a/b", "../system", "a?x=1", "a#frag", "a%2Fb", "a b", "a\\b", "a\x00", ".", ".."} {
		t.Run(id, func(t *testing.T) {
			sent := false
			c := newTenantCAClient(&mockTransport{requestFunc: func(context.Context, string, string, interface{}) (interface{}, error) {
				sent = true
				return nil, nil
			}})
			err := c.UpdateTenantStatus(context.Background(), id, "suspended")
			if !errors.IsInvalidInput(err) {
				t.Fatalf("UpdateTenantStatus(%q) error = %v, want invalid input", id, err)
			}
			if sent {
				t.Fatalf("UpdateTenantStatus(%q) dispatched a request", id)
			}
		})
	}
}

// TestTenantCAClient_UpdateTenantStatus_SendsPlainTenantID proves an ordinary
// tenant ID passes the check and is sent.
func TestTenantCAClient_UpdateTenantStatus_SendsPlainTenantID(t *testing.T) {
	var got *updateTenantStatusTransportRequest
	c := newTenantCAClient(&mockTransport{requestFunc: func(_ context.Context, _, _ string, req interface{}) (interface{}, error) {
		got = req.(*updateTenantStatusTransportRequest)
		return nil, nil
	}})
	if err := c.UpdateTenantStatus(context.Background(), "tenant-1700000000.eu_west", "suspended"); err != nil {
		t.Fatalf("UpdateTenantStatus: %v", err)
	}
	if got == nil || got.TenantID != "tenant-1700000000.eu_west" || got.Status != "suspended" {
		t.Fatalf("sent %+v", got)
	}
}

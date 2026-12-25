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

package client_test

import (
	"math"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/account"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/authorization"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/challenge"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/directory"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/order"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport/embedded"
)

// TestMapResponse_TypedWrappers pins that the typed replies of the QUIC
// transport (the client packages' own response types) and of the embedded
// transport reach the caller's object, not only the wrapper around it.
func TestMapResponse_TypedWrappers(t *testing.T) {
	const wantURL = "https://ca.example/acme/new-nonce"

	t.Run("directory", func(t *testing.T) {
		for name, raw := range map[string]interface{}{
			"quic":     &directory.GetResponse{Directory: &directory.Directory{NewNonce: wantURL}},
			"embedded": &embedded.GetDirectoryResponse{NewNonce: wantURL},
		} {
			var got directory.Directory
			if err := client.MapResponse(raw, &got); err != nil {
				t.Fatalf("%s: unexpected error: %v", name, err)
			}
			if got.NewNonce != wantURL {
				t.Errorf("%s: NewNonce = %q, want %q", name, got.NewNonce, wantURL)
			}
		}
	})

	t.Run("account", func(t *testing.T) {
		for name, raw := range map[string]interface{}{
			"quic":     &account.CreateResponse{Account: &account.Account{Status: "valid"}},
			"embedded": &embedded.CreateAccountResponse{Account: &embedded.AccountResponse{Status: "valid"}},
		} {
			var got account.Account
			if err := client.MapResponse(raw, &got); err != nil {
				t.Fatalf("%s: unexpected error: %v", name, err)
			}
			if got.Status != "valid" {
				t.Errorf("%s: Status = %q, want valid", name, got.Status)
			}
		}
	})

	t.Run("account_id_keeps_its_digits", func(t *testing.T) {
		raw := &account.CreateResponse{Account: &account.Account{ID: math.MaxUint64 - 1}}
		var got account.Account
		if err := client.MapResponse(raw, &got); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.ID != math.MaxUint64-1 {
			t.Errorf("ID = %d, want %d", got.ID, uint64(math.MaxUint64-1))
		}
	})

	t.Run("order", func(t *testing.T) {
		const certURL = "https://ca.example/acme/cert/1"
		for name, raw := range map[string]interface{}{
			"quic":          &order.CreateResponse{Order: &order.Order{Status: "valid", Certificate: certURL}},
			"embedded":      &embedded.GetOrderResponse{Order: &embedded.OrderResponse{Status: "valid", Certificate: certURL}},
			"embedded_flat": &embedded.OrderResponse{Status: "valid", Certificate: certURL},
		} {
			var got order.Order
			if err := client.MapResponse(raw, &got); err != nil {
				t.Fatalf("%s: unexpected error: %v", name, err)
			}
			if got.Status != "valid" || got.Certificate != certURL {
				t.Errorf("%s: order = %+v, want status valid and certificate %q", name, got, certURL)
			}
		}
	})

	t.Run("order_list", func(t *testing.T) {
		for name, raw := range map[string]interface{}{
			"quic":     &order.ListResponse{Orders: []string{wantURL}},
			"embedded": &embedded.ListOrdersResponse{Orders: []string{wantURL}},
		} {
			var got order.ListResponse
			if err := client.MapResponse(raw, &got); err != nil {
				t.Fatalf("%s: unexpected error: %v", name, err)
			}
			if len(got.Orders) != 1 || got.Orders[0] != wantURL {
				t.Errorf("%s: Orders = %v, want [%s]", name, got.Orders, wantURL)
			}
		}
	})

	t.Run("authorization", func(t *testing.T) {
		for name, raw := range map[string]interface{}{
			"quic":     &authorization.GetResponse{Authorization: &authorization.Authorization{Status: "valid"}},
			"embedded": &embedded.GetAuthorizationResponse{Authorization: &embedded.AuthorizationResponse{Status: "valid"}},
		} {
			var got authorization.Authorization
			if err := client.MapResponse(raw, &got); err != nil {
				t.Fatalf("%s: unexpected error: %v", name, err)
			}
			if got.Status != "valid" {
				t.Errorf("%s: Status = %q, want valid", name, got.Status)
			}
		}
	})

	t.Run("challenge", func(t *testing.T) {
		for name, raw := range map[string]interface{}{
			"quic":     &challenge.GetResponse{Challenge: &challenge.Challenge{Token: "tok"}},
			"embedded": &embedded.GetChallengeResponse{Challenge: &embedded.ChallengeResponse{Token: "tok"}},
		} {
			var got challenge.Challenge
			if err := client.MapResponse(raw, &got); err != nil {
				t.Fatalf("%s: unexpected error: %v", name, err)
			}
			if got.Token != "tok" {
				t.Errorf("%s: Token = %q, want tok", name, got.Token)
			}
		}
	})

	t.Run("wrapper_without_object", func(t *testing.T) {
		var got account.Account
		err := client.MapResponse(&account.GetResponse{Nonce: "n"}, &got)
		if err == nil || !strings.Contains(err.Error(), "no data in transport response") {
			t.Errorf("error = %v, want \"no data in transport response\"", err)
		}
	})
}

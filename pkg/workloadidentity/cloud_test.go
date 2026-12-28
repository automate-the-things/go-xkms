// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package workloadidentity

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

func TestCloudAccountID(t *testing.T) {
	id, err := CloudAccountID("acme", "prod-aws")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := id.String(), "spiffe://acme/cloud/prod-aws"; got != want {
		t.Errorf("CloudAccountID = %q, want %q", got, want)
	}
	if _, ok, err := spiffe.ParseID(id.URL()); ok || err != nil {
		t.Errorf("ParseID takes a cloud account for a tenant principal: ok=%v err=%v", ok, err)
	}
}

func TestCloudAccountID_Refuses(t *testing.T) {
	for _, tc := range []struct{ tenant, account string }{
		{"", "prod"},
		{"Acme", "prod"},
		{"acme/cloud", "prod"},
		{"acme", ""},
		{"acme", ".."},
		{"acme", "a/b"},
		{"acme", "a b"},
	} {
		if id, err := CloudAccountID(tc.tenant, tc.account); err == nil || !id.IsZero() {
			t.Errorf("CloudAccountID(%q, %q) = %q, %v; want a refusal", tc.tenant, tc.account, id, err)
		}
	}
}

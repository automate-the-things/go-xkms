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

package xkms_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// fullZone is a DNS provider written against the SDK alone.
type fullZone struct{}

func (fullZone) ListRecordSets(context.Context, string) ([]xkms.DNSRecordSet, error) {
	return nil, nil
}

func (fullZone) CreateRecordSet(context.Context, string, xkms.DNSRecordSet) error {
	return xkms.ErrDNSRecordSetExists
}

func (fullZone) ReplaceRecordSet(context.Context, string, xkms.DNSRecordSet) error { return nil }

func (fullZone) DeleteRecordSet(context.Context, string, string, string) error { return nil }

// createThroughContract creates a record set the way the DNS-01 code does,
// through its own contract.
func createThroughContract(p providers.RecordSetProvider) error {
	return p.CreateRecordSet(context.Background(), "example.com.", providers.RecordSet{})
}

// TestDNSRecordSetProvider_IsTheProviderContract proves a provider written
// against the SDK is one the DNS-01 code takes, with the same error.
func TestDNSRecordSetProvider_IsTheProviderContract(t *testing.T) {
	var fromSDK xkms.DNSRecordSetProvider = fullZone{}
	err := createThroughContract(fromSDK)
	if !errors.Is(err, providers.ErrRecordSetExists) {
		t.Fatalf("CreateRecordSet = %v, want providers.ErrRecordSetExists", err)
	}
}

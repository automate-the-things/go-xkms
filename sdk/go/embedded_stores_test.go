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

package xkms

import (
	"testing"
)

type embeddedStoreReader interface {
	KeyVersionStore() *KeyVersionStore
	KeyPolicyStore() *KeyPolicyStore
}

func TestNewEmbeddedService_WiresKeyVersionAndPolicyStores(t *testing.T) {
	defer Reset()

	versions := &KeyVersionStore{}
	policies := &KeyPolicyStore{}
	svc, err := NewEmbeddedService(EmbeddedServiceConfig{
		KeyDir:      t.TempDir(),
		KeyVersions: versions,
		KeyPolicies: policies,
	})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	r, ok := svc.(embeddedStoreReader)
	if !ok {
		t.Fatalf("embedded servicer %T does not expose its stores", svc)
	}
	if got := r.KeyVersionStore(); got != versions {
		t.Errorf("KeyVersionStore() = %p, want the configured store %p", got, versions)
	}
	if got := r.KeyPolicyStore(); got != policies {
		t.Errorf("KeyPolicyStore() = %p, want the configured store %p", got, policies)
	}
}

func TestNewEmbeddedService_NoStoresLeavesThemUnwired(t *testing.T) {
	defer Reset()

	svc, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	r, ok := svc.(embeddedStoreReader)
	if !ok {
		t.Fatalf("embedded servicer %T does not expose its stores", svc)
	}
	if got := r.KeyVersionStore(); got != nil {
		t.Errorf("KeyVersionStore() = %p, want nil", got)
	}
	if got := r.KeyPolicyStore(); got != nil {
		t.Errorf("KeyPolicyStore() = %p, want nil", got)
	}
}

func TestBuildKeyPolicyStore_NilDAOFactory(t *testing.T) {
	store, err := BuildKeyPolicyStore(nil)
	if err == nil {
		t.Fatal("BuildKeyPolicyStore(nil) returned no error")
	}
	if store != nil {
		t.Errorf("BuildKeyPolicyStore(nil) store = %p, want nil", store)
	}
}

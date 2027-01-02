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

//go:build kubernetes

package client

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/test/mocks"
)

// kubernetesCA is an injected CA that takes the Kubernetes issuer lookup.
type kubernetesCA struct {
	*mocks.MockCertificateAuthority
	lookup ca.KubernetesIssuerLookup
}

func (c *kubernetesCA) SetKubernetesIssuerLookup(lookup ca.KubernetesIssuerLookup) { c.lookup = lookup }

// tenantKeysKMS is a KMS that also holds tenant CA keys. No test here reaches
// a key.
type tenantKeysKMS struct {
	kms.KMSService
	kms.TenantCAKeys
}

// TestNew_KubernetesClusterCAs proves the embedded service hands the injected
// CA the lookup over its tenant records, and creates no cluster CAs itself.
func TestNew_KubernetesClusterCAs(t *testing.T) {
	authority := &kubernetesCA{MockCertificateAuthority: newMockCA()}
	tca, err := New(
		WithCA(authority),
		WithStorageFactory(newMockStorageFactory()),
		WithQRDB(newTestQRDB(t)),
		WithMultiTenant(),
		WithKMSService(tenantKeysKMS{}),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)

	require.NotNil(t, authority.lookup)
	record, err := authority.lookup(context.Background(), "tenant-kube", nil)
	require.ErrorIs(t, err, admin.ErrTenantCAKeysNotConfigured, "without tenant records the lookup refuses")
	assert.False(t, record.Active)

	svc, ok := tca.AdminService().(*admin.TenantAwareAdminService)
	require.True(t, ok)
	_, err = svc.CreateKubernetesClusterCAs(context.Background(), "tenant-kube", admin.KubernetesClusterCAsRequest{ClusterName: "prod"})
	require.ErrorIs(t, err, admin.ErrIssuerPolicyNotConfigured)
}

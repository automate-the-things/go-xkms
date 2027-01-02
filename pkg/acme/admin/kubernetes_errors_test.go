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
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// mockKubernetesClusters records the last Kubernetes cluster CA call of a
// mock tenant service and answers it with cas and err.
type mockKubernetesClusters struct {
	cas *KubernetesClusterCAs
	err error

	op, tenantID, cluster string
	validityYears         int
	keyAlgorithm          string
}

func (m *mockTenantService) CreateKubernetesClusterCAs(_ context.Context, tenantID string, req KubernetesClusterCAsRequest) (*KubernetesClusterCAs, error) {
	k := &m.kubernetes
	k.op, k.tenantID, k.cluster, k.validityYears = "create", tenantID, req.ClusterName, req.ValidityYears
	k.keyAlgorithm = req.KeyAlgorithm
	return k.cas, k.err
}

func (m *mockTenantService) GetKubernetesClusterCAs(_ context.Context, tenantID, cluster string) (*KubernetesClusterCAs, error) {
	k := &m.kubernetes
	k.op, k.tenantID, k.cluster = "get", tenantID, cluster
	return k.cas, k.err
}

func (m *mockTenantService) RotateKubernetesClusterCAs(_ context.Context, tenantID string, req KubernetesClusterCAsRequest) (*KubernetesClusterCAs, error) {
	k := &m.kubernetes
	k.op, k.tenantID, k.cluster, k.validityYears = "rotate", tenantID, req.ClusterName, req.ValidityYears
	k.keyAlgorithm = req.KeyAlgorithm
	return k.cas, k.err
}

func (m *mockTenantService) SweepKubernetesClusterCAs(_ context.Context, tenantID, cluster string) (*KubernetesClusterCAs, error) {
	k := &m.kubernetes
	k.op, k.tenantID, k.cluster = "sweep", tenantID, cluster
	return k.cas, k.err
}

func (m *mockTenantService) DeleteKubernetesClusterCAs(_ context.Context, tenantID, cluster string) error {
	k := &m.kubernetes
	k.op, k.tenantID, k.cluster = "delete", tenantID, cluster
	return k.err
}

// TestKubernetesClusterRefusal_RoundTrip checks that every refusal keeps its
// identity through the text a transport carries, and that no text wrapped
// around it, which may name a backend, goes with it.
func TestKubernetesClusterRefusal_RoundTrip(t *testing.T) {
	for _, refusal := range kubernetesClusterRefusals {
		t.Run(refusal.Error(), func(t *testing.T) {
			got := KubernetesClusterRefusal(errors.Join(fmt.Errorf("op: %w", refusal), errors.New("disk /dev/sda failed")))
			require.Equal(t, refusal, got)
			require.ErrorIs(t, KubernetesClusterErrorFromMessage(got.Error()), refusal)
		})
	}
}

func TestKubernetesClusterRefusal_MalformedInput(t *testing.T) {
	got := KubernetesClusterRefusal(fmt.Errorf("op: %w", wrapInputError("cluster_name", "is empty")))
	require.EqualError(t, got, "admin: invalid input - cluster_name: is empty")

	typed := KubernetesClusterErrorFromMessage(got.Error())
	require.True(t, caerrors.IsType(typed, caerrors.Malformed))
	require.EqualError(t, typed, got.Error())
}

// TestKubernetesClusterRefusal_OtherErrors checks that a fault of the server
// is no refusal in either direction, so its text is never answered.
func TestKubernetesClusterRefusal_OtherErrors(t *testing.T) {
	for _, err := range []error{
		nil,
		errors.New("disk /dev/sda failed"),
		caerrors.Wrap(caerrors.StorageFailure, errors.New("disk"), "admin: failed to store"),
	} {
		assert.NoError(t, KubernetesClusterRefusal(err))
	}
	assert.NoError(t, KubernetesClusterErrorFromMessage(""))
	assert.NoError(t, KubernetesClusterErrorFromMessage("internal error"))
}

func TestIsKubernetesClusterUnserved(t *testing.T) {
	unserved := []error{ErrKubernetesNotBuiltIn, ErrTenantCAKeysNotConfigured, ErrIssuerPolicyNotConfigured}
	for _, refusal := range kubernetesClusterRefusals {
		want := false
		for _, u := range unserved {
			want = want || errors.Is(refusal, u)
		}
		assert.Equal(t, want, IsKubernetesClusterUnserved(refusal), refusal.Error())
	}
}

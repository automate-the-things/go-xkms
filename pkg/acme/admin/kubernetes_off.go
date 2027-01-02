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

//go:build !kubernetes

package admin

import "context"

// CreateKubernetesClusterCAs answers ErrKubernetesNotBuiltIn in this build.
func (s *TenantAwareAdminService) CreateKubernetesClusterCAs(context.Context, string, KubernetesClusterCAsRequest) (*KubernetesClusterCAs, error) {
	return nil, ErrKubernetesNotBuiltIn
}

// GetKubernetesClusterCAs answers ErrKubernetesNotBuiltIn in this build.
func (s *TenantAwareAdminService) GetKubernetesClusterCAs(context.Context, string, string) (*KubernetesClusterCAs, error) {
	return nil, ErrKubernetesNotBuiltIn
}

// RotateKubernetesClusterCAs answers ErrKubernetesNotBuiltIn in this build.
func (s *TenantAwareAdminService) RotateKubernetesClusterCAs(context.Context, string, KubernetesClusterCAsRequest) (*KubernetesClusterCAs, error) {
	return nil, ErrKubernetesNotBuiltIn
}

// SweepKubernetesClusterCAs answers ErrKubernetesNotBuiltIn in this build.
func (s *TenantAwareAdminService) SweepKubernetesClusterCAs(context.Context, string, string) (*KubernetesClusterCAs, error) {
	return nil, ErrKubernetesNotBuiltIn
}

// DeleteKubernetesClusterCAs answers ErrKubernetesNotBuiltIn in this build.
func (s *TenantAwareAdminService) DeleteKubernetesClusterCAs(context.Context, string, string) error {
	return ErrKubernetesNotBuiltIn
}

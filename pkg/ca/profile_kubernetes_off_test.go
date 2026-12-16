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

//go:build !kubernetes

package ca

import "testing"

// TestKubernetesProfiles_OffByDefault proves a build without the kubernetes
// tag carries no Kubernetes profile (docs/kubernetes-pki).
func TestKubernetesProfiles_OffByDefault(t *testing.T) {
	r := NewDefaultProfileRegistry()
	for _, name := range []string{"kubernetes-client", "kubernetes-serving"} {
		if _, err := r.Get(name); err == nil {
			t.Errorf("%s is registered in a build without the kubernetes tag", name)
		}
	}
}

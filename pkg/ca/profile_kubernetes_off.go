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

import (
	"crypto/x509"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// buildTagProfiles returns no profile: the Kubernetes PKI profiles are
// compiled only under the kubernetes build tag (docs/kubernetes-pki).
func buildTagProfiles() []ProfileProvider { return nil }

// refuseKubernetesKeypairIssuance refuses nothing: without the kubernetes
// build tag no Kubernetes profile exists.
func refuseKubernetesKeypairIssuance(ProfileProvider) error { return nil }

// checkKubernetesCARoleUse refuses every issuance under a Kubernetes CA
// (hasKubernetesCARole): without the kubernetes build tag no profile checks
// a Kubernetes CA's role, so none may issue under one.
func checkKubernetesCARoleUse(_ ProfileProvider, issuer *x509.Certificate) error {
	if !hasKubernetesCARole(issuer) {
		return nil
	}
	return &errs.Detail{Err: ErrSigningFailed, Detail: "a Kubernetes CA issues only in a build with the kubernetes tag"}
}

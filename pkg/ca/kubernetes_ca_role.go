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

package ca

import (
	"crypto/x509"
	"encoding/asn1"
	"strings"
)

// oidKubernetesCARole is id-tp-kubernetesCARole (1.3.6.1.4.1.29377.101.27),
// go-xkms's arc for the role of an issuing Kubernetes CA. Its children are
// the certificate policies that mark each role: .1 cluster, .2 front-proxy,
// .3 serving. Every build knows the arc, so that a build without the
// kubernetes tag still recognises a Kubernetes CA and refuses to issue
// under it (checkKubernetesCARoleUse).
var oidKubernetesCARole = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 29377, 101, 27}

// hasKubernetesCARole reports whether issuer carries any certificate policy
// on the oidKubernetesCARole arc, known role or not.
func hasKubernetesCARole(issuer *x509.Certificate) bool {
	if issuer == nil {
		return false
	}
	arc := oidKubernetesCARole.String()
	for _, policy := range issuer.Policies {
		if p := policy.String(); p == arc || strings.HasPrefix(p, arc+".") {
			return true
		}
	}
	return false
}

// clusterScopedNameProfile is a profile whose subject common name is a name
// scoped to one cluster (a Kubernetes user or node), which another tenant's
// cluster may share. Its certificates are not stored by common name.
type clusterScopedNameProfile interface {
	clusterScopedName()
}

// isClusterScopedNameProfile reports whether profile is a
// clusterScopedNameProfile.
func isClusterScopedNameProfile(profile ProfileProvider) bool {
	_, ok := profile.(clusterScopedNameProfile)
	return ok
}

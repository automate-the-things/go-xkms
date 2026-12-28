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
	"context"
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

// KubernetesIssuerRecord is what a tenant's CA record says of one issuer.
type KubernetesIssuerRecord struct {
	// Root is the certificate of the tenant's own active root CA, nil when
	// the tenant has none.
	Root *x509.Certificate

	// Active reports whether the issuer is a Kubernetes CA the tenant's
	// record names and holds active.
	Active bool
}

// KubernetesIssuerLookup returns the record of issuer in the CA record of
// tenantID. An issuer the tenant's record does not name is not Active; an
// error means the record could not be read. Either refuses the issuance.
type KubernetesIssuerLookup func(ctx context.Context, tenantID string, issuer *x509.Certificate) (KubernetesIssuerRecord, error)

// SetKubernetesIssuerLookup sets the lookup the Kubernetes profiles check
// their issuer against. The server sets it once, over the tenants' CA
// records; no request can name another. Without one both profiles refuse
// every issuance.
func (ca *CA) SetKubernetesIssuerLookup(lookup KubernetesIssuerLookup) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.kubernetesIssuers = lookup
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

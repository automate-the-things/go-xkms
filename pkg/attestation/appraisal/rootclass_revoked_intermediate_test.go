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

package appraisal

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// An EK a revoked tenant endorsement intermediate issued has no root class:
// the revoked intermediate grants no platform trust, and its EK is not a
// manufacturer's either, though the tenant endorses the root above it as an
// ek-root. An EK of an active intermediate of the same tenant stays
// platform-rooted.
func TestRootClass_RevokedTenantEndorsementIntermediateNoClass(t *testing.T) {
	w := newRootClassWorld(t)
	root, err := appraisaltest.NewAuthority("Tenant Root CA")
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := appraisaltest.NewIntermediateAuthority(root, "Tenant TPM Endorsement Intermediate, revoked")
	if err != nil {
		t.Fatal(err)
	}
	active, err := appraisaltest.NewIntermediateAuthority(root, "Tenant TPM Endorsement Intermediate")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.PutEndorsement(w.ctx, w.tenant, &PutEndorsementRequest{Name: "tenant-root", Kind: EndorsementEKRoot, CertificatePEM: root.CertificatePEM()}); err != nil {
		t.Fatalf("PutEndorsement ek-root: %v", err)
	}
	WithTenantEndorsementIntermediates(func(context.Context, string) ([]*x509.Certificate, []*x509.Certificate, error) {
		return []*x509.Certificate{active.Certificate}, []*x509.Certificate{nil, revoked.Certificate}, nil
	})(w.app)

	ek := issueEK(t, revoked, false)
	w.akNamingEK(t, ek, false)
	if got := w.rootClassOf(t, w.quoteRequest(t, append(pemOf(ek), pemOf(revoked.Certificate)...))); got != "" {
		t.Fatalf("an EK of a revoked tenant intermediate: root class = %q, want none", got)
	}

	ek = issueEK(t, active, false)
	w.akNamingEK(t, ek, false)
	if got := w.rootClassOf(t, w.quoteRequest(t, append(pemOf(ek), pemOf(active.Certificate)...))); got != claims.RootPlatformRooted {
		t.Fatalf("an EK of an active tenant intermediate: root class = %q, want %q", got, claims.RootPlatformRooted)
	}
}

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
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// An EK the tenant's own endorsement intermediate issued (ACME endorse-01
// through a tenant tpm-endorsement CA) is platform-rooted, even when the
// tenant endorses that issuer, or the tenant root above it, as an ek-root:
// a platform-issued EK never satisfies a hardware-only policy (SPEC
// virtual-tpm-appraisal).
func TestRootClass_TenantEndorsementIntermediatePlatformRooted(t *testing.T) {
	for name, endorsed := range map[string]func(root, intermediate *appraisaltest.Authority) []byte{
		"tenant root endorsed":         func(root, _ *appraisaltest.Authority) []byte { return root.CertificatePEM() },
		"tenant intermediate endorsed": func(_, intermediate *appraisaltest.Authority) []byte { return intermediate.CertificatePEM() },
	} {
		t.Run(name, func(t *testing.T) {
			w := newRootClassWorld(t)
			root, err := appraisaltest.NewAuthority("Tenant Root CA")
			if err != nil {
				t.Fatal(err)
			}
			intermediate, err := appraisaltest.NewIntermediateAuthority(root, "Tenant TPM Endorsement Intermediate")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.app.PutEndorsement(w.ctx, w.tenant, &PutEndorsementRequest{Name: "tenant-issuer", Kind: EndorsementEKRoot, CertificatePEM: endorsed(root, intermediate)}); err != nil {
				t.Fatalf("PutEndorsement ek-root: %v", err)
			}
			ek := issueEK(t, intermediate, false)
			w.akNamingEK(t, ek, false)
			chainPEM := append(pemOf(ek), pemOf(intermediate.Certificate)...)
			if got := w.rootClassOf(t, w.quoteRequest(t, chainPEM)); got != claims.RootHardwareRooted {
				t.Fatalf("without the tenant's issuers: root class = %q, want %q", got, claims.RootHardwareRooted)
			}
			var asked []string
			WithTenantEndorsementIntermediates(func(_ context.Context, tenant string) ([]*x509.Certificate, []*x509.Certificate, error) {
				asked = append(asked, tenant)
				if tenant != w.tenant {
					return nil, nil, nil
				}
				return []*x509.Certificate{nil, intermediate.Certificate}, nil, nil
			})(w.app)
			if got := w.rootClassOf(t, w.quoteRequest(t, chainPEM)); got != claims.RootPlatformRooted {
				t.Fatalf("a tenant-issued EK: root class = %q, want %q", got, claims.RootPlatformRooted)
			}
			if len(asked) == 0 || asked[0] != w.tenant {
				t.Fatalf("the source was asked for %v, want the appraised tenant %q", asked, w.tenant)
			}
			// A manufacturer EK stays hardware-rooted beside it.
			manufactured := issueEK(t, w.manufacturer, false)
			w.akNamingEK(t, manufactured, false)
			if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(manufactured))); got != claims.RootHardwareRooted {
				t.Fatalf("a manufacturer EK: root class = %q, want %q", got, claims.RootHardwareRooted)
			}
		})
	}
}

// A tenant endorsement-intermediate source that fails fails the appraisal
// rather than reading the EK against the manufacturer roots alone.
func TestRootClass_TenantEndorsementIntermediateSourceErrorFails(t *testing.T) {
	w := newRootClassWorld(t)
	ek := issueEK(t, w.manufacturer, false)
	w.akNamingEK(t, ek, false)
	boom := errors.New("tenant store unavailable")
	WithTenantEndorsementIntermediates(func(context.Context, string) ([]*x509.Certificate, []*x509.Certificate, error) {
		return nil, nil, boom
	})(w.app)
	if _, err := w.app.AppraiseQuote(w.ctx, w.tenant, w.quoteRequest(t, pemOf(ek))); !errors.Is(err, boom) {
		t.Fatalf("AppraiseQuote error = %v, want %v", err, boom)
	}
}

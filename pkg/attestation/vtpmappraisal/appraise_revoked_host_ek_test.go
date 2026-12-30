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

package vtpmappraisal

import (
	"context"
	"crypto/x509"
	"errors"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

// A host EK a tenant TPM endorsement intermediate issued is accepted while
// the tenant's records keep that intermediate active, and refused once they
// revoke it (finding 2 of #3481): the vTPM appraisal applies the same
// current revocation decision as the root class, though the tenant endorses
// the root above the intermediate as an ek-root.
func TestAppraise_HostEKOfRevokedTenantIntermediateRefused(t *testing.T) {
	w := newWorld(t)
	tenantIntermediate := newAuthority(t, "tenant TPM endorsement intermediate", w.manufacturer)
	hostEK := ekCert(t, tenantIntermediate, &w.hostEKKey.PublicKey, "host endorsement key", false)
	hostAKKey := newKey(t)
	w.hostAK = &appraisaltest.AttestationKey{Key: hostAKKey, Certificate: akCert(t, w.akCA, &hostAKKey.PublicKey, hostEK, false)}
	w.ev.HostAKCertificate = w.hostAK.Certificate
	w.ev.HostEKCertificate = hostEK
	w.ev.HostEKChain = []*x509.Certificate{tenantIntermediate.Certificate}
	w.ev.Binding = w.bindingBy(w.hostAK)

	var mu sync.Mutex
	revoked := false
	appraisal.WithTenantEndorsementIntermediates(func(context.Context, string) (active, rev []*x509.Certificate, err error) {
		mu.Lock()
		defer mu.Unlock()
		if revoked {
			return nil, []*x509.Certificate{nil, tenantIntermediate.Certificate}, nil
		}
		return []*x509.Certificate{tenantIntermediate.Certificate}, nil, nil
	})(w.quotes)

	if _, err := w.appraise(); err != nil {
		t.Fatalf("a host EK of the tenant's active intermediate: %v", err)
	}
	mu.Lock()
	revoked = true
	mu.Unlock()
	w.refused(ErrHostEKRevokedIntermediate)
}

// A tenant resolver that fails refuses the appraisal rather than taking the
// tenant as revoking nothing.
func TestAppraise_TenantEndorsementResolverErrorRefused(t *testing.T) {
	w := newWorld(t)
	appraisal.WithTenantEndorsementIntermediates(func(context.Context, string) ([]*x509.Certificate, []*x509.Certificate, error) {
		return nil, nil, errors.New("tenant records unavailable")
	})(w.quotes)
	w.refused(ErrAppraiserConfig)
}

// Evidence with the empty tenant is appraised as the system tenant at every
// step: the tenant's endorsement intermediates are read for the system
// tenant, the tenant the host result and the signed vm layer name, never
// for the raw empty name.
func TestAppraise_EmptyTenantReadsSystemEndorsements(t *testing.T) {
	w := newWorldIn(t, "")
	var mu sync.Mutex
	var asked []string
	appraisal.WithTenantEndorsementIntermediates(func(_ context.Context, tenant string) ([]*x509.Certificate, []*x509.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, tenant)
		return nil, nil, nil
	})(w.quotes)

	if _, err := w.appraise(); err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) == 0 {
		t.Fatal("the tenant's endorsement intermediates were never read")
	}
	for _, tenant := range asked {
		if tenant != scope.TenantName("") {
			t.Fatalf("endorsement intermediates read for tenant %q, want %q (asked %q)", tenant, scope.TenantName(""), asked)
		}
	}
	if w.ev.Tenant != "" {
		t.Fatalf("Appraise changed the caller's evidence tenant to %q", w.ev.Tenant)
	}
}

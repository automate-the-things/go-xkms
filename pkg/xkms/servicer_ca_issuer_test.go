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

package xkms

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// TestSignCSR_IssuerIsTheOneDiscoveryReports: SignCSR signs a tenant's
// CSR only under the issuer algorithm discovery reports for the tenant
// (tenantIssuerKey): a tenant whose own CA issues its certificates gets
// that CA's key from discovery and no certificate from the service-wide
// CA (finding 3 of #3319 round 13).
func TestSignCSR_IssuerIsTheOneDiscoveryReports(t *testing.T) {
	caCert := createSelfSignedCert(t)
	ca := &mockCA{
		signCSRCert: createSelfSignedCert(t),
		cert:        caCert,
		bundlePEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}),
	}
	svc := setupServiceWithCA(t, ca)
	ctx := context.Background()
	tenant := callerTenant(ctx)
	req := &transport.SignCSRRequest{
		CSRPEM:       []byte("-----BEGIN CERTIFICATE REQUEST-----\ntest\n-----END CERTIFICATE REQUEST-----"),
		Profile:      "server",
		ValidityDays: 365,
	}
	keyOf := func(cert *x509.Certificate) *cryptoagility.Key {
		t.Helper()
		key, err := cryptoagility.KeyFromPublic(cert.PublicKey)
		require.NoError(t, err)
		return key
	}

	// The tenant's issuer is the service-wide CA: both agree and SignCSR signs.
	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{tenant: caCert}})
	assert.Equal(t, keyOf(caCert), svc.tenantIssuerKey(ctx, tenant))
	_, err := svc.SignCSR(ctx, req)
	require.NoError(t, err)

	// The tenant has its own CA: discovery names it, so SignCSR, which
	// holds only the service-wide CA, refuses rather than sign under
	// another issuer.
	_, tenantKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tenantCA := selfSignedCA(t, "Tenant Root", tenantKey)
	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{tenant: tenantCA}})
	assert.Equal(t, keyOf(tenantCA), svc.tenantIssuerKey(ctx, tenant))
	_, err = svc.SignCSR(ctx, req)
	require.ErrorIs(t, err, ErrNotConfigured)
	assert.Contains(t, err.Error(), "Tenant Root")

	// A tenant with no resolvable issuer gets no default from discovery
	// and no certificate from SignCSR.
	svc.SetTenantRecords(&issuerRecordsFake{})
	assert.Nil(t, svc.tenantIssuerKey(ctx, tenant))
	_, err = svc.SignCSR(ctx, req)
	require.ErrorIs(t, err, ErrCertNotFound)
}

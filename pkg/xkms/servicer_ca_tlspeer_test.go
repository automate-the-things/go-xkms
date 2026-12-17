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
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSignCSR_TLSPeerSharesClientTenantChecks pins that the tls-peer profile
// goes through the client profile's tenant checks on the sign route: a
// request naming a tenant outside the caller's is refused as not-found before
// the CA is reached, and a request in the caller's tenant asks for the
// tenant SPIFFE SAN of a login certificate. Both profiles run the same cases.
func TestSignCSR_TLSPeerSharesClientTenantChecks(t *testing.T) {
	csr := []byte("-----BEGIN CERTIFICATE REQUEST-----\ntest\n-----END CERTIFICATE REQUEST-----")
	for _, profile := range []string{"client", "tls-peer", " TLS-Peer "} {
		t.Run(profile, func(t *testing.T) {
			ca := &mockCA{signCSRCert: createSelfSignedCert(t), cert: createSelfSignedCert(t)}
			svc := setupServiceWithCA(t, ca)
			svc.SetSPIFFETrustDomain("cluster.example")
			ctx := tenantCtx("tenant-a")

			resp, err := svc.SignCSR(ctx, &transport.SignCSRRequest{CSRPEM: csr, Profile: profile, TenantID: "tenant-b"})
			assert.Nil(t, resp)
			requireBindingRefusal(t, err, profile)
			assert.Empty(t, ca.signCSRTenant, "a refused request never reaches the CA")

			_, err = svc.SignCSR(ctx, &transport.SignCSRRequest{CSRPEM: csr, Profile: profile})
			require.NoError(t, err)
			assert.Equal(t, "cluster.example", ca.signCSRTrustDomain, "a login certificate asks for its tenant SPIFFE SAN")
			assert.Equal(t, "tenant-a", ca.signCSRTenant)
		})
	}
}

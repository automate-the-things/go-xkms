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

package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/releasesigningtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// A standalone xkmsd composes the attestation appraiser at startup, so a
// tenant resolves its repository's signing key and signs a release CoRIM
// with no host wiring.
func TestNew_ServesReleaseSigning(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	server, err := New(qrdbBarrierConfig(t))
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	svc := server.xkmsService
	require.NotNil(t, svc.AttestationAppraiser(), "xkmsd must install the appraiser")
	// RBAC is the route gate's concern; this test exercises the store wiring.
	svc.SetAuthorizer(nil)

	// The key is generated as its own tenant: a caller with no identity is
	// the system tenant and may not name another tenant's key.
	_, err = svc.GenerateKey(releasesigningtest.Context(releasesigningtest.Tenant), &transport.GenerateKeyRequest{
		KeyID: appraisal.ReleaseSigningKeyID, Backend: "software", KeyType: "signing",
		Algorithm: "ecdsa", Curve: "P-256", TenantID: releasesigningtest.Tenant,
	})
	require.NoError(t, err)

	ctx := releasesigningtest.Context(releasesigningtest.Tenant)
	resolution, err := svc.ResolveSigningKey(ctx, &appraisal.ResolveSigningKeyRequest{Repository: releasesigningtest.Repository})
	require.NoError(t, err)
	require.Equal(t, appraisal.ReleaseSigningKeyID, resolution.KeyID)

	resp, err := svc.SignReleaseCoRIM(ctx, releasesigningtest.Request(releasesigningtest.UnsignedCoRIM(t)))
	require.NoError(t, err)
	require.NotEmpty(t, resp.SignedCoRIM)
}

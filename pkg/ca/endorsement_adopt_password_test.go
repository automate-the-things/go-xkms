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
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/stretchr/testify/require"
)

// The endorsement adoption probe builds the key attributes, with a fresh
// locked password per call, and clears them before it returns, so repeated
// probes of a password-protected endorsement key keep no locked buffer live
// (go-xkms#3292 review round 7).
func TestAdoptEndorsementKey_ReleasesKeyPasswords(t *testing.T) {
	ctx := context.Background()
	cfg := defaultEndorsementTestConfig()
	for i := range cfg.Identity {
		if cfg.Identity[i].Purpose == IdentityPurposeTPMEndorsement {
			cfg.Identity[i] = passwordProtectedIdentity(t, cfg.Identity[i], "endorsement-password")
		}
	}
	testCA, _, _ := newClusterTestCA(t, cfg)
	identity := testCA.config.EndorsementIdentity()
	require.NotNil(t, identity)
	require.NotNil(t, identity.Keys[0].Password, "the endorsement key must be password protected for this test")
	cert, err := testCA.EndorsementIssuerCertificate()
	require.NoError(t, err)

	alloc, err := enclave.ProcessAllocator()
	require.NoError(t, err)
	require.NoError(t, testCA.adoptEndorsementKey(ctx, identity, cert)) // warm up lazily created state

	before := alloc.InUse()
	const n = 20
	for i := 0; i < n; i++ {
		require.NoError(t, testCA.adoptEndorsementKey(ctx, identity, cert))
	}
	after := alloc.InUse()
	require.LessOrEqual(t, after, before,
		"%d endorsement adoption probes grew locked bytes from %d to %d", n, before, after)
}

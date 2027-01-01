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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// TestSignReleaseCoRIM_PolicyDenialIsOneDenyEvent pins that a release
// signing request refused by the key's policy before any signer exists is
// recorded once, as a denied use of the release key, and that a sink which
// cannot record it fails the request with the sink's error.
func TestSignReleaseCoRIM_PolicyDenialIsOneDenyEvent(t *testing.T) {
	svc, _, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)

	// The release key may only verify: signing with it is a policy denial.
	saved := svc.authorizer
	svc.SetAuthorizer(nil)
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{
		Backend: "software", KeyID: appraisal.ReleaseSigningKeyID,
		Policy: &transport.KeyPolicy{AllowedOperations: []transport.KeyUsage{transport.KeyUsageVerifyMAC}},
	})
	require.NoError(t, err)
	svc.authorizer = saved

	_, err = svc.SignReleaseCoRIM(ctx, &SignReleaseCoRIMRequest{Repository: "acme/app", CoRIM: unsignedCoRIM(t)})
	var denied *keypolicy.PolicyDeniedError
	require.ErrorAs(t, err, &denied)
	events := keyUseEvents(rec, appraisal.ReleaseSigningKeyID)
	require.Len(t, events, 1, "the refusal is recorded once")
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
	assert.Equal(t, KeyUseReasonPolicyDenied, events[0].Details["reason"])
	assert.Equal(t, "1", events[0].Details["version"])

	sinkErr := errors.New("audit chain unavailable")
	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: sinkErr})
	_, err = svc.SignReleaseCoRIM(ctx, &SignReleaseCoRIMRequest{Repository: "acme/app", CoRIM: unsignedCoRIM(t)})
	require.ErrorIs(t, err, sinkErr)
}

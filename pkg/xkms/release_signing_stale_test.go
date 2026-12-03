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
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// A repository signer is paired with the version it resolved. When a
// rotation lands between its version check and its admission, admission
// must refuse it at that version before charging anything: the newer
// version's allowance is not spent by a Sign that is then refused.
func TestRepositorySigner_StaleAdmissionChargesNothingToTheNewVersion(t *testing.T) {
	svc, _, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: appraisal.ReleaseSigningKeyID, Policy: &transport.KeyPolicy{MaxUsageCount: 10}})
	require.NoError(t, err)

	// The signer's key, resolved at version 1 before the rotation.
	b, backendName, err := svc.resolveTenantBackendWithName("software", "tenant-a")
	require.NoError(t, err)
	owner := recordTenant("tenant-a")
	stale, err := svc.resolveKeyOf(ctx, b, backendName, appraisal.ReleaseSigningKeyID, &owner)
	require.NoError(t, err)
	version := stale.record.Current

	_, err = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: appraisal.ReleaseSigningKeyID, TenantID: "tenant-a"})
	require.NoError(t, err)
	fresh, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("release"))
	_, err = fresh.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "sign with the new version")

	before, _, err := store.Load(ctx, stale.tenant, backendName, appraisal.ReleaseSigningKeyID)
	require.NoError(t, err)
	require.NotEqual(t, version, before.Usage.Version, "the counters count the new version")

	err = svc.admitKeyAt(ctx, stale, keypolicy.OpSign, version)
	var missing *KeyVersionMissingError
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, version, missing.Version)

	after, _, err := store.Load(ctx, stale.tenant, backendName, appraisal.ReleaseSigningKeyID)
	require.NoError(t, err)
	assert.Equal(t, before.Usage, after.Usage, "the new version's counters are unchanged")
}

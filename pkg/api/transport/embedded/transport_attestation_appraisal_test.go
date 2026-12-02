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

package embedded

import (
	"context"
	"errors"
	"testing"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

var errAppraisalGrantMissing = errors.New("test: permission not granted")

// appraisalRBAC grants only the permissions it lists. The embedded
// RBACClient is nil: Authorize is the only method the service calls.
type appraisalRBAC struct {
	qrdbtransport.RBACClient
	grants map[string]bool
}

func (g appraisalRBAC) Authorize(_ context.Context, _ *qrdbtransport.Identity, resource, action string) error {
	if g.grants[resource+":"+action] {
		return nil
	}
	return errAppraisalGrantMissing
}

// appraisalTransport returns a connected embedded transport over an
// XKMSService with RBAC on, granting the caller only grants.
func appraisalTransport(t *testing.T, grants ...string) (*Transport, context.Context) {
	t.Helper()
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	appraiser, err := appraisal.NewAppraiser(store)
	require.NoError(t, err)
	rbac := appraisalRBAC{grants: map[string]bool{}}
	for _, g := range grants {
		rbac.grants[g] = true
	}
	svc := &xkms.XKMSService{}
	svc.SetAttestationAppraiser(appraiser)
	svc.SetAuthorizer(auth.NewAuthorizer(rbac))
	tr, err := New(svc)
	require.NoError(t, err)
	require.NoError(t, tr.Connect(context.Background()))
	t.Cleanup(func() { _ = tr.Close() })
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "operator", TenantID: "acme"})
	return tr, ctx
}

// TestPutAttestationEndorsement_RequiresCreatePermission proves the embedded
// path applies attestation_endorsements:create, as the REST route does: a
// caller without it stores no trust anchor; a caller with it does.
func TestPutAttestationEndorsement_RequiresCreatePermission(t *testing.T) {
	authority, err := appraisaltest.NewAuthority("AK CA")
	require.NoError(t, err)
	req := &transport.PutAttestationEndorsementRequest{
		Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: authority.CertificatePEM(),
	}

	t.Run("refused without the permission", func(t *testing.T) {
		tr, ctx := appraisalTransport(t, "attestation_endorsements:list")
		_, err := tr.PutAttestationEndorsement(ctx, req)
		require.ErrorIs(t, err, errAppraisalGrantMissing)

		listed, err := tr.ListAttestationEndorsements(ctx, &transport.ListAttestationEndorsementsRequest{})
		require.NoError(t, err)
		assert.Empty(t, listed.Endorsements, "a refused call must store no trust anchor")
	})

	t.Run("allowed with the permission", func(t *testing.T) {
		tr, ctx := appraisalTransport(t, "attestation_endorsements:create", "attestation_endorsements:list")
		stored, err := tr.PutAttestationEndorsement(ctx, req)
		require.NoError(t, err)
		assert.Equal(t, "ak-ca", stored.Name)

		listed, err := tr.ListAttestationEndorsements(ctx, &transport.ListAttestationEndorsementsRequest{})
		require.NoError(t, err)
		require.Len(t, listed.Endorsements, 1)
	})
}

//go:build codec_json

package handlers

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
)

// approvalKey indexes fakeApprovals by tenant and EK digest.
type approvalKey struct {
	tenant string
	ek     [sha256.Size]byte
}

// fakeApprovals is a map-backed EndorsementApprovals.
type fakeApprovals struct {
	approvals map[approvalKey]*endorsement.Approval
	err       error
}

func (f *fakeApprovals) ApprovalFor(_ context.Context, tenant string, ekSHA256 [sha256.Size]byte) (*endorsement.Approval, error) {
	if f.err != nil {
		return nil, f.err
	}
	approval, ok := f.approvals[approvalKey{tenant: tenant, ek: ekSHA256}]
	if !ok {
		return nil, endorsement.ErrNoApproval
	}
	return approval, nil
}

// endorse01EKDigest returns the SHA-256 of the fixture order's EK PKIX DER.
func endorse01EKDigest(t *testing.T, f *endorse01Fixture) [sha256.Size]byte {
	t.Helper()
	der, err := base64.RawURLEncoding.DecodeString(f.order.Identifiers[0].Value)
	require.NoError(t, err)
	return sha256.Sum256(der)
}

// approvalFor builds an approval of the fixture's EK by "admin-1" of tenant.
func approvalFor(t *testing.T, f *endorse01Fixture, tenant string) *endorsement.Approval {
	t.Helper()
	return &endorsement.Approval{
		EKSHA256:   endorse01EKDigest(t, f),
		Principal:  "admin-1",
		Tenant:     tenant,
		ApprovedAt: time.Now(),
	}
}

func TestOrderFinalizeHandler_Endorse01CarriesTheApprovingAdmin(t *testing.T) {
	f := newEndorse01Fixture(t)
	approval := approvalFor(t, f, issuanceTenant(f.account))
	f.service.endorsementApprovals = &fakeApprovals{approvals: map[approvalKey]*endorsement.Approval{
		{tenant: approval.Tenant, ek: approval.EKSHA256}: approval,
	}}
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-01-ek"}}

	resp := f.finalize(t, createEndorse01CSR(t, template, endorse01CSRKey(t)))

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.NotNil(t, f.mockCA.lastEKRequest)
	want, err := approval.Extension()
	require.NoError(t, err)
	var endorsers []pkix.Extension
	for _, ext := range f.mockCA.lastEKRequest.ExtraExtensions {
		if ext.Id.Equal(endorsement.OIDEndorser) {
			endorsers = append(endorsers, ext)
		}
	}
	require.Len(t, endorsers, 1)
	assert.False(t, endorsers[0].Critical)
	assert.Equal(t, want.Value, endorsers[0].Value)
}

// TestOrderFinalizeHandler_Endorse01WithoutApprovalIsRefused covers the error
// paths: with approvals configured, an EK the account's tenant has not
// approved is refused before the CA is called, and the order stays ready.
func TestOrderFinalizeHandler_Endorse01WithoutApprovalIsRefused(t *testing.T) {
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-01-ek"}}

	cases := []struct {
		name      string
		approvals func(f *endorse01Fixture) *fakeApprovals
		errType   string
		status    int
	}{
		{
			name: "no approval",
			approvals: func(*endorse01Fixture) *fakeApprovals {
				return &fakeApprovals{approvals: map[approvalKey]*endorsement.Approval{}}
			},
			errType: common.ErrTypeUnauthorized,
			status:  http.StatusUnauthorized,
		},
		{
			name: "approval of another tenant",
			approvals: func(f *endorse01Fixture) *fakeApprovals {
				approval := approvalFor(t, f, "other-tenant")
				return &fakeApprovals{approvals: map[approvalKey]*endorsement.Approval{
					{tenant: approval.Tenant, ek: approval.EKSHA256}: approval,
				}}
			},
			errType: common.ErrTypeUnauthorized,
			status:  http.StatusUnauthorized,
		},
		{
			name: "lookup error",
			approvals: func(*endorse01Fixture) *fakeApprovals {
				return &fakeApprovals{err: errors.New("approval store unavailable")}
			},
			errType: common.ErrTypeServerInternal,
			status:  http.StatusInternalServerError,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newEndorse01Fixture(t)
			f.service.endorsementApprovals = tc.approvals(f)

			resp := f.finalize(t, createEndorse01CSR(t, template, endorse01CSRKey(t)))

			assertErrorType(t, resp, tc.errType, tc.status)
			assert.Nil(t, f.mockCA.lastEKRequest)
			updated, err := f.orderDAO.Get(context.Background(), f.order.ID)
			require.NoError(t, err)
			assert.Equal(t, common.StatusReady, updated.Status)
		})
	}
}

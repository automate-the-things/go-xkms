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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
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

func (f *fakeApprovals) TakeApproval(_ context.Context, tenant string, ekSHA256 [sha256.Size]byte) (*endorsement.Approval, error) {
	if f.err != nil {
		return nil, f.err
	}
	key := approvalKey{tenant: tenant, ek: ekSHA256}
	approval, ok := f.approvals[key]
	if !ok {
		return nil, endorsement.ErrNoApproval
	}
	delete(f.approvals, key)
	return approval, nil
}

func (f *fakeApprovals) Put(_ context.Context, a endorsement.Approval) error {
	if f.err != nil {
		return f.err
	}
	f.approvals[approvalKey{tenant: a.Tenant, ek: a.EKSHA256}] = &a
	return nil
}

// The go-qrdb store is an EndorsementApprovals; the check lives here because
// the endorsement package must not import handlers.
var _ EndorsementApprovals = (*endorsement.ApprovalStore)(nil)

// newMemoryApprovalStore returns an endorsement.ApprovalStore over an
// in-memory DAO factory.
func newMemoryApprovalStore(t *testing.T) *endorsement.ApprovalStore {
	t.Helper()
	store, err := endorsement.NewApprovalStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	return store
}

// nextEndorse01Order makes the fixture finalize a new ready endorse-01 order
// of the same account for the same EK.
func nextEndorse01Order(t *testing.T, f *endorse01Fixture) {
	t.Helper()
	order := createTestOrderSimple(t, f.service, f.account.ID)
	order.Status = common.StatusReady
	order.Identifiers = append([]entities.ACMEIdentifier(nil), f.order.Identifiers...)
	require.NoError(t, f.orderDAO.Save(context.Background(), order))
	authorizeOrder(t, f.service, f.account, order, order.Identifiers[0], common.ChallengeTypeEndorse01)
	f.order = order
	f.mockCA.lastEKRequest = nil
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

// endorserExtensions returns the endorser extensions of the last EK request
// the mock CA received.
func endorserExtensions(f *endorse01Fixture) []pkix.Extension {
	var endorsers []pkix.Extension
	for _, ext := range f.mockCA.lastEKRequest.ExtraExtensions {
		if ext.Id.Equal(endorsement.OIDEndorser) {
			endorsers = append(endorsers, ext)
		}
	}
	return endorsers
}

func TestOrderFinalizeHandler_Endorse01ApprovalIsConsumedOnce(t *testing.T) {
	ctx := context.Background()
	f := newEndorse01Fixture(t)
	store := newMemoryApprovalStore(t)
	approval := approvalFor(t, f, issuanceTenant(f.account))
	require.NoError(t, store.Put(ctx, *approval))
	f.service.endorsementApprovals = store
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-01-ek"}}

	resp := f.finalize(t, createEndorse01CSR(t, template, endorse01CSRKey(t)))

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.NotNil(t, f.mockCA.lastEKRequest)
	want, err := approval.Extension()
	require.NoError(t, err)
	endorsers := endorserExtensions(f)
	require.Len(t, endorsers, 1)
	assert.Equal(t, want.Value, endorsers[0].Value)

	_, err = store.ApprovalFor(ctx, approval.Tenant, approval.EKSHA256)
	require.ErrorIs(t, err, endorsement.ErrNoApproval)

	nextEndorse01Order(t, f)
	resp = f.finalize(t, createEndorse01CSR(t, template, endorse01CSRKey(t)))

	assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
	assert.Nil(t, f.mockCA.lastEKRequest)
	updated, err := f.orderDAO.Get(ctx, f.order.ID)
	require.NoError(t, err)
	assert.Equal(t, common.StatusReady, updated.Status)
}

func TestOrderFinalizeHandler_Endorse01CAFailureKeepsTheApproval(t *testing.T) {
	ctx := context.Background()
	f := newEndorse01Fixture(t)
	store := newMemoryApprovalStore(t)
	approval := approvalFor(t, f, issuanceTenant(f.account))
	require.NoError(t, store.Put(ctx, *approval))
	f.service.endorsementApprovals = store
	f.mockCA.shouldFailIssueEK = true
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-01-ek"}}

	resp := f.finalize(t, createEndorse01CSR(t, template, endorse01CSRKey(t)))

	require.NotEqual(t, http.StatusOK, resp.Code, resp.Body.String())
	require.NotNil(t, f.mockCA.lastEKRequest, "the CA was called")
	got, err := store.ApprovalFor(ctx, approval.Tenant, approval.EKSHA256)
	require.NoError(t, err, "the approval is back in the store")
	assert.Equal(t, approval.Principal, got.Principal)
	assert.Equal(t, approval.Tenant, got.Tenant)
	assert.Equal(t, approval.EKSHA256, got.EKSHA256)

	// The order can be retried with the returned approval.
	nextEndorse01Order(t, f)
	f.mockCA.shouldFailIssueEK = false
	resp = f.finalize(t, createEndorse01CSR(t, template, endorse01CSRKey(t)))
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.Len(t, endorserExtensions(f), 1)
}

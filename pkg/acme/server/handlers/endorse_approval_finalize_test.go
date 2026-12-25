//go:build codec_json

package handlers

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"net"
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

// approvalFor builds an approval of the fixture's EK by "admin-1" of tenant.
func approvalFor(t *testing.T, f *endorse01Fixture, tenant string) *endorsement.Approval {
	t.Helper()
	req := showEndorsementRequest(t, f)
	approval, err := endorsement.Approve(req, endorsement.Endorser{Tenant: tenant, Principal: "admin-1"}, time.Now())
	require.NoError(t, err)
	return &approval
}

// endorse01MAC is the hardware address the fixture's device shows.
var endorse01MAC = net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01}

// showEndorsementRequest builds the QR request of the fixture's EK and
// endorse01MAC with a fresh nonce, and has finalize present it.
func showEndorsementRequest(t *testing.T, f *endorse01Fixture) endorsement.Request {
	t.Helper()
	der, err := base64.RawURLEncoding.DecodeString(f.order.Identifiers[0].Value)
	require.NoError(t, err)
	ek, err := x509.ParsePKIXPublicKey(der)
	require.NoError(t, err)
	req, err := endorsement.NewRequest(ek, endorse01MAC, rand.Reader)
	require.NoError(t, err)
	encoded, err := req.Encode()
	require.NoError(t, err)
	f.endorsementRequest = encoded
	return req
}

// encodedRequest encodes req, which must be valid.
func encodedRequest(t *testing.T, req endorsement.Request) string {
	t.Helper()
	encoded, err := req.Encode()
	require.NoError(t, err)
	return encoded
}

// TestOrderFinalizeHandler_Endorse01RequiresTheApprovedRequest proves that
// an approval endorses one QR request: finalize must present the request
// the admin approved (its EK, MAC and nonce). Any other request is refused
// before the CA, the order stays ready and the approval stays in the store.
func TestOrderFinalizeHandler_Endorse01RequiresTheApprovedRequest(t *testing.T) {
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-01-ek"}}

	cases := []struct {
		name    string
		present func(t *testing.T, f *endorse01Fixture, approved endorsement.Request) string
		errType string
		status  int
	}{
		{
			name:    "no request",
			present: func(*testing.T, *endorse01Fixture, endorsement.Request) string { return "" },
			errType: common.ErrTypeMalformedError,
			status:  http.StatusBadRequest,
		},
		{
			name: "malformed request",
			present: func(*testing.T, *endorse01Fixture, endorsement.Request) string {
				return endorsement.RequestPrefix + "not-cbor"
			},
			errType: common.ErrTypeMalformedError,
			status:  http.StatusBadRequest,
		},
		{
			name: "request of another EK",
			present: func(t *testing.T, _ *endorse01Fixture, approved endorsement.Request) string {
				other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				der, err := x509.MarshalPKIXPublicKey(&other.PublicKey)
				require.NoError(t, err)
				approved.EKPublic = der
				return encodedRequest(t, approved)
			},
			errType: common.ErrTypeMalformedError,
			status:  http.StatusBadRequest,
		},
		{
			name: "another MAC",
			present: func(t *testing.T, _ *endorse01Fixture, approved endorsement.Request) string {
				approved.MAC = net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x02}
				return encodedRequest(t, approved)
			},
			errType: common.ErrTypeUnauthorized,
			status:  http.StatusUnauthorized,
		},
		{
			name: "another nonce",
			present: func(t *testing.T, _ *endorse01Fixture, approved endorsement.Request) string {
				approved.Nonce = bytes.Repeat([]byte{0x5a}, len(approved.Nonce))
				return encodedRequest(t, approved)
			},
			errType: common.ErrTypeUnauthorized,
			status:  http.StatusUnauthorized,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f := newEndorse01Fixture(t)
			store := newMemoryApprovalStore(t)
			approved := showEndorsementRequest(t, f)
			approval, err := endorsement.Approve(approved,
				endorsement.Endorser{Tenant: issuanceTenant(f.account), Principal: "admin-1"}, time.Now())
			require.NoError(t, err)
			require.NoError(t, store.Put(ctx, approval))
			f.service.endorsementApprovals = store
			f.endorsementRequest = tc.present(t, f, approved)

			resp := f.finalize(t, createEndorse01CSR(t, template, endorse01CSRKey(t)))

			assertErrorType(t, resp, tc.errType, tc.status)
			assert.Nil(t, f.mockCA.lastEKRequest, "the CA was not called")
			updated, err := f.orderDAO.Get(ctx, f.order.ID)
			require.NoError(t, err)
			assert.Equal(t, common.StatusReady, updated.Status)
			_, err = store.ApprovalFor(ctx, approval.Tenant, approval.EKSHA256)
			require.NoError(t, err, "the approval is still in the store")
		})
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

// TestOrderFinalizeHandler_Endorse01CarriesTOFU proves that the EK of a node
// an admin bootstrapped, accepted trust-on-first-use, is issued with an
// endorser extension that says TOFU and names the admin who accepted it.
func TestOrderFinalizeHandler_Endorse01CarriesTOFU(t *testing.T) {
	f := newEndorse01Fixture(t)
	req := showEndorsementRequest(t, f)
	tenant := issuanceTenant(f.account)
	accepted, err := endorsement.AcceptTOFU(req, endorsement.Endorser{Tenant: tenant, Principal: "bootstrap-admin"}, time.Now())
	require.NoError(t, err)
	f.service.endorsementApprovals = &fakeApprovals{approvals: map[approvalKey]*endorsement.Approval{
		{tenant: accepted.Tenant, ek: accepted.EKSHA256}: &accepted,
	}}
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-01-ek"}}

	resp := f.finalize(t, createEndorse01CSR(t, template, endorse01CSRKey(t)))

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.NotNil(t, f.mockCA.lastEKRequest)
	endorsers := endorserExtensions(f)
	require.Len(t, endorsers, 1)
	got, found, err := endorsement.ParseEndorser(&x509.Certificate{Extensions: endorsers})
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, endorsement.Endorser{Tenant: tenant, Principal: "bootstrap-admin", Basis: endorsement.BasisTOFU}, got)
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
			approvals: func(f *endorse01Fixture) *fakeApprovals {
				showEndorsementRequest(t, f)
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
			approvals: func(f *endorse01Fixture) *fakeApprovals {
				showEndorsementRequest(t, f)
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

// A device endorsed without an EK is still endorsed by an admin: its
// certificate names the approving admin, the approval is consumed when the
// CA issues, goes back to the store when the CA fails, and a device with no
// approval is refused.
func TestOrderFinalizeHandler_Endorse01WithoutEKUsesTheApproval(t *testing.T) {
	ctx := context.Background()
	f := newEndorse01Fixture(t)
	f.service.ekRequirement = &fakeEKRequirement{required: false}
	store := newMemoryApprovalStore(t)
	approval := approvalFor(t, f, issuanceTenant(f.account))
	require.NoError(t, store.Put(ctx, *approval))
	f.service.endorsementApprovals = store

	f.mockCA.shouldFailSignCSR = true
	resp := f.finalize(t, noEKCSR(t, f))
	require.NotEqual(t, http.StatusOK, resp.Code, resp.Body.String())
	require.NotNil(t, f.mockCA.lastSignOptions, "the CA was called")
	_, err := store.ApprovalFor(ctx, approval.Tenant, approval.EKSHA256)
	require.NoError(t, err, "the approval is back in the store")

	nextEndorse01Order(t, f)
	f.mockCA.shouldFailSignCSR = false
	f.mockCA.lastSignOptions = nil
	resp = f.finalize(t, noEKCSR(t, f))
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Nil(t, f.mockCA.lastEKRequest)
	require.NotNil(t, f.mockCA.lastSignOptions)
	got, found, err := endorsement.ParseEndorser(&x509.Certificate{Extensions: f.mockCA.lastSignOptions.ExtraExtensions})
	require.NoError(t, err)
	require.True(t, found, "the certificate names the approving admin")
	assert.Equal(t, approval.Principal, got.Principal)
	assert.Equal(t, approval.Tenant, got.Tenant)
	_, err = store.ApprovalFor(ctx, approval.Tenant, approval.EKSHA256)
	require.ErrorIs(t, err, endorsement.ErrNoApproval, "the approval is consumed")

	nextEndorse01Order(t, f)
	f.mockCA.lastSignOptions = nil
	resp = f.finalize(t, noEKCSR(t, f))
	assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
	assert.Nil(t, f.mockCA.lastSignOptions)
}

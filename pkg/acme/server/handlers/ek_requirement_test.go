//go:build codec_json

package handlers

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
)

// fakeEKRequirement stands in for go-qrdb's EK-required IAM setting.
type fakeEKRequirement struct {
	required bool
	err      error
	tenants  []string
}

func (f *fakeEKRequirement) EKRequired(_ context.Context, tenantID string) (bool, error) {
	f.tenants = append(f.tenants, tenantID)
	return f.required, f.err
}

// noEKTemplate is an endorse-01 request from a device with no TPM: it names
// no TPM manufacturer.
var noEKTemplate = &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-01"}}

func noEKCSR(t *testing.T, f *endorse01Fixture) []byte {
	t.Helper()
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, noEKTemplate, f.ekKey)
	require.NoError(t, err)
	return csrDER
}

// approveNoEK has an admin of the account's tenant approve the fixture's
// device key.
func approveNoEK(t *testing.T, f *endorse01Fixture) {
	t.Helper()
	store := newMemoryApprovalStore(t)
	require.NoError(t, store.Put(context.Background(), *approvalFor(t, f, issuanceTenant(f.account))))
	f.service.endorsementApprovals = store
}

// An endorse-01 request without an EK is refused, and the order stays
// retryable, unless the tenant relaxed the EK requirement: by default (no
// setting), when the setting cannot be read, and when the tenant requires it.
func TestOrderFinalize_Endorse01WithoutEK_RefusedUnlessRelaxed(t *testing.T) {
	for name, requirement := range map[string]EKRequirement{
		"no setting":         nil,
		"setting unreadable": &fakeEKRequirement{required: false, err: errors.New("qrdb unavailable")},
		"tenant requires EK": &fakeEKRequirement{required: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEndorse01Fixture(t)
			f.service.ekRequirement = requirement
			approveNoEK(t, f)

			resp := f.finalize(t, noEKCSR(t, f))

			assertErrorType(t, resp, common.ErrTypeBadCSR, http.StatusBadRequest)
			assert.Nil(t, f.mockCA.lastEKRequest)
			assert.Nil(t, f.mockCA.lastSignOptions)
			updated, err := f.orderDAO.Get(context.Background(), f.order.ID)
			require.NoError(t, err)
			assert.Equal(t, common.StatusReady, updated.Status)
		})
	}
}

// Where the tenant relaxed the EK requirement, a device without an EK is
// issued a certificate for the key the order identifies, through the CSR
// signing path: no EK certificate, and no hardware-provenance claim.
func TestOrderFinalize_Endorse01WithoutEK_IssuedWithoutHardwareProvenance(t *testing.T) {
	f := newEndorse01Fixture(t)
	requirement := &fakeEKRequirement{required: false}
	f.service.ekRequirement = requirement
	approveNoEK(t, f)

	resp := f.finalize(t, noEKCSR(t, f))

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Nil(t, f.mockCA.lastEKRequest, "a device without an EK is never issued an EK certificate")
	require.NotNil(t, f.mockCA.lastSignOptions)
	assert.Empty(t, f.mockCA.lastSignOptions.OtherNames, "no hardware identity is asserted")
	assert.Equal(t, []string{issuanceTenant(f.account)}, requirement.tenants)
}

// A relaxed tenant still binds the request to the identified key: a request
// signed by any other key is refused.
func TestOrderFinalize_Endorse01WithoutEK_RefusesAnotherKey(t *testing.T) {
	f := newEndorse01Fixture(t)
	f.service.ekRequirement = &fakeEKRequirement{required: false}
	approveNoEK(t, f)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, noEKTemplate, endorse01CSRKey(t))
	require.NoError(t, err)

	resp := f.finalize(t, csrDER)

	assertErrorType(t, resp, common.ErrTypeBadCSR, http.StatusBadRequest)
	assert.Nil(t, f.mockCA.lastSignOptions)
	assert.Nil(t, f.mockCA.lastEKRequest)
}

// A request that names its TPM manufacturer is an EK endorsement whatever
// the setting says.
func TestOrderFinalize_Endorse01WithEK_StillEndorsedWhenRelaxed(t *testing.T) {
	f := newEndorse01Fixture(t)
	f.service.ekRequirement = &fakeEKRequirement{required: false}
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-01-ek"}}

	resp := f.finalize(t, createEndorse01CSR(t, template, endorse01CSRKey(t)))

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.NotNil(t, f.mockCA.lastEKRequest)
	assert.Equal(t, testEndorseTPMManufacturer, f.mockCA.lastEKRequest.TPMManufacturer)
}

// An account whose external account binding registers a TPM manufacturer has
// an EK to present: leaving the manufacturer out of the request does not turn
// its order into one for a device without an EK, and a binding that cannot be
// read is not read as one that names none.
func TestOrderFinalize_Endorse01WithoutEK_RefusedByTheAccountBinding(t *testing.T) {
	cases := []struct {
		name    string
		bind    func(t *testing.T, f *endorse01Fixture)
		errType string
		status  int
	}{
		{
			name:    "binding names a TPM manufacturer",
			bind:    func(t *testing.T, f *endorse01Fixture) { f.bindEAB(t, testEndorseTPMManufacturer) },
			errType: common.ErrTypeUnauthorized,
			status:  http.StatusUnauthorized,
		},
		{
			name: "binding store unavailable",
			bind: func(_ *testing.T, f *endorse01Fixture) {
				f.service.storageFactory = &noBindingStoreFactory{Factory: f.service.storageFactory}
			},
			errType: common.ErrTypeServerInternal,
			status:  http.StatusInternalServerError,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newEndorse01Fixture(t)
			f.service.ekRequirement = &fakeEKRequirement{required: false}
			approveNoEK(t, f)
			tc.bind(t, f)

			resp := f.finalize(t, noEKCSR(t, f))

			assertErrorType(t, resp, tc.errType, tc.status)
			assert.Nil(t, f.mockCA.lastSignOptions)
			assert.Nil(t, f.mockCA.lastEKRequest)
			updated, err := f.orderDAO.Get(context.Background(), f.order.ID)
			require.NoError(t, err)
			assert.Equal(t, common.StatusReady, updated.Status)
		})
	}
}

// noBindingStoreFactory is a storage factory whose external account binding
// store cannot be opened.
type noBindingStoreFactory struct {
	storage.Factory
}

func (*noBindingStoreFactory) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return nil, errors.New("binding store unavailable")
}

// signedEndorsers returns the endorser extensions the CA was asked to put in
// the last certificate it signed from a CSR.
func signedEndorsers(t *testing.T, f *endorse01Fixture) []pkix.Extension {
	t.Helper()
	require.NotNil(t, f.mockCA.lastSignOptions)
	var endorsers []pkix.Extension
	for _, ext := range f.mockCA.lastSignOptions.ExtraExtensions {
		if ext.Id.Equal(endorsement.OIDEndorser) {
			endorsers = append(endorsers, ext)
		}
	}
	return endorsers
}

// The certificate of a device without an EK names the admin who approved it,
// and the approval is used up: a second order for the same key is refused.
func TestOrderFinalize_Endorse01WithoutEK_RecordsAndConsumesTheApproval(t *testing.T) {
	ctx := context.Background()
	f := newEndorse01Fixture(t)
	f.service.ekRequirement = &fakeEKRequirement{required: false}
	store := newMemoryApprovalStore(t)
	approval := approvalFor(t, f, issuanceTenant(f.account))
	require.NoError(t, store.Put(ctx, *approval))
	f.service.endorsementApprovals = store

	resp := f.finalize(t, noEKCSR(t, f))

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Nil(t, f.mockCA.lastEKRequest)
	want, err := approval.Extension()
	require.NoError(t, err)
	endorsers := signedEndorsers(t, f)
	require.Len(t, endorsers, 1)
	assert.Equal(t, want.Value, endorsers[0].Value)
	assert.False(t, endorsers[0].Critical)
	_, err = store.ApprovalFor(ctx, approval.Tenant, approval.EKSHA256)
	require.ErrorIs(t, err, endorsement.ErrNoApproval)

	nextEndorse01Order(t, f)
	f.mockCA.lastSignOptions = nil
	resp = f.finalize(t, noEKCSR(t, f))
	assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
	assert.Nil(t, f.mockCA.lastSignOptions, "the CA was not called")
}

// A device without an EK that the CA did not issue to keeps its approval.
func TestOrderFinalize_Endorse01WithoutEK_CAFailureKeepsTheApproval(t *testing.T) {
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
	got, err := store.ApprovalFor(ctx, approval.Tenant, approval.EKSHA256)
	require.NoError(t, err, "the approval is back in the store")
	assert.Equal(t, approval.Principal, got.Principal)
}

// Relaxing the EK requirement does not relax the approval: without one, or
// with another tenant's, a device without an EK is refused.
func TestOrderFinalize_Endorse01WithoutEK_RequiresAnApprovalOfItsTenant(t *testing.T) {
	for name, tenant := range map[string]string{"no approval": "", "approval of another tenant": "other-tenant"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newEndorse01Fixture(t)
			f.service.ekRequirement = &fakeEKRequirement{required: false}
			store := newMemoryApprovalStore(t)
			if tenant == "" {
				showEndorsementRequest(t, f)
			} else {
				require.NoError(t, store.Put(ctx, *approvalFor(t, f, tenant)))
			}
			f.service.endorsementApprovals = store

			resp := f.finalize(t, noEKCSR(t, f))

			assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
			assert.Nil(t, f.mockCA.lastSignOptions)
			assert.Nil(t, f.mockCA.lastEKRequest)
			updated, err := f.orderDAO.Get(ctx, f.order.ID)
			require.NoError(t, err)
			assert.Equal(t, common.StatusReady, updated.Status)
		})
	}
}

// A server with no approval store issues nothing to a device without an EK:
// neither hardware nor an admin vouches for it. A device with an EK is still
// endorsed there on its account binding.
func TestOrderFinalize_Endorse01WithoutEK_RefusedWithoutAnApprovalStore(t *testing.T) {
	f := newEndorse01Fixture(t)
	f.service.ekRequirement = &fakeEKRequirement{required: false}
	require.Nil(t, f.service.endorsementApprovals)

	resp := f.finalize(t, noEKCSR(t, f))

	assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
	assert.Nil(t, f.mockCA.lastSignOptions, "the CA was not called")
	assert.Nil(t, f.mockCA.lastEKRequest)
	updated, err := f.orderDAO.Get(context.Background(), f.order.ID)
	require.NoError(t, err)
	assert.Equal(t, common.StatusReady, updated.Status)

	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-01-ek"}}
	resp = f.finalize(t, createEndorse01CSR(t, template, endorse01CSRKey(t)))
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.NotNil(t, f.mockCA.lastEKRequest)
}

// The TPM endorsement CA signs EK certificates only. The tenant's one CA here
// is its endorsement intermediate, whose key cannot be reached: an EK
// endorsement needs it and fails, and a device without an EK is issued its
// certificate without it.
func TestOrderFinalize_Endorse01WithoutEK_NeverSignedByTheEndorsementCA(t *testing.T) {
	setup := func(t *testing.T) *endorse01Fixture {
		t.Helper()
		f := newEndorse01Fixture(t)
		f.service.ekRequirement = &fakeEKRequirement{required: false}
		f.service.storageFactory = &mockTenantAwareFactory90{
			Factory: f.service.storageFactory,
			tenantDAO: &mockTenantDAOSimple{tenants: map[string]*entities.Tenant{
				"tenant-1": {
					ID:     "tenant-1",
					Status: entities.TenantStatusActive,
					IntermediateCAs: []*entities.TenantIntermediateCA{
						{ID: "ek-ca", Status: entities.CAStatusActive, Purpose: entities.CAPurposeTPMEndorsement},
					},
				},
			}},
		}
		f.service.kmsService = &mockKMSService90{getSignerErr: errors.New("kms unreachable")}
		f.account.TenantID = "tenant-1"
		accountDAO, err := f.service.storageFactory.AccountDAO()
		require.NoError(t, err)
		require.NoError(t, accountDAO.Save(context.Background(), f.account))
		return f
	}

	t.Run("with an EK", func(t *testing.T) {
		f := setup(t)
		template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-01-ek"}}
		resp := f.finalize(t, createEndorse01CSR(t, template, endorse01CSRKey(t)))
		assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
	})
	t.Run("without an EK", func(t *testing.T) {
		f := setup(t)
		approveNoEK(t, f)
		resp := f.finalize(t, noEKCSR(t, f))
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		assert.Nil(t, f.mockCA.lastEKRequest)
		require.NotNil(t, f.mockCA.lastSignOptions)
		assert.Nil(t, f.mockCA.lastSignOptions.Signer)
	})
}

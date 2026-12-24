package handlers

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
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

	resp := f.finalize(t, noEKCSR(t, f))

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Nil(t, f.mockCA.lastEKRequest, "a device without an EK is never issued an EK certificate")
	require.NotNil(t, f.mockCA.lastSignOptions)
	assert.Empty(t, f.mockCA.lastSignOptions.OtherNames, "no hardware identity is asserted")
	assert.Equal(t, []string{issuanceTenant(f.account)}, requirement.tenants)
}

// With approvals configured, a device without an EK needs the tenant admin's
// approval as an EK does: its certificate names the approving admin, and the
// approval is consumed, so it never endorses a second certificate.
func TestOrderFinalize_Endorse01WithoutEK_ConsumesTheApproval(t *testing.T) {
	ctx := context.Background()
	f := newEndorse01Fixture(t)
	f.service.ekRequirement = &fakeEKRequirement{required: false}
	store := newMemoryApprovalStore(t)
	approval := approvalFor(t, f, issuanceTenant(f.account))
	require.NoError(t, store.Put(ctx, *approval))
	f.service.endorsementApprovals = store

	resp := f.finalize(t, noEKCSR(t, f))

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.NotNil(t, f.mockCA.lastSignOptions)
	want, err := approval.Extension()
	require.NoError(t, err)
	assert.Contains(t, f.mockCA.lastSignOptions.ExtraExtensions, want)
	_, err = store.ApprovalFor(ctx, approval.Tenant, approval.EKSHA256)
	require.ErrorIs(t, err, endorsement.ErrNoApproval)

	nextEndorse01Order(t, f)
	f.mockCA.lastSignOptions = nil
	resp = f.finalize(t, noEKCSR(t, f))

	assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
	assert.Nil(t, f.mockCA.lastSignOptions)
}

// A relaxed tenant still binds the request to the identified key: a request
// signed by any other key is refused.
func TestOrderFinalize_Endorse01WithoutEK_RefusesAnotherKey(t *testing.T) {
	f := newEndorse01Fixture(t)
	f.service.ekRequirement = &fakeEKRequirement{required: false}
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

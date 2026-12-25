package handlers

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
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

// The external account binding holds for a device without an EK too: an
// account bound to a TPM manufacturer cannot leave its TPM unnamed, and a
// binding that no longer exists authorizes nothing. The order stays ready.
func TestOrderFinalize_Endorse01WithoutEK_RefusedByAccountBinding(t *testing.T) {
	for name, bind := range map[string]func(*testing.T, *endorse01Fixture){
		"bound to a TPM manufacturer": func(t *testing.T, f *endorse01Fixture) {
			f.bindEAB(t, testEndorseTPMManufacturer)
		},
		"binding not found": func(t *testing.T, f *endorse01Fixture) {
			f.account.ExternalAccountBinding = map[string]interface{}{"kid": "endorse-kid-gone"}
			accountDAO, err := f.service.storageFactory.AccountDAO()
			require.NoError(t, err)
			require.NoError(t, accountDAO.Save(context.Background(), f.account))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEndorse01Fixture(t)
			f.service.ekRequirement = &fakeEKRequirement{required: false}
			bind(t, f)

			resp := f.finalize(t, noEKCSR(t, f))

			assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
			assert.Nil(t, f.mockCA.lastEKRequest)
			assert.Nil(t, f.mockCA.lastSignOptions)
			updated, err := f.orderDAO.Get(context.Background(), f.order.ID)
			require.NoError(t, err)
			assert.Equal(t, common.StatusReady, updated.Status)
		})
	}
}

// A tenant's TPM endorsement intermediate signs EK certificates only: a
// device without an EK is signed by the tenant's general intermediate.
func TestOrderFinalize_Endorse01WithoutEK_NotSignedByTheEndorsementCA(t *testing.T) {
	newCA := func(name string) (*ecdsa.PrivateKey, []byte, string) {
		key := endorse01CSRKey(t)
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		require.NoError(t, err)
		return key, der, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	generalKey, generalDER, generalPEM := newCA("general")
	_, _, endorsementPEM := newCA("endorsement")

	f := newEndorse01Fixture(t)
	f.service.ekRequirement = &fakeEKRequirement{required: false}
	f.service.storageFactory = &mockTenantAwareFactory90{
		Factory: f.service.storageFactory,
		tenantDAO: &mockTenantDAOSimple{tenants: map[string]*entities.Tenant{
			"tenant-1": {
				ID:     "tenant-1",
				Status: entities.TenantStatusActive,
				IntermediateCAs: []*entities.TenantIntermediateCA{
					{ID: "ek", Purpose: entities.CAPurposeTPMEndorsement, Status: entities.CAStatusActive, CertificatePEM: endorsementPEM},
					{ID: "general", Purpose: entities.CAPurposeGeneral, Status: entities.CAStatusActive, CertificatePEM: generalPEM},
				},
			},
		}},
	}
	slot := "tenant-1-" + string(kms.KeyPurposeTenantIntermediateCA)
	f.service.kmsService = &mockKMSService90{
		signers:      map[string]crypto.Signer{slot: generalKey},
		certificates: map[string][]byte{slot: generalDER},
	}
	f.service.tenantCAKeys = nil
	f.account.TenantID = "tenant-1"
	accountDAO, err := f.service.storageFactory.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, accountDAO.Save(context.Background(), f.account))

	resp := f.finalize(t, noEKCSR(t, f))

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Nil(t, f.mockCA.lastEKRequest)
	require.NotNil(t, f.mockCA.lastSignOptions)
	require.NotNil(t, f.mockCA.lastSignOptions.IssuerCert)
	assert.Equal(t, generalDER, f.mockCA.lastSignOptions.IssuerCert.Raw)
}

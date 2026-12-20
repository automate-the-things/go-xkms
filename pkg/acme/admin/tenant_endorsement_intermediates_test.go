//go:build codec_json

// Copyright (c) 2025 Automate The Things, LLC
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

package admin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// xkmsd wires this service as the XKMSService's tenant records; it reads the
// TPM endorsement intermediates the composed attestation appraiser applies.
var _ xkms.TenantEndorsementRecords = (*TenantAwareAdminService)(nil)

func endorsementCAPEM(t *testing.T, cn string) (string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), cert
}

// A tenant record's TPM endorsement intermediates split by their current
// status (finding 1 of #3481): active and pending-rotation are active,
// revoked is revoked, and intermediates of another purpose are left out.
func TestEndorsementIntermediates_SplitByStatus(t *testing.T) {
	activePEM, active := endorsementCAPEM(t, "active")
	rotatingPEM, rotating := endorsementCAPEM(t, "rotating")
	revokedPEM, revoked := endorsementCAPEM(t, "revoked")
	generalPEM, _ := endorsementCAPEM(t, "general")
	tenant := &entities.Tenant{IntermediateCAs: []*entities.TenantIntermediateCA{
		{ID: "a", Purpose: entities.CAPurposeTPMEndorsement, Status: entities.CAStatusActive, CertificatePEM: activePEM},
		{ID: "p", Purpose: entities.CAPurposeTPMEndorsement, Status: entities.CAStatusPendingRotation, CertificatePEM: rotatingPEM},
		{ID: "r", Purpose: entities.CAPurposeTPMEndorsement, Status: entities.CAStatusRevoked, CertificatePEM: revokedPEM},
		{ID: "g", Purpose: "general", Status: entities.CAStatusRevoked, CertificatePEM: generalPEM},
		nil,
	}}
	gotActive, gotRevoked, err := endorsementIntermediates(tenant)
	require.NoError(t, err)
	require.Len(t, gotActive, 2)
	assert.True(t, gotActive[0].Equal(active))
	assert.True(t, gotActive[1].Equal(rotating))
	require.Len(t, gotRevoked, 1)
	assert.True(t, gotRevoked[0].Equal(revoked))

	// A revoked intermediate whose certificate cannot be read is an error,
	// never taken as absent.
	tenant.IntermediateCAs = append(tenant.IntermediateCAs, &entities.TenantIntermediateCA{
		ID: "bad", Purpose: entities.CAPurposeTPMEndorsement, Status: entities.CAStatusRevoked, CertificatePEM: "not pem",
	})
	_, _, err = endorsementIntermediates(tenant)
	assert.Error(t, err)

	// No DAO: no record, no intermediates.
	a, r, err := (&TenantAwareAdminService{}).TenantEndorsementIntermediates(context.Background(), "t")
	assert.NoError(t, err)
	assert.Nil(t, a)
	assert.Nil(t, r)
}


// The issuer discovery reads is the CA ACME finalization selects from the
// persisted tenant record (finding 2 of #3319 round 11): the default
// intermediate, else the root, else the global CA.
func TestTenantIssuerCertificate_PersistedSelection(t *testing.T) {
	intPEM, intCert := endorsementCAPEM(t, "tenant int")
	rootPEM, rootCert := endorsementCAPEM(t, "tenant root")
	tenant := &entities.Tenant{
		ID:                      "t",
		RootCA:                  &entities.TenantRootCA{Status: entities.CAStatusActive, CertificatePEM: rootPEM},
		IntermediateCAs:         []*entities.TenantIntermediateCA{{ID: "i", Purpose: entities.CAPurposeGeneral, Status: entities.CAStatusActive, CertificatePEM: intPEM}},
		DefaultIntermediateCAID: "i",
	}
	cert, global, err := tenantIssuerCertificate(tenant)
	require.NoError(t, err)
	assert.False(t, global)
	assert.True(t, cert.Equal(intCert))

	tenant.IntermediateCAs, tenant.DefaultIntermediateCAID = nil, ""
	cert, global, err = tenantIssuerCertificate(tenant)
	require.NoError(t, err)
	assert.False(t, global)
	assert.True(t, cert.Equal(rootCert))

	tenant.RootCA = nil
	cert, global, err = tenantIssuerCertificate(tenant)
	require.NoError(t, err)
	assert.True(t, global)
	assert.Nil(t, cert)

	_, err = (&TenantAwareAdminService{}).TenantIssuerCertificate(context.Background(), "t")
	assert.ErrorIs(t, err, ErrNoSigningCAAvailable)
}

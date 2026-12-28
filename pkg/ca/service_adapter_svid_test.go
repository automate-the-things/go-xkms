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

package ca_test

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/workloadidentity"
	"github.com/jeremyhahn/go-xkms/pkg/workloadidentity/svidtest"
)

// The service CA never signs a service certificate itself, nor a CSR whose
// signature does not verify.
func TestSignServiceSVID_Refusals(t *testing.T) {
	a := svidtest.New(t)
	ctx := context.Background()
	tenant, issuer := a.TenantWithCA(t, "tenant-a", svidtest.ParentNone)
	signer, err := a.Keys.CASigner(ctx, tenant, kms.TenantRootCAID)
	require.NoError(t, err)
	csr, _ := svidtest.CSR(t, pkix.Name{CommonName: "payments"}, nil)
	svid := provider.ServiceSVID{
		Tenant: tenant, URI: "spiffe://" + tenant + "/svc/payments", Lifetime: time.Hour, Signer: signer, Issuer: issuer,
	}
	_, err = a.CA.SignServiceSVID(ctx, csr, svid)
	require.NoError(t, err)

	for name, without := range map[string]func(*provider.ServiceSVID){
		"no signer": func(s *provider.ServiceSVID) { s.Signer = nil },
		"no issuer": func(s *provider.ServiceSVID) { s.Issuer = nil },
	} {
		incomplete := svid
		without(&incomplete)
		cert, err := a.CA.SignServiceSVID(ctx, csr, incomplete)
		require.ErrorIs(t, err, workloadidentity.ErrSVIDTenantCARequired, name)
		assert.Nil(t, cert, name)
	}

	block, _ := pem.Decode(csr)
	require.NotNil(t, block)
	block.Bytes[len(block.Bytes)-1] ^= 1
	forged, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.Error(t, forged.CheckSignature())
	cert, err := a.CA.SignServiceSVID(ctx, pem.EncodeToMemory(block), svid)
	require.Error(t, err)
	assert.Nil(t, cert)
}

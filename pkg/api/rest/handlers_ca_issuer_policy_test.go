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

package rest

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// issuerCertCA is a CA known only by its certificate: the issuer policy
// refuses before the CA is asked to sign, so any other call panics.
type issuerCertCA struct {
	provider.CA
	cert *x509.Certificate
}

func (c issuerCertCA) CACertificate() (*x509.Certificate, error) { return c.cert, nil }

// TestHandleIssueCertificate_RetiredIssuerSignatureIsBadRequest: a tenant
// that retired the signature its CA issuer signs with is refused with 400, a
// permanent decision, not 503, which a client retries, or 500 (#3984).
func TestHandleIssueCertificate_RetiredIssuerSignatureIsBadRequest(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "admin@tenant-a", TenantID: "tenant-a", Roles: []string{"admin"},
	})
	caCert, _ := generateTestECDSACACert(t)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc := &xkms.XKMSService{}
	svc.SetCryptoPolicyStore(store)
	svc.SetCA(issuerCertCA{cert: caCert})
	_, err = svc.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{
		Scope: transport.CryptoPolicyScopeTenant,
		Policy: &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
			Use:     string(cryptoagility.UseCertificateIssuerSignature),
			Retired: []transport.CryptoPolicyRetirement{{Name: string(types.SigECDSAWithSHA256)}},
		}}},
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/issue",
		strings.NewReader(`{"common_name":"unit.example","profile":"server","validity_days":30}`))
	w := httptest.NewRecorder()
	NewCAHandlers(svc, nil).HandleIssueCertificate(w, req.WithContext(ctx))
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
}

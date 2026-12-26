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

package mcp

import (
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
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

// TestMapCAError_RetiredIssuerSignatureIsInvalidParams: a tenant that
// retired the signature its CA issuer signs with is refused with Invalid
// params on both issuance verbs, a permanent decision, not Service
// unavailable, which a client retries, or an internal error (#3984).
func TestMapCAError_RetiredIssuerSignatureIsInvalidParams(t *testing.T) {
	ctx := platformScopeMCPCtx("tenant-a")
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc := &xkms.XKMSService{}
	svc.SetCryptoPolicyStore(store)
	svc.SetCA(issuerCertCA{cert: csSelfSigned(t)})
	_, err = svc.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{
		Scope: transport.CryptoPolicyScopeTenant,
		Policy: &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
			Use:     string(cryptoagility.UseCertificateIssuerSignature),
			Retired: []transport.CryptoPolicyRetirement{{Name: string(types.SigECDSAWithSHA256)}},
		}}},
	})
	require.NoError(t, err)

	_, issueErr := svc.IssueCertificate(ctx, &transport.IssueCertificateRequest{
		CommonName: "unit.example", Profile: "server", ValidityDays: 30,
	})
	_, signErr := svc.SignCSR(ctx, &transport.SignCSRRequest{
		CSRPEM: []byte("csr"), Profile: "server", ValidityDays: 30,
	})
	for verb, refusal := range map[string]error{"IssueCertificate": issueErr, "SignCSR": signErr} {
		var opErr *KeyOpError
		require.ErrorAs(t, mapCAError(refusal), &opErr, verb)
		assert.Equal(t, ErrCodeInvalidParams, opErr.Code, "%s: %v", verb, refusal)
	}
}

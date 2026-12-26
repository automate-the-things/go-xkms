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

package grpc

import (
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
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

// TestIssueCertificate_RetiredIssuerSignatureIsInvalidArgument: a tenant
// that retired the signature its CA issuer signs with is refused with
// InvalidArgument, a permanent decision, not Unavailable, which a client
// retries, or Internal (#3984).
func TestIssueCertificate_RetiredIssuerSignatureIsInvalidArgument(t *testing.T) {
	ctx := platformScopeCtx("tenant-a")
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

	s := NewService(nil, nil, nil)
	s.SetCA(svc)
	_, err = s.IssueCertificate(ctx, &pb.IssueCertificateRequest{
		CommonName: "unit.example", Profile: "server", ValidityDays: 30,
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
	assert.Contains(t, status.Convert(err).Message(), string(cryptoagility.UseCertificateIssuerSignature))
}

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
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestAppraiseAttestationQuote_NamesAnUnregisteredFormatClass proves a server
// whose registry has no TPM format refuses a quote as InvalidArgument with the
// name of the class, not as an Internal error that hides it.
func TestAppraiseAttestationQuote_NamesAnUnregisteredFormatClass(t *testing.T) {
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	appraiser, err := appraisal.NewAppraiser(store, appraisal.WithFormats(format.NewRegistry()))
	require.NoError(t, err)
	svc := &xkms.XKMSService{}
	svc.SetAttestationAppraiser(appraiser)
	authorizer, _ := allowAuthorizer()
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "verifier-admin", TenantID: "acme"})

	_, err = NewService(authorizer, nil, svc).AppraiseAttestationQuote(ctx, &pb.AppraiseAttestationQuoteRequest{
		AkCertificatePem: appraisalAKRootPEM(t), Quote: []byte{1}, Signature: []byte{1}, Nonce: []byte{1},
		Pcrs: map[uint32][]byte{0: make([]byte, 32)}, ReferenceValues: "golden",
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), `format: not registered: "tpm"`)
}

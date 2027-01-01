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
	"crypto/sha256"
	"crypto/x509"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// serveAppraisal serves s over an in-memory gRPC connection whose calls
// carry identity, and returns the attestation appraisal client of the
// connection.
func serveAppraisal(t *testing.T, s *Service, identity *auth.Identity) pbconv.AttestationAppraisalClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(auth.WithIdentity(ctx, identity), req)
	}))
	pb.RegisterKeystoreServiceServer(gs, s)
	served := make(chan error, 1)
	go func() { served <- gs.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, conn.Close())
		gs.Stop()
		require.NoError(t, <-served)
	})
	return pbconv.AttestationAppraisalClient{Client: pb.NewKeystoreServiceClient(conn)}
}

// An appraisal over gRPC carries the PCR bank and the launch log: genuine
// evidence of a measured launch appraises as verified and the result names
// the launch the replayed log proves.
func TestAttestationAppraisalRPC_ProvesLaunchesOfTheLaunchLog(t *testing.T) {
	authorizer, _ := allowAuthorizer()
	s, _ := newSigningKeyGRPC(t, authorizer)
	// The tenant and subject newSigningKeyGRPC authenticates its calls as.
	client := serveAppraisal(t, s, &auth.Identity{Subject: "release-manager", TenantID: "acme"})
	callCtx := context.Background()

	akCA, err := appraisaltest.NewAuthority("gRPC AK CA")
	require.NoError(t, err)
	rvCA, err := appraisaltest.NewAuthority("gRPC Reference Value CA")
	require.NoError(t, err)
	ak, err := appraisaltest.IssueAttestationKey(akCA, true)
	require.NoError(t, err)
	signerCert, signerKey, err := appraisaltest.SignerUnder(rvCA)
	require.NoError(t, err)

	// One measured launch on PCR 16, recorded as a node records it.
	policy := appraisal.LaunchPolicy{TrustLevel: appraisal.TrustLevelMeasured, MeasurementPCR: 16, MeasurementBank: "sha256"}
	imageDigest := "sha256:" + strings.Repeat("ab", sha256.Size)
	configDigest := "sha256:" + strings.Repeat("cd", sha256.Size)
	launch := appraisal.MeasurementLogEntry{
		Image: "registry/app@" + imageDigest, ImageDigest: imageDigest, ConfigDigest: configDigest,
		PolicyDigest: policy.Digest(), TrustLabel: "web", PCR: 16, Bank: "sha256",
		Measurement: appraisal.LaunchMeasurementRecord(imageDigest, configDigest, policy.Digest(), "web"),
	}
	log := appraisal.NewMeasurementLog()
	_, err = log.Record(launch, func() ([]byte, error) { return make([]byte, sha256.Size), nil }, func() error { return nil })
	require.NoError(t, err)
	measured := sha256.Sum256(launch.Measurement)
	pcrs := map[uint32][]byte{16: appraisaltest.ExtendSHA256(make([]byte, sha256.Size), measured[:])}

	corim, err := appraisaltest.SignCoRIM(pcrs, signerKey, []*x509.Certificate{signerCert})
	require.NoError(t, err)
	_, err = client.PutAttestationEndorsement(callCtx, &transport.PutAttestationEndorsementRequest{
		Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM(),
	})
	require.NoError(t, err)
	_, err = client.PutAttestationEndorsement(callCtx, &transport.PutAttestationEndorsementRequest{
		Name: "rv-ca", Kind: appraisal.EndorsementReferenceSigner, CertificatePEM: rvCA.CertificatePEM(),
	})
	require.NoError(t, err)
	_, err = client.PutAttestationReferenceValues(callCtx, &transport.PutAttestationReferenceValuesRequest{Name: "launched", SignedCoRIM: corim})
	require.NoError(t, err)

	nonce := []byte("grpc-launch-log-nonce-0000000000")
	quote, err := appraisaltest.SignQuote(ak, pcrs, nonce)
	require.NoError(t, err)
	result, err := client.AppraiseAttestationQuote(callCtx, &transport.AppraiseAttestationQuoteRequest{
		AKCertificatePEM: ak.CertificatePEM(),
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            nonce,
		PCRs:             pcrs,
		ReferenceValues:  "launched",
		PCRBank:          "sha256",
		LaunchLog:        log.Entries(),
	})
	require.NoError(t, err)
	require.True(t, result.Verified, "genuine evidence must appraise as verified: %+v", result.Checks)
	require.Equal(t, []appraisal.LaunchEntry{{
		ImageDigest: imageDigest, ConfigDigest: configDigest, PolicyDigest: policy.Digest(),
		TrustLabel: "web", PCR: 16, Bank: "sha256",
	}}, result.LaunchEntries)
}

// A quote with a malformed PCR set sent with a launch log is a forged quote
// over gRPC: the client keeps the server's classification and the result
// identifier, and the launch-log check says it was not evaluated.
func TestAttestationAppraisalRPC_MalformedPCRSetWithLaunchLogIsForged(t *testing.T) {
	authorizer, _ := allowAuthorizer()
	s, _ := newSigningKeyGRPC(t, authorizer)
	client := serveAppraisal(t, s, &auth.Identity{Subject: "release-manager", TenantID: "acme"})

	result, err := client.AppraiseAttestationQuote(context.Background(), &transport.AppraiseAttestationQuoteRequest{
		Quote:     []byte("attest"),
		Signature: []byte("signature"),
		Nonce:     []byte("grpc-launch-log-nonce-0000000000"),
		PCRs:      map[uint32][]byte{99: make([]byte, sha256.Size)},
		PCRBank:   "sha256",
		LaunchLog: []appraisal.MeasurementLogEntry{},
	})
	require.NoError(t, err)
	require.False(t, result.Verified)
	require.True(t, result.CryptographicFailure, "an out-of-range PCR index is a forged quote: %+v", result.Checks)
	require.NotEmpty(t, result.ID)
	var launchCheck *appraisal.AppraisalCheck
	for i := range result.Checks {
		if result.Checks[i].Name == appraisal.AppraisalCheckLaunchLog {
			launchCheck = &result.Checks[i]
		}
	}
	require.NotNil(t, launchCheck, "the result carries the launch-log check: %+v", result.Checks)
	require.Equal(t, appraisal.AppraisalAbsent, launchCheck.Outcome)
}

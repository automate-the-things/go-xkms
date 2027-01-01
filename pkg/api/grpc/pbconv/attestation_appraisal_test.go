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

package pbconv

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/placement"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// TestAttestationAppraisalConversions_RoundTrip proves every appraisal
// message survives the wire unchanged.
func TestAttestationAppraisalConversions_RoundTrip(t *testing.T) {
	at := time.Date(2026, 11, 12, 8, 0, 0, 0, time.UTC)

	endorsement := &transport.AttestationEndorsement{
		Name: "fleet-root", Kind: appraisal.EndorsementAKRoot,
		CertificatePEM: []byte("cert"), PublicKeyPEM: []byte("key"), CreatedAt: at,
	}
	assert.Equal(t, endorsement, AttestationEndorsementFromProto(AttestationEndorsementToProto(endorsement)))

	putEndorsement := &transport.PutAttestationEndorsementRequest{
		Name: "signer", Kind: appraisal.EndorsementReferenceSigner, PublicKeyPEM: []byte("key"),
	}
	assert.Equal(t, putEndorsement, PutAttestationEndorsementRequestFromProto(PutAttestationEndorsementRequestToProto(putEndorsement)))

	endorsements := &transport.ListAttestationEndorsementsResponse{Endorsements: []*transport.AttestationEndorsement{endorsement}}
	assert.Equal(t, endorsements, ListAttestationEndorsementsResponseFromProto(ListAttestationEndorsementsResponseToProto(endorsements)))

	assert.Equal(t, &transport.ListAttestationEndorsementsRequest{Kind: appraisal.EndorsementAKRoot},
		ListAttestationEndorsementsRequestFromProto(&pb.ListAttestationEndorsementsRequest{Kind: "ak-root"}))
	assert.Equal(t, &transport.DeleteAttestationEndorsementRequest{Name: "fleet-root"},
		DeleteAttestationEndorsementRequestFromProto(&pb.DeleteAttestationEndorsementRequest{Name: "fleet-root"}))

	values := &transport.AttestationReferenceValues{
		Name: "golden", ManifestID: "m-1", Profile: "tpm", Signer: "signer", Repository: "acme/app",
		NotBefore: at, NotAfter: at.Add(time.Hour), PCRIndices: []uint32{0, 7}, StoredAt: at,
		SignedCoRIM: []byte("corim"),
	}
	assert.Equal(t, values, AttestationReferenceValuesFromProto(AttestationReferenceValuesToProto(values)))

	putValues := &transport.PutAttestationReferenceValuesRequest{Name: "golden", SignedCoRIM: []byte("corim"), Repository: "acme/app"}
	assert.Equal(t, putValues, PutAttestationReferenceValuesRequestFromProto(PutAttestationReferenceValuesRequestToProto(putValues)))

	valuesList := &transport.ListAttestationReferenceValuesResponse{ReferenceValues: []*transport.AttestationReferenceValues{values}}
	assert.Equal(t, valuesList, ListAttestationReferenceValuesResponseFromProto(ListAttestationReferenceValuesResponseToProto(valuesList)))

	assert.Equal(t, &transport.GetAttestationReferenceValuesRequest{Name: "golden"},
		GetAttestationReferenceValuesRequestFromProto(&pb.GetAttestationReferenceValuesRequest{Name: "golden"}))
	assert.Equal(t, &transport.DeleteAttestationReferenceValuesRequest{Name: "golden"},
		DeleteAttestationReferenceValuesRequestFromProto(&pb.DeleteAttestationReferenceValuesRequest{Name: "golden"}))

	appraise := &transport.AppraiseAttestationQuoteRequest{
		AKCertificatePEM: []byte("ak"), Quote: []byte("q"), Signature: []byte("s"), Nonce: []byte("n"),
		PCRs: map[uint32][]byte{0: {1}, 7: {2}}, EventLog: []byte("log"), ReferenceValues: "golden",
	}
	assert.Equal(t, appraise, AppraiseAttestationQuoteRequestFromProto(AppraiseAttestationQuoteRequestToProto(appraise)))

	result := &transport.AttestationResult{
		Verified: false, CryptographicFailure: true,
		Checks: []appraisal.AppraisalCheck{
			{Name: "quote-signature", Outcome: appraisal.AppraisalForged, Reason: "bad signature"},
			{Name: "event-log", Outcome: appraisal.AppraisalSkipped},
		},
		ReferenceValues: "golden", ManifestID: "m-1", Signer: "signer", BaselineSource: "signed", AppraisedAt: at,
	}
	assert.Equal(t, result, AttestationResultFromProto(AttestationResultToProto(result)))
}

// verifyingServer answers every appraisal verified, judging a launch log
// when one was sent as a current server does, and keeps the requests it
// received, converted back as the server reads them.
type verifyingServer struct {
	pb.UnimplementedKeystoreServiceServer
	calls    atomic.Int32
	received chan *transport.AppraiseAttestationQuoteRequest
}

func (s *verifyingServer) AppraiseAttestationQuote(_ context.Context, r *pb.AppraiseAttestationQuoteRequest) (*pb.AttestationResult, error) {
	s.calls.Add(1)
	received := AppraiseAttestationQuoteRequestFromProto(r)
	s.received <- received
	result := &pb.AttestationResult{Verified: true}
	if received.LaunchLog != nil {
		result.Checks = []*pb.AttestationAppraisalCheck{{Name: appraisal.AppraisalCheckLaunchLog, Outcome: string(appraisal.AppraisalPass)}}
	}
	return result, nil
}

// The protobuf request has no field for a provider document, so the client
// refuses one before it sends anything and never drops it.
func TestAttestationAppraisalClient_RefusesProviderDocument(t *testing.T) {
	ctx := context.Background()
	server := &verifyingServer{received: make(chan *transport.AppraiseAttestationQuoteRequest, 3)}
	client := AttestationAppraisalClient{Client: serveOIDC(t, server).Client}

	sent := &transport.AppraiseAttestationQuoteRequest{
		Quote: []byte("quote"), Signature: []byte("sig"), Nonce: []byte("nonce"), ReferenceValues: "golden", PCRBank: "sha256",
	}
	for name, doc := range map[string]*placement.Document{
		"document": {Provider: placement.ProviderGCP, Document: []byte("token")},
		"empty":    {},
	} {
		t.Run(name, func(t *testing.T) {
			withDocument := *sent
			withDocument.ProviderDocument = doc
			result, err := client.AppraiseAttestationQuote(ctx, &withDocument)
			require.ErrorIs(t, err, ErrProviderDocumentNotCarried)
			assert.Nil(t, result)
			assert.Zero(t, server.calls.Load(), "a refused request must not reach the server")
		})
	}

	result, err := client.AppraiseAttestationQuote(ctx, sent)
	require.NoError(t, err)
	assert.True(t, result.Verified)
	assert.Equal(t, int32(1), server.calls.Load())
	assert.Equal(t, sent, <-server.received)
}

// The gRPC request carries the PCR bank and the launch log: the server
// reads the log the caller sent, and an absent log and an empty one stay
// distinct across the wire.
func TestAttestationAppraisalClient_CarriesLaunchLog(t *testing.T) {
	ctx := context.Background()
	server := &verifyingServer{received: make(chan *transport.AppraiseAttestationQuoteRequest, 1)}
	client := AttestationAppraisalClient{Client: serveOIDC(t, server).Client}

	recorded := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)
	logs := map[string][]appraisal.MeasurementLogEntry{
		"absent": nil,
		"empty":  {},
		"entries": {
			{Sequence: 0, Kind: appraisal.MeasurementLogAnchor, Base: make([]byte, 32), PCR: 16, Bank: "sha256", RecordedAt: recorded, Chain: "aa"},
			{Sequence: 1, Kind: appraisal.MeasurementLogLaunch, Image: "registry/app", ImageDigest: "sha256:aa",
				ConfigDigest: "sha256:bb", PolicyDigest: "sha256:cc", TrustLabel: "signed", AllowUnsigned: "grant-dev",
				PCR: 16, Bank: "sha256", Measurement: []byte("measured"), RecordedAt: recorded, Chain: "bb"},
		},
	}
	for name, log := range logs {
		t.Run(name, func(t *testing.T) {
			sent := &transport.AppraiseAttestationQuoteRequest{ReferenceValues: "golden", PCRBank: "sha256", LaunchLog: log}
			result, err := client.AppraiseAttestationQuote(ctx, sent)
			require.NoError(t, err)
			assert.True(t, result.Verified)
			got := <-server.received
			assert.Equal(t, "sha256", got.PCRBank)
			assert.Equal(t, log == nil, got.LaunchLog == nil, "absent and empty logs must stay distinct")
			assert.Equal(t, sent.LaunchLog, got.LaunchLog)
		})
	}
	assert.Equal(t, int32(len(logs)), server.calls.Load())
}

// TestAttestationAppraisalConversions_NilMessages proves an absent message
// converts to nil, and an absent list to an empty one.
func TestAttestationAppraisalConversions_NilMessages(t *testing.T) {
	assert.Nil(t, AttestationEndorsementToProto(nil))
	assert.Nil(t, AttestationEndorsementFromProto(nil))
	assert.Nil(t, PutAttestationEndorsementRequestToProto(nil))
	assert.Nil(t, PutAttestationEndorsementRequestFromProto(nil))
	assert.Nil(t, ListAttestationEndorsementsRequestFromProto(nil))
	assert.Nil(t, DeleteAttestationEndorsementRequestFromProto(nil))
	assert.Nil(t, AttestationReferenceValuesToProto(nil))
	assert.Nil(t, AttestationReferenceValuesFromProto(nil))
	assert.Nil(t, PutAttestationReferenceValuesRequestToProto(nil))
	assert.Nil(t, PutAttestationReferenceValuesRequestFromProto(nil))
	assert.Nil(t, GetAttestationReferenceValuesRequestFromProto(nil))
	assert.Nil(t, DeleteAttestationReferenceValuesRequestFromProto(nil))
	assert.Nil(t, AppraiseAttestationQuoteRequestToProto(nil))
	assert.Nil(t, AppraiseAttestationQuoteRequestFromProto(nil))
	assert.Nil(t, AttestationResultToProto(nil))
	assert.Nil(t, AttestationResultFromProto(nil))

	assert.Empty(t, ListAttestationEndorsementsResponseToProto(nil).GetEndorsements())
	endorsements := ListAttestationEndorsementsResponseFromProto(nil)
	require.NotNil(t, endorsements.Endorsements)
	assert.Empty(t, endorsements.Endorsements)

	assert.Empty(t, ListAttestationReferenceValuesResponseToProto(nil).GetReferenceValues())
	values := ListAttestationReferenceValuesResponseFromProto(nil)
	require.NotNil(t, values.ReferenceValues)
	assert.Empty(t, values.ReferenceValues)
}

// appraisalRecordingServer answers each appraisal RPC and records the name
// it carried.
type appraisalRecordingServer struct {
	pb.UnimplementedKeystoreServiceServer
	names []string
}

func (s *appraisalRecordingServer) PutAttestationEndorsement(_ context.Context, r *pb.PutAttestationEndorsementRequest) (*pb.AttestationEndorsement, error) {
	s.names = append(s.names, r.GetName())
	return &pb.AttestationEndorsement{Name: r.GetName(), Kind: r.GetKind()}, nil
}

func (s *appraisalRecordingServer) ListAttestationEndorsements(_ context.Context, r *pb.ListAttestationEndorsementsRequest) (*pb.ListAttestationEndorsementsResponse, error) {
	s.names = append(s.names, r.GetKind())
	return &pb.ListAttestationEndorsementsResponse{Endorsements: []*pb.AttestationEndorsement{{Name: "fleet-root"}}}, nil
}

func (s *appraisalRecordingServer) DeleteAttestationEndorsement(_ context.Context, r *pb.DeleteAttestationEndorsementRequest) (*pb.DeleteAttestationEndorsementResponse, error) {
	s.names = append(s.names, r.GetName())
	return &pb.DeleteAttestationEndorsementResponse{}, nil
}

func (s *appraisalRecordingServer) PutAttestationReferenceValues(_ context.Context, r *pb.PutAttestationReferenceValuesRequest) (*pb.AttestationReferenceValues, error) {
	s.names = append(s.names, r.GetName())
	return &pb.AttestationReferenceValues{Name: r.GetName(), Repository: r.GetRepository()}, nil
}

func (s *appraisalRecordingServer) GetAttestationReferenceValues(_ context.Context, r *pb.GetAttestationReferenceValuesRequest) (*pb.AttestationReferenceValues, error) {
	s.names = append(s.names, r.GetName())
	return nil, status.Error(codes.NotFound, "no reference values")
}

func (s *appraisalRecordingServer) ListAttestationReferenceValues(context.Context, *pb.ListAttestationReferenceValuesRequest) (*pb.ListAttestationReferenceValuesResponse, error) {
	return &pb.ListAttestationReferenceValuesResponse{ReferenceValues: []*pb.AttestationReferenceValues{{Name: "golden"}}}, nil
}

func (s *appraisalRecordingServer) DeleteAttestationReferenceValues(_ context.Context, r *pb.DeleteAttestationReferenceValuesRequest) (*pb.DeleteAttestationReferenceValuesResponse, error) {
	s.names = append(s.names, r.GetName())
	return &pb.DeleteAttestationReferenceValuesResponse{}, nil
}

func (s *appraisalRecordingServer) AppraiseAttestationQuote(_ context.Context, r *pb.AppraiseAttestationQuoteRequest) (*pb.AttestationResult, error) {
	s.names = append(s.names, r.GetReferenceValues())
	return &pb.AttestationResult{Verified: true, ReferenceValues: r.GetReferenceValues()}, nil
}

// TestDeviceAppraisalRequests_RoundTrip proves both device appraisal
// requests survive the protobuf conversion, and nil stays nil.
func TestDeviceAttestationResult_RoundTripKeepsDeviceMetadata(t *testing.T) {
	r := &transport.AttestationResult{
		Verified:    true,
		Checks:      []appraisal.AppraisalCheck{{Name: "chain", Outcome: appraisal.AppraisalPass}},
		TrustAnchor: "android-google-root",
		BootState:   "verified",
		KeyOrigin:   "generated",
		AppraisedAt: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		TrustRootLists: []truststore.RootListPosition{{
			Purpose: truststore.PurposeTPMManufacturer, Authority: "ab12", Sequence: 9, Digest: "cd34",
			IssuedAt: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC),
		}},
	}
	assert.Equal(t, r, AttestationResultFromProto(AttestationResultToProto(r)))
}

// The Verifier's signed per-layer results cross gRPC in both directions: a
// gRPC client gets the same compact JWS tokens the appraiser issued.
func TestAttestationResult_RoundTripKeepsSignedResults(t *testing.T) {
	r := &transport.AttestationResult{
		Checks:  []appraisal.AppraisalCheck{{Name: "ak-certificate", Outcome: appraisal.AppraisalPass}},
		Results: []string{"eyJhbGciOiJFUzI1NiJ9.layer0.sig", "eyJhbGciOiJFUzI1NiJ9.layer1.sig"},
	}
	pbr := AttestationResultToProto(r)
	assert.Equal(t, r.Results, pbr.GetResults())
	assert.Equal(t, r, AttestationResultFromProto(pbr))
}

// stagesServer answers every appraisal with a fixed result.
type stagesServer struct {
	pb.UnimplementedKeystoreServiceServer
	result *transport.AttestationResult
}

func (s *stagesServer) AppraiseAttestationQuote(context.Context, *pb.AppraiseAttestationQuoteRequest) (*pb.AttestationResult, error) {
	return AttestationResultToProto(s.result), nil
}

// Both stage lists cross the wire, the transport of the gRPC and
// Unix-socket clients: unlisted events included, and a stage at register
// 0, position 0 stays apart from one with no register or position.
func TestAttestationAppraisalClient_UEFIClaimsCrossTheWire(t *testing.T) {
	zero, four, seven, twelve := uint32(0), uint32(4), uint32(7), uint32(12)
	want := &transport.AttestationResult{
		UEFIFirmware: appraisal.StageList{
			{Stage: appraisal.UEFIStageSecureBoot, Class: appraisal.StageMeasured, Register: &seven, Position: &zero, Algorithm: "sha256", Digest: []byte{0x07}, Contents: []byte{0}},
		},
		UEFIBoot: appraisal.StageList{
			{Class: appraisal.StageUnclassified, Register: &four, Position: &zero, Algorithm: "sha256", Digest: []byte{0x04}},
			{Stage: appraisal.UEFIStageCommandLine, Class: appraisal.StageMeasured, Register: &twelve, Position: &zero, Algorithm: "sha256", Digest: []byte{0x0C}, Contents: []byte("r\x00o\x00")},
		},
		AppraisedAt: time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC),
	}
	client := AttestationAppraisalClient{Client: serveOIDC(t, &stagesServer{result: want}).Client}
	got, err := client.AppraiseAttestationQuote(context.Background(), &transport.AppraiseAttestationQuoteRequest{})
	require.NoError(t, err)
	assert.Equal(t, want.UEFIFirmware, got.UEFIFirmware)
	assert.Equal(t, want.UEFIBoot, got.UEFIBoot)
	assert.Empty(t, got.FirmwareStages, "a PC log's claims are not a stage table's")
	assert.Empty(t, got.BootStages)
}

func TestAttestationAppraisalClient_StagesCrossTheWire(t *testing.T) {
	zero, one, four := uint32(0), uint32(1), uint32(4)
	want := &transport.AttestationResult{
		Verified: true,
		Checks:   []appraisal.AppraisalCheck{{Name: "baseline", Outcome: appraisal.AppraisalPass}},
		FirmwareStages: appraisal.StageList{
			{Stage: "boot-rom", Class: appraisal.StageAbsent},
			{Stage: "trusted-firmware", Class: appraisal.StageMeasured, Register: &zero, Position: &zero, Algorithm: "sha256", Digest: []byte{0x02}},
			{Class: appraisal.StageUnlisted, Register: &zero, Position: &one, Algorithm: "sha256", Digest: []byte{0x0E}},
		},
		BootStages: appraisal.StageList{
			{Stage: "kernel", Class: appraisal.StageMeasured, Register: &four, Position: &zero, Algorithm: "sha384", Digest: []byte{0x04}},
		},
		AppraisedAt: time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC),
	}
	client := AttestationAppraisalClient{Client: serveOIDC(t, &stagesServer{result: want}).Client}
	got, err := client.AppraiseAttestationQuote(context.Background(), &transport.AppraiseAttestationQuoteRequest{})
	require.NoError(t, err)
	assert.Equal(t, want.FirmwareStages, got.FirmwareStages)
	assert.Equal(t, want.BootStages, got.BootStages)
	require.Len(t, got.FirmwareStages, 3)
	assert.Nil(t, got.FirmwareStages[0].Register)
	assert.Nil(t, got.FirmwareStages[0].Position)
	require.NotNil(t, got.FirmwareStages[1].Position)
	assert.Zero(t, *got.FirmwareStages[1].Position)
}

// A result's identifier, form, class, proven launches and policy exceptions
// cross gRPC in both directions, so the appraise verb returns them on every
// transport.
func TestAttestationResult_RoundTripKeepsLaunchEntries(t *testing.T) {
	r := &transport.AttestationResult{
		Verified:      true,
		Checks:        []appraisal.AppraisalCheck{{Name: "launch-log", Outcome: appraisal.AppraisalPass}},
		ID:            "0a1b2c",
		FormatVersion: appraisal.ResultFormatVersion,
		PlatformClass: appraisal.PlatformClassTPM,
		LaunchEntries: []appraisal.LaunchEntry{
			{ImageDigest: "sha256:aa", ConfigDigest: "sha256:bb",
				PolicyDigest: "sha256:cc", TrustLabel: "signed", PCR: 16, Bank: "sha256"},
			{ImageDigest: "sha256:dd", ConfigDigest: "sha256:ee",
				PolicyDigest: "sha256:ff", AllowUnsigned: "grant-dev", PCR: 16, Bank: "sha256"},
		},
		PolicyExceptions: []appraisal.PolicyException{
			{Kind: appraisal.PolicyExceptionAllowUnsigned, Grant: "grant-dev", ImageDigest: "sha256:dd"},
		},
		LaunchCoverage: appraisal.LaunchCoverageSinceReset,
	}
	pbr := AttestationResultToProto(r)
	assert.Equal(t, "0a1b2c", pbr.GetId())
	assert.Equal(t, appraisal.LaunchCoverageSinceReset, pbr.GetLaunchCoverage())
	assert.Len(t, pbr.GetLaunchEntries(), 2)
	assert.Equal(t, r, AttestationResultFromProto(pbr))
}

// The EK certificate a quote is appraised with crosses gRPC, so a gRPC
// caller's AK can be judged hardware-rooted or platform-rooted.
func TestAppraiseAttestationQuoteRequest_RoundTripKeepsEKCertificate(t *testing.T) {
	r := &transport.AppraiseAttestationQuoteRequest{
		AKCertificatePEM: []byte("ak-pem"),
		EKCertificatePEM: []byte("ek-pem"),
		Quote:            []byte("quote"),
	}
	assert.Equal(t, r, AppraiseAttestationQuoteRequestFromProto(AppraiseAttestationQuoteRequestToProto(r)))
}

// The root class an appraisal reads from the AK crosses gRPC, so a gRPC
// caller sees what the AK is rooted in.
func TestAttestationResult_RoundTripKeepsRootClass(t *testing.T) {
	r := &transport.AttestationResult{
		Verified:  true,
		RootClass: claims.RootHardwareRooted,
	}
	assert.Equal(t, r, AttestationResultFromProto(AttestationResultToProto(r)))
}

// TestAttestationAppraisalClient_OverTheWire proves the client sends each
// request and returns the server's answer, and the server's status error
// unchanged.
func TestAttestationAppraisalClient_OverTheWire(t *testing.T) {
	srv := &appraisalRecordingServer{}
	c := AttestationAppraisalClient{Client: serveOIDC(t, srv).Client}
	ctx := context.Background()

	e, err := c.PutAttestationEndorsement(ctx, &transport.PutAttestationEndorsementRequest{Name: "fleet-root", Kind: appraisal.EndorsementAKRoot})
	require.NoError(t, err)
	assert.Equal(t, appraisal.EndorsementAKRoot, e.Kind)

	list, err := c.ListAttestationEndorsements(ctx, &transport.ListAttestationEndorsementsRequest{Kind: appraisal.EndorsementAKRoot})
	require.NoError(t, err)
	require.Len(t, list.Endorsements, 1)

	require.NoError(t, c.DeleteAttestationEndorsement(ctx, &transport.DeleteAttestationEndorsementRequest{Name: "fleet-root"}))

	v, err := c.PutAttestationReferenceValues(ctx, &transport.PutAttestationReferenceValuesRequest{Name: "golden", Repository: "acme/app"})
	require.NoError(t, err)
	assert.Equal(t, "acme/app", v.Repository)

	_, err = c.GetAttestationReferenceValues(ctx, &transport.GetAttestationReferenceValuesRequest{Name: "missing"})
	assert.Equal(t, codes.NotFound, status.Code(err))

	values, err := c.ListAttestationReferenceValues(ctx)
	require.NoError(t, err)
	require.Len(t, values.ReferenceValues, 1)

	require.NoError(t, c.DeleteAttestationReferenceValues(ctx, &transport.DeleteAttestationReferenceValuesRequest{Name: "golden"}))

	result, err := c.AppraiseAttestationQuote(ctx, &transport.AppraiseAttestationQuoteRequest{ReferenceValues: "golden"})
	require.NoError(t, err)
	assert.True(t, result.Verified)

	assert.Equal(t, []string{"fleet-root", "ak-root", "fleet-root", "golden", "missing", "golden", "golden"}, srv.names)
}

// TestAttestationAppraisalClient_NilRequests proves a nil request is refused
// before it reaches the wire.
func TestAttestationAppraisalClient_NilRequests(t *testing.T) {
	c := AttestationAppraisalClient{}
	ctx := context.Background()
	_, err := c.PutAttestationEndorsement(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	assert.ErrorIs(t, c.DeleteAttestationEndorsement(ctx, nil), ErrNilRequest)
	_, err = c.PutAttestationReferenceValues(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	_, err = c.GetAttestationReferenceValues(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	assert.ErrorIs(t, c.DeleteAttestationReferenceValues(ctx, nil), ErrNilRequest)
	_, err = c.AppraiseAttestationQuote(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
}

// TestAttestationAppraisalClient_NilEndorsementFilter proves a nil
// endorsement filter is sent as the empty filter, which lists every kind.
func TestAttestationAppraisalClient_NilEndorsementFilter(t *testing.T) {
	srv := &appraisalRecordingServer{}
	c := AttestationAppraisalClient{Client: serveOIDC(t, srv).Client}
	resp, err := c.ListAttestationEndorsements(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, resp.Endorsements, 1)
	assert.Equal(t, []string{""}, srv.names)
}

// TestAttestationAppraisalClient_WireErrors proves every call returns the
// server's error when the server does not serve the API.
func TestAttestationAppraisalClient_WireErrors(t *testing.T) {
	c := AttestationAppraisalClient{Client: serveOIDC(t, &pb.UnimplementedKeystoreServiceServer{}).Client}
	ctx := context.Background()
	_, err := c.PutAttestationEndorsement(ctx, &transport.PutAttestationEndorsementRequest{})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
	_, err = c.ListAttestationEndorsements(ctx, &transport.ListAttestationEndorsementsRequest{})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
	_, err = c.PutAttestationReferenceValues(ctx, &transport.PutAttestationReferenceValuesRequest{})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
	_, err = c.ListAttestationReferenceValues(ctx)
	assert.Equal(t, codes.Unimplemented, status.Code(err))
	_, err = c.AppraiseAttestationQuote(ctx, &transport.AppraiseAttestationQuoteRequest{})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
}

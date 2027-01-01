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
	"errors"
	"fmt"
	"slices"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// AttestationEndorsementToProto converts a trust anchor to its proto form.
func AttestationEndorsementToProto(e *transport.AttestationEndorsement) *pb.AttestationEndorsement {
	if e == nil {
		return nil
	}
	return &pb.AttestationEndorsement{
		Name:           e.Name,
		Kind:           string(e.Kind),
		CertificatePem: e.CertificatePEM,
		PublicKeyPem:   e.PublicKeyPEM,
		CreatedAt:      timeToProto(e.CreatedAt),
	}
}

// AttestationEndorsementFromProto converts a proto trust anchor.
func AttestationEndorsementFromProto(e *pb.AttestationEndorsement) *transport.AttestationEndorsement {
	if e == nil {
		return nil
	}
	return &transport.AttestationEndorsement{
		Name:           e.GetName(),
		Kind:           appraisal.EndorsementKind(e.GetKind()),
		CertificatePEM: e.GetCertificatePem(),
		PublicKeyPEM:   e.GetPublicKeyPem(),
		CreatedAt:      timeFromProto(e.GetCreatedAt()),
	}
}

// PutAttestationEndorsementRequestToProto converts a put request.
func PutAttestationEndorsementRequestToProto(r *transport.PutAttestationEndorsementRequest) *pb.PutAttestationEndorsementRequest {
	if r == nil {
		return nil
	}
	return &pb.PutAttestationEndorsementRequest{
		Name:           r.Name,
		Kind:           string(r.Kind),
		CertificatePem: r.CertificatePEM,
		PublicKeyPem:   r.PublicKeyPEM,
	}
}

// PutAttestationEndorsementRequestFromProto converts a proto put request.
func PutAttestationEndorsementRequestFromProto(r *pb.PutAttestationEndorsementRequest) *transport.PutAttestationEndorsementRequest {
	if r == nil {
		return nil
	}
	return &transport.PutAttestationEndorsementRequest{
		Name:           r.GetName(),
		Kind:           appraisal.EndorsementKind(r.GetKind()),
		CertificatePEM: r.GetCertificatePem(),
		PublicKeyPEM:   r.GetPublicKeyPem(),
	}
}

// ListAttestationEndorsementsRequestFromProto converts a proto list request.
func ListAttestationEndorsementsRequestFromProto(r *pb.ListAttestationEndorsementsRequest) *transport.ListAttestationEndorsementsRequest {
	if r == nil {
		return nil
	}
	return &transport.ListAttestationEndorsementsRequest{Kind: appraisal.EndorsementKind(r.GetKind())}
}

// ListAttestationEndorsementsResponseToProto converts a trust-anchor list.
func ListAttestationEndorsementsResponseToProto(r *transport.ListAttestationEndorsementsResponse) *pb.ListAttestationEndorsementsResponse {
	out := &pb.ListAttestationEndorsementsResponse{}
	if r == nil {
		return out
	}
	for _, e := range r.Endorsements {
		out.Endorsements = append(out.Endorsements, AttestationEndorsementToProto(e))
	}
	return out
}

// ListAttestationEndorsementsResponseFromProto converts a proto trust-anchor
// list; an absent list is an empty one.
func ListAttestationEndorsementsResponseFromProto(r *pb.ListAttestationEndorsementsResponse) *transport.ListAttestationEndorsementsResponse {
	out := &transport.ListAttestationEndorsementsResponse{Endorsements: []*transport.AttestationEndorsement{}}
	for _, e := range r.GetEndorsements() {
		out.Endorsements = append(out.Endorsements, AttestationEndorsementFromProto(e))
	}
	return out
}

// DeleteAttestationEndorsementRequestFromProto converts a proto delete request.
func DeleteAttestationEndorsementRequestFromProto(r *pb.DeleteAttestationEndorsementRequest) *transport.DeleteAttestationEndorsementRequest {
	if r == nil {
		return nil
	}
	return &transport.DeleteAttestationEndorsementRequest{Name: r.GetName()}
}

// AttestationReferenceValuesToProto converts stored reference values.
func AttestationReferenceValuesToProto(v *transport.AttestationReferenceValues) *pb.AttestationReferenceValues {
	if v == nil {
		return nil
	}
	return &pb.AttestationReferenceValues{
		Name:        v.Name,
		ManifestId:  v.ManifestID,
		Profile:     v.Profile,
		Signer:      v.Signer,
		Repository:  v.Repository,
		NotBefore:   timeToProto(v.NotBefore),
		NotAfter:    timeToProto(v.NotAfter),
		PcrIndices:  v.PCRIndices,
		StoredAt:    timeToProto(v.StoredAt),
		SignedCorim: v.SignedCoRIM,
	}
}

// AttestationReferenceValuesFromProto converts proto reference values.
func AttestationReferenceValuesFromProto(v *pb.AttestationReferenceValues) *transport.AttestationReferenceValues {
	if v == nil {
		return nil
	}
	return &transport.AttestationReferenceValues{
		Name:        v.GetName(),
		ManifestID:  v.GetManifestId(),
		Profile:     v.GetProfile(),
		Signer:      v.GetSigner(),
		Repository:  v.GetRepository(),
		NotBefore:   timeFromProto(v.GetNotBefore()),
		NotAfter:    timeFromProto(v.GetNotAfter()),
		PCRIndices:  v.GetPcrIndices(),
		StoredAt:    timeFromProto(v.GetStoredAt()),
		SignedCoRIM: v.GetSignedCorim(),
	}
}

// PutAttestationReferenceValuesRequestToProto converts a put request.
func PutAttestationReferenceValuesRequestToProto(r *transport.PutAttestationReferenceValuesRequest) *pb.PutAttestationReferenceValuesRequest {
	if r == nil {
		return nil
	}
	return &pb.PutAttestationReferenceValuesRequest{Name: r.Name, SignedCorim: r.SignedCoRIM, Repository: r.Repository}
}

// PutAttestationReferenceValuesRequestFromProto converts a proto put request.
func PutAttestationReferenceValuesRequestFromProto(r *pb.PutAttestationReferenceValuesRequest) *transport.PutAttestationReferenceValuesRequest {
	if r == nil {
		return nil
	}
	return &transport.PutAttestationReferenceValuesRequest{
		Name:        r.GetName(),
		SignedCoRIM: r.GetSignedCorim(),
		Repository:  r.GetRepository(),
	}
}

// GetAttestationReferenceValuesRequestFromProto converts a proto get request.
func GetAttestationReferenceValuesRequestFromProto(r *pb.GetAttestationReferenceValuesRequest) *transport.GetAttestationReferenceValuesRequest {
	if r == nil {
		return nil
	}
	return &transport.GetAttestationReferenceValuesRequest{Name: r.GetName()}
}

// ListAttestationReferenceValuesResponseToProto converts a reference-values list.
func ListAttestationReferenceValuesResponseToProto(r *transport.ListAttestationReferenceValuesResponse) *pb.ListAttestationReferenceValuesResponse {
	out := &pb.ListAttestationReferenceValuesResponse{}
	if r == nil {
		return out
	}
	for _, v := range r.ReferenceValues {
		out.ReferenceValues = append(out.ReferenceValues, AttestationReferenceValuesToProto(v))
	}
	return out
}

// ListAttestationReferenceValuesResponseFromProto converts a proto
// reference-values list; an absent list is an empty one.
func ListAttestationReferenceValuesResponseFromProto(r *pb.ListAttestationReferenceValuesResponse) *transport.ListAttestationReferenceValuesResponse {
	out := &transport.ListAttestationReferenceValuesResponse{ReferenceValues: []*transport.AttestationReferenceValues{}}
	for _, v := range r.GetReferenceValues() {
		out.ReferenceValues = append(out.ReferenceValues, AttestationReferenceValuesFromProto(v))
	}
	return out
}

// DeleteAttestationReferenceValuesRequestFromProto converts a proto delete request.
func DeleteAttestationReferenceValuesRequestFromProto(r *pb.DeleteAttestationReferenceValuesRequest) *transport.DeleteAttestationReferenceValuesRequest {
	if r == nil {
		return nil
	}
	return &transport.DeleteAttestationReferenceValuesRequest{Name: r.GetName()}
}

// AppraiseAttestationQuoteRequestToProto converts an appraisal request. An
// absent IMA measurement list is unset on the wire and an empty one is set
// and empty, so the server judges an empty list as malformed evidence.
func AppraiseAttestationQuoteRequestToProto(r *transport.AppraiseAttestationQuoteRequest) *pb.AppraiseAttestationQuoteRequest {
	if r == nil {
		return nil
	}
	return &pb.AppraiseAttestationQuoteRequest{
		AkCertificatePem: r.AKCertificatePEM,
		EkCertificatePem: r.EKCertificatePEM,
		Quote:            r.Quote,
		Signature:        r.Signature,
		Nonce:            r.Nonce,
		Pcrs:             r.PCRs,
		EventLog:         r.EventLog,
		ReferenceValues:  r.ReferenceValues,
		PcrBank:          r.PCRBank,
		LaunchLog:        launchLogToProto(r.LaunchLog),
		ImaLog:           r.IMALog,
	}
}

// launchLogToProto converts a node measurement log. A nil log is unset on
// the wire and an empty one is an empty wrapper, so the server judges an
// empty log rather than taking it as absent.
func launchLogToProto(log []appraisal.MeasurementLogEntry) *pb.AttestationLaunchLog {
	if log == nil {
		return nil
	}
	out := &pb.AttestationLaunchLog{Entries: make([]*pb.AttestationMeasurementLogEntry, 0, len(log))}
	for i := range log {
		e := &log[i]
		out.Entries = append(out.Entries, &pb.AttestationMeasurementLogEntry{
			Sequence: e.Sequence, Kind: e.Kind, Base: e.Base, Image: e.Image, ImageDigest: e.ImageDigest,
			ConfigDigest: e.ConfigDigest, PolicyDigest: e.PolicyDigest, TrustLabel: e.TrustLabel,
			AllowUnsigned: e.AllowUnsigned, Pcr: int64(e.PCR), Bank: e.Bank, Measurement: e.Measurement,
			RecordedAt: timeToProto(e.RecordedAt), Chain: e.Chain,
		})
	}
	return out
}

// launchLogFromProto converts a node measurement log back: an unset log is
// nil and a set one, empty or not, is non-nil.
func launchLogFromProto(log *pb.AttestationLaunchLog) []appraisal.MeasurementLogEntry {
	if log == nil {
		return nil
	}
	out := make([]appraisal.MeasurementLogEntry, 0, len(log.GetEntries()))
	for _, e := range log.GetEntries() {
		out = append(out, appraisal.MeasurementLogEntry{
			Sequence: e.GetSequence(), Kind: e.GetKind(), Base: e.GetBase(), Image: e.GetImage(),
			ImageDigest: e.GetImageDigest(), ConfigDigest: e.GetConfigDigest(), PolicyDigest: e.GetPolicyDigest(),
			TrustLabel: e.GetTrustLabel(), AllowUnsigned: e.GetAllowUnsigned(), PCR: int(e.GetPcr()),
			Bank: e.GetBank(), Measurement: e.GetMeasurement(), RecordedAt: timeFromProto(e.GetRecordedAt()),
			Chain: e.GetChain(),
		})
	}
	return out
}

// AppraiseAttestationQuoteRequestFromProto converts a proto appraisal request.
func AppraiseAttestationQuoteRequestFromProto(r *pb.AppraiseAttestationQuoteRequest) *transport.AppraiseAttestationQuoteRequest {
	if r == nil {
		return nil
	}
	return &transport.AppraiseAttestationQuoteRequest{
		AKCertificatePEM: r.GetAkCertificatePem(),
		EKCertificatePEM: r.GetEkCertificatePem(),
		Quote:            r.GetQuote(),
		Signature:        r.GetSignature(),
		Nonce:            r.GetNonce(),
		PCRs:             r.GetPcrs(),
		EventLog:         r.GetEventLog(),
		ReferenceValues:  r.GetReferenceValues(),
		PCRBank:          r.GetPcrBank(),
		LaunchLog:        launchLogFromProto(r.GetLaunchLog()),
		IMALog:           r.GetImaLog(),
	}
}

// AttestationResultToProto converts an attestation result.
func AttestationResultToProto(r *transport.AttestationResult) *pb.AttestationResult {
	if r == nil {
		return nil
	}
	out := &pb.AttestationResult{
		Verified:             r.Verified,
		CryptographicFailure: r.CryptographicFailure,
		ReferenceValues:      r.ReferenceValues,
		ManifestId:           r.ManifestID,
		Signer:               r.Signer,
		BaselineSource:       r.BaselineSource,
		TrustAnchor:          r.TrustAnchor,
		BootState:            r.BootState,
		KeyOrigin:            r.KeyOrigin,
		AppraisedAt:          timeToProto(r.AppraisedAt),
		Results:              r.Results,
		Id:                   r.ID,
		FormatVersion:        int32(r.FormatVersion),
		PlatformClass:        r.PlatformClass,
		RootClass:            string(r.RootClass),
	}
	for _, e := range r.LaunchEntries {
		out.LaunchEntries = append(out.LaunchEntries, &pb.AttestationLaunchEntry{
			ImageDigest:  e.ImageDigest,
			ConfigDigest: e.ConfigDigest, PolicyDigest: e.PolicyDigest, TrustLabel: e.TrustLabel,
			AllowUnsigned: e.AllowUnsigned, Pcr: int32(e.PCR), Bank: e.Bank,
		})
	}
	for _, x := range r.PolicyExceptions {
		out.PolicyExceptions = append(out.PolicyExceptions, &pb.AttestationPolicyException{
			Kind: x.Kind, Grant: x.Grant, ImageDigest: x.ImageDigest,
		})
	}
	out.LaunchCoverage = r.LaunchCoverage
	for _, c := range r.Checks {
		out.Checks = append(out.Checks, &pb.AttestationAppraisalCheck{
			Name: c.Name, Outcome: string(c.Outcome), Reason: c.Reason,
		})
	}
	for _, p := range r.TrustRootLists {
		out.TrustRootLists = append(out.TrustRootLists, &pb.TrustRootListPosition{
			Purpose: string(p.Purpose), Authority: p.Authority, Sequence: p.Sequence,
			Digest: p.Digest, IssuedAt: timeToProto(p.IssuedAt),
		})
	}
	out.FirmwareStages = stagesToProto(r.FirmwareStages)
	out.BootStages = stagesToProto(r.BootStages)
	out.UefiFirmware = stagesToProto(r.UEFIFirmware)
	out.UefiBoot = stagesToProto(r.UEFIBoot)
	out.ImaMeasurements = imaMeasurementsToProto(r.IMAMeasurements)
	out.ImaPolicyExceptions = r.IMAPolicyExceptions
	return out
}

// imaMeasurementsToProto converts the claim ima_measurements; a nil claim,
// a result whose request carried no list, is unset on the wire.
func imaMeasurementsToProto(m *appraisal.IMAMeasurements) *pb.AttestationIMAMeasurements {
	if m == nil {
		return nil
	}
	return &pb.AttestationIMAMeasurements{
		Class:                m.Class,
		Unanchored:           m.Unanchored,
		Entries:              int64(m.Entries),
		Proven:               int64(m.Proven),
		Unjudged:             int64(m.Unjudged),
		OtherRegister:        int64(m.OtherRegister),
		Matched:              int64(m.Matched),
		Excused:              int64(m.Excused),
		BootAggregate:        m.BootAggregate,
		Forged:               m.Forged,
		Unknown:              m.Unknown,
		Uncompared:           m.Uncompared,
		Violations:           int64(m.Violations),
		ViolationPathsListed: m.ViolationPathsListed,
		Omitted:              int64(m.Omitted),
		// The list supplies the name, so it may hold bytes a protobuf
		// string refuses. Each becomes U+FFFD, as encoding/json writes it.
		UnsupportedTemplate: string([]rune(m.UnsupportedTemplate)),
	}
}

// imaMeasurementsFromProto converts the claim ima_measurements back; an
// unset claim is nil.
func imaMeasurementsFromProto(m *pb.AttestationIMAMeasurements) *appraisal.IMAMeasurements {
	if m == nil {
		return nil
	}
	return &appraisal.IMAMeasurements{
		Class:                m.GetClass(),
		Unanchored:           m.GetUnanchored(),
		Entries:              int(m.GetEntries()),
		Proven:               int(m.GetProven()),
		Unjudged:             int(m.GetUnjudged()),
		OtherRegister:        int(m.GetOtherRegister()),
		Matched:              int(m.GetMatched()),
		Excused:              int(m.GetExcused()),
		BootAggregate:        m.GetBootAggregate(),
		Forged:               m.GetForged(),
		Unknown:              m.GetUnknown(),
		Uncompared:           m.GetUncompared(),
		Violations:           int(m.GetViolations()),
		ViolationPathsListed: m.GetViolationPathsListed(),
		Omitted:              int(m.GetOmitted()),
		UnsupportedTemplate:  m.GetUnsupportedTemplate(),
	}
}

// stagesToProto converts a stage list; an unset register or position stays
// unset, apart from position 0.
func stagesToProto(stages appraisal.StageList) []*pb.AttestationStageClaim {
	var out []*pb.AttestationStageClaim
	for _, c := range stages {
		out = append(out, &pb.AttestationStageClaim{
			Stage: c.Stage, Class: c.Class, Register: cloneU32(c.Register), Position: cloneU32(c.Position),
			Algorithm: c.Algorithm, Digest: c.Digest, Report: c.Report, Contents: c.Contents,
		})
	}
	return out
}

// stagesFromProto converts a proto stage list.
func stagesFromProto(stages []*pb.AttestationStageClaim) appraisal.StageList {
	var out appraisal.StageList
	for _, c := range stages {
		out = append(out, appraisal.StageClaim{
			Stage: c.GetStage(), Class: c.GetClass(), Register: cloneU32(c.Register), Position: cloneU32(c.Position),
			Algorithm: c.GetAlgorithm(), Digest: c.GetDigest(), Report: c.GetReport(), Contents: c.GetContents(),
		})
	}
	return out
}

// cloneU32 copies an optional value, keeping nil apart from zero.
func cloneU32(v *uint32) *uint32 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

// AttestationResultFromProto converts a proto attestation result.
func AttestationResultFromProto(r *pb.AttestationResult) *transport.AttestationResult {
	if r == nil {
		return nil
	}
	out := &transport.AttestationResult{
		Verified:             r.GetVerified(),
		CryptographicFailure: r.GetCryptographicFailure(),
		ReferenceValues:      r.GetReferenceValues(),
		ManifestID:           r.GetManifestId(),
		Signer:               r.GetSigner(),
		BaselineSource:       r.GetBaselineSource(),
		TrustAnchor:          r.GetTrustAnchor(),
		BootState:            r.GetBootState(),
		KeyOrigin:            r.GetKeyOrigin(),
		AppraisedAt:          timeFromProto(r.GetAppraisedAt()),
		Results:              r.GetResults(),
		ID:                   r.GetId(),
		FormatVersion:        int(r.GetFormatVersion()),
		PlatformClass:        r.GetPlatformClass(),
		RootClass:            claims.RootClass(r.GetRootClass()),
	}
	for _, e := range r.GetLaunchEntries() {
		out.LaunchEntries = append(out.LaunchEntries, appraisal.LaunchEntry{
			ImageDigest:  e.GetImageDigest(),
			ConfigDigest: e.GetConfigDigest(), PolicyDigest: e.GetPolicyDigest(), TrustLabel: e.GetTrustLabel(),
			AllowUnsigned: e.GetAllowUnsigned(), PCR: int(e.GetPcr()), Bank: e.GetBank(),
		})
	}
	for _, x := range r.GetPolicyExceptions() {
		out.PolicyExceptions = append(out.PolicyExceptions, appraisal.PolicyException{
			Kind: x.GetKind(), Grant: x.GetGrant(), ImageDigest: x.GetImageDigest(),
		})
	}
	out.LaunchCoverage = r.GetLaunchCoverage()
	for _, c := range r.GetChecks() {
		out.Checks = append(out.Checks, appraisal.AppraisalCheck{
			Name: c.GetName(), Outcome: appraisal.AppraisalOutcome(c.GetOutcome()), Reason: c.GetReason(),
		})
	}
	for _, p := range r.GetTrustRootLists() {
		out.TrustRootLists = append(out.TrustRootLists, truststore.RootListPosition{
			Purpose: truststore.CertPurpose(p.GetPurpose()), Authority: p.GetAuthority(), Sequence: p.GetSequence(),
			Digest: p.GetDigest(), IssuedAt: timeFromProto(p.GetIssuedAt()),
		})
	}
	out.FirmwareStages = stagesFromProto(r.GetFirmwareStages())
	out.BootStages = stagesFromProto(r.GetBootStages())
	out.UEFIFirmware = stagesFromProto(r.GetUefiFirmware())
	out.UEFIBoot = stagesFromProto(r.GetUefiBoot())
	out.IMAMeasurements = imaMeasurementsFromProto(r.GetImaMeasurements())
	out.IMAPolicyExceptions = r.GetImaPolicyExceptions()
	return out
}

var _ transport.AttestationAppraisalService = AttestationAppraisalClient{}

// AttestationAppraisalClient serves transport.AttestationAppraisalService
// over a generated xkms.v1 client. The gRPC and Unix-socket transports,
// which both speak the generated protocol, delegate to it once they hold a
// connection. Errors are the server's gRPC status errors, unchanged.
type AttestationAppraisalClient struct {
	// Client is the connected generated client.
	Client pb.KeystoreServiceClient
}

// PutAttestationEndorsement stores a trust anchor.
func (c AttestationAppraisalClient) PutAttestationEndorsement(ctx context.Context, req *transport.PutAttestationEndorsementRequest) (*transport.AttestationEndorsement, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	resp, err := c.Client.PutAttestationEndorsement(ctx, PutAttestationEndorsementRequestToProto(req))
	if err != nil {
		return nil, err
	}
	return AttestationEndorsementFromProto(resp), nil
}

// ListAttestationEndorsements lists the trust anchors, optionally by kind.
func (c AttestationAppraisalClient) ListAttestationEndorsements(ctx context.Context, req *transport.ListAttestationEndorsementsRequest) (*transport.ListAttestationEndorsementsResponse, error) {
	if req == nil {
		// A nil filter is the empty filter, as for the embedded servicer.
		req = &transport.ListAttestationEndorsementsRequest{}
	}
	resp, err := c.Client.ListAttestationEndorsements(ctx, &pb.ListAttestationEndorsementsRequest{Kind: string(req.Kind)})
	if err != nil {
		return nil, err
	}
	return ListAttestationEndorsementsResponseFromProto(resp), nil
}

// DeleteAttestationEndorsement removes a trust anchor.
func (c AttestationAppraisalClient) DeleteAttestationEndorsement(ctx context.Context, req *transport.DeleteAttestationEndorsementRequest) error {
	if req == nil {
		return ErrNilRequest
	}
	_, err := c.Client.DeleteAttestationEndorsement(ctx, &pb.DeleteAttestationEndorsementRequest{Name: req.Name})
	return err
}

// PutAttestationReferenceValues verifies a signed CoRIM and stores its
// reference values.
func (c AttestationAppraisalClient) PutAttestationReferenceValues(ctx context.Context, req *transport.PutAttestationReferenceValuesRequest) (*transport.AttestationReferenceValues, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	resp, err := c.Client.PutAttestationReferenceValues(ctx, PutAttestationReferenceValuesRequestToProto(req))
	if err != nil {
		return nil, err
	}
	return AttestationReferenceValuesFromProto(resp), nil
}

// GetAttestationReferenceValues returns stored reference values.
func (c AttestationAppraisalClient) GetAttestationReferenceValues(ctx context.Context, req *transport.GetAttestationReferenceValuesRequest) (*transport.AttestationReferenceValues, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	resp, err := c.Client.GetAttestationReferenceValues(ctx, &pb.GetAttestationReferenceValuesRequest{Name: req.Name})
	if err != nil {
		return nil, err
	}
	return AttestationReferenceValuesFromProto(resp), nil
}

// ListAttestationReferenceValues lists the stored reference values.
func (c AttestationAppraisalClient) ListAttestationReferenceValues(ctx context.Context) (*transport.ListAttestationReferenceValuesResponse, error) {
	resp, err := c.Client.ListAttestationReferenceValues(ctx, &pb.ListAttestationReferenceValuesRequest{})
	if err != nil {
		return nil, err
	}
	return ListAttestationReferenceValuesResponseFromProto(resp), nil
}

// DeleteAttestationReferenceValues removes stored reference values.
func (c AttestationAppraisalClient) DeleteAttestationReferenceValues(ctx context.Context, req *transport.DeleteAttestationReferenceValuesRequest) error {
	if req == nil {
		return ErrNilRequest
	}
	_, err := c.Client.DeleteAttestationReferenceValues(ctx, &pb.DeleteAttestationReferenceValuesRequest{Name: req.Name})
	return err
}

// defaultMessageLimitBytes is the largest message a gRPC or Unix socket
// server receives unless it is configured with another limit.
const defaultMessageLimitBytes = 4 << 20

// addAppraiseRequestSize adds the size of msg and of its IMA list to the
// ResourceExhausted a server answered it with, when msg is over the default
// message limit. The status keeps its code, the server's text, which names
// the limit that server has, and its details. Any other error is returned
// unchanged: a rate limit answers a smaller request with the same code.
func addAppraiseRequestSize(err error, msg *pb.AppraiseAttestationQuoteRequest) error {
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.ResourceExhausted {
		return err
	}
	size := proto.Size(msg)
	if size <= defaultMessageLimitBytes {
		return err
	}
	sized := st.Proto()
	sized.Message = fmt.Sprintf("%s: the attestation request is %d bytes (IMA list %d bytes)",
		st.Message(), size, len(msg.GetImaLog()))
	return status.ErrorProto(sized)
}

// AppraiseAttestationQuote appraises a TPM quote and returns the
// attestation result. The server refuses evidence over its message limit;
// the error then names the size of the request and of the IMA list. A request
// with a provider document is refused with ErrProviderDocumentNotCarried.
func (c AttestationAppraisalClient) AppraiseAttestationQuote(ctx context.Context, req *transport.AppraiseAttestationQuoteRequest) (*transport.AttestationResult, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if req.ProviderDocument != nil {
		return nil, ErrProviderDocumentNotCarried
	}
	msg := AppraiseAttestationQuoteRequestToProto(req)
	resp, err := c.Client.AppraiseAttestationQuote(ctx, msg)
	if err != nil {
		return nil, EvidenceRefusalFromStatus(addAppraiseRequestSize(err, msg))
	}
	// A result without a launch-log check never judged the log. A server
	// that predates launch logs answers so: it drops the field unread.
	if req.LaunchLog != nil && !judgedLaunchLog(resp) && !forgedBeforeLaunchLog(resp) {
		return nil, ErrLaunchLogNotAppraised
	}
	result := AttestationResultFromProto(resp)
	// The same holds for the IMA list, whose response must also not be
	// verified beside a list that did not pass.
	if err := appraisal.CheckIMALogAcknowledged(req, result); err != nil {
		return nil, err
	}
	return result, nil
}

// ErrProviderDocumentNotCarried is returned, before anything is sent, for a
// request with a provider document: the protobuf request has no field for it,
// and without it the server would compare the quote with the plain nonce.
var ErrProviderDocumentNotCarried = errors.New("pbconv: the protobuf appraisal request has no field for a provider document")

// ErrLaunchLogNotAppraised is returned when a quote was sent with a launch
// log and the server's result carries no launch-log check: such a result
// proves nothing about the launches, whatever the server's version. Only a
// forged-quote verdict is returned without that check.
var ErrLaunchLogNotAppraised = errors.New("pbconv: the server's result carries no launch-log check")

// launchLogResultFormatVersion is the first result format version, the one
// launch-log appraisal shipped with: a server that writes none predates it.
const launchLogResultFormatVersion = 1

// forgedBeforeLaunchLog reports whether resp is the verdict on a forged
// quote from a server that reads launch logs. The first of them ended a
// forged quote's appraisal before its launch-log check; that verdict trusts
// nothing, so it keeps its classification and its identifier. The quote
// check itself must say forged: CryptographicFailure sums up every check, so
// a forged baseline under a passing quote sets it too. No other result is
// exempt, whatever its format version.
func forgedBeforeLaunchLog(resp *pb.AttestationResult) bool {
	return resp.GetFormatVersion() >= launchLogResultFormatVersion && resp.GetCryptographicFailure() && !resp.GetVerified() &&
		slices.ContainsFunc(resp.GetChecks(), func(c *pb.AttestationAppraisalCheck) bool {
			return c.GetName() == appraisal.AppraisalCheckQuote && c.GetOutcome() == string(appraisal.AppraisalForged)
		})
}

// judgedLaunchLog reports whether resp carries the launch-log check every
// appraisal of a quote sent with a launch log reports.
func judgedLaunchLog(resp *pb.AttestationResult) bool {
	for _, c := range resp.GetChecks() {
		if c.GetName() == appraisal.AppraisalCheckLaunchLog {
			return true
		}
	}
	return false
}

// EvidenceRefusalStatus returns the gRPC status of a classified appraisal
// error, with appraisal.EvidenceRefusedCode in its details when err is a
// device evidence refusal.
func EvidenceRefusalStatus(code codes.Code, err error) error {
	st := status.New(code, err.Error())
	if !errors.Is(err, appraisal.ErrEvidenceRefused) {
		return st.Err()
	}
	withInfo, detailErr := st.WithDetails(&errdetails.ErrorInfo{
		Reason: appraisal.EvidenceRefusedCode,
		Domain: EvidenceRefusalDomain,
	})
	if detailErr != nil {
		return st.Err()
	}
	return withInfo.Err()
}

// EvidenceRefusalFromStatus restores a device evidence refusal a server
// reported through EvidenceRefusalStatus, so the returned error matches
// appraisal.ErrEvidenceRefused. Any other error is returned unchanged.
func EvidenceRefusalFromStatus(err error) error {
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	for _, detail := range st.Details() {
		info, ok := detail.(*errdetails.ErrorInfo)
		if ok && info.GetReason() == appraisal.EvidenceRefusedCode && info.GetDomain() == EvidenceRefusalDomain {
			return &appraisal.RemoteEvidenceRefusedError{Cause: err}
		}
	}
	return err
}

// EvidenceRefusalDomain is the ErrorInfo domain of a device evidence refusal.
const EvidenceRefusalDomain = "xkms.attestation"

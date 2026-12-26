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

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// =============================================================================
// enrollmentToAuthFactor
// =============================================================================

func TestEnrollmentToAuthFactor_MTLS(t *testing.T) {
	enrollment := &qrdbsdk.AuthFactorEnrollment{
		FactorName: "mtls",
		PublicKey:  []byte("-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"),
		Metadata: map[string]string{
			"cert_spki_thumbprint": "Gv95O4SwnK8YMu5P4h2mpwuo7EDE164njOOxC2DqyZQ",
			"cert_cn":              "administrator",
		},
	}

	req, err := enrollmentToAuthFactor(42, qrdbsdk.FactorMTLS, enrollment)
	if err != nil {
		t.Fatalf("enrollmentToAuthFactor: %v", err)
	}
	if req.UserID != 42 {
		t.Errorf("UserID: want 42, got %d", req.UserID)
	}
	if req.Type != "mtls" {
		t.Errorf("Type: want mtls, got %s", req.Type)
	}
	if string(req.Credential) != "Gv95O4SwnK8YMu5P4h2mpwuo7EDE164njOOxC2DqyZQ" {
		t.Errorf("Credential: want the SPKI thumbprint bytes, got %q", req.Credential)
	}
	if req.CreatedBy != qrdbsdk.FactorCreatedByAdmin {
		t.Errorf("CreatedBy: want %s, got %s", qrdbsdk.FactorCreatedByAdmin, req.CreatedBy)
	}
}

func TestEnrollmentToAuthFactor_MTLS_MissingThumbprint(t *testing.T) {
	enrollment := &qrdbsdk.AuthFactorEnrollment{
		FactorName: "mtls",
		PublicKey:  []byte("cert-pem"),
		Metadata:   map[string]string{},
	}

	_, err := enrollmentToAuthFactor(1, qrdbsdk.FactorMTLS, enrollment)
	var convErr *FactorConversionError
	if !errors.As(err, &convErr) {
		t.Fatalf("expected *FactorConversionError, got %T: %v", err, err)
	}
	// No underlying cause here (the metadata key is simply absent, not
	// malformed): the rendered message must still name the factor and the
	// reason, without an errant "<nil>" trailer from a nil Err.
	if got := convErr.Error(); !strings.Contains(got, "mtls") || !strings.Contains(got, "cert_spki_thumbprint") {
		t.Errorf("FactorConversionError.Error() = %q, want it to name the factor and the missing field", got)
	}
	if convErr.Unwrap() != nil {
		t.Errorf("Unwrap() = %v, want nil: this failure carries no underlying cause", convErr.Unwrap())
	}
}

func TestEnrollmentToAuthFactor_FIDO2(t *testing.T) {
	credentialID := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	enrollment := &qrdbsdk.AuthFactorEnrollment{
		FactorName: "fido2",
		PublicKey:  []byte("cose-public-key"),
		Metadata: map[string]string{
			"credential_id": base64.RawURLEncoding.EncodeToString(credentialID),
			"rp_id":         "xkms.example.com",
		},
	}

	req, err := enrollmentToAuthFactor(3, qrdbsdk.FactorFIDO2, enrollment)
	if err != nil {
		t.Fatalf("enrollmentToAuthFactor: %v", err)
	}
	if req.Type != "fido2" {
		t.Errorf("Type: want fido2, got %s", req.Type)
	}
	if string(req.Credential) != string(credentialID) {
		t.Errorf("Credential: want raw credential ID %x, got %x", credentialID, req.Credential)
	}
	if len(req.SPKICredential) != 0 {
		t.Errorf("SPKICredential: want empty for fido2, got %x", req.SPKICredential)
	}
}

func TestEnrollmentToAuthFactor_FIDO2_MissingCredentialID(t *testing.T) {
	enrollment := &qrdbsdk.AuthFactorEnrollment{
		FactorName: "fido2",
		PublicKey:  []byte("cose-public-key"),
		Metadata:   map[string]string{},
	}

	_, err := enrollmentToAuthFactor(1, qrdbsdk.FactorFIDO2, enrollment)
	var convErr *FactorConversionError
	if !errors.As(err, &convErr) {
		t.Fatalf("expected *FactorConversionError, got %T: %v", err, err)
	}
}

func TestEnrollmentToAuthFactor_FIDO2_InvalidCredentialID(t *testing.T) {
	enrollment := &qrdbsdk.AuthFactorEnrollment{
		FactorName: "fido2",
		PublicKey:  []byte("cose-public-key"),
		Metadata:   map[string]string{"credential_id": "not base64url!"},
	}

	_, err := enrollmentToAuthFactor(1, qrdbsdk.FactorFIDO2, enrollment)
	var convErr *FactorConversionError
	if !errors.As(err, &convErr) {
		t.Fatalf("expected *FactorConversionError, got %T: %v", err, err)
	}
	// This failure DOES carry an underlying cause (the decoder's own error),
	// which must both unwrap and appear in the message -- an operator
	// debugging a bad enrollment needs the decoder's reason, not just
	// "decoding credential_id".
	if convErr.Unwrap() == nil {
		t.Fatal("Unwrap() = nil, want the underlying decode error")
	}
	if got := convErr.Error(); !strings.Contains(got, "fido2") || !strings.Contains(got, convErr.Unwrap().Error()) {
		t.Errorf("FactorConversionError.Error() = %q, want it to name the factor and the underlying cause %q",
			got, convErr.Unwrap().Error())
	}
}

func TestEnrollmentToAuthFactor_NilEnrollment(t *testing.T) {
	_, err := enrollmentToAuthFactor(1, qrdbsdk.FactorMTLS, nil)
	var convErr *FactorConversionError
	if !errors.As(err, &convErr) {
		t.Fatalf("expected *FactorConversionError, got %T: %v", err, err)
	}
}

func TestEnrollmentToAuthFactor_UnsupportedFactor(t *testing.T) {
	for _, factor := range []string{"pkcs11", "piv"} {
		enrollment := &qrdbsdk.AuthFactorEnrollment{FactorName: factor}
		_, err := enrollmentToAuthFactor(1, qrdbsdk.AdminFactor(factor), enrollment)
		var unsupportedErr *UnsupportedPersistFactorError
		if !errors.As(err, &unsupportedErr) {
			t.Fatalf("%s: expected *UnsupportedPersistFactorError, got %T: %v", factor, err, err)
		}
		if got := unsupportedErr.Error(); !strings.Contains(got, factor) {
			t.Errorf("UnsupportedPersistFactorError.Error() = %q, want it to name the unsupported factor %q", got, factor)
		}
	}
}

// =============================================================================
// nodeFactorPersister
// =============================================================================

// fakeUserAuthFactorClient is a minimal qrdbtransport.UserAuthFactorClient
// double that records every AddAuthFactor call and can be configured to fail
// on a chosen call index. The other methods are never exercised by
// nodeFactorPersister and panic if called, so an accidental new dependency on
// them fails loudly instead of silently returning a zero value.
type fakeUserAuthFactorClient struct {
	adds      []*qrdbtransport.AuthFactorAddRequest
	failOnAdd int // 1-indexed call to fail on; 0 means never fail
}

var _ qrdbtransport.UserAuthFactorClient = (*fakeUserAuthFactorClient)(nil)

func (f *fakeUserAuthFactorClient) AddAuthFactor(_ context.Context, req *qrdbtransport.AuthFactorAddRequest) (*qrdbtransport.AuthFactorAddResponse, error) {
	f.adds = append(f.adds, req)
	if f.failOnAdd != 0 && len(f.adds) == f.failOnAdd {
		return nil, errors.New("simulated store failure")
	}
	return &qrdbtransport.AuthFactorAddResponse{}, nil
}

func (f *fakeUserAuthFactorClient) ListAuthFactors(context.Context, *qrdbtransport.AuthFactorListRequest) (*qrdbtransport.AuthFactorListResponse, error) {
	panic("not implemented")
}
func (f *fakeUserAuthFactorClient) GetAuthFactor(context.Context, *qrdbtransport.AuthFactorGetRequest) (*qrdbtransport.AuthFactorGetResponse, error) {
	panic("not implemented")
}
func (f *fakeUserAuthFactorClient) RemoveAuthFactor(context.Context, *qrdbtransport.AuthFactorRemoveRequest) (*qrdbtransport.AuthFactorRemoveResponse, error) {
	panic("not implemented")
}

func (f *fakeUserAuthFactorClient) DeleteAuthFactor(context.Context, *qrdbtransport.AuthFactorDeleteRequest) (*qrdbtransport.AuthFactorDeleteResponse, error) {
	panic("not implemented")
}
func (f *fakeUserAuthFactorClient) RotateAuthFactor(context.Context, *qrdbtransport.AuthFactorRotateRequest) (*qrdbtransport.AuthFactorRotateResponse, error) {
	panic("not implemented")
}
func (f *fakeUserAuthFactorClient) RelabelAuthFactor(context.Context, *qrdbtransport.AuthFactorRelabelRequest) (*qrdbtransport.AuthFactorRelabelResponse, error) {
	panic("not implemented")
}
func (f *fakeUserAuthFactorClient) LoginAuthFactor(context.Context, *qrdbtransport.AuthFactorLoginRequest) (*qrdbtransport.AuthFactorLoginResponse, error) {
	panic("not implemented")
}

func TestNodeFactorPersister_PersistAdminFactor_Success(t *testing.T) {
	client := &fakeUserAuthFactorClient{}
	p := &nodeFactorPersister{client: client, userID: 9}

	enrollment := &qrdbsdk.AuthFactorEnrollment{
		FactorName: "mtls",
		Metadata:   map[string]string{"cert_spki_thumbprint": "thumb"},
	}
	if err := p.PersistAdminFactor(context.Background(), qrdbsdk.FactorMTLS, enrollment); err != nil {
		t.Fatalf("PersistAdminFactor: %v", err)
	}
	if len(client.adds) != 1 {
		t.Fatalf("expected 1 AddAuthFactor call, got %d", len(client.adds))
	}
	if client.adds[0].UserID != 9 {
		t.Errorf("UserID: want 9, got %d", client.adds[0].UserID)
	}
}

// TestNodeFactorPersister_FailsClosed_EarlierFactorsStayPersisted verifies
// the contract qrdbsdk.EnrollAdminFactors depends on: PersistAdminFactor is
// called once per factor as it enrolls, so a failure on a LATER factor must
// not undo or block the write already made for an EARLIER one, and the
// failure itself must be a typed error a caller can classify with errors.As.
func TestNodeFactorPersister_FailsClosed_EarlierFactorsStayPersisted(t *testing.T) {
	client := &fakeUserAuthFactorClient{failOnAdd: 2}
	p := &nodeFactorPersister{client: client, userID: 1}
	ctx := context.Background()

	mtls := &qrdbsdk.AuthFactorEnrollment{FactorName: "mtls", Metadata: map[string]string{"cert_spki_thumbprint": "thumb-a"}}
	if err := p.PersistAdminFactor(ctx, qrdbsdk.FactorMTLS, mtls); err != nil {
		t.Fatalf("first PersistAdminFactor: %v", err)
	}

	fido2 := &qrdbsdk.AuthFactorEnrollment{FactorName: "fido2", Metadata: map[string]string{"credential_id": base64.RawURLEncoding.EncodeToString([]byte("cred"))}}
	err := p.PersistAdminFactor(ctx, qrdbsdk.FactorFIDO2, fido2)
	if err == nil {
		t.Fatal("expected the second PersistAdminFactor to fail")
	}
	var wrapped *WrappedDetailError
	if !errors.As(err, &wrapped) || !errors.Is(err, ErrFactorPersistFailed) {
		t.Fatalf("expected a WrappedDetailError wrapping ErrFactorPersistFailed, got %T: %v", err, err)
	}
	if wrapped.Detail != "fido2" {
		t.Errorf("Detail: want fido2, got %q", wrapped.Detail)
	}

	// The first (successful) call must still be recorded: a later failure
	// does not roll it back.
	if len(client.adds) != 2 {
		t.Fatalf("expected 2 AddAuthFactor calls (one persisted, one attempted), got %d", len(client.adds))
	}
	if client.adds[0].Type != "mtls" {
		t.Errorf("first persisted factor: want mtls, got %s", client.adds[0].Type)
	}
}

func TestNodeFactorPersister_ConversionFailure_NeverReachesStore(t *testing.T) {
	client := &fakeUserAuthFactorClient{}
	p := &nodeFactorPersister{client: client, userID: 1}

	// mtls enrollment missing the thumbprint metadata fails conversion
	// before any store call is attempted.
	err := p.PersistAdminFactor(context.Background(), qrdbsdk.FactorMTLS, &qrdbsdk.AuthFactorEnrollment{FactorName: "mtls"})
	var convErr *FactorConversionError
	if !errors.As(err, &convErr) {
		t.Fatalf("expected *FactorConversionError, got %T: %v", err, err)
	}
	if len(client.adds) != 0 {
		t.Errorf("expected no AddAuthFactor call on conversion failure, got %d", len(client.adds))
	}
}

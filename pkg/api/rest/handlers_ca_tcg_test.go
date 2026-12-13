// Copyright (c) 2025 Jeremy Hahn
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

package rest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	transport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
)

// mockTCGCAServicer implements both caServicer and tcgCAServicer for testing.
type mockTCGCAServicer struct {
	mockCAServicer
	issueEKResp *transport.IssueEKCertificateResponse
	issueEKErr  error
	issueAKResp *transport.IssueAKCertificateResponse
	issueAKErr  error

	challengeAKResp *transport.ChallengeAKCertificateResponse
	challengeAKErr  error
	signTCGResp     *transport.SignTCGCSRResponse
	signTCGErr      error
	enrollResp      *transport.EnrollDeviceResponse
	enrollErr       error
	issueLAKResp    *transport.IssueLAKCertificateResponse
	issueLAKErr     error
}

func (m *mockTCGCAServicer) IssueEKCertificate(_ context.Context, _ *transport.IssueEKCertificateRequest) (*transport.IssueEKCertificateResponse, error) {
	return m.issueEKResp, m.issueEKErr
}

func (m *mockTCGCAServicer) ChallengeAKCertificate(_ context.Context, _ *transport.ChallengeAKCertificateRequest) (*transport.ChallengeAKCertificateResponse, error) {
	return m.challengeAKResp, m.challengeAKErr
}

func (m *mockTCGCAServicer) IssueAKCertificate(_ context.Context, _ *transport.IssueAKCertificateRequest) (*transport.IssueAKCertificateResponse, error) {
	return m.issueAKResp, m.issueAKErr
}

func (m *mockTCGCAServicer) SignTCGCSR(_ context.Context, _ *transport.SignTCGCSRRequest) (*transport.SignTCGCSRResponse, error) {
	return m.signTCGResp, m.signTCGErr
}

func (m *mockTCGCAServicer) EnrollDevice(_ context.Context, _ *transport.EnrollDeviceRequest) (*transport.EnrollDeviceResponse, error) {
	return m.enrollResp, m.enrollErr
}

func (m *mockTCGCAServicer) IssueLAKCertificate(_ context.Context, _ *transport.IssueLAKCertificateRequest) (*transport.IssueLAKCertificateResponse, error) {
	return m.issueLAKResp, m.issueLAKErr
}

func newTestTCGCAHandlers(mock *mockTCGCAServicer) *CAHandlers {
	return NewCAHandlers(mock, slog.Default())
}

// --- tcgCAError ---

func TestTCGCAError_Error(t *testing.T) {
	err := &tcgCAError{msg: "test error"}
	assert.Equal(t, "test error", err.Error())
}

// --- HandleIssueEKCertificate ---

func TestHandleIssueEKCertificate_Success(t *testing.T) {
	mock := &mockTCGCAServicer{
		issueEKResp: &transport.IssueEKCertificateResponse{
			CertificatePEM: []byte("ek-cert"),
			SerialNumber:   "100",
		},
	}
	h := newTestTCGCAHandlers(mock)

	body := `{"common_name":"device1","ek_public_key":"ZGF0YQ=="}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ek",
		strings.NewReader(body))
	w := httptest.NewRecorder()

	h.HandleIssueEKCertificate(w, req)

	assert.Equal(t, http.StatusCreated, w.Code)
}

func TestHandleIssueEKCertificate_NotSupported(t *testing.T) {
	h := NewCAHandlers(&mockCAServicer{}, slog.Default())

	body := `{"common_name":"device1","ek_public_key":"ZGF0YQ=="}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ek",
		strings.NewReader(body))
	w := httptest.NewRecorder()

	h.HandleIssueEKCertificate(w, req)

	assert.Equal(t, http.StatusNotImplemented, w.Code)
}

func TestHandleIssueEKCertificate_InvalidJSON(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ek",
		strings.NewReader(`{bad`))
	w := httptest.NewRecorder()

	h.HandleIssueEKCertificate(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleIssueEKCertificate_MissingCommonName(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ek",
		strings.NewReader(`{"common_name":"","ek_public_key":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleIssueEKCertificate(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleIssueEKCertificate_MissingEKPublicKey(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ek",
		strings.NewReader(`{"common_name":"device1"}`))
	w := httptest.NewRecorder()

	h.HandleIssueEKCertificate(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleIssueEKCertificate_Error(t *testing.T) {
	mock := &mockTCGCAServicer{
		issueEKErr: errors.New("ek failed"),
	}
	h := newTestTCGCAHandlers(mock)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ek",
		strings.NewReader(`{"common_name":"device1","ek_public_key":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleIssueEKCertificate(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// --- HandleChallengeAKCertificate ---

const akChallengeBody = `{"common_name":"device1","ak_public_area":"YXJlYQ==","ek_certificate":"ZWs="}`

func TestHandleChallengeAKCertificate_Success(t *testing.T) {
	mock := &mockTCGCAServicer{
		challengeAKResp: &transport.ChallengeAKCertificateResponse{
			ChallengeID:     "c-1",
			CredentialBlob:  []byte("blob"),
			EncryptedSecret: []byte("enc"),
		},
	}
	h := newTestTCGCAHandlers(mock)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ak/challenge", strings.NewReader(akChallengeBody))
	w := httptest.NewRecorder()
	h.HandleChallengeAKCertificate(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"challenge_id":"c-1"`)
}

func TestHandleChallengeAKCertificate_BadRequests(t *testing.T) {
	cases := map[string]string{
		"invalid json":      `{`,
		"no common name":    `{"ak_public_area":"YXJlYQ==","ek_certificate":"ZWs="}`,
		"no ak public area": `{"common_name":"d1","ek_certificate":"ZWs="}`,
		// A bare software public key is no residency evidence.
		"software key only": `{"common_name":"d1","public_key":"ZGF0YQ=="}`,
		"no ek certificate": `{"common_name":"d1","ak_public_area":"YXJlYQ=="}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			h := newTestTCGCAHandlers(&mockTCGCAServicer{})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ak/challenge", strings.NewReader(body))
			w := httptest.NewRecorder()
			h.HandleChallengeAKCertificate(w, req)
			assert.Equal(t, http.StatusBadRequest, w.Code)
		})
	}
}

func TestHandleChallengeAKCertificate_NotSupported(t *testing.T) {
	h := NewCAHandlers(&mockCAServicer{}, slog.Default())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ak/challenge", strings.NewReader(akChallengeBody))
	w := httptest.NewRecorder()
	h.HandleChallengeAKCertificate(w, req)
	assert.Equal(t, http.StatusNotImplemented, w.Code)
}

func TestHandleChallengeAKCertificate_CARefusals(t *testing.T) {
	cases := map[error]int{
		ca.ErrTCGAKInvalidPublicArea: http.StatusBadRequest,
		ca.ErrTCGEKCertUntrusted:     http.StatusForbidden,
		ca.ErrTCGAKChallengeLimit:    http.StatusTooManyRequests,
	}
	for caErr, want := range cases {
		t.Run(caErr.Error(), func(t *testing.T) {
			h := newTestTCGCAHandlers(&mockTCGCAServicer{challengeAKErr: fmt.Errorf("challenge: %w", caErr)})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ak/challenge", strings.NewReader(akChallengeBody))
			w := httptest.NewRecorder()
			h.HandleChallengeAKCertificate(w, req)
			assert.Equal(t, want, w.Code)
		})
	}
}

// --- HandleIssueAKCertificate ---

const akIssueBody = `{"challenge_id":"c-1","activated_secret":"c2VjcmV0"}`

func TestHandleIssueAKCertificate_Success(t *testing.T) {
	mock := &mockTCGCAServicer{
		issueAKResp: &transport.IssueAKCertificateResponse{
			CertificatePEM: []byte("ak-cert"),
			SerialNumber:   "200",
		},
	}
	h := newTestTCGCAHandlers(mock)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ak", strings.NewReader(akIssueBody))
	w := httptest.NewRecorder()
	h.HandleIssueAKCertificate(w, req)

	assert.Equal(t, http.StatusCreated, w.Code)
}

func TestHandleIssueAKCertificate_NotSupported(t *testing.T) {
	h := NewCAHandlers(&mockCAServicer{}, slog.Default())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ak", strings.NewReader(akIssueBody))
	w := httptest.NewRecorder()
	h.HandleIssueAKCertificate(w, req)
	assert.Equal(t, http.StatusNotImplemented, w.Code)
}

func TestHandleIssueAKCertificate_BadRequests(t *testing.T) {
	cases := map[string]string{
		"invalid json": `{`,
		// The old one-shot body: a software key with no evidence.
		"software key only": `{"common_name":"device1","public_key":"ZGF0YQ=="}`,
		"no challenge id":   `{"activated_secret":"c2VjcmV0"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			mock := &mockTCGCAServicer{issueAKResp: &transport.IssueAKCertificateResponse{CertificatePEM: []byte("x")}}
			h := newTestTCGCAHandlers(mock)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ak", strings.NewReader(body))
			w := httptest.NewRecorder()
			h.HandleIssueAKCertificate(w, req)
			assert.Equal(t, http.StatusBadRequest, w.Code)
		})
	}
}

func TestHandleIssueAKCertificate_CARefusals(t *testing.T) {
	cases := map[error]int{
		ca.ErrTCGAKChallengeUnknown:    http.StatusForbidden,
		ca.ErrTCGAKChallengeExpired:    http.StatusForbidden,
		ca.ErrTCGAKActivationFailed:    http.StatusForbidden,
		ca.ErrTCGAKResidencyUnverified: http.StatusBadRequest,
	}
	for caErr, want := range cases {
		t.Run(caErr.Error(), func(t *testing.T) {
			h := newTestTCGCAHandlers(&mockTCGCAServicer{issueAKErr: fmt.Errorf("issue: %w", caErr)})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ak", strings.NewReader(akIssueBody))
			w := httptest.NewRecorder()
			h.HandleIssueAKCertificate(w, req)
			assert.Equal(t, want, w.Code)
		})
	}
}

func TestHandleIssueAKCertificate_Error(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{issueAKErr: errors.New("ak failed")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/ak", strings.NewReader(akIssueBody))
	w := httptest.NewRecorder()
	h.HandleIssueAKCertificate(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// akNotLeaderErr is a follower's refusal of the challenge store write as the
// servicer returns it: the not-leader cause under the CA's storage sentinel.
func akNotLeaderErr(op string) error {
	return &xkms.ErrCAOperation{Operation: op, Err: &errs.Joined{
		Lead:   ca.ErrStorageError,
		Detail: "store attestation key challenge",
		Cause:  &qrdbtransport.NotLeaderError{ShardID: 7, LeaderID: 3, LeaderAddress: "10.0.0.3:63001"},
	}}
}

// A follower redirects AK challenge creation and redemption to the leader
// with the 421 not-leader response, not a flattened CA refusal.
func TestHandleAKCertificate_NotLeaderRedirects(t *testing.T) {
	cases := []struct {
		name   string
		mock   *mockTCGCAServicer
		path   string
		body   string
		handle func(h *CAHandlers) http.HandlerFunc
	}{
		{"challenge", &mockTCGCAServicer{challengeAKErr: akNotLeaderErr("challenge ak certificate")}, "/api/v1/ca/tcg/ak/challenge", akChallengeBody,
			func(h *CAHandlers) http.HandlerFunc { return h.HandleChallengeAKCertificate }},
		{"issue", &mockTCGCAServicer{issueAKErr: akNotLeaderErr("issue ak certificate")}, "/api/v1/ca/tcg/ak", akIssueBody,
			func(h *CAHandlers) http.HandlerFunc { return h.HandleIssueAKCertificate }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestTCGCAHandlers(tc.mock)
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			w := httptest.NewRecorder()
			tc.handle(h)(w, req)
			assert.Equal(t, http.StatusMisdirectedRequest, w.Code)
			assert.Equal(t, "7", w.Header().Get("X-XKMS-Shard-ID"))
			assert.Equal(t, "10.0.0.3:63001", w.Header().Get("X-XKMS-Leader-Address"))
		})
	}
}

// --- HandleSignTCGCSR ---

func TestHandleSignTCGCSR_Success(t *testing.T) {
	mock := &mockTCGCAServicer{
		signTCGResp: &transport.SignTCGCSRResponse{},
	}
	h := newTestTCGCAHandlers(mock)

	body := `{"common_name":"device1","tcg_csr":"ZGF0YQ=="}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/sign-csr",
		strings.NewReader(body))
	w := httptest.NewRecorder()

	h.HandleSignTCGCSR(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
}

func TestHandleSignTCGCSR_NotSupported(t *testing.T) {
	h := NewCAHandlers(&mockCAServicer{}, slog.Default())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/sign-csr",
		strings.NewReader(`{"common_name":"d1","tcg_csr":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleSignTCGCSR(w, req)

	assert.Equal(t, http.StatusNotImplemented, w.Code)
}

func TestHandleSignTCGCSR_InvalidJSON(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/sign-csr",
		strings.NewReader(`{bad`))
	w := httptest.NewRecorder()

	h.HandleSignTCGCSR(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleSignTCGCSR_MissingCommonName(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/sign-csr",
		strings.NewReader(`{"common_name":"","tcg_csr":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleSignTCGCSR(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleSignTCGCSR_MissingTCGCSR(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/sign-csr",
		strings.NewReader(`{"common_name":"device1"}`))
	w := httptest.NewRecorder()

	h.HandleSignTCGCSR(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleSignTCGCSR_Error(t *testing.T) {
	mock := &mockTCGCAServicer{
		signTCGErr: errors.New("sign failed"),
	}
	h := newTestTCGCAHandlers(mock)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/sign-csr",
		strings.NewReader(`{"common_name":"d1","tcg_csr":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleSignTCGCSR(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// --- HandleEnrollDevice ---

func TestHandleEnrollDevice_Success(t *testing.T) {
	mock := &mockTCGCAServicer{
		enrollResp: &transport.EnrollDeviceResponse{},
	}
	h := newTestTCGCAHandlers(mock)

	body := `{"common_name":"device1","packed_csr":"ZGF0YQ=="}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/enroll",
		strings.NewReader(body))
	w := httptest.NewRecorder()

	h.HandleEnrollDevice(w, req)

	assert.Equal(t, http.StatusCreated, w.Code)
}

func TestHandleEnrollDevice_NotSupported(t *testing.T) {
	h := NewCAHandlers(&mockCAServicer{}, slog.Default())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/enroll",
		strings.NewReader(`{"common_name":"d1","packed_csr":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleEnrollDevice(w, req)

	assert.Equal(t, http.StatusNotImplemented, w.Code)
}

func TestHandleEnrollDevice_InvalidJSON(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/enroll",
		strings.NewReader(`{bad`))
	w := httptest.NewRecorder()

	h.HandleEnrollDevice(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleEnrollDevice_MissingCommonName(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/enroll",
		strings.NewReader(`{"common_name":"","packed_csr":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleEnrollDevice(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleEnrollDevice_MissingPackedCSR(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/enroll",
		strings.NewReader(`{"common_name":"device1"}`))
	w := httptest.NewRecorder()

	h.HandleEnrollDevice(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleEnrollDevice_Error(t *testing.T) {
	mock := &mockTCGCAServicer{
		enrollErr: errors.New("enroll failed"),
	}
	h := newTestTCGCAHandlers(mock)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/enroll",
		strings.NewReader(`{"common_name":"d1","packed_csr":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleEnrollDevice(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// --- HandleIssueLAKCertificate ---

const issueLAKValidBody = `{"tpm_manufacturer":"id:49465800","tpm_model":"NPCT6xx","tpm_firmware_version":"7.2.3.1","iak_certificate_der":"ZGF0YQ==","certify_info":"ZGF0YQ==","signature":"ZGF0YQ==","lak_public_area":"ZGF0YQ=="}`

func TestHandleIssueLAKCertificate_Success(t *testing.T) {
	mock := &mockTCGCAServicer{
		issueLAKResp: &transport.IssueLAKCertificateResponse{
			CertificatePEM: []byte("lak-cert"),
			SerialNumber:   "300",
		},
	}
	h := newTestTCGCAHandlers(mock)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/lak",
		strings.NewReader(issueLAKValidBody))
	w := httptest.NewRecorder()

	h.HandleIssueLAKCertificate(w, req)

	assert.Equal(t, http.StatusCreated, w.Code)
}

func TestHandleIssueLAKCertificate_NotSupported(t *testing.T) {
	h := NewCAHandlers(&mockCAServicer{}, slog.Default())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/lak",
		strings.NewReader(issueLAKValidBody))
	w := httptest.NewRecorder()

	h.HandleIssueLAKCertificate(w, req)

	assert.Equal(t, http.StatusNotImplemented, w.Code)
}

func TestHandleIssueLAKCertificate_InvalidJSON(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/lak",
		strings.NewReader(`{bad`))
	w := httptest.NewRecorder()

	h.HandleIssueLAKCertificate(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleIssueLAKCertificate_MissingTPMDeviceInfo(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/lak",
		strings.NewReader(`{"iak_certificate_der":"ZGF0YQ==","certify_info":"ZGF0YQ==","signature":"ZGF0YQ==","lak_public_area":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleIssueLAKCertificate(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleIssueLAKCertificate_MissingIAKCertificate(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/lak",
		strings.NewReader(`{"tpm_manufacturer":"id:49465800","tpm_model":"NPCT6xx","tpm_firmware_version":"7.2.3.1","certify_info":"ZGF0YQ==","signature":"ZGF0YQ==","lak_public_area":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleIssueLAKCertificate(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleIssueLAKCertificate_MissingCertifyInfo(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/lak",
		strings.NewReader(`{"tpm_manufacturer":"id:49465800","tpm_model":"NPCT6xx","tpm_firmware_version":"7.2.3.1","iak_certificate_der":"ZGF0YQ==","lak_public_area":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleIssueLAKCertificate(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleIssueLAKCertificate_MissingLAKPublicArea(t *testing.T) {
	h := newTestTCGCAHandlers(&mockTCGCAServicer{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/lak",
		strings.NewReader(`{"tpm_manufacturer":"id:49465800","tpm_model":"NPCT6xx","tpm_firmware_version":"7.2.3.1","iak_certificate_der":"ZGF0YQ==","certify_info":"ZGF0YQ==","signature":"ZGF0YQ=="}`))
	w := httptest.NewRecorder()

	h.HandleIssueLAKCertificate(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleIssueLAKCertificate_Error(t *testing.T) {
	mock := &mockTCGCAServicer{
		issueLAKErr: errors.New("lak failed"),
	}
	h := newTestTCGCAHandlers(mock)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/lak",
		strings.NewReader(issueLAKValidBody))
	w := httptest.NewRecorder()

	h.HandleIssueLAKCertificate(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

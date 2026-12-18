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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	transport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
)

// mockTCGCAServicer implements both caServicer and tcgCAServicer for testing.
type mockTCGCAServicer struct {
	mockCAServicer
	issueEKResp  *transport.IssueEKCertificateResponse
	issueEKErr   error
	issueAKResp  *transport.IssueAKCertificateResponse
	issueAKErr   error
	signTCGResp  *transport.SignTCGCSRResponse
	signTCGErr   error
	enrollResp   *transport.EnrollDeviceResponse
	enrollErr    error
	completeResp *transport.CompleteDeviceEnrollmentResponse
	completeErr  error
	issueLAKResp *transport.IssueLAKCertificateResponse
	issueLAKErr  error
}

func (m *mockTCGCAServicer) IssueEKCertificate(_ context.Context, _ *transport.IssueEKCertificateRequest) (*transport.IssueEKCertificateResponse, error) {
	return m.issueEKResp, m.issueEKErr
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

func (m *mockTCGCAServicer) CompleteDeviceEnrollment(_ context.Context, _ *transport.CompleteDeviceEnrollmentRequest) (*transport.CompleteDeviceEnrollmentResponse, error) {
	return m.completeResp, m.completeErr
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

// --- HandleIssueAKCertificate ---
//
// Owner ruling 2026 (#3013) disabled the standalone AK certificate command:
// POST /api/v1/ca/tcg/ak is no longer registered. Each case below sends the
// request the handler used to serve through the real router and asserts the
// route answers as an absent route does, whatever the CA and body.

// assertAKRouteAbsent serves POST /api/v1/ca/tcg/ak with body against a
// server over ca, and asserts the status equals the one an unregistered
// sibling path receives, a 404 or 405.
func assertAKRouteAbsent(t *testing.T, ca any, body string) {
	t.Helper()
	const tenantID = "tenant-a"
	rbac := &routeAuthzRecordingClient{allowResource: "certs", allowAction: "issue"}
	server := newGatedRouteServer(t, rbac, tenantScopedAuthenticator{tenantID: tenantID}, ca, tenantID)

	serve := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		w := httptest.NewRecorder()
		server.server.Handler.ServeHTTP(w, req)
		return w
	}

	absent := serve("/api/v1/ca/tcg/no-such-verb")
	got := serve("/api/v1/ca/tcg/ak")
	assert.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, got.Code)
	assert.Equal(t, absent.Code, got.Code)
	assert.NotContains(t, got.Body.String(), "ak-cert")
}

func TestHandleIssueAKCertificate_Success(t *testing.T) {
	mock := &mockTCGCAServicer{
		issueAKResp: &transport.IssueAKCertificateResponse{
			CertificatePEM: []byte("ak-cert"),
			SerialNumber:   "200",
		},
	}
	assertAKRouteAbsent(t, mock, `{"common_name":"device1","public_key":"ZGF0YQ=="}`)
}

func TestHandleIssueAKCertificate_NotSupported(t *testing.T) {
	assertAKRouteAbsent(t, &mockCAServicer{}, `{"common_name":"d1","public_key":"ZGF0YQ=="}`)
}

func TestHandleIssueAKCertificate_InvalidJSON(t *testing.T) {
	assertAKRouteAbsent(t, &mockTCGCAServicer{}, `{bad`)
}

func TestHandleIssueAKCertificate_MissingCommonName(t *testing.T) {
	assertAKRouteAbsent(t, &mockTCGCAServicer{}, `{"common_name":"","public_key":"ZGF0YQ=="}`)
}

func TestHandleIssueAKCertificate_MissingPublicKey(t *testing.T) {
	assertAKRouteAbsent(t, &mockTCGCAServicer{}, `{"common_name":"device1"}`)
}

func TestHandleIssueAKCertificate_Error(t *testing.T) {
	mock := &mockTCGCAServicer{
		issueAKErr: errors.New("ak failed"),
	}
	assertAKRouteAbsent(t, mock, `{"common_name":"d1","public_key":"ZGF0YQ=="}`)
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

// --- HandleCompleteDeviceEnrollment ---

const completeEnrollmentBody = `{"enrollment_id":"id-1","activated_secret":"c2VjcmV0"}`

func TestHandleCompleteDeviceEnrollment_Success(t *testing.T) {
	mock := &mockTCGCAServicer{
		completeResp: &transport.CompleteDeviceEnrollmentResponse{
			IAKCertDER:    []byte("iak"),
			IDevIDCertDER: []byte("idevid"),
		},
	}
	h := newTestTCGCAHandlers(mock)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/enroll/complete",
		strings.NewReader(completeEnrollmentBody))
	w := httptest.NewRecorder()

	h.HandleCompleteDeviceEnrollment(w, req)

	assert.Equal(t, http.StatusCreated, w.Code)
	assert.Contains(t, w.Body.String(), `"iak_cert_der"`)
	assert.Contains(t, w.Body.String(), `"idevid_cert_der"`)
}

func TestHandleCompleteDeviceEnrollment_NotSupported(t *testing.T) {
	h := NewCAHandlers(&mockCAServicer{}, slog.Default())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/enroll/complete",
		strings.NewReader(completeEnrollmentBody))
	w := httptest.NewRecorder()

	h.HandleCompleteDeviceEnrollment(w, req)

	assert.Equal(t, http.StatusNotImplemented, w.Code)
}

func TestHandleCompleteDeviceEnrollment_BadRequests(t *testing.T) {
	for name, body := range map[string]string{
		"invalid json":   `{bad`,
		"missing id":     `{"activated_secret":"c2VjcmV0"}`,
		"missing secret": `{"enrollment_id":"id-1"}`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newTestTCGCAHandlers(&mockTCGCAServicer{})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/enroll/complete",
				strings.NewReader(body))
			w := httptest.NewRecorder()

			h.HandleCompleteDeviceEnrollment(w, req)

			assert.Equal(t, http.StatusBadRequest, w.Code)
		})
	}
}

func TestHandleCompleteDeviceEnrollment_ErrorStatus(t *testing.T) {
	wrap := func(err error) error {
		return &xkms.ErrCAOperation{Operation: "complete device enrollment", Err: err}
	}
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"wrong secret": {wrap(ca.ErrTCGActivationSecretMismatch), http.StatusForbidden},
		"unknown id":   {wrap(ca.ErrTCGEnrollmentNotFound), http.StatusNotFound},
		"expired":      {wrap(ca.ErrTCGEnrollmentExpired), http.StatusNotFound},
		"store full":   {wrap(ca.ErrTCGEnrollmentLimit), http.StatusServiceUnavailable},
		"no caller":    {auth.ErrUnauthenticated, http.StatusUnauthorized},
		"other":        {errors.New("boom"), http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTestTCGCAHandlers(&mockTCGCAServicer{completeErr: tc.err})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/tcg/enroll/complete",
				strings.NewReader(completeEnrollmentBody))
			w := httptest.NewRecorder()

			h.HandleCompleteDeviceEnrollment(w, req)

			assert.Equal(t, tc.want, w.Code)
		})
	}
}

func TestMapCAError_ActivationRequiredIsForbidden(t *testing.T) {
	err := &xkms.ErrCAOperation{Operation: "sign TCG CSR", Err: ca.ErrTCGActivationRequired}
	assert.Equal(t, http.StatusForbidden, mapCAError(err))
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

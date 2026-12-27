//go:build codec_json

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

package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEventLogValidationHook_NonTCGEnrollmentSkips(t *testing.T) {
	policy := &EventLogPolicy{
		RequiredEvents: []string{"EV_SEPARATOR"},
	}

	hook := NewEventLogValidationHook(policy)

	// Test with non-TCG enrollment (should skip)
	ctx := &PreIssuanceHookContext{
		IsTCGCSR: false,
		TCGData:  nil,
	}

	err := hook(ctx)
	assert.NoError(t, err)
}

func TestEventLogValidationHook_EmptyEventLogNoRequirements(t *testing.T) {
	policy := &EventLogPolicy{
		RequiredEvents: []string{}, // No required events
	}

	hook := NewEventLogValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			EventLog: nil, // Empty event log
		},
	}

	err := hook(ctx)
	assert.NoError(t, err)
}

func TestEventLogValidationHook_RequiredEventsWithEmptyLogError(t *testing.T) {
	policy := &EventLogPolicy{
		RequiredEvents: []string{"EV_SEPARATOR"},
	}

	hook := NewEventLogValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			EventLog: nil, // Empty event log
		},
	}

	err := hook(ctx)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "event log required but not provided")
}

func TestEventLogValidationHook_MaxEventCountZeroAllowsAny(t *testing.T) {
	policy := &EventLogPolicy{
		MaxEventCount: 2,
	}

	hook := NewEventLogValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			EventLog: []byte{}, // Empty but valid
		},
	}

	err := hook(ctx)
	assert.NoError(t, err) // Empty log has 0 events, which is <= 2
}

func TestOrderFinalizeHandler_CASignCSRError(t *testing.T) {
	service, mockCA, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	mockCA.shouldFailSignCSR = true

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)

	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "example.com",
		},
		DNSNames: []string{"example.com"},
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, csrKey)
	require.NoError(t, err)

	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestIntToStr_AllCases(t *testing.T) {
	tests := []struct {
		input int
		want  string
	}{
		{0, "0"},
		{1, "1"},
		{-1, "-1"},
		{123, "123"},
		{-456, "-456"},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("input_%d", tt.input), func(t *testing.T) {
			got := intToStr(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestUint32ToHex_AllCases(t *testing.T) {
	tests := []struct {
		input uint32
		want  string
	}{
		{0, "00000000"},
		{1, "00000001"},
		{255, "000000FF"},
		{0xDEADBEEF, "DEADBEEF"},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("input_%d", tt.input), func(t *testing.T) {
			got := uint32ToHex(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBytesToHex_AllCases(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  string
	}{
		{"empty", []byte{}, ""},
		{"single byte", []byte{0xab}, "ab"},
		{"multiple bytes", []byte{0xde, 0xad, 0xbe, 0xef}, "deadbeef"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := bytesToHex(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBytesToBigInt_AllCases(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  int64
	}{
		{"zero", []byte{0}, 0},
		{"one", []byte{1}, 1},
		{"256", []byte{1, 0}, 256},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := bytesToBigInt(tt.input)
			assert.Equal(t, tt.want, got.Int64())
		})
	}
}

func TestPCRMismatchError_ErrorWithCustomMessage(t *testing.T) {
	err := &PCRMismatchError{
		PCRIndex:      5,
		ExpectedValue: []byte{0x01},
		ActualValue:   []byte{0x02},
		Message:       "custom message",
	}

	assert.Equal(t, "custom message", err.Error())
}

func TestPCRMismatchError_ErrorWithDefaultMessage(t *testing.T) {
	err := &PCRMismatchError{
		PCRIndex:      5,
		ExpectedValue: []byte{0x01},
		ActualValue:   []byte{0x02},
	}

	errorMsg := err.Error()
	assert.Contains(t, errorMsg, "PCR[5]")
	assert.Contains(t, errorMsg, "mismatch")
}

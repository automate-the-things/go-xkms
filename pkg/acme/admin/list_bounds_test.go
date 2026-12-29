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

package admin

import (
	"context"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPageBounds(t *testing.T) {
	tests := []struct {
		page, perPage, total int
		start, end           int
	}{
		{1, 2, 5, 0, 2},
		{3, 2, 5, 4, 5},
		{4, 2, 5, 5, 5},
		{0, 2, 5, 0, 2},
		{1, 0, 5, 0, 0},
		{1, 2, 0, 0, 0},
		{math.MaxInt, 2, 5, 5, 5},
		{math.MaxInt, 100, 5, 5, 5},
		{math.MaxInt / 2, math.MaxInt / 2, 5, 5, 5},
		{2, math.MaxInt, 5, 5, 5},
		{1, math.MaxInt, 5, 0, 5},
	}
	for _, tt := range tests {
		start, end := pageBounds(tt.page, tt.perPage, tt.total)
		if start != tt.start || end != tt.end {
			t.Errorf("pageBounds(%d, %d, %d) = [%d, %d), want [%d, %d)",
				tt.page, tt.perPage, tt.total, start, end, tt.start, tt.end)
		}
	}
}

// A page number a client forwards unbounded must not overflow the list's
// offset into a negative slice bound (a panic) or a page of other items.
func TestAdminService_ListCertificates_UnboundedPage(t *testing.T) {
	ctx := context.Background()
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	certDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)
	for i := 1; i <= 5; i++ {
		require.NoError(t, certDAO.Save(ctx, createTestACMECertificate(t, uint64(i), "test.example.com", "valid")))
	}

	certs, pagination, err := service.ListCertificates(ctx, ListCertificatesRequest{Page: math.MaxInt, PerPage: 2})
	require.NoError(t, err)
	assert.Empty(t, certs)
	assert.Equal(t, 5, pagination.Total)
}

// The certificate list route reads the days-to-expiry bound the SDK's
// HTTP transports send as expires_days.
func TestHandlers_ListCertificates_ExpiresDays(t *testing.T) {
	var got ListCertificatesRequest
	service := &mockService{
		listCertificatesFunc: func(_ context.Context, req ListCertificatesRequest) ([]*CertificateInfo, *Pagination, error) {
			got = req
			return nil, &Pagination{Page: 1, PerPage: 20}, nil
		},
	}
	handlers := NewHandlers(service, slog.Default())

	w := httptest.NewRecorder()
	handlers.ListCertificates(w, httptest.NewRequest(http.MethodGet, "/admin/certificates?expires_days=30", nil))
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, 30, got.ExpiresDays)

	w = httptest.NewRecorder()
	handlers.ListCertificates(w, httptest.NewRequest(http.MethodGet, "/admin/certificates", nil))
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, 0, got.ExpiresDays)
}

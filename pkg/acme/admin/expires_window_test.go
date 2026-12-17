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
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The expires_days filter judges the signed leaf's NotAfter against the
// window (now, now+days], not the stored ExpiresAt (issuance plus 90 days
// for every certificate) in whole days (#3137).
func TestAdminService_ListCertificates_ExpiresDaysUsesLeafNotAfter(t *testing.T) {
	ctx := context.Background()
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	certDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)

	now := time.Now()
	day := 24 * time.Hour
	for i, c := range []struct {
		cn       string
		notAfter time.Time
	}{
		// A one-hour X.509-SVID: its record says 90 days.
		{"svid.example.com", now.Add(time.Hour)},
		{"inside.example.com", now.Add(30*day - time.Hour)},
		{"day-over.example.com", now.Add(30*day + 23*time.Hour)},
		{"expired.example.com", now.Add(-time.Hour)},
		{"later.example.com", now.Add(60 * day)},
	} {
		require.NoError(t, certDAO.Save(ctx, createTestACMECertificateNotAfter(t, uint64(i+1), c.cn, "valid", c.notAfter)))
	}

	certs, pagination, err := service.ListCertificates(ctx, ListCertificatesRequest{ExpiresDays: 30})
	require.NoError(t, err)

	var got []string
	for _, c := range certs {
		got = append(got, c.Subject)
	}
	sort.Strings(got)
	assert.Len(t, got, 2, "subjects: %v", got)
	assert.Equal(t, 2, pagination.Total)
	for _, s := range got {
		assert.Contains(t, []string{"svid.example.com", "inside.example.com"}, trimCN(s))
	}
}

// A record without a parseable leaf never matches the window (#3207).
func TestExpiresWithin_UnparseableLeafNeverMatches(t *testing.T) {
	now := time.Now()
	cert := createTestACMECertificate(t, 1, "nopem.example.com", "valid")
	cert.PEM = ""
	cert.ExpiresAt = now.Add(10 * 24 * time.Hour)
	assert.False(t, expiresWithin(cert, now, 30), "the list cannot render a record without a leaf")
}

// A record whose stored ExpiresAt is in the window but whose PEM does not
// parse is neither counted nor given a page slot: one such record does not
// produce an empty page with total 1 (#3207).
func TestAdminService_ListCertificates_ExpiresDaysExcludesUnrenderable(t *testing.T) {
	ctx := context.Background()
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	certDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)

	bad := createTestACMECertificate(t, 1, "nopem.example.com", "valid")
	bad.PEM = "not a pem"
	bad.ExpiresAt = time.Now().Add(10 * 24 * time.Hour)
	require.NoError(t, certDAO.Save(ctx, bad))

	certs, pagination, err := service.ListCertificates(ctx, ListCertificatesRequest{ExpiresDays: 30})
	require.NoError(t, err)
	assert.Empty(t, certs)
	assert.Equal(t, 0, pagination.Total)
}

// A day count whose window overflows time.Duration (106752 days and more)
// does not wrap into the past: a certificate expiring tomorrow stays listed
// (#3207).
func TestAdminService_ListCertificates_ExpiresDaysOverflow(t *testing.T) {
	ctx := context.Background()
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	certDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)

	now := time.Now()
	require.NoError(t, certDAO.Save(ctx, createTestACMECertificateNotAfter(t, 1, "tomorrow.example.com", "valid", now.Add(24*time.Hour))))
	require.NoError(t, certDAO.Save(ctx, createTestACMECertificateNotAfter(t, 2, "expired.example.com", "valid", now.Add(-time.Hour))))

	assert.Equal(t, 106752, maxExpiresDays, "first overflowing day count")
	for _, days := range []int{maxExpiresDays - 1, maxExpiresDays, maxExpiresDays + 1, int(^uint(0) >> 1)} {
		certs, pagination, err := service.ListCertificates(ctx, ListCertificatesRequest{ExpiresDays: days})
		require.NoError(t, err, "days=%d", days)
		require.Len(t, certs, 1, "days=%d", days)
		assert.Equal(t, "tomorrow.example.com", trimCN(certs[0].Subject), "days=%d", days)
		assert.Equal(t, 1, pagination.Total, "days=%d", days)
	}
}

// trimCN returns the common name of a subject rendered as "CN=x" or "x".
func trimCN(subject string) string {
	const prefix = "CN="
	if len(subject) > len(prefix) && subject[:len(prefix)] == prefix {
		return subject[len(prefix):]
	}
	return subject
}

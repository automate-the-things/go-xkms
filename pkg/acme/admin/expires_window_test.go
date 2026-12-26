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
	"math"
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

// maxExpiresDays is the first day count whose window overflows
// time.Duration (106752 days).
const maxExpiresDays = int(math.MaxInt64/int64(24*time.Hour)) + 1

// A day count whose window overflows time.Duration (106752 days and more)
// does not wrap into the past: a certificate expiring tomorrow stays listed
// and an expired one stays out (#3207).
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

// A window longer than time.Duration can hold still ends: a certificate that
// expires after it is neither listed nor counted (#3207).
func TestAdminService_ListCertificates_ExpiresDaysBeyondDuration(t *testing.T) {
	ctx := context.Background()
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	certDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)

	now := time.Now()
	require.NoError(t, certDAO.Save(ctx, createTestACMECertificateNotAfter(t, 1, "tomorrow.example.com", "valid", now.Add(24*time.Hour))))
	require.NoError(t, certDAO.Save(ctx, createTestACMECertificateNotAfter(t, 2, "far.example.com", "valid", now.AddDate(400, 0, 0))))

	for _, c := range []struct {
		days int
		want []string
	}{
		{maxExpiresDays - 1, []string{"tomorrow.example.com"}},
		{maxExpiresDays, []string{"tomorrow.example.com"}},
		{200000, []string{"far.example.com", "tomorrow.example.com"}},
		{math.MaxInt, []string{"far.example.com", "tomorrow.example.com"}},
	} {
		certs, pagination, err := service.ListCertificates(ctx, ListCertificatesRequest{ExpiresDays: c.days})
		require.NoError(t, err, "days=%d", c.days)
		var got []string
		for _, cert := range certs {
			got = append(got, trimCN(cert.Subject))
		}
		sort.Strings(got)
		assert.Equal(t, c.want, got, "days=%d", c.days)
		assert.Equal(t, len(c.want), pagination.Total, "days=%d", c.days)
	}
}

// The window includes the instant exactly days whole days after now and
// nothing after it, on both sides of what time.Duration holds (#3207).
func TestExpiresWithin_WindowEnd(t *testing.T) {
	// A fraction of a second in now, so the end's nanoseconds borrow.
	now := time.Date(2026, 12, 24, 10, 20, 30, 999999999, time.UTC)
	for _, days := range []int{1, 30, maxExpiresDays - 1, maxExpiresDays, 200000} {
		end := now.AddDate(0, 0, days) // UTC: every day has 24 hours
		assert.True(t, expiresWithin(end.Add(-time.Nanosecond), now, days), "days=%d: just before the end", days)
		assert.True(t, expiresWithin(end, now, days), "days=%d: the end", days)
		assert.False(t, expiresWithin(end.Add(time.Nanosecond), now, days), "days=%d: just after the end", days)
		assert.False(t, expiresWithin(end.Add(time.Second), now, days), "days=%d: a second after the end", days)
		assert.False(t, expiresWithin(now, now, days), "days=%d: expires now", days)
		assert.False(t, expiresWithin(now.Add(-time.Nanosecond), now, days), "days=%d: expired", days)
	}

	// The last NotAfter X.509 can carry is inside the longest window.
	last := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	assert.True(t, expiresWithin(last, now, math.MaxInt))
	assert.False(t, expiresWithin(last, now, 200000))
}

// trimCN returns the common name of a subject rendered as "CN=x" or "x".
func trimCN(subject string) string {
	const prefix = "CN="
	if len(subject) > len(prefix) && subject[:len(prefix)] == prefix {
		return subject[len(prefix):]
	}
	return subject
}

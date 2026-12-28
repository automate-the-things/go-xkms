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

package workloadidentity

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

func TestLifetimeSeconds(t *testing.T) {
	for seconds, want := range map[int64]time.Duration{
		0: time.Hour, 1: time.Second, 86400: 24 * time.Hour,
	} {
		got, err := LifetimeSeconds(seconds)
		require.NoError(t, err, seconds)
		assert.Equal(t, want, got, seconds)
	}
	// 1<<55 seconds is 0 ns modulo 2^64: converted first, it would be the
	// default lifetime.
	for _, seconds := range []int64{-1, 86401, 1 << 55, math.MaxInt64, math.MinInt64} {
		_, err := LifetimeSeconds(seconds)
		require.ErrorIs(t, err, ErrSVIDLifetimeInvalid, seconds)
	}
}

func TestCheckCSR(t *testing.T) {
	id := spiffe.ID{TenantID: "tenant-a", Kind: spiffe.KindService, Name: "payments"}
	own, err := id.URI()
	require.NoError(t, err)
	other, err := url.Parse("spiffe://tenant-a/svc/other")
	require.NoError(t, err)

	for name, csr := range map[string]*x509.CertificateRequest{
		"no name": {},
		"its own names": {
			Subject: pkix.Name{CommonName: "payments", OrganizationalUnit: []string{"tenant-a"}},
			URIs:    []*url.URL{own},
		},
	} {
		assert.NoError(t, CheckCSR(csr, id), name)
	}
	for name, csr := range map[string]*x509.CertificateRequest{
		"DNS name":              {DNSNames: []string{"payments"}},
		"IP address":            {IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}},
		"email address":         {EmailAddresses: []string{"a@example.com"}},
		"another URI":           {URIs: []*url.URL{other}},
		"a second URI":          {URIs: []*url.URL{own, other}},
		"another common name":   {Subject: pkix.Name{CommonName: "other"}},
		"another tenant's unit": {Subject: pkix.Name{OrganizationalUnit: []string{"tenant-b"}}},
		"a second unit":         {Subject: pkix.Name{OrganizationalUnit: []string{"tenant-a", "tenant-b"}}},
	} {
		assert.ErrorIs(t, CheckCSR(csr, id), ErrSVIDCSRName, name)
	}
}

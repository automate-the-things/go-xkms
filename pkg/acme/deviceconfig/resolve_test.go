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

package deviceconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTenantOf(t *testing.T) {
	for _, tc := range []struct {
		name    string
		subject pkix.Name
		want    string
		err     error
	}{
		{name: "single OU", subject: pkix.Name{CommonName: "device-1", OrganizationalUnit: []string{"tenant-a"}}, want: "tenant-a"},
		{name: "no OU", subject: pkix.Name{CommonName: "device-1"}, err: ErrTenantRequired},
		{name: "two OUs", subject: pkix.Name{OrganizationalUnit: []string{"tenant-a", "tenant-b"}}, err: ErrTenantAmbiguous},
		{name: "empty OU", subject: pkix.Name{OrganizationalUnit: []string{""}}, err: ErrTenantRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TenantOf(tc.subject)
			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// newEKCertificate returns a self-signed certificate over a fresh P-256 key,
// standing in for the EK certificate an enroll-01 activation carries.
func newEKCertificate(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test EK"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestStore_ResolveEnrollment(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	ekCert := newEKCertificate(t)
	digestCert := newEKCertificate(t)
	otherCert := newEKCertificate(t)
	mac := mustMAC(t, "aa:bb:cc:dd:ee:ff")
	subject := pkix.Name{CommonName: "device-1", OrganizationalUnit: []string{"tenant-a"}}

	byKey := &DeviceConfiguration{TenantID: "tenant-a", MAC: mac.String(), EKPublicKey: pkixDER(t, ekCert.PublicKey), Template: []byte("a")}
	byDigest := &DeviceConfiguration{TenantID: "tenant-a", MAC: mac.String(), EKDigest: pkixDigest(t, digestCert.PublicKey), Template: []byte("b")}
	require.NoError(t, s.Put(ctx, byKey))
	require.NoError(t, s.Put(ctx, byDigest))

	got, err := s.ResolveEnrollment(ctx, subject, ekCert, mac)
	require.NoError(t, err)
	assert.Equal(t, []byte("a"), got.Template)

	got, err = s.ResolveEnrollment(ctx, subject, digestCert, mac)
	require.NoError(t, err, "digest form")
	assert.Equal(t, []byte("b"), got.Template)

	_, err = s.ResolveEnrollment(ctx, subject, ekCert, mustMAC(t, "aa:bb:cc:dd:ee:00"))
	assert.ErrorIs(t, err, ErrNoConfiguration, "different MAC")
	_, err = s.ResolveEnrollment(ctx, subject, otherCert, mac)
	assert.ErrorIs(t, err, ErrNoConfiguration, "different EK certificate")
	_, err = s.ResolveEnrollment(ctx, pkix.Name{OrganizationalUnit: []string{"tenant-b"}}, ekCert, mac)
	assert.ErrorIs(t, err, ErrNoConfiguration, "other tenant")

	_, err = s.ResolveEnrollment(ctx, subject, nil, mac)
	assert.ErrorIs(t, err, ErrEKRequired, "nil certificate")
	_, err = s.ResolveEnrollment(ctx, pkix.Name{CommonName: "device-1"}, ekCert, mac)
	assert.ErrorIs(t, err, ErrTenantRequired, "no OU")
	_, err = s.ResolveEnrollment(ctx, pkix.Name{OrganizationalUnit: []string{"tenant-a", "tenant-b"}}, ekCert, mac)
	assert.ErrorIs(t, err, ErrTenantAmbiguous, "two OUs")
}

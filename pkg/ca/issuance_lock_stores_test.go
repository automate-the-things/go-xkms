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

package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// deleteWindowCertStore runs onDelete inside the first DeleteCertificate of
// name, before the delete runs: the revocation cleanup has found the revoked
// certificate stored under name and is about to remove it.
type deleteWindowCertStore struct {
	certstore.CertStore
	name     string
	fired    atomic.Bool
	onDelete func()

	// reached is closed when a certificate is stored under name once the
	// window has opened: the reissuance has reached the store boundary.
	reached     chan struct{}
	reachedOnce sync.Once
}

func (c *deleteWindowCertStore) StoreCertificate(cert *x509.Certificate) error {
	if certstore.CertificateKey(cert) == c.name && c.fired.Load() {
		c.reachedOnce.Do(func() { close(c.reached) })
	}
	return c.CertStore.StoreCertificate(cert)
}

func (c *deleteWindowCertStore) DeleteCertificate(cn string) error {
	if cn == c.name && c.fired.CompareAndSwap(false, true) {
		c.onDelete()
	}
	return c.CertStore.DeleteCertificate(cn)
}

// DeleteCertificateIfMatch is the conditional delete the revocation cleanup
// uses: the window opens before it, as for DeleteCertificate.
func (c *deleteWindowCertStore) DeleteCertificateIfMatch(cert *x509.Certificate) (bool, error) {
	if cert.Subject.CommonName == c.name && c.fired.CompareAndSwap(false, true) {
		c.onDelete()
	}
	return c.CertStore.(conditionalCertDeleter).DeleteCertificateIfMatch(cert)
}

// requireReissueSurvivesCleanup revokes first, stored under cn, with cleanup
// on, and runs reissue -- which stores a new certificate under cn -- inside
// the window between the cleanup's check of the stored certificate and its
// delete. The reissuance is watched at the store boundary: a store that
// takes cn's issuance lock cannot reach StoreCertificate while the cleanup
// holds it, and the test fails if it does within the window. Once the
// cleanup is done the reissuance stores, and its certificate is the one
// left stored.
func requireReissueSurvivesCleanup(t *testing.T, ca *CA, cn string, first *x509.Certificate, reissue func() (*x509.Certificate, error)) {
	t.Helper()
	ctx := context.Background()

	stored, err := ca.certStore.GetCertificate(cn)
	require.NoError(t, err)
	require.Zero(t, stored.SerialNumber.Cmp(first.SerialNumber), "the first certificate must be the one stored under %q", cn)

	var (
		wg       sync.WaitGroup
		again    *x509.Certificate
		issueErr error
		unlocked atomic.Bool
	)
	window := &deleteWindowCertStore{CertStore: ca.certStore, name: cn, reached: make(chan struct{})}
	window.onDelete = func() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			again, issueErr = reissue()
		}()
		// The cleanup holds cn's lock here: a reissuance that reaches the
		// store before the window closes is not serialized with it.
		select {
		case <-window.reached:
			unlocked.Store(true)
		case <-time.After(500 * time.Millisecond):
		}
	}
	ca.certStore = window

	require.NoError(t, ca.RevokeCert(ctx, first, RevokeOptions{DeleteKeys: true}))
	wg.Wait()
	require.True(t, window.fired.Load(), "the cleanup must reach its delete of %q", cn)
	require.False(t, unlocked.Load(), "the reissuance stored under %q while the cleanup held its lock", cn)
	require.NoError(t, issueErr)
	require.NotNil(t, again)
	require.Equal(t, cn, again.Subject.CommonName)
	select {
	case <-window.reached:
	default:
		t.Fatalf("the reissuance never stored under %q", cn)
	}

	stored, err = ca.certStore.GetCertificate(cn)
	require.NoError(t, err, "the certificate stored during the cleanup must survive it")
	assert.Zero(t, stored.SerialNumber.Cmp(again.SerialNumber), "the cleanup must not delete the reissued certificate")
}

// TestIssuanceLock_StoresSerializeWithRevocationCleanup: the TCG, EK and
// subordinate stores and SignCSR each take the per-name issuance lock of the
// name they store under, so a revocation cleanup of that name never deletes
// the certificate they store (#3323).
func TestIssuanceLock_StoresSerializeWithRevocationCleanup(t *testing.T) {
	ctx := context.Background()

	ekRequest := func(cn string) *CertificateRequest {
		return withTestEKTPM(&CertificateRequest{TenantID: testTenant, Subject: Subject{CommonName: cn}, Valid: 1})
	}
	newEK := func(t *testing.T) *ecdsa.PublicKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return &k.PublicKey
	}

	t.Run("EK issuance", func(t *testing.T) {
		ca := setupTestCAWithEndorsement(t)
		const cn = "ek-lock.example"
		first, err := ca.IssueEKCertificate(ctx, ekRequest(cn), newEK(t))
		require.NoError(t, err)
		ek := newEK(t)
		requireReissueSurvivesCleanup(t, ca, cn, first, func() (*x509.Certificate, error) {
			return ca.IssueEKCertificate(ctx, ekRequest(cn), ek)
		})
	})

	t.Run("EK import", func(t *testing.T) {
		ca := setupTestCAWithEndorsement(t)
		other := setupTestCAWithEndorsement(t)
		const cn = "ek-import-lock.example"
		first, err := ca.IssueEKCertificate(ctx, ekRequest(cn), newEK(t))
		require.NoError(t, err)
		manufacturer, err := other.IssueEKCertificate(ctx, ekRequest(cn), newEK(t))
		require.NoError(t, err)
		requireReissueSurvivesCleanup(t, ca, cn, first, func() (*x509.Certificate, error) {
			return manufacturer, ca.ImportEndorsementKeyCertificate(manufacturer)
		})
	})

	t.Run("TCG IDevID", func(t *testing.T) {
		ca := setupTestCA(t)
		device, request, _, idevidDER := enrollSoftwareDevice(t, ca, softwareCSRModel, softwareCSRSerial)
		first := parseDER(t, idevidDER)
		requireReissueSurvivesCleanup(t, ca, request.Subject.CommonName, first, func() (*x509.Certificate, error) {
			_, der, err := ca.SignTCGCSRIDevID(ctx, device.csr, request)
			if err != nil {
				return nil, err
			}
			return x509.ParseCertificate(der)
		})
	})

	t.Run("subordinate CA", func(t *testing.T) {
		ca := setupTestCA(t)
		const cn = "Subordinate Lock Intermediate"
		subordinate := func() (*x509.Certificate, error) {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, err
			}
			return ca.IssueSubordinateCA(ctx, &SubordinateCARequest{
				Subject:   pkix.Name{CommonName: cn},
				PublicKey: k.Public(),
				NameConstraints: &NameConstraints{
					Critical:            true,
					PermittedDNSDomains: []string{"lock.example"},
				},
				Validity: 24 * time.Hour,
			})
		}
		first, err := subordinate()
		require.NoError(t, err)
		requireReissueSurvivesCleanup(t, ca, cn, first, subordinate)
	})

	// SignCSR stores under the subject the caller's override names, not the
	// CSR's own common name: two CSRs naming other subjects still issue under
	// one name, and that is the name the lock must cover.
	t.Run("SignCSR issued name", func(t *testing.T) {
		ca := setupTestCA(t)
		const cn = "signcsr-lock.example"
		sign := func(csrPEM []byte) (*x509.Certificate, error) {
			return ca.SignCSR(ctx, csrPEM, &SignOptions{
				TenantID: testTenant,
				Subject:  &Subject{CommonName: cn},
			})
		}
		first, err := sign(generateTestCSRPEM(t, "csr-first.example"))
		second := generateTestCSRPEM(t, "csr-second.example")
		require.NoError(t, err)
		require.Equal(t, cn, first.Subject.CommonName)
		requireReissueSurvivesCleanup(t, ca, cn, first, func() (*x509.Certificate, error) {
			return sign(second)
		})
	})
}

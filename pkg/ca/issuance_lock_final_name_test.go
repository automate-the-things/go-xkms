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
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// subjectRewritingProfile is a profile that replaces the certificate's
// common name with cn.
type subjectRewritingProfile struct {
	ProfileProvider
	cn string
}

func (p *subjectRewritingProfile) Apply(template *x509.Certificate, request *CertificateRequest) error {
	if err := p.ProfileProvider.Apply(template, request); err != nil {
		return err
	}
	template.Subject.CommonName = p.cn
	return nil
}

// TestIssuance_PublishesUnderTheFinalNameLock: a profile that rewrites the
// subject publishes the certificate under a name other than the one the
// request named. The issuance holds that final name's lock while it
// publishes, so a revocation cleanup of the final name waits for it.
// The issuance's key is named after the requested name, so the two share
// no key lock.
func TestIssuance_PublishesUnderTheFinalNameLock(t *testing.T) {
	ca := setupTestCA(t)
	const requested = "requested-name.example.com"
	const final = "rewritten-name.example.com"
	require.NoError(t, ca.profiles.Register("cn-rewrite", &subjectRewritingProfile{
		ProfileProvider: NewProfileBuilder("cn-rewrite").
			WithKeyUsage(x509.KeyUsageDigitalSignature).
			WithExtKeyUsage(x509.ExtKeyUsageServerAuth).
			WithDefaultValidity(365).
			Build(),
		cn: final,
	}))

	// An older certificate under the final name, no longer published, is
	// revoked while the new one is being published.
	older, _ := issueServerKeyedCert(t, ca, final)
	require.NoError(t, ca.certStore.DeleteCertificate(final))

	store := &cleanupCertStore{
		CertStore: ca.certStore,
		storing:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	ca.certStore = store
	store.pause.Store(true)

	issued := make(chan *x509.Certificate, 1)
	go func() {
		got, err := ca.IssueCertificateWithProfile(context.Background(), &CertificateRequest{
			TenantID:      testTenant,
			Subject:       Subject{CommonName: requested},
			Valid:         365,
			KeyAttributes: sharedKeyAttrs(requested),
		}, "cn-rewrite")
		if err != nil {
			t.Errorf("issue: %v", err)
			issued <- nil
			return
		}
		issued <- got.Certificate
	}()

	// The issuance has signed the certificate and waits to publish it.
	<-store.storing

	revoked := make(chan error, 1)
	go func() {
		revoked <- ca.RevokeCert(context.Background(), older, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true})
	}()
	select {
	case <-revoked:
		close(store.release)
		<-issued
		t.Fatal("the cleanup of the final name ran while the issuance was publishing under it")
	case <-time.After(300 * time.Millisecond):
	}
	close(store.release)

	cert := <-issued
	require.NotNil(t, cert)
	require.Equal(t, final, cert.Subject.CommonName, "the profile rewrote the name")
	require.NoError(t, <-revoked)
	stored, err := ca.certStore.GetCertificate(final)
	require.NoError(t, err, "the new certificate stays published")
	require.Zero(t, stored.SerialNumber.Cmp(cert.SerialNumber))
}

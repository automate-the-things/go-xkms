package ca

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Review findings of #3339 (go-xkms#3403, go-xkms#3405) on the offline root.

const offlineSubIssuingCN = "Offline Sub Issuing CA"

// A general issuer restricted to code signing is refused on import: the
// server and client certificates it would sign never verify (#3405).
func TestOfflineRoot3405_ImportRefusesNonTLSIssuerUsage(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)

	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	}))
	require.ErrorIs(t, err, ErrIssuedCARefused)
	assert.Contains(t, err.Error(), "extended key usage")

	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}))
	require.ErrorIs(t, err, ErrIssuedCARefused, "an issuer without client authentication cannot sign client certificates")
}

// A general issuer whose extended key usage holds both TLS usages is
// accepted, and the leaves it issues verify for both against the root.
func TestOfflineRoot3405_TLSRestrictedIssuerChainVerifies(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}))
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())

	issued, err := ca.IssueCertificate(ctx, &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: "tls.example"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"tls.example"}},
		Valid:    30,
	})
	require.NoError(t, err)
	leaf := issued.Certificate
	roots := x509.NewCertPool()
	roots.AddCert(f.root.cert)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(ca.intermediateCert)
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{usage}})
		require.NoError(t, err, "usage %v", usage)
	}
}

// A CA provisioned below an imported child is held to its configured path
// length like the child (#3405): an issuing CA limited to 0 with a CA
// configured below it is neither stored nor made ready.
func TestOfflineRoot3405_DescendantPathLengthChecked(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t)
	f.root = newEditedOfflineRoot(t, offlineRootCN, func(c *x509.Certificate) { c.MaxPathLen = 3 })
	f.config.Identity[0].CertificateFile = f.root.file
	f.config.Identity[0].MaxPathLength = 3
	f.config.Identity[1].MaxPathLength = 2
	issuing := f.config.Identity[2]
	require.Equal(t, offlineIssuingCN, issuing.Subject.CommonName)
	issuing.MaxPathLength, issuing.MaxPathLengthZero = 0, true
	sub := issuing
	sub.Subject.CommonName = offlineSubIssuingCN
	sub.ParentCA = offlineIssuingCN
	f.config.Identity[2] = issuing
	f.config.Identity = append(f.config.Identity, sub)
	f.config.SelectedCA = len(f.config.Identity) - 1

	ca, requests := f.initWaiting(t)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlinePolicyCN], func(c *x509.Certificate) {
		c.MaxPathLen, c.MaxPathLenZero = 2, false
	}))
	require.ErrorIs(t, err, ErrIssuedCARefused)
	assert.Contains(t, err.Error(), "shorter than")
	assert.False(t, ca.IsInitialized())
	_, err = f.stores.certs.GetCertificate(offlineIssuingCN)
	require.Error(t, err, "a descendant breaking its path length is never stored")
}

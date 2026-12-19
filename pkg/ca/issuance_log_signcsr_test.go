package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// issuanceLogExternalIssuer returns a self-signed CA certificate and its key,
// standing for an issuer whose signer a caller passes through SignOptions.
func issuanceLogExternalIssuer(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "External Tenant CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return key, cert
}

// A certificate signed with a caller-supplied signer has its entry written
// like any other.
func TestIssuanceLog_SignCSRExternalSignerLogged(t *testing.T) {
	log := &recordingIssuanceLog{}
	ca := newIssuanceLogTestCA(t, log)
	key, issuerCert := issuanceLogExternalIssuer(t)

	cert, err := ca.SignCSR(context.Background(), issuanceLogTestCSR(t), &SignOptions{
		TenantID:   testTenant,
		Signer:     key,
		IssuerCert: issuerCert,
	})
	require.NoError(t, err)
	require.NotNil(t, cert)

	require.Len(t, log.entries, 1)
	assert.True(t, log.loggedSerial(cert))
	assert.Equal(t, issuerCert.SubjectKeyId, log.entries[0].AuthorityKeyID,
		"the entry names the issuer that signed the certificate")
	assert.False(t, log.entries[0].Precertificate)
}

// A log that refuses the append refuses a caller-signed certificate too.
func TestIssuanceLog_SignCSRExternalSignerAppendFailure(t *testing.T) {
	cause := errors.New("log unavailable")
	ca := newIssuanceLogTestCA(t, &recordingIssuanceLog{err: cause})
	key, issuerCert := issuanceLogExternalIssuer(t)

	cert, err := ca.SignCSR(context.Background(), issuanceLogTestCSR(t), &SignOptions{
		TenantID:   testTenant,
		Signer:     key,
		IssuerCert: issuerCert,
	})
	require.ErrorIs(t, err, ErrIssuanceLogFailed)
	require.ErrorIs(t, err, cause)
	assert.Nil(t, cert)
}

// A precertificate is signed with the CA's key, so it has an entry of its
// own, marked as a precertificate, before it is returned.
func TestIssuanceLog_PrecertificateLogged(t *testing.T) {
	log := &recordingIssuanceLog{}
	ca := newIssuanceLogTestCA(t, log)

	precert, err := ca.SignCSR(context.Background(), issuanceLogTestCSR(t), &SignOptions{
		TenantID:       testTenant,
		Precertificate: true,
	})
	require.NoError(t, err)
	require.NotNil(t, precert)

	require.Len(t, log.entries, 1)
	entry := log.entries[0]
	assert.True(t, entry.Precertificate)
	assert.Equal(t, sha256.Sum256(precert.Raw), entry.CertificateSHA256)
	assert.Zero(t, entry.Serial.Cmp(precert.SerialNumber))
	assert.NotEmpty(t, entry.AuthorityKeyID)
	assert.Equal(t, precert.AuthorityKeyId, entry.AuthorityKeyID)
}

// A log that refuses the append refuses the precertificate: it is not
// returned, so it cannot be submitted to a CT log.
func TestIssuanceLog_PrecertificateAppendFailure(t *testing.T) {
	cause := errors.New("log unavailable")
	ca := newIssuanceLogTestCA(t, &recordingIssuanceLog{err: cause})

	precert, err := ca.SignCSR(context.Background(), issuanceLogTestCSR(t), &SignOptions{
		TenantID:       testTenant,
		Precertificate: true,
	})
	require.ErrorIs(t, err, ErrIssuanceLogFailed)
	require.ErrorIs(t, err, cause)
	assert.Nil(t, precert)
}

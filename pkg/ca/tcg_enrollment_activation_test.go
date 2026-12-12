package ca

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// activationTestSecret is the credential secret the fake TPM "encrypts" to
// the EK. Only a device holding the EK private key could recover it.
var activationTestSecret = []byte("0123456789abcdef0123456789abcdef")

// fakeActivationTPM stands in for the CA's TPM: it answers the one call
// enrollment makes, TPM2_MakeCredential against the device's EK, with fixed
// blobs and a known secret. Every other method panics through the nil
// embedded interface, so a test that reaches one fails loudly.
type fakeActivationTPM struct {
	tpm2.TrustedPlatformModule
	calls int
}

func (f *fakeActivationTPM) MakeCredentialWithExternalEK(_ *x509.Certificate, _ []byte, _ []byte) ([]byte, []byte, []byte, error) {
	f.calls++
	secret := make([]byte, len(activationTestSecret))
	copy(secret, activationTestSecret)
	return []byte("credential-blob"), []byte("encrypted-secret"), secret, nil
}

// activationEnrollmentFixture returns a CA trusting the EK of a software
// device, the device's packed TCG-CSR-IDEVID and a certificate request.
// The device's keys live in process memory: it holds no EK private key and
// so cannot run TPM2_ActivateCredential.
func activationEnrollmentFixture(t *testing.T) (*CA, []byte, *CertificateRequest, *fakeActivationTPM) {
	t.Helper()
	ca := createTestCAForTCG(t)
	device := buildSoftwareTCGCSR(t, softwareCSRModel, "SN-ACT")
	trustSoftwareCSREKCertificate(t, ca, device)

	signerKey := generateTestECDSAKey(t)
	issuerCert := createSelfSignedCACert(t, signerKey)
	request := createTestCertRequest(t, signerKey, issuerCert)
	request.Subject.CommonName = softwareCSRModel + "-SN-ACT"

	packed, err := tpm2.PackIDevIDCSR(device.csr)
	require.NoError(t, err)

	fake := &fakeActivationTPM{}
	previous := tpmInstance.Load()
	ca.SetTPM(fake)
	t.Cleanup(func() { tpmInstance.Store(previous) })

	return ca, packed, request, fake
}

// TCG DevID v1.00 r12 §6.1.2 step 9: the CA issues the IAK and IDevID only
// after the activation secret returns. EnrollDevice is the challenge step,
// so it must hand back no certificate, no plaintext secret, and store
// nothing.
func TestEnrollDevice_IssuesNoCertificateBeforeActivation(t *testing.T) {
	ca, packed, request, fake := activationEnrollmentFixture(t)

	result, err := ca.EnrollDevice(context.Background(), packed, request)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, 1, fake.calls, "EnrollDevice must run MakeCredential")

	assert.Empty(t, result.IAKCertDER, "IAK certificate returned before activation")
	assert.Empty(t, result.IDevIDCertDER, "IDevID certificate returned before activation")
	assert.Empty(t, result.PlainSecret, "plaintext activation secret returned to the caller")
	assert.NotEmpty(t, result.CredentialBlob)
	assert.NotEmpty(t, result.EncryptedSecret)

	stored, err := ca.certStore.ListCertificates()
	require.NoError(t, err)
	assert.Empty(t, stored, "certificates issued before activation")
}

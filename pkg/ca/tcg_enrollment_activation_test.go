package ca

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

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

	challenge, err := ca.EnrollDevice(context.Background(), packed, request)
	require.NoError(t, err)
	require.NotNil(t, challenge)
	assert.Equal(t, 1, fake.calls, "EnrollDevice must run MakeCredential")

	assert.NotEmpty(t, challenge.EnrollmentID)
	assert.NotEmpty(t, challenge.CredentialBlob)
	assert.NotEmpty(t, challenge.EncryptedSecret)
	assert.True(t, challenge.ExpiresAt.After(time.Now()))

	assertNoCertificatesStored(t, ca)
}

func assertNoCertificatesStored(t *testing.T, ca *CA) {
	t.Helper()
	stored, err := ca.certStore.ListCertificates()
	require.NoError(t, err)
	assert.Len(t, stored, 0, "certificates issued without a verified activation secret")
}

// A software key cannot run TPM2_ActivateCredential: it holds no EK
// private key, so it cannot recover the secret and can only guess. It gets
// no certificate, and its one attempt ends the enrollment.
func TestCompleteDeviceEnrollment_SoftwareKeyGetsNoCertificate(t *testing.T) {
	ca, packed, request, _ := activationEnrollmentFixture(t)
	ctx := context.Background()

	challenge, err := ca.EnrollDevice(ctx, packed, request)
	require.NoError(t, err)

	// What a software holder can present: the ciphertext it was given, or
	// any value of its own.
	for _, guess := range [][]byte{challenge.EncryptedSecret, challenge.CredentialBlob, []byte("guess")} {
		result, err := ca.CompleteDeviceEnrollment(ctx, challenge.EnrollmentID, guess, request.TenantID)
		assert.Nil(t, result)
		assert.Error(t, err)
	}
	assertNoCertificatesStored(t, ca)

	// The correct secret no longer helps: the enrollment ended.
	result, err := ca.CompleteDeviceEnrollment(ctx, challenge.EnrollmentID, activationTestSecret, request.TenantID)
	assert.Nil(t, result)
	assert.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
	assertNoCertificatesStored(t, ca)
}

func TestCompleteDeviceEnrollment_WrongSecretRefused(t *testing.T) {
	ca, packed, request, _ := activationEnrollmentFixture(t)
	ctx := context.Background()

	challenge, err := ca.EnrollDevice(ctx, packed, request)
	require.NoError(t, err)

	wrong := make([]byte, len(activationTestSecret))
	copy(wrong, activationTestSecret)
	wrong[len(wrong)-1] ^= 0x01

	result, err := ca.CompleteDeviceEnrollment(ctx, challenge.EnrollmentID, wrong, request.TenantID)
	assert.Nil(t, result)
	assert.ErrorIs(t, err, ErrTCGActivationSecretMismatch)
	assertNoCertificatesStored(t, ca)
}

func TestCompleteDeviceEnrollment_CorrectSecretIssuesBothCertificates(t *testing.T) {
	ca, packed, request, _ := activationEnrollmentFixture(t)
	ctx := context.Background()

	challenge, err := ca.EnrollDevice(ctx, packed, request)
	require.NoError(t, err)

	result, err := ca.CompleteDeviceEnrollment(ctx, challenge.EnrollmentID, activationTestSecret, request.TenantID)
	require.NoError(t, err)
	require.NotNil(t, result)

	iak, err := x509.ParseCertificate(result.IAKCertDER)
	require.NoError(t, err)
	idevid, err := x509.ParseCertificate(result.IDevIDCertDER)
	require.NoError(t, err)
	assert.Equal(t, IAKCommonName(softwareCSRModel, "SN-ACT"), iak.Subject.CommonName)
	assert.Equal(t, request.Subject.CommonName, idevid.Subject.CommonName)

	stored, err := ca.certStore.ListCertificates()
	require.NoError(t, err)
	assert.Len(t, stored, 2)
}

func TestCompleteDeviceEnrollment_ReplayRefused(t *testing.T) {
	ca, packed, request, _ := activationEnrollmentFixture(t)
	ctx := context.Background()

	challenge, err := ca.EnrollDevice(ctx, packed, request)
	require.NoError(t, err)

	_, err = ca.CompleteDeviceEnrollment(ctx, challenge.EnrollmentID, activationTestSecret, request.TenantID)
	require.NoError(t, err)

	result, err := ca.CompleteDeviceEnrollment(ctx, challenge.EnrollmentID, activationTestSecret, request.TenantID)
	assert.Nil(t, result)
	assert.ErrorIs(t, err, ErrTCGEnrollmentNotFound)

	stored, err := ca.certStore.ListCertificates()
	require.NoError(t, err)
	assert.Len(t, stored, 2, "a replayed completion issued more certificates")
}

func TestCompleteDeviceEnrollment_UnknownIDRefused(t *testing.T) {
	ca, _, request, _ := activationEnrollmentFixture(t)

	result, err := ca.CompleteDeviceEnrollment(context.Background(), "no-such-enrollment", activationTestSecret, request.TenantID)
	assert.Nil(t, result)
	assert.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
}

func TestCompleteDeviceEnrollment_OtherTenantRefused(t *testing.T) {
	ca, packed, request, _ := activationEnrollmentFixture(t)
	ctx := context.Background()

	challenge, err := ca.EnrollDevice(ctx, packed, request)
	require.NoError(t, err)

	result, err := ca.CompleteDeviceEnrollment(ctx, challenge.EnrollmentID, activationTestSecret, request.TenantID+"-other")
	assert.Nil(t, result)
	assert.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
	assertNoCertificatesStored(t, ca)
}

func TestCompleteDeviceEnrollment_ExpiredRefused(t *testing.T) {
	ca, packed, request, _ := activationEnrollmentFixture(t)
	ctx := context.Background()

	challenge, err := ca.EnrollDevice(ctx, packed, request)
	require.NoError(t, err)

	ca.pendingEnrollments.mu.Lock()
	ca.pendingEnrollments.pending[challenge.EnrollmentID].expiresAt = time.Now().Add(-time.Second)
	ca.pendingEnrollments.mu.Unlock()

	result, err := ca.CompleteDeviceEnrollment(ctx, challenge.EnrollmentID, activationTestSecret, request.TenantID)
	assert.Nil(t, result)
	assert.ErrorIs(t, err, ErrTCGEnrollmentExpired)
	assertNoCertificatesStored(t, ca)

	_, err = ca.CompleteDeviceEnrollment(ctx, challenge.EnrollmentID, activationTestSecret, request.TenantID)
	assert.ErrorIs(t, err, ErrTCGEnrollmentNotFound, "an expired enrollment must be removed")
}

func TestCompleteDeviceEnrollment_MissingInputsRefused(t *testing.T) {
	ca, _, request, _ := activationEnrollmentFixture(t)
	ctx := context.Background()

	_, err := ca.CompleteDeviceEnrollment(ctx, "", activationTestSecret, request.TenantID)
	assert.ErrorIs(t, err, ErrTCGActivationSecretRequired)
	_, err = ca.CompleteDeviceEnrollment(ctx, "id", nil, request.TenantID)
	assert.ErrorIs(t, err, ErrTCGActivationSecretRequired)

	uninitialized := &CA{unloggedIssuance: true}
	_, err = uninitialized.CompleteDeviceEnrollment(ctx, "id", activationTestSecret, request.TenantID)
	assert.ErrorIs(t, err, ErrNotInitialized)
}

// The CSR's signature is checked before any challenge is made for it.
func TestEnrollDevice_RefusesTamperedCSRBeforeChallenge(t *testing.T) {
	ca := createTestCAForTCG(t)
	device := buildSoftwareTCGCSR(t, softwareCSRModel, "SN-TAMPER")
	trustSoftwareCSREKCertificate(t, ca, device)
	device.csr.Signature[len(device.csr.Signature)-1] ^= 0x01

	packed, err := tpm2.PackIDevIDCSR(device.csr)
	require.NoError(t, err)

	fake := &fakeActivationTPM{}
	previous := tpmInstance.Load()
	ca.SetTPM(fake)
	t.Cleanup(func() { tpmInstance.Store(previous) })

	_, err = ca.EnrollDevice(context.Background(), packed, &CertificateRequest{TenantID: "tenant-test"})
	assert.ErrorIs(t, err, ErrTCGCSRVerificationFailed)
	assert.Equal(t, 0, fake.calls, "a challenge was made for an unverified CSR")
}

func TestPendingEnrollmentStore_LimitAndExpiry(t *testing.T) {
	var store pendingEnrollmentStore
	now := time.Now()
	for i := 0; i < maxPendingEnrollments; i++ {
		_, err := store.put(&pendingEnrollment{expiresAt: now.Add(time.Minute)}, now)
		require.NoError(t, err)
	}
	_, err := store.put(&pendingEnrollment{expiresAt: now.Add(time.Minute)}, now)
	assert.ErrorIs(t, err, ErrTCGEnrollmentLimit)

	// Once the entries expire, put sweeps them and accepts again.
	later := now.Add(2 * time.Minute)
	id, err := store.put(&pendingEnrollment{expiresAt: later.Add(time.Minute)}, later)
	require.NoError(t, err)
	assert.Len(t, store.pending, 1)
	assert.NotNil(t, store.take(id))
	assert.Nil(t, store.take(id))
}

// The direct TCG-CSR-IDEVID signing route has no activation step, so it
// issues nothing.
func TestSignTCGCSRIDevIDRaw_RefusedWithoutActivation(t *testing.T) {
	ca, packed, request, _ := activationEnrollmentFixture(t)

	iak, idevid, err := ca.SignTCGCSRIDevIDRaw(context.Background(), "device", "org", packed, request.TenantID)
	assert.ErrorIs(t, err, ErrTCGActivationRequired)
	assert.Nil(t, iak)
	assert.Nil(t, idevid)
	assertNoCertificatesStored(t, ca)
}

func TestEnrollAndCompleteDeviceEnrollmentRaw(t *testing.T) {
	ca, packed, request, _ := activationEnrollmentFixture(t)
	ctx := context.Background()

	id, credBlob, encSecret, err := ca.EnrollDeviceRaw(ctx, request.Subject.CommonName, "org", packed, request.TenantID)
	require.NoError(t, err)
	assert.NotEmpty(t, id)
	assert.NotEmpty(t, credBlob)
	assert.NotEmpty(t, encSecret)

	_, _, err = ca.CompleteDeviceEnrollmentRaw(ctx, id, []byte("wrong"), request.TenantID)
	assert.ErrorIs(t, err, ErrTCGActivationSecretMismatch)
}

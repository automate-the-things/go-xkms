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
	"crypto"
	"crypto/x509"
	"testing"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// akActivationFixture is a CA trusting the EK of a software device, the
// device's AK public area (a restricted, fixedTPM, fixedParent signing key),
// its EK certificate and a certificate request.
type akActivationFixture struct {
	ca         *CA
	akPub      crypto.PublicKey
	akArea     []byte
	ekCertDER  []byte
	request    *CertificateRequest
	lastSecret []byte
}

// newAKActivationFixture builds the fixture and wraps the CA's credential
// challenge builder so the test learns the secret a TPM holding the EK would
// recover with TPM2_ActivateCredential. The challenge itself is still the
// real tpm2.NewCredentialChallenge against the EK certificate's key.
func newAKActivationFixture(t *testing.T) *akActivationFixture {
	t.Helper()
	ca := createTestCAForTCG(t)
	device := buildSoftwareTCGCSR(t, softwareCSRModel, "SN-AK")
	trustSoftwareCSREKCertificate(t, ca, device)

	signerKey := generateTestECDSAKey(t)
	issuerCert := createSelfSignedCACert(t, signerKey)
	request := createTestCertRequest(t, signerKey, issuerCert)
	request.Subject.CommonName = "ak-SN-AK"

	f := &akActivationFixture{
		ca:        ca,
		akPub:     device.iakKey.Public(),
		akArea:    device.csr.CsrContents.AttestPub,
		ekCertDER: device.csr.CsrContents.EkCert,
		request:   request,
	}

	previous := newAKCredentialChallenge
	newAKCredentialChallenge = func(ekPub crypto.PublicKey, name []byte) (*tpm2.CredentialChallenge, []byte, error) {
		challenge, secret, err := tpm2.NewCredentialChallenge(ekPub, name)
		if err == nil {
			f.lastSecret = append([]byte(nil), secret...)
		}
		return challenge, secret, err
	}
	t.Cleanup(func() { newAKCredentialChallenge = previous })
	return f
}

func (f *akActivationFixture) begin(t *testing.T) *TCGAKActivationChallenge {
	t.Helper()
	challenge, err := f.ca.BeginAKActivation(context.Background(), f.request, f.akArea, f.ekCertDER)
	require.NoError(t, err)
	require.NotNil(t, challenge)
	require.NotEmpty(t, f.lastSecret)
	return challenge
}

// withAttributes re-encodes the fixture's AK public area with its object
// attributes changed by edit.
func (f *akActivationFixture) withAttributes(t *testing.T, edit func(*gotpm.TPMAObject)) []byte {
	t.Helper()
	pub, err := gotpm.Unmarshal[gotpm.TPMTPublic](f.akArea)
	require.NoError(t, err)
	edit(&pub.ObjectAttributes)
	return gotpm.Marshal(pub)
}

func assertAKResidencyPolicies(t *testing.T, cert *x509.Certificate) {
	t.Helper()
	var residency, restricted bool
	for _, policy := range cert.Policies {
		residency = residency || policy.Equal(TCGVerifiedTPMResidencyPolicy)
		restricted = restricted || policy.Equal(TCGVerifiedTPMRestrictedPolicy)
	}
	assert.True(t, residency, "AK certificate missing tcg-cap-verifiedTPMResidency")
	assert.True(t, restricted, "AK certificate missing tcg-cap-verifiedTPMRestricted")
}

// The challenge step hands back the credential challenge only: no
// certificate is signed or stored before the secret returns.
func TestBeginAKActivation_IssuesNoCertificateBeforeActivation(t *testing.T) {
	f := newAKActivationFixture(t)
	challenge := f.begin(t)

	assert.NotEmpty(t, challenge.ActivationID)
	assert.NotEmpty(t, challenge.CredentialBlob)
	assert.NotEmpty(t, challenge.EncryptedSecret)
	assert.True(t, challenge.ExpiresAt.After(time.Now()))
	assertNoCertificatesStored(t, f.ca)
}

// With a verified EK and the secret only that EK's TPM recovers, the AK
// certificate is issued for the AK public area's key with both TCG OIDs.
func TestCompleteAKActivation_CorrectSecretIssuesWithResidencyOIDs(t *testing.T) {
	f := newAKActivationFixture(t)
	challenge := f.begin(t)

	cert, err := f.ca.CompleteAKActivation(context.Background(), challenge.ActivationID, f.lastSecret, f.request.TenantID)
	require.NoError(t, err)
	require.NotNil(t, cert)

	assertAKResidencyPolicies(t, cert)
	assert.True(t, hasEKUOID(cert, OIDTCGKpAIKCertificate))
	pub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	require.True(t, ok)
	assert.True(t, pub.Equal(f.akPub), "certificate must certify the AK public area's key")

	stored, err := f.ca.certStore.GetCertificate("ak-SN-AK")
	require.NoError(t, err)
	assert.Equal(t, 0, stored.SerialNumber.Cmp(cert.SerialNumber))
}

// An activation-issued AK certificate names the EK it was activated against:
// a permanentIdentifier carrying the EK certificate digest under the
// tcg-on-ekPermIdSha256 assigner, the binding the appraiser checks.
func TestCompleteAKActivation_StampsTheVerifiedEKDigest(t *testing.T) {
	f := newAKActivationFixture(t)
	challenge := f.begin(t)

	cert, err := f.ca.CompleteAKActivation(context.Background(), challenge.ActivationID, f.lastSecret, f.request.TenantID)
	require.NoError(t, err)

	ek, err := x509.ParseCertificate(f.ekCertDER)
	require.NoError(t, err)
	assert.True(t, appraisal.AKNamesEK(cert, ek), "the activation-issued AK must name its EK under the TCG assigner")

	assert.False(t, appraisal.AKNamesEK(cert, cert), "the AK names only the EK it was activated against")
}

// A holder without the EK private key can only guess. A wrong secret is
// refused, nothing is stored, and the activation ends: the correct secret
// presented afterwards no longer issues.
func TestCompleteAKActivation_WrongSecretRefusedAndEndsActivation(t *testing.T) {
	f := newAKActivationFixture(t)
	challenge := f.begin(t)
	ctx := context.Background()

	for _, guess := range [][]byte{challenge.EncryptedSecret, challenge.CredentialBlob} {
		cert, err := f.ca.CompleteAKActivation(ctx, challenge.ActivationID, guess, f.request.TenantID)
		assert.Nil(t, cert)
		assert.Error(t, err)
	}
	assertNoCertificatesStored(t, f.ca)

	cert, err := f.ca.CompleteAKActivation(ctx, challenge.ActivationID, f.lastSecret, f.request.TenantID)
	assert.Nil(t, cert)
	assert.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
	assertNoCertificatesStored(t, f.ca)
}

func TestCompleteAKActivation_WrongSecretIsMismatch(t *testing.T) {
	f := newAKActivationFixture(t)
	challenge := f.begin(t)

	wrong := append([]byte(nil), f.lastSecret...)
	wrong[len(wrong)-1] ^= 0x01
	cert, err := f.ca.CompleteAKActivation(context.Background(), challenge.ActivationID, wrong, f.request.TenantID)
	assert.Nil(t, cert)
	assert.ErrorIs(t, err, ErrTCGActivationSecretMismatch)
	assertNoCertificatesStored(t, f.ca)
}

func TestCompleteAKActivation_ReplayRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	challenge := f.begin(t)
	ctx := context.Background()

	_, err := f.ca.CompleteAKActivation(ctx, challenge.ActivationID, f.lastSecret, f.request.TenantID)
	require.NoError(t, err)
	cert, err := f.ca.CompleteAKActivation(ctx, challenge.ActivationID, f.lastSecret, f.request.TenantID)
	assert.Nil(t, cert)
	assert.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
}

// Another tenant cannot complete an activation it did not begin.
func TestCompleteAKActivation_OtherTenantRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	challenge := f.begin(t)

	cert, err := f.ca.CompleteAKActivation(context.Background(), challenge.ActivationID, f.lastSecret, f.request.TenantID+"-other")
	assert.Nil(t, cert)
	assert.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
	assertNoCertificatesStored(t, f.ca)
}

func TestCompleteAKActivation_ExpiredRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	challenge := f.begin(t)

	f.ca.pendingAKActivations.mu.Lock()
	f.ca.pendingAKActivations.pending[challenge.ActivationID].expiresAt = time.Now().Add(-time.Second)
	f.ca.pendingAKActivations.mu.Unlock()

	cert, err := f.ca.CompleteAKActivation(context.Background(), challenge.ActivationID, f.lastSecret, f.request.TenantID)
	assert.Nil(t, cert)
	assert.ErrorIs(t, err, ErrTCGEnrollmentExpired)
	assertNoCertificatesStored(t, f.ca)
}

func TestCompleteAKActivation_MissingInputsRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	_, err := f.ca.CompleteAKActivation(context.Background(), "", []byte("s"), f.request.TenantID)
	assert.ErrorIs(t, err, ErrTCGActivationSecretRequired)
	_, err = f.ca.CompleteAKActivation(context.Background(), "id", nil, f.request.TenantID)
	assert.ErrorIs(t, err, ErrTCGActivationSecretRequired)
}

// An enrollment id never completes an AK activation: the two ceremonies
// keep separate pending stores.
func TestCompleteAKActivation_EnrollmentIDRefused(t *testing.T) {
	ca, packed, request, _ := activationEnrollmentFixture(t)
	enrollment, err := ca.EnrollDevice(context.Background(), packed, request)
	require.NoError(t, err)

	cert, err := ca.CompleteAKActivation(context.Background(), enrollment.EnrollmentID, activationTestSecret, request.TenantID)
	assert.Nil(t, cert)
	assert.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
	assertNoCertificatesStored(t, ca)
}

// A software key with no TPM public area or no EK certificate gets no
// challenge, and the direct routes refuse a bare public key outright.
func TestAKCertificate_SoftwareKeyRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	ctx := context.Background()

	_, err := f.ca.BeginAKActivation(ctx, f.request, nil, f.ekCertDER)
	assert.ErrorIs(t, err, ErrTCGAKResidencyRequired)

	_, err = f.ca.BeginAKActivation(ctx, f.request, f.akArea, nil)
	assert.ErrorIs(t, err, ErrTCGAKResidencyRequired)

	cert, err := f.ca.IssueAKCertificate(ctx, f.request, f.akPub)
	assert.Nil(t, cert)
	assert.ErrorIs(t, err, ErrTCGAKResidencyRequired)

	pubDER, err := x509.MarshalPKIXPublicKey(f.akPub)
	require.NoError(t, err)
	der, err := f.ca.IssueAKCertificateRaw(ctx, "ak-SN-AK", "Test Org", pubDER, f.request.TenantID)
	assert.Nil(t, der)
	assert.ErrorIs(t, err, ErrTCGAKResidencyRequired)

	assertNoCertificatesStored(t, f.ca)
	assert.Empty(t, f.lastSecret, "no challenge may be built for a refused request")
}

// An EK certificate that does not chain to a configured TPM-manufacturer
// anchor gets no challenge, and neither does any EK when none is configured.
func TestBeginAKActivation_UntrustedEKRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	other := buildSoftwareTCGCSR(t, softwareCSRModel, "SN-OTHER")

	_, err := f.ca.BeginAKActivation(context.Background(), f.request, f.akArea, other.csr.CsrContents.EkCert)
	assert.ErrorIs(t, err, ErrTCGEKCertUntrusted)

	f.ca.config = nil
	_, err = f.ca.BeginAKActivation(context.Background(), f.request, f.akArea, f.ekCertDER)
	assert.ErrorIs(t, err, ErrTCGEKCertUntrusted)

	_, err = f.ca.BeginAKActivation(context.Background(), f.request, f.akArea, []byte("not a certificate"))
	assert.ErrorIs(t, err, ErrTCGInvalidEKCert)

	assert.Empty(t, f.lastSecret)
	assertNoCertificatesStored(t, f.ca)
}

// Only a restricted signing key with fixedTPM and fixedParent may carry the
// residency and restricted OIDs.
func TestBeginAKActivation_NonRestrictedOrNonFixedRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	cases := map[string]func(*gotpm.TPMAObject){
		"unrestricted":    func(a *gotpm.TPMAObject) { a.Restricted = false },
		"not fixedTPM":    func(a *gotpm.TPMAObject) { a.FixedTPM = false },
		"not fixedParent": func(a *gotpm.TPMAObject) { a.FixedParent = false },
		"not signing":     func(a *gotpm.TPMAObject) { a.SignEncrypt = false },
		"decrypt key":     func(a *gotpm.TPMAObject) { a.Decrypt = true },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := f.ca.BeginAKActivation(context.Background(), f.request, f.withAttributes(t, edit), f.ekCertDER)
			assert.ErrorIs(t, err, ErrTCGAKNotRestrictedSigning)
		})
	}

	_, err := f.ca.BeginAKActivation(context.Background(), f.request, []byte{0x00, 0x01}, f.ekCertDER)
	assert.ErrorIs(t, err, ErrTCGInvalidPublicKey)

	assert.Empty(t, f.lastSecret)
	assertNoCertificatesStored(t, f.ca)
}

func TestAKActivation_NotInitializedAndNilRequest(t *testing.T) {
	f := newAKActivationFixture(t)
	_, err := f.ca.BeginAKActivation(context.Background(), nil, f.akArea, f.ekCertDER)
	assert.ErrorIs(t, err, ErrInvalidRequest)

	f.ca.initialized.Store(false)
	_, err = f.ca.BeginAKActivation(context.Background(), f.request, f.akArea, f.ekCertDER)
	assert.ErrorIs(t, err, ErrNotInitialized)
	_, err = f.ca.CompleteAKActivation(context.Background(), "id", []byte("s"), "")
	assert.ErrorIs(t, err, ErrNotInitialized)
	_, err = f.ca.IssueAKCertificate(context.Background(), f.request, f.akPub)
	assert.ErrorIs(t, err, ErrNotInitialized)
}

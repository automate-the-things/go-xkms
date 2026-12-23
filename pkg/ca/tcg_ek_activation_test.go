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

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/require"

	xtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// issueEKActivated mints an activation for ekPub in the request's tenant, as
// CompleteEKActivation would once the device answered, and issues with it.
// A nil or unsupported key gets no token, so IssueEKCertificate's own key
// checks are what refuse it.
func issueEKActivated(t *testing.T, c *CA, ctx context.Context, request *CertificateRequest, ekPub crypto.PublicKey) (*x509.Certificate, error) {
	t.Helper()
	token := ""
	if digest, err := ekPublicDigest(ekPub); err == nil {
		tenant := ""
		if request != nil {
			tenant = request.TenantID
		}
		token, err = c.ekActivations.mint(&ekActivation{ekDigest: digest, tenantID: tenant, expiresAt: time.Now().Add(time.Minute)}, time.Now())
		require.NoError(t, err)
	}
	return c.IssueEKCertificate(ctx, request, ekPub, token)
}

// testActivationKeyPublic is a marshalled TPMT_PUBLIC usable as the
// activation key a credential challenge is bound to.
func testActivationKeyPublic(t *testing.T) []byte {
	t.Helper()
	return tpm2.Marshal(tpm2.ECCSRKTemplate)
}

// captureEKSecret makes c's EK challenges record the secret a TPM would
// recover, and returns where it lands.
func captureEKSecret(c *CA) *[]byte {
	var secret []byte
	c.newEKChallenge = func(ekPub crypto.PublicKey, name []byte) (*xtpm2.CredentialChallenge, []byte, error) {
		ch, s, err := xtpm2.NewCredentialChallenge(ekPub, name)
		secret = append([]byte(nil), s...)
		return ch, s, err
	}
	return &secret
}

func TestIssueEKCertificate_RefusesWithoutActivation_2875(t *testing.T) {
	c := setupTestCA(t)
	request := withTestEKTPM(&CertificateRequest{TenantID: testTenant, Subject: Subject{CommonName: "ek"}})
	ek := generateTestECDSAKey(t).Public()

	cert, err := c.IssueEKCertificate(context.Background(), request, ek, "")
	require.ErrorIs(t, err, ErrTCGEKActivationRequired)
	require.Nil(t, cert)

	cert, err = c.IssueEKCertificate(context.Background(), request, ek, "never-minted")
	require.ErrorIs(t, err, ErrTCGEKActivationRequired)
	require.Nil(t, cert)
}

func TestEKActivation_SuccessIssuesOnce_2875(t *testing.T) {
	c := setupTestCAWithEndorsement(t)
	secret := captureEKSecret(c)
	ctx := context.Background()
	ek := generateTestECDSAKey(t).Public()

	ch, err := c.BeginEKActivation(ctx, testTenant, ek, testActivationKeyPublic(t))
	require.NoError(t, err)
	require.NotEmpty(t, ch.CredentialBlob)
	require.NotEmpty(t, ch.EncryptedSecret)

	token, err := c.CompleteEKActivation(ctx, ch.ChallengeID, *secret, testTenant)
	require.NoError(t, err)

	request := withTestEKTPM(&CertificateRequest{TenantID: testTenant, Subject: Subject{CommonName: "ek"}})
	cert, err := c.IssueEKCertificate(ctx, request, ek, token)
	require.NoError(t, err)
	require.NotNil(t, cert)

	// The token is spent by the first issuance.
	_, err = c.IssueEKCertificate(ctx, request, ek, token)
	require.ErrorIs(t, err, ErrTCGEKActivationRequired)
}

func TestEKActivation_WrongSecretRefused_2875(t *testing.T) {
	c := setupTestCA(t)
	secret := captureEKSecret(c)
	ctx := context.Background()

	ch, err := c.BeginEKActivation(ctx, testTenant, generateTestECDSAKey(t).Public(), testActivationKeyPublic(t))
	require.NoError(t, err)
	wrong := append([]byte(nil), *secret...)
	wrong[0] ^= 0xff

	_, err = c.CompleteEKActivation(ctx, ch.ChallengeID, wrong, testTenant)
	require.ErrorIs(t, err, ErrTCGActivationSecretMismatch)

	// A failed answer spends the challenge: the right secret now gets nothing.
	_, err = c.CompleteEKActivation(ctx, ch.ChallengeID, *secret, testTenant)
	require.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
}

func TestEKActivation_ReplayedSecretFromAnotherChallengeRefused_2875(t *testing.T) {
	c := setupTestCA(t)
	secret := captureEKSecret(c)
	ctx := context.Background()
	ek := generateTestECDSAKey(t).Public()

	first, err := c.BeginEKActivation(ctx, testTenant, ek, testActivationKeyPublic(t))
	require.NoError(t, err)
	firstSecret := append([]byte(nil), *secret...)
	_, err = c.CompleteEKActivation(ctx, first.ChallengeID, firstSecret, testTenant)
	require.NoError(t, err)

	second, err := c.BeginEKActivation(ctx, testTenant, ek, testActivationKeyPublic(t))
	require.NoError(t, err)
	_, err = c.CompleteEKActivation(ctx, second.ChallengeID, firstSecret, testTenant)
	require.ErrorIs(t, err, ErrTCGActivationSecretMismatch)

	// And the first challenge, already completed, cannot be answered again.
	_, err = c.CompleteEKActivation(ctx, first.ChallengeID, firstSecret, testTenant)
	require.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
}

// A software key presented as the EK: the device that answers does not hold
// its private half, so it cannot recover the secret, and what it returns is
// refused. Nothing is issued for that key.
func TestEKActivation_SoftwareKeyPresentedAsEKRefused_2875(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  crypto.PublicKey
	}{
		{"ecc", generateTestECDSAKey(t).Public()},
		{"rsa", generateTestRSAKey(t).Public()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := setupTestCA(t)
			ctx := context.Background()
			ch, err := c.BeginEKActivation(ctx, testTenant, tc.key, testActivationKeyPublic(t))
			require.NoError(t, err)

			guessed := make([]byte, 32)
			_, err = c.CompleteEKActivation(ctx, ch.ChallengeID, guessed, testTenant)
			require.ErrorIs(t, err, ErrTCGActivationSecretMismatch)

			request := withTestEKTPM(&CertificateRequest{TenantID: testTenant, Subject: Subject{CommonName: "ek"}})
			_, err = c.IssueEKCertificate(ctx, request, tc.key, "")
			require.ErrorIs(t, err, ErrTCGEKActivationRequired)
		})
	}
}

func TestEKActivation_TokenBoundToKeyAndTenant_2875(t *testing.T) {
	c := setupTestCA(t)
	secret := captureEKSecret(c)
	ctx := context.Background()
	ek := generateTestECDSAKey(t).Public()
	request := withTestEKTPM(&CertificateRequest{TenantID: testTenant, Subject: Subject{CommonName: "ek"}})

	activate := func() string {
		ch, err := c.BeginEKActivation(ctx, testTenant, ek, testActivationKeyPublic(t))
		require.NoError(t, err)
		token, err := c.CompleteEKActivation(ctx, ch.ChallengeID, *secret, testTenant)
		require.NoError(t, err)
		return token
	}

	_, err := c.IssueEKCertificate(ctx, request, generateTestECDSAKey(t).Public(), activate())
	require.ErrorIs(t, err, ErrTCGEKActivationMismatch)

	other := withTestEKTPM(&CertificateRequest{TenantID: "tenant-other", Subject: Subject{CommonName: "ek"}})
	_, err = c.IssueEKCertificate(ctx, other, ek, activate())
	require.ErrorIs(t, err, ErrTCGEKActivationMismatch)

	// Another tenant cannot complete this tenant's challenge.
	ch, err := c.BeginEKActivation(ctx, testTenant, ek, testActivationKeyPublic(t))
	require.NoError(t, err)
	_, err = c.CompleteEKActivation(ctx, ch.ChallengeID, *secret, "tenant-other")
	require.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
}

func TestBeginEKActivation_RefusesBadInput_2875(t *testing.T) {
	c := setupTestCA(t)
	ctx := context.Background()
	ek := generateTestECDSAKey(t).Public()

	_, err := c.BeginEKActivation(ctx, "", ek, testActivationKeyPublic(t))
	require.ErrorIs(t, err, ErrTenantRequired)
	_, err = c.BeginEKActivation(ctx, testTenant, nil, testActivationKeyPublic(t))
	require.ErrorIs(t, err, ErrTCGInvalidPublicKey)
	_, err = c.BeginEKActivation(ctx, testTenant, ek, nil)
	require.ErrorIs(t, err, ErrTCGMakeCredentialFailed)
	_, err = c.BeginEKActivation(ctx, testTenant, ek, []byte{0x01})
	require.ErrorIs(t, err, ErrTCGMakeCredentialFailed)
	_, err = c.CompleteEKActivation(ctx, "", []byte{1}, testTenant)
	require.ErrorIs(t, err, ErrTCGActivationSecretRequired)
}

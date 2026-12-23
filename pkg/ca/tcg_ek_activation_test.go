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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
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
		token, err = c.putEKActivation(ctx, ekActivationTokenPrefix, &ekActivationRecord{EKDigest: digest[:], TenantID: tenant, ExpiresAt: time.Now().Add(time.Minute)}, time.Now())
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


// TestEKActivation_SharedAcrossReplicas_3613 begins an activation on one CA,
// completes it on a second and redeems it on a third, all sharing one store:
// a load-balanced or restarted CA honours what another CA instance recorded.
func TestEKActivation_SharedAcrossReplicas_3613(t *testing.T) {
	shared := storage.NewMemory()
	replicas := make([]*CA, 3)
	for i := range replicas {
		replicas[i] = setupTestCAWithEndorsement(t)
		replicas[i].revocationStore = shared
	}
	secret := captureEKSecret(replicas[0])
	ctx := context.Background()
	ek := generateTestECDSAKey(t).Public()

	ch, err := replicas[0].BeginEKActivation(ctx, testTenant, ek, testActivationKeyPublic(t))
	require.NoError(t, err)
	token, err := replicas[1].CompleteEKActivation(ctx, ch.ChallengeID, *secret, testTenant)
	require.NoError(t, err)

	request := withTestEKTPM(&CertificateRequest{TenantID: testTenant, Subject: Subject{CommonName: "ek"}})
	cert, err := replicas[2].IssueEKCertificate(ctx, request, ek, token)
	require.NoError(t, err)
	require.NotNil(t, cert)

	// Spent on one replica is spent on all.
	_, err = replicas[0].IssueEKCertificate(ctx, request, ek, token)
	require.ErrorIs(t, err, ErrTCGEKActivationRequired)
	_, err = replicas[0].CompleteEKActivation(ctx, ch.ChallengeID, *secret, testTenant)
	require.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
}

// TestEKActivation_ConcurrentCompletionsMintOneToken_3613 races completions
// of one challenge, on replicas sharing a store: exactly one mints a token.
func TestEKActivation_ConcurrentCompletionsMintOneToken_3613(t *testing.T) {
	shared := storage.NewMemory()
	first := setupTestCAWithEndorsement(t)
	first.revocationStore = shared
	second := setupTestCAWithEndorsement(t)
	second.revocationStore = shared
	secret := captureEKSecret(first)
	ctx := context.Background()
	ek := generateTestECDSAKey(t).Public()

	ch, err := first.BeginEKActivation(ctx, testTenant, ek, testActivationKeyPublic(t))
	require.NoError(t, err)

	const racers = 16
	var wg sync.WaitGroup
	var won atomic.Int32
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(c *CA) {
			defer wg.Done()
			_, err := c.CompleteEKActivation(ctx, ch.ChallengeID, *secret, testTenant)
			if err == nil {
				won.Add(1)
				return
			}
			assert.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
		}([]*CA{first, second}[i%2])
	}
	wg.Wait()
	require.Equal(t, int32(1), won.Load())
}

// TestBeginEKActivation_TenantQuota_3613 fills one tenant's share of pending
// activations: that tenant is refused while another still begins.
func TestBeginEKActivation_TenantQuota_3613(t *testing.T) {
	c := setupTestCAWithEndorsement(t)
	ctx := context.Background()
	now := time.Now()
	for i := 0; i < maxEKActivationsPerTenant; i++ {
		_, err := c.putEKActivation(ctx, ekActivationPendingPrefix, &ekActivationRecord{TenantID: testTenant, ExpiresAt: now.Add(time.Minute)}, now)
		require.NoError(t, err)
	}
	ek := generateTestECDSAKey(t).Public()

	_, err := c.BeginEKActivation(ctx, testTenant, ek, testActivationKeyPublic(t))
	require.ErrorIs(t, err, ErrTCGEnrollmentLimit)

	ch, err := c.BeginEKActivation(ctx, "other-tenant", ek, testActivationKeyPublic(t))
	require.NoError(t, err)
	require.NotEmpty(t, ch.ChallengeID)
}

// nonAtomicStore hides its backend's CompareAndDelete.
type nonAtomicStore struct{ storage.Backend }

// TestEKActivation_RefusesAStoreWithoutAtomicDelete_3613: a store that cannot
// delete conditionally could hand one activation to two replicas, so the CA
// refuses to complete on it.
func TestEKActivation_RefusesAStoreWithoutAtomicDelete_3613(t *testing.T) {
	c := setupTestCAWithEndorsement(t)
	c.revocationStore = nonAtomicStore{storage.NewMemory()}
	secret := captureEKSecret(c)
	ctx := context.Background()
	ek := generateTestECDSAKey(t).Public()

	ch, err := c.BeginEKActivation(ctx, testTenant, ek, testActivationKeyPublic(t))
	require.NoError(t, err)
	_, err = c.CompleteEKActivation(ctx, ch.ChallengeID, *secret, testTenant)
	require.ErrorIs(t, err, ErrEKActivationStoreNotAtomic)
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

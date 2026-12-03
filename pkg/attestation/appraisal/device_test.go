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

package appraisal

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/android"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// androidAppraiser is an Appraiser for tenant acme, whose android-root
// endorsement is the returned authority, under the application policies.
func androidAppraiser(t *testing.T, opts ...Option) (*Appraiser, *appraisaltest.Authority) {
	t.Helper()
	store, err := NewStore(StoreConfig{DAOs: dao.NewStoreFactory(newFaultKV())})
	require.NoError(t, err)
	app, err := NewAppraiser(store, opts...)
	require.NoError(t, err)
	root, err := appraisaltest.NewAuthority("handset-root")
	require.NoError(t, err)
	_, err = app.PutEndorsement(context.Background(), "acme", &PutEndorsementRequest{
		Name: "handset-root", Kind: EndorsementAndroidRoot, CertificatePEM: root.CertificatePEM(),
	})
	require.NoError(t, err)
	return app, root
}

func TestAppraiseAndroidKeyAttestation_ApplicationAllowList(t *testing.T) {
	ctx := context.Background()
	policies := AndroidApplicationPolicies{"acme": {
		appraisaltest.FixtureApplicationPackage: {appraisaltest.FixtureApplicationDigest},
	}}
	app, root := androidAppraiser(t, WithAndroidApplications(policies))
	appraise := func(t *testing.T, a *Appraiser, appID *android.AttestationApplicationID) (*AttestationResult, error) {
		t.Helper()
		chain, err := appraisaltest.AndroidKeyAttestationFor(root, appraisaltest.LockedVerifiedBoot(), appID)
		require.NoError(t, err)
		return a.AppraiseAndroidKeyAttestation(ctx, "acme", &AppraiseAndroidKeyAttestationRequest{ChainDER: chain})
	}
	refused := func(t *testing.T, result *AttestationResult, err error, cause error) {
		t.Helper()
		assert.Nil(t, result)
		var refusal *EvidenceRefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Equal(t, AppraisalCheckAndroidKey, refusal.Check)
		assert.ErrorIs(t, err, cause)
	}

	t.Run("allow-listed application verifies", func(t *testing.T) {
		result, err := appraise(t, app, appraisaltest.FixtureApplication())
		require.NoError(t, err)
		assert.True(t, result.Verified)
	})

	t.Run("unlisted application is refused", func(t *testing.T) {
		other := appraisaltest.FixtureApplication()
		other.Packages[0].Name = "com.example.unlisted"
		result, err := appraise(t, app, other)
		refused(t, result, err, ErrApplicationNotAllowed)
		assert.ErrorIs(t, err, android.ErrApplicationRefused)
	})

	t.Run("listed package with another signing digest is refused", func(t *testing.T) {
		resigned := appraisaltest.FixtureApplication()
		resigned.SignatureDigests = [][]byte{make([]byte, 32)}
		result, err := appraise(t, app, resigned)
		refused(t, result, err, ErrApplicationNotAllowed)
	})

	t.Run("no attested application identity is refused", func(t *testing.T) {
		result, err := appraise(t, app, nil)
		refused(t, result, err, ErrNoAttestedApplication)
	})

	t.Run("tenant without an allow-list is refused", func(t *testing.T) {
		chain, err := appraisaltest.AndroidKeyAttestation(root, appraisaltest.LockedVerifiedBoot())
		require.NoError(t, err)
		_, err = app.PutEndorsement(ctx, "globex", &PutEndorsementRequest{
			Name: "handset-root", Kind: EndorsementAndroidRoot, CertificatePEM: root.CertificatePEM(),
		})
		require.NoError(t, err)
		result, err := app.AppraiseAndroidKeyAttestation(ctx, "globex", &AppraiseAndroidKeyAttestationRequest{ChainDER: chain})
		refused(t, result, err, ErrNoApplicationAllowList)
	})

	t.Run("appraiser without an application source is refused", func(t *testing.T) {
		bare, bareRoot := androidAppraiser(t)
		chain, err := appraisaltest.AndroidKeyAttestation(bareRoot, appraisaltest.LockedVerifiedBoot())
		require.NoError(t, err)
		result, err := bare.AppraiseAndroidKeyAttestation(ctx, "acme", &AppraiseAndroidKeyAttestationRequest{ChainDER: chain})
		refused(t, result, err, ErrNoApplicationAllowList)
	})
}

func TestAppraiseAndroidKeyAttestation_KeymasterSecurityLevel(t *testing.T) {
	ctx := context.Background()
	policies := AndroidApplicationPolicies{"acme": {
		appraisaltest.FixtureApplicationPackage: {appraisaltest.FixtureApplicationDigest},
	}}
	app, root := androidAppraiser(t, WithAndroidApplications(policies))
	appraise := func(t *testing.T, attestLevel, keymasterLevel android.SecurityLevel) (*AttestationResult, error) {
		t.Helper()
		chain, err := appraisaltest.AndroidKeyAttestationAt(root, appraisaltest.LockedVerifiedBoot(),
			appraisaltest.FixtureApplication(), attestLevel, keymasterLevel)
		require.NoError(t, err)
		return app.AppraiseAndroidKeyAttestation(ctx, "acme", &AppraiseAndroidKeyAttestationRequest{ChainDER: chain})
	}

	t.Run("TEE attestation with a software keymaster is refused", func(t *testing.T) {
		result, err := appraise(t, android.SecurityLevelTrustedEnvironment, android.SecurityLevelSoftware)
		assert.Nil(t, result)
		var refusal *EvidenceRefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Equal(t, AppraisalCheckAndroidKey, refusal.Check)
		assert.ErrorIs(t, err, android.ErrInsufficientSecurityLevel)
	})

	for _, level := range []android.SecurityLevel{android.SecurityLevelTrustedEnvironment, android.SecurityLevelStrongBox} {
		t.Run(level.String()+" attestation and keymaster verify", func(t *testing.T) {
			result, err := appraise(t, level, level)
			require.NoError(t, err)
			assert.True(t, result.Verified)
		})
	}
}

// TestAppraiseAndroidKeyAttestation_AppraiserClock proves the Android chain
// is validated at the appraiser's injected time, not at wall-clock time, and
// that the result is stamped with that same time.
func TestAppraiseAndroidKeyAttestation_AppraiserClock(t *testing.T) {
	ctx := context.Background()
	policies := AndroidApplicationPolicies{"acme": {
		appraisaltest.FixtureApplicationPackage: {appraisaltest.FixtureApplicationDigest},
	}}
	wall := time.Now()

	t.Run("a leaf expired at the injected time is refused", func(t *testing.T) {
		injected := wall.Add(72 * time.Hour)
		app, root := androidAppraiser(t, WithAndroidApplications(policies), WithClock(func() time.Time { return injected }))
		chain, err := appraisaltest.AndroidKeyAttestation(root, appraisaltest.LockedVerifiedBoot())
		require.NoError(t, err)
		result, err := app.AppraiseAndroidKeyAttestation(ctx, "acme", &AppraiseAndroidKeyAttestationRequest{ChainDER: chain})
		assert.Nil(t, result)
		var refusal *EvidenceRefusedError
		require.True(t, errors.As(err, &refusal), "want EvidenceRefusedError, got %v", err)
		assert.Equal(t, AppraisalCheckAndroidKey, refusal.Check)
	})

	t.Run("a chain valid at the injected time but not now is accepted", func(t *testing.T) {
		notBefore, notAfter := wall.Add(-72*time.Hour), wall.Add(-48*time.Hour)
		injected := wall.Add(-60 * time.Hour)
		store, err := NewStore(StoreConfig{DAOs: dao.NewStoreFactory(newFaultKV())})
		require.NoError(t, err)
		app, err := NewAppraiser(store, WithAndroidApplications(policies), WithClock(func() time.Time { return injected }))
		require.NoError(t, err)
		root, err := appraisaltest.NewAuthorityValid("past-handset-root", notBefore, notAfter)
		require.NoError(t, err)
		_, err = app.PutEndorsement(ctx, "acme", &PutEndorsementRequest{
			Name: "past-handset-root", Kind: EndorsementAndroidRoot, CertificatePEM: root.CertificatePEM(),
		})
		require.NoError(t, err)
		chain, err := appraisaltest.AndroidKeyAttestationValid(root, appraisaltest.LockedVerifiedBoot(), notBefore, notAfter)
		require.NoError(t, err)
		result, err := app.AppraiseAndroidKeyAttestation(ctx, "acme", &AppraiseAndroidKeyAttestationRequest{ChainDER: chain})
		require.NoError(t, err)
		assert.True(t, result.Verified)
		assert.Equal(t, "past-handset-root", result.TrustAnchor)
		assert.True(t, injected.UTC().Equal(result.AppraisedAt), "AppraisedAt %v, want %v", result.AppraisedAt, injected.UTC())
	})
}

// android-root and ek-root anchor certificate chains, so each is stored as
// a CA certificate and never as a pinned public key.
func TestValidateEndorsement_DeviceRoots(t *testing.T) {
	ca, err := appraisaltest.NewAuthority("device root")
	require.NoError(t, err)
	pub, err := ca.PublicKeyPEM()
	require.NoError(t, err)

	for _, kind := range []EndorsementKind{EndorsementAndroidRoot, EndorsementEKRoot} {
		t.Run(string(kind), func(t *testing.T) {
			require.NoError(t, validateEndorsement(&PutEndorsementRequest{Name: "root", Kind: kind, CertificatePEM: ca.CertificatePEM()}))
			err := validateEndorsement(&PutEndorsementRequest{Name: "root", Kind: kind, PublicKeyPEM: pub})
			require.ErrorIs(t, err, ErrEndorsementInvalid)
			assert.Contains(t, err.Error(), string(kind))
		})
	}
}

func TestEvidenceRefusedError(t *testing.T) {
	cause := errors.New("chain does not anchor")
	err := error(&EvidenceRefusedError{Check: AppraisalCheckEKCertificate, Cause: cause})
	assert.ErrorIs(t, err, ErrEvidenceRefused)
	assert.ErrorIs(t, err, cause)
	assert.Equal(t, "attestation: ek-certificate refused: chain does not anchor", err.Error())
}

// ekAppraiser returns an Appraiser whose tenant "acme" endorses one ek-root
// and whose tenant "globex" endorses another, with both authorities.
func ekAppraiser(t *testing.T, opts ...Option) (app *Appraiser, acmeRoot, globexRoot *appraisaltest.Authority) {
	t.Helper()
	store, err := NewStore(StoreConfig{DAOs: dao.NewStoreFactory(newFaultKV())})
	require.NoError(t, err)
	app, err = NewAppraiser(store, opts...)
	require.NoError(t, err)
	endorse := func(tenant, name string) *appraisaltest.Authority {
		root, err := appraisaltest.NewAuthority(name)
		require.NoError(t, err)
		_, err = app.PutEndorsement(context.Background(), tenant, &PutEndorsementRequest{
			Name: name, Kind: EndorsementEKRoot, CertificatePEM: root.CertificatePEM(),
		})
		require.NoError(t, err)
		return root
	}
	return app, endorse("acme", "acme-ek-root"), endorse("globex", "globex-ek-root")
}

func TestAppraiseEKCertificate(t *testing.T) {
	ctx := context.Background()
	app, acmeRoot, globexRoot := ekAppraiser(t)

	requireRefused := func(t *testing.T, result *AttestationResult, err error) {
		t.Helper()
		assert.Nil(t, result)
		var refusal *EvidenceRefusedError
		require.True(t, errors.As(err, &refusal), "want EvidenceRefusedError, got %v", err)
		assert.Equal(t, AppraisalCheckEKCertificate, refusal.Check)
		assert.ErrorIs(t, err, ErrEvidenceRefused)
	}

	t.Run("an EK certificate under a supplied intermediate anchors in the tenant ek-root", func(t *testing.T) {
		intermediate, err := appraisaltest.NewIntermediateAuthority(acmeRoot, "acme-ek-intermediate")
		require.NoError(t, err)
		ekDER, err := appraisaltest.EKCertificate(intermediate, true)
		require.NoError(t, err)
		result, err := app.AppraiseEKCertificate(ctx, "acme", &AppraiseEKCertificateRequest{
			CertificateDER:   ekDER,
			IntermediatesDER: [][]byte{intermediate.Certificate.Raw},
		})
		require.NoError(t, err)
		assert.True(t, result.Verified)
		assert.Equal(t, "acme-ek-root", result.TrustAnchor)
		require.Len(t, result.Checks, 1)
		assert.Equal(t, AppraisalCheckEKCertificate, result.Checks[0].Name)
		assert.Equal(t, AppraisalPass, result.Checks[0].Outcome)
	})

	t.Run("an EK certificate under another tenant's ek-root is refused", func(t *testing.T) {
		ekDER, err := appraisaltest.EKCertificate(globexRoot, true)
		require.NoError(t, err)
		result, err := app.AppraiseEKCertificate(ctx, "acme", &AppraiseEKCertificateRequest{CertificateDER: ekDER})
		requireRefused(t, result, err)
	})

	t.Run("a certificate without the EK usage is refused", func(t *testing.T) {
		ekDER, err := appraisaltest.EKCertificate(acmeRoot, false)
		require.NoError(t, err)
		result, err := app.AppraiseEKCertificate(ctx, "acme", &AppraiseEKCertificateRequest{CertificateDER: ekDER})
		requireRefused(t, result, err)
	})

	t.Run("a trusted certificate with only anyExtendedKeyUsage is refused", func(t *testing.T) {
		ekDER, err := appraisaltest.EKCertificateAnyUsage(acmeRoot)
		require.NoError(t, err)
		result, err := app.AppraiseEKCertificate(ctx, "acme", &AppraiseEKCertificateRequest{CertificateDER: ekDER})
		requireRefused(t, result, err)
	})
}

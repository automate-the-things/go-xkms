package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// serviceSigner signs with a key the XKMSService holds, so a CoRIM is signed
// by the tenant's repository signing key without its private half leaving
// the backend.
type serviceSigner struct {
	ctx    context.Context
	svc    *xkms.XKMSService
	keyID  string
	public crypto.PublicKey
}

func (s *serviceSigner) Public() crypto.PublicKey { return s.public }

func (s *serviceSigner) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	resp, err := s.svc.Sign(s.ctx, &transport.SignRequest{
		Backend: "software", KeyID: s.keyID, Data: digest, DataIsDigest: true,
	})
	if err != nil {
		return nil, err
	}
	return resp.Signature, nil
}

// TestServer_StoresARepositorySignedCoRIM proves the Appraiser server.New
// composes resolves a repository's signing key through the XKMSService: a
// CoRIM signed by the tenant's release key is stored, and one signed by any
// other key is refused rather than failing as a missing configuration.
func TestServer_StoresARepositorySignedCoRIM(t *testing.T) {
	cfg := createMinimalConfig(t)
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
	svc := srv.XKMSService()
	require.NotNil(t, svc)
	ctx := systemCallerCtx()

	// Before the tenant has its release key, a repository-signed CoRIM is a
	// stable failed-precondition answer, not an internal error.
	early, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	earlySigned, err := appraisaltest.SignCoRIM(appraisaltest.PCRValues(0, 7), early, nil)
	require.NoError(t, err)
	_, err = svc.PutAttestationReferenceValues(ctx, &appraisal.PutReferenceValuesRequest{
		Name: "no-release-key", Repository: "acme/app", SignedCoRIM: earlySigned,
	})
	require.Error(t, err)
	class, ok := apierrors.AttestationAppraisalClassOf(err)
	require.True(t, ok, "%v must classify", err)
	assert.Equal(t, apierrors.ClassFailedPrecondition, class)

	resp, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: appraisal.ReleaseSigningKeyID, Backend: "software", KeyType: "signing", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(resp.PublicKeyPEM))
	require.NotNil(t, block)
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	release := &serviceSigner{ctx: ctx, svc: svc, keyID: appraisal.ReleaseSigningKeyID, public: pub}

	pcrs := appraisaltest.PCRValues(0, 7)
	signed, err := appraisaltest.SignCoRIM(pcrs, release, nil)
	require.NoError(t, err)
	_, err = svc.PutAttestationReferenceValues(ctx, &appraisal.PutReferenceValuesRequest{
		Name: "baseline", Repository: "acme/app", SignedCoRIM: signed,
	})
	require.NoError(t, err)
	record, err := svc.GetAttestationReferenceValues(ctx, &appraisal.GetReferenceValuesRequest{Name: "baseline"})
	require.NoError(t, err)
	assert.Equal(t, "acme/app", record.Repository)

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	forged, err := appraisaltest.SignCoRIM(pcrs, other, nil)
	require.NoError(t, err)
	_, err = svc.PutAttestationReferenceValues(ctx, &appraisal.PutReferenceValuesRequest{
		Name: "forged", Repository: "acme/app", SignedCoRIM: forged,
	})
	require.ErrorIs(t, err, appraisal.ErrSigningKeyRefused)
	var cfgErr *appraisal.ConfigError
	assert.NotErrorAs(t, err, &cfgErr)
}

// TestServer_RemovedPlatformRootAnchorsNoAK proves the Appraiser
// server.New composes reads the platform trust-root store: an ak-root the
// tenant endorses but the store has removed anchors no attestation key.
func TestServer_RemovedPlatformRootAnchorsNoAK(t *testing.T) {
	cfg := createMinimalConfig(t)
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
	svc := srv.XKMSService()
	require.NotNil(t, svc)
	require.NotNil(t, srv.trustRoots)
	ctx := systemCallerCtx()

	akCA, err := appraisaltest.NewAuthority("platform ak-root")
	require.NoError(t, err)
	ak, err := appraisaltest.IssueAttestationKey(akCA, true)
	require.NoError(t, err)
	_, err = svc.PutAttestationEndorsement(ctx, &appraisal.PutEndorsementRequest{
		Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM(),
	})
	require.NoError(t, err)

	appraise := func() *appraisal.AttestationResult {
		t.Helper()
		pcrs := appraisaltest.PCRValues(0, 7)
		quote, err := appraisaltest.SignQuote(ak, pcrs, []byte("n"))
		require.NoError(t, err)
		result, err := svc.AppraiseAttestationQuote(ctx, &appraisal.AppraiseQuoteRequest{
			AKCertificatePEM: ak.CertificatePEM(),
			Quote:            quote.Attest,
			Signature:        quote.Signature,
			Nonce:            []byte("n"),
			PCRs:             pcrs,
		})
		require.NoError(t, err)
		return result
	}
	akOutcome := func(r *appraisal.AttestationResult) appraisal.AppraisalOutcome {
		for _, c := range r.Checks {
			if c.Name == appraisal.AppraisalCheckAKCertificate {
				return c.Outcome
			}
		}
		return ""
	}
	require.Equal(t, appraisal.AppraisalPass, akOutcome(appraise()), "the endorsed ak-root anchors the AK")

	require.NoError(t, srv.trustRoots.Add(ctx, akCA.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeGeneral}))
	require.NoError(t, srv.trustRoots.Delete(ctx, truststore.Fingerprint(akCA.Certificate)))
	assert.NotEqual(t, appraisal.AppraisalPass, akOutcome(appraise()), "a removed platform root still anchored the AK")
}

// The served appraiser is given the CA's TPM endorsement intermediate, so
// an EK the CA issued classes as platform-rooted; a CA without one gives
// the appraiser none.
func TestServer_AppraiserEndorsementIntermediateIsTheCAs(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		cfg := createMinimalConfig(t)
		cfg.CA = testFirstBootCAConfig()
		cfg.CA.Identity = append(cfg.CA.Identity, ca.Identity{
			Valid:             1,
			Subject:           ca.Subject{CommonName: "pkg/server test TPM endorsement CA", Organization: "go-xkms", Country: "US"},
			Purpose:           ca.IdentityPurposeTPMEndorsement,
			MaxPathLengthZero: true,
			Keys: []*types.KeyConfig{{
				KeyAlgorithm: types.AlgorithmECDSA,
				ECCConfig:    &types.ECCConfig{Curve: types.CurveP256},
			}},
		})
		srv, err := New(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
		// A quote by an AK tied to an EK the CA issued, through the served
		// appraiser: only an appraiser given the CA's intermediate at
		// startup classes it platform-rooted.
		svc := srv.XKMSService()
		require.NotNil(t, svc)
		ctx := systemCallerCtx()
		issuer, ok := srv.ca.(interface {
			IssueEKCertificate(ctx context.Context, request *ca.CertificateRequest, ekPubKey crypto.PublicKey) (*x509.Certificate, error)
		})
		require.True(t, ok, "the server's CA issues EK certificates")
		ekKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		ek, err := issuer.IssueEKCertificate(ctx, &ca.CertificateRequest{
			TenantID:           "system",
			Subject:            ca.Subject{CommonName: "tpm-ek", Organization: "Test Organization"},
			ProdModel:          "model-1",
			ProdSerial:         "serial-1",
			PermanentID:        "perm-1",
			TPMManufacturer:    "id:49424D00",
			TPMModel:           "SW   TPM",
			TPMFirmwareVersion: "8217.4131",
			TPMSpecification:   &ca.TCGTPMSpecification{Family: "2.0", Level: 0, Revision: 138},
		}, &ekKey.PublicKey)
		require.NoError(t, err)
		akCA, err := appraisaltest.NewAuthority("served ak-root")
		require.NoError(t, err)
		_, err = svc.PutAttestationEndorsement(ctx, &appraisal.PutEndorsementRequest{
			Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM(),
		})
		require.NoError(t, err)
		ak, err := appraisaltest.IssueAttestationKeyNamingEK(akCA, ek)
		require.NoError(t, err)
		pcrs := appraisaltest.PCRValues(0, 7)
		quote, err := appraisaltest.SignQuote(ak, pcrs, []byte("n"))
		require.NoError(t, err)
		result, err := svc.AppraiseAttestationQuote(ctx, &appraisal.AppraiseQuoteRequest{
			AKCertificatePEM: ak.CertificatePEM(),
			EKCertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ek.Raw}),
			Quote:            quote.Attest,
			Signature:        quote.Signature,
			Nonce:            []byte("n"),
			PCRs:             pcrs,
		})
		require.NoError(t, err)
		assert.Equal(t, claims.RootPlatformRooted, result.RootClass)
	})
	t.Run("none", func(t *testing.T) {
		cfg := createMinimalConfig(t)
		cfg.CA = testFirstBootCAConfig()
		srv, err := New(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
		got, err := srv.endorsementIntermediate()
		require.NoError(t, err)
		assert.Nil(t, got)
	})
}

// attestation.results names its key by reference: xkmsd resolves it in the
// key store and the issued results verify under that backend key's public
// key, so the Verifier signs through the backend, not a key file.
func TestServer_ResultKeyResolvesInTheKeyStore(t *testing.T) {
	cfg := createMinimalConfig(t)
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
	svc := srv.XKMSService()
	require.NotNil(t, svc)
	ctx := systemCallerCtx()

	resp, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: "verifier-results", Backend: "software", KeyType: "signing", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(resp.PublicKeyPEM))
	require.NotNil(t, block)
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)

	resolve := resultKeyResolver(ctx, svc)
	for _, backendName := range []string{"software", ""} {
		signer, err := resolve(backendName, "verifier-results")
		require.NoError(t, err, "backend %q", backendName)
		assert.True(t, pub.(*ecdsa.PublicKey).Equal(signer.Public()), "backend %q", backendName)
	}

	att := &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "software", KeyID: "verifier-results",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	iss, err := att.ResultIssuer(resolve)
	require.NoError(t, err)
	tokens, err := iss.IssueResults("tenant-a", &appraisal.AttestationResult{Checks: []appraisal.AppraisalCheck{
		{Name: appraisal.AppraisalCheckAKCertificate, Outcome: appraisal.AppraisalPass},
	}})
	require.NoError(t, err)
	require.Len(t, tokens, 1)
	_, err = results.Verify(tokens[0], pub, cryptoagility.Name(types.SigECDSAWithSHA256), time.Now())
	require.NoError(t, err)

	_, err = resolve("software", "absent")
	require.ErrorIs(t, err, errResultKeyNotFound)
	_, err = resolve("no-such-backend", "verifier-results")
	require.ErrorIs(t, err, xkms.ErrBackendNotFound)
	_, err = resultKeyResolver(ctx, nil)("software", "verifier-results")
	require.ErrorIs(t, err, errNoResultKeyStore)

	// A key the store does not hold stops the appraiser's build.
	srv.config.Attestation = &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "software", KeyID: "absent",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	_, err = srv.buildAttestationAppraiser(svc)
	require.ErrorIs(t, err, config.ErrAttestationResults)
	require.ErrorIs(t, err, errResultKeyNotFound)
}

// resultKeyIssuer starts a server holding the results key verifier-results
// and returns its service and the result issuer built over that key.
func resultKeyIssuer(t *testing.T) (*xkms.XKMSService, appraisal.ResultIssuer) {
	t.Helper()
	cfg := createMinimalConfig(t)
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
	svc := srv.XKMSService()
	require.NotNil(t, svc)
	ctx := systemCallerCtx()
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: "verifier-results", Backend: "software", KeyType: "signing", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	att := &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "software", KeyID: "verifier-results",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	iss, err := att.ResultIssuer(resultKeyResolver(ctx, svc))
	require.NoError(t, err)
	require.NotNil(t, iss)
	return svc, iss
}

// TestServer_ResultKeyResolverNeedsNoCaller (#2664): the server builds the
// results issuer from a context with no identity (attestation_appraiser.go),
// so the resolver and every result signature must work without a caller: the
// system key is resolved by tenant, never through an identity-gated verb.
func TestServer_ResultKeyResolverNeedsNoCaller(t *testing.T) {
	svc, _ := resultKeyIssuer(t)
	att := &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "software", KeyID: "verifier-results",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	iss, err := att.ResultIssuer(resultKeyResolver(context.Background(), svc))
	require.NoError(t, err)
	tokens, err := issueOneResult(iss)
	require.NoError(t, err)
	require.Len(t, tokens, 1)

	signer, err := resultKeyResolver(context.Background(), svc)("software", "verifier-results")
	require.NoError(t, err)
	_, err = results.Verify(tokens[0], signer.Public(), cryptoagility.Name(types.SigECDSAWithSHA256), time.Now())
	require.NoError(t, err, "the result is signed by the system results key")
}

// issueOneResult signs one attestation result through iss.
func issueOneResult(iss appraisal.ResultIssuer) ([]string, error) {
	return iss.IssueResults("tenant-a", &appraisal.AttestationResult{Checks: []appraisal.AppraisalCheck{
		{Name: appraisal.AppraisalCheckAKCertificate, Outcome: appraisal.AppraisalPass},
	}})
}

// TestServer_ResultKeyStateAdmitsEverySignature: a results key disabled or
// revoked after startup signs no further attestation result.
func TestServer_ResultKeyStateAdmitsEverySignature(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(svc *xkms.XKMSService) error
		status keypolicy.Status
	}{
		"disabled": {func(svc *xkms.XKMSService) error {
			_, err := svc.UpdateKeyStatus(systemCallerCtx(), &transport.UpdateKeyStatusRequest{
				Backend: "software", KeyID: "verifier-results", Status: transport.KeyStatusDisabled,
			})
			return err
		}, keypolicy.StatusDisabled},
		"revoked": {func(svc *xkms.XKMSService) error {
			_, err := svc.RevokeKey(systemCallerCtx(), &transport.RevokeKeyRequest{
				Backend: "software", KeyID: "verifier-results", Reason: "compromised",
			})
			return err
		}, keypolicy.StatusRevoked},
	} {
		t.Run(name, func(t *testing.T) {
			svc, iss := resultKeyIssuer(t)
			tokens, err := issueOneResult(iss)
			require.NoError(t, err)
			require.Len(t, tokens, 1)

			require.NoError(t, tc.change(svc))
			tokens, err = issueOneResult(iss)
			var unavailable *keypolicy.KeyUnavailableError
			require.ErrorAs(t, err, &unavailable)
			assert.Equal(t, tc.status, unavailable.Status)
			assert.Empty(t, tokens)
		})
	}
}

// TestServer_ResultKeyPolicyAdmitsEverySignature: a key policy that refuses
// signing refuses the result signature.
func TestServer_ResultKeyPolicyAdmitsEverySignature(t *testing.T) {
	svc, iss := resultKeyIssuer(t)
	_, err := svc.SetKeyPolicy(systemCallerCtx(), &transport.SetKeyPolicyRequest{
		Backend: "software", KeyID: "verifier-results",
		Policy: &transport.KeyPolicy{AllowedOperations: []transport.KeyUsage{transport.KeyUsageVerify}},
	})
	require.NoError(t, err)
	tokens, err := issueOneResult(iss)
	var denied *keypolicy.PolicyDeniedError
	require.ErrorAs(t, err, &denied)
	assert.Empty(t, tokens)
}

// TestServer_ResultKeyRotationKeepsResultsVerifiable (#2909): the results
// key rotates in the key store between two results; the issuer signs the
// second with the new version, each result's kid names its version, and a
// relying party holding both versions' public keys verifies both.
func TestServer_ResultKeyRotationKeepsResultsVerifiable(t *testing.T) {
	svc, iss := resultKeyIssuer(t)
	ctx := systemCallerCtx()
	signer, err := resultKeyResolver(ctx, svc)("software", "verifier-results")
	require.NoError(t, err)
	oldPub := signer.Public()
	before, err := issueOneResult(iss)
	require.NoError(t, err)
	require.Len(t, before, 1)

	_, err = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "verifier-results"})
	require.NoError(t, err)
	newPub := signer.Public()
	require.False(t, oldPub.(*ecdsa.PublicKey).Equal(newPub), "rotation kept the public key")
	after, err := issueOneResult(iss)
	require.NoError(t, err)
	require.Len(t, after, 1)

	sig := cryptoagility.Name(types.SigECDSAWithSHA256)
	keys := []crypto.PublicKey{oldPub, newPub}
	for _, token := range []string{before[0], after[0]} {
		_, err := results.VerifyWithKeys(token, keys, sig, time.Now())
		require.NoError(t, err)
	}
	_, err = results.Verify(after[0], newPub, sig, time.Now())
	require.NoError(t, err)
	_, err = results.VerifyWithKeys(after[0], []crypto.PublicKey{oldPub}, sig, time.Now())
	require.ErrorIs(t, err, results.ErrUnknownKey)
}

// TestServer_ResultKeyDisabledBeforeStartupFailsClosed (#2910): a results
// key disabled before the appraiser is built stops the build with the key's
// state in the error, so xkmsd does not start with an issuer that cannot
// sign.
func TestServer_ResultKeyDisabledBeforeStartupFailsClosed(t *testing.T) {
	cfg := createMinimalConfig(t)
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
	svc := srv.XKMSService()
	require.NotNil(t, svc)
	ctx := systemCallerCtx()
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: "verifier-results", Backend: "software", KeyType: "signing", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	_, err = svc.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{
		Backend: "software", KeyID: "verifier-results", Status: transport.KeyStatusDisabled,
	})
	require.NoError(t, err)

	srv.config.Attestation = &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "software", KeyID: "verifier-results",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	appraiser, err := srv.buildAttestationAppraiser(svc)
	require.Nil(t, appraiser)
	require.ErrorIs(t, err, config.ErrAttestationResults)
	var unavailable *keypolicy.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, keypolicy.StatusDisabled, unavailable.Status)
}

// TestServer_AppraiserWithoutTrustRootStoreFailsClosed: xkmsd builds no
// attestation appraiser without the platform trust-root store, whose
// withdrawals it applies, as compose.Build refuses to; a withdrawn root is
// never taken as trusted for want of the store.
func TestServer_AppraiserWithoutTrustRootStoreFailsClosed(t *testing.T) {
	cfg := createMinimalConfig(t)
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
	svc := srv.XKMSService()

	appraiser, err := srv.buildAttestationAppraiser(svc)
	require.NoError(t, err)
	require.NotNil(t, appraiser, "with the store the appraiser builds")

	stored := srv.trustRoots
	srv.trustRoots = nil
	t.Cleanup(func() { srv.trustRoots = stored })
	appraiser, err = srv.buildAttestationAppraiser(svc)
	require.ErrorIs(t, err, errNoTrustRootStore)
	assert.Nil(t, appraiser)
}

// TestServer_RepositoryCoRIMWithoutReleaseKey proves a repository-signed
// CoRIM for a tenant without its release key is a stable failed-precondition
// answer, not an internal error.
// TestServer_AppraisesAnAndroidKeyAttestation drives server.New's composed
// Appraiser: a locked device's key attestation naming an application is
// verified under the tenant's android-root endorsement.

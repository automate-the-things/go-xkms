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
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aead"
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
	ctx := context.Background()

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
	ctx := context.Background()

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
	ctx := context.Background()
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
			_, err := svc.UpdateKeyStatus(context.Background(), &transport.UpdateKeyStatusRequest{
				Backend: "software", KeyID: "verifier-results", Status: transport.KeyStatusDisabled,
			})
			return err
		}, keypolicy.StatusDisabled},
		"revoked": {func(svc *xkms.XKMSService) error {
			_, err := svc.RevokeKey(context.Background(), &transport.RevokeKeyRequest{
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
	_, err := svc.SetKeyPolicy(context.Background(), &transport.SetKeyPolicyRequest{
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
	ctx := context.Background()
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
	ctx := context.Background()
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

// restartWithResultKey starts a server, lets prepare change the results key
// verifier-results it generates, shuts the server down and starts a fresh
// Server.New over the same persisted state with that key configured as the
// results key: the startup probe then resolves the key against the stored
// key-policy and key-version records, not a test-time rewiring.
func restartWithResultKey(t *testing.T, prepare func(ctx context.Context, svc *xkms.XKMSService)) (*Server, error) {
	t.Helper()
	cfg := createMinimalConfig(t)
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	svc := srv.XKMSService()
	require.NotNil(t, svc)
	ctx := context.Background()
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: "verifier-results", Backend: "software", KeyType: "signing", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	prepare(ctx, svc)
	require.NoError(t, srv.Shutdown())

	cfg.Attestation = &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "software", KeyID: "verifier-results",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	restarted, err := New(cfg)
	if err == nil {
		t.Cleanup(func() { require.NoError(t, restarted.Shutdown()) })
	}
	return restarted, err
}

// TestNew_RestartWithDisabledResultKeyFailsClosed (#3233): a results key
// disabled before a restart stops the fresh Server.New: the startup probe
// reads the persisted key policy.
func TestNew_RestartWithDisabledResultKeyFailsClosed(t *testing.T) {
	srv, err := restartWithResultKey(t, func(ctx context.Context, svc *xkms.XKMSService) {
		_, err := svc.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{
			Backend: "software", KeyID: "verifier-results", Status: transport.KeyStatusDisabled,
		})
		require.NoError(t, err)
	})
	require.Nil(t, srv)
	require.ErrorIs(t, err, config.ErrAttestationResults)
	var unavailable *keypolicy.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, keypolicy.StatusDisabled, unavailable.Status)
}

// TestNew_RestartWithRotatedResultKeyStarts (#3233): a results key rotated
// and its first version retired before a restart starts the fresh
// Server.New and signs with the current version: the startup probe reads
// the persisted key versions.
func TestNew_RestartWithRotatedResultKeyStarts(t *testing.T) {
	var rotated crypto.PublicKey
	srv, err := restartWithResultKey(t, func(ctx context.Context, svc *xkms.XKMSService) {
		resp, err := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "verifier-results"})
		require.NoError(t, err)
		block, _ := pem.Decode([]byte(resp.PublicKeyPEM))
		require.NotNil(t, block)
		rotated, err = x509.ParsePKIXPublicKey(block.Bytes)
		require.NoError(t, err)
		_, err = svc.RetireKeyVersion(ctx, &transport.KeyVersionRequest{
			Backend: "software", KeyID: "verifier-results", Version: 1,
		})
		require.NoError(t, err)
	})
	require.NoError(t, err)
	svc := srv.XKMSService()
	require.NotNil(t, svc)
	// The restarted server's own appraiser signs the result: an appraisal
	// that verifies nothing is still a signed result.
	appraiser := svc.AttestationAppraiser()
	require.NotNil(t, appraiser)
	result, err := appraiser.AppraiseQuote(context.Background(), "", &appraisal.AppraiseQuoteRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, result.Results, "the restarted appraiser signs its results")
	for _, token := range result.Results {
		_, err = results.Verify(token, rotated, cryptoagility.Name(types.SigECDSAWithSHA256), time.Now())
		require.NoError(t, err)
	}
}

// TestNew_FailedRestartDetachesTheNonceStore pins that a construction that
// fails after the AEAD nonce guard's store was attached detaches it before
// the storage closes: a later claim in the same process must not reach the
// closed storage.
func TestNew_FailedRestartDetachesTheNonceStore(t *testing.T) {
	srv, err := restartWithResultKey(t, func(ctx context.Context, svc *xkms.XKMSService) {
		_, err := svc.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{
			Backend: "software", KeyID: "verifier-results", Status: transport.KeyStatusDisabled,
		})
		require.NoError(t, err)
	})
	require.Nil(t, srv)
	require.Error(t, err)
	guard, err := aead.SharedAEADNonceGuard()
	require.NoError(t, err)
	require.NoError(t, guard.UseContext(context.Background(),
		[]byte("failed-restart-nonce-key"), []byte("failed-restart-nonce")))
}

// TestServer_ResultKeyProbeLeavesABorrowedServiceAlone pins that neither a
// build without a results key nor the results key probe changes the stores
// of a service the server did not build: the probe refuses one that carries
// no admission records, and otherwise reads the records it carries, on
// failure and on success alike.
func TestServer_ResultKeyProbeLeavesABorrowedServiceAlone(t *testing.T) {
	cfg := createMinimalConfig(t)
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
	own := srv.XKMSService()
	require.NotNil(t, own)
	ctx := context.Background()
	_, err = own.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: "verifier-results", Backend: "software", KeyType: "signing", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	_, err = own.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{
		Backend: "software", KeyID: "verifier-results", Status: transport.KeyStatusDisabled,
	})
	require.NoError(t, err)

	borrowed, err := xkms.NewService(&xkms.ServiceConfig{Backends: srv.backends, DefaultBackend: srv.defaultBackendName})
	require.NoError(t, err)

	srv.config.Attestation = nil
	_, err = srv.buildAttestationAppraiser(borrowed)
	require.NoError(t, err)
	assert.Nil(t, borrowed.KeyVersionStore(), "the probe set a borrowed service's key-version store")
	assert.Nil(t, borrowed.KeyPolicyStore(), "the probe set a borrowed service's key-policy store")

	srv.config.Attestation = &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "software", KeyID: "verifier-results",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	_, err = srv.buildAttestationAppraiser(borrowed)
	require.ErrorIs(t, err, errResultKeyStoresMissing, "a borrowed service without admission records is refused, not admitted unchecked")
	assert.Nil(t, borrowed.KeyVersionStore())
	assert.Nil(t, borrowed.KeyPolicyStore())

	// With its own records, the borrowed service's key resolves under them
	// and its stores stay the ones it carried.
	versions, policies := own.KeyVersionStore(), own.KeyPolicyStore()
	require.NotNil(t, versions)
	require.NotNil(t, policies)
	borrowed.SetKeyVersionStore(versions)
	borrowed.SetKeyPolicyStore(policies)
	_, err = srv.buildAttestationAppraiser(borrowed)
	var unavailable *keypolicy.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable, "the probe reads the borrowed service's persisted key state")
	assert.Same(t, versions, borrowed.KeyVersionStore())
	assert.Same(t, policies, borrowed.KeyPolicyStore())

	_, err = own.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{
		Backend: "software", KeyID: "verifier-results", Status: transport.KeyStatusEnabled,
	})
	require.NoError(t, err)
	_, err = srv.buildAttestationAppraiser(borrowed)
	require.NoError(t, err)
	assert.Same(t, versions, borrowed.KeyVersionStore(), "a successful probe left a borrowed service's key-version store")
	assert.Same(t, policies, borrowed.KeyPolicyStore(), "a successful probe left a borrowed service's key-policy store")
}

// TestNew_ResultKeySignsInThePublishedService (#3233): a server that finds
// the process-wide service already built publishes its keys through that
// service, so its result issuer resolves and signs the results key there.
func TestNew_ResultKeySignsInThePublishedService(t *testing.T) {
	first := createMinimalConfig(t)
	first.CA = testFirstBootCAConfig()
	srv1, err := New(first)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv1.Shutdown()) })
	published := srv1.XKMSService()
	require.NotNil(t, published)
	ctx := context.Background()
	resp, err := published.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: "verifier-results", Backend: "software", KeyType: "signing", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(resp.PublicKeyPEM))
	require.NotNil(t, block)
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)

	second := createMinimalConfig(t)
	second.CA = testFirstBootCAConfig()
	second.Attestation = &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "software", KeyID: "verifier-results",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	srv2, err := New(second)
	require.NoError(t, err, "the results key resolves in the service the server publishes")
	t.Cleanup(func() { require.NoError(t, srv2.Shutdown()) })
	require.Same(t, published, srv2.XKMSService())

	appraiser := srv2.XKMSService().AttestationAppraiser()
	require.NotNil(t, appraiser)
	result, err := appraiser.AppraiseQuote(ctx, "", &appraisal.AppraiseQuoteRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, result.Results)
	for _, token := range result.Results {
		_, err = results.Verify(token, pub, cryptoagility.Name(types.SigECDSAWithSHA256), time.Now())
		require.NoError(t, err, "the result verifies under the published key")
	}
}

// TestNew_ResultKeyResolvesUnderTheRunningServicesRecords (#3233): a
// server that finds the service another server built and publishes resolves
// its results key under that service's own key-version and key-policy
// records, the ones its key material belongs with: a key the running
// service disabled refuses the start, and the service keeps its stores.
func TestNew_ResultKeyResolvesUnderTheRunningServicesRecords(t *testing.T) {
	first := createMinimalConfig(t)
	first.CA = testFirstBootCAConfig()
	srv1, err := New(first)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv1.Shutdown()) })
	published := srv1.XKMSService()
	require.NotNil(t, published)
	ctx := context.Background()
	_, err = published.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID: "verifier-results", Backend: "software", KeyType: "signing", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	_, err = published.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{
		Backend: "software", KeyID: "verifier-results", Status: transport.KeyStatusDisabled,
	})
	require.NoError(t, err)
	versions, policies := published.KeyVersionStore(), published.KeyPolicyStore()

	// The second server's own datastore holds no record of the key: were
	// its stores swapped in, the disabled key would be admitted.
	second := createMinimalConfig(t)
	second.CA = testFirstBootCAConfig()
	second.Attestation = &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "software", KeyID: "verifier-results",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	srv2, err := New(second)
	require.Nil(t, srv2)
	var unavailable *keypolicy.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable, "a key the running service disabled must not sign")
	assert.Same(t, versions, published.KeyVersionStore())
	assert.Same(t, policies, published.KeyPolicyStore())
}

// TestNew_FailedStartLeavesThePublishedServiceStores proves a second
// server whose start fails, at the results-key probe or at a step after it,
// leaves the key-version and key-policy stores of the service a running
// server publishes as they were: no step that can fail runs after this
// server's stores reach that service.
func TestNew_FailedStartLeavesThePublishedServiceStores(t *testing.T) {
	first := createMinimalConfig(t)
	first.CA = testFirstBootCAConfig()
	srv1, err := New(first)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv1.Shutdown()) })
	published := srv1.XKMSService()
	require.NotNil(t, published)
	versions, policies := published.KeyVersionStore(), published.KeyPolicyStore()
	require.NotNil(t, versions)
	require.NotNil(t, policies)

	probe := createMinimalConfig(t)
	probe.CA = testFirstBootCAConfig()
	probe.Attestation = &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "software", KeyID: "no-such-results-key",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	srv2, err := New(probe)
	require.Nil(t, srv2)
	require.ErrorIs(t, err, config.ErrAttestationResults)
	assert.Same(t, versions, published.KeyVersionStore())
	assert.Same(t, policies, published.KeyPolicyStore())

	anchors := createMinimalConfig(t)
	anchors.CA = testFirstBootCAConfig()
	anchors.Attestation = &config.AttestationConfig{Formats: map[string]*truststore.Config{"tpm": nil}}
	srv3, err := New(anchors)
	require.Nil(t, srv3)
	require.ErrorIs(t, err, config.ErrAttestationTrustStoreMissing)
	assert.Same(t, versions, published.KeyVersionStore(), "a start failing after the probe left its key-version store in the running service")
	assert.Same(t, policies, published.KeyPolicyStore(), "a start failing after the probe left its key-policy store in the running service")
}

// TestServer_RepositoryCoRIMWithoutReleaseKey proves a repository-signed
// CoRIM for a tenant without its release key is a stable failed-precondition
// answer, not an internal error.
// TestServer_AppraisesAnAndroidKeyAttestation drives server.New's composed
// Appraiser: a locked device's key attestation naming an application is
// verified under the tenant's android-root endorsement.

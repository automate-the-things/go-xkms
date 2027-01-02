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

package image

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// The CA plugs into VerifierConfig.Revocations as is, with no adapter.
var _ RevocationSource = (*ca.CA)(nil)

// errTestRevocations is the error a failing testRevocations answers with.
var errTestRevocations = errors.New("test: revocation store unavailable")

// testRevocations answers every certificate with the same revocation and
// counts the questions. The zero value has revoked nothing.
type testRevocations struct {
	revokedAt time.Time
	revoked   bool
	err       error
	asked     int
}

func (r *testRevocations) RevokedAt(context.Context, *x509.Certificate) (time.Time, bool, error) {
	r.asked++
	return r.revokedAt, r.revoked, r.err
}

// newSignerCA returns an initialized CA over in-memory stores and its root.
func newSignerCA(t *testing.T) (*ca.CA, *x509.Certificate) {
	t.Helper()
	keys, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: keys, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	certificates, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)

	config := ca.DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Image Signer Root CA"
	config.Identity[0].Keys[0].KeyType = "CA"
	authority, err := ca.NewFromMultiIdentityConfig(&ca.MultiIdentityParams{
		Config:           config,
		KeyStore:         backend,
		BackendForStore:  func(string, types.StoreType) (xkms.Backend, error) { return backend, nil },
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        certificates,
	})
	require.NoError(t, err)
	require.NoError(t, authority.Init(t.Context()))
	issuer, ok := authority.(*ca.CA)
	require.True(t, ok)
	root, err := issuer.CACertificate()
	require.NoError(t, err)
	return issuer, root
}

// caSignerFixture is a signerFixture whose image signer is certified by a
// real CA, which is also the verifier's revocation source.
type caSignerFixture struct {
	*signerFixture
	ca          *ca.CA
	root        *x509.Certificate
	signerKey   crypto.Signer
	certificate *x509.Certificate
}

func newCASignerFixture(t *testing.T) *caSignerFixture {
	t.Helper()
	f := &caSignerFixture{signerFixture: newSignerFixture(t, registryConfig{referrers: true})}
	f.ca, f.root = newSignerCA(t)
	f.signerKey = kms(newECDSAKey(t))
	certificate, err := RequestCodeSigningCertificate(t.Context(), f.ca, f.signerKey, "tenant-a", "image signer")
	require.NoError(t, err)
	f.certificate = certificate
	return f
}

// sign pushes an attestation of f's image by the CA-certified key, with an
// RFC 3161 timestamp of the present when timestamped is set.
func (f *caSignerFixture) sign(t *testing.T, timestamped bool) {
	t.Helper()
	cfg := &SignerConfig{
		Signer:      f.signerKey,
		Certificate: f.certificate,
		Chain:       []*x509.Certificate{f.root},
		Registry:    f.client,
		Log:         &tlogRecorder{},
	}
	if timestamped {
		cfg.Timestamper = newTestTSA(t, f.pki, tsaConfig{}).client(t)
	}
	signer, err := NewSigner(cfg)
	require.NoError(t, err)
	_, err = signer.SignImage(t.Context(), f.ref, nil)
	require.NoError(t, err)
}

// revoke has the CA revoke the signer's certificate.
func (f *caSignerFixture) revoke(t *testing.T) {
	t.Helper()
	require.NoError(t, f.ca.RevokeCert(t.Context(), f.certificate, ca.RevokeOptions{Reason: ca.ReasonKeyCompromise}))
}

// verify verifies f's image under the CA's root and revocations.
func (f *caSignerFixture) verify(t *testing.T) (*VerificationResult, error) {
	t.Helper()
	return f.verifier(t, VerifierConfig[purpose]{
		Roots:          &testRoots{byPurpose: map[purpose][]*x509.Certificate{testPurpose: {f.root}}},
		TimestampRoots: f.pki.pool,
		Revocations:    f.ca,
	}).VerifyImage(t.Context(), f.ref)
}

func TestNewVerifier_RequiresRevocations(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	cfg := VerifierConfig[purpose]{Registry: f.client, Roots: f.pki.roots(), Purpose: testPurpose}

	verifier, err := NewVerifier(&cfg)
	require.ErrorIs(t, err, ErrRevocationsRequired)
	assert.Nil(t, verifier)

	cfg.Revocations = &testRevocations{}
	verifier, err = NewVerifier(&cfg)
	require.NoError(t, err)
	assert.NotNil(t, verifier)
}

// TestNewVerifier_RefusesNilPointerRevocations: a nil pointer in the
// interface is not a nil interface, but it is no revocation source either.
func TestNewVerifier_RefusesNilPointerRevocations(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	for name, source := range map[string]RevocationSource{
		"nil CA":        (*ca.CA)(nil),
		"nil test type": (*testRevocations)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			verifier, err := NewVerifier(&VerifierConfig[purpose]{
				Registry:    f.client,
				Roots:       f.pki.roots(),
				Purpose:     testPurpose,
				Revocations: source,
			})
			require.ErrorIs(t, err, ErrRevocationsRequired)
			assert.Nil(t, verifier)
		})
	}
}

// valueRevocations is a RevocationSource that is not a pointer.
type valueRevocations struct{}

func (valueRevocations) RevokedAt(context.Context, *x509.Certificate) (time.Time, bool, error) {
	return time.Time{}, false, nil
}

func TestNewVerifier_AcceptsNonNilRevocations(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	issuer, _ := newSignerCA(t)
	for name, source := range map[string]RevocationSource{
		"CA":      issuer,
		"pointer": &testRevocations{},
		"value":   valueRevocations{},
	} {
		t.Run(name, func(t *testing.T) {
			verifier, err := NewVerifier(&VerifierConfig[purpose]{
				Registry:    f.client,
				Roots:       f.pki.roots(),
				Purpose:     testPurpose,
				Revocations: source,
			})
			require.NoError(t, err)
			assert.NotNil(t, verifier)
		})
	}
}

func TestVerifier_RefusesSignerRevokedBeforeSigningTime(t *testing.T) {
	f := newCASignerFixture(t)
	f.revoke(t)
	f.sign(t, true)

	result, err := f.verify(t)
	require.ErrorIs(t, err, ErrNoValidAttestation)
	require.ErrorIs(t, err, ErrSignerRevoked)
	assert.Nil(t, result)
}

func TestVerifier_AcceptsTimestampBeforeRevocation(t *testing.T) {
	f := newCASignerFixture(t)
	f.sign(t, true)
	result, err := f.verify(t)
	require.NoError(t, err, "precondition: the image verifies before the revocation")
	require.NotNil(t, result.Timestamp)

	// A genTime has whole seconds, so only a revocation in a later second is
	// provably after it.
	time.Sleep(time.Until(result.Timestamp.Time.Add(time.Second)))
	f.revoke(t)
	_, revoked, err := f.ca.RevokedAt(t.Context(), f.certificate)
	require.NoError(t, err)
	require.True(t, revoked)

	result, err = f.verify(t)
	require.NoError(t, err, "an image signed before the revocation still verifies")
	assert.Equal(t, f.digest, result.Digest)
}

func TestVerifier_RefusesRevokedSignerWithoutTimestamp(t *testing.T) {
	f := newCASignerFixture(t)
	f.sign(t, false)
	_, err := f.verify(t)
	require.NoError(t, err, "precondition: the image verifies before the revocation")

	f.revoke(t)
	result, err := f.verify(t)
	require.ErrorIs(t, err, ErrSignerRevoked, "nothing proves the signature is older than the revocation")
	assert.Nil(t, result)
}

func TestVerifier_RevokedRefusalCarriesTheTime(t *testing.T) {
	f := newCASignerFixture(t)
	f.sign(t, false)
	before := time.Now()
	f.revoke(t)
	after := time.Now()

	_, err := f.verify(t)
	var refusal *SignerRevokedError
	require.ErrorAs(t, err, &refusal)
	assert.False(t, refusal.RevokedAt.Before(before), "%s is before the revocation", refusal.RevokedAt)
	assert.False(t, refusal.RevokedAt.After(after), "%s is after the revocation", refusal.RevokedAt)
	assert.Equal(t, f.certificate.Subject.String(), refusal.Subject)
	assert.ErrorContains(t, err, refusal.RevokedAt.UTC().Format(time.RFC3339))
}

// TestVerifier_RevocationTimeAgainstTimestamp pins which verified timestamps
// prove a signature older than the revocation.
func TestVerifier_RevocationTimeAgainstTimestamp(t *testing.T) {
	stamped := time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)
	f := newSignerFixture(t, registryConfig{referrers: true})
	tsa := newTestTSA(t, f.pki, tsaConfig{tamper: func(info *tstInfo) { info.GenTime = stamped }})
	attestation := f.validAttestation(t)
	timestamp, err := tsa.client(t).Timestamp(t.Context(), attestation.Envelope)
	require.NoError(t, err)
	attestation.Timestamp = timestamp
	f.pushAttestation(t, attestation)

	tests := map[string]struct {
		revokedAt time.Time
		noRoots   bool
		refused   bool
	}{
		"revoked in the next second":           {revokedAt: stamped.Add(time.Second)},
		"revoked later in the same second":     {revokedAt: stamped.Add(900 * time.Millisecond), refused: true},
		"revoked at the timestamp":             {revokedAt: stamped, refused: true},
		"revoked before the timestamp":         {revokedAt: stamped.Add(-time.Second), refused: true},
		"no recorded time":                     {refused: true},
		"timestamp not verified":               {revokedAt: stamped.Add(time.Second), noRoots: true, refused: true},
		"revoked ahead of the clock, unproven": {revokedAt: time.Now().Add(time.Hour), noRoots: true, refused: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := VerifierConfig[purpose]{
				TimestampRoots: f.pki.pool,
				Revocations:    &testRevocations{revokedAt: tt.revokedAt, revoked: true},
			}
			if tt.noRoots {
				cfg.TimestampRoots = nil
			}
			result, err := f.verifier(t, cfg).VerifyImage(t.Context(), f.ref)
			if !tt.refused {
				require.NoError(t, err)
				assert.Equal(t, f.digest, result.Digest)
				return
			}
			var refusal *SignerRevokedError
			require.ErrorAs(t, err, &refusal)
			assert.True(t, tt.revokedAt.Equal(refusal.RevokedAt))
			assert.Nil(t, result)
		})
	}
}

// TestVerifier_RevocationTimeAgainstTimestampAccuracy pins that the latest
// time a token allows, its genTime plus its accuracy, is what must lie before
// the second of the revocation.
func TestVerifier_RevocationTimeAgainstTimestampAccuracy(t *testing.T) {
	stamped := time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)

	tests := map[string]struct {
		accuracy  accuracy
		revokedAt time.Time
		refused   bool
	}{
		"none":                               {revokedAt: stamped.Add(time.Second)},
		"seconds end before the revocation":  {accuracy: accuracy{Seconds: 2}, revokedAt: stamped.Add(3 * time.Second)},
		"seconds end on the revocation":      {accuracy: accuracy{Seconds: 3}, revokedAt: stamped.Add(3 * time.Second), refused: true},
		"seconds cross the revocation":       {accuracy: accuracy{Seconds: 4}, revokedAt: stamped.Add(3 * time.Second), refused: true},
		"seconds end in its second":          {accuracy: accuracy{Seconds: 3}, revokedAt: stamped.Add(3900 * time.Millisecond), refused: true},
		"millis end before the revocation":   {accuracy: accuracy{Millis: big.NewInt(999)}, revokedAt: stamped.Add(time.Second)},
		"micros end before the revocation":   {accuracy: accuracy{Micros: big.NewInt(999)}, revokedAt: stamped.Add(time.Second)},
		"all three end before":               {accuracy: accuracy{Seconds: 1, Millis: big.NewInt(999), Micros: big.NewInt(999)}, revokedAt: stamped.Add(2 * time.Second)},
		"more seconds than a duration holds": {accuracy: accuracy{Seconds: math.MaxInt64}, revokedAt: stamped.Add(time.Hour), refused: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newSignerFixture(t, registryConfig{referrers: true})
			attestation := f.validAttestation(t)
			key := newECDSAKey(t)
			info := newTSTInfo(attestation.Envelope, stamped)
			info.Accuracy = tt.accuracy
			timestamp, err := timestampResponse(key, f.pki.timestamping(t, key.Public()), info, &tokenOptions{})
			require.NoError(t, err)
			attestation.Timestamp = timestamp
			f.pushAttestation(t, attestation)

			result, err := f.verifier(t, VerifierConfig[purpose]{
				TimestampRoots: f.pki.pool,
				Revocations:    &testRevocations{revokedAt: tt.revokedAt, revoked: true},
			}).VerifyImage(t.Context(), f.ref)
			if tt.refused {
				require.ErrorIs(t, err, ErrSignerRevoked)
				assert.Nil(t, result)
				return
			}
			require.NoError(t, err)
			assert.True(t, stamped.Equal(result.Timestamp.Time), "Time stays the token's genTime")
		})
	}
}

func TestVerifier_RefusesWhenRevocationIsUnknown(t *testing.T) {
	f := newSignerFixture(t, registryConfig{referrers: true})
	f.pushAttestation(t, f.validAttestation(t))

	result, err := f.verifier(t, VerifierConfig[purpose]{
		Revocations: &testRevocations{err: errTestRevocations},
	}).VerifyImage(t.Context(), f.ref)
	require.ErrorIs(t, err, ErrNoValidAttestation)
	require.ErrorIs(t, err, errTestRevocations)
	assert.NotErrorIs(t, err, ErrSignerRevoked, "an unreadable source does not say the signer is revoked")
	assert.Nil(t, result)
}

func TestVerifier_AsksRevocationOfTrustedSignersOnly(t *testing.T) {
	f := newSignerFixture(t, registryConfig{referrers: true})
	f.pushAttestation(t, f.validAttestation(t))
	revocations := &testRevocations{}

	_, err := f.verifier(t, VerifierConfig[purpose]{Roots: newTestPKI(t).roots(), Revocations: revocations}).VerifyImage(t.Context(), f.ref)
	require.ErrorIs(t, err, ErrUntrustedSigner)
	assert.Zero(t, revocations.asked)

	verifier := f.verifier(t, VerifierConfig[purpose]{Revocations: revocations})
	for range 2 {
		_, err = verifier.VerifyImage(t.Context(), f.ref)
		require.NoError(t, err)
	}
	assert.Equal(t, 2, revocations.asked, "the revocation is read on every call")
}

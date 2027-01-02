// Copyright (c) 2025 Automate The Things, LLC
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

package xkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/image"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

const (
	revocationBackend   = "software"
	revocationImage     = "registry.example.com/acme/app:v1"
	publisherRoot       = imagePurpose("image-signer")
	revocationStoreDown = "test: revocation store unavailable"
)

// imagePurpose stands in for the trust-roots purpose type.
type imagePurpose string

// imageRoots serves one fixed root for every purpose.
type imageRoots struct{ root *x509.Certificate }

func (r imageRoots) CertificatesByPurpose(imagePurpose) ([]*x509.Certificate, error) {
	return []*x509.Certificate{r.root}, nil
}

// faultyStore is a revocation store whose reads fail once down is set. While
// lagging is set it is a follower that has applied no committed write, and
// only its linearizable reads see them. Those fail while leaderless is set.
type faultyStore struct {
	storage.Backend
	down, lagging, leaderless atomic.Bool
}

func (s *faultyStore) Get(ctx context.Context, key string) ([]byte, error) {
	if s.down.Load() {
		return nil, errors.New(revocationStoreDown)
	}
	if s.lagging.Load() {
		return nil, storage.ErrNotFound
	}
	return s.Backend.Get(ctx, key)
}

func (s *faultyStore) GetLinearizable(ctx context.Context, key string) ([]byte, error) {
	if s.down.Load() || s.leaderless.Load() {
		return nil, errors.New(revocationStoreDown)
	}
	return s.Backend.Get(ctx, key)
}

// oneImageRegistry is a registry that holds one image and the attestations
// pushed for it.
type oneImageRegistry struct {
	attestations []*ImageAttestation
}

func (r *oneImageRegistry) Resolve(context.Context, *image.Reference) (*ImageDescriptor, error) {
	return &ImageDescriptor{
		MediaType: "application/vnd.oci.image.manifest.v1+json",
		Digest:    "sha256:" + strings.Repeat("ab", 32),
		Size:      2,
	}, nil
}

func (r *oneImageRegistry) PushAttestation(_ context.Context, _ *image.Reference, _ *ImageDescriptor, attestation *ImageAttestation) (*ImagePushResult, error) {
	r.attestations = append(r.attestations, attestation)
	return &ImagePushResult{}, nil
}

func (r *oneImageRegistry) Attestations(context.Context, *image.Reference) ([]*ImageAttestation, error) {
	return r.attestations, nil
}

func (r *oneImageRegistry) Close() error { return nil }

// revocationFixture is a CA served in this process, a client of that server,
// and an image signed by a publisher the CA certified.
type revocationFixture struct {
	ca          *ca.CA
	store       *faultyStore
	client      Client
	certificate *x509.Certificate
	verifier    *ImageVerifier
}

func newRevocationFixture(t *testing.T) *revocationFixture {
	t.Helper()
	f := &revocationFixture{store: &faultyStore{Backend: storage.NewMemory()}}

	keys, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := pkgxkms.New(&pkgxkms.BackendConfig{Backend: keys, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	certificates, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	config := ca.DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Publisher Root CA"
	config.Identity[0].Keys[0].KeyType = "CA"
	authority, err := ca.NewFromMultiIdentityConfig(&ca.MultiIdentityParams{
		Config:           config,
		KeyStore:         backend,
		BackendForStore:  func(string, types.StoreType) (pkgxkms.Backend, error) { return backend, nil },
		RevocationStore:  f.store,
		UnloggedIssuance: true,
		CertStore:        certificates,
	})
	require.NoError(t, err)
	require.NoError(t, authority.Init(t.Context()))
	issuer, ok := authority.(*ca.CA)
	require.True(t, ok)
	f.ca = issuer

	f.client = serveCA(t, backend, issuer)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	f.certificate, err = RequestCodeSigningCertificate(t.Context(), issuer, sdkKMSKey{key}, "tenant-a", "publisher")
	require.NoError(t, err)
	root, err := issuer.CACertificate()
	require.NoError(t, err)

	registry := &oneImageRegistry{}
	signer, err := NewImageSigner(&ImageSignerConfig{
		Signer:      sdkKMSKey{key},
		Certificate: f.certificate,
		Chain:       []*x509.Certificate{root},
		Registry:    registry,
		Log:         discardImageLog{},
	})
	require.NoError(t, err)
	_, err = signer.SignImage(t.Context(), revocationImage, nil)
	require.NoError(t, err)

	f.verifier, err = NewImageVerifier(&ImageVerifierConfig[imagePurpose]{
		Registry:    registry,
		Roots:       imageRoots{root: root},
		Purpose:     publisherRoot,
		Revocations: NewImageRevocationSource(f.client),
	})
	require.NoError(t, err)
	return f
}

// serveCA serves a service holding issuer over REST and returns a connected
// client of it.
func serveCA(t *testing.T, backend pkgxkms.Backend, issuer *ca.CA) Client {
	t.Helper()
	pkgxkms.Reset()
	t.Cleanup(pkgxkms.Reset)
	backends := map[string]pkgxkms.Backend{revocationBackend: backend}
	require.NoError(t, pkgxkms.Initialize(&pkgxkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       backends,
		DefaultBackend: revocationBackend,
	}))
	svc, err := pkgxkms.Get()
	require.NoError(t, err)
	svc.SetCA(issuer)

	server, err := restapi.NewServer(&restapi.Config{
		Authenticator: auth.NewNoOpAuthenticator(),
		Backends:      backends,
		XKMSService:   svc,
		CA:            svc,
	})
	require.NoError(t, err)
	listening := httptest.NewServer(server.Handler())
	t.Cleanup(listening.Close)

	client, err := New(&BackendConfig{Protocol: ProtocolREST, Address: listening.Listener.Addr().String()})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	require.NoError(t, client.Connect(t.Context()))
	return client
}

// TestImageRevocationSource: the time at which the server's CA revoked a
// publisher's certificate reaches the ImageVerifier of a client, which
// refuses the package signed from it.
func TestImageRevocationSource(t *testing.T) {
	f := newRevocationFixture(t)

	result, err := f.verifier.VerifyImage(t.Context(), revocationImage)
	require.NoError(t, err, "the package verifies before the revocation")
	require.NotNil(t, result)

	require.NoError(t, f.ca.RevokeCert(t.Context(), f.certificate, ca.RevokeOptions{Reason: ca.ReasonKeyCompromise}))
	recorded, revoked, err := f.ca.RevokedAt(t.Context(), f.certificate)
	require.NoError(t, err)
	require.True(t, revoked)

	result, err = f.verifier.VerifyImage(t.Context(), revocationImage)
	require.ErrorIs(t, err, ErrImageSignerRevoked)
	assert.Nil(t, result)
	var refusal *ImageSignerRevokedError
	require.ErrorAs(t, err, &refusal)
	assert.True(t, recorded.Equal(refusal.RevokedAt), "the CA recorded %s, the refusal carries %s", recorded, refusal.RevokedAt)
	assert.Equal(t, f.certificate.Subject.String(), refusal.Subject)
}

// TestImageRevocationSource_StoreFaultIsAnError: a server whose revocation
// store cannot be read never reads as "not revoked".
func TestImageRevocationSource_StoreFaultIsAnError(t *testing.T) {
	f := newRevocationFixture(t)
	source := NewImageRevocationSource(f.client)
	_, revoked, err := source.RevokedAt(t.Context(), f.certificate)
	require.NoError(t, err, "the store answers before the fault")
	require.False(t, revoked)

	f.store.down.Store(true)
	_, revoked, err = source.RevokedAt(t.Context(), f.certificate)
	require.Error(t, err)
	assert.False(t, revoked)

	result, err := f.verifier.VerifyImage(t.Context(), revocationImage)
	require.ErrorIs(t, err, ErrImageNoValidAttestation)
	assert.NotErrorIs(t, err, ErrImageSignerRevoked, "a fault is not a revocation")
	assert.Nil(t, result)
}

// TestImageVerifier_LaggingRevocationStore: a server whose replica lags
// behind a committed revocation does not admit the revoked signer's package,
// whether or not the leader can be asked.
func TestImageVerifier_LaggingRevocationStore(t *testing.T) {
	f := newRevocationFixture(t)
	f.store.lagging.Store(true)
	_, err := f.verifier.VerifyImage(t.Context(), revocationImage)
	require.NoError(t, err, "the leader confirms that the signer is not revoked")

	// Another node commits the revocation: this one's memory does not hold it.
	serial := f.certificate.SerialNumber.Text(10)
	require.NoError(t, f.store.Put(t.Context(), "revocations/"+serial+".json",
		[]byte(`{"serial":"`+serial+`","reason":1,"revoked_at":"2026-01-02T03:04:05Z"}`)))

	f.store.leaderless.Store(true)
	result, err := f.verifier.VerifyImage(t.Context(), revocationImage)
	require.ErrorIs(t, err, ErrImageNoValidAttestation)
	assert.NotErrorIs(t, err, ErrImageSignerRevoked)
	assert.Nil(t, result)

	f.store.leaderless.Store(false)
	result, err = f.verifier.VerifyImage(t.Context(), revocationImage)
	require.ErrorIs(t, err, ErrImageSignerRevoked)
	assert.Nil(t, result)
}

// TestImageRevocationSource_StoredRevocationWithoutTime: a persisted
// revocation without its time is an error for a client. The CA still holds
// the certificate as revoked.
func TestImageRevocationSource_StoredRevocationWithoutTime(t *testing.T) {
	f := newRevocationFixture(t)
	serial := f.certificate.SerialNumber.Text(10)
	require.NoError(t, f.store.Put(t.Context(), "revocations/"+serial+".json",
		[]byte(`{"serial":"`+serial+`","reason":1}`)))

	status, err := f.client.IsRevoked(t.Context(), &IsRevokedRequest{SerialNumber: f.certificate.SerialNumber.Text(16)})
	require.Error(t, err)
	assert.Nil(t, status)
	result, err := f.verifier.VerifyImage(t.Context(), revocationImage)
	require.ErrorIs(t, err, ErrImageNoValidAttestation)
	assert.Nil(t, result)

	_, revoked, err := f.ca.RevokedAt(t.Context(), f.certificate)
	require.NoError(t, err)
	assert.True(t, revoked)
}

// answeringClient answers every IsRevoked with the same response and error,
// and records the serial number it was asked about.
type answeringClient struct {
	Client
	response *IsRevokedResponse
	err      error
	serial   string
}

func (c *answeringClient) IsRevoked(_ context.Context, req *IsRevokedRequest) (*IsRevokedResponse, error) {
	c.serial = req.SerialNumber
	return c.response, c.err
}

// TestImageRevocationSource_RefusesUnusableAnswers: an answer that does not
// say whether, and since when, the certificate is revoked is an error.
func TestImageRevocationSource_RefusesUnusableAnswers(t *testing.T) {
	revokedAt := time.Date(2026, time.December, 1, 10, 30, 0, 0, time.UTC)
	unreachable := errors.New("test: server unreachable")
	certificate := &x509.Certificate{SerialNumber: big.NewInt(0xabcdef01)}

	tests := map[string]struct {
		client *answeringClient
		want   string
	}{
		"call fails":              {client: &answeringClient{err: unreachable}, want: unreachable.Error()},
		"no response":             {client: &answeringClient{}, want: "gave no answer"},
		"revoked without a time":  {client: &answeringClient{response: &IsRevokedResponse{Revoked: true}}, want: "gave no revocation time"},
		"time without revocation": {client: &answeringClient{response: &IsRevokedResponse{RevokedAt: &revokedAt}}, want: "calls not revoked"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			at, revoked, err := NewImageRevocationSource(tt.client).RevokedAt(t.Context(), certificate)
			require.ErrorContains(t, err, tt.want)
			if tt.client.err != nil {
				require.ErrorIs(t, err, tt.client.err)
			}
			assert.False(t, revoked)
			assert.True(t, at.IsZero())
			assert.Equal(t, "abcdef01", tt.client.serial)
		})
	}
}

func TestImageRevocationSource_RefusesCertificateWithoutSerial(t *testing.T) {
	client := &answeringClient{response: &IsRevokedResponse{}}
	source := NewImageRevocationSource(client)
	for name, certificate := range map[string]*x509.Certificate{"nil certificate": nil, "no serial number": {}} {
		t.Run(name, func(t *testing.T) {
			_, revoked, err := source.RevokedAt(t.Context(), certificate)
			require.ErrorIs(t, err, ErrInvalidRequest)
			assert.False(t, revoked)
			assert.Empty(t, client.serial, "the server is not asked")
		})
	}
}

// TestNewImageRevocationSource_NilClient: no client is no source, also when a
// nil pointer hides in the interface.
func TestNewImageRevocationSource_NilClient(t *testing.T) {
	var typedNil *answeringClient
	for name, client := range map[string]Client{"nil": nil, "nil pointer": typedNil} {
		t.Run(name, func(t *testing.T) {
			source := NewImageRevocationSource(client)
			require.True(t, source == nil, "the source must be a nil interface")

			verifier, err := NewImageVerifier(&ImageVerifierConfig[imagePurpose]{
				Registry:    &oneImageRegistry{},
				Roots:       imageRoots{},
				Purpose:     publisherRoot,
				Revocations: source,
			})
			require.ErrorIs(t, err, ErrImageRevocationsRequired)
			assert.Nil(t, verifier)
		})
	}
}

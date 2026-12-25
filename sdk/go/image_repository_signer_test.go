package xkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/require"
)

// The signing-key service is the default signer of a repository's images.
var _ ImageRepositorySigners = (*pkgxkms.XKMSService)(nil)

// discardImageLog accepts every image-signed entry and keeps none.
type discardImageLog struct{}

func (discardImageLog) Append(context.Context, string, []byte) error { return nil }

var _ ImageLogAppender = discardImageLog{}

func TestNewRepositoryImageSigner_RefusesWithoutSigner(t *testing.T) {
	_, err := NewRepositoryImageSigner(context.Background(), nil, "acme/app", &ImageSignerConfig{})
	require.ErrorIs(t, err, ErrImageSignerRequired)
	_, err = NewRepositoryImageSigner(context.Background(), &pkgxkms.XKMSService{}, "", &ImageSignerConfig{})
	require.ErrorIs(t, err, ErrImageRepositoryRequired)
}

// sdkRepositorySigners returns the named key of a repository, else the release key.
type sdkRepositorySigners struct {
	release crypto.Signer
	named   map[string]crypto.Signer
}

func (s sdkRepositorySigners) RepositorySigner(_ context.Context, repository string) (crypto.Signer, error) {
	if k, ok := s.named[repository]; ok {
		return k, nil
	}
	return s.release, nil
}

// sdkKMSKey hides a test key behind an opaque ImageKMSSigner naming a TPM
// store, as a KMS key is: the image signer refuses a bare software private
// key and any signer that names no KMS store.
type sdkKMSKey struct{ key crypto.Signer }

var _ ImageKMSSigner = sdkKMSKey{}

func (k sdkKMSKey) Public() crypto.PublicKey { return k.key.Public() }

func (k sdkKMSKey) KeyStore() StoreType { return StoreTPM2 }

func (k sdkKMSKey) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.key.Sign(r, digest, opts)
}

// KMSKey returns the backend's proof of the store that holds the key,
// with this signer as the one that signs (image.KMSSigner).
func (k sdkKMSKey) KMSKey() kmsprovenance.Key {
	return kmsprovenance.New(k.KeyStore(), k)
}

func sdkCodeSigningCertificate(t *testing.T, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "release"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, issuer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestRepositoryImageSigner_SDKOnly(t *testing.T) {
	var _ ImageRepositorySigners = (*XKMSService)(nil)
	binding := SetAttestationSigningKeyBindingRequest{Repository: "acme/app", KeyID: "app-release"}
	require.Equal(t, "app-release", binding.KeyID)
	sign := SignReleaseCoRIMRequest{Repository: "acme/app"}
	require.Equal(t, "acme/app", sign.Repository)

	release, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	app, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signers := sdkRepositorySigners{release: sdkKMSKey{release}, named: map[string]crypto.Signer{"acme/app": sdkKMSKey{app}}}
	registry, err := NewImageRegistryClient(&ImageRegistryOptions{})
	require.NoError(t, err)
	ctx := context.Background()

	_, err = NewRepositoryImageSigner(ctx, signers, "acme/other", &ImageSignerConfig{Certificate: sdkCodeSigningCertificate(t, release.Public()), Registry: registry, Log: discardImageLog{}})
	require.NoError(t, err, "an unbound repository signs with the release key")
	_, err = NewRepositoryImageSigner(ctx, signers, "acme/app", &ImageSignerConfig{Certificate: sdkCodeSigningCertificate(t, app.Public()), Registry: registry, Log: discardImageLog{}})
	require.NoError(t, err, "a named repository signs with its key")
	_, err = NewRepositoryImageSigner(ctx, signers, "acme/app", &ImageSignerConfig{Certificate: sdkCodeSigningCertificate(t, release.Public()), Registry: registry, Log: discardImageLog{}})
	require.ErrorIs(t, err, ErrImageKeyMismatch, "a named repository no longer signs with the release key")

	software := sdkRepositorySigners{release: release}
	_, err = NewRepositoryImageSigner(ctx, software, "acme/other", &ImageSignerConfig{Certificate: sdkCodeSigningCertificate(t, release.Public()), Registry: registry, Log: discardImageLog{}})
	require.ErrorIs(t, err, ErrImageSoftwareKey, "a repository key that is a software key is refused")
}

// TestNewImageSigner_RefusesMissingLog checks that both SDK constructors
// refuse a configuration with no transparency log, so no image signature
// is ever pushed without its image-signed entry.
func TestNewImageSigner_RefusesMissingLog(t *testing.T) {
	release, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	registry, err := NewImageRegistryClient(&ImageRegistryOptions{})
	require.NoError(t, err)
	certificate := sdkCodeSigningCertificate(t, release.Public())

	signer, err := NewImageSigner(&ImageSignerConfig{Signer: sdkKMSKey{release}, Certificate: certificate, Registry: registry})
	require.ErrorIs(t, err, ErrImageLogRequired)
	require.Nil(t, signer)

	signers := sdkRepositorySigners{release: sdkKMSKey{release}}
	signer, err = NewRepositoryImageSigner(context.Background(), signers, "acme/app", &ImageSignerConfig{Certificate: certificate, Registry: registry})
	require.ErrorIs(t, err, ErrImageLogRequired)
	require.Nil(t, signer)

	signer, err = NewImageSigner(&ImageSignerConfig{Signer: sdkKMSKey{release}, Certificate: certificate, Registry: registry, Log: discardImageLog{}})
	require.NoError(t, err, "the same configuration with a log is accepted")
	require.NotNil(t, signer)
}

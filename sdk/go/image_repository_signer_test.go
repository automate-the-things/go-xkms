package xkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/require"
)

// The signing-key service is the default signer of a repository's images.
var _ ImageRepositorySigners = (*pkgxkms.XKMSService)(nil)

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
	signers := sdkRepositorySigners{release: release, named: map[string]crypto.Signer{"acme/app": app}}
	registry, err := NewImageRegistryClient(&ImageRegistryOptions{})
	require.NoError(t, err)
	ctx := context.Background()

	_, err = NewRepositoryImageSigner(ctx, signers, "acme/other", &ImageSignerConfig{Certificate: sdkCodeSigningCertificate(t, release.Public()), Registry: registry})
	require.NoError(t, err, "an unbound repository signs with the release key")
	_, err = NewRepositoryImageSigner(ctx, signers, "acme/app", &ImageSignerConfig{Certificate: sdkCodeSigningCertificate(t, app.Public()), Registry: registry})
	require.NoError(t, err, "a named repository signs with its key")
	_, err = NewRepositoryImageSigner(ctx, signers, "acme/app", &ImageSignerConfig{Certificate: sdkCodeSigningCertificate(t, release.Public()), Registry: registry})
	require.ErrorIs(t, err, ErrImageKeyMismatch, "a named repository no longer signs with the release key")
}

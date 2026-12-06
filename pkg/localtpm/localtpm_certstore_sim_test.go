//go:build tpm_simulator

package localtpm_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	acmeclient "github.com/jeremyhahn/go-xkms/pkg/acme/client"
	"github.com/jeremyhahn/go-xkms/pkg/localtpm"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/tpm2test"
	"github.com/stretchr/testify/require"
)

// iakCertFor issues a certificate for pub from a throwaway issuer key.
func iakCertFor(t *testing.T, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "iak"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, issuer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestOpenDevice_EnrollmentAdapterInstallsTheIAKCertificate(t *testing.T) {
	device, err := localtpm.OpenDevice(localtpm.DeviceParams{DataDir: t.TempDir(), UseSimulator: true})
	require.NoError(t, err)
	t.Cleanup(func() { _ = device.Close() })
	tpm := device.TPM()
	require.NoError(t, tpm.Provision(nil))
	cfg := tpm2.DefaultConfig
	require.NoError(t, tpm2test.EnrollPlatformSRK(tpm, &cfg))

	iak, err := tpm.IAK()
	require.NoError(t, err)
	cert := iakCertFor(t, iak)
	adapter := acmeclient.NewXKMSTPMAdapter(tpm, device.Keys())
	require.NoError(t, adapter.ProvisionIAKCert(cert))
	got, err := tpm.IAKCertificate()
	require.NoError(t, err)
	require.Equal(t, cert.Raw, got.Raw)
}

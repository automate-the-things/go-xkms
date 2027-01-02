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

package xkmstest_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc/credential"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"
)

func TestSecretLiteral(t *testing.T) {
	want := []byte("fixture secret")
	secret := xkmstest.SecretLiteral(t, append([]byte(nil), want...))

	var got []byte
	require.NoError(t, secret.WithBytes(t.Context(), func(b []byte) error {
		got = append(got, b...)
		return nil
	}))
	require.Equal(t, want, got, "the secret opens to the literal")
}

func TestOIDCCredentialServiceOverABarrierRegistry(t *testing.T) {
	registry := xkmstest.NewBarrierRegistry(t)
	require.NotNil(t, registry)

	svc, err := credential.New(credential.RegistryBarriers(registry))
	require.NoError(t, err)
	require.NotNil(t, svc)
	require.NoError(t, svc.Close())
}

func TestVaultFixtures(t *testing.T) {
	fixture := xkmstest.NewVaultService(t)
	require.NotNil(t, fixture.Service)
	require.NotEmpty(t, xkmstest.VaultTenant)
	require.NotEmpty(t, xkmstest.VaultRelyingParty)

	key := xkmstest.NewVaultSimulatedKey("1234")
	require.NotNil(t, key.PIN, "a key built with a PIN has one configured")
	require.Empty(t, key.Received)
}

func TestFIDO2Fixtures(t *testing.T) {
	storage := xkmstest.NewFIDO2MemoryStorage()
	n, err := storage.Count()
	require.NoError(t, err)
	require.Zero(t, n, "a new store holds no credentials")
	require.NoError(t, storage.Close())

	require.NotNil(t, xkmstest.FIDO2DefaultConfig())

	handler := xkmstest.NewFIDO2AutoGrantHandler()
	res, err := handler.RequestUserPresence(context.Background(), &authenticator.UserPresenceRequest{})
	require.NoError(t, err)
	require.True(t, res.Approved, "the handler grants presence unattended")
}

func TestTPMNVOwnerIndexRange(t *testing.T) {
	require.Less(t, uint32(xkmstest.TPMNVOwnerIndexFirst), uint32(xkmstest.TPMNVOwnerIndexLast))
	require.Equal(t, uint32(0x01), uint32(xkmstest.TPMNVOwnerIndexFirst)>>24, "an NV index handle")
	require.Equal(t, uint32(0x01), uint32(xkmstest.TPMNVOwnerIndexLast)>>24, "an NV index handle")
}

func TestTPMMemoryCertStore(t *testing.T) {
	certStore := xkmstest.NewTPMMemoryCertStore(slog.New(slog.NewTextHandler(io.Discard, nil)))
	attrs := &xkms.KeyAttributes{CN: "xkmstest-leaf", KeyAlgorithm: x509.ECDSA}
	cert := selfSignedCert(t, attrs.CN)

	require.NoError(t, certStore.Save(attrs, cert))
	got, err := certStore.Get(attrs)
	require.NoError(t, err)
	require.Equal(t, cert.Raw, got.Raw)
}

// recordingTPM records the keys a provisioning fixture creates; every other
// method of the TPM is unused and panics if called.
type recordingTPM struct {
	xkms.TrustedPlatformModule
	ek   *xkms.KeyAttributes
	srks []*xkms.KeyAttributes
}

func (r *recordingTPM) CreateEK(attrs *xkms.KeyAttributes) error {
	r.ek = attrs
	return nil
}

func (r *recordingTPM) CreateSRK(attrs *xkms.KeyAttributes) error {
	r.srks = append(r.srks, attrs)
	return nil
}

func (r *recordingTPM) PlatformSRKAttributes() (*xkms.KeyAttributes, error) {
	return nil, errors.New("no platform SRK")
}

func (r *recordingTPM) EKAttributes() (*xkms.KeyAttributes, error) {
	if r.ek == nil {
		return nil, errors.New("no EK")
	}
	return r.ek, nil
}

func TestProvisionTPMFresh(t *testing.T) {
	cfg := xkms.DefaultTPMConfig
	tpm := &recordingTPM{}

	require.NoError(t, xkmstest.ProvisionTPMFresh(tpm, &cfg))
	require.NotNil(t, tpm.ek, "the EK is created")
	require.Len(t, tpm.srks, 2, "the Shared SRK and the Platform SRK are created")
	for _, srk := range tpm.srks {
		require.Same(t, tpm.ek, srk.Parent)
	}

	require.Error(t, xkmstest.ProvisionTPMFresh(nil, &cfg), "no TPM")
}

func TestEnrollPlatformSRK(t *testing.T) {
	cfg := xkms.DefaultTPMConfig
	tpm := &recordingTPM{}

	require.NoError(t, xkmstest.EnrollPlatformSRK(tpm, &cfg))
	require.Len(t, tpm.srks, 1, "the Platform SRK is created")
}

func TestPKCS11Fixtures(t *testing.T) {
	module, cleanup := xkmstest.NewPKCS11ModuleFactory(t)
	require.NotNil(t, module)
	cleanup()

	require.NotNil(t, xkmstest.NewPKCS11Suite(xkmstest.NewPKCS11ModuleFactory))
}

func TestAndroidKeyAttestation(t *testing.T) {
	root, err := xkmstest.NewAttestationAuthority("xkmstest root")
	require.NoError(t, err)

	chain, err := xkmstest.AndroidKeyAttestation(root, xkmstest.AndroidLockedVerifiedBoot())
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(chain), 2, "a leaf and its issuers")

	certs := make([]*x509.Certificate, len(chain))
	for i, der := range chain {
		certs[i], err = x509.ParseCertificate(der)
		require.NoError(t, err)
	}
	for i := 0; i+1 < len(certs); i++ {
		require.NoError(t, certs[i].CheckSignatureFrom(certs[i+1]), "certificate %d is signed by the next", i)
	}
}

func TestOutsideFIPS(t *testing.T) {
	if !xkmstest.OutsideFIPS(t) {
		return
	}
	require.True(t, xkmstest.OutsideFIPSAfterRefusal(t, nil, nil), "outside FIPS mode there is no refusal to assert")
}

func TestRunWithEnclaveBudget(t *testing.T) {
	page := int64(os.Getpagesize())
	if !xkmstest.RunWithEnclaveBudget(t, page) {
		// The parent: the fixture failed it if the budgeted child failed.
		return
	}

	alloc, err := enclave.ProcessAllocator()
	require.NoError(t, err)
	require.Equal(t, page, alloc.Limit(), "the child's allocator has the given budget")
}

func selfSignedCert(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

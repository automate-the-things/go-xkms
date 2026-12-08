package xkms

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/loginca"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Earlier releases let applications name keys with the login CA prefix, such
// as qrdb-login-ca-app. While no tenant login CA key factory runs in this
// process the prefix is not the node's, so such a key keeps working: it
// signs, takes a certificate, and a caller may still create one.
func TestLoginCAPrefix_ExistingApplicationKeyUsableWithoutFactory(t *testing.T) {
	const tenant = "acme"
	const appKey = "qrdb-login-ca-app"
	svc := setupDeriveService(t)

	b, err := svc.resolveTenantBackend("software", tenant)
	require.NoError(t, err)
	_, err = b.GenerateECDSA(context.Background(), &types.KeyAttributes{
		CN:            appKey,
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreSoftware,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		TenantID:      tenant,
	})
	require.NoError(t, err)

	ctx := identityCtx(tenant, "operator")
	_, err = svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: appKey, Data: []byte("tbs"), TenantID: tenant})
	assert.NoError(t, err, "an existing application key with the prefix signs")

	err = svc.SaveCertificate(ctx, &transport.SaveCertificateRequest{Backend: "software", KeyID: appKey, CertificatePEM: selfSignedPEM(t), TenantID: tenant})
	assert.NoError(t, err, "an existing application key with the prefix takes a certificate")

	_, err = svc.GenerateKey(identityCtx("globex", "operator"), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "qrdb-login-ca-other", KeyType: "signing", Algorithm: "ecdsa", TenantID: "globex",
	})
	assert.NoError(t, err, "a caller may create a prefixed name while no factory owns the namespace")

	const bare = "qrdb-login-ca"
	initech := identityCtx("initech", "operator")
	_, err = svc.GenerateKey(initech, &transport.GenerateKeyRequest{
		Backend: "software", KeyID: bare, KeyType: "signing", Algorithm: "ecdsa", TenantID: "initech",
	})
	require.NoError(t, err, "an application key may take the bare name while no factory runs")
	_, err = svc.Sign(initech, &transport.SignRequest{Backend: "software", KeyID: bare, Data: []byte("tbs"), TenantID: "initech"})
	assert.NoError(t, err, "an application key with the bare name signs")
	err = svc.SaveCertificate(initech, &transport.SaveCertificateRequest{Backend: "software", KeyID: bare, CertificatePEM: selfSignedPEM(t), TenantID: "initech"})
	assert.NoError(t, err, "an application key with the bare name takes a certificate")
	assert.NoError(t, svc.DeleteKey(initech, "software", bare), "an application key with the bare name is deleted")
}

// While a tenant login CA key factory runs in this process the prefix is the
// factory's: a caller may not create a name under it.
func TestLoginCAPrefix_ReservedWhileFactoryRuns(t *testing.T) {
	svc := setupDeriveService(t)
	t.Cleanup(loginca.Own())

	_, err := svc.GenerateKey(identityCtx("globex", "operator"), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "qrdb-login-ca-globex", KeyType: "signing", Algorithm: "ecdsa", TenantID: "globex",
	})
	assert.ErrorContains(t, err, "reserved for internal use")
}

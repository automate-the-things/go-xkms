package xkms

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The login CA key name and its prefix are reserved in every process, whether
// or not a tenant login CA key factory runs: a key an application created
// under the prefix before the reservation neither signs nor takes a
// certificate through the service, and no caller may create one.
func TestLoginCAPrefix_ReservedWithoutFactory(t *testing.T) {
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
	_, err = svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: appKey, Data: []byte("tbs")})
	assert.ErrorContains(t, err, "reserved for internal use", "an existing key with the prefix does not sign")

	err = svc.SaveCertificate(ctx, &transport.SaveCertificateRequest{Backend: "software", KeyID: appKey, CertificatePEM: selfSignedPEM(t), TenantID: tenant})
	assert.ErrorContains(t, err, "reserved for internal use", "an existing key with the prefix takes no certificate")

	for _, name := range []string{"qrdb-login-ca", "qrdb-login-ca-globex"} {
		_, err = svc.GenerateKey(identityCtx("globex", "operator"), &transport.GenerateKeyRequest{
			Backend: "software", KeyID: name, KeyType: "signing", Algorithm: "ecdsa",
		})
		assert.ErrorContains(t, err, "reserved for internal use", "a caller may not create %q", name)
	}
}

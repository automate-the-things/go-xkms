package xkms

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// A tenant CA key signs the tenant's certificates under the issuance checks
// of the ACME and admin paths. It lives in the same backend namespace that
// XKMSService resolves for the tenant's users, so keys:sign, held by User and
// Operator, would let them sign with the tenant root or intermediate outside
// those checks. Every user-addressable operation is refused for every role.
func TestTenantCAKey_RefusedToUserAddressableOperations(t *testing.T) {
	const tenant = "acme"
	const caKey = "tenant-ca-acme-root"
	svc := setupDeriveService(t)

	b, err := svc.resolveTenantBackend("software", tenant)
	require.NoError(t, err)
	_, err = b.GenerateECDSA(context.Background(), &types.KeyAttributes{
		CN:            caKey,
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreSoftware,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		TenantID:      tenant,
	})
	require.NoError(t, err)

	certPEM := selfSignedPEM(t)

	for _, role := range []string{"user", "operator"} {
		t.Run(role, func(t *testing.T) {
			ctx := identityCtx(tenant, role)

			for _, ref := range []string{caKey, strings.ToUpper(caKey), "software:signing:ecdsa:" + caKey} {
				_, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: ref, Data: []byte("tbs")})
				assert.ErrorContains(t, err, "reserved for internal use", "sign %s", ref)
			}

			err = svc.SaveCertificate(ctx, &transport.SaveCertificateRequest{Backend: "software", KeyID: caKey, CertificatePEM: certPEM, TenantID: tenant})
			assert.ErrorContains(t, err, "reserved for internal use", "certificate replacement")

			_, err = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: caKey})
			assert.ErrorContains(t, err, "reserved for internal use", "rotate")

			err = svc.DeleteKey(ctx, "software", caKey)
			assert.ErrorContains(t, err, "reserved for internal use", "delete")

			_, err = svc.Decrypt(ctx, &transport.DecryptRequest{Backend: "software", KeyID: caKey, Ciphertext: []byte("ct")})
			assert.ErrorContains(t, err, "reserved for internal use", "decrypt")

			_, err = svc.ExportKeyMaterial(ctx, &transport.ExportKeyMaterialRequest{Backend: "software", KeyID: caKey})
			assert.ErrorContains(t, err, "reserved for internal use", "export")

			_, err = svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
				WrappingKeyID: caKey, WrappingKeyBackend: "software", TargetKeyMaterial: []byte("0123456789abcdef"), Algorithm: "RSAES_OAEP_SHA_256",
			})
			assert.ErrorContains(t, err, "reserved for internal use", "wrap under the CA key")

			err = svc.DeleteCertificate(ctx, "software", caKey)
			assert.ErrorContains(t, err, "reserved for internal use", "certificate delete")

			err = svc.SaveCertificateChain(ctx, &transport.SaveCertificateChainRequest{Backend: "software", KeyID: caKey, ChainPEM: []string{certPEM}, TenantID: tenant})
			assert.ErrorContains(t, err, "reserved for internal use", "certificate chain replacement")

			_, err = svc.ImportKey(identityCtx("globex", role), &transport.ImportKeyRequest{
				Backend: "software", KeyID: "tenant-ca-globex-root", KeyType: "ecdsa", Curve: "P-256", WrappedKeyMaterial: []byte("wrapped"), Algorithm: "RSAES_OAEP_SHA_256",
			})
			assert.ErrorContains(t, err, "reserved for internal use", "a caller may not import under the name")

			_, err = svc.GenerateKey(identityCtx("globex", role), &transport.GenerateKeyRequest{
				Backend: "software", KeyID: "tenant-ca-globex-root", KeyType: "signing", Algorithm: "ecdsa",
			})
			assert.ErrorContains(t, err, "reserved for internal use", "a caller may not create the name ahead of provisioning")
		})
	}

	// An ordinary key whose name only contains the words is not reserved.
	assert.NoError(t, refuseReservedKey("my-tenant-ca-notes"))

	keys, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	n := 0
	for _, k := range keys {
		if k.CN == caKey {
			n++
		}
	}
	assert.Equal(t, 1, n, "the tenant CA key is still there for the issuance path")
}

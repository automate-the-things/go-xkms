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

// Some backends (Azure Key Vault) name keys case-insensitively, so a caller
// who creates QRDB-LOGIN-CA-<tenant> holds the key the node later provisions
// the tenant's login CA in. Every guarded path refuses the reserved name in
// any letter case.
func TestLoginCAPrefix_ReservedInAnyCase(t *testing.T) {
	const tenant = "acme"
	const mixed = "QRDB-Login-CA-acme"
	svc := setupDeriveService(t)

	b, err := svc.resolveTenantBackend("software", tenant)
	require.NoError(t, err)
	_, err = b.GenerateECDSA(context.Background(), &types.KeyAttributes{
		CN:            mixed,
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreSoftware,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		TenantID:      tenant,
	})
	require.NoError(t, err)
	ctx := identityCtx(tenant, "operator")

	// resolveKeyOf: an existing mixed-case key does not sign.
	_, err = svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: mixed, Data: []byte("tbs")})
	assert.ErrorContains(t, err, "reserved for internal use", "resolveKeyOf refuses %q", mixed)

	// refuseRotatedKeyID: no caller creates the name in another case.
	for _, name := range []string{"QRDB-LOGIN-CA", "QRDB-LOGIN-CA-globex", "Qrdb-Login-Ca-globex"} {
		_, err = svc.GenerateKey(identityCtx("globex", "operator"), &transport.GenerateKeyRequest{
			Backend: "software", KeyID: name, KeyType: "signing", Algorithm: "ecdsa",
		})
		assert.ErrorContains(t, err, "reserved for internal use", "refuseRotatedKeyID refuses %q", name)
	}

	// Certificate Save, Delete and SaveChain.
	err = svc.SaveCertificate(ctx, &transport.SaveCertificateRequest{Backend: "software", KeyID: mixed, CertificatePEM: selfSignedPEM(t), TenantID: tenant})
	assert.ErrorContains(t, err, "reserved for internal use", "SaveCertificate refuses %q", mixed)

	err = svc.DeleteCertificate(ctx, "software", mixed)
	assert.ErrorContains(t, err, "reserved for internal use", "DeleteCertificate refuses %q", mixed)

	err = svc.SaveCertificateChain(ctx, &transport.SaveCertificateChainRequest{Backend: "software", KeyID: mixed, ChainPEM: []string{selfSignedPEM(t)}, TenantID: tenant})
	assert.ErrorContains(t, err, "reserved for internal use", "SaveCertificateChain refuses %q", mixed)
}

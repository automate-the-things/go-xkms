package xkms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// kmsCalls runs one call of each KMS service on keys "sig" (ECDSA) and "aead"
// (AES-GCM) with the given request tenant, and returns each call's error.
func kmsCalls(ctx context.Context, svc *XKMSService, tenant string) map[string]error {
	errs := map[string]error{}
	_, errs["CryptoService.Sign"] = svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "sig", Data: []byte("d"), TenantID: tenant})
	_, errs["CryptoService.Encrypt"] = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("p"), TenantID: tenant})
	_, errs["CryptoUtilityService.GenerateDataKey"] = svc.GenerateDataKey(ctx, &transport.GenerateDataKeyRequest{Backend: "software", KeyID: "aead", TenantID: tenant})
	_, errs["KeyManagementService.GetPublicKey"] = svc.GetPublicKey(ctx, &transport.GetPublicKeyRequest{Backend: "software", KeyID: "sig", TenantID: tenant})
	_, errs["KeyManagementService.GetKeyMetadata"] = svc.GetKeyMetadata(ctx, &transport.KeyManagementRequest{Backend: "software", KeyID: "sig", TenantID: tenant})
	_, errs["KeyVersionService.ListKeyVersions"] = svc.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{Backend: "software", KeyID: "sig", TenantID: tenant})
	_, errs["KeyService.RotateKey"] = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "sig", TenantID: tenant})
	return errs
}

// TestKMSCallerIdentity_TenantFromContext proves a tenant caller reaches its
// own keys from its ctx identity alone, with no tenant in the request.
func TestKMSCallerIdentity_TenantFromContext(t *testing.T) {
	svc := setupDeriveService(t)
	genKey(t, svc, "acme", "sig", "ecdsa", 0)
	genKey(t, svc, "acme", "aead", "aes-256-gcm", 0)

	for name, err := range kmsCalls(identityCtx("acme"), svc, "") {
		assert.NoError(t, err, "%s resolves the key in the caller's tenant", name)
	}
}

// TestKMSCallerIdentity_RequestTenantIgnored proves a tenant named in the
// request never reaches that tenant's keys: another tenant's caller resolves
// in its own tenant.
func TestKMSCallerIdentity_RequestTenantIgnored(t *testing.T) {
	svc := setupDeriveService(t)
	genKey(t, svc, "acme", "sig", "ecdsa", 0)
	genKey(t, svc, "acme", "aead", "aes-256-gcm", 0)

	for name, err := range kmsCalls(identityCtx("globex"), svc, "acme") {
		assert.ErrorIs(t, err, ErrKeyNotFound, "%s by globex must not reach acme's key", name)
	}
}

// TestKMSCallerIdentity_RotateScopeKeysOwnTenant proves RotateScopeKeys
// resolves its tenant from the caller identity: an acme caller with an empty
// request rotates acme's keys and never globex's.
func TestKMSCallerIdentity_RotateScopeKeysOwnTenant(t *testing.T) {
	svc := setupDeriveService(t)
	genKey(t, svc, "acme", "acme-aead", "aes-256-gcm", 0)
	genKey(t, svc, "globex", "globex-aead", "aes-256-gcm", 0)

	resp, err := svc.RotateScopeKeys(identityCtx("acme"), &transport.RotateScopeKeysRequest{})
	if !assert.NoError(t, err) {
		return
	}
	var ids []string
	for _, r := range resp.Results {
		ids = append(ids, r.KeyID)
	}
	assert.Equal(t, "acme", resp.TenantID)
	assert.Contains(t, ids, "acme-aead")
	assert.NotContains(t, ids, "globex-aead")
}

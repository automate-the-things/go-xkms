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

package xkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// newCryptoPolicyService returns a service over an in-memory policy store.
func newCryptoPolicyService(t *testing.T) *XKMSService {
	t.Helper()
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc := &XKMSService{}
	svc.SetCryptoPolicyStore(store)
	return svc
}

// digestPolicy is a wire policy allowing names for the measurement-log
// digest use.
func digestPolicy(names ...types.HashName) *transport.CryptoPolicyDocument {
	allowed := make([]string, len(names))
	for i, n := range names {
		allowed[i] = string(n)
	}
	return &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{
		{Use: string(cryptoagility.UseMeasurementLogDigest), Allowed: allowed},
	}}
}

func setCryptoPolicy(ctx context.Context, svc *XKMSService, scope string, revision uint64, doc *transport.CryptoPolicyDocument) (*transport.CryptoPolicy, error) {
	return svc.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{Scope: scope, Revision: revision, Policy: doc})
}

func TestCryptoPolicy_RoundTrip(t *testing.T) {
	svc := newCryptoPolicyService(t)
	until := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	doc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
		Use:           string(cryptoagility.UseSignedDocument),
		Allowed:       []string{string(types.SigECDSAWithSHA384), string(types.SigECDSAWithSHA256)},
		MinStrength:   128,
		RequiredClass: "classical",
		Retired:       []transport.CryptoPolicyRetirement{{Name: string(types.SigECDSAWithSHA256), VerifyUntil: until}},
	}}}

	set, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, doc)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), set.Revision)
	assert.Equal(t, transport.CryptoPolicyScopeOperator, set.Scope)

	got, err := svc.CryptoPolicyGet(tenantCtx("tenant-a"), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
	require.NoError(t, err, "a tenant reads the operator policy it must stay within")
	assert.Equal(t, uint64(1), got.Revision)
	assert.Equal(t, doc, got.Policy)

	tn, err := setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 0, digestPolicy(types.HashSHA384))
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", tn.Tenant)
	got, err = svc.CryptoPolicyGet(tenantCtx("tenant-a"), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant})
	require.NoError(t, err)
	assert.Equal(t, digestPolicy(types.HashSHA384), got.Policy)

	other, err := svc.CryptoPolicyGet(tenantCtx("tenant-b"), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant})
	require.NoError(t, err)
	assert.Zero(t, other.Revision, "tenant-b has no policy of its own")
	assert.Empty(t, other.Policy.Uses)
}

func TestCryptoPolicy_WiderTenantRefusedAtWrite(t *testing.T) {
	svc := newCryptoPolicyService(t)
	_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, digestPolicy(types.HashSHA384, types.HashSHA512))
	require.NoError(t, err)

	_, err = setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 0, digestPolicy(types.HashSHA256, types.HashSHA384))
	require.ErrorIs(t, err, policystore.ErrWiderThanOperator)
	assert.ErrorIs(t, err, ErrInvalidCryptoPolicy, "a wider policy is the caller's error")

	got, err := svc.CryptoPolicyGet(tenantCtx("tenant-a"), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant})
	require.NoError(t, err)
	assert.Zero(t, got.Revision, "the refused policy was not written")

	_, err = setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 0, digestPolicy(types.HashSHA512))
	assert.NoError(t, err, "a narrower policy is written")
}

func TestCryptoPolicy_OperatorNarrowsLater(t *testing.T) {
	svc := newCryptoPolicyService(t)
	_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, digestPolicy(types.HashSHA384, types.HashSHA512))
	require.NoError(t, err)
	tenantDoc := digestPolicy(types.HashSHA384, types.HashSHA512)
	_, err = setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 0, tenantDoc)
	require.NoError(t, err)

	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 1, digestPolicy(types.HashSHA512))
	require.NoError(t, err, "the operator narrows past a tenant's policy")

	supported := cryptoagility.NewSet(cryptoagility.Name(types.HashSHA256), cryptoagility.Name(types.HashSHA384), cryptoagility.Name(types.HashSHA512))
	operator, tenant, err := svc.CryptoPolicies(tenantCtx("tenant-a"))
	require.NoError(t, err)
	allowed, err := cryptoagility.Allowed(cryptoagility.UseMeasurementLogDigest, supported, operator, tenant, nil)
	require.NoError(t, err)
	assert.Equal(t, cryptoagility.NewSet(cryptoagility.Name(types.HashSHA512)), allowed, "the narrowing reaches the tenant")

	got, err := svc.CryptoPolicyGet(tenantCtx("tenant-a"), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant})
	require.NoError(t, err)
	assert.Equal(t, tenantDoc, got.Policy, "the tenant's stored policy is left as written")

	_, err = setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 1, tenantDoc)
	assert.ErrorIs(t, err, policystore.ErrWiderThanOperator, "the same policy written again is now wider")
}

func TestCryptoPolicy_TenantCannotWriteTheOperatorPolicy(t *testing.T) {
	svc := newCryptoPolicyService(t)
	_, err := setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeOperator, 0, digestPolicy(types.HashSHA256))
	requireBindingRefusal(t, err, "set operator crypto policy")

	got, err := svc.CryptoPolicyGet(systemCtx(), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
	require.NoError(t, err)
	assert.Zero(t, got.Revision)
}

// TestCryptoPolicy_ServiceDecidesThePermission holds that the service itself
// decides crypto_policy:get and crypto_policy:update, so an embedded caller
// (no transport in front) without the grant is refused, and a refused write
// leaves the revision as it was.
func TestCryptoPolicy_ServiceDecidesThePermission(t *testing.T) {
	svc := newCryptoPolicyService(t)
	svc.SetAuthorizer(auth.NewAuthorizer(&grantSetRBAC{grants: map[string]bool{"crypto_policy:get": true}}))

	for _, tc := range []struct {
		ctx   context.Context
		scope string
	}{
		{tenantCtx("tenant-a"), transport.CryptoPolicyScopeTenant},
		{systemCtx(), transport.CryptoPolicyScopeOperator},
		{systemCtx(), transport.CryptoPolicyScopeTenant},
	} {
		_, err := setCryptoPolicy(tc.ctx, svc, tc.scope, 0, digestPolicy(types.HashSHA256))
		requireDenied(t, err)
		got, err := svc.CryptoPolicyGet(tc.ctx, &transport.CryptoPolicyRequest{Scope: tc.scope})
		require.NoError(t, err)
		assert.Zero(t, got.Revision, "a refused write changes nothing")
	}

	svc.SetAuthorizer(auth.NewAuthorizer(&grantSetRBAC{grants: map[string]bool{"crypto_policy:update": true}}))
	_, err := svc.CryptoPolicyGet(tenantCtx("tenant-a"), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant})
	requireDenied(t, err)
	_, err = setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 0, digestPolicy(types.HashSHA256))
	require.NoError(t, err)
}

func TestCryptoPolicy_AnotherTenantRefused(t *testing.T) {
	svc := newCryptoPolicyService(t)
	ctx := tenantCtx("tenant-a")
	_, err := svc.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant, Tenant: "tenant-b"})
	requireBindingRefusal(t, err, "get")
	_, err = svc.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{Scope: transport.CryptoPolicyScopeTenant, Tenant: "tenant-b", Policy: digestPolicy(types.HashSHA384)})
	requireBindingRefusal(t, err, "set")

	own, err := svc.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant, Tenant: "tenant-a"})
	require.NoError(t, err, "naming the caller's own tenant is allowed")
	assert.Equal(t, "tenant-a", own.Tenant)
}

func TestCryptoPolicy_SystemCallerHasATenantPolicyToo(t *testing.T) {
	svc := newCryptoPolicyService(t)
	_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeTenant, 0, digestPolicy(types.HashSHA384))
	require.NoError(t, err)
	op, err := svc.CryptoPolicyGet(systemCtx(), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
	require.NoError(t, err)
	assert.Zero(t, op.Revision, "the system tenant's own policy is not the operator's")
}

func TestCryptoPolicy_BadInput(t *testing.T) {
	svc := newCryptoPolicyService(t)
	ctx := systemCtx()
	_, err := svc.CryptoPolicyGet(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	_, err = svc.CryptoPolicySet(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)

	cases := map[string]error{}
	_, cases["unknown scope get"] = svc.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: "cluster"})
	_, cases["unknown scope set"] = setCryptoPolicy(ctx, svc, "cluster", 0, digestPolicy())
	_, cases["no policy"] = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeOperator, 0, nil)
	_, cases["unknown use"] = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeOperator, 0,
		&transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: "no-such-use"}}})
	_, cases["unknown class"] = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeOperator, 0,
		&transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: string(cryptoagility.UseSignedDocument), RequiredClass: "quantum-ish"}}})
	_, cases["name of another kind"] = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeOperator, 0,
		&transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: string(cryptoagility.UseSignedDocument), Allowed: []string{string(types.HashSHA256)}}}})
	for name, err := range cases {
		assert.ErrorIs(t, err, ErrInvalidCryptoPolicy, name)
	}

	_, err = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeOperator, 4, digestPolicy(types.HashSHA384))
	assert.ErrorIs(t, err, policystore.ErrRevisionConflict, "a stale revision")
}

func TestCryptoPolicy_NotConfigured(t *testing.T) {
	svc := &XKMSService{}
	_, err := svc.CryptoPolicyGet(systemCtx(), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
	assert.ErrorIs(t, err, ErrNotConfigured)
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, digestPolicy(types.HashSHA384))
	assert.ErrorIs(t, err, ErrNotConfigured)
	operator, tenant, err := svc.CryptoPolicies(systemCtx())
	require.NoError(t, err, "no store limits nothing")
	assert.Nil(t, operator)
	assert.Nil(t, tenant)
}

// lockoutCA is a CA whose certificate is cert, or unreadable when err is set.
type lockoutCA struct {
	provider.CA
	cert *x509.Certificate
	err  error
}

func (c lockoutCA) CACertificate() (*x509.Certificate, error) { return c.cert, c.err }

func signedDocumentPolicy(names ...types.SignatureAlgorithmName) *transport.CryptoPolicyDocument {
	allowed := make([]string, len(names))
	for i, n := range names {
		allowed[i] = string(n)
	}
	return &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{
		{Use: string(cryptoagility.UseSignedDocument), Allowed: allowed},
	}}
}

// TestCryptoPolicy_OperatorCannotLockOutTheCAKey: an operator policy that
// lets none of the CA key's signatures into signed-document use is refused,
// naming the CA key, and the prior revision stays (plan 3211, Risks).
func TestCryptoPolicy_OperatorCannotLockOutTheCAKey(t *testing.T) {
	svc := newCryptoPolicyService(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	svc.SetCA(lockoutCA{cert: &x509.Certificate{PublicKey: &key.PublicKey, Subject: pkix.Name{CommonName: "root-ca"}}})

	first, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, signedDocumentPolicy(types.SigECDSAWithSHA256, types.SigEd25519))
	require.NoError(t, err, "a policy the CA key can sign under is written")

	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, first.Revision, signedDocumentPolicy(types.SigEd25519))
	require.ErrorIs(t, err, ErrInvalidCryptoPolicy)
	assert.Contains(t, err.Error(), "CA key")
	assert.Contains(t, err.Error(), "root-ca")
	got, err := svc.CryptoPolicyGet(systemCtx(), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
	require.NoError(t, err)
	assert.Equal(t, first.Revision, got.Revision, "the refused write left the prior revision")

	svc.SetCA(lockoutCA{err: errors.New("ca store unreadable")})
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, first.Revision, signedDocumentPolicy(types.SigECDSAWithSHA256))
	require.ErrorIs(t, err, ErrInvalidCryptoPolicy, "a CA the guard cannot read refuses the write")
}

// TestCryptoPolicy_OperatorCannotLockOutTheSealingKey: while the default
// backend seals, an operator policy that forbids the sealing AEAD for
// stored-secret is refused, naming the sealing key.
func TestCryptoPolicy_OperatorCannotLockOutTheSealingKey(t *testing.T) {
	e := newPolicyEnforcer(t)
	require.True(t, e.svc.CanSealDirect(), "the software backend seals")
	doc := func(names ...types.AEADAlgorithm) *transport.CryptoPolicyDocument {
		allowed := make([]string, len(names))
		for i, n := range names {
			allowed[i] = string(n)
		}
		return &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: string(cryptoagility.UseStoredSecret), Allowed: allowed}}}
	}
	_, err := setCryptoPolicy(systemCtx(), e.svc, transport.CryptoPolicyScopeOperator, 0, doc(types.AEADChaCha20Poly1305))
	require.ErrorIs(t, err, ErrInvalidCryptoPolicy)
	assert.Contains(t, err.Error(), "sealing key")
	_, err = e.svc.CryptoPolicyGet(systemCtx(), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
	require.NoError(t, err)

	_, err = setCryptoPolicy(systemCtx(), e.svc, transport.CryptoPolicyScopeOperator, 0, doc(types.AEADAES256GCM, types.AEADChaCha20Poly1305))
	require.NoError(t, err, "a policy keeping the sealing AEAD is written")
}


// tpm2Provider is a key provider that reports itself as a TPM 2.0, which
// seals a keyed-hash object natively rather than under an AEAD.
type tpm2Provider struct{ types.KeyProvider }

func (tpm2Provider) Type() types.BackendType { return types.BackendTypeTPM2 }

type tpm2Backend struct{ Backend }

func (b tpm2Backend) KeyProvider() types.KeyProvider {
	return tpm2Provider{b.Backend.KeyProvider()}
}

// TestCryptoPolicy_NativeTPMSealerDoesNotDependOnTheSealingAEAD: a TPM 2.0
// default backend seals without AES-256-GCM, so a stored-secret policy that
// leaves it out does not lock the sealing key out and is written.
func TestCryptoPolicy_NativeTPMSealerDoesNotDependOnTheSealingAEAD(t *testing.T) {
	e := newPolicyEnforcer(t)
	e.svc.backends["software"] = tpm2Backend{e.svc.backends["software"]}
	require.True(t, e.svc.CanSealDirect(), "the default backend seals")
	doc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: string(cryptoagility.UseStoredSecret), Allowed: []string{string(types.AEADChaCha20Poly1305)}}}}
	_, err := setCryptoPolicy(systemCtx(), e.svc, transport.CryptoPolicyScopeOperator, 0, doc)
	require.NoError(t, err)
}

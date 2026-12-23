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
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestPackageSeal_KeyedUsesGoThroughTheKeyGate pins that the package-level
// keyed seal and unseal functions (the SDK's ServiceSeal, ServiceUnseal and
// their WithBackend variants) are key uses like XKMSService.Seal/Unseal:
// each is audited, and one whose event cannot be written fails rather than
// returning its result.
func TestPackageSeal_KeyedUsesGoThroughTheKeyGate(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	defaults := defaultSealingKeyAttributes(b.KeyProvider().Type())
	require.NoError(t, ensureSealingKey(ctx, b, defaults))
	cn := defaults.CN
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	data := []byte("package secret")
	sealOpts := func() *types.SealOptions { return &types.SealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}} }
	unsealOpts := func() *types.UnsealOptions {
		return &types.UnsealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}}
	}

	sealed, err := SealWithBackend(ctx, "software", data, sealOpts())
	require.NoError(t, err)
	viaDefault, err := Seal(ctx, data, sealOpts())
	require.NoError(t, err)
	plain, err := UnsealWithBackend(ctx, "software", sealed, unsealOpts())
	require.NoError(t, err)
	assert.Equal(t, data, plain)
	plain, err = Unseal(ctx, viaDefault, unsealOpts())
	require.NoError(t, err)
	assert.Equal(t, data, plain)
	assert.Len(t, keyUseEvents(rec, cn), 4, "each package-level seal and unseal is an audited key use")

	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: errors.New("audit chain unavailable")})
	_, err = SealWithBackend(ctx, "software", data, sealOpts())
	assert.Error(t, err, "a seal whose use cannot be recorded fails")
	_, err = Seal(ctx, data, sealOpts())
	assert.Error(t, err, "a default-backend seal whose use cannot be recorded fails")
	plain, err = UnsealWithBackend(ctx, "software", sealed, unsealOpts())
	assert.Error(t, err, "an unseal whose use cannot be recorded fails")
	assert.Nil(t, plain)
	plain, err = Unseal(ctx, sealed, unsealOpts())
	assert.Error(t, err, "a backend-matched unseal whose use cannot be recorded fails")
	assert.Nil(t, plain)
}

// TestPackageSeal_UsesAreRecordedForTheLocalCaller pins that a package-level
// seal or unseal is an in-process use: its event names the local service as
// the subject, as every other package helper's does, never an empty one.
func TestPackageSeal_UsesAreRecordedForTheLocalCaller(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	defaults := defaultSealingKeyAttributes(b.KeyProvider().Type())
	require.NoError(t, ensureSealingKey(ctx, b, defaults))
	cn := defaults.CN
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	data := []byte("package secret")
	sealed, err := SealWithBackend(ctx, "software", data, &types.SealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}})
	require.NoError(t, err)
	viaDefault, err := Seal(ctx, data, &types.SealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}})
	require.NoError(t, err)
	_, err = UnsealWithBackend(ctx, "software", sealed, &types.UnsealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}})
	require.NoError(t, err)
	_, err = Unseal(ctx, viaDefault, &types.UnsealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}})
	require.NoError(t, err)

	events := keyUseEvents(rec, cn)
	require.Len(t, events, 4)
	for _, e := range events {
		assert.Equal(t, auth.LocalServiceSubject, e.Subject, e.Details["operation"])
	}
}

// TestPackageSeal_UnsealOfNilSealedDataIsRefused pins that an unseal naming a
// backend refuses nil sealed data with the error Unseal returns for it.
func TestPackageSeal_UnsealOfNilSealedDataIsRefused(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	defaults := defaultSealingKeyAttributes(b.KeyProvider().Type())
	require.NoError(t, ensureSealingKey(ctx, b, defaults))
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	plain, err := UnsealWithBackend(ctx, "software", nil, &types.UnsealOptions{KeyAttributes: &types.KeyAttributes{CN: defaults.CN}})
	require.ErrorIs(t, err, ErrInvalidSealedData)
	require.Nil(t, plain)
}

// TestPackageSeal_PasswordProtectedSealingKey pins that a package seal and
// unseal keep the caller's key password on the version they resolve: the
// stored record carries none, so the version alone cannot open the key.
func TestPackageSeal_PasswordProtectedSealingKey(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	password, err := types.NewPasswordFromString("sealing-key-password")
	require.NoError(t, err)
	attrs := defaultSealingKeyAttributes(b.KeyProvider().Type())
	attrs.CN = "password-sealing-key"
	attrs.Password = password
	_, err = b.GenerateECDSA(ctx, attrs)
	require.NoError(t, err)
	keyAttrs := func() *types.KeyAttributes {
		return &types.KeyAttributes{CN: attrs.CN, Password: password}
	}

	data := []byte("package secret")
	sealed, err := SealWithBackend(ctx, "software", data, &types.SealOptions{KeyAttributes: keyAttrs()})
	require.NoError(t, err)
	plain, err := UnsealWithBackend(ctx, "software", sealed, &types.UnsealOptions{KeyAttributes: keyAttrs()})
	require.NoError(t, err)
	assert.Equal(t, data, plain)
}

// TestPackageSeal_ResolvesTheKeyInTheCallersTenant pins that a package seal
// resolves its key, and runs the backend operation, in the caller's tenant
// view: a system key of the same name is never used for a tenant caller,
// and a key only the tenant holds is found.
func TestPackageSeal_ResolvesTheKeyInTheCallersTenant(t *testing.T) {
	svc := admissionService(t)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	genKey(t, svc, "", "shared-seal", "ecdsa", 0)
	genKey(t, svc, "acme", "shared-seal", "ecdsa", 0)
	genKey(t, svc, "acme", "acme-only-seal", "ecdsa", 0)
	data := []byte("tenant secret")
	tenantOf := func() string {
		recs := rec.Records()
		require.NotEmpty(t, recs)
		return recs[len(recs)-1].TenantID
	}
	acme := qrdbsdk.NormalizeTenantID("acme")

	for name, call := range map[string]struct {
		ctx   context.Context
		attrs func(cn string) *types.KeyAttributes
	}{
		"identity tenant":   {identityCtx("acme"), func(cn string) *types.KeyAttributes { return &types.KeyAttributes{CN: cn} }},
		"both, same tenant": {identityCtx("acme"), func(cn string) *types.KeyAttributes { return &types.KeyAttributes{CN: cn, TenantID: "acme"} }},
	} {
		t.Run(name, func(t *testing.T) {
			sealed, err := SealWithBackend(call.ctx, "software", data, &types.SealOptions{KeyAttributes: call.attrs("shared-seal")})
			require.NoError(t, err)
			assert.Equal(t, acme, tenantOf(), "the tenant's key, not the system key of the same name, sealed")
			_, err = UnsealWithBackend(context.Background(), "software", sealed, &types.UnsealOptions{KeyAttributes: &types.KeyAttributes{CN: "shared-seal"}})
			assert.Error(t, err, "the system key of the same name cannot open the tenant's seal")
			plain, err := UnsealWithBackend(call.ctx, "software", sealed, &types.UnsealOptions{KeyAttributes: call.attrs("shared-seal")})
			require.NoError(t, err)
			assert.Equal(t, data, plain)

			sealed, err = SealWithBackend(call.ctx, "software", data, &types.SealOptions{KeyAttributes: call.attrs("acme-only-seal")})
			require.NoError(t, err, "a key only the tenant holds is found in its view")
			plain, err = UnsealWithBackend(call.ctx, "software", sealed, &types.UnsealOptions{KeyAttributes: call.attrs("acme-only-seal")})
			require.NoError(t, err)
			assert.Equal(t, data, plain)
			assert.Equal(t, acme, tenantOf())
		})
	}

	_, err := SealWithBackend(identityCtx("acme"), "software", data, &types.SealOptions{KeyAttributes: &types.KeyAttributes{CN: "shared-seal", TenantID: "other"}})
	var binding *TenantBindingError
	assert.ErrorAs(t, err, &binding, "attributes naming another tenant than the caller's are refused")

	// A caller with no identity is the system tenant's, as XKMSService.Seal
	// holds it: it cannot name a tenant's key (finding 2).
	before := len(keyUseEvents(rec, "acme-only-seal"))
	acmeAttrs := &types.KeyAttributes{CN: "acme-only-seal", TenantID: "acme"}
	_, err = SealWithBackend(context.Background(), "software", data, &types.SealOptions{KeyAttributes: acmeAttrs})
	require.ErrorAs(t, err, &binding, "a caller without an identity cannot seal under a tenant's key")
	_, err = UnsealWithBackend(context.Background(), "software", &types.SealedData{Ciphertext: []byte("x")}, &types.UnsealOptions{KeyAttributes: acmeAttrs})
	require.ErrorAs(t, err, &binding, "a caller without an identity cannot unseal with a tenant's key")
	assert.Len(t, keyUseEvents(rec, "acme-only-seal"), before, "the tenant's key was never used")

	// An explicitly named system tenant goes through the same comparison.
	_, err = SealWithBackend(identityCtx("acme"), "software", data, &types.SealOptions{KeyAttributes: &types.KeyAttributes{CN: "shared-seal", TenantID: qrdbsdk.SystemTenantID}})
	require.ErrorAs(t, err, &binding, "a tenant caller cannot name the system tenant")
	_, err = SealWithBackend(context.Background(), "software", data, &types.SealOptions{KeyAttributes: &types.KeyAttributes{CN: "shared-seal", TenantID: qrdbsdk.SystemTenantID}})
	require.NoError(t, err, "the system tenant named by a system caller is its own")
}

// TestPackageSeal_NeverProvisionsADefaultKey pins the package seal's input
// contract: with no key named and no default sealing key present it is
// refused before admission, and leaves no key behind, audited or not.
func TestPackageSeal_NeverProvisionsADefaultKey(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	defaults := defaultSealingKeyAttributes(b.KeyProvider().Type())
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	for _, opts := range []*types.SealOptions{nil, {}, {KeyAttributes: &types.KeyAttributes{}}} {
		_, err = SealWithBackend(ctx, "software", []byte("data"), opts)
		require.ErrorIs(t, err, ErrInvalidKeyAttributes)
	}
	svc.SetKeyUseAuditLogger(nil)
	_, err = SealWithBackend(ctx, "software", []byte("data"), nil)
	require.Error(t, err)
	_, err = svc.resolveKey(ctx, b, "software", defaults.CN)
	require.ErrorIs(t, err, ErrKeyNotFound, "no default sealing key was created")
	assert.Empty(t, keyUseEvents(rec, defaults.CN))

	// An existing default sealing key is not chosen for a request that
	// names none: the same request is refused whatever the keystore holds.
	require.NoError(t, ensureSealingKey(ctx, b, defaults))
	svc.SetKeyUseAuditLogger(rec)
	for _, opts := range []*types.SealOptions{nil, {}, {KeyAttributes: &types.KeyAttributes{}}} {
		_, err = SealWithBackend(ctx, "software", []byte("data"), opts)
		require.ErrorIs(t, err, ErrInvalidKeyAttributes)
	}
	_, err = UnsealWithBackend(ctx, "software", &types.SealedData{Ciphertext: []byte("x")}, nil)
	require.ErrorIs(t, err, ErrInvalidKeyAttributes)
	assert.Empty(t, keyUseEvents(rec, defaults.CN))
}

// TestPackageSeal_SystemIdentityIsBoundToItsOwnTenant pins that an
// authenticated system-tenant caller is bound to its own tenant as
// XKMSService.Seal binds it: attributes naming another tenant are refused,
// and that tenant's key is neither used nor audited.
func TestPackageSeal_SystemIdentityIsBoundToItsOwnTenant(t *testing.T) {
	svc := admissionService(t)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	genKey(t, svc, "acme", "acme-seal", "ecdsa", 0)
	attrs := func() *types.KeyAttributes { return &types.KeyAttributes{CN: "acme-seal", TenantID: "acme"} }

	_, err := SealWithBackend(systemCtx(), "software", []byte("data"), &types.SealOptions{KeyAttributes: attrs()})
	var binding *TenantBindingError
	require.ErrorAs(t, err, &binding, "a system identity cannot seal under another tenant's key")
	_, err = UnsealWithBackend(systemCtx(), "software", &types.SealedData{Ciphertext: []byte("x")}, &types.UnsealOptions{KeyAttributes: attrs()})
	require.ErrorAs(t, err, &binding, "a system identity cannot unseal with another tenant's key")
	assert.Empty(t, keyUseEvents(rec, "acme-seal"), "the other tenant's key was never used")

	// The tenant itself still seals with it.
	_, err = SealWithBackend(identityCtx("acme"), "software", []byte("data"), &types.SealOptions{KeyAttributes: attrs()})
	require.NoError(t, err)
	assert.Len(t, keyUseEvents(rec, "acme-seal"), 1)
}

// TestPackageSeal_MatchesTheCallersPartition pins that the key a package
// seal names is matched in the partition the caller names: a same-named key
// in another partition is never selected.
func TestPackageSeal_MatchesTheCallersPartition(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	genKey(t, svc, "", "partitioned-seal", "ecdsa", 0)
	_, err := SealWithBackend(ctx, "software", []byte("data"), &types.SealOptions{
		KeyAttributes: &types.KeyAttributes{CN: "partitioned-seal", Partition: types.Partition("absent")},
	})
	require.ErrorIs(t, err, ErrKeyNotFound, "a key in another partition is not the one named")
	_, err = SealWithBackend(ctx, "software", []byte("data"), &types.SealOptions{KeyAttributes: &types.KeyAttributes{CN: "partitioned-seal"}})
	require.NoError(t, err)
}


// TestPackageSeal_RootPartitionIsMatchedExactly covers finding 15: the root
// partition is the empty string, and a package seal naming it selects only
// a root key, while a KID selector, which cannot name a partition, still
// matches any partition.
func TestPackageSeal_RootPartitionIsMatchedExactly(t *testing.T) {
	tenant := recordTenant("")
	root := &types.KeyAttributes{CN: "k", KeyAlgorithm: x509.ECDSA}
	signing := &types.KeyAttributes{CN: "k", KeyAlgorithm: x509.ECDSA, Partition: types.PartitionSigningKeys}
	exactRoot := &types.KeyAttributes{Partition: exactPartition(types.PartitionRoot)}

	got, err := versionsSelected([]*types.KeyAttributes{signing}, "k", tenant, exactRoot)
	require.NoError(t, err)
	assert.Empty(t, got, "a root-partition seal does not select a partitioned key")

	got, err = versionsSelected([]*types.KeyAttributes{root, signing}, "k", tenant, exactRoot)
	require.NoError(t, err, "the root key alone is selected: no ambiguity")
	require.Len(t, got, 1)
	assert.Same(t, root, got[1])

	got, err = versionsSelected([]*types.KeyAttributes{signing}, "k", tenant, &types.KeyAttributes{Partition: exactPartition(types.PartitionSigningKeys)})
	require.NoError(t, err)
	assert.Len(t, got, 1, "a named partition is matched")

	got, err = versionsSelected([]*types.KeyAttributes{signing}, "k", tenant, &types.KeyAttributes{})
	require.NoError(t, err)
	assert.Len(t, got, 1, "a KID selector names no partition and matches any")
}

// fakeTPM2Backend stands in for a TPM 2.0 backend: it records the key
// attributes each seal and unseal reaches it with.
type fakeTPM2Backend struct {
	Backend
	bound  bool
	sealed []*types.KeyAttributes
}

type fakeTPM2Provider struct {
	types.KeyProvider
	bound bool
}

func (p fakeTPM2Provider) Type() types.BackendType  { return types.BackendTypeTPM2 }
func (p fakeTPM2Provider) TenantBoundSealing() bool { return p.bound }

func (b *fakeTPM2Backend) KeyProvider() types.KeyProvider { return fakeTPM2Provider{bound: b.bound} }
func (b *fakeTPM2Backend) Type() types.StoreType          { return types.StoreTPM2 }
func (b *fakeTPM2Backend) Seal(_ context.Context, _ []byte, opts *types.SealOptions) (*types.SealedData, error) {
	var attrs *types.KeyAttributes
	if opts != nil {
		attrs = opts.KeyAttributes
	}
	b.sealed = append(b.sealed, attrs)
	return &types.SealedData{Ciphertext: []byte("sealed")}, nil
}
func (b *fakeTPM2Backend) Unseal(_ context.Context, _ *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	var attrs *types.KeyAttributes
	if opts != nil {
		attrs = opts.KeyAttributes
	}
	b.sealed = append(b.sealed, attrs)
	return []byte("plain"), nil
}

// TestPackageSeal_TPM2IsBoundToTheCallersTenant pins that a package seal or
// unseal on TPM2 resolves the caller's tenant first: a TPM that binds sealed
// objects to a tenant receives the tenant's scoped attributes, one that
// cannot is refused for a tenant caller, and another tenant is refused.
func TestPackageSeal_TPM2IsBoundToTheCallersTenant(t *testing.T) {
	svc := admissionService(t)
	ctx := identityCtx("acme")
	attrs := func() *types.KeyAttributes { return &types.KeyAttributes{CN: "tpm-object"} }

	bound := &fakeTPM2Backend{bound: true}
	_, err := svc.sealWith(ctx, bound, "tpm2", []byte("data"), &types.SealOptions{KeyAttributes: attrs()})
	require.NoError(t, err)
	_, err = svc.unsealWith(ctx, bound, "tpm2", &types.SealedData{}, &types.UnsealOptions{KeyAttributes: attrs()})
	require.NoError(t, err)
	require.Len(t, bound.sealed, 2)
	for _, got := range bound.sealed {
		require.NotNil(t, got)
		assert.Equal(t, qrdbsdk.NormalizeTenantID("acme"), qrdbsdk.NormalizeTenantID(got.TenantID), "the tenant view scoped the object")
	}

	unbound := &fakeTPM2Backend{}
	_, err = svc.sealWith(ctx, unbound, "tpm2", []byte("data"), &types.SealOptions{KeyAttributes: attrs()})
	require.ErrorIs(t, err, ErrSealingNotSupported, "a TPM that cannot bind objects to a tenant refuses a tenant caller")
	_, err = svc.unsealWith(ctx, unbound, "tpm2", &types.SealedData{}, &types.UnsealOptions{KeyAttributes: attrs()})
	require.ErrorIs(t, err, ErrSealingNotSupported)
	assert.Empty(t, unbound.sealed, "the unbound TPM was never called")

	other := &types.KeyAttributes{CN: "tpm-object", TenantID: "globex"}
	_, err = svc.sealWith(ctx, bound, "tpm2", []byte("data"), &types.SealOptions{KeyAttributes: other})
	var binding *TenantBindingError
	require.ErrorAs(t, err, &binding, "attributes naming another tenant are refused on TPM2 too")
	assert.Len(t, bound.sealed, 2)

	// With no object named the TPM would use its system scope's Platform
	// SRK and key store: a tenant call is refused before dispatch (finding 1).
	_, err = svc.sealWith(ctx, bound, "tpm2", []byte("data"), nil)
	require.ErrorIs(t, err, ErrInvalidKeyAttributes)
	_, err = svc.sealWith(ctx, bound, "tpm2", []byte("data"), &types.SealOptions{})
	require.ErrorIs(t, err, ErrInvalidKeyAttributes)
	_, err = svc.unsealWith(ctx, bound, "tpm2", &types.SealedData{}, nil)
	require.ErrorIs(t, err, ErrInvalidKeyAttributes)
	_, err = svc.unsealWith(ctx, bound, "tpm2", &types.SealedData{}, &types.UnsealOptions{})
	require.ErrorIs(t, err, ErrInvalidKeyAttributes)
	assert.Len(t, bound.sealed, 2, "the TPM was never called without a tenant-bound object")
}

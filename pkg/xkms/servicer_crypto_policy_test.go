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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// newCryptoPolicyService returns a service over an in-memory policy store
// with an audit sink that keeps nothing.
func newCryptoPolicyService(t *testing.T) *XKMSService {
	t.Helper()
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc := &XKMSService{}
	svc.SetAuditLogger(audittest.Discard{})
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
	doc := &transport.CryptoPolicyDocument{DefaultClass: "hybrid", Uses: []transport.CryptoPolicyUse{{
		Use:           string(cryptoagility.UseKeyServiceSignature),
		Allowed:       []string{string(types.SigECDSAWithSHA384), string(types.SigECDSAWithSHA256)},
		MinStrength:   128,
		RequiredClass: "classical",
		Class:         "classical",
		Default:       string(types.SigECDSAWithSHA384),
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
		&transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: string(cryptoagility.UseKeyServiceSignature), RequiredClass: "quantum-ish"}}})
	_, cases["unknown default class"] = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeOperator, 0,
		&transport.CryptoPolicyDocument{DefaultClass: "quantum-ish"})
	_, cases["unknown class of a use"] = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeOperator, 0,
		&transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: string(cryptoagility.UseKeyServiceSignature), Class: "quantum-ish"}}})
	_, cases["default of another kind"] = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeOperator, 0,
		&transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: string(cryptoagility.UseKeyServiceSignature), Default: string(types.HashSHA256)}}})
	_, cases["name of another kind"] = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeOperator, 0,
		&transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: string(cryptoagility.UseKeyServiceSignature), Allowed: []string{string(types.HashSHA256)}}}})
	for name, err := range cases {
		assert.ErrorIs(t, err, ErrInvalidCryptoPolicy, name)
	}

	_, err = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeOperator, 4, digestPolicy(types.HashSHA384))
	assert.ErrorIs(t, err, policystore.ErrRevisionConflict, "a stale revision")
}

// signatureClassPolicy is a wire policy with one entry, for the key-service
// signature use.
func signatureClassPolicy(use transport.CryptoPolicyUse) *transport.CryptoPolicyDocument {
	use.Use = string(cryptoagility.UseKeyServiceSignature)
	return &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{use}}
}

// TestCryptoPolicySet_TenantClassAgainstARequiredClassRefused proves a tenant
// policy whose class goes against the class the operator requires for a use
// is refused when it is written, and one that keeps to it is stored.
func TestCryptoPolicySet_TenantClassAgainstARequiredClassRefused(t *testing.T) {
	svc := newCryptoPolicyService(t)
	_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0,
		signatureClassPolicy(transport.CryptoPolicyUse{RequiredClass: "hybrid"}))
	require.NoError(t, err)

	ctx := tenantCtx("tenant-a")
	for name, doc := range map[string]*transport.CryptoPolicyDocument{
		"class of the use":          signatureClassPolicy(transport.CryptoPolicyUse{Class: "classical"}),
		"default class":             {DefaultClass: "classical"},
		"required class of the use": signatureClassPolicy(transport.CryptoPolicyUse{RequiredClass: "classical"}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 0, doc)
			require.ErrorIs(t, err, policystore.ErrWiderThanOperator)
			assert.ErrorIs(t, err, ErrInvalidCryptoPolicy, "the caller's error")
			got, err := svc.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant})
			require.NoError(t, err)
			assert.Zero(t, got.Revision, "the refused policy was not written")
		})
	}

	apart := signatureClassPolicy(transport.CryptoPolicyUse{Class: "hybrid"})
	apart.DefaultClass = "classical"
	set, err := setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 0, apart)
	require.NoError(t, err, "a default class beside the required class of the use it is set apart from")
	assert.Equal(t, apart, set.Policy)
}

// classEvents returns the class-change events rec holds.
func classEvents(rec *audittest.Recorder) []*audit.Event {
	var out []*audit.Event
	for _, ev := range rec.Events() {
		if ev.Action == auditActionCryptoPolicyClass {
			out = append(out, ev)
		}
	}
	return out
}

// TestCryptoPolicySet_ClassChangeIsAudited proves a write that changes a
// class or the default of a use leaves one event with the identity that made
// it and what changed, and that a write that changes none, or is refused,
// leaves none.
func TestCryptoPolicySet_ClassChangeIsAudited(t *testing.T) {
	svc := newCryptoPolicyService(t)
	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)
	t.Cleanup(func() { svc.SetAuditLogger(nil) })

	_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, digestPolicy(types.HashSHA384))
	require.NoError(t, err)
	require.Empty(t, classEvents(rec), "an allow-list is not a class")

	operator := digestPolicy(types.HashSHA384)
	operator.DefaultClass = "classical"
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 1, operator)
	require.NoError(t, err)
	events := classEvents(rec)
	require.Len(t, events, 1)
	assert.Equal(t, "so@example.com", events[0].Subject)
	assert.Equal(t, auth.ResourceCryptoPolicy, events[0].Resource)
	assert.Equal(t, audit.OutcomeAllow, events[0].Outcome)
	assert.Equal(t, map[string]string{
		"layer": "service", "scope": transport.CryptoPolicyScopeOperator, "default_class": "none -> classical",
	}, events[0].Details)

	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 2, operator)
	require.NoError(t, err)
	assert.Len(t, classEvents(rec), 1, "the same classes written again")

	ctx := tenantCtx("tenant-a")
	_, err = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 0,
		signatureClassPolicy(transport.CryptoPolicyUse{RequiredClass: "classical", Class: "classical", Default: string(types.SigECDSAWithSHA384)}))
	require.NoError(t, err)
	events = classEvents(rec)
	require.Len(t, events, 2)
	assert.Equal(t, "user@tenant-a", events[1].Subject)
	assert.Equal(t, map[string]string{
		"layer": "service", "scope": transport.CryptoPolicyScopeTenant, "target_tenant": "tenant-a",
		"key-service-signature.class":          "none -> classical",
		"key-service-signature.required_class": "none -> classical",
		"key-service-signature.default":        "(not set) -> " + string(types.SigECDSAWithSHA384),
	}, events[1].Details)

	_, err = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 0, &transport.CryptoPolicyDocument{DefaultClass: "hybrid"})
	require.ErrorIs(t, err, policystore.ErrRevisionConflict)
	_, err = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 1, digestPolicy(types.HashSHA256))
	require.ErrorIs(t, err, policystore.ErrWiderThanOperator)
	assert.Len(t, classEvents(rec), 2, "a refused write changed no class")

	_, err = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 1, &transport.CryptoPolicyDocument{})
	require.NoError(t, err)
	events = classEvents(rec)
	require.Len(t, events, 3, "clearing a class changes it")
	assert.Equal(t, "classical -> none", events[2].Details["key-service-signature.class"])
}

// TestCryptoPolicySet_RevisionNotReadIsRefusedBeforeTheWrite: a write for a
// revision the policy has not reached is refused where its changes are
// compared, so a writer that commits that revision meanwhile cannot make
// the store take a class change no event records.
func TestCryptoPolicySet_RevisionNotReadIsRefusedBeforeTheWrite(t *testing.T) {
	svc := newCryptoPolicyService(t)
	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)
	next := &cryptoagility.Policy{DefaultClass: cryptoagility.ClassPostQuantum}
	for scope, tenant := range map[string]string{
		transport.CryptoPolicyScopeOperator: "",
		transport.CryptoPolicyScopeTenant:   "tenant-a",
	} {
		t.Run(scope, func(t *testing.T) {
			req := &transport.CryptoPolicySetRequest{Scope: scope, Revision: 1}
			err := svc.auditCryptoPolicyClass(systemCtx(), req, tenant, &policystore.Record{}, next)
			require.ErrorIs(t, err, policystore.ErrRevisionConflict)

			// The caller sees the error the store gives for a stale revision.
			store, serr := svc.cryptoPolicyStore()
			require.NoError(t, serr)
			if tenant == "" {
				_, serr = store.PutOperator(systemCtx(), 1, next)
			} else {
				_, serr = store.PutTenant(systemCtx(), tenant, 1, next)
			}
			assert.EqualError(t, err, serr.Error())
		})
	}
	assert.Empty(t, classEvents(rec))
}

// TestCryptoPolicySet_ClassChangeNeedsASinkAndAnIdentity: a write that
// changes a class or a default is refused before the store is written when
// no event could record it or name who made it, and a write that changes
// neither is taken as before.
func TestCryptoPolicySet_ClassChangeNeedsASinkAndAnIdentity(t *testing.T) {
	nameless := auth.WithIdentity(context.Background(), &auth.Identity{})
	for name, tc := range map[string]struct {
		ctx  context.Context
		sink qrdbsdk.NodeAuditLogger
		want error
	}{
		"no sink":                     {ctx: systemCtx(), want: ErrNotConfigured},
		"no identity":                 {ctx: context.Background(), sink: audittest.Discard{}, want: auth.ErrUnauthenticated},
		"an identity with no subject": {ctx: nameless, sink: audittest.Discard{}, want: auth.ErrUnauthenticated},
	} {
		for _, scope := range []string{transport.CryptoPolicyScopeOperator, transport.CryptoPolicyScopeTenant} {
			t.Run(name+"/"+scope, func(t *testing.T) {
				svc := newCryptoPolicyService(t)
				svc.SetAuditLogger(tc.sink)
				for _, doc := range []*transport.CryptoPolicyDocument{
					{DefaultClass: "classical"},
					signatureClassPolicy(transport.CryptoPolicyUse{Default: string(types.SigECDSAWithSHA384)}),
				} {
					_, err := setCryptoPolicy(tc.ctx, svc, scope, 0, doc)
					require.ErrorIs(t, err, tc.want)
					got, err := svc.CryptoPolicyGet(tc.ctx, &transport.CryptoPolicyRequest{Scope: scope})
					require.NoError(t, err)
					assert.Zero(t, got.Revision, "the refused policy was not written")
				}
				_, err := setCryptoPolicy(tc.ctx, svc, scope, 0, digestPolicy(types.HashSHA384))
				assert.NoError(t, err, "an allow-list changes no class")
			})
		}
	}
}

// TestCryptoPolicySet_LocalServiceClassChangeIsNamed: the service's own
// in-process work carries no identity and is recorded under the local
// service's name.
func TestCryptoPolicySet_LocalServiceClassChangeIsNamed(t *testing.T) {
	svc := newCryptoPolicyService(t)
	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)
	_, err := setCryptoPolicy(auth.WithLocalCaller(context.Background()), svc, transport.CryptoPolicyScopeOperator, 0,
		&transport.CryptoPolicyDocument{DefaultClass: "classical"})
	require.NoError(t, err)
	events := classEvents(rec)
	require.Len(t, events, 1)
	assert.Equal(t, auth.LocalServiceSubject, events[0].Subject)
}

// TestCryptoPolicySet_DefaultNamedNoneIsAudited: "none" is a LUKS2 integrity
// name, so setting it as the default, and clearing it, each leave an event
// that tells it from a default not set.
func TestCryptoPolicySet_DefaultNamedNoneIsAudited(t *testing.T) {
	svc := newCryptoPolicyService(t)
	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)
	field := string(cryptoagility.UseLUKS2Integrity) + ".default"
	none := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{
		{Use: string(cryptoagility.UseLUKS2Integrity), Default: "none"},
	}}
	for revision, step := range []struct {
		doc  *transport.CryptoPolicyDocument
		want string
	}{
		{none, "(not set) -> none"},
		{&transport.CryptoPolicyDocument{}, "none -> (not set)"},
	} {
		_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, uint64(revision), step.doc)
		require.NoError(t, err)
		events := classEvents(rec)
		require.Len(t, events, revision+1)
		assert.Equal(t, step.want, events[revision].Details[field])
	}
	none.Uses[0].Default = unsetDefault
	_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 2, none)
	assert.ErrorIs(t, err, ErrInvalidCryptoPolicy, "no algorithm is named as an unset default is shown")
}

// classEventRefuser is an audit sink that fails for the class-change event
// and keeps every other one.
type classEventRefuser struct {
	audittest.Recorder
	err error
}

func (r *classEventRefuser) Emit(ctx context.Context, ev qrdbsdk.NodeAuditEvent) error {
	if ev.Action == auditActionCryptoPolicyClass {
		return r.err
	}
	return r.Recorder.Emit(ctx, ev)
}

// TestCryptoPolicySet_UnauditedClassChangeIsNotWritten proves a class change
// whose audit event fails is not stored, in either scope.
func TestCryptoPolicySet_UnauditedClassChangeIsNotWritten(t *testing.T) {
	svc := newCryptoPolicyService(t)
	sinkDown := errors.New("sink down")
	svc.SetAuditLogger(&classEventRefuser{err: sinkDown})
	t.Cleanup(func() { svc.SetAuditLogger(nil) })

	for scope, ctx := range map[string]context.Context{
		transport.CryptoPolicyScopeOperator: systemCtx(),
		transport.CryptoPolicyScopeTenant:   tenantCtx("tenant-a"),
	} {
		_, err := setCryptoPolicy(ctx, svc, scope, 0, &transport.CryptoPolicyDocument{DefaultClass: "classical"})
		require.ErrorIs(t, err, sinkDown, scope)
		got, err := svc.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: scope})
		require.NoError(t, err)
		assert.Zero(t, got.Revision, scope)
	}
}

func TestCryptoPolicy_NotConfigured(t *testing.T) {
	svc := &XKMSService{}
	_, err := svc.CryptoPolicyGet(systemCtx(), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
	assert.ErrorIs(t, err, ErrNotConfigured)
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, digestPolicy(types.HashSHA384))
	assert.ErrorIs(t, err, ErrNotConfigured)
	operator, tenant, err := svc.CryptoPolicies(systemCtx())
	require.ErrorIs(t, err, ErrNotConfigured, "no store is not read as an empty policy")
	assert.Nil(t, operator)
	assert.Nil(t, tenant)
}

// TestCryptoPolicy_StoreFaultPropagates: a store that could not be built
// fails every call with why, never reads as no policy, and a store wired
// later clears the fault.
func TestCryptoPolicy_StoreFaultPropagates(t *testing.T) {
	cause := errors.New("crypto policy database unavailable")
	svc := &XKMSService{}
	svc.SetCryptoPolicyStoreFailed(cause)

	_, err := svc.CryptoPolicyGet(systemCtx(), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
	assert.ErrorIs(t, err, cause)
	_, err = svc.CryptoPolicyGet(tenantCtx("tenant-a"), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant})
	assert.ErrorIs(t, err, cause)
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, digestPolicy(types.HashSHA384))
	assert.ErrorIs(t, err, cause)
	_, err = setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 0, digestPolicy(types.HashSHA384))
	assert.ErrorIs(t, err, cause)
	operator, tenant, err := svc.CryptoPolicies(tenantCtx("tenant-a"))
	require.ErrorIs(t, err, cause)
	assert.ErrorIs(t, err, ErrNotConfigured, "a build fault refuses as not configured")
	assert.Nil(t, operator)
	assert.Nil(t, tenant)

	svc.SetCryptoPolicyStoreFailed(nil)
	_, _, err = svc.CryptoPolicies(tenantCtx("tenant-a"))
	assert.ErrorIs(t, err, ErrNotConfigured, "a fault without a cause still refuses")

	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	_, _, err = svc.CryptoPolicies(tenantCtx("tenant-a"))
	assert.NoError(t, err, "wiring a store clears the fault")
}

// TestCryptoPolicy_PermissionRefusedInTheService: an embedded caller has no
// transport gate, so the service checks crypto_policy:get and
// crypto_policy:update itself. A refused write leaves the revision as it
// was.
func TestCryptoPolicy_PermissionRefusedInTheService(t *testing.T) {
	permGet := auth.ResourceCryptoPolicy + ":" + auth.ActionGet
	permUpdate := auth.ResourceCryptoPolicy + ":" + auth.ActionUpdate
	svc := newCryptoPolicyService(t)
	authorize := func(perms ...string) {
		grants := map[string]bool{}
		for _, p := range perms {
			grants[p] = true
		}
		svc.SetAuthorizer(auth.NewAuthorizer(&grantSetRBAC{grants: grants}))
	}
	getOp := func(ctx context.Context) (*transport.CryptoPolicy, error) {
		return svc.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
	}

	authorize(permGet, permUpdate)
	_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, digestPolicy(types.HashSHA384))
	require.NoError(t, err)
	_, err = setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 0, digestPolicy(types.HashSHA384))
	require.NoError(t, err)

	authorize(permGet)
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 1, digestPolicy(types.HashSHA512))
	requireDenied(t, err)
	_, err = setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 1, digestPolicy(types.HashSHA384))
	requireDenied(t, err)
	op, err := getOp(systemCtx())
	require.NoError(t, err)
	assert.Equal(t, uint64(1), op.Revision, "the refused operator write changed nothing")
	assert.Equal(t, digestPolicy(types.HashSHA384), op.Policy)
	tn, err := svc.CryptoPolicyGet(tenantCtx("tenant-a"), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), tn.Revision, "the refused tenant write changed nothing")

	authorize()
	_, err = getOp(systemCtx())
	requireDenied(t, err)
	_, err = svc.CryptoPolicyGet(tenantCtx("tenant-a"), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant})
	requireDenied(t, err)

	authorize(permGet, permUpdate)
	_, err = getOp(context.Background())
	assert.ErrorIs(t, err, auth.ErrUnauthenticated, "an enabled authorizer refuses a call with no identity")
}

// lockoutCA is a CA whose certificate is cert.
type lockoutCA struct {
	provider.CA
	cert *x509.Certificate
}

func (c *lockoutCA) CACertificate() (*x509.Certificate, error) { return c.cert, nil }
func (c *lockoutCA) IsInitialized() bool                       { return true }

// selfSignedCA returns a CA certificate over a key generated here.
func selfSignedCA(t *testing.T, cn string, key crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func issuerSignaturePolicy(use transport.CryptoPolicyUse) *transport.CryptoPolicyDocument {
	use.Use = string(cryptoagility.UseCertificateIssuerSignature)
	return &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{use}}
}

// TestCryptoPolicy_OperatorCannotLockOutTheCAKey: an operator policy under
// which the CA key could sign nothing is refused, the error names the key,
// and the stored policy is left as it was.
func TestCryptoPolicy_OperatorCannotLockOutTheCAKey(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		key     crypto.Signer
		refused *transport.CryptoPolicyDocument
		allowed *transport.CryptoPolicyDocument
		names   string
	}{
		"ECDSA key, only Ed25519 allowed": {
			key:     ecKey,
			refused: issuerSignaturePolicy(transport.CryptoPolicyUse{Allowed: []string{string(types.SigEd25519)}}),
			allowed: issuerSignaturePolicy(transport.CryptoPolicyUse{Allowed: []string{string(types.SigECDSAWithSHA384)}}),
			names:   "no signature",
		},
		"RSA key below the minimum modulus": {
			key:     rsaKey,
			refused: issuerSignaturePolicy(transport.CryptoPolicyUse{MinRSAModulus: 3072}),
			allowed: issuerSignaturePolicy(transport.CryptoPolicyUse{MinRSAModulus: 2048}),
			names:   "2048-bit RSA key",
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc := newCryptoPolicyService(t)
			svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Lockout Root", tc.key)})

			_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, tc.refused)
			require.ErrorIs(t, err, ErrInvalidCryptoPolicy)
			assert.Contains(t, err.Error(), `CA key of "Lockout Root"`, "the error names the key")
			assert.Contains(t, err.Error(), tc.names)
			got, err := svc.CryptoPolicyGet(systemCtx(), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
			require.NoError(t, err)
			assert.Zero(t, got.Revision, "the refused policy was not written")

			_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, tc.allowed)
			assert.NoError(t, err, "a policy the CA key can still sign under is written")
		})
	}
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

// TestCryptoPolicy_SystemTenantPolicyCannotLockOut: the system tenant's own
// tenant policy judges the service's system callers beside the operator
// policy, so the lockout guard runs on it too: a system-tenant policy, or
// an operator policy combined with it, under which the CA key could sign
// nothing or the sealing key could not seal, is refused and not written.
// Another tenant's policy judges no system caller and is not limited.
func TestCryptoPolicy_SystemTenantPolicyCannotLockOut(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	only := func(names ...types.SignatureAlgorithmName) *transport.CryptoPolicyDocument {
		allowed := make([]string, len(names))
		for i, n := range names {
			allowed[i] = string(n)
		}
		return issuerSignaturePolicy(transport.CryptoPolicyUse{Allowed: allowed})
	}
	getTenant := func(ctx context.Context, svc *XKMSService) uint64 {
		got, err := svc.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant})
		require.NoError(t, err)
		return got.Revision
	}

	t.Run("CA key, system tenant policy", func(t *testing.T) {
		svc := newCryptoPolicyService(t)
		svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Lockout Root", ecKey)})
		_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeTenant, 0, only(types.SigEd25519))
		require.ErrorIs(t, err, ErrInvalidCryptoPolicy)
		assert.Contains(t, err.Error(), `CA key of "Lockout Root"`)
		assert.Zero(t, getTenant(systemCtx(), svc), "the refused policy was not written")

		_, err = setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 0, only(types.SigEd25519))
		require.NoError(t, err, "another tenant's policy judges no system caller")
		_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeTenant, 0, only(types.SigECDSAWithSHA384))
		require.NoError(t, err, "a system tenant policy the CA key can sign under is written")
	})

	t.Run("CA key, operator policy combined with the system tenant's", func(t *testing.T) {
		svc := newCryptoPolicyService(t)
		svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Lockout Root", ecKey)})
		_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeTenant, 0, only(types.SigEd25519, types.SigECDSAWithSHA384))
		require.NoError(t, err)
		_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, only(types.SigEd25519, types.SigECDSAWithSHA256))
		require.ErrorIs(t, err, ErrInvalidCryptoPolicy, "each allows a CA signature alone, the two together none")
		got, err := svc.CryptoPolicyGet(systemCtx(), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
		require.NoError(t, err)
		assert.Zero(t, got.Revision, "the refused operator policy was not written")
		_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, only(types.SigEd25519, types.SigECDSAWithSHA384))
		require.NoError(t, err)
	})

	t.Run("sealing key, system tenant policy", func(t *testing.T) {
		e := newPolicyEnforcer(t)
		doc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: string(cryptoagility.UseStoredSecret), Allowed: []string{string(types.AEADChaCha20Poly1305)}}}}
		_, err := setCryptoPolicy(systemCtx(), e.svc, transport.CryptoPolicyScopeTenant, 0, doc)
		require.ErrorIs(t, err, ErrInvalidCryptoPolicy)
		assert.Contains(t, err.Error(), "sealing key")
		assert.Zero(t, getTenant(systemCtx(), e.svc))
		_, err = setCryptoPolicy(tenantCtx("tenant-a"), e.svc, transport.CryptoPolicyScopeTenant, 0, doc)
		require.NoError(t, err, "another tenant's policy judges no system caller")
	})
}

// TestCryptoPolicy_OperatorCannotLockOutTheCAIssuerSignature: retiring the
// one signature a P-256 CA issues certificates with for the
// certificate-issuer use is refused, though every other use stays
// unrestricted (finding 4 of #3319 round 11).
func TestCryptoPolicy_OperatorCannotLockOutTheCAIssuerSignature(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	svc := newCryptoPolicyService(t)
	svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Issuer Root", ecKey)})
	issuerPolicy := func(u transport.CryptoPolicyUse) *transport.CryptoPolicyDocument {
		u.Use = string(cryptoagility.UseCertificateIssuerSignature)
		return &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{u}}
	}

	refused := issuerPolicy(transport.CryptoPolicyUse{Retired: []transport.CryptoPolicyRetirement{{Name: string(types.SigECDSAWithSHA256)}}})
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, refused)
	require.ErrorIs(t, err, ErrInvalidCryptoPolicy)
	assert.Contains(t, err.Error(), string(cryptoagility.UseCertificateIssuerSignature))

	allowed := issuerPolicy(transport.CryptoPolicyUse{Retired: []transport.CryptoPolicyRetirement{{Name: string(types.SigECDSAWithSHA384)}}})
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, allowed)
	assert.NoError(t, err, "a policy that leaves the CA's issuer signature allowed is written")
}

// TestCryptoPolicy_OperatorCannotRetireTheLogSignature: the transparency
// log's heads are signed by the CA key, so retiring the head signature that
// key makes (ECDSA with SHA-256 under P-256, Ed25519 under Ed25519) for the
// transparency-log use is refused before the policy is saved; retiring a
// signature the log does not make is written (finding 4 of #3319 round 13).
func TestCryptoPolicy_OperatorCannotRetireTheLogSignature(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	retire := func(name types.SignatureAlgorithmName) *transport.CryptoPolicyDocument {
		return &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
			Use:     string(cryptoagility.UseTransparencyLogSignature),
			Retired: []transport.CryptoPolicyRetirement{{Name: string(name)}},
		}}}
	}
	for _, tc := range []struct {
		desc         string
		key          crypto.Signer
		head, unused types.SignatureAlgorithmName
	}{
		{"P-256", ecKey, types.SigECDSAWithSHA256, types.SigEd25519},
		{"Ed25519", edKey, types.SigEd25519, types.SigECDSAWithSHA256},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			svc := newCryptoPolicyService(t)
			svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Log Root", tc.key)})

			_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, retire(tc.head))
			require.ErrorIs(t, err, ErrInvalidCryptoPolicy)
			assert.Contains(t, err.Error(), "transparency-log signer")
			assert.Contains(t, err.Error(), string(tc.head))
			got, err := svc.CryptoPolicyGet(systemCtx(), &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
			require.NoError(t, err)
			assert.Zero(t, got.Revision, "the refused policy was not written")

			_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, retire(tc.unused))
			assert.NoError(t, err, "a policy that leaves the log's head signature allowed is written")
		})
	}
}

// TestCryptoPolicy_OperatorCannotLockOutATenantIssuer: with a P-256
// service-wide CA and an Ed25519 tenant CA, retiring Ed25519 for the
// certificate-issuer use is refused, as the tenant would be left with no
// issuer signature; a tenant whose issuer cannot be resolved is not
// checked (finding 4 of #3319 round 12).
func TestCryptoPolicy_OperatorCannotLockOutATenantIssuer(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	svc := newCryptoPolicyService(t)
	svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Global Root", ecKey)})
	svc.SetTenantService(&fakeTenantServicer{listReturn: []qrdbsdk.ServiceTenantInfo{{ID: "tenant-ed"}, {ID: "tenant-none"}}})
	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{
		"tenant-ed": selfSignedCA(t, "Tenant Root", edKey),
	}})
	retire := func(name types.SignatureAlgorithmName) *transport.CryptoPolicyDocument {
		return &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
			Use:     string(cryptoagility.UseCertificateIssuerSignature),
			Retired: []transport.CryptoPolicyRetirement{{Name: string(name)}},
		}}}
	}
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, retire(types.SigEd25519))
	require.ErrorIs(t, err, ErrInvalidCryptoPolicy)
	assert.Contains(t, err.Error(), "tenant-ed")

	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, retire(types.SigECDSAWithSHA384))
	assert.NoError(t, err, "a policy that leaves every issuer signature allowed is written")
}

// TestCryptoPolicy_IssuerLookupFailureRefuses: a tenant issuer lookup that
// fails on storage or KMS, rather than finding no issuer, refuses the
// policy, since the issuer it hides could be locked out (finding 1 of
// #3319 round 13).
func TestCryptoPolicy_IssuerLookupFailureRefuses(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	svc := newCryptoPolicyService(t)
	svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Global Root", ecKey)})
	svc.SetTenantService(&fakeTenantServicer{listReturn: []qrdbsdk.ServiceTenantInfo{{ID: "tenant-kms"}}})
	svc.SetTenantRecords(&issuerRecordsFake{errs: map[string]error{"tenant-kms": errors.New("kms unavailable")}})
	doc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
		Use:     string(cryptoagility.UseCertificateIssuerSignature),
		Retired: []transport.CryptoPolicyRetirement{{Name: string(types.SigEd25519)}},
	}}}
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, doc)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tenant-kms")
	assert.Contains(t, err.Error(), "kms unavailable")

	svc.SetTenantRecords(&issuerRecordsFake{})
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, doc)
	assert.NoError(t, err, "a tenant with no issuer is skipped")
}

// TestCryptoPolicy_UnavailableIssuerBlocksOnlyIssuerPolicies: a tenant
// issuer lookup that fails blocks only an operator policy that restricts
// the certificate-issuer use; a digest policy, or clearing every
// restriction, needs no issuer lookup and is written (finding 4 of #3319
// round 14).
func TestCryptoPolicy_UnavailableIssuerBlocksOnlyIssuerPolicies(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	svc := newCryptoPolicyService(t)
	svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Global Root", ecKey)})
	svc.SetTenantService(&fakeTenantServicer{listReturn: []qrdbsdk.ServiceTenantInfo{{ID: "tenant-kms"}}})
	svc.SetTenantRecords(&issuerRecordsFake{errs: map[string]error{"tenant-kms": errors.New("kms unavailable")}})

	rec, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, digestPolicy(types.HashSHA384))
	require.NoError(t, err, "a digest policy excludes no issuer signature")
	rec, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, rec.Revision, &transport.CryptoPolicyDocument{})
	require.NoError(t, err, "clearing every restriction excludes no issuer signature")

	issuerDoc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
		Use:     string(cryptoagility.UseCertificateIssuerSignature),
		Retired: []transport.CryptoPolicyRetirement{{Name: string(types.SigEd25519)}},
	}}}
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, rec.Revision, issuerDoc)
	require.Error(t, err, "a policy that restricts the issuer use still depends on the issuer")
	assert.Contains(t, err.Error(), "kms unavailable")
}

// TestCryptoPolicy_UnenumerableTenantIssuersRefuse: with tenant records
// that resolve issuers but no tenant service to list the tenants, or a
// lookup that answers neither a certificate nor its absence, a policy
// restricting the certificate-issuer use is refused rather than checked
// against the service CA only (finding 6 of #3319 round 15).
func TestCryptoPolicy_UnenumerableTenantIssuersRefuse(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	svc := newCryptoPolicyService(t)
	svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Global Root", ecKey)})
	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{
		"tenant-ed": selfSignedCA(t, "Tenant Root", edKey),
	}})
	doc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
		Use:     string(cryptoagility.UseCertificateIssuerSignature),
		Retired: []transport.CryptoPolicyRetirement{{Name: string(types.SigEd25519)}},
	}}}
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, doc)
	require.ErrorIs(t, err, ErrNotConfigured, "no tenant service lists the tenants")

	svc.SetTenantService(&fakeTenantServicer{listReturn: []qrdbsdk.ServiceTenantInfo{{ID: "tenant-nil"}}})
	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{"tenant-nil": nil}})
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, doc)
	require.ErrorIs(t, err, ErrNotConfigured, "a nil certificate with no error is no absence")
	assert.Contains(t, err.Error(), "tenant-nil")
}

// TestPolicyLockout_CAKeyJudgedByItsOwnUses: the CA key is judged by the
// two uses it signs under, certificates and log heads. A policy on another
// signature use that leaves out the CA key's algorithm locks nothing out
// and is written.
func TestPolicyLockout_CAKeyJudgedByItsOwnUses(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for use, refused := range map[cryptoagility.Use]bool{
		cryptoagility.UseSignedDocument:             false,
		cryptoagility.UseKeyServiceSignature:        false,
		cryptoagility.UseCertificateIssuerSignature: true,
		cryptoagility.UseTransparencyLogSignature:   true,
	} {
		t.Run(string(use), func(t *testing.T) {
			svc := newCryptoPolicyService(t)
			svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Lockout Root", ecKey)})
			doc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
				Use: string(use), Allowed: []string{string(types.SigEd25519)},
			}}}
			_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, doc)
			if !refused {
				require.NoError(t, err, "the CA key signs nothing under this use")
				return
			}
			require.ErrorIs(t, err, ErrInvalidCryptoPolicy)
			assert.Contains(t, err.Error(), `CA key of "Lockout Root"`, "the error names the key")
			assert.Contains(t, err.Error(), string(use), "the error names the use")
		})
	}
}

// TestCryptoPolicy_CAKeyJudgedByItsOwnModulus: the lockout check rates the
// CA's real key, so a 4096-bit RSA CA key keeps working under a 3072-bit
// minimum modulus and a 128-bit minimum strength, which a key rated at the
// smallest modulus (2048 bits) would miss.
func TestCryptoPolicy_CAKeyJudgedByItsOwnModulus(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 4096)
	require.NoError(t, err)
	svc := newCryptoPolicyService(t)
	svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Lockout Root", rsaKey)})
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0,
		issuerSignaturePolicy(transport.CryptoPolicyUse{MinRSAModulus: 3072, MinStrength: 128}))
	require.NoError(t, err, "a 4096-bit CA key meets a 3072-bit minimum")
}

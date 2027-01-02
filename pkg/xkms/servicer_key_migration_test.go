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
	"errors"
	"fmt"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms/migration"
)

// migrationFrom and migrationTo name the backends of newMigrationService.
const (
	migrationFrom = "from"
	migrationTo   = "to"
)

// failingListBackend is a backend whose listings fail once armed.
type failingListBackend struct {
	Backend
	keysErr, certsErr error

	// listed, when set, is the listing instead of the keys the backend has.
	listed []*types.KeyAttributes
}

func (b *failingListBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if b.keysErr != nil {
		return nil, b.keysErr
	}
	if b.listed != nil {
		return b.listed, nil
	}
	return b.Backend.ListKeys(ctx)
}

func (b *failingListBackend) ListCerts(ctx context.Context) ([]string, error) {
	if b.certsErr != nil {
		return nil, b.certsErr
	}
	return b.Backend.ListCerts(ctx)
}

// planAuditDown is an audit sink that refuses the events of planned keys and
// takes every other one, so the permission decision before them is recorded.
type planAuditDown struct {
	audittest.Discard
	err error
}

func (l planAuditDown) Emit(_ context.Context, ev qrdbsdk.NodeAuditEvent) error {
	if ev.Action == auditActionPlanMigration {
		return l.err
	}
	return nil
}

// newMigrationService returns a service over two real software backends with
// every record store a plan reads, and the two backends. Each name in more is
// a further software backend.
func newMigrationService(t *testing.T, more ...string) (svc *XKMSService, from, to *failingListBackend) {
	t.Helper()
	from = &failingListBackend{Backend: newRealSoftwareBackend(t)}
	to = &failingListBackend{Backend: newRealSoftwareBackend(t)}
	daos := testutil.NewMemoryDAOFactory()
	versions, err := keyversion.NewStore(daos)
	require.NoError(t, err)
	policies, err := keypolicy.NewStore(daos)
	require.NoError(t, err)
	migrations, err := migration.NewStore(daos)
	require.NoError(t, err)
	backends := map[string]Backend{migrationFrom: from, migrationTo: to}
	for _, name := range more {
		backends[name] = newRealSoftwareBackend(t)
	}
	svc, err = NewService(&ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       backends,
		DefaultBackend: migrationFrom,
		KeyVersions:    versions,
		KeyPolicies:    policies,
	})
	require.NoError(t, err)
	svc.SetKeyMigrationStore(migrations)
	return svc, from, to
}

// migrationKey generates an ECDSA P-256 signing key of acme.
func migrationKey(t *testing.T, svc *XKMSService, backend, keyID string, exportable bool) {
	t.Helper()
	_, err := svc.GenerateKey(ctxFor("acme"), &transport.GenerateKeyRequest{
		Backend: backend, KeyID: keyID, KeyType: "signing", Algorithm: "ecdsa", Curve: "P-256", Exportable: exportable,
	})
	require.NoError(t, err)
}

// planned plans the move of acme's keys and returns the entries by key ID.
func planned(t *testing.T, svc *XKMSService, req migration.Request) map[string]migration.Key {
	t.Helper()
	req.Destination = migrationTo
	rec, err := svc.PlanKeyMigration(ctxFor("acme"), &req)
	require.NoError(t, err)
	byID := make(map[string]migration.Key, len(rec.Keys))
	for _, k := range rec.Keys {
		byID[k.KeyID] = k
	}
	return byID
}

// requireNoPlan fails when acme has a stored plan.
func requireNoPlan(t *testing.T, svc *XKMSService) {
	t.Helper()
	stored, err := svc.KeyMigrationStore().List(context.Background(), "acme")
	require.NoError(t, err)
	require.Empty(t, stored)
}

// TestKeyMigration_NeedsKeysMigrate proves each verb asks for keys:migrate
// for the caller and refuses a caller without it, whatever else they hold.
func TestKeyMigration_NeedsKeysMigrate(t *testing.T) {
	svc, _, _ := newMigrationService(t)
	migrationKey(t, svc, migrationFrom, "k", true)
	ctx := ctxFor("acme")
	stored, err := svc.PlanKeyMigration(ctx, &migration.Request{Destination: migrationTo})
	require.NoError(t, err)

	verbs := map[string]func() error{
		"plan": func() error {
			_, err := svc.PlanKeyMigration(ctx, &migration.Request{Destination: migrationTo})
			return err
		},
		"get":  func() error { _, err := svc.GetKeyMigration(ctx, stored.ID); return err },
		"list": func() error { _, err := svc.ListKeyMigrations(ctx); return err },
	}
	for name, verb := range verbs {
		rbac := &recordingRBAC{grant: "keys:export"}
		svc.SetAuthorizer(auth.NewAuthorizer(rbac))
		require.ErrorIs(t, verb(), errGrantMissing, name)
		assert.Equal(t, "keys:migrate", rbac.resource+":"+rbac.action, name)
		assert.Equal(t, "acme", rbac.identity.TenantID, name)

		svc.SetAuthorizer(auth.NewAuthorizer(&recordingRBAC{grant: "keys:migrate"}))
		require.NoError(t, verb(), name)
	}
}

// TestKeyMigration_Unconfigured proves a service without a store refuses
// each verb instead of planning what nothing keeps.
func TestKeyMigration_Unconfigured(t *testing.T) {
	svc, _, _ := newMigrationService(t)
	migrationKey(t, svc, migrationFrom, "k", true)
	svc.SetKeyMigrationStore(nil)
	ctx := ctxFor("acme")

	_, err := svc.PlanKeyMigration(ctx, &migration.Request{Destination: migrationTo})
	require.ErrorIs(t, err, ErrKeyMigrationsNotConfigured)
	require.ErrorIs(t, err, ErrNotConfigured)
	_, err = svc.GetKeyMigration(ctx, "x")
	require.ErrorIs(t, err, ErrKeyMigrationsNotConfigured)
	_, err = svc.ListKeyMigrations(ctx)
	require.ErrorIs(t, err, ErrKeyMigrationsNotConfigured)
}

// TestPlanKeyMigration_RefusesTheRequest checks each request that makes no
// plan.
func TestPlanKeyMigration_RefusesTheRequest(t *testing.T) {
	svc, _, _ := newMigrationService(t)
	migrationKey(t, svc, migrationFrom, "k", true)
	ctx := ctxFor("acme")

	_, err := svc.PlanKeyMigration(ctx, nil)
	require.ErrorIs(t, err, ErrNilRequest)
	for name, tc := range map[string]struct {
		req  migration.Request
		want error
	}{
		"no destination":  {migration.Request{}, migration.ErrNoDestination},
		"nothing to move": {migration.Request{Destination: migrationTo, Selector: migration.Selector{Backend: migrationTo}}, migration.ErrNothingToMove},
		"negative age":    {migration.Request{Destination: migrationTo, Selector: migration.Selector{OlderThan: -time.Hour}}, migration.ErrInvalidAge},
		"nothing selected": {migration.Request{Destination: migrationTo, Selector: migration.Selector{NamePrefix: "absent"}},
			migration.ErrNoKeysSelected},
	} {
		_, err := svc.PlanKeyMigration(ctx, &tc.req)
		require.ErrorIs(t, err, tc.want, name)
		var invalid *ErrValidation
		require.ErrorAs(t, err, &invalid, "%s is a bad argument to every transport", name)
	}
	for name, req := range map[string]*migration.Request{
		"unknown destination": {Destination: "absent"},
		"unknown source":      {Destination: migrationTo, Selector: migration.Selector{Backend: "absent"}},
	} {
		_, err := svc.PlanKeyMigration(ctx, req)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "absent", name)
	}
	requireNoPlan(t, svc)
}

// TestPlanKeyMigration_FailedReadIsNoPlan proves a backend that cannot be
// listed fails the plan instead of leaving its keys out.
func TestPlanKeyMigration_FailedReadIsNoPlan(t *testing.T) {
	down := errors.New("token unplugged")
	for name, fail := range map[string]func(from, to *failingListBackend){
		"source keys":         func(from, _ *failingListBackend) { from.keysErr = down },
		"source certificates": func(from, _ *failingListBackend) { from.certsErr = down },
		"destination keys":    func(_, to *failingListBackend) { to.keysErr = down },
	} {
		t.Run(name, func(t *testing.T) {
			svc, from, to := newMigrationService(t)
			migrationKey(t, svc, migrationFrom, "k", true)
			fail(from, to)
			_, err := svc.PlanKeyMigration(ctxFor("acme"), &migration.Request{Destination: migrationTo})
			require.ErrorIs(t, err, down)
			requireNoPlan(t, svc)
		})
	}
}

// TestPlanKeyMigration_TooManyKeys proves a selection of more keys than one
// plan holds is refused, not cut short, and that a full plan is made.
func TestPlanKeyMigration_TooManyKeys(t *testing.T) {
	svc, from, _ := newMigrationService(t)
	migrationKey(t, svc, migrationFrom, "k", true)
	ctx := ctxFor("acme")
	keys, err := from.ListKeys(ctx)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	for i := range migration.MaxKeys + 1 {
		attrs := *keys[0]
		attrs.CN = fmt.Sprintf("k%04d", i)
		from.listed = append(from.listed, &attrs)
	}

	_, err = svc.PlanKeyMigration(ctx, &migration.Request{Destination: migrationTo})
	var tooMany *migration.TooManyKeysError
	require.ErrorAs(t, err, &tooMany)
	assert.Equal(t, migration.MaxKeys, tooMany.Limit)
	var invalid *ErrValidation
	require.ErrorAs(t, err, &invalid)
	requireNoPlan(t, svc)

	from.listed = from.listed[:migration.MaxKeys]
	rec, err := svc.PlanKeyMigration(ctx, &migration.Request{Destination: migrationTo})
	require.NoError(t, err)
	assert.Len(t, rec.Keys, migration.MaxKeys)
}

// TestPlanKeyMigration_AuditsEachKey proves each key of a plan is an audit
// event of the caller, and that a plan whose events cannot be recorded is
// not stored.
func TestPlanKeyMigration_AuditsEachKey(t *testing.T) {
	svc, _, _ := newMigrationService(t)
	migrationKey(t, svc, migrationFrom, "copied", true)
	migrationKey(t, svc, migrationFrom, "renewed", false)
	ctx := ctxFor("acme")

	down := errors.New("audit chain unavailable")
	svc.SetAuditLogger(planAuditDown{err: down})
	_, err := svc.PlanKeyMigration(ctx, &migration.Request{Destination: migrationTo})
	require.ErrorIs(t, err, down)
	requireNoPlan(t, svc)

	sink := &audittest.Recorder{}
	svc.SetAuditLogger(sink)
	rec, err := svc.PlanKeyMigration(ctx, &migration.Request{Destination: migrationTo})
	require.NoError(t, err)
	forms := map[string]string{}
	for _, ev := range sink.Events() {
		if ev.Action != auditActionPlanMigration {
			continue
		}
		assert.Equal(t, "caller", ev.Subject)
		assert.Equal(t, "acme", ev.Details["target_tenant"])
		assert.Equal(t, audit.OutcomeAllow, ev.Outcome)
		assert.Equal(t, "keys/from/"+ev.Details["key_id"], ev.Resource)
		assert.Equal(t, rec.ID, ev.Details["migration_id"])
		assert.Equal(t, migrationTo, ev.Details["destination"])
		assert.Equal(t, "1", ev.Details["key_version"])
		forms[ev.Details["key_id"]] = ev.Details["form"] + ": " + ev.Details["reason"]
	}
	assert.Equal(t, map[string]string{"copied": "copy: ", "renewed": "renew: the key is not exportable"}, forms)
}

// TestPlanKeyMigration_UnusableKeysStay proves a key that is revoked or
// waiting for deletion is reported as not movable.
func TestPlanKeyMigration_UnusableKeysStay(t *testing.T) {
	svc, _, _ := newMigrationService(t)
	ctx := ctxFor("acme")
	for _, id := range []string{"revoked", "deleted", "usable"} {
		migrationKey(t, svc, migrationFrom, id, true)
	}
	_, err := svc.RevokeKey(ctx, &transport.RevokeKeyRequest{Backend: migrationFrom, KeyID: "revoked", Reason: "test"})
	require.NoError(t, err)
	_, err = svc.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: migrationFrom, KeyID: "deleted"})
	require.NoError(t, err)

	keys := planned(t, svc, migration.Request{})
	assert.Equal(t, migration.FormCopy, keys["usable"].Form)
	for _, id := range []string{"revoked", "deleted"} {
		assert.Equal(t, migration.FormNotMovable, keys[id].Form, id)
		assert.NotEmpty(t, keys[id].Reason, id)
	}
}

// TestPlanKeyMigration_ReservedKeyStays proves a key the node keeps for
// itself is reported and stays.
func TestPlanKeyMigration_ReservedKeyStays(t *testing.T) {
	svc, from, _ := newMigrationService(t)
	scoped, err := ScopeBackendToTenant(from, "acme")
	require.NoError(t, err)
	_, err = scoped.GenerateECDSA(context.Background(), &types.KeyAttributes{
		CN: deviceSharePolicyKeyID, KeyType: types.KeyTypeSigning, StoreType: from.Type(), KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()}, Exportable: true,
	})
	require.NoError(t, err)

	key := planned(t, svc, migration.Request{})[deviceSharePolicyKeyID]
	assert.Equal(t, migration.FormNotMovable, key.Form)
	assert.Contains(t, key.Reason, "reserved for internal use")
}

// TestPlanKeyMigration_PinnedKeyStays proves a key its owner resolves by
// exact name is reported and stays, even one that may leave its backend.
func TestPlanKeyMigration_PinnedKeyStays(t *testing.T) {
	svc, _, _ := newMigrationService(t)
	migrationKey(t, svc, migrationFrom, seal.SealKeyCN, true)

	key := planned(t, svc, migration.Request{})[seal.SealKeyCN]
	assert.Equal(t, migration.FormNotMovable, key.Form)
	assert.Equal(t, SkipReasonBarrierSealKey, key.Reason)
}

// TestPlanKeyMigration_TakenNames proves a name with a version record in the
// destination is not planned over, and that two keys of one name are not
// both moved to one destination.
func TestPlanKeyMigration_TakenNames(t *testing.T) {
	svc, _, _ := newMigrationService(t, "zeta")
	migrationKey(t, svc, migrationFrom, "twice", true)
	migrationKey(t, svc, "zeta", "twice", true)
	migrationKey(t, svc, migrationFrom, "recorded", true)
	rec := keyversion.Implicit("recorded", migrationTo)
	rec.AddCurrent(2, time.Now(), "")
	require.NoError(t, svc.keyVersions.load().Put(context.Background(), "acme", rec))

	got, err := svc.PlanKeyMigration(ctxFor("acme"), &migration.Request{Destination: migrationTo})
	require.NoError(t, err)
	require.Len(t, got.Keys, 3)
	assert.Equal(t, "recorded", got.Keys[0].KeyID)
	assert.Equal(t, migration.FormNotMovable, got.Keys[0].Form)
	assert.Equal(t, `backend "to" has a version record of this name`, got.Keys[0].Reason)
	assert.Equal(t, migration.FormCopy, got.Keys[1].Form)
	assert.Equal(t, "zeta", got.Keys[2].Backend)
	assert.Equal(t, migration.FormNotMovable, got.Keys[2].Form)
	assert.Equal(t, `the plan already moves a key of this name from backend "from"`, got.Keys[2].Reason)
}

// TestPlanKeyMigration_CertifiedKey proves a key a certificate names may be
// copied but gets no new version, whose public key the certificate would not
// match.
func TestPlanKeyMigration_CertifiedKey(t *testing.T) {
	svc, from, _ := newMigrationService(t)
	scoped, err := ScopeBackendToTenant(from, "acme")
	require.NoError(t, err)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for _, id := range []string{"held", "released"} {
		migrationKey(t, svc, migrationFrom, id, id == "released")
		require.NoError(t, scoped.SaveCert(context.Background(), id, createTestCert(t, id, signer)))
	}

	keys := planned(t, svc, migration.Request{})
	assert.Equal(t, migration.FormCopy, keys["released"].Form)
	assert.Equal(t, migration.FormNotMovable, keys["held"].Form)
	assert.Equal(t, "no copy: the key is not exportable; no new version: a certificate is bound to its public key", keys["held"].Reason)
}

// TestPlanKeyMigration_KeyPolicyDeniesTheCopy proves a key whose policy does
// not allow its export is not planned as a copy.
func TestPlanKeyMigration_KeyPolicyDeniesTheCopy(t *testing.T) {
	svc, _, _ := newMigrationService(t)
	migrationKey(t, svc, migrationFrom, "k", true)
	require.Equal(t, migration.FormCopy, planned(t, svc, migration.Request{})["k"].Form)

	_, err := svc.SetKeyPolicy(ctxFor("acme"), &transport.SetKeyPolicyRequest{Backend: migrationFrom, KeyID: "k",
		Policy: &transport.KeyPolicy{AllowedOperations: []transport.KeyUsage{transport.KeyUsageSign, transport.KeyUsageVerify}}})
	require.NoError(t, err)
	key := planned(t, svc, migration.Request{})["k"]
	assert.Equal(t, migration.FormRenew, key.Form)
	assert.Contains(t, key.Reason, "export_key")
	assert.True(t, key.DependentsUnknown)
}

// TestPlanKeyMigration_CryptoPolicyDeniesTheNewVersion proves a key whose
// algorithm the crypto policy no longer allows gets no new version of it,
// and that a permitted new algorithm makes it movable.
func TestPlanKeyMigration_CryptoPolicyDeniesTheNewVersion(t *testing.T) {
	svc, _, _ := newMigrationService(t)
	migrationKey(t, svc, migrationFrom, "k", false)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	e := &policyEnforcer{svc: svc, store: store, revisions: map[string]uint64{}}
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigEd25519)})

	key := planned(t, svc, migration.Request{})["k"]
	assert.Equal(t, migration.FormNotMovable, key.Form)
	assert.Contains(t, key.Reason, "no copy: the key is not exportable; no new version: ")

	ed25519 := migration.Algorithm{Name: "Ed25519"}
	key = planned(t, svc, migration.Request{NewAlgorithm: &ed25519})["k"]
	assert.Equal(t, migration.FormRenew, key.Form, key.Reason)
	assert.Equal(t, &ed25519, key.NewAlgorithm)
}

// TestPlanKeyMigration_Age proves a rotated key's age is its current
// version's, and that a key without a recorded age is reported, not left out.
func TestPlanKeyMigration_Age(t *testing.T) {
	svc, _, _ := newMigrationService(t)
	migrationKey(t, svc, migrationFrom, "rotated", true)
	migrationKey(t, svc, migrationFrom, "first", true)
	resp, err := svc.RotateKey(ctxFor("acme"), &transport.RotateKeyRequest{Backend: migrationFrom, KeyID: "rotated"})
	require.NoError(t, err)

	all := planned(t, svc, migration.Request{})
	assert.Equal(t, resp.KeyVersion, all["rotated"].Version)
	assert.Equal(t, 1, all["rotated"].OlderVersions)

	keys := planned(t, svc, migration.Request{Selector: migration.Selector{OlderThan: time.Hour}})
	assert.NotContains(t, keys, "rotated", "its current version is younger than the selection")
	assert.Equal(t, migration.FormNotMovable, keys["first"].Form)
	assert.Contains(t, keys["first"].Reason, "age is not recorded")

	keys = planned(t, svc, migration.Request{Selector: migration.Selector{OlderThan: time.Nanosecond}})
	assert.Equal(t, migration.FormCopy, keys["rotated"].Form)
}

// TestPlanKeyMigration_SystemTenant proves a system-tenant caller plans the
// system tenant's own keys and none of a tenant's.
func TestPlanKeyMigration_SystemTenant(t *testing.T) {
	svc, _, _ := newMigrationService(t)
	migrationKey(t, svc, migrationFrom, "acme-key", true)
	_, err := svc.PlanKeyMigration(systemCtx(), &migration.Request{Destination: migrationTo})
	require.ErrorIs(t, err, migration.ErrNoKeysSelected)

	_, err = svc.GenerateKey(systemCtx(), &transport.GenerateKeyRequest{
		Backend: migrationFrom, KeyID: "node-key", KeyType: "signing", Algorithm: "ecdsa", Exportable: true,
	})
	require.NoError(t, err)
	rec, err := svc.PlanKeyMigration(systemCtx(), &migration.Request{Destination: migrationTo})
	require.NoError(t, err)
	require.Len(t, rec.Keys, 1)
	assert.Equal(t, "node-key", rec.Keys[0].KeyID)
}

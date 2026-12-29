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
	"errors"
	"fmt"
	"strconv"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms/migration"
)

// ErrKeyMigrationsNotConfigured is returned by the key-migration verbs of a
// service without a store of key-migration records (SetKeyMigrationStore).
var ErrKeyMigrationsNotConfigured = fmt.Errorf("%w: key migration store", ErrNotConfigured)

// auditActionPlanMigration is the audit action of naming a key in a plan.
const auditActionPlanMigration = "keys:migrate:plan"

// SetKeyMigrationStore wires the store of key-migration records. Without
// one, the key-migration verbs return ErrKeyMigrationsNotConfigured.
func (s *XKMSService) SetKeyMigrationStore(store *migration.Store) { s.keyMigrations.store(store) }

// KeyMigrationStore returns the wired key-migration store, or nil.
func (s *XKMSService) KeyMigrationStore() *migration.Store { return s.keyMigrations.load() }

// PlanKeyMigration plans the move of the keys req selects from the caller's
// tenant to req.Destination and stores the plan. It says for each key how it
// moves and changes no key. A backend that cannot be read fails the plan: a
// plan never leaves a key out without saying so.
func (s *XKMSService) PlanKeyMigration(ctx context.Context, req *migration.Request) (*migration.Record, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	tenant, store, err := s.authorizeMigration(ctx, "plan key migration")
	if err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, migrationRefusal(err)
	}
	p, err := s.newMigrationPlanner(ctx, req, tenant)
	if err != nil {
		return nil, err
	}
	keys, err := p.plan(ctx)
	if err != nil {
		return nil, err
	}
	id, err := migration.NewID()
	if err != nil {
		return nil, err
	}
	for i := range keys {
		if err := s.auditPlannedKey(ctx, tenant, id, p.req.Destination, &keys[i]); err != nil {
			return nil, err
		}
	}
	rec := &migration.Record{ID: id, CreatedAt: p.now, CreatedBy: callerSubject(ctx), Request: p.req, Keys: keys}
	if err := store.Create(ctx, tenant, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// GetKeyMigration returns the caller's tenant's migration id. Another
// tenant's is a *migration.NotFoundError, as one that does not exist.
func (s *XKMSService) GetKeyMigration(ctx context.Context, id string) (*migration.Record, error) {
	tenant, store, err := s.authorizeMigration(ctx, "get key migration")
	if err != nil {
		return nil, err
	}
	return store.Load(ctx, tenant, id)
}

// ListKeyMigrations returns the migrations of the caller's tenant, the
// newest first.
func (s *XKMSService) ListKeyMigrations(ctx context.Context) ([]*migration.Record, error) {
	tenant, store, err := s.authorizeMigration(ctx, "list key migrations")
	if err != nil {
		return nil, err
	}
	return store.List(ctx, tenant)
}

// authorizeMigration requires keys:migrate in the caller's own tenant and
// returns that tenant and the store. The service checks the permission
// itself, so no caller depends on a transport's gate for it.
func (s *XKMSService) authorizeMigration(ctx context.Context, op string) (string, *migration.Store, error) {
	tenant, err := ownTenant(ctx, op, "")
	if err != nil {
		return "", nil, err
	}
	err = s.authorizeAudited(ctx, tenant,
		qrdbsdk.PermissionResource(PermissionKeysMigrate), qrdbsdk.PermissionAction(PermissionKeysMigrate))
	if err != nil {
		return "", nil, err
	}
	store := s.keyMigrations.load()
	if store == nil {
		return "", nil, ErrKeyMigrationsNotConfigured
	}
	return recordTenant(tenant), store, nil
}

// migrationRefusal carries a refused plan request as a validation error, so
// every transport answers it as a bad argument and errors.Is still finds err.
func migrationRefusal(err error) error {
	return &ErrValidation{Sentinel: err, Detail: err.Error()}
}

// auditPlannedKey records that key was named in the plan id of tenant.
func (s *XKMSService) auditPlannedKey(ctx context.Context, tenant, id, destination string, key *migration.Key) error {
	event := &audit.Event{
		Timestamp: time.Now(),
		Subject:   callerSubject(ctx),
		Action:    auditActionPlanMigration,
		Resource:  "keys/" + key.Backend + "/" + key.KeyID,
		Outcome:   audit.OutcomeAllow,
		TenantID:  tenant,
		Details: map[string]string{
			"layer":        "service",
			"backend":      key.Backend,
			"key_id":       key.KeyID,
			"key_version":  strconv.FormatUint(uint64(key.Version), 10),
			"migration_id": id,
			"destination":  destination,
			"form":         string(key.Form),
		},
	}
	if key.Reason != "" {
		event.Details["reason"] = key.Reason
	}
	if tenant != "" {
		event.Details["target_tenant"] = tenant
	}
	return audit.Emit(ctx, s.auditLogger, event)
}

// migrationPlanner reads the keys of one plan request.
type migrationPlanner struct {
	service *XKMSService
	req     migration.Request
	tenant  string
	now     time.Time

	backend     Backend
	destination migration.Destination

	// target holds the attributes of the new algorithm, nil when each key
	// keeps its own.
	target *types.KeyAttributes

	// taken maps each key name that is not free in the destination to the
	// reason.
	taken map[string]string
}

// newMigrationPlanner reads the destination of req. req's new algorithm is
// recorded as a generated key would have it: an RSA key without a size gets
// the default one.
func (s *XKMSService) newMigrationPlanner(ctx context.Context, req *migration.Request, tenant string) (*migrationPlanner, error) {
	b, err := s.tenantBackend(req.Destination, tenant)
	if err != nil {
		return nil, err
	}
	p := &migrationPlanner{
		service: s, req: *req, tenant: tenant, now: time.Now().UTC(), backend: b,
		destination: migration.Destination{Backend: req.Destination, Type: backendType(b)},
		taken:       map[string]string{},
	}
	if kp := b.KeyProvider(); kp != nil {
		p.destination.Algorithms = kp.Capabilities().KeyAlgorithms
	}
	_, p.destination.Imports = importBackendFor(b)

	if asked := req.NewAlgorithm; asked != nil {
		p.target, err = buildKeyAttributes(&transport.GenerateKeyRequest{
			KeyID: "migration", Algorithm: asked.Name, KeySize: asked.KeySize, Curve: asked.Curve,
		}, req.Destination, b.Type())
		if err != nil {
			return nil, err
		}
		algorithm := migration.AlgorithmOf(p.target)
		p.req.NewAlgorithm = &algorithm
	}

	keys, err := b.ListKeys(ctx)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "list keys of backend", KeyID: req.Destination, Err: err}
	}
	for _, attrs := range keys {
		if attrs != nil && recordTenant(attrs.TenantID) == tenant {
			p.taken[keyversion.BaseKeyID(attrs.CN)] = fmt.Sprintf("backend %q already has a key of this name", req.Destination)
		}
	}
	return p, nil
}

// tenantBackend returns backend name as tenant sees it.
func (s *XKMSService) tenantBackend(name, tenant string) (Backend, error) {
	base, err := s.LookupBackend(name)
	if err != nil {
		return nil, err
	}
	return ScopeBackendToTenant(base, tenant)
}

// plan returns the entries of the selected keys, by backend and key ID.
func (p *migrationPlanner) plan(ctx context.Context) ([]migration.Key, error) {
	backends := p.service.sortedBackendNames()
	if named := p.req.Selector.Backend; named != "" {
		backends = []string{named}
	}
	var planned []migration.Key
	for _, name := range backends {
		if name == p.req.Destination && p.req.NewAlgorithm == nil {
			continue
		}
		var err error
		if planned, err = p.planBackend(ctx, name, planned); err != nil {
			return nil, err
		}
	}
	if len(planned) == 0 {
		return nil, migrationRefusal(migration.ErrNoKeysSelected)
	}
	return planned, nil
}

// planBackend appends the entries of the selected keys of backend name to
// planned.
func (p *migrationPlanner) planBackend(ctx context.Context, name string, planned []migration.Key) ([]migration.Key, error) {
	b, err := p.service.tenantBackend(name, p.tenant)
	if err != nil {
		return nil, err
	}
	keys, err := b.ListKeys(ctx)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "list keys of backend", KeyID: name, Err: err}
	}
	certified, err := certifiedKeys(ctx, b)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "list certificates of backend", KeyID: name, Err: err}
	}
	for _, keyID := range tenantKeyIDs(keys, p.tenant) {
		if !p.req.Selector.SelectsName(name, keyID) {
			continue
		}
		src, err := p.source(ctx, b, name, keyID, keys, certified)
		if errors.Is(err, ErrKeyNotFound) {
			// Deleted since the listing.
			continue
		}
		if err != nil {
			return nil, err
		}
		entry, selected := migration.Plan(&p.req, src, &p.destination, p.now)
		if !selected {
			continue
		}
		if len(planned) == migration.MaxKeys {
			return nil, migrationRefusal(&migration.TooManyKeysError{Limit: migration.MaxKeys})
		}
		if entry.Form != migration.FormNotMovable {
			p.taken[keyID] = fmt.Sprintf("the plan already moves a key of this name from backend %q", name)
		}
		planned = append(planned, entry)
	}
	return planned, nil
}

// source reads what a plan needs to know about keyID of backend name, whose
// listing is keys. An error is a failed read, never a key that cannot move.
func (p *migrationPlanner) source(ctx context.Context, b Backend, name, keyID string, keys []*types.KeyAttributes, certified map[string]struct{}) (*migration.Source, error) {
	s := p.service
	src := &migration.Source{Backend: name, Type: backendType(b), KeyID: keyID, Attrs: &types.KeyAttributes{}}
	_, src.Exports = exportBackendFor(b)
	if err := refuseReservedKey(keyID); err != nil {
		src.Blocked = err.Error()
		return src, nil
	}
	k, err := s.resolveKeyListed(ctx, b, name, keyID, p.tenant, nil, keys, nil)
	if err != nil {
		return nil, err
	}
	src.Version, src.OlderVersions = k.record.Current, len(k.present)-1
	cur, err := k.current()
	if err != nil {
		src.OlderVersions = len(k.present)
		src.Blocked = "its current version cannot be read: " + err.Error()
		return src, nil
	}
	policy, err := s.loadPolicyRecord(ctx, k)
	if err != nil {
		return nil, err
	}
	src.Since, src.SinceIsCreation = knownSince(k, policy)

	attrs := *cur.attrs
	src.Attrs = &attrs
	if reason, pinned := pinnedKeyReason(b, keyID); pinned {
		src.Blocked = reason
	}
	if hasPublicAlgorithm(&attrs) {
		if err := applyPublicKeyAlgorithm(ctx, b, cur.attrs, &attrs); err != nil {
			if ctx.Err() != nil {
				return nil, err
			}
			src.Blocked = "its public key cannot be read: " + err.Error()
		}
	}
	if src.Blocked != "" {
		return src, nil
	}
	if src.Blocked, err = p.blocked(ctx, name, keyID, &attrs, policy); err != nil || src.Blocked != "" {
		return src, err
	}
	if err := policy.Check(callerSubject(ctx), keypolicy.OpExportKey, 1, p.now); err != nil {
		src.CopyRefusal = err.Error()
	}
	if _, ok := certified[keyID]; ok {
		src.RenewRefusal = "a certificate is bound to its public key"
		return src, nil
	}
	src.RenewRefusal, err = p.renewRefusal(ctx, &attrs)
	return src, err
}

// blocked returns why the key keyID of backend name cannot move in any form,
// or "".
func (p *migrationPlanner) blocked(ctx context.Context, name, keyID string, attrs *types.KeyAttributes, policy *keypolicy.Record) (string, error) {
	if err := refuseWrappingKey(attrs); err != nil {
		return err.Error(), nil
	}
	if err := newVersionRefusal(keyID, policy); err != nil {
		return err.Error(), nil
	}
	if name == p.req.Destination {
		return "", nil
	}
	if reason, ok := p.taken[keyID]; ok {
		return reason, nil
	}
	// A deleted key's version record keeps its name from being used again.
	err := p.service.refuseRotatedKeyID(ctx, p.tenant, p.req.Destination, keyID)
	var exists *KeyExistsError
	if errors.As(err, &exists) {
		return fmt.Sprintf("backend %q has a version record of this name", p.req.Destination), nil
	}
	return "", err
}

// renewRefusal returns why the crypto policy in force refuses the new
// version of a key of attrs in the destination, or "".
func (p *migrationPlanner) renewRefusal(ctx context.Context, attrs *types.KeyAttributes) (string, error) {
	next := *attrs
	next.StoreType = p.backend.Type()
	if t := p.target; t != nil {
		next.KeyAlgorithm, next.SymmetricAlgorithm = t.KeyAlgorithm, t.SymmetricAlgorithm
		next.RSAAttributes, next.ECCAttributes = t.RSAAttributes, t.ECCAttributes
		next.QuantumAttributes, next.X25519Attributes = nil, nil
	}
	err := p.service.permitKeyCreation(ctx, p.backend, &next)
	var refused *ErrValidation
	if errors.As(err, &refused) {
		return refused.Error(), nil
	}
	return "", err
}

// hasPublicAlgorithm reports whether the algorithm of a key of attrs is read
// from its public key: the listing of several backends reports a default size
// or curve.
func hasPublicAlgorithm(attrs *types.KeyAttributes) bool {
	return !isSecretKey(attrs) && attrs.QuantumAttributes == nil && attrs.X25519Attributes == nil && attrs.FrostAttributes == nil
}

// knownSince returns the earliest time k's current version is known to have
// existed and whether that is when it was created. Only a rotation records a
// creation time; the first version is known to be at least as old as the
// key's policy record.
func knownSince(k *versionedKey, policy *keypolicy.Record) (time.Time, bool) {
	if v, err := k.record.Version(k.record.Current); err == nil && !v.CreatedAt.IsZero() {
		return v.CreatedAt, true
	}
	if k.record.Current == 1 && policy.CreatedAt != 0 {
		return time.Unix(policy.CreatedAt, 0), false
	}
	return time.Time{}, false
}

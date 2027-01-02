// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"fmt"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

// TenantServicer defines operations for managing tenants and their barriers.
type TenantServicer interface {
	CreateTenant(ctx context.Context, req *transport.CreateTenantRequest) (*transport.CreateTenantResponse, error)
	GetTenant(ctx context.Context, tenantID string) (*transport.GetTenantResponse, error)
	ListTenants(ctx context.Context) (*transport.ListTenantsResponse, error)
	DeleteTenant(ctx context.Context, tenantID string) error
}

// TenantRecords keeps the CA record each tenant carries beside its go-qrdb
// identity — its own state, CA hierarchy and issuance settings — and the
// CA data hanging off it. The hosted ACME CA implements it; the tenant
// lifecycle composes it so /api/v1/tenants has one owner.
type TenantRecords interface {
	// CreateTenantRecord saves an active record for a tenant just created,
	// with the given issuance settings (nil for none).
	CreateTenantRecord(ctx context.Context, tenantID, name string, settings *transport.TenantSettingsInfo) error
	// TenantRecord returns the tenant's record, or nil when none is kept.
	TenantRecord(ctx context.Context, tenantID string) (*transport.TenantRecord, error)
	// PrepareTenantRelease reads the inventory of the CA data kept for a
	// tenant about to be deleted (roles, CA material) and removes nothing.
	// The returned release removes it, best-effort, and is called only
	// after the tenant's deletion has committed. It removes nothing a
	// tenant made again under the ID meanwhile holds.
	//
	// It may also hold new CA data off until the deletion has ended. A nil
	// release says that this failed: the tenant must not be deleted.
	PrepareTenantRelease(ctx context.Context, tenantID string) (release func(context.Context))
	// DeleteTenantRecord removes the record of a deleted tenant, never that
	// of a tenant made again under the ID. It ends the deletion that
	// PrepareTenantRelease began, so it is also called when that deletion is
	// known to have failed: a tenant that still exists keeps its record. A
	// deletion whose release was skipped does not call it.
	// Records that implement TenantLifecycleRecords are told so by abort.
	DeleteTenantRecord(ctx context.Context, tenantID string) error
}

// TenantLifecycleRecords is the optional part of TenantRecords that takes part
// in a tenant's creation and deletion before go-qrdb does. Where it is
// implemented BeginTenantDeletion is called in place of PrepareTenantRelease.
type TenantLifecycleRecords interface {
	// PrepareTenantCreation removes what a tenant deleted earlier under
	// tenantID left, before one is created under the ID. After an error none
	// is created. It touches nothing of a tenant that exists, which it
	// refuses with an error wrapping qrdbsdk.ErrTenantExists; each creation
	// needs a preparation of its own.
	PrepareTenantCreation(ctx context.Context, tenantID string) error
	// BeginTenantDeletion is PrepareTenantRelease with the reason for a
	// failure, and with abort, which takes this one deletion back. Abort is
	// called only when the tenant is known to live on; while the outcome is
	// unknown neither function is called. A tenant that is not there is an
	// error. An error of release says that it was skipped: the record must
	// stay, for the release that is asked for again.
	BeginTenantDeletion(ctx context.Context, tenantID string) (release func(context.Context) error, abort func(context.Context), err error)
	// ReleaseDeletedTenant releases what is still kept for a tenant whose
	// deletion committed and stopped before its release. It touches nothing
	// of a tenant that exists.
	ReleaseDeletedTenant(ctx context.Context, tenantID string) error
}

// TenantLifecycleLocker is the optional part of go-qrdb's tenant service, as
// the server composes it, that locks a tenant ID for all replicas. go-qrdb
// deletes by ID alone, so a creation or deletion holds the lock from its first
// look at the ID until what it leaves under the ID is settled.
type TenantLifecycleLocker interface {
	LockTenantLifecycle(ctx context.Context, tenantID string) (TenantLifecycleLock, error)
}

// TenantLifecycleLock is a held lock of TenantLifecycleLocker.
type TenantLifecycleLock interface {
	// Confirm returns an error unless the lock is still held.
	Confirm(ctx context.Context) error
	// Lost is closed once the lock is lost.
	Lost() <-chan struct{}
	Unlock(ctx context.Context) error
}

// processTenantLocks are the lifecycle locks of a tenant service that offers
// none: they hold within this process, as such a service has no replicas.
var processTenantLocks = leaselock.New(nil, "xkms/tenant-lifecycle/lock/", 0)

// TenantLifecycleHold is the lifecycle lock of one tenant ID, held.
type TenantLifecycleHold struct{ lock TenantLifecycleLock }

// LockTenantLifecycle waits for the lifecycle lock of tenantID, which svc
// offers (TenantLifecycleLocker) or else this process. Whoever creates or
// deletes a tenant and keeps data beside go-qrdb holds it meanwhile. It is not
// reentrant.
func LockTenantLifecycle(ctx context.Context, svc qrdbsdk.ServiceTenantServicer, tenantID string) (*TenantLifecycleHold, error) {
	var lock TenantLifecycleLock
	var err error
	if locker, ok := svc.(TenantLifecycleLocker); ok {
		lock, err = locker.LockTenantLifecycle(ctx, tenantID)
	} else {
		lock, err = processTenantLocks.Lock(ctx, tenantID)
	}
	if err != nil {
		return nil, fmt.Errorf("lock the lifecycle of tenant %s: %w", tenantID, err)
	}
	return &TenantLifecycleHold{lock: lock}, nil
}

// Confirm returns an error unless the lock is still held.
func (h *TenantLifecycleHold) Confirm(ctx context.Context) error {
	if err := h.lock.Confirm(ctx); err != nil {
		return fmt.Errorf("the lifecycle lock of the tenant: %w", err)
	}
	return nil
}

// Context returns ctx, ended also when the lock is lost. The caller must
// call the returned function.
func (h *TenantLifecycleHold) Context(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-h.lock.Lost():
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// Unlock gives the lock back, also for a caller that has gone. A lease that
// cannot be released expires.
func (h *TenantLifecycleHold) Unlock(ctx context.Context) {
	_ = h.lock.Unlock(context.WithoutCancel(ctx))
}

// errTenantReplaced is returned when the tenant asked to be deleted was
// deleted by another call meanwhile and a new one made under its ID, which is
// left alone.
var errTenantReplaced = errors.New("the tenant was deleted and another one made under its ID meanwhile; nothing is deleted")

// errTenantNotPrepared is returned when the tenant records could not be
// readied for a tenant's deletion, which then did not begin.
var errTenantNotPrepared = errors.New("the tenant's records could not be prepared; nothing is deleted, delete the tenant again")

// TenantEndorsementRecords is the optional part of TenantRecords that reads
// a tenant's TPM endorsement intermediate CAs, split into active and
// revoked by the record's current status.
type TenantEndorsementRecords interface {
	TenantEndorsementIntermediates(ctx context.Context, tenantID string) (active, revoked []*x509.Certificate, err error)
}

// TenantEndorsementIntermediates reads the tenant's TPM endorsement
// intermediates from the tenant records wired with SetTenantRecords. It is
// read at each call, so the attestation appraiser installed with it applies
// a revocation as soon as the record carries it. Without records, or
// records that keep no endorsement intermediates, a tenant has none.
func (s *XKMSService) TenantEndorsementIntermediates(ctx context.Context, tenantID string) (active, revoked []*x509.Certificate, err error) {
	records, ok := s.tenantRecords.load().(TenantEndorsementRecords)
	if !ok || records == nil {
		return nil, nil, nil
	}
	return records.TenantEndorsementIntermediates(ctx, tenantID)
}

// CreateTenant provisions a SEALED tenant shell (Phase 1 of the two-phase
// tenant barrier model, §3.6). It registers the tenant barrier in the
// registry but deliberately does NOT initialize it and does NOT generate any
// secret: the server never holds a tenant's barrier key. After CreateTenant
// the tenant barrier is uninitialized and sealed, and remains unusable until
// the tenant admin calls TenantBarrierInit (Phase 2) with their own
// caller-supplied credentials.
//
// The seal strategy is fixed at registration time. CreateTenantRequest does
// not carry a strategy, so the tenant inherits the system barrier's
// strategies (typically the passphrase strategy); TenantBarrierInit then
// supplies the passphrase that seals the freshly generated tenant root key.
//
// Only a system-tenant caller may create a tenant, and the tenant gets a CA
// record when records are wired (CreateTenantDetail).
//
// Requires the composed TenantService (SetTenantService); returns
// ErrTenantServiceNotConfigured otherwise. There is no fallback to
// direct barrier-registry operations.
func (s *XKMSService) CreateTenant(ctx context.Context, req *transport.CreateTenantRequest) (*transport.CreateTenantResponse, error) {
	if err := requireIdentity(ctx, "create tenant"); err != nil {
		return nil, err
	}
	detail, err := s.CreateTenantDetail(ctx, req, nil)
	if err != nil {
		return nil, err
	}
	return &transport.CreateTenantResponse{Tenant: detail.Tenant}, nil
}

// CreateTenantDetail creates a tenant as CreateTenant does and saves its CA
// record with the given issuance settings (nil for none), returning both.
// Creating a tenant is a platform operation: only a system-tenant caller may
// create one, and a tenant-scoped caller is refused with a
// *TenantBindingError that reads as not-found. An empty request ID is
// generated.
//
// The tenant and its record are created together: when the record cannot be
// saved the tenant is deleted again and a *TenantRecordError returned.
// Settings without a wired record keeper are refused with
// ErrTenantRecordsNotConfigured rather than dropped.
func (s *XKMSService) CreateTenantDetail(ctx context.Context, req *transport.CreateTenantRequest, settings *transport.TenantSettingsInfo) (*transport.TenantDetail, error) {
	if err := requireIdentity(ctx, "create tenant detail"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, ErrNilRequest
	}
	admin, err := firstAdminFromRequest(req)
	if err != nil {
		return nil, err
	}
	return s.CreateTenantWithAdmin(ctx, req, admin, settings)
}

// CreateTenantWithAdmin is CreateTenantDetail with the tenant's first admin
// named apart from the request. A create naming no admin username or no key
// fingerprint is refused with *FirstAdminRequiredError before go-qrdb is asked;
// go-qrdb runs the admin's binding inside the create and undoes the create when
// the binding fails.
//
// What a tenant deleted earlier under the ID left in the tenant records is
// removed before go-qrdb is asked: a *TenantRecordError then says that no
// tenant was created. While the records are awaited (AwaitTenantRecords)
// ErrTenantRecordsPending is returned and nothing is created.
func (s *XKMSService) CreateTenantWithAdmin(ctx context.Context, req *transport.CreateTenantRequest, admin TenantFirstAdmin, settings *transport.TenantSettingsInfo) (*transport.TenantDetail, error) {
	if err := requireIdentity(ctx, "create tenant"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, ErrNilRequest
	}
	if req.ID == "" {
		return nil, ErrTenantIDRequired
	}
	if req.Name == "" {
		return nil, ErrTenantNameRequired
	}
	tenantID := req.ID
	// A tenant's ID is its SVIDs' trust domain (pkg/spiffe BuildURI); refuse
	// one that can never be, before go-qrdb records the tenant.
	if err := spiffe.ValidateTrustDomain(tenantID); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTenantID, err)
	}
	if td := s.SPIFFETrustDomain(); td != "" && tenantID == td {
		return nil, fmt.Errorf("%w %q: %w", ErrInvalidTenantID, tenantID, spiffe.ErrTenantIsClusterTrustDomain)
	}
	if err := requirePlatformScope(ctx, "create tenant", tenantID); err != nil {
		return nil, err
	}
	if s.tenantService == nil {
		return nil, ErrTenantServiceNotConfigured
	}
	// Asked before the records are read: while they are awaited there are
	// none, which is not to say that none are configured.
	if err := s.tenantRecordsAwaited(); err != nil {
		return nil, err
	}
	records := s.tenantRecords.load()
	if records == nil && settings != nil {
		return nil, ErrTenantRecordsNotConfigured
	}
	if err := admin.validate(tenantID); err != nil {
		return nil, err
	}
	hold, err := LockTenantLifecycle(ctx, s.tenantService, tenantID)
	if err != nil {
		return nil, err
	}
	defer hold.Unlock(ctx)
	ctx, cancel := hold.Context(ctx)
	defer cancel()
	if lifecycle, ok := records.(TenantLifecycleRecords); ok {
		if err := lifecycle.PrepareTenantCreation(ctx, tenantID); err != nil {
			if errors.Is(err, qrdbsdk.ErrTenantExists) {
				return nil, err
			}
			return nil, &TenantRecordError{Op: "prepare tenant creation", TenantID: tenantID, Err: err}
		}
	}

	// Delegate to go-qrdb's TenantService, which owns the entitlement-gated
	// isolation modes (prefix/barrier/volume/raft) and the system-managed
	// auto-unseal key-management mode. For a self-managed dedicated-isolation
	// tenant it registers the barrier SEALED and uninitialized — preserving
	// xkms's two-phase model (§3.6): the tenant admin drives Phase 2 via
	// TenantBarrierInit.
	info, err := s.tenantService.CreateTenant(
		ctx, tenantID, req.Name,
		qrdbsdk.TenantIsolationType(req.IsolationType),
		qrdbsdk.WithBarrierAutoUnseal(req.BarrierAutoUnseal),
		qrdbsdk.WithFirstAdmin(s.firstAdminBinder(admin)),
	)
	if err != nil {
		return nil, err
	}
	detail := &transport.TenantDetail{Tenant: tenantInfoToTransport(info)}
	if records == nil {
		return detail, nil
	}
	if err := records.CreateTenantRecord(ctx, info.ID, info.Name, settings); err != nil {
		return nil, &TenantRecordError{
			Op:       "create tenant record",
			TenantID: info.ID,
			Err:      errors.Join(err, s.tenantService.DeleteTenant(ctx, info.ID)),
		}
	}
	detail.Record = &transport.TenantRecord{Status: transport.TenantStatusActive, Settings: settings}
	return detail, nil
}

// GetTenant retrieves a tenant by its ID, as GetTenantDetail does.
func (s *XKMSService) GetTenant(ctx context.Context, tenantID string) (*transport.GetTenantResponse, error) {
	if err := requireIdentity(ctx, "get tenant"); err != nil {
		return nil, err
	}
	detail, err := s.GetTenantDetail(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return &transport.GetTenantResponse{Tenant: detail.Tenant}, nil
}

// GetTenantDetail retrieves a tenant and its CA record by the tenant's ID.
// The tenant registry is the system tenant's, so a system caller may read any
// tenant; any other caller only its own, and any other tenant ID is refused
// with a *TenantBindingError that reads as not-found (admitTenantRecord). A
// tenant whose record marks it deleted reads as not-found too
// (*TenantDeletedError).
//
// Requires the composed TenantService; returns ErrTenantServiceNotConfigured
// otherwise.
func (s *XKMSService) GetTenantDetail(ctx context.Context, tenantID string) (*transport.TenantDetail, error) {
	if err := requireIdentity(ctx, "get tenant detail"); err != nil {
		return nil, err
	}
	if tenantID == "" {
		return nil, ErrTenantIDRequired
	}
	if err := admitTenantRecord(ctx, "get tenant", tenantID); err != nil {
		return nil, err
	}
	if s.tenantService == nil {
		return nil, ErrTenantServiceNotConfigured
	}

	info, err := s.tenantService.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return tenantDetail(ctx, s.tenantRecords.load(), tenantInfoToTransport(info))
}

// ListTenants returns the registered tenants the caller may see, as
// ListTenantDetails does with no status filter.
func (s *XKMSService) ListTenants(ctx context.Context) (*transport.ListTenantsResponse, error) {
	if err := requireIdentity(ctx, "list tenants"); err != nil {
		return nil, err
	}
	details, err := s.ListTenantDetails(ctx, "")
	if err != nil {
		return nil, err
	}
	tenants := make([]transport.TenantInfo, 0, len(details))
	for i := range details {
		tenants = append(tenants, details[i].Tenant)
	}
	return &transport.ListTenantsResponse{Tenants: tenants}, nil
}

// ListTenantDetails returns the registered tenants the caller may see, with
// their CA records: every tenant for a system-tenant caller, only its own
// tenant for any other. Filtering here rather than in each transport keeps
// tenant enumeration under the same single owner as the per-tenant binding.
// status filters on go-qrdb's operational tenant status (active, suspended,
// disabled): an empty status lists every tenant, and a tenant with no status
// matches no filter. A status go-qrdb does not know is refused with
// *TenantInvalidStatusError (ErrTenantStatusInvalid) before any tenant is
// read. Tenants whose CA record marks them deleted are never listed.
//
// Requires the composed TenantService; returns ErrTenantServiceNotConfigured
// otherwise.
func (s *XKMSService) ListTenantDetails(ctx context.Context, status string) ([]transport.TenantDetail, error) {
	// A context with no identity is refused outright (#2664), never answered
	// with an empty list.
	if err := requireIdentity(ctx, "list tenant details"); err != nil {
		return nil, err
	}
	want := qrdbsdk.TenantStatus(status)
	if status != "" && !want.Valid() {
		return nil, &TenantInvalidStatusError{Value: status}
	}
	if s.tenantService == nil {
		return nil, ErrTenantServiceNotConfigured
	}
	infos, err := s.tenantService.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	records := s.tenantRecords.load()
	details := make([]transport.TenantDetail, 0, len(infos))
	for i := range infos {
		if status != "" && infos[i].Status != want {
			continue
		}
		if admitTenantRecord(ctx, "list tenants", infos[i].ID) != nil {
			continue
		}
		detail, err := tenantDetail(ctx, records, tenantInfoToTransport(&infos[i]))
		if err != nil {
			var deleted *TenantDeletedError
			if errors.As(err, &deleted) {
				continue
			}
			return nil, err
		}
		details = append(details, *detail)
	}
	return details, nil
}

// tenantDetail pairs tenant with the CA record records keeps for it; with no
// records wired the tenant has none. A record marking the tenant deleted
// reads as an absent tenant (*TenantDeletedError).
func tenantDetail(ctx context.Context, records TenantRecords, tenant transport.TenantInfo) (*transport.TenantDetail, error) {
	detail := &transport.TenantDetail{Tenant: tenant}
	if records == nil {
		return detail, nil
	}
	record, err := records.TenantRecord(ctx, tenant.ID)
	if err != nil {
		return nil, &TenantRecordError{Op: "read tenant record", TenantID: tenant.ID, Err: err}
	}
	if record != nil && record.Status == transport.TenantStatusDeleted {
		return nil, &TenantDeletedError{TenantID: tenant.ID}
	}
	detail.Record = record
	return detail, nil
}

// DeleteTenant deletes a tenant by its ID. A system caller may delete any
// tenant; any other caller only its own, and any other tenant ID is refused
// with a *TenantBindingError that reads as not-found (admitTenantRecord).
//
// With tenant records wired, what the CA keeps for the tenant is released
// before the tenant is deleted and its record removed after; a record that
// cannot be removed is reported as a *TenantRecordError, the tenant itself
// being gone; deleting the tenant again then releases what is left and removes
// the record. The tenant deleted is the one that was prepared: one made under
// the ID meanwhile is left alone. When a failed deletion leaves unknown whether
// it took effect the records stay as they are, for the deletion that is asked
// for again. While
// the records are awaited (AwaitTenantRecords) nothing is deleted and
// ErrTenantRecordsPending is returned: the tenant's CA keys would be left.
//
// Requires the composed TenantService; returns ErrTenantServiceNotConfigured
// otherwise.
func (s *XKMSService) DeleteTenant(ctx context.Context, tenantID string) error {
	if err := requireIdentity(ctx, "delete tenant"); err != nil {
		return err
	}
	if tenantID == "" {
		return ErrTenantIDRequired
	}
	if err := admitTenantRecord(ctx, "delete tenant", tenantID); err != nil {
		return err
	}
	if s.tenantService == nil {
		return ErrTenantServiceNotConfigured
	}

	if err := s.tenantRecordsAwaited(); err != nil {
		return err
	}

	// No tenant is made or deleted under the ID, on any replica, until this
	// deletion has released what the tenant held.
	hold, err := LockTenantLifecycle(ctx, s.tenantService, tenantID)
	if err != nil {
		return err
	}
	defer hold.Unlock(ctx)
	caller := ctx
	ctx, cancel := hold.Context(caller)
	defer cancel()

	// The tenant's CA data is inventoried first and released only once the
	// deletion has committed: a failed delete keeps a live tenant's CA keys.
	records := s.tenantRecords.load()
	if records == nil {
		return s.tenantService.DeleteTenant(ctx, tenantID)
	}
	tenant, err := s.tenantService.GetTenant(ctx, tenantID)
	if tenantMissing(err) {
		return finishTenantDeletion(ctx, records, tenantID, err)
	}
	if err != nil {
		return err
	}
	release, abort, prepareErr := beginTenantDeletion(ctx, records, tenantID)
	// go-qrdb deletes by ID alone. What it holds under the ID now must be the
	// tenant that was prepared: another deletion may have been faster, and a
	// tenant made again since is not the one asked for.
	current, err := s.tenantService.GetTenant(ctx, tenantID)
	if tenantMissing(err) {
		return finishTenantDeletion(ctx, records, tenantID, err)
	}
	if prepareErr != nil {
		return &TenantRecordError{Op: "prepare tenant deletion", TenantID: tenantID, Err: prepareErr}
	}
	if err == nil && !sameTenant(current, tenant) {
		err = fmt.Errorf("%w: %s", errTenantReplaced, tenantID)
	}
	if err == nil {
		err = hold.Confirm(ctx)
	}
	if err != nil {
		abort(ctx)
		return err
	}

	deleteErr := s.tenantService.DeleteTenant(ctx, tenantID)
	interrupted := ctx.Err() != nil
	// What follows a deletion is carried through for a caller that has gone,
	// but not past the lock.
	ctx, cancelRelease := hold.Context(context.WithoutCancel(caller))
	defer cancelRelease()
	if deleteErr != nil {
		// An error may come from cleanup after the deletion committed
		// (its login keys, say): a tenant that is gone is still released,
		// so a tenant made again under the ID inherits nothing.
		current, err := s.tenantService.GetTenant(ctx, tenantID)
		gone := tenantMissing(err) || (err == nil && !sameTenant(current, tenant))
		if !gone {
			if err == nil && !interrupted && deletionEnded(deleteErr) {
				abort(ctx)
			}
			return deleteErr
		}
	}
	err = hold.Confirm(ctx)
	if err == nil {
		err = release(ctx)
	}
	if err != nil {
		// The record is the inventory of what is left: it stays.
		return errors.Join(deleteErr, &TenantRecordError{Op: "release deleted tenant", TenantID: tenantID, Err: err})
	}
	if err := records.DeleteTenantRecord(ctx, tenantID); err != nil {
		return errors.Join(deleteErr, &TenantRecordError{Op: "delete tenant record", TenantID: tenantID, Err: err})
	}
	return deleteErr
}

// tenantMissing reports whether err says that go-qrdb holds no such tenant.
func tenantMissing(err error) bool {
	return errors.Is(err, qrdbsdk.ErrTenantMissing) || qrdbsdk.IsNotFound(err)
}

// sameTenant reports whether a and b, read under one ID, are one tenant and
// not one made again after the other was deleted.
func sameTenant(a, b *qrdbsdk.ServiceTenantInfo) bool {
	return a.CreatedAt.Equal(b.CreatedAt)
}

// deletionEnded reports whether a deletion that answered err, and whose tenant
// still reads, can take no effect any more: go-qrdb was not cut off, and had not
// begun to tear the tenant down.
func deletionEnded(err error) bool {
	var teardown *qrdbsdk.TenantTeardownError
	return !errors.As(err, &teardown) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

// beginTenantDeletion readies records for the deletion of tenantID. Release and
// abort are those of TenantLifecycleRecords.BeginTenantDeletion; records
// without it are told of a failed deletion by DeleteTenantRecord.
func beginTenantDeletion(ctx context.Context, records TenantRecords, tenantID string) (release func(context.Context) error, abort func(context.Context), err error) {
	if lifecycle, ok := records.(TenantLifecycleRecords); ok {
		return lifecycle.BeginTenantDeletion(ctx, tenantID)
	}
	releaseAll := records.PrepareTenantRelease(ctx, tenantID)
	if releaseAll == nil {
		// The records keep the cause; a record that cannot be read is the
		// likely one, and names itself here.
		_, err := records.TenantRecord(ctx, tenantID)
		return nil, nil, errors.Join(errTenantNotPrepared, err)
	}
	release = func(ctx context.Context) error {
		releaseAll(ctx)
		return nil
	}
	return release, func(ctx context.Context) {
		// The caller gets the error of the deletion, not that of the
		// records.
		_ = records.DeleteTenantRecord(context.WithoutCancel(ctx), tenantID)
	}, nil
}

// finishTenantDeletion releases and removes the record an earlier deletion of tenantID,
// which go-qrdb no longer holds, had to leave. It returns missing when there
// is none. A record that cannot be read is no missing tenant: its error is
// returned alone, so that no transport answers not-found.
func finishTenantDeletion(ctx context.Context, records TenantRecords, tenantID string, missing error) error {
	record, err := records.TenantRecord(ctx, tenantID)
	if err != nil {
		return &TenantRecordError{Op: "read tenant record", TenantID: tenantID, Err: err}
	}
	if record == nil {
		return missing
	}
	if lifecycle, ok := records.(TenantLifecycleRecords); ok {
		// The deletion may have stopped before it released what the
		// record names.
		if err := lifecycle.ReleaseDeletedTenant(ctx, tenantID); err != nil {
			return &TenantRecordError{Op: "release deleted tenant", TenantID: tenantID, Err: err}
		}
	}
	if err := records.DeleteTenantRecord(ctx, tenantID); err != nil {
		return &TenantRecordError{Op: "delete tenant record", TenantID: tenantID, Err: err}
	}
	return nil
}

// UpdateTenantEntitlements updates a tenant's feature entitlements (which
// isolation tiers and dedicated-storage features its plan permits). Plan
// management is a platform operation: only a system-tenant caller may change
// any tenant's entitlements, and a tenant-scoped caller is refused with a
// *TenantBindingError that reads as not-found even for its own tenant
// (qrdbsdk.IdentityIsSystemTenant).
//
// Requires the composed TenantService; returns ErrTenantServiceNotConfigured
// otherwise.
func (s *XKMSService) UpdateTenantEntitlements(ctx context.Context, req *transport.UpdateTenantEntitlementsRequest) (*transport.UpdateTenantEntitlementsResponse, error) {
	if err := requireIdentity(ctx, "update tenant entitlements"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, ErrNilRequest
	}
	if req.TenantID == "" {
		return nil, ErrTenantIDRequired
	}
	if err := requirePlatformScope(ctx, "update tenant entitlements", req.TenantID); err != nil {
		return nil, err
	}
	if s.tenantService == nil {
		return nil, ErrTenantServiceNotConfigured
	}
	info, err := s.tenantService.UpdateEntitlements(ctx, req.TenantID, transportToEntitlements(req.Entitlements))
	if err != nil {
		return nil, err
	}
	return &transport.UpdateTenantEntitlementsResponse{Tenant: tenantInfoToTransport(info)}, nil
}

// UpdateTenantQuotas updates a tenant's resource quotas. Like entitlements,
// quotas are plan management: only a system-tenant caller may change them,
// and a tenant-scoped caller is refused with a *TenantBindingError that reads
// as not-found even for its own tenant (qrdbsdk.IdentityIsSystemTenant).
//
// Requires the composed TenantService; returns ErrTenantServiceNotConfigured
// otherwise.
func (s *XKMSService) UpdateTenantQuotas(ctx context.Context, req *transport.UpdateTenantQuotasRequest) (*transport.UpdateTenantQuotasResponse, error) {
	if err := requireIdentity(ctx, "update tenant quotas"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, ErrNilRequest
	}
	if req.TenantID == "" {
		return nil, ErrTenantIDRequired
	}
	if err := requirePlatformScope(ctx, "update tenant quotas", req.TenantID); err != nil {
		return nil, err
	}
	if s.tenantService == nil {
		return nil, ErrTenantServiceNotConfigured
	}
	info, err := s.tenantService.UpdateQuotas(ctx, req.TenantID, transportToQuotas(req.Quotas))
	if err != nil {
		return nil, err
	}
	return &transport.UpdateTenantQuotasResponse{Tenant: tenantInfoToTransport(info)}, nil
}

package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"

	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	"github.com/jeremyhahn/go-xkms/internal/keyslot"
	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/internal/loginca"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// tenantLoginCAKeyCN is the common name of a tenant's go-qrdb login CA key
// (Key B) and of its certificate record. One key per tenant: the name is the
// same under every tenant and the tenant scope tells the keys apart, so the
// key ID is the tenant, as cakey.ProviderFactory requires.
const tenantLoginCAKeyCN = loginca.KeyCN

// tenantLoginCAValidity is the lifetime of a tenant login CA certificate.
const tenantLoginCAValidity = 10 * 365 * 24 * time.Hour

// tenantLoginCAProvenanceID is the tenant-scoped certificate ID under which
// the provisioning path records that it made the tenant's login CA key.
const tenantLoginCAProvenanceID = tenantLoginCAKeyCN + ":provenance"

// tenantLoginCAIntentID names the record the provisioning path saves before
// it generates a tenant's login CA key. A key found without provenance but
// with this record is a pass that stopped between generation and provenance,
// which the next pass finishes over the same key; a key without either was
// not made by this path and stays a collision.
const tenantLoginCAIntentID = tenantLoginCAKeyCN + ":intent"

// tenantLoginCAProvenanceWait bounds how long adoption waits for another
// node's provisioning pass to record the provenance of a key it just made.
// A variable so a test can shorten it.
var tenantLoginCAProvenanceWait = 2 * time.Second

// tenantLoginCALockPrefix prefixes the go-qrdb lease key of a tenant's
// provisioning lock.
const tenantLoginCALockPrefix = "xkms/tenant-login-ca/lock/"

// tenantLoginCALockTTL is the provisioning lock's lease TTL: how long after
// its holder stopped another node may take the lock. Tests shorten it.
var tenantLoginCALockTTL = 30 * time.Second

// errTenantLoginCAKeyCollision is returned when a tenant holds a login CA key
// that the provisioning path did not make. Such a key is never adopted; an
// existing one needs an explicit migration.
var errTenantLoginCAKeyCollision = errors.New("tenant login CA key factory: key collision: a " + tenantLoginCAKeyCN + " key exists without provisioning provenance")

// errTenantCAKeyFactoryUnbound is returned while no backend is bound.
var errTenantCAKeyFactoryUnbound = errors.New("tenant login CA key factory: no backend bound")

// tenantCAKeyFactory is go-qrdb's cakey.ProviderFactory over go-xkms's
// tenant-scoped backend: every tenant's login CA (Key B) signature goes
// through that tenant's xkms key, and go-qrdb generates no software Key B.
type tenantCAKeyFactory struct {
	mu   sync.RWMutex
	base xkms.Backend
	// claims holds each tenant's provisioning state (its tombstone,
	// generation, intent and retirement records). It must be the storage
	// every node shares.
	claims  storage.Backend
	tenants tenantLookup
	// locks serializes provisioning, teardown and revive of a tenant across
	// the cluster: a go-qrdb lease per tenant, renewed while its holder runs
	// (see internal/leaselock). A PKCS#11 token does not refuse a second key
	// with the same label, so only the lock keeps two passes from each
	// making a key.
	locks *leaselock.Locker
	// lifecycle locks a tenant ID while a tenant is created or deleted under
	// it, around the passes that take locks (LockTenantLifecycle).
	lifecycle *leaselock.Locker
}

// tenantLifecycleLockPrefix prefixes the go-qrdb lease key of a tenant ID's
// lifecycle lock.
const tenantLifecycleLockPrefix = "xkms/tenant-lifecycle/lock/"

var _ xkms.TenantLifecycleLocker = (*provisioningTenantService)(nil)

// LockTenantLifecycle holds tenantID, on every replica, for one creation or
// deletion of a tenant and what is kept beside it. A clustered node without a
// lease service gets an error, never a lock of its own process.
func (p *provisioningTenantService) LockTenantLifecycle(ctx context.Context, tenantID string) (xkms.TenantLifecycleLock, error) {
	f, ok := p.keys.(*tenantCAKeyFactory)
	if !ok {
		return nil, errTenantCAKeyFactoryUnbound
	}
	f.mu.RLock()
	locks := f.lifecycle
	f.mu.RUnlock()
	if locks == nil {
		return nil, errTenantCAKeyFactoryUnbound
	}
	held, err := locks.Lock(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return held, nil
}

// clusterTenantService is the tenant service of a clustered node whose
// tenants' login CA keys are go-qrdb's own (the operator supplies the Raft
// TLS): the node's service with the lifecycle lock of every replica.
type clusterTenantService struct {
	qrdbsdk.ServiceTenantServicer
	// leases is read at the first lock: the service is adopted before the
	// server serves.
	leases func() (leaselock.Leases, error)

	mu    sync.Mutex
	locks *leaselock.Locker
}

var _ xkms.TenantLifecycleLocker = (*clusterTenantService)(nil)

// LockTenantLifecycle is provisioningTenantService's, under the same lease
// keys. Without a lease service it returns an error, and the next call asks
// for one again.
func (c *clusterTenantService) LockTenantLifecycle(ctx context.Context, tenantID string) (xkms.TenantLifecycleLock, error) {
	locks, err := c.locker()
	if err != nil {
		return nil, err
	}
	held, err := locks.Lock(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return held, nil
}

func (c *clusterTenantService) locker() (*leaselock.Locker, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.locks == nil {
		leases, err := c.leases()
		if err != nil {
			return nil, err
		}
		if leases == nil {
			return nil, errNoClusterLeases
		}
		c.locks = leaselock.New(leases, tenantLifecycleLockPrefix, tenantLoginCALockTTL)
	}
	return c.locks, nil
}

// tenantLookup is the part of go-qrdb's tenant service the factory uses to
// tell a tenant the node knows from an arbitrary ID.
type tenantLookup interface {
	GetTenant(ctx context.Context, tenantID string) (*qrdbsdk.ServiceTenantInfo, error)
}

// TrackTenants makes the factory provision, on first request, the login CA of
// any tenant svc knows that has none yet. Without it such a tenant is refused.
func (f *tenantCAKeyFactory) TrackTenants(svc tenantLookup) {
	f.mu.Lock()
	f.tenants = svc
	f.mu.Unlock()
}

// knownTenant reports whether the tracked tenant service has tenantID.
func (f *tenantCAKeyFactory) knownTenant(ctx context.Context, tenantID string) bool {
	_, ok := f.trackedTenant(ctx, tenantID)
	return ok
}

// trackedTenant returns the live tenant record of tenantID from the tracked
// tenant service; ok is false when no service is tracked or the tenant is unknown.
func (f *tenantCAKeyFactory) trackedTenant(ctx context.Context, tenantID string) (*qrdbsdk.ServiceTenantInfo, bool) {
	f.mu.RLock()
	svc := f.tenants
	f.mu.RUnlock()
	if svc == nil {
		return nil, false
	}
	info, err := svc.GetTenant(ctx, tenantID)
	if err != nil || info == nil {
		return nil, false
	}
	return info, true
}

// withdrawn reports a tenant whose login CA the node must no longer serve:
// the tenant service no longer knows it. A tenant deleted through go-qrdb's
// own service leaves its key behind, so the key alone never vouches for a
// tenant. The system tenant is never withdrawn, and a factory not yet
// tracking tenants (before the boot pass) withdraws none.
func (f *tenantCAKeyFactory) withdrawn(ctx context.Context, tenantID string) bool {
	if scope.TenantName(tenantID) == scope.TenantName(qrdbsdk.SystemTenantID) {
		return false
	}
	f.mu.RLock()
	tracked := f.tenants != nil
	f.mu.RUnlock()
	return tracked && !f.knownTenant(ctx, tenantID)
}

var _ qrdbsdk.CAKeyProviderFactory = (*tenantCAKeyFactory)(nil)

func newTenantCAKeyFactory() *tenantCAKeyFactory {
	return &tenantCAKeyFactory{}
}

// Bind makes base the backend that holds every tenant's login CA key.
func (f *tenantCAKeyFactory) Bind(base xkms.Backend, claims storage.Backend, leases leaselock.Leases) error {
	if base == nil {
		return errors.New("tenant login CA key factory: nil backend")
	}
	if claims == nil {
		return errors.New("tenant login CA key factory: nil claim storage")
	}
	f.mu.Lock()
	f.base = base
	f.claims = claims
	if f.locks == nil {
		// Bound once: a second Bind keeps the lock table its passes queue on.
		f.locks = leaselock.New(leases, tenantLoginCALockPrefix, tenantLoginCALockTTL)
		f.lifecycle = leaselock.New(leases, tenantLifecycleLockPrefix, tenantLoginCALockTTL)
	}
	f.mu.Unlock()
	return nil
}

// lockTenant holds tenantID's provisioning lock until the returned Held is
// unlocked. A holder that stops renewing (its process ended, its host was
// lost) loses it when its lease expires, with no operator step.
func (f *tenantCAKeyFactory) lockTenant(ctx context.Context, tenantID string) (*leaselock.Held, error) {
	f.mu.RLock()
	locks := f.locks
	f.mu.RUnlock()
	if locks == nil {
		return nil, errTenantCAKeyFactoryUnbound
	}
	held, err := locks.Lock(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("tenant login CA key factory: provisioning lock of tenant %q: %w", tenantID, err)
	}
	return held, nil
}

// backend is the bound backend. The read takes only the factory's own lock,
// which Bind holds for one assignment, so a lookup never waits on, or fails
// for, a lock the server holds.
func (f *tenantCAKeyFactory) backend() (xkms.Backend, error) {
	f.mu.RLock()
	base := f.base
	f.mu.RUnlock()
	if base == nil {
		return nil, errTenantCAKeyFactoryUnbound
	}
	// One key per tenant needs a backend that stores a key per name. A
	// YubiKey PIV token configured with a slot puts every key in that slot,
	// so each tenant's generate would overwrite the last tenant's login CA.
	if keyslot.Fixed(base.KeyProvider()) {
		return nil, errTenantCAKeyFixedSlot
	}
	return base, nil
}

// errTenantCAKeyFixedSlot refuses a backend whose keys all share one slot.
var errTenantCAKeyFixedSlot = errors.New("tenant login CA key factory: the backend has a fixed key slot and cannot hold one login CA key per tenant")

// ProviderForTenant returns the provider of tenantID's login CA: the tenant's
// own xkms key and certificate. A tenant without a login CA key is
// provisioned if the tracked tenant service knows it, and refused otherwise;
// a provider is never shared between tenants.
func (f *tenantCAKeyFactory) ProviderForTenant(tenantID string) (qrdbsdk.CAKeyProvider, error) {
	if tenantID == "" {
		return nil, errors.New("tenant login CA key factory: empty tenant ID")
	}
	base, err := f.backend()
	if err != nil {
		return nil, err
	}
	if f.withdrawn(context.Background(), tenantID) {
		return nil, fmt.Errorf("tenant login CA key factory: tenant %q no longer exists", tenantID)
	}
	scoped := xkms.NewTenantScopedBackend(base, tenantID)
	attrs, err := liveTenantLoginCAKeyAttrs(context.Background(), f.boundClaims(), base, tenantID)
	if err == nil {
		// A key without its provenance or its certificate is an earlier
		// pass that stopped after the key: EnsureTenant finishes it over the
		// same key, or refuses a key this path did not make.
		if !tenantLoginCAKeyProvisionedAttrs(context.Background(), scoped, attrs) {
			if err := f.EnsureTenant(context.Background(), tenantID); err != nil {
				return nil, err
			}
		} else if err := f.repairServedTenantLoginCACert(context.Background(), scoped, attrs, tenantID); err != nil {
			return nil, err
		}
	} else {
		// go-qrdb's native onboarding creates a tenant through the node's own
		// tenant service, which go-xkms cannot wrap, and then asks for its
		// login CA: provision a tenant the node knows on that first request.
		// The tenant is new, so a tombstone an earlier tenant under this ID
		// left (a wrapped create that was undone) is cleared first, as the
		// wrapped CreateTenant does. ReviveTenant bumps the generation before
		// it clears the tombstone and refuses a live cleanup lease, so a
		// stale pass stays fenced. knownTenant is checked right before the
		// revive, so an in-flight undo's tombstone is not revived on a stale
		// lookup; material a revive leaves for a tenant undone right after
		// has a key for ReclaimWithdrawnTenants to find. A tenant whose
		// create rollback is still pending (its CA cleanup failed) gets no
		// new CA: the boot pass finishes that rollback.
		info, known := f.trackedTenant(context.Background(), tenantID)
		if !known {
			return nil, err
		}
		pending, pendErr := f.createUndoPendingFor(context.Background(), tenantID, info.CreatedAt)
		if pendErr != nil {
			return nil, pendErr
		}
		if pending {
			return nil, fmt.Errorf("tenant login CA key factory: tenant %q has a create rollback pending", tenantID)
		}
		if err := f.ReviveTenant(context.Background(), tenantID); err != nil {
			return nil, err
		}
		if err := f.EnsureTenant(context.Background(), tenantID); err != nil {
			return nil, err
		}
		// Each native onboarding also reclaims the material of tenants
		// deleted natively since, so tenant churn cannot fill the token. A
		// failure here does not fail this tenant's onboarding: the next
		// onboarding and the boot pass (which reports it) retry it.
		_ = f.ReclaimWithdrawnTenants(context.Background())
	}
	return qrdbsdk.CAKeyAdapter{
		SignerFunc: func(callerCtx context.Context) (crypto.Signer, error) {
			ctx, release := detachTenantCAKeyCall(callerCtx)
			defer release()
			attrs, err := liveTenantLoginCAKeyAttrs(ctx, f.boundClaims(), base, tenantID)
			if err != nil {
				return nil, err
			}
			return scoped.Signer(ctx, attrs)
		},
		CertificateFunc: func(callerCtx context.Context) (*x509.Certificate, error) {
			ctx, release := detachTenantCAKeyCall(callerCtx)
			defer release()
			return scoped.GetCert(ctx, tenantLoginCAKeyCN)
		},
	}, nil
}

// detachTenantCAKeyCall returns a context for the factory's own storage
// calls made on behalf of go-qrdb: it keeps the caller's cancellation and
// deadline but none of its values. go-qrdb calls the provider with the
// request context of a tenant administrator's IssueCert, whose tenant scope
// would otherwise reach the key and certificate stores, which run as the
// xkms service principal in the system tenant and are then refused
// ("identity not in target tenant").
func detachTenantCAKeyCall(caller context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	if deadline, ok := caller.Deadline(); ok {
		var cancelDeadline context.CancelFunc
		ctx, cancelDeadline = context.WithDeadline(ctx, deadline)
		prev := cancel
		cancel = func() { cancelDeadline(); prev() }
	}
	stop := context.AfterFunc(caller, cancel)
	return ctx, func() { stop(); cancel() }
}

// TenantIDs lists, sorted, the tenants that hold a login CA key in the backend.
func (f *tenantCAKeyFactory) TenantIDs(ctx context.Context) ([]string, error) {
	base, err := f.backend()
	if err != nil {
		return nil, err
	}
	keys, err := base.ListKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("tenant login CA key factory: list keys: %w", err)
	}
	seen := make(map[string]struct{})
	for _, attrs := range keys {
		id, ok := tenantLoginCAKeyTenant(attrs)
		if !ok {
			continue
		}
		if tenantLoginCAKeyProvisionedAttrs(ctx, xkms.NewTenantScopedBackend(base, id), attrs) {
			seen[id] = struct{}{}
		}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		if !f.withdrawn(ctx, id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// ReclaimWithdrawnTenants removes the login CA material of every tenant that
// holds some but that the node's tenant service no longer knows. go-qrdb's
// native DELETE /v1/tenants/{id} deletes a tenant through the node's own
// service, which never reaches RemoveTenant, so its key and certificates
// would outlive it. Each removal goes through RemoveTenant's tombstone and
// cleanup lease, then ReviveTenant clears the tombstone so the ID can be
// created again. A tenant counts as gone only when a complete ListTenants
// omits it. The system tenant is never reclaimed.
func (f *tenantCAKeyFactory) ReclaimWithdrawnTenants(ctx context.Context) error {
	f.mu.RLock()
	svc, _ := f.tenants.(tenantLister)
	f.mu.RUnlock()
	if svc == nil {
		return nil
	}
	base, err := f.backend()
	if err != nil {
		return err
	}
	keys, err := base.ListKeys(ctx)
	if err != nil {
		return fmt.Errorf("tenant login CA key factory: list keys: %w", err)
	}
	claims := f.boundClaims()
	held := make(map[string]struct{})
	for _, attrs := range keys {
		if id, ok := tenantLoginCAKeyTenant(attrs); ok && id != scope.TenantName(qrdbsdk.SystemTenantID) {
			if claims != nil {
				// A retired key is already destroyed; its backend only still lists it.
				if _, getErr := claims.Get(ctx, tenantLoginCARetiredKeyByName(id)); getErr == nil {
					continue
				}
			}
			held[id] = struct{}{}
		}
	}
	if len(held) == 0 {
		return nil
	}
	// Only a complete listing proves a tenant gone: a GetTenant that fails
	// for any other reason must never cost a live tenant its CA.
	live, err := liveTenantNames(ctx, svc)
	if err != nil {
		return fmt.Errorf("tenant login CA key factory: list tenants: %w", err)
	}
	ids := make([]string, 0, len(held))
	for id := range held {
		if _, ok := live[id]; !ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	f.mu.RLock()
	lookup := f.tenants
	f.mu.RUnlock()
	var errs []error
	for _, id := range ids {
		// go-qrdb's ListTenants skips metadata it cannot decode and still
		// succeeds, so a tenant missing from the listing is only a
		// candidate: GetTenant must report it as typed not-found before its
		// CA is destroyed. Any other answer keeps the material.
		if lookup != nil {
			if _, getErr := lookup.GetTenant(ctx, id); !errors.Is(getErr, qrdbsdk.ErrTenantMissing) {
				slog.Default().Warn("tenant login CA reclaim skipped: tenant not confirmed deleted",
					"tenant", id, "lookup_failed", getErr != nil)
				continue
			}
		}
		if err := f.RemoveTenant(ctx, id); err != nil {
			errs = append(errs, err)
			continue
		}
		// The material is gone. go-qrdb may create this ID again natively,
		// which never calls ReviveTenant, so a reclaim leaves no tombstone:
		// the revive moves the generation, which still fences any late
		// pass of the removed tenant, and a pass that starts now is refused
		// for as long as the node does not list the tenant.
		if err := f.ReviveTenant(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// tenantLister is the tenant service's complete listing, which
// ReclaimWithdrawnTenants needs to prove a tenant gone.
type tenantLister interface {
	ListTenants(ctx context.Context) ([]qrdbsdk.ServiceTenantInfo, error)
}

// liveTenantNames returns the scoped names of the tenants svc lists.
func liveTenantNames(ctx context.Context, svc tenantLister) (map[string]struct{}, error) {
	infos, err := svc.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	names := make(map[string]struct{}, len(infos))
	for i := range infos {
		if infos[i].ID != "" {
			names[scope.TenantName(infos[i].ID)] = struct{}{}
		}
	}
	return names, nil
}

// EnsureTenant provisions tenantID's login CA once: a P-256 signing key in the
// tenant's scope and a self-signed CA certificate over it, saved under the same
// name. An existing key is kept and its certificate validated, or issued if
// missing.
//
// A tenant RemoveTenant tore down is never provisioned again: teardown
// tombstones the tenant's claim before it deletes anything, and every pass
// checks the tombstone after its last write. A pass that sees it undoes what
// it wrote, so a pass that raced teardown leaves no CA material behind: either
// the pass wrote before the tombstone, and teardown's deletes come after, or
// its check comes after the tombstone, and it deletes its own writes.
func (f *tenantCAKeyFactory) EnsureTenant(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return errors.New("tenant login CA key factory: empty tenant ID")
	}
	if removed, err := f.tenantLoginCARemoved(ctx, tenantID); err != nil || removed {
		return errors.Join(fmt.Errorf("tenant %q: %w", tenantID, errTenantLoginCARemoved), err)
	}
	// The generation this pass provisions under: a remove and revive of the
	// tenant ID bumps it, and every certificate write this pass makes checks
	// it first (see tenantLoginCAFenceWrite).
	generation, err := f.tenantLoginCAGeneration(ctx, tenantID)
	if err != nil {
		return err
	}
	fence := &tenantLoginCAFence{check: func(ctx context.Context) error {
		return f.checkTenantLoginCAGeneration(ctx, tenantID, generation)
	}}
	fence.claims, _ = f.claimStorage()
	ensureErr := f.ensureTenant(context.WithValue(ctx, tenantLoginCAFenceKey{}, fence), tenantID)
	removed, err := f.tenantLoginCARemoved(ctx, tenantID)
	if err != nil {
		// Teardown may have run: whether this pass's writes outlive it is
		// unknown, so the pass fails.
		return errors.Join(ensureErr, err)
	}
	if removed {
		base, baseErr := f.backend()
		if baseErr != nil {
			return errors.Join(fmt.Errorf("tenant %q: %w", tenantID, errTenantLoginCARemoved), baseErr)
		}
		claims, claimsErr := f.claimStorage()
		if claimsErr != nil {
			return errors.Join(fmt.Errorf("tenant %q: %w", tenantID, errTenantLoginCARemoved), claimsErr)
		}
		// Between the read above and the deletes, the tenant may have been
		// removed, created again and given a fresh key: the cleanup lease
		// keeps that revive out for the whole of the deletes, and a cleanup
		// that finds the tombstone gone deletes nothing.
		cleaned, errs := f.cleanTenantLoginCAMaterial(ctx, claims, base, tenantID)
		errs = append([]error{fmt.Errorf("tenant %q: %w", tenantID, errTenantLoginCARemoved)}, errs...)
		if !cleaned && fence.wrote.Load() {
			if current, genErr := f.tenantLoginCAGeneration(ctx, tenantID); genErr != nil {
				errs = append(errs, genErr)
			} else if current != generation {
				errs = append(errs, f.repairRevivedTenantLoginCA(ctx, tenantID)...)
			}
		}
		return errors.Join(errs...)
	}
	current, err := f.tenantLoginCAGeneration(ctx, tenantID)
	if err != nil {
		return errors.Join(ensureErr, err)
	}
	if current != generation {
		// The tenant was removed and created again while this pass ran: its
		// work belongs to the removed tenant. A write it made after its last
		// fence check may have replaced the new tenant's provenance or
		// certificate, so put those back over the key that is there now.
		errs := []error{fmt.Errorf("tenant %q (removed and created again during this pass): %w", tenantID, errTenantLoginCARemoved)}
		if fence.wrote.Load() {
			errs = append(errs, f.repairRevivedTenantLoginCA(ctx, tenantID)...)
		}
		return errors.Join(errs...)
	}
	return ensureErr
}

// tenantLoginCAFenceKey carries a provisioning pass's *tenantLoginCAFence in
// its context.
type tenantLoginCAFenceKey struct{}

// tenantLoginCAFence is the generation fence of one provisioning pass: check
// refuses once the tenant was removed or revived, and wrote records that the
// pass wrote a certificate.
type tenantLoginCAFence struct {
	check func(context.Context) error
	wrote atomic.Bool
	// claims is the cluster claims store certificate publishes go through
	// (see publishTenantLoginCACert); nil publishes unguarded.
	claims storage.Backend
}

// tenantLoginCAFenceWrite runs before every certificate write of a
// provisioning pass: it refuses the write once the pass's generation is gone.
func tenantLoginCAFenceWrite(ctx context.Context) error {
	fence, _ := ctx.Value(tenantLoginCAFenceKey{}).(*tenantLoginCAFence)
	if fence == nil {
		return nil
	}
	if err := fence.check(ctx); err != nil {
		return err
	}
	fence.wrote.Store(true)
	return nil
}

// tenantLoginCAGenerationKey is the claims-storage key of a tenant ID's
// provisioning generation.
func tenantLoginCAGenerationKey(tenantID string) string {
	return "tenant-login-ca/generations/" + tenantLoginCAKeyName(tenantID)
}

// tenantLoginCACreateUndoKey is the claims-storage key that records a
// create rollback in progress for a tenant ID (see MarkCreateUndo).
func tenantLoginCACreateUndoKey(tenantID string) string {
	return "tenant-login-ca/undo/" + tenantLoginCAKeyName(tenantID)
}

// MarkCreateUndo records that a wrapped create of tenantID is being rolled
// back. The record outlives a rollback whose login CA cleanup failed, so the
// boot pass resumes that rollback rather than meeting a listed tenant beside
// its CA tombstone. The record names the tenant instance being undone by its
// creation time, so a later tenant under the same ID is not taken for it.
func (f *tenantCAKeyFactory) MarkCreateUndo(ctx context.Context, tenantID string, createdAt time.Time) error {
	claims, err := f.claimStorage()
	if err != nil {
		return err
	}
	if err := claims.Put(ctx, tenantLoginCACreateUndoKey(tenantID), tenantLoginCAUndoInstance(createdAt)); err != nil {
		return fmt.Errorf("tenant login CA key factory: mark create rollback of tenant %q: %w", tenantID, err)
	}
	return nil
}

// CreateUndoPending reports whether a create rollback of tenantID was marked
// and has not finished.
func (f *tenantCAKeyFactory) CreateUndoPending(ctx context.Context, tenantID string) (bool, error) {
	claims, err := f.claimStorage()
	if err != nil {
		return false, err
	}
	_, err = claims.Get(ctx, tenantLoginCACreateUndoKey(tenantID))
	if errors.Is(err, storage.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("tenant login CA key factory: read create rollback of tenant %q: %w", tenantID, err)
	}
	return true, nil
}

// tenantLoginCAUndoInstance encodes the tenant instance a rollback record binds to.
func tenantLoginCAUndoInstance(createdAt time.Time) []byte {
	return []byte(createdAt.UTC().Format(time.RFC3339Nano))
}

// createUndoPendingFor reports whether a create rollback is pending for the
// tenant instance created at createdAt. A record left for an earlier
// instance under the same ID (its undo finished, the record was not
// removed) is cleared, not reported.
func (f *tenantCAKeyFactory) createUndoPendingFor(ctx context.Context, tenantID string, createdAt time.Time) (bool, error) {
	claims, err := f.claimStorage()
	if err != nil {
		return false, err
	}
	raw, err := claims.Get(ctx, tenantLoginCACreateUndoKey(tenantID))
	if errors.Is(err, storage.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("tenant login CA key factory: read create rollback of tenant %q: %w", tenantID, err)
	}
	if bytes.Equal(raw, tenantLoginCAUndoInstance(createdAt)) {
		return true, nil
	}
	return false, f.ClearCreateUndo(ctx, tenantID)
}

// ClearCreateUndo drops tenantID's create rollback record once the rollback
// finished. A missing record is success.
func (f *tenantCAKeyFactory) ClearCreateUndo(ctx context.Context, tenantID string) error {
	claims, err := f.claimStorage()
	if err != nil {
		return err
	}
	if err := claims.Delete(ctx, tenantLoginCACreateUndoKey(tenantID)); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return fmt.Errorf("tenant login CA key factory: clear create rollback of tenant %q: %w", tenantID, err)
	}
	return nil
}

// tenantLoginCAGeneration reads a tenant ID's provisioning generation (0
// until its first revive).
func (f *tenantCAKeyFactory) tenantLoginCAGeneration(ctx context.Context, tenantID string) (uint64, error) {
	claims, err := f.claimStorage()
	if err != nil {
		return 0, err
	}
	raw, err := claims.Get(ctx, tenantLoginCAGenerationKey(tenantID))
	if errors.Is(err, storage.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("tenant login CA key factory: read generation of tenant %q: %w", tenantID, err)
	}
	n, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("tenant login CA key factory: generation of tenant %q: %w", tenantID, err)
	}
	return n, nil
}

// checkTenantLoginCAGeneration refuses once the tenant was removed, or
// revived past generation.
func (f *tenantCAKeyFactory) checkTenantLoginCAGeneration(ctx context.Context, tenantID string, generation uint64) error {
	removed, err := f.tenantLoginCARemoved(ctx, tenantID)
	if err != nil {
		return err
	}
	current, err := f.tenantLoginCAGeneration(ctx, tenantID)
	if err != nil {
		return err
	}
	if removed || current != generation {
		return fmt.Errorf("tenant %q: %w", tenantID, errTenantLoginCARemoved)
	}
	return nil
}

// bumpTenantLoginCAGeneration advances a tenant ID's provisioning generation.
func bumpTenantLoginCAGeneration(ctx context.Context, claims storage.Backend, tenantID string) error {
	key := tenantLoginCAGenerationKey(tenantID)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		cur, err := claims.Get(ctx, key)
		if errors.Is(err, storage.ErrNotFound) {
			stored, putErr := claims.PutIfAbsent(ctx, key, []byte("1"))
			if putErr != nil || stored {
				return putErr
			}
			continue
		}
		if err != nil {
			return err
		}
		n, err := strconv.ParseUint(string(cur), 10, 64)
		if err != nil {
			return fmt.Errorf("generation %q: %w", cur, err)
		}
		next := []byte(strconv.FormatUint(n+1, 10))
		swapper, ok := claims.(storage.CompareAndSwapper)
		if !ok {
			return claims.Put(ctx, key, next)
		}
		swapped, _, err := swapper.CompareAndSwap(ctx, key, cur, next)
		if err != nil || swapped {
			return err
		}
	}
}

// repairRevivedTenantLoginCA puts back the provenance and certificate of a
// revived tenant that a pass of its removed generation overwrote: a stored
// one whose public key is not the stored key's is signed again over the key
// there now, or deleted when there is no key yet (its pass writes them).
func (f *tenantCAKeyFactory) repairRevivedTenantLoginCA(ctx context.Context, tenantID string) []error {
	base, err := f.backend()
	if err != nil {
		return []error{err}
	}
	scoped := xkms.NewTenantScopedBackend(base, tenantID)
	var signer crypto.Signer
	attrs, err := liveTenantLoginCAKeyAttrs(ctx, f.boundClaims(), base, tenantID)
	switch {
	case err == nil:
		if signer, err = scoped.Signer(ctx, attrs); err != nil {
			return []error{fmt.Errorf("tenant login CA key factory: signer for tenant %q: %w", tenantID, err)}
		}
	case !errors.Is(err, errTenantLoginCAKeyNotFound):
		return []error{err}
	}
	var errs []error
	for _, certID := range []string{tenantLoginCAProvenanceID, tenantLoginCAKeyCN} {
		exists, err := scoped.CertExists(ctx, certID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !exists {
			continue
		}
		cert, err := scoped.GetCert(ctx, certID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if signer != nil {
			if pub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok && pub.Equal(signer.Public()) {
				continue
			}
			var fixed *x509.Certificate
			if certID == tenantLoginCAKeyCN {
				fixed, err = f.publishedTenantLoginCACert(ctx, tenantID, signer)
			} else {
				fixed, err = selfSignTenantLoginCA(tenantID, signer)
			}
			if err == nil {
				err = scoped.SaveCert(ctx, certID, fixed)
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("tenant login CA key factory: repair %s of tenant %q: %w", certID, tenantID, err))
			}
			continue
		}
		if err := scoped.DeleteCert(ctx, certID); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// publishedTenantLoginCACert returns the login CA certificate the live
// generation of tenantID published (the DER go-qrdb registers as the tenant's
// issuer). A repair writes it back rather than signing a new one, since a
// fresh certificate would not be the registered issuer. It fails closed when
// no certificate over signer's key is published.
func (f *tenantCAKeyFactory) publishedTenantLoginCACert(ctx context.Context, tenantID string, signer crypto.Signer) (*x509.Certificate, error) {
	claims, err := f.claimStorage()
	if err != nil {
		return nil, err
	}
	held, err := claims.Get(ctx, tenantLoginCACertPublishKey(tenantID))
	if err != nil {
		return nil, fmt.Errorf("tenant login CA key factory: read published certificate for tenant %q: %w", tenantID, err)
	}
	cert, err := x509.ParseCertificate(held)
	if err != nil {
		return nil, fmt.Errorf("tenant login CA key factory: parse published certificate for tenant %q: %w", tenantID, err)
	}
	if !tenantLoginCACertFor(cert, signer.Public()) {
		return nil, fmt.Errorf("tenant login CA key factory: published certificate of tenant %q is not over its stored key", tenantID)
	}
	return cert, nil
}

// repairServedTenantLoginCACert makes sure the saved login CA certificate of
// a provisioned tenant is valid over its live key before it is served. A
// stale pass whose late SaveCert landed after its fence check but stopped
// before its compensating repair leaves a cert over its old key beside the
// live key's provenance: the published certificate, which is over the live
// key, is restored byte for byte, as repairRevivedTenantLoginCA does. Only
// when nothing valid is published does EnsureTenant finish the tenant; a cert
// still not valid after that fails closed.
func (f *tenantCAKeyFactory) repairServedTenantLoginCACert(ctx context.Context, scoped *xkms.TenantScopedBackend, attrs *types.KeyAttributes, tenantID string) error {
	signer, err := scoped.Signer(ctx, attrs)
	if err != nil {
		return fmt.Errorf("tenant login CA key factory: signer for tenant %q: %w", tenantID, err)
	}
	if tenantLoginCACertValid(ctx, scoped, signer.Public()) {
		return nil
	}
	if published, pubErr := f.publishedTenantLoginCACert(ctx, tenantID, signer); pubErr == nil {
		if err := scoped.SaveCert(ctx, tenantLoginCAKeyCN, published); err != nil {
			return fmt.Errorf("tenant login CA key factory: restore published certificate of tenant %q: %w", tenantID, err)
		}
	} else if err := f.EnsureTenant(ctx, tenantID); err != nil {
		return err
	}
	if !tenantLoginCACertValid(ctx, scoped, signer.Public()) {
		return fmt.Errorf("tenant login CA key factory: saved certificate of tenant %q is not valid over its live key", tenantID)
	}
	return nil
}

// ensureTenant is one provisioning pass of EnsureTenant.
func (f *tenantCAKeyFactory) ensureTenant(ctx context.Context, tenantID string) error {
	base, err := f.backend()
	if err != nil {
		return err
	}
	scoped := xkms.NewTenantScopedBackend(base, tenantID)
	existing, err := liveTenantLoginCAKeyAttrs(ctx, f.boundClaims(), base, tenantID)
	switch {
	case err == nil:
		// Keep the key, but a key alone is not a provisioned login CA: an
		// earlier pass may have stopped before its certificate was saved,
		// and a key this path did not make is never adopted.
		return adoptTenantLoginCAKey(ctx, scoped, tenantID, existing)
	case !errors.Is(err, errTenantLoginCAKeyNotFound):
		return err
	}
	// One pass at a time makes a tenant's key, cluster-wide, and teardown
	// waits for it: the lock is a go-qrdb lease its holder renews while it
	// runs, so a holder that stopped lets the next pass in once the lease
	// expires.
	held, err := f.lockTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	defer func() { _ = held.Unlock(ctx) }()
	if removed, err := f.tenantLoginCARemoved(ctx, tenantID); err != nil || removed {
		return errors.Join(fmt.Errorf("tenant %q: %w", tenantID, errTenantLoginCARemoved), err)
	}
	// The pass that held the lock before this one may have made the key.
	existing, err = liveTenantLoginCAKeyAttrs(ctx, f.boundClaims(), base, tenantID)
	switch {
	case err == nil:
		return adoptTenantLoginCAKey(ctx, scoped, tenantID, existing)
	case !errors.Is(err, errTenantLoginCAKeyNotFound):
		return err
	}
	attrs := tenantLoginCAKeyGenAttrs(tenantID)
	if err := recordTenantLoginCAIntent(ctx, scoped, tenantID); err != nil {
		return err
	}
	tenantLoginCAGenerateHook(tenantID)
	if err := held.Check(); err != nil {
		return fmt.Errorf("tenant login CA key factory: tenant %q: provisioning lock: %w", tenantID, err)
	}
	err = f.generateTenantLoginCAKey(ctx, base, scoped, tenantID, attrs)
	if err != nil && !errors.Is(err, backend.ErrKeyAlreadyExists) {
		return fmt.Errorf("tenant login CA key factory: generate key for tenant %q: %w", tenantID, err)
	}
	if confirmErr := held.Confirm(ctx); confirmErr != nil {
		// The lease expired while the generate ran: another pass may hold
		// the lock now, and it adopts the key this pass made, or made the
		// key this pass collided with. Confirm asks the lease service: the
		// renewer may not have seen the expiry yet.
		return fmt.Errorf("tenant login CA key factory: tenant %q: provisioning lock: %w", tenantID, confirmErr)
	}
	if err != nil {
		// A pass that lost the lock while its generate ran made the key:
		// converge on the persisted key.
		existing, lookupErr := liveTenantLoginCAKeyAttrs(ctx, f.boundClaims(), base, tenantID)
		if lookupErr != nil {
			return fmt.Errorf("tenant login CA key factory: generate key for tenant %q: %w", tenantID, errors.Join(err, lookupErr))
		}
		return adoptTenantLoginCAKey(ctx, scoped, tenantID, existing)
	}
	signer, err := scoped.Signer(ctx, attrs)
	if err != nil {
		return fmt.Errorf("tenant login CA key factory: signer for tenant %q: %w", tenantID, err)
	}
	return finishTenantLoginCAKey(ctx, scoped, tenantID, signer)
}

// generateTenantLoginCAKey makes the tenant's login CA key. A key claim
// storage marks retired is still listed by its backend and cannot be
// created again, so it gets a fresh version and the marker is cleared.
func (f *tenantCAKeyFactory) generateTenantLoginCAKey(ctx context.Context, base xkms.Backend, scoped *xkms.TenantScopedBackend, tenantID string, attrs *types.KeyAttributes) error {
	claims := f.boundClaims()
	retired, err := tenantLoginCAKeyRetired(ctx, claims, tenantID)
	if err != nil {
		return err
	}
	if !retired {
		_, err = scoped.GenerateECDSA(ctx, attrs)
		return err
	}
	listed, err := tenantLoginCAKeyAttrs(ctx, base, tenantID)
	switch {
	case errors.Is(err, errTenantLoginCAKeyNotFound):
		// The backend dropped the key since: make it afresh.
		if _, err = scoped.GenerateECDSA(ctx, attrs); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		// The key provider's own rotation: a cloud KMS adds a version to
		// the retained key resource. xkms.Backend's RotateKey deletes and
		// generates the name again, which a retained resource refuses.
		if err = base.KeyProvider().RotateKey(ctx, listed); err != nil {
			return fmt.Errorf("tenant login CA key factory: new version of retired key of tenant %q: %w", tenantID, err)
		}
	}
	if err := claims.Delete(ctx, tenantLoginCARetiredKey(tenantID)); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return fmt.Errorf("tenant login CA key factory: clear retired marker of tenant %q: %w", tenantID, err)
	}
	return nil
}

// tenantLoginCAClaimKey is the shared-storage key of a tenant's provisioning
// claim.
func tenantLoginCAClaimKey(tenantID string) string {
	return "tenant-login-ca/claims/" + tenantLoginCAKeyName(tenantID)
}

// claimStorage returns the bound claim storage.
func (f *tenantCAKeyFactory) claimStorage() (storage.Backend, error) {
	f.mu.RLock()
	claims := f.claims
	f.mu.RUnlock()
	if claims == nil {
		return nil, errTenantCAKeyFactoryUnbound
	}
	return claims, nil
}

// finishTenantLoginCAKey records that this path made the key before anything
// else may use it, then saves the login CA certificate.
func finishTenantLoginCAKey(ctx context.Context, scoped *xkms.TenantScopedBackend, tenantID string, signer crypto.Signer) error {
	provenance, err := selfSignTenantLoginCA(tenantID, signer)
	if err != nil {
		return err
	}
	if err := tenantLoginCAFenceWrite(ctx); err != nil {
		return err
	}
	if err := scoped.SaveCert(ctx, tenantLoginCAProvenanceID, provenance); err != nil {
		return fmt.Errorf("tenant login CA key factory: record key provenance for tenant %q: %w", tenantID, err)
	}
	// The intent has served its purpose once provenance is durable; a stale
	// one left by a failed delete is harmless next to provenance.
	_ = scoped.DeleteCert(ctx, tenantLoginCAIntentID)
	return ensureTenantLoginCACert(ctx, scoped, tenantID, signer)
}

// recordTenantLoginCAIntent durably records, before the key exists, that
// this path is about to generate the tenant's login CA key. The certificate
// store holds certificates only, so the record is a throwaway self-signed
// certificate over an ephemeral key that is never kept.
func recordTenantLoginCAIntent(ctx context.Context, scoped *xkms.TenantScopedBackend, tenantID string) error {
	ephemeral, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("tenant login CA key factory: intent key for tenant %q: %w", tenantID, err)
	}
	record, err := selfSignTenantLoginCA(tenantID, ephemeral)
	if err != nil {
		return err
	}
	if err := scoped.SaveCert(ctx, tenantLoginCAIntentID, record); err != nil {
		return fmt.Errorf("tenant login CA key factory: record provisioning intent for tenant %q: %w", tenantID, err)
	}
	return nil
}

// tenantLoginCAIntentRecorded reports whether a provisioning pass recorded
// its intent to generate the tenant's login CA key.
func tenantLoginCAIntentRecorded(ctx context.Context, scoped *xkms.TenantScopedBackend) bool {
	exists, err := scoped.CertExists(ctx, tenantLoginCAIntentID)
	return err == nil && exists
}

// adoptTenantLoginCAKey finishes the login CA over an existing key only when
// the provisioning path recorded its provenance. A key that another node is
// provisioning right now gets its provenance shortly after it is generated,
// so the check waits a bounded time, tied to ctx, before it reports a
// collision.
func adoptTenantLoginCAKey(ctx context.Context, scoped *xkms.TenantScopedBackend, tenantID string, attrs *types.KeyAttributes) error {
	signer, err := scoped.Signer(ctx, attrs)
	if err != nil {
		return fmt.Errorf("tenant login CA key factory: signer for tenant %q: %w", tenantID, err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, tenantLoginCAProvenanceWait)
	defer cancel()
	ticker := time.NewTicker(tenantLoginCAProvenanceWait / 40)
	defer ticker.Stop()
	for !tenantLoginCAKeyProvisioned(ctx, scoped, signer.Public()) {
		select {
		case <-waitCtx.Done():
			// No pass finished it in time. If this path recorded its intent
			// before generating, the key is an interrupted provisioning:
			// finish it over the same key.
			if tenantLoginCAIntentRecorded(ctx, scoped) {
				return finishTenantLoginCAKey(ctx, scoped, tenantID, signer)
			}
			// A pass saves the provenance before it deletes its intent, so
			// with no intent left, the pass may have finished since the
			// last poll: look once more before calling the key a collision
			// (#3300). Otherwise it was not made here.
			if tenantLoginCAKeyProvisioned(ctx, scoped, signer.Public()) {
				return ensureTenantLoginCACert(ctx, scoped, tenantID, signer)
			}
			return fmt.Errorf("tenant %q: %w", tenantID, errTenantLoginCAKeyCollision)
		case <-ticker.C:
		}
	}
	return ensureTenantLoginCACert(ctx, scoped, tenantID, signer)
}

// tenantLoginCAKeyProvisioned reports whether the provenance record the
// provisioning path writes is present and covers the key with public key pub.
// Its certificate ID carries a single colon, which key-reference validation
// refuses, so no API caller can write it.
func tenantLoginCAKeyProvisioned(ctx context.Context, scoped *xkms.TenantScopedBackend, pub crypto.PublicKey) bool {
	cert, err := scoped.GetCert(ctx, tenantLoginCAProvenanceID)
	if err != nil || cert == nil {
		return false
	}
	certPub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	return ok && certPub.Equal(pub)
}

// tenantLoginCAKeyProvisionedAttrs reports whether attrs names a login CA key
// the provisioning path made.
func tenantLoginCAKeyProvisionedAttrs(ctx context.Context, scoped *xkms.TenantScopedBackend, attrs *types.KeyAttributes) bool {
	signer, err := scoped.Signer(ctx, attrs)
	if err != nil {
		return false
	}
	return tenantLoginCAKeyProvisioned(ctx, scoped, signer.Public())
}

// RemoveTenant deletes a tenant's login CA certificate and key. Tenant
// teardown calls it once the tenant is deleted; a tenant with neither is not
// an error.
func (f *tenantCAKeyFactory) RemoveTenant(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return errors.New("tenant login CA key factory: empty tenant ID")
	}
	base, err := f.backend()
	if err != nil {
		return err
	}
	claims, err := f.claimStorage()
	if err != nil {
		return err
	}
	// Teardown holds the tenant's provisioning lock: a generate in flight
	// returns first (or its holder stops and its lease expires), and no
	// pass provisions until the tombstone is down.
	held, err := f.lockTenant(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("tenant login CA key factory: remove tenant %q: %w", tenantID, err)
	}
	defer func() { _ = held.Unlock(ctx) }()
	// The tombstone goes first: a pass that adopted the key outside the lock
	// sees it after its last write and undoes that write (see EnsureTenant).
	if err := claims.Put(ctx, tenantLoginCAClaimKey(tenantID), []byte(tenantLoginCAClaimRemovedValue)); err != nil {
		return fmt.Errorf("tenant login CA key factory: remove tenant %q: tombstone: %w", tenantID, err)
	}
	if errs := deleteTenantLoginCAMaterial(ctx, claims, base, tenantID); len(errs) > 0 {
		return fmt.Errorf("tenant login CA key factory: remove tenant %q: %w", tenantID, errors.Join(errs...))
	}
	return nil
}

// ReviveTenant clears the teardown tombstone of a tenant created again under
// the ID RemoveTenant tore down (a create retried after its undo), so
// EnsureTenant provisions it anew. Nothing but RemoveTenant writes over a
// tombstone, and it leaves one in place, so reading it and then deleting it
// races no other writer. A tenant without a tombstone is left as it is.
func (f *tenantCAKeyFactory) ReviveTenant(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return errors.New("tenant login CA key factory: empty tenant ID")
	}
	claims, err := f.claimStorage()
	if err != nil {
		return err
	}
	// Revive waits for a teardown or cleanup in flight: it deletes the
	// removed generation's material by tenant and name, and a fresh key
	// provisioned beside it would go with it.
	held, err := f.lockTenant(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("tenant login CA key factory: revive tenant %q: %w", tenantID, err)
	}
	defer func() { _ = held.Unlock(ctx) }()
	removed, err := f.tenantLoginCARemoved(ctx, tenantID)
	if err != nil || !removed {
		return err
	}
	// The generation moves before the tombstone goes: a pass of the removed
	// tenant that resumes now finds its generation gone and writes nothing.
	if err := bumpTenantLoginCAGeneration(ctx, claims, tenantID); err != nil {
		return fmt.Errorf("tenant login CA key factory: revive tenant %q: bump generation: %w", tenantID, err)
	}
	if err := claims.Delete(ctx, tenantLoginCAClaimKey(tenantID)); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return fmt.Errorf("tenant login CA key factory: revive tenant %q: %w", tenantID, err)
	}
	return nil
}

// errTenantLoginCARemoved reports a tenant whose login CA RemoveTenant tore
// down: its claim is a tombstone, and no pass provisions it again.
var errTenantLoginCARemoved = errors.New("tenant login CA key factory: the tenant's login CA was removed")

// tenantLoginCAClaimRemovedValue is the claim value of a torn-down tenant.
// It holds no time, so no pass parses it as a claim it may take over.
const tenantLoginCAClaimRemovedValue = "removed"

// tenantLoginCAClaimIsRemoved reports whether claim is a teardown tombstone.
func tenantLoginCAClaimIsRemoved(claim []byte) bool {
	return string(claim) == tenantLoginCAClaimRemovedValue
}

// cleanTenantLoginCAMaterial deletes a removed tenant's login CA material
// under a cleanup lease: it swaps the plain tombstone for one naming this
// pass, deletes, and puts the plain tombstone back. ReviveTenant clears only a
// plain tombstone (or the lease of a stopped holder), so a revive and a fresh
// key cannot land while this deletes by tenant and name. cleaned is false when
// the tombstone was no longer plain: the tenant was revived (its material
// belongs to the new generation) or another cleanup holds the lease.
func (f *tenantCAKeyFactory) cleanTenantLoginCAMaterial(ctx context.Context, claims storage.Backend, base xkms.Backend, tenantID string) (cleaned bool, errs []error) {
	held, err := f.lockTenant(ctx, tenantID)
	if err != nil {
		return false, []error{err}
	}
	defer func() { _ = held.Unlock(ctx) }()
	// Under the lock no revive runs: a tenant still removed has no fresh
	// key beside the removed generation's material.
	removed, err := f.tenantLoginCARemoved(ctx, tenantID)
	if err != nil {
		return false, []error{err}
	}
	if !removed {
		return false, nil
	}
	return true, deleteTenantLoginCAMaterial(ctx, claims, base, tenantID)
}

// tenantLoginCARemoved reports whether the tenant's claim is a teardown
// tombstone. A storage error leaves it unknown and is returned.
func (f *tenantCAKeyFactory) tenantLoginCARemoved(ctx context.Context, tenantID string) (bool, error) {
	claims, err := f.claimStorage()
	if err != nil {
		return false, err
	}
	held, err := claims.Get(ctx, tenantLoginCAClaimKey(tenantID))
	if errors.Is(err, storage.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("tenant login CA key factory: read claim of tenant %q: %w", tenantID, err)
	}
	return tenantLoginCAClaimIsRemoved(held), nil
}

// deleteTenantLoginCAMaterial deletes the tenant's login CA certificate,
// provenance and intent records and its key, and returns what failed. A
// lookup error other than absence leaves the key in place and is returned.
func deleteTenantLoginCAMaterial(ctx context.Context, claims storage.Backend, base xkms.Backend, tenantID string) []error {
	scoped := xkms.NewTenantScopedBackend(base, tenantID)
	var errs []error
	for _, certID := range []string{tenantLoginCAKeyCN, tenantLoginCAProvenanceID, tenantLoginCAIntentID} {
		exists, err := scoped.CertExists(ctx, certID)
		switch {
		case err != nil:
			errs = append(errs, err)
		case exists:
			if delErr := scoped.DeleteCert(ctx, certID); delErr != nil {
				errs = append(errs, delErr)
			}
		}
	}
	if attrs, lookupErr := liveTenantLoginCAKeyAttrs(ctx, claims, base, tenantID); lookupErr == nil {
		if delErr := deleteTenantLoginCAKey(ctx, claims, base, tenantID, attrs); delErr != nil {
			errs = append(errs, delErr)
		}
	} else if !errors.Is(lookupErr, errTenantLoginCAKeyNotFound) {
		errs = append(errs, lookupErr)
	}
	return errs
}

// retireListedTenantLoginCAKey marks the tenant's login CA key retired when
// the backend still lists it after a successful DeleteKey.
func retireListedTenantLoginCAKey(ctx context.Context, claims storage.Backend, base xkms.Backend, tenantID string) error {
	if claims == nil {
		return nil
	}
	keys, err := base.ListKeys(ctx)
	if err != nil {
		return fmt.Errorf("tenant login CA key factory: list keys after delete of tenant %q: %w", tenantID, err)
	}
	want := scope.TenantName(tenantID)
	for _, attrs := range keys {
		if id, ok := tenantLoginCAKeyTenant(attrs); ok && id == want {
			if err := claims.Put(ctx, tenantLoginCARetiredKey(tenantID), []byte(attrs.CN)); err != nil {
				return fmt.Errorf("tenant login CA key factory: mark retired key of tenant %q: %w", tenantID, err)
			}
			return nil
		}
	}
	return nil
}

// ensureTenantLoginCACert makes sure the tenant's saved login CA certificate is
// a valid CA certificate over the key attrs names, issuing and saving one if it
// is missing or does not match. A certificate another node saved first wins.
// tenantLoginCACertPublishHook runs after a pass finds the tenant's login CA
// certificate missing or invalid and before it publishes one. Tests set it to
// interleave passes; it is a no-op otherwise.
var tenantLoginCACertPublishHook = func(string) {}

// tenantLoginCAGenerateHook runs after a pass holds the generating claim and
// before it generates the key. Tests set it to interleave teardown; it is a
// no-op otherwise.
var tenantLoginCAGenerateHook = func(string) {}

func ensureTenantLoginCACert(ctx context.Context, scoped *xkms.TenantScopedBackend, tenantID string, signer crypto.Signer) error {
	if tenantLoginCACertValid(ctx, scoped, signer.Public()) {
		return nil
	}
	tenantLoginCACertPublishHook(tenantID)
	cert, err := publishTenantLoginCACert(ctx, scoped, tenantID, signer)
	if err != nil {
		return err
	}
	if err := tenantLoginCAFenceWrite(ctx); err != nil {
		return err
	}
	if err := scoped.SaveCert(ctx, tenantLoginCAKeyCN, cert); err != nil {
		if tenantLoginCACertValid(ctx, scoped, signer.Public()) {
			return nil
		}
		return fmt.Errorf("tenant login CA key factory: save certificate for tenant %q: %w", tenantID, err)
	}
	return nil
}

// tenantLoginCACertPublishKey is the claims-storage key of the tenant's
// published login CA certificate (its DER).
func tenantLoginCACertPublishKey(tenantID string) string {
	return "tenant-login-ca/certs/" + tenantLoginCAKeyName(tenantID)
}

// publishTenantLoginCACert returns the certificate the pass must store: the
// one already published in the claims store when it is a valid CA
// certificate over signer's key, else a fresh one published there with a
// create-if-absent (or compare-and-swap over a stale record) write. Two passes
// that both found the certificate missing thus store the same DER, the first
// published, which a listener may already trust. Without a claims store in
// the pass's fence it signs a fresh certificate unguarded.
func publishTenantLoginCACert(ctx context.Context, scoped *xkms.TenantScopedBackend, tenantID string, signer crypto.Signer) (*x509.Certificate, error) {
	fence, _ := ctx.Value(tenantLoginCAFenceKey{}).(*tenantLoginCAFence)
	if fence == nil || fence.claims == nil {
		return selfSignTenantLoginCA(tenantID, signer)
	}
	claims := fence.claims
	key := tenantLoginCACertPublishKey(tenantID)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		held, err := claims.Get(ctx, key)
		switch {
		case err == nil:
			if winner, parseErr := x509.ParseCertificate(held); parseErr == nil && tenantLoginCACertFor(winner, signer.Public()) {
				return winner, nil
			}
		case !errors.Is(err, storage.ErrNotFound):
			return nil, fmt.Errorf("tenant login CA key factory: read published certificate for tenant %q: %w", tenantID, err)
		}
		cert, err := selfSignTenantLoginCA(tenantID, signer)
		if err != nil {
			return nil, err
		}
		if err := tenantLoginCAFenceWrite(ctx); err != nil {
			return nil, err
		}
		var won bool
		if held == nil {
			won, err = claims.PutIfAbsent(ctx, key, cert.Raw)
		} else if swapper, ok := claims.(storage.CompareAndSwapper); ok {
			won, _, err = swapper.CompareAndSwap(ctx, key, held, cert.Raw)
		} else {
			won, err = true, claims.Put(ctx, key, cert.Raw)
		}
		if err != nil {
			return nil, fmt.Errorf("tenant login CA key factory: publish certificate for tenant %q: %w", tenantID, err)
		}
		if won {
			return cert, nil
		}
		// Another pass published first: adopt its certificate.
	}
}

// tenantLoginCACertFor reports whether cert is a currently valid CA
// certificate over pub.
func tenantLoginCACertFor(cert *x509.Certificate, pub crypto.PublicKey) bool {
	if cert == nil || !cert.IsCA {
		return false
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return false
	}
	certPub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	return ok && certPub.Equal(pub)
}

// tenantLoginCACertValid reports whether the tenant's saved login CA
// certificate is a CA certificate, in its validity period, over pub.
func tenantLoginCACertValid(ctx context.Context, scoped *xkms.TenantScopedBackend, pub crypto.PublicKey) bool {
	cert, err := scoped.GetCert(ctx, tenantLoginCAKeyCN)
	if err != nil || cert == nil || !cert.IsCA {
		return false
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return false
	}
	certPub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	return ok && certPub.Equal(pub)
}

// tenantLoginCAKeyAttrs finds tenantID's login CA key among base's keys.
func tenantLoginCAKeyAttrs(ctx context.Context, base xkms.Backend, tenantID string) (*types.KeyAttributes, error) {
	keys, err := base.ListKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("tenant login CA key factory: list keys: %w", err)
	}
	want := scope.TenantName(tenantID)
	for _, attrs := range keys {
		if id, ok := tenantLoginCAKeyTenant(attrs); ok && id == want {
			found := *attrs
			if found.TenantID == "" {
				found.TenantID = tenantID
			}
			// A key another pass is storing right now can be listed before
			// it is whole: the PKCS#8 provider stores the key, then the
			// record that carries its tenant, and a listing between the two
			// parses the tenant from the identifier as a partition. Those
			// attributes name no key (#3290). Such an entry is resolved by
			// the exact lookup below, which reads the stored key itself. Any
			// other signer failure is not absence: a retained cloud KMS key
			// with no enabled version is still the tenant's key.
			if _, err := xkms.NewTenantScopedBackend(base, tenantID).Signer(ctx, &found); err != nil &&
				(errors.Is(err, backend.ErrKeyNotFound) || errors.Is(err, xkms.ErrKeyNotFound)) {
				continue
			}
			return &found, nil
		}
	}
	// A listing that succeeds is not a complete one: PKCS#11 skips an
	// object whose attributes it could not read, and Azure a key whose
	// metadata read failed. Absence is only what an exact lookup of the key
	// this path makes reports as not found; any other lookup failure is
	// not absence.
	exact := tenantLoginCAKeyGenAttrs(tenantID)
	exact.TenantID = tenantID
	if _, err := xkms.NewTenantScopedBackend(base, tenantID).Signer(ctx, exact); err != nil {
		if errors.Is(err, backend.ErrKeyNotFound) || errors.Is(err, xkms.ErrKeyNotFound) {
			return nil, errTenantLoginCAKeyNotFound
		}
		return nil, fmt.Errorf("tenant login CA key factory: look up key of tenant %q: %w", tenantID, err)
	}
	return exact, nil
}

// tenantLoginCARetiredKey is the claim storage key that marks a tenant's
// login CA key destroyed although its backend still lists it.
func tenantLoginCARetiredKey(tenantID string) string {
	return tenantLoginCARetiredKeyByName(scope.TenantName(tenantID))
}

// tenantLoginCARetiredKeyByName is tenantLoginCARetiredKey for a scoped
// tenant name.
func tenantLoginCARetiredKeyByName(name string) string {
	return "tenant-login-ca/retired/" + tenantLoginCAKeyCN + "-" + name
}

// tenantLoginCADeletingKey is the claim-store key recording that the
// tenant's login CA key (its CN is the value) is being deleted. It is
// written before the backend delete and removed once the retired marker is
// saved, so a deletion cut short between the two resumes on the next
// cleanup.
func tenantLoginCADeletingKey(tenantID string) string {
	return "tenant-login-ca/deleting/" + tenantLoginCAKeyName(tenantID)
}

// tenantLoginCADeleting reports whether a deletion of the key named cn was
// recorded for the tenant and not yet finished.
func tenantLoginCADeleting(ctx context.Context, claims storage.Backend, tenantID, cn string) (bool, error) {
	if claims == nil {
		return false, nil
	}
	value, err := claims.Get(ctx, tenantLoginCADeletingKey(tenantID))
	switch {
	case err == nil:
		return string(value) == cn, nil
	case errors.Is(err, storage.ErrNotFound):
		return false, nil
	default:
		return false, fmt.Errorf("tenant login CA key factory: read deletion marker of tenant %q: %w", tenantID, err)
	}
}

// deleteTenantLoginCAKey deletes the tenant's login CA key and saves the
// retired marker, recording the deletion first so a crash or error between
// the backend delete and the marker is resumable. A resumed deletion whose
// key the backend reports already destroyed (backenderr.ErrKeyDestroyed) is
// finished, not failed; any other delete error is returned as is.
func deleteTenantLoginCAKey(ctx context.Context, claims storage.Backend, base xkms.Backend, tenantID string, attrs *types.KeyAttributes) error {
	resumed, err := tenantLoginCADeleting(ctx, claims, tenantID, attrs.CN)
	if err != nil {
		return err
	}
	if claims != nil && !resumed {
		if err := claims.Put(ctx, tenantLoginCADeletingKey(tenantID), []byte(attrs.CN)); err != nil {
			return fmt.Errorf("tenant login CA key factory: record deletion of tenant %q: %w", tenantID, err)
		}
	}
	if err := base.DeleteKey(ctx, attrs); err != nil && (!resumed || !errors.Is(err, backenderr.ErrKeyDestroyed)) {
		return err
	}
	if err := retireListedTenantLoginCAKey(ctx, claims, base, tenantID); err != nil {
		return err
	}
	if claims == nil {
		return nil
	}
	if err := claims.Delete(ctx, tenantLoginCADeletingKey(tenantID)); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return fmt.Errorf("tenant login CA key factory: clear deletion marker of tenant %q: %w", tenantID, err)
	}
	return nil
}

// tenantLoginCAKeyRetired reports whether claim storage marks the tenant's
// login CA key destroyed. A nil claim storage holds no marker.
func tenantLoginCAKeyRetired(ctx context.Context, claims storage.Backend, tenantID string) (bool, error) {
	if claims == nil {
		return false, nil
	}
	_, err := claims.Get(ctx, tenantLoginCARetiredKey(tenantID))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, storage.ErrNotFound):
		return false, nil
	default:
		return false, fmt.Errorf("tenant login CA key factory: read retired marker of tenant %q: %w", tenantID, err)
	}
}

// liveTenantLoginCAKeyAttrs is tenantLoginCAKeyAttrs, but a key claim
// storage marks retired is reported as absent.
func liveTenantLoginCAKeyAttrs(ctx context.Context, claims storage.Backend, base xkms.Backend, tenantID string) (*types.KeyAttributes, error) {
	attrs, err := tenantLoginCAKeyAttrs(ctx, base, tenantID)
	if err != nil {
		return nil, err
	}
	retired, err := tenantLoginCAKeyRetired(ctx, claims, tenantID)
	if err != nil {
		return nil, err
	}
	if retired {
		return nil, errTenantLoginCAKeyNotFound
	}
	return attrs, nil
}

// boundClaims returns the bound claim storage, or nil when none is bound.
func (f *tenantCAKeyFactory) boundClaims() storage.Backend {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.claims
}

// tenantLoginCAKeyGenAttrs are the attributes of the login CA key this path
// generates for a tenant.
func tenantLoginCAKeyGenAttrs(tenantID string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:            tenantLoginCAKeyName(tenantID),
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreSoftware,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
}

// errTenantLoginCAKeyNotFound is the only lookup result that proves the
// tenant has no login CA key: any other lookup error (a key store outage, a
// refused listing) leaves the key's presence unknown, and a pass must not
// claim, record intent or generate on it.
var errTenantLoginCAKeyNotFound = errors.New("tenant login CA key factory: the tenant has no login CA key")

// tenantLoginCAKeyTenant reports which tenant a listed key is the login CA
// key of. The tenant is in the key name: the AWS KMS, Azure Key Vault and GCP
// KMS providers list keys without the TenantID they were generated under.
// Scopes compare normalized, since a backend may also report a system key
// with an empty TenantID (tpm2 listSystemKeys) though it was made for
// "system"; a TenantID that disagrees with the name is not a match.
func tenantLoginCAKeyTenant(attrs *types.KeyAttributes) (string, bool) {
	if attrs == nil {
		return "", false
	}
	id, ok := strings.CutPrefix(attrs.CN, tenantLoginCAKeyCN+"-")
	if !ok || id == "" {
		return "", false
	}
	if attrs.TenantID != "" && scope.TenantName(attrs.TenantID) != id {
		return "", false
	}
	return id, true
}

// tenantLoginCAKeyName is the name a tenant's login CA key is generated
// under. It carries the tenant because the AWS KMS, Azure Key Vault and GCP
// KMS providers address a key by its name alone, without the tenant scope.
func tenantLoginCAKeyName(tenantID string) string {
	return tenantLoginCAKeyCN + "-" + scope.TenantName(tenantID)
}

// selfSignTenantLoginCA issues the tenant's self-signed login CA certificate,
// signed by the tenant's xkms key.
func selfSignTenantLoginCA(tenantID string, signer crypto.Signer) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("tenant login CA key factory: serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         "qrdb login CA " + tenantID,
			OrganizationalUnit: []string{tenantID},
		},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(tenantLoginCAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		return nil, fmt.Errorf("tenant login CA key factory: sign certificate for tenant %q: %w", tenantID, err)
	}
	return x509.ParseCertificate(der)
}

// tenantCAKeyProviderOptions returns the node option that routes every
// tenant's login CA (Key B) through go-xkms (WithCertKeyProviderFactory),
// under the same condition as the cluster CA provider. The boot pass binds the
// factory to the server's default backend.
func (s *Server) tenantCAKeyProviderOptions() []qrdbnode.NodeOption {
	// Replaces go-qrdb's stored software login CAs; earlier login certificates must be re-issued.
	if !s.trustedCAIsClusterCA() {
		return nil
	}
	f := newTenantCAKeyFactory()
	// Left unbound here: the node starts before the key backends exist, and
	// its background trust refresh would read s.backends while New writes
	// it. provisionTenantCAKeys binds the factory once they are ready.
	s.tenantCAKeys = f
	return []qrdbnode.NodeOption{qrdbnode.WithCertKeyProviderFactory(f)}
}

// tenantCAKeyBackend is the server's default backend, the one that holds the
// tenants' login CA keys; an error before the backends are loaded. Only the
// boot pass calls it, once, to bind the factory; the lookups go-qrdb makes
// afterwards read the bound backend and never take the server's lock.
func (s *Server) tenantCAKeyBackend() (xkms.Backend, error) {
	_, b, err := s.namedTenantCAKeyBackend()
	return b, err
}

// namedTenantCAKeyBackend is tenantCAKeyBackend with the name the backend is
// configured under.
func (s *Server) namedTenantCAKeyBackend() (string, xkms.Backend, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	name := xkms.ResolveDefaultBackend(string(s.config.Default), s.backends)
	if name == "" {
		return "", nil, errTenantCAKeyFactoryUnbound
	}
	return name, s.backends[name], nil
}

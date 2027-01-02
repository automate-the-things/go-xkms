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

package admin

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	db "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// wrapInputError creates an error with context for invalid input.
func wrapInputError(field, message string) error {
	return caerrors.MalformedError("admin: invalid input - %s: %s", field, message)
}

// wrapInputCause is wrapInputError for a refusal that has a cause, kept
// reachable with errors.Is.
func wrapInputCause(field string, cause error) error {
	return caerrors.Wrap(caerrors.Malformed, cause, "admin: invalid input - %s: %s", field, cause.Error())
}

// refuseNonTrustDomainTenant refuses, as a malformed input named field, a
// tenant ID that can never be its SVIDs' trust domain (pkg/spiffe BuildURI)
// or that is the cluster trust domain.
func (s *TenantAwareAdminService) refuseNonTrustDomainTenant(field, id string) error {
	if err := spiffe.ValidateTrustDomain(id); err != nil {
		return wrapInputCause(field, err)
	}
	if s.clusterTrustDomain != "" && id == s.clusterTrustDomain {
		return wrapInputCause(field, spiffe.ErrTenantIsClusterTrustDomain)
	}
	return nil
}

// tenantCAEntry represents a cached tenant CA.
type tenantCAEntry struct {
	rootCA          *x509.Certificate
	rootSigner      crypto.Signer
	intermediateCAs map[string]*tenantIntermediateCAEntry
	defaultIntCA    string
	// missingCAs names the CAs the tenant record holds whose key or
	// certificate is not in the key service; see loadTenantCAs.
	missingCAs map[string]struct{}
}

// tenantIntermediateCAEntry represents a cached tenant intermediate CA.
type tenantIntermediateCAEntry struct {
	cert   *x509.Certificate
	signer crypto.Signer
}

// QRDBClient is the go-qrdb client surface the tenant-aware admin service
// delegates tenant roles, users, and per-tenant CA records to.
// *qrdbsdk.Client satisfies it.
type QRDBClient interface {
	KV() db.KVClient
	Users() db.UserClient
	Roles() db.RoleClient
}

var _ QRDBClient = (*qrdbsdk.Client)(nil)

// TenantAwareAdminService provides multi-tenant admin operations.
// It embeds AdminService for base operations and adds tenant-specific functionality.
type TenantAwareAdminService struct {
	*AdminService
	qrdbService QRDBClient
	tenantDAO   qrdbsdk.GenericDAO[*entities.Tenant]
	logger      *slog.Logger
	tenantCAs   map[string]*tenantCAEntry
	mu          sync.RWMutex
	// caCreateMu serializes tenant CA creation, so that no creation
	// removes what another one has just made.
	caCreateMu sync.Mutex
	// inspection is what this service alone knows of the creations and
	// deletions it runs.
	inspection inspectionState

	// tenantSvc is go-qrdb's canonical TenantServicer (qrdbsdk.ServiceTenantServicer),
	// wired via SetTenantService by the composing binary (cmd/xkmsd, through
	// server.Server.TenantService()). Tenant identity lifecycle —
	// create/get/update/delete/list — is a thin pass-through to it, per the
	// owner decision that xkms inherits qrdb's multi-tenant model instead of
	// keeping a parallel one. The local entities.Tenant record (tenantDAO) is
	// never authoritative for tenant existence: it is a linkage row keyed by
	// the same tenant ID for what xkms genuinely owns — per-tenant CA
	// material, EAB tokens, and the ACME-operational active/suspended status
	// qrdb has no concept of.
	//
	// A nil tenantSvc is not a fallback trigger. CreateTenant, GetTenant,
	// UpdateTenant, DeleteTenant, and ListTenants fail closed with
	// ErrTenantServiceUnavailable when it is unset: qrdb is the single
	// tenant authority, so there is no local-only path left to fall back to.
	tenantSvc qrdbsdk.ServiceTenantServicer

	// kmsService holds the tenant CA keys and certificates, read by tenant
	// and key purpose, as ACME finalization reads them
	// (handlers.RestService's kmsService). Nil, as in a server whose ACME
	// listener has none, leaves a tenant with its own CA without a
	// resolvable issuer (TenantIssuerCertificate), as finalization refuses
	// its orders.
	kmsService kms.KMSService

	// clusterTrustDomain is the cluster's SPIFFE trust domain; CreateTenant
	// and tenant CA creation refuse it as a tenant ID. Empty skips the check.
	clusterTrustDomain string

	// caKeys holds tenant CA keys and certificates in a key backend
	// (SetTenantCAKeys). Without it no tenant CA is made.
	caKeys kms.TenantCAKeys

	// issuerPolicy is the crypto policy check a new inspection authority's
	// certificate must pass (SetIssuerSignaturePolicy). Without it none
	// is made.
	issuerPolicy IssuerSignaturePolicy

	// firstAdminBinder returns the go-qrdb binder that creates a new tenant's
	// first admin; wired by SetFirstAdminBinder. Unset, CreateTenant names no
	// binder and go-qrdb refuses the create.
	firstAdminBinder FirstAdminBinderFactory

	// waiverControl decides and records a change of a tenant's
	// WaiveEndorseEvidence setting (SetEvidenceWaiverControl).
	waiverControl atomic.Pointer[evidenceWaiverControl]
}

// FirstAdminBinderFactory returns the go-qrdb binder that creates a new
// tenant's first admin from its username and key fingerprint.
type FirstAdminBinderFactory func(username, keyFingerprint string) qrdbsdk.FirstAdminBinder

// SetFirstAdminBinder wires the binder CreateTenant passes to go-qrdb.
func (s *TenantAwareAdminService) SetFirstAdminBinder(f FirstAdminBinderFactory) {
	s.firstAdminBinder = f
}

// FirstAdminRequiredError refuses a tenant create that names no first admin
// (Field admin_username) or no key fingerprint for it (admin_key_fingerprint).
// It reads as malformed input.
type FirstAdminRequiredError struct {
	TenantID string
	Field    string
}

func (e *FirstAdminRequiredError) Error() string {
	return fmt.Sprintf("admin: creating tenant %q requires its first admin (%s)", e.TenantID, e.Field)
}

// Unwrap returns the malformed-input error the transports map to a 400.
func (e *FirstAdminRequiredError) Unwrap() error {
	return wrapInputError(e.Field, "the tenant's first admin is required")
}

// SetTenantService wires the qrdb TenantServicer the tenant lifecycle
// methods (CreateTenant, GetTenant, UpdateTenant, DeleteTenant, ListTenants)
// delegate to. Mirrors SetBarrierService's post-construction wiring: the
// composing binary calls this once the embedded qrdb node (and its
// TenantServicer) has been constructed, which happens after
// NewTenantAwareAdminService in xkmsd's start-up sequence.
func (s *TenantAwareAdminService) SetTenantService(svc qrdbsdk.ServiceTenantServicer) {
	s.tenantSvc = svc
}

// SetClusterTrustDomain sets the cluster's SPIFFE trust domain, which
// CreateTenant, CreateTenantRootCA and CreateTenantIntermediateCA refuse as
// a tenant ID (pkg/spiffe BuildURI would refuse every SVID of such a
// tenant). Empty skips the check.
func (s *TenantAwareAdminService) SetClusterTrustDomain(trustDomain string) {
	s.clusterTrustDomain = trustDomain
}

// SetTenantDAO sets the store of the tenants' local records (settings, CA
// linkage, status) when the storage factory is not a
// storage.TenantAwareFactory. xkmsd passes the same store the ACME
// endorse-01 handler reads WaiveEndorseEvidence from, so a setting the
// admin API writes is the one the handler enforces. A nil dao is ignored.
func (s *TenantAwareAdminService) SetTenantDAO(dao qrdbsdk.GenericDAO[*entities.Tenant]) {
	if dao != nil {
		s.tenantDAO = dao
	}
}

// TenantDAOInitError reports a failure to obtain the tenant-aware storage
// factory's DAO for entities.Tenant while constructing a tenant-aware admin
// service. Unlike a storage.TenantAwareFactory type assertion failing (which
// legitimately means "this deployment has no local tenant DAO" and leaves
// tenantDAO nil — see the NewTenantAwareAdminService doc comment), this means
// the factory claims tenant-aware support but could not produce the DAO — a
// real, actionable failure, distinct from the ordinary degraded mode that
// every tenantDAO-nil check throughout this file already handles.
// NewTenantAwareAdminService refuses construction and returns this error
// rather than starting in a silently degraded state nobody asked for.
type TenantDAOInitError struct {
	Err error
}

// Error implements the error interface.
func (e *TenantDAOInitError) Error() string {
	return fmt.Sprintf("admin: failed to initialize tenant DAO: %v", e.Err)
}

// Unwrap returns the underlying cause.
func (e *TenantDAOInitError) Unwrap() error {
	return e.Err
}

// NewTenantAwareAdminService creates a new tenant-aware admin service.
//
// A storageFactory that does not implement storage.TenantAwareFactory
// leaves the service's local tenant DAO nil, and that is a legitimate
// configuration, not a misconfiguration to refuse: the local tenantDAO is
// never authoritative for tenant existence (qrdb, via tenantSvc, is the
// single tenant authority — see the tenantSvc field doc comment); it is
// only an optional linkage row for the CA/EAB/status state qrdb has no
// concept of. Every method on this service already guards s.tenantDAO !=
// nil before touching it, and xkmsd's only production wiring
// (cmd/xkmsd/acme.go, via objstore.NewFactory) constructs the
// plain, non-tenant-aware storage.Factory today, so this is the normal
// production path, not an edge case.
//
// A storageFactory that DOES implement storage.TenantAwareFactory but
// fails to produce the DAO is different: the factory promised tenant-aware
// support and could not deliver it, which is a real, actionable failure.
// Construction is refused with a *TenantDAOInitError wrapping the cause,
// rather than logging and continuing in the degraded mode above.
//
// kmsService is the KMS that holds the tenant CA keys and certificates,
// the one ACME finalization signs with (client.WithKMSService); nil leaves
// a tenant with its own CA without a resolvable issuer.
func NewTenantAwareAdminService(
	certificateAuthority ca.TCGCA,
	storageFactory storage.Factory,
	qrdbService QRDBClient,
	logger *slog.Logger,
	version string,
	kmsService kms.KMSService,
) (*TenantAwareAdminService, error) {
	// Get TenantDAO from the storage factory if it supports tenant-aware operations
	var tenantDAO qrdbsdk.GenericDAO[*entities.Tenant]
	if tenantAwareFactory, ok := storageFactory.(storage.TenantAwareFactory); ok {
		dao, err := tenantAwareFactory.TenantDAO()
		if err != nil {
			return nil, &TenantDAOInitError{Err: err}
		}
		tenantDAO = dao
	}

	return &TenantAwareAdminService{
		AdminService: NewAdminService(certificateAuthority, storageFactory, logger, version),
		qrdbService:  qrdbService,
		tenantDAO:    tenantDAO,
		logger:       logger,
		tenantCAs:    make(map[string]*tenantCAEntry),
		kmsService:   kmsService,
	}, nil
}

// CreateTenant creates a new tenant with default policies. Tenant identity
// and existence are delegated to qrdb's TenantServicer, which must be wired
// via SetTenantService before this is called — there is no local-only path.
//
// Creating a tenant is a platform operation. Every transport gates it with a
// cross-scoped permission (tenants:create:cross on REST, tenants:create on
// gRPC); the service still refuses a caller outside the system tenant
// (qrdbsdk.IdentityIsSystemTenant) with a *PlatformScopeError, so the refusal
// holds when RBAC is disabled.
func (s *TenantAwareAdminService) CreateTenant(ctx context.Context, req CreateTenantRequest) (*TenantInfo, error) {
	if identity := auth.GetIdentity(ctx); !qrdbsdk.IdentityIsSystemTenant(identity) {
		return nil, &PlatformScopeError{Op: "create tenant", CallerTenantID: identity.TenantID}
	}
	if req.ID == "" {
		return nil, wrapInputError("id", "tenant ID is required")
	}
	// A tenant's ID is its SVIDs' trust domain (pkg/spiffe BuildURI); refuse
	// one that can never be, before go-qrdb records the tenant.
	if err := s.refuseNonTrustDomainTenant("id", req.ID); err != nil {
		return nil, err
	}
	if req.Name == "" {
		return nil, wrapInputError("name", "tenant name is required")
	}
	if strings.TrimSpace(req.AdminUsername) == "" {
		return nil, &FirstAdminRequiredError{TenantID: req.ID, Field: "admin_username"}
	}
	if strings.TrimSpace(req.AdminKeyFingerprint) == "" {
		return nil, &FirstAdminRequiredError{TenantID: req.ID, Field: "admin_key_fingerprint"}
	}
	if s.tenantSvc == nil {
		return nil, ErrTenantServiceUnavailable
	}
	if err := s.newEvidenceWaiverChange(req.ID, req.Settings).permit(ctx, false); err != nil {
		return nil, err
	}
	return s.createTenantQRDB(ctx, req)
}

// createTenantQRDB creates the tenant's canonical identity record in qrdb
// (the multi-tenant model xkms inherits) and a subordinate entities.Tenant
// linkage row for the CA/EAB/status state xkms genuinely owns, keyed by the
// same tenant ID. qrdb is authoritative for ID, Name, and existence; a
// tenantDAO save failure is logged but non-fatal, mirroring how CA/EAB
// bookkeeping already degrades elsewhere in this file — the tenant still
// exists in qrdb even if the local linkage row could not be written. It is
// returned when the request asks for the endorse-01 evidence waiver, which
// would otherwise read as active and be stored nowhere.
func (s *TenantAwareAdminService) createTenantQRDB(ctx context.Context, req CreateTenantRequest) (*TenantInfo, error) {
	hold, err := xkms.LockTenantLifecycle(ctx, s.tenantSvc, req.ID)
	if err != nil {
		return nil, fmt.Errorf("admin: %w", err)
	}
	defer hold.Unlock(ctx)
	ctx, cancel := hold.Context(ctx)
	defer cancel()
	if _, err := s.tenantSvc.GetTenant(ctx, req.ID); err == nil {
		return nil, ErrTenantAlreadyExists
	} else if !errors.Is(err, qrdbsdk.ErrTenantMissing) {
		return nil, caerrors.StorageFailureError("admin: failed to check tenant existence: %s", err)
	}

	// A tenant deleted earlier under this ID may have left ACME accounts,
	// orders or bindings behind, and a record that still names the key of
	// its inspection authority: the new tenant is not created until they are
	// gone, so it never inherits them.
	if err := s.removeLeftovers(ctx, req.ID); err != nil {
		return nil, err
	}

	waiver := s.newEvidenceWaiverChange(req.ID, req.Settings)
	if err := waiver.record(ctx, false); err != nil {
		return nil, err
	}

	var opts []qrdbsdk.CreateTenantOption
	if s.firstAdminBinder != nil {
		opts = append(opts, qrdbsdk.WithFirstAdmin(s.firstAdminBinder(req.AdminUsername, req.AdminKeyFingerprint)))
	}
	qt, err := s.tenantSvc.CreateTenant(ctx, req.ID, req.Name, "", opts...)
	if err != nil {
		waiver.notStored(ctx, err)
		if errors.Is(err, qrdbsdk.ErrTenantExists) {
			return nil, ErrTenantAlreadyExists
		}
		return nil, caerrors.StorageFailureError("admin: failed to create tenant: %s", err)
	}

	tenant := newTenantEntity(qt.ID, qt.Name, req.Settings)
	if err := s.saveTenantEntity(ctx, tenant); err != nil {
		if waiver.recorded {
			waiver.notStored(ctx, err)
			return nil, caerrors.StorageFailureError("admin: tenant %s was created without its settings, "+
				"the endorse-01 evidence waiver among them; an update of its settings completes it: %s", req.ID, err)
		}
		s.logger.Warn("failed to save tenant linkage record",
			slog.String("tenant_id", req.ID),
			slog.String("error", err.Error()))
	}

	s.logger.Info("tenant created",
		slog.String("id", req.ID),
		slog.String("name", req.Name))

	return tenantEntityToInfo(tenant), nil
}

// removeLeftovers removes what a tenant deleted earlier under tenantID left:
// its ACME data and its inspection authority and, where its record is left, the
// roles and CA keys that a deletion cut off did not release: the new tenant's
// record replaces the only list of them. Another replica may create a
// tenant under the ID at any moment, with data of its own. So everything left
// is read first and go-qrdb asked after: when it holds no tenant then, what
// was read is no living tenant's, and only that is removed.
func (s *TenantAwareAdminService) removeLeftovers(ctx context.Context, tenantID string) error {
	// Without go-qrdb's tenant service nothing says that the tenant is gone.
	if s.tenantSvc == nil {
		return ErrTenantServiceUnavailable
	}
	removeACME, err := s.leftTenantACME(ctx, tenantID)
	if err != nil {
		return caerrors.StorageFailureError("admin: failed to read ACME data left under tenant ID %s: %s", tenantID, err)
	}
	left, err := s.leftRecord(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("admin: read the record left under tenant ID %s: %w", tenantID, err)
	}
	var roleIDs, caIDs []string
	if left != nil {
		if roleIDs, caIDs, err = s.releaseInventory(ctx, tenantID); err != nil {
			return err
		}
	}
	if live, err := s.tenantLive(ctx, tenantID); err != nil {
		return caerrors.StorageFailureError("admin: failed to check tenant existence: %s", err)
	} else if live {
		return ErrTenantAlreadyExists
	}
	if err := removeACME(ctx); err != nil {
		return caerrors.StorageFailureError("admin: failed to remove ACME data left under tenant ID %s: %s", tenantID, err)
	}
	if left != nil && left.InspectionCA != nil {
		if err := s.removeLeftInspectionCA(ctx, tenantID, left.InspectionCA.ID); err != nil {
			return fmt.Errorf("admin: remove the inspection authority left under tenant ID %s: %w", tenantID, err)
		}
	}
	if left != nil {
		if err := s.releaseTenant(ctx, tenantID, roleIDs, caIDs); errors.Is(err, errTenantLiveAgain) {
			return ErrTenantAlreadyExists
		} else if err != nil {
			return fmt.Errorf("admin: release what is left under tenant ID %s: %w", tenantID, err)
		}
	}
	return s.dropLeftHolds(ctx, tenantID)
}

// dropLeftHolds lifts the holds that deletions of a tenant now gone left in
// the record under its ID. Every hold there afterwards is of a deletion of the
// tenant made next (saveTenantEntity).
func (s *TenantAwareAdminService) dropLeftHolds(ctx context.Context, tenantID string) error {
	if s.tenantDAO == nil {
		return nil
	}
	errNoHolds := errors.New("the record carries no hold")
	_, err := s.updateTenantRecord(ctx, tenantID, nil, func(record *entities.Tenant) error {
		if err := requireOwnRecord(record, tenantID); err != nil {
			return err
		}
		if len(record.InspectionHolds) == 0 {
			return errNoHolds
		}
		record.InspectionHolds = nil
		return nil
	})
	if err == nil || errors.Is(err, errNoHolds) || errors.Is(err, ErrTenantNotFound) || isNotFoundError(err) {
		return nil
	}
	return fmt.Errorf("admin: lift the holds left under tenant ID %s: %w", tenantID, err)
}

// PrepareTenantCreation removes, before the core tenant service creates a
// tenant under tenantID in go-qrdb, what one deleted earlier under the ID left
// here (removeLeftovers). After an error the tenant must not be created. A
// tenant that exists is touched in nothing and refused with an error wrapping
// both ErrTenantAlreadyExists and qrdbsdk.ErrTenantExists; without go-qrdb's
// tenant service the answer is ErrTenantServiceUnavailable.
func (s *TenantAwareAdminService) PrepareTenantCreation(ctx context.Context, tenantID string) error {
	err := s.removeLeftovers(ctx, tenantID)
	if errors.Is(err, ErrTenantAlreadyExists) {
		return fmt.Errorf("%w: %w", err, qrdbsdk.ErrTenantExists)
	}
	return err
}

// newTenantEntity returns the local linkage record of a tenant just created
// in go-qrdb: active, with the given issuance settings.
func newTenantEntity(id, name string, settings *TenantSettingsInfo) *entities.Tenant {
	now := time.Now()
	tenant := &entities.Tenant{
		ID:        id,
		Name:      name,
		Status:    entities.TenantStatusActive,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if settings != nil {
		tenant.Settings = tenantSettingsInfoToEntity(settings)
	}
	return tenant
}

// saveTenantEntity stores the local linkage record of a tenant just created,
// in place of one left under its ID; without a tenant DAO there is nothing to
// store. A record that names an inspection authority is not replaced: it is
// the last name of the authority's key. Neither is another tenant's
// (requireOwnRecord). The holds in the record are of
// deletions of this very tenant, begun since it was made, and stay.
func (s *TenantAwareAdminService) saveTenantEntity(ctx context.Context, tenant *entities.Tenant) error {
	if s.tenantDAO == nil {
		return nil
	}
	_, err := s.updateTenantRecord(ctx, tenant.ID, func() *entities.Tenant { return tenant }, func(record *entities.Tenant) error {
		if err := requireOwnRecord(record, tenant.ID); err != nil {
			return err
		}
		if record.InspectionCA != nil {
			return fmt.Errorf("%w: a record left under tenant ID %s names one; delete the tenant again first", ErrInspectionCAExists, tenant.ID)
		}
		holds := record.InspectionHolds
		*record = *tenant
		record.InspectionHolds = holds
		return nil
	})
	return err
}

// CreateTenantRecord saves the CA record of a tenant the core tenant service
// has just created in go-qrdb: active, with the given issuance settings.
// With CreateTenantRecord, TenantRecord, PrepareTenantRelease and DeleteTenantRecord
// the service is the xkms.TenantRecords the core /api/v1/tenants routes
// compose; PrepareTenantCreation, BeginTenantDeletion and ReleaseDeletedTenant
// make it their xkms.TenantLifecycleRecords.
func (s *TenantAwareAdminService) CreateTenantRecord(ctx context.Context, id, name string, settings *TenantSettingsInfo) error {
	waiver := s.newEvidenceWaiverChange(id, settings)
	if err := waiver.permit(ctx, false); err != nil {
		return err
	}
	// It removes nothing: what an earlier tenant left went before this one
	// was created (PrepareTenantCreation), and what is kept now is its own.
	if err := waiver.record(ctx, false); err != nil {
		return err
	}
	if err := s.saveTenantEntity(ctx, newTenantEntity(id, name, settings)); err != nil {
		waiver.notStored(ctx, err)
		return err
	}
	return nil
}

// TenantRecord returns the CA record kept for tenantID, or nil when there is
// none. A soft-deleted tenant's record is returned with its deleted status;
// the caller decides how a deleted tenant reads.
func (s *TenantAwareAdminService) TenantRecord(ctx context.Context, tenantID string) (*transport.TenantRecord, error) {
	if s.tenantDAO == nil {
		return nil, nil
	}
	local, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	if err != nil {
		if isNotFoundError(err) {
			return nil, nil
		}
		return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to load tenant record: %s", err)
	}
	info := tenantEntityToInfo(local)
	return &transport.TenantRecord{
		Status:                  info.Status,
		RootCA:                  info.RootCA,
		IntermediateCAs:         info.IntermediateCAs,
		DefaultIntermediateCAID: info.DefaultIntermediateCAID,
		Settings:                info.Settings,
		CreatedBy:               info.CreatedBy,
	}, nil
}

// PrepareTenantRelease reads, ahead of tenantID's deletion, the inventory of
// what the CA keeps for the tenant outside its record: its non-system RBAC
// roles and the CAs whose keys the backend holds. It removes nothing. The
// returned release removes them, with the cached CAs and the CA data in KV
// storage, and is called only once the tenant's deletion has committed, so a
// deletion that fails leaves a live tenant its roles and CA keys. Each
// removal is best-effort and logged when it fails, so one stuck key does not
// keep the tenant alive. From this call on the tenant gets no new inspection
// authority until it is deleted: a caller that wants to take a failed deletion
// back uses BeginTenantDeletion. A nil release says that the tenant is not
// there or that this could not be recorded; it must not be deleted then.
func (s *TenantAwareAdminService) PrepareTenantRelease(ctx context.Context, tenantID string) func(context.Context) {
	release, _, err := s.BeginTenantDeletion(ctx, tenantID)
	if err != nil {
		s.logger.Error("tenant not prepared for its deletion",
			slog.String("tenant_id", tenantID),
			slog.String("error", err.Error()))
		return nil
	}
	return func(ctx context.Context) {
		if err := release(ctx); err != nil {
			s.logger.Error("deleted tenant not released",
				slog.String("tenant_id", tenantID),
				slog.String("error", err.Error()))
		}
	}
}

// BeginTenantDeletion is PrepareTenantRelease with the reason for a nil
// release, and with abort, which takes this deletion back: it is called when
// the tenant is known to live on, and lets it get an inspection authority
// again unless another deletion of it is under way. While the outcome of the
// deletion is unknown neither is called. ErrTenantNotFound means that go-qrdb
// holds no such tenant: nothing may be deleted there, since a tenant made
// under the ID later is another one (ReleaseDeletedTenant). An error of release
// says that it stopped because go-qrdb could not say that the tenant is gone:
// the record must stay.
func (s *TenantAwareAdminService) BeginTenantDeletion(ctx context.Context, tenantID string) (release func(context.Context) error, abort func(context.Context), err error) {
	hold, err := s.closeInspection(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	abort = func(ctx context.Context) { s.reopenInspection(ctx, tenantID, hold) }
	if release, err = s.tenantRelease(ctx, tenantID); err != nil {
		// Nothing is deleted without the list of what to release.
		abort(ctx)
		return nil, nil, err
	}
	return release, abort, nil
}

// ReleaseDeletedTenant releases what the CA still keeps for a tenant that
// go-qrdb no longer holds and whose deletion stopped before its release. The
// caller removes the record after it (DeleteTenantRecord). It touches nothing
// when a tenant holds the ID, and answers an error when that, or the record
// that lists the CA keys, cannot be read.
func (s *TenantAwareAdminService) ReleaseDeletedTenant(ctx context.Context, tenantID string) error {
	release, err := s.tenantRelease(ctx, tenantID)
	if err != nil {
		return err
	}
	return release(ctx)
}

// tenantRelease reads the inventory of tenantID and returns the release of it
// that PrepareTenantRelease describes.
func (s *TenantAwareAdminService) tenantRelease(ctx context.Context, tenantID string) (release func(context.Context) error, err error) {
	roleIDs, caIDs, err := s.releaseInventory(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		// A tenant made again under the ID holds what is kept there now,
		// and the deleted tenant's release would purge it.
		err := s.releaseTenant(ctx, tenantID, roleIDs, caIDs)
		if errors.Is(err, errTenantLiveAgain) {
			s.logger.Warn("tenant made again under a deleted tenant's ID: release skipped",
				slog.String("tenant_id", tenantID))
			return nil
		}
		return err
	}, nil
}

// releaseInventory names the roles and the CAs of tenantID that releaseTenant
// removes.
func (s *TenantAwareAdminService) releaseInventory(ctx context.Context, tenantID string) (roleIDs, caIDs []string, err error) {
	// List RBAC roles for the tenant, within the tenant: qrdb resolves a
	// role within the context's tenant.
	if s.qrdbService != nil && s.qrdbService.Roles() != nil {
		tenantCtx := qrdbsdk.ContextWithTenant(ctx, tenantID)
		roles, err := s.qrdbService.Roles().ListRoles(tenantCtx, &db.ListRolesRequest{TenantID: tenantID})
		if err == nil && roles != nil {
			for _, role := range roles.Roles {
				if !role.System {
					roleIDs = append(roleIDs, role.ID)
				}
			}
		}
	}
	// The key of the inspection authority is not among them: it is deleted
	// once, by destroyInspectionCA, which has the backend confirm it while
	// the record still names the key.
	caIDs, err = s.tenantCAKeyInventory(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	caIDs = slices.DeleteFunc(caIDs, func(caID string) bool {
		return strings.HasPrefix(caID, kms.TenantInspectionCAIDPrefix)
	})
	return roleIDs, caIDs, nil
}

// errTenantLiveAgain stops the release of a deleted tenant whose ID a tenant
// holds again.
var errTenantLiveAgain = errors.New("admin: a tenant holds the deleted tenant's ID again")

// requireTenantGone returns errTenantLiveAgain when go-qrdb holds a tenant
// under tenantID after a deletion of it committed. An answer that cannot be
// read is an error too: nothing is removed on doubt, and the release is still
// to be done.
func (s *TenantAwareAdminService) requireTenantGone(ctx context.Context, tenantID string) error {
	// The context ends with the lifecycle lock, too.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("admin: the release of the tenant was cut off: %w", err)
	}
	live, err := s.tenantLive(ctx, tenantID)
	if err != nil {
		return caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to check that the tenant is gone: %s", err)
	}
	if live {
		return errTenantLiveAgain
	}
	return nil
}

// tenantLive reports whether go-qrdb holds a tenant under tenantID, or the
// error that kept it from answering.
func (s *TenantAwareAdminService) tenantLive(ctx context.Context, tenantID string) (bool, error) {
	if s.tenantSvc == nil {
		return false, nil
	}
	_, err := s.tenantSvc.GetTenant(ctx, tenantID)
	if errors.Is(err, qrdbsdk.ErrTenantMissing) || qrdbsdk.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// releaseTenant removes the roles and CA keys of the inventory
// PrepareTenantRelease read, then the cached CAs and the CA data in KV
// storage, of a tenant whose deletion has committed. The caller holds the
// lifecycle lock of the ID, so no tenant is made under it meanwhile; go-qrdb is
// still asked before each step (requireTenantGone), whose error ends the release.
func (s *TenantAwareAdminService) releaseTenant(ctx context.Context, tenantID string, roleIDs, caIDs []string) error {
	if err := s.requireTenantGone(ctx, tenantID); err != nil {
		return err
	}
	if len(roleIDs) > 0 && s.qrdbService != nil && s.qrdbService.Roles() != nil {
		tenantCtx := qrdbsdk.ContextWithTenant(ctx, tenantID)
		for _, id := range roleIDs {
			if err := s.qrdbService.Roles().DeleteRole(tenantCtx, id); err != nil {
				s.logger.Warn("failed to delete tenant RBAC role",
					slog.String("tenant_id", tenantID),
					slog.String("role_id", id),
					slog.String("error", err.Error()))
			}
		}
	}

	// A tenant made again under the same ID must not inherit the deleted
	// tenant's ACME accounts or its external account binding records.
	// Each removal first checks the ID was not taken again meanwhile.
	if err := s.releaseTenantACME(ctx, tenantID); err != nil {
		return err
	}

	// Remove the tenant's CA keys from the backend, then the cache.
	if err := s.requireTenantGone(ctx, tenantID); err != nil {
		return err
	}
	s.releaseTenantCAKeys(ctx, tenantID, caIDs)
	s.mu.Lock()
	delete(s.tenantCAs, tenantID)
	s.mu.Unlock()

	// Clean up tenant CA data from KV storage
	if s.qrdbService != nil && s.qrdbService.KV() != nil {
		if err := s.requireTenantGone(ctx, tenantID); err != nil {
			return err
		}
		// Delete CA metadata stored in KV
		caPrefix := fmt.Sprintf("tenants/%s/cas/", tenantID)
		keys, err := s.qrdbService.KV().List(ctx, caPrefix)
		if err == nil {
			for _, key := range keys {
				if err := s.qrdbService.KV().Delete(ctx, key); err != nil {
					s.logger.Warn("failed to delete tenant CA data",
						slog.String("key", key),
						slog.String("error", err.Error()))
				}
			}
		}

		// Delete default CA setting
		defaultCAKey := fmt.Sprintf("tenants/%s/default_intermediate_ca", tenantID)
		if err := s.qrdbService.KV().Delete(ctx, defaultCAKey); err != nil {
			s.logger.Warn("failed to delete tenant default CA setting",
				slog.String("tenant_id", tenantID),
				slog.String("key", defaultCAKey),
				slog.String("error", err.Error()))
		}
	}
	return nil
}

// releaseTenantACME removes the ACME accounts, their orders and the external
// account binding records of a tenant whose deletion has committed. A
// failure is logged; whatever is left is removed by removeLeftovers before
// a tenant is created again under the ID. It too reads first and removes only
// when go-qrdb holds no tenant after that (requireTenantGone, whose error it
// returns).
func (s *TenantAwareAdminService) releaseTenantACME(ctx context.Context, tenantID string) error {
	remove, err := s.leftTenantACME(ctx, tenantID)
	if err := s.requireTenantGone(ctx, tenantID); err != nil {
		return err
	}
	if err := errors.Join(err, remove(ctx)); err != nil {
		s.logger.Error("failed to remove a deleted tenant's ACME data",
			slog.String("tenant_id", tenantID),
			slog.String("error", err.Error()))
	}
	return nil
}

// leftTenantACME reads the ACME accounts, their orders and the external
// account binding records held under a tenant ID: those in the tenant's own
// store, and the accounts of the shared store bound to the tenant by ID. A
// tenant ID is reusable, so a tenant made again under the ID would inherit
// them. The returned remove, which is never nil, deletes what was read, and
// nothing written since: between the two the caller makes sure that no tenant
// holds the ID. Both return every failure joined.
func (s *TenantAwareAdminService) leftTenantACME(ctx context.Context, tenantID string) (remove func(context.Context) error, err error) {
	var removals []func(context.Context) error
	remove = func(ctx context.Context) error {
		var errs []error
		for _, r := range removals {
			errs = append(errs, r(ctx))
		}
		return errors.Join(errs...)
	}
	if s.AdminService == nil || s.storageFactory == nil {
		return remove, nil
	}
	var errs []error
	accounts := func(f storage.Factory, match func(*entities.ACMEAccount) bool) {
		found, err := accountsWithOrders(ctx, f, match)
		removals, errs = append(removals, found...), append(errs, err)
	}
	accounts(s.storageFactory, func(a *entities.ACMEAccount) bool {
		return a != nil && a.TenantID == tenantID
	})
	tenantAware, ok := s.storageFactory.(storage.TenantAwareFactory)
	if !ok {
		return remove, errors.Join(errs...)
	}
	scoped, err := tenantAware.ForTenant(tenantID)
	if err != nil {
		return remove, errors.Join(append(errs, fmt.Errorf("tenant store: %w", err))...)
	}
	accounts(scoped, func(a *entities.ACMEAccount) bool { return a != nil })
	bindings, err := scoped.ExternalAccountBindingDAO()
	if err != nil {
		return remove, errors.Join(append(errs, fmt.Errorf("external account bindings: %w", err))...)
	}
	found, err := listMatching(ctx, bindings, func(b *entities.ExternalAccountBinding) bool { return b != nil })
	if err != nil {
		errs = append(errs, fmt.Errorf("external account bindings: %w", err))
	}
	removals = append(removals, func(ctx context.Context) error {
		if err := deleteRead(ctx, bindings, found); err != nil {
			return fmt.Errorf("external account bindings: %w", err)
		}
		return nil
	})
	return remove, errors.Join(errs...)
}

// accountsWithOrders reads the accounts of f that match selects and returns
// the removal of each, after its orders: an order outliving its account could
// still be finalized by an account registered again under the same key.
func accountsWithOrders(ctx context.Context, f storage.Factory, match func(*entities.ACMEAccount) bool) ([]func(context.Context) error, error) {
	accounts, err := f.AccountDAO()
	if err != nil {
		return nil, fmt.Errorf("accounts: %w", err)
	}
	found, err := listMatching(ctx, accounts, match)
	if err != nil {
		return nil, fmt.Errorf("accounts: %w", err)
	}
	var errs []error
	removals := make([]func(context.Context) error, 0, len(found))
	for _, a := range found {
		// An account whose orders are not all removed is kept, so the next
		// removal finds them again through it.
		orders, err := f.OrderDAO(a.ID)
		var placed []*entities.ACMEOrder
		if err == nil {
			placed, err = listMatching(ctx, orders, func(o *entities.ACMEOrder) bool { return o != nil })
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("orders of account %d: %w", a.ID, err))
			continue
		}
		removals = append(removals, func(ctx context.Context) error {
			if err := deleteRead(ctx, orders, placed); err != nil {
				return fmt.Errorf("orders of account %d: %w", a.ID, err)
			}
			if err := deleteRead(ctx, accounts, []*entities.ACMEAccount{a}); err != nil {
				return fmt.Errorf("accounts: %w", err)
			}
			return nil
		})
	}
	return removals, errors.Join(errs...)
}

// listMatching returns the entities of d that match selects.
func listMatching[T qrdbsdk.Entity](ctx context.Context, d qrdbsdk.GenericDAO[T], match func(T) bool) ([]T, error) {
	var found []T
	err := d.ForEachPage(ctx, qrdbsdk.PageQuery{PageSize: 1000}, func(page qrdbsdk.PageResult[T]) error {
		for _, e := range page.Entities {
			if match(e) {
				found = append(found, e)
			}
		}
		return nil
	})
	return found, err
}

// errLeftoverChanged is returned when an entity to remove is no longer the one
// that was read.
var errLeftoverChanged = errors.New("admin: an entity changed after it was read")

// deleteRead deletes from d the entities read from it, each only while the
// store still holds it as it was read. One that is gone is deleted; it goes on
// past a failed delete and returns the failures joined.
func deleteRead[T qrdbsdk.Entity](ctx context.Context, d qrdbsdk.GenericDAO[T], read []T) error {
	var errs []error
	for _, e := range read {
		matched, err := d.DeleteIfMatch(ctx, e)
		if err == nil && !matched {
			if _, err = d.Get(ctx, e.EntityID()); err == nil {
				err = fmt.Errorf("%w: %d", errLeftoverChanged, e.EntityID())
			}
		}
		if err != nil && !isNotFoundError(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// DeleteTenantRecord removes the CA record of a tenant already deleted from
// go-qrdb. A tenant without a record has nothing to remove. The record a
// tenant made again under the ID has saved is its own and is kept: the
// record is read first and then go-qrdb is asked whether a tenant holds the
// ID (a record is saved only after its tenant is made), and the delete is
// conditional on the record read, so a record saved in between is kept too.
// A record that names an inspection authority is removed only once the
// authority's key is confirmed deleted; until then the record stays, the
// error is returned, and a repeated call finishes the work. For a tenant that
// still exists it does nothing; whether one does must be readable.
func (s *TenantAwareAdminService) DeleteTenantRecord(ctx context.Context, tenantID string) error {
	if s.tenantDAO == nil {
		return nil
	}
	for range tenantRecordUpdateAttempts {
		tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
		if err != nil {
			if isNotFoundError(err) {
				return nil
			}
			return caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to load tenant record for deletion: %s", err)
		}
		if tenant == nil {
			return nil
		}
		live, err := s.tenantLive(ctx, tenantID)
		if err != nil {
			return caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to check that the tenant is gone: %s", err)
		}
		if live {
			return nil
		}
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		if tenant.InspectionCA != nil {
			if err := s.removeLeftInspectionCA(ctx, tenantID, tenant.InspectionCA.ID); err != nil {
				return err
			}
			// The record changed: read it again.
			continue
		}
		matched, err := s.tenantDAO.DeleteIfMatch(ctx, tenant)
		if err != nil {
			return caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to delete tenant record: %s", err)
		}
		if matched {
			return nil
		}
	}
	return fmt.Errorf("%w: tenant %s", errTenantRecordContended, tenantID)
}

// GetTenant retrieves a tenant by ID, delegating existence to qrdb and
// enriching the result with the local CA/EAB/status linkage row.
func (s *TenantAwareAdminService) GetTenant(ctx context.Context, tenantID string) (*TenantInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "get tenant", tenantID); err != nil {
		return nil, err
	}
	if s.tenantSvc == nil {
		return nil, ErrTenantServiceUnavailable
	}
	return s.getTenantQRDB(ctx, tenantID)
}

// getTenantQRDB resolves existence, ID, name, and timestamps from qrdb, then
// overlays the local linkage row's CA/EAB/settings/status fields when one
// exists. A missing linkage row is not an error: it means no CA/EAB
// operations have happened yet for an otherwise-real qrdb tenant.
func (s *TenantAwareAdminService) getTenantQRDB(ctx context.Context, tenantID string) (*TenantInfo, error) {
	qt, err := s.tenantSvc.GetTenant(ctx, tenantID)
	if err != nil {
		if errors.Is(err, qrdbsdk.ErrTenantMissing) {
			return nil, ErrTenantNotFound
		}
		return nil, caerrors.StorageFailureError("admin: failed to get tenant: %s", err)
	}

	info := &TenantInfo{
		ID:        qt.ID,
		Name:      qt.Name,
		Status:    entities.TenantStatusActive,
		CreatedAt: qt.CreatedAt,
		UpdatedAt: qt.UpdatedAt,
	}
	if s.tenantDAO != nil {
		if local, lerr := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID)); lerr == nil {
			// A tenant soft-deleted only in the local linkage row (the
			// ACME-operational status qrdb has no concept of) is not
			// returned, even though its identity still exists in qrdb.
			if local.Status == entities.TenantStatusDeleted {
				return nil, ErrTenantNotFound
			}
			info = tenantEntityToInfo(local)
			info.ID = qt.ID
			info.Name = qt.Name
			info.CreatedAt = qt.CreatedAt
			info.UpdatedAt = qt.UpdatedAt
		}
	}
	setTenantStatus(info, qt.Status)
	return info, nil
}

// setTenantStatus reports go-qrdb's tenant status on info. The status is
// qrdb's: UpdateTenantStatus moves it there, never on the linkage row, whose
// status only marks a local soft delete.
func setTenantStatus(info *TenantInfo, status qrdbsdk.TenantStatus) {
	if status != "" {
		info.Status = string(status)
	}
}

// UpdateTenant updates tenant configuration, applying the name patch to qrdb
// (the canonical identity record) and Settings to the local linkage row.
// qrdb must be wired via SetTenantService — there is no local-only path.
func (s *TenantAwareAdminService) UpdateTenant(ctx context.Context, tenantID string, req UpdateTenantRequest) (*TenantInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "update tenant", tenantID); err != nil {
		return nil, err
	}
	if s.tenantSvc == nil {
		return nil, ErrTenantServiceUnavailable
	}
	return s.updateTenantQRDB(ctx, tenantID, req)
}

// updateTenantQRDB applies the name patch through qrdb (the canonical
// identity record) and persists Settings on the local linkage row. A request
// that names the endorse-01 evidence waiver is permitted and recorded before
// the first write, and leaves the tenant its name when it is not stored.
func (s *TenantAwareAdminService) updateTenantQRDB(ctx context.Context, tenantID string, req UpdateTenantRequest) (*TenantInfo, error) {
	waiver := s.newEvidenceWaiverChange(tenantID, req.Settings)
	if waiver.want == nil {
		return s.applyTenantUpdate(ctx, tenantID, req, waiver)
	}
	if err := waiver.permitStored(ctx); err != nil {
		return nil, err
	}
	previous, err := s.tenantSvc.GetTenant(ctx, tenantID)
	if err != nil {
		if errors.Is(err, qrdbsdk.ErrTenantMissing) {
			return nil, ErrTenantNotFound
		}
		return nil, caerrors.StorageFailureError("admin: failed to get tenant: %s", err)
	}
	if err := waiver.record(ctx, waiver.old); err != nil {
		return nil, err
	}
	return s.applyWaiverUpdate(ctx, tenantID, req, previous, waiver)
}

// tenantUpdateUndoTimeout bounds undoTenantUpdate, which outlives its caller's
// request.
const tenantUpdateUndoTimeout = 10 * time.Second

// errTenantUpdateSuperseded reports that a tenant's record is no longer as an
// update wrote it, so the update is not undone over the later one.
var errTenantUpdateSuperseded = errors.New("admin: the tenant was changed by another request since")

// applyWaiverUpdate makes the writes of an update that names the evidence
// waiver, whose change is permitted and recorded. The settings go first: their
// store compares, so they can be undone without touching a later change. The
// rename has no such compare and goes last, so no name is ever put back.
func (s *TenantAwareAdminService) applyWaiverUpdate(ctx context.Context, tenantID string, req UpdateTenantRequest, previous *qrdbsdk.ServiceTenantInfo, waiver *evidenceWaiverChange) (*TenantInfo, error) {
	target := *previous
	if req.Name != "" {
		target.Name = req.Name
	}
	local, before, err := s.storeTenantUpdate(ctx, &target, req, waiver)
	if err != nil {
		waiver.notStored(ctx, err)
		return nil, err
	}
	renamed, err := s.renameTenant(ctx, tenantID, req.Name)
	if err != nil {
		if undoErr := s.undoTenantUpdate(ctx, tenantID, local, before); undoErr != nil {
			return nil, fmt.Errorf("%w; the settings of the update were stored and stay: %w", err, undoErr)
		}
		waiver.notStored(ctx, err)
		return nil, err
	}
	return s.updatedTenantInfo(tenantID, renamed, local), nil
}

// undoTenantUpdate puts back the settings before in a tenant's record that is
// still as an update wrote it, stored, also when the caller hung up meanwhile.
// The record's name follows the tenant service, which may have made a rename
// it reported as failed, or another one since.
func (s *TenantAwareAdminService) undoTenantUpdate(ctx context.Context, tenantID string, stored *entities.Tenant, before *entities.TenantSettings) error {
	if stored == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tenantUpdateUndoTimeout)
	defer cancel()
	current, nameErr := s.tenantSvc.GetTenant(ctx, tenantID)
	_, err := s.updateTenantRecord(ctx, tenantID, nil, func(local *entities.Tenant) error {
		if !sameTenantUpdate(local, stored) {
			return errTenantUpdateSuperseded
		}
		local.Settings = before
		if nameErr == nil {
			local.Name = current.Name
		}
		local.UpdatedAt = time.Now()
		return nil
	})
	return err
}

// sameTenantUpdate reports whether local, read from the store, still carries
// the settings and the time of the update that wrote stored. The time is
// compared to the precision every codec keeps.
func sameTenantUpdate(local, stored *entities.Tenant) bool {
	if local.UpdatedAt.Sub(stored.UpdatedAt).Abs() >= time.Millisecond {
		return false
	}
	now, nowErr := json.Marshal(local.Settings)
	then, thenErr := json.Marshal(stored.Settings)
	return nowErr == nil && thenErr == nil && bytes.Equal(now, then)
}

// applyTenantUpdate makes the writes of an update whose waiver change, if it
// has one, is permitted and recorded.
func (s *TenantAwareAdminService) applyTenantUpdate(ctx context.Context, tenantID string, req UpdateTenantRequest, waiver *evidenceWaiverChange) (*TenantInfo, error) {
	qt, err := s.renameTenant(ctx, tenantID, req.Name)
	if err != nil {
		return nil, err
	}
	local, _, err := s.storeTenantUpdate(ctx, qt, req, waiver)
	if err != nil {
		return nil, err
	}
	return s.updatedTenantInfo(tenantID, qt, local), nil
}

// renameTenant gives a tenant its new name; an empty one keeps the name.
func (s *TenantAwareAdminService) renameTenant(ctx context.Context, tenantID, name string) (*qrdbsdk.ServiceTenantInfo, error) {
	qt, err := s.tenantSvc.UpdateTenant(ctx, tenantID, qrdbsdk.TenantPatch{Name: name})
	if errors.Is(err, qrdbsdk.ErrTenantMissing) {
		return nil, ErrTenantNotFound
	}
	if err != nil {
		return nil, caerrors.StorageFailureError("admin: failed to update tenant: %s", err)
	}
	return qt, nil
}

// storeTenantUpdate writes qt's name and the requested settings to the
// tenant's record. It returns the record as written, nil on a service that
// keeps none, and the settings it held before.
func (s *TenantAwareAdminService) storeTenantUpdate(ctx context.Context, qt *qrdbsdk.ServiceTenantInfo, req UpdateTenantRequest, waiver *evidenceWaiverChange) (*entities.Tenant, *entities.TenantSettings, error) {
	if s.tenantDAO == nil {
		return nil, nil, nil
	}
	var before *entities.TenantSettings
	// The record is changed only as stored now, so a CA another replica
	// linked meanwhile is kept.
	local, err := s.updateTenantRecord(ctx, qt.ID, func() *entities.Tenant {
		return &entities.Tenant{ID: qt.ID, Status: entities.TenantStatusActive, CreatedAt: qt.CreatedAt}
	}, func(local *entities.Tenant) error {
		if local.Status == entities.TenantStatusDeleted {
			return ErrTenantDeleted
		}
		if err := waiver.unchanged(local.Settings); err != nil {
			return err
		}
		before = local.Settings
		local.Name = qt.Name
		if req.Settings != nil {
			local.Settings = mergeTenantSettings(local.Settings, req.Settings)
		}
		local.UpdatedAt = time.Now()
		return nil
	})
	switch {
	case errors.Is(err, errEvidenceWaiverContended):
		return nil, nil, errEvidenceWaiverContended
	case errors.Is(err, ErrTenantDeleted):
		return nil, nil, ErrTenantDeleted
	case err != nil:
		return nil, nil, caerrors.StorageFailureError("admin: failed to update tenant linkage record: %s", err)
	}
	return local, before, nil
}

// updatedTenantInfo describes a tenant after an update; local is its record,
// nil when the service keeps none.
func (s *TenantAwareAdminService) updatedTenantInfo(tenantID string, qt *qrdbsdk.ServiceTenantInfo, local *entities.Tenant) *TenantInfo {
	info := &TenantInfo{ID: qt.ID, Name: qt.Name, Status: entities.TenantStatusActive}
	if local != nil {
		info = tenantEntityToInfo(local)
	}
	info.CreatedAt = qt.CreatedAt
	info.UpdatedAt = qt.UpdatedAt
	setTenantStatus(info, qt.Status)
	s.logger.Info("tenant updated", slog.String("id", tenantID))
	return info
}

// UpdateTenantStatus moves a tenant to status through go-qrdb, which owns the
// tenant status (SPEC row tenant-status): active, suspended or disabled.
// A foreign tenant answers as missing (*TenantBindingError), as for every
// tenant op. Changing a status is a platform operation, refused for a caller
// outside the system tenant, its own tenant included, with a *PlatformScopeError (ErrForbidden), so a suspended
// tenant cannot reactivate itself. A status go-qrdb does not know is refused
// with *InvalidTenantStatusError (ErrTenantStatusInvalid) before any read; a
// move go-qrdb's transition table does not allow from the tenant's current
// status with *TenantStatusTransitionError (ErrTenantStatusTransition).
func (s *TenantAwareAdminService) UpdateTenantStatus(ctx context.Context, tenantID string, status string) error {
	if tenantID == "" {
		return wrapInputError("tenant_id", "tenant ID is required")
	}
	// A foreign tenant answers as missing, like every other tenant op.
	if err := admitTenant(ctx, "update tenant status", tenantID); err != nil {
		return err
	}
	// Moving a tenant's status is a platform operation: a tenant-scoped
	// caller must not suspend, disable or (above all) reactivate itself.
	if identity := auth.GetIdentity(ctx); !qrdbsdk.IdentityIsSystemTenant(identity) {
		return &PlatformScopeError{Op: "update tenant status", CallerTenantID: identity.TenantID}
	}
	want := qrdbsdk.TenantStatus(status)
	if !want.Valid() {
		return &InvalidTenantStatusError{Value: status}
	}
	if s.tenantSvc == nil {
		return ErrTenantServiceUnavailable
	}

	current, err := s.tenantSvc.GetTenant(ctx, tenantID)
	if err != nil {
		if errors.Is(err, qrdbsdk.ErrTenantMissing) {
			return ErrTenantNotFound
		}
		return caerrors.StorageFailureError("admin: failed to get tenant: %s", err)
	}
	if !current.Status.CanTransitionTo(want) {
		return &TenantStatusTransitionError{TenantID: tenantID, From: string(current.Status), To: status}
	}
	if _, err := s.tenantSvc.UpdateTenant(ctx, tenantID, qrdbsdk.TenantPatch{Status: &want}); err != nil {
		if errors.Is(err, qrdbsdk.ErrTenantMissing) {
			return ErrTenantNotFound
		}
		return caerrors.StorageFailureError("admin: failed to update tenant status: %s", err)
	}

	s.logger.Info("tenant status updated",
		slog.String("id", tenantID), slog.String("from", string(current.Status)), slog.String("to", status))
	return nil
}

// DeleteTenant deletes a tenant and all associated resources, delegating
// existence and canonical deletion to qrdb.
func (s *TenantAwareAdminService) DeleteTenant(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "delete tenant", tenantID); err != nil {
		return err
	}
	if s.tenantSvc == nil {
		return ErrTenantServiceUnavailable
	}

	// No tenant is made or deleted under the ID, on any replica, until this
	// deletion has released what the tenant held.
	hold, err := xkms.LockTenantLifecycle(ctx, s.tenantSvc, tenantID)
	if err != nil {
		return fmt.Errorf("admin: %w", err)
	}
	defer hold.Unlock(ctx)
	caller := ctx
	ctx, cancel := hold.Context(caller)
	defer cancel()

	tenant, err := s.tenantSvc.GetTenant(ctx, tenantID)
	if err != nil {
		if errors.Is(err, qrdbsdk.ErrTenantMissing) {
			return s.finishTenantDeletion(ctx, tenantID)
		}
		return caerrors.StorageFailureError("admin: failed to check tenant existence: %s", err)
	}

	// Read what the tenant holds first, while its record exists; release it
	// only once go-qrdb has committed the deletion, so a failed delete
	// leaves a live tenant its CA keys.
	release, abort, err := s.BeginTenantDeletion(ctx, tenantID)
	if errors.Is(err, ErrTenantNotFound) {
		return s.finishTenantDeletion(ctx, tenantID)
	}
	if err != nil {
		return err
	}
	// go-qrdb deletes by ID alone. What it holds under the ID now must be the
	// tenant that was prepared: another deletion may have been faster, and a
	// tenant made again since is not the one asked for.
	current, err := s.tenantSvc.GetTenant(ctx, tenantID)
	switch {
	case errors.Is(err, qrdbsdk.ErrTenantMissing) || qrdbsdk.IsNotFound(err):
		return s.finishTenantDeletion(ctx, tenantID)
	case err != nil:
		abort(ctx)
		return caerrors.StorageFailureError("admin: failed to check the tenant before its deletion; nothing is deleted: %s", err)
	case !current.CreatedAt.Equal(tenant.CreatedAt):
		abort(ctx)
		return fmt.Errorf("%w: %s", ErrTenantReplaced, tenantID)
	}
	if err := hold.Confirm(ctx); err != nil {
		abort(ctx)
		return fmt.Errorf("admin: nothing is deleted: %w", err)
	}

	// Canonical deletion: hard delete of the tenant's identity record in qrdb.
	deleteErr := s.tenantSvc.DeleteTenant(ctx, tenantID)
	interrupted := ctx.Err() != nil
	// What follows a deletion is carried through for a caller that has gone,
	// but not past the lock.
	ctx, cancelRelease := hold.Context(context.WithoutCancel(caller))
	defer cancelRelease()
	if deleteErr != nil {
		switch tenantDeletionOutcome(ctx, s.tenantSvc, tenant, deleteErr, interrupted) {
		case tenantDeletionFailed:
			abort(ctx)
			if errors.Is(deleteErr, qrdbsdk.ErrTenantMissing) {
				return ErrTenantNotFound
			}
			return caerrors.StorageFailureError("admin: failed to delete tenant: %s", deleteErr)
		case tenantDeletionUnknown:
			// The record keeps the inventory and the hold for the
			// deletion that is asked for again.
			return caerrors.Wrap(caerrors.StorageFailure, deleteErr, "admin: whether the tenant was deleted is not known; delete it again: %s", deleteErr)
		}
	}
	// A deletion that committed is released even when go-qrdb reported an
	// error from cleanup after the commit (its login keys, say): a tenant
	// made again under the ID inherits nothing.
	recordErr := hold.Confirm(ctx)
	if recordErr == nil {
		recordErr = release(ctx)
	}

	// Remove the local linkage row, unless the release was skipped: it is the
	// inventory of what is left. The tenant is already gone from qrdb,
	// but its record may be the last name of an inspection authority's key:
	// the caller is told, and a repeated call finishes (finishTenantDeletion).
	if recordErr == nil {
		recordErr = s.DeleteTenantRecord(ctx, tenantID)
	}
	if recordErr != nil {
		s.logger.Warn("failed to delete tenant linkage record",
			slog.String("tenant_id", tenantID), slog.String("error", recordErr.Error()))
		recordErr = fmt.Errorf("admin: tenant deleted, but its record is left; delete it again: %w", recordErr)
	}

	if deleteErr != nil {
		return errors.Join(caerrors.StorageFailureError("admin: tenant deleted, but its cleanup failed: %s", deleteErr), recordErr)
	}
	if recordErr != nil {
		return recordErr
	}
	s.logger.Info("tenant deleted", slog.String("id", tenantID))

	return nil
}

// finishTenantDeletion removes the record an earlier deletion of tenantID,
// which go-qrdb no longer holds, had to leave. ErrTenantNotFound means there
// is none.
func (s *TenantAwareAdminService) finishTenantDeletion(ctx context.Context, tenantID string) error {
	record, err := s.TenantRecord(ctx, tenantID)
	if err != nil {
		return err
	}
	if record == nil {
		return ErrTenantNotFound
	}
	// The deletion may have stopped before it released what the record
	// names.
	if err := s.ReleaseDeletedTenant(ctx, tenantID); err != nil {
		return err
	}
	return s.DeleteTenantRecord(ctx, tenantID)
}

// ErrTenantReplaced is returned when the tenant asked to be deleted was
// deleted by another call meanwhile and a new one made under its ID, which is
// left alone.
var ErrTenantReplaced = errors.New("admin: the tenant was deleted and another one made under its ID meanwhile; nothing is deleted")

// tenantDeletion is what is known of a deletion go-qrdb answered with an
// error.
type tenantDeletion int

const (
	// tenantDeletionUnknown: the tenant cannot be read, or it is there while
	// the deletion may still take effect.
	tenantDeletionUnknown tenantDeletion = iota
	// tenantDeletionFailed: the tenant is there and stays.
	tenantDeletionFailed
	// tenantDeletionCommitted: the tenant is gone, and the error came from
	// cleanup after that.
	tenantDeletionCommitted
)

// tenantDeletionOutcome reads what became of the deletion of tenant that
// answered deleteErr; interrupted says that its context had ended. Another
// tenant under the ID means that this one is gone. The core deletion path (XKMSService.DeleteTenant) draws the same lines.
func tenantDeletionOutcome(ctx context.Context, svc qrdbsdk.ServiceTenantServicer, tenant *qrdbsdk.ServiceTenantInfo, deleteErr error, interrupted bool) tenantDeletion {
	current, err := svc.GetTenant(ctx, tenant.ID)
	var teardown *qrdbsdk.TenantTeardownError
	switch {
	case errors.Is(err, qrdbsdk.ErrTenantMissing) || qrdbsdk.IsNotFound(err):
		return tenantDeletionCommitted
	case err == nil && !current.CreatedAt.Equal(tenant.CreatedAt):
		return tenantDeletionCommitted
	case err != nil, interrupted, errors.As(deleteErr, &teardown),
		errors.Is(deleteErr, context.Canceled), errors.Is(deleteErr, context.DeadlineExceeded):
		return tenantDeletionUnknown
	}
	return tenantDeletionFailed
}

// ListTenants lists, with pagination, the tenants the caller may see: every
// tenant for a cross-tenant caller, only its own tenant for a tenant-scoped
// one. The pagination total counts only what the caller may see.
//
// req.Status filters on go-qrdb's tenant status (active, suspended,
// disabled): empty lists every status, and a tenant with no status matches
// no filter. A status go-qrdb does not know is refused with
// *InvalidTenantStatusError before any tenant is read.
func (s *TenantAwareAdminService) ListTenants(ctx context.Context, req ListTenantsRequest) ([]*TenantInfo, *Pagination, error) {
	if req.Status != "" && !qrdbsdk.TenantStatus(req.Status).Valid() {
		return nil, nil, &InvalidTenantStatusError{Value: req.Status}
	}
	// Set defaults
	if req.Page < 1 {
		req.Page = 1
	}
	if req.PerPage < 1 {
		req.PerPage = 20
	}
	if req.PerPage > 100 {
		req.PerPage = 100
	}

	if s.tenantSvc == nil {
		return nil, nil, ErrTenantServiceUnavailable
	}
	return s.listTenantsQRDB(ctx, req)
}

// listTenantsQRDB lists tenants from qrdb's TenantServicer (the canonical
// set) and overlays each with its local linkage row when one exists. A
// tenant soft-deleted only in the local row (legacy state) is excluded, since
// qrdb has no soft-delete concept and its presence there means the tenant is
// live.
func (s *TenantAwareAdminService) listTenantsQRDB(ctx context.Context, req ListTenantsRequest) ([]*TenantInfo, *Pagination, error) {
	all, err := s.tenantSvc.ListTenants(ctx)
	if err != nil {
		return nil, nil, caerrors.StorageFailureError("admin: failed to list tenants: %s", err)
	}

	caller, confined := callerTenant(ctx)
	infos := make([]*TenantInfo, 0, len(all))
	for i := range all {
		qt := all[i]
		if confined && qt.ID != caller {
			continue
		}
		if req.Status != "" && qt.Status != qrdbsdk.TenantStatus(req.Status) {
			continue
		}
		info := &TenantInfo{
			ID:        qt.ID,
			Name:      qt.Name,
			Status:    entities.TenantStatusActive,
			CreatedAt: qt.CreatedAt,
			UpdatedAt: qt.UpdatedAt,
		}
		if s.tenantDAO != nil {
			if local, lerr := s.tenantDAO.Get(ctx, entities.StringToEntityID(qt.ID)); lerr == nil &&
				local.Status != entities.TenantStatusDeleted {
				info = tenantEntityToInfo(local)
				info.ID = qt.ID
				info.Name = qt.Name
				info.CreatedAt = qt.CreatedAt
				info.UpdatedAt = qt.UpdatedAt
			}
		}
		setTenantStatus(info, qt.Status)
		infos = append(infos, info)
	}

	sort.Slice(infos, func(i, j int) bool {
		return infos[i].CreatedAt.After(infos[j].CreatedAt)
	})

	total := len(infos)
	start, end := pageBounds(req.Page, req.PerPage, total)
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}

	return infos[start:end], &Pagination{
		Page:    req.Page,
		PerPage: req.PerPage,
		Total:   total,
	}, nil
}

// identityProvider is implemented by certificate authorities that can report
// the identity they issue from. It is declared here rather than added to
// ca.TrustedCA so that existing implementations and mocks stay
// source-compatible; the tenant service type-asserts to it.
type identityProvider interface {
	IssuingIdentity() ca.Identity
}

// caProfile returns the certificate profile every tenant CA — root and
// intermediate alike — is issued with.
//
// Resolving it from the platform CA's registry rather than constructing one
// here is what makes a change to the CA profile reach tenant CAs: an operator
// who registers a stricter "ca" profile changes the platform root, every
// platform intermediate and every tenant CA in one edit. Falling back to the
// built-in profile keeps tenant CA creation working when no platform CA is
// configured, which is the case in the admin service's standalone mode.
func (s *TenantAwareAdminService) caProfile() ca.ProfileProvider {
	if s.AdminService != nil && s.ca != nil {
		if registry, ok := s.ca.(interface {
			Profiles() ca.ProfileRegistry
		}); ok {
			if profile, err := registry.Profiles().Get(ca.ProfileNameCA); err == nil {
				return profile
			}
		}
	}
	return ca.NewCAProfile()
}

// intermediateCAProfile returns the profile a tenant intermediate CA of the
// given purpose is issued with: a tpm-endorsement CA takes the EK-only
// endorsement CA profile (tcg-kp-EKCertificate extended key usage), so
// Issuer.Sign refuses every non-EK certificate under it; any other purpose
// takes the CA profile.
func (s *TenantAwareAdminService) intermediateCAProfile(purpose string) ca.ProfileProvider {
	if purpose == entities.CAPurposeTPMEndorsement {
		return ca.NewTPMEndorsementCAProfile()
	}
	return s.caProfile()
}

// parentIdentity returns the issuing identity whose revocation and Authority
// Information Access endpoints belong on a tenant intermediate.
//
// An intermediate signed by the platform CA inherits the platform CA's
// endpoints, because the platform CA is the authority that will publish its
// revocation status. An intermediate signed by a tenant's own root has no such
// authority behind it and therefore carries no endpoints.
func (s *TenantAwareAdminService) parentIdentity(parentType string) *ca.Identity {
	if parentType == "tenant" {
		return nil
	}
	if s.AdminService == nil || s.ca == nil {
		return nil
	}
	provider, ok := s.ca.(identityProvider)
	if !ok {
		return nil
	}
	identity := provider.IssuingIdentity()
	return &identity
}

// CreateTenantRootCA creates a root CA for a tenant.
// caInventoryRecord returns the tenant record a new tenant CA is linked in.
// It is read before any key is generated: a CA whose key exists but whose
// record cannot be written is not found after a restart, and its key
// blocks the next creation. With no record store no tenant CA is made. A
// tenant go-qrdb holds whose ACME record was never written (one created
// before the ACME rows were) gets its record here; a read error other than
// absence is returned.
func (s *TenantAwareAdminService) caInventoryRecord(ctx context.Context, tenantID string) (*entities.Tenant, error) {
	record, stored, err := s.prospectiveCARecord(ctx, tenantID)
	if err != nil || stored {
		return record, err
	}
	stored, err = s.tenantDAO.SaveIfAbsent(ctx, record)
	if err != nil {
		return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to write the tenant record: %s", err)
	}
	if !stored {
		// Another writer made the record first: it is the one kept.
		tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
		if err != nil || tenant == nil {
			return nil, caerrors.StorageFailureError("admin: failed to read the tenant record: %v", err)
		}
		return tenant, nil
	}
	return record, nil
}

// prospectiveCARecord returns the record caInventoryRecord returns, and
// whether it is stored: one that is not is what caInventoryRecord would write
// for a tenant that has none. It writes nothing.
func (s *TenantAwareAdminService) prospectiveCARecord(ctx context.Context, tenantID string) (record *entities.Tenant, stored bool, err error) {
	if s.tenantDAO == nil {
		return nil, false, fmt.Errorf("%w: no tenant record store holds the tenant CA inventory", ErrTenantCAKeysNotConfigured)
	}
	tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	if err == nil && tenant != nil {
		return tenant, true, nil
	}
	if err != nil && !qrdbsdk.IsDAONotFound(err) {
		return nil, false, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to read the tenant record: %s", err)
	}
	// Without go-qrdb's tenant service the record store is the tenant
	// inventory itself, and the record is made here as before the ACME
	// rows were required. With it, the tenant must exist there.
	name := tenantID
	if s.tenantSvc != nil {
		qt, err := s.tenantSvc.GetTenant(ctx, tenantID)
		if err != nil {
			if errors.Is(err, qrdbsdk.ErrTenantMissing) {
				return nil, false, ErrTenantNotFound
			}
			return nil, false, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to get tenant: %s", err)
		}
		name = qt.Name
	}
	return newTenantEntity(tenantID, name, nil), false, nil
}

// tenantRecordUpdateAttempts bounds the rounds of a tenant record update that
// keeps losing to concurrent writers.
const tenantRecordUpdateAttempts = 16

// errTenantRecordContended is returned when a tenant record update lost
// every round to concurrent writers.
var errTenantRecordContended = errors.New("admin: the tenant record kept changing under concurrent updates")

// updateTenantRecord applies change to the stored record of tenantID and
// writes it only while the store still holds the record change was applied
// to (CompareAndSwap), so an update made meanwhile by another replica --
// an intermediate CA it added, say -- is never overwritten: change runs
// again on the record as it now is. A change error is returned as it is
// and nothing is written. When there is no record, create (if not nil)
// makes the one change is applied to, written only if still absent; a nil
// create returns the store's not-found error.
func (s *TenantAwareAdminService) updateTenantRecord(ctx context.Context, tenantID string, create func() *entities.Tenant, change func(*entities.Tenant) error) (*entities.Tenant, error) {
	id := entities.StringToEntityID(tenantID)
	for range tenantRecordUpdateAttempts {
		expected, err := s.tenantDAO.Get(ctx, id)
		if err != nil && (!isNotFoundError(err) || create == nil) {
			return nil, err
		}
		if err != nil || expected == nil {
			if create == nil {
				return nil, fmt.Errorf("%w: tenant %s has no record", ErrTenantNotFound, tenantID)
			}
			next := create()
			if err := change(next); err != nil {
				return nil, err
			}
			stored, err := s.tenantDAO.SaveIfAbsent(ctx, next)
			if err != nil {
				return nil, err
			}
			if stored {
				return next, nil
			}
			continue
		}
		// A second read is the copy change edits; expected stays as
		// stored for the compare.
		next, err := s.tenantDAO.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		if err := change(next); err != nil {
			return nil, err
		}
		swapped, err := s.tenantDAO.CompareAndSwap(ctx, expected, next)
		if err != nil {
			return nil, err
		}
		if swapped {
			return next, nil
		}
	}
	return nil, fmt.Errorf("%w: tenant %s", errTenantRecordContended, tenantID)
}

func (s *TenantAwareAdminService) CreateTenantRootCA(ctx context.Context, tenantID string, req CreateTenantRootCARequest) (*TenantRootCAInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "create tenant root CA", tenantID); err != nil {
		return nil, err
	}
	if err := s.refuseNonTrustDomainTenant("tenant_id", tenantID); err != nil {
		return nil, err
	}
	if req.CommonName == "" {
		return nil, wrapInputError("common_name", "common name is required")
	}
	if req.ValidityYears < 1 {
		req.ValidityYears = 10 // Default 10 years for root CA
	}

	s.caCreateMu.Lock()
	defer s.caCreateMu.Unlock()

	if err := s.loadTenantCAs(ctx, tenantID); err != nil {
		return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: %s", err)
	}

	// Check if tenant already has a root CA
	s.mu.RLock()
	entry, exists := s.tenantCAs[tenantID]
	if exists && entry.rootCA != nil {
		s.mu.RUnlock()
		return nil, ErrTenantRootCAExists
	}
	replacesMissing := exists && entry.isMissing(kms.TenantRootCAID)
	s.mu.RUnlock()
	if replacesMissing {
		// The record names a root whose key is not in the key service: what
		// is left of it there (a key without its certificate, or the
		// reverse) is removed so the root is created again in its place.
		if keys := s.tenantCAKeys(); keys != nil {
			// The missing mark may be stale: another service can have
			// made the root since. A root whose key and certificate are
			// both there now is kept.
			cert, signer, err := loadCA(ctx, keys, tenantID, kms.TenantRootCAID, true)
			switch {
			case err == nil:
				s.mu.Lock()
				if e, ok := s.tenantCAs[tenantID]; ok && e.rootCA == nil {
					e.rootCA, e.rootSigner = cert, signer
					delete(e.missingCAs, kms.TenantRootCAID)
				}
				s.mu.Unlock()
				return nil, ErrTenantRootCAExists
			case !isMissingCAKey(err):
				return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: %s", err)
			}
			if err := keys.DeleteCA(ctx, tenantID, kms.TenantRootCAID); err != nil {
				return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to remove the remains of the missing root CA: %s", err)
			}
		}
	}

	// Parse key algorithm
	keyAlgo, err := parseKeyAlgorithm(req.KeyAlgorithm)
	if err != nil {
		return nil, wrapInputError("key_algorithm", err.Error())
	}

	record, err := s.caInventoryRecord(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if record.RootCA == nil && !replacesMissing {
		// The record names no root, so a root key under the tenant is what
		// a creation that stopped before linking it left (a process exit,
		// or a cancelled request whose cleanup did not run). It is removed,
		// or it would refuse every later creation.
		if keys := s.tenantCAKeys(); keys != nil {
			if err := keys.DeleteCA(ctx, tenantID, kms.TenantRootCAID); err != nil {
				return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to remove an unlinked root CA key: %s", err)
			}
		}
	}

	// Generate the key in the key backend: no tenant CA key lives in memory.
	signer, err := s.createCAKey(ctx, tenantID, kms.TenantRootCAID, keyAlgo)
	if err != nil {
		if errors.Is(err, ErrTenantCAKeysNotConfigured) {
			return nil, err
		}
		return nil, caerrors.KeyGenerationFailureError("admin: failed to generate key pair: %s", err)
	}
	publicKey := signer.Public()
	created := false
	defer func() {
		if !created {
			s.discardCAKey(ctx, tenantID, kms.TenantRootCAID)
		}
	}()

	// Create self-signed root CA certificate
	now := time.Now()
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, caerrors.InternalServerError("admin: failed to generate serial number: %s", err)
	}

	// Create the self-signed root through pkg/ca, which is the single
	// implementer of CA certificate creation in go-xkms. A nil
	// Issuer.Certificate requests self-signing, and the CA profile supplies
	// the key usage and basic constraints every CA certificate carries — the
	// same profile the platform root and every intermediate are issued with,
	// so a tenant root cannot drift away from them.
	cert, err := (&ca.Issuer{Signer: signer}).Issue(rand.Reader, &ca.CertificateSpec{
		Serial: serialNumber,
		Subject: pkix.Name{
			CommonName:         req.CommonName,
			Organization:       []string{tenantID},
			OrganizationalUnit: []string{tenantID},
		},
		NotBefore: now,
		NotAfter:  now.AddDate(req.ValidityYears, 0, 0),
		PublicKey: publicKey,
		Profile:   s.caProfile(),
		Request: &ca.CertificateRequest{
			Subject:    ca.Subject{CommonName: req.CommonName, Organization: tenantID, OrganizationalUnit: tenantID},
			TenantID:   tenantID,
			IsCA:       true,
			MaxPathLen: 1, // Allow one level of intermediate CAs
		},
		// A tenant is its SVIDs' trust domain, so the tenant's CA may name a
		// URI only in that trust domain; DNS, IP and email names stay
		// unconstrained. A permitted domain also admits its subdomains, so
		// they are excluded: the URI host must be exactly the tenant ID.
		NameConstraints: &ca.NameConstraints{
			Critical:            true,
			PermittedURIDomains: []string{tenantID},
			ExcludedURIDomains:  []string{"." + tenantID},
		},
	})
	if err != nil {
		return nil, caerrors.SigningFailureError("admin: failed to create root CA certificate: %s", err)
	}

	// Store the certificate beside the key, then the CA metadata.
	if err := s.tenantCAKeys().StoreCACertificate(ctx, tenantID, kms.TenantRootCAID, cert); err != nil {
		return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to store root CA: %s", err)
	}
	if err := s.storeKeyAndCert(ctx, tenantID, kms.TenantRootCAID, signer, cert); err != nil {
		return nil, caerrors.StorageFailureError("admin: failed to store root CA: %s", err)
	}

	// Link the root in the tenant record, then cache it: a root the record
	// does not name is not loaded after a restart, so it is not created.
	if s.tenantDAO != nil {
		rootCA := &entities.TenantRootCA{
			CommonName:     cert.Subject.CommonName,
			SerialNumber:   serialNumber.String(),
			KeyAlgorithm:   req.KeyAlgorithm,
			NotBefore:      cert.NotBefore,
			NotAfter:       cert.NotAfter,
			Status:         entities.CAStatusActive,
			CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
			CreatedAt:      now,
		}
		if _, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
			tenant.RootCA = rootCA
			tenant.UpdatedAt = now
			return nil
		}); err != nil {
			return nil, caerrors.StorageFailureError("admin: failed to update tenant with root CA info: %s", err)
		}
	}

	s.mu.Lock()
	if s.tenantCAs[tenantID] == nil {
		s.tenantCAs[tenantID] = &tenantCAEntry{
			intermediateCAs: make(map[string]*tenantIntermediateCAEntry),
		}
	}
	s.tenantCAs[tenantID].rootCA = cert
	s.tenantCAs[tenantID].rootSigner = signer
	delete(s.tenantCAs[tenantID].missingCAs, kms.TenantRootCAID)
	s.mu.Unlock()
	created = true

	s.logger.Info("tenant root CA created",
		slog.String("tenant_id", tenantID),
		slog.String("common_name", req.CommonName),
		slog.String("serial", serialNumber.String()))

	return &TenantRootCAInfo{
		CommonName:   cert.Subject.CommonName,
		SerialNumber: serialNumber.String(),
		KeyAlgorithm: req.KeyAlgorithm,
		NotBefore:    cert.NotBefore,
		NotAfter:     cert.NotAfter,
		Status:       "active",
		CreatedAt:    now,
	}, nil
}

// CreateTenantIntermediateCA creates an intermediate CA for a tenant.
func (s *TenantAwareAdminService) CreateTenantIntermediateCA(ctx context.Context, tenantID string, req CreateTenantIntermediateCARequest) (*TenantIntCAInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "create tenant intermediate CA", tenantID); err != nil {
		return nil, err
	}
	if err := s.refuseNonTrustDomainTenant("tenant_id", tenantID); err != nil {
		return nil, err
	}
	if req.CommonName == "" {
		return nil, wrapInputError("common_name", "common name is required")
	}
	if req.ValidityYears < 1 {
		req.ValidityYears = 5 // Default 5 years for intermediate CA
	}

	s.caCreateMu.Lock()
	defer s.caCreateMu.Unlock()

	// The purpose becomes part of the CA ID, and so of the backend key name:
	// it admits no separator a key reference splits on.
	if req.Purpose != "" && !isValidCAPurpose(req.Purpose) {
		return nil, wrapInputError("purpose", "purpose must be 1 to 64 letters, digits, '-' or '_'")
	}

	// Generate a unique ID for this intermediate CA
	caID := fmt.Sprintf("int-%d", time.Now().UnixNano())
	if req.Purpose != "" {
		caID = fmt.Sprintf("int-%s-%d", req.Purpose, time.Now().UnixNano())
	}

	// Determine the parent CA signer
	var parentSigner crypto.Signer
	var parentCert *x509.Certificate

	// The tenant's CAs are loaded whatever the parent: the new CA joins
	// them, and an entry made without them would hide them.
	if err := s.loadTenantCAs(ctx, tenantID); err != nil {
		return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: %s", err)
	}
	if req.ParentType == "tenant" {
		// Use tenant's root CA as parent
		s.mu.RLock()
		entry, exists := s.tenantCAs[tenantID]
		s.mu.RUnlock()

		if !exists || entry.rootCA == nil || entry.rootSigner == nil {
			return nil, ErrTenantRootCANotFound
		}
		parentSigner = entry.rootSigner
		parentCert = entry.rootCA
	} else {
		// Use global CA as parent (default). A nil CA (ACME disabled,
		// go-xkms#1075) is reported through the same typed sentinel every
		// other global-CA guard in this file uses, rather than dereferencing
		// s.ca as a crypto.Signer below.
		if s.AdminService == nil || s.ca == nil {
			return nil, ErrCANotConfigured
		}
		// Its error is no longer discarded: proceeding with a nil parentCert
		// would sign the new intermediate CA without the parent chain data
		// it needs, silently producing a certificate that cannot be chained
		// back to a trusted root.
		root, err := s.ca.TrustedRoot()
		if err != nil {
			return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to load global CA trusted root: %s", err)
		}
		parentCert = root
		parentSigner = s.ca
	}

	// Parse key algorithm
	keyAlgo, err := parseKeyAlgorithm(req.KeyAlgorithm)
	if err != nil {
		return nil, wrapInputError("key_algorithm", err.Error())
	}

	if _, err := s.caInventoryRecord(ctx, tenantID); err != nil {
		return nil, err
	}

	// Generate the intermediate's own key in the key backend.
	signer, err := s.createCAKey(ctx, tenantID, caID, keyAlgo)
	if err != nil {
		if errors.Is(err, ErrTenantCAKeysNotConfigured) {
			return nil, err
		}
		return nil, caerrors.KeyGenerationFailureError("admin: failed to generate key pair: %s", err)
	}
	publicKey := signer.Public()
	created := false
	defer func() {
		if !created {
			s.discardCAKey(ctx, tenantID, caID)
		}
	}()

	// Create intermediate CA certificate
	now := time.Now()
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, caerrors.InternalServerError("admin: failed to generate serial number: %s", err)
	}

	// Issue the intermediate through pkg/ca under the resolved parent — the
	// tenant's own root, or the platform CA. The issuer is carried explicitly
	// rather than assumed, which is what makes per-tenant issuance possible at
	// all. The path length of zero forbids further subordinate CAs.
	cert, err := (&ca.Issuer{
		Signer:      parentSigner,
		Certificate: parentCert,
		Identity:    s.parentIdentity(req.ParentType),
	}).Issue(rand.Reader, &ca.CertificateSpec{
		Serial: serialNumber,
		Subject: pkix.Name{
			CommonName:         req.CommonName,
			Organization:       []string{tenantID},
			OrganizationalUnit: []string{tenantID},
		},
		NotBefore: now,
		NotAfter:  now.AddDate(req.ValidityYears, 0, 0),
		PublicKey: publicKey,
		Profile:   s.intermediateCAProfile(req.Purpose),
		Request: &ca.CertificateRequest{
			Subject:        ca.Subject{CommonName: req.CommonName, Organization: tenantID, OrganizationalUnit: tenantID},
			TenantID:       tenantID,
			IsCA:           true,
			MaxPathLen:     0, // Cannot issue CA certificates
			MaxPathLenZero: true,
		},
		// A tenant is its SVIDs' trust domain, so the tenant's CA may name a
		// URI only in that trust domain, whichever root it chains to; DNS,
		// IP and email names stay unconstrained. A permitted domain also
		// admits its subdomains, so they are excluded: the URI host must be
		// exactly the tenant ID.
		NameConstraints: &ca.NameConstraints{
			Critical:            true,
			PermittedURIDomains: []string{tenantID},
			ExcludedURIDomains:  []string{"." + tenantID},
		},
	})
	if err != nil {
		return nil, caerrors.SigningFailureError("admin: failed to create intermediate CA certificate: %s", err)
	}

	// Store the certificate beside the key, then the CA metadata.
	if err := s.tenantCAKeys().StoreCACertificate(ctx, tenantID, caID, cert); err != nil {
		return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to store intermediate CA: %s", err)
	}
	if err := s.storeKeyAndCert(ctx, tenantID, caID, signer, cert); err != nil {
		return nil, caerrors.StorageFailureError("admin: failed to store intermediate CA: %s", err)
	}

	// Link the intermediate in the tenant record, then cache it: an
	// intermediate the record does not name is not loaded after a restart,
	// so it is not created.
	if s.tenantDAO != nil {
		intCA := &entities.TenantIntermediateCA{
			ID:             caID,
			CommonName:     cert.Subject.CommonName,
			SerialNumber:   serialNumber.String(),
			ParentType:     req.ParentType,
			Purpose:        req.Purpose,
			KeyAlgorithm:   req.KeyAlgorithm,
			NotBefore:      cert.NotBefore,
			NotAfter:       cert.NotAfter,
			Status:         entities.CAStatusActive,
			CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
			CreatedAt:      now,
		}
		// The record is updated only as stored now: an intermediate another
		// replica added meanwhile is kept.
		_, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
			// A CA of the same purpose whose key is missing is replaced by
			// this one: it is revoked so that no selection picks it, and if it
			// was the default the new CA takes its place.
			defaultMissing := false
			s.mu.RLock()
			if entry := s.tenantCAs[tenantID]; entry != nil {
				for _, ica := range tenant.IntermediateCAs {
					if ica == nil || !entry.isMissing(ica.ID) {
						continue
					}
					if ica.ID == tenant.DefaultIntermediateCAID {
						defaultMissing = true
					}
					if ica.Purpose == req.Purpose && ica.Status == entities.CAStatusActive {
						ica.Status = entities.CAStatusRevoked
					}
				}
			}
			s.mu.RUnlock()
			tenant.IntermediateCAs = append(tenant.IntermediateCAs, intCA)
			if req.SetAsDefault || tenant.DefaultIntermediateCAID == "" || defaultMissing {
				tenant.DefaultIntermediateCAID = caID
			}
			tenant.UpdatedAt = now
			return nil
		})
		if err != nil {
			return nil, caerrors.StorageFailureError("admin: failed to update tenant with intermediate CA info: %s", err)
		}
	}

	s.mu.Lock()
	if s.tenantCAs[tenantID] == nil {
		s.tenantCAs[tenantID] = &tenantCAEntry{
			intermediateCAs: make(map[string]*tenantIntermediateCAEntry),
		}
	}
	s.tenantCAs[tenantID].intermediateCAs[caID] = &tenantIntermediateCAEntry{
		cert:   cert,
		signer: signer,
	}
	if req.SetAsDefault || s.tenantCAs[tenantID].defaultIntCA == "" {
		s.tenantCAs[tenantID].defaultIntCA = caID
	}
	s.mu.Unlock()
	created = true

	s.logger.Info("tenant intermediate CA created",
		slog.String("tenant_id", tenantID),
		slog.String("ca_id", caID),
		slog.String("common_name", req.CommonName),
		slog.String("parent_type", req.ParentType))

	return &TenantIntCAInfo{
		ID:           caID,
		CommonName:   cert.Subject.CommonName,
		SerialNumber: serialNumber.String(),
		ParentType:   req.ParentType,
		Purpose:      req.Purpose,
		KeyAlgorithm: req.KeyAlgorithm,
		NotBefore:    cert.NotBefore,
		NotAfter:     cert.NotAfter,
		Status:       "active",
		CreatedAt:    now,
	}, nil
}

// GetTenantIntermediateCA retrieves a specific intermediate CA.
func (s *TenantAwareAdminService) GetTenantIntermediateCA(ctx context.Context, tenantID string, caID string) (*TenantIntCAInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "get tenant intermediate CA", tenantID); err != nil {
		return nil, err
	}
	if caID == "" {
		return nil, wrapInputError("ca_id", "CA ID is required")
	}

	if err := s.loadTenantCAs(ctx, tenantID); err != nil {
		return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: %s", err)
	}
	s.mu.RLock()
	entry, exists := s.tenantCAs[tenantID]
	s.mu.RUnlock()

	if !exists {
		return nil, ErrTenantCANotConfigured
	}

	intCA, ok := entry.intermediateCAs[caID]
	if !ok || intCA.cert == nil {
		return nil, ErrTenantIntCANotFound
	}

	// Determine status
	status := "active"
	if time.Now().After(intCA.cert.NotAfter) {
		status = "expired"
	}

	return &TenantIntCAInfo{
		ID:           caID,
		CommonName:   intCA.cert.Subject.CommonName,
		SerialNumber: intCA.cert.SerialNumber.String(),
		KeyAlgorithm: intCA.cert.PublicKeyAlgorithm.String(),
		NotBefore:    intCA.cert.NotBefore,
		NotAfter:     intCA.cert.NotAfter,
		Status:       status,
	}, nil
}

// ListTenantIntermediateCAs lists all intermediate CAs for a tenant.
func (s *TenantAwareAdminService) ListTenantIntermediateCAs(ctx context.Context, tenantID string) ([]*TenantIntCAInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "list tenant intermediate CAs", tenantID); err != nil {
		return nil, err
	}

	if err := s.loadTenantCAs(ctx, tenantID); err != nil {
		return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: %s", err)
	}
	s.mu.RLock()
	entry, exists := s.tenantCAs[tenantID]
	s.mu.RUnlock()

	if !exists {
		return []*TenantIntCAInfo{}, nil
	}

	result := make([]*TenantIntCAInfo, 0, len(entry.intermediateCAs))
	for caID, intCA := range entry.intermediateCAs {
		if intCA.cert == nil {
			continue
		}

		status := "active"
		if time.Now().After(intCA.cert.NotAfter) {
			status = "expired"
		}

		result = append(result, &TenantIntCAInfo{
			ID:           caID,
			CommonName:   intCA.cert.Subject.CommonName,
			SerialNumber: intCA.cert.SerialNumber.String(),
			KeyAlgorithm: intCA.cert.PublicKeyAlgorithm.String(),
			NotBefore:    intCA.cert.NotBefore,
			NotAfter:     intCA.cert.NotAfter,
			Status:       status,
		})
	}

	return result, nil
}

// UpdateTenantIntermediateCAStatus updates the status of an intermediate CA.
func (s *TenantAwareAdminService) UpdateTenantIntermediateCAStatus(ctx context.Context, tenantID string, caID string, status string) error {
	if tenantID == "" {
		return wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "update tenant intermediate CA status", tenantID); err != nil {
		return err
	}
	if caID == "" {
		return wrapInputError("ca_id", "CA ID is required")
	}

	validStatuses := map[string]bool{"active": true, "suspended": true, "revoked": true}
	if !validStatuses[status] {
		return wrapInputError("status", "invalid status: must be active, suspended, or revoked")
	}

	if err := s.loadTenantCAs(ctx, tenantID); err != nil {
		return caerrors.Wrap(caerrors.StorageFailure, err, "admin: %s", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, exists := s.tenantCAs[tenantID]
	if !exists {
		return ErrTenantCANotConfigured
	}

	intCA, ok := entry.intermediateCAs[caID]
	if !ok {
		return ErrTenantIntCANotFound
	}

	// The tenant record is written first, and its read and save errors are
	// returned: the cache below, which decides what signs, changes only
	// once the new status is committed, so a failed save neither reports
	// success nor leaves a signer state the store does not hold.
	if s.tenantDAO != nil {
		now := time.Now()
		_, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
			found := false
			for _, ca := range tenant.IntermediateCAs {
				if ca.ID == caID {
					ca.Status = status
					ca.UpdatedAt = now
					found = true
					break
				}
			}
			if !found {
				return ErrTenantIntCANotFound
			}
			if status != "active" && tenant.DefaultIntermediateCAID == caID {
				tenant.DefaultIntermediateCAID = ""
			}
			tenant.UpdatedAt = now
			return nil
		})
		switch {
		case err == nil:
		case errors.Is(err, ErrTenantNotFound), isNotFoundError(err):
			return ErrTenantNotFound
		case errors.Is(err, ErrTenantIntCANotFound):
			return ErrTenantIntCANotFound
		default:
			return caerrors.Wrap(caerrors.StorageFailure, err, "admin: save tenant %s CA status: %s", tenantID, err)
		}
	}

	// The KV status key mirrors the record.
	if s.qrdbService != nil && s.qrdbService.KV() != nil {
		kvKey := fmt.Sprintf("tenants/%s/cas/%s/status", tenantID, caID)
		if err := s.qrdbService.KV().Put(ctx, kvKey, []byte(status)); err != nil {
			s.logger.Warn("failed to update CA status in KV",
				slog.String("error", err.Error()))
		}
	}

	// If suspending/revoking, remove from active signers
	if status != "active" {
		intCA.signer = nil
		if entry.defaultIntCA == caID {
			entry.defaultIntCA = ""
		}
	}

	s.logger.Info("tenant intermediate CA status updated",
		slog.String("tenant_id", tenantID),
		slog.String("ca_id", caID),
		slog.String("status", status))

	return nil
}

// SetTenantDefaultIntermediateCA sets the default intermediate CA for a tenant.
func (s *TenantAwareAdminService) SetTenantDefaultIntermediateCA(ctx context.Context, tenantID string, caID string) error {
	if tenantID == "" {
		return wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "set tenant default intermediate CA", tenantID); err != nil {
		return err
	}
	if caID == "" {
		return wrapInputError("ca_id", "CA ID is required")
	}

	if err := s.loadTenantCAs(ctx, tenantID); err != nil {
		return caerrors.Wrap(caerrors.StorageFailure, err, "admin: %s", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, exists := s.tenantCAs[tenantID]
	if !exists {
		return ErrTenantCANotConfigured
	}

	if _, ok := entry.intermediateCAs[caID]; !ok {
		return ErrTenantIntCANotFound
	}

	entry.defaultIntCA = caID

	// Update in KV storage
	if s.qrdbService != nil && s.qrdbService.KV() != nil {
		kvKey := fmt.Sprintf("tenants/%s/default_intermediate_ca", tenantID)
		if err := s.qrdbService.KV().Put(ctx, kvKey, []byte(caID)); err != nil {
			s.logger.Warn("failed to update default intermediate CA in KV",
				slog.String("error", err.Error()))
		}
	}

	// Update tenant entity
	if s.tenantDAO != nil {
		if _, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
			tenant.DefaultIntermediateCAID = caID
			tenant.UpdatedAt = time.Now()
			return nil
		}); err != nil && !isNotFoundError(err) && !errors.Is(err, ErrTenantNotFound) {
			s.logger.Warn("failed to update tenant default CA",
				slog.String("tenant_id", tenantID),
				slog.String("error", err.Error()))
		}
	}

	s.logger.Info("tenant default intermediate CA set",
		slog.String("tenant_id", tenantID),
		slog.String("ca_id", caID))

	return nil
}

// GetTenantCAStatus retrieves the CA status for a tenant.
func (s *TenantAwareAdminService) GetTenantCAStatus(ctx context.Context, tenantID string) (*TenantCAStatusInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "get tenant CA status", tenantID); err != nil {
		return nil, err
	}

	if err := s.loadTenantCAs(ctx, tenantID); err != nil {
		return nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: %s", err)
	}
	s.mu.RLock()
	entry, exists := s.tenantCAs[tenantID]
	missingCAs := exists && len(entry.missingCAs) > 0
	s.mu.RUnlock()

	result := &TenantCAStatusInfo{
		TenantID:      tenantID,
		ActiveCACount: 0,
		CanIssueCerts: false,
	}

	if !exists {
		// Even without tenant CA, can still use global CA
		if s.AdminService != nil && s.ca != nil {
			root, err := s.ca.TrustedRoot()
			if err == nil && root != nil {
				result.CanIssueCerts = true
			}
		}
		return result, nil
	}

	// Check root CA
	if entry.rootCA != nil {
		result.RootCA = &TenantRootCAInfo{
			CommonName:   entry.rootCA.Subject.CommonName,
			SerialNumber: entry.rootCA.SerialNumber.String(),
			NotBefore:    entry.rootCA.NotBefore,
			NotAfter:     entry.rootCA.NotAfter,
			Status:       "active",
		}
		if time.Now().After(entry.rootCA.NotAfter) {
			result.RootCA.Status = "expired"
		} else {
			result.ActiveCACount++
		}
	}

	// Check intermediate CAs
	result.IntermediateCAs = make([]*TenantIntCAInfo, 0, len(entry.intermediateCAs))
	for caID, intCA := range entry.intermediateCAs {
		if intCA.cert == nil {
			continue
		}

		status := "active"
		switch {
		case time.Now().After(intCA.cert.NotAfter):
			status = "expired"
		case intCA.signer == nil:
			status = "suspended"
		default:
			result.ActiveCACount++
		}

		result.IntermediateCAs = append(result.IntermediateCAs, &TenantIntCAInfo{
			ID:           caID,
			CommonName:   intCA.cert.Subject.CommonName,
			SerialNumber: intCA.cert.SerialNumber.String(),
			NotBefore:    intCA.cert.NotBefore,
			NotAfter:     intCA.cert.NotAfter,
			Status:       status,
		})
	}

	result.DefaultIntermediateCAID = entry.defaultIntCA

	// Can issue certs if any CA is active or global CA is available; a
	// tenant whose CAs have no key never issues under the global CA.
	result.CanIssueCerts = result.ActiveCACount > 0
	if !result.CanIssueCerts && !missingCAs && s.AdminService != nil && s.ca != nil {
		root, err := s.ca.TrustedRoot()
		if err == nil && root != nil {
			result.CanIssueCerts = true
		}
	}

	return result, nil
}

// CreateTenantEAB creates an External Account Binding token for a tenant.
func (s *TenantAwareAdminService) CreateTenantEAB(ctx context.Context, tenantID string, req CreateEABRequest) (*CreateEABResponse, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "create tenant EAB", tenantID); err != nil {
		return nil, err
	}

	// Validate purpose
	purpose := req.Purpose
	if purpose == "" {
		purpose = entities.EABPurposeAccountBinding
	}
	if !isValidEABPurpose(purpose) {
		return nil, ErrInvalidEABPurpose
	}

	// Get tenant-scoped EAB DAO
	eabDAO, err := s.getTenantEABDAO(tenantID)
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to get EAB storage: %s", err)
	}

	// Generate unique key identifier (kid). A tenant's key identifier is
	// "<tenant>:<random>": the ACME server reads the binding from this
	// tenant's store only, because the key ID is all it knows at new-account.
	random, err := generateEABKeyID()
	if err != nil {
		return nil, caerrors.KeyGenerationFailureError("failed to generate key ID: %s", err)
	}
	kid := entities.TenantBindingKeyID(tenantID, random)

	// Generate MAC key (256 bits for HS256)
	macKey, err := generateMACKey(32)
	if err != nil {
		return nil, caerrors.KeyGenerationFailureError("failed to generate MAC key: %s", err)
	}

	// Calculate expiration if specified
	var expiresAt *time.Time
	if req.ExpiresInDays > 0 {
		exp := time.Now().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &exp
	}

	// Convert device info DTO to entity
	var deviceInfo *entities.EABDeviceInfo
	if req.DeviceInfo != nil {
		deviceInfo = &entities.EABDeviceInfo{
			DeviceID:           req.DeviceInfo.DeviceID,
			Manufacturer:       req.DeviceInfo.Manufacturer,
			Model:              req.DeviceInfo.Model,
			EKPublicKeyHash:    req.DeviceInfo.EKPublicKeyHash,
			HardwareID:         req.DeviceInfo.HardwareID,
			TPMManufacturer:    req.DeviceInfo.TPMManufacturer,
			TPMFirmwareVersion: req.DeviceInfo.TPMFirmwareVersion,
			Metadata:           req.DeviceInfo.Metadata,
		}
	}

	// Create EAB entity
	eab := &entities.ExternalAccountBinding{
		ID:                kid,
		MACKey:            base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm:      "HS256",
		TenantID:          tenantID,
		Purpose:           purpose,
		ExternalAccountID: req.ExternalAccountID,
		DeviceInfo:        deviceInfo,
		Contact:           req.Contact,
		Status:            entities.EABStatusActive,
		CreatedAt:         time.Now(),
		ExpiresAt:         expiresAt,
		Metadata:          req.Metadata,
	}

	// Save to storage
	if err := eabDAO.Save(ctx, eab); err != nil {
		return nil, caerrors.StorageFailureError("failed to save EAB: %s", err)
	}

	s.logger.Info("tenant EAB created",
		slog.String("tenant_id", tenantID),
		slog.String("kid", kid),
		slog.String("purpose", purpose))

	return &CreateEABResponse{
		ID:        kid,
		MACKey:    eab.MACKey, // Return base64url-encoded MAC key (shown only once)
		Algorithm: "HS256",
		ExpiresAt: expiresAt,
	}, nil
}

// GetTenantEAB retrieves an EAB token for a tenant.
func (s *TenantAwareAdminService) GetTenantEAB(ctx context.Context, tenantID string, kid string) (*EABInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "get tenant EAB", tenantID); err != nil {
		return nil, err
	}
	if kid == "" {
		return nil, wrapInputError("kid", "key ID is required")
	}

	// Get tenant-scoped EAB DAO
	eabDAO, err := s.getTenantEABDAO(tenantID)
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to get EAB storage: %s", err)
	}

	// Retrieve EAB by key identifier
	eab, err := eabDAO.Get(ctx, entities.StringToEntityID(kid))
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrEABNotFound
		}
		return nil, caerrors.StorageFailureError("failed to retrieve EAB: %s", err)
	}

	// Verify tenant ownership
	if eab.TenantID != "" && eab.TenantID != tenantID {
		return nil, ErrEABNotFound // Don't leak info about other tenants
	}

	return eabEntityToInfo(eab), nil
}

// DeleteTenantEAB deletes an EAB token for a tenant.
func (s *TenantAwareAdminService) DeleteTenantEAB(ctx context.Context, tenantID string, kid string) error {
	if tenantID == "" {
		return wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "delete tenant EAB", tenantID); err != nil {
		return err
	}
	if kid == "" {
		return wrapInputError("kid", "key ID is required")
	}

	// Get tenant-scoped EAB DAO
	eabDAO, err := s.getTenantEABDAO(tenantID)
	if err != nil {
		return caerrors.StorageFailureError("failed to get EAB storage: %s", err)
	}

	// First retrieve to verify tenant ownership
	eab, err := eabDAO.Get(ctx, entities.StringToEntityID(kid))
	if err != nil {
		if isNotFoundError(err) {
			return ErrEABNotFound
		}
		return caerrors.StorageFailureError("failed to retrieve EAB: %s", err)
	}

	// Verify tenant ownership
	if eab.TenantID != "" && eab.TenantID != tenantID {
		return ErrEABNotFound // Don't leak info about other tenants
	}

	// Delete the EAB (GenericDAO.Delete takes entity, not ID)
	if err := eabDAO.Delete(ctx, eab); err != nil {
		return caerrors.StorageFailureError("failed to delete EAB: %s", err)
	}

	s.logger.Info("tenant EAB deleted",
		slog.String("tenant_id", tenantID),
		slog.String("kid", kid))

	return nil
}

// ListTenantEABs lists EAB tokens for a tenant.
func (s *TenantAwareAdminService) ListTenantEABs(ctx context.Context, tenantID string, req ListEABRequest) ([]*EABInfo, *Pagination, error) {
	if tenantID == "" {
		return nil, nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "list tenant EABs", tenantID); err != nil {
		return nil, nil, err
	}

	// Get tenant-scoped EAB DAO
	eabDAO, err := s.getTenantEABDAO(tenantID)
	if err != nil {
		return nil, nil, caerrors.StorageFailureError("failed to get EAB storage: %s", err)
	}

	// List all EABs for this tenant
	var eabList []*entities.ExternalAccountBinding
	err = eabDAO.ForEachPage(ctx, qrdbsdk.PageQuery{PageSize: 1000}, func(page qrdbsdk.PageResult[*entities.ExternalAccountBinding]) error {
		eabList = append(eabList, page.Entities...)
		return nil
	})
	if err != nil {
		return nil, nil, caerrors.StorageFailureError("failed to list EABs: %s", err)
	}

	// Filter by status and purpose if specified
	var filtered []*entities.ExternalAccountBinding
	for _, eab := range eabList {
		// Skip EABs from other tenants
		if eab.TenantID != "" && eab.TenantID != tenantID {
			continue
		}
		// Filter by status
		if req.Status != "" && eab.Status != req.Status {
			continue
		}
		// Filter by purpose
		if req.Purpose != "" && eab.Purpose != req.Purpose {
			continue
		}
		filtered = append(filtered, eab)
	}

	// Apply pagination
	page := req.Page
	if page < 1 {
		page = 1
	}
	perPage := req.PerPage
	if perPage < 1 {
		perPage = 20
	}
	if perPage > 100 {
		perPage = 100
	}

	total := len(filtered)
	start, end := pageBounds(page, perPage, total)
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}

	// Convert to info objects
	result := make([]*EABInfo, 0, end-start)
	for _, eab := range filtered[start:end] {
		result = append(result, eabEntityToInfo(eab))
	}

	return result, &Pagination{
		Page:    page,
		PerPage: perPage,
		Total:   total,
	}, nil
}

// CreateTenantRole creates a new role within a tenant. The request's tenant
// is always the tenant the path names.
func (s *TenantAwareAdminService) CreateTenantRole(ctx context.Context, tenantID string, req *db.CreateRoleRequest) (*db.Role, error) {
	if tenantID == "" {
		return nil, ErrInvalidTenantID
	}
	ctx = bindTenantIAM(ctx, tenantID)
	if s.qrdbService == nil || s.qrdbService.Roles() == nil {
		return nil, ErrRBACNotAvailable
	}
	req.TenantID = tenantID
	return s.qrdbService.Roles().CreateRole(ctx, req)
}

// GetTenantRole retrieves a role by ID within a tenant. A role of another
// tenant is ErrRoleNotFound, exactly like a role that does not exist.
func (s *TenantAwareAdminService) GetTenantRole(ctx context.Context, tenantID string, roleID string) (*db.Role, error) {
	if tenantID == "" {
		return nil, ErrInvalidTenantID
	}
	ctx = bindTenantIAM(ctx, tenantID)
	if s.qrdbService == nil || s.qrdbService.Roles() == nil {
		return nil, ErrRBACNotAvailable
	}
	return s.tenantRole(ctx, tenantID, roleID)
}

// UpdateTenantRole updates an existing role within a tenant, after verifying
// the role belongs to that tenant.
func (s *TenantAwareAdminService) UpdateTenantRole(ctx context.Context, tenantID string, req *db.UpdateRoleRequest) (*db.Role, error) {
	if tenantID == "" {
		return nil, ErrInvalidTenantID
	}
	ctx = bindTenantIAM(ctx, tenantID)
	if s.qrdbService == nil || s.qrdbService.Roles() == nil {
		return nil, ErrRBACNotAvailable
	}
	if _, err := s.tenantRole(ctx, tenantID, req.ID); err != nil {
		return nil, err
	}
	return s.qrdbService.Roles().UpdateRole(ctx, req)
}

// DeleteTenantRole deletes a role from a tenant, after verifying the role
// belongs to that tenant.
func (s *TenantAwareAdminService) DeleteTenantRole(ctx context.Context, tenantID string, roleID string) error {
	if tenantID == "" {
		return ErrInvalidTenantID
	}
	ctx = bindTenantIAM(ctx, tenantID)
	if s.qrdbService == nil || s.qrdbService.Roles() == nil {
		return ErrRBACNotAvailable
	}
	if _, err := s.tenantRole(ctx, tenantID, roleID); err != nil {
		return err
	}
	return s.qrdbService.Roles().DeleteRole(ctx, roleID)
}

// ListTenantRoles lists roles for a tenant.
func (s *TenantAwareAdminService) ListTenantRoles(ctx context.Context, tenantID string, req *db.ListRolesRequest) (*db.ListRolesResponse, error) {
	if tenantID == "" {
		return nil, ErrInvalidTenantID
	}
	ctx = bindTenantIAM(ctx, tenantID)
	if s.qrdbService == nil || s.qrdbService.Roles() == nil {
		return nil, ErrRBACNotAvailable
	}
	req.TenantID = tenantID
	return s.qrdbService.Roles().ListRoles(ctx, req)
}

// tenantRole returns the role roleID when it belongs to tenantID. A role that
// does not exist and a role of another tenant are the same ErrRoleNotFound:
// the path's tenant is the only tenant a role operation may touch, for the
// platform as for a tenant caller, and a foreign role's existence is not
// disclosed.
func (s *TenantAwareAdminService) tenantRole(ctx context.Context, tenantID, roleID string) (*db.Role, error) {
	role, err := s.qrdbService.Roles().GetRole(ctx, roleID)
	if err != nil {
		if isRoleNotFound(err) {
			return nil, ErrRoleNotFound
		}
		return nil, err
	}
	if !sameTenant(role.TenantID, tenantID) {
		return nil, ErrRoleNotFound
	}
	return role, nil
}

// CreateTenantUser creates a new user within a tenant. The request's tenant
// is always the tenant the path names.
func (s *TenantAwareAdminService) CreateTenantUser(ctx context.Context, tenantID string, req *db.CreateUserRequest) (*db.User, error) {
	if tenantID == "" {
		return nil, ErrInvalidTenantID
	}
	ctx = bindTenantIAM(ctx, tenantID)
	if s.qrdbService == nil || s.qrdbService.Users() == nil {
		return nil, ErrRBACNotAvailable
	}
	req.TenantID = tenantID
	return s.qrdbService.Users().CreateUser(ctx, req)
}

// GetTenantUser retrieves a user by ID within a tenant. A user of another
// tenant is ErrUserNotFound, exactly like a user that does not exist.
func (s *TenantAwareAdminService) GetTenantUser(ctx context.Context, tenantID string, userID string) (*db.User, error) {
	if tenantID == "" {
		return nil, ErrInvalidTenantID
	}
	ctx = bindTenantIAM(ctx, tenantID)
	if s.qrdbService == nil || s.qrdbService.Users() == nil {
		return nil, ErrRBACNotAvailable
	}
	id, err := parseUserID(userID)
	if err != nil {
		return nil, err
	}
	return s.tenantUser(ctx, tenantID, id)
}

// UpdateTenantUser updates an existing user within a tenant, after verifying
// the user belongs to that tenant.
func (s *TenantAwareAdminService) UpdateTenantUser(ctx context.Context, tenantID string, req *db.UpdateUserRequest) (*db.User, error) {
	if tenantID == "" {
		return nil, ErrInvalidTenantID
	}
	ctx = bindTenantIAM(ctx, tenantID)
	if s.qrdbService == nil || s.qrdbService.Users() == nil {
		return nil, ErrRBACNotAvailable
	}
	if _, err := s.tenantUser(ctx, tenantID, req.ID); err != nil {
		return nil, err
	}
	return s.qrdbService.Users().UpdateUser(ctx, req)
}

// DeleteTenantUser deletes a user from a tenant, after verifying the user
// belongs to that tenant.
func (s *TenantAwareAdminService) DeleteTenantUser(ctx context.Context, tenantID string, userID string) error {
	if tenantID == "" {
		return ErrInvalidTenantID
	}
	ctx = bindTenantIAM(ctx, tenantID)
	if s.qrdbService == nil || s.qrdbService.Users() == nil {
		return ErrRBACNotAvailable
	}
	id, err := parseUserID(userID)
	if err != nil {
		return err
	}
	if _, err := s.tenantUser(ctx, tenantID, id); err != nil {
		return err
	}
	return s.qrdbService.Users().DeleteUser(ctx, id)
}

// ListTenantUsers lists users for a tenant.
func (s *TenantAwareAdminService) ListTenantUsers(ctx context.Context, tenantID string, req *db.ListUsersRequest) (*db.ListUsersResponse, error) {
	if tenantID == "" {
		return nil, ErrInvalidTenantID
	}
	ctx = bindTenantIAM(ctx, tenantID)
	if s.qrdbService == nil || s.qrdbService.Users() == nil {
		return nil, ErrRBACNotAvailable
	}
	req.TenantID = tenantID
	return s.qrdbService.Users().ListUsers(ctx, req)
}

// tenantUser returns the user userID when it belongs to tenantID. A user that
// does not exist and a user of another tenant are the same ErrUserNotFound,
// for the same reasons tenantRole gives.
func (s *TenantAwareAdminService) tenantUser(ctx context.Context, tenantID string, userID uint64) (*db.User, error) {
	user, err := s.qrdbService.Users().GetUser(ctx, userID)
	if err != nil {
		if isUserNotFound(err) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	if !sameTenant(user.TenantID, tenantID) {
		return nil, ErrUserNotFound
	}
	return user, nil
}

// parseUserID converts the admin-API string user identifier into qrdb's
// canonical uint64 user ID. The admin API surface (REST/gRPC/QUIC/MCP) exposes
// the identifier as a decimal string; qrdb assigns numeric IDs via its
// Snowflake generator. Returns a MalformedError when the value is not a valid
// unsigned integer.
func parseUserID(userID string) (uint64, error) {
	id, err := strconv.ParseUint(userID, 10, 64)
	if err != nil {
		return 0, caerrors.MalformedError("admin: invalid user id %q: %s", userID, err)
	}
	return id, nil
}

// parseKeyAlgorithm converts a key algorithm string to x509.PublicKeyAlgorithm.
func parseKeyAlgorithm(algo string) (x509.PublicKeyAlgorithm, error) {
	switch algo {
	case "RSA", "rsa", "":
		return x509.RSA, nil
	case "ECDSA", "ecdsa", "EC", "ec":
		return x509.ECDSA, nil
	case "Ed25519", "ed25519", "ED25519":
		return x509.Ed25519, nil
	default:
		return 0, caerrors.MalformedError("unsupported key algorithm: %s", algo)
	}
}

// generateKeyPair generates a key pair based on the algorithm.
func (s *TenantAwareAdminService) generateKeyPair(algo x509.PublicKeyAlgorithm) (crypto.PrivateKey, crypto.PublicKey, error) {
	switch algo {
	case x509.RSA:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		return key, &key.PublicKey, nil
	case x509.ECDSA:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return key, &key.PublicKey, nil
	case x509.Ed25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return priv, pub, nil
	default:
		return nil, nil, ErrInvalidKeyAlgorithm
	}
}

// storeKeyAndCert stores a key and certificate in the keystore and KV.
func (s *TenantAwareAdminService) storeKeyAndCert(ctx context.Context, tenantID, caType string, key crypto.PrivateKey, cert *x509.Certificate) error {
	// Store in keystore if available
	if s.AdminService != nil && s.ca != nil {
		ks := s.ca.KeyStore()
		if ks != nil {
			keyID := fmt.Sprintf("tenant:%s:%s-ca", tenantID, caType)
			attrs := &xkmssdk.KeyAttributes{
				CN:      keyID,
				KeyType: xkmssdk.KeyTypeCA,
			}

			// Determine algorithm and set attrs
			switch k := key.(type) {
			case *rsa.PrivateKey:
				attrs.KeyAlgorithm = x509.RSA
				attrs.RSAAttributes = &xkmssdk.RSAAttributes{KeySize: k.Size() * 8}
			case *ecdsa.PrivateKey:
				attrs.KeyAlgorithm = x509.ECDSA
				attrs.ECCAttributes = &xkmssdk.ECCAttributes{Curve: k.Curve}
			case ed25519.PrivateKey:
				attrs.KeyAlgorithm = x509.Ed25519
			}
			_ = attrs // Used for key storage context

			// Save cert to keystore
			if err := ks.SaveCert(ctx, keyID, cert); err != nil {
				return caerrors.StorageFailureError("failed to save CA certificate to keystore: %s", err)
			}
		}
	}

	// Store CA metadata in QRDB KV
	kvKey := fmt.Sprintf("tenants/%s/cas/%s", tenantID, caType)
	caData := map[string]interface{}{
		"common_name":   cert.Subject.CommonName,
		"serial_number": cert.SerialNumber.String(),
		"not_before":    cert.NotBefore.Format(time.RFC3339),
		"not_after":     cert.NotAfter.Format(time.RFC3339),
		"status":        "active",
		"created_at":    time.Now().Format(time.RFC3339),
		"certificate":   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
	}

	data, err := json.Marshal(caData)
	if err != nil {
		return caerrors.SerializationFailureError("failed to marshal CA data: %s", err)
	}

	// The KV entry is a copy for operators: nothing reads it back. The CA is
	// loaded from the tenant record and the tenant CA key service, whose
	// saves fail the call, so a refused copy is logged and not fatal.
	if s.qrdbService != nil && s.qrdbService.KV() != nil {
		if err := s.qrdbService.KV().Put(ctx, kvKey, data); err != nil {
			s.logger.Warn("failed to copy CA metadata to KV",
				slog.String("tenant_id", tenantID),
				slog.String("error", err.Error()))
		}
	}

	return nil
}

// GetTenantSigningCA returns the appropriate signing CA for a tenant.
// It follows the fallback hierarchy:
// 1. Tenant's default intermediate CA (if configured)
// 2. Tenant's root CA (if exists)
// 3. Global default intermediate CA
func (s *TenantAwareAdminService) GetTenantSigningCA(ctx context.Context, tenantID string) (crypto.Signer, *x509.Certificate, error) {
	if err := s.loadTenantCAs(ctx, tenantID); err != nil {
		return nil, nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: %s", err)
	}
	s.mu.RLock()
	entry, exists := s.tenantCAs[tenantID]
	missingCAs := exists && len(entry.missingCAs) > 0
	s.mu.RUnlock()

	if signer, cert := s.tenantCASigner(tenantID); signer != nil {
		return signer, cert, nil
	}

	// A tenant whose CAs have no key in the key service has CAs of its
	// own: it never signs under the global CA in their place.
	if missingCAs {
		return nil, nil, ErrTenantCAKeyMissing
	}

	// Priority 4: Global default intermediate CA
	if s.AdminService == nil || s.ca == nil {
		return nil, nil, ErrNoSigningCAAvailable
	}

	// Get the signer from the global CA
	signer, err := s.ca.Signer(ctx)
	if err != nil {
		return nil, nil, ErrNoSigningCAAvailable
	}

	// Get the intermediate CA certificate (preferred for signing end-entity certs)
	intermediate, err := s.ca.TrustedIntermediate()
	if err != nil {
		// If no intermediate exists, fall back to root CA certificate
		root, rootErr := s.ca.TrustedRoot()
		if rootErr != nil {
			return nil, nil, ErrNoSigningCAAvailable
		}
		return signer, root, nil
	}

	return signer, intermediate, nil
}

// tenantCASigner selects the tenant's own signing CA from the in-memory
// cache (default intermediate, another intermediate, else its root), or
// nil when it has none. The selection reads entry fields that admin
// operations write under the write lock, so it runs under the read lock.
func (s *TenantAwareAdminService) tenantCASigner(tenantID string) (crypto.Signer, *x509.Certificate) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, exists := s.tenantCAs[tenantID]
	if !exists {
		return nil, nil
	}
	// Priority 1: Tenant's default intermediate CA
	if entry.defaultIntCA != "" {
		if intCA, ok := entry.intermediateCAs[entry.defaultIntCA]; ok && intCA.signer != nil {
			return intCA.signer, intCA.cert
		}
	}
	// Priority 2: First available intermediate CA
	for _, intCA := range entry.intermediateCAs {
		if intCA.signer != nil {
			return intCA.signer, intCA.cert
		}
	}
	// Priority 3: Tenant's root CA (sign directly)
	if entry.rootSigner != nil && entry.rootCA != nil {
		return entry.rootSigner, entry.rootCA
	}
	return nil, nil
}

// TenantIssuerCertificate returns the certificate of the CA that signs the
// tenant's certificates, resolved as ACME finalization resolves it
// (handlers resolveTenantSigningCA, getTenantCASigner,
// tenantIssuerCertificate): a tenant with no record, or an inactive one,
// has no issuer (an error wrapping ErrNoSigningCAAvailable), as
// finalization refuses its orders; an active record selects the CA with
// the general purpose (entities.Tenant.GetSigningCA), whose certificate
// is read from KMS by tenant and key purpose and must match the KMS
// signer; only a record that selects the global default, or no tenant,
// takes the global CA's intermediate or root. Only an issuer positively
// absent (no record, an inactive record, or no global CA) is also an
// xkms.ErrCertNotFound; a storage or KMS failure is not, so the crypto
// policy lockout check refuses on it rather than skipping the tenant.
// With no tenant records (ACME disabled, or a storage factory that keeps
// none, as xkmsd's objstore), and for the system tenant with no record,
// no record selects an issuer: the error wraps xkms.ErrNotConfigured, and
// the caller's service-wide CA signs core issuance; ACME finalization
// refuses a named tenant's orders over such storage on its own.
// Algorithm discovery reads
// the issuer's key from it, so neither the in-memory CA cache nor a
// record's stale certificate decides the issuer.
func (s *TenantAwareAdminService) TenantIssuerCertificate(ctx context.Context, tenantID string) (*x509.Certificate, error) {
	if s == nil {
		return nil, ErrNoSigningCAAvailable
	}
	if tenantID != "" {
		if s.tenantDAO == nil {
			// No tenant records: ACME is disabled, or its storage factory
			// keeps none (objstore, which xkmsd uses), or the system tenant.
			// No record selects a tenant issuer, so core issuance
			// (SignCSR, IssueCertificate) keeps the caller's service-wide CA
			// (xkms.ErrNotConfigured). ACME finalization refuses a named
			// tenant's orders over such storage on its own
			// (handlers ErrTenantStorageUnsupported); that refusal is no
			// reason to refuse core issuance.
			return nil, fmt.Errorf("%w: %w: no tenant records", ErrNoSigningCAAvailable, xkms.ErrNotConfigured)
		}
		tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
		switch {
		case err != nil && !isNotFoundError(err):
			return nil, caerrors.StorageFailureError("admin: failed to load tenant record: %s", err)
		case (err != nil || tenant == nil) && tenantID == qrdbsdk.SystemTenantID:
			// The system tenant has no record of its own CA: the
			// service-wide CA signs its certificates.
			return nil, fmt.Errorf("%w: %w: the system tenant has no record", ErrNoSigningCAAvailable, xkms.ErrNotConfigured)
		case err != nil || tenant == nil:
			return nil, fmt.Errorf("%w: %w: %w: %s", ErrNoSigningCAAvailable, ErrTenantNotFound, xkms.ErrCertNotFound, tenantID)
		case !tenant.IsActive():
			return nil, fmt.Errorf("%w: %w: %w: %s", ErrNoSigningCAAvailable, ErrTenantSuspended, xkms.ErrCertNotFound, tenantID)
		}
		info := tenant.GetSigningCA(entities.CAPurposeGeneral)
		if !info.UseGlobalDefault {
			return s.tenantKMSIssuerCertificate(ctx, info)
		}
	}
	if s.AdminService == nil || s.ca == nil {
		return nil, fmt.Errorf("%w: %w: no global CA", ErrNoSigningCAAvailable, xkms.ErrCertNotFound)
	}
	if intermediate, err := s.ca.TrustedIntermediate(); err == nil && intermediate != nil {
		return intermediate, nil
	}
	root, err := s.ca.TrustedRoot()
	if err != nil || root == nil {
		return nil, ErrNoSigningCAAvailable
	}
	return root, nil
}

// tenantKMSIssuerCertificate reads the certificate of the tenant CA info
// selects from KMS by tenant and key purpose, and checks it against the
// KMS signer of the same purpose, as ACME finalization pairs them; any
// failure is an error wrapping ErrNoSigningCAAvailable.
func (s *TenantAwareAdminService) tenantKMSIssuerCertificate(ctx context.Context, info *entities.SigningCAInfo) (*x509.Certificate, error) {
	var purpose kms.KeyPurpose
	switch info.Type {
	case entities.SigningCATypeIntermediate:
		purpose = kms.KeyPurposeTenantIntermediateCA
	case entities.SigningCATypeRoot:
		purpose = kms.KeyPurposeTenantRootCA
	default:
		return nil, fmt.Errorf("%w: tenant %q signing CA type %q", ErrNoSigningCAAvailable, info.TenantID, info.Type)
	}
	if s.kmsService == nil {
		return nil, fmt.Errorf("%w: tenant %q: no KMS service holds the tenant CA", ErrNoSigningCAAvailable, info.TenantID)
	}
	signer, err := s.kmsService.GetSigningKey(ctx, info.TenantID, purpose)
	if err != nil || signer == nil {
		return nil, fmt.Errorf("%w: tenant %q CA signer: %v", ErrNoSigningCAAvailable, info.TenantID, err)
	}
	der, err := s.kmsService.GetCertificate(ctx, info.TenantID, purpose)
	if err != nil || len(der) == 0 {
		return nil, fmt.Errorf("%w: tenant %q CA certificate: %v", ErrNoSigningCAAvailable, info.TenantID, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: tenant %q CA certificate: %w", ErrNoSigningCAAvailable, info.TenantID, err)
	}
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(cert.PublicKey) {
		return nil, fmt.Errorf("%w: tenant %q CA signer does not match its certificate", ErrNoSigningCAAvailable, info.TenantID)
	}
	return cert, nil
}

// getTenantEABDAO returns a tenant-scoped EAB DAO.
func (s *TenantAwareAdminService) getTenantEABDAO(tenantID string) (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	if s.AdminService == nil || s.storageFactory == nil {
		return nil, caerrors.StorageFailureError("storage factory not available")
	}

	// Check if storage factory supports tenant-aware operations
	// The ACME server reads a "<tenant>:" key ID from the tenant's store
	// only, so a binding written to a shared store is never usable for
	// new-account: a factory that is not tenant-aware is refused.
	tenantAwareFactory, ok := s.storageFactory.(storage.TenantAwareFactory)
	if !ok {
		return nil, caerrors.StorageFailureError("storage factory is not tenant-aware: tenant EAB bindings need a per-tenant store")
	}
	scopedFactory, err := tenantAwareFactory.ForTenant(tenantID)
	if err != nil {
		return nil, err
	}
	return scopedFactory.ExternalAccountBindingDAO()
}

// generateEABKeyID generates a unique key identifier for an EAB.
func generateEABKeyID() (string, error) {
	// Generate 16 random bytes (128 bits of entropy)
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// Use base64url encoding without padding for URL-safe key ID
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// generateMACKey generates a random MAC key of the specified length.
func generateMACKey(length int) ([]byte, error) {
	key := make([]byte, length)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// isValidEABPurpose validates the EAB purpose.
func isValidEABPurpose(purpose string) bool {
	switch purpose {
	case entities.EABPurposeAccountBinding,
		entities.EABPurposeEndorse01,
		entities.EABPurposeEnroll01:
		return true
	default:
		return false
	}
}

// maxCAPurposeLen bounds an intermediate CA purpose, which names its key.
const maxCAPurposeLen = 64

// isValidCAPurpose reports whether purpose may name an intermediate CA: 1 to
// maxCAPurposeLen ASCII letters, digits, '-' or '_'. It holds no '/', ':' or
// '.', so the key name it becomes part of has no component a key reference
// could split off from the reserved tenant CA key prefix.
func isValidCAPurpose(purpose string) bool {
	if purpose == "" || len(purpose) > maxCAPurposeLen {
		return false
	}
	for _, c := range purpose {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// eabEntityToInfo converts an EAB entity to an EABInfo DTO.
func eabEntityToInfo(eab *entities.ExternalAccountBinding) *EABInfo {
	if eab == nil {
		return nil
	}

	info := &EABInfo{
		ID:                eab.ID,
		TenantID:          eab.TenantID,
		Status:            eab.Status,
		Purpose:           eab.Purpose,
		AccountID:         eab.AccountID,
		ExternalAccountID: eab.ExternalAccountID,
		Contact:           eab.Contact,
		CreatedAt:         eab.CreatedAt,
		CreatedBy:         eab.CreatedBy,
		UsedAt:            eab.UsedAt,
		ExpiresAt:         eab.ExpiresAt,
	}

	// Convert device info
	if eab.DeviceInfo != nil {
		info.DeviceInfo = &EABDeviceInfoDTO{
			DeviceID:           eab.DeviceInfo.DeviceID,
			Manufacturer:       eab.DeviceInfo.Manufacturer,
			Model:              eab.DeviceInfo.Model,
			EKPublicKeyHash:    eab.DeviceInfo.EKPublicKeyHash,
			HardwareID:         eab.DeviceInfo.HardwareID,
			TPMManufacturer:    eab.DeviceInfo.TPMManufacturer,
			TPMFirmwareVersion: eab.DeviceInfo.TPMFirmwareVersion,
			Metadata:           eab.DeviceInfo.Metadata,
		}
	}

	return info
}

// isNotFoundError checks if an error is a "not found" error.
func isNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	if qrdbsdk.IsDAONotFound(err) {
		return true
	}
	if qrdbsdk.IsErrorNotFound(err) {
		return true
	}
	errStr := err.Error()
	return errStr == "not found" ||
		errStr == "tenant not found" ||
		errStr == "storage: external account binding not found" ||
		errStr == "admin: external account binding not found"
}

// tenantEntityToInfo converts a Tenant entity to a TenantInfo DTO.
func tenantEntityToInfo(tenant *entities.Tenant) *TenantInfo {
	if tenant == nil {
		return nil
	}

	info := &TenantInfo{
		ID:                      tenant.ID,
		Name:                    tenant.Name,
		Status:                  tenant.Status,
		DefaultIntermediateCAID: tenant.DefaultIntermediateCAID,
		CreatedAt:               tenant.CreatedAt,
		UpdatedAt:               tenant.UpdatedAt,
		CreatedBy:               tenant.CreatedBy,
	}

	// Convert root CA info
	if tenant.RootCA != nil {
		info.RootCA = &TenantRootCAInfo{
			CommonName:   tenant.RootCA.CommonName,
			SerialNumber: tenant.RootCA.SerialNumber,
			KeyAlgorithm: tenant.RootCA.KeyAlgorithm,
			NotBefore:    tenant.RootCA.NotBefore,
			NotAfter:     tenant.RootCA.NotAfter,
			Status:       tenant.RootCA.Status,
			CreatedAt:    tenant.RootCA.CreatedAt,
		}
	}

	// Convert intermediate CA info
	if len(tenant.IntermediateCAs) > 0 {
		info.IntermediateCAs = make([]*TenantIntCAInfo, 0, len(tenant.IntermediateCAs))
		for _, intCA := range tenant.IntermediateCAs {
			info.IntermediateCAs = append(info.IntermediateCAs, &TenantIntCAInfo{
				ID:           intCA.ID,
				CommonName:   intCA.CommonName,
				SerialNumber: intCA.SerialNumber,
				ParentType:   intCA.ParentType,
				Purpose:      intCA.Purpose,
				KeyAlgorithm: intCA.KeyAlgorithm,
				NotBefore:    intCA.NotBefore,
				NotAfter:     intCA.NotAfter,
				Status:       intCA.Status,
				CreatedAt:    intCA.CreatedAt,
				UpdatedAt:    intCA.UpdatedAt,
			})
		}
	}

	// Convert settings
	if tenant.Settings != nil {
		info.Settings = tenantSettingsEntityToInfo(tenant.Settings)
	}

	return info
}

// tenantSettingsEntityToInfo converts TenantSettings entity to TenantSettingsInfo DTO.
func tenantSettingsEntityToInfo(settings *entities.TenantSettings) *TenantSettingsInfo {
	if settings == nil {
		return nil
	}
	waiveEvidence := settings.WaiveEndorseEvidence
	return &TenantSettingsInfo{
		MaxCertificates:         settings.MaxCertificates,
		MaxAccounts:             settings.MaxAccounts,
		AllowedKeyAlgorithms:    slices.Clone(settings.AllowedKeyAlgorithms),
		AllowedChallengeTypes:   slices.Clone(settings.AllowedChallengeTypes),
		CertificateValidityDays: settings.CertificateValidityDays,
		ComplianceConfig:        complianceConfigEntityToInfo(settings.ComplianceConfig),
		RequireEAB:              settings.RequireEAB,
		AllowEndorse01:          settings.AllowEndorse01,
		AllowEnroll01:           settings.AllowEnroll01,
		WaiveEndorseEvidence:    &waiveEvidence,
	}
}

// complianceConfigEntityToInfo converts a tenant's compliance settings to
// their DTO, in a copy of their own.
func complianceConfigEntityToInfo(config *entities.ComplianceConfig) *ComplianceConfigInfo {
	if config == nil {
		return nil
	}
	return &ComplianceConfigInfo{
		Enabled:             config.Enabled,
		RequireSignedReport: config.RequireSignedReport,
		CustomPolicyPath:    config.CustomPolicyPath,
		FailOpen:            config.FailOpen,
	}
}

// complianceConfigInfoToEntity converts the DTO of a tenant's compliance
// settings back, in a copy of their own.
func complianceConfigInfoToEntity(info *ComplianceConfigInfo) *entities.ComplianceConfig {
	if info == nil {
		return nil
	}
	return &entities.ComplianceConfig{
		Enabled:             info.Enabled,
		RequireSignedReport: info.RequireSignedReport,
		CustomPolicyPath:    info.CustomPolicyPath,
		FailOpen:            info.FailOpen,
	}
}

// tenantSettingsInfoToEntity converts TenantSettingsInfo DTO to TenantSettings entity.
func tenantSettingsInfoToEntity(info *TenantSettingsInfo) *entities.TenantSettings {
	if info == nil {
		return nil
	}
	return &entities.TenantSettings{
		MaxCertificates:         info.MaxCertificates,
		MaxAccounts:             info.MaxAccounts,
		AllowedKeyAlgorithms:    slices.Clone(info.AllowedKeyAlgorithms),
		AllowedChallengeTypes:   slices.Clone(info.AllowedChallengeTypes),
		CertificateValidityDays: info.CertificateValidityDays,
		ComplianceConfig:        complianceConfigInfoToEntity(info.ComplianceConfig),
		RequireEAB:              info.RequireEAB,
		AllowEndorse01:          info.AllowEndorse01,
		AllowEnroll01:           info.AllowEnroll01,
		WaiveEndorseEvidence:    info.WaiveEndorseEvidence != nil && *info.WaiveEndorseEvidence,
	}
}

// mergeTenantSettings is the settings an update stores: those of info, with
// the evidence waiver and the compliance settings kept from stored when info
// leaves them out, and the custom metadata, which info cannot carry, always.
func mergeTenantSettings(stored *entities.TenantSettings, info *TenantSettingsInfo) *entities.TenantSettings {
	settings := tenantSettingsInfoToEntity(info)
	if settings == nil || stored == nil {
		return settings
	}
	if info.WaiveEndorseEvidence == nil {
		settings.WaiveEndorseEvidence = stored.WaiveEndorseEvidence
	}
	if info.ComplianceConfig == nil {
		settings.ComplianceConfig = stored.ComplianceConfig
	}
	settings.CustomMetadata = stored.CustomMetadata
	return settings
}

// Ensure TenantAwareAdminService implements TenantAwareService interface.
var _ TenantAwareService = (*TenantAwareAdminService)(nil)

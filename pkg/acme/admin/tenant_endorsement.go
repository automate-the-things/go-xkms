package admin

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
)

const (
	problemBadRequest     = "urn:trusted-ca:error:bad-request"
	problemConflict       = "urn:trusted-ca:error:conflict"
	problemInternal       = "urn:trusted-ca:error:internal"
	problemNotImplemented = "urn:trusted-ca:error:not-implemented"
	// problemApprovalDenied is a host's hook denying an approval, told apart
	// from a caller without the permission (problemForbidden).
	problemApprovalDenied = "urn:trusted-ca:error:endorsement-denied"
)

// EndorsementApprovalStore keeps the approvals endorse-01 finalize takes
// (endorsement.ApprovalStore).
type EndorsementApprovalStore interface {
	Put(ctx context.Context, a endorsement.Approval) error
	// TakeApproval removes and returns the tenant's approval of the EK. The
	// approve route takes back an approval it cannot audit.
	TakeApproval(ctx context.Context, tenant string, ekSHA256 [sha256.Size]byte) (*endorsement.Approval, error)
}

var _ EndorsementApprovalStore = (*endorsement.ApprovalStore)(nil)

// ApproveEndorsementRequest is the body of POST /tenants/{id}/endorsements.
type ApproveEndorsementRequest struct {
	// Request is the endorsement request the device shows in its QR code
	// (endorsement.Request.Encode).
	Request string `json:"request"`
	// Basis is how the caller vouches for the device: "endorsed" (the
	// default when empty) is the caller's endorsement, "tofu" accepts the
	// EK of a node the caller bootstraps trust-on-first-use.
	Basis string `json:"basis,omitempty"`
}

// EndorsementApprovalResponse describes a stored approval.
type EndorsementApprovalResponse struct {
	Tenant     string    `json:"tenant"`
	Principal  string    `json:"principal"`
	EKSHA256   string    `json:"ek_sha256"`
	MAC        string    `json:"mac"`
	Basis      string    `json:"basis"`
	ApprovedAt time.Time `json:"approved_at"`
}

// WithEndorsementApprovals sets the store the approve route puts approvals
// in. Without one the route answers 501.
func (h *TenantHandlers) WithEndorsementApprovals(store EndorsementApprovalStore) *TenantHandlers {
	h.endorsements = store
	return h
}

// WithEndorsementApprovalHooks sets the host's hooks, asked before an approval
// is stored, and observers, told after it. An approval a hook denies or fails
// on is not stored.
func (h *TenantHandlers) WithEndorsementApprovalHooks(hooks *endorsement.ApprovalHooks) *TenantHandlers {
	h.approvalHooks = hooks
	return h
}

// WithAuditLogger sets the audit trail stored endorsement approvals are
// recorded in, naming the approver. Without one they are not audited.
func (h *TenantHandlers) WithAuditLogger(logger audit.AuditLogger) *TenantHandlers {
	h.auditLog = logger
	return h
}

// ApproveTenantEndorsement handles POST /api/v1/tenants/{id}/endorsements.
func (h *TenantHandlers) ApproveTenantEndorsement(w http.ResponseWriter, r *http.Request) {
	tenantID := mux.Vars(r)["id"]

	if !h.checkTenantAccess(w, r, "approve endorsement", tenantID) {
		return
	}
	if h.endorsements == nil {
		writeProblem(w, http.StatusNotImplemented, problemNotImplemented, "Endorsement approvals are not configured")
		return
	}

	var body ApproveEndorsementRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeProblem(w, http.StatusBadRequest, problemBadRequest, "Invalid request body")
		return
	}
	if body.Request == "" {
		writeProblem(w, http.StatusBadRequest, problemBadRequest, "request is required: the endorsement request the device shows")
		return
	}
	basis, err := endorsement.ParseBasis(body.Basis)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, problemBadRequest, `basis must be "endorsed" or "tofu"`)
		return
	}
	shown, err := endorsement.ParseRequest(body.Request)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, problemBadRequest, "Invalid endorsement request")
		return
	}

	// The caller is the endorser, or with basis tofu the admin who accepts
	// the EK of a node it bootstraps. The approval's tenant is the tenant the
	// route reaches, the one whose accounts' endorse-01 orders take it.
	caller := GetUserFromContext(r.Context())
	record := endorsement.Approve
	if basis == endorsement.BasisTOFU {
		record = endorsement.AcceptTOFU
	}
	approval, err := record(shown, endorsement.Endorser{Tenant: tenantID, Principal: caller.UserID}, h.now())
	if errors.Is(err, endorsement.ErrEmptyPrincipal) {
		writeProblem(w, http.StatusUnauthorized, problemUnauthorized, "The caller has no principal to record as endorser")
		return
	}
	if err != nil {
		writeProblem(w, http.StatusBadRequest, problemBadRequest, "Invalid endorsement request")
		return
	}

	err = h.approvalHooks.Ask(r.Context(), endorsement.ApprovalHookRequest{
		Request:  shown,
		Approver: endorsement.Endorser{Tenant: approval.Tenant, Principal: approval.Principal},
		Basis:    approval.Basis,
	})
	if err != nil {
		h.writeApprovalRefused(w, approval, err)
		return
	}

	if err := h.endorsements.Put(r.Context(), approval); err != nil {
		if errors.Is(err, endorsement.ErrApprovalExists) {
			writeProblem(w, http.StatusConflict, problemConflict, "This EK already has an approval waiting for its endorse-01 order")
			return
		}
		h.logger.Error("failed to store endorsement approval",
			slog.String("tenant", tenantID), slog.String("error", err.Error()))
		writeProblem(w, http.StatusInternalServerError, problemInternal, "Failed to store the endorsement approval")
		return
	}

	// The approval is stored: a caller that hangs up no longer stops its
	// audit record or the host's event.
	stored := context.WithoutCancel(r.Context())
	if err := h.auditApproval(audit.RequestContext(stored, r), approval); err != nil {
		h.logger.Error("endorsement approval not audited",
			slog.String("tenant", tenantID), slog.String("error", err.Error()))
		writeProblem(w, http.StatusInternalServerError, problemInternal, "Failed to audit the endorsement approval")
		return
	}
	h.notifyApproval(stored, shown, approval)

	h.logger.Info("endorsement approved",
		slog.String("tenant", tenantID),
		slog.String("principal", approval.Principal),
		slog.String("basis", approval.Basis.String()),
		slog.String("ek_sha256", hex.EncodeToString(approval.EKSHA256[:])))
	writeJSON(w, http.StatusCreated, EndorsementApprovalResponse{
		Tenant:     approval.Tenant,
		Principal:  approval.Principal,
		EKSHA256:   hex.EncodeToString(approval.EKSHA256[:]),
		MAC:        approval.MAC.String(),
		Basis:      approval.Basis.String(),
		ApprovedAt: approval.ApprovedAt,
	})
}

// writeApprovalRefused answers an approval the host's hooks did not allow:
// 403 with the host's reason for a deny, 500 for a hook that failed.
func (h *TenantHandlers) writeApprovalRefused(w http.ResponseWriter, approval endorsement.Approval, err error) {
	attrs := []any{
		slog.String("tenant", approval.Tenant),
		slog.String("principal", approval.Principal),
		slog.String("ek_sha256", hex.EncodeToString(approval.EKSHA256[:])),
		slog.String("error", err.Error()),
	}
	var denied *endorsement.ApprovalDeniedError
	if errors.As(err, &denied) {
		h.logger.Warn("endorsement approval denied by the host", attrs...)
		detail := "The host denied the endorsement approval"
		if denied.Reason != "" {
			detail += ": " + denied.Reason
		}
		writeProblem(w, http.StatusForbidden, problemApprovalDenied, detail)
		return
	}
	h.logger.Error("endorsement approval hook failed", attrs...)
	writeProblem(w, http.StatusInternalServerError, problemInternal, "The host could not decide on the endorsement approval")
}

// auditApproval records the stored approval with its approver as the actor.
// An approval that cannot be audited is taken back out of the store, so it
// does not stand unaudited.
func (h *TenantHandlers) auditApproval(ctx context.Context, approval endorsement.Approval) error {
	if h.auditLog == nil {
		return nil
	}
	ek := hex.EncodeToString(approval.EKSHA256[:])
	err := audit.HandleWriteFailure(h.logger, audit.EventEndorsementApproved,
		h.auditLog.LogWithContext(ctx, audit.EventEndorsementApproved,
			"admin:"+approval.Principal, "endorsement:"+ek, "approve", audit.ResultSuccess,
			map[string]interface{}{
				"tenant":    approval.Tenant,
				"approver":  approval.Principal,
				"ek_sha256": ek,
				"mac":       approval.MAC.String(),
				"basis":     approval.Basis.String(),
			}))
	if err == nil {
		return nil
	}
	if _, takeErr := h.endorsements.TakeApproval(ctx, approval.Tenant, approval.EKSHA256); takeErr != nil {
		return errors.Join(err, fmt.Errorf("take back the unaudited approval: %w", takeErr))
	}
	return err
}

// notifyApproval tells the host's observers of the stored approval, with the
// configuration the tenant holds for the device.
func (h *TenantHandlers) notifyApproval(ctx context.Context, shown endorsement.Request, approval endorsement.Approval) {
	if !h.approvalHooks.Observed() {
		return
	}
	event := endorsement.ApprovalEvent{Approval: approval, EKPublic: shown.EKPublic}
	event.DeviceConfiguration, event.DeviceConfigurationErr = h.approvedConfiguration(ctx, shown, approval.Tenant)
	if event.DeviceConfigurationErr != nil {
		h.logger.Error("failed to read the approved device's configuration",
			slog.String("tenant", approval.Tenant), slog.String("error", event.DeviceConfigurationErr.Error()))
	}
	h.approvalHooks.Notify(ctx, event)
}

// approvedConfiguration is the configuration tenant holds for the device that
// showed the request, or nil when it, or the host, holds none.
func (h *TenantHandlers) approvedConfiguration(ctx context.Context, shown endorsement.Request, tenant string) (*deviceconfig.DeviceConfiguration, error) {
	if h.deviceConfigurations == nil {
		return nil, nil
	}
	ek, err := x509.ParsePKIXPublicKey(shown.EKPublic)
	if err != nil {
		return nil, fmt.Errorf("parse the approved EK: %w", err)
	}
	cfg, err := h.deviceConfigurations.Lookup(ctx, tenant, ek, shown.MAC)
	if errors.Is(err, deviceconfig.ErrNoConfiguration) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up the device configuration: %w", err)
	}
	return cfg, nil
}

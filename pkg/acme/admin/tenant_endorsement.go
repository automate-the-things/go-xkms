package admin

import (
	"bytes"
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
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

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

// approvalStoreTimeout bounds each call of the approval store, and the lookup of
// the approved device's configuration. A caller that hangs up does not end one.
const approvalStoreTimeout = 5 * time.Second

// errApprovalUnknown reports an approval of which nobody can tell whether it
// is stored.
var errApprovalUnknown = errors.New("it is unknown whether the approval was stored")

// errNoApprovalRead is why an approval cannot be read back from a store that
// is no approvalReader.
var errNoApprovalRead = errors.New("the store has no read")

// errAnotherApproval is a read back that finds another approval of the EK.
var errAnotherApproval = errors.New("the EK has another approval")

// EndorsementApprovalStore keeps the approvals endorse-01 finalize takes
// (endorsement.ApprovalStore). When Put fails without an answer, the approval
// is read back with the store's ApprovalFor (as endorsement.ApprovalStore has
// it). Only finding it there settles the outcome: it is stored.
type EndorsementApprovalStore interface {
	Put(ctx context.Context, a endorsement.Approval) error
}

// approvalReader is an EndorsementApprovalStore that can be asked for the
// approval a tenant holds for an EK.
type approvalReader interface {
	ApprovalFor(ctx context.Context, tenant string, ekSHA256 [sha256.Size]byte) (*endorsement.Approval, error)
}

var (
	_ EndorsementApprovalStore = (*endorsement.ApprovalStore)(nil)
	_ approvalReader           = (*endorsement.ApprovalStore)(nil)
)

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

// WithAuditLogger sets the audit trail endorsement approvals are recorded in,
// naming the approver. An approval is recorded, and the logger flushed, before
// it is stored, and one that cannot be recorded is not stored. Without a logger
// they are not audited.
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
		Approver: endorsement.Endorser{Tenant: approval.Tenant, Principal: approval.Principal, Basis: approval.Basis},
		Basis:    approval.Basis,
	})
	if err != nil {
		h.writeApprovalRefused(w, approval, err)
		return
	}

	// The record is on disk before the approval is stored, so none stands
	// unaudited.
	// A caller that hangs up stops neither the records, the store, nor the
	// host's event.
	kept := context.WithoutCancel(r.Context())
	auditCtx := audit.RequestContext(kept, r)
	if err := h.auditApproval(auditCtx, approval, nil); err != nil {
		h.logger.Error("endorsement approval not audited, not stored",
			slog.String("tenant", tenantID), slog.String("error", err.Error()))
		// The success record may still reach the disk.
		h.auditNotStored(auditCtx, approval, err)
		writeProblem(w, http.StatusInternalServerError, problemInternal, "Failed to audit the endorsement approval")
		return
	}

	if err := h.storeApproval(kept, approval); err != nil {
		h.auditNotStored(auditCtx, approval, err)
		h.writeApprovalNotStored(w, approval, err)
		return
	}

	h.notifyApproval(kept, shown, approval)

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

// storeApproval stores approval; nil means it is stored. The error is Put's
// when Put says that it did not write: endorsement.ErrApprovalExists when the
// EK has an approval, or qrdbsdk.ErrKVNotApplied. When Put fails without
// telling, the approval is read back, and unless it is found the error is
// errApprovalUnknown: an endorse-01 order may have consumed it meanwhile, and
// another approval of the EK may have been stored after that.
func (h *TenantHandlers) storeApproval(ctx context.Context, approval endorsement.Approval) error {
	putCtx, cancelPut := context.WithTimeout(ctx, approvalStoreTimeout)
	defer cancelPut()
	putErr := h.endorsements.Put(putCtx, approval)
	if putErr == nil || errors.Is(putErr, endorsement.ErrApprovalExists) || errors.Is(putErr, qrdbsdk.ErrKVNotApplied) {
		return putErr
	}

	reader, ok := h.endorsements.(approvalReader)
	if !ok {
		return approvalUnknown(putErr, errNoApprovalRead)
	}
	readCtx, cancelRead := context.WithTimeout(ctx, approvalStoreTimeout)
	defer cancelRead()
	stored, readErr := reader.ApprovalFor(readCtx, approval.Tenant, approval.EKSHA256)
	if readErr != nil {
		return approvalUnknown(putErr, readErr)
	}
	if !sameApproval(*stored, approval) {
		return approvalUnknown(putErr, errAnotherApproval)
	}
	h.logger.Warn("the store failed, but the endorsement approval is stored",
		slog.String("tenant", approval.Tenant), slog.String("error", putErr.Error()))
	return nil
}

// approvalUnknown is errApprovalUnknown with what Put and the read back failed
// with.
func approvalUnknown(putErr, readErr error) error {
	return fmt.Errorf("%w: %w; read back: %w", errApprovalUnknown, putErr, readErr)
}

// sameApproval reports whether a and b are one admin's one approval, not two
// approvals of the same EK.
func sameApproval(a, b endorsement.Approval) bool {
	return a.EKSHA256 == b.EKSHA256 &&
		bytes.Equal(a.MAC, b.MAC) &&
		bytes.Equal(a.Nonce, b.Nonce) &&
		a.Principal == b.Principal &&
		a.Tenant == b.Tenant &&
		a.ApprovedAt.Equal(b.ApprovedAt) &&
		a.Basis == b.Basis
}

// writeApprovalNotStored answers an approval storeApproval returned err for:
// 409 when the EK already has one, else 500.
func (h *TenantHandlers) writeApprovalNotStored(w http.ResponseWriter, approval endorsement.Approval, err error) {
	unknown := errors.Is(err, errApprovalUnknown)
	if !unknown && errors.Is(err, endorsement.ErrApprovalExists) {
		writeProblem(w, http.StatusConflict, problemConflict, "This EK already has an approval waiting for its endorse-01 order")
		return
	}
	h.logger.Error("failed to store endorsement approval",
		slog.String("tenant", approval.Tenant), slog.String("error", err.Error()))
	detail := "Failed to store the endorsement approval"
	if unknown {
		detail = "It is unknown whether the endorsement approval was stored"
	}
	writeProblem(w, http.StatusInternalServerError, problemInternal, detail)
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

// auditNotStored records approval as a failure, after its success record, with
// reason: what kept it from being stored, or why that is unknown. The answer is
// an error already, so a record that may be missing is only logged.
func (h *TenantHandlers) auditNotStored(ctx context.Context, approval endorsement.Approval, reason error) {
	if err := h.auditApproval(ctx, approval, reason); err != nil {
		h.logger.Error("the failure record of an endorsement approval may be missing",
			slog.String("tenant", approval.Tenant), slog.String("error", err.Error()))
	}
}

// auditApproval records approval with its approver as the actor: as a success
// before it is stored, and as a failure with reason when that record may not be
// on disk, when the approval then was not stored, or when that is unknown. It
// returns once the record is on disk: the logger may only have queued it, so it
// is flushed.
func (h *TenantHandlers) auditApproval(ctx context.Context, approval endorsement.Approval, reason error) error {
	if h.auditLog == nil {
		return nil
	}
	ek := hex.EncodeToString(approval.EKSHA256[:])
	details := map[string]interface{}{
		"tenant":    approval.Tenant,
		"approver":  approval.Principal,
		"ek_sha256": ek,
		"mac":       approval.MAC.String(),
		"basis":     approval.Basis.String(),
	}
	result := audit.ResultSuccess
	if reason != nil {
		result = audit.ResultFailure
		details["reason"] = reason.Error()
	}
	err := h.auditLog.LogWithContext(ctx, audit.EventEndorsementApproved,
		"admin:"+approval.Principal, "endorsement:"+ek, "approve", result, details)
	if err == nil {
		err = h.auditLog.Flush()
	}
	return audit.HandleWriteFailure(h.logger, audit.EventEndorsementApproved, err)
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
	ctx, cancel := context.WithTimeout(ctx, approvalStoreTimeout)
	defer cancel()
	cfg, err := h.deviceConfigurations.Lookup(ctx, tenant, ek, shown.MAC)
	if errors.Is(err, deviceconfig.ErrNoConfiguration) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up the device configuration: %w", err)
	}
	return cfg, nil
}

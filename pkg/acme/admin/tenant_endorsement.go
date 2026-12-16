package admin

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
)

const (
	problemBadRequest     = "urn:trusted-ca:error:bad-request"
	problemConflict       = "urn:trusted-ca:error:conflict"
	problemInternal       = "urn:trusted-ca:error:internal"
	problemNotImplemented = "urn:trusted-ca:error:not-implemented"
)

// EndorsementApprovalStore keeps the approvals endorse-01 finalize takes
// (endorsement.ApprovalStore).
type EndorsementApprovalStore interface {
	Put(ctx context.Context, a endorsement.Approval) error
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

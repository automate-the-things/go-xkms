// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"context"
	"errors"
	"log/slog"
	"reflect"

	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// errEvidenceWaiverUnaudited refuses a change of WaiveEndorseEvidence on a
// service with no enabled audit trail: the change could not be recorded.
var errEvidenceWaiverUnaudited = errors.New("admin: the endorse-01 evidence waiver cannot be changed without an enabled audit trail")

// SetEvidenceWaiverControl wires what a change of a tenant's
// WaiveEndorseEvidence setting needs: the gate that decides the caller's
// acme_endorsements:waive_evidence permission, and the trail each change is
// recorded in with its old and new value. Until both are set, and while the
// trail is disabled, every change of the setting is refused; the other tenant
// settings are not affected.
func (s *TenantAwareAdminService) SetEvidenceWaiverControl(gate *PermissionGate, trail audit.AuditLogger) {
	s.waiverControl.Store(&evidenceWaiverControl{gate: gate, trail: trail})
}

// evidenceWaiverControl is what SetEvidenceWaiverControl wires. The zero value
// refuses every change.
type evidenceWaiverControl struct {
	gate  *PermissionGate
	trail audit.AuditLogger
}

// audited reports whether there is a trail that keeps what it is given. A nil
// pointer in the interface is no trail.
func (c evidenceWaiverControl) audited() bool {
	if c.trail == nil {
		return false
	}
	if v := reflect.ValueOf(c.trail); v.Kind() == reflect.Pointer && v.IsNil() {
		return false
	}
	return c.trail.Enabled()
}

// evidenceWaiverChange is one request's change of a tenant's
// WaiveEndorseEvidence setting.
type evidenceWaiverChange struct {
	service  *TenantAwareAdminService
	control  evidenceWaiverControl
	tenantID string

	// want is the requested value; nil when the request leaves the setting
	// out, which keeps the stored one.
	want *bool

	// refused is why the change was not permitted or not audited.
	refused error

	// recorded is set once the change is in the audit trail.
	recorded bool
}

func (s *TenantAwareAdminService) newEvidenceWaiverChange(tenantID string, settings *TenantSettingsInfo) *evidenceWaiverChange {
	change := &evidenceWaiverChange{service: s, tenantID: tenantID}
	if control := s.waiverControl.Load(); control != nil {
		change.control = *control
	}
	if settings != nil {
		change.want = settings.WaiveEndorseEvidence
	}
	return change
}

// waivesEvidence is the value of the setting in stored settings.
func waivesEvidence(settings *entities.TenantSettings) bool {
	return settings != nil && settings.WaiveEndorseEvidence
}

// permit refuses the change from old when the caller does not hold
// acme_endorsements:waive_evidence or no enabled trail records it. A request
// that leaves the setting as it is needs neither.
func (c *evidenceWaiverChange) permit(ctx context.Context, old bool) error {
	if c.want == nil || *c.want == old {
		return nil
	}
	if err := c.control.gate.Authorize(ctx, auth.ResourceACMEEndorsements, auth.ActionWaiveEvidence); err != nil {
		c.refused = err
		return err
	}
	if !c.control.audited() {
		c.refused = errEvidenceWaiverUnaudited
		return c.refused
	}
	return nil
}

// permitStored is permit against the record stored now, so a refused update
// is refused before any part of it is applied.
func (c *evidenceWaiverChange) permitStored(ctx context.Context) error {
	if c.want == nil || c.service.tenantDAO == nil {
		return nil
	}
	stored, err := c.service.tenantDAO.Get(ctx, entities.StringToEntityID(c.tenantID))
	if err != nil && !isNotFoundError(err) {
		return caerrors.StorageFailureError("admin: failed to read the tenant record: %s", err)
	}
	if err != nil || stored == nil {
		return c.permit(ctx, false)
	}
	return c.permit(ctx, waivesEvidence(stored.Settings))
}

// record permits the change from old and puts it in the audit trail, before
// it is stored. A change that cannot be audited is not made. A store that
// asks again after losing to a concurrent writer gets no second record.
func (c *evidenceWaiverChange) record(ctx context.Context, old bool) error {
	if err := c.permit(ctx, old); err != nil {
		return err
	}
	if c.want == nil || *c.want == old || c.recorded {
		return nil
	}
	if err := c.log(ctx, old, nil); err != nil {
		c.refused = err
		return err
	}
	c.recorded = true
	return nil
}

// notStored records that the audited change was then not stored.
func (c *evidenceWaiverChange) notStored(ctx context.Context, cause error) {
	if !c.recorded {
		return
	}
	if err := c.log(ctx, !*c.want, cause); err != nil {
		c.service.logger.Error("failed to audit an evidence waiver change that was not stored",
			slog.String("tenant_id", c.tenantID),
			slog.String("error", err.Error()))
	}
}

func (c *evidenceWaiverChange) log(ctx context.Context, old bool, cause error) error {
	details := map[string]interface{}{
		"tenant":    c.tenantID,
		"setting":   "waive_endorse_evidence",
		"old_value": old,
		"new_value": *c.want,
	}
	result := audit.ResultSuccess
	if cause != nil {
		result = audit.ResultFailure
		details["reason"] = cause.Error()
	}
	actor := "admin:"
	if identity := auth.GetIdentity(ctx); identity != nil {
		actor += identity.Subject
	}
	return audit.HandleWriteFailure(c.service.logger, audit.EventEvidenceWaiverChanged,
		c.control.trail.LogWithContext(ctx, audit.EventEvidenceWaiverChanged,
			actor, "tenant:"+c.tenantID, "waive_evidence", result, details))
}

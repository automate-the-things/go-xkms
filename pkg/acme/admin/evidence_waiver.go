// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// errEvidenceWaiverUnaudited refuses a change of WaiveEndorseEvidence on a
// service with no enabled audit trail: the change could not be recorded.
var errEvidenceWaiverUnaudited = errors.New("admin: the endorse-01 evidence waiver cannot be changed without an enabled audit trail")

// errEvidenceWaiverNoStore refuses a change of WaiveEndorseEvidence on a
// service with no tenant record store: nothing would keep the change.
var errEvidenceWaiverNoStore = errors.New("admin: the endorse-01 evidence waiver cannot be changed without a tenant record store")

// errEvidenceWaiverContended fails an update that names WaiveEndorseEvidence
// when another writer changed the setting while the update was applied.
var errEvidenceWaiverContended = errors.New("admin: the endorse-01 evidence waiver was changed by another request meanwhile")

// SetEvidenceWaiverControl wires what a change of a tenant's
// WaiveEndorseEvidence setting needs: the gate that decides the caller's
// acme_endorsements:waive_evidence permission, and the trail each change is
// recorded in with its old and new value. Until both are set, and while the
// trail is disabled, every change of the setting is refused; the other tenant
// settings are not affected.
func (s *TenantAwareAdminService) SetEvidenceWaiverControl(gate *PermissionGate, trail audit.AuditLogger) {
	s.waiverControl.Store(&evidenceWaiverControl{gate: gate, trail: trail, writing: &sync.Mutex{}})
}

// evidenceWaiverControl is what SetEvidenceWaiverControl wires. The zero value
// refuses every change.
type evidenceWaiverControl struct {
	gate  *PermissionGate
	trail audit.AuditLogger

	// writing holds one record's write and flush together: the trail answers
	// a lost event to whoever flushes next, which must be who wrote it.
	writing *sync.Mutex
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

	// old is the stored value the request was judged against.
	old bool

	// recorded is set once the audit trail took the change: a record of it
	// is, or may be, in the log.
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
// acme_endorsements:waive_evidence, no store keeps it or no enabled trail
// records it. A request that leaves the setting as it is needs none of them.
func (c *evidenceWaiverChange) permit(ctx context.Context, old bool) error {
	if c.want == nil || *c.want == old {
		return nil
	}
	if err := c.control.gate.Authorize(ctx, auth.ResourceACMEEndorsements, auth.ActionWaiveEvidence); err != nil {
		return err
	}
	if c.service.tenantDAO == nil {
		return errEvidenceWaiverNoStore
	}
	if !c.control.audited() {
		return errEvidenceWaiverUnaudited
	}
	return nil
}

// permitStored is permit against the record stored now, so a refused update
// is refused before any part of it is applied.
func (c *evidenceWaiverChange) permitStored(ctx context.Context) error {
	if c.want == nil {
		return nil
	}
	if c.service.tenantDAO == nil {
		return c.permit(ctx, c.old)
	}
	stored, err := c.service.tenantDAO.Get(ctx, entities.StringToEntityID(c.tenantID))
	if err != nil && !isNotFoundError(err) {
		return caerrors.StorageFailureError("admin: failed to read the tenant record: %s", err)
	}
	if err == nil && stored != nil {
		if stored.Status == entities.TenantStatusDeleted {
			return ErrTenantDeleted
		}
		c.old = waivesEvidence(stored.Settings)
	}
	return c.permit(ctx, c.old)
}

// record permits the change from old, the value the request is judged against,
// and puts it in the audit trail, on disk, before anything is stored. A change
// that cannot be audited is not made.
func (c *evidenceWaiverChange) record(ctx context.Context, old bool) error {
	c.old = old
	if err := c.permit(ctx, c.old); err != nil {
		return err
	}
	if c.want == nil || *c.want == c.old {
		return nil
	}
	if err := c.log(ctx, c.old, nil); err != nil {
		c.notStored(ctx, err)
		return err
	}
	return nil
}

// unchanged refuses to store the request over a setting another writer
// changed since the request was judged: neither the permission nor the audit
// record covers a change from the value stored now.
func (c *evidenceWaiverChange) unchanged(settings *entities.TenantSettings) error {
	if c.want != nil && waivesEvidence(settings) != c.old {
		return errEvidenceWaiverContended
	}
	return nil
}

// notStored records that the audited change was then not stored, also when
// the caller hung up meanwhile.
func (c *evidenceWaiverChange) notStored(ctx context.Context, cause error) {
	if !c.recorded {
		return
	}
	if err := c.log(context.WithoutCancel(ctx), c.old, cause); err != nil {
		c.service.logger.Error("failed to audit an evidence waiver change that was not stored",
			slog.String("tenant_id", c.tenantID),
			slog.String("error", err.Error()))
	}
}

// log writes the change to the audit trail and returns once it is on disk.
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
	c.control.writing.Lock()
	defer c.control.writing.Unlock()
	err := c.control.trail.LogWithContext(ctx, audit.EventEvidenceWaiverChanged,
		actor, "tenant:"+c.tenantID, "waive_evidence", result, details)
	if err == nil {
		c.recorded = true
		err = c.control.trail.Flush()
	}
	return audit.HandleWriteFailure(c.service.logger, audit.EventEvidenceWaiverChanged, err)
}

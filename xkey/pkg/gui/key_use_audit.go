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

package gui

import (
	"context"
	"strings"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/xkey/pkg/audit"
)

// keyUseOutcomeAllow is the outcome of an allowed key use.
const keyUseOutcomeAllow = "allow"

// keyUseAuditSink is the desktop app's key-use audit sink: it writes each
// key-use event into the app's audit store, the one its audit service
// queries, so the audit view shows every key use and the store keeps them.
type keyUseAuditSink struct {
	store audit.Store
}

// newKeyUseAuditSink returns the key-use sink that writes into store.
func newKeyUseAuditSink(store audit.Store) qrdbsdk.NodeAuditLogger {
	return &keyUseAuditSink{store: store}
}

// Emit writes ev into the store; a failed write fails the key use.
func (s *keyUseAuditSink) Emit(_ context.Context, ev qrdbsdk.NodeAuditEvent) error {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	details := make(map[string]any, len(ev.Attributes)+4)
	for k, v := range ev.Attributes {
		details[k] = v
	}
	details["actor"] = ev.Actor
	details["tenant_id"] = ev.TenantID
	details["resource"] = ev.Resource
	details["outcome"] = ev.Outcome
	entry := audit.Entry{
		Timestamp: ev.Timestamp,
		Operation: audit.OperationType(ev.Action),
		Backend:   attributeString(ev.Attributes, "backend"),
		KeyID:     attributeString(ev.Attributes, "key_id"),
		Success:   ev.Outcome == keyUseOutcomeAllow,
		Details:   details,
	}
	if !entry.Success {
		entry.Error = attributeString(ev.Attributes, "reason")
	}
	return s.store.Log(entry)
}

// Query returns the store's events that match f. The store pages by
// offset, so a cursor is not supported: the page is every match up to
// f.Limit.
func (s *keyUseAuditSink) Query(_ context.Context, f qrdbsdk.NodeAuditFilter) (*qrdbsdk.NodeAuditPage, error) {
	entries, err := s.store.Query(audit.QueryFilter{
		Operation: audit.OperationType(f.Action),
		Since:     f.From,
		Until:     f.To,
	})
	if err != nil {
		return nil, err
	}
	page := &qrdbsdk.NodeAuditPage{}
	for _, e := range entries {
		ev := qrdbsdk.NodeAuditEvent{
			Timestamp:  e.Timestamp,
			Action:     string(e.Operation),
			Actor:      attributeString(e.Details, "actor"),
			TenantID:   attributeString(e.Details, "tenant_id"),
			Resource:   attributeString(e.Details, "resource"),
			Outcome:    attributeString(e.Details, "outcome"),
			Attributes: make(map[string]any, len(e.Details)),
		}
		for k, v := range e.Details {
			switch k {
			case "actor", "tenant_id", "resource", "outcome":
			default:
				ev.Attributes[k] = v
			}
		}
		if (f.Actor != "" && ev.Actor != f.Actor) || (f.Resource != "" && ev.Resource != f.Resource) ||
			(f.TenantID != "" && ev.TenantID != f.TenantID) || !strings.HasPrefix(ev.Outcome, f.Outcome) {
			continue
		}
		page.Events = append(page.Events, ev)
		if f.Limit > 0 && len(page.Events) == f.Limit {
			break
		}
	}
	page.Total = len(page.Events)
	return page, nil
}

// Close leaves the store open: the app owns it.
func (s *keyUseAuditSink) Close() error { return nil }

// attributeString returns m[key] when it is a string, else "".
func attributeString(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

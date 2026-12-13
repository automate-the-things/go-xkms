// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"context"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// ClientSink returns the audit sink behind a host's qrdb client, or nil when
// the client is nil or its transport carries no audit logger.
func ClientSink(client *qrdbsdk.Client) qrdbsdk.NodeAuditLogger {
	if client == nil {
		return nil
	}
	ac := client.Audit()
	if ac == nil {
		return nil
	}
	return &clientSink{client: ac}
}

// clientSink adapts a client's AuditClient to the node audit logger shape.
// The host owns the underlying logger, so Close releases nothing.
type clientSink struct {
	client transport.AuditClient
}

func (c *clientSink) Emit(ctx context.Context, ev qrdbsdk.NodeAuditEvent) error {
	return c.client.EmitAudit(ctx, transport.AuditEvent(ev))
}

func (c *clientSink) Query(ctx context.Context, f qrdbsdk.NodeAuditFilter) (*qrdbsdk.NodeAuditPage, error) {
	page, err := c.client.QueryAudit(ctx, transport.AuditFilter{
		From:     f.From,
		To:       f.To,
		Actor:    f.Actor,
		Resource: f.Resource,
		Action:   f.Action,
		Outcome:  f.Outcome,
		TenantID: f.TenantID,
		Limit:    f.Limit,
		Cursor:   f.Cursor,
	})
	if err != nil {
		return nil, err
	}
	out := &qrdbsdk.NodeAuditPage{Next: page.Next, Total: page.Total}
	for _, ev := range page.Events {
		out.Events = append(out.Events, qrdbsdk.NodeAuditEvent(ev))
	}
	return out, nil
}

func (c *clientSink) Close() error { return nil }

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
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

type embeddedAuditReader interface {
	AuditLogger() QRDBNodeAuditLogger
}

func TestNewEmbeddedService_WiresAuditLogger(t *testing.T) {
	defer Reset()

	rec := &audittest.Recorder{}
	svc, err := NewEmbeddedService(EmbeddedServiceConfig{
		KeyDir:      t.TempDir(),
		AuditLogger: rec,
	})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	r, ok := svc.(embeddedAuditReader)
	if !ok {
		t.Fatalf("embedded servicer %T does not expose its audit logger", svc)
	}
	if got := r.AuditLogger(); got != rec {
		t.Errorf("AuditLogger() = %v, want the configured recorder %p", got, rec)
	}
}

func TestNewEmbeddedService_NoAuditLoggerLeavesItUnset(t *testing.T) {
	defer Reset()

	svc, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	r, ok := svc.(embeddedAuditReader)
	if !ok {
		t.Fatalf("embedded servicer %T does not expose its audit logger", svc)
	}
	if got := r.AuditLogger(); got != nil {
		t.Errorf("AuditLogger() = %v, want nil", got)
	}
}

// denyAllRBAC refuses every permission. The embedded interface is nil:
// only Authorize is reached on the path under test.
type denyAllRBAC struct{ qrdbtransport.RBACClient }

func (denyAllRBAC) Authorize(context.Context, *qrdbtransport.Identity, string, string) error {
	return &qrdbsdk.PermissionDeniedError{}
}

// unusedUsers and unusedInvites satisfy the service's configuration checks;
// a denied invite returns before either is called.
type unusedUsers struct{ qrdbtransport.UserClient }

type unusedInvites struct{ pkgxkms.InviteStore }

type embeddedUserService interface {
	SetAuthorizer(*auth.Authorizer)
	SetUserClients(qrdbtransport.UserClient, qrdbtransport.RoleClient)
	SetInviteStore(pkgxkms.InviteStore)
	CreateUser(context.Context, *transport.CreateUserRequest) (*transport.GetUserResponse, error)
}

func TestNewEmbeddedService_AuditedDecisionReachesLogger(t *testing.T) {
	defer Reset()

	rec := &audittest.Recorder{}
	svc, err := NewEmbeddedService(EmbeddedServiceConfig{
		KeyDir:      t.TempDir(),
		AuditLogger: rec,
	})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	us, ok := svc.(embeddedUserService)
	if !ok {
		t.Fatalf("embedded servicer %T does not expose user management", svc)
	}
	us.SetAuthorizer(auth.NewAuthorizer(denyAllRBAC{}))
	us.SetUserClients(unusedUsers{}, nil)
	us.SetInviteStore(unusedInvites{})

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "operator", TenantID: "tenant-1"})
	_, err = us.CreateUser(ctx, &transport.CreateUserRequest{Username: "erin", Email: "erin@example.com"})
	var denied *qrdbsdk.PermissionDeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("CreateUser() error = %v, want a PermissionDeniedError", err)
	}

	events := rec.Events()
	if len(events) != 1 {
		t.Fatalf("recorder holds %d events, want 1", len(events))
	}
	ev := events[0]
	if ev.Outcome != audit.OutcomeDeny || ev.Resource != "users" || ev.Action != "invite" || ev.Subject != "operator" {
		t.Errorf("event = %+v, want a users:invite denial for operator", ev)
	}
}

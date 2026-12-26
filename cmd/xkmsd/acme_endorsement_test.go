package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// startACMEServer keeps one endorsement approval store in the server
// datastore, and the admin tenant handlers take that same store: an approval
// the admin side puts is the one endorse-01 finalize takes (go-xkms#2616).
func TestStartACMEServer_SharesTheEndorsementApprovalStore(t *testing.T) {
	srv, _ := newEmbeddedQRDBServerWithCA(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{ACME: acmeSuccessConfig(t)}

	as, err := startACMEServer(srv, cfg, logger)
	if err != nil {
		t.Fatalf("startACMEServer: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := as.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	})

	store := as.EndorsementApprovals()
	if store == nil {
		t.Fatal("acmeServer.EndorsementApprovals() = nil, want the approval store endorse-01 finalize takes from")
	}
	adminSide := acmeEndorsementApprovals(as)
	if adminSide != store {
		t.Fatalf("admin tenant handlers take %v, want the ACME server's store %p", adminSide, store)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EK: %v", err)
	}
	req, err := endorsement.NewRequest(&key.PublicKey, net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x02}, rand.Reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	approval, err := endorsement.Approve(req, endorsement.Endorser{Tenant: "tenant-a", Principal: "admin-1"}, time.Now().UTC())
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	ctx := t.Context()
	if err := adminSide.Put(ctx, approval); err != nil {
		t.Fatalf("Put through the admin side: %v", err)
	}

	read, err := endorsement.NewApprovalStore(srv.Datastore().DAOFactory())
	if err != nil {
		t.Fatalf("NewApprovalStore over the server datastore: %v", err)
	}
	got, err := read.TakeApproval(ctx, "tenant-a", approval.EKSHA256)
	if err != nil {
		t.Fatalf("TakeApproval: %v", err)
	}
	if got == nil || got.Principal != "admin-1" {
		t.Fatalf("TakeApproval = %+v, want the approval admin-1 put", got)
	}
}

// With ACME disabled the admin tenant handlers get no store, not an
// interface holding a nil pointer, so the approve route answers 501.
func TestAcmeEndorsementApprovals_NilWithoutACME(t *testing.T) {
	if store := acmeEndorsementApprovals(nil); store != nil {
		t.Fatalf("acmeEndorsementApprovals(nil) = %#v, want nil", store)
	}
	if store := acmeEndorsementApprovals(&acmeServer{}); store != nil {
		t.Fatalf("acmeEndorsementApprovals(no store) = %#v, want nil", store)
	}
}

// approvalTrail is an audit trail that keeps who approved what.
type approvalTrail struct {
	audit.NoOpLogger
	got []string
}

func (l *approvalTrail) LogWithContext(_ context.Context, event audit.EventType, actor, _, _ string, _ audit.Result, _ map[string]interface{}) error {
	l.got = append(l.got, string(event)+" "+actor)
	return nil
}

// An approval made through the admin tenant handlers xkmsd builds is recorded
// in the ACME server's audit trail and names the approver (go-xkms#3645).
// With ACME disabled there is no trail and the approve route answers 501.
func TestNewTenantHandlers_AuditApprovalsInTheACMETrail(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EK: %v", err)
	}
	shown, err := endorsement.NewRequest(&key.PublicKey, net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x04}, rand.Reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	encoded, err := shown.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	body, err := json.Marshal(admin.ApproveEndorsementRequest{Request: encoded})
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	approve := func(acme *acmeServer) int {
		ctx := context.WithValue(t.Context(), admin.ContextKeyUser, &admin.AuthenticatedUser{UserID: "admin-1", TenantID: "tenant-a"})
		ctx = auth.WithIdentity(ctx, &auth.Identity{Subject: "admin-1", TenantID: "tenant-a"})
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/tenants/tenant-a/endorsements", strings.NewReader(string(body)))
		w := httptest.NewRecorder()
		newTenantHandlers(nil, acme, slog.New(slog.NewTextHandler(io.Discard, nil))).
			ApproveTenantEndorsement(w, mux.SetURLVars(req, map[string]string{"id": "tenant-a"}))
		return w.Code
	}

	store, err := endorsement.NewApprovalStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	if err != nil {
		t.Fatalf("NewApprovalStore: %v", err)
	}
	trail := &approvalTrail{}
	if code := approve(&acmeServer{endorsements: store, auditLog: trail}); code != http.StatusCreated {
		t.Fatalf("approve = %d, want 201", code)
	}
	if len(trail.got) != 1 || trail.got[0] != "ENDORSEMENT_APPROVED admin:admin-1" {
		t.Fatalf("audit trail = %q, want one ENDORSEMENT_APPROVED by admin:admin-1", trail.got)
	}

	if code := approve(nil); code != http.StatusNotImplemented {
		t.Fatalf("approve with ACME disabled = %d, want 501", code)
	}
}

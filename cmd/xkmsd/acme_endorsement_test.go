package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	"github.com/jeremyhahn/go-xkms/pkg/config"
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

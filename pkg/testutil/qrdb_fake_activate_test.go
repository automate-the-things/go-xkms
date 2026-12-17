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

package testutil

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

func createFakeUser(t *testing.T, f *QRDBFakeTransport, name string, pending bool) *qrdbtransport.User {
	t.Helper()
	u, err := f.CreateUser(context.Background(), &qrdbtransport.CreateUserRequest{
		Username: name, Email: name + "@example.test", Pending: pending,
	})
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", name, err)
	}
	return u
}

func requireNotPending(t *testing.T, err error, id uint64) *qrdbtransport.AccountNotPendingError {
	t.Helper()
	var np *qrdbtransport.AccountNotPendingError
	if !errors.As(err, &np) {
		t.Fatalf("err = %v, want *AccountNotPendingError", err)
	}
	if np.ID != id {
		t.Fatalf("AccountNotPendingError.ID = %d, want %d", np.ID, id)
	}
	return np
}

// The fake honours a pending create, as the real store does.
func TestQRDBFakeCreateUserPending(t *testing.T) {
	f := NewQRDBFakeTransport()
	if got := createFakeUser(t, f, "p", true).Lifecycle; got != string(qrdbsdk.LifecyclePending) {
		t.Fatalf("Lifecycle = %q, want pending", got)
	}
	u, err := f.CreateUser(context.Background(), &qrdbtransport.CreateUserRequest{
		Username: "d", Email: "d@example.test", Lifecycle: string(qrdbsdk.LifecycleDisabled),
	})
	if err != nil {
		t.Fatal(err)
	}
	if u.Lifecycle != string(qrdbsdk.LifecycleDisabled) {
		t.Fatalf("Lifecycle = %q, want disabled", u.Lifecycle)
	}
	if got := createFakeUser(t, f, "a", false).Lifecycle; got != string(qrdbsdk.LifecycleActive) {
		t.Fatalf("Lifecycle = %q, want active", got)
	}
}

func TestQRDBFakeActivatePending(t *testing.T) {
	ctx := context.Background()
	f := NewQRDBFakeTransport()
	p := createFakeUser(t, f, "p", true)

	u, err := f.ActivatePending(ctx, p.ID)
	if err != nil {
		t.Fatalf("ActivatePending: %v", err)
	}
	if u.Lifecycle != string(qrdbsdk.LifecycleActive) {
		t.Fatalf("Lifecycle = %q, want active", u.Lifecycle)
	}

	// Now active: refused, nothing changed.
	_, err = f.ActivatePending(ctx, p.ID)
	np := requireNotPending(t, err, p.ID)
	if np.Lifecycle != string(qrdbsdk.LifecycleActive) {
		t.Fatalf("AccountNotPendingError.Lifecycle = %q, want active", np.Lifecycle)
	}

	// Disabled: refused and left disabled.
	a := createFakeUser(t, f, "a", false)
	if err := f.DisableUser(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	_, err = f.ActivatePending(ctx, a.ID)
	requireNotPending(t, err, a.ID)
	got, _ := f.GetUser(ctx, a.ID)
	if got.Lifecycle != string(qrdbsdk.LifecycleDisabled) {
		t.Fatalf("refused activation changed lifecycle to %q", got.Lifecycle)
	}

	var nf *qrdbtransport.UserNotFoundError
	if _, err := f.ActivatePending(ctx, 9999); !errors.As(err, &nf) {
		t.Fatalf("unknown user: err = %v, want *UserNotFoundError", err)
	}
}

func TestQRDBFakeActivateWithCertBinding(t *testing.T) {
	ctx := context.Background()
	f := NewQRDBFakeTransport()
	p := createFakeUser(t, f, "p", true)

	u, err := f.ActivateWithCertBinding(ctx, p.ID, "tp-1", 0)
	if err != nil {
		t.Fatalf("ActivateWithCertBinding: %v", err)
	}
	if u.Lifecycle != string(qrdbsdk.LifecycleActive) {
		t.Fatalf("Lifecycle = %q, want active", u.Lifecycle)
	}
	bound, err := f.GetUserByCertThumbprint(ctx, "tp-1")
	if err != nil || bound.ID != p.ID {
		t.Fatalf("GetUserByCertThumbprint = %v, %v; want user %d", bound, err, p.ID)
	}

	// Active account: refused, and the second thumbprint is not bound.
	_, err = f.ActivateWithCertBinding(ctx, p.ID, "tp-2", 0)
	requireNotPending(t, err, p.ID)
	if _, err := f.GetUserByCertThumbprint(ctx, "tp-2"); err == nil {
		t.Fatal("a refused activation must bind nothing")
	}

	// Pending account that already holds a binding: refused.
	q := createFakeUser(t, f, "q", true)
	if _, err := f.AddCertBinding(ctx, q.ID, "tp-q", 0); err != nil {
		t.Fatal(err)
	}
	_, err = f.ActivateWithCertBinding(ctx, q.ID, "tp-q2", 0)
	np := requireNotPending(t, err, q.ID)
	if !np.HasCredential || np.Lifecycle != string(qrdbsdk.LifecyclePending) {
		t.Fatalf("AccountNotPendingError = %+v, want pending with credential", np)
	}
	got, _ := f.GetUser(ctx, q.ID)
	if got.Lifecycle != string(qrdbsdk.LifecyclePending) {
		t.Fatalf("refused activation changed lifecycle to %q", got.Lifecycle)
	}
}

// Of concurrent activations of one pending account exactly one succeeds.
func TestQRDBFakeActivateWithCertBindingConcurrentExactlyOne(t *testing.T) {
	ctx := context.Background()
	f := NewQRDBFakeTransport()
	p := createFakeUser(t, f, "p", true)

	const racers = 16
	var wins, refusals atomic.Int32
	var wg sync.WaitGroup
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.ActivateWithCertBinding(ctx, p.ID, "tp-"+idString(uint64(i)), 0)
			var np *qrdbtransport.AccountNotPendingError
			switch {
			case err == nil:
				wins.Add(1)
			case errors.As(err, &np):
				refusals.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || refusals.Load() != racers-1 {
		t.Fatalf("wins = %d, refusals = %d; want 1 and %d", wins.Load(), refusals.Load(), racers-1)
	}
}

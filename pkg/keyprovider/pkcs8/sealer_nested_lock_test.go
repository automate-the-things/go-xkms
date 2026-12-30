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

package pkcs8

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// nestedLockDeadline bounds each wait of a nested-lock test. It only turns a
// blocked call into a failure with a message; no order depends on it.
const nestedLockDeadline = 20 * time.Second

// gatedPassword parks the first Bytes call after arm: it closes entered and
// waits for release. decodeKey is what reads the password, so a test can hold
// a backend method where it decodes the stored key.
type gatedPassword struct {
	types.Password
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (p *gatedPassword) Bytes() []byte {
	if p.armed.CompareAndSwap(true, false) {
		close(p.entered)
		<-p.release
	}
	return p.Password.Bytes()
}

// requireWriterDuringDecode runs op, holds it where it decodes the key of
// attrs, and requires a DeleteKey of another key to finish meanwhile. There
// is no point between the read lock op would take and the one GetKey takes at
// which a test can hold it, so the test checks the cause instead: op may have
// no read lock of its own around GetKey. One it had would still be held at
// the decode, and the writer could not finish.
func requireWriterDuringDecode(t *testing.T, be *PKCS8Backend, gate *gatedPassword, op func() error) {
	t.Helper()
	ctx := context.Background()

	other := createEd25519Attrs("nested-lock-other.example")
	if _, err := be.GenerateKey(ctx, other); err != nil {
		t.Fatalf("GenerateKey(other): %v", err)
	}

	gate.armed.Store(true)
	opDone := make(chan error, 1)
	go func() { opDone <- op() }()
	select {
	case <-gate.entered:
	case err := <-opDone:
		t.Fatalf("the call returned before its key decode was held: %v", err)
	case <-time.After(nestedLockDeadline):
		t.Fatal("the call never reached its key decode")
	}

	writerDone := make(chan error, 1)
	go func() { writerDone <- be.DeleteKey(ctx, other) }()
	select {
	case err := <-writerDone:
		close(gate.release)
		if err != nil {
			t.Fatalf("DeleteKey(other): %v", err)
		}
	case <-time.After(nestedLockDeadline):
		close(gate.release)
		t.Fatal("a writer waited for the call's read lock: the call holds it around GetKey, which takes it again")
	}

	select {
	case err := <-opDone:
		if err != nil {
			t.Fatalf("the held call: %v", err)
		}
	case <-time.After(nestedLockDeadline):
		t.Fatal("the held call did not finish after its release")
	}
}

// newNestedLockBackend returns a backend holding one password-encrypted key,
// its attributes, and the gate on that password.
func newNestedLockBackend(t *testing.T) (*PKCS8Backend, *types.KeyAttributes, *gatedPassword) {
	t.Helper()
	created, err := NewBackend(&Config{KeyStorage: storage.New(), AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	be := created.(*PKCS8Backend)
	t.Cleanup(func() { _ = be.Close() })

	password, err := types.NewPassword([]byte("nested-lock-password"))
	if err != nil {
		t.Fatalf("NewPassword: %v", err)
	}
	gate := &gatedPassword{
		Password: password,
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
	}
	attrs := createEd25519Attrs("nested-lock-sealing.example")
	attrs.Password = gate
	if _, err := be.GenerateKey(context.Background(), attrs); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return be, attrs, gate
}

func TestSeal_HoldsNoLockAroundGetKey(t *testing.T) {
	be, attrs, gate := newNestedLockBackend(t)
	ctx := context.Background()
	plaintext := []byte("nested lock")

	var sealed *types.SealedData
	requireWriterDuringDecode(t, be, gate, func() (err error) {
		sealed, err = be.Seal(ctx, plaintext, &types.SealOptions{KeyAttributes: attrs})
		return err
	})

	got, err := be.Unseal(ctx, sealed, &types.UnsealOptions{KeyAttributes: attrs})
	if err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("Unseal = %q, want %q", got, plaintext)
	}
}

func TestUnseal_HoldsNoLockAroundGetKey(t *testing.T) {
	be, attrs, gate := newNestedLockBackend(t)
	ctx := context.Background()
	plaintext := []byte("nested lock")

	sealed, err := be.Seal(ctx, plaintext, &types.SealOptions{KeyAttributes: attrs})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	var got []byte
	requireWriterDuringDecode(t, be, gate, func() (err error) {
		got, err = be.Unseal(ctx, sealed, &types.UnsealOptions{KeyAttributes: attrs})
		return err
	})
	if !bytes.Equal(got, plaintext) {
		t.Errorf("Unseal = %q, want %q", got, plaintext)
	}
}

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

//go:build pkcs11

package pkcs11

import (
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"testing"
	"time"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// poolBeside opens another session pool on the backend's own context and slot.
func poolBeside(t *testing.T, b *Backend) *SessionPool {
	t.Helper()
	pool, err := NewSessionPool(b.p11ctx, b.Pool().SlotID(), softhsmtest.UserPIN, 1)
	require.NoError(t, err)
	return pool
}

// borrow checks a session out of the pool and holds it until giveBack is
// called, which calls the module once more and returns the borrower's error.
func borrow(t *testing.T, pool *SessionPool) (giveBack func() error) {
	t.Helper()
	borrowed, finish := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- pool.WithSession(func(session pkcs11.SessionHandle) error {
			close(borrowed)
			<-finish
			_, err := pool.Ctx().GenerateRandom(session, 8)
			return err
		})
	}()
	<-borrowed
	return func() error {
		close(finish)
		return <-done
	}
}

// poolChanges are the ways in which the pool of a working backend comes to an
// end.
var poolChanges = map[string]func(*testing.T, *Backend){
	"none":           func(*testing.T, *Backend) {},
	"SetSessionPool": func(t *testing.T, b *Backend) { b.SetSessionPool(poolBeside(t, b)) },
	"Login":          func(t *testing.T, b *Backend) { require.NoError(t, b.Login()) },
}

// TestBackend_SetSessionPool_RetiresTheOldPool: a key that holds the replaced
// pool answers with an error, before and after the module is gone, and the
// backend works on with the new pool.
func TestBackend_SetSessionPool_RetiresTheOldPool(t *testing.T) {
	b := newProvisionedBackend(t, "retired-pool")
	key, err := b.GenerateECDSA(&types.KeyAttributes{
		CN:            "retired-key",
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     types.StorePKCS11,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	})
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("message"))
	sign := func() error {
		_, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
		return err
	}

	b.SetSessionPool(b.Pool())
	require.NoError(t, sign(), "setting the same pool again closed it")

	b.SetSessionPool(poolBeside(t, b))
	require.ErrorIs(t, sign(), ErrSessionPoolClosed)
	_, err = b.GenerateRandom(8)
	require.NoError(t, err)

	require.NoError(t, b.Close())
	require.ErrorIs(t, sign(), ErrSessionPoolClosed)
	requireFinalized(t, softhsmtest.Library(t))
}

// TestBackend_SetSessionPool_LeavesAnotherOwnersPool: the backend does not
// close a replaced pool whose context it does not destroy.
func TestBackend_SetSessionPool_LeavesAnotherOwnersPool(t *testing.T) {
	owner := newProvisionedBackend(t, "owner")
	b, err := NewBackend(owner.Config())
	require.NoError(t, err)
	b.SetSessionPool(owner.Pool())
	b.SetSessionPool(poolBeside(t, owner))
	_, err = owner.GenerateRandom(8)
	require.NoError(t, err)
	require.NoError(t, b.Close())
	_, err = owner.GenerateRandom(8)
	require.NoError(t, err)
}

// TestBackend_Close_WaitsForBorrowers: the module stays until the last
// operation on any pool of the backend has ended.
func TestBackend_Close_WaitsForBorrowers(t *testing.T) {
	for name, change := range poolChanges {
		t.Run(name, func(t *testing.T) {
			b := newProvisionedBackend(t, "borrowed")
			giveBack := borrow(t, b.Pool())
			change(t, b)

			closed := make(chan error, 1)
			go func() { closed <- b.Close() }()
			select {
			case err := <-closed:
				t.Errorf("Close returned (%v) while an operation was running", err)
				closed <- err
			case <-time.After(100 * time.Millisecond):
			}
			require.NoError(t, giveBack(), "the module was gone before the operation ended")
			require.NoError(t, <-closed)
			requireFinalized(t, softhsmtest.Library(t))
		})
	}
}

// TestBackend_Close_DoesNotWaitForEver: Close gives up on an operation that
// does not end. It leaves the module to it, and a later Close closes it.
func TestBackend_Close_DoesNotWaitForEver(t *testing.T) {
	for name, change := range poolChanges {
		t.Run(name, func(t *testing.T) {
			b := newProvisionedBackend(t, "stuck")
			b.drainTimeout = 50 * time.Millisecond
			giveBack := borrow(t, b.Pool())
			change(t, b)

			for range 2 {
				require.ErrorIs(t, b.Close(), errOperationsRunning)
			}
			require.NoError(t, giveBack(), "the module was gone before the operation ended")
			require.NoError(t, b.Close())
			require.Nil(t, b.p11ctx)
			requireFinalized(t, softhsmtest.Library(t))
		})
	}
}

// TestBackend_Close_ReturnsWhatTheRetiredPoolAnswered: SetSessionPool has no
// result, so a session it could not close is reported by Close.
func TestBackend_Close_ReturnsWhatTheRetiredPoolAnswered(t *testing.T) {
	b := newProvisionedBackend(t, "close-error")
	old := b.Pool()
	session := <-old.pool
	require.NoError(t, old.ctx.CloseSession(session))
	old.pool <- session

	b.SetSessionPool(poolBeside(t, b))
	err := b.Close()
	require.True(t, isCKR(err, pkcs11.CKR_SESSION_HANDLE_INVALID), "got %v", err)
	require.NoError(t, b.Close())
}

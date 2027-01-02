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

package authenticator

import (
	"context"
	"errors"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/require"
)

// deleteHookBackend is a mockBackend that answers Delete of the keys in
// failures with the error given there.
type deleteHookBackend struct {
	*mockBackend
	failures map[string]error
}

func (d *deleteHookBackend) Delete(ctx context.Context, key string) error {
	if err := d.failures[key]; err != nil {
		return err
	}
	return d.mockBackend.Delete(ctx, key)
}

// newDeleteHookStorage returns a storage that holds credential 1 for
// first.example and credential 2 for second.example, with a ready index.
func newDeleteHookStorage(t *testing.T) (*BackendStorage, *deleteHookBackend, string) {
	t.Helper()
	backend := &deleteHookBackend{mockBackend: newMockBackend(), failures: map[string]error{}}
	firstKey := putStoredCredential(t, backend.mockBackend, createTestCredential(t, []byte{1}, "first.example", true))
	secondKey := putStoredCredential(t, backend.mockBackend, createTestCredential(t, []byte{2}, "second.example", true))
	backend.keys = []string{firstKey, secondKey}

	s, err := NewBackendStorage(backend, "test/")
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	s.WaitForIndex()
	return s, backend, firstKey
}

// TestBackendStorage_ClearReportsFailedDelete proves Clear returns the error of
// a delete that failed, still deletes the rest, and keeps the credential that
// is left in the index.
func TestBackendStorage_ClearReportsFailedDelete(t *testing.T) {
	t.Parallel()

	t.Run("delete fails", func(t *testing.T) {
		t.Parallel()
		s, backend, firstKey := newDeleteHookStorage(t)
		cause := errors.New("read-only volume")
		backend.failures[firstKey] = cause

		err := s.Clear()
		require.ErrorIs(t, err, ErrStorageError)
		require.ErrorIs(t, err, cause)

		_, err = s.Load([]byte{2})
		require.ErrorIs(t, err, ErrCredentialNotFound, "the other credential must still be deleted")
		require.False(t, s.HasCredentialsForRP("second.example"))

		creds, err := s.LoadByRPID("first.example")
		require.NoError(t, err)
		require.Len(t, creds, 1, "the credential that is left must stay visible")
	})

	t.Run("already gone", func(t *testing.T) {
		t.Parallel()
		s, backend, firstKey := newDeleteHookStorage(t)
		backend.failures[firstKey] = xkms.ErrStorageNotFound

		require.NoError(t, s.Clear(), "a credential that is already gone is not a failure")
		require.False(t, s.HasCredentialsForRP("first.example"))
	})
}

// TestHandleReset_ReportsFailedDelete proves a reset does not report success,
// and leaves the PIN state alone, while a credential could not be deleted.
func TestHandleReset_ReportsFailedDelete(t *testing.T) {
	t.Parallel()
	s, backend, firstKey := newDeleteHookStorage(t)

	auth, err := NewAuthenticator(&Config{
		UserPresenceHandler:    NewAutoGrantHandler(),
		AAGUID:                 DefaultAAGUID,
		SupportedAlgorithms:    []int{COSEAlgES256},
		MaxCredentials:         100,
		MaxResidentCredentials: 25,
		PINMinLength:           4,
		PINMaxRetries:          DefaultPINMaxRetries,
		Storage:                s,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = auth.Close() })
	auth.state.PINSet = true
	backend.failures[firstKey] = errors.New("read-only volume")

	_, err = auth.handleReset()
	require.ErrorIs(t, err, ErrStorageError)
	require.True(t, auth.state.PINSet, "a reset that failed must not drop the PIN")

	delete(backend.failures, firstKey)
	_, err = auth.handleReset()
	require.NoError(t, err)
	require.False(t, auth.state.PINSet)
}

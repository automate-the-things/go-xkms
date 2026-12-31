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

package credentials

import (
	"bytes"
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// fakeNodeCredentials records the calls NewNodeBacked's adapter forwards.
// Methods the adapter never calls fall through to the nil embedded
// interface and panic.
type fakeNodeCredentials struct {
	qrdbsdk.ServiceCredentialServicer
	strategy    string
	strategyErr error
	stored      map[string][]byte
	submitted   map[string][]byte
	deleted     []string
}

func (f *fakeNodeCredentials) CredentialStrategy(context.Context) (string, error) {
	return f.strategy, f.strategyErr
}

func (f *fakeNodeCredentials) CredentialStore(_ context.Context, name string, value []byte) error {
	f.stored[name] = value
	return nil
}

func (f *fakeNodeCredentials) CredentialSubmit(_ context.Context, name string, value []byte) error {
	f.submitted[name] = value
	return nil
}

func (f *fakeNodeCredentials) CredentialDelete(_ context.Context, name string) error {
	f.deleted = append(f.deleted, name)
	return nil
}

func (f *fakeNodeCredentials) CredentialRetrieveBuffer(_ context.Context, name string) (*secure.Buffer, error) {
	value, ok := f.stored[name]
	if !ok {
		return nil, ErrCredentialNotFound
	}
	return secure.NewBufferFromBytes(bytes.Clone(value))
}

func (f *fakeNodeCredentials) CredentialList(context.Context) ([]string, error) {
	names := make([]string, 0, len(f.stored))
	for n := range f.stored {
		names = append(names, n)
	}
	return names, nil
}

func newFakeNodeCredentials(strategy string) *fakeNodeCredentials {
	return &fakeNodeCredentials{strategy: strategy, stored: map[string][]byte{}, submitted: map[string][]byte{}}
}

func TestNewNodeBacked_RefusesNilNode(t *testing.T) {
	_, err := NewNodeBacked(context.Background(), nil)
	require.ErrorIs(t, err, ErrNilBarrier)
}

func TestNewNodeBacked_RefusesNonBarrierNode(t *testing.T) {
	_, err := NewNodeBacked(context.Background(), newFakeNodeCredentials(StrategyManual))
	require.ErrorIs(t, err, ErrInvalidStrategy)
}

func TestNewNodeBacked_ReturnsStrategyError(t *testing.T) {
	boom := errors.New("strategy unavailable")
	node := newFakeNodeCredentials(StrategyBarrier)
	node.strategyErr = boom
	_, err := NewNodeBacked(context.Background(), node)
	require.ErrorIs(t, err, boom)
}

func TestNewNodeBacked_ForwardsToTheNode(t *testing.T) {
	ctx := context.Background()
	node := newFakeNodeCredentials(StrategyBarrier)
	svc, err := NewNodeBacked(ctx, node)
	require.NoError(t, err)
	require.Equal(t, StrategyBarrier, svc.Strategy())

	require.NoError(t, svc.StoreCredential(ctx, "pin", []byte("1234")))
	require.Equal(t, []byte("1234"), node.stored["xkms-backend.pin"])

	require.NoError(t, svc.SubmitCredential(ctx, "auth", []byte("abcd")))
	require.Equal(t, []byte("abcd"), node.submitted["xkms-backend.auth"])

	names, err := svc.ListCredentials(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"pin"}, names)

	require.NoError(t, svc.DeleteCredential(ctx, "pin"))
	require.Equal(t, []string{"xkms-backend.pin"}, node.deleted)
}

// TestNewNodeBacked_NamesAreKeptApart: a backend credential and a platform
// secret of one name are two records of the node's store.
func TestNewNodeBacked_NamesAreKeptApart(t *testing.T) {
	ctx := context.Background()
	node := newFakeNodeCredentials(StrategyBarrier)
	node.stored["pin"] = []byte("the platform's")
	svc, err := NewNodeBacked(ctx, node)
	require.NoError(t, err)

	_, err = svc.RetrieveCredentialBuffer(ctx, "pin")
	require.ErrorIs(t, err, ErrCredentialNotFound, "the platform's secret is not a backend credential")

	require.NoError(t, svc.StoreCredential(ctx, "pin", []byte("the server's")))
	require.Equal(t, []byte("the platform's"), node.stored["pin"])
	buf, err := svc.RetrieveCredentialBuffer(ctx, "pin")
	require.NoError(t, err)
	defer buf.Destroy()
	same, err := buf.EqualBytes([]byte("the server's"))
	require.NoError(t, err)
	require.True(t, same)
}

// TestNewNodeBacked_ListReturnsBareNames: the list holds the server's names
// as the server uses them, and no other record of the store.
func TestNewNodeBacked_ListReturnsBareNames(t *testing.T) {
	ctx := context.Background()
	node := newFakeNodeCredentials(StrategyBarrier)
	node.stored["db-password"] = []byte("the platform's")
	svc, err := NewNodeBacked(ctx, node)
	require.NoError(t, err)

	journal := InternalPrefix + "backend-pin-custody.pin"
	require.NoError(t, svc.StoreCredential(ctx, "pin", []byte("1234")))
	require.NoError(t, svc.StoreCredential(ctx, journal, []byte("sealed")))
	require.Contains(t, node.stored, journal, "an internal record keeps its name")

	names, err := svc.ListCredentials(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"pin", journal}, names)
}

func TestInternal(t *testing.T) {
	for name, want := range map[string]bool{
		"xkms-backend.pin":      true,
		"xkms-internal.journal": true,
		" xkms-backend.pin":     true,
		"pin":                   false,
		"xkms-backend":          false,
		"my.xkms-backend.pin":   false,
	} {
		require.Equal(t, want, Internal(name), "Internal(%q)", name)
	}
}

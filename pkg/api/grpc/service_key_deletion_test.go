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

package grpc

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// keyDeletionServer serves the real Service with a key-policy store and one
// generated ECDSA key "signer".
func keyDeletionServer(t *testing.T) (*Service, pb.KeystoreServiceClient) {
	t.Helper()
	service, client := keyVersionServer(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	service.xkmsService.SetKeyPolicyStore(store)
	_, err = client.GenerateKey(context.Background(), &pb.GenerateKeyRequest{KeyId: "signer", Backend: "software", KeyType: "signing", Algorithm: "ecdsa"})
	require.NoError(t, err)
	return service, client
}

// TestKeyDeletionRPCs_ScheduleAndCancel schedules and cancels a deletion
// through pbconv.KeyManagementClient and reads the deletion date back in
// the key's metadata.
func TestKeyDeletionRPCs_ScheduleAndCancel(t *testing.T) {
	_, client := keyDeletionServer(t)
	ctx := context.Background()
	c := pbconv.KeyManagementClient{Client: client}
	signer := &transport.KeyManagementRequest{Backend: "software", KeyID: "signer"}

	before := time.Now().Unix()
	window := int64(keypolicy.MinDeletionWindow / time.Second)
	scheduled, err := c.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer", WindowSeconds: window})
	require.NoError(t, err)
	assert.Equal(t, "signer", scheduled.KeyID)
	assert.Equal(t, transport.KeyStatusPendingDeletion, scheduled.Status)
	assert.GreaterOrEqual(t, scheduled.DeletionDate, before+window)
	assert.LessOrEqual(t, scheduled.DeletionDate, time.Now().Unix()+window)
	assert.NotZero(t, scheduled.Timestamp)

	meta, err := c.GetKeyMetadata(ctx, signer)
	require.NoError(t, err)
	assert.Equal(t, transport.KeyStatusPendingDeletion, meta.Metadata.Status)
	assert.Equal(t, scheduled.DeletionDate, meta.Metadata.DeletionDate)

	cancelled, err := c.CancelKeyDeletion(ctx, signer)
	require.NoError(t, err)
	assert.Equal(t, "signer", cancelled.KeyID)
	assert.Equal(t, transport.KeyStatusEnabled, cancelled.Status)
	assert.Zero(t, cancelled.DeletionDate)

	meta, err = c.GetKeyMetadata(ctx, signer)
	require.NoError(t, err)
	assert.Equal(t, transport.KeyStatusEnabled, meta.Metadata.Status)
	assert.Zero(t, meta.Metadata.DeletionDate)
}

// TestKeyDeletionRPCs_Refusals proves a short window, a cancel without a
// pending deletion and a missing key are refused over the wire, and that
// the RPCs answer Unavailable when no service is wired.
func TestKeyDeletionRPCs_Refusals(t *testing.T) {
	_, client := keyDeletionServer(t)
	ctx := context.Background()
	c := pbconv.KeyManagementClient{Client: client}

	_, err := c.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer", WindowSeconds: 3600})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = c.CancelKeyDeletion(ctx, &transport.KeyManagementRequest{Backend: "software", KeyID: "signer"})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	_, err = c.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer"})
	require.NoError(t, err)
	_, err = c.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer"})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	_, err = c.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "missing"})
	require.Error(t, err)
	assert.NotEqual(t, codes.Unimplemented, status.Code(err))

	_, err = c.ScheduleKeyDeletion(ctx, nil)
	assert.ErrorIs(t, err, pbconv.ErrNilRequest)
	_, err = c.CancelKeyDeletion(ctx, nil)
	assert.ErrorIs(t, err, pbconv.ErrNilRequest)

	s := NewService(nil, nil, nil)
	_, err = s.ScheduleKeyDeletion(ctx, &pb.ScheduleKeyDeletionRequest{KeyId: "signer"})
	assert.Equal(t, codes.Unavailable, status.Code(err))
	_, err = s.CancelKeyDeletion(ctx, &pb.CancelKeyDeletionRequest{KeyId: "signer"})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

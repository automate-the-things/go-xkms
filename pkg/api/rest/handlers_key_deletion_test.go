package rest

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

func TestKeyDeletionREST_ScheduleAndCancel(t *testing.T) {
	f := newKeyManagementRESTFixture(t)
	ctx := context.Background()
	c := wire.KeyManagementClient{Do: f.do}
	signer := &transport.KeyManagementRequest{Backend: "software", KeyID: "signer"}

	before := time.Now().Unix()
	window := int64(keypolicy.MinDeletionWindow / time.Second)
	scheduled, err := c.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer", WindowSeconds: window})
	require.NoError(t, err)
	assert.Equal(t, "signer", scheduled.KeyID)
	assert.Equal(t, transport.KeyStatusPendingDeletion, scheduled.Status)
	assert.GreaterOrEqual(t, scheduled.DeletionDate, before+window)
	assert.LessOrEqual(t, scheduled.DeletionDate, time.Now().Unix()+window)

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

func TestKeyDeletionREST_DefaultWindow(t *testing.T) {
	f := newKeyManagementRESTFixture(t)
	c := wire.KeyManagementClient{Do: f.do}

	before := time.Now().Unix()
	scheduled, err := c.ScheduleKeyDeletion(context.Background(), &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)
	assert.Equal(t, transport.KeyStatusPendingDeletion, scheduled.Status)
	assert.GreaterOrEqual(t, scheduled.DeletionDate, before+int64(keypolicy.DefaultDeletionWindow/time.Second))
}

func TestKeyDeletionREST_Refusals(t *testing.T) {
	f := newKeyManagementRESTFixture(t)
	ctx := context.Background()
	c := wire.KeyManagementClient{Do: f.do}

	_, err := c.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer", WindowSeconds: 3600})
	require.Error(t, err)
	_, err = c.CancelKeyDeletion(ctx, &transport.KeyManagementRequest{Backend: "software", KeyID: "signer"})
	require.Error(t, err)
	_, err = c.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "missing"})
	require.Error(t, err)

	_, err = c.ScheduleKeyDeletion(ctx, nil)
	assert.ErrorIs(t, err, wire.ErrNilRequest)
	_, err = c.CancelKeyDeletion(ctx, nil)
	assert.ErrorIs(t, err, wire.ErrNilRequest)
}

func TestKeyDeletionREST_RefusalStatuses(t *testing.T) {
	f := newKeyManagementRESTFixture(t)
	path := wire.KeyActionPath("signer", wire.DeletionAction) + "?backend=software"

	w := f.serve(http.MethodPost, path, `{"backend":"software","key_id":"signer","window_seconds":3600}`)
	assert.Equal(t, http.StatusBadRequest, w.Code, "short window: %s", w.Body.String())

	w = f.serve(http.MethodDelete, path, "")
	assert.Equal(t, http.StatusConflict, w.Code, "cancel without pending deletion: %s", w.Body.String())

	w = f.serve(http.MethodPost, path, `{"backend":"software","key_id":"signer"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = f.serve(http.MethodPost, path, `{"backend":"software","key_id":"signer"}`)
	assert.Equal(t, http.StatusConflict, w.Code, "duplicate schedule: %s", w.Body.String())
}

package xkms

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/staticpw"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// racingContext runs race once, when the caller's identity is read: in a
// delete that is the ownership check, after the entry was looked up and before
// it is deleted.
type racingContext struct {
	context.Context
	race func()
}

func (c *racingContext) Value(key any) any {
	value := c.Context.Value(key)
	if _, ok := value.(*auth.Identity); ok && c.race != nil {
		race := c.race
		c.race = nil
		race()
	}
	return value
}

// TestPasswordDelete_DeletesOnlyTheEntryItChecked proves the ownership check
// covers the entry that is deleted: when the name comes to mean another
// owner's entry in between, that entry stays.
func TestPasswordDelete_DeletesOnlyTheEntryItChecked(t *testing.T) {
	svc, _, _ := setupServiceWithProviders(t)
	stored, err := staticpw.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetPasswordStore(stored)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "tenant-1"})
	add := func(owner string) {
		require.NoError(t, stored.Add(&staticpw.StaticPassword{Name: "team-entry", Password: "p", Shared: true, OwnerID: owner}))
	}
	request := &transport.PasswordDeleteRequest{ID: "team-entry"}

	add("alice")
	racing := &racingContext{Context: ctx, race: func() {
		require.NoError(t, stored.Delete("team-entry"))
		add("bob")
	}}
	var conflict *staticpw.ConflictError
	require.ErrorAs(t, svc.PasswordDelete(racing, request), &conflict)
	require.Nil(t, racing.race, "the entry changed between the check and the delete")
	left, err := stored.Get("team-entry")
	require.NoError(t, err)
	assert.Equal(t, "bob", left.OwnerID)

	require.ErrorIs(t, svc.PasswordDelete(ctx, request), staticpw.ErrNotOwner)
	_, err = stored.Get("team-entry")
	require.NoError(t, err)

	require.NoError(t, stored.Delete("team-entry"))
	add("alice")
	require.NoError(t, svc.PasswordDelete(ctx, request))
	require.ErrorIs(t, svc.PasswordDelete(ctx, request), staticpw.ErrPasswordNotFound)
}

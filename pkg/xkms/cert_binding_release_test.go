package xkms

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// TestCertBinding_QRDB_DeletedUserReleasesThumbprint pins that a certificate
// thumbprint belongs to one user while that user exists, and that deleting the
// user frees it for another as soon as the delete returns.
func TestCertBinding_QRDB_DeletedUserReleasesThumbprint(t *testing.T) {
	n := newInviteQRDBNode(t)
	ctx, err := n.ServiceContext(context.Background())
	require.NoError(t, err)
	users := n.Client().Users()

	create := func(name string) *qrdbtransport.User {
		t.Helper()
		email := name + "@cert-binding.example.com"
		u, err := users.CreateUser(ctx, &qrdbtransport.CreateUserRequest{
			Username: email, Email: email, Name: name, TenantID: qrdbInviteTenant,
		})
		require.NoError(t, err)
		return u
	}
	first, second := create("first"), create("second")

	digest := sha256.Sum256([]byte("cert-binding-release"))
	thumbprint := base64.RawURLEncoding.EncodeToString(digest[:])

	_, err = users.AddCertBinding(ctx, first.ID, thumbprint, 0)
	require.NoError(t, err)
	_, err = users.AddCertBinding(ctx, second.ID, thumbprint, 0)
	require.ErrorContains(t, err, "already bound")

	require.NoError(t, users.DeleteUser(ctx, first.ID))

	_, err = users.AddCertBinding(ctx, second.ID, thumbprint, 0)
	require.NoError(t, err)
	bound, err := users.GetUserByCertThumbprint(ctx, thumbprint)
	require.NoError(t, err)
	require.Equal(t, second.ID, bound.ID)
}

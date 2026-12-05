package rest

import (
	"context"
	"crypto/rand"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// sshTildeA is a caller whose subject, and so whose user-scope owner, is
// "~": a valid owner name that must never stand for an omitted owner.
var sshTildeA = &auth.Identity{Subject: "~", TenantID: sshTenantA}

// An explicit owner "~" names the key stored under "~", never the caller's
// own key, and an omitted owner travels on a route no owner can produce.
func TestSSHREST_ExplicitTildeOwnerIsNotTheCaller(t *testing.T) {
	client := newSSHTenancyClient(t)
	tildeKey, err := client.Keys().Generate(sshAs(sshTildeA), sdkssh.GenerateRequest{
		Scope: "user", Owner: "~", Name: "laptop", Algorithm: "ed25519",
	})
	require.NoError(t, err)
	aliceKey, err := client.Keys().Generate(sshAs(sshAliceA), sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "laptop", Algorithm: "ed25519",
	})
	require.NoError(t, err)

	mw := &sshTokenAuth{
		next:   sshRESTRouter(t, client),
		tokens: map[string]*auth.Identity{"alice-token": sshAliceA, "tilde-token": sshTildeA},
	}
	srv := httptest.NewServer(mw)
	t.Cleanup(srv.Close)
	sdkAs := func(token string) sdkssh.Client {
		c, err := sdkssh.NewREST(sdkssh.RESTOptions{BaseURL: srv.URL, HTTPClient: srv.Client(), AuthToken: token})
		require.NoError(t, err)
		return c
	}
	ctx := context.Background()
	alice, tilde := sdkAs("alice-token"), sdkAs("tilde-token")

	// alice naming owner "~" must not reach her own key.
	_, err = alice.Keys().Get(ctx, sdkssh.GetKeyRequest{Scope: "user", Owner: "~", Name: "laptop"})
	assert.Error(t, err, "alice naming owner ~ must not get her own key")
	_, err = alice.Keys().ExportPublic(ctx, sdkssh.ExportRequest{Scope: "user", Owner: "~", Name: "laptop"})
	assert.Error(t, err, "alice naming owner ~ must not export her own key")

	// An omitted owner reaches the caller's key.
	pub, err := alice.Keys().ExportPublic(ctx, sdkssh.ExportRequest{Scope: "user", Name: "laptop"})
	require.NoError(t, err)
	assert.Equal(t, aliceKey.Fingerprint, pub.Fingerprint)

	// The owner "~" round-trips get, export, sign and delete.
	got, err := tilde.Keys().Get(ctx, sdkssh.GetKeyRequest{Scope: "user", Owner: "~", Name: "laptop"})
	require.NoError(t, err)
	assert.Equal(t, tildeKey.Fingerprint, got.Fingerprint)
	pub, err = tilde.Keys().ExportPublic(ctx, sdkssh.ExportRequest{Scope: "user", Owner: "~", Name: "laptop"})
	require.NoError(t, err)
	assert.Equal(t, tildeKey.Fingerprint, pub.Fingerprint)
	signer, err := tilde.Keys().Signer(ctx, sdkssh.GetKeyRequest{Scope: "user", Owner: "~", Name: "laptop"})
	require.NoError(t, err)
	data := make([]byte, 64)
	_, err = rand.Read(data)
	require.NoError(t, err)
	sig, err := signer.Sign(rand.Reader, data)
	require.NoError(t, err)
	stored, _, _, _, err := gossh.ParseAuthorizedKey([]byte(tildeKey.PublicKey))
	require.NoError(t, err)
	require.NoError(t, stored.Verify(data, sig))
	require.NoError(t, tilde.Keys().Delete(ctx, sdkssh.DeleteKeyRequest{Scope: "user", Owner: "~", Name: "laptop"}))
	_, err = tilde.Keys().Get(ctx, sdkssh.GetKeyRequest{Scope: "user", Owner: "~", Name: "laptop"})
	assert.Error(t, err, "the deleted ~ key is gone")

	paths := mw.admitted()
	assert.Contains(t, paths, "/xkms/v1/ssh/keys/user/~/laptop/public")
	assert.Contains(t, paths, "/xkms/v1/ssh/caller/keys/user/laptop/public")
}

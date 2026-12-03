package rest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// An authorized-key lookup with an omitted owner reaches the caller's
// entry over REST, even behind a front end that cleans the request path
// (merging "//") before routing: the omitted owner travels on the caller
// route, never as an empty path segment.
func TestSSHREST_OmittedOwnerAuthorizedKeyLookup(t *testing.T) {
	client := newSSHTenancyClient(t)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshPub, err := gossh.NewPublicKey(pub)
	require.NoError(t, err)
	line := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(sshPub)))
	require.NoError(t, client.AuthorizedKeys().Add(sshAs(sshAliceA), sdkssh.AddAuthorizedKeyRequest{
		Scope: "user", Owner: "alice", Name: "laptop", Line: line,
	}))

	mw := &sshTokenAuth{
		next:   sshRESTRouter(t, client),
		tokens: map[string]*auth.Identity{"alice-token": sshAliceA},
	}
	cleaning := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = path.Clean(r.URL.Path)
		r.URL.RawPath = ""
		mw.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(cleaning)
	t.Cleanup(srv.Close)
	alice, err := sdkssh.NewREST(sdkssh.RESTOptions{BaseURL: srv.URL, HTTPClient: srv.Client(), AuthToken: "alice-token"})
	require.NoError(t, err)

	got, err := alice.AuthorizedKeys().Get(context.Background(), "user", "", "laptop")
	require.NoError(t, err, "an omitted-owner authorized-key lookup must reach the caller's entry")
	assert.Equal(t, "alice", got.Owner)
	assert.Contains(t, mw.admitted(), "/xkms/v1/ssh/caller/authorized-keys/user/laptop")
}

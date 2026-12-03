package tenancy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// An authorized-key or host-pin Add needs an explicit owner, like every
// other write: the caller default is for lookup and signing only, so an
// ownerless Add is refused and stores nothing.
func TestAdd_OmittedOwnerRefused(t *testing.T) {
	c, _ := newTestClient(t, false)
	line, _ := publicLine(t)

	err := c.AuthorizedKeys().Add(as(aliceA), sdkssh.AddAuthorizedKeyRequest{Scope: "user", Name: "laptop", Line: line})
	require.Error(t, err, "an ownerless authorized-key Add was accepted")
	_, err = c.AuthorizedKeys().Get(as(aliceA), "user", "alice", "laptop")
	assert.Error(t, err, "an ownerless authorized-key Add stored a key")

	err = c.KnownHosts().Add(as(aliceA), sdkssh.AddKnownHostRequest{Scope: "user", Host: "h.example.com", PublicKey: line})
	require.Error(t, err, "an ownerless host-pin Add was accepted")
	pins, err := c.KnownHosts().List(as(aliceA), sdkssh.ListKnownHostsRequest{Scope: "user", Owner: "alice"})
	require.NoError(t, err)
	assert.Empty(t, pins, "an ownerless host-pin Add stored a pin")
}

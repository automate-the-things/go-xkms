package tenancy

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// A user key dialled with both owners omitted and service-scope pins is
// refused as the network clients refuse it: the omitted key owner binds to
// the caller only after the pin owner is resolved from the request as sent.
func TestSessionDial_OmittedOwnersServicePinsRefused(t *testing.T) {
	c, _ := newTestClient(t, false)

	_, err := c.Session().Dial(as(aliceA), sdkssh.SessionDialRequest{
		KeyScope: "user", KeyName: "k", HostKeyScope: "service",
		Host: "127.0.0.1", Port: 1, User: "u", TimeoutSeconds: 1,
	})
	var invalid *sdkssh.InvalidRequestError
	require.True(t, errors.As(err, &invalid), "dial = %v, want InvalidRequestError", err)
}

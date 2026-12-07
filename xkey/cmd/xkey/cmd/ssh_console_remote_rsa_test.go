package cmd

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// sha1OnlyRemoteSigner stands for a server-held RSA key behind the REST,
// gRPC or MCP signer: it has SignContext but no SignWithAlgorithm, so it
// can only produce the ssh-rsa (SHA-1) signature format.
type sha1OnlyRemoteSigner struct {
	inner gossh.Signer
	signs *atomic.Int32
}

func (s sha1OnlyRemoteSigner) PublicKey() gossh.PublicKey { return s.inner.PublicKey() }

func (s sha1OnlyRemoteSigner) Sign(r io.Reader, data []byte) (*gossh.Signature, error) {
	s.signs.Add(1)
	return s.inner.Sign(r, data)
}

func (s sha1OnlyRemoteSigner) SignContext(_ context.Context, r io.Reader, data []byte) (*gossh.Signature, error) {
	return s.Sign(r, data)
}

// TestOpenSSHConsole_RemoteRSAKeyRefusedBeforeSHA1 pins round-14 F1 on
// #2360: a server-held RSA key cannot sign rsa-sha2-256/512 over the
// remote signer, so the console refuses it before dialling instead of
// offering ssh-rsa (SHA-1, rejected by OpenSSH >= 8.8 and not FIPS
// approved for signatures).
func TestOpenSSHConsole_RemoteRSAKeyRefusedBeforeSHA1(t *testing.T) {
	withCLIHome(t)
	saved := sshConsoleRemoteTimeout
	sshConsoleRemoteTimeout = 2 * time.Second
	t.Cleanup(func() { sshConsoleRemoteTimeout = saved })

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	inner, err := gossh.NewSignerFromKey(key)
	require.NoError(t, err)
	var signs atomic.Int32
	signer := sha1OnlyRemoteSigner{inner: inner, signs: &signs}

	savedClient := sshConnectClient
	sshConnectClient = func(*cobra.Command) (sshsdk.Client, sshsdk.HostKeyStore, sshConnectRelease, error) {
		hostKeys, closeHostKeys, err := xkeyHostKeyStore()
		if err != nil {
			return nil, nil, sshConnectRelease{}, err
		}
		owners := []string{}
		return pinOwnerClient{keys: pinOwnerKeys{signer: signer, owners: &owners}}, hostKeys, sshConnectRelease{hostKeys: closeHostKeys}, nil
	}
	t.Cleanup(func() { sshConnectClient = savedClient })

	host, port, hostPub, _ := stalledSSHServer(t)
	hostKeys, closeHostKeys, err := xkeyHostKeyStore()
	require.NoError(t, err)
	require.NoError(t, hostKeys.Add(context.Background(), xkmssdk.SSHPinFromPublicKey(host, xkmssdk.SSHScopeUser, "local", hostPub, "test")))
	closeHostKeys()

	cmd := sshConsoleTestCmd()
	cmd.SetContext(context.Background())
	err = openConsoleWithin(t, cmd, sshConsoleResolved{
		host: host, port: port, user: "bob", keyScope: "user", keyName: "laptop",
	}, 10*time.Second)
	require.True(t, errors.Is(err, errConsoleRemoteRSA), "want errConsoleRemoteRSA, got %v", err)
	require.Zero(t, signs.Load(), "the console signed with ssh-rsa (SHA-1)")
}

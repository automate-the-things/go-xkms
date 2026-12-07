package cmd

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	xkeyconfig "github.com/jeremyhahn/go-xkms/xkey/pkg/config"
)

// TestOpenSSHConsole_RemoteConsoleReleasesThePinStore proves a server-backed
// console releases the local host-key pin store once it is open: a second
// command on the same xkey home can open the store while the first remote
// shell is still running. The Pebble engine refuses a second open of a store
// its own process still holds, so the reopen fails while the console keeps it.
func TestOpenSSHConsole_RemoteConsoleReleasesThePinStore(t *testing.T) {
	owners := withServerBackedConnect(t)
	savedConfig := loadedConfig
	t.Cleanup(func() { loadedConfig = savedConfig })
	cfg := xkeyconfig.DefaultConfig()
	cfg.State.StorageEngine = "pebble"
	loadedConfig = cfg
	clientKey := standInSignerKey(t, owners)
	h := startConsoleTestServer(t, clientKey)
	pinConsoleHost(t, "local", h.hostKey)

	cmd := sshConsoleTestCmd()
	require.NoError(t, cmd.Flags().Set("key", "bob-key"))
	require.NoError(t, cmd.Flags().Set("port", strconv.Itoa(h.port)))
	r := resolveSSHConsole(cmd, "u@127.0.0.1")
	cons, err := openSSHConsole(cmd, r, sshsdk.ConsoleConfig{Term: "xterm", Rows: 24, Cols: 80})
	require.NoError(t, err)
	defer func() { _ = cons.Close() }()

	// Open and close the pin store the way every other xkey command does,
	// while the console above is still open.
	reopened := make(chan error, 1)
	go func() {
		_, closeHostKeys, err := xkeyHostKeyStore()
		if err == nil {
			closeHostKeys()
		}
		reopened <- err
	}()
	select {
	case err := <-reopened:
		require.NoError(t, err, "the pin store must reopen while a remote console is open")
	case <-time.After(10 * time.Second):
		t.Fatal("opening the pin store blocked while a remote console is open")
	}

	require.NoError(t, cons.Close())
}

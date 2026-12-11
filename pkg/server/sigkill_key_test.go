//go:build linux

package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// sigkillChildDirEnv names the data directory the child xkmsd process opens;
// its presence makes the test binary run as that child.
const sigkillChildDirEnv = "XKMS_SIGKILL_KEY_DIR"

// sigkillKeyBackend is the configured backend the child creates the key on.
const sigkillKeyBackend = "software"

// sigkillKeyID is the key the child creates through GenerateKey.
const sigkillKeyID = "sigkill-signer"

// newSIGKILLKeyServer composes the standalone xkmsd on dir, with the pebble
// datastore and a software key backend both under dir, so a second process
// on the same dir reopens the first one's state.
func newSIGKILLKeyServer(t *testing.T, dir string) *Server {
	t.Helper()
	xkms.Reset()
	cfg := createMinimalConfig(t)
	cfg.Datastore = config.DatastoreConfig{Path: dir, Engine: "pebble"}
	cfg.Backends.Software.Path = filepath.Join(dir, sigkillKeyBackend)
	// First boot binds the bootstrap admin's certificate from the CA;
	// without it the embedded node serves no data plane.
	cfg.CA = testFirstBootCAConfig()
	s, err := New(cfg)
	require.NoError(t, err)
	require.NotNil(t, s.XKMSService())
	return s
}

// sigkillCtx is a system-tenant administrator, the standalone operator.
func sigkillCtx() context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{
		Subject:  "admin@" + qrdbsdk.SystemTenantID,
		TenantID: qrdbsdk.SystemTenantID,
		Roles:    []string{"admin"},
	})
}

// TestServerSIGKILLKeepsCreatedKey proves that a key xkmsd acknowledged
// (GenerateKey returned) survives a SIGKILL of the process: a child process
// creates the key through the XKMSService on a configured software backend,
// prints its acknowledgment only after GenerateKey returns, and is killed;
// the restarted server then signs with that key through the same service and
// the signature verifies against the public key the child acknowledged.
func TestServerSIGKILLKeepsCreatedKey(t *testing.T) {
	if dir := os.Getenv(sigkillChildDirEnv); dir != "" {
		runSIGKILLKeyChild(t, dir)
		return
	}

	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), sigkillChildDirEnv+"="+dir)
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())

	acked := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if line := sc.Text(); strings.HasPrefix(line, "acked ") {
				acked <- line
				break
			}
		}
		_, _ = io.Copy(io.Discard, stdout)
	}()

	var line string
	select {
	case line = <-acked:
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("child xkmsd did not acknowledge the key within 60 s")
	}
	require.NoError(t, cmd.Process.Signal(syscall.SIGKILL))
	_ = cmd.Wait()

	fields := strings.Fields(line)
	require.Len(t, fields, 3, "acked line %q", line)
	keyID := fields[1]
	require.Equal(t, sigkillKeyID, keyID)
	der, err := hex.DecodeString(fields[2])
	require.NoError(t, err)
	parsed, err := x509.ParsePKIXPublicKey(der)
	require.NoError(t, err)
	wantPub, ok := parsed.(*ecdsa.PublicKey)
	require.True(t, ok, "public key type %T", parsed)

	t.Cleanup(xkms.Reset)
	s := newSIGKILLKeyServer(t, dir)
	t.Cleanup(func() { _ = s.Shutdown() })

	msg := []byte("issue 2252: signed after restart")
	resp, err := s.XKMSService().Sign(sigkillCtx(), &transport.SignRequest{Backend: sigkillKeyBackend, KeyID: keyID, Data: msg})
	require.NoError(t, err, "the acknowledged key must sign after SIGKILL and restart")
	digest := sha256.Sum256(msg)
	require.True(t, ecdsa.VerifyASN1(wantPub, digest[:], resp.Signature),
		"the restarted server must sign with the very key the child acknowledged")

}

// runSIGKILLKeyChild is the child xkmsd: it creates the key through the
// XKMSService, acknowledges it only after GenerateKey returns, then blocks
// until the parent kills it.
func runSIGKILLKeyChild(t *testing.T, dir string) {
	s := newSIGKILLKeyServer(t, dir)

	resp, err := s.XKMSService().GenerateKey(sigkillCtx(), &transport.GenerateKeyRequest{
		KeyID:     sigkillKeyID,
		Backend:   sigkillKeyBackend,
		KeyType:   "signing",
		Algorithm: "ecdsa",
		Curve:     "P-256",
	})
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(resp.PublicKeyPEM))
	require.NotNil(t, block, "GenerateKey must return the public key")

	fmt.Fprintf(os.Stdout, "acked %s %s\n", sigkillKeyID, hex.EncodeToString(block.Bytes))
	select {}
}

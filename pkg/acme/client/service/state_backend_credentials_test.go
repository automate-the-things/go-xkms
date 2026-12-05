package service

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
	"github.com/stretchr/testify/require"
)

// The ACME client storage config carries objstore credential file references
// through to qrdb: the local provider reads none, so qrdb refuses the files it
// was handed instead of ignoring them.
func TestCreateStateBackendForwardsCredentialFiles(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	secret := filepath.Join(dir, "secret")
	require.NoError(t, os.WriteFile(key, []byte("key"), 0o600))
	require.NoError(t, os.WriteFile(secret, []byte("secret"), 0o600))

	_, err := createStateBackend(StorageConfig{
		Backend:              "local",
		Options:              map[string]interface{}{"path": t.TempDir()},
		CredentialKeyFile:    key,
		CredentialSecretFile: secret,
	})
	var ignored *qrdbstorage.ObjStoreCredentialIgnoredError
	require.True(t, errors.As(err, &ignored), "err = %v; want *ObjStoreCredentialIgnoredError (files not forwarded)", err)
}

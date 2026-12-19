package service

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWriteHTTP01TokenFile_HoldsNoHandleOnWindows: on Windows the token file
// is not held open after setup, since a held write handle refuses a web
// server's read-sharing open and the removal.
func TestWriteHTTP01TokenFile_HoldsNoHandleOnWindows(t *testing.T) {
	assert.Equal(t, runtime.GOOS != "windows", http01HoldTokenFile)
}

// TestWriteHTTP01TokenFile_ClosedHandleCleanup: with the token file closed
// once written (as on Windows), the challenge is served from the file and
// cleanup still removes exactly the file created.
func TestWriteHTTP01TokenFile_ClosedHandleCleanup(t *testing.T) {
	prev := http01HoldTokenFile
	http01HoldTokenFile = false
	t.Cleanup(func() { http01HoldTokenFile = prev })

	webroot := t.TempDir()
	const token = "closed-handle"
	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	createdHTTP01TokenFiles.Lock()
	tf := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
	createdHTTP01TokenFiles.Unlock()
	require.NotNil(t, tf)
	assert.Nil(t, tf.file, "no handle is held on the token file")

	b, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
	require.NoError(t, err)
	assert.Equal(t, "ka", string(b))

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err = os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "cleanup removes the file created")
	createdHTTP01TokenFiles.Lock()
	_, ok := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
	createdHTTP01TokenFiles.Unlock()
	assert.False(t, ok)
}

// TestWriteHTTP01TokenFile_ClosedHandleKeepsReplacement: with the token file
// closed once written (as on Windows), cleanup leaves a replacement at the
// token's name in place.
func TestWriteHTTP01TokenFile_ClosedHandleKeepsReplacement(t *testing.T) {
	prev := http01HoldTokenFile
	http01HoldTokenFile = false
	t.Cleanup(func() { http01HoldTokenFile = prev })

	webroot := t.TempDir()
	const token = "closed-replaced"
	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
	// The original is moved aside, not removed, so its file ID stays in use.
	require.NoError(t, os.Rename(tokenPath, tokenPath+".old"))
	require.NoError(t, os.WriteFile(tokenPath, []byte("keep"), 0o600))

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	b, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
	require.NoError(t, err, "cleanup leaves the replacement")
	assert.Equal(t, "keep", string(b))
}

// TestWriteHTTP01TokenFile_ClosedHandleRollback: with the token file not held
// (as on Windows), a failed write closes the write handle before the
// rollback's removal, so a retried cleanup never runs with it open.
func TestWriteHTTP01TokenFile_ClosedHandleRollback(t *testing.T) {
	prevHold, prevWrite, prevRemove := http01HoldTokenFile, http01WriteTokenFile, http01RemoveTokenFile
	t.Cleanup(func() {
		http01HoldTokenFile, http01WriteTokenFile, http01RemoveTokenFile = prevHold, prevWrite, prevRemove
	})
	http01HoldTokenFile = false
	http01WriteTokenFile = func(*os.File, string) error { return os.ErrInvalid }
	http01RemoveTokenFile = func(*os.Root, string) error { return os.ErrPermission }

	webroot := t.TempDir()
	const token = "closed-rollback"
	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	require.Error(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	createdHTTP01TokenFiles.Lock()
	tf := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
	createdHTTP01TokenFiles.Unlock()
	require.NotNil(t, tf, "the unfinished rollback stays registered")
	assert.Nil(t, tf.file, "the write handle is closed before the removal")

	http01WriteTokenFile, http01RemoveTokenFile = prevWrite, prevRemove
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err := os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "cleanup removes the failed write's file")
	createdHTTP01TokenFiles.Lock()
	_, ok := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
	createdHTTP01TokenFiles.Unlock()
	assert.False(t, ok)
}

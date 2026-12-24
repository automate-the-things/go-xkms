package service

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWriteHTTP01TokenFile_HoldsNoHandleOnWindows: on Windows the token
// file's write handle is not held after setup, since a held write handle
// refuses a web server's read-sharing open; a read-only handle is held
// instead.
func TestWriteHTTP01TokenFile_HoldsNoHandleOnWindows(t *testing.T) {
	assert.Equal(t, runtime.GOOS != "windows", http01HoldTokenFile)
}

// TestWriteHTTP01TokenFile_ClosedHandleCleanup: with the write handle closed
// once written (as on Windows), a read-only handle on the file created is
// held until cleanup, the challenge is served from the file, and cleanup
// removes exactly the file created and closes the handle.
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
	require.NotNil(t, tf.file, "a handle is held on the token file")
	held, err := tf.file.Stat()
	require.NoError(t, err)
	assert.True(t, os.SameFile(tf.info, held), "the handle held is the file created")
	_, err = tf.file.WriteString("x")
	assert.Error(t, err, "the handle held is read-only")
	heldFile := tf.file

	b, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
	require.NoError(t, err)
	assert.Equal(t, "ka", string(b))

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err = os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "cleanup removes the file created")
	assert.Error(t, heldFile.Close(), "cleanup closes the handle held")
	createdHTTP01TokenFiles.Lock()
	_, ok := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
	createdHTTP01TokenFiles.Unlock()
	assert.False(t, ok)
}

// TestWriteHTTP01TokenFile_ClosedHandleKeepsReplacement: with the write
// handle closed once written (as on Windows), the read-only handle held
// keeps the original's identity pinned after it is removed, so cleanup
// leaves a replacement at the token's name in place. On Windows the held
// handle refuses the removal itself.
func TestWriteHTTP01TokenFile_ClosedHandleKeepsReplacement(t *testing.T) {
	prev := http01HoldTokenFile
	http01HoldTokenFile = false
	t.Cleanup(func() { http01HoldTokenFile = prev })

	webroot := t.TempDir()
	const token = "closed-replaced"
	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
	if err := os.Remove(tokenPath); err != nil {
		require.Equal(t, "windows", runtime.GOOS, "only Windows refuses the removal: %v", err)
		CleanupHTTP01TokenFile(webroot, token, testLogger())
		_, err = os.Lstat(tokenPath)
		assert.True(t, os.IsNotExist(err), "cleanup removes the file created")
		return
	}
	require.NoError(t, os.WriteFile(tokenPath, []byte("keep"), 0o600))
	fresh, err := os.Lstat(tokenPath)
	require.NoError(t, err)
	createdHTTP01TokenFiles.Lock()
	tf := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
	createdHTTP01TokenFiles.Unlock()
	require.NotNil(t, tf)
	require.False(t, os.SameFile(tf.info, fresh), "the held original's identity is not reused")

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

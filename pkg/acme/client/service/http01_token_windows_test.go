//go:build windows

package service

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWriteHTTP01TokenFile_ReadableWhilePresentedOnWindows: while the
// challenge is presented, a web server that opens the token file for reading
// with read sharing only (no write sharing) can read it, the file's identity
// stays pinned by a held handle (its name cannot be removed meanwhile), and
// cleanup removes it afterwards.
func TestWriteHTTP01TokenFile_ReadableWhilePresentedOnWindows(t *testing.T) {
	webroot := t.TempDir()
	const token = "windows-read"
	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	name, err := syscall.UTF16PtrFromString(tokenPath)
	require.NoError(t, err)
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, syscall.FILE_SHARE_READ,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	require.NoError(t, err, "a read-sharing-only open of the presented token succeeds")
	f := os.NewFile(uintptr(h), tokenPath)
	b, err := io.ReadAll(f)
	require.NoError(t, f.Close())
	require.NoError(t, err)
	assert.Equal(t, "ka", string(b))

	createdHTTP01TokenFiles.Lock()
	tf := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
	createdHTTP01TokenFiles.Unlock()
	require.NotNil(t, tf)
	require.NotNil(t, tf.file, "a handle on the token file is held until cleanup")
	held, err := tf.file.Stat()
	require.NoError(t, err)
	assert.True(t, os.SameFile(tf.info, held))
	assert.Error(t, os.Remove(tokenPath), "the held handle pins the file at its name")

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err = os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "cleanup removes the token file")
}

// TestNewHTTP01TokenKey_RootedAndDriveRelativeOnWindows: a webroot with ".."
// that is rooted without a volume names that path on the working
// directory's drive, and a drive-relative one is anchored at that drive's
// working directory; neither is prefixed with the working directory.
func TestNewHTTP01TokenKey_RootedAndDriveRelativeOnWindows(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	vol := filepath.VolumeName(wd)
	if len(vol) != 2 {
		t.Skipf("working directory %q is not on a drive letter", wd)
	}

	key, open, err := newHTTP01TokenKey(`\sites\..\www`, "tok")
	require.NoError(t, err)
	assert.Equal(t, vol+`\sites\..\www`, open)
	assert.Equal(t, vol+`\www`, key.webroot)

	key, open, err = newHTTP01TokenKey(vol+`sites\..\www\`, "tok")
	require.NoError(t, err)
	assert.Equal(t, strings.TrimRight(wd, `\`)+`\sites\..\www`, open)
	assert.Equal(t, filepath.Join(wd, "www"), key.webroot)
}

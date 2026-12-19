//go:build windows

package service

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWriteHTTP01TokenFile_ReadableWhilePresentedOnWindows: while the
// challenge is presented, a web server that opens the token file for reading
// with read sharing only (no write sharing) can read it, and cleanup removes
// it afterwards.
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

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err = os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "cleanup removes the token file")
}

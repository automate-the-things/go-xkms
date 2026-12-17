package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/acmetestutil"
	"github.com/jeremyhahn/go-xkms/pkg/acme/client"
)

// http01ChallengePath is <webroot>/.well-known/acme-challenge/<token>.
func http01ChallengePath(webroot, token string) string {
	return filepath.Join(webroot, ".well-known", "acme-challenge", token)
}

// restoreHTTP01Seams puts every token-file test seam back at the end of t.
func restoreHTTP01Seams(t *testing.T) {
	t.Helper()
	rename, link, remove, write := http01RenameAside, http01LinkBack, http01RemoveAside, http01WriteTokenFile
	t.Cleanup(func() {
		http01RenameAside, http01LinkBack, http01RemoveAside, http01WriteTokenFile = rename, link, remove, write
		http01AfterIdentityCheck, http01BeforeRestore = nil, nil
	})
}

// http01Registered reports whether webroot/token holds a registration.
func http01Registered(webroot, token string) bool {
	createdHTTP01TokenFiles.Lock()
	defer createdHTTP01TokenFiles.Unlock()
	_, ok := createdHTTP01TokenFiles.files[newHTTP01TokenKey(webroot, token)]
	return ok
}

// replaceInPlace installs a file holding content at path by an atomic rename,
// as another solver writing the same token would.
func replaceInPlace(t *testing.T, path, content string) {
	t.Helper()
	tmp := path + ".tmp"
	require.NoError(t, os.WriteFile(tmp, []byte(content), 0o600))
	require.NoError(t, os.Rename(tmp, path))
}

// swapDuringMove makes the move of the token file to its cleanup name move a
// replacement instead: another solver replaces the file just before the move.
func swapDuringMove(t *testing.T, tokenPath, content string) {
	t.Helper()
	real := http01RenameAside
	swapped := false
	http01RenameAside = func(dir *os.Root, token, aside string) error {
		if !swapped {
			swapped = true
			replaceInPlace(t, tokenPath, content)
		}
		return real(dir, token, aside)
	}
}

// findContent reports whether a regular file below dir holds content.
func findContent(t *testing.T, dir, content string) bool {
	t.Helper()
	found := false
	require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // test temp dir
		if err == nil && string(b) == content {
			found = true
		}
		return nil
	}))
	return found
}

// TestCleanupHTTP01TokenFile_CleanupNameReplacedKept replaces the entry at
// the private cleanup name after the identity check: cleanup removes the file
// it created and never the entry another directory writer put at that name.
func TestCleanupHTTP01TokenFile_CleanupNameReplacedKept(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "aside-swap"
	tokenPath := http01ChallengePath(webroot, token)
	dir := filepath.Dir(tokenPath)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	var keepPath string
	http01AfterIdentityCheck = func() {
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), http01AsidePrefix) {
				continue
			}
			p := filepath.Join(dir, e.Name())
			require.NoError(t, os.Rename(p, p+".moved"))
			if e.IsDir() {
				require.NoError(t, os.Mkdir(p, 0o700))
				keepPath = filepath.Join(p, token)
			} else {
				keepPath = p
			}
			require.NoError(t, os.WriteFile(keepPath, []byte("keep"), 0o600))
			return
		}
		t.Error("no private cleanup entry found")
	}

	CleanupHTTP01TokenFile(webroot, token, testLogger())

	require.NotEmpty(t, keepPath)
	got, err := os.ReadFile(keepPath) //nolint:gosec // test temp dir
	require.NoError(t, err, "cleanup must not remove an entry another writer put at its cleanup name")
	assert.Equal(t, "keep", string(got))
	_, err = os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "the file created must be removed")
}

// TestCleanupHTTP01TokenFile_RestoreNeverReplacesNewerEntry swaps a
// replacement in while cleanup moves the token file, then lets a newer entry
// take the token's name before the replacement is put back on a filesystem
// without hard links: the newer entry is never overwritten and the
// replacement is kept.
func TestCleanupHTTP01TokenFile_RestoreNeverReplacesNewerEntry(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "restore-race"
	tokenPath := http01ChallengePath(webroot, token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	swapDuringMove(t, tokenPath, "replacement")
	http01LinkBack = func(*os.Root, string, string) error { return errors.ErrUnsupported }
	http01BeforeRestore = func() {
		require.NoError(t, os.WriteFile(tokenPath, []byte("newer"), 0o600))
	}

	CleanupHTTP01TokenFile(webroot, token, testLogger())

	got, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
	require.NoError(t, err)
	assert.Equal(t, "newer", string(got), "restoring must never overwrite a newer entry at the token name")
	assert.True(t, findContent(t, filepath.Dir(tokenPath), "replacement"), "the replacement must be kept")
}

// TestCleanupHTTP01TokenFile_ReplacedEntryNotMoved: a token name that already
// holds another solver's file is left where it is; cleanup does not move it
// to check it, so it stays served throughout.
func TestCleanupHTTP01TokenFile_ReplacedEntryNotMoved(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "replaced-before"
	tokenPath := http01ChallengePath(webroot, token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
	replaceInPlace(t, tokenPath, "keep")

	real := http01RenameAside
	http01RenameAside = func(dir *os.Root, tok, aside string) error {
		t.Error("cleanup moved an entry that is not the file it created")
		return real(dir, tok, aside)
	}

	CleanupHTTP01TokenFile(webroot, token, testLogger())

	got, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
	require.NoError(t, err)
	assert.Equal(t, "keep", string(got))
	assert.False(t, http01Registered(webroot, token), "the outcome is final: the registration is released")
	assertNoAsideEntries(t, filepath.Dir(tokenPath))
}

// TestCertificateManager_HTTP01SharesReservation: managed requests reserve
// the webroot/token pair in the same registry as WriteHTTP01TokenFile, so
// after a webroot switch a second request, or the public write, is refused
// while the first request's challenge is outstanding.
func TestCertificateManager_HTTP01SharesReservation(t *testing.T) {
	base := t.TempDir()
	first := filepath.Join(base, "first")
	second := filepath.Join(base, "second")
	require.NoError(t, os.MkdirAll(first, 0o750))
	require.NoError(t, os.MkdirAll(second, 0o750))
	link := filepath.Join(base, "webroot")
	require.NoError(t, os.Symlink(first, link))
	cfg := certTestAccountAndSpec("http://127.0.0.1:1/directory")
	cfg.Challenge.HTTP01.WebRoot = link
	cm := newCertTestManager(t, cfg).(*certificateManager)

	req1, req2 := &client.CertificateRequest{}, &client.CertificateRequest{}
	cm.serveHTTP01(req1)
	cm.serveHTTP01(req2)
	const token = "managed-overlap"
	require.NoError(t, req1.ChallengeSetup("http-01", token, "first"))
	require.NoError(t, os.Remove(link))
	require.NoError(t, os.Symlink(second, link))

	require.Error(t, req2.ChallengeSetup("http-01", token, "second"),
		"a second managed request must be refused while the first owns the pair")
	require.Error(t, WriteHTTP01TokenFile(link, token, "public", testLogger()),
		"the public write must be refused while a managed request owns the pair")
	_, err := os.Lstat(http01ChallengePath(second, token))
	assert.True(t, os.IsNotExist(err), "the refused setups must create nothing")

	req1.ChallengeCleanup("http-01")
	_, err = os.Lstat(http01ChallengePath(first, token))
	assert.True(t, os.IsNotExist(err), "the first request's cleanup removes its file")

	require.NoError(t, req2.ChallengeSetup("http-01", token, "second"))
	req2.ChallengeCleanup("http-01")
	_, err = os.Lstat(http01ChallengePath(second, token))
	assert.True(t, os.IsNotExist(err))
}

// TestCertificateManager_RetriesPendingTokenRemoval fails the token file
// removal of a managed request: the file stays, and the next request removes
// it before it sets up its own challenge.
func TestCertificateManager_RetriesPendingTokenRemoval(t *testing.T) {
	restoreHTTP01Seams(t)
	fakeCert, _ := selfSignedCert(t, "example.com", 24*time.Hour)
	server := testutil.NewFakeACMEDirectory(t, []string{"http-01"}, [][]byte{fakeCert.Raw})
	cfg := certTestAccountAndSpec(server.DirectoryURL())
	cfg.Challenge.HTTP01.WebRoot = t.TempDir()
	dir := filepath.Join(cfg.Challenge.HTTP01.WebRoot, ".well-known", "acme-challenge")

	real := http01RenameAside
	http01RenameAside = func(*os.Root, string, string) error { return os.ErrPermission }
	_, err := newCertTestManager(t, cfg).Request(context.Background(), "web")
	require.NoError(t, err)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.NotEmpty(t, entries, "the failed removal leaves the token file")

	http01RenameAside = real
	_, err = newCertTestManager(t, cfg).Request(context.Background(), "web")
	require.NoError(t, err, "the next request retries the pending removal first")
	entries, err = os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "the pending removal and the new request's file are both done")
}

// TestWriteHTTP01TokenFile_FailedRollbackKeepsRegistration fails setup after
// the file was created and then fails its rollback: the registration is kept
// as a pending removal and the rollback failure is reported, so a cleanup, or
// a new setup of the pair, removes the file.
func TestWriteHTTP01TokenFile_FailedRollbackKeepsRegistration(t *testing.T) {
	for name, retry := range map[string]func(t *testing.T, webroot, token string){
		"cleanup": func(t *testing.T, webroot, token string) {
			CleanupHTTP01TokenFile(webroot, token, testLogger())
			_, err := os.Lstat(http01ChallengePath(webroot, token))
			assert.True(t, os.IsNotExist(err), "cleanup must remove the file of the failed setup")
		},
		"setup again": func(t *testing.T, webroot, token string) {
			require.NoError(t, WriteHTTP01TokenFile(webroot, token, "again", testLogger()))
			got, err := os.ReadFile(http01ChallengePath(webroot, token)) //nolint:gosec // test temp dir
			require.NoError(t, err)
			assert.Equal(t, "again", string(got))
			CleanupHTTP01TokenFile(webroot, token, testLogger())
		},
	} {
		t.Run(name, func(t *testing.T) {
			restoreHTTP01Seams(t)
			webroot := t.TempDir()
			token := "rollback-" + strings.ReplaceAll(name, " ", "-")
			realRename, realWrite := http01RenameAside, http01WriteTokenFile
			http01WriteTokenFile = func(*os.File, string) error { return fmt.Errorf("injected write failure") }
			http01RenameAside = func(*os.Root, string, string) error { return os.ErrPermission }

			err := WriteHTTP01TokenFile(webroot, token, "ka", testLogger())
			require.Error(t, err)
			assert.ErrorIs(t, err, os.ErrPermission, "the rollback failure is reported with the setup error")
			assert.True(t, http01Registered(webroot, token), "the pending removal must stay registered")

			http01RenameAside, http01WriteTokenFile = realRename, realWrite
			retry(t, webroot, token)
			assert.False(t, http01Registered(webroot, token))
			assertNoAsideEntries(t, filepath.Dir(http01ChallengePath(webroot, token)))
		})
	}
}

// TestCleanupHTTP01TokenFile_RetryAfterPartialRestore: a replacement swapped
// in during the move is linked back to the token's name, and removing the
// private name fails once; the retried cleanup finishes removing it, so no
// extra name for the replacement is left behind.
func TestCleanupHTTP01TokenFile_RetryAfterPartialRestore(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "partial-restore"
	tokenPath := http01ChallengePath(webroot, token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	swapDuringMove(t, tokenPath, "replacement")
	realRemove := http01RemoveAside
	failed := false
	http01RemoveAside = func(dir *os.Root, name string) error {
		if !failed {
			failed = true
			return os.ErrPermission
		}
		return realRemove(dir, name)
	}

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	require.True(t, failed)
	require.True(t, http01Registered(webroot, token), "an unfinished removal stays registered")
	CleanupHTTP01TokenFile(webroot, token, testLogger())

	got, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
	require.NoError(t, err)
	assert.Equal(t, "replacement", string(got))
	assertNoAsideEntries(t, filepath.Dir(tokenPath))
	assert.False(t, http01Registered(webroot, token))
}

// TestWriteHTTP01TokenFile_WebrootResolvedOnce uses a webroot whose
// symlink-then-".." spelling resolves elsewhere than its cleaned form: the
// file is created in the directory the registration names.
func TestWriteHTTP01TokenFile_WebrootResolvedOnce(t *testing.T) {
	base := t.TempDir()
	inner := filepath.Join(base, "a", "b")
	require.NoError(t, os.MkdirAll(inner, 0o750))
	link := filepath.Join(base, "link")
	require.NoError(t, os.Symlink(inner, link))
	webroot := link + "/.."
	const token = "resolve-once"

	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
	key := newHTTP01TokenKey(webroot, token)
	_, err := os.Lstat(http01ChallengePath(key.webroot, token))
	require.NoError(t, err, "the file must be created in the webroot the registration names")
	_, err = os.Lstat(http01ChallengePath(filepath.Join(base, "a"), token))
	assert.True(t, os.IsNotExist(err), "the file must not be created where the original spelling resolves")

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err = os.Lstat(http01ChallengePath(key.webroot, token))
	assert.True(t, os.IsNotExist(err))
}

// TestWriteHTTP01TokenFile_RefusesSetupWhileFirstInProgress pauses the first
// setup before it registers its file, switches the webroot, and sets up the
// same pair again: the second setup is refused while the first is paused.
func TestWriteHTTP01TokenFile_RefusesSetupWhileFirstInProgress(t *testing.T) {
	restoreHTTP01Seams(t)
	base := t.TempDir()
	first := filepath.Join(base, "first")
	second := filepath.Join(base, "second")
	require.NoError(t, os.MkdirAll(first, 0o750))
	require.NoError(t, os.MkdirAll(second, 0o750))
	link := filepath.Join(base, "webroot")
	require.NoError(t, os.Symlink(first, link))
	const token = "in-progress"

	paused, resume := make(chan struct{}), make(chan struct{})
	realWrite := http01WriteTokenFile
	http01WriteTokenFile = func(f *os.File, keyAuth string) error {
		close(paused)
		<-resume
		return realWrite(f, keyAuth)
	}
	done := make(chan error, 1)
	go func() { done <- WriteHTTP01TokenFile(link, token, "first", testLogger()) }()
	<-paused

	require.NoError(t, os.Remove(link))
	require.NoError(t, os.Symlink(second, link))
	http01WriteTokenFile = realWrite
	err := WriteHTTP01TokenFile(link, token, "second", testLogger())
	close(resume)
	require.NoError(t, <-done)
	require.Error(t, err, "a setup of the pair must be refused while the first is still in progress")
	_, err = os.Lstat(http01ChallengePath(second, token))
	assert.True(t, os.IsNotExist(err), "the refused setup must create nothing")

	CleanupHTTP01TokenFile(link, token, testLogger())
	_, err = os.Lstat(http01ChallengePath(first, token))
	assert.True(t, os.IsNotExist(err))
}

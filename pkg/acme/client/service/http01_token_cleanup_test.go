//go:build linux

package service

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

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
	rename, restore, unlink := http01RenameAside, http01RestoreAside, http01UnlinkAside
	write, stat, lockWait := http01WriteTokenFile, http01StatTokenFile, http01StagingLockWait
	t.Cleanup(func() {
		http01RenameAside, http01RestoreAside, http01UnlinkAside = rename, restore, unlink
		http01WriteTokenFile, http01StatTokenFile, http01StagingLockWait = write, stat, lockWait
		http01AfterIdentityCheck, http01BeforeRestore = nil, nil
	})
}

// http01Registered reports whether webroot/token holds a registration.
func http01Registered(webroot, token string) bool {
	createdHTTP01TokenFiles.Lock()
	defer createdHTTP01TokenFiles.Unlock()
	_, ok := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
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

// swapDuringMove makes the move of the token file into the staging
// directory move a replacement instead: another solver replaces the file
// just before the move.
func swapDuringMove(t *testing.T, tokenPath, content string) {
	t.Helper()
	real := http01RenameAside
	swapped := false
	http01RenameAside = func(dirfd int, token string, stagingfd int, aside string) error {
		if !swapped {
			swapped = true
			replaceInPlace(t, tokenPath, content)
		}
		return real(dirfd, token, stagingfd, aside)
	}
}

// readString returns the content of path, failing t if it cannot be read.
func readString(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test temp dir
	require.NoError(t, err)
	return string(b)
}

// replaceStagingDir renames the staging directory at staging away to
// staging+".old" and puts a new directory at its name, as another writer
// could; it returns the old directory's path.
func replaceStagingDir(t *testing.T, staging string) string {
	t.Helper()
	require.NoError(t, os.Rename(staging, staging+".old"))
	require.NoError(t, os.Mkdir(staging, 0o700))
	return staging + ".old"
}

// TestCleanupHTTP01TokenFile_MoveAnchoredToHeldStaging replaces the staging
// directory's name, with a new directory holding a file at the aside name,
// just before the token file is moved: the move goes into the directory
// held, never overwrites the decoy, and the token file is removed there.
func TestCleanupHTTP01TokenFile_MoveAnchoredToHeldStaging(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "anchored-move"
	tokenPath := http01ChallengePath(webroot, token)
	staging := filepath.Join(filepath.Dir(tokenPath), http01StagingDir)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	real := http01RenameAside
	var decoy, old string
	http01RenameAside = func(dirfd int, tok string, stagingfd int, aside string) error {
		old = replaceStagingDir(t, staging)
		decoy = filepath.Join(staging, aside)
		require.NoError(t, os.WriteFile(decoy, []byte("keep"), 0o600))
		return real(dirfd, tok, stagingfd, aside)
	}

	CleanupHTTP01TokenFile(webroot, token, testLogger())

	require.NotEmpty(t, decoy)
	assert.Equal(t, "keep", readString(t, decoy), "the move must not overwrite an entry in a directory put at the staging name")
	_, err := os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "the token file must be removed")
	entries, err := os.ReadDir(old)
	require.NoError(t, err)
	assert.Empty(t, entries, "the token file is removed in the staging directory held")
	assert.False(t, http01Registered(webroot, token))
}

// TestCleanupHTTP01TokenFile_RestoreAnchoredToHeldStaging swaps a
// replacement in during the move, then replaces the staging directory's
// name, with a decoy at the aside name, before the replacement is put back:
// the restore takes the replacement from the directory held and leaves the
// decoy alone.
func TestCleanupHTTP01TokenFile_RestoreAnchoredToHeldStaging(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "anchored-restore"
	tokenPath := http01ChallengePath(webroot, token)
	staging := filepath.Join(filepath.Dir(tokenPath), http01StagingDir)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	swapDuringMove(t, tokenPath, "replacement")
	var decoy, old string
	http01BeforeRestore = func() {
		entries, err := os.ReadDir(staging)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		old = replaceStagingDir(t, staging)
		decoy = filepath.Join(staging, entries[0].Name())
		require.NoError(t, os.WriteFile(decoy, []byte("decoy"), 0o600))
	}

	CleanupHTTP01TokenFile(webroot, token, testLogger())

	require.NotEmpty(t, decoy)
	assert.Equal(t, "replacement", readString(t, tokenPath), "the replacement must be put back from the staging directory held")
	assert.Equal(t, "decoy", readString(t, decoy), "the restore must not publish or move an entry of the directory now at the staging name")
	entries, err := os.ReadDir(old)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// TestCleanupHTTP01TokenFile_StagingNameNeverRemoved puts a regular file or
// an empty directory at the staging directory's name while the token file
// is in the directory held: cleanup removes the token file and never removes
// the entry at the staging name.
func TestCleanupHTTP01TokenFile_StagingNameNeverRemoved(t *testing.T) {
	for name, put := range map[string]func(t *testing.T, p string){
		"file":            func(t *testing.T, p string) { require.NoError(t, os.WriteFile(p, []byte("keep"), 0o600)) },
		"empty directory": func(t *testing.T, p string) { require.NoError(t, os.Mkdir(p, 0o700)) },
	} {
		t.Run(name, func(t *testing.T) {
			restoreHTTP01Seams(t)
			webroot := t.TempDir()
			token := "staging-name-" + strings.ReplaceAll(name, " ", "-")
			tokenPath := http01ChallengePath(webroot, token)
			staging := filepath.Join(filepath.Dir(tokenPath), http01StagingDir)
			require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
			http01AfterIdentityCheck = func() {
				require.NoError(t, os.Rename(staging, staging+".old"))
				put(t, staging)
			}

			CleanupHTTP01TokenFile(webroot, token, testLogger())

			_, err := os.Lstat(staging)
			require.NoError(t, err, "cleanup must not remove the entry at the staging name")
			_, err = os.Lstat(tokenPath)
			assert.True(t, os.IsNotExist(err))
			entries, err := os.ReadDir(staging + ".old")
			require.NoError(t, err)
			assert.Empty(t, entries, "the token file is removed in the staging directory held")
		})
	}
}

// TestCleanupHTTP01TokenFile_StagingNotPrivateRefused: a staging directory
// other users can write, or a symlink at its name, is refused: the token
// file is left in place and the removal stays pending until the staging
// directory is private.
func TestCleanupHTTP01TokenFile_StagingNotPrivateRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		make, fix func(t *testing.T, staging string)
	}{
		"group writable": {
			make: func(t *testing.T, staging string) {
				require.NoError(t, os.Mkdir(staging, 0o700))
				require.NoError(t, os.Chmod(staging, 0o770)) //nolint:gosec // the test makes it shared on purpose
			},
			fix: func(t *testing.T, staging string) { require.NoError(t, os.Chmod(staging, 0o700)) },
		},
		"symlink": {
			make: func(t *testing.T, staging string) { require.NoError(t, os.Symlink(t.TempDir(), staging)) },
			fix:  func(t *testing.T, staging string) { require.NoError(t, os.Remove(staging)) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			webroot := t.TempDir()
			const token = "not-private"
			tokenPath := http01ChallengePath(webroot, token)
			require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
			staging := filepath.Join(filepath.Dir(tokenPath), http01StagingDir)
			tc.make(t, staging)

			CleanupHTTP01TokenFile(webroot, token, testLogger())
			_, err := os.Lstat(tokenPath)
			require.NoError(t, err, "the token file is left in place when the staging directory is not private")
			require.True(t, http01Registered(webroot, token), "the removal stays pending")

			tc.fix(t, staging)
			CleanupHTTP01TokenFile(webroot, token, testLogger())
			_, err = os.Lstat(tokenPath)
			assert.True(t, os.IsNotExist(err))
			assert.False(t, http01Registered(webroot, token))
		})
	}
}

// TestCleanupHTTP01TokenFile_TransientRestoreFailureRetried swaps a
// replacement in during the move and fails putting it back once with a
// permission error, while the token's name is free: the removal stays
// pending, and the retried cleanup puts the replacement back.
func TestCleanupHTTP01TokenFile_TransientRestoreFailureRetried(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "restore-retry"
	tokenPath := http01ChallengePath(webroot, token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	swapDuringMove(t, tokenPath, "replacement")
	real := http01RestoreAside
	failed := false
	http01RestoreAside = func(stagingfd int, aside string, dirfd int, tok string) error {
		if !failed {
			failed = true
			return fmt.Errorf("injected: %w", os.ErrPermission)
		}
		return real(stagingfd, aside, dirfd, tok)
	}

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	require.True(t, failed)
	_, err := os.Lstat(tokenPath)
	require.True(t, os.IsNotExist(err))
	require.True(t, http01Registered(webroot, token), "a restore that failed transiently stays pending")

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	assert.Equal(t, "replacement", readString(t, tokenPath), "the retried cleanup puts the replacement back")
	assertNoAsideEntries(t, filepath.Dir(tokenPath))
	assert.False(t, http01Registered(webroot, token))
}


// A restore that failed transiently is retried by the next setup in the
// same webroot, whatever its token: ACME tokens are not reused, so waiting
// for a setup of the same pair would leave the replacement out of service.
func TestWriteHTTP01TokenFile_RetriesPendingRestoreInSameWebroot(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "restore-pending"
	tokenPath := http01ChallengePath(webroot, token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	swapDuringMove(t, tokenPath, "replacement")
	real := http01RestoreAside
	failed := false
	http01RestoreAside = func(stagingfd int, aside string, dirfd int, tok string) error {
		if !failed {
			failed = true
			return fmt.Errorf("injected: %w", os.ErrPermission)
		}
		return real(stagingfd, aside, dirfd, tok)
	}
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	require.True(t, failed)
	require.True(t, http01Registered(webroot, token))

	require.NoError(t, WriteHTTP01TokenFile(webroot, "next-token", "ka", testLogger()))
	assert.Equal(t, "replacement", readString(t, tokenPath), "the next setup in the webroot puts the replacement back")
	assert.False(t, http01Registered(webroot, token))
	CleanupHTTP01TokenFile(webroot, "next-token", testLogger())
	assertNoAsideEntries(t, filepath.Dir(tokenPath))
}

// TestCleanupHTTP01TokenFile_BoundToOwnRegistration: a public cleanup fails
// transiently, a managed request then sets up the same pair (finishing the
// pending removal first), and the public cleanup is retried: it leaves the
// managed request's file, which only the managed request's own cleanup
// removes. The reverse holds too: a managed request's cleanup never removes
// a file a later public write created after it finished the managed
// request's pending removal.
func TestCleanupHTTP01TokenFile_BoundToOwnRegistration(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "bound-cleanup"
	tokenPath := http01ChallengePath(webroot, token)
	cfg := certTestAccountAndSpec("http://127.0.0.1:1/directory")
	cfg.Challenge.HTTP01.WebRoot = webroot
	cm := newCertTestManager(t, cfg).(*certificateManager)
	real := http01RenameAside
	failRemoval := func(int, string, int, string) error { return os.ErrPermission }

	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "public", testLogger()))
	http01RenameAside = failRemoval
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	require.True(t, http01Registered(webroot, token))
	http01RenameAside = real

	req := &client.CertificateRequest{}
	cm.serveHTTP01(req)
	require.NoError(t, req.ChallengeSetup("http-01", token, "managed"))
	assert.Equal(t, "managed", readString(t, tokenPath))
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	assert.Equal(t, "managed", readString(t, tokenPath), "a public cleanup must not remove a managed request's file")

	http01RenameAside = failRemoval
	req.ChallengeCleanup("http-01")
	require.True(t, http01Registered(webroot, token))
	http01RenameAside = real
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "public again", testLogger()))
	req.ChallengeCleanup("http-01")
	assert.Equal(t, "public again", readString(t, tokenPath), "a managed cleanup must not remove a later registration's file")

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err := os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err))
}

// TestWriteHTTP01TokenFile_PendingRetryScopedToPair leaves a removal pending
// in one webroot and stalls its retry: a setup in another webroot neither
// retries that removal nor waits for it.
func TestWriteHTTP01TokenFile_PendingRetryScopedToPair(t *testing.T) {
	restoreHTTP01Seams(t)
	stalled, other := t.TempDir(), t.TempDir()
	const token = "scoped-retry"
	require.NoError(t, WriteHTTP01TokenFile(stalled, token, "ka", testLogger()))
	real := http01RenameAside
	calls := 0
	http01RenameAside = func(int, string, int, string) error { calls++; return os.ErrPermission }
	CleanupHTTP01TokenFile(stalled, token, testLogger())
	require.Equal(t, 1, calls)

	require.NoError(t, WriteHTTP01TokenFile(other, "unrelated", "ka", testLogger()))
	assert.Equal(t, 1, calls, "a setup of another pair must not retry this pending removal")
	http01RenameAside = real
	CleanupHTTP01TokenFile(other, "unrelated", testLogger())
	require.False(t, http01Registered(other, "unrelated"))

	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	http01RenameAside = func(dirfd int, tok string, stagingfd int, aside string) error {
		once.Do(func() { close(entered) })
		<-release
		return real(dirfd, tok, stagingfd, aside)
	}
	done := make(chan struct{})
	go func() { CleanupHTTP01TokenFile(stalled, token, testLogger()); close(done) }()
	<-entered

	setup := make(chan error, 1)
	go func() { setup <- WriteHTTP01TokenFile(other, token, "ka", testLogger()) }()
	select {
	case err := <-setup:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("a setup in another webroot waited for a stalled removal")
	}
	close(release)
	<-done
	_, err := os.Lstat(http01ChallengePath(stalled, token))
	assert.True(t, os.IsNotExist(err), "the stalled removal finishes once released")
	assert.False(t, http01Registered(stalled, token))
	CleanupHTTP01TokenFile(other, token, testLogger())
}

// TestWriteHTTP01TokenFile_RefusesEmptyOrDotDotWebroot: an empty webroot
// (which would name the working directory) and a webroot with a ".."
// element (whose directory depends on symlinks) are refused before anything
// is created or registered.
func TestWriteHTTP01TokenFile_RefusesEmptyOrDotDotWebroot(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		cwd := t.TempDir()
		t.Chdir(cwd)
		require.Error(t, WriteHTTP01TokenFile("", "empty-webroot", "ka", testLogger()))
		_, err := os.Lstat(filepath.Join(cwd, ".well-known"))
		assert.True(t, os.IsNotExist(err), "nothing may be written into the working directory")
		assert.False(t, http01Registered("", "empty-webroot"))
	})
	t.Run("dot-dot", func(t *testing.T) {
		base := t.TempDir()
		inner := filepath.Join(base, "a", "b")
		require.NoError(t, os.MkdirAll(inner, 0o750))
		link := filepath.Join(base, "link")
		require.NoError(t, os.Symlink(inner, link))
		const token = "dot-dot"
		err := WriteHTTP01TokenFile(link+"/..", token, "ka", testLogger())
		require.Error(t, err)
		assert.Contains(t, err.Error(), `".."`)
		for _, dir := range []string{base, filepath.Join(base, "a")} {
			_, err := os.Lstat(filepath.Join(dir, ".well-known"))
			assert.True(t, os.IsNotExist(err), "nothing may be written under %s", dir)
		}
	})
}

// TestCleanupHTTP01TokenFile_RestoreNeverReplacesNewerEntry swaps a
// replacement in while cleanup moves the token file, then lets a newer entry
// take the token's name before the replacement is put back: the newer entry is never overwritten and the
// replacement is kept.
func TestCleanupHTTP01TokenFile_RestoreNeverReplacesNewerEntry(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "restore-race"
	tokenPath := http01ChallengePath(webroot, token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	swapDuringMove(t, tokenPath, "replacement")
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
	http01RenameAside = func(dirfd int, tok string, stagingfd int, aside string) error {
		t.Error("cleanup moved an entry that is not the file it created")
		return real(dirfd, tok, stagingfd, aside)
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
	http01RenameAside = func(int, string, int, string) error { return os.ErrPermission }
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
	for _, e := range entries {
		assert.Equal(t, http01StagingDir, e.Name(), "the pending removal and the new request's file are both done")
	}
	assertNoAsideEntries(t, dir)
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
			http01RenameAside = func(int, string, int, string) error { return os.ErrPermission }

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

// TestHTTP01TokenFile_ReplacementAfterIdentityCheck installs a replacement at
// the token's name after cleanup has checked the file's identity and before
// it removes it: the file created is removed and the replacement stays, for
// the managed solver's removal and for the public cleanup.
func TestHTTP01TokenFile_ReplacementAfterIdentityCheck(t *testing.T) {
	for name, run := range map[string]func(t *testing.T, webroot, token string){
		"managed": func(t *testing.T, webroot, token string) {
			tf, err := writeHTTP01TokenFile(webroot, token, "ka", true, testLogger())
			require.NoError(t, err)
			tf.cleanup(testLogger())
		},
		"public": func(t *testing.T, webroot, token string) {
			require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
			CleanupHTTP01TokenFile(webroot, token, testLogger())
		},
	} {
		t.Run(name, func(t *testing.T) {
			webroot := t.TempDir()
			token := "late-" + name
			tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
			hooked := false
			http01AfterIdentityCheck = func() {
				hooked = true
				require.NoError(t, os.WriteFile(tokenPath, []byte("keep"), 0o600))
			}
			t.Cleanup(func() { http01AfterIdentityCheck = nil })

			run(t, webroot, token)

			require.True(t, hooked, "the identity check must have passed")
			got, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
			require.NoError(t, err, "a replacement installed after the identity check must stay")
			assert.Equal(t, "keep", string(got))
			assertNoAsideEntries(t, filepath.Dir(tokenPath))
		})
	}
}

// TestCleanupHTTP01TokenFile_RetriesTransientFailure fails the first
// cleanup's removal: the file stays, and the registration and its handles
// are kept, so a second cleanup removes the file.
func TestCleanupHTTP01TokenFile_RetriesTransientFailure(t *testing.T) {
	defaultRename := http01RenameAside
	t.Cleanup(func() { http01RenameAside = defaultRename })
	webroot := t.TempDir()
	const token = "retry-token"
	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	http01RenameAside = func(int, string, int, string) error { return os.ErrPermission }
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err := os.Lstat(tokenPath)
	require.NoError(t, err, "a failed removal leaves the file")
	createdHTTP01TokenFiles.Lock()
	tf := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
	createdHTTP01TokenFiles.Unlock()
	require.NotNil(t, tf, "a failed removal must keep the registration")
	_, err = tf.file.Stat()
	require.NoError(t, err, "a failed removal must keep the file handle open")

	http01RenameAside = defaultRename
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err = os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "the retried cleanup must remove the file")
	createdHTTP01TokenFiles.Lock()
	_, ok := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
	createdHTTP01TokenFiles.Unlock()
	assert.False(t, ok, "a finished removal releases the registration")
}

// TestHTTP01TokenFile_ManagedRemoveRetries: the managed solver's removal
// reports an unfinished removal and keeps its handles for a retry.
func TestHTTP01TokenFile_ManagedRemoveRetries(t *testing.T) {
	defaultRename := http01RenameAside
	t.Cleanup(func() { http01RenameAside = defaultRename })
	webroot := t.TempDir()
	const token = "managed-retry"
	tf, err := writeHTTP01TokenFile(webroot, token, "ka", true, testLogger())
	require.NoError(t, err)

	http01RenameAside = func(int, string, int, string) error { return os.ErrPermission }
	require.False(t, tf.cleanup(testLogger()))
	_, err = tf.file.Stat()
	require.NoError(t, err, "an unfinished removal keeps the file handle")

	http01RenameAside = defaultRename
	require.True(t, tf.cleanup(testLogger()))
	_, err = os.Lstat(filepath.Join(webroot, ".well-known", "acme-challenge", token))
	assert.True(t, os.IsNotExist(err))
}

// lockStagingDir opens the staging directory as another writer would and
// takes its exclusive lock, waiting for it; the returned func releases it.
func lockStagingDir(t *testing.T, staging string) func() {
	t.Helper()
	fd, err := unix.Open(staging, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	require.NoError(t, unix.Flock(fd, unix.LOCK_EX))
	return func() {
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = unix.Close(fd)
	}
}

// TestHTTP01TokenFile_StagedEntryChangedByLockingWriter has another writer
// of the same user replace the entry inside the held staging directory
// after the identity check and before the removal: a writer that takes the
// staging directory's lock waits until the removal has settled, so its
// replacement is never removed and the file created is.
func TestHTTP01TokenFile_StagedEntryChangedByLockingWriter(t *testing.T) {
	for name, run := range map[string]func(t *testing.T, webroot, token string){
		"managed": func(t *testing.T, webroot, token string) {
			tf, err := writeHTTP01TokenFile(webroot, token, "ka", true, testLogger())
			require.NoError(t, err)
			require.True(t, tf.cleanup(testLogger()))
		},
		"public": func(t *testing.T, webroot, token string) {
			require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
			CleanupHTTP01TokenFile(webroot, token, testLogger())
		},
	} {
		t.Run(name, func(t *testing.T) {
			restoreHTTP01Seams(t)
			webroot := t.TempDir()
			token := "staged-" + name
			dir := filepath.Dir(http01ChallengePath(webroot, token))
			staging := filepath.Join(dir, http01StagingDir)
			replacement := filepath.Join(webroot, "replacement")
			require.NoError(t, os.WriteFile(replacement, []byte("writer"), 0o600))

			locked := make(chan struct{})
			done := make(chan struct{})
			http01AfterIdentityCheck = func() {
				go func() {
					defer close(done)
					unlock := lockStagingDir(t, staging)
					defer unlock()
					close(locked)
					entries, err := os.ReadDir(staging)
					if err != nil || len(entries) == 0 {
						_ = os.Rename(replacement, filepath.Join(staging, "writer"))
						return
					}
					// Replace the staged entry, as a same-user writer could.
					_ = os.Rename(replacement, filepath.Join(staging, entries[0].Name()))
				}()
				select {
				case <-locked:
					t.Error("a writer taking the staging lock must wait until the removal settles")
				case <-time.After(100 * time.Millisecond):
				}
			}

			run(t, webroot, token)
			<-done

			assert.True(t, findContent(t, staging, "writer"), "the writer's replacement in the staging directory must not be removed")
			assert.False(t, findContent(t, dir, "ka"), "the file created must be removed")
			assert.False(t, http01Registered(webroot, token))
		})
	}
}

// TestCleanupHTTP01TokenFile_StagingLockHeldRetried holds the staging
// directory's lock as another writer: the removal does not move the file
// while the lock is held, stays pending, and a cleanup after the lock is
// released removes the file.
func TestCleanupHTTP01TokenFile_StagingLockHeldRetried(t *testing.T) {
	restoreHTTP01Seams(t)
	http01StagingLockWait = 50 * time.Millisecond
	webroot := t.TempDir()
	const token = "lock-held"
	tokenPath := http01ChallengePath(webroot, token)
	staging := filepath.Join(filepath.Dir(tokenPath), http01StagingDir)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
	require.NoError(t, os.Mkdir(staging, 0o700))
	unlock := lockStagingDir(t, staging)

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	got, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
	require.NoError(t, err, "the file must stay at its name while another writer holds the staging lock")
	assert.Equal(t, "ka", string(got))
	assert.True(t, http01Registered(webroot, token), "the removal must stay pending")

	unlock()
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err = os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "the retried cleanup must remove the file")
	assert.False(t, http01Registered(webroot, token))
	assertNoAsideEntries(t, filepath.Dir(tokenPath))
}

// TestHTTP01TokenFile_StagingLockReleased fails the removal after the entry
// was moved into the staging directory: the pending removal keeps the
// staging handle but releases its lock, so another writer can take it at
// once, and the retry takes it again and removes the file.
func TestHTTP01TokenFile_StagingLockReleased(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "lock-released"
	tokenPath := http01ChallengePath(webroot, token)
	tf, err := writeHTTP01TokenFile(webroot, token, "ka", true, testLogger())
	require.NoError(t, err)
	realUnlink := http01UnlinkAside
	http01UnlinkAside = func(int, string) error { return unix.EIO }
	require.False(t, tf.cleanup(testLogger()))
	require.NotNil(t, tf.staging, "a pending removal keeps the staging handle")

	fd, err := unix.Open(filepath.Join(filepath.Dir(tokenPath), http01StagingDir), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer func() { _ = unix.Close(fd) }()
	require.NoError(t, unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB), "a pending removal must not keep the staging lock")
	require.NoError(t, unix.Flock(fd, unix.LOCK_UN))

	http01UnlinkAside = realUnlink
	require.True(t, tf.cleanup(testLogger()))
	assert.False(t, findContent(t, filepath.Dir(tokenPath), "ka"))
	assertNoAsideEntries(t, filepath.Dir(tokenPath))
}

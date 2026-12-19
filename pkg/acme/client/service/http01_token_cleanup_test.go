//go:build unix

package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	write, stat, remove := http01WriteTokenFile, http01StatTokenFile, http01RemoveTokenFile
	t.Cleanup(func() {
		http01WriteTokenFile, http01StatTokenFile, http01RemoveTokenFile = write, stat, remove
	})
}

// failRemoval is a removal seam that always fails transiently.
func failRemoval(*os.Root, string) error { return os.ErrPermission }

// http01Registered reports whether webroot/token holds a registration.
func http01Registered(webroot, token string) bool {
	createdHTTP01TokenFiles.Lock()
	defer createdHTTP01TokenFiles.Unlock()
	_, ok := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
	return ok
}

// replaceInPlace puts a new file with content at path by rename, so the
// name holds another file than the one created.
func replaceInPlace(t *testing.T, path, content string) {
	t.Helper()
	tmp := path + ".tmp"
	require.NoError(t, os.WriteFile(tmp, []byte(content), 0o600))
	require.NoError(t, os.Rename(tmp, path))
}

// readString reads the file at path.
func readString(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test temp dir
	require.NoError(t, err)
	return string(b)
}

// http01PendingCount is the number of registrations whose removal is pending.
func http01PendingCount() int {
	createdHTTP01TokenFiles.Lock()
	defer createdHTTP01TokenFiles.Unlock()
	return createdHTTP01TokenFiles.pending
}

// TestCleanupHTTP01TokenFile_BoundsPendingRemovals: removals that keep
// failing are kept for a retry, each holding its handles open; once
// maxPendingHTTP01TokenFiles are pending, new setups are refused, so the
// process cannot run out of file handles and no created file loses its
// registration. A retry that finishes frees its place.
func TestCleanupHTTP01TokenFile_BoundsPendingRemovals(t *testing.T) {
	restoreHTTP01Seams(t)
	base := http01PendingCount()
	prevMax := maxPendingHTTP01TokenFiles
	maxPendingHTTP01TokenFiles = base + 2
	t.Cleanup(func() { maxPendingHTTP01TokenFiles = prevMax })

	real := http01RemoveTokenFile
	http01RemoveTokenFile = failRemoval
	webroots := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	for i, webroot := range webroots[:2] {
		token := fmt.Sprintf("bounded-%d", i)
		require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
		CleanupHTTP01TokenFile(webroot, token, testLogger())
		assert.True(t, http01Registered(webroot, token), "a failed removal keeps its registration")
	}
	assert.Equal(t, base+2, http01PendingCount())

	// At the bound a new setup is refused before it creates anything, so
	// no file is ever left without its registration.
	err := WriteHTTP01TokenFile(webroots[2], "bounded-2", "ka", testLogger())
	require.Error(t, err, "a setup at the bound is refused")
	_, err = os.Lstat(http01ChallengePath(webroots[2], "bounded-2"))
	assert.True(t, os.IsNotExist(err), "the refused setup creates nothing")
	assert.False(t, http01Registered(webroots[2], "bounded-2"))

	// Removals that keep failing stay pending, however many: the bound
	// never releases a registration whose file is still in place.
	CleanupHTTP01TokenFile(webroots[0], "bounded-0", testLogger())
	assert.True(t, http01Registered(webroots[0], "bounded-0"))

	http01RemoveTokenFile = real
	for i, webroot := range webroots[:2] {
		token := fmt.Sprintf("bounded-%d", i)
		CleanupHTTP01TokenFile(webroot, token, testLogger())
		_, err = os.Lstat(http01ChallengePath(webroot, token))
		assert.True(t, os.IsNotExist(err), "once storage recovers, cleanup removes the file")
		assert.False(t, http01Registered(webroot, token))
	}
	assert.Equal(t, base, http01PendingCount(), "finished retries free their places")
	require.NoError(t, WriteHTTP01TokenFile(webroots[2], "bounded-2", "ka", testLogger()))
	CleanupHTTP01TokenFile(webroots[2], "bounded-2", testLogger())
}

// TestWriteHTTP01TokenFile_SetupLeavesOtherPendingRemovals: a setup in the
// webroot of a pending removal for another token does not retry it (it
// must not block on that token's storage); its own cleanup finishes it.
func TestWriteHTTP01TokenFile_SetupLeavesOtherPendingRemovals(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "removal-pending"
	tokenPath := http01ChallengePath(webroot, token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	real := http01RemoveTokenFile
	calls := 0
	http01RemoveTokenFile = func(*os.Root, string) error { calls++; return os.ErrPermission }
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	require.Equal(t, 1, calls)
	require.True(t, http01Registered(webroot, token))

	require.NoError(t, WriteHTTP01TokenFile(webroot, "next-token", "ka", testLogger()))
	assert.Equal(t, 1, calls, "a setup must not retry another token's removal")
	_, err := os.Lstat(tokenPath)
	require.NoError(t, err)

	http01RemoveTokenFile = real
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err = os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "the pending removal's own cleanup finishes it")
	assert.False(t, http01Registered(webroot, token))
	CleanupHTTP01TokenFile(webroot, "next-token", testLogger())
}

// TestCleanupHTTP01TokenFile_BoundToOwnRegistration: the public cleanup and
// a managed request's cleanup each remove only the file of their own
// registration, even when a removal is pending.
func TestCleanupHTTP01TokenFile_BoundToOwnRegistration(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "bound-cleanup"
	tokenPath := http01ChallengePath(webroot, token)
	cfg := certTestAccountAndSpec("http://127.0.0.1:1/directory")
	cfg.Challenge.HTTP01.WebRoot = webroot
	cm := newCertTestManager(t, cfg).(*certificateManager)
	real := http01RemoveTokenFile

	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "public", testLogger()))
	http01RemoveTokenFile = failRemoval
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	require.True(t, http01Registered(webroot, token))
	http01RemoveTokenFile = real

	req := &client.CertificateRequest{}
	cm.serveHTTP01(req)
	require.Error(t, req.ChallengeSetup("http-01", token, "managed"),
		"a pending public removal keeps the pair reserved until its own cleanup")
	assert.Equal(t, "public", readString(t, tokenPath))
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	require.False(t, http01Registered(webroot, token))
	require.NoError(t, req.ChallengeSetup("http-01", token, "managed"))
	assert.Equal(t, "managed", readString(t, tokenPath))
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	assert.Equal(t, "managed", readString(t, tokenPath), "a public cleanup must not remove a managed request's file")

	http01RemoveTokenFile = failRemoval
	req.ChallengeCleanup("http-01")
	require.True(t, http01Registered(webroot, token))
	http01RemoveTokenFile = real
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "public again", testLogger()))
	req.ChallengeCleanup("http-01")
	assert.Equal(t, "public again", readString(t, tokenPath), "a managed cleanup must not remove a later registration's file")

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err := os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err))
}

// TestCleanupHTTP01TokenFile_SuccessivePublicOwners: a public write whose
// removal is pending keeps the pair reserved, so a second public write of
// the pair is refused until the first cleanup finishes, and the first
// owner's retried cleanup can never remove the second owner's file.
func TestCleanupHTTP01TokenFile_SuccessivePublicOwners(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "successive-public"
	tokenPath := http01ChallengePath(webroot, token)
	real := http01RemoveTokenFile

	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "first", testLogger()))
	http01RemoveTokenFile = failRemoval
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	http01RemoveTokenFile = real

	errSecond := WriteHTTP01TokenFile(webroot, token, "second", testLogger())
	// The first owner retries its cleanup.
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	if errSecond == nil {
		assert.Equal(t, "second", readString(t, tokenPath),
			"the first owner's retried cleanup must not remove the second owner's file")
		return
	}
	_, err := os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "the first owner's retried cleanup removes its own file")
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "second", testLogger()))
	assert.Equal(t, "second", readString(t, tokenPath))
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err = os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err))
}

// TestWriteHTTP01TokenFile_PendingRetryScopedToPair: a setup in another
// webroot neither retries a pending removal nor waits for a stalled one.
func TestWriteHTTP01TokenFile_PendingRetryScopedToPair(t *testing.T) {
	restoreHTTP01Seams(t)
	stalled, other := t.TempDir(), t.TempDir()
	const token = "scoped-retry"
	require.NoError(t, WriteHTTP01TokenFile(stalled, token, "ka", testLogger()))
	real := http01RemoveTokenFile
	calls := 0
	http01RemoveTokenFile = func(*os.Root, string) error { calls++; return os.ErrPermission }
	CleanupHTTP01TokenFile(stalled, token, testLogger())
	require.Equal(t, 1, calls)

	require.NoError(t, WriteHTTP01TokenFile(other, "unrelated", "ka", testLogger()))
	assert.Equal(t, 1, calls, "a setup of another pair must not retry this pending removal")
	http01RemoveTokenFile = real
	CleanupHTTP01TokenFile(other, "unrelated", testLogger())
	require.False(t, http01Registered(other, "unrelated"))

	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	http01RemoveTokenFile = func(dir *os.Root, tok string) error {
		once.Do(func() { close(entered) })
		<-release
		return real(dir, tok)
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

// TestWriteHTTP01TokenFile_EmptyAndDotDotWebroot: an empty webroot
// would name the working directory and is refused; a ".." element is
// accepted and resolved by the filesystem (after a symlink it names the
// parent of the link's target), and cleanup removes the file it created.
func TestWriteHTTP01TokenFile_EmptyAndDotDotWebroot(t *testing.T) {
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
		webroot := link + "/.."
		// ".." after the link names the parent of its target (base/a), as
		// the filesystem resolves it, not the link's parent (base).
		require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
		want := http01ChallengePath(filepath.Join(base, "a"), token)
		assert.Equal(t, "ka", readString(t, want))
		_, err := os.Lstat(filepath.Join(base, ".well-known"))
		assert.True(t, os.IsNotExist(err), "nothing may be written under the link's parent")
		assert.True(t, http01Registered(webroot, token))

		CleanupHTTP01TokenFile(webroot, token, testLogger())
		_, err = os.Lstat(want)
		assert.True(t, os.IsNotExist(err), "cleanup removes the file through the same path")
		assert.False(t, http01Registered(webroot, token))
	})
	t.Run("relative-dot-dot", func(t *testing.T) {
		base := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(base, "cwd"), 0o750))
		t.Chdir(filepath.Join(base, "cwd"))
		const token = "relative-dot-dot"
		webroot := "../www/"
		require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
		want := http01ChallengePath(filepath.Join(base, "www"), token)
		assert.Equal(t, "ka", readString(t, want))
		// An equivalent spelling names the same registration.
		CleanupHTTP01TokenFile(".//../www", token, testLogger())
		_, err := os.Lstat(want)
		assert.True(t, os.IsNotExist(err))
		assert.False(t, http01Registered(webroot, token))
	})
}

// TestCleanupHTTP01TokenFile_ReplacedEntryLeftInPlace: a token file
// replaced before cleanup is not the file created, so cleanup removes
// nothing and the outcome is final.
func TestCleanupHTTP01TokenFile_ReplacedEntryLeftInPlace(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "replaced-before"
	tokenPath := http01ChallengePath(webroot, token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
	replaceInPlace(t, tokenPath, "keep")

	http01RemoveTokenFile = func(*os.Root, string) error {
		t.Error("cleanup removed an entry that is not the file it created")
		return nil
	}

	CleanupHTTP01TokenFile(webroot, token, testLogger())

	assert.Equal(t, "keep", readString(t, tokenPath))
	assert.False(t, http01Registered(webroot, token), "the outcome is final: the registration is released")
}

// TestCertificateManager_HTTP01SharesReservation: managed requests and the
// public write share one reservation per webroot/token pair, so a second
// setup is refused until the first cleanup ends.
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

// TestCertificateManager_RetriesPendingTokenRemoval: a managed request
// whose token removal failed leaves it pending, and the next request's
// cleanup in the webroot finishes it.
func TestCertificateManager_RetriesPendingTokenRemoval(t *testing.T) {
	restoreHTTP01Seams(t)
	fakeCert, _ := selfSignedCert(t, "example.com", 24*time.Hour)
	server := testutil.NewFakeACMEDirectory(t, []string{"http-01"}, [][]byte{fakeCert.Raw})
	cfg := certTestAccountAndSpec(server.DirectoryURL())
	cfg.Challenge.HTTP01.WebRoot = t.TempDir()
	dir := filepath.Join(cfg.Challenge.HTTP01.WebRoot, ".well-known", "acme-challenge")

	real := http01RemoveTokenFile
	http01RemoveTokenFile = failRemoval
	_, err := newCertTestManager(t, cfg).Request(context.Background(), "web")
	require.NoError(t, err)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.NotEmpty(t, entries, "the failed removal leaves the token file")

	http01RemoveTokenFile = real
	_, err = newCertTestManager(t, cfg).Request(context.Background(), "web")
	require.NoError(t, err, "the next request's cleanup retries the pending removal")
	entries, err = os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "the pending removal and the new request's file are both done")
}

// TestWriteHTTP01TokenFile_FailedRollbackKeepsRegistration: a failed setup
// whose rollback cannot remove the file keeps the registration, so cleanup
// or a later setup of the pair finishes the removal.
func TestWriteHTTP01TokenFile_FailedRollbackKeepsRegistration(t *testing.T) {
	for name, retry := range map[string]func(t *testing.T, webroot, token string){
		"cleanup": func(t *testing.T, webroot, token string) {
			CleanupHTTP01TokenFile(webroot, token, testLogger())
			_, err := os.Lstat(http01ChallengePath(webroot, token))
			assert.True(t, os.IsNotExist(err), "cleanup must remove the file of the failed setup")
		},
		"setup again": func(t *testing.T, webroot, token string) {
			require.Error(t, WriteHTTP01TokenFile(webroot, token, "again", testLogger()),
				"the pair stays reserved until the failed write's cleanup")
			CleanupHTTP01TokenFile(webroot, token, testLogger())
			require.NoError(t, WriteHTTP01TokenFile(webroot, token, "again", testLogger()))
			assert.Equal(t, "again", readString(t, http01ChallengePath(webroot, token)))
			CleanupHTTP01TokenFile(webroot, token, testLogger())
		},
	} {
		t.Run(name, func(t *testing.T) {
			restoreHTTP01Seams(t)
			webroot := t.TempDir()
			token := "rollback-" + strings.ReplaceAll(name, " ", "-")
			realRemove, realWrite := http01RemoveTokenFile, http01WriteTokenFile
			http01WriteTokenFile = func(*os.File, string) error { return fmt.Errorf("injected write failure") }
			http01RemoveTokenFile = failRemoval

			err := WriteHTTP01TokenFile(webroot, token, "ka", testLogger())
			require.Error(t, err)
			assert.ErrorIs(t, err, os.ErrPermission, "the rollback failure is reported with the setup error")
			assert.True(t, http01Registered(webroot, token), "the pending removal must stay registered")

			http01RemoveTokenFile, http01WriteTokenFile = realRemove, realWrite
			retry(t, webroot, token)
			assert.False(t, http01Registered(webroot, token))
		})
	}
}

// TestWriteHTTP01TokenFile_RefusesSetupWhileFirstInProgress: a setup of the
// pair is refused while the first setup is still writing its file.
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

// TestCleanupHTTP01TokenFile_RetriesTransientFailure: a failed removal keeps
// the registration and the file handle, and a retried cleanup removes the
// file and releases the registration.
func TestCleanupHTTP01TokenFile_RetriesTransientFailure(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "retry-token"
	tokenPath := http01ChallengePath(webroot, token)
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	real := http01RemoveTokenFile
	http01RemoveTokenFile = failRemoval
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err := os.Lstat(tokenPath)
	require.NoError(t, err, "a failed removal leaves the file")
	createdHTTP01TokenFiles.Lock()
	tf := createdHTTP01TokenFiles.files[testHTTP01Key(webroot, token)]
	createdHTTP01TokenFiles.Unlock()
	require.NotNil(t, tf, "a failed removal must keep the registration")
	_, err = tf.file.Stat()
	require.NoError(t, err, "a failed removal must keep the file handle open")

	http01RemoveTokenFile = real
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err = os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "the retried cleanup must remove the file")
	assert.False(t, http01Registered(webroot, token), "a finished removal releases the registration")
}

// TestHTTP01TokenFile_ManagedRemoveRetries: the managed cleanup reports an
// unfinished removal and finishes it when called again.
func TestHTTP01TokenFile_ManagedRemoveRetries(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	const token = "managed-retry"
	tf, err := writeHTTP01TokenFile(webroot, token, "ka", true, testLogger())
	require.NoError(t, err)

	real := http01RemoveTokenFile
	http01RemoveTokenFile = failRemoval
	require.False(t, tf.cleanup(testLogger()))
	_, err = tf.file.Stat()
	require.NoError(t, err, "an unfinished removal keeps the file handle")

	http01RemoveTokenFile = real
	require.True(t, tf.cleanup(testLogger()))
	_, err = os.Lstat(http01ChallengePath(webroot, token))
	assert.True(t, os.IsNotExist(err))
}

//go:build unix

package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
		http01Retries.Wait()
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

// http01PendingCount is the number of registrations in webroot whose
// removal is pending.
func http01PendingCount(webroot string) int {
	createdHTTP01TokenFiles.Lock()
	defer createdHTTP01TokenFiles.Unlock()
	return createdHTTP01TokenFiles.pending[testHTTP01Key(webroot, "").webroot]
}

// TestCleanupHTTP01TokenFile_BoundsPendingRemovals: removals that keep
// failing are kept for a retry, each holding its handles open; once
// maxPendingHTTP01TokenFiles are pending, new setups are refused, so the
// process cannot run out of file handles and no created file loses its
// registration. A retry that finishes frees its place.
func TestCleanupHTTP01TokenFile_BoundsPendingRemovals(t *testing.T) {
	restoreHTTP01Seams(t)
	prevMax := maxPendingHTTP01TokenFiles
	maxPendingHTTP01TokenFiles = 2
	t.Cleanup(func() { maxPendingHTTP01TokenFiles = prevMax })

	real := http01RemoveTokenFile
	http01RemoveTokenFile = failRemoval
	webroot := t.TempDir()
	webroots := []string{webroot, webroot, webroot}
	base := http01PendingCount(webroot)
	for i, webroot := range webroots[:2] {
		token := fmt.Sprintf("bounded-%d", i)
		require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))
		CleanupHTTP01TokenFile(webroot, token, testLogger())
		assert.True(t, http01Registered(webroot, token), "a failed removal keeps its registration")
	}
	assert.Equal(t, base+2, http01PendingCount(webroot))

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

	http01Retries.Wait()
	http01RemoveTokenFile = real
	for i, webroot := range webroots[:2] {
		token := fmt.Sprintf("bounded-%d", i)
		CleanupHTTP01TokenFile(webroot, token, testLogger())
		_, err = os.Lstat(http01ChallengePath(webroot, token))
		assert.True(t, os.IsNotExist(err), "once storage recovers, cleanup removes the file")
		assert.False(t, http01Registered(webroot, token))
	}
	assert.Equal(t, base, http01PendingCount(webroot), "finished retries free their places")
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
	// The public cleanup has run, so its pending removal is retried by the
	// setup of the pair, which then takes it over.
	require.NoError(t, req.ChallengeSetup("http-01", token, "managed"))
	assert.Equal(t, "managed", readString(t, tokenPath))
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	assert.Equal(t, "managed", readString(t, tokenPath), "a public cleanup must not remove a managed request's file")

	http01RemoveTokenFile = failRemoval
	req.ChallengeCleanup("http-01")
	require.True(t, http01Registered(webroot, token))
	http01Retries.Wait()
	http01RemoveTokenFile = real
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "public again", testLogger()))
	req.ChallengeCleanup("http-01")
	assert.Equal(t, "public again", readString(t, tokenPath), "a managed cleanup must not remove a later registration's file")

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err := os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err))
}

// TestCleanupHTTP01TokenFile_SuccessivePublicOwners: a public write whose
// cleanup ran but could not remove the file is retried on that write's own
// registration, so a second public write of the pair succeeds without the
// first owner calling cleanup again.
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

	// The first owner does not call cleanup again: the second write's
	// reservation retries the first registration's removal and takes the
	// pair over.
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "second", testLogger()))
	assert.Equal(t, "second", readString(t, tokenPath))
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err := os.Lstat(tokenPath)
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
	t.Cleanup(func() { CleanupHTTP01TokenFile(other, "unrelated", testLogger()) })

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
// whose token removal failed leaves it pending; a later request with
// another token leaves that file in place at setup, and its cleanup starts
// the retry that removes it.
func TestCertificateManager_RetriesPendingTokenRemoval(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	cm := newWebrootTestManager(t, webroot)
	firstPath := http01ChallengePath(webroot, "managed-first")

	req1 := &client.CertificateRequest{}
	cm.serveHTTP01(req1)
	require.NoError(t, req1.ChallengeSetup("http-01", "managed-first", "ka"))
	real := http01RemoveTokenFile
	http01RemoveTokenFile = failRemoval
	req1.ChallengeCleanup("http-01")
	require.True(t, http01Registered(webroot, "managed-first"))
	http01Retries.Wait()
	http01RemoveTokenFile = real

	req2 := &client.CertificateRequest{}
	cm.serveHTTP01(req2)
	require.NoError(t, req2.ChallengeSetup("http-01", "managed-second", "ka"))
	_, err := os.Lstat(firstPath)
	require.NoError(t, err, "a setup of another token leaves the pending removal")
	req2.ChallengeCleanup("http-01")
	http01Retries.Wait()
	_, err = os.Lstat(firstPath)
	assert.True(t, os.IsNotExist(err), "the second request's cleanup retries the first token's removal")
	assert.False(t, http01Registered(webroot, "managed-first"))
	_, err = os.Lstat(http01ChallengePath(webroot, "managed-second"))
	assert.True(t, os.IsNotExist(err))
}

// newWebrootTestManager is a certificate manager serving HTTP-01 from
// webroot.
func newWebrootTestManager(t *testing.T, webroot string) *certificateManager {
	t.Helper()
	cfg := certTestAccountAndSpec("http://127.0.0.1:1/directory")
	cfg.Challenge.HTTP01.WebRoot = webroot
	return newCertTestManager(t, cfg).(*certificateManager)
}

// pendingManagedRemoval sets up token through a managed request in webroot
// and fails its removal, leaving it pending.
func pendingManagedRemoval(t *testing.T, cm *certificateManager, webroot, token string) {
	t.Helper()
	req := &client.CertificateRequest{}
	cm.serveHTTP01(req)
	require.NoError(t, req.ChallengeSetup("http-01", token, "ka"))
	real := http01RemoveTokenFile
	http01RemoveTokenFile = failRemoval
	req.ChallengeCleanup("http-01")
	http01Retries.Wait()
	http01RemoveTokenFile = real
	require.True(t, http01Registered(webroot, token))
}

// TestCertificateManager_RecoversAtPendingBound: once the pending removals
// reach the bound and storage recovers, a setup with a fresh token is
// refused but starts their retry, so a later setup succeeds.
func TestCertificateManager_RecoversAtPendingBound(t *testing.T) {
	restoreHTTP01Seams(t)
	prevMax := maxPendingHTTP01TokenFiles
	maxPendingHTTP01TokenFiles = 1
	t.Cleanup(func() { maxPendingHTTP01TokenFiles = prevMax })
	webroot := t.TempDir()
	cm := newWebrootTestManager(t, webroot)
	pendingManagedRemoval(t, cm, webroot, "bound-first")

	req := &client.CertificateRequest{}
	cm.serveHTTP01(req)
	require.Error(t, req.ChallengeSetup("http-01", "bound-fresh", "ka"), "a setup at the bound is refused")
	http01Retries.Wait()
	_, err := os.Lstat(http01ChallengePath(webroot, "bound-first"))
	assert.True(t, os.IsNotExist(err), "the refusal retries the pending removal")
	require.NoError(t, req.ChallengeSetup("http-01", "bound-fresh", "ka"), "a setup succeeds once storage recovers")
	req.ChallengeCleanup("http-01")
	_, err = os.Lstat(http01ChallengePath(webroot, "bound-fresh"))
	assert.True(t, os.IsNotExist(err))
}

// TestCertificateManager_CleanupDoesNotWaitForOtherRemovals: a request's
// cleanup removes its own file and returns while another token's retried
// removal is stalled.
func TestCertificateManager_CleanupDoesNotWaitForOtherRemovals(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	cm := newWebrootTestManager(t, webroot)
	pendingManagedRemoval(t, cm, webroot, "stalled-other")

	real := http01RemoveTokenFile
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	http01RemoveTokenFile = func(dir *os.Root, tok string) error {
		if tok == "stalled-other" {
			once.Do(func() { close(entered) })
			<-release
		}
		return real(dir, tok)
	}
	req := &client.CertificateRequest{}
	cm.serveHTTP01(req)
	require.NoError(t, req.ChallengeSetup("http-01", "own-token", "ka"))
	done := make(chan struct{})
	go func() { req.ChallengeCleanup("http-01"); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("a request's cleanup waited for another token's stalled removal")
	}
	_, err := os.Lstat(http01ChallengePath(webroot, "own-token"))
	assert.True(t, os.IsNotExist(err), "the request's own file is removed")
	<-entered
	close(release)
	http01Retries.Wait()
	_, err = os.Lstat(http01ChallengePath(webroot, "stalled-other"))
	assert.True(t, os.IsNotExist(err), "the retry off the request's path finishes the other removal")
}

// TestCleanupHTTP01TokenFile_RetriedWithoutSecondCall: a public cleanup that
// could not remove its file is finished by this process on that write's
// registration, without its caller calling cleanup again.
func TestCleanupHTTP01TokenFile_RetriedWithoutSecondCall(t *testing.T) {
	restoreHTTP01Seams(t)
	webroot := t.TempDir()
	require.NoError(t, WriteHTTP01TokenFile(webroot, "public-pending", "ka", testLogger()))
	real := http01RemoveTokenFile
	http01RemoveTokenFile = failRemoval
	CleanupHTTP01TokenFile(webroot, "public-pending", testLogger())
	http01Retries.Wait()
	http01RemoveTokenFile = real
	require.True(t, http01Registered(webroot, "public-pending"))

	require.NoError(t, WriteHTTP01TokenFile(webroot, "public-later", "ka", testLogger()))
	CleanupHTTP01TokenFile(webroot, "public-later", testLogger())
	http01Retries.Wait()
	_, err := os.Lstat(http01ChallengePath(webroot, "public-pending"))
	assert.True(t, os.IsNotExist(err), "a later cleanup retries the pending removal")
	assert.False(t, http01Registered(webroot, "public-pending"))
}

// TestCleanupHTTP01TokenFile_ParentComponentOnSetupOnly: a webroot written
// through an ordinary directory and ".." is cleaned up through its plain
// spelling.
func TestCleanupHTTP01TokenFile_ParentComponentOnSetupOnly(t *testing.T) {
	restoreHTTP01Seams(t)
	base := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(base, "app"), 0o750))
	sep := string(filepath.Separator)
	const token = "parent-component"
	require.NoError(t, WriteHTTP01TokenFile(base+sep+"app"+sep+".."+sep+"www", token, "ka", testLogger()))
	webroot := filepath.Join(base, "www")
	assert.Equal(t, "ka", readString(t, http01ChallengePath(webroot, token)))

	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err := os.Lstat(http01ChallengePath(webroot, token))
	assert.True(t, os.IsNotExist(err), "cleanup through the plain spelling removes the file")
	assert.False(t, http01Registered(webroot, token))
}

// TestWriteHTTP01TokenFile_FailedRollbackKeepsRegistration: a failed setup
// whose rollback cannot remove the file keeps the registration, so cleanup
// or a later setup of the pair, without a cleanup first, finishes the
// removal.
func TestWriteHTTP01TokenFile_FailedRollbackKeepsRegistration(t *testing.T) {
	for name, retry := range map[string]func(t *testing.T, webroot, token string){
		"cleanup": func(t *testing.T, webroot, token string) {
			CleanupHTTP01TokenFile(webroot, token, testLogger())
			_, err := os.Lstat(http01ChallengePath(webroot, token))
			assert.True(t, os.IsNotExist(err), "cleanup must remove the file of the failed setup")
		},
		"setup again": func(t *testing.T, webroot, token string) {
			require.NoError(t, WriteHTTP01TokenFile(webroot, token, "again", testLogger()),
				"a failed write needs no caller cleanup before the pair is set up again")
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

// TestWriteHTTP01TokenFile_PendingBoundIsPerWebroot: pending removals at the
// bound in one webroot neither refuse a setup in another webroot nor are
// retried by that webroot's setup or cleanup.
func TestWriteHTTP01TokenFile_PendingBoundIsPerWebroot(t *testing.T) {
	restoreHTTP01Seams(t)
	prevMax := maxPendingHTTP01TokenFiles
	maxPendingHTTP01TokenFiles = 1
	t.Cleanup(func() { maxPendingHTTP01TokenFiles = prevMax })

	faulty, healthy := t.TempDir(), t.TempDir()
	const token = "faulty-pending"
	require.NoError(t, WriteHTTP01TokenFile(faulty, token, "ka", testLogger()))
	real := http01RemoveTokenFile
	var mu sync.Mutex
	var removed []string
	http01RemoveTokenFile = func(dir *os.Root, tok string) error {
		mu.Lock()
		removed = append(removed, tok)
		mu.Unlock()
		if tok == token {
			return os.ErrPermission
		}
		return real(dir, tok)
	}
	CleanupHTTP01TokenFile(faulty, token, testLogger())
	require.Equal(t, 1, http01PendingCount(faulty))

	require.NoError(t, WriteHTTP01TokenFile(healthy, "healthy-fresh", "ka", testLogger()),
		"a pending removal in another webroot does not refuse this setup")
	CleanupHTTP01TokenFile(healthy, "healthy-fresh", testLogger())
	http01Retries.Wait()
	mu.Lock()
	assert.Equal(t, []string{token, "healthy-fresh"}, removed,
		"the healthy webroot's setup and cleanup retry nothing in the faulty one")
	mu.Unlock()

	http01RemoveTokenFile = real
	CleanupHTTP01TokenFile(faulty, token, testLogger())
	assert.False(t, http01Registered(faulty, token))
	assert.Equal(t, 0, http01PendingCount(faulty))
}

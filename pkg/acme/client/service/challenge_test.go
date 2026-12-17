// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers/azure"
	"github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers/clouddns"
	"github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers/cloudflare"
	"github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers/route53"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// occupyPort binds and holds a loopback listener so a test can pass its port
// to a second bind attempt that must fail. The listener stays open for the
// life of the test (closed via t.Cleanup), so unlike a "reserve, release,
// rebind" helper there is no window in which another process can steal the
// port: the same listener that reserved it is still holding it when the
// code under test tries to bind.
func occupyPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	_, port, err := net.SplitHostPort(l.Addr().String())
	require.NoError(t, err)
	return port
}

// challengeServerPort starts cs and returns the port the kernel assigned it.
// cs must have been constructed with port "0" so Start asks the kernel for
// an unused port directly instead of a helper pre-allocating one and
// releasing it for Start to race against.
func challengeServerPort(t *testing.T, cs *ChallengeServer) string {
	t.Helper()
	require.NoError(t, cs.Start())
	addr, ok := cs.Addr().(*net.TCPAddr)
	require.True(t, ok, "ChallengeServer.Addr() must return a *net.TCPAddr after Start")
	return fmt.Sprintf("%d", addr.Port)
}

// TestNewChallengeServer verifies that a ChallengeServer is constructed with
// the correct token, keyAuth, port, and logger fields.
func TestNewChallengeServer(t *testing.T) {
	logger := testLogger()
	cs := NewChallengeServer("", "8080", "test-token", "test-key-auth", logger)

	require.NotNil(t, cs)
	assert.Equal(t, "test-token", cs.token)
	assert.Equal(t, "test-key-auth", cs.keyAuth)
	assert.Equal(t, "8080", cs.port)
	assert.Empty(t, cs.host, "the defaults-layer host is empty: every interface")
	assert.Equal(t, logger, cs.logger)
	assert.Nil(t, cs.server, "server must be nil before Start is called")
}

// TestChallengeServer_HandleChallenge_Success verifies that the server
// responds with the key authorization for a matching token request.
func TestChallengeServer_HandleChallenge_Success(t *testing.T) {
	token := "challenge-token-abc"
	keyAuth := "challenge-token-abc.thumbprint123"

	cs := NewChallengeServer("", "0", token, keyAuth, testLogger())
	port := challengeServerPort(t, cs)
	defer cs.Shutdown()

	url := fmt.Sprintf("http://127.0.0.1:%s/.well-known/acme-challenge/%s", port, token)
	resp, err := http.Get(url) //nolint:gosec // G107: URL targets this test's own 127.0.0.1 challenge server, not attacker-controlled input
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/plain", resp.Header.Get("Content-Type"))

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, keyAuth, string(body))
}

// TestChallengeServer_HandleChallenge_WrongToken verifies that requesting
// a non-matching token returns 404.
func TestChallengeServer_HandleChallenge_WrongToken(t *testing.T) {
	cs := NewChallengeServer("", "0", "expected-token", "ka", testLogger())
	port := challengeServerPort(t, cs)
	defer cs.Shutdown()

	url := fmt.Sprintf("http://127.0.0.1:%s/.well-known/acme-challenge/wrong-token", port)
	resp, err := http.Get(url) //nolint:gosec // G107: URL targets this test's own 127.0.0.1 challenge server, not attacker-controlled input
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// TestWriteHTTP01TokenFile_InvalidWebroot verifies that an error is returned
// when the webroot path is not writable.
func TestWriteHTTP01TokenFile_InvalidWebroot(t *testing.T) {
	err := WriteHTTP01TokenFile("/dev/null/impossible", "tok", "ka", testLogger())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to create challenge directory")
}

// TestCleanupHTTP01TokenFile_Success verifies that the token file is removed.
func TestCleanupHTTP01TokenFile_Success(t *testing.T) {
	webroot := t.TempDir()
	token := "cleanup-token"

	// Create the token file first
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	_, err := os.Stat(tokenPath)
	require.NoError(t, err, "token file must exist before cleanup")

	CleanupHTTP01TokenFile(webroot, token, testLogger())

	_, err = os.Stat(tokenPath)
	assert.True(t, os.IsNotExist(err), "token file must be removed after cleanup")
}

// TestCleanupHTTP01TokenFile_EmptyWebroot verifies that cleanup with an empty
// webroot is a no-op and does not panic.
func TestCleanupHTTP01TokenFile_EmptyWebroot(t *testing.T) {
	CleanupHTTP01TokenFile("", "tok", testLogger())
}

// TestValidateHTTP01Token verifies that RFC 8555 Section 8.3 token format
// validation accepts well-formed base64url tokens and refuses path
// traversal sequences, embedded separators, and empty input.
func TestValidateHTTP01Token(t *testing.T) {
	tests := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{name: "valid base64url token", token: "gvOUcHiVIxNQ1mMFj4KMJfl3n0dp2v-6qN3TttMOsm0", wantErr: false},
		{name: "valid short token", token: "abc123", wantErr: false},
		{name: "parent directory traversal", token: "../x", wantErr: true},
		{name: "embedded path separator", token: "a/b", wantErr: true},
		{name: "empty token", token: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateHTTP01Token(tt.token)
			if tt.wantErr {
				require.Error(t, err)
				var invalidErr ErrInvalidHTTP01Token
				assert.ErrorAs(t, err, &invalidErr)
				assert.Equal(t, tt.token, invalidErr.Token)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestWriteHTTP01TokenFile_InvalidToken verifies that WriteHTTP01TokenFile
// refuses tokens carrying path traversal sequences or separators before
// joining them into a filesystem path, and that no file is written for
// them anywhere on disk, including outside the webroot.
func TestWriteHTTP01TokenFile_InvalidToken(t *testing.T) {
	invalidTokens := []string{"../x", "a/b", ""}

	for _, token := range invalidTokens {
		t.Run(token, func(t *testing.T) {
			webroot := t.TempDir()

			err := WriteHTTP01TokenFile(webroot, token, "ka", testLogger())
			require.Error(t, err)
			var invalidErr ErrInvalidHTTP01Token
			assert.ErrorAs(t, err, &invalidErr)

			// The challenge directory is created after validation, so an
			// invalid token must leave no trace of it at all.
			_, statErr := os.Stat(filepath.Join(webroot, ".well-known"))
			assert.True(t, os.IsNotExist(statErr), "no files should be written for an invalid token")

			// A traversal token in particular must not escape webroot.
			outside := filepath.Join(filepath.Dir(webroot), "x")
			_, outsideErr := os.Stat(outside)
			assert.True(t, os.IsNotExist(outsideErr), "token traversal must not escape webroot")
		})
	}
}

// TestCleanupHTTP01TokenFile_InvalidToken verifies that CleanupHTTP01TokenFile
// refuses a path traversal token and never touches anything outside webroot.
func TestCleanupHTTP01TokenFile_InvalidToken(t *testing.T) {
	webroot := t.TempDir()

	// Plant a sentinel file at the location "../x" would resolve to,
	// relative to webroot's ".well-known/acme-challenge" directory, and
	// confirm cleanup never reaches it.
	sentinel := filepath.Join(filepath.Dir(webroot), "x")
	require.NoError(t, os.WriteFile(sentinel, []byte("do-not-delete"), 0600))
	t.Cleanup(func() { _ = os.Remove(sentinel) })

	CleanupHTTP01TokenFile(webroot, "../x", testLogger())

	_, err := os.Stat(sentinel)
	require.NoError(t, err, "a traversal token must not delete files outside webroot")
}

// TestWriteHTTP01TokenFile_SymlinkedChallengeDirOutsideWebroot verifies that
// a .well-known directory that is a symlink leaving the webroot is refused:
// the token file is never written outside the configured root.
func TestWriteHTTP01TokenFile_SymlinkedChallengeDirOutsideWebroot(t *testing.T) {
	webroot := t.TempDir()
	outside := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(webroot, ".well-known")))

	err := WriteHTTP01TokenFile(webroot, "escape-token", "ka", testLogger())
	require.Error(t, err)

	_, statErr := os.Stat(filepath.Join(outside, "acme-challenge", "escape-token"))
	assert.True(t, os.IsNotExist(statErr), "token file must not be written outside the webroot")
}

// TestHTTP01TokenFile_RemoveAfterWebrootSwitch verifies that the solver's
// cleanup removes the file it created, in the challenge directory it created
// it in, even when the webroot symlink is switched to another directory
// holding a file of the same name between creation and cleanup.
func TestHTTP01TokenFile_RemoveAfterWebrootSwitch(t *testing.T) {
	base := t.TempDir()
	first := filepath.Join(base, "first")
	second := filepath.Join(base, "second")
	require.NoError(t, os.MkdirAll(first, 0o750))
	link := filepath.Join(base, "webroot")
	require.NoError(t, os.Symlink(first, link))

	const token = "switch-token"
	tf, err := createHTTP01TokenFile(link, token, "ka", testLogger())
	require.NoError(t, err)

	// Switch the webroot to a second tree holding an unrelated file at the
	// same relative path.
	victim := filepath.Join(second, ".well-known", "acme-challenge", token)
	require.NoError(t, os.MkdirAll(filepath.Dir(victim), 0o750))
	require.NoError(t, os.WriteFile(victim, []byte("keep"), 0o600))
	require.NoError(t, os.Remove(link))
	require.NoError(t, os.Symlink(second, link))

	tf.remove(testLogger())

	_, err = os.Stat(filepath.Join(first, ".well-known", "acme-challenge", token))
	assert.True(t, os.IsNotExist(err), "the token file created must be removed")
	_, err = os.Stat(victim)
	require.NoError(t, err, "cleanup must not remove a file in the switched-in webroot")
}

// TestSetupHTTP01Challenge_CleanupAfterWebrootSwitch drives the public
// webroot lifecycle: the webroot symlink switches between setup and cleanup,
// and cleanup removes the file setup created, not the same-named file in the
// switched-in deployment.
func TestSetupHTTP01Challenge_CleanupAfterWebrootSwitch(t *testing.T) {
	base := t.TempDir()
	first := filepath.Join(base, "first")
	second := filepath.Join(base, "second")
	require.NoError(t, os.MkdirAll(first, 0o750))
	link := filepath.Join(base, "webroot")
	require.NoError(t, os.Symlink(first, link))
	config := &Config{Challenge: ChallengeConfig{HTTP01: HTTP01Config{WebRoot: link}}}

	const token = "public-switch-token"
	server, err := SetupHTTP01Challenge(config, testLogger(), token, "ka")
	require.NoError(t, err)
	require.Nil(t, server)

	victim := filepath.Join(second, ".well-known", "acme-challenge", token)
	require.NoError(t, os.MkdirAll(filepath.Dir(victim), 0o750))
	require.NoError(t, os.WriteFile(victim, []byte("keep"), 0o600))
	require.NoError(t, os.Remove(link))
	require.NoError(t, os.Symlink(second, link))

	CleanupHTTP01TokenFile(link, token, testLogger())

	_, err = os.Stat(filepath.Join(first, ".well-known", "acme-challenge", token))
	assert.True(t, os.IsNotExist(err), "the token file setup created must be removed")
	got, err := os.ReadFile(victim) //nolint:gosec // test temp dir
	require.NoError(t, err, "cleanup must not remove a file in the switched-in webroot")
	assert.Equal(t, "keep", string(got))
}

// TestHTTP01TokenFile_RemoveSkipsInPlaceReplacement replaces the token file
// at its own name after creation: the managed solver's removal leaves the
// replacement, which is not the file it created.
func TestHTTP01TokenFile_RemoveSkipsInPlaceReplacement(t *testing.T) {
	webroot := t.TempDir()
	const token = "replaced-token"
	tf, err := createHTTP01TokenFile(webroot, token, "ka", testLogger())
	require.NoError(t, err)

	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	replacement := tokenPath + ".new"
	require.NoError(t, os.WriteFile(replacement, []byte("keep"), 0o600))
	require.NoError(t, os.Rename(replacement, tokenPath))

	tf.remove(testLogger())

	got, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
	require.NoError(t, err, "removal must not unlink a replacement at the token name")
	assert.Equal(t, "keep", string(got))
	assertNoAsideEntries(t, filepath.Dir(tokenPath))
}

// TestCleanupHTTP01TokenFile_InPlaceReplacement is the same replacement
// through the public write and cleanup.
func TestCleanupHTTP01TokenFile_InPlaceReplacement(t *testing.T) {
	webroot := t.TempDir()
	const token = "public-replaced-token"
	require.NoError(t, WriteHTTP01TokenFile(webroot, token, "ka", testLogger()))

	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	replacement := tokenPath + ".new"
	require.NoError(t, os.WriteFile(replacement, []byte("keep"), 0o600))
	require.NoError(t, os.Rename(replacement, tokenPath))

	CleanupHTTP01TokenFile(webroot, token, testLogger())

	got, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
	require.NoError(t, err, "cleanup must not unlink a replacement at the token name")
	assert.Equal(t, "keep", string(got))
	assertNoAsideEntries(t, filepath.Dir(tokenPath))
}

// TestCleanupHTTP01TokenFile_NotCreatedLeftInPlace: cleanup of a token no
// write created leaves a file of that name alone.
func TestCleanupHTTP01TokenFile_NotCreatedLeftInPlace(t *testing.T) {
	webroot := t.TempDir()
	const token = "foreign-token"
	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	require.NoError(t, os.MkdirAll(filepath.Dir(tokenPath), 0o750))
	require.NoError(t, os.WriteFile(tokenPath, []byte("keep"), 0o600))

	CleanupHTTP01TokenFile(webroot, token, testLogger())

	_, err := os.Stat(tokenPath)
	require.NoError(t, err, "cleanup must not remove a file it did not create")
}


// TestCleanupHTTP01TokenFile_EquivalentWebrootSpelling writes with one
// spelling of the webroot and cleans up with another: cleanup finds the
// registration, removes the token file and releases the directory handle.
func TestCleanupHTTP01TokenFile_EquivalentWebrootSpelling(t *testing.T) {
	webroot := t.TempDir()
	const token = "spelling-token"
	require.NoError(t, WriteHTTP01TokenFile(webroot+"/", token, "ka", testLogger()))

	CleanupHTTP01TokenFile(webroot+"/./x/..", token, testLogger())

	_, err := os.Stat(filepath.Join(webroot, ".well-known", "acme-challenge", token))
	assert.True(t, os.IsNotExist(err), "cleanup under an equivalent spelling must remove the token file")
	createdHTTP01TokenFiles.Lock()
	defer createdHTTP01TokenFiles.Unlock()
	_, ok := createdHTTP01TokenFiles.files[newHTTP01TokenKey(webroot, token)]
	assert.False(t, ok, "the registration and its directory handle must be released")
}


// TestWriteHTTP01TokenFile_RefusesOverlappingSetup switches the webroot
// while a challenge is outstanding and sets up the same token again: the
// second setup is refused, so the first setup's cleanup still removes its own
// file and nothing in the switched-in webroot. Once cleanup completes the
// pair can be set up again.
func TestWriteHTTP01TokenFile_RefusesOverlappingSetup(t *testing.T) {
	base := t.TempDir()
	first := filepath.Join(base, "first")
	second := filepath.Join(base, "second")
	require.NoError(t, os.MkdirAll(first, 0o750))
	require.NoError(t, os.MkdirAll(second, 0o750))
	link := filepath.Join(base, "webroot")
	require.NoError(t, os.Symlink(first, link))

	const token = "overlap-token"
	require.NoError(t, WriteHTTP01TokenFile(link, token, "first", testLogger()))
	require.NoError(t, os.Remove(link))
	require.NoError(t, os.Symlink(second, link))

	err := WriteHTTP01TokenFile(link, token, "second", testLogger())
	require.Error(t, err, "an overlapping setup of the same webroot/token must be refused")
	secondPath := filepath.Join(second, ".well-known", "acme-challenge", token)
	_, err = os.Stat(secondPath)
	assert.True(t, os.IsNotExist(err), "the refused setup must create nothing")

	CleanupHTTP01TokenFile(link, token, testLogger())
	_, err = os.Stat(filepath.Join(first, ".well-known", "acme-challenge", token))
	assert.True(t, os.IsNotExist(err), "cleanup must remove the first setup's file")

	require.NoError(t, WriteHTTP01TokenFile(link, token, "second", testLogger()),
		"after cleanup the pair can be set up again")
	CleanupHTTP01TokenFile(link, token, testLogger())
	_, err = os.Stat(secondPath)
	assert.True(t, os.IsNotExist(err))
}


// TestHTTP01TokenFile_HoldsFileOpenUntilRemoval: the token file stays open
// from creation to removal, so after the original is unlinked its inode
// cannot be reused by a new file at the token's name; removal leaves that new
// file in place and then releases the handle.
func TestHTTP01TokenFile_HoldsFileOpenUntilRemoval(t *testing.T) {
	webroot := t.TempDir()
	const token = "reuse-token"
	tf, err := createHTTP01TokenFile(webroot, token, "ka", testLogger())
	require.NoError(t, err)
	require.NotNil(t, tf.file)
	held, err := tf.file.Stat()
	require.NoError(t, err, "the token file must be open after creation")
	require.True(t, os.SameFile(tf.info, held))

	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	require.NoError(t, os.Remove(tokenPath))
	require.NoError(t, os.WriteFile(tokenPath, []byte("keep"), 0o600))
	fresh, err := os.Lstat(tokenPath)
	require.NoError(t, err)
	require.False(t, os.SameFile(tf.info, fresh), "the open original's inode must not be reused")

	tf.remove(testLogger())

	got, err := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
	require.NoError(t, err, "removal must leave a new file at the token name")
	assert.Equal(t, "keep", string(got))
	_, err = tf.file.Stat()
	assert.ErrorIs(t, err, os.ErrClosed, "removal must release the token file handle")
}


// TestHTTP01TokenFile_ReplacementAfterIdentityCheck installs a replacement at
// the token's name after cleanup has checked the file's identity and before
// it removes it: the file created is removed and the replacement stays, for
// the managed solver's removal and for the public cleanup.
func TestHTTP01TokenFile_ReplacementAfterIdentityCheck(t *testing.T) {
	for name, run := range map[string]func(t *testing.T, webroot, token string){
		"managed": func(t *testing.T, webroot, token string) {
			tf, err := createHTTP01TokenFile(webroot, token, "ka", testLogger())
			require.NoError(t, err)
			tf.remove(testLogger())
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

// assertNoAsideEntries fails if a cleanup left an entry at a private
// cleanup name in the challenge directory.
func assertNoAsideEntries(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), http01AsidePrefix, "cleanup left an entry aside")
	}
}


// TestCreateHTTP01TokenFile_RollbackOwnership fails setup after the
// exclusive create and checks the rollback applies the ownership rule: with
// the file's identity unknown the entry is left alone; after a failed write
// the file created is removed, but a replacement installed at the token's
// name is not.
func TestCreateHTTP01TokenFile_RollbackOwnership(t *testing.T) {
	failWrite := func(replace bool) func(*os.File, string) error {
		return func(f *os.File, _ string) error {
			if replace {
				p := f.Name()
				if err := os.Rename(p, p+".old"); err != nil {
					return err
				}
				if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
					return err
				}
			}
			return fmt.Errorf("injected write failure")
		}
	}
	t.Run("identity unknown", func(t *testing.T) {
		http01StatTokenFile = func(*os.File) (os.FileInfo, error) { return nil, fmt.Errorf("injected stat failure") }
		t.Cleanup(func() { http01StatTokenFile = func(f *os.File) (os.FileInfo, error) { return f.Stat() } })
		webroot := t.TempDir()
		const token = "stat-fail"
		_, err := createHTTP01TokenFile(webroot, token, "ka", testLogger())
		require.Error(t, err)
		_, err = os.Lstat(filepath.Join(webroot, ".well-known", "acme-challenge", token))
		require.NoError(t, err, "an entry whose identity is unknown must be left in place")
	})
	for name, replace := range map[string]bool{"own file removed": false, "replacement kept": true} {
		t.Run(name, func(t *testing.T) {
			defaultWrite := http01WriteTokenFile
			http01WriteTokenFile = failWrite(replace)
			t.Cleanup(func() { http01WriteTokenFile = defaultWrite })
			webroot := t.TempDir()
			const token = "write-fail"
			tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
			err := WriteHTTP01TokenFile(webroot, token, "ka", testLogger())
			require.Error(t, err)
			if replace {
				got, rerr := os.ReadFile(tokenPath) //nolint:gosec // test temp dir
				require.NoError(t, rerr, "rollback must not remove a replacement at the token name")
				assert.Equal(t, "keep", string(got))
				_, rerr = os.Lstat(tokenPath + ".old")
				require.NoError(t, rerr, "the file created was moved away by the test, not by rollback")
			} else {
				_, rerr := os.Lstat(tokenPath)
				assert.True(t, os.IsNotExist(rerr), "rollback must remove the file setup created")
			}
			assertNoAsideEntries(t, filepath.Dir(tokenPath))
			createdHTTP01TokenFiles.Lock()
			_, reserved := createdHTTP01TokenFiles.files[newHTTP01TokenKey(webroot, token)]
			createdHTTP01TokenFiles.Unlock()
			assert.False(t, reserved, "a failed setup must release its reservation")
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

	http01RenameAside = func(*os.Root, string, string) error { return os.ErrPermission }
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err := os.Lstat(tokenPath)
	require.NoError(t, err, "a failed removal leaves the file")
	createdHTTP01TokenFiles.Lock()
	tf := createdHTTP01TokenFiles.files[newHTTP01TokenKey(webroot, token)]
	createdHTTP01TokenFiles.Unlock()
	require.NotNil(t, tf, "a failed removal must keep the registration")
	_, err = tf.file.Stat()
	require.NoError(t, err, "a failed removal must keep the file handle open")

	http01RenameAside = defaultRename
	CleanupHTTP01TokenFile(webroot, token, testLogger())
	_, err = os.Lstat(tokenPath)
	assert.True(t, os.IsNotExist(err), "the retried cleanup must remove the file")
	createdHTTP01TokenFiles.Lock()
	_, ok := createdHTTP01TokenFiles.files[newHTTP01TokenKey(webroot, token)]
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
	tf, err := createHTTP01TokenFile(webroot, token, "ka", testLogger())
	require.NoError(t, err)

	http01RenameAside = func(*os.Root, string, string) error { return os.ErrPermission }
	require.False(t, tf.remove(testLogger()))
	_, err = tf.file.Stat()
	require.NoError(t, err, "an unfinished removal keeps the file handle")

	http01RenameAside = defaultRename
	require.True(t, tf.remove(testLogger()))
	_, err = os.Lstat(filepath.Join(webroot, ".well-known", "acme-challenge", token))
	assert.True(t, os.IsNotExist(err))
}

// TestHTTP01TokenFile_DirectoryReplacementRestored replaces the token file
// with a directory: removal moves it aside, finds it is not the file created
// and renames it back to the token's name.
func TestHTTP01TokenFile_DirectoryReplacementRestored(t *testing.T) {
	webroot := t.TempDir()
	const token = "dir-token"
	tf, err := createHTTP01TokenFile(webroot, token, "ka", testLogger())
	require.NoError(t, err)
	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	require.NoError(t, os.Remove(tokenPath))
	require.NoError(t, os.Mkdir(tokenPath, 0o750))

	require.True(t, tf.remove(testLogger()))
	st, err := os.Lstat(tokenPath)
	require.NoError(t, err, "the replacement directory must be back at the token name")
	assert.True(t, st.IsDir())
	assertNoAsideEntries(t, filepath.Dir(tokenPath))
}

// TestComputeDNS01Response verifies the DNS-01 response computation matches
// RFC 8555 Section 8.4: base64url(SHA-256(keyAuthorization)).
func TestComputeDNS01Response(t *testing.T) {
	keyAuth := "token.thumbprint"
	hash := sha256.Sum256([]byte(keyAuth))
	expected := base64.RawURLEncoding.EncodeToString(hash[:])

	result := ComputeDNS01Response(keyAuth)
	assert.Equal(t, expected, result)
}

// TestSetupHTTP01Challenge_WebrootMode verifies that SetupHTTP01Challenge
// writes the token file when a webroot is configured.
func TestSetupHTTP01Challenge_WebrootMode(t *testing.T) {
	webroot := t.TempDir()
	config := &Config{
		Challenge: ChallengeConfig{
			HTTP01: HTTP01Config{
				WebRoot: webroot,
			},
		},
	}

	server, err := SetupHTTP01Challenge(config, testLogger(), "tok", "ka")
	require.NoError(t, err)
	assert.Nil(t, server, "server must be nil in webroot mode")

	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", "tok")
	content, err := os.ReadFile(tokenPath)
	require.NoError(t, err)
	assert.Equal(t, "ka", string(content))
}

// TestSetupHTTP01Challenge_PortInUse verifies that SetupHTTP01Challenge returns
// an ErrChallengeSetupFailed when the port is occupied.
func TestSetupHTTP01Challenge_PortInUse(t *testing.T) {
	port := occupyPort(t)

	config := &Config{
		Challenge: ChallengeConfig{
			HTTP01: HTTP01Config{
				Port: port,
			},
		},
	}

	server, err := SetupHTTP01Challenge(config, testLogger(), "tok", "ka")
	require.Error(t, err)
	assert.Nil(t, server)

	var setupErr ErrChallengeSetupFailed
	assert.ErrorAs(t, err, &setupErr)
	assert.Equal(t, "http-01", setupErr.ChallengeType)
}

// TestSetupHTTP01Challenge_WebrootInvalidPath verifies that
// SetupHTTP01Challenge returns an error when the webroot path is invalid.
func TestSetupHTTP01Challenge_WebrootInvalidPath(t *testing.T) {
	config := &Config{
		Challenge: ChallengeConfig{
			HTTP01: HTTP01Config{
				WebRoot: "/dev/null/impossible",
			},
		},
	}

	server, err := SetupHTTP01Challenge(config, testLogger(), "tok", "ka")
	require.Error(t, err)
	assert.Nil(t, server)
}

// TestSetupDNS01Challenge_ManualMode verifies that SetupDNS01Challenge
// returns a nil challenge and no error when no provider is configured -
// the record must be created manually.
func TestSetupDNS01Challenge_ManualMode(t *testing.T) {
	config := &Config{
		Challenge: ChallengeConfig{
			DNS01: DNS01Config{
				TTL: 300,
			},
		},
	}

	challenge, err := SetupDNS01Challenge(context.Background(), config, testLogger(), "example.com", "tok", "ka")
	require.NoError(t, err)
	assert.Nil(t, challenge)

	// Cleanup must be safe to call unconditionally, even on a nil challenge.
	assert.NoError(t, challenge.Cleanup(context.Background()))
}

// TestSetupDNS01Challenge_UnsupportedProvider verifies that an unrecognized
// provider name fails fast with a typed error instead of silently doing
// nothing and letting ACME validation fail later.
func TestSetupDNS01Challenge_UnsupportedProvider(t *testing.T) {
	config := &Config{
		Challenge: ChallengeConfig{
			DNS01: DNS01Config{
				TTL:      60,
				Provider: "no-such-provider",
			},
		},
	}

	challenge, err := SetupDNS01Challenge(context.Background(), config, testLogger(), "example.com", "tok", "ka")
	require.Error(t, err)
	assert.Nil(t, challenge)

	var unsupportedErr ErrUnsupportedDNSProvider
	require.ErrorAs(t, err, &unsupportedErr)
	assert.Equal(t, "no-such-provider", unsupportedErr.Provider)
}

// TestSetupDNS01Challenge_InvalidAmbientCredential verifies that a
// non-boolean "ambient" credential fails fast with a typed error rather than
// silently defaulting.
func TestSetupDNS01Challenge_InvalidAmbientCredential(t *testing.T) {
	config := &Config{
		Challenge: ChallengeConfig{
			DNS01: DNS01Config{
				Provider:    "route53",
				Credentials: map[string]string{"ambient": "not-a-bool"},
			},
		},
	}

	challenge, err := SetupDNS01Challenge(context.Background(), config, testLogger(), "example.com", "tok", "ka")
	require.Error(t, err)
	assert.Nil(t, challenge)

	var credErr ErrInvalidDNSProviderCredential
	require.ErrorAs(t, err, &credErr)
	assert.Equal(t, "ambient", credErr.Key)
}

// fakeDNSProvider is a Provider test double that records Present/CleanUp
// calls and lets tests exercise success and failure paths without a real
// DNS API.
type fakeDNSProvider struct {
	presentErr error
	cleanUpErr error

	presented []fakeDNSRecord
	cleanedUp []fakeDNSRecord
}

type fakeDNSRecord struct {
	domain string
	fqdn   string
	value  string
}

func (f *fakeDNSProvider) Present(_ context.Context, domain, fqdn, value string) error {
	f.presented = append(f.presented, fakeDNSRecord{domain: domain, fqdn: fqdn, value: value})
	return f.presentErr
}

func (f *fakeDNSProvider) CleanUp(_ context.Context, domain, fqdn, value string) error {
	f.cleanedUp = append(f.cleanedUp, fakeDNSRecord{domain: domain, fqdn: fqdn, value: value})
	return f.cleanUpErr
}

// TestNewDNS01Challenge_Success verifies that a DNS-01 record is presented
// through the provider and that Cleanup later removes it.
func TestNewDNS01Challenge_Success(t *testing.T) {
	provider := &fakeDNSProvider{}

	challenge, err := newDNS01Challenge(context.Background(), provider, "example.com", "_acme-challenge.example.com.", "response-value", testLogger())
	require.NoError(t, err)
	require.NotNil(t, challenge)

	require.Len(t, provider.presented, 1)
	assert.Equal(t, "example.com", provider.presented[0].domain)
	assert.Equal(t, "_acme-challenge.example.com.", provider.presented[0].fqdn)
	assert.Equal(t, "response-value", provider.presented[0].value)

	require.NoError(t, challenge.Cleanup(context.Background()))
	require.Len(t, provider.cleanedUp, 1)
	assert.Equal(t, provider.presented[0], provider.cleanedUp[0])
}

// TestNewDNS01Challenge_PresentFails verifies that a provider failure during
// record creation surfaces as a typed error and returns no challenge to
// clean up.
func TestNewDNS01Challenge_PresentFails(t *testing.T) {
	provider := &fakeDNSProvider{presentErr: assert.AnError}

	challenge, err := newDNS01Challenge(context.Background(), provider, "example.com", "_acme-challenge.example.com.", "response-value", testLogger())
	require.Error(t, err)
	assert.Nil(t, challenge)

	var setupErr ErrChallengeSetupFailed
	require.ErrorAs(t, err, &setupErr)
	assert.Equal(t, "dns-01", setupErr.ChallengeType)
}

// TestDNS01Challenge_CleanupFails verifies that a provider failure during
// cleanup surfaces as a typed error.
func TestDNS01Challenge_CleanupFails(t *testing.T) {
	provider := &fakeDNSProvider{cleanUpErr: assert.AnError}

	challenge, err := newDNS01Challenge(context.Background(), provider, "example.com", "_acme-challenge.example.com.", "response-value", testLogger())
	require.NoError(t, err)
	require.NotNil(t, challenge)

	err = challenge.Cleanup(context.Background())
	require.Error(t, err)

	var cleanupErr ErrChallengeCleanupFailed
	require.ErrorAs(t, err, &cleanupErr)
	assert.Equal(t, "dns-01", cleanupErr.ChallengeType)
}

// TestBuildDNS01ProviderConfig_Route53 verifies that credentials are mapped
// into the route53 provider's Config struct by field name.
// TestBuildDNS01Provider_MissingCredentials verifies that a supported
// provider name with no credentials and no ambient opt-in reaches the real
// provider constructor and has its validation failure translated into
// ErrChallengeSetupFailed, rather than buildDNS01Provider silently returning
// a half-configured provider.
func TestBuildDNS01Provider_MissingCredentials(t *testing.T) {
	cfg := DNS01Config{Provider: "route53"}

	provider, err := buildDNS01Provider(context.Background(), cfg)
	require.Error(t, err)
	assert.Nil(t, provider)

	var setupErr ErrChallengeSetupFailed
	require.ErrorAs(t, err, &setupErr)
	assert.Equal(t, "dns-01", setupErr.ChallengeType)
}

func TestBuildDNS01ProviderConfig_Route53(t *testing.T) {
	cfg := DNS01Config{
		Provider: "route53",
		TTL:      120,
		Credentials: map[string]string{
			"accessKeyId":     "AKIA...",
			"secretAccessKey": "secret",
			"region":          "us-east-1",
			"hostedZoneId":    "Z123",
		},
	}

	providerConfig, err := buildDNS01ProviderConfig(cfg)
	require.NoError(t, err)

	route53Config, ok := providerConfig.(route53.Config)
	require.True(t, ok)
	assert.Equal(t, "AKIA...", route53Config.AccessKeyID)
	assert.Equal(t, "secret", route53Config.SecretAccessKey)
	assert.Equal(t, "us-east-1", route53Config.Region)
	assert.Equal(t, "Z123", route53Config.HostedZoneID)
	assert.Equal(t, 120, route53Config.TTL)
	assert.False(t, route53Config.Ambient)
}

// TestBuildDNS01ProviderConfig_Cloudflare verifies that credentials are
// mapped into the cloudflare provider's Config struct by field name.
func TestBuildDNS01ProviderConfig_Cloudflare(t *testing.T) {
	cfg := DNS01Config{
		Provider: "cloudflare",
		TTL:      60,
		Credentials: map[string]string{
			"apiToken": "token-value",
			"zoneId":   "zone-123",
		},
	}

	providerConfig, err := buildDNS01ProviderConfig(cfg)
	require.NoError(t, err)

	cloudflareConfig, ok := providerConfig.(cloudflare.Config)
	require.True(t, ok)
	assert.Equal(t, "token-value", cloudflareConfig.APIToken)
	assert.Equal(t, "zone-123", cloudflareConfig.ZoneID)
	assert.Equal(t, 60, cloudflareConfig.TTL)
}

// TestBuildDNS01ProviderConfig_Azure verifies that credentials are mapped
// into the azure provider's Config struct by field name, including the
// ambient boolean flag.
func TestBuildDNS01ProviderConfig_Azure(t *testing.T) {
	cfg := DNS01Config{
		Provider: "azure",
		TTL:      90,
		Credentials: map[string]string{
			"subscriptionId":    "sub-1",
			"resourceGroupName": "rg-1",
			"ambient":           "true",
		},
	}

	providerConfig, err := buildDNS01ProviderConfig(cfg)
	require.NoError(t, err)

	azureConfig, ok := providerConfig.(azure.Config)
	require.True(t, ok)
	assert.Equal(t, "sub-1", azureConfig.SubscriptionID)
	assert.Equal(t, "rg-1", azureConfig.ResourceGroupName)
	assert.True(t, azureConfig.Ambient)
	assert.Equal(t, int64(90), azureConfig.TTL)
}

// TestBuildDNS01ProviderConfig_CloudDNS verifies that credentials are mapped
// into the clouddns provider's Config struct by field name.
func TestBuildDNS01ProviderConfig_CloudDNS(t *testing.T) {
	cfg := DNS01Config{
		Provider: "clouddns",
		TTL:      45,
		Credentials: map[string]string{
			"project":            "my-project",
			"serviceAccountJson": `{"type":"service_account"}`,
		},
	}

	providerConfig, err := buildDNS01ProviderConfig(cfg)
	require.NoError(t, err)

	cloudDNSConfig, ok := providerConfig.(clouddns.Config)
	require.True(t, ok)
	assert.Equal(t, "my-project", cloudDNSConfig.Project)
	assert.Equal(t, `{"type":"service_account"}`, string(cloudDNSConfig.ServiceAccountJSON))
	assert.Equal(t, int64(45), cloudDNSConfig.TTL)
}

// TestChallengeServer_ConcurrentRequests verifies the server handles
// concurrent requests correctly.
func TestChallengeServer_ConcurrentRequests(t *testing.T) {
	token := "concurrent-token"
	keyAuth := "concurrent-ka"

	cs := NewChallengeServer("", "0", token, keyAuth, testLogger())
	port := challengeServerPort(t, cs)
	defer cs.Shutdown()

	done := make(chan struct{}, 10)
	for i := 0; i < 10; i++ {
		go func() {
			defer func() { done <- struct{}{} }()

			url := fmt.Sprintf("http://127.0.0.1:%s/.well-known/acme-challenge/%s", port, token)
			resp, err := http.Get(url) //nolint:gosec // G107: URL targets this test's own 127.0.0.1 challenge server, not attacker-controlled input
			if err != nil {
				return
			}
			defer resp.Body.Close()

			body, _ := io.ReadAll(resp.Body)
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, keyAuth, string(body))
		}()
	}

	for i := 0; i < 10; i++ {
		<-done
	}
}

// TestChallengeServer_BindsConfiguredHost pins that the configured host
// reaches the listener: with Host set the server binds that address only,
// joined with net.JoinHostPort so an IPv6 host is bracketed. Before this the
// address was ":"+port for every configuration, the wildcard decision the
// owner ruling of 2026-08-26 forbids as a literal (go-xkms#140).
func TestChallengeServer_BindsConfiguredHost(t *testing.T) {
	cs := NewChallengeServer("127.0.0.1", "0", "tok", "ka", testLogger())
	port := challengeServerPort(t, cs)
	defer cs.Shutdown()

	assert.Equal(t, net.JoinHostPort("127.0.0.1", "0"), cs.server.Addr)

	tcpAddr, ok := cs.Addr().(*net.TCPAddr)
	require.True(t, ok, "ChallengeServer.Addr() must return a *net.TCPAddr")
	assert.Equal(t, "127.0.0.1", tcpAddr.IP.String(), "the listener must bind the configured host, not the wildcard")

	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%s/.well-known/acme-challenge/tok", port)) //nolint:gosec // G107: URL targets this test's own 127.0.0.1 challenge server, not attacker-controlled input
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

// TestSetupHTTP01Challenge_UsesConfiguredHost pins the config-to-listener
// path: challenge.http01.host is what the started server binds.
func TestSetupHTTP01Challenge_UsesConfiguredHost(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Challenge.HTTP01.Host = "127.0.0.1"
	cfg.Challenge.HTTP01.Port = "0"

	srv, err := SetupHTTP01Challenge(cfg, testLogger(), "tok", "ka")
	require.NoError(t, err)
	require.NotNil(t, srv)
	defer srv.Shutdown()

	assert.Equal(t, "127.0.0.1", srv.host)
	assert.Equal(t, net.JoinHostPort("127.0.0.1", "0"), srv.server.Addr)

	tcpAddr, ok := srv.Addr().(*net.TCPAddr)
	require.True(t, ok, "ChallengeServer.Addr() must return a *net.TCPAddr")
	assert.Equal(t, "127.0.0.1", tcpAddr.IP.String())
}

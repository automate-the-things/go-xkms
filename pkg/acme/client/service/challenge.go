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
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	dns01providers "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

const (
	wellKnownChallenge  = "/.well-known/acme-challenge/"
	acmeChallengePrefix = "_acme-challenge."

	// maxHTTP01TokenLength bounds the RFC 8555 Section 8.3 challenge token
	// length. The bundled ACME server encodes a 16-byte (128-bit) random
	// value to a 22-character base64url token; this cap leaves generous
	// headroom for other ACME servers while still rejecting pathological
	// input before it reaches the filesystem.
	maxHTTP01TokenLength = 256
)

// http01TokenPattern matches RFC 8555 Section 8.3 challenge tokens:
// unpadded base64url characters only.
var http01TokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// validateHTTP01Token rejects challenge tokens that do not conform to RFC
// 8555 Section 8.3 before they are joined into a filesystem path. The token
// is supplied by the ACME server and is otherwise unvalidated input; without
// this check a malicious or compromised server could smuggle path traversal
// sequences (e.g. "../../etc/passwd") into WriteHTTP01TokenFile or
// CleanupHTTP01TokenFile.
func validateHTTP01Token(token string) error {
	if token == "" {
		return ErrInvalidHTTP01Token{Token: token, Reason: "token is empty"}
	}
	if len(token) > maxHTTP01TokenLength {
		return ErrInvalidHTTP01Token{Token: token, Reason: fmt.Sprintf("token exceeds maximum length of %d characters", maxHTTP01TokenLength)}
	}
	if !http01TokenPattern.MatchString(token) {
		return ErrInvalidHTTP01Token{Token: token, Reason: "token contains characters outside the base64url alphabet"}
	}
	return nil
}

// ChallengeServer manages an HTTP server for responding to ACME HTTP-01 challenges.
type ChallengeServer struct {
	server       *http.Server
	listener     net.Listener
	keyAuth      string
	token        string
	host         string
	port         string
	shutdownOnce sync.Once
	mu           sync.Mutex
	logger       *slog.Logger
}

// NewChallengeServer creates a new HTTP-01 challenge server bound to host and
// port. An empty host, the defaults-layer value, binds every interface.
func NewChallengeServer(host, port, token, keyAuth string, logger *slog.Logger) *ChallengeServer {
	return &ChallengeServer{
		token:   token,
		keyAuth: keyAuth,
		host:    host,
		port:    port,
		logger:  logger,
	}
}

// Start begins serving HTTP-01 challenge responses.
func (cs *ChallengeServer) Start() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	mux := http.NewServeMux()
	mux.HandleFunc(wellKnownChallenge, cs.handleChallenge)

	addr := net.JoinHostPort(cs.host, cs.port)
	cs.server = &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return caerrors.ConnectionFailureError("failed to listen on %s: %v", addr, err)
	}
	cs.listener = listener

	go func() {
		cs.logger.Info("HTTP-01 challenge server started", slog.String("addr", listener.Addr().String()))
		if err := cs.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			cs.logger.Error("HTTP server error", slog.String("error", err.Error()))
		}
	}()

	return nil
}

// Addr returns the address the challenge server is listening on. It is nil
// until Start has bound a listener. Callers that start the server with port
// "0" use Addr to discover the port the kernel actually assigned, rather
// than pre-allocating a port and racing another process to rebind it.
func (cs *ChallengeServer) Addr() net.Addr {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	if cs.listener == nil {
		return nil
	}
	return cs.listener.Addr()
}

// handleChallenge serves the key authorization for HTTP-01 challenges.
func (cs *ChallengeServer) handleChallenge(w http.ResponseWriter, r *http.Request) {
	requestedToken := strings.TrimPrefix(r.URL.Path, wellKnownChallenge)

	if requestedToken != cs.token {
		cs.logger.Debug("token mismatch",
			slog.String("requested", requestedToken),
			slog.String("expected", cs.token))
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte(cs.keyAuth)); err != nil {
		cs.logger.Error("failed to write challenge response", slog.String("error", err.Error()))
	}

	cs.logger.Debug("served HTTP-01 challenge",
		slog.String("token", cs.token),
		slog.String("remote_addr", r.RemoteAddr))
}

// Shutdown gracefully stops the challenge server.
func (cs *ChallengeServer) Shutdown() {
	cs.shutdownOnce.Do(func() {
		cs.mu.Lock()
		defer cs.mu.Unlock()

		if cs.server == nil {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := cs.server.Shutdown(ctx); err != nil {
			cs.logger.Error("failed to shutdown challenge server", slog.String("error", err.Error()))
		} else {
			cs.logger.Info("HTTP-01 challenge server stopped")
		}
	})
}

// SetupHTTP01Challenge sets up an HTTP-01 challenge by starting an HTTP server
// that responds to ACME server validation requests, or by writing a token file
// to a webroot directory.
func SetupHTTP01Challenge(config *Config, logger *slog.Logger, token, keyAuth string) (*ChallengeServer, error) {
	port := config.Challenge.HTTP01.Port
	if port == "" {
		port = "80"
	}

	// If webroot is configured, write the token file instead of starting a server
	if config.Challenge.HTTP01.WebRoot != "" {
		return nil, WriteHTTP01TokenFile(config.Challenge.HTTP01.WebRoot, token, keyAuth, logger)
	}

	// Start HTTP server to serve challenge
	server := NewChallengeServer(config.Challenge.HTTP01.Host, port, token, keyAuth, logger)
	if err := server.Start(); err != nil {
		return nil, ErrChallengeSetupFailed{
			ChallengeType: "http-01",
			Reason:        err.Error(),
		}
	}

	return server, nil
}

// WriteHTTP01TokenFile writes the key authorization to a webroot directory
// for HTTP-01 challenge validation when using an existing web server.
func WriteHTTP01TokenFile(webroot, token, keyAuth string, logger *slog.Logger) error {
	_, err := writeHTTP01TokenFile(webroot, token, keyAuth, logger)
	return err
}

// writeHTTP01TokenFile is the webroot setup every path goes through: the
// public write and managed certificate requests alike. It resolves the
// webroot once (see newHTTP01TokenKey) and uses that one path for the
// reservation and the creation; it first retries every pending removal; it
// reserves the webroot/token pair before the file is created, and the pair
// stays reserved until cleanup removes the file. An overlapping setup (a
// retry after the webroot switched, whose exclusive create would succeed in
// the new directory) is refused, so it can never take over the first setup's
// registration. It returns the key cleanupHTTP01TokenFile takes.
func writeHTTP01TokenFile(webroot, token, keyAuth string, logger *slog.Logger) (http01TokenKey, error) {
	if err := validateHTTP01Token(token); err != nil {
		return http01TokenKey{}, err
	}
	key := newHTTP01TokenKey(webroot, token)
	createdHTTP01TokenFiles.Lock()
	retryPendingHTTP01Removals(logger)
	if _, ok := createdHTTP01TokenFiles.files[key]; ok {
		createdHTTP01TokenFiles.Unlock()
		return key, caerrors.StorageFailureError("http-01 challenge token %q is already set up under %s; clean it up first", token, key.webroot)
	}
	createdHTTP01TokenFiles.files[key] = nil // reserved, file not yet created
	createdHTTP01TokenFiles.Unlock()

	tf, err := createHTTP01TokenFile(key.webroot, token, keyAuth, logger)

	createdHTTP01TokenFiles.Lock()
	defer createdHTTP01TokenFiles.Unlock()
	if tf == nil {
		delete(createdHTTP01TokenFiles.files, key)
		return key, err
	}
	if err != nil {
		// The setup failed and its rollback could not finish: the file is
		// known to be this setup's, so it stays registered as a pending
		// removal that cleanup, or the next setup, retries.
		tf.pending = true
	}
	// The file is registered with the challenge directory handle it was
	// created in, so cleanup removes this file through that directory, not
	// whatever the webroot path names at cleanup time.
	createdHTTP01TokenFiles.files[key] = tf
	return key, err
}

// retryPendingHTTP01Removals retries every registered removal that could not
// finish earlier and releases the registrations that now have. The caller
// holds the registry lock.
func retryPendingHTTP01Removals(logger *slog.Logger) {
	for key, tf := range createdHTTP01TokenFiles.files {
		if tf != nil && tf.pending && tf.remove(logger) {
			delete(createdHTTP01TokenFiles.files, key)
		}
	}
}

// http01RemovalStage is how far the removal of a token file has got.
type http01RemovalStage int

const (
	// http01NothingMoved: no entry has been moved.
	http01NothingMoved http01RemovalStage = iota
	// http01Moved: the entry at the token's name is in the private
	// directory, its identity not yet settled.
	http01Moved
	// http01LinkedBack: a replacement moved with the token's name has been
	// linked back to it; its private name is still to be removed.
	http01LinkedBack
	// http01Settled: the entry's outcome is final; the private directory
	// is still to be removed.
	http01Settled
)

// http01TokenFile is a token file created beneath a webroot. It keeps the
// handle of the challenge directory it was created in, so removal acts on
// that directory: a webroot symlink or an ancestor directory switched after
// creation cannot redirect the cleanup to another file.
type http01TokenFile struct {
	dir   *os.Root
	token string
	path  string
	// file is the token file created, held open until removal: while it
	// is open its inode stays allocated, so no file created at the token's
	// name meanwhile can reuse it and pass the identity check.
	file *os.File
	// info identifies the file created (device and inode on Unix): removal
	// skips a different file found at the token's name.
	info os.FileInfo
	// priv is the private directory (mode 0700, created in the challenge
	// directory) the entry is moved into for its removal, privName its name
	// and privInfo its identity; priv is nil when no removal is under way.
	priv     *os.Root
	privName string
	privInfo os.FileInfo
	stage    http01RemovalStage
	// kept is set when a replacement could not be put back without
	// replacing a newer entry: it stays in the private directory.
	kept bool
	// pending marks a registered removal that could not finish; every
	// later setup retries it.
	pending bool
}

// http01TokenKey names a token file written by writeHTTP01TokenFile.
type http01TokenKey struct {
	webroot string
	token   string
}

// newHTTP01TokenKey keys webroot and token for the registry. The webroot is
// made absolute and cleaned once, so equivalent spellings of one path
// ("/srv/www/", "/srv/www", "/srv/./www") name one registration, and the file
// is created in exactly the directory the key names: writeHTTP01TokenFile
// creates it under key.webroot, never under the original spelling (whose
// symlink-then-".." or relative form could resolve elsewhere). Symlinks are
// not resolved: the creation-time directory handle, not the path, decides
// which file cleanup removes.
func newHTTP01TokenKey(webroot, token string) http01TokenKey {
	if abs, err := filepath.Abs(webroot); err == nil {
		webroot = abs
	} else {
		webroot = filepath.Clean(webroot)
	}
	return http01TokenKey{webroot: webroot, token: token}
}

// createdHTTP01TokenFiles holds the token files writeHTTP01TokenFile created
// and cleanup has not yet removed, each with the challenge directory handle
// it was created in.
var createdHTTP01TokenFiles = struct {
	sync.Mutex
	files map[http01TokenKey]*http01TokenFile
}{files: map[http01TokenKey]*http01TokenFile{}}

// http01StatTokenFile and http01WriteTokenFile are the token file's stat
// and write; tests replace them to fail setup at each step.
var (
	http01StatTokenFile  = func(f *os.File) (os.FileInfo, error) { return f.Stat() }
	http01WriteTokenFile = func(f *os.File, keyAuth string) error {
		_, err := f.WriteString(keyAuth)
		return err
	}
)

// createHTTP01TokenFile writes keyAuth to
// <webroot>/.well-known/acme-challenge/<token>. Every path step below the
// webroot is resolved inside an os.Root opened on the webroot, so a symlinked
// or swapped .well-known or acme-challenge cannot place the file outside it;
// the token file itself is created exclusively. The caller removes the file
// with remove, which also releases the directory handle. When setup fails
// after the file was created and its rollback cannot finish, it returns the
// file with the error, so the caller keeps it for a retried removal.
func createHTTP01TokenFile(webroot, token, keyAuth string, logger *slog.Logger) (*http01TokenFile, error) {
	if err := validateHTTP01Token(token); err != nil {
		return nil, err
	}

	if err := os.MkdirAll(webroot, 0750); err != nil { // #nosec G301 - directory needs group read for web server
		return nil, caerrors.StorageFailureError("failed to create challenge directory: %v", err)
	}
	root, err := os.OpenRoot(webroot)
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to open webroot: %v", err)
	}
	defer func() { _ = root.Close() }()

	const challengeRel = ".well-known/acme-challenge"
	if err := root.MkdirAll(challengeRel, 0750); err != nil { // #nosec G301 - directory needs group read for web server
		return nil, caerrors.StorageFailureError("failed to create challenge directory: %v", err)
	}
	dir, err := root.OpenRoot(challengeRel)
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to open challenge directory: %v", err)
	}

	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	// The token is chosen by the server: the file is created exclusively, so
	// an existing file of that name (or a symlink, which O_EXCL refuses to
	// follow) is never truncated, redirected or later removed by cleanup.
	// #nosec G302 - HTTP-01 challenge token needs to be readable by web server (group permissions); token validated above
	f, err := dir.OpenFile(token, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0640)
	if err != nil {
		_ = dir.Close()
		return nil, caerrors.StorageFailureError("failed to create token file: %v", err)
	}
	// The file's identity is taken before anything else can fail: every
	// later failure rolls back through removeOwned, which removes the name
	// only while it holds this file. Without an identity the entry cannot be
	// proved to be this file, so it is left in place.
	info, err := http01StatTokenFile(f)
	if err != nil {
		_ = f.Close()
		_ = dir.Close()
		return nil, caerrors.StorageFailureError("failed to stat token file %s (left in place): %v", tokenPath, err)
	}
	tf := &http01TokenFile{dir: dir, token: token, path: tokenPath, file: f, info: info}
	if err := http01WriteTokenFile(f, keyAuth); err != nil {
		return tf.rollback(logger, caerrors.StorageFailureError("failed to write token file: %v", err))
	}
	// The file stays open until removal (see http01TokenFile.file); Sync
	// reports the write errors a close would.
	if err := f.Sync(); err != nil {
		return tf.rollback(logger, caerrors.StorageFailureError("failed to write token file: %v", err))
	}

	logger.Info("HTTP-01 challenge token file written",
		slog.String("path", tokenPath))

	return tf, nil
}

// rollback removes the token file of a failed setup through removeOwned.
// Once the removal is final it releases the handles and returns cause alone;
// if it could not finish it keeps the file, with its handles, and returns it
// with cause joined to the rollback failure.
func (tf *http01TokenFile) rollback(logger *slog.Logger, cause error) (*http01TokenFile, error) {
	if err := tf.removeOwned(logger); err != nil {
		logger.Warn("failed to roll back token file; kept for a retry", slog.String("path", tf.path), slog.String("error", err.Error()))
		return tf, errors.Join(cause, fmt.Errorf("rollback of token file %s could not finish (kept for a retry): %w", tf.path, err))
	}
	_ = tf.close()
	return nil, cause
}

// close releases the token file, challenge directory and private directory
// handles without removing anything.
func (tf *http01TokenFile) close() error {
	err := errors.Join(tf.file.Close(), tf.dir.Close())
	if tf.priv != nil {
		err = errors.Join(err, tf.priv.Close())
		tf.priv = nil
	}
	return err
}

// http01AfterIdentityCheck, when set (tests only), runs between the
// identity check of the token file and its removal.
var http01AfterIdentityCheck func()

// http01AsidePrefix starts the name of the private directory a token file is
// moved into for removal. '.' is outside the token alphabet, so it never
// names a token.
const http01AsidePrefix = ".acme-cleanup-"

// http01RenameAside moves the token file into its private directory (aside
// is the path relative to the challenge directory); tests replace it to make
// removal fail.
var http01RenameAside = func(dir *os.Root, token, aside string) error { return dir.Rename(token, aside) }

// http01LinkBack, http01BeforeRestore and http01RemoveAside are the
// restoring link, the point just before an entry is put back at the token's
// name, and the removal of an entry in the private directory; tests replace
// them to fail or race each step.
var (
	http01LinkBack      = func(dir *os.Root, from, to string) error { return dir.Link(from, to) }
	http01BeforeRestore func()
	http01RemoveAside   = func(dir *os.Root, name string) error { return dir.Remove(name) }
)

// remove deletes the token file from the challenge directory it was created
// in, unless the name now holds a different file. Once the outcome is final
// it releases the handles and returns true; if removal could not finish (a
// transient failure such as a permission error) it keeps every handle and
// the stage reached, and returns false, so a later call can resume it.
func (tf *http01TokenFile) remove(logger *slog.Logger) bool {
	if err := tf.removeOwned(logger); err != nil {
		logger.Warn("failed to remove token file; kept for a retry", slog.String("path", tf.path), slog.String("error", err.Error()))
		return false
	}
	_ = tf.close()
	return true
}

// removeOwned removes the token file only if the entry it removes is the
// file created, and never touches an entry it did not create:
//
//   - an entry at the token's name that is not the file created is left
//     where it is, still served, without being moved;
//   - the file created is moved by one atomic rename into a private
//     directory (mode 0700, created for this removal and held open), and its
//     identity is checked and its name removed there, through the held
//     handle: other webroot writers cannot create, replace or remove entries
//     in it, and renaming it away does not redirect the removal;
//   - an entry swapped in at the token's name during the move is linked
//     back, which never replaces an entry that took the name meanwhile; if
//     the link is refused it stays in the private directory.
//
// Each stage is recorded, so a retry after a transient failure resumes where
// the last call stopped. It returns nil once the outcome is final and an
// error when it could not finish.
func (tf *http01TokenFile) removeOwned(logger *slog.Logger) error {
	if tf.stage == http01NothingMoved {
		moved, err := tf.moveIntoPrivateDir(logger)
		if err != nil || !moved {
			return err
		}
	}
	if tf.stage == http01Moved {
		if err := tf.settleMoved(logger); err != nil {
			return err
		}
	}
	if tf.stage == http01LinkedBack {
		if err := http01RemoveAside(tf.priv, tf.token); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		logger.Warn("token file was replaced; leaving the replacement in place", slog.String("path", tf.path))
		tf.stage = http01Settled
	}
	return tf.removePrivateDir()
}

// moveIntoPrivateDir moves the token file into a new private directory if
// the token's name still holds it. It reports whether it moved the entry; a
// final outcome without a move (gone, or another file at the name) returns
// false and nil.
func (tf *http01TokenFile) moveIntoPrivateDir(logger *slog.Logger) (bool, error) {
	if tf.info == nil {
		return false, nil
	}
	cur, err := tf.dir.Lstat(tf.token)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !os.SameFile(tf.info, cur) {
		logger.Warn("token file was replaced; leaving the replacement in place", slog.String("path", tf.path))
		return false, nil
	}
	if err := tf.openPrivateDir(); err != nil {
		return false, err
	}
	if err := http01RenameAside(tf.dir, tf.token, filepath.Join(tf.privName, tf.token)); err != nil {
		tf.discardPrivateDir()
		if _, lerr := tf.dir.Lstat(tf.token); errors.Is(lerr, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	tf.stage = http01Moved
	return true, nil
}

// settleMoved checks the identity of the entry moved into the private
// directory: the file created is removed there; a replacement swapped in
// during the move is linked back to the token's name.
func (tf *http01TokenFile) settleMoved(logger *slog.Logger) error {
	cur, err := tf.priv.Lstat(tf.token)
	if errors.Is(err, fs.ErrNotExist) {
		tf.stage = http01Settled
		return nil
	}
	if err != nil {
		return err
	}
	if os.SameFile(tf.info, cur) {
		if http01AfterIdentityCheck != nil {
			http01AfterIdentityCheck()
		}
		if err := http01RemoveAside(tf.priv, tf.token); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		tf.stage = http01Settled
		logger.Debug("HTTP-01 challenge token file removed", slog.String("path", tf.path))
		return nil
	}
	if http01BeforeRestore != nil {
		http01BeforeRestore()
	}
	// A directory cannot be linked back; a refused link means the name was
	// taken again or the filesystem cannot link. Either way putting the
	// replacement back could replace another entry, so it is kept.
	if !cur.IsDir() {
		err := http01LinkBack(tf.dir, filepath.Join(tf.privName, tf.token), tf.token)
		switch {
		case err == nil:
			tf.stage = http01LinkedBack
			return nil
		case errors.Is(err, fs.ErrExist), errors.Is(err, fs.ErrPermission), errors.Is(err, errors.ErrUnsupported):
		default:
			return err
		}
	}
	tf.kept = true
	tf.stage = http01Settled
	logger.Warn("token file was replaced during cleanup and could not be put back without replacing another entry; kept in the private cleanup directory",
		slog.String("path", tf.path), slog.String("kept_at", filepath.Join(filepath.Dir(tf.path), tf.privName, tf.token)))
	return nil
}

// openPrivateDir creates the private directory a removal moves the token
// file into and holds it open, checking the name still names the directory
// created.
func (tf *http01TokenFile) openPrivateDir() error {
	name := http01AsidePrefix + rand.Text()
	if err := tf.dir.Mkdir(name, 0o700); err != nil {
		return err
	}
	priv, err := tf.dir.OpenRoot(name)
	if err != nil {
		_ = tf.dir.Remove(name)
		return err
	}
	info, err := priv.Stat(".")
	if err == nil {
		var byName os.FileInfo
		byName, err = tf.dir.Lstat(name)
		if err == nil && !os.SameFile(info, byName) {
			err = fmt.Errorf("private cleanup directory %s was replaced", name)
		}
	}
	if err != nil {
		_ = priv.Close()
		return err
	}
	tf.priv, tf.privName, tf.privInfo = priv, name, info
	return nil
}

// discardPrivateDir removes the private directory after a move that did not
// happen and releases its handle.
func (tf *http01TokenFile) discardPrivateDir() {
	_ = tf.removePrivateDir()
	if tf.priv != nil {
		_ = tf.priv.Close()
		tf.priv = nil
	}
}

// removePrivateDir removes the private directory once the entry's outcome is
// final, unless it keeps a replacement. Only the directory created is
// removed: a directory another writer put at its name is left alone.
func (tf *http01TokenFile) removePrivateDir() error {
	if tf.priv == nil || tf.kept {
		return nil
	}
	cur, err := tf.dir.Lstat(tf.privName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !os.SameFile(tf.privInfo, cur) {
		return nil
	}
	if err := tf.dir.Remove(tf.privName); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// CleanupHTTP01TokenFile removes the challenge token file WriteHTTP01TokenFile
// (or SetupHTTP01Challenge in webroot mode) created for webroot and token. It
// removes it through the challenge directory it was created in, and only while
// that name still holds the file created; it removes nothing it did not create.
func CleanupHTTP01TokenFile(webroot, token string, logger *slog.Logger) {
	if webroot == "" {
		return
	}

	if err := validateHTTP01Token(token); err != nil {
		logger.Warn("refusing to clean up invalid http-01 challenge token", slog.String("error", err.Error()))
		return
	}

	cleanupHTTP01TokenFile(newHTTP01TokenKey(webroot, token), logger)
}

// cleanupHTTP01TokenFile removes the token file registered under key. A
// removal that could not finish keeps the registration (and with it the
// reservation and every handle) as a pending removal, which a later cleanup
// of key, or any later setup, retries.
func cleanupHTTP01TokenFile(key http01TokenKey, logger *slog.Logger) {
	// The registry stays locked through the removal, so two cleanups of one
	// registration never run it at once.
	createdHTTP01TokenFiles.Lock()
	defer createdHTTP01TokenFiles.Unlock()
	tf := createdHTTP01TokenFiles.files[key]
	if tf == nil {
		// Only a file writeHTTP01TokenFile created is removed: a file of
		// that name this process did not write is left in place.
		logger.Debug("no HTTP-01 challenge token file written for cleanup",
			slog.String("path", filepath.Join(key.webroot, ".well-known", "acme-challenge", key.token)))
		return
	}
	if tf.remove(logger) {
		delete(createdHTTP01TokenFiles.files, key)
		return
	}
	tf.pending = true
}

// ComputeDNS01Response computes the DNS-01 challenge response value.
// Per RFC 8555 Section 8.4, the value is the base64url encoding of the
// SHA-256 hash of the key authorization.
func ComputeDNS01Response(keyAuth string) string {
	hash := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

// SetupDNS01Challenge provisions the DNS TXT record required for DNS-01
// challenge validation.
//
// When config.Challenge.DNS01.Provider names a supported provider (route53,
// cloudflare, azure, or clouddns), the record is created automatically
// through that provider and the returned DNS01Challenge must be cleaned up
// by calling Cleanup once ACME validation completes. When Provider is empty,
// the record must be created manually (or by an external DNS API) and the
// details are printed for the operator; the returned DNS01Challenge is nil
// since there is nothing for this process to clean up. An unrecognized
// Provider fails fast with ErrUnsupportedDNSProvider rather than printing
// manual instructions and proceeding to a validation that can never succeed.
func SetupDNS01Challenge(ctx context.Context, config *Config, logger *slog.Logger, domain, token, keyAuth string) (*DNS01Challenge, error) {
	dnsResponse := ComputeDNS01Response(keyAuth)
	recordName := fmt.Sprintf("%s%s", acmeChallengePrefix, domain)

	if config.Challenge.DNS01.Provider == "" {
		logger.Info("DNS-01 challenge setup required",
			slog.String("action", "Create the following DNS TXT record"))

		fmt.Println()
		fmt.Println("=== DNS-01 Challenge Setup ===")
		fmt.Println()
		fmt.Printf("Create a DNS TXT record with the following details:\n\n")
		fmt.Printf("  Record Name:  %s\n", recordName)
		fmt.Printf("  Record Type:  TXT\n")
		fmt.Printf("  Record Value: %s\n", dnsResponse)
		fmt.Printf("  TTL:          %d seconds\n", config.Challenge.DNS01.TTL)
		fmt.Println()
		fmt.Println("Example DNS zone entry:")
		fmt.Printf("  %s. %d IN TXT \"%s\"\n", recordName, config.Challenge.DNS01.TTL, dnsResponse)
		fmt.Println()
		fmt.Println("Wait for DNS propagation before continuing.")
		fmt.Println("You can verify with: dig TXT " + recordName)
		fmt.Println()

		return nil, nil
	}

	provider, err := buildDNS01Provider(ctx, config.Challenge.DNS01)
	if err != nil {
		return nil, err
	}

	fqdn := dns01providers.ToFQDN(recordName)

	logger.Info("DNS-01 challenge provisioning record",
		slog.String("provider", config.Challenge.DNS01.Provider),
		slog.String("record", fqdn))

	return newDNS01Challenge(ctx, provider, domain, fqdn, dnsResponse, logger)
}

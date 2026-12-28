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
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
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
//
// The webroot solver owns the token files it creates within this process:
// it records the identity of each file it creates and removes it only while
// the token's name still holds that file. A failed write leaves nothing for
// the caller to clean up: a rollback that could not finish is retried by
// this process. It gives no guarantee against other
// processes: a webroot shared with other writers (another ACME client, or
// anything else that creates, renames or removes entries in its
// .well-known/acme-challenge directory) is unsupported.
func WriteHTTP01TokenFile(webroot, token, keyAuth string, logger *slog.Logger) error {
	_, err := writeHTTP01TokenFile(webroot, token, keyAuth, false, logger)
	return err
}

// writeHTTP01TokenFile is the webroot setup every path goes through: the
// public write (managed false) and managed certificate requests (managed
// true). It refuses an empty webroot (see newHTTP01TokenKey). It reserves the webroot/token pair before the file is
// created, and the pair stays reserved until cleanup removes the file: an
// overlapping setup is refused, so it can never take over the first setup's
// registration. Setup removes no other token's file. It returns the
// registration cleanup takes, or nil when nothing was left registered.
func writeHTTP01TokenFile(webroot, token, keyAuth string, managed bool, logger *slog.Logger) (*http01TokenFile, error) {
	if err := validateHTTP01Token(token); err != nil {
		return nil, err
	}
	key, open, err := newHTTP01TokenKey(webroot, token)
	if err != nil {
		return nil, err
	}
	tf, err := reserveHTTP01TokenFile(key, managed, logger)
	if err != nil {
		return nil, err
	}
	tf.open = open
	// tf.mu is held from the reservation on: a cleanup of this
	// registration waits until the setup has finished.
	defer tf.mu.Unlock()
	if err := tf.create(keyAuth, logger); err != nil {
		if tf.pending {
			// The rollback could not finish: the file is this setup's, so
			// it stays registered for a retry. The public write returns
			// no registration for its caller to clean up, so it is done
			// with it now: a later setup of the pair, or a cleanup in its
			// webroot, retries the removal (see retryPending).
			if !managed {
				tf.cleaned = true
			}
			return tf, err
		}
		tf.release()
		return nil, err
	}
	return tf, nil
}

// retryPendingHTTP01TokenFiles starts, off the caller's path, a retry of
// every pending removal in webroot other than skip whose owner is done with
// it (see retryPending); a fault in one webroot never starts work in
// another. Each retry runs in its own goroutine and acts only on its
// own registration's file (see removeOwned); one whose setup, removal or
// retry is running is skipped, so a stalled filesystem holds at most one
// goroutine per registration, and never the caller.
func retryPendingHTTP01TokenFiles(webroot string, skip *http01TokenFile, logger *slog.Logger) {
	createdHTTP01TokenFiles.Lock()
	var regs []*http01TokenFile
	for _, tf := range createdHTTP01TokenFiles.files {
		if tf.pending && tf != skip && tf.key.webroot == webroot {
			regs = append(regs, tf)
		}
	}
	createdHTTP01TokenFiles.Unlock()
	for _, tf := range regs {
		http01Retries.Add(1)
		go func() {
			defer http01Retries.Done()
			tf.retryPending(logger)
		}()
	}
}

// reserveHTTP01TokenFile registers a new registration for key and returns
// it with its mutex held. An existing registration of key is retried if its
// removal is pending; one that is live refuses the reservation. Once
// maxPendingHTTP01TokenFiles removals are pending in key's webroot, a new
// reservation in that webroot is refused, so every file created keeps its
// registration until it is removed; the refusal starts a retry of that
// webroot's pending removals, so a later setup succeeds once its storage
// recovers. Other webroots are not affected.
func reserveHTTP01TokenFile(key http01TokenKey, managed bool, logger *slog.Logger) (*http01TokenFile, error) {
	for {
		createdHTTP01TokenFiles.Lock()
		old, ok := createdHTTP01TokenFiles.files[key]
		if !ok {
			if createdHTTP01TokenFiles.pending[key.webroot] >= maxPendingHTTP01TokenFiles {
				createdHTTP01TokenFiles.Unlock()
				retryPendingHTTP01TokenFiles(key.webroot, nil, logger)
				return nil, caerrors.StorageFailureError("http-01 challenge token %q not set up under %s: too many token file removals pending (retry started)", key.token, key.webroot)
			}
			tf := &http01TokenFile{key: key, managed: managed}
			tf.mu.Lock()
			createdHTTP01TokenFiles.files[key] = tf
			createdHTTP01TokenFiles.Unlock()
			return tf, nil
		}
		createdHTTP01TokenFiles.Unlock()
		if !old.retryPending(logger) {
			return nil, caerrors.StorageFailureError("http-01 challenge token %q is already set up under %s; clean it up first", key.token, key.webroot)
		}
	}
}

// http01TokenFile is the registration of a token file created beneath a
// webroot. It keeps the challenge directory the file was created in open, so
// removal acts on that directory even if the configured webroot path is
// switched to another directory meanwhile. mu serialises the registration's
// filesystem work; the registry lock is held only to look registrations up,
// add and delete them.
type http01TokenFile struct {
	mu      sync.Mutex
	key     http01TokenKey
	managed bool
	// open is the path setup opens the webroot through (see
	// newHTTP01TokenKey).
	open string
	// dir is the challenge directory the file was created in.
	dir  *os.Root
	path string
	// created is set once the token file is created.
	created bool
	// file is the token file created, held open until removal where
	// http01HoldTokenFile is set: while it is open its inode stays
	// allocated, so no file created at the token's name meanwhile can reuse
	// it and pass the identity check. Elsewhere it is swapped, once written, for a
	// read-only handle held until removal (see http01HoldTokenFile).
	file *os.File
	// info identifies the file created; nil until the stat of file has
	// succeeded, which removal retries.
	info os.FileInfo
	// done is set once the removal's outcome is final: the file created
	// is removed, or the token's name no longer holds it.
	done bool
	// pending marks a removal that could not finish; once the owner is done
	// with the registration (see retryPending), this process retries it.
	pending bool
	// cleaned is set once a cleanup of this registration has started.
	cleaned bool
	// released is set once the outcome is final and the handles closed.
	released bool
}

// http01TokenKey names a token file written by writeHTTP01TokenFile.
type http01TokenKey struct {
	webroot string
	token   string
}

// newHTTP01TokenKey keys webroot and token for the registry, and returns the
// path the webroot is opened through. An empty webroot is refused (it would
// name the working directory). The key is the absolute, lexically cleaned
// webroot, so equivalent spellings ("/srv/www/", "/srv/./www",
// "/srv/app/../www") name one registration. The open path of a webroot with
// a ".." element is made absolute but never cleaned: after a symlink, ".."
// names the parent of the link's target, which lexical cleaning would
// replace by the link's parent, so the path is left for the filesystem to
// resolve (see absHTTP01Webroot). Two spellings with one key may then open
// different directories; they share one registration, and its removal acts
// on the directory its own setup opened.
func newHTTP01TokenKey(webroot, token string) (key http01TokenKey, open string, err error) {
	if webroot == "" {
		return http01TokenKey{}, "", caerrors.StorageFailureError("http-01 webroot is empty")
	}
	abs, err := filepath.Abs(webroot)
	if err != nil {
		return http01TokenKey{}, "", caerrors.StorageFailureError("failed to resolve http-01 webroot %q: %v", webroot, err)
	}
	open = abs
	for _, el := range strings.Split(filepath.ToSlash(webroot), "/") {
		if el == ".." {
			if open, err = absHTTP01Webroot(webroot); err != nil {
				return http01TokenKey{}, "", caerrors.StorageFailureError("failed to resolve http-01 webroot %q: %v", webroot, err)
			}
			break
		}
	}
	return http01TokenKey{webroot: abs, token: token}, open, nil
}

// absHTTP01Webroot makes webroot absolute without resolving its ".."
// elements. A relative path is anchored at the working directory of its
// volume, and a rooted path without a volume (Windows "\www") at the root of
// the working directory's volume; filepath.Abs resolves only that anchor, so
// it never cleans the path itself. Empty and "." elements are dropped.
func absHTTP01Webroot(webroot string) (string, error) {
	vol := filepath.VolumeName(webroot)
	rest := webroot[len(vol):]
	base := vol
	if !filepath.IsAbs(webroot) {
		anchor := vol + "."
		if rest != "" && os.IsPathSeparator(rest[0]) {
			anchor = vol + string(filepath.Separator)
		}
		b, err := filepath.Abs(anchor)
		if err != nil {
			return "", err
		}
		base = b
	}
	var els []string
	for _, el := range strings.Split(filepath.ToSlash(rest), "/") {
		if el != "" && el != "." {
			els = append(els, el)
		}
	}
	sep := string(filepath.Separator)
	return strings.TrimRight(base, sep) + sep + strings.Join(els, sep), nil
}

// createdHTTP01TokenFiles holds the registrations of the token files
// writeHTTP01TokenFile reserved or created and cleanup has not yet released.
// pending counts, per webroot key, the registrations whose removal is
// pending.
var createdHTTP01TokenFiles = struct {
	sync.Mutex
	files   map[http01TokenKey]*http01TokenFile
	pending map[string]int
}{files: map[http01TokenKey]*http01TokenFile{}, pending: map[string]int{}}

// maxPendingHTTP01TokenFiles bounds the pending removals kept for a retry in
// one webroot: at the bound new setups in that webroot are refused (see reserveHTTP01TokenFile). Each
// keeps the challenge directory (and, where held, the token file) open, so
// removals that keep failing must not accumulate without bound and exhaust
// the process's file handles; tests lower it.
var maxPendingHTTP01TokenFiles = 64

// http01Retries tracks the retries retryPendingHTTP01TokenFiles started;
// tests wait for them.
var http01Retries sync.WaitGroup

// http01StatTokenFile, http01WriteTokenFile and http01RemoveTokenFile are
// the token file's stat, write and removal; tests replace them to fail setup
// and cleanup at each step.
var (
	http01StatTokenFile  = func(f *os.File) (os.FileInfo, error) { return f.Stat() }
	http01WriteTokenFile = func(f *os.File, keyAuth string) error {
		_, err := f.WriteString(keyAuth)
		return err
	}
	http01RemoveTokenFile = func(dir *os.Root, name string) error { return dir.Remove(name) }
)

// http01HoldTokenFile reports whether the token file's write handle stays
// open until its removal. Not on Windows: there a handle opened for writing
// refuses a web server that opens the file for reading with read sharing
// only. There the write handle is swapped, once written, for a read-only
// handle, which such a web server's open accepts; it is held until the
// removal's identity check, so the file ID cannot be reused meanwhile, and
// closed just before the removal, which (as Go opens files without delete
// sharing) it would refuse. Tests switch it off.
var http01HoldTokenFile = runtime.GOOS != "windows"

// create writes keyAuth to <webroot>/.well-known/acme-challenge/<token>.
// Every path step below the webroot is resolved inside an os.Root opened on
// the webroot, so a symlinked or swapped .well-known or acme-challenge
// cannot place the file outside it; the token file itself is created
// exclusively. Once the file exists, a failure rolls it back through
// removeOwned; a rollback that cannot finish sets pending and keeps every
// handle. The caller holds tf.mu.
func (tf *http01TokenFile) create(keyAuth string, logger *slog.Logger) error {
	webroot, token := tf.open, tf.key.token
	if err := os.MkdirAll(webroot, 0750); err != nil { // #nosec G301 - directory needs group read for web server
		return caerrors.StorageFailureError("failed to create challenge directory: %v", err)
	}
	root, err := os.OpenRoot(webroot)
	if err != nil {
		return caerrors.StorageFailureError("failed to open webroot: %v", err)
	}
	defer func() { _ = root.Close() }()

	const challengeRel = ".well-known/acme-challenge"
	if err := root.MkdirAll(challengeRel, 0750); err != nil { // #nosec G301 - directory needs group read for web server
		return caerrors.StorageFailureError("failed to create challenge directory: %v", err)
	}
	dir, err := root.OpenRoot(challengeRel)
	if err != nil {
		return caerrors.StorageFailureError("failed to open challenge directory: %v", err)
	}

	tf.path = filepath.Join(webroot, ".well-known", "acme-challenge", token)
	// The token is chosen by the server: the file is created exclusively, so
	// an existing file of that name (or a symlink, which O_EXCL refuses to
	// follow) is never truncated, redirected or later removed by cleanup.
	// #nosec G302 - HTTP-01 challenge token needs to be readable by web server (group permissions); token validated above
	f, err := dir.OpenFile(token, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0640)
	if err != nil {
		_ = dir.Close()
		return caerrors.StorageFailureError("failed to create token file: %v", err)
	}
	tf.dir, tf.file, tf.created = dir, f, true
	// Without an identity the entry cannot be proved to be this file: a
	// failed stat rolls back through removeOwned, which retries the stat
	// on the held file before it touches the name.
	info, err := http01StatTokenFile(f)
	if err != nil {
		return tf.rollback(logger, caerrors.StorageFailureError("failed to stat token file %s: %v", tf.path, err))
	}
	tf.info = info
	if err := http01WriteTokenFile(f, keyAuth); err != nil {
		return tf.rollback(logger, caerrors.StorageFailureError("failed to write token file %s: %v", tf.path, err))
	}
	// Where the file stays open until removal (see http01TokenFile.file),
	// Sync reports the write errors a close would.
	if err := f.Sync(); err != nil {
		return tf.rollback(logger, caerrors.StorageFailureError("failed to write token file %s: %v", tf.path, err))
	}
	if !http01HoldTokenFile {
		// The write handle is swapped for a read-only one, held until
		// removal, so the file's identity stays pinned (see
		// http01HoldTokenFile).
		tf.file = nil
		if err := f.Close(); err != nil {
			return tf.rollback(logger, caerrors.StorageFailureError("failed to write token file %s: %v", tf.path, err))
		}
		rf, err := dir.Open(token)
		if err != nil {
			return tf.rollback(logger, caerrors.StorageFailureError("failed to reopen token file %s: %v", tf.path, err))
		}
		rinfo, err := rf.Stat()
		if err != nil || !os.SameFile(tf.info, rinfo) {
			_ = rf.Close()
			return tf.rollback(logger, caerrors.StorageFailureError("failed to reopen token file %s: the name no longer holds the file created", tf.path))
		}
		tf.file = rf
	}

	logger.Info("HTTP-01 challenge token file written",
		slog.String("path", tf.path))

	return nil
}

// removeOwned removes the token file through the challenge directory it was
// created in, only while the token's name there still holds the file created
// (os.SameFile against the identity taken at creation). A name that is gone,
// or holds another entry, is left alone and the outcome is final. The check
// guards against this process's own setups and cleanups only: a webroot
// shared with other writers is unsupported (see WriteHTTP01TokenFile). It
// returns an error, and leaves the outcome open for a retry, when a step
// fails. The caller holds tf.mu.
func (tf *http01TokenFile) removeOwned(logger *slog.Logger) error {
	if !tf.created || tf.done {
		return nil
	}
	if tf.info == nil {
		// The file is closed only after its stat succeeded, so it is held
		// here.
		info, err := http01StatTokenFile(tf.file)
		if err != nil {
			return fmt.Errorf("stat token file %s: %w", tf.path, err)
		}
		tf.info = info
	}
	cur, err := tf.dir.Lstat(tf.key.token)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		tf.done = true
		return nil
	case err != nil:
		return fmt.Errorf("stat token file %s: %w", tf.path, err)
	case !os.SameFile(tf.info, cur):
		tf.done = true
		logger.Warn("HTTP-01 challenge token file replaced after setup; left in place",
			slog.String("path", tf.path))
		return nil
	}
	if !http01HoldTokenFile && tf.file != nil {
		// Where the write handle is not held (Windows), the handle open
		// here refuses the removal: it is closed only now, once it has
		// pinned the identity through the check above.
		_ = tf.file.Close()
		tf.file = nil
	}
	if err := http01RemoveTokenFile(tf.dir, tf.key.token); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove token file %s: %w", tf.path, err)
	}
	tf.done = true
	return nil
}

// rollback removes the token file of a failed setup through removeOwned and
// returns cause; if the removal could not finish it marks the registration
// pending and joins the rollback failure to cause.
func (tf *http01TokenFile) rollback(logger *slog.Logger, cause error) error {
	if err := tf.removeOwned(logger); err != nil {
		tf.markPending(logger, err)
		return errors.Join(cause, fmt.Errorf("rollback of token file %s could not finish (kept for a retry): %w", tf.path, err))
	}
	return cause
}

// retryPending resumes this registration's removal if it is pending, and
// reports whether the registration is released.
// A registration whose setup or removal is running is not waited for: it
// is live, and a stalled filesystem must not block this setup. A pending
// registration the public write made is retried only once its
// CleanupHTTP01TokenFile has run, or once the write has failed (it then
// returned no registration to clean up): before that it stays reserved, so that
// cleanup can never find, and remove, a later write's file of the same pair.
func (tf *http01TokenFile) retryPending(logger *slog.Logger) bool {
	if !tf.mu.TryLock() {
		return false
	}
	defer tf.mu.Unlock()
	if tf.released {
		return true
	}
	if !tf.pending || (!tf.managed && !tf.cleaned) {
		return false
	}
	return tf.removeAndRelease(logger)
}

// cleanup removes this registration's token file. Callers act only on a
// registration their own setup returned (or, for the public cleanup, one the
// public write created), so a cleanup never consumes another request's
// registration. A removal that cannot finish stays pending. It reports
// whether the registration is released.
func (tf *http01TokenFile) cleanup(logger *slog.Logger) bool {
	tf.mu.Lock()
	defer tf.mu.Unlock()
	tf.cleaned = true
	if tf.released {
		return true
	}
	return tf.removeAndRelease(logger)
}

// removeAndRelease runs the removal; once its outcome is final it releases
// the registration and returns true, otherwise it marks it pending and
// returns false. The caller holds tf.mu.
func (tf *http01TokenFile) removeAndRelease(logger *slog.Logger) bool {
	if err := tf.removeOwned(logger); err != nil {
		tf.markPending(logger, err)
		return false
	}
	tf.release()
	return true
}

// markPending records that the removal could not finish (err): the
// registration is kept, with its handles, for a retry. The caller holds
// tf.mu.
func (tf *http01TokenFile) markPending(logger *slog.Logger, err error) {
	createdHTTP01TokenFiles.Lock()
	if !tf.pending {
		tf.pending = true
		createdHTTP01TokenFiles.pending[tf.key.webroot]++
	}
	createdHTTP01TokenFiles.Unlock()
	logger.Warn("failed to remove token file; kept for a retry", slog.String("path", tf.path), slog.String("error", err.Error()))
}

// release closes the registration's handles and removes it from the
// registry. The caller holds tf.mu.
func (tf *http01TokenFile) release() {
	if tf.file != nil {
		_ = tf.file.Close()
		tf.file = nil
	}
	if tf.dir != nil {
		_ = tf.dir.Close()
		tf.dir = nil
	}
	tf.released = true
	createdHTTP01TokenFiles.Lock()
	if tf.pending {
		tf.pending = false
		if createdHTTP01TokenFiles.pending[tf.key.webroot]--; createdHTTP01TokenFiles.pending[tf.key.webroot] == 0 {
			delete(createdHTTP01TokenFiles.pending, tf.key.webroot)
		}
	}
	if createdHTTP01TokenFiles.files[tf.key] == tf {
		delete(createdHTTP01TokenFiles.files, tf.key)
	}
	createdHTTP01TokenFiles.Unlock()
}

// CleanupHTTP01TokenFile removes the challenge token file WriteHTTP01TokenFile
// (or SetupHTTP01Challenge in webroot mode) created for webroot and token. It
// removes it through the challenge directory it was created in, and only while
// that name still holds the file created; it removes nothing it did not
// create, and never a token file a managed certificate request created.
//
// Call it once per write: a removal that cannot finish stays registered and
// this process retries it on that write's registration (a later setup of the
// pair, or a later cleanup in the process), so the caller does not retry. A
// further call acts on whichever write then holds the pair.
func CleanupHTTP01TokenFile(webroot, token string, logger *slog.Logger) {
	if webroot == "" {
		return
	}

	if err := validateHTTP01Token(token); err != nil {
		logger.Warn("refusing to clean up invalid http-01 challenge token", slog.String("error", err.Error()))
		return
	}
	key, _, err := newHTTP01TokenKey(webroot, token)
	if err != nil {
		logger.Warn("refusing to clean up http-01 challenge token", slog.String("error", err.Error()))
		return
	}

	createdHTTP01TokenFiles.Lock()
	tf := createdHTTP01TokenFiles.files[key]
	createdHTTP01TokenFiles.Unlock()
	if tf == nil || tf.managed {
		// Only a file WriteHTTP01TokenFile created is removed: a file of
		// that name it did not write is left in place.
		logger.Debug("no HTTP-01 challenge token file written for cleanup",
			slog.String("path", filepath.Join(key.webroot, ".well-known", "acme-challenge", key.token)))
		return
	}
	tf.cleanup(logger)
	retryPendingHTTP01TokenFiles(key.webroot, tf, logger)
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

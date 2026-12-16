package connect

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	sshagent "github.com/jeremyhahn/go-xkms/pkg/ssh/agent"
	"github.com/jeremyhahn/go-xkms/pkg/ssh/known_hosts"
	"github.com/jeremyhahn/go-xkms/pkg/ssh/scope"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// sunPathLen is AF_UNIX's sun_path buffer on Linux, trailing NUL included.
const sunPathLen = 108

// longTempDir returns an existing directory whose path is long enough that
// <dir>/xkey-ssh-<rand>/agent.sock overflows AF_UNIX's sun_path.
func longTempDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 60), strings.Repeat("e", 60))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir long dir: %v", err)
	}
	if n := len(sshagent.SocketPath(filepath.Join(dir, "xkey-ssh-0123456789"))); n < sunPathLen {
		t.Fatalf("long dir is not long enough: socket path is %d bytes", n)
	}
	return dir
}

func TestStart_DefaultWorkDirFitsSunPathUnderALongTMPDIR(t *testing.T) {
	t.Setenv("TMPDIR", longTempDir(t))
	store, _ := known_hosts.NewDAOStore(testutil.NewMemoryDAOFactory())

	sess, err := Start(context.Background(), Request{
		Host:            "host.example.com",
		User:            "root",
		Signer:          testSigner(t),
		KnownHostsStore: store,
		Scope:           scope.User,
		Owner:           "alice",
		SkipStore:       true,
	})
	if err != nil {
		t.Fatalf("Start under a long TMPDIR: %v", err)
	}
	workDir := sess.workDir
	sock := sshagent.SocketPath(workDir)
	if len(sock) >= sunPathLen {
		t.Errorf("agent socket path is %d bytes, want < %d: %s", len(sock), sunPathLen, sock)
	}
	info, serr := os.Stat(workDir)
	if serr != nil {
		t.Fatalf("work dir: %v", serr)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("work dir mode = %o, want 700", perm)
	}
	if _, serr := os.Stat(sock); serr != nil {
		t.Fatalf("agent socket should exist: %v", serr)
	}

	sess.Stop(context.Background())
	if _, serr := os.Stat(workDir); !os.IsNotExist(serr) {
		t.Errorf("owned work dir should be removed on Stop, stat err = %v", serr)
	}
}

func TestDefaultWorkDirBase_PrefersAPrivateXDGRuntimeDir(t *testing.T) {
	shortTmp := shortTempDir(t)
	xdg := shortTempDir(t)
	t.Setenv("TMPDIR", longTempDir(t))
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	if got, _ := defaultWorkDirBase(); got != xdg {
		t.Errorf("defaultWorkDirBase() = %q, want the private XDG_RUNTIME_DIR %q", got, xdg)
	}

	if err := os.Chmod(xdg, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if got, _ := defaultWorkDirBase(); got != shortWorkDirBase {
		t.Errorf("defaultWorkDirBase() with a 0755 XDG_RUNTIME_DIR = %q, want %q", got, shortWorkDirBase)
	}

	t.Setenv("TMPDIR", shortTmp)
	if got, _ := defaultWorkDirBase(); got != "" {
		t.Errorf("defaultWorkDirBase() with a short TMPDIR = %q, want the default temp dir", got)
	}
}

func TestDefaultWorkDirBase_RefusesAnXDGRuntimeDirOwnedByAnotherUser(t *testing.T) {
	xdg := shortTempDir(t)
	t.Setenv("TMPDIR", longTempDir(t))
	t.Setenv("XDG_RUNTIME_DIR", xdg)

	// Run as a different effective user from the directory's owner: root
	// that inherited an unprivileged user's XDG_RUNTIME_DIR can write the
	// 0700 directory, but its owner could still swap the session's files.
	otherUID := os.Geteuid() + 1
	orig := geteuid
	geteuid = func() int { return otherUID }
	t.Cleanup(func() { geteuid = orig })

	if got, _ := defaultWorkDirBase(); got != shortWorkDirBase {
		t.Errorf("defaultWorkDirBase() with an XDG_RUNTIME_DIR owned by another user = %q, want %q", got, shortWorkDirBase)
	}
}

// shortTempDir returns a 0700 directory straight under /tmp, removed in
// t.Cleanup: t.TempDir() under these test names is too long to fit.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(shortWorkDirBase, "xk-")
	if err != nil {
		t.Fatalf("mkdir short dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	// On macOS /tmp is a symlink to /private/tmp; isPrivateDir refuses a
	// path through a symlink, so hand back the resolved path.
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("resolve short dir: %v", err)
	}
	return resolved
}

func TestDefaultWorkDirBase_RefusesASymlinkedXDGRuntimeDir(t *testing.T) {
	root := shortTempDir(t)
	target := filepath.Join(root, "d")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Setenv("TMPDIR", longTempDir(t))

	// The target alone is acceptable, so only the symlink can refuse it.
	t.Setenv("XDG_RUNTIME_DIR", target)
	if got, _ := defaultWorkDirBase(); got != target {
		t.Fatalf("defaultWorkDirBase() with the real dir = %q, want %q", got, target)
	}

	// Whoever owns a symlink can repoint it after the check and swap the
	// session's known_hosts, so neither a symlinked leaf nor a symlinked
	// ancestor is trusted.
	leaf := filepath.Join(root, "l")
	if err := os.Symlink(target, leaf); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	t.Setenv("XDG_RUNTIME_DIR", leaf)
	if got, _ := defaultWorkDirBase(); got != shortWorkDirBase {
		t.Errorf("defaultWorkDirBase() with a symlinked XDG_RUNTIME_DIR = %q, want %q", got, shortWorkDirBase)
	}

	inner := filepath.Join(target, "x")
	if err := os.Mkdir(inner, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(leaf, "x"))
	if got, _ := defaultWorkDirBase(); got != shortWorkDirBase {
		t.Errorf("defaultWorkDirBase() with a symlinked ancestor = %q, want %q", got, shortWorkDirBase)
	}
}

func TestDefaultWorkDirBase_RefusesAnUncleanXDGRuntimeDirThroughASymlink(t *testing.T) {
	root := shortTempDir(t)
	private := filepath.Join(root, "p")
	other := filepath.Join(root, "o")
	for _, dir := range []string{private, other, filepath.Join(other, "s"), filepath.Join(other, "p")} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	link := filepath.Join(root, "l")
	if err := os.Symlink(filepath.Join(other, "s"), link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	t.Setenv("TMPDIR", longTempDir(t))

	// Lexically <root>/l/../p is the trusted <root>/p, but the kernel
	// follows l first and lands in <root>/o/p, inside the other tree.
	t.Setenv("XDG_RUNTIME_DIR", link+"/../p")
	if got, _ := defaultWorkDirBase(); got != shortWorkDirBase {
		t.Errorf("defaultWorkDirBase() with an unclean XDG_RUNTIME_DIR through a symlink = %q, want %q", got, shortWorkDirBase)
	}
}

func TestDefaultWorkDirBase_RefusesAnXDGRuntimeDirUnderAWritableParent(t *testing.T) {
	parent := shortTempDir(t)
	xdg := filepath.Join(parent, "d")
	if err := os.Mkdir(xdg, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Setenv("TMPDIR", longTempDir(t))
	t.Setenv("XDG_RUNTIME_DIR", xdg)

	// Anyone who can write the parent can rename the leaf away and put
	// their own directory in its place.
	for _, mode := range []os.FileMode{0o777, 0o770, 0o702} {
		if err := os.Chmod(parent, mode); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		if got, _ := defaultWorkDirBase(); got != shortWorkDirBase {
			t.Errorf("defaultWorkDirBase() under a %o parent = %q, want %q", mode, got, shortWorkDirBase)
		}
	}

	// The sticky bit stops others from renaming the leaf, as on /tmp.
	if err := os.Chmod(parent, 0o777|os.ModeSticky); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if got, _ := defaultWorkDirBase(); got != xdg {
		t.Errorf("defaultWorkDirBase() under a sticky parent = %q, want %q", got, xdg)
	}
}

// TestDefaultWorkDirBase_RefusesAnUnsafeFallback: when neither TMPDIR nor
// XDG_RUNTIME_DIR is usable, the fallback base must be one only root or
// this user can rename entries in. A world-writable base without the sticky
// bit lets another user rename the session dir despite its 0700 mode, so
// Start fails closed instead.
func TestDefaultWorkDirBase_RefusesAnUnsafeFallback(t *testing.T) {
	t.Setenv("TMPDIR", longTempDir(t))
	t.Setenv("XDG_RUNTIME_DIR", "")

	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	orig := shortWorkDirBase
	shortWorkDirBase = shared
	t.Cleanup(func() { shortWorkDirBase = orig })

	if got, err := defaultWorkDirBase(); err == nil {
		t.Fatalf("defaultWorkDirBase() with a world-writable non-sticky fallback = %q, want an error", got)
	}
	store, _ := known_hosts.NewDAOStore(testutil.NewMemoryDAOFactory())
	sess, err := Start(context.Background(), Request{
		Host:            "host.example.com",
		User:            "root",
		Signer:          testSigner(t),
		KnownHostsStore: store,
		Scope:           scope.User,
		Owner:           "alice",
		SkipStore:       true,
	})
	var launchErr *LaunchError
	if !errors.As(err, &launchErr) || launchErr.Op != "tempdir" {
		if sess != nil {
			sess.Stop(context.Background())
		}
		t.Fatalf("Start with no safe work dir base = %v, want a tempdir LaunchError", err)
	}

	// The same directory with the sticky bit, as /tmp is, is safe.
	if err := os.Chmod(shared, 0o777|os.ModeSticky); err != nil {
		t.Fatalf("chmod sticky: %v", err)
	}
	if got, err := defaultWorkDirBase(); err != nil || got != shared {
		t.Errorf("defaultWorkDirBase() with a sticky fallback = %q, %v; want %q", got, err, shared)
	}
}

// TestDefaultWorkDirBase_MeasuresARelativeTMPDIRAbsolutely: a short relative
// TMPDIR resolves against the working directory, so its spelling says
// nothing about the socket path bind(2) gets. The base is measured, and
// handed back, as an absolute path.
func TestDefaultWorkDirBase_MeasuresARelativeTMPDIRAbsolutely(t *testing.T) {
	deep := longTempDir(t)
	if err := os.Mkdir(filepath.Join(deep, "tmp"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Chdir(deep)
	t.Setenv("TMPDIR", "tmp")
	t.Setenv("XDG_RUNTIME_DIR", "")

	base, err := defaultWorkDirBase()
	if err != nil {
		t.Fatalf("defaultWorkDirBase(): %v", err)
	}
	if !filepath.IsAbs(base) {
		t.Fatalf("defaultWorkDirBase() = %q, want an absolute path", base)
	}
	dir, err := os.MkdirTemp(base, workDirPattern)
	if err != nil {
		t.Fatalf("mkdir work dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if n := len(sshagent.SocketPath(abs)); n > maxSocketPathLen {
		t.Errorf("agent socket under the default work dir is %d bytes, want at most %d", n, maxSocketPathLen)
	}
}

// TestDefaultWorkDirBase_ReturnsTheValidatedFallbackTarget pins that a
// fallback base reached through a symlink is handed back as the resolved
// directory the safety checks validated, not the symlink, which another
// user could re-point between the check and MkdirTemp.
func TestDefaultWorkDirBase_ReturnsTheValidatedFallbackTarget(t *testing.T) {
	t.Setenv("TMPDIR", longTempDir(t))
	t.Setenv("XDG_RUNTIME_DIR", "")

	root := t.TempDir()
	shared := filepath.Join(root, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(shared, 0o777|os.ModeSticky); err != nil {
		t.Fatalf("chmod sticky: %v", err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(shared, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	want, err := filepath.EvalSymlinks(shared)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	orig := shortWorkDirBase
	shortWorkDirBase = link
	t.Cleanup(func() { shortWorkDirBase = orig })

	if got, err := defaultWorkDirBase(); err != nil || got != want {
		t.Errorf("defaultWorkDirBase() with a symlinked fallback = %q, %v; want the validated target %q", got, err, want)
	}
}

// TestDefaultWorkDirBase_KeepsATMPDIRWhoseSocketFits pins that the temp dir
// is kept when the agent socket under the longest work dir MkdirTemp can
// create fits sun_path, even with no room to spare.
func TestDefaultWorkDirBase_KeepsATMPDIRWhoseSocketFits(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "")
	base := shortTempDir(t)
	longest := workDirPattern + strconv.FormatUint(math.MaxUint32, 10)
	socketLen := func(pad string) int {
		return len(sshagent.SocketPath(filepath.Join(base, pad, longest)))
	}
	pad := "p"
	for socketLen(pad) < maxSocketPathLen {
		pad += "p"
	}
	if socketLen(pad) != maxSocketPathLen {
		t.Fatalf("cannot build a TMPDIR whose socket path is exactly %d bytes", maxSocketPathLen)
	}
	tmp := filepath.Join(base, pad)
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Setenv("TMPDIR", tmp)

	if got, err := defaultWorkDirBase(); err != nil || got != "" {
		t.Errorf("defaultWorkDirBase() with a TMPDIR that fits = %q, %v; want the default temp dir", got, err)
	}
	dir, err := os.MkdirTemp(tmp, workDirPattern)
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if n := len(sshagent.SocketPath(dir)); n > maxSocketPathLen {
		t.Errorf("agent socket under the kept TMPDIR is %d bytes, want at most %d", n, maxSocketPathLen)
	}
}

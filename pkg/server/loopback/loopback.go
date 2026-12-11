// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

// Package loopback boots the full xkms engine on a loopback-only REST
// listener with a per-launch bearer token. It backs the desktop standalone
// ("MS Access") mode: the Wails shell embeds the engine in-process and the
// SPA drives it over 127.0.0.1, so there is no separate daemon and nothing is
// reachable off-box.
//
// The engine is the real pkg/server.Server — barrier, CA, qrdb identity
// plane, WebAuthn — not the software-only SDK embedded service, so the
// desktop experience is at parity with a remote xkmsd.
package loopback

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/server"
)

// randReader is the entropy source for the per-launch token. Package-level
// so a test can substitute a failing io.Reader for the generate-token error
// path without touching the host's real entropy source.
var randReader io.Reader = rand.Reader

// listenLoopback binds the pre-started REST listener Launch reports the
// port from. Package-level so a test can substitute a failing dialer for
// the bind-failure error path without exhausting real ports on the host.
var listenLoopback = func() (net.Listener, error) {
	return net.Listen("tcp", "127.0.0.1:0")
}

// startServer starts srv. Package-level so a test can force the otherwise
// real Server.Start failure-and-cleanup path without needing a config shape
// that fails deep inside pkg/server.
var startServer = func(srv *server.Server) error {
	return srv.Start()
}

// shutdownServer stops srv. Same seam pattern as startServer, shared by the
// Start-failure cleanup path and Instance.Close, so a test can force either
// one's shutdown-error handling without needing a real transport failure.
var shutdownServer = func(srv *server.Server) error {
	return srv.Shutdown()
}

// Options configures a loopback launch.
type Options struct {
	// Config is the daemon configuration. It is copied and forced into a
	// loopback, REST-only posture; the caller's value is not mutated.
	Config *config.Config

	// Logger receives launch diagnostics. Defaults to slog.Default().
	Logger *slog.Logger
}

// Instance is a running loopback engine.
type Instance struct {
	// BaseURL is the loopback URL the SPA points at, e.g.
	// "https://127.0.0.1:54321" (or http:// when TLS is disabled).
	BaseURL string

	// Token is the per-launch bearer token the SPA must send as
	// Authorization: Bearer <Token>. Valid only over loopback.
	Token string

	// Port is the resolved ephemeral port.
	Port int

	srv    *server.Server
	logger *slog.Logger
}

// Launch boots the engine on a loopback listener and returns once it is
// serving. Close stops it.
func Launch(ctx context.Context, o Options) (*Instance, error) {
	if o.Config == nil {
		return nil, &LaunchError{Reason: "config is required"}
	}
	logger := o.Logger
	if logger == nil {
		logger = slog.Default()
	}

	// Per-launch token: 32 bytes of randomness, hex-encoded.
	tokenBytes := make([]byte, 32)
	if _, err := io.ReadFull(randReader, tokenBytes); err != nil {
		return nil, &LaunchError{Reason: "generate token", Err: err}
	}
	token := hex.EncodeToString(tokenBytes)

	// Pre-bind the loopback listener so the ephemeral port is known before
	// the server starts and can be reported to the shell.
	ln, err := listenLoopback()
	if err != nil {
		return nil, &LaunchError{Reason: "bind loopback listener", Err: err}
	}
	// listenLoopback always dials the "tcp" network, and net.Listen
	// documents that Addr's dynamic type for "tcp" is always *net.TCPAddr,
	// so this assertion cannot fail.
	port := ln.Addr().(*net.TCPAddr).Port

	// Derive a loopback, REST-only configuration from the caller's config.
	cfg := desktopConfig(o.Config, port)

	// Compose the configured authenticator with a loopback per-launch token
	// authenticator: the desktop owner authenticates by holding the token,
	// while the normal login flows remain available for remote-style use.
	decorator := func(base auth.Authenticator, users server.DecoratorUsers) auth.Authenticator {
		staticAuth := auth.NewStaticTokenAuthenticator(token, desktopOwnerIdentity(), desktopOwnerResolver(ctx, users, logger))
		composite, cErr := auth.NewCompositeAuthenticator(staticAuth, base)
		if cErr != nil {
			// Fall back to the token authenticator alone; a desktop engine
			// with no working auth is worse than one the owner can reach.
			logger.Warn("loopback composite authenticator build failed; using token only", "error", cErr)
			return staticAuth
		}
		return composite
	}

	srv, err := server.New(cfg, server.WithAuthenticatorDecorator(decorator))
	if err != nil {
		return nil, errors.Join(&LaunchError{Reason: "construct engine", Err: err}, ln.Close())
	}
	srv.SetRESTListener(ln)

	scheme := "https"
	if !cfg.TLS.Enabled {
		scheme = "http"
	}

	inst := &Instance{
		BaseURL: scheme + "://127.0.0.1:" + itoa(port),
		Token:   token,
		Port:    port,
		srv:     srv,
		logger:  logger,
	}

	// Start the engine synchronously. Server.Start does not block — it only
	// registers each transport's serving goroutine (via sync.WaitGroup.Add)
	// and returns — so running it in a background goroutine bought nothing
	// and cost correctness: a caller that calls Close immediately after
	// Launch returns (a real pattern, not just a test) could win the race
	// against Start's own goroutine and have Shutdown's wg.Wait observe the
	// WaitGroup before Start's wg.Add ran, which is undefined by
	// sync.WaitGroup's contract and left the REST listener leaked besides.
	// Calling Start here, before Launch returns, makes every wg.Add
	// happen-before any Close the caller can possibly issue.
	if err := startServer(srv); err != nil {
		if shutdownErr := shutdownServer(srv); shutdownErr != nil {
			logger.Error("loopback engine shutdown after failed start", "error", shutdownErr)
		}
		if closeErr := ln.Close(); closeErr != nil {
			logger.Error("loopback REST listener close after failed start", "error", closeErr)
		}
		return nil, &LaunchError{Reason: "start engine", Err: err}
	}

	logger.Info("loopback engine launched", "base_url", inst.BaseURL, "port", port)
	return inst, nil
}

// desktopOwnerIdentity is the go-qrdb user the per-launch token binds to:
// desktop-owner in the system tenant. It carries no roles: the token's
// roles are that go-qrdb user's role IDs (row authz-claim-roles, #2605).
func desktopOwnerIdentity() auth.Identity {
	return auth.Identity{
		Subject:  desktopOwnerUsername,
		TenantID: qrdbsdk.SystemTenantID,
	}
}

// desktopOwnerUsername is the go-qrdb user the per-launch token binds to.
const desktopOwnerUsername = "desktop-owner"

// desktopOwnerResolver ensures the go-qrdb user the per-launch token binds
// to exists (created once in the system tenant with the system Admin role
// ID) and returns the resolver the token authenticator reads that user's
// current roles through (row authz-claim-roles, #2605). With no go-qrdb
// user client it returns nil, and the token authenticates nobody.
func desktopOwnerResolver(ctx context.Context, users server.DecoratorUsers, logger *slog.Logger) auth.StaticTokenUserResolver {
	if users.Users == nil {
		logger.Warn("loopback token: no go-qrdb user client; the token authenticates nobody")
		return nil
	}
	if err := ensureDesktopOwner(ctx, users); err != nil {
		logger.Warn("loopback token: desktop owner user not ensured", "error", err)
	}
	return &callContextResolver{inner: auth.NewQRDBUserResolver(users.Users), bind: users.CallContext}
}

// ensureDesktopOwner creates the desktop owner go-qrdb user when it does not
// exist yet; an existing user, and its roles, are left as they are.
func ensureDesktopOwner(ctx context.Context, users server.DecoratorUsers) error {
	callCtx := ctx
	if users.CallContext != nil {
		c, err := users.CallContext(ctx)
		if err != nil {
			return err
		}
		callCtx = c
	}
	_, err := users.Users.GetUserByUsername(callCtx, qrdbsdk.SystemTenantID, desktopOwnerUsername)
	var notFound *qrdbsdk.UserNotFoundError
	if !errors.As(err, &notFound) {
		return err
	}
	_, err = users.Users.CreateUser(callCtx, &qrdbtransport.CreateUserRequest{
		Username:             desktopOwnerUsername,
		Name:                 "Desktop owner",
		WithoutEmailLoginKey: true,
		TenantID:             qrdbsdk.SystemTenantID,
		RoleIDs:              []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)},
	})
	return err
}

// callContextResolver runs every lookup of inner on the context bind derives.
type callContextResolver struct {
	inner auth.StaticTokenUserResolver
	bind  func(context.Context) (context.Context, error)
}

// ResolveUser resolves id through inner on the bound context.
func (r *callContextResolver) ResolveUser(ctx context.Context, id *auth.Identity) (*auth.Identity, error) {
	if r.bind != nil {
		c, err := r.bind(ctx)
		if err != nil {
			return nil, err
		}
		ctx = c
	}
	return r.inner.ResolveUser(ctx, id)
}

// Close stops the engine and releases its resources.
func (i *Instance) Close(_ context.Context) error {
	if i.srv == nil {
		return nil
	}
	if err := shutdownServer(i.srv); err != nil {
		return &LaunchError{Reason: "shutdown engine", Err: err}
	}
	return nil
}

// desktopConfig copies cfg and forces the loopback, REST-only posture: only
// the REST protocol on 127.0.0.1 at the chosen port, no other transports.
// Setting Protocols.REST makes config.Config.NodeServing report true, so
// this also sets LoopbackDesktop: it is the one signal that tells
// config.Config.Validate this REST listener never leaves 127.0.0.1 and so
// does not need the datastore.mode "standalone" + tls.enabled shape a real
// network deployment does.
func desktopConfig(src *config.Config, port int) *config.Config {
	cfg := *src // shallow copy is sufficient; we only overwrite value fields below
	cfg.Server.Host = "127.0.0.1"
	cfg.Server.RESTPort = port
	cfg.Protocols = config.ProtocolsConfig{REST: true}
	cfg.LoopbackDesktop = true
	return &cfg
}

// itoa avoids strconv import churn for a single small integer.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

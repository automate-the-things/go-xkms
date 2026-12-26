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

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/server"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
	"github.com/jeremyhahn/go-xkms/web"
)

var (
	// Version information (set during build)
	Version   = "dev"
	GitCommit = "none"
	BuildDate = "unknown"
)

// subcommands maps subcommand names to their handler functions. A handler
// reports its exit code as a return value rather than calling os.Exit
// directly, so it can be called from a test in this binary without
// terminating it; only main (via runProcess) turns the returned code into a
// process exit.
var subcommands = map[string]func([]string) int{
	"init":             runInit,
	"seal-pkcs11-pin":  pkcs11PINSecret.run,
	"seal-vault-token": vaultTokenSecret.run,
}

func main() {
	// Before anything constructs protected memory: a debugger or a same-user
	// process must not be able to read it through ptrace or /proc/<pid>/mem.
	if _, err := secure.HardenProcess(nil); err != nil {
		fmt.Fprintf(os.Stderr, "xkmsd: process hardening: %v\n", err)
		os.Exit(1)
	}

	// runProcess reports the process exit code instead of calling os.Exit
	// directly, so the deferred WipeAll inside it always runs — an os.Exit
	// inside a function that owns a pending defer skips it.
	os.Exit(runProcess())
}

// runProcess wires the process-owned protected-memory teardown around run:
// once run has returned -- on every orderly exit, including the graceful
// shutdown run drives on SIGINT/SIGTERM -- enclave.WipeAll destroys every
// locked-memory enclave the process holds. go-qrdb's Secret/Buffer and
// go-xkms's own MemoryEnclaves (pintpm2's cached FIDO2 hash, sealed backend
// DEKs) are all go-enclave memory on one registry, so this one call sweeps
// them all, as cmd/qrdbd's start does.
//
// Libraries in this repo never call WipeAll: it is a process-wide teardown
// that belongs only to the binary (go-xkms#623), and specifically to the one
// call that owns the real process's exit -- not to run, which tests also call
// directly to reach its flag-parsing and dispatch branches. A WipeAll wired
// into run instead destroyed every MemoryEnclave live anywhere in the test
// binary each time one of those tests called it, including sealers other
// tests in the same package were still using (go-xkms#1153).
func runProcess() int {
	defer func() {
		if count, err := enclave.WipeAll(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "xkmsd: enclave.WipeAll: %d still held, %v\n", count, err)
		}
	}()

	return run()
}

// run resolves flags and configuration, and either dispatches a subcommand
// or starts and serves the daemon until shutdown. It performs no process-wide
// teardown of its own -- that is runProcess's job -- so it is safe for tests
// to call directly, including more than once in the same test binary.
// liveReloaders counts the config-reload goroutines that are running. run
// starts one and must stop it before returning; its lifecycle test reads the
// count to prove the goroutine does not outlive run.
var liveReloaders atomic.Int32

// newServer starts xkmsd through server.StartHostNode, the one start path
// xkmsd shares with every host that embeds go-xkms (row host-node, #3547);
// the daemon lifecycle tests wrap it to shape the boot failure the real node
// returns.
var newServer = startHostNode

// startHostNode hands cfg and opts to server.StartHostNode and returns the
// composed server.
func startHostNode(cfg *config.Config, opts ...server.Option) (*server.Server, error) {
	hn, err := server.StartHostNode(server.HostNodeConfig{Config: cfg, Options: opts})
	if err != nil {
		return nil, err
	}
	return hn.Server, nil
}

func run() int {
	// Check for subcommands before parsing global flags.
	if len(os.Args) > 1 {
		if handler, ok := subcommands[os.Args[1]]; ok {
			return handler(os.Args[2:])
		}
	}

	// Parse command-line flags. The flag set is captured once: the reload
	// goroutine reads it later, and must see the set run parsed.
	fs := flag.CommandLine
	configPath := fs.String("config", "/etc/xkms/xkmsd.yaml", "Path to configuration file")
	configShort := fs.String("c", "", "Path to configuration file (short)")
	daemonMode := fs.Bool("daemon", false, "Run as daemon")
	daemonShort := fs.Bool("d", false, "Run as daemon (short)")
	pidFile := fs.String("pid-file", "", "Path to PID file")
	showVersion := fs.Bool("version", false, "Show version information")
	srvFlags := registerServerFlags(fs)
	if err := fs.Parse(os.Args[1:]); err != nil {
		return 2
	}
	// Parsing stops at the first argument that is no flag, so every flag after
	// it would be ignored and the daemon would start on the defaults.
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(fs.Output(), "xkmsd: unexpected argument %q: the daemon takes flags only\n", fs.Arg(0))
		return 2
	}

	// Handle short flag aliases
	if *configShort != "" {
		*configPath = *configShort
	}
	if *daemonShort {
		*daemonMode = true
	}

	// Show version if requested.
	if *showVersion {
		fmt.Printf("xkmsd - xKMS Daemon\n")
		fmt.Printf("  Version:    %s\n", Version)
		fmt.Printf("  Git Commit: %s\n", GitCommit)
		fmt.Printf("  Built:      %s\n", BuildDate)
		return 0
	}

	// Check for config file override via environment
	if envConfig := os.Getenv("XKMS_CONFIG"); envConfig != "" {
		*configPath = envConfig
	}

	// Setup initial logging (will be reconfigured after loading config)
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	logger.Info("Starting xkms daemon",
		slog.String("config", *configPath),
		slog.String("version", Version),
		slog.Bool("daemon_mode", *daemonMode))

	// Load configuration
	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("Failed to load configuration", slog.Any("error", err))
		return 1
	}

	// Flags are the top of the precedence order (flags > env > file >
	// defaults): config.Load resolved the lower three, and only a flag the
	// operator actually set is written over that result.
	srvFlags.apply(cfg, fs)

	logger.Info("Configuration loaded successfully",
		slog.Any("backends", cfg.GetEnabledBackends()),
		slog.String("default_backend", string(cfg.Default)),
		slog.String("host", cfg.Server.Host),
		slog.Bool("rest_http3", cfg.REST.HTTP3Enabled()))

	// Secure-by-default gate: refuse to serve a non-compliant configuration
	// (no encryption-at-rest / TLS / authentication / CA). There is no
	// override — the daemon has an embedded CA and mints its own TLS
	// certificate, so a secure deployment needs no manual provisioning and an
	// insecure one has no legitimate reason to exist. Every gap names the
	// exact configuration key to turn on; `xkmsd init` provisions them all.
	// The library stays permissive for embedded/test use.
	if gaps := cfg.ComplianceGaps(); len(gaps) > 0 {
		logger.Error("xkmsd refuses to start with an insecure configuration; "+
			"FedRAMP/PCI-DSS/HIPAA require encryption-at-rest, TLS, authentication, and a CA. "+
			"Run `xkmsd init` to provision a secure deployment, or enable the reported settings.",
			slog.Any("gaps", gaps))
		return 1
	}

	// Write PID file if specified
	if *pidFile != "" {
		if err := writePIDFile(*pidFile); err != nil {
			logger.Error("Failed to write PID file", slog.Any("error", err))
			return 1
		}
		defer removePIDFile(*pidFile, logger)
	}

	// Build the ACME admin ServiceModule ahead of server.New: module
	// registration happens during embedded qrdb node construction (inside
	// New itself), before the admin service, its ACME CA/storage, or the
	// node's TenantService exist. Its router resolver stays nil (every
	// admin route answers 503) until finalizeAdminModule publishes the
	// assembled router below, after both srv and the ACME subsystem are up.
	adminModule, err := newAdminModule()
	if err != nil {
		logger.Error("Failed to construct admin ServiceModule", slog.Any("error", err))
		return 1
	}

	// Register the shutdown/reload signal handler before the server is
	// built: a sealed node waits inside newServer for an operator unseal,
	// and SIGTERM/SIGINT there must end that wait with a clean exit. The one
	// context serves the sealed wait, the boot-failure listener and serve().
	shutdownCtx, reloadCh := setupSignalHandler(logger)

	// Create server
	srv, err := newServer(cfg, server.WithExtraModules(adminModule), server.WithBootContext(shutdownCtx))
	if err != nil {
		// Exit 0 only for a clean shutdown: the signal ended the sealed wait
		// and construction released everything it built. A close or flush
		// failure joined to the cancellation falls through to exit 1.
		if server.BootCancelledCleanly(err) {
			logger.Info("Shutdown signal received before the server was up (sealed wait ended); exiting",
				slog.Any("error", err))
			return 0
		}
		// #2290: the supervisor restart re-seals the barrier, so exiting on a
		// boot failure after unseal makes a crash loop that needs an unseal per boot.
		// A failure that re-sealed the barrier (clustered boot) stays up too,
		// reporting sealed=true: a restart would fail the same way again.
		if nodeErr, ok := server.BootCompletionFailure(err); ok {
			logger.Error("qrdb boot failed after unseal; staying up and reporting it on the listener "+
				"(no restart needs a new unseal until the cause is fixed)",
				slog.String("stage", nodeErr.Stage), slog.Bool("resealed", nodeErr.Resealed),
				slog.Any("error", nodeErr.Err))
			if serveErr := server.ServeBootFailure(shutdownCtx, cfg, nodeErr, logger); serveErr != nil {
				logger.Error("failed-boot listener", slog.Any("error", serveErr))
				return 1
			}
			return 0
		}
		logger.Error("Failed to create server", slog.Any("error", err))
		return 1
	}

	// Serve the embedded web UI unless this binary was built with the "noui"
	// tag (the stub Assets returns ok=false then) or without a console bundle
	// in web/dist, which MissingBundle names. The config-level ui.enabled
	// switch is enforced inside the server.
	if assets, ok := web.Assets(); ok {
		srv.SetUIAssets(assets)
		logger.Info("Embedded web UI assets loaded")
	} else if msg := web.MissingBundle(); msg != "" {
		logger.Warn(msg)
	}

	// Reload the configuration on SIGHUP until run returns; stopping the
	// reloader waits out a reload in progress.
	stopReloader := startConfigReloader(reloadCh, func() {
		logger.Info("Received SIGHUP, reloading configuration...")
		if err := reloadConfiguration(srv, *configPath, srvFlags, fs, logger); err != nil {
			logger.Error("Failed to reload configuration", slog.Any("error", err))
		} else {
			logger.Info("Configuration reloaded successfully")
		}
	})
	defer stopReloader()

	return serve(shutdownCtx, srv, cfg, logger)
}

// startConfigReloader calls reload once for each signal received on reloadCh
// until the returned stop function is called. stop waits for the goroutine to
// exit, so a reload never outlives the caller that stopped it.
func startConfigReloader(reloadCh <-chan os.Signal, reload func()) (stop func()) {
	quit := make(chan struct{})
	done := make(chan struct{})
	liveReloaders.Add(1)
	go func() {
		defer close(done)
		defer liveReloaders.Add(-1)
		for {
			select {
			case <-reloadCh:
				reload()
			case <-quit:
				return
			}
		}
	}()
	return func() {
		close(quit)
		<-done
	}
}

// serve starts srv (and its optional ACME companion) and blocks until
// shutdownCtx is done, then drains both gracefully. It is the part of run()
// the go-xkms#1141 split names explicitly: "from srv.Start() through the
// shutdown calls". srv is already fully constructed (server.New, including
// the admin ServiceModule registered via WithExtraModules, and any UI
// assets) by the time serve is called; serve owns none of run()'s
// process-wide setup (signal wiring, PID file, config reload) and performs
// no teardown of its own beyond srv's and its ACME companion's -- so it is
// safe for a test to call directly with a shutdownCtx it controls (for
// example context.WithCancel, canceled once the test has observed the
// server is up) instead of a real SIGTERM/SIGINT delivered to the process.
func serve(shutdownCtx context.Context, srv *server.Server, cfg *config.Config, logger *slog.Logger) int {
	// The tenant records are wired by finalizeAdminModule, after the
	// transports start: until then no tenant's issuer is known, so
	// issuance waits for them rather than sign with the service CA.
	if xkmsService := srv.XKMSService(); xkmsService != nil {
		xkmsService.AwaitTenantRecords()
	}

	// Start the server
	if err := srv.Start(); err != nil {
		logger.Error("Failed to start server", slog.Any("error", err))
		return 1
	}

	// Start the optional ACME server. When acme.enabled is false this is a
	// no-op and returns (nil, nil).
	acme, err := startACMEServer(srv, cfg, logger)
	if err != nil {
		logger.Error("Failed to start ACME server", slog.Any("error", err))
		if shutdownErr := srv.Shutdown(); shutdownErr != nil {
			logger.Error("Error during shutdown after ACME failure", slog.Any("error", shutdownErr))
		}
		return 1
	}

	// Publish the admin surface's router now that both srv and the ACME
	// subsystem (or its absence, when acme.enabled is false) are settled.
	if err := finalizeAdminModule(srv, acme, logger); err != nil {
		logger.Error("Failed to finalize admin ServiceModule", slog.Any("error", err))
		if shutdownErr := srv.Shutdown(); shutdownErr != nil {
			logger.Error("Error during shutdown after admin module failure", slog.Any("error", shutdownErr))
		}
		return 1
	}

	// Wait for shutdown signal
	<-shutdownCtx.Done()

	logger.Info("Shutting down server...")

	// Gracefully shutdown the ACME server first so it stops accepting new
	// requests before the primary backends are torn down.
	acmeShutdownCtx, acmeCancel := context.WithTimeout(context.Background(), 15*time.Second)
	if err := acme.Shutdown(acmeShutdownCtx); err != nil {
		logger.Error("Error during ACME shutdown", slog.Any("error", err))
	}
	acmeCancel()

	// Gracefully shutdown
	if err := srv.Shutdown(); err != nil {
		logger.Error("Error during shutdown", slog.Any("error", err))
		return 1
	}

	logger.Info("Server stopped successfully")
	return 0
}

// setupSignalHandler sets up signal handling for graceful shutdown and config reload
func setupSignalHandler(logger *slog.Logger) (context.Context, chan os.Signal) {
	ctx, cancel := context.WithCancel(context.Background()) // #nosec G118 -- cancel is called in the goroutine below

	shutdownCh := make(chan os.Signal, 1)
	reloadCh := make(chan os.Signal, 1)

	// Handle SIGTERM and SIGINT for graceful shutdown
	signal.Notify(shutdownCh, os.Interrupt, syscall.SIGTERM)

	// Handle SIGHUP for config reload
	signal.Notify(reloadCh, syscall.SIGHUP)

	go func() {
		select {
		case sig := <-shutdownCh:
			logger.Info("Received shutdown signal", slog.String("signal", sig.String()))
			cancel()
		case <-ctx.Done():
			return
		}
	}()

	return ctx, reloadCh
}

// resolveReloadConfig loads the configuration for a reload exactly as start-up
// resolves it: config.Load settles defaults, file and environment, then the
// flags the operator set on the command line are written over the result.
// Without the second step a SIGHUP silently dropped every flag -- a daemon
// started as `xkmsd --host 10.0.0.5` re-resolved server.host from the file
// and, on its next planned restart, bound every interface.
func resolveReloadConfig(configPath string, flags *serverFlags, fs *flag.FlagSet) (*config.Config, error) {
	newCfg, err := config.Load(configPath)
	if err != nil {
		return nil, &WrappedError{Sentinel: ErrConfigLoad, Err: err}
	}
	flags.apply(newCfg, fs)
	return newCfg, nil
}

// reloadConfiguration attempts to reload the server configuration. It
// resolves the new configuration through the same layers as start-up (flags
// included) and re-applies the secure-by-default gate so a SIGHUP cannot
// quietly drop the daemon to a non-compliant posture (no encryption-at-rest /
// TLS / authentication / CA). The refusal is unconditional, mirroring startup.
func reloadConfiguration(srv *server.Server, configPath string, flags *serverFlags, fs *flag.FlagSet, logger *slog.Logger) error {
	newCfg, err := resolveReloadConfig(configPath, flags, fs)
	if err != nil {
		return err
	}

	// Secure-by-default gate, mirrored from startup: never swap in a
	// non-compliant configuration.
	if gaps := newCfg.ComplianceGaps(); len(gaps) > 0 {
		return &InsecureReloadError{Gaps: gaps}
	}

	// Attempt to reload the server with new configuration
	if err := srv.Reload(newCfg); err != nil {
		return &WrappedError{Sentinel: ErrConfigApply, Err: err}
	}

	logger.Info("Configuration reloaded",
		slog.Any("backends", newCfg.GetEnabledBackends()),
		slog.String("default_backend", string(newCfg.Default)),
		slog.String("host", newCfg.Server.Host))

	return nil
}

// writePIDFile writes the current process ID to a file
func writePIDFile(path string) error {
	// Create directory if it doesn't exist
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return &WrappedError{Sentinel: ErrPIDDirCreate, Err: err}
	}

	// Write PID to file
	pid := os.Getpid()
	content := []byte(strconv.Itoa(pid) + "\n")

	// #nosec G306 - PID file should be readable by all
	if err := os.WriteFile(path, content, 0644); err != nil {
		return &WrappedError{Sentinel: ErrPIDFileWrite, Err: err}
	}

	return nil
}

// removePIDFile removes the PID file
func removePIDFile(path string, logger *slog.Logger) {
	if err := os.Remove(path); err != nil {
		logger.Warn("Failed to remove PID file", slog.Any("error", err))
	}
}

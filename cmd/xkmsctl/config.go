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
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/internal/platformcaller"
	client "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// ClientFactory is a function that creates a client.Client.
// This allows dependency injection for testing.
type ClientFactory func(cfg *Config) (client.Client, error)

// DefaultTransport is the canonical default transport for xkmsctl. The
// value is "unix" so the CLI talks to the local xkmsd via the Unix
// domain socket out of the box, mirroring qrdbctl / quicbaas /
// platformctl per docs/08-bootstrap-auth-architecture.md §6.
const DefaultTransport = "unix"

// embeddedCallerSubject names xkmsctl when its embedded transport calls the
// in-process key service as the platform.
const embeddedCallerSubject = "xkmsctl"

// Config holds global CLI configuration
type Config struct {
	// ConfigFile is the path to the configuration file
	ConfigFile string

	// Backend is the backend name to use (pkcs8, pkcs11, tpm2, etc.)
	Backend string

	// KeyDir is the directory for key storage (for file-based backends)
	KeyDir string

	// OutputFormat controls output formatting (json, text, table)
	OutputFormat string

	// Verbose enables verbose logging
	Verbose bool

	// Protocol specifies the communication protocol to use
	// Supported values: embedded, rest, grpc, quic, mcp, unix
	Protocol string

	// Server is the URL of the remote xkms server
	// If empty, uses Unix socket by default
	// Supported formats:
	// - unix:///path/to/socket.sock
	// - http://host:port or https://host:port (REST)
	// - grpc://host:port or grpcs://host:port (gRPC)
	// - quic://host:port (QUIC/HTTP3)
	Server string

	// TLSCert is the path to the client certificate file (for mTLS)
	TLSCert string

	// TLSKey is the path to the client key file (for mTLS)
	TLSKey string

	// TLSCACert is the path to the CA certificate file
	TLSCACert string

	// JWTToken is the JWT token for authentication (obtained via FIDO2 login)
	JWTToken string

	// SPKIPin is the hex-encoded SHA-256 SPKI pin for server certificate verification.
	// Used for trust-on-first-use (TOFU) bootstrap when no CA cert is available.
	SPKIPin string

	// SOPin is the security officer PIN for privileged operations.
	SOPin string

	// TPM2 configuration options
	// TPM2Device is the path to the TPM device (e.g., "/dev/tpmrm0")
	TPM2Device string

	// TPM2UseSimulator enables use of the TPM simulator instead of hardware
	TPM2UseSimulator bool

	// TPM2SRKHandle is the persistent handle for the Storage Root Key
	TPM2SRKHandle uint32

	// TPM2EKHandle is the persistent handle for the Endorsement Key
	TPM2EKHandle uint32

	// PKCS11Module is the path to the PKCS#11 shared object for mTLS client auth
	PKCS11Module string

	// PKCS11Slot is the PKCS#11 slot ID (default: 0)
	PKCS11Slot int

	// PKCS11PIN is the PKCS#11 token PIN. A nil PIN means --pkcs11-pin was
	// not supplied.
	PKCS11PIN *secure.Secret

	// AuthMethod specifies the authentication method for admin create (fido2 or mtls)
	AuthMethod string

	// ClientFactory allows injecting a custom client factory for testing.
	// If nil, the default client creation logic is used.
	ClientFactory ClientFactory

	// HIDEnumerator discovers the FIDO2 authenticators the WebAuthn
	// commands drive. If nil, the platform HID enumerator is used.
	HIDEnumerator fido2.HIDDeviceEnumerator
}

// HIDDeviceEnumerator returns the enumerator the FIDO2 commands discover
// authenticators with: HIDEnumerator when set, otherwise the platform HID
// enumerator (fido2.NewDefaultEnumerator).
func (c *Config) HIDDeviceEnumerator() fido2.HIDDeviceEnumerator {
	if c.HIDEnumerator != nil {
		return c.HIDEnumerator
	}
	return fido2.NewDefaultEnumerator()
}

// NewConfig creates a new Config with default values. The transport
// defaults to DefaultTransport ("unix") so the CLI talks to the local
// xkmsd Unix socket out of the box.
func NewConfig() *Config {
	return &Config{
		Backend:      "software",
		KeyDir:       "xkms-data/keys",
		OutputFormat: "text",
		Verbose:      false,
		Protocol:     DefaultTransport,
		Server:       "",
	}
}

// IsLocal returns true if the protocol is set to embedded mode.
// Embedded mode means operations are performed directly in-process
// without network communication.
func (c *Config) IsLocal() bool {
	return c.Protocol == "embedded"
}

// IsRemote returns true if the configuration specifies an explicit server URL.
// An empty Server means use the default Unix socket (considered local).
func (c *Config) IsRemote() bool {
	return c.Server != ""
}

// createXKMSService creates a xkms.Backend for embedded mode.
// This initializes the global xkms service with the configured backend.
func (c *Config) createXKMSService() (client.XKMSServicer, error) {
	// The CLI in local mode is its own host. Its key-use trail is go-qrdb's
	// hash-chained file in the keystore's own trail directory (keystores that
	// share a parent never share a trail), so a command's key-use decisions
	// outlive the command.
	trail, err := openKeyUseAudit(keyUseAuditDir(c.KeyDir))
	if err != nil {
		return nil, err
	}
	// Build the in-process service entirely through the SDK. The SDK factory
	// assembles file storage + software backend + keystore and initializes the
	// service singleton — no pkg/* imports required of the CLI.
	svc, err := client.NewEmbeddedService(client.EmbeddedServiceConfig{
		KeyDir:      c.KeyDir,
		BackendName: c.Backend,
		KeyUseAudit: trail,
	})
	if err != nil {
		closeKeyUseAudit()
		return nil, err
	}
	return svc, nil
}

// keyUseAuditFile is the local CLI's key-use trail in its trail directory.
const keyUseAuditFile = "key-use-audit.log"

// keyUseAuditDir is the directory of the key-use trail and its lock for the
// keystore in keyDir: the keystore's own, named after it, so keystores that
// share a parent never share a trail. It is beside the keystore, not in it:
// the key directory is a storage engine that refuses to open a directory
// holding anything it did not write, and the trail opens before it does.
func keyUseAuditDir(keyDir string) string {
	return canonicalKeyDir(keyDir) + ".key-use-audit"
}

// canonicalKeyDir is the absolute path of keyDir with its symbolic links
// resolved, so every spelling of one keystore (".", a relative path, an
// absolute path, a link to it) selects the same trail. A keystore not
// created yet resolves through its parent.
func canonicalKeyDir(keyDir string) string {
	abs, err := filepath.Abs(keyDir)
	if err != nil {
		return filepath.Clean(keyDir)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	if parent, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(parent, filepath.Base(abs))
	}
	return abs
}

// localKeyUseAudit is the open key-use trail of the process's embedded
// service. The embedded service is a process singleton, so there is one trail.
var localKeyUseAudit struct {
	sync.Mutex
	trail qrdbsdk.NodeAuditLogger
	// lock is the cross-process lock held while trail is open.
	lock *os.File
}

// openKeyUseAudit opens (or creates) the key-use trail in dir, closing the
// trail of an embedded service built earlier in the process: the new service
// replaces that singleton, and one writer per trail keeps its chain intact.
func openKeyUseAudit(dir string) (qrdbsdk.NodeAuditLogger, error) {
	localKeyUseAudit.Lock()
	defer localKeyUseAudit.Unlock()
	releaseKeyUseAudit()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// The chain logger continues from the head it read when it opened, so
	// one writer at a time: another xkmsctl process on the same data
	// directory waits here until that command ends.
	lock, err := lockKeyUseAudit(dir)
	if err != nil {
		return nil, err
	}
	trail, err := qrdbsdk.NewAuditFileLogger(filepath.Join(dir, keyUseAuditFile))
	if err != nil {
		_ = unlockTrail(lock)
		_ = lock.Close()
		return nil, err
	}
	localKeyUseAudit.trail = trail
	localKeyUseAudit.lock = lock
	return trail, nil
}

// closeKeyUseAudit closes the process's key-use trail, if one is open.
func closeKeyUseAudit() {
	localKeyUseAudit.Lock()
	defer localKeyUseAudit.Unlock()
	releaseKeyUseAudit()
}

// releaseKeyUseAudit closes the open trail and then releases its
// cross-process lock. The caller holds localKeyUseAudit.
func releaseKeyUseAudit() {
	if localKeyUseAudit.trail != nil {
		_ = localKeyUseAudit.trail.Close()
		localKeyUseAudit.trail = nil
	}
	if localKeyUseAudit.lock != nil {
		_ = unlockTrail(localKeyUseAudit.lock)
		_ = localKeyUseAudit.lock.Close()
		localKeyUseAudit.lock = nil
	}
}

// keyUseAuditLockFile is the lock file beside the trail. Its name does not
// share the trail's prefix, so it is never taken for a rotated trail file.
const keyUseAuditLockFile = ".key-use-audit.lock"

// keyUseAuditLockWait bounds how long a command waits for another command
// to release the trail.
const keyUseAuditLockWait = 30 * time.Second

// lockKeyUseAudit takes the exclusive cross-process lock on the trail in
// dir, polling until keyUseAuditLockWait has passed.
func lockKeyUseAudit(dir string) (*os.File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	f, err := root.OpenFile(keyUseAuditLockFile, os.O_RDWR|os.O_CREATE, 0o600)
	_ = root.Close()
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(keyUseAuditLockWait)
	for {
		locked, err := tryLockTrail(f)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		if locked {
			return f, nil
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("key-use audit trail in %s is held by another command", dir)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// CreateClient creates a client for communicating with xkmsd.
// If Protocol is "embedded", it creates a direct in-process client.
// Otherwise the configured transport is selected (defaults to
// DefaultTransport in NewConfig). If ClientFactory is set, it uses that
// factory instead.
func (c *Config) CreateClient() (client.Client, error) {
	// Use injected client factory if available (for testing)
	if c.ClientFactory != nil {
		return c.ClientFactory(c)
	}

	// Handle embedded protocol
	if c.Protocol == "embedded" {
		svc, err := c.createXKMSService()
		if err != nil {
			return nil, err
		}
		// The embedded CLI owns the in-process service and acts for the
		// platform: its calls run as an explicit system-tenant identity.
		return platformcaller.NewEmbedded(svc, embeddedCallerSubject)
	}

	// Map protocol string to SDK Protocol type. An explicit scheme in --server
	// (e.g. grpcs://, https://, quic://, unix://) selects the protocol and takes
	// precedence over the (possibly defaulted) --transport flag; bare host:port or
	// socket-path servers use the configured protocol. Without this, the default
	// transport ("unix") would route every scheme'd URL through the Unix socket
	// transport, producing "unix://grpcs://…" dial targets.
	if c.Protocol != "" && !hasScheme(c.Server) {
		return c.createClientFromProtocol()
	}

	if c.Server == "" {
		// Default to xkmsd's Unix socket: gRPC over the qrdb node's TLS
		// listener, which admits the caller by its client certificate or
		// session JWT.
		cfg, err := c.backendConfig()
		if err != nil {
			return nil, err
		}
		cfg.Protocol = client.ProtocolUnixGRPC
		cfg.Address = client.DefaultUnixSocketPath
		cfg.TLSEnabled = true
		return client.New(cfg)
	}

	// xkmsd's socket is the qrdb node's TLS listener, so a unix:// server
	// always takes the TLS-bearing path, with or without credential flags.
	if hasPrefix(c.Server, "unix://") {
		return c.createClientWithTLS()
	}

	// Parse the server URL to determine protocol
	cl, err := client.NewFromURL(c.Server)
	if err != nil {
		return nil, &WrappedError{Sentinel: ErrCreateClientFromURLFailed, Err: err}
	}

	// If we need to set TLS options, we need to create a new client with full config
	if c.TLSCert != "" || c.TLSKey != "" || c.TLSCACert != "" || c.JWTToken != "" || c.PKCS11Module != "" {
		// We need to recreate with full config - parse the URL ourselves
		return c.createClientWithTLS()
	}

	return cl, nil
}

// createClientFromProtocol creates a client based on the Protocol field
// backendConfig builds the client configuration every network transport
// shares: the mTLS certificate files, the session JWT, and, when
// --pkcs11-module is set, a PKCS#11-backed client certificate. The caller
// sets the protocol and address.
func (c *Config) backendConfig() (*client.BackendConfig, error) {
	cfg := &client.BackendConfig{
		TLSCertFile: c.TLSCert,
		TLSKeyFile:  c.TLSKey,
		TLSCAFile:   c.TLSCACert,
		SPKIPin:     c.SPKIPin,
		JWTToken:    c.JWTToken,
	}

	// Wire PKCS#11-backed mTLS if --pkcs11-module is set. The returned
	// cleanup is intentionally not called: the PKCS#11 session/module
	// backing tlsCfg lives for the lifetime of the client and is cleaned up
	// when the process exits.
	if c.PKCS11Module != "" {
		tlsCfg, _, err := client.NewPKCS11TLSConfig(&client.PKCS11TLSConfig{
			ModulePath: c.PKCS11Module,
			SlotID:     c.PKCS11Slot,
			PIN:        c.PKCS11PIN,
		})
		if err != nil {
			return nil, &WrappedError{Sentinel: ErrCreatePKCS11TLSConfigFailed, Err: err}
		}
		cfg.TLSConfig = tlsCfg
		cfg.TLSEnabled = true
	}
	return cfg, nil
}

func (c *Config) createClientFromProtocol() (client.Client, error) {
	cfg, err := c.backendConfig()
	if err != nil {
		return nil, err
	}

	switch c.Protocol {
	case "unix":
		cfg.Protocol = client.ProtocolUnix
		cfg.TLSEnabled = true // xkmsd's socket is the qrdb node's TLS listener
		// Strip the unix:// scheme — the unix transport prepends it when dialing,
		// so passing it through here yields "unix://unix:///path" (gRPC rejects it
		// with "invalid (non-empty) authority: unix:"). Matches the NewFromURL path.
		cfg.Address = trimPrefix(c.Server, "unix://")
		if cfg.Address == "" {
			cfg.Address = client.DefaultUnixSocketPath
		}
	case "rest":
		cfg.Protocol = client.ProtocolREST
		cfg.Address = c.Server
		if cfg.Address == "" {
			cfg.Address = "http://localhost:8443"
		}
	case "grpc":
		cfg.Protocol = client.ProtocolGRPC
		cfg.Address = c.Server
		if cfg.Address == "" {
			cfg.Address = "localhost:9443"
		}
	case "quic":
		cfg.Protocol = client.ProtocolQUIC
		cfg.Address = c.Server
		if cfg.Address == "" {
			cfg.Address = "localhost:8444"
		}
		cfg.TLSEnabled = true // QUIC always uses TLS
	case "mcp":
		cfg.Protocol = client.ProtocolMCP
		cfg.Address = c.Server
		if cfg.Address == "" {
			cfg.Address = "localhost:9444"
		}
	default:
		return nil, &WrappedDetailError{Sentinel: ErrUnsupportedProtocol, Detail: c.Protocol}
	}

	return client.New(cfg)
}

// createClientWithTLS creates a client with TLS options
func (c *Config) createClientWithTLS() (client.Client, error) {
	cfg, err := c.backendConfig()
	if err != nil {
		return nil, err
	}

	// Parse the server URL
	serverURL := c.Server

	switch {
	case hasPrefix(serverURL, "unix://"):
		cfg.Protocol = client.ProtocolUnix
		cfg.Address = trimPrefix(serverURL, "unix://")
		cfg.TLSEnabled = true // xkmsd's socket is the qrdb node's TLS listener

	case hasPrefix(serverURL, "http://"):
		cfg.Protocol = client.ProtocolREST
		cfg.Address = serverURL
		cfg.TLSEnabled = false

	case hasPrefix(serverURL, "https://"):
		cfg.Protocol = client.ProtocolREST
		cfg.Address = serverURL
		cfg.TLSEnabled = true

	case hasPrefix(serverURL, "grpc://"):
		cfg.Protocol = client.ProtocolGRPC
		cfg.Address = trimPrefix(serverURL, "grpc://")
		cfg.TLSEnabled = false

	case hasPrefix(serverURL, "grpcs://"):
		cfg.Protocol = client.ProtocolGRPC
		cfg.Address = trimPrefix(serverURL, "grpcs://")
		cfg.TLSEnabled = true

	case hasPrefix(serverURL, "quic://"):
		cfg.Protocol = client.ProtocolQUIC
		cfg.Address = trimPrefix(serverURL, "quic://")
		cfg.TLSEnabled = true // QUIC always uses TLS

	case hasPrefix(serverURL, "mcp://"):
		cfg.Protocol = client.ProtocolMCP
		cfg.Address = trimPrefix(serverURL, "mcp://")
		cfg.TLSEnabled = false

	case hasPrefix(serverURL, "mcps://"):
		cfg.Protocol = client.ProtocolMCP
		cfg.Address = trimPrefix(serverURL, "mcps://")
		cfg.TLSEnabled = true

	default:
		// Assume REST with http://
		cfg.Protocol = client.ProtocolREST
		cfg.Address = "http://" + serverURL
	}

	return client.New(cfg)
}

// Helper functions for string manipulation
func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

// hasScheme reports whether s carries a URL scheme (contains "://").
func hasScheme(s string) bool {
	for i := 0; i+3 <= len(s); i++ {
		if s[i:i+3] == "://" {
			return true
		}
	}
	return false
}

func trimPrefix(s, prefix string) string {
	if hasPrefix(s, prefix) {
		return s[len(prefix):]
	}
	return s
}

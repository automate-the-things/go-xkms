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

package xkms

import (
	"fmt"
	"io"
	"log/slog"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/auth"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// AutoConfig configures automatic backend initialization.
type AutoConfig struct {
	// Datastore is the shared storage.Backend every backend's key storage
	// (and the certificate store) is created from, as a key-prefixed view
	// (storage.NewPrefixBackend) -- exactly the pattern pkg/server's
	// Server.createStorage uses for an xkmsd-hosted deployment. Callers
	// without a *server.Server open the datastore with pkg/datastore.Open
	// and pass pkg/compose.FactoryBackend over its DAO factory (or, for
	// xkey/embedders that already host their own storage.Backend -- e.g. a
	// barrier-backed store -- pass that directly). A nil Datastore uses
	// in-memory storage for every backend (tests, ephemeral sessions); this
	// package never resolves a directory or opens a file store itself.
	Datastore storage.Backend

	// DefaultBackend overrides the default backend selection.
	// When empty, defaults to "software". Naming a known backend this
	// binary was built without fails AutoInitialize with a
	// *FeatureNotCompiledError. A named backend that is compiled in but
	// fails to start (its factory or keystore fails, as hardware does when
	// the device is absent) fails AutoInitialize closed with an error
	// matching ErrDefaultBackendNotFound that wraps the backend's error; it
	// never falls back to software or another backend. Only an empty
	// DefaultBackend is resolved by ResolveDefaultBackend.
	DefaultBackend string

	// BackendConfigs provides per-backend configuration overrides. Keys are
	// BackendType constants; a key naming a backend this binary was built
	// without fails AutoInitialize with a *FeatureNotCompiledError.
	//
	// Common configuration keys supported by most backends:
	//   - "key_storage" (storage.Backend): pre-built key storage, overriding
	//     the Datastore-derived default for that one backend.
	//   - "cert_storage" (storage.Backend): passed to that one backend in
	//     place of the Datastore-derived default. The cloud backends require
	//     one but write no certificate to it: keystores save certificates in
	//     the Datastore's "certs/" view, or in memory without a Datastore.
	//
	// Backend-specific keys are documented on each registration file's
	// factory function.
	BackendConfigs map[BackendType]map[string]interface{}

	// KeyUseAudit is the go-qrdb audit sink every key-use decision is
	// written to. When nil, none is installed and every key use fails closed
	// with ErrKeyUseAuditNotConfigured; a key use never runs unaudited.
	KeyUseAudit qrdbsdk.NodeAuditLogger

	// Authorizer is the qrdb-backed authorizer the service decides with,
	// the same one the transports use. Nil leaves RBAC off, as
	// SetAuthorizer(nil) does.
	Authorizer *auth.Authorizer
}

// AutoInitialize discovers compiled-in backends via the registry and
// initializes the XKMSService using registered factory functions.
//
// If config is nil, sensible defaults are used: in-memory storage for all
// backends with "software" as the default backend.
//
// Backends that fail to initialize at run time (e.g., no TPM hardware
// available) are skipped with a warning log. Configuration is never skipped:
// a BackendConfigs entry or DefaultBackend naming a backend this binary was
// built without returns a *FeatureNotCompiledError, and a backend whose key
// storage cannot be derived from Datastore returns a *BackendStorageError.
// A configured DefaultBackend that fails to start is not skipped either: it
// returns an error matching ErrDefaultBackendNotFound that wraps the
// backend's own error, so startup never falls back to another store. A
// skipped backend whose factory succeeded is closed at once.
//
// Returns ErrNoBackendsAvailable if no backends could be initialized.
// Returns an error from Initialize if the service is already initialized.
func AutoInitialize(config *AutoConfig) (err error) {
	if config == nil {
		config = &AutoConfig{}
	}

	// A configuration that names a backend this binary was built without
	// fails closed: skipping it would run without a feature the caller
	// asked for.
	for bt := range config.BackendConfigs {
		if _, err := RequireBackend(bt); err != nil {
			return err
		}
	}
	if config.DefaultBackend != "" {
		bt := BackendType(config.DefaultBackend)
		if _, err := RequireBackend(bt); err != nil {
			return err
		}
	}

	supported := SupportedBackends()
	if len(supported) == 0 {
		return ErrNoBackendsAvailable
	}

	// Create shared certificate storage
	certStorage, err := createCertStorage(config.Datastore)
	if err != nil {
		return err
	}

	// Iterate supported backends, create KeyProviders via factories.
	// Full-service backends go into backends map; partial key providers
	// go into keyProviders map.
	backends := make(map[string]Backend, len(supported))
	keyProviders := make(map[string]Backend)

	// Providers opened by this attempt reach the service only when it
	// succeeds; on any error return they are closed here, or nothing would
	// release the devices and sessions they hold.
	var opened []io.Closer
	defer func() {
		if err == nil {
			return
		}
		for _, c := range opened {
			if closeErr := c.Close(); closeErr != nil {
				slog.Warn("failed to close backend after AutoInitialize failure",
					"error", closeErr)
			}
		}
	}()

	for _, bt := range supported {
		factory, reqErr := RequireBackend(bt)
		if reqErr != nil {
			return reqErr
		}

		backendConfig, cfgErr := resolveBackendConfig(config, bt)
		if cfgErr != nil {
			return &BackendStorageError{Backend: string(bt), Err: cfgErr}
		}

		// A configured default that cannot start (its factory or keystore
		// fails, as a hardware backend does when the device is absent)
		// stops initialization: falling back would put every key created
		// without an explicit backend in another store, such as software.
		isDefault := config.DefaultBackend != "" && string(bt) == config.DefaultBackend

		kp, factoryErr := factory(backendConfig)
		if factoryErr != nil {
			if isDefault {
				return fmt.Errorf("%w: %s: %w", ErrDefaultBackendNotFound, bt, factoryErr)
			}
			slog.Warn("failed to initialize backend, skipping",
				"backend", string(bt),
				"error", factoryErr)
			continue
		}

		ks, newErr := newAutoKeystore(&BackendConfig{
			Backend:     kp,
			CertStorage: certStorage,
		})
		if newErr != nil {
			// The provider never reaches a keystore, so nothing else would
			// release the device or session it holds.
			if kp != nil {
				if closeErr := kp.Close(); closeErr != nil {
					slog.Warn("failed to close backend whose keystore failed",
						"backend", string(bt),
						"error", closeErr)
				}
			}
			if isDefault {
				return fmt.Errorf("%w: %s: %w", ErrDefaultBackendNotFound, bt, newErr)
			}
			slog.Warn("failed to create keystore for backend, skipping",
				"backend", string(bt),
				"error", newErr)
			continue
		}
		opened = append(opened, kp)

		if IsKeyProviderType(bt) {
			keyProviders[string(bt)] = ks
		} else {
			backends[string(bt)] = ks
		}
	}

	if len(backends) == 0 {
		return ErrNoBackendsAvailable
	}

	// A configured default must be one of the loaded backends (a key-provider
	// type such as pkcs8 cannot serve as one); ResolveDefaultBackend falls
	// back only when no default is configured.
	if config.DefaultBackend != "" {
		if _, ok := backends[config.DefaultBackend]; !ok {
			return fmt.Errorf("%w: %s", ErrDefaultBackendNotFound, config.DefaultBackend)
		}
	}

	// Resolve default backend name
	defaultBackend := ResolveDefaultBackend(config.DefaultBackend, backends)

	return Initialize(&ServiceConfig{
		Backends:       backends,
		KeyProviders:   keyProviders,
		DefaultBackend: defaultBackend,
		// The host's sink is installed as given, in the one-time
		// construction: a repeated call cannot redirect it. None is never
		// replaced with a private sink the host cannot read: with none,
		// every key use fails closed with ErrKeyUseAuditNotConfigured.
		KeyUseAudit: config.KeyUseAudit,
		Authorizer:  config.Authorizer,
	})
}

// createCertStorage creates the certificate storage backend: a key-prefixed
// "certs/" view over ds (see storage.NewPrefixBackend) when a Datastore is
// supplied, otherwise in-memory.
func createCertStorage(ds storage.Backend) (storage.Backend, error) {
	if ds == nil {
		return storage.New(), nil
	}
	return storage.NewPrefixBackend(ds, "certs/")
}

// newAutoKeystore builds the keystore AutoInitialize wraps around each
// provider; tests replace it to make one backend's keystore fail.
var newAutoKeystore = New

// resolveBackendConfig returns the configuration map for a given backend
// type: a key-prefixed "key_storage" view over config.Datastore (its own
// subdirectory per backend, matching the former key_dir convention -- key
// providers such as pkcs8/symmetric share the "software/" prefix), a
// "cert_storage" view prefixed "<type>-certs/" over the same Datastore, plus
// any user-provided overrides.
func resolveBackendConfig(config *AutoConfig, bt BackendType) (map[string]interface{}, error) {
	backendConfig := make(map[string]interface{})

	// Apply user overrides if provided
	if config.BackendConfigs != nil {
		if bc, ok := config.BackendConfigs[bt]; ok {
			for k, v := range bc {
				backendConfig[k] = v
			}
		}
	}

	// Set key_storage default from Datastore if not already specified.
	// Each full-service backend gets its own key-prefixed subdirectory (e.g.
	// "software/", "tpm2/"). Key providers (pkcs8, symmetric) share the
	// software prefix.
	if config.Datastore != nil {
		if _, ok := backendConfig["key_storage"]; !ok {
			dir := string(bt)
			if IsKeyProviderType(bt) {
				dir = "software"
			}
			ns, err := storage.NewPrefixBackend(config.Datastore, dir+"/")
			if err != nil {
				return nil, err
			}
			backendConfig["key_storage"] = ns
		}
		if _, ok := backendConfig["cert_storage"]; !ok {
			cs, err := storage.NewPrefixBackend(config.Datastore, string(bt)+"-certs/")
			if err != nil {
				return nil, err
			}
			backendConfig["cert_storage"] = cs
		}
	}

	return backendConfig, nil
}

// ResolveDefaultBackend is the rule for choosing a default backend, applied in
// order: the requested backend when it is loaded, then the software backend
// when it is, then the alphabetically first name. Every step is a function of the
// backend names alone, so the same set of backends resolves to the same default
// on every run — the default decides where keys generated without an explicit
// backend are stored, and a choice that moves between restarts moves them with
// it. An empty map has no default to name, so the result is the empty string;
// callers reject that case before reaching here with their own typed error.
//
// Callers that must reject an unloaded default rather than replace it, such as
// Initialize, check the requested name themselves and only consult this rule
// when none was configured.
func ResolveDefaultBackend(requested string, backends map[string]Backend) string {
	if len(backends) == 0 {
		return ""
	}

	if _, ok := backends[requested]; ok {
		return requested
	}

	// The software backend is preferred over any other fallback, and for a
	// requested name that is not loaded as much as for no request at all: a
	// typo or a backend left out of the build should not silently promote a
	// cloud KMS to hold every key generated without an explicit backend.
	if _, ok := backends[string(BackendSoftware)]; ok {
		return string(BackendSoftware)
	}

	// Fall back to the first available backend (sorted for determinism)
	names := make([]BackendType, 0, len(backends))
	for name := range backends {
		names = append(names, BackendType(name))
	}
	sortBackends(names)

	return string(names[0])
}

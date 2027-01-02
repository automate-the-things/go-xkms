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
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/pkcs11/localseal"
	"github.com/jeremyhahn/go-xkms/pkg/pkcs11/module"
	filestorage "github.com/jeremyhahn/go-xkms/pkg/storage/file"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// Offline (local) mode for the PKCS#11 module.
//
// By default the module dials a remote xkmsd for its cryptographic operations.
// In offline mode the .so instead embeds an in-process xkms service (a
// file-backed software backend wrapped in the SDK's embedded transport) and
// injects it as the module's transport client, so the token works with no
// network connectivity — the SoftHSM-like local mode.
//
// This is the composition root for that mode: it is the one place allowed to
// build the embedded service and set the global module (per the ownership
// model, composition roots do the wiring). The module itself stays
// transport-agnostic; it merely receives an injected client.
//
// At-rest protection of the local key material is NOT yet keyed here: the SDK's
// embedded service uses a plain file backend (strategy `none`, cleartext),
// matching SoftHSM's unencrypted default. Keying it under go-qrdb's barrier is
// the C9/L3 work — the module must consume qrdb's barrier, never build its own
// sealer (see docs/pkcs11-provider-module/architecture.md, Trust boundaries).

const (
	// envMode selects the module's transport mode.
	envMode = "XKMS_PKCS11_MODE"

	// envLocalKeyDir overrides where offline mode stores its cryptographic key
	// material. Defaults to <StoragePath>/keys, or a standard dir when no
	// storage path is configured.
	envLocalKeyDir = "XKMS_PKCS11_LOCAL_KEYDIR"

	// modeLocal and its aliases request offline mode; anything else (including
	// the empty default) is remote mode.
	modeLocal   = "local"
	modeOffline = "offline"

	// envSealStrategy selects how offline key material is protected at rest.
	// "passphrase" (default, matches qrdb) keys it under the user PIN via
	// go-qrdb's barrier; "none" stores it in cleartext (dev/test, SoftHSM's
	// unencrypted default).
	envSealStrategy    = "XKMS_PKCS11_SEAL_STRATEGY"
	sealStrategyNone   = "none"
	sealStrategyPass   = "passphrase"
	offlineRootKeyPath = "pkcs11/token/root-key"
)

// offlineSealStrategy resolves the at-rest strategy for offline mode, defaulting
// to passphrase (secure, matches go-qrdb).
func offlineSealStrategy() string {
	if strings.ToLower(strings.TrimSpace(os.Getenv(envSealStrategy))) == sealStrategyNone {
		return sealStrategyNone
	}
	return sealStrategyPass
}

// offlineModeRequested reports whether the environment selects offline mode.
func offlineModeRequested() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envMode))) {
	case modeLocal, modeOffline:
		return true
	default:
		return false
	}
}

// localKeyDir resolves where the embedded service keeps key material.
func localKeyDir(cfg *module.Config) string {
	if dir := strings.TrimSpace(os.Getenv(envLocalKeyDir)); dir != "" {
		return dir
	}
	if cfg != nil && cfg.StoragePath != "" {
		return filepath.Join(cfg.StoragePath, "keys")
	}
	// A standard per-user location, mirroring how SoftHSM keeps a token dir.
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".xkms", "pkcs11", "keys")
	}
	return filepath.Join(os.TempDir(), "xkms-pkcs11-keys")
}

// offlineMu serializes the offline initialization path: deciding whether the
// library must (re)build its offline module, building it, installing it as the
// global module and initializing it happen as one step, so two racing
// C_Initialize calls cannot each build a module and leak the loser's embedded
// service.
//
// ownedOffline is the module this library built for offline mode, or nil. It is
// how C_Initialize tells its own module apart from one a Go caller installed
// (xkey injects its own client and must never have it replaced).
var (
	offlineMu    sync.Mutex
	ownedOffline *module.Module
)

// keyUseAuditRingCapacity is the event capacity of the in-process go-qrdb
// ring buffer the offline module keeps its key-use trail in.
const keyUseAuditRingCapacity = 1024

// initializeOffline is C_Initialize for offline mode.
//
// PKCS#11 v3.2 §5.4 lets an application call C_Initialize again after
// C_Finalize, and p11-kit's server always does (it probes the module with
// initialize and finalize, then initializes it again for the RPC client).
// Finalize closes the embedded client and the object store and drops them, so
// a finalized offline module cannot come back up: Initialize would build the
// default remote client instead and fail to dial. The library therefore
// rebuilds its own offline module when the one it built has been finalized.
//
// A global module the library did not build is initialized as it is, whatever
// its state, exactly as before. A module that cannot be built is reported as
// CKR_DEVICE_ERROR. A CK_RV cannot carry the cause, so it is logged here, as
// Module.Initialize logs the cause of its own refusal. The log handler belongs to
// the application and may call C_Initialize again, so either cause is logged
// after offlineMu is released.
func initializeOffline() module.CK_RV {
	rv, logRefusal := initializeOfflineUnlogged()
	logRefusal()
	return rv
}

// initializeOfflineUnlogged is initializeOffline without the log. It holds
// offlineMu and returns the function that logs the refusal, if there is one.
func initializeOfflineUnlogged() (rv module.CK_RV, logRefusal func()) {
	offlineMu.Lock()
	defer offlineMu.Unlock()

	if needsOfflineModule() {
		m, err := buildOfflineModule()
		if err != nil {
			return module.CKR_DEVICE_ERROR, func() {
				slog.Error("pkcs11: cannot initialize the module", "operation", "build the offline module", "error", err)
			}
		}
		module.SetGlobalModule(m)
		ownedOffline = m
	}
	return module.GetGlobalModule().InitializeUnlogged(nil)
}

// needsOfflineModule reports whether initializeOffline must build a module:
// when no global module is installed, or when the installed one is the
// library's own offline module and has been finalized. offlineMu must be held.
func needsOfflineModule() bool {
	if !module.HasGlobalModule() {
		return true
	}
	current := module.GetGlobalModule()
	return current == ownedOffline && !current.IsInitialized()
}

// buildOfflineModule constructs the embedded in-process xkms service and a
// module wired to it, so the cgo C_Initialize path uses the offline client with
// no network. Installing the module is initializeOffline's job.
func buildOfflineModule() (*module.Module, error) {
	cfg := module.LoadFromEnv()

	// Offline mode persists token and object metadata locally. A memory default
	// would lose the token across process restarts, defeating the point of an
	// offline token, so promote the default to file storage rooted at the key
	// directory when the operator did not choose otherwise.
	keyDir := localKeyDir(cfg)
	if cfg.StorageType == "" || cfg.StorageType == module.StorageTypeMemory {
		cfg.StorageType = module.StorageTypeFile
		if cfg.StoragePath == "" {
			cfg.StoragePath = filepath.Join(filepath.Dir(keyDir), "state")
		}
	}

	// At-rest protection of the offline key material. Under the default
	// passphrase strategy, a go-qrdb barrier keyed by the user PIN encrypts the
	// software backend's key store; the module unseals it at C_Login(CKU_USER)
	// and reseals at logout/finalize through the injected SealController. Under
	// the `none` strategy the key store is plain (cleartext), matching SoftHSM's
	// unencrypted default.
	moduleOpts := []module.ModuleOption{module.WithConfig(cfg)}
	// The offline module is its own host: it keeps the key-use audit trail
	// in process, as no audit store is reachable offline.
	embeddedCfg := xkmssdk.EmbeddedServiceConfig{KeyDir: keyDir, KeyUseAudit: qrdbsdk.NewAuditRingBuffer(keyUseAuditRingCapacity)}

	if offlineSealStrategy() == sealStrategyPass {
		base, err := filestorage.New(keyDir)
		if err != nil {
			return nil, err
		}
		controller, sealedStore, err := localseal.New(base, offlineRootKeyPath, nil)
		if err != nil {
			return nil, err
		}
		embeddedCfg.KeyStorage = sealedStore
		moduleOpts = append(moduleOpts, module.WithSealController(controller))
	}

	client, err := xkmssdk.NewEmbeddedClient(embeddedCfg)
	if err != nil {
		return nil, err
	}
	moduleOpts = append(moduleOpts, module.WithClient(client))

	return module.New(moduleOpts...)
}

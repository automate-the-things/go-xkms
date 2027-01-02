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

// Package xkms provides the software backend registration and factory.
//
// The software backend uses in-memory or file-based key storage with pure
// software cryptographic operations. This backend is always available and
// serves as the default fallback.
package xkms

import (
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	RegisterBackend(BackendSoftware)
	RegisterBackendFactory(BackendSoftware, newSoftwareKeyProvider)
}

// newSoftwareKeyProvider creates a software backend KeyProvider from configuration.
//
// Supported configuration keys:
//   - "path" (string): read by xkmsd, which passes the datastore view it
//     names as "key_storage". The factory only checks its type.
//   - "key_storage" (storage.Backend): pre-built key storage -- the caller's
//     datastore handle (see AutoConfig.Datastore), already a key-prefixed
//     view for this backend. Absent, in-memory storage is used.
//
// A value of another type fails with ErrInvalidBackendConfigValue.
func newSoftwareKeyProvider(config map[string]interface{}) (types.KeyProvider, error) {
	cfg, err := softwareFactoryConfig(config)
	if err != nil {
		return nil, err
	}
	return software.NewBackend(cfg)
}

// softwareFactoryConfig builds the software backend's configuration from the
// settings map newSoftwareKeyProvider receives.
func softwareFactoryConfig(config map[string]interface{}) (*software.Config, error) {
	r := readSettings(config, BackendSoftware)
	r.text("path")
	cfg := &software.Config{KeyStorage: r.storageOrMemory("key_storage")}
	if r.err != nil {
		return nil, r.err
	}
	return cfg, nil
}

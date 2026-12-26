//go:build awskms || gcpkms || azurekv || vault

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

package xkms

import (
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// cloudStorage returns the storage a cloud factory's settings map holds under
// key, or a new in-memory one when the entry is absent. An entry that is nil or
// not a storage.Backend is refused: replacing it with memory would lose the key
// records at the next start.
func cloudStorage(config map[string]interface{}, name BackendType, key string) (storage.Backend, error) {
	v, present := config[key]
	if !present {
		return storage.New(), nil
	}
	backend, ok := v.(storage.Backend)
	if !ok {
		return nil, &errs.Detail{
			Err:    ErrInvalidBackendConfigValue,
			Detail: fmt.Sprintf("%s: %s must be a storage.Backend, got %T", name, key, v),
		}
	}
	return backend, nil
}

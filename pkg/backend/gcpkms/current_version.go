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

//go:build gcpkms

package gcpkms

import (
	"context"

	"github.com/jeremyhahn/go-xkms/internal/boundkey"
)

// cachedVersionName returns the version this backend remembers for keyID. It
// answers nothing for a caller that asked for the current version
// (boundkey.WithCurrent): a rotation made through another backend instance is
// known to Cloud KMS only.
func (b *Backend) cachedVersionName(ctx context.Context, keyID string) (string, bool) {
	if boundkey.Current(ctx) {
		return "", false
	}
	cached, ok := b.versionCache.Load(keyID)
	if !ok {
		return "", false
	}
	return cached.(string), true
}

// cacheVersionName remembers versionName for keyID. The answer to a caller
// that asked for the current version is not kept, so that it cannot replace
// the version a RotateKey running at the same time has stored.
func (b *Backend) cacheVersionName(ctx context.Context, keyID, versionName string) {
	if boundkey.Current(ctx) {
		return
	}
	b.versionCache.Store(keyID, versionName)
}

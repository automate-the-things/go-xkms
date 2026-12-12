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

// Package backenderr holds backend error classifications that packages of
// this module share without making them part of the public backend API.
package backenderr

import "errors"

// ErrKeyDestroyed is returned when deleting a key whose resource a cloud
// KMS retains but whose every version is already destroyed or scheduled
// for destruction: the key material is gone, the name still lists.
var ErrKeyDestroyed = errors.New("backend: key already destroyed")

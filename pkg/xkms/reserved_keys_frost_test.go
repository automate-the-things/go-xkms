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

//go:build frost

package xkms

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/frost"
)

// TestFrostWrapKeyCN pins the name the service refuses to the one the FROST
// provider gives its wrapping key.
func TestFrostWrapKeyCN(t *testing.T) {
	assert.Equal(t, frost.SecretSealKeyCN, frostWrapKeyCN)
}

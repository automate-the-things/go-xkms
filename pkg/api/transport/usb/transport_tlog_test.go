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

package usb

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
)

// TestTransparencyLog_NotSupported proves no transparency log verb is served
// over USB (go-xkms#1601).
func TestTransparencyLog_NotSupported(t *testing.T) {
	for name, call := range tlogtest.Calls(context.Background(), &Transport{}, "") {
		assert.ErrorIs(t, call(), ErrNotSupported, name)
	}
}

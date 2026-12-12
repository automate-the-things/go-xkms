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
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/android"
)

// TestReexport_ErrAndroidNonceMismatch pins that the SDK nonce-mismatch
// sentinel is the pkg/attestation/android one, so xkey matches it with
// errors.Is through sdk/go.
func TestReexport_ErrAndroidNonceMismatch(t *testing.T) {
	require.Same(t, android.ErrNonceMismatch, ErrAndroidNonceMismatch)
	require.True(t, errors.Is(ErrAndroidNonceMismatch, android.ErrNonceMismatch))
	wrapped := fmt.Errorf("verify android attestation: %w", android.ErrNonceMismatch)
	require.True(t, errors.Is(wrapped, ErrAndroidNonceMismatch))
}

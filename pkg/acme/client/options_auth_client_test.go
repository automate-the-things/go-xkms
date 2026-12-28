//go:build codec_json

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

package client

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/acme/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCoverageBoost_WithAuthClient verifies that WithAuthClient sets the authClient field.
func TestCoverageBoost_WithAuthClient(t *testing.T) {
	t.Run("sets authClient on TrustedCA", func(t *testing.T) {
		client := auth.NewMemoryClient()
		tca := &TrustedCA{}
		opt := WithAuthClient(client)
		err := opt(tca)
		require.NoError(t, err)
		assert.Equal(t, client, tca.authClient)
	})

	t.Run("sets nil authClient", func(t *testing.T) {
		tca := &TrustedCA{}
		opt := WithAuthClient(nil)
		err := opt(tca)
		require.NoError(t, err)
		assert.Nil(t, tca.authClient)
	})
}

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

package module

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// rsaSizeRefusingTransport refuses every wrap the way the service refuses an
// RSA-OAEP wrapping key outside the RSA size range.
type rsaSizeRefusingTransport struct {
	*mockClient
}

func (rsaSizeRefusingTransport) WrapKeyByID(context.Context, *transport.WrapKeyByIDRequest) (*transport.WrapKeyByIDResponse, error) {
	return nil, fmt.Errorf("wrap key: %w", &types.RSAKeySizeError{Requested: 1024})
}

// TestWrapKeyByIDReportsWrappingKeySizeRange proves C_WrapKey reports an RSA
// wrapping key refused for its size as CKR_WRAPPING_KEY_SIZE_RANGE, which
// tells the caller to use another wrapping key.
func TestWrapKeyByIDReportsWrappingKeySizeRange(t *testing.T) {
	cm := NewCryptoManager(rsaSizeRefusingTransport{mockClient: newMockClient()}, &CryptoManagerConfig{DefaultBackend: "be"})

	wrapped, err := cm.WrapKeyByID(context.Background(), &WrapKeyByIDRequest{
		WrappingKeyID:      "weak-kek",
		WrappingKeyBackend: "be",
		TargetKeyMaterial:  make([]byte, 32),
		Algorithm:          string(types.WrapRSAOAEPSHA256),
	})
	require.Error(t, err)
	assert.Nil(t, wrapped)
	assert.True(t, errorHasCode(err, CKR_WRAPPING_KEY_SIZE_RANGE), "got %v", err)
}

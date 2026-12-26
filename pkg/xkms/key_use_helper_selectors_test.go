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
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestKeyUseHelpers_FullKIDSelectsTheNamedKey pins that a helper resolves a
// full Key ID by every selector it carries, not by its name alone: with a
// signing key and a secret key sharing one name in one tenant, each full
// KID reaches its own key, and a KID naming neither type nor algorithm is
// refused as ambiguous rather than resolved to either.
func TestKeyUseHelpers_FullKIDSelectsTheNamedKey(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	const cn = "shared-name"
	_, err := svc.GenerateKey(systemCtx(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: cn, KeyType: "signing", Algorithm: "ecdsa",
	})
	require.NoError(t, err)
	storeSymmetricKey(t, svc, cn)

	for range 8 {
		sig, err := Sign(ctx, "software:signing:ecdsa-p256:"+cn, []byte("data"), nil)
		require.NoError(t, err, "the signing KID reaches the signing key")
		assert.NotEmpty(t, sig)

		sealed, err := Encrypt(ctx, "software:secret:aes256-gcm:"+cn, []byte("secret"), nil)
		require.NoError(t, err, "the secret KID reaches the secret key")
		pt, err := Decrypt(ctx, "software:secret:aes256-gcm:"+cn, sealed, nil)
		require.NoError(t, err)
		assert.Equal(t, []byte("secret"), pt)
	}

	_, err = Sign(ctx, "software:::"+cn, []byte("data"), nil)
	var ambiguous *AmbiguousKeyError
	require.ErrorAs(t, err, &ambiguous, "a KID that matches two keys is refused")
}

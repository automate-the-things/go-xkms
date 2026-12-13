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

package wire_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

func TestKeyManagementClient_CancelKeyDeletionCarriesBackendInQuery(t *testing.T) {
	var method, path string
	var body any
	c := wire.KeyManagementClient{Do: func(_ context.Context, m, p string, b any) ([]byte, error) {
		method, path, body = m, p, b
		return []byte(`{"key_id":"signer"}`), nil
	}}

	_, err := c.CancelKeyDeletion(context.Background(), &transport.KeyManagementRequest{Backend: "pkcs11", KeyID: "signer"})
	require.NoError(t, err)
	assert.Equal(t, http.MethodDelete, method)
	assert.Equal(t, wire.KeyActionPath("signer", wire.DeletionAction)+"?backend=pkcs11", path)
	assert.Nil(t, body, "a DELETE carries no body")
}

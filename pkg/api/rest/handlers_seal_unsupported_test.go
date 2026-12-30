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

package rest

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sealerlessProvider is a key provider without types.Sealer: embedding the
// interface hides the software backend's Seal and Unseal.
type sealerlessProvider struct{ types.SymmetricKeyProvider }

// TestSealHandlers_BackendCannotSeal sends a seal and an unseal through the
// REST handlers to a service whose backend cannot seal. Both answer 501 and
// name the condition.
func TestSealHandlers_BackendCannotSeal(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	be, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	ks, err := xkms.New(&xkms.BackendConfig{Backend: sealerlessProvider{be}, CertStorage: storage.New()})
	require.NoError(t, err)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{csBackend: ks},
		DefaultBackend: csBackend,
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	f := &csFixture{h: &HandlerContext{xkmsService: svc}, svc: svc, certs: map[string]*x509.Certificate{}}
	f.seed(t, csTenantA, csAKey)

	tests := []struct {
		name    string
		handler http.HandlerFunc
		req     *http.Request
	}{
		{"seal", f.h.SealHandler, csSealRequest(t, csAKey)},
		{"unseal", f.h.UnsealHandler, csUnsealRequest(t, csAKey, csBlob{
			ciphertext: []byte("ciphertext"), nonce: make([]byte, 12), tag: make([]byte, 16),
		})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			tt.handler(w, tt.req)
			assert.Equal(t, http.StatusNotImplemented, w.Code)
			var resp ErrorResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Contains(t, resp.Error, xkms.ErrSealingNotSupported.Error())
		})
	}
}

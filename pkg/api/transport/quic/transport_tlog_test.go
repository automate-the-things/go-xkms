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

package quic_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/quic"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newTransparencyLogTransport connects a transport to the REST handlers over
// the shared fixture, for its caller.
func newTransparencyLogTransport(ctx context.Context, t *testing.T) *quic.Transport {
	t.Helper()
	svc, _ := tlogtest.NewService(t, auth.ActionGet, auth.ActionAppendExternal)
	h := restapi.NewTransparencyLogHandlers(svc)
	router := chi.NewRouter()
	router.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	})
	router.Route(wire.TransparencyLogPath+"/{log}", func(r chi.Router) {
		r.Post("/entries", h.AppendHandler)
		r.Get("/head", h.HeadHandler)
		r.Get("/inclusion-proof", h.InclusionProofHandler)
		r.Get("/consistency-proof", h.ConsistencyProofHandler)
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		router.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), tlogtest.Caller())))
	})
	cert, roots := selfSignedLoopbackCert(t)
	cfg := transport.DefaultConfig()
	cfg.Address = serveHTTP3(t, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}, handler)
	cfg.TLSEnabled = true
	cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	tr, err := quic.NewWithConfig(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })
	require.NoError(t, tr.Connect(ctx))
	return tr
}

func TestTransparencyLog_RoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tlogtest.RoundTrip(ctx, t, newTransparencyLogTransport(ctx, t))
}

// TestTransparencyLog_Refusals proves another tenant's log is refused, a nil
// request never reaches the wire, and a transport without a connection says
// so. A refusal keeps the HTTP status it came with.
func TestTransparencyLog_Refusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tr := newTransparencyLogTransport(ctx, t)
	for name, call := range tlogtest.Calls(ctx, tr, tlogtest.ForeignTenant) {
		err := call()
		assert.ErrorContains(t, err, "tenant: not found", name)
		var refused *xkms.TenantBindingError
		assert.ErrorAs(t, err, &refused, name)
		var answer interface{ StatusCode() int }
		if assert.ErrorAs(t, err, &answer, name) {
			assert.Equal(t, http.StatusNotFound, answer.StatusCode(), name)
		}
	}
	for name, call := range tlogtest.NilCalls(ctx, tr) {
		assert.ErrorIs(t, call(), wire.ErrNilRequest, name)
	}
	for name, call := range tlogtest.Calls(ctx, &quic.Transport{}, "") {
		assert.ErrorIs(t, call(), quic.ErrNotConnected, name)
	}
}

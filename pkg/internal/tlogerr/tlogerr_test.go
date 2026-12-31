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

// Package tlogerr_test is a program that imports the transports and not
// pkg/xkms, so it sees only the codecs the transports bring.
package tlogerr_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/quic"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
)

// refusingClients returns a client of each transport over HTTP, by name. The
// server of both answers the body of answer to every head.
func refusingClients(ctx context.Context, t *testing.T, answer *atomic.Pointer[[]byte]) map[string]transport.TransparencyLogService {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := []byte(`{"status":"healthy"}`)
		if r.URL.Path != "/health" {
			w.WriteHeader(http.StatusBadRequest)
			body = *answer.Load()
		}
		_, err := w.Write(body)
		assert.NoError(t, err)
	})
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	h3 := &http3.Server{
		Handler:   handler,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: srv.TLS.Certificates},
	}
	served := make(chan error, 1)
	go func() { served <- h3.Serve(packets) }()
	t.Cleanup(func() {
		assert.NoError(t, h3.Close())
		assert.ErrorIs(t, <-served, http.ErrServerClosed)
		assert.NoError(t, packets.Close())
	})

	config := func(address string) *transport.Config {
		cfg := transport.DefaultConfig()
		cfg.Address = address
		cfg.TLSEnabled = true
		cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
		return cfg
	}
	overREST, err := rest.NewWithConfig(config(srv.URL))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, overREST.Close()) })
	require.NoError(t, overREST.Connect(ctx))
	overQUIC, err := quic.NewWithConfig(config(packets.LocalAddr().String()))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, overQUIC.Close()) })
	require.NoError(t, overQUIC.Connect(ctx))
	return map[string]transport.TransparencyLogService{"REST": overREST, "QUIC": overQUIC}
}

// typedAs asserts err's chain holds a T.
func typedAs[T error](t *testing.T, err error) {
	t.Helper()
	var typed T
	assert.ErrorAs(t, err, &typed)
}

// untyped asserts err holds none of the errors the transports restore.
func untyped(t *testing.T, err error) {
	t.Helper()
	assert.EqualError(t, err, "server error: refused")
	var restored interface{ Unwrap() []error }
	assert.NotErrorAs(t, err, &restored)
}

// TestTransports_RestoreWithoutTheKeyService proves a program that imports
// only a transport gets the errors of the log and of go-qrdb as their types,
// and an answer with a null in its details as the transport's error.
func TestTransports_RestoreWithoutTheKeyService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var answer atomic.Pointer[[]byte]
	clients := refusingClients(ctx, t, &answer)
	for name, tc := range map[string]struct {
		reason  string
		details string
		check   func(*testing.T, error)
	}{
		"permission":   {"PERMISSION_DENIED", `{"resource":"transparency_log","action":"get"}`, typedAs[*qrdbsdk.PermissionDeniedError]},
		"not found":    {"NOT_FOUND", `{"tenant_id":"a","database":"b","log":"c"}`, typedAs[*tlog.LogNotFoundError]},
		"reserved":     {"RESERVED_KIND", `{"kind":"a"}`, typedAs[*tlog.ReservedKindError]},
		"unknown":      {"UNKNOWN_KIND", `{"kind":"a"}`, typedAs[*tlog.UnknownKindError]},
		"entry":        {"INVALID_ENTRY", `{"kind":"a","field":"b","cause":"digest_invalid"}`, typedAs[*tlog.InvalidEntryError]},
		"log name":     {"INVALID_NAME", `{"field":"a","name":"b"}`, typedAs[*tlog.InvalidLogNameError]},
		"index":        {"INDEX_OUT_OF_RANGE", `{"index":"2","size":"1"}`, typedAs[*tlog.IndexOutOfRangeError]},
		"size":         {"SIZE_OUT_OF_RANGE", `{"size":"2","limit":"1"}`, typedAs[*tlog.SizeOutOfRangeError]},
		"key":          {"UNSUPPORTED_KEY", `{"ca":"a","key":"b","requested":"c"}`, typedAs[*tlog.UnsupportedKeyError]},
		"tenant":       {"TENANT", `{}`, func(t *testing.T, err error) { t.Helper(); assert.ErrorIs(t, err, qrdbsdk.ErrTenantMissing) }},
		"null field":   {"UNKNOWN_KIND", `{"kind":null}`, untyped},
		"null beside":  {"TENANT", `{"kind":null}`, untyped},
		"null details": {"TENANT", `null`, untyped},
		// The type is pkg/xkms's: a typed answer here would mean that this
		// program links pkg/xkms after all.
		"of kind": {"OF_KIND", `{"kind":"a","log":"b","want":"c"}`, untyped},
	} {
		raw, err := json.Marshal(map[string]any{
			"error": "refused", "reason": "TRANSPARENCY_LOG_" + tc.reason, "details": json.RawMessage(tc.details),
		})
		require.NoError(t, err)
		answer.Store(&raw)
		for over, client := range clients {
			t.Run(name+" over "+over, func(t *testing.T) {
				_, err := client.TransparencyLogHead(ctx, &transport.TransparencyLogHeadRequest{Log: tlog.LogExternal})
				require.Error(t, err)
				tc.check(t, err)
			})
		}
	}
}

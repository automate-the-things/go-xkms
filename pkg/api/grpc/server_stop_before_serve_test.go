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

package grpc

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// beforeServeHandler is a slog.Handler that runs hook when Start logs that it
// is about to serve. Start logs that line on its own goroutine just before it
// calls Serve, so hook runs at that point on every run and not only when the
// timing falls that way.
type beforeServeHandler struct {
	slog.Handler
	hook func()
}

func (h beforeServeHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "Starting gRPC server" {
		h.hook()
	}
	return h.Handler.Handle(ctx, r)
}

// startWithBeforeServe runs Start to its end with hook called just before
// Serve, and returns Start's result.
func startWithBeforeServe(t *testing.T, hook func(*Server)) error {
	t.Helper()
	setupXKMSForTest(t)
	t.Cleanup(xkms.Reset)

	var server *Server
	hookRan := false
	server, err := NewServer(&ServerConfig{
		Host:          "127.0.0.1",
		Authenticator: auth.NewNoOpAuthenticator(),
		Logger: slog.New(beforeServeHandler{
			Handler: slog.NewTextHandler(io.Discard, nil),
			hook: func() {
				hookRan = true
				hook(server)
			},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- server.Start() }()
	select {
	case startErr := <-done:
		if !hookRan {
			t.Fatalf("Start() returned %v without reaching the point before Serve", startErr)
		}
		return startErr
	case <-time.After(30 * time.Second):
		_ = server.Stop()
		t.Fatal("Start() did not return: it is serving after the hook ran, or never ran it")
		return nil
	}
}

// TestServer_StopBeforeServe proves a Stop that lands just before Start serves
// is a clean shutdown (#3940).
func TestServer_StopBeforeServe(t *testing.T) {
	err := startWithBeforeServe(t, func(server *Server) {
		if err := server.Stop(); err != nil {
			t.Errorf("Stop() error = %v", err)
		}
	})
	if err != nil {
		t.Fatalf("Start() error = %v, want nil after a clean Stop", err)
	}
}

// TestServer_ServeErrorReturned proves Start still reports a Serve error that
// no Stop caused.
func TestServer_ServeErrorReturned(t *testing.T) {
	err := startWithBeforeServe(t, func(server *Server) {
		if err := server.listener.Close(); err != nil {
			t.Errorf("listener Close() error = %v", err)
		}
	})
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Start() error = %v, want %v", err, net.ErrClosed)
	}
}

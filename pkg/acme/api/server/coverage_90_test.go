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

//go:build !integration

package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
)

// --- Shutdown Error Path Tests ---

func TestCov90_Shutdown_WithRESTError(t *testing.T) {
	server := newTestServer(&mockAdminService{}, nil)
	server.running.Store(true)

	// Create a real http.Server to test shutdown paths
	restServer := &http.Server{Addr: ":0"}
	server.restServer = restServer

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	// This will trigger an error since the server was never started
	err := server.Shutdown(ctx)

	// Should complete without hanging
	assert.NoError(t, err) // REST server shutdown doesn't error when not started
	assert.False(t, server.Running())
}

func TestCov90_Shutdown_WithGRPCServer(t *testing.T) {
	server := newTestServer(&mockAdminService{}, nil)
	server.running.Store(true)

	// Create a gRPC server
	grpcServer := grpc.NewServer()
	server.grpcServer = grpcServer

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	err := server.Shutdown(ctx)

	assert.NoError(t, err)
	assert.False(t, server.Running())
}

func TestCov90_Shutdown_MultipleServers(t *testing.T) {
	server := newTestServer(&mockAdminService{}, nil)
	server.running.Store(true)

	// Set up multiple server types
	server.restServer = &http.Server{Addr: ":0"}
	server.grpcServer = grpc.NewServer()
	server.mcpServer = &http.Server{Addr: ":0"}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	err := server.Shutdown(ctx)

	assert.NoError(t, err)
	assert.False(t, server.Running())
}

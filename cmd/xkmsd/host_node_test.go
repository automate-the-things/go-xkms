package main

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/server"
)

// TestNewServer_StartsThroughStartHostNode proves xkmsd builds its server
// through server.StartHostNode (row host-node, #3547): only that path
// answers a missing configuration with ErrHostNodeConfigMissing.
func TestNewServer_StartsThroughStartHostNode(t *testing.T) {
	srv, err := newServer(nil)
	if !errors.Is(err, server.ErrHostNodeConfigMissing) {
		t.Fatalf("newServer(nil) error = %v, want server.ErrHostNodeConfigMissing", err)
	}
	if srv != nil {
		t.Fatalf("newServer(nil) returned a server: %v", srv)
	}
}

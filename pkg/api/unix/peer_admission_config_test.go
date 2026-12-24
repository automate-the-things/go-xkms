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

package unix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// lockedAdmission is a qrdbsdk.Authorizer that records every admission
// request it is asked, safe for the listener's handshake goroutines.
type lockedAdmission struct {
	mu       sync.Mutex
	admit    bool
	subjects []string
	requests []string
}

func (a *lockedAdmission) Authorize(_ context.Context, identity *auth.Identity, resource, action string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.subjects = append(a.subjects, identity.Subject)
	a.requests = append(a.requests, resource+":"+action)
	if !a.admit {
		return errors.New("refused by the admission authorizer")
	}
	return nil
}

func (a *lockedAdmission) seen() (subjects, requests []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.subjects...), append([]string(nil), a.requests...)
}

// TestGRPCServer_PeerAdmissionDecidesEveryConnection proves a configured
// PeerAdmission Authorizer is the listener's admission decision: the default
// policy would admit this process's own uid, yet a refusing Authorizer shuts
// it out at accept time, and an admitting one lets the same peer through.
func TestGRPCServer_PeerAdmissionDecidesEveryConnection(t *testing.T) {
	for _, admit := range []bool{false, true} {
		t.Run(strconv.FormatBool(admit), func(t *testing.T) {
			admission := &lockedAdmission{admit: admit}
			socketPath := filepath.Join(privateSocketDir(t), "admission.sock")
			server, err := NewGRPCServer(&GRPCConfig{SocketPath: socketPath, PeerAdmission: admission})
			require.NoError(t, err)
			go func() { _ = server.Start() }()
			waitForGRPCServerReady(t, server, socketPath)
			defer func() { _ = server.Stop(context.Background()) }()

			_, err = healthCall(t, socketPath)
			if admit {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Equal(t, codes.Unavailable, status.Code(err), "a refused peer is cut off at accept time")
			}
			subjects, requests := admission.seen()
			require.NotEmpty(t, requests, "the listener must ask its PeerAdmission Authorizer")
			assert.Equal(t, PeerAdmissionResource+":"+PeerAdmissionAction, requests[0])
			assert.Equal(t, "uid:"+strconv.Itoa(os.Geteuid()), subjects[0])
		})
	}
}

// TestGRPCServer_PeerAdmissionWithAllowlistRefusesToStart proves a listener
// never silently drops a uid/gid allowlist for its PeerAdmission Authorizer:
// naming both is a configuration error, and no socket is bound.
func TestGRPCServer_PeerAdmissionWithAllowlistRefusesToStart(t *testing.T) {
	tests := map[string]func(*GRPCConfig){
		"uids":      func(c *GRPCConfig) { c.AllowedUIDs = []uint32{1000} },
		"gids":      func(c *GRPCConfig) { c.AllowedGIDs = []uint32{1000} },
		"exclusive": func(c *GRPCConfig) { c.ExclusivePeers = true },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			socketPath := filepath.Join(privateSocketDir(t), "conflict.sock")
			cfg := &GRPCConfig{SocketPath: socketPath, PeerAdmission: &lockedAdmission{admit: true}}
			mutate(cfg)
			server, err := NewGRPCServer(cfg)
			require.NoError(t, err)

			err = server.Start()
			require.ErrorIs(t, err, ErrPeerAdmissionConflict)
			_, statErr := os.Stat(socketPath)
			assert.True(t, os.IsNotExist(statErr), "no socket may be bound for a conflicting admission config")
		})
	}
}

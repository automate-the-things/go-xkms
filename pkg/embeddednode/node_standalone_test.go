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

//go:build !raft

package embeddednode

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewNode_ClusterWithoutRaftBuildFailsLoudly is the non-vacuousness guard
// for the build-tag contract: a binary compiled without `-tags raft` must
// REFUSE a clustered configuration rather than quietly starting a standalone
// node. A silent downgrade would present a single node as a replicated
// cluster, so this must be an error, not a warning.
func TestNewNode_ClusterWithoutRaftBuildFailsLoudly(t *testing.T) {
	opts := &NodeOptions{
		QRDB:   newTestQRDBConfig(),
		Logger: testLogger(),
		Cluster: ClusterOptions{
			Enabled: true,
			NodeID:  1,
			Peers:   "1=10.0.0.1:9001,2=10.0.0.2:9001",
		},
	}

	res, err := NewNode(t.Context(), opts)

	require.Error(t, err)
	assert.Nil(t, res, "no node may be returned when clustering is unavailable")
	assert.ErrorIs(t, err, ErrClusterRequiresRaftBuild)
}

// errOptionsRecorded is what a recording constructor returns instead of a
// node, so no engine starts.
var errOptionsRecorded = errors.New("node options recorded")

// optionConstructor names the go-qrdb constructor a functional option came
// from: "node.WithLogger" for the closure WithLogger returns.
func optionConstructor(opt any) string {
	fn := runtime.FuncForPC(reflect.ValueOf(opt).Pointer())
	if fn == nil {
		return "<unknown>"
	}
	name := fn.Name()
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	// Strip the closure suffixes: WithX.func1, WithX.func1.1.
	parts := strings.Split(name, ".")
	for len(parts) > 2 && (strings.HasPrefix(parts[len(parts)-1], "func") || isDigits(parts[len(parts)-1])) {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, ".")
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

func optionConstructors(opts []qrdbnode.NodeOption) []string {
	names := make([]string, 0, len(opts))
	for _, o := range opts {
		names = append(names, optionConstructor(o))
	}
	return names
}

// recordStandaloneOptions replaces the standalone constructor for the test
// and returns the option names it is called with. The caller must not be a
// parallel test.
func recordStandaloneOptions(t *testing.T) *[]string {
	t.Helper()
	orig := newStandaloneNode
	t.Cleanup(func() { newStandaloneNode = orig })
	var got []string
	newStandaloneNode = func(_ context.Context, _ *qrdbsdk.DaemonConfig, _ []qrdbserver.ServerOption, opts ...qrdbnode.NodeOption) (*qrdbnode.Node, error) {
		got = optionConstructors(opts)
		return nil, errOptionsRecorded
	}
	return &got
}

// TestNewNode_StandalonePassesEveryNodeOption checks the option list at the
// go-qrdb constructor: the caller's options and the service principal.
func TestNewNode_StandalonePassesEveryNodeOption(t *testing.T) {
	got := recordStandaloneOptions(t)

	_, err := NewNode(t.Context(), &NodeOptions{
		QRDB:        newTestQRDBConfig(),
		Logger:      testLogger(),
		NodeOptions: []qrdbnode.NodeOption{qrdbnode.WithLogger(testLogger())},
	})

	require.ErrorIs(t, err, errOptionsRecorded)
	assert.ElementsMatch(t, []string{"node.WithLogger", "node.WithServicePrincipal"}, *got)
}

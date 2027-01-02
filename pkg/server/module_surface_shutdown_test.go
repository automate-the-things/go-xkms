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

package server

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
)

const (
	// surfaceBuildLog and surfaceBuildNoSSHLog are logged once per server,
	// inside the first build of either module surface and before the REST
	// build reads the node. Which one depends on whether the node admits the
	// SSH database yet: it does not while the first admin has no certificate.
	surfaceBuildLog      = "SSH subsystem initialized"
	surfaceBuildNoSSHLog = "Failed to open the SSH database"
	// surfaceWaitLog is logged by a stop that waits for a build.
	surfaceWaitLog = "Waiting for the module surface builds in progress..."
	// surfaceTeardownLog is logged by a stop shortly before it stops the node.
	surfaceTeardownLog = "Closing key provider..."

	surfaceTestDeadline = 30 * time.Second
)

// surfaceBuildGate is the server's log handler: it holds a surface build at
// its first log line until release is called, and reports the first step a stop
// logs while the build is held.
type surfaceBuildGate struct {
	slog.Handler
	building    chan struct{}
	released    chan struct{}
	stopStep    chan string
	releaseOnce sync.Once
}

func (g *surfaceBuildGate) Enabled(context.Context, slog.Level) bool { return true }

func (g *surfaceBuildGate) Handle(_ context.Context, rec slog.Record) error {
	switch rec.Message {
	case surfaceBuildLog, surfaceBuildNoSSHLog:
		close(g.building)
		<-g.released
	case surfaceWaitLog, surfaceTeardownLog:
		select {
		case g.stopStep <- rec.Message:
		default:
		}
	}
	return nil
}

func (g *surfaceBuildGate) release() { g.releaseOnce.Do(func() { close(g.released) }) }

// gateSurfaceBuilds installs a surfaceBuildGate on s. A test that ends early
// releases the build before the fixture shuts the server down.
func gateSurfaceBuilds(t *testing.T, s *Server) *surfaceBuildGate {
	t.Helper()
	g := &surfaceBuildGate{
		Handler:  slog.DiscardHandler,
		building: make(chan struct{}),
		released: make(chan struct{}),
		stopStep: make(chan string, 1),
	}
	s.logger = slog.New(g)
	t.Cleanup(g.release)
	return g
}

// receiveSurface returns the next value of ch, or fails the test when the
// deadline passes first.
func receiveSurface[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(surfaceTestDeadline):
		require.FailNow(t, "deadline passed", what)
		panic("unreachable")
	}
}

// inBackground runs fn in a goroutine and returns the channel of its result.
func inBackground[T any](fn func() T) <-chan T {
	ch := make(chan T, 1)
	go func() { ch <- fn() }()
	return ch
}

// moduleSurfaces resolves each lazily built surface as the module does and
// reports whether it is available.
var moduleSurfaces = map[string]func(*Server) bool{
	"REST": func(s *Server) bool { return s.ModuleRESTServer() != nil },
	"MCP":  func(s *Server) bool { return s.ModuleMCPServer() != nil },
}

// TestModuleSurface_StopWaitsForTheBuild stops the server while the first
// request to a module surface still builds it, through Shutdown and through
// the teardown of a failed New. The node stays in place until the build has
// ended, a request that arrives meanwhile starts no build, and the surface
// that was built stays available.
func TestModuleSurface_StopWaitsForTheBuild(t *testing.T) {
	stops := map[string]func(*Server) error{
		"Shutdown":   (*Server).Shutdown,
		"failed New": func(s *Server) error { s.closeBackends(); return nil },
	}
	for stopName, stop := range stops {
		for name, available := range moduleSurfaces {
			t.Run(stopName+"/"+name, func(t *testing.T) {
				s := moduleServerTestFixture(t)
				require.NotNil(t, s.qrdbNode)
				gate := gateSurfaceBuilds(t, s)

				built := inBackground(func() bool { return available(s) })
				receiveSurface(t, gate.building, "the surface build never started")

				stopped := inBackground(func() error { return stop(s) })
				step := receiveSurface(t, gate.stopStep, "the stop reached no known step")
				if assert.Equal(t, surfaceWaitLog, step, "the stop must wait for the build in progress") {
					for other, otherAvailable := range moduleSurfaces {
						late := inBackground(func() bool { return otherAvailable(s) })
						assert.False(t, receiveSurface(t, late, "a late request must not wait"),
							"%s: a request after the stop began must find no surface", other)
					}
				}

				gate.release()
				assert.True(t, receiveSurface(t, built, "the build never ended"),
					"the build in progress must end with a surface")
				require.NoError(t, receiveSurface(t, stopped, "the stop never ended"))
				assert.Nil(t, s.qrdbNode)
				assert.Nil(t, s.qrdbClient)
				assert.True(t, available(s), "a built surface stays available")
			})
		}
	}
}

// TestModuleSurface_NoBuildAfterShutdown: a surface no request had built when
// the server stopped is never built.
func TestModuleSurface_NoBuildAfterShutdown(t *testing.T) {
	s := moduleServerTestFixture(t)
	require.NoError(t, s.Shutdown())
	for name, available := range moduleSurfaces {
		assert.False(t, available(s), name)
	}
}

// TestModuleSurface_ShutdownReportsABuildThatDoesNotEnd: the wait for a build
// has an end. The shutdown then says it is incomplete and leaves the node
// references the build still reads. The surface that is built after that is
// handed to nobody.
func TestModuleSurface_ShutdownReportsABuildThatDoesNotEnd(t *testing.T) {
	for name, available := range moduleSurfaces {
		t.Run(name, func(t *testing.T) {
			s := moduleServerTestFixture(t)
			s.moduleBuildWait = time.Millisecond
			node, client := s.qrdbNode, s.qrdbClient
			gate := gateSurfaceBuilds(t, s)

			built := inBackground(func() bool { return available(s) })
			receiveSurface(t, gate.building, "the surface build never started")

			err := receiveSurface(t, inBackground(s.Shutdown), "the shutdown never ended")
			require.ErrorIs(t, err, ErrShutdownIncomplete)
			assert.ErrorContains(t, err, "module surface build")
			assert.Same(t, node, s.qrdbNode)
			assert.Same(t, client, s.qrdbClient)

			gate.release()
			assert.False(t, receiveSurface(t, built, "the build never ended"),
				"a build that ends after the shutdown must yield no surface")
			assertNoModuleSurface(t, s)
		})
	}
}

// TestModuleSurface_FailedNewDiscardsALateBuild: the teardown of a failed New
// gives up on a build as a shutdown does.
func TestModuleSurface_FailedNewDiscardsALateBuild(t *testing.T) {
	for name, available := range moduleSurfaces {
		t.Run(name, func(t *testing.T) {
			s := moduleServerTestFixture(t)
			s.moduleBuildWait = time.Millisecond
			gate := gateSurfaceBuilds(t, s)

			built := inBackground(func() bool { return available(s) })
			receiveSurface(t, gate.building, "the surface build never started")
			receiveSurface(t, inBackground(func() bool { s.closeBackends(); return true }), "the teardown never ended")

			gate.release()
			assert.False(t, receiveSurface(t, built, "the build never ended"))
			assertNoModuleSurface(t, s)
		})
	}
}

// TestModuleSurface_AbandonSparesAnEndedBuild: a build that ends just as the
// wait runs out counts as ended, and one still in progress publishes nothing.
func TestModuleSurface_AbandonSparesAnEndedBuild(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	require.True(t, s.beginModuleBuild())
	require.True(t, s.closeModuleSurfaces())
	stored := 0
	store := func() { stored++ }

	assert.True(t, s.publishModuleSurface(store), "the stop still waits")
	s.endModuleBuild()
	assert.False(t, s.abandonModuleBuilds(), "no build is left to abandon")
	assert.True(t, s.publishModuleSurface(store))
	assert.Equal(t, 2, stored)

	s = newMinimalServer(t, &config.Config{})
	require.True(t, s.beginModuleBuild())
	require.True(t, s.closeModuleSurfaces())
	assert.True(t, s.abandonModuleBuilds())
	assert.False(t, s.publishModuleSurface(store))
	assert.Equal(t, 2, stored)
	s.endModuleBuild()
}

// assertNoModuleSurface checks that the stopped server s has no module
// surface, neither stored nor for a later caller.
func assertNoModuleSurface(t *testing.T, s *Server) {
	t.Helper()
	assert.Nil(t, s.moduleREST)
	assert.Nil(t, s.MCPServer())
	for name, available := range moduleSurfaces {
		assert.False(t, available(s), "%s: a call after the stop must find no surface", name)
	}
}

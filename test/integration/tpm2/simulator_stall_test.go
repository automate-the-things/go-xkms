//go:build integration && tpm2

package integration

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/require"
)

// simulatorIOTimeout bounds every read and write on a TCP connection to the
// TPM simulator. A simulator that accepts a connection but never answers
// (swtpm still serving another client, or wedged) must fail the test that
// talks to it, not hang the test binary until the CI step is killed: the
// nightly Integration job's step timeout (60 min) fires before go test's own
// -timeout 30m alarm can print a goroutine dump, so an unbounded read left
// the log ending at the last PASS line with nothing to say where it stopped.
var simulatorIOTimeout = 2 * time.Minute

// TestSimulatorStallIsBounded points both simulator dialers of this package
// at a listener that accepts and swallows commands but never responds, and
// requires a TPM command over each to return an error within a bounded time.
func TestSimulatorStallIsBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var (
		mu   sync.Mutex
		held []net.Conn
	)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
			go func() { _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})

	host, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	t.Setenv("TPM2_SIMULATOR_HOST", host)
	t.Setenv("TPM2_SIMULATOR_PORT", port)

	saved := simulatorIOTimeout
	simulatorIOTimeout = time.Second
	t.Cleanup(func() { simulatorIOTimeout = saved })

	dialers := []struct {
		name string
		open func(t *testing.T) transport.TPM
	}{
		{"openTPMSimulator", func(t *testing.T) transport.TPM {
			tpm := openTPMSimulator(t)
			t.Cleanup(func() { _ = tpm.Close() })
			return tpm
		}},
		{"openTPM", func(t *testing.T) transport.TPM {
			conn := openTPM(t)
			t.Cleanup(func() { _ = conn.Close() })
			return transport.FromReadWriter(conn)
		}},
	}

	for _, d := range dialers {
		t.Run(d.name, func(t *testing.T) {
			tpm := d.open(t)

			done := make(chan error, 1)
			go func() {
				_, err := tpm2.GetCapability{
					Capability:    tpm2.TPMCapTPMProperties,
					Property:      uint32(tpm2.TPMPTFamilyIndicator),
					PropertyCount: 1,
				}.Execute(tpm)
				done <- err
			}()

			select {
			case err := <-done:
				require.Error(t, err, "a simulator that never answers must fail the command")
			case <-time.After(10 * time.Second):
				t.Fatal("TPM command against a simulator that never answers did not return within 10s: the connection has no I/O deadline")
			}
		})
	}
}

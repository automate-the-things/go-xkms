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

//go:build integration && pkcs11 && pkcs11_tool
// +build integration,pkcs11,pkcs11_tool

// Package module: the one way the OpenSSL TLS tests start `openssl s_server`
// with a module-resident key and complete a handshake against it (#2994).
//
// The server always binds a loopback port the kernel assigns as it binds
// (`-accept 127.0.0.1:0`) and the client connects only once s_server prints
// its ACCEPT line. A fixed port (44331 lies in Linux's ephemeral range, so any
// outbound connection on the runner can hold it) or a port picked and freed
// beforehand can be taken before s_server binds, and a client retried against
// a `-naccept 1` server that is still loading its key through the PKCS#11
// module gave up after 15 s on a loaded runner. Both made the OpenSSL suites
// flaky on main.
//
// Build tags: integration,pkcs11,pkcs11_tool
package module

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// opensslServerListenTimeout bounds how long s_server may take to load its key
// through the PKCS#11 module and start listening.
const opensslServerListenTimeout = 60 * time.Second

// opensslTLSHandshake starts `<serverBin> s_server <serverArgs> -accept
// 127.0.0.1:0 -naccept 1 -www` with OPENSSL_CONF=serverConfig, waits for it
// to listen, runs one `openssl s_client -brief` handshake against it with the
// default provider only, and returns the client's output. Any failure fails
// the test with both sides' output.
func opensslTLSHandshake(t *testing.T, serverBin, serverConfig, serverName string, serverArgs ...string) string {
	t.Helper()

	args := append([]string{"s_server"}, serverArgs...)
	args = append(args, "-accept", "127.0.0.1:0", "-naccept", "1", "-www")
	server := exec.Command(serverBin, args...)
	server.Env = append(os.Environ(), "OPENSSL_CONF="+serverConfig)

	clientConfig := defaultOnlyConfig(t)
	client := func(addr string) *exec.Cmd {
		c := exec.Command(opensslBinary(), "s_client",
			"-connect", addr, "-servername", serverName, "-brief",
		)
		c.Stdin = strings.NewReader("")
		c.Env = append(os.Environ(), "OPENSSL_CONF="+clientConfig)
		return c
	}

	out, err := runTLSHandshake(server, client, opensslServerListenTimeout)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return out
}

// runTLSHandshake starts server, which must print "ACCEPT <host:port>" on
// stdout once it listens, then runs the command client(addr) returns once,
// and returns its combined output. The server is stopped on every return.
//
// It returns an error, carrying the server's output, when the server cannot
// start, exits before it listens, does not listen within listenTimeout, or the
// client fails.
func runTLSHandshake(server *exec.Cmd, client func(addr string) *exec.Cmd, listenTimeout time.Duration) (string, error) {
	stdout, err := server.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("piping s_server's stdout: %w", err)
	}
	var serverOut lockedBuffer
	server.Stderr = &serverOut
	if err := server.Start(); err != nil {
		return "", fmt.Errorf("starting s_server: %w", err)
	}

	listening := make(chan string, 1)
	scanned := make(chan struct{})
	go func() {
		defer close(scanned)
		// Drain stdout so s_server never blocks on a full pipe, keep it for
		// the diagnostics, and pass on the address of its first ACCEPT line.
		scanner := bufio.NewScanner(stdout)
		said := false
		for scanner.Scan() {
			line := scanner.Text()
			_, _ = io.WriteString(&serverOut, line+"\n")
			fields := strings.Fields(line)
			if !said && len(fields) == 2 && fields[0] == "ACCEPT" {
				said = true
				listening <- fields[1]
			}
		}
	}()
	waited := make(chan error, 1)
	go func() {
		// Wait only once every read of the stdout pipe is done (os/exec).
		<-scanned
		waited <- server.Wait()
	}()

	var stopOnce sync.Once
	var waitErr error
	stop := func() {
		stopOnce.Do(func() {
			_ = server.Process.Kill()
			waitErr = <-waited
		})
	}
	defer stop()

	// With -naccept 1 the server serves exactly one connection, so the
	// client connects once, and only after the server listens.
	var addr string
	select {
	case addr = <-listening:
	case waitErr = <-waited:
		stopOnce.Do(func() {})
		return "", fmt.Errorf("s_server exited before it listened (%v); s_server output:\n%s",
			waitErr, serverOut.String())
	case <-time.After(listenTimeout):
		stop()
		return "", fmt.Errorf("s_server did not report ACCEPT within %s; s_server output:\n%s",
			listenTimeout, serverOut.String())
	}

	out, err := client(addr).CombinedOutput()
	if err != nil {
		stop()
		return "", fmt.Errorf("the TLS handshake with %s failed: %w; s_client output:\n%s\ns_server (%v) output:\n%s",
			addr, err, out, waitErr, serverOut.String())
	}
	return string(out), nil
}

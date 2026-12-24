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

// Package module: tests of the s_server handshake helper (#2994). They need
// no module or server; the names start with TestOpenSSL so the OpenSSL suite
// runs them.
//
// Build tags: integration,pkcs11,pkcs11_tool
package module

import (
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeServer is a shell standing in for s_server.
func fakeServer(script string) *exec.Cmd {
	return exec.Command("sh", "-c", script)
}

// TestOpenSSL_TLSHandshakeHelper_WaitsForAccept: the client runs once, after
// the server's ACCEPT line and with its address, however late it comes and
// whatever the server prints first; the server is stopped on return.
func TestOpenSSL_TLSHandshakeHelper_WaitsForAccept(t *testing.T) {
	server := fakeServer(`echo "Using default temp DH parameters"; sleep 1; echo "ACCEPT 127.0.0.1:4242"; exec sleep 60`)
	var calls atomic.Int32
	var gotAddr string
	out, err := runTLSHandshake(server, func(addr string) *exec.Cmd {
		calls.Add(1)
		gotAddr = addr
		return exec.Command("sh", "-c", "echo connected")
	}, 30*time.Second)

	require.NoError(t, err)
	assert.Equal(t, "connected\n", out)
	assert.Equal(t, int32(1), calls.Load(), "the client must run exactly once")
	assert.Equal(t, "127.0.0.1:4242", gotAddr, "the client must connect to the address s_server reported")
	require.NotNil(t, server.ProcessState, "the server must be stopped and reaped on return")
}

// TestOpenSSL_TLSHandshakeHelper_ServerExitsBeforeListening: a server that
// exits before ACCEPT is an error carrying its output, and no client runs.
func TestOpenSSL_TLSHandshakeHelper_ServerExitsBeforeListening(t *testing.T) {
	server := fakeServer(`echo "unable to load server key" >&2; exit 1`)
	_, err := runTLSHandshake(server, func(string) *exec.Cmd {
		t.Error("the client must not run when the server never listened")
		return exec.Command("true")
	}, 30*time.Second)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "exited before it listened")
	assert.Contains(t, err.Error(), "unable to load server key")
}

// TestOpenSSL_TLSHandshakeHelper_ServerNeverListens: a server silent past the
// listen timeout is an error, and it is killed rather than left running.
func TestOpenSSL_TLSHandshakeHelper_ServerNeverListens(t *testing.T) {
	server := fakeServer(`echo "loading the key"; exec sleep 60`)
	start := time.Now()
	_, err := runTLSHandshake(server, func(string) *exec.Cmd {
		t.Error("the client must not run when the server never listened")
		return exec.Command("true")
	}, 300*time.Millisecond)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not report ACCEPT")
	assert.Contains(t, err.Error(), "loading the key")
	assert.Less(t, time.Since(start), 30*time.Second, "the silent server must be killed, not waited out")
	require.NotNil(t, server.ProcessState, "the server must be stopped and reaped on return")
}

// TestOpenSSL_TLSHandshakeHelper_ClientFails: a failed handshake is an error
// carrying both sides' output.
func TestOpenSSL_TLSHandshakeHelper_ClientFails(t *testing.T) {
	server := fakeServer(`echo "ACCEPT 127.0.0.1:4243"; echo "server side detail" >&2; exec sleep 60`)
	_, err := runTLSHandshake(server, func(string) *exec.Cmd {
		return exec.Command("sh", "-c", "echo handshake refused; exit 1")
	}, 30*time.Second)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "handshake refused")
	assert.Contains(t, err.Error(), "ACCEPT 127.0.0.1:4243")
	require.NotNil(t, server.ProcessState, "the server must be stopped and reaped on return")
}

// TestOpenSSL_TLSHandshakeHelper_RealServer: the image's openssl binds the
// kernel-assigned port and reports it in the ACCEPT line the helper reads,
// so a handshake with a software key completes.
func TestOpenSSL_TLSHandshakeHelper_RealServer(t *testing.T) {
	requireOpenSSL(t)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "helper.key")
	certFile := filepath.Join(dir, "helper.crt")
	cfgPath := defaultOnlyConfig(t)

	gen := exec.Command(opensslBinary(), "req", "-new", "-x509", "-days", "1", "-nodes",
		"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
		"-keyout", keyFile, "-out", certFile, "-subj", "/CN=xkms-tls-helper",
	)
	gen.Env = append(gen.Environ(), "OPENSSL_CONF="+cfgPath)
	out, err := gen.CombinedOutput()
	require.NoErrorf(t, err, "issuing the helper certificate failed: %s", out)

	transcript := opensslTLSHandshake(t, opensslBinary(), cfgPath, "xkms-tls-helper",
		"-key", keyFile, "-cert", certFile)
	assert.Contains(t, transcript, "Protocol version",
		"s_client must report a completed handshake; output: %s", transcript)
}

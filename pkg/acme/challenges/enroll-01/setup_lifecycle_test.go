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

package enroll01

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	// signalChildEnv makes TestSetup_ReleasesSignalHandler run as the child
	// process that receives the signals; its value names what stops the server.
	signalChildEnv = "ENROLL01_TEST_SIGNAL_CHILD"

	// signalChildReady is what the child prints once its server is gone and
	// it is about to signal itself for the last time.
	signalChildReady = "enroll-01 server gone"

	// lifecycleTimeout is how long a stopped server may take to be gone.
	lifecycleTimeout = 10 * time.Second
)

// setupTPM returns a TPM whose TCG-CSR-IDEVID packs and whose activation
// yields secret.
func setupTPM(secret string) *mockTPM {
	return &mockTPM{
		ekCert:             []byte("ek-certificate"),
		iakAttrs:           "iak-attributes",
		createIDevIDHandle: "handle",
		createIDevIDCSR: &xkmssdk.TCG_CSR_IDEVID{
			StructVer: [4]byte{0, 0, 0, 1},
			Contents:  [4]byte{0, 0, 0, 1},
			SigSz:     [4]byte{0, 0, 0, 32},
			Signature: make([]byte, 32),
		},
		activateCredSecret: []byte(secret),
	}
}

// freeLoopbackAddr returns a loopback address with a port nothing listens on.
func freeLoopbackAddr() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	return l.Addr().String(), l.Close()
}

// activate sends the server at addr the credential activation an ACME server
// sends, and returns the secret it answers with.
func activate(addr string) (string, error) {
	body, err := json.Marshal(&activateCredentialRequest{CredentialBlob: "YmxvYg", EncryptedSecret: "c2VjcmV0"})
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: lifecycleTimeout}
	defer client.CloseIdleConnections()
	resp, err := client.Post("http://"+addr+secretPath+"token", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	secret, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("activation answered %d: %s", resp.StatusCode, secret)
	}
	return string(secret), nil
}

// serverGoroutines returns the stacks of the goroutines Setup's server runs.
func serverGoroutines() []string {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	var running []string
	for _, stack := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(stack, "enroll-01.startServer") || strings.Contains(stack, "enroll-01.shutDown") {
			running = append(running, stack)
		}
	}
	return running
}

// waitForNoServer waits until Setup's server has left no goroutine, and
// returns the stacks of those still there when the time is up.
func waitForNoServer() []string {
	deadline := time.Now().Add(lifecycleTimeout)
	for {
		running := serverGoroutines()
		if len(running) == 0 || time.Now().After(deadline) {
			return running
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestSetup_PortInUse: when the address is taken, Setup says so instead of
// returning a CSR nobody serves, and starts nothing.
func TestSetup_PortInUse(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()

	packedCSR, err := Setup(taken.Addr().String(), "key-auth", setupTPM("secret"))
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("Setup on a port in use: err = %v, want EADDRINUSE", err)
	}
	if packedCSR != nil {
		t.Error("Setup returned a CSR although nothing serves it")
	}
	if running := waitForNoServer(); len(running) != 0 {
		t.Errorf("a failed Setup left goroutines behind:\n%s", strings.Join(running, "\n\n"))
	}
}

// TestActivateCredentialHandler_ShutsDownAfterSuccess: the server holds its
// port from the moment Setup returns until the credential is activated. The
// ACME server gets its answer, and then the port is free again and no
// goroutine is left.
func TestActivateCredentialHandler_ShutsDownAfterSuccess(t *testing.T) {
	addr, err := freeLoopbackAddr()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Setup(addr, "key-auth", setupTPM("the-secret")); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if l, err := net.Listen("tcp", addr); err == nil {
		_ = l.Close()
		t.Fatal("the port was free when Setup returned")
	}

	secret, err := activate(addr)
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	if secret != "the-secret" {
		t.Errorf("activation answered %q, want the secret", secret)
	}

	if running := waitForNoServer(); len(running) != 0 {
		t.Fatalf("goroutines left after the activation:\n%s", strings.Join(running, "\n\n"))
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("the port is still held after the activation: %v", err)
	}
	_ = l.Close()
}

// TestSetup_ReleasesSignalHandler: once the server has stopped, SIGTERM ends
// the process again as it did before Setup. Only a process of its own can
// show that, so the test runs itself as a child that signals itself.
func TestSetup_ReleasesSignalHandler(t *testing.T) {
	if stop := os.Getenv(signalChildEnv); stop != "" {
		runSignalChild(t, stop)
		return
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, stop := range []string{"activation", "signal"} {
		t.Run("stopped by "+stop, func(t *testing.T) {
			cmd := exec.Command(self, "-test.run=^TestSetup_ReleasesSignalHandler$")
			cmd.Env = append(os.Environ(), signalChildEnv+"="+stop)
			out, err := cmd.CombinedOutput()
			if !strings.Contains(string(out), signalChildReady) {
				t.Fatalf("the server was not gone before the last signal: %v\n%s", err, out)
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("the child outlived SIGTERM: %v\n%s", err, out)
			}
			status, ok := exit.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
				t.Fatalf("the child ended with %v, want SIGTERM to end it\n%s", err, out)
			}
		})
	}
}

// runSignalChild sets the server up, stops it as told, and then sends its own
// process a SIGTERM that nothing should catch any more.
func runSignalChild(t *testing.T, stop string) {
	addr, err := freeLoopbackAddr()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Setup(addr, "key-auth", setupTPM("secret")); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	if stop == "signal" {
		err = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	} else {
		_, err = activate(addr)
	}
	if err != nil {
		t.Fatalf("stop the server by %s: %v", stop, err)
	}
	if running := waitForNoServer(); len(running) != 0 {
		t.Fatalf("goroutines left after the %s:\n%s", stop, strings.Join(running, "\n\n"))
	}

	fmt.Println(signalChildReady)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	// The signal ends the process here unless a handler still takes it.
	time.Sleep(lifecycleTimeout)
}

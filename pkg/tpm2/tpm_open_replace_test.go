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

//go:build !windows

package tpm2

import (
	"crypto/rsa"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2/transport"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// acceptAll accepts and holds every connection on ln until the test ends.
func acceptAll(t *testing.T, ln net.Listener) {
	t.Helper()
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
}

// TestOpen_TCPConfigOpensTheTCPTransport: Open picks the transport as
// NewTPM2 does, so a TPM configured for a TCP TPM reopens on that address
// and not on the device its Config also names (#3216).
func TestOpen_TCPConfigOpensTheTCPTransport(t *testing.T) {
	cmd, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	acceptAll(t, cmd)
	plat, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	acceptAll(t, plat)
	device, err := os.CreateTemp(t.TempDir(), "tpmrm0")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	_ = device.Close()

	tpm := &TPM2{
		config: &Config{
			CommandAddress:  cmd.Addr().String(),
			PlatformAddress: plat.Addr().String(),
			Device:          device.Name(),
		},
		logger: slog.Default(),
	}
	if err := tpm.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if tpm.conn != nil {
			_ = tpm.conn.Close()
		}
		if tpm.device != nil {
			_ = tpm.device.Close()
		}
	})
	if tpm.device != nil {
		t.Fatal("Open on a TCP config opened the device")
	}
	if tpm.conn == nil {
		t.Fatal("Open on a TCP config did not open the TCP transport")
	}
}

// fakeSimulator stands in for the process-wide simulator.
type fakeSimulator struct {
	closed bool
	closes int
}

func (f *fakeSimulator) Close() error              { f.closed = true; f.closes++; return nil }
func (f *fakeSimulator) Transport() transport.TPM  { return nil }
func (f *fakeSimulator) ReadWriter() io.ReadWriter { return nil }
func (f *fakeSimulator) IsClosed() bool            { return f.closed }

// TestOpen_KeepsTheLiveSimulator: the simulator is process-wide and a
// second one cannot open while it lives, so Open on a TPM whose simulator
// is still open keeps it instead of opening another (#3216).
func TestOpen_KeepsTheLiveSimulator(t *testing.T) {
	original := simulatorOpener
	t.Cleanup(func() { simulatorOpener = original })
	opens := 0
	simulatorOpener = func() (SimulatorInterface, error) {
		opens++
		return nil, errors.New("a second simulator cannot open while the first is live")
	}

	live := &fakeSimulator{}
	tpm := &TPM2{config: &Config{UseSimulator: true}, logger: slog.Default(), simulator: live}
	if err := tpm.Open(); err != nil {
		t.Fatalf("Open with a live simulator: %v", err)
	}
	if opens != 0 || tpm.simulator != live || live.closed {
		t.Fatalf("Open replaced the live simulator: opens=%d closed=%v", opens, live.closed)
	}
}

// TestOpen_ReopensAClosedSimulator: a closed simulator is replaced by a
// new one and not closed again.
func TestOpen_ReopensAClosedSimulator(t *testing.T) {
	original := simulatorOpener
	t.Cleanup(func() { simulatorOpener = original })
	fresh := &fakeSimulator{}
	simulatorOpener = func() (SimulatorInterface, error) { return fresh, nil }

	old := &fakeSimulator{closed: true, closes: 1}
	tpm := &TPM2{config: &Config{UseSimulator: true}, logger: slog.Default(), simulator: old}
	if err := tpm.Open(); err != nil {
		t.Fatalf("Open with a closed simulator: %v", err)
	}
	if tpm.simulator != fresh {
		t.Fatal("Open kept the closed simulator")
	}
	if old.closes != 1 {
		t.Fatalf("closed simulator closed %d times, want 1", old.closes)
	}
}

// TestOpen_DropsTheReplacedTransportsCaches: what was read from the TPM
// on the replaced transport (its EK, its capabilities) is not reported for
// the TPM on the new one (#3216).
func TestOpen_DropsTheReplacedTransportsCaches(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "tpm.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen on %s: %v", sock, err)
	}
	acceptAll(t, ln)

	tpm := &TPM2{config: &Config{Device: sock}, logger: slog.Default()}
	tpm.ekRSAPubKey = &rsa.PublicKey{N: big.NewInt(7), E: 3}
	tpm.ekAttrs = &types.KeyAttributes{CN: "ek"}
	tpm.deviceCaps.Store(&cachedCaps{caps: &DeviceCapabilities{}})
	tpm.rsaKeyBits.Store(&cachedRSAKeyBits{bits: []int{2048}})
	if err := tpm.Open(); err != nil {
		t.Fatalf("Open on %s: %v", sock, err)
	}
	t.Cleanup(func() { _ = tpm.conn.Close() })

	if tpm.ekRSAPubKey != nil || tpm.ekAttrs != nil {
		t.Fatal("Open kept the replaced TPM's EK")
	}
	if tpm.deviceCaps.Load() != nil || tpm.rsaKeyBits.Load() != nil {
		t.Fatal("Open kept the replaced TPM's capabilities")
	}
}

// TestOpen_ReplacesTheDeviceWithTheTransport: a TPM reopened on a Unix
// socket keeps nothing of the device transport it replaces, so nothing
// classifies the socket's commands by the old device, and the device file
// is closed (#3216).
func TestOpen_ReplacesTheDeviceWithTheTransport(t *testing.T) {
	dir, err := os.MkdirTemp("", "tpmsock")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "tpm.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen on %s: %v", sock, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()

	device, err := os.CreateTemp(dir, "tpmrm0")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	tpm := &TPM2{
		config: &Config{Device: sock},
		logger: slog.Default(),
		device: device,
	}
	if err := tpm.Open(); err != nil {
		t.Fatalf("Open on %s: %v", sock, err)
	}
	t.Cleanup(func() { _ = tpm.conn.Close() })

	if tpm.device != nil {
		t.Fatal("Open on a socket kept the replaced device")
	}
	if tpm.conn == nil || tpm.transport == nil {
		t.Fatal("Open on a socket did not record the socket transport")
	}
	if _, err := device.Write([]byte{0}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write to the replaced device = %v, want os.ErrClosed", err)
	}
}

// TestPlatformAddressFor_IPv6: the control endpoint of a TCP TPM is the
// command endpoint's host on the next port, and a bracketed IPv6 host is
// split at its last colon and kept in brackets, not split at its first.
// sockListener listens on a Unix socket until the test ends and returns its
// path, short enough for a socket address.
func sockListener(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "tpmsock")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "tpm.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen on %s: %v", sock, err)
	}
	acceptAll(t, ln)
	return sock
}

// plainFile returns the path of a file that is named as a TPM device is.
func plainFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tpmrm0")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return path
}

// deviceFile returns the path of a character device that the kernel says is
// of class tpmrm until the test ends. No TPM device is at hand where the
// tests run, so the null device stands in for it.
func deviceFile(t *testing.T) string {
	t.Helper()
	return deviceOfClass(t, "tpmrm")
}

// deviceOfClass returns the path of a character device that the kernel says
// is of class until the test ends.
func deviceOfClass(t *testing.T, class string) string {
	t.Helper()
	info, err := os.Stat(os.DevNull)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	number, ok := charDeviceNumber(info)
	if !ok {
		t.Fatalf("%s has no device number", os.DevNull)
	}
	original := charDevices
	t.Cleanup(func() { charDevices = original })
	charDevices = t.TempDir()
	if err := os.Mkdir(filepath.Join(charDevices, number), 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := os.Symlink("../../../../class/"+class, filepath.Join(charDevices, number, "subsystem")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	return os.DevNull
}

// TestOpened_OnlyATPMDeviceIsOnThisHost: a path that opens is no proof of a
// TPM on this host. The open file is, when the kernel serves it with its TPM
// driver.
func TestOpened_OnlyATPMDeviceIsOnThisHost(t *testing.T) {
	for _, tc := range []struct {
		name     string
		path     func(*testing.T) string
		sameHost bool
	}{
		{"file with the name of a TPM device", plainFile, false},
		{"character device as the kernel names it", func(*testing.T) string { return os.DevNull }, false},
		{"device of another class", func(t *testing.T) string { return deviceOfClass(t, "mem") }, false},
		{"device of a class named like a TPM's", func(t *testing.T) string { return deviceOfClass(t, "tpmx") }, false},
		{"device the kernel does not know", func(t *testing.T) string {
			path := deviceOfClass(t, "tpm")
			charDevices = t.TempDir()
			return path
		}, false},
		{"TPM device", func(t *testing.T) string { return deviceOfClass(t, "tpm") }, true},
		{"TPM resource manager device", func(t *testing.T) string { return deviceOfClass(t, "tpmrm") }, true},
		{"link to a TPM device", func(t *testing.T) string {
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(deviceOfClass(t, "tpm"), link); err != nil {
				t.Fatalf("Symlink: %v", err)
			}
			return link
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			generation, sameHost := openedOf(t, openOn(t, &Config{Device: tc.path(t)}))
			if generation == 0 || sameHost != tc.sameHost {
				t.Fatalf("Opened = %v, %v; want a generation and %v", generation, sameHost, tc.sameHost)
			}
		})
	}
}

// TestLinuxDeviceNumber: a device number is split as the kernel names it,
// also when its major or minor number needs more than eight bits.
func TestLinuxDeviceNumber(t *testing.T) {
	for dev, want := range map[uint64]string{
		0x103:                 "1:3",
		0xae0:                 "10:224",
		0xfd00:                "253:0",
		0x10fd02:              "253:258",
		0x1000_0000_0a05:      "4106:5",
		0xffff_ffff_ffff_ffff: "4294967295:4294967295",
	} {
		if got := linuxDeviceNumber(dev); got != want {
			t.Errorf("linuxDeviceNumber(%#x) = %q, want %q", dev, got, want)
		}
	}
}

// openedOf returns the generation of the TPM's transport and whether it is
// known to end on this host.
func openedOf(t *testing.T, tpm *TPM2) (uint64, bool) {
	t.Helper()
	generation, sameHost, _ := recordOf(t, tpm)
	return generation, sameHost
}

// recordOf returns all the TPM's transport says it was opened on.
func recordOf(t *testing.T, tpm *TPM2) (generation uint64, sameHost, software bool) {
	t.Helper()
	live, ok := tpm.Transport().(*liveTransport)
	if !ok {
		t.Fatalf("Transport = %T, want *liveTransport", tpm.Transport())
	}
	return live.Opened()
}

// openOn returns a TPM opened on cfg, whose connection and device are closed
// when the test ends.
func openOn(t *testing.T, cfg *Config) *TPM2 {
	t.Helper()
	tpm := &TPM2{config: cfg, logger: slog.New(slog.DiscardHandler)}
	if err := tpm.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if tpm.conn != nil {
			_ = tpm.conn.Close()
		}
		if tpm.device != nil {
			_ = tpm.device.Close()
		}
	})
	return tpm
}

// TestOpened_NamesWhatWasOpened: only the simulator and a TPM device are
// known to be on this host, and only the simulator and a TCP address are
// known to be software, also when the Config names another endpoint beside
// the one that is opened.
func TestOpened_NamesWhatWasOpened(t *testing.T) {
	original := simulatorOpener
	t.Cleanup(func() { simulatorOpener = original })
	simulatorOpener = func() (SimulatorInterface, error) { return &fakeSimulator{}, nil }
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	acceptAll(t, ln)
	addr := ln.Addr().String()

	for _, tc := range []struct {
		name     string
		cfg      *Config
		sameHost bool
		software bool
	}{
		{"device path", &Config{Device: deviceFile(t)}, true, false},
		{"simulator", &Config{UseSimulator: true}, true, true},
		{"simulator beside a socket path", &Config{UseSimulator: true, Device: "/run/swtpm/tpm.sock"}, true, true},
		{"Unix socket", &Config{Device: sockListener(t)}, false, false},
		{"command address", &Config{CommandAddress: addr, PlatformAddress: addr}, false, true},
		{"command address beside a device path", &Config{CommandAddress: addr, PlatformAddress: addr, Device: deviceFile(t)}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tpm := openOn(t, tc.cfg)
			// What is configured after the open says nothing of it.
			tc.cfg.UseSimulator, tc.cfg.CommandAddress = !tc.software, ""
			generation, sameHost, software := recordOf(t, tpm)
			if generation == 0 || sameHost != tc.sameHost || software != tc.software {
				t.Fatalf("Opened = %v, %v, %v; want a generation, %v and %v", generation, sameHost, software, tc.sameHost, tc.software)
			}
		})
	}

	t.Run("transport of the caller", func(t *testing.T) {
		first, sameHost := openedOf(t, bareTPM(&rcTransport{}))
		if first == 0 || sameHost {
			t.Fatalf("Opened = %v, %v; want a generation and false", first, sameHost)
		}
		if second, _ := openedOf(t, bareTPM(&rcTransport{})); second == first {
			t.Fatalf("two transports share generation %v", first)
		}
	})
}

// TestOpened_FollowsTheOpenTransport: a Config changed after the open, and an
// open that fails on it, leave the record of the transport that still
// answers; an open that succeeds replaces it.
func TestOpened_FollowsTheOpenTransport(t *testing.T) {
	for _, tc := range []struct {
		name         string
		from, to     func(*testing.T) string
		before       bool
		unreachable  string
		afterReplace bool
	}{
		{"socket to device file", sockListener, deviceFile, false, "tpmrm0", true},
		{"device file to socket", deviceFile, sockListener, true, "tpm.sock", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{Device: tc.from(t)}
			tpm := openOn(t, cfg)
			first, sameHost := openedOf(t, tpm)
			if sameHost != tc.before {
				t.Fatalf("sameHost after the first open = %v, want %v", sameHost, tc.before)
			}

			cfg.Device = tc.to(t)
			if generation, sameHost := openedOf(t, tpm); generation != first || sameHost != tc.before {
				t.Fatalf("Opened followed the Config before an open: %v, %v", generation, sameHost)
			}

			reachable := cfg.Device
			cfg.Device = filepath.Join(t.TempDir(), "missing", tc.unreachable)
			if err := tpm.Open(); err == nil {
				t.Fatal("Open on a missing path succeeded")
			}
			if generation, sameHost := openedOf(t, tpm); generation != first || sameHost != tc.before {
				t.Fatalf("a failed open changed the record: %v, %v", generation, sameHost)
			}

			cfg.Device = reachable
			if err := tpm.Open(); err != nil {
				t.Fatalf("Open: %v", err)
			}
			if generation, sameHost := openedOf(t, tpm); generation == 0 || generation == first || sameHost != tc.afterReplace {
				t.Fatalf("Opened after the reopen = %v, %v; want a new generation and %v", generation, sameHost, tc.afterReplace)
			}
		})
	}
}

// TestOpened_ForgottenByClose: a closed TPM is nowhere, for a holder of its
// transport too.
func TestOpened_ForgottenByClose(t *testing.T) {
	original := simulatorOpener
	t.Cleanup(func() { simulatorOpener = original })
	simulatorOpener = func() (SimulatorInterface, error) { return &fakeSimulator{}, nil }

	for name, cfg := range map[string]*Config{
		"device file": {Device: deviceFile(t)},
		"simulator":   {UseSimulator: true},
	} {
		t.Run(name, func(t *testing.T) {
			tpm := openOn(t, cfg)
			live, ok := tpm.Transport().(*liveTransport)
			if !ok {
				t.Fatalf("Transport = %T, want *liveTransport", tpm.Transport())
			}
			if err := tpm.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if opened, sameHost, software := live.Opened(); opened != 0 || sameHost || software {
				t.Fatalf("Opened after Close = %v, %v, %v; want 0, false, false", opened, sameHost, software)
			}
		})
	}
}

func TestPlatformAddressFor_IPv6(t *testing.T) {
	for cmd, want := range map[string]string{
		"127.0.0.1:2321":       "127.0.0.1:2322",
		"tpm:2321":             "tpm:2322",
		"[::1]:2321":           "[::1]:2322",
		"[fe80::1%eth0]:2421":  "[fe80::1%eth0]:2422",
		"not-a-host-port-pair": "not-a-host-port-pair",
	} {
		if got := platformAddressFor(cmd); got != want {
			t.Errorf("platformAddressFor(%q) = %q, want %q", cmd, got, want)
		}
	}
}

// TestOpen_TCPIPv6DerivesTheControlPort: Open on a bracketed IPv6 command
// address with no PlatformAddress dials the control channel on the next
// port, not on the command port.
func TestOpen_TCPIPv6DerivesTheControlPort(t *testing.T) {
	var cmd, plat net.Listener
	for range 20 {
		c, err := net.Listen("tcp", "[::1]:0")
		if err != nil {
			t.Skipf("no IPv6 loopback: %v", err)
		}
		port := c.Addr().(*net.TCPAddr).Port
		p, err := net.Listen("tcp", net.JoinHostPort("::1", strconv.Itoa(port+1)))
		if err != nil {
			_ = c.Close()
			continue
		}
		cmd, plat = c, p
		break
	}
	if cmd == nil {
		t.Skip("no two consecutive free IPv6 loopback ports")
	}
	acceptAll(t, cmd)
	platConns := make(chan struct{}, 4)
	t.Cleanup(func() { _ = plat.Close() })
	go func() {
		for {
			c, err := plat.Accept()
			if err != nil {
				return
			}
			platConns <- struct{}{}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()

	tpm := &TPM2{config: &Config{CommandAddress: cmd.Addr().String()}, logger: slog.Default()}
	if err := tpm.Open(); err != nil {
		t.Fatalf("Open on %s: %v", cmd.Addr(), err)
	}
	t.Cleanup(func() { _ = tpm.conn.Close() })
	select {
	case <-platConns:
	case <-time.After(5 * time.Second):
		t.Fatal("Open did not dial the control channel on the next port")
	}
}

// TestOpen_KeepsTheCallersTransport: a TPM built on a caller-supplied
// transport (a tenant vTPM's, whose Config copies the system TPM's) is
// not reopened on the system endpoint its Config names; Open refuses and
// leaves the tenant transport in place (#3348).
func TestOpen_KeepsTheCallersTransport(t *testing.T) {
	system, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	dialled := make(chan struct{}, 4)
	t.Cleanup(func() { _ = system.Close() })
	go func() {
		for {
			c, err := system.Accept()
			if err != nil {
				return
			}
			dialled <- struct{}{}
			_ = c.Close()
		}
	}()
	tenant, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	acceptAll(t, tenant)
	tenantTransport, err := OpenTCPTransport(tenant.Addr().String(), tenant.Addr().String())
	if err != nil {
		t.Fatalf("open tenant transport: %v", err)
	}
	t.Cleanup(func() { _ = tenantTransport.(io.Closer).Close() })

	// The tenant TPM's Config is a copy of the system TPM's.
	tpm := &TPM2{
		config:          &Config{CommandAddress: system.Addr().String(), PlatformAddress: system.Addr().String()},
		logger:          slog.Default(),
		transport:       tenantTransport,
		callerTransport: true,
	}
	if err := tpm.Open(); !errors.Is(err, errCallerSuppliedTransport) {
		t.Fatalf("Open on a caller-supplied transport = %v, want errCallerSuppliedTransport", err)
	}
	if tpm.transport != tenantTransport || tpm.conn != nil {
		t.Fatal("Open replaced the caller's tenant transport")
	}
	select {
	case <-dialled:
		t.Fatal("Open dialled the system TPM endpoint for a tenant TPM")
	case <-time.After(100 * time.Millisecond):
	}
}

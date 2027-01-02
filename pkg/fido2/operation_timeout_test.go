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

package fido2_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/fido2"
	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/pkg/fido2/virtualdevice"
	webauthnclient "github.com/jeremyhahn/go-xkms/pkg/webauthn/client"
)

// silentHID is an authenticator that accepts every packet and never answers.
type silentHID struct {
	closeOnce sync.Once
	closed    chan struct{}
}

func newSilentHID() *silentHID { return &silentHID{closed: make(chan struct{})} }

func (d *silentHID) Write(p []byte) (int, error) { return len(p), nil }

func (d *silentHID) Read([]byte) (int, error) {
	<-d.closed
	return 0, io.EOF
}

func (d *silentHID) Close() error {
	d.closeOnce.Do(func() { close(d.closed) })
	return nil
}

func (d *silentHID) Path() string         { return "silent-hid" }
func (d *silentHID) ProductID() uint16    { return 1 }
func (d *silentHID) VendorID() uint16     { return 1 }
func (d *silentHID) Product() string      { return "silent" }
func (d *silentHID) Manufacturer() string { return "go-xkms" }
func (d *silentHID) SerialNumber() string { return "0" }

// silentEnumerator finds one silentHID and opens a fresh handle to it.
type silentEnumerator struct{}

func (silentEnumerator) Enumerate(_, _ uint16) ([]fido2.HIDDevice, error) {
	return []fido2.HIDDevice{newSilentHID()}, nil
}

func (silentEnumerator) Open(string) (fido2.HIDDevice, error) { return newSilentHID(), nil }

// TestConfigTimeout_BoundsTheWaitForASilentKey proves Config.Timeout decides
// how long both ceremonies wait for a key that never answers. The clock is
// synctest's, so the waits are exact and take no real time.
func TestConfigTimeout_BoundsTheWaitForASilentKey(t *testing.T) {
	const origin = "https://kms.example.com"
	ceremonies := map[string]func(*testing.T, *webauthnclient.HardwareAdapter) error{
		"registration": func(t *testing.T, a *webauthnclient.HardwareAdapter) error {
			_, err := a.MakeCredential(t.Context(), &webauthnclient.CeremonyOptions{
				Origin: origin,
				OptionsJSON: []byte(`{"publicKey":{"challenge":"Y2hhbGxlbmdl","rp":{"id":"kms.example.com","name":"kms"},` +
					`"user":{"id":"dXNlcg","name":"alice","displayName":"Alice"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}}`),
			})
			return err
		},
		"assertion": func(t *testing.T, a *webauthnclient.HardwareAdapter) error {
			_, err := a.GetAssertion(t.Context(), &webauthnclient.CeremonyOptions{
				Origin:      origin,
				OptionsJSON: []byte(`{"publicKey":{"challenge":"Y2hhbGxlbmdl","rpId":"kms.example.com"}}`),
			})
			return err
		},
	}
	for name, ceremony := range ceremonies {
		for _, timeout := range []time.Duration{50 * time.Millisecond, 700 * time.Millisecond} {
			t.Run(name+"/"+timeout.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					cfg := fido2.DefaultConfig
					cfg.Timeout = timeout
					adapter, err := webauthnclient.NewHardwareAdapter(&cfg, silentEnumerator{})
					require.NoError(t, err)
					defer func() { assert.NoError(t, adapter.Close()) }()

					start := time.Now()
					err = ceremony(t, adapter)

					require.ErrorIs(t, err, fido2.ErrOperationTimeout)
					assert.Equal(t, timeout, time.Since(start))
				})
			})
		}
	}
}

const (
	// scriptedCID is the channel a scriptedHID hands out.
	scriptedCID = 0x01020304
	// exchangeTimeout is Config.Timeout in the tests of a timed-out exchange.
	exchangeTimeout = time.Second
	// cancelBound is the most a caller may wait past exchangeTimeout, the close
	// of the key included.
	cancelBound = 500 * time.Millisecond
)

// scriptedHID is an authenticator that records the packets it received and
// answers channel setup itself, and every other packet as its script says.
type scriptedHID struct {
	*silentHID
	input chan []byte

	script  func(k *scriptedHID, packet []byte)
	mute    bool          // answer nothing, channel setup included
	stallAt int32         // the write that blocks, counted from 1; 0 is none
	reads   atomic.Int32  // calls of Read
	release chan struct{} // closed to let that write finish

	cancelErr error         // what a write of CTAPHID_CANCEL fails with
	closeErr  error         // what Close returns
	closes    atomic.Int32  // calls of Close
	closing   chan struct{} // when non-nil, Close returns only once it is closed

	// fileClose makes Close behave as os.File does on a hidraw node: later
	// writes fail at once, a write already in the kernel runs to its end, and
	// the first Close waits for it.
	fileClose bool
	fileMu    sync.Mutex
	inKernel  int           // writes that have not returned, under fileMu
	drained   chan struct{} // non-nil once Close waits; closed by the last write
	freed     atomic.Bool   // the first Close has returned

	writes     atomic.Int32
	readers    atomic.Int32
	maxReaders atomic.Int32

	mu       sync.Mutex
	received [][]byte
}

func newScriptedHID(script func(k *scriptedHID, packet []byte)) *scriptedHID {
	return &scriptedHID{silentHID: newSilentHID(), input: make(chan []byte, 8), script: script, release: make(chan struct{})}
}

func (k *scriptedHID) Write(p []byte) (int, error) {
	if k.fileClose {
		if !k.enterKernel() {
			return 0, os.ErrClosed
		}
		defer k.leaveKernel()
	}
	if k.cancelErr != nil && p[4] == fido2.CTAPHID_CANCEL {
		return 0, k.cancelErr
	}
	switch stalls := k.writes.Add(1) == k.stallAt; {
	case stalls && k.fileClose:
		<-k.release
	case stalls:
		select {
		case <-k.release:
		case <-k.closed:
			return 0, io.ErrClosedPipe
		}
	}
	k.mu.Lock()
	k.received = append(k.received, bytes.Clone(p))
	k.mu.Unlock()
	switch {
	case k.mute:
	case p[4] == fido2.CTAPHID_INIT:
		setup := binary.BigEndian.AppendUint32(bytes.Clone(p[7:15]), scriptedCID)
		k.answer(fido2.CIDBroadcast, fido2.CTAPHID_INIT, append(setup, 2, 0, 0, 0, 4)...)
	case k.script != nil:
		k.script(k, p)
	}
	return len(p), nil
}

// enterKernel starts a write unless Close has begun.
func (k *scriptedHID) enterKernel() bool {
	k.fileMu.Lock()
	defer k.fileMu.Unlock()
	if k.drained != nil {
		return false
	}
	k.inKernel++
	return true
}

func (k *scriptedHID) leaveKernel() {
	k.fileMu.Lock()
	defer k.fileMu.Unlock()
	if k.inKernel--; k.inKernel == 0 && k.drained != nil {
		close(k.drained)
	}
}

func (k *scriptedHID) Close() error {
	k.closes.Add(1)
	if k.closing != nil {
		<-k.closing
	}
	if !k.fileClose {
		return errors.Join(k.silentHID.Close(), k.closeErr)
	}
	k.fileMu.Lock()
	if k.drained != nil {
		k.fileMu.Unlock()
		return os.ErrClosed
	}
	k.drained = make(chan struct{})
	if k.inKernel == 0 {
		close(k.drained)
	}
	k.fileMu.Unlock()

	err := k.silentHID.Close()
	<-k.drained
	k.freed.Store(true)
	return errors.Join(err, k.closeErr)
}

func (k *scriptedHID) Read(p []byte) (int, error) {
	k.reads.Add(1)
	k.maxReaders.Store(max(k.maxReaders.Load(), k.readers.Add(1)))
	defer k.readers.Add(-1)
	select {
	case packet := <-k.input:
		return copy(p, packet), nil
	case <-k.closed:
		return 0, io.EOF
	}
}

// answer queues a single-packet message to the host.
func (k *scriptedHID) answer(cid uint32, cmd byte, payload ...byte) {
	packet := make([]byte, fido2.HIDPacketSize)
	binary.BigEndian.PutUint32(packet, cid)
	packet[4], packet[6] = cmd, byte(len(payload))
	copy(packet[7:], payload)
	k.input <- packet
}

// commands returns the command or sequence byte of each packet received after
// channel setup.
func (k *scriptedHID) commands() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	var commands []byte
	for _, packet := range k.received {
		if packet[4] != fido2.CTAPHID_INIT {
			commands = append(commands, packet[4])
		}
	}
	return commands
}

// open sets up the channel to the key and closes the key with the test.
func (k *scriptedHID) open(t *testing.T) *fido2.CTAPHIDDevice {
	t.Helper()
	cfg := fido2.DefaultConfig
	cfg.Timeout = exchangeTimeout
	device, err := fido2.NewCTAPHIDDevice(k, &cfg)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, device.Close()) })
	return device
}

// finishWrite lets the stalled write end and waits until its writer has.
func (k *scriptedHID) finishWrite() {
	close(k.release)
	synctest.Wait()
}

// requireRefused asserts that the next command fails at once with the timeout
// and reaches neither the key nor a second reader.
func (k *scriptedHID) requireRefused(t *testing.T, device *fido2.CTAPHIDDevice) {
	t.Helper()
	writes, start := k.writes.Load(), time.Now()
	_, err := device.SendCBOR(fido2.CmdGetInfo, nil)
	require.ErrorIs(t, err, fido2.ErrOperationTimeout)
	assert.ErrorContains(t, err, "has not ended the previous request")
	assert.Zero(t, time.Since(start))
	assert.Equal(t, writes, k.writes.Load())
	assert.LessOrEqual(t, k.maxReaders.Load(), int32(1))
}

// cancelAnswering is the script of a key nobody touches: a command waits until
// the host cancels it. It answers getInfo.
func cancelAnswering(k *scriptedHID, packet []byte) {
	switch {
	case packet[4] == fido2.CTAPHID_CANCEL:
		k.answer(scriptedCID, fido2.CTAPHID_CBOR, fido2.StatusKeepaliveCancel)
	case packet[4] == fido2.CTAPHID_CBOR && packet[7] == fido2.CmdGetInfo:
		k.answer(scriptedCID, fido2.CTAPHID_CBOR, fido2.StatusOK, 0xA0)
	}
}

// TestSendCBOR_TimeoutCoversTheWrites proves a write that stalls does not keep
// the caller past the timeout, that the device is not used again, and that a
// command the key holds in full once the write finishes is cancelled there. Only
// when the last packet stalls does the caller wait on, within the bound: the key
// may hold the command then, and its answer may be on the way.
func TestSendCBOR_TimeoutCoversTheWrites(t *testing.T) {
	// Three packets: the initialization packet and continuations 0 and 1.
	request := map[int][]byte{1: make([]byte, 150)}
	cases := []struct {
		name     string
		stallAt  int32
		returns  time.Duration
		received []byte // once the stalled write has finished
	}{
		{"first packet", 2, exchangeTimeout, []byte{fido2.CTAPHID_CBOR}},
		{"later packet", 3, exchangeTimeout, []byte{fido2.CTAPHID_CBOR, 0}},
		{"last packet", 4, exchangeTimeout + cancelBound, []byte{fido2.CTAPHID_CBOR, 0, 1, fido2.CTAPHID_CANCEL}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				key := newScriptedHID(cancelAnswering)
				key.stallAt = tc.stallAt
				device := key.open(t)

				start := time.Now()
				_, err := device.SendCBOR(fido2.CmdMakeCredential, request)

				require.ErrorIs(t, err, fido2.ErrOperationTimeout)
				assert.Equal(t, tc.returns, time.Since(start))
				assert.NotContains(t, key.commands(), byte(fido2.CTAPHID_CANCEL))
				key.requireRefused(t, device)

				close(key.release)
				synctest.Wait()
				assert.Equal(t, tc.received, key.commands())
				key.requireRefused(t, device)
			})
		})
	}
}

// unclosedKey stays open for the next session, as a virtual key does: whatever
// still reads from it takes that session's replies.
type unclosedKey struct{ *scriptedHID }

func (unclosedKey) Close() error { return nil }

// TestSendCBOR_DeadlineBeforeTheLastPacket proves a command whose deadline ends
// just as its last packet is due either goes out in full and is cancelled, or
// leaves nobody reading, so that the next session gets its own replies. Writer
// and caller wake at the same instant, so the rounds see either one first.
func TestSendCBOR_DeadlineBeforeTheLastPacket(t *testing.T) {
	request := map[int][]byte{1: make([]byte, 150)} // three packets, as above
	cfg := fido2.DefaultConfig
	cfg.Timeout = exchangeTimeout
	for range 500 {
		synctest.Test(t, func(t *testing.T) {
			key := newScriptedHID(cancelAnswering)
			key.stallAt = 3 // channel setup, the first packet, the one before the last
			defer func() { require.NoError(t, key.Close()) }()
			device, err := fido2.NewCTAPHIDDevice(unclosedKey{key}, &cfg)
			require.NoError(t, err)
			reads := key.reads.Load()
			time.AfterFunc(exchangeTimeout, func() { close(key.release) })

			start := time.Now()
			_, err = device.SendCBOR(fido2.CmdMakeCredential, request)
			require.ErrorIs(t, err, fido2.ErrOperationTimeout)
			require.Equal(t, exchangeTimeout, time.Since(start))
			require.NoError(t, device.Close())
			synctest.Wait()

			if commands := key.commands(); len(commands) == 2 {
				require.Equal(t, reads, key.reads.Load(), "nothing answers a command that was not sent")
			} else {
				require.Equal(t, []byte{fido2.CTAPHID_CBOR, 0, 1, fido2.CTAPHID_CANCEL}, commands)
			}
			next, err := fido2.NewCTAPHIDDevice(unclosedKey{key}, &cfg)
			require.NoError(t, err, "the next session must get its own reply")
			info, err := next.SendCBOR(fido2.CmdGetInfo, nil)
			require.NoError(t, err)
			require.Equal(t, []byte{0xA0}, info)
		})
	}
}

// TestNewCTAPHIDDevice_TimeoutCoversChannelSetup proves a key that takes no
// packet, and one that answers none, fail channel setup at the timeout and
// are sent no cancel.
func TestNewCTAPHIDDevice_TimeoutCoversChannelSetup(t *testing.T) {
	for name, stallAt := range map[string]int32{"stalled write": 1, "no answer": 0} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				key := newScriptedHID(nil)
				key.mute, key.stallAt = true, stallAt
				cfg := fido2.DefaultConfig
				cfg.Timeout = exchangeTimeout

				start := time.Now()
				_, err := fido2.NewCTAPHIDDevice(key, &cfg)

				require.ErrorIs(t, err, fido2.ErrOperationTimeout)
				assert.Equal(t, exchangeTimeout, time.Since(start))
				synctest.Wait()
				assert.Empty(t, key.commands())
			})
		})
	}
}

// TestSendCBOR_TimeoutCancelsTheCommand proves a timed-out command is
// cancelled on its own channel, and that the next command on that channel gets
// its own answer rather than the cancelled one's.
func TestSendCBOR_TimeoutCancelsTheCommand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := newScriptedHID(cancelAnswering)
		device := key.open(t)

		start := time.Now()
		_, err := device.SendCBOR(fido2.CmdMakeCredential, nil)

		require.ErrorIs(t, err, fido2.ErrOperationTimeout)
		assert.Equal(t, exchangeTimeout, time.Since(start))
		require.Equal(t, []byte{fido2.CTAPHID_CBOR, fido2.CTAPHID_CANCEL}, key.commands())
		cancel := make([]byte, fido2.HIDPacketSize)
		binary.BigEndian.PutUint32(cancel, scriptedCID)
		cancel[4] = fido2.CTAPHID_CANCEL
		assert.Equal(t, cancel, key.received[len(key.received)-1])

		info, err := device.SendCBOR(fido2.CmdGetInfo, nil)
		require.NoError(t, err)
		assert.Equal(t, []byte{0xA0}, info)
		assert.Equal(t, int32(1), key.maxReaders.Load())
	})
}

// TestSendCommand_CancelsNothingElse proves a command that was answered and a
// command that is not CTAPHID_CBOR are followed by no cancel.
func TestSendCommand_CancelsNothingElse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := newScriptedHID(cancelAnswering)
		device := key.open(t)

		_, err := device.SendCBOR(fido2.CmdGetInfo, nil)
		require.NoError(t, err)
		start := time.Now()
		_, err = device.Ping([]byte("ping"))
		require.ErrorIs(t, err, fido2.ErrOperationTimeout)

		assert.Equal(t, exchangeTimeout, time.Since(start))
		synctest.Wait()
		assert.Equal(t, []byte{fido2.CTAPHID_CBOR, fido2.CTAPHID_PING}, key.commands())
		key.requireRefused(t, device)
	})
}

// TestSendCBOR_KeyThatIgnoresTheCancel proves such a key delays the caller by
// a bounded time, and that its channel serves again only after the late answer
// has been read.
func TestSendCBOR_KeyThatIgnoresTheCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := newScriptedHID(func(k *scriptedHID, packet []byte) {
			if packet[4] != fido2.CTAPHID_CANCEL {
				cancelAnswering(k, packet)
			}
		})
		device := key.open(t)

		start := time.Now()
		_, err := device.SendCBOR(fido2.CmdMakeCredential, nil)

		require.ErrorIs(t, err, fido2.ErrOperationTimeout)
		assert.LessOrEqual(t, time.Since(start), exchangeTimeout+cancelBound)
		key.requireRefused(t, device)

		key.answer(scriptedCID, fido2.CTAPHID_CBOR, fido2.StatusOK, 0xA1, 0x01, 0x01)
		synctest.Wait()
		info, err := device.SendCBOR(fido2.CmdGetInfo, nil)
		require.NoError(t, err)
		assert.Equal(t, []byte{0xA0}, info)
	})
}

// TestSendCBOR_CancelWriteStalls proves sending the cancel is bounded too.
func TestSendCBOR_CancelWriteStalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := newScriptedHID(cancelAnswering)
		key.stallAt = 3 // channel setup, the command, the cancel
		device := key.open(t)
		defer key.finishWrite() // Close leaves the device to the writer until then

		start := time.Now()
		_, err := device.SendCBOR(fido2.CmdMakeCredential, nil)

		require.ErrorIs(t, err, fido2.ErrOperationTimeout)
		assert.LessOrEqual(t, time.Since(start), exchangeTimeout+cancelBound)
		key.requireRefused(t, device)
	})
}

// touchPresence is the user of a virtual key: they ignore the first prompts
// and touch the key at a later one, or once touch is closed.
type touchPresence struct {
	ignore  atomic.Int32
	prompts atomic.Int32
	touch   chan struct{}
}

func (p *touchPresence) RequestUserPresence(ctx context.Context, _ *authenticator.UserPresenceRequest) (*authenticator.UserPresenceResult, error) {
	p.prompts.Add(1)
	if p.ignore.Add(-1) >= 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-p.touch:
		}
	}
	return &authenticator.UserPresenceResult{Approved: true}, nil
}

func (p *touchPresence) RequestUserVerification(context.Context, *authenticator.UserVerificationRequest) (*authenticator.UserVerificationResult, error) {
	return nil, authenticator.ErrUserVerificationDenied
}

// newVirtualKey returns an enumerator that finds one virtual key, whose user
// is presence and whose credentials are in storage.
func newVirtualKey(t *testing.T, presence *touchPresence, storage *authenticator.MemoryStorage) *virtualdevice.NativeVirtualDeviceEnumerator {
	t.Helper()
	device, err := virtualdevice.NewNativeVirtualDevice(&virtualdevice.NativeVirtualDeviceConfig{
		EnablePIN: true, EnableHMACSecret: true, EnableResidentKey: true, RequireUserPresence: true,
		UserPresenceHandler: presence, Storage: storage,
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, device.Close()) })
	enumerator := virtualdevice.NewNativeVirtualDeviceEnumerator()
	require.NoError(t, enumerator.RegisterDevice(device))
	return enumerator
}

// TestMakeCredential_TouchAfterTheTimeoutCreatesNothing proves a registration
// the caller gave up is over on the key: touching it later stores nothing.
func TestMakeCredential_TouchAfterTheTimeoutCreatesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		presence, storage := &touchPresence{touch: make(chan struct{})}, authenticator.NewMemoryStorage()
		presence.ignore.Store(1)
		cfg := fido2.DefaultConfig
		cfg.Timeout = exchangeTimeout
		adapter, err := webauthnclient.NewHardwareAdapter(&cfg, newVirtualKey(t, presence, storage))
		require.NoError(t, err)
		defer func() { assert.NoError(t, adapter.Close()) }()
		register := func() error {
			_, err := adapter.MakeCredential(t.Context(), &webauthnclient.CeremonyOptions{
				Origin: "https://kms.example.com",
				OptionsJSON: []byte(`{"publicKey":{"challenge":"Y2hhbGxlbmdl","rp":{"id":"kms.example.com","name":"kms"},` +
					`"user":{"id":"dXNlcg","name":"alice","displayName":"Alice"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}}`),
			})
			return err
		}

		require.ErrorIs(t, register(), fido2.ErrOperationTimeout)
		require.Equal(t, int32(1), presence.prompts.Load())
		close(presence.touch)
		synctest.Wait()

		stored, err := storage.Count()
		require.NoError(t, err)
		assert.Zero(t, stored)

		require.NoError(t, register(), "the key must serve the next registration")
		stored, err = storage.Count()
		require.NoError(t, err)
		assert.Equal(t, 1, stored)
	})
}

// cancelDeafEnumerator opens its virtual key as one that ignores a cancel.
type cancelDeafEnumerator struct {
	*virtualdevice.NativeVirtualDeviceEnumerator
}

type cancelDeafKey struct{ fido2.HIDDevice }

func (k cancelDeafKey) Write(p []byte) (int, error) {
	if p[4] == fido2.CTAPHID_CANCEL {
		return len(p), nil
	}
	return k.HIDDevice.Write(p)
}

func (e cancelDeafEnumerator) Open(path string) (fido2.HIDDevice, error) {
	device, err := e.NativeVirtualDeviceEnumerator.Open(path)
	return cancelDeafKey{device}, err
}

// TestDeriveHMACSecret_RetriesAfterATimeout proves the three attempts: a key
// that answers the cancel serves the third with that attempt's own answer, and
// a key that ignores it leaves the caller with the timeout, prompted once.
func TestDeriveHMACSecret_RetriesAfterATimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		presence := &touchPresence{touch: make(chan struct{})}
		enumerator := newVirtualKey(t, presence, authenticator.NewMemoryStorage())
		cfg := fido2.DefaultConfig
		cfg.Timeout = exchangeTimeout
		handler, err := fido2.NewHandler(&cfg, enumerator)
		require.NoError(t, err)
		enrolled, err := handler.EnrollKey(&fido2.EnrollmentConfig{
			RelyingParty: fido2.RelyingParty{ID: "kms.example.com", Name: "kms"},
			User:         fido2.User{ID: []byte("alice"), Name: "alice", DisplayName: "Alice"},
		})
		require.NoError(t, err)
		derive := &fido2.AuthenticationConfig{
			RelyingPartyID: "kms.example.com", CredentialID: enrolled.CredentialID, Salt: bytes.Repeat([]byte{7}, 32),
		}
		want, err := handler.DeriveHMACSecret(derive)
		require.NoError(t, err)

		presence.prompts.Store(0)
		presence.ignore.Store(2)
		got, err := handler.DeriveHMACSecret(derive)
		require.NoError(t, err)
		assert.Equal(t, want.HMACSecret, got.HMACSecret)
		assert.Equal(t, int32(3), presence.prompts.Load())

		deaf, err := fido2.NewHandler(&cfg, cancelDeafEnumerator{enumerator})
		require.NoError(t, err)
		presence.prompts.Store(0)
		presence.ignore.Store(3)
		start := time.Now()
		_, err = deaf.DeriveHMACSecret(derive)
		require.ErrorIs(t, err, fido2.ErrOperationTimeout)
		// The two retries are refused at once, each after its pause.
		assert.LessOrEqual(t, time.Since(start), exchangeTimeout+cancelBound+2*cfg.RetryDelay)
		assert.Equal(t, int32(1), presence.prompts.Load())
	})
}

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
	"encoding/binary"
	"errors"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/fido2"
)

// scriptedEnumerator finds one key and opens it as key.
type scriptedEnumerator struct{ key *scriptedHID }

func (e scriptedEnumerator) Enumerate(_, _ uint16) ([]fido2.HIDDevice, error) {
	return []fido2.HIDDevice{newSilentHID()}, nil
}

func (e scriptedEnumerator) Open(string) (fido2.HIDDevice, error) { return e.key, nil }

// register runs a whole registration with key, its teardown included.
func register(t *testing.T, key *scriptedHID) error {
	t.Helper()
	cfg := fido2.DefaultConfig
	cfg.Timeout = exchangeTimeout
	handler, err := fido2.NewHandler(&cfg, scriptedEnumerator{key})
	require.NoError(t, err)
	_, err = handler.RegisterWebAuthn(fido2.WebAuthnRegistrationOptions{
		Challenge: []byte("challenge"), Origin: "https://kms.example.com",
		RPID: "kms.example.com", RPName: "kms",
		UserID: []byte("alice"), UserName: "alice", UserDisplayName: "Alice",
	})
	return err
}

// registrationWrites returns the number of packets, channel setup included,
// that a registration writes before its cancel.
func registrationWrites(t *testing.T) int32 {
	t.Helper()
	var writes int32
	synctest.Test(t, func(t *testing.T) {
		key := newScriptedHID(cancelAnswering)
		require.ErrorIs(t, register(t, key), fido2.ErrOperationTimeout)
		commands := key.commands()
		require.Equal(t, byte(fido2.CTAPHID_CANCEL), commands[len(commands)-1])
		writes = int32(len(commands))
	})
	require.Greater(t, writes, int32(3), "a MakeCredential request takes several packets")
	return writes
}

// TestRegisterWebAuthn_StalledWriteAndTeardown proves a registration returns in
// time whichever of its writes stalls, although closing the device waits for
// that write. The device stays open until the writer is done with it, so a
// request the key holds in full is cancelled however late its last packet goes
// out, and it is closed after that.
func TestRegisterWebAuthn_StalledWriteAndTeardown(t *testing.T) {
	last := registrationWrites(t)
	cases := []struct {
		name    string
		stallAt int32
		cancels bool
	}{
		{"channel setup", 1, false},
		{"first packet of the request", 3, false},
		{"last packet of the request", last, true},
		{"cancel", last + 1, true},
	}
	for _, tc := range cases {
		for name, releaseAfter := range map[string]time.Duration{
			"during the teardown": exchangeTimeout + cancelBound/4,
			"after the command":   time.Minute,
		} {
			t.Run(tc.name+"/write ends "+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					key := newScriptedHID(cancelAnswering)
					key.stallAt, key.fileClose = tc.stallAt, true
					start := time.Now()
					time.AfterFunc(releaseAfter, func() { close(key.release) })

					err := register(t, key)

					require.ErrorIs(t, err, fido2.ErrOperationTimeout)
					assert.LessOrEqual(t, time.Since(start), exchangeTimeout+cancelBound)

					time.Sleep(releaseAfter)
					synctest.Wait()
					assert.True(t, key.freed.Load(), "the device must be closed in the end")
					assert.Equal(t, int32(1), key.closes.Load(), "the device must be closed once")
					if tc.cancels {
						commands := key.commands()
						assert.Len(t, commands, int(last))
						assert.Equal(t, byte(fido2.CTAPHID_CANCEL), commands[len(commands)-1])
					} else {
						assert.NotContains(t, key.commands(), byte(fido2.CTAPHID_CANCEL))
					}
				})
			})
		}
	}
}

// TestClose_ReportsADeviceStillInUse proves Close tells its caller when it
// leaves a device open for a stalled writer, and closes it once that has ended.
func TestClose_ReportsADeviceStillInUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := newScriptedHID(cancelAnswering)
		key.stallAt, key.fileClose = 2, true
		cfg := fido2.DefaultConfig
		cfg.Timeout = exchangeTimeout
		device, err := fido2.NewCTAPHIDDevice(key, &cfg)
		require.NoError(t, err)
		_, err = device.SendCBOR(fido2.CmdMakeCredential, nil)
		require.ErrorIs(t, err, fido2.ErrOperationTimeout)

		err = device.Close()
		require.ErrorIs(t, err, fido2.ErrOperationTimeout)
		assert.ErrorContains(t, err, "stalled write")
		assert.False(t, key.freed.Load())

		key.finishWrite()
		assert.True(t, key.freed.Load())
		assert.Equal(t, []byte{fido2.CTAPHID_CBOR, fido2.CTAPHID_CANCEL}, key.commands())
	})
}

// TestStalledSetup_ClosesTheKeyOnce proves every ceremony leaves the close of a
// key whose channel setup stalls to NewCTAPHIDDevice.
func TestStalledSetup_ClosesTheKeyOnce(t *testing.T) {
	ceremonies := map[string]func(h *fido2.FIDO2Handler) error{
		"registration": func(h *fido2.FIDO2Handler) error {
			_, err := h.RegisterWebAuthn(fido2.WebAuthnRegistrationOptions{
				Challenge: []byte("challenge"), Origin: "https://kms.example.com", RPID: "kms.example.com"})
			return err
		},
		"assertion": func(h *fido2.FIDO2Handler) error {
			_, err := h.AuthenticateWebAuthn(fido2.WebAuthnAuthenticationOptions{
				Challenge: []byte("challenge"), Origin: "https://kms.example.com", RPID: "kms.example.com"})
			return err
		},
		"hmac-secret": func(h *fido2.FIDO2Handler) error {
			_, err := h.EnrollKey(fido2.DefaultEnrollmentConfig("alice"))
			return err
		},
	}
	for name, ceremony := range ceremonies {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				key := newScriptedHID(cancelAnswering)
				key.stallAt, key.fileClose = 1, true
				cfg := fido2.DefaultConfig
				cfg.Timeout = exchangeTimeout
				handler, err := fido2.NewHandler(&cfg, scriptedEnumerator{key})
				require.NoError(t, err)

				start := time.Now()
				require.ErrorIs(t, ceremony(handler), fido2.ErrOperationTimeout)
				assert.Equal(t, exchangeTimeout+cancelBound, time.Since(start))
				assert.False(t, key.freed.Load())

				key.finishWrite()
				assert.True(t, key.freed.Load())
				assert.Equal(t, int32(1), key.closes.Load())
			})
		})
	}
}

// TestClose_RepeatedIsOneClose proves every Close of a device is the same
// close: calls during a stall start no further one, and a call after it returns
// its result.
func TestClose_RepeatedIsOneClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := newScriptedHID(cancelAnswering)
		key.stallAt, key.closeErr = 3, errors.New("raw close failed") // channel setup, the command, the cancel
		cfg := fido2.DefaultConfig
		cfg.Timeout = exchangeTimeout
		device, err := fido2.NewCTAPHIDDevice(key, &cfg)
		require.NoError(t, err)
		_, err = device.SendCBOR(fido2.CmdMakeCredential, nil)
		require.ErrorIs(t, err, fido2.ErrOperationTimeout)

		for range 3 {
			start := time.Now()
			require.ErrorIs(t, device.Close(), fido2.ErrOperationTimeout)
			assert.Zero(t, time.Since(start), "the bound has passed")
		}
		assert.Zero(t, key.closes.Load(), "the stalled writer still has the device")

		key.finishWrite()
		for range 2 {
			require.ErrorIs(t, device.Close(), key.closeErr)
		}
		assert.Equal(t, int32(1), key.closes.Load())
	})
}

// TestClose_KeepsItsDeadline proves the bound covers the close of the device
// itself, not only the wait for a stalled writer, and that a later Close waits
// for the same close and returns its result.
func TestClose_KeepsItsDeadline(t *testing.T) {
	ignoreCancel := func(k *scriptedHID, packet []byte) {
		if packet[4] != fido2.CTAPHID_CANCEL {
			cancelAnswering(k, packet)
		}
	}
	const closeEndsAfter = cancelBound / 4 // from the start of the later Close
	cases := map[string]struct {
		script       func(k *scriptedHID, packet []byte)
		stallAt      int32
		releaseAfter time.Duration // from the start of the command
		cmd          byte
		idle         time.Duration // between the command and Close
		closeTakes   time.Duration // the most Close may take
	}{
		"the write ends before the deadline": {script: cancelAnswering, stallAt: 2,
			releaseAfter: exchangeTimeout + cancelBound/2, cmd: fido2.CmdMakeCredential, closeTakes: cancelBound / 2},
		"the read timed out": {script: cancelAnswering, cmd: fido2.CmdMakeCredential, closeTakes: cancelBound},
		"the read timed out long ago": {script: cancelAnswering, cmd: fido2.CmdMakeCredential,
			idle: time.Minute, closeTakes: cancelBound},
		"the key ignored the cancel": {script: ignoreCancel, cmd: fido2.CmdMakeCredential, closeTakes: cancelBound},
		"no command timed out":       {script: cancelAnswering, cmd: fido2.CmdGetInfo, closeTakes: cancelBound},
		"the last command is long over": {script: cancelAnswering, cmd: fido2.CmdGetInfo,
			idle: exchangeTimeout + cancelBound - time.Millisecond, closeTakes: cancelBound},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				key := newScriptedHID(tc.script)
				key.stallAt, key.closing, key.closeErr = tc.stallAt, make(chan struct{}), errors.New("raw close failed")
				cfg := fido2.DefaultConfig
				cfg.Timeout = exchangeTimeout
				device, err := fido2.NewCTAPHIDDevice(key, &cfg)
				require.NoError(t, err)
				if tc.stallAt > 0 {
					time.AfterFunc(tc.releaseAfter, func() { close(key.release) })
				}
				_, err = device.SendCBOR(tc.cmd, nil)
				if tc.cmd == fido2.CmdMakeCredential {
					require.ErrorIs(t, err, fido2.ErrOperationTimeout)
				} else {
					require.NoError(t, err)
				}
				time.Sleep(tc.idle)

				start := time.Now()
				blocked := time.AfterFunc(time.Hour, func() { close(key.closing) }) // so that a lost bound fails, not hangs
				err = device.Close()
				require.ErrorIs(t, err, fido2.ErrOperationTimeout)
				assert.NotContains(t, err.Error(), "stalled write", "no write is stalled any more")
				assert.Equal(t, tc.closeTakes, time.Since(start))

				blocked.Reset(closeEndsAfter)
				start = time.Now()
				require.ErrorIs(t, device.Close(), key.closeErr)
				assert.Equal(t, closeEndsAfter, time.Since(start))
				assert.Equal(t, int32(1), key.closes.Load())
			})
		})
	}
}

// TestSendCBOR_AfterCloseWritesNothing proves no command reaches a key once its
// close has started, although the device still takes packets, and that a stalled
// writer still sends the cancel it owes.
func TestSendCBOR_AfterCloseWritesNothing(t *testing.T) {
	refused := func(t *testing.T, key *scriptedHID, device *fido2.CTAPHIDDevice) {
		t.Helper()
		writes := key.writes.Load()
		_, err := device.SendCBOR(fido2.CmdGetInfo, nil)
		require.ErrorContains(t, err, "has been closed")
		_, err = device.Ping([]byte("ping"))
		require.ErrorContains(t, err, "has been closed")
		assert.Equal(t, writes, key.writes.Load())
	}
	t.Run("the device is still closing", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			key := newScriptedHID(cancelAnswering)
			key.closing = make(chan struct{})
			device := key.open(t)
			_, err := device.SendCBOR(fido2.CmdGetInfo, nil)
			require.NoError(t, err)

			require.ErrorIs(t, device.Close(), fido2.ErrOperationTimeout)
			refused(t, key, device)

			close(key.closing)
			require.NoError(t, device.Close())
			refused(t, key, device)
		})
	})
	t.Run("the first Close still waits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			key := newScriptedHID(cancelAnswering)
			key.closing = make(chan struct{})
			device := key.open(t)
			closed := make(chan error)
			go func() { closed <- device.Close() }()

			// Not synctest.Wait: it would order the two calls for the race detector.
			time.Sleep(cancelBound / 2)
			refused(t, key, device)

			close(key.closing)
			require.NoError(t, <-closed)
		})
	})
	t.Run("a write is stalled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			key := newScriptedHID(cancelAnswering)
			key.stallAt = 2 // channel setup, the command
			device := key.open(t)
			_, err := device.SendCBOR(fido2.CmdMakeCredential, nil)
			require.ErrorIs(t, err, fido2.ErrOperationTimeout)

			require.ErrorIs(t, device.Close(), fido2.ErrOperationTimeout)
			refused(t, key, device)

			key.finishWrite()
			assert.Equal(t, []byte{fido2.CTAPHID_CBOR, fido2.CTAPHID_CANCEL}, key.commands())
		})
	})
}

// TestSendCBOR_RacesClose proves a command and a Close that start together have
// an order: the command is refused and writes nothing, or it came first.
func TestSendCBOR_RacesClose(t *testing.T) {
	for range 200 {
		key := newScriptedHID(cancelAnswering)
		device := key.open(t)
		start, closed := make(chan struct{}), make(chan error)
		go func() {
			<-start
			closed <- device.Close()
		}()

		close(start)
		_, err := device.SendCBOR(fido2.CmdGetInfo, nil)
		require.NoError(t, <-closed)

		if err != nil && strings.Contains(err.Error(), "has been closed") {
			assert.Empty(t, key.commands(), "a refused command must not reach the key")
		} else {
			assert.Equal(t, []byte{fido2.CTAPHID_CBOR}, key.commands())
		}
	}
}

// marshalFunc is a request that encodes itself by a call.
type marshalFunc func() ([]byte, error)

func (f marshalFunc) MarshalCBOR() ([]byte, error) { return f() }

// TestSendCBOR_ClosedDeviceEncodesNothing proves a closed device refuses a
// request before it encodes it, and refuses one whose encoding a close overtook.
func TestSendCBOR_ClosedDeviceEncodesNothing(t *testing.T) {
	closedKey := func(t *testing.T) (*scriptedHID, *fido2.CTAPHIDDevice) {
		t.Helper()
		key := newScriptedHID(cancelAnswering)
		device := key.open(t)
		require.NoError(t, device.Close())
		return key, device
	}
	t.Run("a value that cannot be encoded", func(t *testing.T) {
		key, device := closedKey(t)
		_, err := device.SendCBOR(fido2.CmdGetInfo, make(chan int))
		require.ErrorContains(t, err, "has been closed")
		assert.Empty(t, key.commands())
	})
	t.Run("a marshaler", func(t *testing.T) {
		key, device := closedKey(t)
		calls := 0
		_, err := device.SendCBOR(fido2.CmdGetInfo, marshalFunc(func() ([]byte, error) {
			calls++
			return []byte{0xA0}, nil
		}))
		require.ErrorContains(t, err, "has been closed")
		assert.Zero(t, calls, "the request must not be encoded")
		assert.Empty(t, key.commands())
	})
	t.Run("a close during the encoding", func(t *testing.T) {
		key := newScriptedHID(cancelAnswering)
		device := key.open(t)
		_, err := device.SendCBOR(fido2.CmdGetInfo, marshalFunc(func() ([]byte, error) {
			return []byte{0xA0}, device.Close()
		}))
		require.ErrorContains(t, err, "has been closed")
		assert.Empty(t, key.commands())
	})
}

// TestClose_HealthyKeyIsGivenTime proves a deadline that has passed is not held
// against a key that closes without delay, whatever its last command came to.
func TestClose_HealthyKeyIsGivenTime(t *testing.T) {
	const closeTakes = cancelBound / 10
	for name, cmd := range map[string]byte{
		"timed-out command": fido2.CmdMakeCredential,
		"answered command":  fido2.CmdGetInfo,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				key := newScriptedHID(cancelAnswering)
				key.closing = make(chan struct{})
				device := key.open(t)
				_, err := device.SendCBOR(cmd, nil)
				if cmd == fido2.CmdMakeCredential {
					require.ErrorIs(t, err, fido2.ErrOperationTimeout)
				} else {
					require.NoError(t, err)
				}

				time.Sleep(time.Minute)
				time.AfterFunc(closeTakes, func() { close(key.closing) })
				require.NoError(t, device.Close())
			})
		})
	}
}

// TestSendCBOR_LastWriteReturnsLate proves the caller gets the answer of a key
// that completed the command although the write of its last packet had not
// returned at the timeout, and that one deadline bounds the wait for it.
func TestSendCBOR_LastWriteReturnsLate(t *testing.T) {
	const releaseAfter = exchangeTimeout + cancelBound/2
	created := []byte{0xA1, 0x01, 0x01}
	complete := func(k *scriptedHID) {
		k.answer(scriptedCID, fido2.CTAPHID_CBOR, append([]byte{fido2.StatusOK}, created...)...)
	}
	cases := map[string]struct {
		answerAfter time.Duration // before the write returns
		onReceipt   bool          // or as it returns
		returns     time.Duration
	}{
		"answer before the timeout": {answerAfter: exchangeTimeout / 2, returns: exchangeTimeout},
		"answer after the timeout":  {answerAfter: exchangeTimeout + cancelBound/4, returns: exchangeTimeout + cancelBound/4},
		"answer with the write":     {onReceipt: true, returns: releaseAfter},
		"no answer":                 {returns: exchangeTimeout + cancelBound},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				key := newScriptedHID(func(k *scriptedHID, packet []byte) {
					if tc.onReceipt && packet[4] == fido2.CTAPHID_CBOR {
						complete(k)
					}
				})
				key.stallAt = 2 // channel setup, the command
				device := key.open(t)
				if tc.answerAfter > 0 {
					time.AfterFunc(tc.answerAfter, func() { complete(key) })
				}
				time.AfterFunc(releaseAfter, func() { close(key.release) })

				start := time.Now()
				got, err := device.SendCBOR(fido2.CmdMakeCredential, nil)

				assert.Equal(t, tc.returns, time.Since(start))
				if name == "no answer" {
					require.ErrorIs(t, err, fido2.ErrOperationTimeout)
				} else {
					require.NoError(t, err)
					assert.Equal(t, created, got)
				}
				key.requireRefused(t, device)
			})
		})
	}
}

// TestSendCBOR_CancelWriteFails proves a cancel the device refuses costs the
// caller no answer, and that the channel serves no further command, also after
// that answer has been read.
func TestSendCBOR_CancelWriteFails(t *testing.T) {
	created := []byte{0xA1, 0x01, 0x01}
	for name, answerAfter := range map[string]time.Duration{
		"answer within the bound": exchangeTimeout + cancelBound/2,
		"answer after the bound":  exchangeTimeout + 2*cancelBound,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				key := newScriptedHID(cancelAnswering)
				key.cancelErr = syscall.EIO
				device := key.open(t)
				time.AfterFunc(answerAfter, func() {
					key.answer(scriptedCID, fido2.CTAPHID_CBOR, append([]byte{fido2.StatusOK}, created...)...)
				})

				start := time.Now()
				got, err := device.SendCBOR(fido2.CmdMakeCredential, nil)
				if answerAfter <= exchangeTimeout+cancelBound {
					require.NoError(t, err)
					assert.Equal(t, created, got)
					assert.Equal(t, answerAfter, time.Since(start))
				} else {
					require.ErrorIs(t, err, fido2.ErrOperationTimeout)
					assert.Equal(t, exchangeTimeout+cancelBound, time.Since(start))
				}

				time.Sleep(2 * cancelBound)
				synctest.Wait()
				require.Zero(t, len(key.input), "the answer must have been read")
				writes := key.writes.Load()
				_, err = device.SendCBOR(fido2.CmdGetInfo, nil)
				require.ErrorIs(t, err, fido2.ErrOperationTimeout)
				assert.ErrorContains(t, err, "could not be cancelled")
				assert.Equal(t, writes, key.writes.Load())
			})
		})
	}
}

// TestSendCBOR_AnswerThatBeatsTheCancel proves the caller gets the answer of a
// key that completed the command just before the cancel reached it, also when
// the cancel does not go out.
func TestSendCBOR_AnswerThatBeatsTheCancel(t *testing.T) {
	created := []byte{0xA1, 0x01, 0x01}
	t.Run("cancel sent", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			key := newScriptedHID(func(k *scriptedHID, packet []byte) {
				if packet[4] == fido2.CTAPHID_CANCEL {
					k.answer(scriptedCID, fido2.CTAPHID_CBOR, append([]byte{fido2.StatusOK}, created...)...)
					return
				}
				cancelAnswering(k, packet)
			})
			device := key.open(t)

			got, err := device.SendCBOR(fido2.CmdMakeCredential, nil)
			require.NoError(t, err)
			assert.Equal(t, created, got)

			info, err := device.SendCBOR(fido2.CmdGetInfo, nil)
			require.NoError(t, err)
			assert.Equal(t, []byte{0xA0}, info)
		})
	})
	t.Run("cancel stalled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			key := newScriptedHID(cancelAnswering)
			key.stallAt = 3 // channel setup, the command, the cancel
			device := key.open(t)
			defer key.finishWrite()
			time.AfterFunc(exchangeTimeout+cancelBound/4, func() {
				key.answer(scriptedCID, fido2.CTAPHID_CBOR, append([]byte{fido2.StatusOK}, created...)...)
			})

			got, err := device.SendCBOR(fido2.CmdMakeCredential, nil)
			require.NoError(t, err)
			assert.Equal(t, created, got)
			key.requireRefused(t, device)
		})
	})
}

// TestSendCBOR_ResponseNotReadToItsEnd proves the channel serves no further
// command once a reader stopped before the final response, so that a later
// command cannot return the answer of an earlier one. A first packet that is no
// response to the command, and an error that carries no code, are not final.
func TestSendCBOR_ResponseNotReadToItsEnd(t *testing.T) {
	const otherCID = scriptedCID + 1
	packet := func(cid uint32, header ...byte) []byte {
		p := make([]byte, fido2.HIDPacketSize)
		binary.BigEndian.PutUint32(p, cid)
		copy(p[4:], header)
		return p
	}
	cases := map[string][][]byte{
		"short packet":                {packet(scriptedCID, fido2.CTAPHID_CBOR, 0, 1)[:10]},
		"packet of another channel":   {packet(otherCID, fido2.CTAPHID_CBOR, 0, 1)},
		"stray continuation":          {packet(scriptedCID, 0)},
		"response to another command": {packet(scriptedCID, fido2.CTAPHID_PING, 0, 1)},
		"error without a code":        {packet(scriptedCID, fido2.CTAPHID_ERROR, 0, 0, 0x06)},
		"error of two bytes":          {packet(scriptedCID, fido2.CTAPHID_ERROR, 0, 2, 0x06)},
		"short continuation":          {packet(scriptedCID, fido2.CTAPHID_CBOR, 0, 100), packet(scriptedCID, 0)[:10]},
		"continuation of another channel": {
			packet(scriptedCID, fido2.CTAPHID_CBOR, 0, 100), packet(otherCID, 0)},
		"continuation out of sequence": {
			packet(scriptedCID, fido2.CTAPHID_CBOR, 0, 100), packet(scriptedCID, 1)},
	}
	for name, packets := range cases {
		for when, trigger := range map[string]byte{
			"before the timeout": fido2.CTAPHID_CBOR,
			"after the timeout":  fido2.CTAPHID_CANCEL,
		} {
			t.Run(name+"/"+when, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					key := newScriptedHID(func(k *scriptedHID, p []byte) {
						if p[4] == trigger {
							for _, packet := range packets {
								k.input <- packet
							}
						}
					})
					device := key.open(t)
					_, err := device.SendCBOR(fido2.CmdMakeCredential, nil)
					require.Error(t, err)

					key.answer(scriptedCID, fido2.CTAPHID_CBOR, fido2.StatusOK, 0xA1, 0x01, 0x01)
					writes := key.writes.Load()
					got, err := device.SendCBOR(fido2.CmdGetInfo, nil)

					require.ErrorContains(t, err, "previous")
					assert.Nil(t, got)
					assert.Equal(t, writes, key.writes.Load())
					if trigger == fido2.CTAPHID_CANCEL {
						assert.ErrorIs(t, err, fido2.ErrOperationTimeout)
					} else {
						assert.NotErrorIs(t, err, fido2.ErrOperationTimeout)
					}
				})
			})
		}
	}
}

// TestSendCBOR_ErrorResponseEndsTheCommand proves a CTAPHID_ERROR is a final
// response: the channel serves the next command.
func TestSendCBOR_ErrorResponseEndsTheCommand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := newScriptedHID(func(k *scriptedHID, packet []byte) {
			if packet[7] == fido2.CmdMakeCredential {
				k.answer(scriptedCID, fido2.CTAPHID_ERROR, 0x06)
				return
			}
			cancelAnswering(k, packet)
		})
		device := key.open(t)

		_, err := device.SendCBOR(fido2.CmdMakeCredential, nil)
		require.ErrorContains(t, err, "CTAPHID error: 0x06")
		info, err := device.SendCBOR(fido2.CmdGetInfo, nil)
		require.NoError(t, err)
		assert.Equal(t, []byte{0xA0}, info)
	})
}

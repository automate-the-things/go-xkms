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
					assert.Less(t, time.Since(start), exchangeTimeout+cancelBound)

					time.Sleep(releaseAfter)
					synctest.Wait()
					assert.True(t, key.freed.Load(), "the device must be closed in the end")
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
// command cannot return the answer of an earlier one.
func TestSendCBOR_ResponseNotReadToItsEnd(t *testing.T) {
	const otherCID = scriptedCID + 1
	packet := func(cid uint32, header ...byte) []byte {
		p := make([]byte, fido2.HIDPacketSize)
		binary.BigEndian.PutUint32(p, cid)
		copy(p[4:], header)
		return p
	}
	cases := map[string][][]byte{
		"short packet":              {packet(scriptedCID, fido2.CTAPHID_CBOR, 0, 1)[:10]},
		"packet of another channel": {packet(otherCID, fido2.CTAPHID_CBOR, 0, 1)},
		"short continuation":        {packet(scriptedCID, fido2.CTAPHID_CBOR, 0, 100), packet(scriptedCID, 0)[:10]},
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

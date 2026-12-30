// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package tpm2

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errScriptedSend is the transport failure scriptedResponses reports.
var errScriptedSend = errors.New("scripted send failure")

// scriptedResponses answers each command with the next of rsps, and fails
// once they run out. It records the commands it received.
type scriptedResponses struct {
	rsps     [][]byte
	commands [][]byte
}

// Send implements transport.TPM.
func (s *scriptedResponses) Send(input []byte) ([]byte, error) {
	s.commands = append(s.commands, input)
	if len(s.commands) > len(s.rsps) {
		return nil, errScriptedSend
	}
	return s.rsps[len(s.commands)-1], nil
}

// responseHeader is a bare TPM response header carrying rc.
func responseHeader(rc tpm2.TPMRC) []byte {
	rsp := make([]byte, tpmResponseHeaderSize)
	binary.BigEndian.PutUint16(rsp[0:2], uint16(tpm2.TPMSTNoSessions))
	binary.BigEndian.PutUint32(rsp[2:6], tpmResponseHeaderSize)
	binary.BigEndian.PutUint32(rsp[6:10], uint32(rc))
	return rsp
}

// TestSerialTransport_ResendsARetryWarning proves a command the TPM declined
// with each retry warning is sent again, unchanged, on the transport every
// TPM2 command goes through, and the real answer returned.
func TestSerialTransport_ResendsARetryWarning(t *testing.T) {
	next := &scriptedResponses{rsps: [][]byte{
		responseHeader(tpm2.TPMRCRetry),
		responseHeader(tpm2.TPMRCYielded),
		responseHeader(tpm2.TPMRCTesting),
		responseHeader(tpm2.TPMRCSuccess),
	}}
	cmd := []byte("command")

	rsp, err := liveTransportFor(next).Send(cmd)
	require.NoError(t, err)
	assert.Equal(t, responseHeader(tpm2.TPMRCSuccess), rsp)
	assert.Equal(t, [][]byte{cmd, cmd, cmd, cmd}, next.commands)
}

// TestSerialTransport_StopsResendingAfterTheBound proves a TPM that keeps
// declining gets its warning back after maxCommandResends, not a loop.
func TestSerialTransport_StopsResendingAfterTheBound(t *testing.T) {
	next := &scriptedResponses{}
	for range maxCommandResends + 2 {
		next.rsps = append(next.rsps, responseHeader(tpm2.TPMRCRetry))
	}

	rsp, err := serialise(next).Send([]byte("command"))
	require.NoError(t, err)
	assert.Equal(t, responseHeader(tpm2.TPMRCRetry), rsp)
	assert.Len(t, next.commands, maxCommandResends+1)
}

// TestSerialTransport_SendsOtherResponsesOnce proves only a retry warning is
// resent: a refusal, a lockout, a success and a response too short to carry a
// code are each returned after one send.
func TestSerialTransport_SendsOtherResponsesOnce(t *testing.T) {
	for name, want := range map[string][]byte{
		"success":   responseHeader(tpm2.TPMRCSuccess),
		"auth fail": responseHeader(tpm2.TPMRCAuthFail),
		"lockout":   responseHeader(tpm2.TPMRCLockout),
		"failure":   responseHeader(tpm2.TPMRCFailure),
		"short":     responseHeader(tpm2.TPMRCRetry)[:tpmResponseHeaderSize-1],
		"empty":     {},
	} {
		t.Run(name, func(t *testing.T) {
			next := &scriptedResponses{rsps: [][]byte{want}}
			rsp, err := serialise(next).Send([]byte("command"))
			require.NoError(t, err)
			assert.Equal(t, want, rsp)
			assert.Len(t, next.commands, 1)
		})
	}
}

// TestSerialTransport_ReturnsATransportErrorAtOnce proves a failed send is
// never repeated, on the first send or on a resend: the command may have run.
func TestSerialTransport_ReturnsATransportErrorAtOnce(t *testing.T) {
	for name, rsps := range map[string][][]byte{
		"first send": nil,
		"resend":     {responseHeader(tpm2.TPMRCRetry)},
	} {
		t.Run(name, func(t *testing.T) {
			next := &scriptedResponses{rsps: rsps}
			_, err := serialise(next).Send([]byte("command"))
			require.ErrorIs(t, err, errScriptedSend)
			assert.Len(t, next.commands, len(rsps)+1)
		})
	}
}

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

package pairingproto

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMapRPCError_OperationDeniedKeepsPhoneMessage proves a -32011 refusal
// shows the phone's message, "phone app is locked", and still matches
// ErrOperationDenied (#2568).
func TestMapRPCError_OperationDeniedKeepsPhoneMessage(t *testing.T) {
	err := MapRPCError(&RPCError{Code: ErrorCodeOperationDenied, Message: "phone app is locked"})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrOperationDenied)
	assert.Equal(t, "pairing: operation denied by policy: phone: phone app is locked", err.Error())
	assert.NotEqual(t, ErrOperationDenied, err)
}

// TestMapRPCError_OperationDeniedEmptyMessage proves a -32011 refusal with
// no usable message maps to the bare sentinel.
func TestMapRPCError_OperationDeniedEmptyMessage(t *testing.T) {
	for _, msg := range []string{"", "   ", "\x00\x1b\n", "\xff\xfe"} {
		err := MapRPCError(&RPCError{Code: ErrorCodeOperationDenied, Message: msg})
		assert.Equal(t, ErrOperationDenied, err, "message %q", msg)
	}
}

// TestMapRPCError_OperationDeniedSanitizesMessage proves the peer's text
// loses its control characters and is cut to maxPeerMessageLen bytes on a
// rune boundary.
func TestMapRPCError_OperationDeniedSanitizesMessage(t *testing.T) {
	err := MapRPCError(&RPCError{Code: ErrorCodeOperationDenied, Message: "app\x1b[2J is\r\nlocked"})
	assert.Equal(t, "pairing: operation denied by policy: phone: app[2J islocked", err.Error())

	long := strings.Repeat("é", maxPeerMessageLen) // 2 bytes per rune
	err = MapRPCError(&RPCError{Code: ErrorCodeOperationDenied, Message: long})
	assert.ErrorIs(t, err, ErrOperationDenied)
	var detail *DetailError
	require.True(t, errors.As(err, &detail))
	kept := strings.TrimPrefix(detail.Detail, ": phone: ")
	assert.LessOrEqual(t, len(kept), maxPeerMessageLen)
	assert.True(t, utf8.ValidString(kept))
	assert.Equal(t, maxPeerMessageLen, len(kept))
}

// TestMapRPCError_OtherCodesDropMessage proves only -32011 keeps the
// message: other codes still map to their bare sentinel.
func TestMapRPCError_OtherCodesDropMessage(t *testing.T) {
	assert.Equal(t, ErrShareDenied, MapRPCError(&RPCError{Code: ErrorCodeShareDenied, Message: "phone app is locked"}))
}

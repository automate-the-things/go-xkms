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

package cmd

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/uhid"
	"github.com/stretchr/testify/require"
)

// loopPacketSource feeds host packets to the event loop.
type loopPacketSource struct {
	in chan []byte
}

func (s *loopPacketSource) ReadOutput() ([]byte, error) {
	select {
	case p := <-s.in:
		return p, nil
	case <-time.After(10 * time.Millisecond):
		return nil, uhid.ErrTimeout
	}
}

// loopPresence blocks every presence request until its context ends.
type loopPresence struct {
	started chan struct{}
}

func (p *loopPresence) RequestUserPresence(ctx context.Context, _ *authenticator.UserPresenceRequest) (*authenticator.UserPresenceResult, error) {
	select {
	case p.started <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (p *loopPresence) RequestUserVerification(context.Context, *authenticator.UserVerificationRequest) (*authenticator.UserVerificationResult, error) {
	return nil, authenticator.ErrUserPresenceDenied
}

// loopResponses collects the packets the device sends to the host.
type loopResponses struct {
	mu   sync.Mutex
	pkts [][]byte
}

func (r *loopResponses) add(p []byte) {
	r.mu.Lock()
	r.pkts = append(r.pkts, append([]byte(nil), p...))
	r.mu.Unlock()
}

func (r *loopResponses) first(cid uint32, cmd byte) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.pkts {
		if binary.BigEndian.Uint32(p[0:4]) == cid && p[4] == cmd {
			return p[7:], true
		}
	}
	return nil, false
}

// CTAPHID and CTAP2 wire values used by the event loop test.
const (
	loopCIDBroadcast          = uint32(0xFFFFFFFF)
	loopCTAPHIDInit           = byte(0x86)
	loopCTAPHIDCBOR           = byte(0x90)
	loopCmdSelection          = byte(0x0B)
	loopStatusKeepaliveCancel = byte(0x2D)
)

func loopPacket(cid uint32, cmd byte, payload []byte) []byte {
	p := make([]byte, authenticator.HIDPacketSize)
	binary.BigEndian.PutUint32(p[0:4], cid)
	p[4] = cmd
	binary.BigEndian.PutUint16(p[5:7], uint16(len(payload)))
	copy(p[7:], payload)
	return p
}

// A CTAPHID_CANCEL sent while Selection waits for a touch is read by the
// event loop and answered with CTAP2_ERR_KEEPALIVE_CANCEL.
func TestRunHIDEventLoop_CancelDuringSelection(t *testing.T) {
	presence := &loopPresence{started: make(chan struct{}, 4)}
	auth, err := authenticator.NewAuthenticator(&authenticator.Config{
		AAGUID:              authenticator.DefaultAAGUID,
		Storage:             authenticator.NewMemoryStorage(),
		UserPresenceHandler: presence,
		UserPresenceTimeout: time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = auth.Close() })

	handler := authenticator.NewCTAPHIDHandler(auth)
	responses := &loopResponses{}
	handler.SetResponseHandler(responses.add)
	t.Cleanup(func() { _ = handler.Close() })

	src := &loopPacketSource{in: make(chan []byte, 8)}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = runHIDEventLoop(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), src, handler) }()

	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	src.in <- loopPacket(loopCIDBroadcast, loopCTAPHIDInit, nonce)
	var initResp []byte
	require.Eventually(t, func() bool {
		var ok bool
		initResp, ok = responses.first(loopCIDBroadcast, loopCTAPHIDInit)
		return ok
	}, 5*time.Second, 5*time.Millisecond)
	cid := binary.BigEndian.Uint32(initResp[8:12])

	src.in <- loopPacket(cid, loopCTAPHIDCBOR, []byte{loopCmdSelection})
	select {
	case <-presence.started:
	case <-time.After(5 * time.Second):
		t.Fatal("Selection never asked for presence")
	}

	src.in <- loopPacket(cid, ctaphidCancel, nil)
	var status []byte
	require.Eventually(t, func() bool {
		var ok bool
		status, ok = responses.first(cid, loopCTAPHIDCBOR)
		return ok
	}, 5*time.Second, 5*time.Millisecond, "the event loop never read CTAPHID_CANCEL")
	require.Equal(t, byte(loopStatusKeepaliveCancel), status[0])
}

func TestRunHIDEventLoop_CancelRightAfterSelection(t *testing.T) {
	for i := 0; i < 50; i++ {
		presence := &loopPresence{started: make(chan struct{}, 4)}
		auth, err := authenticator.NewAuthenticator(&authenticator.Config{
			AAGUID:              authenticator.DefaultAAGUID,
			Storage:             authenticator.NewMemoryStorage(),
			UserPresenceHandler: presence,
			UserPresenceTimeout: time.Minute,
		})
		require.NoError(t, err)

		handler := authenticator.NewCTAPHIDHandler(auth)
		responses := &loopResponses{}
		handler.SetResponseHandler(responses.add)

		src := &loopPacketSource{in: make(chan []byte, 8)}
		ctx, cancel := context.WithCancel(context.Background())
		go func() { _ = runHIDEventLoop(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), src, handler) }()

		src.in <- loopPacket(loopCIDBroadcast, loopCTAPHIDInit, []byte{1, 2, 3, 4, 5, 6, 7, 8})
		var initResp []byte
		require.Eventually(t, func() bool {
			var ok bool
			initResp, ok = responses.first(loopCIDBroadcast, loopCTAPHIDInit)
			return ok
		}, 5*time.Second, 5*time.Millisecond)
		cid := binary.BigEndian.Uint32(initResp[8:12])

		// CANCEL follows Selection at once, before the presence handler runs.
		src.in <- loopPacket(cid, loopCTAPHIDCBOR, []byte{loopCmdSelection})
		src.in <- loopPacket(cid, ctaphidCancel, nil)
		var status []byte
		require.Eventually(t, func() bool {
			var ok bool
			status, ok = responses.first(cid, loopCTAPHIDCBOR)
			return ok
		}, 5*time.Second, 5*time.Millisecond, "iteration %d: CANCEL right after Selection was lost", i)
		require.Equal(t, byte(loopStatusKeepaliveCancel), status[0])

		cancel()
		_ = handler.Close()
		_ = auth.Close()
	}
}

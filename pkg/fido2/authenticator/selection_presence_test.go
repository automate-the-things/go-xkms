package authenticator

// Tests for CTAP 2.1 §6.9 authenticatorSelection: the authenticator answers
// only after user presence (issue #2345). A browser sends Selection to every
// connected authenticator and uses the one the user touches, so an
// authenticator that answers without a touch always wins the choice.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

// selDecision is one answer of selUPHandler to a presence request.
type selDecision struct {
	approve bool
	err     error
}

// selUPHandler records every presence request and answers each one with the
// next decision sent on decide, or with ctx.Err() when the command context
// ends first. With auto set it approves at once.
type selUPHandler struct {
	mu      sync.Mutex
	reqs    []UserPresenceRequest
	calls   atomic.Int32
	auto    atomic.Bool
	started chan struct{}
	decide  chan selDecision
}

func newSelUPHandler() *selUPHandler {
	return &selUPHandler{
		started: make(chan struct{}, 64),
		decide:  make(chan selDecision, 16),
	}
}

func (h *selUPHandler) RequestUserPresence(ctx context.Context, req *UserPresenceRequest) (*UserPresenceResult, error) {
	h.mu.Lock()
	h.reqs = append(h.reqs, *req)
	h.mu.Unlock()
	h.calls.Add(1)
	select {
	case h.started <- struct{}{}:
	default:
	}
	if h.auto.Load() {
		return &UserPresenceResult{Approved: true}, nil
	}
	select {
	case d := <-h.decide:
		if d.err != nil {
			return nil, d.err
		}
		return &UserPresenceResult{Approved: d.approve}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (h *selUPHandler) RequestUserVerification(context.Context, *UserVerificationRequest) (*UserVerificationResult, error) {
	return nil, ErrUserVerificationDenied
}

func (h *selUPHandler) lastRequest(t *testing.T) UserPresenceRequest {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	require.NotEmpty(t, h.reqs, "no presence request was made")
	return h.reqs[len(h.reqs)-1]
}

func (h *selUPHandler) waitStarted(t *testing.T) {
	t.Helper()
	select {
	case <-h.started:
	case <-time.After(5 * time.Second):
		t.Fatal("presence was never requested")
	}
}

func newSelectionTestAuthenticator(t *testing.T, h *selUPHandler, mutate func(*Config)) *Authenticator {
	t.Helper()
	config := DefaultConfig()
	config.Storage = NewMemoryStorage()
	config.UserPresenceHandler = h
	if mutate != nil {
		mutate(config)
	}
	auth, err := NewAuthenticator(config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = auth.Close() })
	return auth
}

type selResult struct {
	resp []byte
	err  error
}

// runAsync runs one CTAP command on its own goroutine.
func runAsync(ctx context.Context, a *Authenticator, cmd byte, data []byte) <-chan selResult {
	out := make(chan selResult, 1)
	go func() {
		resp, err := a.ProcessCBORWithContext(ctx, cmd, data)
		out <- selResult{resp: resp, err: err}
	}()
	return out
}

func awaitStatus(t *testing.T, ch <-chan selResult) byte {
	t.Helper()
	select {
	case r := <-ch:
		require.NotEmpty(t, r.resp)
		return r.resp[0]
	case <-time.After(5 * time.Second):
		t.Fatal("command did not answer")
		return 0
	}
}

func requireNoAnswer(t *testing.T, ch <-chan selResult, msg string) {
	t.Helper()
	select {
	case r := <-ch:
		t.Fatalf("%s: answered early with %x (err %v)", msg, r.resp, r.err)
	case <-time.After(100 * time.Millisecond):
	}
}

// selMakeCredentialData builds a MakeCredential request. emptyPinAuth adds
// the zero-length pinUvAuthParam of the CTAP 2.0 selection idiom.
func selMakeCredentialData(t *testing.T, emptyPinAuth bool) []byte {
	t.Helper()
	clientDataHash := sha256.Sum256([]byte("selection"))
	params := map[int]interface{}{
		0x01: clientDataHash[:],
		0x02: map[string]interface{}{"id": "test.example.com", "name": "Test RP"},
		0x03: map[string]interface{}{"id": []byte{0x01, 0x02, 0x03}, "name": "testuser"},
		0x04: []map[string]interface{}{{"type": "public-key", "alg": -7}},
	}
	if emptyPinAuth {
		params[0x08] = []byte{}
		params[0x09] = 1
	}
	data, err := cbor.Marshal(params)
	require.NoError(t, err)
	return data
}

// Step 1: Selection blocks until the user answers.
func TestSelection_BlocksUntilPresence(t *testing.T) {
	t.Parallel()
	h := newSelUPHandler()
	auth := newSelectionTestAuthenticator(t, h, nil)

	ch := runAsync(context.Background(), auth, CmdSelection, nil)
	h.waitStarted(t)
	requireNoAnswer(t, ch, "Selection before presence")

	h.decide <- selDecision{approve: true}
	require.Equal(t, byte(StatusOK), awaitStatus(t, ch))
}

// Step 1: approve, decline, timeout and cancel map to the §6.9 statuses.
func TestSelection_PresenceStatuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		timeout time.Duration
		answer  func(h *selUPHandler, cancel context.CancelFunc)
		want    byte
	}{
		{"Approve", 0, func(h *selUPHandler, _ context.CancelFunc) { h.decide <- selDecision{approve: true} }, StatusOK},
		{"DeclineResult", 0, func(h *selUPHandler, _ context.CancelFunc) { h.decide <- selDecision{approve: false} }, StatusOperationDenied},
		{"DeclineError", 0, func(h *selUPHandler, _ context.CancelFunc) {
			h.decide <- selDecision{err: ErrUserPresenceDenied}
		}, StatusOperationDenied},
		{"HandlerTimeout", 0, func(h *selUPHandler, _ context.CancelFunc) {
			h.decide <- selDecision{err: ErrUserPresenceTimeout}
		}, StatusUserActionTimeout},
		{"NoAnswer", 50 * time.Millisecond, func(*selUPHandler, context.CancelFunc) {}, StatusUserActionTimeout},
		{"Cancel", 0, func(_ *selUPHandler, cancel context.CancelFunc) { cancel() }, StatusKeepaliveCancel},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newSelUPHandler()
			auth := newSelectionTestAuthenticator(t, h, func(c *Config) {
				if tt.timeout > 0 {
					c.UserPresenceTimeout = tt.timeout
				}
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			ch := runAsync(ctx, auth, CmdSelection, nil)
			h.waitStarted(t)
			tt.answer(h, cancel)
			require.Equal(t, tt.want, awaitStatus(t, ch))
		})
	}
}

// Step 2: the CTAP 2.0 selection idiom (MakeCredential with a zero-length
// pinUvAuthParam) answers neither success nor a PIN error before presence.
func TestMakeCredential_EmptyPinUvAuthParam_WaitsForPresence(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		pinSet   bool
		decision selDecision
		want     byte
	}{
		{"PINNotSetApproved", false, selDecision{approve: true}, StatusPINNotSet},
		{"PINSetApproved", true, selDecision{approve: true}, StatusPINInvalid},
		{"Declined", true, selDecision{approve: false}, StatusOperationDenied},
		{"Timeout", false, selDecision{err: ErrUserPresenceTimeout}, StatusUserActionTimeout},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newSelUPHandler()
			auth := newSelectionTestAuthenticator(t, h, func(c *Config) { c.EnablePIN = true })
			if tt.pinSet {
				sum := sha256.Sum256([]byte("123456"))
				auth.SetFIDO2PINHash(sum[:16])
			}

			ch := runAsync(context.Background(), auth, CmdMakeCredential, selMakeCredentialData(t, true))
			h.waitStarted(t)
			requireNoAnswer(t, ch, "MakeCredential selection idiom before presence")

			h.decide <- tt.decision
			require.Equal(t, tt.want, awaitStatus(t, ch))
		})
	}
}

func selEmptyPinAuthData(t *testing.T, withProtocol bool) []byte {
	t.Helper()
	clientDataHash := sha256.Sum256([]byte("selection"))
	params := map[int]interface{}{
		0x01: clientDataHash[:],
		0x02: map[string]interface{}{"id": "test.example.com", "name": "Test RP"},
		0x03: map[string]interface{}{"id": []byte{0x01, 0x02, 0x03}, "name": "testuser"},
		0x04: []map[string]interface{}{{"type": "public-key", "alg": -7}},
		0x08: []byte{},
	}
	if withProtocol {
		params[0x09] = 1
	}
	data, err := cbor.Marshal(params)
	require.NoError(t, err)
	return data
}

func TestMakeCredential_EmptyPinUvAuthParam_AnyProtocolAnyPINSupport(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		enablePIN    bool
		pinSet       bool
		withProtocol bool
		want         byte
	}{
		{"NoProtocolPINNotSet", true, false, false, StatusPINNotSet},
		{"NoProtocolPINSet", true, true, false, StatusPINInvalid},
		{"PINDisabledWithProtocol", false, false, true, StatusPINNotSet},
		{"PINDisabledNoProtocol", false, false, false, StatusPINNotSet},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newSelUPHandler()
			auth := newSelectionTestAuthenticator(t, h, func(c *Config) { c.EnablePIN = tt.enablePIN })
			if tt.pinSet {
				sum := sha256.Sum256([]byte("123456"))
				auth.SetFIDO2PINHash(sum[:16])
			}

			ch := runAsync(context.Background(), auth, CmdMakeCredential, selEmptyPinAuthData(t, tt.withProtocol))
			h.waitStarted(t)
			requireNoAnswer(t, ch, "MakeCredential selection idiom before presence")

			h.decide <- selDecision{approve: true}
			require.Equal(t, tt.want, awaitStatus(t, ch))
		})
	}
}

// Step 3: the prompt of a credential operation names its relying party;
// the Selection prompt carries none.
func TestSelection_PromptNamesRP(t *testing.T) {
	t.Parallel()
	h := newSelUPHandler()
	h.auto.Store(true)
	auth := newSelectionTestAuthenticator(t, h, func(c *Config) {
		c.EnablePIN = true
	})

	resp, err := auth.ProcessCBOR(CmdSelection, nil)
	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])
	sel := h.lastRequest(t)
	require.Equal(t, PresenceOperationSelect, sel.Operation)
	require.Empty(t, sel.RPID, "Selection carries no relying party")

	resp, _ = auth.ProcessCBOR(CmdMakeCredential, selMakeCredentialData(t, true))
	require.Equal(t, byte(StatusPINNotSet), resp[0])
	mc := h.lastRequest(t)
	require.Equal(t, "test.example.com", mc.RPID)
	require.Equal(t, "Test RP", mc.RPName)
}

// An approved selection (authenticatorSelection or the CTAP 2.0
// zero-length pinUvAuthParam idiom) is not carried over: the MakeCredential
// that follows asks for presence itself, with its relying party, and a
// decline there refuses the operation. The selection touch never signs for
// an RP the user did not see.
func TestSelection_ApprovalNotCarriedToMakeCredential(t *testing.T) {
	t.Parallel()
	selections := []struct {
		name   string
		cmd    byte
		data   func(t *testing.T) []byte
		status byte
	}{
		{"Selection", CmdSelection, func(*testing.T) []byte { return nil }, StatusOK},
		{"EmptyPinUvAuthParam", CmdMakeCredential, func(t *testing.T) []byte { return selMakeCredentialData(t, true) }, StatusPINNotSet},
	}
	for _, sel := range selections {
		t.Run(sel.name, func(t *testing.T) {
			t.Parallel()
			h := newSelUPHandler()
			h.auto.Store(true)
			auth := newSelectionTestAuthenticator(t, h, nil)

			resp, _ := auth.ProcessCBOR(sel.cmd, sel.data(t))
			require.Equal(t, sel.status, resp[0])
			require.Equal(t, int32(1), h.calls.Load())

			h.auto.Store(false)
			h.decide <- selDecision{approve: false}
			resp, _ = auth.ProcessCBOR(CmdMakeCredential, selMakeCredentialData(t, false))
			require.Equal(t, byte(StatusUPRequired), resp[0], "a declined MakeCredential prompt must refuse after an approved selection")
			require.Equal(t, int32(2), h.calls.Load(), "MakeCredential must ask for presence after the selection")
			mc := h.lastRequest(t)
			require.Equal(t, "register", mc.Operation)
			require.Equal(t, "test.example.com", mc.RPID)

			h.decide <- selDecision{approve: true}
			resp, err := auth.ProcessCBOR(CmdMakeCredential, selMakeCredentialData(t, false))
			require.NoError(t, err)
			require.Equal(t, byte(StatusOK), resp[0])
			require.Equal(t, int32(3), h.calls.Load())
		})
	}
}

// selPINMakeCredentialData sets a PIN and a live pinUvAuthToken on auth and
// returns a discoverable MakeCredential request authorized by that token.
func selPINMakeCredentialData(t *testing.T, auth *Authenticator) []byte {
	t.Helper()
	pinHash := sha256.Sum256([]byte("123456"))
	auth.SyncPINHash(pinHash[:PINHashSize])
	pinToken := make([]byte, 32)
	for i := range pinToken {
		pinToken[i] = byte(i)
	}
	auth.pinState.protocol = livePinTokenGrant(pinToken, PINPermissionMakeCredential|PINPermissionGetAssertion)

	clientDataHash := sha256.Sum256([]byte("selection"))
	mac := hmac.New(sha256.New, pinToken)
	mac.Write(clientDataHash[:])
	params := map[int]interface{}{
		0x01: clientDataHash[:],
		0x02: map[string]interface{}{"id": "test.example.com", "name": "Test RP"},
		0x03: map[string]interface{}{"id": []byte{0x01, 0x02, 0x03}, "name": "testuser"},
		0x04: []map[string]interface{}{{"type": "public-key", "alg": -7}},
		0x07: map[string]bool{"rk": true},
		0x08: mac.Sum(nil)[:16],
		0x09: 1,
	}
	data, err := cbor.Marshal(params)
	require.NoError(t, err)
	return data
}

// An approved Selection does not stand in for the presence check of a
// GetAssertion: the assertion asks for presence with its relying party, and
// a decline refuses it.
func TestSelection_ApprovalNotCarriedToGetAssertion(t *testing.T) {
	t.Parallel()
	h := newSelUPHandler()
	h.auto.Store(true)
	auth := newSelectionTestAuthenticator(t, h, func(c *Config) {
		c.EnablePIN = true
		c.RequireUserPresence = false
	})

	resp, err := auth.ProcessCBOR(CmdMakeCredential, selPINMakeCredentialData(t, auth))
	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])
	before := h.calls.Load()

	resp, err = auth.ProcessCBOR(CmdSelection, nil)
	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])

	h.auto.Store(false)
	h.decide <- selDecision{approve: false}
	clientDataHash := sha256.Sum256([]byte("assertion"))
	gaData, err := cbor.Marshal(map[int]interface{}{0x01: "test.example.com", 0x02: clientDataHash[:]})
	require.NoError(t, err)
	resp, _ = auth.ProcessCBOR(CmdGetAssertion, gaData)
	require.Equal(t, byte(StatusUPRequired), resp[0], "a declined GetAssertion prompt must refuse after an approved Selection")
	require.Equal(t, before+2, h.calls.Load(), "GetAssertion must ask for presence after Selection")
	ga := h.lastRequest(t)
	require.Equal(t, "authenticate", ga.Operation)
	require.Equal(t, "test.example.com", ga.RPID)
}

// The intent check before PIN_REQUIRED shows the relying party even right
// after an approved Selection, and a decline there refuses.
func TestSelection_IntentCheckAsksAfterSelection(t *testing.T) {
	t.Parallel()
	h := newSelUPHandler()
	h.auto.Store(true)
	auth := newSelectionTestAuthenticator(t, h, func(c *Config) {
		c.EnablePIN = true
		c.RequireUserPresence = true
		c.EnableUserIntentCheck = true
	})
	pinData := selPINMakeCredentialData(t, auth)

	resp, err := auth.ProcessCBOR(CmdSelection, nil)
	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])

	h.auto.Store(false)
	h.decide <- selDecision{approve: false}
	resp, _ = auth.ProcessCBOR(CmdMakeCredential, selMakeCredentialData(t, false))
	require.Equal(t, byte(StatusOperationDenied), resp[0], "the intent check must ask, not reuse the Selection touch")
	require.Equal(t, int32(2), h.calls.Load())
	require.Equal(t, "test.example.com", h.lastRequest(t).RPID)

	h.auto.Store(true)
	resp, _ = auth.ProcessCBOR(CmdMakeCredential, selMakeCredentialData(t, false))
	require.Equal(t, byte(StatusPINRequired), resp[0])
	resp, err = auth.ProcessCBOR(CmdMakeCredential, pinData)
	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])
	require.Equal(t, int32(4), h.calls.Load(), "intent check and the operation each ask")
}

// --- CTAPHID transport helpers -------------------------------------------

// selProbe collects the HID packets an authenticator sends.
type selProbe struct {
	mu   sync.Mutex
	pkts [][]byte
}

func (p *selProbe) add(pkt []byte) {
	cp := append([]byte(nil), pkt...)
	p.mu.Lock()
	p.pkts = append(p.pkts, cp)
	p.mu.Unlock()
}

// first returns the payload of the first packet on cid with command cmd. Of an
// answer that continues in more packets it returns the part in the first one.
func (p *selProbe) first(cid uint32, cmd byte) ([]byte, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pkt := range p.pkts {
		if binary.BigEndian.Uint32(pkt[0:4]) == cid && pkt[4] == cmd {
			n := int(binary.BigEndian.Uint16(pkt[5:7]))
			return pkt[7:min(7+n, len(pkt))], true
		}
	}
	return nil, false
}

func (p *selProbe) keepaliveStatuses(cid uint32) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []byte
	for _, pkt := range p.pkts {
		if binary.BigEndian.Uint32(pkt[0:4]) == cid && pkt[4] == CTAPHIDKeepalive {
			out = append(out, pkt[7])
		}
	}
	return out
}

func selHIDPacket(cid uint32, cmd byte, payload []byte) []byte {
	pkt := make([]byte, HIDPacketSize)
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = cmd
	binary.BigEndian.PutUint16(pkt[5:7], uint16(len(payload)))
	copy(pkt[7:], payload)
	return pkt
}

// selHIDDevice is one virtual authenticator behind the CTAPHID transport.
type selHIDDevice struct {
	up    *selUPHandler
	hid   *CTAPHIDHandler
	probe *selProbe
	cid   uint32
}

func newSelHIDDevice(t *testing.T) *selHIDDevice {
	t.Helper()
	d := &selHIDDevice{up: newSelUPHandler(), probe: &selProbe{}}
	auth := newSelectionTestAuthenticator(t, d.up, nil)
	d.hid = NewCTAPHIDHandler(auth)
	d.hid.SetResponseHandler(d.probe.add)
	t.Cleanup(func() { _ = d.hid.Close() })

	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	d.hid.HandleMessage(selHIDPacket(CIDBroadcast, CTAPHIDInit, nonce))
	resp, ok := d.probe.first(CIDBroadcast, CTAPHIDInit)
	require.True(t, ok, "no INIT response")
	require.Equal(t, nonce, resp[0:8])
	d.cid = binary.BigEndian.Uint32(resp[8:12])
	return d
}

// sendSelection sends authenticatorSelection; HandleMessage blocks for the
// whole command, so it runs on its own goroutine.
func (d *selHIDDevice) sendSelection() <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.hid.HandleMessage(selHIDPacket(d.cid, CTAPHIDCBOR, []byte{CmdSelection}))
	}()
	return done
}

func (d *selHIDDevice) cborStatus() (byte, bool) {
	resp, ok := d.probe.first(d.cid, CTAPHIDCBOR)
	if !ok || len(resp) == 0 {
		return 0, false
	}
	return resp[0], true
}

// Step 1: while Selection waits, the transport sends UP_NEEDED keepalives.
func TestSelection_HIDSendsUpNeededKeepalives(t *testing.T) {
	t.Parallel()
	d := newSelHIDDevice(t)

	done := d.sendSelection()
	d.up.waitStarted(t)
	require.Eventually(t, func() bool { return len(d.probe.keepaliveStatuses(d.cid)) >= 2 },
		5*time.Second, 10*time.Millisecond)
	for _, s := range d.probe.keepaliveStatuses(d.cid) {
		require.Equal(t, byte(KeepaliveStatusUpNeeded), s)
	}
	_, answered := d.cborStatus()
	require.False(t, answered, "Selection answered before presence")

	d.up.decide <- selDecision{approve: true}
	<-done
	status, ok := d.cborStatus()
	require.True(t, ok)
	require.Equal(t, byte(StatusOK), status)
}

// Step 5: two virtual authenticators on one host. The client sends Selection
// to both; only the touched one answers; the client then cancels the other,
// which answers CTAP2_ERR_KEEPALIVE_CANCEL.
func TestSelection_TwoAuthenticatorsOneHost(t *testing.T) {
	t.Parallel()
	touched := newSelHIDDevice(t)
	untouched := newSelHIDDevice(t)

	doneTouched := touched.sendSelection()
	doneUntouched := untouched.sendSelection()
	touched.up.waitStarted(t)
	untouched.up.waitStarted(t)

	touched.up.decide <- selDecision{approve: true}
	<-doneTouched
	status, ok := touched.cborStatus()
	require.True(t, ok)
	require.Equal(t, byte(StatusOK), status)

	// The untouched authenticator is still waiting, sending keepalives only.
	select {
	case <-doneUntouched:
		t.Fatal("untouched authenticator answered Selection")
	case <-time.After(150 * time.Millisecond):
	}
	_, answered := untouched.cborStatus()
	require.False(t, answered, "untouched authenticator answered Selection")
	require.NotEmpty(t, untouched.probe.keepaliveStatuses(untouched.cid))

	untouched.hid.HandleMessage(selHIDPacket(untouched.cid, CTAPHIDCancel, nil))
	select {
	case <-doneUntouched:
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not end the untouched authenticator's Selection")
	}
	status, ok = untouched.cborStatus()
	require.True(t, ok)
	require.Equal(t, byte(StatusKeepaliveCancel), status)
}

// sendCBOR sends one CTAPHID_CBOR message, split into continuation packets
// when it does not fit the initialization packet.
func (d *selHIDDevice) sendCBOR(cmd byte, data []byte) {
	msg := append([]byte{cmd}, data...)
	first := msg
	if len(first) > InitPacketPayloadSize {
		first = msg[:InitPacketPayloadSize]
	}
	pkt := selHIDPacket(d.cid, CTAPHIDCBOR, first)
	binary.BigEndian.PutUint16(pkt[5:7], uint16(len(msg)))
	d.hid.HandleMessage(pkt)
	rest := msg[len(first):]
	for seq := byte(0); len(rest) > 0; seq++ {
		n := min(len(rest), ContPacketPayloadSize)
		cont := make([]byte, HIDPacketSize)
		binary.BigEndian.PutUint32(cont[0:4], d.cid)
		cont[4] = seq
		copy(cont[5:], rest[:n])
		d.hid.HandleMessage(cont)
		rest = rest[n:]
	}
}

// Over CTAPHID, the MakeCredential after an approved Selection on the same
// channel asks for presence again, with its relying party, and a decline
// refuses it: the channel ID carries no presence.
func TestSelection_HIDSameChannelMakeCredentialAsks(t *testing.T) {
	t.Parallel()
	d := newSelHIDDevice(t)
	d.up.auto.Store(true)

	d.sendCBOR(CmdSelection, nil)
	status, ok := d.cborStatus()
	require.True(t, ok)
	require.Equal(t, byte(StatusOK), status)
	require.Equal(t, int32(1), d.up.calls.Load())

	d.probe.mu.Lock()
	d.probe.pkts = nil
	d.probe.mu.Unlock()
	d.up.auto.Store(false)
	d.up.decide <- selDecision{approve: false}
	d.sendCBOR(CmdMakeCredential, selMakeCredentialData(t, false))
	status, ok = d.cborStatus()
	require.True(t, ok)
	require.Equal(t, byte(StatusUPRequired), status)
	require.Equal(t, int32(2), d.up.calls.Load(), "MakeCredential must ask after Selection on its channel")
	require.Equal(t, "test.example.com", d.up.lastRequest(t).RPID)
}

// racingUPHandler approves every request after running onApprove once.
type racingUPHandler struct {
	calls     atomic.Int32
	onApprove func()
}

func (h *racingUPHandler) RequestUserPresence(_ context.Context, _ *UserPresenceRequest) (*UserPresenceResult, error) {
	if h.calls.Add(1) == 1 && h.onApprove != nil {
		h.onApprove()
	}
	return &UserPresenceResult{Approved: true}, nil
}

func (h *racingUPHandler) RequestUserVerification(context.Context, *UserVerificationRequest) (*UserVerificationResult, error) {
	return nil, ErrUserVerificationDenied
}

// A CTAPHID_CANCEL that lands after the user approved but before the
// handler returns answers KEEPALIVE_CANCEL, not CTAP2_OK.
func TestSelection_CancelRacingApproval(t *testing.T) {
	t.Parallel()
	h := &racingUPHandler{}
	config := DefaultConfig()
	config.Storage = NewMemoryStorage()
	config.UserPresenceHandler = h
	auth, err := NewAuthenticator(config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = auth.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.onApprove = cancel
	resp, _ := auth.ProcessCBORWithContext(ctx, CmdSelection, nil)
	require.NotEmpty(t, resp)
	require.Equal(t, byte(StatusKeepaliveCancel), resp[0])
}

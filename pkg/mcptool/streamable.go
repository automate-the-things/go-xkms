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

package mcptool

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	mcptransport "github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
)

const (
	headerSessionID       = "Mcp-Session-Id"
	headerProtocolVersion = "Mcp-Protocol-Version"
	contentTypeJSON       = "application/json"
	contentTypeEventFeed  = "text/event-stream"
	// maxResponseBytes bounds one HTTP response body read from the server.
	maxResponseBytes = 32 << 20
	// closeTimeout bounds the DELETE that ends the session on Close.
	closeTimeout = 5 * time.Second
	// maxAppraiseRequestBytes is the size of the JSON-RPC request body the
	// MCP listener reads.
	maxAppraiseRequestBytes = 4 << 20
	// appraiseToolName is the tool go-qrdb derives from the KeystoreService
	// RPC AppraiseAttestationQuote.
	appraiseToolName = "xkms_v1_KeystoreService_AppraiseAttestationQuote"
)

// bodyLimitKey is the context key of the largest request body, an int, that
// post may send for the call the context belongs to.
type bodyLimitKey struct{}

// withBodyLimit returns the context for a call of the tool named tool. A
// call that carries attestation evidence gets the listener's body limit, so
// evidence it would not read is refused before it is sent.
func withBodyLimit(ctx context.Context, tool string) context.Context {
	if tool != appraiseToolName {
		return ctx
	}
	return context.WithValue(ctx, bodyLimitKey{}, maxAppraiseRequestBytes)
}

// checkBodyLimit refuses a request body of size bytes that is over the limit
// ctx carries. The error matches *http.MaxBytesError. A context without a
// limit allows any size.
func checkBodyLimit(ctx context.Context, size int) error {
	limit, ok := ctx.Value(bodyLimitKey{}).(int)
	if !ok || size <= limit {
		return nil
	}
	return fmt.Errorf("the request takes %d bytes, the limit is %d bytes: %w",
		size, limit, &http.MaxBytesError{Limit: int64(limit)})
}

// ErrRedirectRefused is returned when the MCP server answers with a redirect.
// The client never follows one: a Location header could send the request and
// its credentials to another origin (GO-2026-6911).
var ErrRedirectRefused = errors.New("mcp server answered with a redirect; redirects are not followed")

// errTransportClosed is returned by a send on a closed transport.
var errTransportClosed = errors.New("mcp transport is closed")

// streamableHTTP is the client side of the MCP streamable HTTP transport.
// Every JSON-RPC message is one POST to a single endpoint URL; the server
// answers with a JSON body or an event stream that carries the response.
// It sends requests only to that URL and never follows a redirect, so no
// request, header or token reaches an origin the server names in a Location
// header. It implements mcp-go's transport.Interface and HTTPConnection.
type streamableHTTP struct {
	endpoint string
	http     *http.Client
	headers  map[string]string

	mu              sync.RWMutex
	sessionID       string
	protocolVersion string
	onNotification  func(mcp.JSONRPCNotification)
	closed          bool
	// inflight holds the cancel function of every POST whose response body
	// is still open, so Close interrupts requests a server holds open.
	inflight map[uint64]context.CancelFunc
	nextReq  uint64
}

// releasingBody closes the response body and then releases the request's
// registration and context in Close.
type releasingBody struct {
	io.ReadCloser
	release func()
}

func (b *releasingBody) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}

var _ mcptransport.HTTPConnection = (*streamableHTTP)(nil)

// newStreamableHTTP returns a transport that posts to endpoint with the
// given round tripper and extra request headers. The headers map is copied.
func newStreamableHTTP(endpoint string, rt http.RoundTripper, headers map[string]string) *streamableHTTP {
	copied := make(map[string]string, len(headers))
	for k, v := range headers {
		copied[k] = v
	}
	return &streamableHTTP{
		endpoint: endpoint,
		http: &http.Client{
			Transport: rt,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		headers: copied,
	}
}

// Start implements transport.Interface. The transport holds no connection
// open between messages, so there is nothing to start.
func (s *streamableHTTP) Start(context.Context) error {
	return nil
}

// SendRequest posts one JSON-RPC request and returns the server's response.
func (s *streamableHTTP) SendRequest(ctx context.Context, request mcptransport.JSONRPCRequest) (*mcptransport.JSONRPCResponse, error) {
	resp, err := s.post(ctx, request, request.Header)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusBadRequest {
		return badRequest(resp, request)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mcp request %s: unexpected HTTP status %d", request.Method, resp.StatusCode)
	}
	if request.Method == string(mcp.MethodInitialize) {
		if id := resp.Header.Get(headerSessionID); id != "" {
			s.mu.Lock()
			s.sessionID = id
			s.mu.Unlock()
		}
	}

	body := io.LimitReader(resp.Body, maxResponseBytes)
	mediaType := strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0])
	switch mediaType {
	case contentTypeJSON:
		var msg wireMessage
		if err := json.NewDecoder(body).Decode(&msg); err != nil {
			return nil, fmt.Errorf("mcp request %s: decode response: %w", request.Method, err)
		}
		if !msg.isResponse() {
			return nil, fmt.Errorf("mcp request %s: server body is not a JSON-RPC response", request.Method)
		}
		resp, err := msg.response(request.ID)
		if err != nil {
			return nil, fmt.Errorf("mcp request %s: %w", request.Method, err)
		}
		return resp, nil
	case contentTypeEventFeed:
		return s.readEventStream(body, request)
	default:
		return nil, fmt.Errorf("mcp request %s: unexpected content type %q", request.Method, mediaType)
	}
}

// SendNotification posts one JSON-RPC notification; the server accepts it
// without a response body.
func (s *streamableHTTP) SendNotification(ctx context.Context, notification mcp.JSONRPCNotification) error {
	resp, err := s.post(ctx, notification, nil)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mcp notification %s: unexpected HTTP status %d", notification.Method, resp.StatusCode)
	}
	return nil
}

// SetNotificationHandler implements transport.Interface.
func (s *streamableHTTP) SetNotificationHandler(handler func(notification mcp.JSONRPCNotification)) {
	s.mu.Lock()
	s.onNotification = handler
	s.mu.Unlock()
}

// SetProtocolVersion implements transport.HTTPConnection: the negotiated
// version goes on every later request.
func (s *streamableHTTP) SetProtocolVersion(version string) {
	s.mu.Lock()
	s.protocolVersion = version
	s.mu.Unlock()
}

// GetSessionId implements transport.Interface.
func (s *streamableHTTP) GetSessionId() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessionID
}

// Close ends the server session, when there is one, and refuses later sends.
// It is safe to call more than once.
func (s *streamableHTTP) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	sessionID := s.sessionID
	cancels := make([]context.CancelFunc, 0, len(s.inflight))
	for _, cancel := range s.inflight {
		cancels = append(cancels, cancel)
	}
	s.mu.Unlock()

	// Interrupt every request whose response is still open: a stalled
	// response or an unfinished event stream must not keep its goroutine
	// and connection after the client is closed.
	for _, cancel := range cancels {
		cancel()
	}

	if sessionID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		defer cancel()
		if req, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.endpoint, nil); err == nil {
			s.setHeaders(req, nil)
			if resp, err := s.http.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}
	}
	s.http.CloseIdleConnections()
	return nil
}

// post sends one JSON-RPC message to the endpoint. A redirect is an error,
// and a message over the limit ctx carries is refused before it is sent.
func (s *streamableHTTP) post(ctx context.Context, message any, extra http.Header) (*http.Response, error) {
	data, err := json.Marshal(message)
	if err != nil {
		return nil, fmt.Errorf("mcp: encode message: %w", err)
	}
	if err := checkBodyLimit(ctx, len(data)); err != nil {
		return nil, err
	}

	// Register the request's cancel function under the same lock that Close
	// takes to mark the transport closed: a request either sees closed and
	// never starts, or is registered and cancelled by Close.
	reqCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		return nil, errTransportClosed
	}
	if s.inflight == nil {
		s.inflight = make(map[uint64]context.CancelFunc)
	}
	s.nextReq++
	key := s.nextReq
	s.inflight[key] = cancel
	s.mu.Unlock()
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.inflight, key)
			s.mu.Unlock()
			cancel()
		})
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, s.endpoint, bytes.NewReader(data))
	if err != nil {
		release()
		return nil, fmt.Errorf("mcp: build request: %w", err)
	}
	s.setHeaders(req, extra)
	req.Header.Set("Content-Type", contentTypeJSON)
	req.Header.Set("Accept", contentTypeJSON+", "+contentTypeEventFeed)

	resp, err := s.http.Do(req)
	if err != nil {
		release()
		return nil, fmt.Errorf("mcp: send request: %w", err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		release()
		return nil, fmt.Errorf("%w (HTTP %d)", ErrRedirectRefused, resp.StatusCode)
	}
	resp.Body = &releasingBody{ReadCloser: resp.Body, release: release}
	return resp, nil
}

// setHeaders puts the configured headers, the per-message headers and the
// session headers on req.
func (s *streamableHTTP) setHeaders(req *http.Request, extra http.Header) {
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.sessionID != "" {
		req.Header.Set(headerSessionID, s.sessionID)
	}
	if s.protocolVersion != "" {
		req.Header.Set(headerProtocolVersion, s.protocolVersion)
	}
}

// readEventStream reads server-sent events until the response to request
// arrives. Notifications on the way go to the notification handler; requests
// from the server are not supported by this client and are dropped.
func (s *streamableHTTP) readEventStream(body io.Reader, request mcptransport.JSONRPCRequest) (*mcptransport.JSONRPCResponse, error) {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64<<10), maxResponseBytes)
	var data strings.Builder
	for {
		more := scanner.Scan()
		line := scanner.Text()
		if !more || line == "" {
			if data.Len() > 0 {
				resp, err := s.dispatchEvent(data.String(), request.ID)
				if err != nil {
					return nil, fmt.Errorf("mcp request %s: %w", request.Method, err)
				}
				if resp != nil {
					return resp, nil
				}
				data.Reset()
			}
			if !more {
				break
			}
			continue
		}
		if value, ok := strings.CutPrefix(line, "data:"); ok {
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(value, " "))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("mcp request %s: read event stream: %w", request.Method, err)
	}
	return nil, fmt.Errorf("mcp request %s: event stream ended without a response", request.Method)
}

// dispatchEvent handles one event's data. It returns the response when the
// event carries one, and nil otherwise.
func (s *streamableHTTP) dispatchEvent(data string, id mcp.RequestId) (*mcptransport.JSONRPCResponse, error) {
	var msg wireMessage
	if err := json.Unmarshal([]byte(data), &msg); err != nil {
		return nil, nil
	}
	if msg.isResponse() {
		return msg.response(id)
	}
	if msg.Method != "" && msg.ID == nil {
		var notification mcp.JSONRPCNotification
		if err := json.Unmarshal([]byte(data), &notification); err != nil {
			return nil, nil
		}
		s.mu.RLock()
		handler := s.onNotification
		s.mu.RUnlock()
		if handler != nil {
			handler(notification)
		}
	}
	return nil, nil
}

// badRequest handles an HTTP 400 answer to request. A server that rejects
// the request at the protocol level, such as an unsupported protocol
// version, says why in a JSON-RPC error response for the request's id: that
// response is returned so the client sees the error's code and data. Any
// other HTTP 400 is an HTTP error.
func badRequest(resp *http.Response, request mcptransport.JSONRPCRequest) (*mcptransport.JSONRPCResponse, error) {
	statusErr := fmt.Errorf("mcp request %s: unexpected HTTP status %d", request.Method, resp.StatusCode)
	mediaType := strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0])
	if mediaType != contentTypeJSON {
		return nil, statusErr
	}
	var msg wireMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&msg); err != nil {
		return nil, statusErr
	}
	if msg.Method != "" || msg.Error == nil || msg.Result != nil {
		return nil, statusErr
	}
	rpcResp, err := msg.response(request.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", statusErr, err)
	}
	return rpcResp, nil
}

// wireMessage is the part of a JSON-RPC message the transport inspects.
type wireMessage struct {
	JSONRPC string                   `json:"jsonrpc"`
	ID      json.RawMessage          `json:"id,omitempty"`
	Method  string                   `json:"method,omitempty"`
	Result  json.RawMessage          `json:"result,omitempty"`
	Error   *mcp.JSONRPCErrorDetails `json:"error,omitempty"`
}

// isResponse reports whether the message is a result or an error.
func (m *wireMessage) isResponse() bool {
	return m.Method == "" && (m.Result != nil || m.Error != nil)
}

// response converts the message to mcp-go's response type. One POST carries
// one request, so the response takes that request's id.
func (m *wireMessage) response(id mcp.RequestId) (*mcptransport.JSONRPCResponse, error) {
	if m.JSONRPC != mcp.JSONRPC_VERSION {
		return nil, fmt.Errorf("response has JSON-RPC version %q, want %q", m.JSONRPC, mcp.JSONRPC_VERSION)
	}
	want, err := id.MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("encode request id: %w", err)
	}
	if len(m.ID) == 0 || string(m.ID) == "null" {
		return nil, fmt.Errorf("response has no id, want %s", want)
	}
	var received mcp.RequestId
	if err := received.UnmarshalJSON(m.ID); err != nil {
		return nil, fmt.Errorf("decode response id: %w", err)
	}
	got, err := received.MarshalJSON()
	if err != nil || received.IsNil() || !bytes.Equal(got, want) {
		return nil, fmt.Errorf("response id %s does not match request id %s", m.ID, want)
	}
	return &mcptransport.JSONRPCResponse{
		JSONRPC: mcp.JSONRPC_VERSION,
		ID:      id,
		Result:  m.Result,
		Error:   m.Error,
	}, nil
}

// discoverProbeTimeout bounds the server/discover probe: a server that
// predates the method may never answer it.
const discoverProbeTimeout = 10 * time.Second

// streamSession is the MCP client session that Client drives over the
// go-xkms streamable transport: the handshake (server/discover, falling back
// to the legacy initialize handshake) and tools/call. It replaces mcp-go's
// client.Client, which calls its transport through an interface. In a
// binary that links go-qrdb that interface can also hold mcp-go's
// transport.StreamableHTTP, which follows a Location header with the bearer
// token (GO-2026-6911), so every client.Client call is a reachable path to
// it. streamSession only ever calls *streamableHTTP.
type streamSession struct {
	t          *streamableHTTP
	clientInfo mcp.Implementation

	mu              sync.RWMutex
	protocolVersion string
	nextID          int64
}

var _ Session = (*streamSession)(nil)

func newStreamSession(t *streamableHTTP, clientInfo mcp.Implementation) *streamSession {
	return &streamSession{t: t, clientInfo: clientInfo}
}

// initialize negotiates the protocol version the way mcp-go's
// client.Client.Initialize does: a modern preferred version is probed with
// server/discover; a server that rejects it while naming the versions it
// supports is modern, and the probe is retried once at the best mutual
// version; any other failure means a legacy server, which gets the
// initialize handshake.
func (s *streamSession) initialize(ctx context.Context, preferred string) error {
	if preferred == "" || mcp.IsModernProtocol(preferred) {
		modern, err := s.negotiateModern(ctx, preferred)
		if err == nil || modern {
			return err
		}
	}
	return s.initializeLegacy(ctx, preferred)
}

func (s *streamSession) negotiateModern(ctx context.Context, preferred string) (bool, error) {
	if preferred == "" {
		preferred = mcp.LATEST_PROTOCOL_VERSION
	}
	probeCtx, cancel := context.WithTimeout(ctx, discoverProbeTimeout)
	defer cancel()

	s.setVersion(preferred)
	modern := false
	var err error
	for attempt := range 2 {
		var raw *json.RawMessage
		raw, err = s.send(probeCtx, string(mcp.MethodServerDiscover), mcp.DiscoverParams{})
		if err == nil {
			var result mcp.DiscoverResult
			if err = json.Unmarshal(*raw, &result); err != nil {
				err = fmt.Errorf("decode server/discover result: %w", err)
				break
			}
			sent := s.version()
			switch {
			case slices.Contains(result.SupportedVersions, sent):
			case mcp.IsModernProtocol(mcp.NegotiateMutuallySupportedVersion(result.SupportedVersions)):
				s.setVersion(mcp.NegotiateMutuallySupportedVersion(result.SupportedVersions))
			default:
				s.setVersion("")
				return true, fmt.Errorf("server/discover result lists no modern version this client supports: %v", result.SupportedVersions)
			}
			return true, nil
		}
		var unsupported mcp.UnsupportedProtocolVersionError
		if !errors.As(err, &unsupported) || unsupported.Supported == nil {
			break
		}
		modern = true
		if attempt > 0 {
			break
		}
		negotiated := mcp.NegotiateMutuallySupportedVersion(unsupported.Supported)
		if !mcp.IsModernProtocol(negotiated) {
			break
		}
		s.setVersion(negotiated)
	}
	s.setVersion("")
	return modern, err
}

func (s *streamSession) initializeLegacy(ctx context.Context, preferred string) error {
	if preferred == "" || mcp.IsModernProtocol(preferred) {
		preferred = mcp.LATEST_LEGACY_PROTOCOL_VERSION
	}
	params := struct {
		ProtocolVersion string                 `json:"protocolVersion"`
		ClientInfo      mcp.Implementation     `json:"clientInfo"`
		Capabilities    mcp.ClientCapabilities `json:"capabilities"`
	}{ProtocolVersion: preferred, ClientInfo: s.clientInfo}
	raw, err := s.send(ctx, string(mcp.MethodInitialize), params)
	if err != nil {
		return err
	}
	var result mcp.InitializeResult
	if err := json.Unmarshal(*raw, &result); err != nil {
		return fmt.Errorf("decode initialize result: %w", err)
	}
	if !mcp.IsValidProtocolVersion(result.ProtocolVersion) {
		return mcp.UnsupportedProtocolVersionError{Version: result.ProtocolVersion}
	}
	s.setVersion(result.ProtocolVersion)
	return s.t.SendNotification(ctx, mcp.JSONRPCNotification{
		JSONRPC:      mcp.JSONRPC_VERSION,
		Notification: mcp.Notification{Method: string(mcp.MethodNotificationInitialized)},
	})
}

// CallTool implements Session. It returns a result only for a finished call:
// one whose result type is "complete", or absent as servers of earlier
// protocol versions send it. A server that answers "input_required" has not
// run the call and asks the client for more input, which this client does not
// supply; that answer, and any result type this client does not know, is an
// error.
func (s *streamSession) CallTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	raw, err := s.send(ctx, string(mcp.MethodToolsCall), request.Params)
	if err != nil {
		return nil, err
	}
	result, err := mcp.ParseCallToolResult(raw)
	if err != nil {
		return nil, err
	}
	if !result.ResultType.IsComplete() {
		return nil, fmt.Errorf("mcp tool %s: the call did not finish: result type %q", request.Params.Name, result.ResultType)
	}
	return result, nil
}

// Close implements Session.
func (s *streamSession) Close() error {
	return s.t.Close()
}

func (s *streamSession) version() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.protocolVersion
}

// setVersion records the protocol version in effect; the transport mirrors
// it in the Mcp-Protocol-Version header.
func (s *streamSession) setVersion(version string) {
	s.mu.Lock()
	s.protocolVersion = version
	s.mu.Unlock()
	s.t.SetProtocolVersion(version)
}

// send posts one request and returns its result. On a modern connection the
// params carry the protocol metadata in _meta and the standard Mcp-* headers
// go on the POST (SEP-2575, SEP-2243).
func (s *streamSession) send(ctx context.Context, method string, params any) (*json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	version := s.version()
	var header http.Header
	if mcp.IsModernProtocol(version) {
		var err error
		if params, err = s.withMeta(version, params); err != nil {
			return nil, err
		}
		encoded, err := json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("mcp request %s: encode params: %w", method, err)
		}
		if standard := mcp.StandardHeaders(version, mcp.MCPMethod(method), encoded); len(standard) > 0 {
			header = make(http.Header, len(standard))
			for name, value := range standard {
				header.Set(name, value)
			}
		}
	}
	s.mu.Lock()
	s.nextID++
	id := s.nextID
	s.mu.Unlock()

	resp, err := s.t.SendRequest(ctx, mcptransport.JSONRPCRequest{
		JSONRPC: mcp.JSONRPC_VERSION,
		ID:      mcp.NewRequestId(id),
		Method:  method,
		Params:  params,
		Header:  header,
	})
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, resp.Error.AsError()
	}
	return &resp.Result, nil
}

// withMeta merges the per-request protocol metadata of a modern connection
// into params' _meta.
func (s *streamSession) withMeta(version string, params any) (map[string]json.RawMessage, error) {
	fields := map[string]json.RawMessage{}
	encoded, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("mcp: encode params: %w", err)
	}
	if string(encoded) != "null" {
		if err := json.Unmarshal(encoded, &fields); err != nil {
			return nil, fmt.Errorf("mcp: params are not a JSON object: %w", err)
		}
	}
	meta := map[string]any{}
	if raw, ok := fields["_meta"]; ok {
		if err := json.Unmarshal(raw, &meta); err != nil {
			return nil, fmt.Errorf("mcp: params _meta is not a JSON object: %w", err)
		}
		if meta == nil { // _meta was null
			meta = map[string]any{}
		}
	}
	meta[mcp.MetaKeyProtocolVersion] = version
	meta[mcp.MetaKeyClientCapabilities] = mcp.ClientCapabilities{}
	if s.clientInfo.Name != "" {
		meta[mcp.MetaKeyClientInfo] = s.clientInfo
	}
	encodedMeta, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("mcp: encode _meta: %w", err)
	}
	fields["_meta"] = encodedMeta
	return fields, nil
}

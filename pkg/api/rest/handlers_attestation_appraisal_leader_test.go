package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	resttransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
)

// followerAppraisalServicer answers every appraisal as a Raft follower and
// resolves the leader's advertised API endpoint per protocol.
type followerAppraisalServicer struct {
	transport.AttestationAppraisalServicer
	leaderAPI string

	mu        sync.Mutex
	protocols []string
}

func (f *followerAppraisalServicer) AppraiseAttestationQuote(context.Context, *transport.AppraiseAttestationQuoteRequest) (*transport.AttestationResult, error) {
	return nil, &qrdbtransport.NotLeaderError{ShardID: 1, LeaderID: 2, LeaderAddress: "10.0.0.2:63001"}
}

func (f *followerAppraisalServicer) DeleteAttestationEndorsement(context.Context, *transport.DeleteAttestationEndorsementRequest) error {
	return &qrdbtransport.NotLeaderError{ShardID: 1, LeaderID: 2, LeaderAddress: "10.0.0.2:63001"}
}

func (f *followerAppraisalServicer) ClusterLeaderEndpoint(_ context.Context, protocol string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.protocols = append(f.protocols, protocol)
	return f.leaderAPI, nil
}

func (f *followerAppraisalServicer) lastProtocol() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.protocols) == 0 {
		return ""
	}
	return f.protocols[len(f.protocols)-1]
}

// A follower names the leader's API endpoint for the protocol the request
// used, so REST and QUIC (HTTP/3 on the same handlers) clients can retry.
func TestAttestationAppraisalREST_NotLeaderNamesTheLeaderAPIEndpoint(t *testing.T) {
	for _, tc := range []struct {
		name     string
		proto    int
		protocol string
	}{
		{"rest", 1, transport.APIProtocolREST},
		{"quic", 3, transport.APIProtocolQUIC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			follower := &followerAppraisalServicer{leaderAPI: "10.0.0.2:8443"}
			h := NewAttestationAppraisalHandlers(follower)

			req := httptest.NewRequest(http.MethodPost, wire.AttestationAppraisePath, bytes.NewReader([]byte(`{}`)))
			req.ProtoMajor = tc.proto
			rec := httptest.NewRecorder()
			h.AppraiseHandler(&errorLogWriter{ResponseWriter: rec, request: req, leader: follower}, req)
			assert.Equal(t, http.StatusMisdirectedRequest, rec.Code)
			assert.Equal(t, "10.0.0.2:8443", rec.Header().Get("X-XKMS-Leader-API-Address"))
			assert.Equal(t, tc.protocol, follower.lastProtocol())

			del := httptest.NewRequest(http.MethodDelete, wire.AttestationAppraisePath+"?name=root", nil)
			del.ProtoMajor = tc.proto
			rec = httptest.NewRecorder()
			h.DeleteEndorsementHandler(&errorLogWriter{ResponseWriter: rec, request: del, leader: follower}, del)
			assert.Equal(t, http.StatusMisdirectedRequest, rec.Code)
			assert.Equal(t, "10.0.0.2:8443", rec.Header().Get("X-XKMS-Leader-API-Address"))
		})
	}
}

// Handlers mounted without the REST server's middleware resolve the leader
// through their own servicer.
func TestAttestationAppraisalREST_DirectMountNamesTheLeaderAPIEndpoint(t *testing.T) {
	for proto, protocol := range map[int]string{1: transport.APIProtocolREST, 3: transport.APIProtocolQUIC} {
		t.Run(protocol, func(t *testing.T) {
			follower := &followerAppraisalServicer{leaderAPI: "10.0.0.2:8443"}
			h := NewAttestationAppraisalHandlers(follower)
			for _, tc := range []struct {
				method  string
				handler http.HandlerFunc
			}{
				{http.MethodPost, h.AppraiseHandler},
				{http.MethodDelete, h.DeleteEndorsementHandler},
			} {
				req := httptest.NewRequest(tc.method, wire.AttestationAppraisePath+"?name=root", bytes.NewReader([]byte(`{}`)))
				req.ProtoMajor = proto
				rec := httptest.NewRecorder()
				tc.handler(rec, req)
				assert.Equal(t, http.StatusMisdirectedRequest, rec.Code)
				assert.Equal(t, "10.0.0.2:8443", rec.Header().Get("X-XKMS-Leader-API-Address"))
				assert.Equal(t, protocol, follower.lastProtocol())
			}
		})
	}
}

// A REST client that reaches a follower completes the appraisal on the
// leader the follower names.
func TestAttestationAppraisalREST_ClientRetriesOnTheLeader(t *testing.T) {
	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == wire.AttestationAppraisePath {
			_ = json.NewEncoder(w).Encode(transport.AttestationResult{Verified: true})
			return
		}
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer leader.Close()

	follower := &followerAppraisalServicer{leaderAPI: leader.Listener.Addr().String()}
	h := NewAttestationAppraisalHandlers(follower)
	followerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wire.AttestationAppraisePath {
			h.AppraiseHandler(&errorLogWriter{ResponseWriter: w, request: r, leader: follower}, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer followerSrv.Close()

	cfg := transport.DefaultConfig()
	cfg.Address = followerSrv.URL
	client, err := resttransport.NewWithConfig(cfg)
	require.NoError(t, err)
	require.NoError(t, client.Connect(context.Background()))

	res, err := client.AppraiseAttestationQuote(context.Background(), &transport.AppraiseAttestationQuoteRequest{})
	require.NoError(t, err, "the client retries the appraisal on the leader")
	assert.True(t, res.Verified)
}

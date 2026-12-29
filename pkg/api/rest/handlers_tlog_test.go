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

package rest

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
)

// serveTransparencyLog answers one request, made as the fixture's caller over
// HTTP version proto, from the handlers over servicer.
func serveTransparencyLog(servicer transport.TransparencyLogServicer, proto int, method, path, body string) *httptest.ResponseRecorder {
	h := NewTransparencyLogHandlers(servicer)
	router := chi.NewRouter()
	router.Post("/{log}/entries", h.AppendHandler)
	router.Get("/{log}/head", h.HeadHandler)
	router.Get("/{log}/inclusion-proof", h.InclusionProofHandler)
	router.Get("/{log}/consistency-proof", h.ConsistencyProofHandler)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.ProtoMajor = proto
	rec := httptest.NewRecorder()
	req = req.WithContext(auth.WithIdentity(req.Context(), tlogtest.Caller()))
	leader, _ := servicer.(leaderEndpointResolver)
	router.ServeHTTP(&errorLogWriter{ResponseWriter: rec, request: req, leader: leader}, req)
	return rec
}

// TestTransparencyLogHandlers_Refusals pins the status of every refusal, and
// that none carries the authorizer's reason.
func TestTransparencyLogHandlers_Refusals(t *testing.T) {
	svc, _ := tlogtest.NewService(t, auth.ActionGet, auth.ActionAppendExternal)
	entry := func(kind, extra string) string {
		return `{"kind":"` + kind + `","sha256":"` + tlogtest.SHA256 + `"` + extra + `}`
	}
	external := entry("external", `,"event":"deploy"`)
	assert.Equal(t, http.StatusCreated, serveTransparencyLog(svc, 1, "POST", "/external/entries", external).Code)

	for name, c := range map[string]struct {
		method, path, body string
		want               int
	}{
		"body is no object":        {"POST", "/external/entries", `[]`, http.StatusBadRequest},
		"path and body logs":       {"POST", "/manifest/entries", entry("external", `,"event":"deploy","log":"external"`), http.StatusBadRequest},
		"log of another kind":      {"POST", "/manifest/entries", external, http.StatusBadRequest},
		"reserved kind":            {"POST", "/-/entries", entry("cert-issued", ""), http.StatusBadRequest},
		"unknown kind":             {"POST", "/-/entries", entry("other", ""), http.StatusBadRequest},
		"kind without permission":  {"POST", "/-/entries", entry("manifest-head", ""), http.StatusForbidden},
		"append to another tenant": {"POST", "/-/entries", entry("external", `,"event":"deploy","tenant_id":"tenant-b"`), http.StatusNotFound},
		"another tenant's head":    {"GET", "/external/head?tenant_id=tenant-b", "", http.StatusNotFound},
		"missing log":              {"GET", "/manifest/head", "", http.StatusNotFound},
		"no index":                 {"GET", "/external/inclusion-proof?size=1", "", http.StatusBadRequest},
		"negative index":           {"GET", "/external/inclusion-proof?index=-1&size=1", "", http.StatusBadRequest},
		"index past the tree":      {"GET", "/external/inclusion-proof?index=1&size=1", "", http.StatusBadRequest},
		"no second size":           {"GET", "/external/consistency-proof?size1=1", "", http.StatusBadRequest},
		"size past the log":        {"GET", "/external/consistency-proof?size1=1&size2=9", "", http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			rec := serveTransparencyLog(svc, 1, c.method, c.path, c.body)
			assert.Equal(t, c.want, rec.Code, rec.Body.String())
			assert.NotContains(t, rec.Body.String(), tlogtest.DenialReason)
		})
	}
}

// TestTransparencyLogHandlers_RefuseWithoutAnAuthorizer proves a server that
// carries the log but runs without RBAC answers 403 to every verb.
func TestTransparencyLogHandlers_RefuseWithoutAnAuthorizer(t *testing.T) {
	svc, _ := tlogtest.NewService(t, auth.ActionGet, auth.ActionAppendExternal)
	external := `{"kind":"external","event":"deploy","sha256":"` + tlogtest.SHA256 + `"}`
	assert.Equal(t, http.StatusCreated, serveTransparencyLog(svc, 1, "POST", "/external/entries", external).Code)
	for name, authorizer := range map[string]*auth.Authorizer{"none": nil, "disabled": auth.NewAuthorizer(nil)} {
		svc.SetAuthorizer(authorizer)
		for path, body := range map[string]string{
			"/external/entries":                           external,
			"/external/head":                              "",
			"/external/inclusion-proof?index=0&size=1":    "",
			"/external/consistency-proof?size1=1&size2=1": "",
		} {
			method := "GET"
			if body != "" {
				method = "POST"
			}
			rec := serveTransparencyLog(svc, 1, method, path, body)
			assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", name, path)
			assert.NotContains(t, rec.Body.String(), "authorizer", "%s: %s", name, path)
		}
	}
}

// failingLog fails every head with err and knows its leader's endpoint.
type failingLog struct {
	transport.TransparencyLogServicer
	err error
}

func (f failingLog) TransparencyLogHead(context.Context, *transport.TransparencyLogHeadRequest) (*transport.TransparencyLogHeadResponse, error) {
	return nil, f.err
}

func (failingLog) ClusterLeaderEndpoint(_ context.Context, protocol string) (string, error) {
	return "leader-" + protocol, nil
}

// TestTransparencyLogHandlers_ServerFaults proves an unclassified failure is a
// 500 without its text, and a follower names the leader's endpoint for the
// protocol of the request.
func TestTransparencyLogHandlers_ServerFaults(t *testing.T) {
	rec := serveTransparencyLog(failingLog{err: errors.New("disk path detail")}, 1, "GET", "/external/head", "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.NotContains(t, rec.Body.String(), "disk path detail")

	follower := failingLog{err: &qrdbtransport.NotLeaderError{ShardID: 1, LeaderID: 2, LeaderAddress: "10.0.0.2:63001"}}
	for proto, name := range map[int]string{1: transport.APIProtocolREST, 3: transport.APIProtocolQUIC} {
		rec = serveTransparencyLog(follower, proto, "GET", "/external/head", "")
		assert.Equal(t, http.StatusMisdirectedRequest, rec.Code)
		assert.Equal(t, "leader-"+name, rec.Header().Get("X-XKMS-Leader-API-Address"))
	}
}

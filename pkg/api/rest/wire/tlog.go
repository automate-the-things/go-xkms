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

package wire

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TransparencyLogPath is the parent of the transparency log routes
// (go-xkms#1601): <log>/entries, <log>/head, <log>/inclusion-proof and
// <log>/consistency-proof.
const TransparencyLogPath = "/api/v1/transparency-log"

// TransparencyLogOfKind stands in the path of an append that names no log:
// the entry's kind selects it. No kind's log has this name.
const TransparencyLogOfKind = "-"

// The query parameters of the transparency log reads.
const (
	TransparencyLogTenantParam = "tenant_id"
	TransparencyLogIndexParam  = "index"
	TransparencyLogSizeParam   = "size"
	TransparencyLogSize1Param  = "size1"
	TransparencyLogSize2Param  = "size2"
)

var _ transport.TransparencyLogService = TransparencyLogClient{}

// TransparencyLogClient serves transport.TransparencyLogService over the REST
// routes.
type TransparencyLogClient struct {
	Do Requester
}

func transparencyLogPath(log, verb string) string {
	if log == "" {
		log = TransparencyLogOfKind
	}
	return TransparencyLogPath + "/" + url.PathEscape(log) + "/" + verb
}

func getTransparencyLog[R any](ctx context.Context, do Requester, log, verb string, query map[string]string) (*R, error) {
	resp := new(R)
	if err := callJSON(ctx, do, http.MethodGet, withQuery(transparencyLogPath(log, verb), query), nil, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// TransparencyLogAppend appends an entry and answers its log and index.
func (c TransparencyLogClient) TransparencyLogAppend(ctx context.Context, req *transport.TransparencyLogAppendRequest) (*transport.TransparencyLogAppendResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	var resp transport.TransparencyLogAppendResponse
	if err := callJSON(ctx, c.Do, http.MethodPost, transparencyLogPath(req.Log, "entries"), req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// TransparencyLogHead returns a log's signed head.
func (c TransparencyLogClient) TransparencyLogHead(ctx context.Context, req *transport.TransparencyLogHeadRequest) (*transport.TransparencyLogHeadResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	return getTransparencyLog[transport.TransparencyLogHeadResponse](ctx, c.Do, req.Log, "head",
		map[string]string{TransparencyLogTenantParam: req.TenantID})
}

// TransparencyLogInclusionProof proves an entry is in a tree of the log.
func (c TransparencyLogClient) TransparencyLogInclusionProof(ctx context.Context, req *transport.TransparencyLogInclusionProofRequest) (*transport.TransparencyLogInclusionProofResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	return getTransparencyLog[transport.TransparencyLogInclusionProofResponse](ctx, c.Do, req.Log, "inclusion-proof",
		map[string]string{
			TransparencyLogTenantParam: req.TenantID,
			TransparencyLogIndexParam:  strconv.FormatUint(req.Index, 10),
			TransparencyLogSizeParam:   strconv.FormatUint(req.Size, 10),
		})
}

// TransparencyLogConsistencyProof proves one tree is a prefix of another.
func (c TransparencyLogClient) TransparencyLogConsistencyProof(ctx context.Context, req *transport.TransparencyLogConsistencyProofRequest) (*transport.TransparencyLogConsistencyProofResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	return getTransparencyLog[transport.TransparencyLogConsistencyProofResponse](ctx, c.Do, req.Log, "consistency-proof",
		map[string]string{
			TransparencyLogTenantParam: req.TenantID,
			TransparencyLogSize1Param:  strconv.FormatUint(req.Size1, 10),
			TransparencyLogSize2Param:  strconv.FormatUint(req.Size2, 10),
		})
}

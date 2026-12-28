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

//go:build kubernetes

package kmsplugin

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// recorder passes every call to a real client and records, per method, the
// backend each request named.
type recorder struct {
	Client
	backends map[string][]string
}

func newRecorder(c Client) *recorder {
	return &recorder{Client: c, backends: make(map[string][]string)}
}

func (r *recorder) record(method, backend string) {
	r.backends[method] = append(r.backends[method], backend)
}

func (r *recorder) Encrypt(ctx context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	r.record("Encrypt", req.Backend)
	return r.Client.Encrypt(ctx, req)
}

func (r *recorder) Decrypt(ctx context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	r.record("Decrypt", req.Backend)
	return r.Client.Decrypt(ctx, req)
}

func (r *recorder) GetKey(ctx context.Context, backend, keyID string) (*transport.GetKeyResponse, error) {
	r.record("GetKey", backend)
	return r.Client.GetKey(ctx, backend, keyID)
}

func (r *recorder) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	r.record("ListKeyVersions", req.Backend)
	return r.Client.ListKeyVersions(ctx, req)
}

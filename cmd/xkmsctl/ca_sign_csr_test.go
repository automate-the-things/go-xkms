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

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// signCSRRecordingClient records the request sign-csr sends.
type signCSRRecordingClient struct {
	*mockCAClient
	got *transport.SignCSRRequest
}

func (c *signCSRRecordingClient) SignCSR(ctx context.Context, req *transport.SignCSRRequest) (*transport.SignCSRResponse, error) {
	c.got = req
	return c.mockCAClient.SignCSR(ctx, req)
}

func TestCASignCSR_ServiceFlags(t *testing.T) {
	csr := filepath.Join(t.TempDir(), "svc.csr")
	require.NoError(t, os.WriteFile(csr, []byte("csr"), 0o600))
	run := func(flags map[string]string) *transport.SignCSRRequest {
		flags["csr"] = csr
		mock := &signCSRRecordingClient{mockCAClient: &mockCAClient{
			signCSRResp: &transport.SignCSRResponse{CertificatePEM: []byte("cert"), SerialNumber: "1"},
		}}
		_, stderr, code := runEndorsementCmd(t, mock, caSignCSRCmd, "text", nil, flags)
		require.Equal(t, -1, code, stderr)
		require.NotNil(t, mock.got)
		return mock.got
	}

	got := run(map[string]string{"spiffe-kind": "svc", "tenant": "tenant-a", "validity-seconds": "600"})
	assert.Equal(t, "svc", got.SPIFFEKind)
	assert.Equal(t, "tenant-a", got.TenantID)
	assert.Equal(t, int64(600), got.ValiditySeconds)
	assert.Zero(t, got.ValidityDays)

	got = run(map[string]string{"validity": "30"})
	assert.Equal(t, 30, got.ValidityDays)
	assert.Empty(t, got.SPIFFEKind)
	assert.Empty(t, got.TenantID)
	assert.Zero(t, got.ValiditySeconds)
}

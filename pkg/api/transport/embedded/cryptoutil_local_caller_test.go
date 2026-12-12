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

package embedded

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// actorService records the audit actor each crypto utility call reaches the
// service with.
type actorService struct {
	mockService
	actor string
}

func (a *actorService) Rewrap(ctx context.Context, req *transport.RewrapRequest) (*transport.RewrapResponse, error) {
	a.actor = auth.AuditActor(ctx)
	return a.mockService.Rewrap(ctx, req)
}

func (a *actorService) EncryptBatch(ctx context.Context, req *transport.EncryptBatchRequest) (*transport.EncryptBatchResponse, error) {
	a.actor = auth.AuditActor(ctx)
	return a.mockService.EncryptBatch(ctx, req)
}

func (a *actorService) DecryptBatch(ctx context.Context, req *transport.DecryptBatchRequest) (*transport.DecryptBatchResponse, error) {
	a.actor = auth.AuditActor(ctx)
	return a.mockService.DecryptBatch(ctx, req)
}

func (a *actorService) GenerateDataKey(ctx context.Context, req *transport.GenerateDataKeyRequest) (*transport.GenerateDataKeyResponse, error) {
	a.actor = auth.AuditActor(ctx)
	return a.mockService.GenerateDataKey(ctx, req)
}

func (a *actorService) GenerateWrappedDataKey(ctx context.Context, req *transport.GenerateDataKeyRequest) (*transport.GenerateWrappedDataKeyResponse, error) {
	a.actor = auth.AuditActor(ctx)
	return a.mockService.GenerateWrappedDataKey(ctx, req)
}

func (a *actorService) GenerateHMAC(ctx context.Context, req *transport.GenerateHMACRequest) (*transport.GenerateHMACResponse, error) {
	a.actor = auth.AuditActor(ctx)
	return a.mockService.GenerateHMAC(ctx, req)
}

func (a *actorService) VerifyHMAC(ctx context.Context, req *transport.VerifyHMACRequest) (*transport.VerifyHMACResponse, error) {
	a.actor = auth.AuditActor(ctx)
	return a.mockService.VerifyHMAC(ctx, req)
}

// TestCryptoUtility_KeyUsesNameTheLocalCaller pins that every key use the
// embedded transport's crypto utility methods forward reaches the service
// marked as a trusted in-process call, so its key-use event names a
// principal instead of an empty one.
func TestCryptoUtility_KeyUsesNameTheLocalCaller(t *testing.T) {
	svc := &actorService{}
	tr, err := New(svc)
	require.NoError(t, err)
	ctx := context.Background()
	calls := map[string]func() error{
		"Rewrap": func() error { _, err := tr.Rewrap(ctx, &transport.RewrapRequest{}); return err },
		"EncryptBatch": func() error {
			_, err := tr.EncryptBatch(ctx, &transport.EncryptBatchRequest{})
			return err
		},
		"DecryptBatch": func() error {
			_, err := tr.DecryptBatch(ctx, &transport.DecryptBatchRequest{})
			return err
		},
		"GenerateDataKey": func() error {
			_, err := tr.GenerateDataKey(ctx, &transport.GenerateDataKeyRequest{})
			return err
		},
		"GenerateWrappedDataKey": func() error {
			_, err := tr.GenerateWrappedDataKey(ctx, &transport.GenerateDataKeyRequest{})
			return err
		},
		"GenerateHMAC": func() error {
			_, err := tr.GenerateHMAC(ctx, &transport.GenerateHMACRequest{})
			return err
		},
		"VerifyHMAC": func() error {
			_, err := tr.VerifyHMAC(ctx, &transport.VerifyHMACRequest{})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			svc.actor = ""
			require.NoError(t, call())
			assert.Equal(t, auth.LocalServiceSubject, svc.actor)
		})
	}
}

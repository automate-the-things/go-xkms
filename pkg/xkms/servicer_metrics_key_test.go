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

package xkms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// metricsKeyService returns a service whose software backend holds one ECDSA
// key under the id "metrics-key".
func metricsKeyService(t *testing.T) *XKMSService {
	t.Helper()
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)
	_, err = svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "metrics-key", Algorithm: "ecdsa",
	})
	require.NoError(t, err)
	return svc
}

func TestServiceBoundary_ListKeys_RecordsOperation(t *testing.T) {
	svc := metricsKeyService(t)
	for name, tc := range map[string]struct{ backend, label string }{
		"one backend":   {backend: "software", label: "software"},
		"every backend": {backend: "", label: metricsAllBackends},
	} {
		t.Run(name, func(t *testing.T) {
			requireOperationRecorded(t, metrics.OpList, tc.label, func() error {
				_, err := svc.ListKeys(context.Background(), tc.backend)
				return err
			})
		})
	}
}

func TestServiceBoundary_ListKeys_RecordsError(t *testing.T) {
	software, _ := setupService(t)
	svc, err := Get()
	require.NoError(t, err)
	software.listKeysErr = ErrOperationFailed

	requireOperationErrorRecorded(t, metrics.OpList, "software", func() error {
		_, err := svc.ListKeys(context.Background(), "software")
		return err
	})
}

func TestServiceBoundary_GetKey_RecordsOperation(t *testing.T) {
	svc := metricsKeyService(t)
	requireOperationRecorded(t, metrics.OpGet, "software", func() error {
		_, err := svc.GetKey(context.Background(), "software", "metrics-key")
		return err
	})
}

func TestServiceBoundary_GetKey_RecordsError(t *testing.T) {
	svc := metricsKeyService(t)
	requireOperationErrorRecorded(t, metrics.OpGet, "software", func() error {
		_, err := svc.GetKey(context.Background(), "software", "absent")
		return err
	})
}

func TestServiceBoundary_DeleteKey_RecordsOperation(t *testing.T) {
	svc := metricsKeyService(t)
	withKeyPolicyStore(t, svc)
	requireOperationRecorded(t, metrics.OpDelete, "software", func() error {
		return svc.DeleteKey(context.Background(), "software", "metrics-key")
	})
}

func TestServiceBoundary_DeleteKey_RecordsError(t *testing.T) {
	svc := metricsKeyService(t)
	withKeyPolicyStore(t, svc)
	requireOperationErrorRecorded(t, metrics.OpDelete, "software", func() error {
		return svc.DeleteKey(context.Background(), "software", "absent")
	})
}

func TestServiceBoundary_ImportKey_RecordsOperation(t *testing.T) {
	setupBoostIEService(t)
	svc, err := Get()
	require.NoError(t, err)

	requireOperationRecorded(t, metrics.OpImport, "ie-backend", func() error {
		_, err := svc.ImportKey(context.Background(), &transport.ImportKeyRequest{
			Backend: "ie-backend", KeyID: "metrics-import", KeyType: "ecdsa",
			WrappedKeyMaterial: []byte("wrapped"), Algorithm: "RSAES_OAEP_SHA_256",
		})
		return err
	})
}

func TestServiceBoundary_ImportKey_RecordsError(t *testing.T) {
	_, provider := setupBoostIEService(t)
	svc, err := Get()
	require.NoError(t, err)
	provider.importErr = ErrOperationFailed

	requireOperationErrorRecorded(t, metrics.OpImport, "ie-backend", func() error {
		_, err := svc.ImportKey(context.Background(), &transport.ImportKeyRequest{
			Backend: "ie-backend", KeyID: "metrics-import", KeyType: "ecdsa",
			WrappedKeyMaterial: []byte("wrapped"), Algorithm: "RSAES_OAEP_SHA_256",
		})
		return err
	})
}

func TestServiceBoundary_ExportKey_RecordsOperation(t *testing.T) {
	store, provider := setupBoostIEService(t)
	svc, err := Get()
	require.NoError(t, err)
	boostGenIEKey(t, store, provider, &types.KeyAttributes{CN: "metrics-export"})

	requireOperationRecorded(t, metrics.OpExport, "ie-backend", func() error {
		_, err := svc.ExportKey(context.Background(), &transport.ExportKeyRequest{
			Backend: "ie-backend", KeyID: "metrics-export", Algorithm: "RSAES_OAEP_SHA_256",
		})
		return err
	})
}

func TestServiceBoundary_ExportKey_RecordsError(t *testing.T) {
	setupBoostIEService(t)
	svc, err := Get()
	require.NoError(t, err)

	requireOperationErrorRecorded(t, metrics.OpExport, "ie-backend", func() error {
		_, err := svc.ExportKey(context.Background(), &transport.ExportKeyRequest{
			Backend: "ie-backend", KeyID: "absent", Algorithm: "RSAES_OAEP_SHA_256",
		})
		return err
	})
}

func TestServiceBoundary_RotateKey_RecordsOperation(t *testing.T) {
	svc := metricsKeyService(t)
	wireKeyVersionStore(t)
	requireOperationRecorded(t, metrics.OpRotate, "software", func() error {
		_, err := svc.RotateKey(context.Background(), &transport.RotateKeyRequest{Backend: "software", KeyID: "metrics-key"})
		return err
	})
}

func TestServiceBoundary_RotateKey_RecordsError(t *testing.T) {
	svc := metricsKeyService(t)
	wireKeyVersionStore(t)
	requireOperationErrorRecorded(t, metrics.OpRotate, "software", func() error {
		_, err := svc.RotateKey(context.Background(), &transport.RotateKeyRequest{Backend: "software", KeyID: "absent"})
		return err
	})
}

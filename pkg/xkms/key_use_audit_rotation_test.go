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

package xkms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// rotationAtGate returns a service whose tracked symmetric key keyID is
// rotated once, between the key's resolution and its admission decision,
// by the next use of it.
func rotationAtGate(t *testing.T, keyID string) (*XKMSService, *audittest.Recorder) {
	t.Helper()
	rec := &audittest.Recorder{}
	svc := admissionService(t)
	svc.SetKeyUseAuditLogger(rec)
	storeSymmetricKey(t, svc, keyID)
	storeSymmetricKey(t, svc, "kek")
	_, err := svc.SetKeySafety(context.Background(), &transport.SetKeySafetyRequest{Backend: "software", KeyID: keyID, MaxOperations: 100})
	require.NoError(t, err)
	rotated := false
	svc.beforeKeyGate = func(k *versionedKey) {
		if k.keyID != keyID || rotated {
			return
		}
		rotated = true
		rotate(t, svc, "", keyID)
	}
	return svc, rec
}

func currentMaterial(t *testing.T, svc *XKMSService, keyID string) []byte {
	t.Helper()
	svc.beforeKeyGate = nil
	resp, err := svc.ExportKeyMaterial(context.Background(), &transport.ExportKeyMaterialRequest{Backend: "software", KeyID: keyID})
	require.NoError(t, err)
	return resp.KeyMaterial
}

// TestKeyUseAudit_RotationAtGateUsesTheAuditedVersion proves an export the
// gate admits after a rotation runs with the version its event names.
func TestKeyUseAudit_RotationAtGateUsesTheAuditedVersion(t *testing.T) {
	ctx := context.Background()

	t.Run("export key material", func(t *testing.T) {
		svc, rec := rotationAtGate(t, "exported")
		got, err := svc.ExportKeyMaterial(ctx, &transport.ExportKeyMaterialRequest{Backend: "software", KeyID: "exported"})
		require.NoError(t, err)
		assert.Equal(t, currentMaterial(t, svc, "exported"), got.KeyMaterial, "the export ran with the rotated version")
		events := keyUseEvents(rec, "exported")
		require.NotEmpty(t, events)
		assert.Equal(t, "2", events[0].Details["version"])
	})

	t.Run("copy key", func(t *testing.T) {
		svc, rec := rotationAtGate(t, "exported")
		_, err := svc.CopyKey(ctx, &transport.CopyKeyRequest{SourceBackend: "software", SourceKeyID: "exported", DestBackend: "software", DestKeyID: "copied"})
		require.NoError(t, err)
		svc.beforeKeyGate = nil
		sealed, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "copied", Plaintext: []byte("copied")})
		require.NoError(t, err)
		_, err = svc.Decrypt(ctx, &transport.DecryptRequest{
			Backend: "software", KeyID: "exported", KeyVersion: 2, Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode,
		})
		assert.NoError(t, err, "the copy holds the rotated version")
		events := keyUseEvents(rec, "exported")
		require.NotEmpty(t, events)
		assert.Equal(t, "2", events[0].Details["version"])
	})

	t.Run("wrap key by id target", func(t *testing.T) {
		svc, rec := rotationAtGate(t, "exported")
		req := &transport.WrapKeyByIDRequest{
			WrappingKeyID: "kek", WrappingKeyBackend: "software", TargetKeyID: "exported", TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
		}
		got, err := svc.WrapKeyByID(ctx, req)
		require.NoError(t, err)
		svc.beforeKeyGate = nil
		want, err := svc.WrapKeyByID(ctx, req)
		require.NoError(t, err)
		assert.Equal(t, want.WrappedKey, got.WrappedKey, "the wrap carried the rotated version")
		events := keyUseEvents(rec, "exported")
		require.NotEmpty(t, events)
		assert.Equal(t, "2", events[0].Details["version"])
	})

	t.Run("export key", func(t *testing.T) {
		svc, rec := rotationAtGate(t, "exported")
		_, err := svc.ExportKey(ctx, &transport.ExportKeyRequest{Backend: "software", KeyID: "exported", Algorithm: "RSAES_OAEP_SHA_256"})
		require.NoError(t, err)
		events := keyUseEvents(rec, "exported")
		require.Len(t, events, 1)
		assert.Equal(t, "2", events[0].Details["version"])
	})
}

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
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// dropCurrentVersion rotates keyID and deletes the new current version's
// backend key, leaving a record whose current version has no material.
func dropCurrentVersion(t *testing.T, svc *XKMSService, keyID string) {
	t.Helper()
	ctx := context.Background()
	rotate(t, svc, "", keyID)
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	k, err := svc.resolveKey(ctx, b, "software", keyID)
	require.NoError(t, err)
	cur, err := k.current()
	require.NoError(t, err)
	require.NoError(t, b.DeleteKey(ctx, cur.attrs))
}

// TestKeyUseAudit_MissingCurrentVersionIsOneDenial pins that a current-
// version operation resolves its material inside the audited decision: a
// key whose current version has no backend key is refused with exactly one
// version_unavailable denial -- not an allow followed by a failure, and not
// a refusal with no event.
func TestKeyUseAudit_MissingCurrentVersionIsOneDenial(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	genKey(t, svc, "", "gone-sign", "ecdsa", 0)
	storeSymmetricKey(t, svc, "gone-encrypt")
	storeSymmetricKey(t, svc, "gone-export")
	for _, keyID := range []string{"gone-sign", "gone-encrypt", "gone-export"} {
		dropCurrentVersion(t, svc, keyID)
	}
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	_, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "gone-sign", Data: []byte("d")})
	require.Error(t, err)
	_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "gone-encrypt", Plaintext: []byte("p")})
	require.Error(t, err)
	_, err = svc.ExportKey(ctx, &transport.ExportKeyRequest{
		Backend: "software", KeyID: "gone-export", Algorithm: string(backend.WrappingAlgorithmRSAES_OAEP_SHA_256),
	})
	require.Error(t, err)

	for _, keyID := range []string{"gone-sign", "gone-encrypt", "gone-export"} {
		events := keyUseEvents(rec, keyID)
		require.Len(t, events, 1, keyID)
		assert.Equal(t, audit.OutcomeDeny, events[0].Outcome, keyID)
		assert.Equal(t, KeyUseReasonVersionUnavailable, events[0].Details["reason"], keyID)
	}
}

// TestKeyUseAudit_ServiceExportOfAnUnexportableKeyIsADenial pins that the
// service's own ExportKey and CopyKey decide a key's exportability inside
// the audited decision: a key that may not leave its backend is one
// policy_denied event, never an allow followed by the backend's refusal.
// TestKeyUseAudit_SignOnAMissingCurrentVersionIsOneDenial pins that the
// checks Sign makes before admission keep the denial of a missing current
// version: under an active key-service-signature policy, and with a pinned
// scheme or version, the refusal is still one version_unavailable event and
// charges no use.
func TestKeyUseAudit_SignOnAMissingCurrentVersionIsOneDenial(t *testing.T) {
	scheme := string(types.SigECDSAWithSHA256)
	for name, tc := range map[string]struct {
		policy  bool
		request transport.SignRequest
	}{
		"active policy":                     {policy: true},
		"pinned scheme":                     {request: transport.SignRequest{SignatureAlgorithm: scheme}},
		"pinned version":                    {request: transport.SignRequest{KeyVersion: 2}},
		"active policy and a pinned scheme": {policy: true, request: transport.SignRequest{SignatureAlgorithm: scheme}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newAdmissionPolicyEnforcer(t)
			genKey(t, e.svc, "", "gone-sign", "ecdsa", 0)
			sign(t, e.svc, "gone-sign", []byte("d"))
			dropCurrentVersion(t, e.svc, "gone-sign")
			if tc.policy {
				e.operator(t, cryptoagility.UseKeyServiceSignature, []string{scheme})
			}
			rec := &audittest.Recorder{}
			e.svc.SetKeyUseAuditLogger(rec)
			usage := keyUsageOf(t, e.svc, "gone-sign")

			req := tc.request
			req.Backend, req.KeyID, req.Data = "software", "gone-sign", []byte("d")
			_, err := e.svc.Sign(context.Background(), &req)
			var missing *KeyVersionMissingError
			require.ErrorAs(t, err, &missing)

			events := keyUseEvents(rec, "gone-sign")
			require.Len(t, events, 1)
			assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
			assert.Equal(t, KeyUseReasonVersionUnavailable, events[0].Details["reason"])
			assert.Equal(t, "2", events[0].Details["version"])
			assert.Equal(t, usage, keyUsageOf(t, e.svc, "gone-sign"), "a refused use charges nothing")
		})
	}
}

func TestKeyUseAudit_ServiceExportOfAnUnexportableKeyIsADenial(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	genKey(t, svc, "", "kept-export", "ecdsa", 0)
	genKey(t, svc, "", "kept-copy", "ecdsa", 0)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	alg := string(backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	_, err := svc.ExportKey(ctx, &transport.ExportKeyRequest{Backend: "software", KeyID: "kept-export", Algorithm: alg})
	require.ErrorIs(t, err, backend.ErrKeyNotExportable)
	_, err = svc.CopyKey(ctx, &transport.CopyKeyRequest{
		SourceBackend: "software", SourceKeyID: "kept-copy", DestBackend: "software", DestKeyID: "kept-copied", Algorithm: alg,
	})
	require.ErrorIs(t, err, backend.ErrKeyNotExportable)

	for _, keyID := range []string{"kept-export", "kept-copy"} {
		events := keyUseEvents(rec, keyID)
		require.Len(t, events, 1, keyID)
		assert.Equal(t, audit.OutcomeDeny, events[0].Outcome, keyID)
		assert.Equal(t, KeyUseReasonPolicyDenied, events[0].Details["reason"], keyID)
	}
}

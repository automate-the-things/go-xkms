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

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
)

// TestKeyUseAudit_MixedBatchChargesAdmittedItemsOnly pins that a decrypt
// batch charges the key's usage count for the items it admitted only: an
// item refused for its version is a denial, and a denied use is never
// charged. With a limit of three uses, a mixed batch of one refused and one
// admitted item leaves two uses.
func TestKeyUseAudit_MixedBatchChargesAdmittedItemsOnly(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	svc.SetKeyUseAuditLogger(&audittest.Recorder{})
	genKey(t, svc, "", "aead", "aes-256-gcm", 0)
	encrypt := func() transport.DecryptBatchItem {
		enc, err := svc.EncryptBatch(ctx, &transport.EncryptBatchRequest{
			Backend: "software", KeyID: "aead", Items: []transport.EncryptBatchItem{{Plaintext: []byte("one")}},
		})
		require.NoError(t, err)
		return decryptItem(enc.Results[0].Result)
	}
	old := encrypt()
	old.KeyVersion = 1
	rotate(t, svc, "", "aead")
	current := encrypt()
	current.KeyVersion = 2
	_, err := svc.DisableKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "aead", Version: 1})
	require.NoError(t, err)
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{
		Backend: "software", KeyID: "aead", Policy: &transport.KeyPolicy{MaxUsageCount: 3},
	})
	require.NoError(t, err)

	decrypt := func(items ...transport.DecryptBatchItem) (*transport.DecryptBatchResponse, error) {
		return svc.DecryptBatch(ctx, &transport.DecryptBatchRequest{Backend: "software", KeyID: "aead", Items: items})
	}
	resp, err := decrypt(old, current)
	require.NoError(t, err)
	require.NotEmpty(t, resp.Results[0].Error)
	require.Empty(t, resp.Results[1].Error)

	_, err = decrypt(current)
	require.NoError(t, err, "second use of three")
	_, err = decrypt(current)
	require.NoError(t, err, "third use of three: the refused item charged nothing")
	_, err = decrypt(current)
	require.Error(t, err, "the limit still holds")
}

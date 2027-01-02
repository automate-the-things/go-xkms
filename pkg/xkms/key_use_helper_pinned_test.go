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
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// TestKeyUseHelpers_PinnedEncryptCannotSpendAnOldVersionsAllowance pins
// that the Encrypt helper's allowance is enforced against the material it
// encrypts with. A key's AEAD allowance counts its current version only, so
// an encryption pinned to an earlier version -- whose allowance is spent --
// would otherwise run under that version's key while charging the fresh
// one. Encryption requires the current version: the pinned use is one
// version_unavailable denial, and the current version still encrypts.
func TestKeyUseHelpers_PinnedEncryptCannotSpendAnOldVersionsAllowance(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	const keyID = "pinned-aead"
	genKey(t, svc, "", keyID, "aes-256-gcm", 0)
	_, err := svc.SetKeySafety(systemCtx(), &transport.SetKeySafetyRequest{Backend: "software", KeyID: keyID, MaxOperations: 1})
	require.NoError(t, err)

	// Version 1's backend key is named by the bare key ID, so the earlier
	// version a Key ID can pin is version 2: spend its allowance, then
	// rotate past it.
	require.Equal(t, uint32(2), rotate(t, svc, "", keyID))
	_, err = Encrypt(ctx, "software:::"+keyID, []byte("v2 use"), nil)
	require.NoError(t, err, "version 2's one allowed encryption")
	require.Equal(t, uint32(3), rotate(t, svc, "", keyID))

	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	ct, err := Encrypt(ctx, "software:::"+keyversion.Name(keyID, 2), []byte("past the allowance"), nil)
	require.Error(t, err, "an encryption pinned to version 2 runs past version 2's spent allowance")
	assert.Nil(t, ct)
	events := keyUseEvents(rec, keyID)
	require.Len(t, events, 1)
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
	assert.Equal(t, KeyUseReasonVersionUnavailable, events[0].Details["reason"])

	_, err = Encrypt(ctx, "software:::"+keyID, []byte("v3 use"), nil)
	require.NoError(t, err, "the refused use charged nothing: the current version's allowance is whole")
}

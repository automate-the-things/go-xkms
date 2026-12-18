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
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// A rotation between the caller's check of its pins and the use's admission
// refuses the request before its use is counted: a key allowed one use still
// has it for the version the rotation published.
func TestSign_RotationBeforeAdmissionSpendsNoUse(t *testing.T) {
	svc, _ := policyKVService(t)
	ctx := ctxFor("")
	genKey(t, svc, "", "signer", "ecdsa", 0)
	digest := sha256.Sum256([]byte("payload"))
	signAt := func(version uint32) (*transport.SignResponse, error) {
		return svc.Sign(ctx, &transport.SignRequest{
			Backend: "software", KeyID: "signer", Data: digest[:], Hash: "SHA-256", DataIsDigest: true,
			KeyVersion: version, SignatureAlgorithm: "ECDSA-SHA256",
		})
	}
	// A use of version 1 starts its counters, which a rotation then moves.
	_, err := signAt(1)
	require.NoError(t, err)
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: "signer", Policy: &transport.KeyPolicy{MaxUsageCount: 1}})
	require.NoError(t, err)

	testHookSignBeforeAdmit = func() {
		testHookSignBeforeAdmit = nil
		rotate(t, svc, "", "signer")
	}
	t.Cleanup(func() { testHookSignBeforeAdmit = nil })
	resp, err := signAt(1)
	require.ErrorIs(t, err, keyversion.ErrVersionConflict, "version 1 was rotated away before admission")
	assert.Nil(t, resp)

	resp, err = signAt(2)
	require.NoError(t, err, "the refused request spent none of version 2's one use")
	assert.Equal(t, uint32(2), resp.KeyVersion)
	_, err = signAt(2)
	require.Error(t, err, "the one use is spent")
}
